use super::{
    metrics::{BlockMetricSource, LiveUploadArtifact, SharedCacheSource},
    Client, IndexerMetrics, SharedState,
};
use crate::{
    Activity, Block, Finalization, Finalized, Notarization, Notarized, Scheme, Seed, Seedable,
};
use commonware_actor::Feedback;
use commonware_consensus::{
    marshal::{core::DigestFallback, core::Mailbox as MarshalMailbox},
    types::{Round, View},
    Reporter, Viewable,
};
use commonware_cryptography::sha256::Digest;
use commonware_macros::{select, select_loop};
use commonware_runtime::{Clock, Metrics, Spawner};
use commonware_utils::{channel::mpsc, sync::Mutex};
use futures::{
    future::{self, BoxFuture},
    stream::FuturesUnordered,
    StreamExt,
};
use std::{collections::VecDeque, future::Future, sync::Arc, time::Duration};
use tracing::{debug, warn};

const UPLOAD_ATTEMPTS: u32 = 8;
const MAX_CONCURRENT_LIVE_UPLOADS: usize = 32;
const MAX_PENDING_LIVE_UPLOADS: usize = 512;
const MARSHAL_SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(30);

enum LiveJob {
    Seed {
        artifact: LiveUploadArtifact,
        seed: Seed,
        view: View,
    },
    Notarized {
        artifact: LiveUploadArtifact,
        notarization: Notarization,
    },
    Finalized {
        artifact: LiveUploadArtifact,
        finalization: Finalization,
    },
}

impl LiveJob {
    fn is_finalized(&self) -> bool {
        matches!(self, Self::Finalized { .. })
    }
}

async fn poll_in_flight(in_flight: &mut FuturesUnordered<BoxFuture<'static, ()>>) {
    if in_flight.is_empty() {
        future::pending::<()>().await;
    } else {
        let _ = in_flight.next().await;
    }
}

/// Uploads live seeds and certificate-bearing objects to the indexer.
///
/// Live uploads are buffered in a bounded FIFO queue and executed by a single
/// dispatcher with at most [`MAX_CONCURRENT_LIVE_UPLOADS`] tasks in flight at
/// once, so bursts or temporary indexer slowdowns queue and retry instead of
/// dropping live seeds and notarizations.
pub(crate) struct Pusher<E: Spawner + Metrics + Clock, C: Client> {
    queue: Arc<Mutex<VecDeque<LiveJob>>>,
    notify: mpsc::Sender<()>,
    _marker: std::marker::PhantomData<(E, C)>,
}

impl<E: Spawner + Metrics + Clock, C: Client> Clone for Pusher<E, C> {
    fn clone(&self) -> Self {
        Self {
            queue: self.queue.clone(),
            notify: self.notify.clone(),
            _marker: std::marker::PhantomData,
        }
    }
}

impl<E: Spawner + Metrics + Clock, C: Client> Pusher<E, C> {
    pub(crate) fn new(
        context: E,
        client: C,
        marshal: MarshalMailbox<Scheme, crate::EngineVariant>,
        uploads: SharedState,
        metrics: IndexerMetrics,
    ) -> Self {
        Self::new_inner(context, client, Some(marshal), uploads, metrics)
    }

    fn new_inner(
        context: E,
        client: C,
        marshal: Option<MarshalMailbox<Scheme, crate::EngineVariant>>,
        uploads: SharedState,
        metrics: IndexerMetrics,
    ) -> Self {
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let (notify, mut notify_rx) = mpsc::channel(1);
        let dispatcher_queue = queue.clone();
        context.child("dispatcher").spawn(move |context| async move {
            let mut in_flight: FuturesUnordered<BoxFuture<'static, ()>> = FuturesUnordered::new();
            let mut closed = false;
            select_loop! {
                context,
                on_start => {
                    while in_flight.len() < MAX_CONCURRENT_LIVE_UPLOADS {
                        let next = dispatcher_queue.lock().pop_front();
                        let Some(job) = next else {
                            break;
                        };
                        in_flight.push(start_live_job(
                            &context,
                            client.clone(),
                            marshal.clone(),
                            uploads.clone(),
                            metrics.clone(),
                            job,
                        ));
                    }
                    if closed && in_flight.is_empty() && dispatcher_queue.lock().is_empty() {
                        return;
                    }
                    let wake = async {
                        if closed {
                            future::pending::<Option<()>>().await
                        } else {
                            notify_rx.recv().await
                        }
                    };
                },
                on_stopped => return,
                _ = poll_in_flight(&mut in_flight) => {},
                msg = wake => {
                    if msg.is_none() {
                        closed = true;
                    }
                },
            }
        });
        Self {
            queue,
            notify,
            _marker: std::marker::PhantomData,
        }
    }

    fn enqueue(&self, job: LiveJob) {
        {
            let mut queue = self.queue.lock();
            if queue.len() >= MAX_PENDING_LIVE_UPLOADS {
                // Evict the oldest non-finalized item first so live finalized
                // block caching is preserved when backpressure persists.
                if let Some(index) = queue.iter().position(|queued| !queued.is_finalized()) {
                    queue.remove(index);
                } else {
                    queue.pop_front();
                }
                warn!(
                    capacity = MAX_PENDING_LIVE_UPLOADS,
                    "live indexer upload queue full; evicted oldest pending artifact"
                );
            }
            queue.push_back(job);
        }
        let _ = self.notify.try_send(());
    }
}

struct CertificateUploadGuard {
    uploads: SharedState,
    digest: Digest,
    uploaded_height: Option<u64>,
}

impl CertificateUploadGuard {
    fn new(uploads: SharedState, digest: Digest) -> Self {
        uploads.lock().start_certificate_upload(digest);
        Self {
            uploads,
            digest,
            uploaded_height: None,
        }
    }

    fn cache_block(&self, block: Block) {
        self.uploads
            .lock()
            .cache_block(block, SharedCacheSource::LiveCertificate);
    }

    fn mark_uploaded(&mut self, height: u64) {
        self.uploaded_height = Some(height);
    }
}

impl Drop for CertificateUploadGuard {
    fn drop(&mut self) {
        self.uploads
            .lock()
            .finish_certificate_upload(&self.digest, self.uploaded_height);
    }
}

fn start_live_job<E: Spawner + Metrics + Clock, C: Client>(
    context: &E,
    client: C,
    marshal: Option<MarshalMailbox<Scheme, crate::EngineVariant>>,
    uploads: SharedState,
    metrics: IndexerMetrics,
    job: LiveJob,
) -> BoxFuture<'static, ()> {
    match job {
        LiveJob::Seed {
            artifact,
            seed,
            view,
        } => {
            metrics.live_upload_spawned(artifact);
            let job_context = context.child(artifact.as_str());
            Box::pin(run_seed_upload(
                job_context,
                client,
                metrics,
                artifact,
                seed,
                view,
            ))
        }
        LiveJob::Notarized {
            artifact,
            notarization,
        } => {
            let Some(marshal) = marshal else {
                return Box::pin(async {});
            };
            metrics.live_upload_spawned(artifact);
            let view = notarization.view();
            let round = notarization.round();
            let digest = notarization.proposal.payload.block();
            let job_context = context.child(artifact.as_str());
            Box::pin(run_certificate_upload(
                job_context,
                client,
                marshal,
                uploads,
                metrics,
                artifact,
                view,
                round,
                digest,
                false,
                move |indexer, block| {
                    let notarization = notarization.clone();
                    async move {
                        indexer
                            .notarized_upload(Notarized::new(notarization, block))
                            .await
                    }
                },
            ))
        }
        LiveJob::Finalized {
            artifact,
            finalization,
        } => {
            let Some(marshal) = marshal else {
                return Box::pin(async {});
            };
            metrics.live_upload_spawned(artifact);
            let view = finalization.view();
            let round = finalization.round();
            let digest = finalization.proposal.payload.block();
            let job_context = context.child(artifact.as_str());
            Box::pin(run_certificate_upload(
                job_context,
                client,
                marshal,
                uploads,
                metrics,
                artifact,
                view,
                round,
                digest,
                true,
                move |indexer, block| {
                    let finalization = finalization.clone();
                    async move {
                        indexer
                            .finalized_upload(Finalized::new(finalization, block))
                            .await
                    }
                },
            ))
        }
    }
}

async fn run_seed_upload<E: Clock, C: Client>(
    context: E,
    client: C,
    metrics: IndexerMetrics,
    artifact: LiveUploadArtifact,
    seed: Seed,
    view: View,
) {
    let mut upload = metrics.start_live_upload(context, artifact);
    let mut delay = Duration::from_millis(100);
    for attempt in 1..=UPLOAD_ATTEMPTS {
        match client.seed_upload(seed.clone()).await {
            Ok(()) => {
                upload.succeed();
                debug!(%view, "seed uploaded to indexer");
                return;
            }
            Err(e) if attempt < UPLOAD_ATTEMPTS && C::is_retryable(&e) => {
                warn!(?e, attempt, "failed to upload seed; retrying");
                upload.sleep(delay).await;
                delay = delay.saturating_mul(2).min(Duration::from_secs(2));
            }
            Err(e) => {
                warn!(?e, "failed to upload seed");
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_certificate_upload<E, C, F, Fut>(
    context: E,
    client: C,
    marshal: MarshalMailbox<Scheme, crate::EngineVariant>,
    uploads: SharedState,
    metrics: IndexerMetrics,
    artifact: LiveUploadArtifact,
    view: View,
    round: Round,
    digest: Digest,
    mark_finalized: bool,
    upload_fn: F,
) where
    E: Spawner + Metrics + Clock,
    C: Client,
    F: Fn(C, Block) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), C::Error>> + Send,
{
    let sleep_context = context.child("marshal_timeout");
    let mut upload = metrics.start_live_upload(context, artifact);
    let mut guard = CertificateUploadGuard::new(uploads, digest);

    let mut wait = upload.start_marshal_wait();
    let coded = select! {
        coded = marshal.subscribe_by_digest(digest, DigestFallback::FetchByRound { round }) => coded,
        _ = sleep_context.sleep(MARSHAL_SUBSCRIBE_TIMEOUT) => {
            drop(wait);
            upload.marshal_cancelled();
            warn!(%view, label = artifact.as_str(), "timed out waiting for block from marshal");
            return;
        }
    };
    let Ok(coded) = coded else {
        drop(wait);
        upload.marshal_cancelled();
        warn!(%view, "subscription for block cancelled");
        return;
    };
    wait.found();
    drop(wait);

    let block = coded.inner().clone();
    let height = block.header.height.get();
    metrics.observe_block(BlockMetricSource::LiveCertificate, &block);
    guard.cache_block(block.clone());
    let mut delay = Duration::from_millis(100);
    let mut uploaded = false;
    for attempt in 1..=UPLOAD_ATTEMPTS {
        match upload_fn(client.clone(), block.clone()).await {
            Ok(()) => {
                uploaded = true;
                break;
            }
            Err(e) if attempt < UPLOAD_ATTEMPTS && C::is_retryable(&e) => {
                warn!(
                    ?e,
                    %view,
                    attempt,
                    label = artifact.as_str(),
                    "failed to upload certificate; retrying"
                );
                upload.sleep(delay).await;
                delay = delay.saturating_mul(2).min(Duration::from_secs(2));
            }
            Err(e) => {
                warn!(
                    ?e,
                    %view,
                    label = artifact.as_str(),
                    "failed to upload certificate"
                );
                break;
            }
        }
    }
    if !uploaded {
        return;
    }

    if mark_finalized {
        guard.mark_uploaded(height);
    }
    upload.succeed();
    debug!(%view, label = artifact.as_str(), "certificate uploaded to indexer");
}

impl<E: Spawner + Metrics + Clock, C: Client> Reporter for Pusher<E, C> {
    type Activity = Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match activity {
            Activity::Notarization(notarization) | Activity::Certification(notarization) => {
                let view = notarization.view();
                self.enqueue(LiveJob::Seed {
                    artifact: LiveUploadArtifact::NotarizedSeed,
                    seed: notarization.seed(),
                    view,
                });
                self.enqueue(LiveJob::Notarized {
                    artifact: LiveUploadArtifact::NotarizedBlock,
                    notarization,
                });
            }
            Activity::Finalization(finalization) => {
                let view = finalization.view();
                self.enqueue(LiveJob::Seed {
                    artifact: LiveUploadArtifact::FinalizedSeed,
                    seed: finalization.seed(),
                    view,
                });
                self.enqueue(LiveJob::Finalized {
                    artifact: LiveUploadArtifact::FinalizedBlock,
                    finalization,
                });
            }
            _ => {}
        }
        Feedback::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::indexer::backfiller::State;
    use commonware_consensus::{
        simplex::{
            scheme::bls12381_threshold::vrf as bls12381_threshold,
            types::{Notarization as ConsensusNotarization, Notarize, Proposal},
        },
        types::Epoch,
    };
    use commonware_cryptography::{
        bls12381::{dkg::feldman_desmedt::Output as DkgOutput, primitives::variant::MinSig},
        certificate::mocks::Fixture,
        sha256::Sha256,
        Hasher,
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
    use commonware_utils::{non_empty, test_rng, union};
    use std::{
        fmt,
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug)]
    struct MockError;

    impl fmt::Display for MockError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("mock error")
        }
    }

    impl std::error::Error for MockError {}

    #[derive(Clone)]
    struct SlowSeedClient {
        context: Arc<deterministic::Context>,
        in_flight: Arc<AtomicUsize>,
        peak_in_flight: Arc<AtomicUsize>,
        uploaded: Arc<AtomicUsize>,
    }

    impl Client for SlowSeedClient {
        type Error = MockError;

        async fn dkg_output_upload(
            &self,
            _epoch: Epoch,
            _output: DkgOutput<MinSig, crate::PublicKey>,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        async fn seed_upload(&self, _seed: Seed) -> Result<(), Self::Error> {
            let active = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            self.peak_in_flight.fetch_max(active, Ordering::AcqRel);
            self.context.sleep(Duration::from_millis(20)).await;
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            self.uploaded.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }

        async fn notarized_upload(&self, _notarized: Notarized) -> Result<(), Self::Error> {
            Ok(())
        }

        async fn finalized_upload(&self, _finalized: Finalized) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    fn test_seed(view: u64) -> Seed {
        let mut rng = test_rng();
        let namespace = union(crate::NAMESPACE, b"_CONSENSUS");
        let Fixture { schemes, .. } =
            bls12381_threshold::fixture::<MinSig, _>(&mut rng, &namespace, 4);
        let round = Round::new(Epoch::zero(), View::new(view));
        let proposal = Proposal::new(
            round,
            View::zero(),
            Sha256::hash(&[view.to_be_bytes().as_ref()]),
        );
        let notarizes = schemes
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal.clone()).expect("sign"))
            .collect::<Vec<_>>();
        ConsensusNotarization::from_notarizes(&schemes[0], non_empty![@notarizes.iter()], &Sequential)
            .expect("notarization")
            .seed()
    }

    #[test]
    fn burst_above_concurrency_cap_queues_and_uploads_all_seeds() {
        deterministic::Runner::default().start(|context| async move {
            let client = SlowSeedClient {
                context: Arc::new(context.child("client")),
                in_flight: Arc::new(AtomicUsize::new(0)),
                peak_in_flight: Arc::new(AtomicUsize::new(0)),
                uploaded: Arc::new(AtomicUsize::new(0)),
            };
            let metrics = IndexerMetrics::register(&context.child("metrics"));
            let uploads = Arc::new(Mutex::new(State::with_metrics(metrics.clone())));
            let pusher = Pusher::new_inner(
                context.child("pusher"),
                client.clone(),
                None,
                uploads,
                metrics,
            );

            let total = MAX_CONCURRENT_LIVE_UPLOADS + 16;
            let seed = test_seed(1);
            for view in 1..=(total as u64) {
                pusher.enqueue(LiveJob::Seed {
                    artifact: LiveUploadArtifact::NotarizedSeed,
                    seed: seed.clone(),
                    view: View::new(view),
                });
            }

            for _ in 0..50 {
                if client.uploaded.load(Ordering::Acquire) == total {
                    break;
                }
                context.sleep(Duration::from_millis(10)).await;
            }

            assert_eq!(client.uploaded.load(Ordering::Acquire), total);
            assert!(
                client.peak_in_flight.load(Ordering::Acquire) <= MAX_CONCURRENT_LIVE_UPLOADS,
                "active uploads exceeded concurrency cap"
            );
            assert_eq!(
                client.peak_in_flight.load(Ordering::Acquire),
                MAX_CONCURRENT_LIVE_UPLOADS
            );
        });
    }
}
