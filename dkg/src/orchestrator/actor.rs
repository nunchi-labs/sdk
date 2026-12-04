//! Consensus engine orchestrator for epoch transitions.

use crate::{
    orchestrator::{ingress::Message, Mailbox},
    upgrade::Lift,
    EpochProvider, Provider,
};
use commonware_actor::{mailbox, Feedback};
use commonware_consensus::{
    marshal::core::{Mailbox as MarshalMailbox, Variant},
    simplex::{
        self,
        elector::{Config as Elector, RoundRobin},
        scheme::{self, either},
        types::Activity,
        types::Context,
        types::Finalization,
        Floor, ForwardPolicy, Plan, SkipPolicy,
    },
    types::{Epoch, Epocher, FixedEpocher, Height, ViewDelta},
    CertifiableAutomaton, Epochable, Relay, Reporter,
};
use commonware_cryptography::sha256::Sha256;
use commonware_cryptography::{
    bls12381::primitives::variant::MinSig, certificate::Scheme, ed25519, Digest,
};

/// Marshal scheme: BLS on the left, ML-DSA-65 on the right.
type MarshalScheme<S> = either::Scheme<S, crate::MlDsaScheme>;

/// Reports one activity to marshal, wrapped onto the archive scheme, and to
/// the chain's own reporter.
struct Also<A, B> {
    marshal: A,
    other: B,
}

impl<A: Clone, B: Clone> Clone for Also<A, B> {
    fn clone(&self) -> Self {
        Self {
            marshal: self.marshal.clone(),
            other: self.other.clone(),
        }
    }
}

impl<A, B> Reporter for Also<A, B>
where
    A: Reporter,
    B: Reporter<Activity = A::Activity>,
    A::Activity: Clone,
{
    type Activity = A::Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let _ = self.other.report(activity.clone());
        self.marshal.report(activity)
    }
}
use commonware_macros::select_loop;
use commonware_p2p::{
    utils::mux::{Builder, MuxHandle, Muxer},
    Blocker, Sender,
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    buffer::paged::{page_size, CacheRef},
    spawn_cell,
    telemetry::metrics::{
        histogram::Buckets, CounterFamily, EncodeLabelSet, Gauge, GaugeExt, Histogram,
        MetricsExt as _,
    },
    Clock, ContextCell, Handle, Metrics, Network, Spawner, Storage,
};
use commonware_storage::metadata::{self, Metadata};
use commonware_utils::sequence::U64;
use commonware_utils::{vec::NonEmptyVec, N3f1, NonZeroDuration, NZUsize};
use rand::CryptoRng;
use std::{
    collections::BTreeMap,
    marker::PhantomData,
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::Duration,
};
use tracing::{debug, error, info, warn};

const CLEANUP_WATERMARK_KEY: U64 = U64::new(0);

/// Fetch and skip deadlines derived from the configured round timeouts.
///
/// Simplex requires the skip timeout to outlast both the certification timeout
/// and `timeout_retry`. A fixed one-second fetch and twenty-second skip cannot
/// elapse inside a shorter recovery window, so a restarted view can wait out
/// the runtime deadline without certifying. The fetch timeout follows the
/// leader timeout and is retried after one fifth of it. The skip timeout is
/// one leader timeout after the later of the certification timeout and the
/// nullify retry.
struct SimplexLiveness {
    fetch_timeout: NonZeroDuration,
    fetch_retry_delay: Duration,
    skip_timeout: Duration,
}

fn simplex_liveness(
    leader_timeout: Duration,
    certification_timeout: Duration,
    timeout_retry: Duration,
) -> SimplexLiveness {
    SimplexLiveness {
        fetch_timeout: NonZeroDuration::new_panic(leader_timeout),
        fetch_retry_delay: leader_timeout / 5,
        skip_timeout: certification_timeout
            .max(timeout_retry)
            .saturating_add(leader_timeout),
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
struct CleanupStatusLabel {
    status: &'static str,
}

/// Reporter that discards consensus activity.
pub struct NoopReporter<A> {
    _phantom: PhantomData<A>,
}

impl<A> Clone for NoopReporter<A> {
    fn clone(&self) -> Self {
        Self {
            _phantom: PhantomData,
        }
    }
}

impl<A> Default for NoopReporter<A> {
    fn default() -> Self {
        Self {
            _phantom: PhantomData,
        }
    }
}

impl<A: Send + 'static> Reporter for NoopReporter<A> {
    type Activity = A;

    fn report(&mut self, _: Self::Activity) -> commonware_actor::Feedback {
        commonware_actor::Feedback::Ok
    }
}

/// Configuration for the orchestrator.
pub struct Config<B, A, S, L, T, V, R>
where
    B: Blocker<PublicKey = ed25519::PublicKey>,
    V: Variant,
    A: CertifiableAutomaton<
            Context = Context<V::Commitment, ed25519::PublicKey>,
            Digest = V::Commitment,
        > + Relay<
            Digest = V::Commitment,
            PublicKey = ed25519::PublicKey,
            Plan = Plan<ed25519::PublicKey>,
        >,
    S: Scheme<PublicKey = ed25519::PublicKey, Faults = N3f1> + scheme::Native,
    L: Elector<S>,
    T: Strategy,
    R: Reporter<Activity = Activity<S, V::Commitment>> + Clone,
{
    pub oracle: B,
    pub application: A,
    pub provider: Provider<S, ed25519::PrivateKey>,
    pub marshal: MarshalMailbox<MarshalScheme<S>, V>,
    pub reporter: R,
    pub elector: L,
    pub strategy: T,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    /// Delay before rebroadcasting a nullify for a view restored from the journal.
    ///
    /// 2026.10 schedules this delay on the first poll after replay, so a node
    /// that crashed mid-nullify does not broadcast again until it elapses.
    pub timeout_retry: Duration,

    pub mailbox_size: NonZeroUsize,

    // Partition prefix used for orchestrator metadata persistence
    pub partition_prefix: String,
    pub epoch_length: NonZeroU64,
    pub genesis_digest: V::Commitment,
    pub recovered_floor: Option<Finalization<S, V::Commitment>>,
    /// A certificate-verified state-sync anchor for an in-progress epoch.
    pub startup_finalization: Option<Finalization<S, V::Commitment>>,
    pub startup_floor: Option<StartupFloor<V::Commitment>>,
    /// First epoch that signs ML-DSA-65 certificates. `u64::MAX` stays on BLS.
    pub upgrade_epoch: u64,
    /// ML-DSA scheme this validator signs with once `upgrade_epoch` is reached.
    ///
    /// `None` still enters the epoch. The engine then uses `ml_dsa_verifier`
    /// and does not vote.
    pub ml_dsa: Option<crate::MlDsaScheme>,
    /// Verifier for ML-DSA epochs. A process whose key is not in the committee
    /// uses this instead of `ml_dsa`, so it still registers channels and
    /// reports finalizations.
    pub ml_dsa_verifier: crate::MlDsaScheme,
    /// ML-DSA finalization recovered from the archive or from a state-sync
    /// anchor. Installed as the engine floor so the certified view is kept.
    pub ml_dsa_floor: Option<Finalization<crate::MlDsaScheme, V::Commitment>>,
    /// Called with the epoch as the engine for that epoch starts.
    ///
    /// The handshake uses this to move to the hybrid suite on the same epoch.
    pub on_epoch: Option<Arc<dyn Fn(u64) + Send + Sync>>,
}

/// A certified startup boundary that can anchor the first entered epoch when
/// local finalized block history is absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartupFloor<D: Digest> {
    pub height: Height,
    pub digest: D,
}

impl<D: Digest> StartupFloor<D> {
    fn digest_for_epoch(&self, epocher: &FixedEpocher, epoch: Epoch) -> Option<D> {
        Self::floor_boundary(epocher, epoch)
            .filter(|boundary| *boundary == self.height)
            .map(|_| self.digest)
    }

    // Epoch zero uses genesis as its floor; every later epoch is anchored by the
    // last finalized block from the previous epoch.
    fn floor_boundary(epocher: &FixedEpocher, epoch: Epoch) -> Option<Height> {
        let previous_epoch = epoch.previous()?;
        Some(
            epocher
                .last(previous_epoch)
                .expect("previous epoch should be covered by epoch strategy"),
        )
    }
}

pub struct Actor<E, B, A, S, L, T, V, R>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage + Network,
    B: Blocker<PublicKey = ed25519::PublicKey>,
    V: Variant,
    A: CertifiableAutomaton<
            Context = Context<V::Commitment, ed25519::PublicKey>,
            Digest = V::Commitment,
        > + Relay<
            Digest = V::Commitment,
            PublicKey = ed25519::PublicKey,
            Plan = Plan<ed25519::PublicKey>,
        >,
    S: Scheme<PublicKey = ed25519::PublicKey, Faults = N3f1> + scheme::Native,
    L: Elector<S>,
    T: Strategy,
    R: Reporter<Activity = Activity<S, V::Commitment>> + Clone,
    Provider<S, ed25519::PrivateKey>:
        EpochProvider<Variant = MinSig, PublicKey = ed25519::PublicKey, Scheme = S>,
{
    context: ContextCell<E>,
    mailbox: mailbox::Receiver<Message<MinSig, ed25519::PublicKey>>,
    application: A,

    oracle: B,
    marshal: MarshalMailbox<MarshalScheme<S>, V>,
    reporter: R,
    provider: Provider<S, ed25519::PrivateKey>,
    elector: L,
    strategy: T,
    leader_timeout: Duration,
    certification_timeout: Duration,
    timeout_retry: Duration,

    partition_prefix: String,
    epoch_length: NonZeroU64,
    genesis_digest: V::Commitment,
    recovered_floor: Option<Finalization<S, V::Commitment>>,
    startup_finalization: Option<Finalization<S, V::Commitment>>,
    startup_floor: Option<StartupFloor<V::Commitment>>,
    upgrade_epoch: u64,
    ml_dsa: Option<crate::MlDsaScheme>,
    ml_dsa_verifier: crate::MlDsaScheme,
    ml_dsa_floor: Option<Finalization<crate::MlDsaScheme, V::Commitment>>,
    on_epoch: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    page_cache_ref: CacheRef,

    latest_epoch: Gauge,
    partition_cleanup_total: CounterFamily<CleanupStatusLabel>,
    partition_cleanup_watermark: Gauge,
    partitions_active: Gauge,
    partition_cleanup_duration: Histogram,
}

impl<E, B, A, S, L, T, V, R> Actor<E, B, A, S, L, T, V, R>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage + Network,
    B: Blocker<PublicKey = ed25519::PublicKey>,
    V: Variant,
    A: CertifiableAutomaton<
            Context = Context<V::Commitment, ed25519::PublicKey>,
            Digest = V::Commitment,
        > + Relay<
            Digest = V::Commitment,
            PublicKey = ed25519::PublicKey,
            Plan = Plan<ed25519::PublicKey>,
        >,
    S: scheme::Scheme<V::Commitment, PublicKey = ed25519::PublicKey> + scheme::Native,
    L: Elector<S>,
    T: Strategy,
    R: Reporter<Activity = Activity<S, V::Commitment>> + Clone,
    Provider<S, ed25519::PrivateKey>:
        EpochProvider<Variant = MinSig, PublicKey = ed25519::PublicKey, Scheme = S>,
{
    pub fn new(
        context: E,
        config: Config<B, A, S, L, T, V, R>,
    ) -> (Self, Mailbox<MinSig, ed25519::PublicKey>) {
        let (sender, mailbox) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        let page_cache_ref = CacheRef::new(page_size(16_384), NZUsize!(10_000));

        // Register latest_epoch gauge for Grafana integration
        let latest_epoch = context.gauge("latest_epoch", "current epoch");
        let partition_cleanup_total = context.family(
            "consensus_partition_cleanup",
            "Total number of consensus partition cleanup outcomes",
        );
        let partition_cleanup_watermark = context.gauge(
            "consensus_partition_cleanup_watermark",
            "Next consensus epoch partition requiring cleanup",
        );
        let partitions_active = context.gauge(
            "consensus_partitions_active",
            "Number of consensus epoch partitions with active engines",
        );
        let partition_cleanup_duration = context.histogram(
            "consensus_partition_cleanup_duration_seconds",
            "Duration of consensus epoch partition cleanup operations",
            Buckets::LOCAL,
        );

        (
            Self {
                context: ContextCell::new(context),
                mailbox,
                application: config.application,
                oracle: config.oracle,
                marshal: config.marshal,
                reporter: config.reporter,
                provider: config.provider,
                elector: config.elector,
                strategy: config.strategy,
                leader_timeout: config.leader_timeout,
                certification_timeout: config.certification_timeout,
                timeout_retry: config.timeout_retry,
                partition_prefix: config.partition_prefix,
                epoch_length: config.epoch_length,
                genesis_digest: config.genesis_digest,
                recovered_floor: config.recovered_floor,
                startup_finalization: config.startup_finalization,
                startup_floor: config.startup_floor,
                upgrade_epoch: config.upgrade_epoch,
                ml_dsa: config.ml_dsa,
                ml_dsa_verifier: config.ml_dsa_verifier,
                ml_dsa_floor: config.ml_dsa_floor,
                on_epoch: config.on_epoch,
                page_cache_ref,
                latest_epoch,
                partition_cleanup_total,
                partition_cleanup_watermark,
                partitions_active,
                partition_cleanup_duration,
            },
            Mailbox::new(sender),
        )
    }

    pub fn set_startup_floor(&mut self, startup_floor: StartupFloor<V::Commitment>) {
        self.startup_floor = Some(startup_floor);
    }

    /// Installs the certificate-verified state-sync anchor used to resume an
    /// in-progress epoch when the local marshal archive is empty.
    pub fn set_startup_finalization(&mut self, startup_finalization: Finalization<S, V::Commitment>) {
        self.startup_finalization = Some(startup_finalization);
    }

    /// Installs an ML-DSA finalization used to resume that epoch at its view.
    pub fn set_ml_dsa_floor(
        &mut self,
        finalization: Finalization<crate::MlDsaScheme, V::Commitment>,
    ) {
        self.ml_dsa_floor = Some(finalization);
    }

    pub fn start(
        mut self,
        votes: (
            impl Sender<PublicKey = ed25519::PublicKey>,
            impl commonware_p2p::Receiver<PublicKey = ed25519::PublicKey>,
        ),
        certificates: (
            impl Sender<PublicKey = ed25519::PublicKey>,
            impl commonware_p2p::Receiver<PublicKey = ed25519::PublicKey>,
        ),
        resolver: (
            impl Sender<PublicKey = ed25519::PublicKey>,
            impl commonware_p2p::Receiver<PublicKey = ed25519::PublicKey>,
        ),
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(votes, certificates, resolver,))
    }

    async fn run(
        mut self,
        (vote_sender, vote_receiver): (
            impl Sender<PublicKey = ed25519::PublicKey>,
            impl commonware_p2p::Receiver<PublicKey = ed25519::PublicKey>,
        ),
        (certificate_sender, certificate_receiver): (
            impl Sender<PublicKey = ed25519::PublicKey>,
            impl commonware_p2p::Receiver<PublicKey = ed25519::PublicKey>,
        ),
        (resolver_sender, resolver_receiver): (
            impl Sender<PublicKey = ed25519::PublicKey>,
            impl commonware_p2p::Receiver<PublicKey = ed25519::PublicKey>,
        ),
    ) {
        // Start muxers for each physical channel used by consensus
        let (mux, mut vote_mux, mut vote_backup) = Muxer::builder(
            self.context.child("vote_mux"),
            vote_sender,
            vote_receiver,
        )
        .with_backup()
        .build();
        mux.start();
        let (mux, mut certificate_mux) = Muxer::builder(
            self.context.child("certificate_mux"),
            certificate_sender,
            certificate_receiver,
        )
        .build();
        mux.start();
        let (mux, mut resolver_mux) = Muxer::new(
            self.context.child("resolver_mux"),
            resolver_sender,
            resolver_receiver,
        );
        mux.start();

        // Wait for instructions to transition epochs.
        let epocher = FixedEpocher::new(self.epoch_length);
        let mut engines: BTreeMap<Epoch, Handle<()>> = BTreeMap::new();
        let cleanup_partition = format!("{}_cleanup-v1", self.partition_prefix);
        let mut cleanup_metadata = Metadata::<E, U64, U64>::init(
            self.context.child("partition_cleanup_metadata"),
            metadata::Config {
                partition: cleanup_partition,
                codec_config: (),
            },
        )
        .await
        .expect("failed to initialize consensus partition cleanup metadata");
        let mut next_epoch_to_clean = cleanup_metadata
            .get(&CLEANUP_WATERMARK_KEY)
            .cloned()
            .unwrap_or_else(|| U64::new(0));
        let _ = self
            .partition_cleanup_watermark
            .try_set(u64::from(&next_epoch_to_clean));
        let mut startup_cleanup_done = false;

        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping orchestrator");
            },
            Some((their_epoch, (from, _))) = vote_backup.recv() else {
                warn!("vote mux backup channel closed, shutting down orchestrator");
                break;
            } => {
                // If a message is received in an unregistered sub-channel in the vote network,
                // ensure we have the boundary finalization.
                let their_epoch = Epoch::new(their_epoch);
                let Some(our_epoch) = engines.keys().last().copied() else {
                    debug!(%their_epoch, ?from, "received message from unregistered epoch with no known epochs");
                    continue;
                };
                if their_epoch <= our_epoch {
                    debug!(%their_epoch, %our_epoch, ?from, "received message from past epoch");
                    continue;
                }

                // If we're not in the committee of the latest epoch we know about and we observe
                // another participant that is ahead of us, ensure we have the boundary finalization.
                // We target only the peer who claims to be ahead. If we receive messages from
                // multiple peers claiming to be ahead, each call adds them to the target set,
                // giving us more peers to try fetching from.
                let boundary_height = epocher.last(our_epoch).expect("our epoch should exist");
                debug!(
                    ?from,
                    %their_epoch,
                    %our_epoch,
                    %boundary_height,
                    "received backup message from future epoch, ensuring boundary finalization"
                );
                self.marshal
                    .hint_finalized(boundary_height, NonEmptyVec::new(from));
            },
            Some(transition) = self.mailbox.recv() else {
                warn!("mailbox closed, shutting down orchestrator");
                break;
            } => match transition {
                Message::Enter(transition) => {
                    // If the epoch is already in the map, ignore.
                    if engines.contains_key(&transition.epoch) {
                        warn!(epoch = %transition.epoch, "entered existing epoch");
                        continue;
                    }

                    if !startup_cleanup_done {
                        assert!(
                            u64::from(&next_epoch_to_clean) <= transition.epoch.get(),
                            "consensus partition cleanup watermark {} is ahead of first entering epoch {}",
                            u64::from(&next_epoch_to_clean),
                            transition.epoch,
                        );
                        if let Some(previous) = transition.epoch.previous() {
                            assert!(
                                !engines.keys().any(|epoch| *epoch <= previous),
                                "refusing to clean a consensus partition with an active engine"
                            );
                            cleanup_metadata = self.cleanup_through(
                                cleanup_metadata,
                                &mut next_epoch_to_clean,
                                previous,
                            )
                            .await;
                        }
                        startup_cleanup_done = true;
                    }

                    let Some(floor) = self.resolve_floor(&epocher, transition.epoch).await else {
                        break;
                    };

                    // Register the new signing scheme with the scheme provider.
                    let scheme = self.provider.scheme_for_epoch(&transition);
                    assert!(self.provider.register(transition.epoch, scheme.clone()));

                    // Enter the new epoch.
                    let handle = self
                        .enter_epoch(
                            transition.epoch,
                            floor,
                            scheme,
                            &mut vote_mux,
                            &mut certificate_mux,
                            &mut resolver_mux,
                        )
                        .await;
                    engines.insert(transition.epoch, handle);
                    let _ = self.latest_epoch.try_set(transition.epoch.get());
                    let _ = self.partitions_active.try_set(engines.len());

                    info!(
                        epoch = %transition.epoch,
                        scheme = if transition.epoch.get() < self.upgrade_epoch {
                            "bls12-381"
                        } else {
                            "ml-dsa-65"
                        },
                        "entered epoch"
                    );
                }
                Message::Exit(epoch) => {
                    // Remove the engine and abort it.
                    let Some(handle) = engines.remove(&epoch) else {
                        warn!(%epoch, "exited non-existent epoch");
                        continue;
                    };
                    handle.abort();
                    // Spawned task handles close their completion channel when aborted.
                    match handle.await {
                        Ok(())
                        | Err(commonware_runtime::Error::Aborted)
                        | Err(commonware_runtime::Error::Closed) => {}
                        Err(error) => {
                            panic!("consensus engine for epoch {epoch} failed while stopping: {error}")
                        }
                    }
                    let _ = self.partitions_active.try_set(engines.len());

                    // Unregister the signing scheme for the epoch.
                    assert!(self.provider.unregister(&epoch));

                    if u64::from(&next_epoch_to_clean) <= epoch.get() {
                        assert!(
                            !engines.keys().any(|active| *active <= epoch),
                            "refusing to clean a consensus partition with an active engine"
                        );
                        cleanup_metadata = self.cleanup_through(
                            cleanup_metadata,
                            &mut next_epoch_to_clean,
                            epoch,
                        )
                        .await;
                    }

                    info!(%epoch, "exited epoch");
                }
            },
        }
    }

    async fn cleanup_through(
        &mut self,
        mut metadata: Metadata<E, U64, U64>,
        next_epoch_to_clean: &mut U64,
        through: Epoch,
    ) -> Metadata<E, U64, U64> {
        while u64::from(&*next_epoch_to_clean) <= through.get() {
            let epoch = Epoch::new(u64::from(&*next_epoch_to_clean));
            let partition = format!("{}_consensus_{}", self.partition_prefix, epoch);
            let started = std::time::Instant::now();
            let status = match self.context.remove(&partition, None).await {
                Ok(()) => {
                    info!(%epoch, %partition, "removed retired consensus partition");
                    "removed"
                }
                Err(commonware_runtime::Error::PartitionMissing(_)) => {
                    info!(%epoch, %partition, "retired consensus partition already missing");
                    "missing"
                }
                Err(error) => {
                    self.partition_cleanup_total
                        .get_or_create(&CleanupStatusLabel { status: "failed" })
                        .inc();
                    self.partition_cleanup_duration
                        .observe(started.elapsed().as_secs_f64());
                    warn!(%epoch, %partition, %error, "failed to remove retired consensus partition");
                    panic!("failed to remove retired consensus partition {partition}: {error}");
                }
            };
            self.partition_cleanup_total
                .get_or_create(&CleanupStatusLabel { status })
                .inc();
            self.partition_cleanup_duration
                .observe(started.elapsed().as_secs_f64());

            let next = epoch
                .get()
                .checked_add(1)
                .expect("consensus cleanup watermark overflow");
            metadata = metadata
                .put_sync(CLEANUP_WATERMARK_KEY, U64::new(next))
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "failed to persist consensus cleanup watermark after removing {partition}: {error}"
                    )
                });
            *next_epoch_to_clean = U64::new(next);
            let _ = self.partition_cleanup_watermark.try_set(next);
        }
        metadata
    }

    async fn resolve_floor(
        &mut self,
        epocher: &FixedEpocher,
        epoch: Epoch,
    ) -> Option<Floor<S, V::Commitment>> {
        if self
            .recovered_floor
            .as_ref()
            .is_some_and(|floor| floor.epoch() == epoch)
        {
            return Some(Floor::Finalized(
                self.recovered_floor
                    .take()
                    .expect("matching recovered floor must exist"),
            ));
        }

        if self
            .startup_finalization
            .as_ref()
            .is_some_and(|finalization| finalization.epoch() == epoch)
        {
            return Some(Floor::Finalized(
                self.startup_finalization
                    .take()
                    .expect("matching startup finalization must exist"),
            ));
        }

        if epoch.get() >= self.upgrade_epoch
            && self
                .ml_dsa_floor
                .as_ref()
                .is_some_and(|floor| floor.epoch() == epoch)
        {
            // `enter_epoch` installs the certificate. This value is replaced
            // there; it only records that the epoch has a floor.
            return Some(Floor::Genesis(
                self.ml_dsa_floor
                    .as_ref()
                    .expect("matching ml-dsa floor must exist")
                    .proposal
                    .payload,
            ));
        }

        let Some(boundary_height) = StartupFloor::<V::Commitment>::floor_boundary(epocher, epoch) else {
            return Some(Floor::Genesis(self.genesis_digest));
        };

        if let Some(block) = self.marshal.get_block(boundary_height).await {
            return Some(Floor::Genesis(V::commitment(&block)));
        }

        if let Some(digest) = self
            .startup_floor
            .as_ref()
            .and_then(|startup_floor| startup_floor.digest_for_epoch(epocher, epoch))
        {
            return Some(Floor::Genesis(digest));
        }

        error!(
            %boundary_height,
            %epoch,
            "refusing to enter epoch without recovered floor, certified startup boundary, or local finalized boundary block"
        );
        None
    }

    async fn enter_epoch(
        &mut self,
        epoch: Epoch,
        floor: Floor<S, V::Commitment>,
        scheme: S,
        vote_mux: &mut MuxHandle<impl Sender<PublicKey = ed25519::PublicKey>>,
        certificate_mux: &mut MuxHandle<impl Sender<PublicKey = ed25519::PublicKey>>,
        resolver_mux: &mut MuxHandle<impl Sender<PublicKey = ed25519::PublicKey>>,
    ) -> Handle<()> {
        if let Some(on_epoch) = &self.on_epoch {
            on_epoch(epoch.get());
        }
        if epoch.get() < self.upgrade_epoch {
            let reporter = Also {
                marshal: Lift::new(self.marshal.clone(), either::Certificate::Left),
                other: self.reporter.clone(),
            };
            return self
                .launch(
                    epoch,
                    floor,
                    scheme,
                    self.elector.clone(),
                    reporter,
                    vote_mux,
                    certificate_mux,
                    resolver_mux,
                )
                .await;
        }

        // A verifier has no signer, so `me()` is empty and the engine tracks
        // the epoch without voting. It still registers the mux channels and
        // reports certificates to marshal.
        let scheme = match self.ml_dsa.clone() {
            Some(scheme) => scheme,
            None => {
                info!(%epoch, "no local ML-DSA key; verifying the epoch without voting");
                self.ml_dsa_verifier.clone()
            }
        };
        // An ML-DSA certificate resumes at its view. A BLS finalization is not
        // a certificate of this scheme, so the engine starts at view zero on
        // that block and the journal resumes a restart inside the epoch.
        let floor = match self.ml_dsa_floor.take_if(|floor| floor.epoch() == epoch) {
            Some(finalization) => Floor::Finalized(finalization),
            None => match floor {
                Floor::Genesis(digest) => Floor::Genesis(digest),
                Floor::Finalized(finalization) => Floor::Genesis(finalization.proposal.payload),
            },
        };
        let reporter = Lift::<_, MarshalScheme<S>, _, _>::new(
            self.marshal.clone(),
            either::Certificate::Right,
        );
        self.launch(
            epoch,
            floor,
            scheme,
            RoundRobin::<Sha256>::default(),
            reporter,
            vote_mux,
            certificate_mux,
            resolver_mux,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch<C, EL, F>(
        &mut self,
        epoch: Epoch,
        floor: Floor<C, V::Commitment>,
        scheme: C,
        elector: EL,
        reporter: F,
        vote_mux: &mut MuxHandle<impl Sender<PublicKey = ed25519::PublicKey>>,
        certificate_mux: &mut MuxHandle<impl Sender<PublicKey = ed25519::PublicKey>>,
        resolver_mux: &mut MuxHandle<impl Sender<PublicKey = ed25519::PublicKey>>,
    ) -> Handle<()>
    where
        C: scheme::Scheme<V::Commitment, PublicKey = ed25519::PublicKey>,
        EL: Elector<C>,
        F: Reporter<Activity = Activity<C, V::Commitment>> + Clone + Send + 'static,
    {
        let context = self
            .context
            .child("consensus_engine")
            .with_attribute("epoch", epoch);
        let liveness = simplex_liveness(
            self.leader_timeout,
            self.certification_timeout,
            self.timeout_retry,
        );
        let engine = simplex::Engine::new(
            context,
            simplex::Config {
                scheme,
                elector,
                blocker: self.oracle.clone(),
                automaton: self.application.clone(),
                relay: self.application.clone(),
                reporter,
                partition: format!("{}_consensus_{}", self.partition_prefix, epoch),
                mailbox_size: NZUsize!(1024),
                epoch,
                floor,
                replay_buffer: NZUsize!(1024 * 1024),
                write_buffer: NZUsize!(1024 * 1024),
                track_historical_votes: false,
                leader_timeout: self.leader_timeout,
                certification_timeout: self.certification_timeout,
                timeout_retry: self.timeout_retry,
                fetch_timeout: liveness.fetch_timeout,
                fetch_retry_delay: liveness.fetch_retry_delay,
                view_retention: ViewDelta::new(256),
                skip: SkipPolicy::Enabled {
                    timeout: liveness.skip_timeout,
                    budget: Default::default(),
                },
                page_cache: self.page_cache_ref.clone(),
                strategy: self.strategy.clone(),
                forward: ForwardPolicy::Disabled,
            },
        );

        let vote = vote_mux.register(epoch.get()).await.unwrap();
        let certificate = certificate_mux.register(epoch.get()).await.unwrap();
        let resolver = resolver_mux.register(epoch.get()).await.unwrap();
        engine.start(vote, certificate, resolver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::NZU64;

    #[test]
    fn startup_floor_only_matches_previous_epoch_boundary() {
        let epocher = FixedEpocher::new(NZU64!(10));
        let digest = commonware_cryptography::sha256::Digest([9; 32]);
        let floor = StartupFloor {
            height: Height::new(19),
            digest,
        };

        assert_eq!(
            floor.digest_for_epoch(&epocher, Epoch::new(2)),
            Some(digest)
        );
        assert_eq!(floor.digest_for_epoch(&epocher, Epoch::new(1)), None);
        assert_eq!(floor.digest_for_epoch(&epocher, Epoch::zero()), None);
    }

    #[test]
    fn non_boundary_startup_floor_is_not_inferred() {
        let epocher = FixedEpocher::new(NZU64!(10));
        let floor = StartupFloor {
            height: Height::new(12),
            digest: commonware_cryptography::sha256::Digest([7; 32]),
        };

        assert_eq!(floor.digest_for_epoch(&epocher, Epoch::new(2)), None);
    }

    #[test]
    fn simplex_liveness_fits_the_unclean_recovery_window() {
        // `recovers_unclean_shutdown` restarts every 250..1_000ms with these
        // deadlines so a recovered view can certify or nullify first.
        let leader = Duration::from_millis(250);
        let certification = Duration::from_millis(500);
        let timeout_retry = Duration::from_millis(50);
        let window = Duration::from_secs(1);
        let liveness = simplex_liveness(leader, certification, timeout_retry);

        assert_eq!(liveness.fetch_timeout.get(), leader);
        assert!(liveness.fetch_retry_delay < liveness.fetch_timeout.get());
        assert!(liveness.fetch_timeout.get() < window);
        assert!(liveness.skip_timeout > certification);
        assert!(liveness.skip_timeout > timeout_retry);
        assert!(liveness.skip_timeout < window);
    }

    #[test]
    fn simplex_liveness_keeps_default_fetch_pacing() {
        let liveness = simplex_liveness(
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(10),
        );

        assert_eq!(liveness.fetch_timeout.get(), Duration::from_secs(1));
        assert_eq!(liveness.fetch_retry_delay, Duration::from_millis(200));
        assert_eq!(liveness.skip_timeout, Duration::from_secs(11));
    }

}
