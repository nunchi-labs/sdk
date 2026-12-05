use commonware_codec::MaxEncodeSize;
use commonware_consensus::{
    marshal::ancestry::Ancestry,
    types::{Epoch, Height, Round, View},
    Heightable,
};
use commonware_cryptography::{ed25519, sha256, Digestible, Signer};
use commonware_glue::stateful::{
    db::{DatabaseSet, Merkleized as _},
    Application as StatefulApplication, Finality, Input, Proposed,
};
use commonware_parallel::{rayon::ThreadPoolBuilder, Rayon, Strategy as _};
use commonware_runtime::{
    telemetry::metrics::{histogram::Buckets, Histogram, HistogramExt as _, MetricsExt as _},
    Clock, Metrics, Spawner, Storage,
};
use commonware_storage::{mmr::Location, qmdb::sync::Target};
use commonware_utils::{non_empty_range, range::NonEmptyRange, SystemTimeExt};
use futures::{lock::Mutex as AsyncMutex, FutureExt, StreamExt};
use nunchi_common::{Overlay, QmdbBatch, QmdbDatabaseSet, QmdbMerkleized, Runtime, RuntimeContext};
use nunchi_dkg::Scheme;
use nunchi_mempool::{MempoolHandle, PoolTransaction};
use rand::{CryptoRng, Rng};
use std::{
    collections::HashMap,
    future::Future,
    marker::PhantomData,
    num::{NonZeroU64, NonZeroUsize},
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime},
};
use tracing::{debug, error};

use crate::{
    block::tx_encode_limit, dummy_genesis_parent, BlockCommitment, CodingBlock, CodingContext,
    ConsensusExtension, DkgMailbox, DkgState, EventConsumer, NoConsensusExtension,
    NoopEventConsumer, StateCommitment, TransactionEventContext, MAX_TRANSACTIONS,
};

/// The height of the last finalized block applied to a node's ledger.
pub type SharedAppliedHeight = Arc<AsyncMutex<Height>>;

/// Fixed consensus cutoff for block timestamps: 2200-01-01T00:00:00Z.
const MAX_BLOCK_TIMESTAMP_MS: u64 = 7_258_118_400_000;

/// Default maximum distance ahead of local clock a candidate block timestamp may sit
/// before verification rejects it immediately without sleeping.
pub const DEFAULT_MAX_FUTURE_TIMESTAMP_DRIFT_MS: u64 = 60_000;

/// Configuration for an application with explicit consensus and event reporting.
pub struct ApplicationConfig<Tx, Ext, Events>
where
    Tx: PoolTransaction,
    Ext: ConsensusExtension + Sync,
    Events: EventConsumer,
{
    pub submitter: MempoolHandle<Tx>,
    pub max_block_transactions: usize,
    pub min_block_interval_ms: NonZeroU64,
    pub consensus: Ext,
    pub events: Events,
    pub applied_height: SharedAppliedHeight,
    pub genesis_state: StateCommitment,
    pub genesis_payload: sha256::Digest,
    pub genesis_parent: BlockCommitment<Tx, Ext>,
}

/// The stateful consensus application for a generated runtime.
#[derive(Clone)]
pub struct Application<R, Ext = NoConsensusExtension, Events = NoopEventConsumer>
where
    R: Runtime,
    R::Transaction: PoolTransaction + MaxEncodeSize,
    Ext: ConsensusExtension + Sync,
    Events: EventConsumer,
{
    submitter: MempoolHandle<R::Transaction>,
    max_block_transactions: usize,
    min_block_interval_ms: NonZeroU64,
    max_future_timestamp_drift_ms: u64,
    dkg: Option<DkgMailbox<R::Transaction, Ext>>,
    dkg_state: Option<DkgState>,
    consensus: Ext,
    events: Events,
    applied_height: SharedAppliedHeight,
    genesis_state: StateCommitment,
    genesis_payload: sha256::Digest,
    genesis_parent: BlockCommitment<R::Transaction, Ext>,
    metrics: Arc<OnceLock<ApplicationMetrics>>,
    strategy: Arc<OnceLock<Rayon>>,
    _runtime: PhantomData<R>,
}

#[derive(Clone)]
struct ApplicationMetrics {
    candidate_selection_duration: Histogram,
    proposal_validate_duration: Histogram,
    proposal_merkleize_duration: Histogram,
    apply_transactions_duration: Histogram,
    dkg_state_duration: Histogram,
    apply_merkleize_duration: Histogram,
}

impl ApplicationMetrics {
    fn register<E: Metrics>(context: &E) -> Self {
        Self {
            candidate_selection_duration: context.histogram(
                "candidate_selection_duration_seconds",
                "duration spent fetching proposal candidates from the mempool",
                Buckets::LOCAL,
            ),
            proposal_validate_duration: context.histogram(
                "proposal_validate_duration_seconds",
                "duration spent validating txpool candidates during block proposal",
                Buckets::LOCAL,
            ),
            proposal_merkleize_duration: context.histogram(
                "proposal_merkleize_duration_seconds",
                "duration spent merkleizing proposal state",
                Buckets::LOCAL,
            ),
            apply_transactions_duration: context.histogram(
                "apply_transactions_duration_seconds",
                "duration spent applying block transactions",
                Buckets::LOCAL,
            ),
            dkg_state_duration: context.histogram(
                "dkg_public_state_duration_seconds",
                "duration spent validating and transitioning authenticated public DKG state",
                Buckets::LOCAL,
            ),
            apply_merkleize_duration: context.histogram(
                "apply_merkleize_duration_seconds",
                "duration spent merkleizing applied block state",
                Buckets::LOCAL,
            ),
        }
    }
}

impl<R, Ext, Events> Application<R, Ext, Events>
where
    R: Runtime,
    R::Transaction: PoolTransaction + MaxEncodeSize,
    Ext: ConsensusExtension + Sync,
    Events: EventConsumer,
{
    /// The genesis block, committing to `genesis_state`.
    pub fn genesis_block(&self) -> CodingBlock<R::Transaction, Ext> {
        let genesis_context = CodingContext {
            round: Round::new(Epoch::zero(), View::zero()),
            leader: ed25519::PrivateKey::from_seed(0).public_key(),
            parent: (View::zero(), self.genesis_parent),
        };
        CodingBlock::new(
            genesis_context,
            self.genesis_payload,
            Height::zero(),
            0,
            Vec::new(),
            None,
            Ext::genesis_payload(),
            self.genesis_state.clone(),
        )
    }

    pub fn with_genesis_parent(mut self, genesis_parent: BlockCommitment<R::Transaction, Ext>) -> Self {
        self.genesis_parent = genesis_parent;
        self
    }

    pub fn with_max_future_timestamp_drift_ms(mut self, max_drift_ms: u64) -> Self {
        self.max_future_timestamp_drift_ms = max_drift_ms;
        self
    }

    pub fn with_consensus_and_events(
        config: ApplicationConfig<R::Transaction, Ext, Events>,
        dkg: Option<DkgMailbox<R::Transaction, Ext>>,
    ) -> Self {
        let ApplicationConfig {
            submitter,
            max_block_transactions,
            min_block_interval_ms,
            consensus,
            events,
            applied_height,
            genesis_state,
            genesis_payload,
            genesis_parent,
        } = config;

        Self {
            submitter,
            max_block_transactions,
            min_block_interval_ms,
            max_future_timestamp_drift_ms: DEFAULT_MAX_FUTURE_TIMESTAMP_DRIFT_MS,
            dkg,
            dkg_state: None,
            consensus,
            events,
            applied_height,
            genesis_state,
            genesis_payload,
            genesis_parent,
            metrics: Arc::new(OnceLock::new()),
            strategy: Arc::new(OnceLock::new()),
            _runtime: PhantomData,
        }
    }

    fn metrics<E: Metrics>(&self, context: &E) -> ApplicationMetrics {
        self.metrics
            .get_or_init(|| ApplicationMetrics::register(context))
            .clone()
    }

    /// Thread pool strategy for CPU-heavy per-transaction work, created
    /// lazily on first use and shared across clones of this application.
    /// A plain rayon pool (rather than one placed on runtime-spawned
    /// threads) keeps multiple in-process nodes from contending over
    /// rayon's thread-local registry.
    fn strategy(&self) -> Rayon {
        self.strategy
            .get_or_init(|| {
                let concurrency = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
                Rayon::new(ThreadPoolBuilder::new(concurrency))
                    .expect("failed to create application thread pool")
            })
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn has_initialized_strategy_and_metrics(&self) -> bool {
        self.strategy.get().is_some() && self.metrics.get().is_some()
    }

    fn transaction_limit(&self) -> usize {
        self.max_block_transactions
            .min(MAX_TRANSACTIONS as usize)
    }

    fn transaction_within_bound(transaction: &R::Transaction) -> bool {
        transaction.encoded_size() <= tx_encode_limit::<R::Transaction>()
    }

    fn minimum_timestamp(&self, parent: &CodingBlock<R::Transaction, Ext>) -> Option<u64> {
        parent
            .header
            .timestamp
            .checked_add(self.min_block_interval_ms.get())
    }

    fn timestamp<E: Clock>(
        &self,
        runtime_context: &E,
        parent: &CodingBlock<R::Transaction, Ext>,
    ) -> Option<u64> {
        let minimum = self.minimum_timestamp(parent)?;
        let timestamp = runtime_context.current().epoch_millis().max(minimum);
        (timestamp <= MAX_BLOCK_TIMESTAMP_MS).then_some(timestamp)
    }

    /// Execute txpool candidates in order, including the first `max_block_transactions` that
    /// apply cleanly against the parent state.
    pub async fn build_valid_transactions<E: Storage + Clock + Metrics + Spawner>(
        &self,
        batches: <QmdbDatabaseSet<E> as DatabaseSet<E>>::Unmerkleized,
        context: RuntimeContext,
        candidates: Vec<R::Transaction>,
    ) -> Option<(Vec<R::Transaction>, QmdbMerkleized<E>)> {
        self.build_valid_transactions_inner(None, batches, context, candidates)
            .await
    }

    async fn build_valid_transactions_inner<E: Storage + Clock + Metrics + Spawner>(
        &self,
        timing: Option<(&E, &ApplicationMetrics)>,
        batches: <QmdbDatabaseSet<E> as DatabaseSet<E>>::Unmerkleized,
        context: RuntimeContext,
        candidates: Vec<R::Transaction>,
    ) -> Option<(Vec<R::Transaction>, QmdbMerkleized<E>)> {
        let mut batch = QmdbBatch::new(batches);
        let mut included = Vec::new();
        let transaction_limit = self.transaction_limit();

        let validate_start = timing.map(|(runtime_context, _)| runtime_context.current());
        for transaction in candidates {
            if included.len() == transaction_limit {
                break;
            }
            if !Self::transaction_within_bound(&transaction) {
                debug!("skipping transaction wider than the block encode bound");
                continue;
            }
            let mut overlay = Overlay::new(&mut batch);
            match R::validate(&mut overlay, context, &transaction).await {
                Ok(()) => {
                    overlay.commit();
                    included.push(transaction);
                }
                Err(error) if R::is_storage_error(&error) => {
                    error!(?error, "storage failure while building block");
                    return None;
                }
                Err(error) => {
                    debug!(?error, "skipping non-executable txpool transaction");
                }
            }
        }
        if let Some(((runtime_context, metrics), validate_start)) = timing.zip(validate_start) {
            metrics
                .proposal_validate_duration
                .observe_between(validate_start, runtime_context.current());
        }

        let merkleize_start = timing.map(|(runtime_context, _)| runtime_context.current());
        let merkleized = match batch.merkleize().await {
            Ok(merkleized) => merkleized,
            Err(error) => {
                error!(?error, "merkleization failed while building block");
                return None;
            }
        };
        if let Some(((runtime_context, metrics), merkleize_start)) = timing.zip(merkleize_start) {
            metrics
                .proposal_merkleize_duration
                .observe_between(merkleize_start, runtime_context.current());
        }
        Some((included, merkleized))
    }

    async fn build_proposal_state<
        E: Storage + Clock + Metrics + CryptoRng + Spawner,
    >(
        &mut self,
        timing: Option<&ApplicationMetrics>,
        batches: <QmdbDatabaseSet<E> as DatabaseSet<E>>::Unmerkleized,
        context: RuntimeContext,
        candidates: Vec<R::Transaction>,
        reshare_log: Option<&nunchi_dkg::DealerLog>,
        rng: &mut E,
    ) -> Option<(Vec<R::Transaction>, Ext::Payload, QmdbMerkleized<E>)> {
        let mut batch = QmdbBatch::new(batches);
        let mut included = Vec::new();
        let transaction_limit = self.transaction_limit();

        // Hydrate extension ingress from the parent block. Transactions below are
        // still speculative; `preview` hands that view to proposal matching only.
        self.consensus.prepare(&mut batch).await;

        let validate_start = timing.map(|_| rng.current());
        for transaction in candidates {
            if included.len() == transaction_limit {
                break;
            }
            if !Self::transaction_within_bound(&transaction) {
                debug!("skipping transaction wider than the block encode bound");
                continue;
            }
            let mut overlay = Overlay::new(&mut batch);
            match R::validate(&mut overlay, context, &transaction).await {
                Ok(()) => {
                    overlay.commit();
                    included.push(transaction);
                }
                Err(error) if R::is_storage_error(&error) => {
                    error!(?error, "storage failure while building block");
                    return None;
                }
                Err(error) => {
                    debug!(?error, "skipping non-executable txpool transaction");
                }
            }
        }
        if let Some((metrics, validate_start)) = timing.zip(validate_start) {
            metrics
                .proposal_validate_duration
                .observe_between(validate_start, rng.current());
        }

        self.consensus.preview(&mut batch).await;
        let extension = self.consensus.propose(context).await;
        if !self
            .consensus
            .apply_payload(&mut batch, context, &extension)
            .await
        {
            return None;
        }
        let dkg_start = timing.map(|_| rng.current());
        if let Some(dkg_state) = &self.dkg_state {
            if let Err(error) = dkg_state
                .apply_block(
                    &mut batch,
                    Height::new(context.height),
                    reshare_log,
                    rng,
                )
                .await
            {
                debug!(?error, "invalid authenticated DKG public-state update");
                return None;
            }
        }
        if let Some((metrics, dkg_start)) = timing.zip(dkg_start) {
            metrics
                .dkg_state_duration
                .observe_between(dkg_start, rng.current());
        }

        let merkleize_start = timing.map(|_| rng.current());
        let merkleized = match batch.merkleize().await {
            Ok(merkleized) => merkleized,
            Err(error) => {
                error!(?error, "merkleization failed while building block");
                return None;
            }
        };
        if let Some((metrics, merkleize_start)) = timing.zip(merkleize_start) {
            metrics
                .proposal_merkleize_duration
                .observe_between(merkleize_start, rng.current());
        }
        Some((included, extension, merkleized))
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_block<E, EventHandler>(
        &mut self,
        runtime_context: &mut E,
        metrics: &ApplicationMetrics,
        batches: <QmdbDatabaseSet<E> as DatabaseSet<E>>::Unmerkleized,
        context: RuntimeContext,
        transactions: &[R::Transaction],
        extension: &Ext::Payload,
        reshare_log: Option<&nunchi_dkg::DealerLog>,
        events: &EventHandler,
        commit_extension: bool,
    ) -> Option<QmdbMerkleized<E>>
    where
        E: Storage + Clock + Metrics + CryptoRng + Spawner,
        EventHandler: EventConsumer,
    {
        events.begin_block(context).await;
        let mut batch = QmdbBatch::new(batches);
        let apply_start = runtime_context.current();
        for (tx_index, transaction) in transactions.iter().enumerate() {
            let transaction_events = TransactionEventContext {
                tx_index: u32::try_from(tx_index).expect("block contains more than u32::MAX txs"),
                tx_digest: transaction.digest(),
            };
            let mut sink = events.transaction_sink(context, transaction_events);
            match R::apply(&mut batch, context, transaction, &mut sink).await {
                Ok(()) => {
                    events.transaction_applied(sink).await;
                }
                Err(error) if R::is_storage_error(&error) => {
                    panic!("storage failure while executing block: {error}");
                }
                Err(_) => {
                    if let Some(digest) = context.block_digest {
                        events.discard_block(digest).await;
                    }
                    return None;
                }
            }
        }
        if !self
            .consensus
            .apply_payload(&mut batch, context, extension)
            .await
        {
            if let Some(digest) = context.block_digest {
                events.discard_block(digest).await;
            }
            return None;
        }
        if commit_extension {
            self.consensus
                .commit_payload(&mut batch, context, extension)
                .await;
        }
        let dkg_start = runtime_context.current();
        if let Some(dkg_state) = &self.dkg_state {
            if let Err(error) = dkg_state
                .apply_block(
                    &mut batch,
                    Height::new(context.height),
                    reshare_log,
                    runtime_context,
                )
                .await
            {
                debug!(?error, "invalid authenticated DKG public-state update");
                if let Some(digest) = context.block_digest {
                    events.discard_block(digest).await;
                }
                return None;
            }
        }
        metrics
            .dkg_state_duration
            .observe_between(dkg_start, runtime_context.current());
        metrics
            .apply_transactions_duration
            .observe_between(apply_start, runtime_context.current());
        let merkleize_start = runtime_context.current();
        Some(
            batch
                .merkleize()
                .await
                .expect("merkleization failed while executing block"),
        )
        .inspect(|_| {
            metrics
                .apply_merkleize_duration
                .observe_between(merkleize_start, runtime_context.current());
        })
    }

    fn proposal_runtime_context(epoch: u64, height: Height, timestamp_ms: u64) -> RuntimeContext {
        RuntimeContext {
            epoch,
            height: height.get(),
            timestamp_ms,
            block_digest: None,
        }
    }

    fn block_runtime_context(block: &CodingBlock<R::Transaction, Ext>) -> RuntimeContext {
        RuntimeContext {
            epoch: block.header.context.round.epoch().get(),
            height: block.header.height.get(),
            timestamp_ms: block.header.timestamp,
            block_digest: Some(block.digest()),
        }
    }

    fn state_range<E: Storage + Clock + Metrics + Spawner>(
        merkleized: &QmdbMerkleized<E>,
    ) -> NonEmptyRange<Location> {
        let bounds = merkleized.bounds();
        non_empty_range!(bounds.inactivity_floor, bounds.tip.size)
    }

    async fn verify_timestamp<E: Clock>(
        &self,
        runtime_context: &E,
        block: &CodingBlock<R::Transaction, Ext>,
        parent: &CodingBlock<R::Transaction, Ext>,
    ) -> bool {
        let Some(minimum) = self.minimum_timestamp(parent) else {
            return false;
        };
        let max_allowed = runtime_context
            .current()
            .epoch_millis()
            .saturating_add(self.max_future_timestamp_drift_ms)
            .min(MAX_BLOCK_TIMESTAMP_MS);
        if block.header.timestamp < minimum || block.header.timestamp > max_allowed {
            return false;
        }

        let deadline = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_millis(block.header.timestamp))
            .expect("block timestamp exceeded maximum");
        runtime_context.sleep_until(deadline).await;
        true
    }

    pub(crate) async fn process_inner<E>(
        &mut self,
        (mut runtime_context, _): (E, CodingContext<R::Transaction, Ext>),
        ancestry: impl Ancestry<CodingBlock<R::Transaction, Ext>>,
        batches: <QmdbDatabaseSet<E> as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> Option<QmdbMerkleized<E>>
    where
        E: Rng + CryptoRng + Spawner + Metrics + Clock + Storage,
    {
        let metrics = self.metrics(&runtime_context);
        let mut ancestry = Box::pin(ancestry);
        let digested = match finality {
            Finality::Candidate => ancestry.next().await?,
            Finality::Finalized => ancestry
                .next()
                .await
                .expect("finalized ancestry starts with the block"),
        };
        let block = digested.inner();

        if finality == Finality::Candidate {
            let parent = ancestry.next().await?;
            if !self
                .verify_timestamp(&runtime_context, block, parent.inner())
                .await
            {
                return None;
            }
            if block.transactions.len() > self.max_block_transactions {
                return None;
            }

            // Stateless signature verification is the adversarial gate for
            // proposed blocks, and it dominates large-block latency when run
            // serially; fan it out across the verification thread pool.
            let strategy = self.strategy();
            let all_valid = strategy.fold(
                &block.transactions,
                || true,
                |valid, tx| valid && PoolTransaction::verify(tx).is_ok(),
                |a, b| a && b,
            );
            if !all_valid {
                return None;
            }
            if !self.consensus.verify_payload(&block.header.extension).await {
                return None;
            }
        }

        let execution_context = Self::block_runtime_context(block);
        let merkleized = match finality {
            Finality::Candidate => {
                let merkleized = self
                    .execute_block(
                        &mut runtime_context,
                        &metrics,
                        batches,
                        execution_context,
                        &block.transactions,
                        &block.header.extension,
                        block.header.reshare_log.as_ref(),
                        &NoopEventConsumer,
                        false,
                    )
                    .await?;
                let state_range = Self::state_range(&merkleized);
                if merkleized.root() != block.header.state_root
                    || state_range != block.header.state_range
                {
                    return None;
                }
                merkleized
            }
            Finality::Finalized => {
                let events = self.events.clone();
                let merkleized = self
                    .execute_block(
                        &mut runtime_context,
                        &metrics,
                        batches,
                        execution_context,
                        &block.transactions,
                        &block.header.extension,
                        block.header.reshare_log.as_ref(),
                        &events,
                        true,
                    )
                    .await
                    .expect("certified block failed deterministic execution");
                let state_range = Self::state_range(&merkleized);
                assert_eq!(
                    merkleized.root(),
                    block.header.state_root,
                    "certified block state root mismatch"
                );
                assert_eq!(
                    state_range, block.header.state_range,
                    "certified block state range mismatch"
                );
                merkleized
            }
        };
        Some(merkleized)
    }
}

impl<R, Ext> Application<R, Ext, NoopEventConsumer>
where
    R: Runtime,
    R::Transaction: PoolTransaction + MaxEncodeSize,
    Ext: ConsensusExtension + Sync,
{
    #[allow(clippy::too_many_arguments)]
    pub fn with_consensus(
        submitter: MempoolHandle<R::Transaction>,
        max_block_transactions: usize,
        min_block_interval_ms: NonZeroU64,
        consensus: Ext,
        dkg: Option<DkgMailbox<R::Transaction, Ext>>,
        applied_height: SharedAppliedHeight,
        genesis_state: StateCommitment,
        genesis_payload: sha256::Digest,
    ) -> Self {
        Self::with_consensus_and_events(
            ApplicationConfig {
                submitter,
                max_block_transactions,
                min_block_interval_ms,
                consensus,
                events: NoopEventConsumer,
                applied_height,
                genesis_state,
                genesis_payload,
                genesis_parent: dummy_genesis_parent(),
            },
            dkg,
        )
    }

    /// Construct an application whose DKG progress is authenticated by QMDB.
    #[allow(clippy::too_many_arguments)]
    pub fn with_authenticated_dkg(
        submitter: MempoolHandle<R::Transaction>,
        max_block_transactions: usize,
        min_block_interval_ms: NonZeroU64,
        consensus: Ext,
        dkg: DkgMailbox<R::Transaction, Ext>,
        dkg_state: DkgState,
        applied_height: SharedAppliedHeight,
        genesis_state: StateCommitment,
        genesis_payload: sha256::Digest,
    ) -> Self {
        let mut application = Self::with_consensus(
            submitter,
            max_block_transactions,
            min_block_interval_ms,
            consensus,
            Some(dkg),
            applied_height,
            genesis_state,
            genesis_payload,
        );
        application.dkg_state = Some(dkg_state);
        application
    }
}

impl<R> Application<R>
where
    R: Runtime,
    R::Transaction: PoolTransaction + MaxEncodeSize,
{
    pub fn new(
        submitter: MempoolHandle<R::Transaction>,
        max_block_transactions: usize,
        min_block_interval_ms: NonZeroU64,
        applied_height: SharedAppliedHeight,
        genesis_state: StateCommitment,
        genesis_payload: sha256::Digest,
    ) -> Self {
        Self::with_consensus(
            submitter,
            max_block_transactions,
            min_block_interval_ms,
            NoConsensusExtension,
            None,
            applied_height,
            genesis_state,
            genesis_payload,
        )
    }
}

impl<R, Events> Application<R, NoConsensusExtension, Events>
where
    R: Runtime,
    R::Transaction: PoolTransaction + MaxEncodeSize,
    Events: EventConsumer,
{
    pub fn new_with_events(
        submitter: MempoolHandle<R::Transaction>,
        max_block_transactions: usize,
        min_block_interval_ms: NonZeroU64,
        events: Events,
        applied_height: SharedAppliedHeight,
        genesis_state: StateCommitment,
        genesis_payload: sha256::Digest,
    ) -> Self {
        Self::with_consensus_and_events(
            ApplicationConfig {
                submitter,
                max_block_transactions,
                min_block_interval_ms,
                consensus: NoConsensusExtension,
                events,
                applied_height,
                genesis_state,
                genesis_payload,
                genesis_parent: dummy_genesis_parent(),
            },
            None,
        )
    }
}

impl<R> Application<R>
where
    R: Runtime,
    R::Transaction: PoolTransaction + MaxEncodeSize,
    CodingBlock<R::Transaction>: nunchi_dkg::ReshareBlock,
{
    pub fn with_dkg(
        submitter: MempoolHandle<R::Transaction>,
        max_block_transactions: usize,
        min_block_interval_ms: NonZeroU64,
        dkg: DkgMailbox<R::Transaction>,
        applied_height: SharedAppliedHeight,
        genesis_state: StateCommitment,
        genesis_payload: sha256::Digest,
    ) -> Self {
        Self::with_consensus(
            submitter,
            max_block_transactions,
            min_block_interval_ms,
            NoConsensusExtension,
            Some(dkg),
            applied_height,
            genesis_state,
            genesis_payload,
        )
    }
}

impl<R, Events> Application<R, NoConsensusExtension, Events>
where
    R: Runtime,
    R::Transaction: PoolTransaction + MaxEncodeSize,
    CodingBlock<R::Transaction>: nunchi_dkg::ReshareBlock,
    Events: EventConsumer,
{
    #[allow(clippy::too_many_arguments)]
    pub fn with_dkg_and_events(
        submitter: MempoolHandle<R::Transaction>,
        max_block_transactions: usize,
        min_block_interval_ms: NonZeroU64,
        dkg: DkgMailbox<R::Transaction>,
        events: Events,
        applied_height: SharedAppliedHeight,
        genesis_state: StateCommitment,
        genesis_payload: sha256::Digest,
    ) -> Self {
        Self::with_consensus_and_events(
            ApplicationConfig {
                submitter,
                max_block_transactions,
                min_block_interval_ms,
                consensus: NoConsensusExtension,
                events,
                applied_height,
                genesis_state,
                genesis_payload,
                genesis_parent: dummy_genesis_parent(),
            },
            Some(dkg),
        )
    }
}

impl<E, R, Ext, Events> StatefulApplication<E> for Application<R, Ext, Events>
where
    E: Rng + CryptoRng + Spawner + Metrics + Clock + Storage,
    R: Runtime + Clone + Send + Sync + 'static,
    R::Transaction: PoolTransaction + MaxEncodeSize + Sync,
    Ext: ConsensusExtension + Sync,
    Events: EventConsumer,
{
    type SigningScheme = Scheme;
    type Context = CodingContext<R::Transaction, Ext>;
    type Block = CodingBlock<R::Transaction, Ext>;
    type Databases = QmdbDatabaseSet<E>;
    type Captured = ();
    type Provider = MempoolHandle<R::Transaction>;
    type Input = ();

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        Target {
            root: block.header.state_root,
            range: block.header.state_range.clone(),
        }
    }

    async fn genesis(&mut self) -> Self::Block {
        self.genesis_block()
    }

    async fn propose(
        &mut self,
        (mut runtime_context, context): (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        input: Input<Self::Input, Self::Provider>,
    ) -> Option<Proposed<Self, E>> {
        let metrics = self.metrics(&runtime_context);
        let mut ancestry = Box::pin(ancestry);
        let parent = ancestry.next().await?;
        let parent_block = parent.inner();
        let timestamp = self.timestamp(&runtime_context, parent_block)?;
        let selection_start = runtime_context.current();
        let candidates = input.provider.pending(self.max_block_transactions).await;
        metrics
            .candidate_selection_duration
            .observe_between(selection_start, runtime_context.current());
        let execution_context = Self::proposal_runtime_context(
            context.round.epoch().get(),
            parent_block.header.height.next(),
            timestamp,
        );
        // Obtain the optional dealer log before executing the speculative
        // state batch so that it is committed by the resulting state root.
        let reshare_log = match &mut self.dkg {
            Some(dkg) => dkg.act().await,
            None => None,
        };
        let (transactions, extension, merkleized) = self
            .build_proposal_state(
                Some(&metrics),
                batches,
                execution_context,
                candidates,
                reshare_log.as_ref(),
                &mut runtime_context,
            )
            .await?;
        let state_range = Self::state_range(&merkleized);
        let block = CodingBlock::new(
            context,
            parent.digest(),
            parent_block.header.height.next(),
            timestamp,
            transactions,
            reshare_log,
            extension,
            StateCommitment {
                root: merkleized.root(),
                range: state_range,
            },
        );
        Some(Proposed { block, merkleized })
    }

    fn process(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> impl Future<Output = Option<<Self::Databases as DatabaseSet<E>>::Merkleized>> + Send {
        self.process_inner(context, ancestry, batches, finality)
            .boxed()
    }


    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        _block: &Self::Block,
        _batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) -> Self::Captured {
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        block: &Self::Block,
        _captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        let applied = block
            .transactions
            .iter()
            .map(PoolTransaction::digest)
            .collect();
        let mut lane_nonces: HashMap<<R::Transaction as PoolTransaction>::NonceKey, u64> =
            HashMap::new();
        for transaction in &block.transactions {
            let next = transaction.nonce().saturating_add(1);
            lane_nonces
                .entry(transaction.nonce_key())
                .and_modify(|nonce| *nonce = (*nonce).max(next))
                .or_insert(next);
        }
        debug!(
            height = %block.height(),
            digest = ?block.digest(),
            transactions = block.transactions.len(),
            "finalized block"
        );
        *self.applied_height.lock().await = block.height();
        self.submitter
            .finalized(
                applied,
                lane_nonces.into_iter().collect(),
                block.height().get(),
            )
            .await;
        self.events
            .finalized(Self::block_runtime_context(block))
            .await;
    }
}
