use commonware_consensus::marshal;
use commonware_cryptography::bls12381::primitives::sharing::Mode;
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::{deal, Output},
        primitives::{group, variant::MinSig},
    },
    ed25519,
    sha256::Digest,
    Signer,
};
use commonware_glue::stateful::PruneConfig;
use commonware_p2p::{
    simulated::{self, Link, Network, Oracle, Receiver, Sender},
    Manager, TrackedPeers,
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    deterministic::{self, Runner},
    Clock, Error as RuntimeError, Metrics, Runner as _, Storage, Supervisor,
};
use commonware_utils::probability;
use commonware_utils::{
    ordered::{Map, Set},
    N3f1, NZUsize, NZU32, NZU64,
};
use governor::Quota;
use nunchi_authority::AuthorityLedger;
use nunchi_chain::engine::default_state_prune_config;
use nunchi_coins::{Address, Ledger};
use nunchi_coins_chain::{
    engine::{Config, Engine},
    execution::NodeHandle,
    PublicKey, Transaction, BLOCKS_PER_EPOCH,
};
use nunchi_common::QmdbReader;
use nunchi_dkg::{ContinueOnUpdate, PeerConfig};
use nunchi_mempool::MempoolHandle;
use nunchi_oracle::OracleLedger;
use std::num::NonZeroUsize;
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU64,
    time::Duration,
};

// The simulated receiver reports peers times this burst as its channel capacity, and the
// marshal resolver mailbox allocates one slot per unit of that capacity.
const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_000_000)).allow_burst(NZU32!(1_024));
const MAX_BLOCK_TRANSACTIONS: usize = 256;

const PENDING_CHANNEL: u64 = nunchi_coins_chain::channels::PENDING;
const RECOVERED_CHANNEL: u64 = nunchi_coins_chain::channels::RECOVERED;
const RESOLVER_CHANNEL: u64 = nunchi_coins_chain::channels::RESOLVER;
const MARSHAL_CHANNEL: u64 = nunchi_coins_chain::channels::MARSHAL;
const DKG_CHANNEL: u64 = nunchi_coins_chain::channels::DKG;
const BACKFILL_CHANNEL: u64 = nunchi_coins_chain::channels::BACKFILL;
const MEMPOOL_CHANNEL: u64 = nunchi_coins_chain::channels::MEMPOOL;
const CLOB_CHANNEL: u64 = nunchi_coins_chain::channels::CLOB;
const PROBE_CHANNEL: u64 = nunchi_coins_chain::channels::PROBE;
const STATE_SYNC_CHANNEL: u64 = nunchi_coins_chain::channels::STATE_SYNC;

type Channel = (
    Sender<PublicKey, deterministic::Context>,
    Receiver<PublicKey>,
);
type ReadLedger = Ledger<QmdbReader<deterministic::Context>>;
type ReadAuthorityLedger = AuthorityLedger<QmdbReader<deterministic::Context>>;
type ReadOracleLedger = OracleLedger<QmdbReader<deterministic::Context>>;

#[derive(Clone)]
pub(crate) struct ThresholdFixture {
    output: Output<MinSig, PublicKey>,
    shares: Map<PublicKey, group::Share>,
    private_keys: Vec<ed25519::PrivateKey>,
    participants: Vec<PublicKey>,
}

impl ThresholdFixture {
    pub(crate) fn new(rng: impl rand_core::CryptoRng, validators: u32) -> Self {
        let private_keys = (0..validators)
            .map(|seed| ed25519::PrivateKey::from_seed(seed as u64))
            .collect::<Vec<_>>();
        let participants = private_keys
            .iter()
            .map(|signer| signer.public_key())
            .collect::<Vec<_>>();
        let participants_set = Set::from_iter_dedup(participants.clone());
        let (output, shares) = deal::<MinSig, _, N3f1>(rng, Mode::NonZeroCounter, participants_set)
            .expect("trusted initial deal should succeed");
        Self {
            output,
            shares,
            private_keys,
            participants,
        }
    }
}

pub(crate) fn reliable_link() -> Link {
    Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    }
}

#[allow(dead_code)]
pub(crate) fn lossy_link() -> Link {
    Link {
        latency: Duration::from_millis(200),
        jitter: Duration::from_millis(150),
        success_rate: probability!(0.75),
    }
}

#[derive(Clone)]
pub(crate) struct ValidatorConfig {
    pub(crate) epoch_length: NonZeroU64,
    pub(crate) min_block_interval_ms: NonZeroU64,
    pub(crate) leader_timeout: Duration,
    pub(crate) certification_timeout: Duration,
    pub(crate) timeout_retry: Duration,
    pub(crate) prune_config: PruneConfig,
    pub(crate) upgrade_epoch: u64,
    pub(crate) ml_dsa: Option<nunchi_dkg::MlDsaCommittee>,
}

impl Default for ValidatorConfig {
    fn default() -> Self {
        Self {
            epoch_length: BLOCKS_PER_EPOCH,
            min_block_interval_ms: NZU64!(1),
            leader_timeout: Duration::from_secs(1),
            certification_timeout: Duration::from_secs(2),
            timeout_retry: Duration::from_secs(10),
            prune_config: default_state_prune_config(),
            upgrade_epoch: u64::MAX,
            ml_dsa: None,
        }
    }
}

struct ValidatorChannels {
    pending: Channel,
    recovered: Channel,
    resolver: Channel,
    marshal_shards: Channel,
    dkg: Channel,
    backfill: Channel,
    mempool: Channel,
    clob: Channel,
    probe: Channel,
    state_sync: Channel,
}

pub(crate) struct TestNetworkBuilder {
    validators: u32,
    secondaries: u32,
    fixture: Option<ThresholdFixture>,
    initial_link: Option<Link>,
    validator_config: ValidatorConfig,
}

impl TestNetworkBuilder {
    pub(crate) fn new(validators: u32) -> Self {
        Self {
            validators,
            secondaries: 0,
            fixture: None,
            initial_link: Some(reliable_link()),
            validator_config: ValidatorConfig::default(),
        }
    }

    pub(crate) fn with_fixture(mut self, fixture: ThresholdFixture) -> Self {
        self.validators = fixture
            .participants
            .len()
            .try_into()
            .expect("validator count exceeds u32");
        self.fixture = Some(fixture);
        self
    }

    pub(crate) fn with_initial_link(mut self, link: Link) -> Self {
        self.initial_link = Some(link);
        self
    }

    pub(crate) fn with_secondaries(mut self, secondaries: u32) -> Self {
        self.secondaries = secondaries;
        self
    }

    pub(crate) fn with_validator_config(mut self, validator_config: ValidatorConfig) -> Self {
        self.validator_config = validator_config;
        self
    }

    pub(crate) fn without_initial_links(mut self) -> Self {
        self.initial_link = None;
        self
    }

    pub(crate) async fn build<'a>(
        self,
        context: &'a mut deterministic::Context,
    ) -> TestNetwork<'a> {
        let (network, mut oracle) = Network::new(
            context.child("network"),
            simulated::Config {
                max_size: nunchi_chain::discovery_max_message_size::<
                    Transaction,
                    nunchi_clob::ClobExtension,
                >(
                    NZU32!(4),
                    &(NZU32!(4), ()),
                    nunchi_chain::engine::STATE_SYNC_FETCH_BATCH_SIZE,
                    nunchi_common::max_qmdb_operation_bytes(),
                    nunchi_coins_chain::transaction::pool_config().max_tx_bytes,
                ),
                max_peers_per_set: NonZeroUsize::new(
                    (self.validators + self.secondaries).max(2) as usize
                )
                .expect("max_peers_per_set"),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
        );
        network.start();

        let fixture = self
            .fixture
            .unwrap_or_else(|| ThresholdFixture::new(&mut *context, self.validators));
        let ThresholdFixture {
            output,
            shares,
            private_keys,
            participants,
        } = fixture;
        let secondary_private_keys = (0..self.secondaries)
            .map(|index| ed25519::PrivateKey::from_seed(10_000 + index as u64))
            .collect::<Vec<_>>();
        let secondary_nodes =
            Set::from_iter_dedup(secondary_private_keys.iter().map(Signer::public_key));
        let all_nodes = participants
            .iter()
            .cloned()
            .chain(secondary_nodes.iter().cloned())
            .collect::<Vec<_>>();
        let registrations = register_nodes(
            &mut oracle,
            &all_nodes,
            Set::from_iter_dedup(participants.iter().cloned()),
            secondary_nodes.clone(),
        )
        .await;
        let participants_set = Set::from_iter_dedup(participants.clone());
        let peer_config = PeerConfig {
            num_participants_per_round: vec![participants.len() as u32],
            participants: participants_set,
        };

        let mut network = TestNetwork {
            context,
            oracle,
            output,
            shares,
            private_keys,
            secondary_private_keys,
            participants,
            secondary_nodes,
            peer_config,
            registrations,
            validator_config: self.validator_config,
            nodes: HashMap::new(),
        };

        if let Some(link) = self.initial_link {
            network.link_all(link).await;
        }

        network
    }
}

pub(crate) struct TestNetwork<'a> {
    context: &'a deterministic::Context,
    oracle: Oracle<PublicKey, deterministic::Context>,
    output: Output<MinSig, PublicKey>,
    shares: Map<PublicKey, group::Share>,
    private_keys: Vec<ed25519::PrivateKey>,
    secondary_private_keys: Vec<ed25519::PrivateKey>,
    participants: Vec<PublicKey>,
    secondary_nodes: Set<PublicKey>,
    peer_config: PeerConfig<PublicKey>,
    registrations: HashMap<PublicKey, ValidatorChannels>,
    validator_config: ValidatorConfig,
    /// Handles published by each started validator, aggregated by the harness for the client to use.
    nodes: HashMap<PublicKey, NodeHandle<deterministic::Context>>,
}

impl TestNetwork<'_> {
    pub(crate) fn context(&self) -> &deterministic::Context {
        self.context
    }

    pub(crate) fn participants(&self) -> &[PublicKey] {
        &self.participants
    }

    pub(crate) async fn start_all(&mut self) {
        for index in 0..self.private_keys.len() {
            self.start_validator(index).await;
        }
        for index in 0..self.secondary_private_keys.len() {
            self.start_secondary(index).await;
        }
    }

    pub(crate) async fn start_validator(&mut self, index: usize) {
        self.start_validator_inner(index, false).await;
    }

    /// Start a fresh validator by discovering a finalized floor and syncing QMDB from peers.
    pub(crate) async fn start_validator_with_state_sync(&mut self, index: usize) {
        self.start_validator_inner(index, true).await;
    }

    pub(crate) async fn start_secondary(&mut self, index: usize) {
        self.start_secondary_inner(index, false).await;
    }

    pub(crate) async fn start_secondary_with_state_sync(&mut self, index: usize) {
        self.start_secondary_inner(index, true).await;
    }

    async fn start_validator_inner(&mut self, index: usize, state_sync: bool) {
        let signer = &self.private_keys[index];
        let public_key = signer.public_key();
        let channels = self
            .registrations
            .remove(&public_key)
            .expect("validator was already started");
        let share = self
            .shares
            .get_value(&public_key)
            .cloned()
            .expect("started validator must have an initial share");

        let handle = start_validator(
            self.context,
            &self.oracle,
            ValidatorIdentity {
                signer,
                output: self.output.clone(),
                share: Some(share),
                peer_config: self.peer_config.clone(),
                secondary_nodes: self.secondary_nodes.clone(),
            },
            channels,
            self.validator_config.clone(),
            state_sync,
        )
        .await;
        self.nodes.insert(public_key, handle);
    }

    async fn start_secondary_inner(&mut self, index: usize, state_sync: bool) {
        let signer = &self.secondary_private_keys[index];
        let public_key = signer.public_key();
        let channels = self
            .registrations
            .remove(&public_key)
            .expect("secondary was already started");
        let handle = start_validator(
            self.context,
            &self.oracle,
            ValidatorIdentity {
                signer,
                output: self.output.clone(),
                share: None,
                peer_config: self.peer_config.clone(),
                secondary_nodes: self.secondary_nodes.clone(),
            },
            channels,
            self.validator_config.clone(),
            state_sync,
        )
        .await;
        self.nodes.insert(public_key, handle);
    }

    pub(crate) async fn link_all(&mut self, link: Link) {
        self.link_where(link, |_, _| true).await;
    }

    pub(crate) async fn link_where(&mut self, link: Link, allow: impl Fn(usize, usize) -> bool) {
        let nodes = self.all_node_keys();
        for (from_index, from) in nodes.iter().enumerate() {
            for (to_index, to) in nodes.iter().enumerate() {
                if from == to || !allow(from_index, to_index) {
                    continue;
                }

                self.oracle
                    .add_link(from.clone(), to.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }

    pub(crate) async fn run_until_height(&self, required: u64) {
        self.run_until_height_with_interval(required, Duration::from_secs(1))
            .await;
    }

    pub(crate) async fn run_until_height_with_interval(&self, required: u64, interval: Duration) {
        let expected = self.started_validator_ids();
        assert!(
            !expected.is_empty(),
            "run_until_height requires at least one started validator"
        );

        loop {
            let metrics = self.context.encode();
            let mut reached = HashSet::new();
            for line in metrics.lines() {
                let Some((metric, labels, value)) = validator_metric_sample(line) else {
                    continue;
                };

                if metric.ends_with("_peers_blocked") {
                    assert_eq!(value.parse::<u64>().unwrap(), 0);
                }

                if metric.ends_with("_marshal_processed_height")
                    && value.parse::<u64>().unwrap() >= required
                {
                    if let Some(id) = metric_label(labels, "id") {
                        if expected.contains(id) {
                            reached.insert(id);
                        }
                    }
                }
            }
            if reached.len() == expected.len() {
                break;
            }
            self.context.sleep(interval).await;
        }
    }

    pub(crate) fn assert_validator_metric(
        &self,
        suffix: &str,
        required_labels: &[(&str, &str)],
        expected_value: u64,
    ) {
        let expected = self.started_validator_ids();
        let mut observed = HashSet::new();
        let metrics = self.context.encode();
        for line in metrics.lines() {
            let Some((metric, labels, value)) = validator_metric_sample(line) else {
                continue;
            };
            if !metric.ends_with(suffix)
                || !required_labels
                    .iter()
                    .all(|(name, expected)| metric_label(labels, name) == Some(*expected))
            {
                continue;
            }
            let Some(id) = metric_label(labels, "id") else {
                continue;
            };
            if !expected.contains(id) {
                continue;
            }
            assert_eq!(
                value.parse::<u64>().unwrap(),
                expected_value,
                "unexpected {suffix} value for {id}: {line}",
            );
            assert!(
                observed.insert(id.to_string()),
                "duplicate {suffix} for {id}"
            );
        }
        assert_eq!(
            observed, expected,
            "missing {suffix} samples in metrics: {metrics}",
        );
    }

    pub(crate) async fn assert_consensus_partition_missing(&self, epoch: u64) {
        for signer in &self.private_keys {
            let public_key = signer.public_key();
            if self.registrations.contains_key(&public_key) {
                continue;
            }
            let partition = format!("validator_{public_key}_consensus_consensus_{epoch}");
            let result = self.context.scan(&partition).await;
            assert!(
                matches!(
                    result,
                    Err(RuntimeError::PartitionMissing(ref missing)) if missing == &partition
                ),
                "retired consensus partition {partition} still exists: {result:?}",
            );
        }
    }

    pub(crate) fn running_tasks(&self, prefix: &str) -> usize {
        self.context
            .encode()
            .lines()
            .filter_map(|line| {
                if !line.starts_with("runtime_tasks_running{") {
                    return None;
                }
                let name = line.split("name=\"").nth(1)?.split('"').next()?;
                if !name.starts_with(prefix) {
                    return None;
                }
                line.rsplit(' ').next()?.parse::<usize>().ok()
            })
            .sum()
    }

    fn started_validator_ids(&self) -> HashSet<String> {
        self.private_keys
            .iter()
            .chain(self.secondary_private_keys.iter())
            .filter_map(|signer| {
                let public_key = signer.public_key();
                (!self.registrations.contains_key(&public_key))
                    .then(|| format!("validator_{public_key}"))
            })
            .collect()
    }

    /// The transaction submitter for validator `index`; a client's ingress to that node.
    pub(crate) fn submitter(&self, index: usize) -> MempoolHandle<Transaction> {
        self.nodes
            .get(&self.participants[index])
            .expect("validator not started")
            .submitter
            .clone()
    }

    pub(crate) fn secondary_submitter(&self, index: usize) -> MempoolHandle<Transaction> {
        let public_key = self.secondary_private_keys[index].public_key();
        self.nodes
            .get(&public_key)
            .expect("secondary not started")
            .submitter
            .clone()
    }

    fn all_node_keys(&self) -> Vec<PublicKey> {
        self.participants
            .iter()
            .cloned()
            .chain(self.secondary_nodes.iter().cloned())
            .collect()
    }

    pub(crate) async fn finalized_blocks(
        &self,
        index: usize,
        heights: impl IntoIterator<Item = u64>,
    ) -> Vec<nunchi_coins_chain::Block> {
        let node = self
            .nodes
            .get(&self.participants[index])
            .expect("validator not started");
        let mut blocks = Vec::new();
        for height in heights {
            blocks.push(
                node.marshal
                    .get_block(commonware_consensus::types::Height::new(height))
                    .await
                    .expect("finalized block missing")
                    .inner()
                    .clone(),
            );
        }
        blocks
    }

    /// Finalization stored by validator `index` at `height`.
    #[allow(dead_code)]
    pub(crate) async fn stored_finalization(
        &self,
        index: usize,
        height: u64,
    ) -> commonware_consensus::simplex::types::Finalization<
        nunchi_dkg::ConsensusArchive,
        nunchi_coins_chain::BlockCommitment,
    > {
        let node = self
            .nodes
            .get(&self.participants[index])
            .expect("validator not started");
        node.marshal
            .get_finalization(commonware_consensus::types::Height::new(height))
            .await
            .expect("finalization missing")
    }

    /// Snapshot, in registration order, every started validator's committed coin ledger.
    pub(crate) async fn ledgers(&self) -> Vec<ReadLedger> {
        let mut ledgers = Vec::new();
        for participant in self.all_node_keys() {
            let Some(node) = self.nodes.get(&participant) else {
                continue;
            };
            let db = node.stateful.subscribe_databases().await;
            ledgers.push(Ledger::new(QmdbReader::new(db)));
        }
        ledgers
    }

    pub(crate) async fn authority_ledgers(&self) -> Vec<ReadAuthorityLedger> {
        let mut ledgers = Vec::new();
        for participant in &self.participants {
            let Some(node) = self.nodes.get(participant) else {
                continue;
            };
            let db = node.stateful.subscribe_databases().await;
            ledgers.push(AuthorityLedger::new(QmdbReader::new(db)));
        }
        ledgers
    }

    pub(crate) async fn oracle_ledgers(&self) -> Vec<ReadOracleLedger> {
        let mut ledgers = Vec::new();
        for participant in &self.participants {
            let Some(node) = self.nodes.get(participant) else {
                continue;
            };
            let db = node.stateful.subscribe_databases().await;
            ledgers.push(OracleLedger::new(QmdbReader::new(db)));
        }
        ledgers
    }

    /// Poll until every node's ledger shows the expected nonce for each listed account.
    ///
    /// An account's nonce advances once per applied transaction, so this is a precise "all the
    /// client's transactions have been finalized and applied, on every node" gate.
    pub(crate) async fn run_until_nonces(&self, expected: &[(Address, u64)]) {
        loop {
            if self.all_nonces_reached(expected).await {
                break;
            }
            self.context.sleep(Duration::from_secs(1)).await;
        }
    }

    /// Wait until every started validator has the same committed state root.
    ///
    /// Account nonces can match while tips still differ by empty or other
    /// blocks; those later commits change the authenticated root.
    pub(crate) async fn run_until_ledger_roots_converge(&self) -> Vec<Digest> {
        loop {
            let ledgers = self.ledgers().await;
            if ledgers.len() != self.nodes.len() {
                self.context.sleep(Duration::from_millis(100)).await;
                continue;
            }
            let mut roots = Vec::with_capacity(ledgers.len());
            for ledger in &ledgers {
                roots.push(ledger.db().root().await);
            }
            if roots.windows(2).all(|window| window[0] == window[1]) {
                return roots;
            }
            self.context.sleep(Duration::from_millis(100)).await;
        }
    }

    async fn all_nonces_reached(&self, expected: &[(Address, u64)]) -> bool {
        let ledgers = self.ledgers().await;
        if ledgers.len() != self.nodes.len() {
            return false;
        }
        for ledger in ledgers {
            for (account, target) in expected {
                let nonce = ledger.nonce(account).await.expect("nonce read failed");
                if nonce != *target {
                    return false;
                }
            }
        }
        true
    }
}

pub(crate) fn deterministic_state(
    validators: u32,
    seed: u64,
    link: Link,
    required_height: u64,
) -> String {
    let cfg = deterministic::Config::default().with_seed(seed);
    let executor = Runner::from(cfg);
    executor.start(|mut context| async move {
        let mut network = TestNetworkBuilder::new(validators)
            .with_initial_link(link)
            .build(&mut context)
            .await;
        network.start_all().await;
        network.run_until_height(required_height).await;
        context.auditor().state()
    })
}

#[allow(clippy::too_many_arguments)]
struct ValidatorIdentity<'a> {
    signer: &'a ed25519::PrivateKey,
    output: Output<MinSig, PublicKey>,
    share: Option<group::Share>,
    peer_config: PeerConfig<PublicKey>,
    secondary_nodes: Set<PublicKey>,
}

async fn start_validator(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKey, deterministic::Context>,
    identity: ValidatorIdentity<'_>,
    channels: ValidatorChannels,
    cfg: ValidatorConfig,
    state_sync: bool,
) -> NodeHandle<deterministic::Context> {
    let ValidatorIdentity {
        signer,
        output,
        share,
        peer_config,
        secondary_nodes,
    } = identity;
    let public_key = signer.public_key();
    let uid = format!("validator_{public_key}");
    let config: Config<_, _, _> = Config {
        blocker: oracle.control(public_key.clone()),
        manager: oracle.manager(),
        partition_prefix: uid.clone(),
        signer: signer.clone(),
        dkg_storage_key: [9u8; 32],
        output,
        share,
        peer_config,
        secondary_nodes,
        epoch_length: cfg.epoch_length,
        min_block_interval_ms: cfg.min_block_interval_ms,
        leader_timeout: cfg.leader_timeout,
        certification_timeout: cfg.certification_timeout,
        timeout_retry: cfg.timeout_retry,
        strategy: Sequential,
        state_sync,
        max_pending_acks: NZUsize!(16),
        prune_config: cfg.prune_config,
        max_block_transactions: MAX_BLOCK_TRANSACTIONS,
        pool_config: nunchi_coins_chain::transaction::pool_config(),
        genesis: None,
        indexer: None,
        indexer_spool_limits: Default::default(),
        upgrade_epoch: cfg.upgrade_epoch,
        ml_dsa: cfg
            .ml_dsa
            .as_ref()
            .and_then(|committee| committee.identity(&public_key)),
        on_epoch: None,
    };

    let validator_context = context.child("validator").with_attribute("id", &uid);
    let marshal_resolver_cfg = marshal::resolver::p2p::Config {
        public_key: public_key.clone(),
        peer_provider: oracle.manager(),
        blocker: oracle.control(public_key.clone()),
        mailbox_size: NZUsize!(1024),
        fetch_timeout: commonware_utils::NonZeroDuration::new_panic(Duration::from_secs(2)),
        fetch_retry_delay: Duration::from_millis(100),
        priority_requests: false,
        priority_responses: false,
    };
    let marshal_resolver = marshal::resolver::p2p::init(
        validator_context.child("backfill"),
        marshal_resolver_cfg,
        channels.backfill,
    );

    let (engine, handle) = Engine::new(
        validator_context.child("engine"),
        config,
        channels.probe,
        channels.state_sync,
    )
    .await
    .expect("valid prune config");
    engine.start(
        channels.pending,
        channels.recovered,
        channels.resolver,
        channels.marshal_shards,
        channels.dkg,
        channels.mempool,
        channels.clob,
        marshal_resolver,
        ContinueOnUpdate::boxed(),
    );
    handle
}

fn validator_metric_sample(line: &str) -> Option<(&str, Option<&str>, &str)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let mut parts = line.split_whitespace();
    let metric = parts.next()?;
    let value = parts.next()?;
    let (name, labels) = metric
        .split_once('{')
        .map_or((metric, None), |(name, labels)| {
            (name, Some(labels.trim_end_matches('}')))
        });
    name.starts_with("validator_")
        .then_some((name, labels, value))
}

fn metric_label<'a>(labels: Option<&'a str>, name: &str) -> Option<&'a str> {
    labels?.split(',').find_map(|label| {
        let (label_name, value) = label.split_once('=')?;
        (label_name == name).then(|| value.trim_matches('"'))
    })
}

async fn register_nodes(
    oracle: &mut Oracle<PublicKey, deterministic::Context>,
    nodes: &[PublicKey],
    validators: Set<PublicKey>,
    secondaries: Set<PublicKey>,
) -> HashMap<PublicKey, ValidatorChannels> {
    oracle
        .manager()
        .track(0, TrackedPeers::new(validators, secondaries));
    let mut registrations = HashMap::new();
    for node in nodes {
        let oracle = oracle.control(node.clone());
        let pending = oracle.register(PENDING_CHANNEL, TEST_QUOTA).await.unwrap();
        let recovered = oracle
            .register(RECOVERED_CHANNEL, TEST_QUOTA)
            .await
            .unwrap();
        let resolver = oracle.register(RESOLVER_CHANNEL, TEST_QUOTA).await.unwrap();
        let marshal_shards = oracle.register(MARSHAL_CHANNEL, TEST_QUOTA).await.unwrap();
        let dkg = oracle.register(DKG_CHANNEL, TEST_QUOTA).await.unwrap();
        let backfill = oracle.register(BACKFILL_CHANNEL, TEST_QUOTA).await.unwrap();
        let mempool = oracle.register(MEMPOOL_CHANNEL, TEST_QUOTA).await.unwrap();
        let clob = oracle.register(CLOB_CHANNEL, TEST_QUOTA).await.unwrap();
        let probe = oracle.register(PROBE_CHANNEL, TEST_QUOTA).await.unwrap();
        let state_sync = oracle
            .register(STATE_SYNC_CHANNEL, TEST_QUOTA)
            .await
            .unwrap();
        registrations.insert(
            node.clone(),
            ValidatorChannels {
                pending,
                recovered,
                resolver,
                marshal_shards,
                dkg,
                backfill,
                mempool,
                clob,
                probe,
                state_sync,
            },
        );
    }
    registrations
}
