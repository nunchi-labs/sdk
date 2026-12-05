//! Shared, authenticated key-value state backing every Nunchi module.
//!
//! A single physical [`commonware_storage::qmdb`] authenticated database holds the state for *all*
//! modules. Each module is handed a [`Namespace`] that deterministically maps its logical keys into
//! a disjoint region of the shared digest keyspace, so modules can extend the same backend without
//! colliding. Because the backend is authenticated, [`CommitState::root`] is a succinct commitment to
//! the entire cross-module state.
//!
//! Modules never touch the raw backend directly. They program against the [`StateDb`] trait and
//! layer their own typed accessors on top (see `nunchi-coins`' `LedgerDB` for an example).

use std::future::Future;
use std::num::NonZeroU64;
use std::collections::BTreeMap;

use bytes::BufMut;
use commonware_codec::Buf;
use commonware_codec::varint::UInt;
use commonware_codec::{
    EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, RangeCfg, Read, Write,
};
use commonware_cryptography::{sha256::Digest, Hasher, Sha256};
use commonware_glue::stateful::db::{
    qmdb::{Merkleized, Unmerkleized},
    Shared, Unmerkleized as _,
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    buffer::paged::{page_size, CacheRef},
    Spawner,
};
use commonware_storage::{
    index::unordered::Index as UnorderedIndex,
    journal::authenticated::{Config as AuthConfig, ResidentHeight},
    journal::contiguous::variable::Config as JournalConfig,
    journal::contiguous::variable::Journal as VariableJournal,
    merkle::{Location, Proof},
    mmr::Family,
    qmdb::{
        any::{
            batch::Slot,
            unordered::variable::{
                Config as AnyConfig, Db as AnyDb, Operation as AnyOperation, Update as AnyUpdate,
            },
        },
        sync::Target,
        Error as QmdbError, ProofExt as _,
    },
    translator::TwoCap,
    Context,
};
use commonware_utils::{NZUsize, NZU64};
use thiserror::Error;

/// Maximum encoded value accepted by the shared state database and peer state sync.
///
/// The largest current value is a CLOB fill-id index. This leaves headroom while
/// keeping every untrusted state-sync allocation below the examples' 1 MiB network message cap.
pub const MAX_STATE_VALUE_SIZE: usize = 512 * 1024;

/// Upper bound on one unordered variable QMDB operation whose value is at most `value_len` bytes.
///
/// The tag is one byte. A delete carries a digest key, an update carries that key plus the value,
/// and a commit carries an optional value plus its floor location. Length prefixes use their widest
/// varint.
pub const fn max_qmdb_operation_encode_size(value_len: usize) -> usize {
    let value = crate::items_bound(value_len, u8::SIZE);
    let update = Digest::SIZE + value;
    let commit = bool::SIZE + value + Location::<Family>::MAX_ENCODE_SIZE;
    let body = if update > commit { update } else { commit };
    let body = if body > Digest::SIZE { body } else { Digest::SIZE };
    1 + body
}

/// Upper bound on a [`StateProof`] with at most `digests` proof digests and `operations`
/// operations whose values are at most `value_len` bytes.
pub const fn max_state_proof_encode_size(
    digests: usize,
    operations: usize,
    value_len: usize,
) -> usize {
    let proof = crate::items_bound(digests, Digest::SIZE)
        + Location::<Family>::MAX_ENCODE_SIZE
        + UInt::<u64>::MAX_ENCODE_SIZE;
    let operations = crate::items_bound(operations, max_qmdb_operation_encode_size(value_len));
    proof + Location::<Family>::MAX_ENCODE_SIZE + operations
}

/// Errors surfaced by the shared state backend.
#[derive(Debug, Error)]
pub enum StateError {
    /// A failure originating from the underlying authenticated storage.
    #[error("state backend error: {0}")]
    Backend(String),

    /// A state value exceeds the chain-wide limit.
    #[error("state value is too large: size {size}, maximum {max}")]
    ValueTooLarge {
        /// Encoded value size.
        size: usize,
        /// Maximum accepted size.
        max: usize,
    },
}

/// A deterministic, collision-resistant view into the shared keyspace owned by a single module.
///
/// Modules declare a stable namespace tag (typically their signing domain separator) and a small
/// `table` discriminant per logical map. Keys are length-prefixed before hashing so that distinct
/// `(tag, table, logical)` triples can never alias.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Namespace {
    tag: &'static [u8],
}

impl Namespace {
    /// Create a namespace from a stable, module-unique tag.
    pub const fn new(tag: &'static [u8]) -> Self {
        Self { tag }
    }

    /// Derive the physical storage key for a logical entry within `table`.
    ///
    /// `table` discriminates the module's logical maps so two maps with same-shaped keys (e.g. a
    /// 32-byte account id vs. a 32-byte coin id) land in disjoint sub-keyspaces. Modules typically
    /// pass a `#[repr(u8)]` enum here.
    pub fn key(&self, table: impl Into<u8>, logical: &[u8]) -> Digest {
        let mut hasher = Sha256::default();
        hasher.update(&(self.tag.len() as u32).to_be_bytes());
        hasher.update(self.tag);
        hasher.update(&[table.into()]);
        hasher.update(logical);
        hasher.finalize().1
    }
}

/// Namespaced read/write access shared across modules.
///
/// Reads observe staged writes (read-your-writes) so a module can apply a multi-step operation
/// before either committing a direct database or merkleizing a speculative batch.
pub trait StateStore {
    /// Read the committed-or-staged value for `key`.
    fn get(&self, key: &Digest)
        -> impl Future<Output = Result<Option<Vec<u8>>, StateError>> + Send;

    /// Stage an upsert. Visible to subsequent [`StateStore::get`] calls.
    fn set(&mut self, key: Digest, value: Vec<u8>);

    /// Stage a deletion. Visible to subsequent [`StateStore::get`] calls.
    fn remove(&mut self, key: Digest);
}

/// Directly committed authenticated state.
pub trait CommitState {
    /// Flush all staged writes, returning the new authenticated state root.
    fn commit(&mut self) -> impl Future<Output = Result<Digest, StateError>> + Send;

    /// The most recently committed authenticated state root.
    fn root(&self) -> Digest;
}

/// An authenticated, namespaced key-value store shared across modules.
pub trait StateDb: StateStore + CommitState {}

impl<T: StateStore + CommitState> StateDb for T {}

impl<T: StateStore + Send + Sync + ?Sized> StateStore for &mut T {
    async fn get(&self, key: &Digest) -> Result<Option<Vec<u8>>, StateError> {
        (**self).get(key).await
    }

    fn set(&mut self, key: Digest, value: Vec<u8>) {
        (**self).set(key, value);
    }

    fn remove(&mut self, key: Digest) {
        (**self).remove(key);
    }
}

impl<T: CommitState + Send + ?Sized> CommitState for &mut T {
    async fn commit(&mut self) -> Result<Digest, StateError> {
        (**self).commit().await
    }

    fn root(&self) -> Digest {
        (**self).root()
    }
}

/// The concrete authenticated backend: an unordered, variable-value QMDB keyed by SHA-256 digests.
pub type QmdbBackend<E> = AnyDb<Family, E, Digest, Vec<u8>, Sha256, TwoCap, Sequential>;
pub type QmdbOperation = AnyOperation<Family, Digest, Vec<u8>>;
pub type QmdbUpdate = AnyUpdate<Digest, Vec<u8>>;
pub type QmdbOperationCfg = <QmdbOperation as Read>::Cfg;
pub type QmdbJournal<E> = VariableJournal<E, QmdbOperation>;
pub type QmdbIndex = UnorderedIndex<TwoCap, Location<Family>>;
pub type QmdbConfig = AnyConfig<TwoCap, <QmdbOperation as Read>::Cfg, Sequential>;
pub type QmdbDatabaseSet<E> = Shared<QmdbBackend<E>>;

/// Wrap an opened backend in the shared lock type expected by `commonware-glue`.
pub fn shared_database<E: Context>(db: QmdbBackend<E>) -> QmdbDatabaseSet<E> {
    Shared::new("stateful.db", db)
}
pub type QmdbUnmerkleized<E> = Unmerkleized<QmdbBackend<E>>;
pub type QmdbMerkleized<E> = Merkleized<QmdbBackend<E>>;

fn backend_err(err: QmdbError<Family>) -> StateError {
    StateError::Backend(err.to_string())
}

/// Bounded operation codec configuration used for journal recovery and peer state sync.
pub fn qmdb_operation_codec_config() -> QmdbOperationCfg {
    (
        (),
        (
            commonware_codec::RangeCfg::from(..=MAX_STATE_VALUE_SIZE),
            (),
        ),
    )
}

/// Largest encoded operation [`qmdb_operation_codec_config`] will decode.
///
/// State sync serves a batch of these operations, so the peer network has to
/// admit a response of this width.
pub fn max_qmdb_operation_bytes() -> usize {
    let value = MAX_STATE_VALUE_SIZE.encode_size() + MAX_STATE_VALUE_SIZE;
    // `Operation::Update`: tag, digest key, variable value.
    let update = 1 + Digest::SIZE + value;
    // `Operation::Commit`: tag, `Option<Vec<u8>>`, inactivity floor.
    let commit = 1 + (1 + value) + Location::<Family>::new(u64::MAX).encode_size();
    update.max(commit)
}

fn validate_state_values<'a>(
    values: impl Iterator<Item = &'a Option<Vec<u8>>>,
) -> Result<(), StateError> {
    for value in values.flatten() {
        if value.len() > MAX_STATE_VALUE_SIZE {
            return Err(StateError::ValueTooLarge {
                size: value.len(),
                max: MAX_STATE_VALUE_SIZE,
            });
        }
    }
    Ok(())
}

/// A [`StateDb`] backed by a [`commonware_storage::qmdb`] authenticated database.
///
/// One instance is shared by every module in a node; namespacing keeps their data disjoint.
pub struct QmdbState<E: Context> {
    db: Option<QmdbBackend<E>>,
    overlay: BTreeMap<Digest, Option<Vec<u8>>>,
    root: Digest,
}

impl<E: Context + Spawner> QmdbState<E> {
    /// Build the QMDB configuration used by direct and stateful state backends.
    pub fn config(partition: &str) -> QmdbConfig {
        let page_cache = CacheRef::new(page_size(1024), NZUsize!(1024));
        Self::config_with_page_cache(partition, page_cache)
    }

    /// Build the QMDB configuration with a caller-provided page cache.
    pub fn config_with_page_cache(partition: &str, page_cache: CacheRef) -> QmdbConfig {
        AnyConfig {
            merkle: AuthConfig {
                // Frontier partition. 2026.11.0 stores a pruning boundary here instead of Merkle
                // nodes, so this name stays distinct from the old node-journal metadata.
                partition: format!("{partition}-frontier"),
                resident_height: ResidentHeight::default(),
                replay_buffer: NZUsize!(65536),
                strategy: Sequential,
            },
            log: JournalConfig {
                partition: format!("{partition}-log-journal"),
                items_per_section: NZU64!(4096),
                compression: None,
                codec_config: qmdb_operation_codec_config(),
                page_cache,
                write_buffer: NZUsize!(65536),
                replay_buffer: NZUsize!(65536),
            },
            translator: TwoCap,
            // Bounded location-to-key cache during snapshot rebuild on open/recovery.
            // Matches commonware's sync examples (`1 << 16`).
            init_cache: Some(NZUsize!(1 << 16)),
            init_buffer: NZUsize!(1 << 21),
            // Replay on the calling task. Raise this when a large log should be scanned
            // by several tasks at startup.
            init_concurrency: NZUsize!(1),
        }
    }

    /// Open (or recover) the shared store. `partition` namespaces the on-disk storage partitions so
    /// multiple independent stores can coexist within one runtime (e.g. across tests).
    pub async fn init(context: E, partition: &str) -> Result<Self, StateError> {
        let cfg = Self::config(partition);
        Self::init_with_config(context, cfg).await
    }

    /// Open (or recover) the shared store with a caller-provided QMDB config.
    pub async fn init_with_config(context: E, cfg: QmdbConfig) -> Result<Self, StateError> {
        Self::init_at_most(context, cfg, None).await
    }

    /// Open the latest retained commit with at most `max_size` operations.
    ///
    /// `None` keeps the latest commit. A cap below that commit discards the
    /// suffix, which is how `syncer::open` rewinds a database that leads the
    /// block it attaches.
    pub async fn init_at_most(
        context: E,
        cfg: QmdbConfig,
        max_size: Option<Location<Family>>,
    ) -> Result<Self, StateError> {
        let db = QmdbBackend::init(context, cfg, max_size)
            .await
            .map_err(backend_err)?;
        let root = db.root();
        Ok(Self {
            db: Some(db),
            overlay: BTreeMap::new(),
            root,
        })
    }

    /// Return the committed sync target for the underlying authenticated database.
    pub fn sync_target(&self) -> Target<Family, Digest> {
        commonware_storage::qmdb::sync::Database::target(self.db())
    }

    /// Sync target of a database that holds only the initial commit.
    ///
    /// This is the commitment `QmdbBackend::init` reports before any batch is applied, computed
    /// without opening storage.
    pub fn empty_sync_target() -> Target<Family, Digest> {
        <QmdbBackend<E> as commonware_storage::qmdb::sync::Database>::initial_target()
    }
}

impl<E: Context> QmdbState<E> {
    fn db(&self) -> &QmdbBackend<E> {
        self.db.as_ref().expect("state db")
    }
}

impl<E: Context + Spawner> StateStore for QmdbState<E> {
    async fn get(&self, key: &Digest) -> Result<Option<Vec<u8>>, StateError> {
        if let Some(staged) = self.overlay.get(key) {
            return Ok(staged.clone());
        }
        self.db().get(key).await.map_err(backend_err)
    }

    fn set(&mut self, key: Digest, value: Vec<u8>) {
        self.overlay.insert(key, Some(value));
    }

    fn remove(&mut self, key: Digest) {
        self.overlay.insert(key, None);
    }
}

impl<E: Context + Spawner> CommitState for QmdbState<E> {
    async fn commit(&mut self) -> Result<Digest, StateError> {
        // Reject oversized values before taking the database. `take` leaves `self.db` empty, so a
        // later `?` would drop the only handle and the next read would panic.
        validate_state_values(self.overlay.values())?;
        let mut db = self.db.take().expect("state db");
        if !self.overlay.is_empty() {
            // Stage the write-set keys so merkleize reuses locations resolved at read time
            // instead of re-probing the index for each mutation.
            let overlay = std::mem::take(&mut self.overlay);
            let keys: Vec<Digest> = overlay.keys().copied().collect();
            let key_refs: Vec<&Digest> = keys.iter().collect();
            let staged = match db.new_batch().stage(&key_refs, &db).await {
                Ok((staged, _values)) => staged,
                Err(err) => {
                    self.overlay = overlay;
                    self.db = Some(db);
                    return Err(backend_err(err));
                }
            };
            let slots = keys
                .iter()
                .map(|key| match overlay[key].clone() {
                    Some(value) => Slot::Put(value),
                    None => Slot::Delete,
                })
                .collect();
            // `merkleize` advances the floor with `floor::Proportional`, the policy this
            // commit used before the argument moved out of the call.
            let merkleized = match staged.merkleize(slots, Vec::new(), &db).await {
                Ok(merkleized) => merkleized,
                Err(err) => {
                    self.overlay = overlay;
                    self.db = Some(db);
                    return Err(backend_err(err));
                }
            };
            db = db
                .apply_batch(merkleized)
                .await
                .map_err(backend_err)?;
        }
        db = db.commit().await.map_err(backend_err)?;
        self.root = db.root();
        self.db = Some(db);
        Ok(self.root)
    }

    fn root(&self) -> Digest {
        self.root
    }
}

/// An inclusion proof over a contiguous range of authenticated operations, verifiable against a
/// committed [`CommitState::root`].
///
/// This is the low-level proof surface: it authenticates that a set of QMDB operations is committed
/// under a given root, and [`StateProof::operations`] exposes those operations so a verifier can
/// confirm a specific key/value is among them (see [`verify_state_update`]). Proofs can be generated
/// against the latest committed root ([`QmdbState::proof`]) or a historical finalized root such as a
/// foreign block's state root ([`QmdbState::historical_proof`]). Targeting a single key directly
/// (key -> operation location) is still a follow-up, not covered here.
#[derive(Clone, Debug, PartialEq)]
pub struct StateProof {
    proof: Proof<Family, Digest>,
    start: Location<Family>,
    operations: Vec<QmdbOperation>,
}

// `QmdbOperation` derives only `PartialEq` upstream (not `Eq`), so `StateProof` cannot derive `Eq`.
// Structural equality here is reflexive (no float fields), so `Eq` holds and is implemented manually
// to let a `StateProof` be embedded in types that require `Eq` (for example a bridge claim operation).
impl Eq for StateProof {}

impl StateProof {
    /// The authenticated operations covered by this proof.
    pub fn operations(&self) -> &[QmdbOperation] {
        &self.operations
    }

    /// The operation location the proof starts at. Together with [`StateProof::operations`] this
    /// gives the operation range the proof authenticates, so a caller can check the range lines up
    /// with a finalized block's state range.
    pub fn start(&self) -> Location<Family> {
        self.start
    }
}

impl<E: Context + Spawner> QmdbState<E> {
    /// The active operation range in the committed authenticated log.
    pub fn operation_bounds(&self) -> std::ops::Range<Location<Family>> {
        self.db().bounds()
    }

    /// Generate an inclusion proof for up to `max_ops` operations starting at `start`, verifiable
    /// against the committed [`CommitState::root`] with [`verify_state_proof`].
    pub async fn proof(
        &self,
        start: Location<Family>,
        max_ops: NonZeroU64,
    ) -> Result<StateProof, StateError> {
        let (proof, operations) = self.db().proof(start, max_ops).await.map_err(backend_err)?;
        Ok(StateProof {
            proof,
            start,
            operations,
        })
    }

    /// Generate an inclusion proof against a historical root instead of the latest committed one.
    ///
    /// `historical_size` is the total operation count of the log at the point the historical root
    /// was produced; it selects which past state the proof is verified against. Callers must take
    /// it from the finalized block (or state commitment) whose root they intend to verify against,
    /// for example the `state_range` end of a foreign block; passing a mismatched size yields a
    /// proof that will not verify. The returned proof is checked with [`verify_state_proof`] (or
    /// [`verify_state_update`]) against that block's `state_root`.
    pub async fn historical_proof(
        &self,
        historical_size: Location<Family>,
        start: Location<Family>,
        max_ops: NonZeroU64,
    ) -> Result<StateProof, StateError> {
        let (proof, operations) = self
            .db()
            .historical_proof(historical_size, start, max_ops)
            .await
            .map_err(backend_err)?;
        Ok(StateProof {
            proof,
            start,
            operations,
        })
    }
}

/// Verify that the operations in `proof` are committed by the authenticated state `root`.
///
/// Standalone (no database handle), so a remote verifier can check a proof against a state root it
/// obtained elsewhere (for example a finalized foreign block).
pub fn verify_state_proof(proof: &StateProof, root: &Digest) -> bool {
    proof.proof.verify::<Sha256, QmdbOperation>(
        proof.start,
        proof.operations.iter(),
        root,
    )
}

/// Verify that `proof` is committed by `root` and authenticates an update writing `value` to `key`.
///
/// This checks that the exact `key`/`value` write appears among the proof's authenticated
/// operations. It proves operation membership, not latest-value semantics: a later update to the
/// same key is not ruled out, so this only establishes that the write happened at some point in the
/// authenticated history. That is sufficient for append-only or content-addressed records (such as
/// bridge transfer records keyed by the hash of their contents), where a key is written at most
/// once and never overwritten.
pub fn verify_state_update(proof: &StateProof, root: &Digest, key: &Digest, value: &[u8]) -> bool {
    verify_state_proof(proof, root)
        && proof.operations.iter().any(|op| match op {
            QmdbOperation::Update(update) => &update.0 == key && update.1.as_slice() == value,
            _ => false,
        })
}

/// Decoding limits for [`StateProof`], bounding attacker-controlled allocation when a proof is read
/// off the wire.
///
/// A [`StateProof`] is otherwise self-describing, but its length-prefixed vectors (proof digests,
/// operations, operation values) must be capped so a malicious sender cannot force an unbounded
/// allocation. Callers pick bounds appropriate for the message that carries the proof.
#[derive(Clone, Copy, Debug)]
pub struct StateProofCfg {
    /// Maximum number of internal Merkle digests accepted in the proof.
    pub max_proof_digests: usize,
    /// Accepted range for the number of operations the proof carries.
    pub operations: RangeCfg<usize>,
    /// Accepted range for the byte length of each operation's value.
    pub value_len: RangeCfg<usize>,
}

impl Write for StateProof {
    fn write(&self, buf: &mut impl BufMut) {
        self.proof.write(buf);
        self.start.write(buf);
        self.operations.write(buf);
    }
}

impl EncodeSize for StateProof {
    fn encode_size(&self) -> usize {
        self.proof.encode_size() + self.start.encode_size() + self.operations.encode_size()
    }
}

impl Read for StateProof {
    type Cfg = StateProofCfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let proof = Proof::<Family, Digest>::read_cfg(buf, &cfg.max_proof_digests)?;
        let start = Location::<Family>::read_cfg(buf, &())?;
        // Operation cfg mirrors the unordered/variable layout: key cfg is `()`, value cfg is the
        // byte-length range; the outer range caps the number of operations.
        let operation_cfg = ((), (cfg.value_len, ()));
        let operations = Vec::<QmdbOperation>::read_cfg(buf, &(cfg.operations, operation_cfg))?;
        Ok(StateProof {
            proof,
            start,
            operations,
        })
    }
}

/// A speculative QMDB batch used by `commonware_glue::stateful` execution.
///
/// Mutations accumulate in [`QmdbBatch::pending`] so [`QmdbBatch::merkleize`] can use the
/// staged read-then-write path (location reuse) instead of write-then-merkleize.
pub struct QmdbBatch<E: Context + Spawner> {
    inner: Option<QmdbUnmerkleized<E>>,
    pending: BTreeMap<Digest, Option<Vec<u8>>>,
}

impl<E: Context + Spawner> QmdbBatch<E> {
    pub fn new(inner: QmdbUnmerkleized<E>) -> Self {
        Self {
            inner: Some(inner),
            pending: BTreeMap::new(),
        }
    }

    pub async fn merkleize(mut self) -> Result<QmdbMerkleized<E>, StateError> {
        // Validate before taking `inner`. On failure `self` is dropped with the database still
        // attached, so the caller's batch guard can abort without losing the handle.
        validate_state_values(self.pending.values())?;
        let batch = self.inner.take().expect("QMDB batch already consumed");
        if self.pending.is_empty() {
            return batch.merkleize().await.map_err(backend_err);
        }
        let pending = std::mem::take(&mut self.pending);
        let keys: Vec<Digest> = pending.keys().copied().collect();
        let key_refs: Vec<&Digest> = keys.iter().collect();
        let (staged, _values) = batch.stage(&key_refs).await.map_err(backend_err)?;
        let slots = keys
            .iter()
            .map(|key| match pending[key].clone() {
                Some(value) => Slot::Put(value),
                None => Slot::Delete,
            })
            .collect();
        staged
            .merkleize(slots, Vec::new())
            .await
            .map_err(backend_err)
    }

    fn inner(&self) -> &QmdbUnmerkleized<E> {
        self.inner.as_ref().expect("QMDB batch already consumed")
    }
}

impl<E: Context + Spawner> StateStore for QmdbBatch<E> {
    async fn get(&self, key: &Digest) -> Result<Option<Vec<u8>>, StateError> {
        if let Some(staged) = self.pending.get(key) {
            return Ok(staged.clone());
        }
        self.inner().get(key).await.map_err(backend_err)
    }

    fn set(&mut self, key: Digest, value: Vec<u8>) {
        self.pending.insert(key, Some(value));
    }

    fn remove(&mut self, key: Digest) {
        self.pending.insert(key, None);
    }
}

/// Stages writes in memory over a borrowed [`StateStore`], folding them into the underlying
/// store only on [`Overlay::commit`].
///
/// Dropping an overlay discards its staged writes, so a multi-step operation that fails partway
/// through leaves the underlying store untouched.
pub struct Overlay<'a, S> {
    inner: &'a mut S,
    staged: BTreeMap<Digest, Option<Vec<u8>>>,
}

impl<'a, S: StateStore> Overlay<'a, S> {
    pub fn new(inner: &'a mut S) -> Self {
        Self {
            inner,
            staged: BTreeMap::new(),
        }
    }

    /// Fold the staged writes into the underlying store.
    pub fn commit(self) {
        let Self { inner, staged } = self;
        for (key, value) in staged {
            match value {
                Some(value) => inner.set(key, value),
                None => inner.remove(key),
            }
        }
    }
}

impl<S: StateStore + Sync> StateStore for Overlay<'_, S> {
    async fn get(&self, key: &Digest) -> Result<Option<Vec<u8>>, StateError> {
        if let Some(staged) = self.staged.get(key) {
            return Ok(staged.clone());
        }
        self.inner.get(key).await
    }

    fn set(&mut self, key: Digest, value: Vec<u8>) {
        self.staged.insert(key, Some(value));
    }

    fn remove(&mut self, key: Digest) {
        self.staged.insert(key, None);
    }
}

/// Read-only access to a QMDB database set owned by a `Stateful` actor.
#[derive(Clone)]
pub struct QmdbReader<E: Context> {
    db: QmdbDatabaseSet<E>,
}

impl<E: Context> QmdbReader<E> {
    pub fn new(db: QmdbDatabaseSet<E>) -> Self {
        Self { db }
    }

    pub async fn root(&self) -> Digest {
        self.db.read().await.root()
    }
}

impl<E: Context> StateStore for QmdbReader<E> {
    async fn get(&self, key: &Digest) -> Result<Option<Vec<u8>>, StateError> {
        self.db.read().await.get(key).await.map_err(backend_err)
    }

    fn set(&mut self, _key: Digest, _value: Vec<u8>) {
        panic!("QmdbReader is read-only");
    }

    fn remove(&mut self, _key: Digest) {
        panic!("QmdbReader is read-only");
    }
}
