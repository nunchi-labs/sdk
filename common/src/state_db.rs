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

use std::collections::BTreeMap;
use std::future::Future;
#[cfg(test)]
use std::future::poll_fn;
use std::num::NonZeroU64;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::task::Poll;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
use commonware_utils::{sync::Mutex, NZUsize, NZU64};
use futures::future::FutureExt;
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
#[derive(Clone, Debug, Error)]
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
    inner: Arc<Mutex<StateInner<E>>>,
}

/// Database handle plus the writes staged on top of it.
///
/// `apply_batch` and `commit` consume the database and return it only when they finish. Those
/// futures stay in [`Flush`] until they complete, so cancelling [`CommitState::commit`] does not
/// drop the only handle. A storage error inside the database still destroys the handle. Staged
/// writes cannot be committed after that, so they are dropped and later reads fail.
struct StateInner<E: Context> {
    db: Option<Arc<QmdbBackend<E>>>,
    flush: Option<Flush>,
    overlay: BTreeMap<Digest, Option<Vec<u8>>>,
    root: Digest,
    bounds: Range<Location<Family>>,
    target: Target<Family, Digest>,
    /// Set while a consuming flush owns the database. Tests wait on this without borrowing `self`,
    /// because an in-flight `commit` future holds `&mut self`.
    #[cfg(test)]
    flush_installed: Arc<AtomicBool>,
    /// Readers currently awaiting the in-flight flush.
    #[cfg(test)]
    flush_waiters: Arc<AtomicUsize>,
    /// The flush stays parked until at least this many readers are waiting.
    #[cfg(test)]
    release_after: Arc<AtomicUsize>,
    /// When set, the next flush drops the database and returns an error instead of committing.
    #[cfg(test)]
    fail_flush: Arc<AtomicBool>,
}

/// One in-flight `apply_batch`/`commit`.
///
/// Every reader awaits the same shared future, so the database wakes all of them when the flush
/// finishes. The future holds a weak pointer back to this state and installs the database itself.
type SharedFlush =
    futures::future::Shared<Pin<Box<dyn Future<Output = Result<Digest, StateError>> + Send>>>;

struct Flush {
    shared: SharedFlush,
    /// Writes moved out of the overlay for the in-flight batch. Dropped if the flush fails.
    pending: BTreeMap<Digest, Option<Vec<u8>>>,
}

fn unavailable() -> StateError {
    StateError::Backend("state db unavailable after failed commit".into())
}

/// Counts a `drive_flush` caller until that caller is dropped or finishes.
#[cfg(test)]
struct FlushWaiter {
    count: Arc<AtomicUsize>,
}

#[cfg(test)]
impl FlushWaiter {
    fn enter(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self {
            count: Arc::clone(count),
        }
    }
}

#[cfg(test)]
impl Drop for FlushWaiter {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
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
        let bounds = db.bounds();
        let target = commonware_storage::qmdb::sync::Database::target(&db);
        Ok(Self {
            inner: Arc::new(Mutex::new(StateInner {
                db: Some(Arc::new(db)),
                flush: None,
                overlay: BTreeMap::new(),
                root,
                bounds,
                target,
                #[cfg(test)]
                flush_installed: Arc::new(AtomicBool::new(false)),
                #[cfg(test)]
                flush_waiters: Arc::new(AtomicUsize::new(0)),
                #[cfg(test)]
                release_after: Arc::new(AtomicUsize::new(1)),
                #[cfg(test)]
                fail_flush: Arc::new(AtomicBool::new(false)),
            })),
        })
    }

    /// Return the committed sync target for the underlying authenticated database.
    ///
    /// While a flush has the handle checked out, this is the target from the last installed
    /// database. The flush keeps that handle alive, so a later call observes the committed target.
    pub fn sync_target(&self) -> Target<Family, Digest> {
        self.lock().target.clone()
    }

    /// Sync target of a database that holds only the initial commit.
    ///
    /// This is the commitment `QmdbBackend::init` reports before any batch is applied, computed
    /// without opening storage.
    pub fn empty_sync_target() -> Target<Family, Digest> {
        <QmdbBackend<E> as commonware_storage::qmdb::sync::Database>::initial_target()
    }

    fn lock(&self) -> commonware_utils::sync::MutexGuard<'_, StateInner<E>> {
        self.inner.lock()
    }
}

impl<E: Context + Spawner + 'static> QmdbState<E> {
    fn db_arc(&self) -> Result<Arc<QmdbBackend<E>>, StateError> {
        self.lock().db.clone().ok_or_else(unavailable)
    }

    #[cfg(test)]
    pub(crate) fn flush_installed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.lock().flush_installed)
    }

    /// Keep an in-flight test flush parked until `waiters` readers are blocked on it.
    #[cfg(test)]
    pub(crate) fn set_flush_release_after(&self, waiters: usize) {
        self.lock().release_after.store(waiters, Ordering::Release);
    }

    /// Make the next flush drop the database and fail, as a storage error inside commit does.
    #[cfg(test)]
    pub(crate) fn fail_next_flush(&self) {
        self.lock().fail_flush.store(true, Ordering::Release);
    }

    /// Finish a flush left on `self` when an earlier commit was cancelled.
    ///
    /// Callers clone one shared future and await it. The future installs the database before it
    /// resolves, and every clone receives that result, so dropping one reader cannot drop the
    /// handle or strand the others. On failure the database implementation has already destroyed
    /// the handle, so staged writes are dropped instead of being served from the overlay.
    fn drive_flush(&self) -> impl Future<Output = Result<Digest, StateError>> + Send + '_ {
        let shared = self.lock().flush.as_ref().map(|flush| flush.shared.clone());
        #[cfg(test)]
        let flush_waiter = shared
            .is_some()
            .then(|| FlushWaiter::enter(&self.lock().flush_waiters));
        async move {
            #[cfg(test)]
            let _flush_waiter = flush_waiter;
            if let Some(shared) = shared {
                return shared.await;
            }
            let inner = self.lock();
            if inner.db.is_some() {
                Ok(inner.root)
            } else {
                Err(unavailable())
            }
        }
    }

    fn install_flush<Fut>(
        &self,
        keys: Vec<Digest>,
        start: impl FnOnce(QmdbBackend<E>) -> Fut + Send + 'static,
    ) -> Result<(), StateError>
    where
        Fut: Future<Output = Result<QmdbBackend<E>, StateError>> + Send + 'static,
    {
        let state = Arc::downgrade(&self.inner);
        let mut inner = self.lock();
        if inner.flush.is_some() {
            return Err(StateError::Backend(
                "state db flush already in progress".into(),
            ));
        }
        let Some(db) = inner.db.take() else {
            return Err(unavailable());
        };
        let db = match Arc::try_unwrap(db) {
            Ok(db) => db,
            Err(db) => {
                inner.db = Some(db);
                return Err(StateError::Backend("state db is still borrowed".into()));
            }
        };
        let mut pending = BTreeMap::new();
        for key in keys {
            if let Some(value) = inner.overlay.remove(&key) {
                pending.insert(key, value);
            }
        }
        #[cfg(test)]
        let flush_waiters = Arc::clone(&inner.flush_waiters);
        #[cfg(test)]
        let release_after = Arc::clone(&inner.release_after);
        #[cfg(test)]
        let fail_flush = Arc::clone(&inner.fail_flush);
        let shared = async move {
            // Park once so a test can drop `commit` after this future owns the database and
            // before `apply_batch`/`commit` run. Later polls stay pending until enough readers
            // are waiting, which is what lets a test observe two of them blocked together.
            // Production builds skip both gates.
            #[cfg(test)]
            {
                let mut parked = false;
                poll_fn(|cx| {
                    if !parked {
                        parked = true;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    if flush_waiters.load(Ordering::Acquire) < release_after.load(Ordering::Acquire)
                    {
                        return Poll::Pending;
                    }
                    Poll::Ready(())
                })
                .await;
            }
            // A test failure stands in for a journal error: the database future consumes `db`
            // and does not return it. Production always runs `start`.
            #[cfg(test)]
            let committed = if fail_flush.swap(false, Ordering::AcqRel) {
                drop(db);
                Err(unavailable())
            } else {
                start(db).await
            };
            #[cfg(not(test))]
            let committed = start(db).await;
            // The state can be gone if every owner dropped it while this flush was running.
            let Some(state) = state.upgrade() else {
                return match committed {
                    Ok(db) => Ok(db.root()),
                    Err(err) => Err(err),
                };
            };
            let mut inner = state.lock();
            let result = match committed {
                Ok(db) => {
                    inner.root = db.root();
                    inner.bounds = db.bounds();
                    inner.target = commonware_storage::qmdb::sync::Database::target(&db);
                    inner.db = Some(Arc::new(db));
                    Ok(inner.root)
                }
                // The handle is gone, so overlay values from this flush and any writes staged
                // during it can never be committed. Drop them rather than serving a root that
                // does not cover them.
                Err(err) => {
                    inner.overlay.clear();
                    Err(err)
                }
            };
            #[cfg(test)]
            inner.flush_installed.store(false, Ordering::Release);
            // Waiters still hold their own clones, so clearing this copy does not drop the
            // future that is running.
            inner.flush = None;
            result
        }
        .boxed()
        .shared();
        inner.flush = Some(Flush { shared, pending });
        #[cfg(test)]
        inner.flush_installed.store(true, Ordering::Release);
        Ok(())
    }
}

impl<E: Context + Spawner + 'static> StateStore for QmdbState<E> {
    async fn get(&self, key: &Digest) -> Result<Option<Vec<u8>>, StateError> {
        let staged = {
            let inner = self.lock();
            // No database and no flush in flight means a commit already failed and destroyed
            // the handle. Overlay entries staged after that are not readable state.
            if inner.db.is_none() && inner.flush.is_none() {
                return Err(unavailable());
            }
            inner.overlay.get(key).cloned().or_else(|| {
                inner
                    .flush
                    .as_ref()
                    .and_then(|flush| flush.pending.get(key).cloned())
            })
        };
        if let Some(value) = staged {
            return Ok(value);
        }
        self.drive_flush().await?;
        let db = self.db_arc()?;
        db.get(key).await.map_err(backend_err)
    }

    fn set(&mut self, key: Digest, value: Vec<u8>) {
        self.lock().overlay.insert(key, Some(value));
    }

    fn remove(&mut self, key: Digest) {
        self.lock().overlay.insert(key, None);
    }
}

impl<E: Context + Spawner + 'static> CommitState for QmdbState<E> {
    async fn commit(&mut self) -> Result<Digest, StateError> {
        // Finish a flush left behind by a cancelled commit before staging new writes.
        self.drive_flush().await?;

        // Reject oversized values and merkleize while the database stays installed, so errors or
        // cancellation during `stage`/`merkleize` leave both the handle and staged writes intact.
        let prepared = {
            let inner = self.lock();
            validate_state_values(inner.overlay.values())?;
            if inner.overlay.is_empty() {
                None
            } else {
                let keys: Vec<Digest> = inner.overlay.keys().copied().collect();
                let slots: Vec<_> = keys
                    .iter()
                    .map(|key| match inner.overlay[key].clone() {
                        Some(value) => Slot::Put(value),
                        None => Slot::Delete,
                    })
                    .collect();
                Some((keys, slots))
            }
        };
        let (keys, batch) = if let Some((keys, slots)) = prepared {
            let batch = {
                let db = self.db_arc()?;
                let key_refs: Vec<&Digest> = keys.iter().collect();
                let (staged, _values) = db
                    .new_batch()
                    .stage(&key_refs, db.as_ref())
                    .await
                    .map_err(backend_err)?;
                // `merkleize` advances the floor with `floor::Proportional`, the policy this
                // commit used before the argument moved out of the call.
                let batch = staged
                    .merkleize(slots, Vec::new(), db.as_ref())
                    .await
                    .map_err(backend_err)?;
                // `apply_batch` runs this check again but consumes the database when it fails.
                db.validate_batch(&batch).map_err(backend_err)?;
                batch
            };
            (keys, Some(batch))
        } else {
            (Vec::new(), None)
        };

        // `apply_batch` and `commit` consume the database across an await. The future is stored on
        // `self` before this method awaits it, so cancelling `commit` does not drop the handle.
        // Overlay keys move with that future and are dropped if the flush returns an error.
        self.install_flush(keys, |mut db| async move {
            if let Some(batch) = batch {
                db = db.apply_batch(batch).await.map_err(backend_err)?;
            }
            db.commit().await.map_err(backend_err)
        })?;
        self.drive_flush().await
    }

    fn root(&self) -> Digest {
        self.lock().root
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

impl<E: Context + Spawner + 'static> QmdbState<E> {
    /// The active operation range in the committed authenticated log.
    ///
    /// While a flush has the handle checked out, this is the range from the last installed
    /// database. The flush keeps that handle alive, so a later call observes the committed range.
    pub fn operation_bounds(&self) -> Range<Location<Family>> {
        self.lock().bounds.clone()
    }

    /// Generate an inclusion proof for up to `max_ops` operations starting at `start`, verifiable
    /// against the committed [`CommitState::root`] with [`verify_state_proof`].
    pub async fn proof(
        &self,
        start: Location<Family>,
        max_ops: NonZeroU64,
    ) -> Result<StateProof, StateError> {
        self.drive_flush().await?;
        let db = self.db_arc()?;
        let (proof, operations) = db.proof(start, max_ops).await.map_err(backend_err)?;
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
        self.drive_flush().await?;
        let db = self.db_arc()?;
        let (proof, operations) = db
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
