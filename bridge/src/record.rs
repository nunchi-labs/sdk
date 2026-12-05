//! Bridge asset transfer records: the authenticated state a claim proves against.
//!
//! A source-chain lock writes a [`BridgeTransferRecord`] into authenticated state under a
//! deterministic, domain-separated key; a destination-chain claim proves that record and marks it
//! consumed exactly once. This module defines the record schema, its content-addressed id, the
//! state keys, and minimal read/write accessors.
//!
//! This module also holds the destination-side certified roots (one configured foreign chain, keyed
//! by view) and the consumed-record replay guard the claim uses.
//!
//! Deliberately out of scope here: proof generation/verification (lives in `nunchi-common`), the
//! signed operations themselves (see `transaction`/`ledger`), and the asset movement / settlement,
//! which stays in the chain's coins integration layer so this crate remains decoupled from coins.

use bytes::BufMut;
use commonware_codec::Buf;
use commonware_codec::{
    DecodeExt, Encode, Error as CodecError, FixedSize, Read, ReadExt, Write,
};
use commonware_consensus::types::Round;
use commonware_cryptography::{sha256::Digest, Hasher, Sha256};
use nunchi_common::{
    state_db::{Namespace, StateError, StateStore},
    Address,
};

/// Domain separator for the bridge module's namespaced authenticated state.
pub const BRIDGE_NAMESPACE: &[u8] = b"_NUNCHI_BRIDGE";

/// Versioned domain tag for transfer-record id derivation, so the derivation can evolve safely.
const TRANSFER_ID_DOMAIN: &[u8] = b"nunchi/bridge/transfer/v1";

/// Versioned domain tag for asset-id derivation.
const ASSET_ID_DOMAIN: &[u8] = b"nunchi/bridge/asset/v1";

const NS: Namespace = Namespace::new(BRIDGE_NAMESPACE);

/// Logical maps the bridge module keeps inside its namespace.
#[repr(u8)]
#[derive(Clone, Copy)]
enum Table {
    /// Append-only transfer records written on the source chain.
    TransferRecord = 0,
    /// Consumed-record markers written on the destination chain (replay guard).
    ConsumedRecord = 1,
    /// Per-sender lock nonce, giving each of a sender's transfers a distinct record id.
    Nonce = 2,
    /// Singleton module configuration (this chain's [`ChainId`] and the one foreign chain).
    Config = 3,
    /// Attested foreign state roots, keyed by `(source_chain_id, epoch, view)`.
    ForeignRoot = 4,
    /// Latest anchored `(epoch, view)` round per source chain, enforcing monotonic anchoring.
    ForeignLatestRound = 5,
}

impl From<Table> for u8 {
    fn from(table: Table) -> Self {
        table as Self
    }
}

/// Non-empty marker value stored for a consumed record (presence = consumed).
const CONSUMED_MARKER: &[u8] = &[1];

/// Domain label for the bridge-owned escrow address.
const ESCROW_LABEL: &[u8] = b"nunchi/bridge/escrow/v1";

/// The deterministic bridge-owned account that holds locked source-chain assets.
///
/// This is a [reserved](Address::reserved) address, so no key or policy can control it; escrowed
/// funds can only be moved by the chain's bridge integration. The bridge crate owns this identity
/// even though the asset movement itself happens in the integration layer, keeping the crate
/// decoupled from any concrete asset module.
pub fn escrow_address() -> Address {
    Address::reserved(ESCROW_LABEL)
}

/// Opaque, fixed-width identifier of a chain participating in a bridge.
///
/// The derivation policy (for example a genesis/config hash) is deferred; this is just the stable
/// identifier carried in bridge records.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ChainId(pub Digest);

/// Globally-unique, fixed-width identifier of the asset being bridged.
///
/// In the Nunchi<->Nunchi MVP the chain-local asset is a coins `CoinId`, but the bridge crate stays
/// decoupled from the coins module; mapping to a concrete coin lives at the integration layer.
///
/// Constructed only via [`AssetId::derive`], which folds the source chain into the digest so the
/// same local asset on two different chains never yields the same id.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AssetId(Digest);

impl AssetId {
    /// Derive a globally-unique asset id from its source chain and chain-local asset identity.
    ///
    /// The source chain is folded into the digest, so two chains can never produce the same asset
    /// id for the same (or any) local asset.
    pub fn derive(source_chain_id: &ChainId, local_asset: &Digest) -> Self {
        let mut bytes = Vec::with_capacity(4 + ASSET_ID_DOMAIN.len() + 2 * Digest::SIZE);
        bytes.extend_from_slice(&(ASSET_ID_DOMAIN.len() as u32).to_be_bytes());
        bytes.extend_from_slice(ASSET_ID_DOMAIN);
        bytes.extend_from_slice(source_chain_id.encode().as_ref());
        bytes.extend_from_slice(local_asset.encode().as_ref());
        Self(Sha256::hash(&[bytes.as_slice()]))
    }

    /// The underlying digest.
    pub fn digest(&self) -> Digest {
        self.0
    }
}

/// Content-addressed identity of a [`BridgeTransferRecord`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TransferRecordId(pub Digest);

macro_rules! digest_newtype_codec {
    ($ty:ty) => {
        impl Write for $ty {
            fn write(&self, buf: &mut impl BufMut) {
                self.0.write(buf);
            }
        }

        impl Read for $ty {
            type Cfg = ();

            fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
                Ok(Self(Digest::read(buf)?))
            }
        }

        impl FixedSize for $ty {
            const SIZE: usize = Digest::SIZE;
        }
    };
}

digest_newtype_codec!(ChainId);
digest_newtype_codec!(AssetId);
digest_newtype_codec!(TransferRecordId);

/// A cross-chain asset transfer, written to authenticated state on the source chain and proven by a
/// destination-chain claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BridgeTransferRecord {
    /// Chain the asset is locked/burned on.
    pub source_chain_id: ChainId,
    /// Chain the asset is minted/released on.
    pub destination_chain_id: ChainId,
    /// Opaque source-chain asset identifier.
    pub source_asset: AssetId,
    /// Amount transferred.
    pub amount: u128,
    /// Source-chain account that locked/burned the asset.
    pub sender: Address,
    /// Destination-chain account to credit.
    pub recipient: Address,
    /// Source-side record nonce. The assignment policy (per-sender vs. global) is defined by the
    /// source lock operation, not here.
    pub nonce: u64,
}

impl BridgeTransferRecord {
    /// Deterministic, domain-separated content id over the canonical encoding of every field.
    pub fn record_id(&self) -> TransferRecordId {
        let mut bytes = Vec::with_capacity(4 + TRANSFER_ID_DOMAIN.len() + Self::SIZE);
        bytes.extend_from_slice(&(TRANSFER_ID_DOMAIN.len() as u32).to_be_bytes());
        bytes.extend_from_slice(TRANSFER_ID_DOMAIN);
        bytes.extend_from_slice(self.encode().as_ref());
        TransferRecordId(Sha256::hash(&[bytes.as_slice()]))
    }
}

impl Write for BridgeTransferRecord {
    fn write(&self, buf: &mut impl BufMut) {
        self.source_chain_id.write(buf);
        self.destination_chain_id.write(buf);
        self.source_asset.write(buf);
        self.amount.write(buf);
        self.sender.write(buf);
        self.recipient.write(buf);
        self.nonce.write(buf);
    }
}

impl Read for BridgeTransferRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            source_chain_id: ChainId::read(buf)?,
            destination_chain_id: ChainId::read(buf)?,
            source_asset: AssetId::read(buf)?,
            amount: u128::read(buf)?,
            sender: Address::read(buf)?,
            recipient: Address::read(buf)?,
            nonce: u64::read(buf)?,
        })
    }
}

impl FixedSize for BridgeTransferRecord {
    const SIZE: usize = ChainId::SIZE
        + ChainId::SIZE
        + AssetId::SIZE
        + u128::SIZE
        + Address::SIZE
        + Address::SIZE
        + u64::SIZE;
}

/// Authenticated-state key for the transfer record `id`.
pub fn transfer_record_key(id: &TransferRecordId) -> Digest {
    NS.key(Table::TransferRecord, id.encode().as_ref())
}

/// Authenticated-state key for the consumed marker of `id`, scoped by its source chain.
pub fn consumed_record_key(source_chain_id: &ChainId, id: &TransferRecordId) -> Digest {
    let mut logical = source_chain_id.encode().as_ref().to_vec();
    logical.extend_from_slice(id.encode().as_ref());
    NS.key(Table::ConsumedRecord, &logical)
}

/// Stage a transfer record at its deterministic key. Records are append-only: a given `record_id`
/// maps to exactly one record and must not be rewritten.
pub fn put_transfer_record<S: StateStore>(store: &mut S, record: &BridgeTransferRecord) {
    let key = transfer_record_key(&record.record_id());
    store.set(key, record.encode().as_ref().to_vec());
}

/// Read the transfer record with `id`, if present.
pub async fn transfer_record<S: StateStore>(
    store: &S,
    id: &TransferRecordId,
) -> Result<Option<BridgeTransferRecord>, StateError> {
    match store.get(&transfer_record_key(id)).await? {
        Some(bytes) => BridgeTransferRecord::decode(bytes)
            .map(Some)
            .map_err(|err| StateError::Backend(err.to_string())),
        None => Ok(None),
    }
}

/// Mark the transfer record `id` consumed (claimed). Scoped by source chain so ids from different
/// source chains never alias.
pub fn mark_consumed<S: StateStore>(
    store: &mut S,
    source_chain_id: &ChainId,
    id: &TransferRecordId,
) {
    store.set(consumed_record_key(source_chain_id, id), CONSUMED_MARKER.to_vec());
}

/// Whether the transfer record `id` from `source_chain_id` has already been consumed.
pub async fn is_consumed<S: StateStore>(
    store: &S,
    source_chain_id: &ChainId,
    id: &TransferRecordId,
) -> Result<bool, StateError> {
    Ok(store
        .get(&consumed_record_key(source_chain_id, id))
        .await?
        .is_some())
}

/// Authenticated-state key for `account`'s per-sender lock nonce.
pub fn nonce_key(account: &Address) -> Digest {
    NS.key(Table::Nonce, account.encode().as_ref())
}

/// The next lock nonce for `account` (`0` if the account has never locked).
pub async fn bridge_nonce<S: StateStore>(store: &S, account: &Address) -> Result<u64, StateError> {
    match store.get(&nonce_key(account)).await? {
        Some(bytes) => {
            u64::decode(bytes).map_err(|err| StateError::Backend(err.to_string()))
        }
        None => Ok(0),
    }
}

/// Stage `account`'s next lock nonce.
pub fn set_bridge_nonce<S: StateStore>(store: &mut S, account: &Address, nonce: u64) {
    store.set(nonce_key(account), nonce.encode().as_ref().to_vec());
}

/// Authenticated-state key for this chain's configured [`ChainId`].
fn local_chain_id_key() -> Digest {
    NS.key(Table::Config, b"local_chain_id")
}

/// This chain's configured [`ChainId`], if it has been pinned (see the bridge genesis).
pub async fn local_chain_id<S: StateStore>(store: &S) -> Result<Option<ChainId>, StateError> {
    match store.get(&local_chain_id_key()).await? {
        Some(bytes) => ChainId::decode(bytes)
            .map(Some)
            .map_err(|err| StateError::Backend(err.to_string())),
        None => Ok(None),
    }
}

/// Pin this chain's [`ChainId`]. Written once at genesis; every lock stamps it as the record's
/// `source_chain_id`.
pub fn set_local_chain_id<S: StateStore>(store: &mut S, chain_id: &ChainId) {
    store.set(local_chain_id_key(), chain_id.encode().as_ref().to_vec());
}

/// Authenticated state root of the one configured foreign chain at a finalized view.
///
/// Written when a verified foreign finalization certificate is applied from the destination
/// chain's consensus extension. The certificate's proposal payload is this root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignRoot {
    /// The foreign chain's authenticated state root.
    pub state_root: Digest,
}

impl Write for ForeignRoot {
    fn write(&self, buf: &mut impl BufMut) {
        self.state_root.write(buf);
    }
}

impl Read for ForeignRoot {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            state_root: Digest::read(buf)?,
        })
    }
}

impl FixedSize for ForeignRoot {
    const SIZE: usize = Digest::SIZE;
}

/// Lexicographically ordered `(epoch, view)` coordinate of a foreign finalization.
///
/// Simplex resets views when entering a new DKG epoch, so bridge root anchoring
/// and monotonicity must track both epoch and view.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ForeignRound {
    pub epoch: u64,
    pub view: u64,
}

impl ForeignRound {
    pub const fn new(epoch: u64, view: u64) -> Self {
        Self { epoch, view }
    }
}

impl From<Round> for ForeignRound {
    fn from(round: Round) -> Self {
        Self {
            epoch: round.epoch().get(),
            view: round.view().get(),
        }
    }
}

impl Write for ForeignRound {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch.write(buf);
        self.view.write(buf);
    }
}

impl Read for ForeignRound {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            epoch: u64::read(buf)?,
            view: u64::read(buf)?,
        })
    }
}

impl FixedSize for ForeignRound {
    const SIZE: usize = u64::SIZE + u64::SIZE;
}

/// Authenticated-state key for the attested root of `source_chain_id` at `round`.
pub fn foreign_root_key(source_chain_id: &ChainId, round: ForeignRound) -> Digest {
    let mut logical = source_chain_id.encode().as_ref().to_vec();
    logical.extend_from_slice(round.encode().as_ref());
    NS.key(Table::ForeignRoot, &logical)
}

/// Stage the attested foreign `root` for `source_chain_id` at `round`. Roots are kept per round
/// (not latest-only) so an in-flight claim built against an earlier root still verifies.
pub fn put_foreign_root<S: StateStore>(
    store: &mut S,
    source_chain_id: &ChainId,
    round: ForeignRound,
    root: &ForeignRoot,
) {
    store.set(
        foreign_root_key(source_chain_id, round),
        root.encode().as_ref().to_vec(),
    );
}

/// Read the attested foreign root for `source_chain_id` at `round`, if anchored.
pub async fn foreign_root<S: StateStore>(
    store: &S,
    source_chain_id: &ChainId,
    round: ForeignRound,
) -> Result<Option<ForeignRoot>, StateError> {
    match store.get(&foreign_root_key(source_chain_id, round)).await? {
        Some(bytes) => ForeignRoot::decode(bytes)
            .map(Some)
            .map_err(|err| StateError::Backend(err.to_string())),
        None => Ok(None),
    }
}

/// Authenticated-state key for the latest anchored round of `source_chain_id`.
fn latest_foreign_round_key(source_chain_id: &ChainId) -> Digest {
    NS.key(Table::ForeignLatestRound, source_chain_id.encode().as_ref())
}

/// The latest anchored `(epoch, view)` round for `source_chain_id`, if any root has been anchored.
/// Monotonicity is tracked per source chain so different source chains never block one another.
pub async fn latest_foreign_round<S: StateStore>(
    store: &S,
    source_chain_id: &ChainId,
) -> Result<Option<ForeignRound>, StateError> {
    match store.get(&latest_foreign_round_key(source_chain_id)).await? {
        Some(bytes) => ForeignRound::decode(bytes)
            .map(Some)
            .map_err(|err| StateError::Backend(err.to_string())),
        None => Ok(None),
    }
}

/// Stage the latest certified `(epoch, view)` round for `source_chain_id`.
pub fn set_latest_foreign_round<S: StateStore>(
    store: &mut S,
    source_chain_id: &ChainId,
    round: ForeignRound,
) {
    store.set(
        latest_foreign_round_key(source_chain_id),
        round.encode().as_ref().to_vec(),
    );
}

/// Authenticated-state key for the one configured foreign chain.
fn foreign_chain_id_key() -> Digest {
    NS.key(Table::Config, b"foreign_chain_id")
}

/// The one foreign chain whose finalization certificates this chain accepts, if configured.
pub async fn foreign_chain_id<S: StateStore>(store: &S) -> Result<Option<ChainId>, StateError> {
    match store.get(&foreign_chain_id_key()).await? {
        Some(bytes) => ChainId::decode(bytes)
            .map(Some)
            .map_err(|err| StateError::Backend(err.to_string())),
        None => Ok(None),
    }
}

/// Pin the one foreign chain. Written once at genesis.
pub fn set_foreign_chain_id<S: StateStore>(store: &mut S, chain_id: &ChainId) {
    store.set(
        foreign_chain_id_key(),
        chain_id.encode().as_ref().to_vec(),
    );
}

/// Result of recording a certified foreign state root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertifiedRootStatus {
    /// No foreign chain is configured, so the certificate is not a claim root.
    Unconfigured,
    /// `view` is newer than the stored checkpoint and `state_root` was recorded.
    Stored,
    /// `view` already certifies this exact `state_root`.
    Unchanged,
    /// `view` is older than the stored checkpoint.
    Stale,
    /// `view` is already stored with a different root.
    Conflict,
}

/// Record `state_root` as the certified root of the configured foreign chain at `round`.
///
/// Callers pass the proposal payload of a finalization certificate that has already verified
/// against the configured foreign consensus scheme. The destination consensus extension does that
/// check before calling this. Roots advance strictly by `(epoch, view)`. The same round and root
/// may be applied again. A different root at that round, or an older round, is rejected.
pub async fn store_certified_root<S: StateStore>(
    store: &mut S,
    round: ForeignRound,
    state_root: Digest,
) -> Result<CertifiedRootStatus, StateError> {
    let Some(source_chain_id) = foreign_chain_id(store).await? else {
        return Ok(CertifiedRootStatus::Unconfigured);
    };
    if let Some(latest) = latest_foreign_round(store, &source_chain_id).await? {
        if round < latest {
            return Ok(CertifiedRootStatus::Stale);
        }
        if round == latest {
            let current = foreign_root(store, &source_chain_id, round).await?;
            return Ok(match current {
                Some(root) if root.state_root == state_root => CertifiedRootStatus::Unchanged,
                _ => CertifiedRootStatus::Conflict,
            });
        }
    }
    put_foreign_root(
        store,
        &source_chain_id,
        round,
        &ForeignRoot { state_root },
    );
    set_latest_foreign_round(store, &source_chain_id, round);
    Ok(CertifiedRootStatus::Stored)
}
