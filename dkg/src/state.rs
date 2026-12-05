//! Persistent storage for DKG protocol state.
//!
//! Stores epoch state using key-value metadata storage and per-epoch messages
//! (dealer broadcasts, player acks, logs) using append-only journals for crash recovery.
//! In-memory BTreeMaps provide fast lookups while storage ensures durability.
//!
use crate::protector::{ProtectionError, SealedRecord, StorageProtector, NONCE_SIZE};
use bytes::Buf as _;
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write,
};
use commonware_consensus::types::Epoch as EpochNum;
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::{
            Dealer as CryptoDealer, DealerLog, DealerPrivMsg, DealerPubMsg, Info, Logs, Output,
            Player as CryptoPlayer, PlayerAck, SignedDealerLog, FinalizeError,
        },
        primitives::{group::Share, sharing::ModeVersion, variant::Variant},
    },
    sha256::Digest,
    transcript::{Summary, Transcript, Version},
    BatchVerifier, PublicKey, Signer,
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    buffer::paged::{page_size, CacheRef}, BufMut, Clock, Metrics, ReadOptions,
    Storage as RuntimeStorage,
};
use commonware_storage::{
    journal::{
        self,
        segmented::variable::{Config as SVConfig, Journal as SVJournal},
    },
    metadata::{self, Config as MetadataConfig, Metadata},
};
use commonware_utils::{Faults, NZUsize};
use rand::CryptoRng;
use std::{
    collections::BTreeMap,
    num::{NonZeroU32, NonZeroUsize},
};
use tracing::{debug, error, warn};

// Configure 32MB page cache
const PAGE_CACHE_CAPACITY: NonZeroUsize = NZUsize!(1 << 13);

const WRITE_BUFFER: NonZeroUsize = NZUsize!(1 << 12);
const READ_BUFFER: NonZeroUsize = NZUsize!(1 << 20);

const RECORD_AD_DOMAIN: &[u8] = b"nunchi-dkg-storage";
const RECORD_KIND_EPOCH: u8 = 0;
const RECORD_KIND_EVENT: u8 = 1;
const RECONCILIATION_KEY: u8 = 0;

/// Error returned when resuming a player from protected storage.
#[derive(Debug, thiserror::Error)]
pub enum CreatePlayerError {
    /// Public dealer logs are present, but matching private dealer messages are not.
    #[error("missing private player dealing")]
    MissingPlayerDealing,
    /// The crypto player could not be resumed from the persisted state.
    #[error("failed to resume DKG player: {0}")]
    Crypto(commonware_cryptography::bls12381::dkg::feldman_desmedt::Error),
}

/// Durable authenticated-state import phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconciliationPhase {
    Importing,
    Complete,
}

impl EncodeSize for ReconciliationPhase {
    fn encode_size(&self) -> usize {
        1
    }
}

impl Write for ReconciliationPhase {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Importing => 0u8.write(buf),
            Self::Complete => 1u8.write(buf),
        }
    }
}

impl Read for ReconciliationPhase {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Importing),
            1 => Ok(Self::Complete),
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

/// Crash-recovery marker for an authenticated checkpoint import.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reconciliation {
    pub format_version: u16,
    pub checkpoint_digest: Digest,
    pub target_epoch: EpochNum,
    pub phase: ReconciliationPhase,
}

impl EncodeSize for Reconciliation {
    fn encode_size(&self) -> usize {
        self.format_version.encode_size()
            + self.checkpoint_digest.encode_size()
            + self.target_epoch.encode_size()
            + self.phase.encode_size()
    }
}

impl Write for Reconciliation {
    fn write(&self, buf: &mut impl BufMut) {
        self.format_version.write(buf);
        self.checkpoint_digest.write(buf);
        self.target_epoch.write(buf);
        self.phase.write(buf);
    }
}

impl Read for Reconciliation {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            format_version: ReadExt::read(buf)?,
            checkpoint_digest: ReadExt::read(buf)?,
            target_epoch: ReadExt::read(buf)?,
            phase: ReadExt::read(buf)?,
        })
    }
}

/// Errors returned by DKG persistent storage.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("metadata storage error: {0}")]
    Metadata(#[from] metadata::Error),
    #[error("journal storage error: {0}")]
    Journal(#[from] journal::Error),
    #[error("record protection error: {0}")]
    Protection(#[from] ProtectionError),
    #[error("record decode error: {0}")]
    Decode(#[from] CodecError),
    #[error("decoded record has trailing bytes")]
    TrailingBytes,
    #[error("missing epoch state for key: {0}")]
    MissingEpochState(u64),
    #[error("DKG storage handle closed after a previous I/O error")]
    StorageClosed,
}

/// Epoch-level DKG state persisted across restarts.
#[derive(Clone)]
pub struct Epoch<V: Variant, P: PublicKey> {
    pub round: u64,
    pub rng_seed: Summary,
    pub output: Option<Output<V, P>>,
    pub share: Option<Share>,
}

impl<V: Variant, P: PublicKey> EncodeSize for Epoch<V, P> {
    fn encode_size(&self) -> usize {
        self.round.encode_size()
            + self.rng_seed.encode_size()
            + self.output.encode_size()
            + self.share.encode_size()
    }
}

impl<V: Variant, P: PublicKey> Write for Epoch<V, P> {
    fn write(&self, buf: &mut impl BufMut) {
        self.round.write(buf);
        self.rng_seed.write(buf);
        self.output.write(buf);
        self.share.write(buf);
    }
}

impl<V, P> Read for Epoch<V, P>
where
    V: Variant,
    P: PublicKey,
{
    type Cfg = (NonZeroU32, ModeVersion);

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            round: ReadExt::read(buf)?,
            rng_seed: ReadExt::read(buf)?,
            output: Read::read_cfg(buf, cfg)?,
            share: ReadExt::read(buf)?,
        })
    }
}

/// An event we want to record to replay later, if we crash.
enum Event<V: Variant, P: PublicKey> {
    /// A dealer message we received and committed to ack (as a player).
    /// Once persisted, we will always generate the same ack for this dealer.
    Dealing(P, DealerPubMsg<V>, DealerPrivMsg),
    /// A player ack we received (as a dealer).
    Ack(P, PlayerAck<P>),
    /// A finalized dealer log.
    Log(P, DealerLog<V, P>),
    /// Our own signed dealer log persisted on finalize so a crash before block
    /// inclusion cannot sign a conflicting log after replaying late acks.
    DealerFinalized(SignedDealerLog<V, P>),
}

impl<V: Variant, P: PublicKey> EncodeSize for Event<V, P> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Dealing(x0, x1, x2) => x0.encode_size() + x1.encode_size() + x2.encode_size(),
            Self::Ack(x0, x1) => x0.encode_size() + x1.encode_size(),
            Self::Log(x0, x1) => x0.encode_size() + x1.encode_size(),
            Self::DealerFinalized(x0) => x0.encode_size(),
        }
    }
}

impl<V: Variant, P: PublicKey> Write for Event<V, P> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Dealing(x0, x1, x2) => {
                0u8.write(buf);
                x0.write(buf);
                x1.write(buf);
                x2.write(buf);
            }
            Self::Ack(x0, x1) => {
                1u8.write(buf);
                x0.write(buf);
                x1.write(buf);
            }
            Self::Log(x0, x1) => {
                2u8.write(buf);
                x0.write(buf);
                x1.write(buf);
            }
            Self::DealerFinalized(x0) => {
                3u8.write(buf);
                x0.write(buf);
            }
        }
    }
}

impl<V: Variant, P: PublicKey> Read for Event<V, P> {
    type Cfg = NonZeroU32;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let tag = u8::read(buf)?;
        match tag {
            0 => Ok(Self::Dealing(
                ReadExt::read(buf)?,
                Read::read_cfg(buf, cfg)?,
                ReadExt::read(buf)?,
            )),
            1 => Ok(Self::Ack(ReadExt::read(buf)?, ReadExt::read(buf)?)),
            2 => Ok(Self::Log(ReadExt::read(buf)?, Read::read_cfg(buf, cfg)?)),
            3 => Ok(Self::DealerFinalized(Read::read_cfg(buf, cfg)?)),
            other => Err(commonware_codec::Error::InvalidEnum(other)),
        }
    }
}

/// In-memory cache for a single epoch's DKG messages.
struct EpochCache<V: Variant, P: PublicKey> {
    dealings: BTreeMap<P, (DealerPubMsg<V>, DealerPrivMsg)>,
    acks: BTreeMap<P, PlayerAck<P>>,
    logs: BTreeMap<P, DealerLog<V, P>>,
    finalized_log: Option<SignedDealerLog<V, P>>,
}

impl<V: Variant, P: PublicKey> Default for EpochCache<V, P> {
    fn default() -> Self {
        Self {
            dealings: BTreeMap::new(),
            acks: BTreeMap::new(),
            logs: BTreeMap::new(),
            finalized_log: None,
        }
    }
}

/// DKG persistent storage.
///
/// Wraps metadata storage for epoch state and journaled storage for protocol messages,
/// with in-memory BTreeMaps for fast lookups. Using metadata with epoch keys eliminates
/// the position/epoch confusion that can occur with position-based journals.
pub struct Storage<E, V, P>
where
    E: Clock + RuntimeStorage + Metrics + CryptoRng,
    V: Variant,
    P: PublicKey,
{
    context: E,
    protector: StorageProtector,
    partition_prefix: String,
    namespace: Vec<u8>,
    public_key: P,

    states: Option<Metadata<E, u64, SealedRecord>>,
    reconciliation: Option<Metadata<E, u8, Reconciliation>>,
    msgs: Option<SVJournal<E, SealedRecord>>,

    // In-memory state
    current: Option<(EpochNum, Epoch<V, P>)>,
    epochs: BTreeMap<EpochNum, EpochCache<V, P>>,
}

impl<E, V, P> Storage<E, V, P>
where
    E: Clock + RuntimeStorage + Metrics + CryptoRng,
    V: Variant,
    P: PublicKey,
{
    /// Initialize storage, creating partitions if needed.
    /// Replays metadata and journals to populate in-memory caches.
    pub async fn init(
        context: E,
        partition_prefix: &str,
        protector: StorageProtector,
        namespace: Vec<u8>,
        public_key: P,
        max_read_size: NonZeroU32,
        max_supported_mode: ModeVersion,
    ) -> Result<Self, Error> {
        let page_cache = CacheRef::new(page_size(1 << 12), PAGE_CACHE_CAPACITY);

        let states: Metadata<E, u64, SealedRecord> = Metadata::init(
            context.child("states"),
            MetadataConfig {
                partition: format!("{partition_prefix}_states"),
                codec_config: RangeCfg::from(..),
            },
        )
        .await?;
        let reconciliation = Metadata::init(
            context.child("reconciliation"),
            MetadataConfig {
                partition: format!("{partition_prefix}_reconciliation"),
                codec_config: (),
            },
        )
        .await?;

        let mut msgs = SVJournal::init(
            context.child("msgs"),
            SVConfig {
                partition: format!("{partition_prefix}_msgs"),
                compression: None,
                codec_config: RangeCfg::from(..),
                page_cache,
                write_buffer: WRITE_BUFFER,
                replay_buffer: READ_BUFFER,
            },
            ReadOptions::default(),
        )
        .await?;

        // Find the current epoch by looking for the highest key in metadata
        let partition_prefix = partition_prefix.to_owned();
        let current = if let Some(&epoch_num) = states.keys().max() {
            let record = states
                .get(&epoch_num)
                .ok_or(Error::MissingEpochState(epoch_num))?;
            let state = Self::open_epoch_record(
                &protector,
                &partition_prefix,
                &namespace,
                &public_key,
                (max_read_size, max_supported_mode),
                EpochNum::new(epoch_num),
                record,
            )?;
            Some((EpochNum::new(epoch_num), state))
        } else {
            None
        };

        // Replay msgs to populate epoch caches. `init` returns a recovery that
        // yields every stored section from its first item.
        let mut epochs = BTreeMap::<EpochNum, EpochCache<V, P>>::new();
        while let Some(result) = msgs.next().await {
            let (section, _, _, record) = result?;
            let epoch = EpochNum::new(section);
            let event = Self::open_event_record(
                &protector,
                &partition_prefix,
                &namespace,
                &public_key,
                max_read_size,
                epoch,
                &record,
            )?;
            let cache = epochs.entry(epoch).or_default();
            match event {
                Event::Dealing(dealer, pub_msg, priv_msg) => {
                    cache.dealings.insert(dealer, (pub_msg, priv_msg));
                }
                Event::Ack(player, ack) => {
                    cache.acks.insert(player, ack);
                }
                Event::Log(dealer, log) => {
                    cache.logs.insert(dealer, log);
                }
                Event::DealerFinalized(log) => {
                    cache.finalized_log.get_or_insert(log);
                }
            }
        }
        let msgs = msgs.finish()?;

        Ok(Self {
            context,
            protector,
            partition_prefix,
            namespace,
            public_key,
            states: Some(states),
            reconciliation: Some(reconciliation),
            msgs: Some(msgs),
            current,
            epochs,
        })
    }

    fn associated_data(
        partition_prefix: &str,
        namespace: &[u8],
        public_key: &P,
        kind: u8,
        epoch: EpochNum,
    ) -> Vec<u8> {
        fn append_bytes(out: &mut Vec<u8>, value: &[u8]) {
            out.extend_from_slice(&(value.len() as u64).to_be_bytes());
            out.extend_from_slice(value);
        }

        let public_key = public_key.encode();
        let mut ad = Vec::with_capacity(
            RECORD_AD_DOMAIN.len() + 1 + 8 + partition_prefix.len() + namespace.len() + public_key.len(),
        );
        append_bytes(&mut ad, RECORD_AD_DOMAIN);
        ad.push(kind);
        append_bytes(&mut ad, partition_prefix.as_bytes());
        append_bytes(&mut ad, namespace);
        append_bytes(&mut ad, &public_key);
        ad.extend_from_slice(&epoch.get().to_be_bytes());
        ad
    }

    fn open_epoch_record(
        protector: &StorageProtector,
        partition_prefix: &str,
        namespace: &[u8],
        public_key: &P,
        cfg: (NonZeroU32, ModeVersion),
        epoch: EpochNum,
        record: &SealedRecord,
    ) -> Result<Epoch<V, P>, Error> {
        let ad = Self::associated_data(
            partition_prefix,
            namespace,
            public_key,
            RECORD_KIND_EPOCH,
            epoch,
        );
        let plaintext = protector.open(record, &ad)?;
        let mut buf = commonware_codec::Copying(plaintext.as_ref());
        let state = Epoch::read_cfg(&mut buf, &cfg)?;
        if buf.has_remaining() {
            return Err(Error::TrailingBytes);
        }
        Ok(state)
    }

    fn open_event_record(
        protector: &StorageProtector,
        partition_prefix: &str,
        namespace: &[u8],
        public_key: &P,
        max_read_size: NonZeroU32,
        epoch: EpochNum,
        record: &SealedRecord,
    ) -> Result<Event<V, P>, Error> {
        let ad = Self::associated_data(
            partition_prefix,
            namespace,
            public_key,
            RECORD_KIND_EVENT,
            epoch,
        );
        let plaintext = protector.open(record, &ad)?;
        let mut buf = commonware_codec::Copying(plaintext.as_ref());
        let event = Event::read_cfg(&mut buf, &max_read_size)?;
        if buf.has_remaining() {
            return Err(Error::TrailingBytes);
        }
        Ok(event)
    }

    fn seal_record(
        &mut self,
        kind: u8,
        epoch: EpochNum,
        plaintext: &[u8],
    ) -> Result<SealedRecord, Error> {
        let mut nonce = [0u8; NONCE_SIZE];
        self.context.fill_bytes(&mut nonce);
        let ad = Self::associated_data(
            &self.partition_prefix,
            &self.namespace,
            &self.public_key,
            kind,
            epoch,
        );
        Ok(self.protector.seal(plaintext, &ad, nonce)?)
    }

    /// Returns all dealer messages received during the given epoch.
    pub fn dealings(&self, epoch: EpochNum) -> Vec<(P, DealerPubMsg<V>, DealerPrivMsg)> {
        self.epochs
            .get(&epoch)
            .map(|cache| {
                cache
                    .dealings
                    .iter()
                    .map(|(k, (v1, v2))| (k.clone(), v1.clone(), v2.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns all player acknowledgments received during the given epoch.
    pub fn acks(&self, epoch: EpochNum) -> Vec<(P, PlayerAck<P>)> {
        self.epochs
            .get(&epoch)
            .map(|cache| {
                cache
                    .acks
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns all finalized dealer logs for the given epoch.
    pub fn logs(&self, epoch: EpochNum) -> BTreeMap<P, DealerLog<V, P>> {
        self.epochs
            .get(&epoch)
            .map(|cache| cache.logs.clone())
            .unwrap_or_default()
    }

    /// Checks if a dealer has already submitted a log this epoch.
    pub fn has_log(&self, epoch: EpochNum, dealer: &P) -> bool {
        self.epochs
            .get(&epoch)
            .map(|cache| cache.logs.contains_key(dealer))
            .unwrap_or(false)
    }

    /// Returns our locally finalized signed dealer log for `epoch`, if persisted.
    pub fn finalized_log(&self, epoch: EpochNum) -> Option<SignedDealerLog<V, P>> {
        self.epochs
            .get(&epoch)
            .and_then(|cache| cache.finalized_log.clone())
    }

    /// Returns the current epoch state, if initialized.
    pub fn epoch(&self) -> Option<(EpochNum, Epoch<V, P>)> {
        self.current.as_ref().map(|(e, s)| (*e, s.clone()))
    }

    /// Return the durable authenticated-state reconciliation marker.
    pub fn reconciliation(&self) -> Option<Reconciliation> {
        self.reconciliation
            .as_ref()
            .and_then(|reconciliation| reconciliation.get(&RECONCILIATION_KEY).cloned())
    }

    /// Persist and sync an authenticated-state reconciliation phase.
    pub async fn set_reconciliation(
        &mut self,
        reconciliation: Reconciliation,
    ) -> Result<(), Error> {
        let mut store = self.reconciliation.take().ok_or(Error::StorageClosed)?;
        store.put(RECONCILIATION_KEY, reconciliation);
        self.reconciliation = Some(store.sync().await?);
        Ok(())
    }

    async fn persist_event(&mut self, section: u64, record: &SealedRecord) -> Result<(), Error> {
        let msgs = self.msgs.take().ok_or(Error::StorageClosed)?;
        let (msgs, _, _) = msgs.append(section, record).await?;
        self.msgs = Some(msgs.sync(section).await?);
        Ok(())
    }

    fn get_or_create_epoch(&mut self, epoch: EpochNum) -> &mut EpochCache<V, P> {
        self.epochs.entry(epoch).or_default()
    }

    /// Checks if a key exists in an epoch's cache using the provided accessor.
    fn has_cached<K: Ord, T>(
        &self,
        epoch: EpochNum,
        get_map: impl Fn(&EpochCache<V, P>) -> &BTreeMap<K, T>,
        key: &K,
    ) -> bool {
        self.epochs
            .get(&epoch)
            .is_some_and(|cache| get_map(cache).contains_key(key))
    }

    /// Persists a dealer message for crash recovery.
    /// Returns false if the dealing was already stored.
    pub async fn append_dealing(
        &mut self,
        epoch: EpochNum,
        dealer: P,
        pub_msg: DealerPubMsg<V>,
        priv_msg: DealerPrivMsg,
    ) -> Result<bool, Error> {
        // Check if already stored
        if self.has_cached(epoch, |c| &c.dealings, &dealer) {
            return Ok(false);
        }

        // Persist to journal
        let section = epoch.get();
        let event = Event::Dealing(dealer.clone(), pub_msg.clone(), priv_msg.clone());
        let record = self.seal_record(RECORD_KIND_EVENT, epoch, &event.encode())?;
        self.persist_event(section, &record).await?;

        // Update in-memory cache
        self.get_or_create_epoch(epoch)
            .dealings
            .insert(dealer, (pub_msg, priv_msg));
        Ok(true)
    }

    /// Persists a player acknowledgment we received (as a dealer) for crash recovery.
    ///
    /// Returns false if this same ack is already stored. A different ack for the player
    /// replaces it. Journal replay keeps the latest record, which is also what the dealer
    /// view has accepted.
    pub async fn append_ack(
        &mut self,
        epoch: EpochNum,
        player: P,
        ack: PlayerAck<P>,
    ) -> Result<bool, Error> {
        if self
            .epochs
            .get(&epoch)
            .and_then(|cache| cache.acks.get(&player))
            == Some(&ack)
        {
            return Ok(false);
        }

        // Persist to journal
        let section = epoch.get();
        let event: Event<V, P> = Event::Ack(player.clone(), ack.clone());
        let record = self.seal_record(RECORD_KIND_EVENT, epoch, &event.encode())?;
        self.persist_event(section, &record).await?;

        // Update in-memory cache
        self.get_or_create_epoch(epoch).acks.insert(player, ack);
        Ok(true)
    }

    /// Persists a finalized dealer log.
    /// Returns false if the log was already stored.
    pub async fn append_log(
        &mut self,
        epoch: EpochNum,
        dealer: P,
        log: DealerLog<V, P>,
    ) -> Result<bool, Error> {
        // Check if already stored
        if self.has_cached(epoch, |c| &c.logs, &dealer) {
            return Ok(false);
        }

        // Persist to journal
        let section = epoch.get();
        let event = Event::Log(dealer.clone(), log.clone());
        let record = self.seal_record(RECORD_KIND_EVENT, epoch, &event.encode())?;
        self.persist_event(section, &record).await?;

        // Update in-memory cache
        self.get_or_create_epoch(epoch).logs.insert(dealer, log);
        Ok(true)
    }

    /// Persists our own finalized signed dealer log so restarts cannot sign a
    /// conflicting log if late acks arrive before block inclusion.
    pub async fn append_finalized_log(
        &mut self,
        epoch: EpochNum,
        log: SignedDealerLog<V, P>,
    ) -> Result<bool, Error> {
        if self.finalized_log(epoch).is_some() {
            return Ok(false);
        }

        let section = epoch.get();
        let event = Event::DealerFinalized(log.clone());
        let record = self.seal_record(RECORD_KIND_EVENT, epoch, &event.encode())?;
        self.persist_event(section, &record).await?;

        self.get_or_create_epoch(epoch).finalized_log = Some(log);
        Ok(true)
    }

    /// Persists epoch state.
    pub async fn set_epoch(&mut self, epoch: EpochNum, state: Epoch<V, P>) -> Result<(), Error> {
        // Persist to metadata using epoch number as key
        let epoch_key = epoch.get();
        let record = self.seal_record(RECORD_KIND_EPOCH, epoch, &state.encode())?;
        let mut states = self.states.take().ok_or(Error::StorageClosed)?;
        if states.put(epoch_key, record).is_some() {
            warn!(%epoch, "overwriting existing epoch state");
        }
        self.states = Some(states.sync().await?);

        // Update in-memory state
        self.current = Some((epoch, state));
        Ok(())
    }

    /// Removes all data from epochs older than `min`.
    pub async fn prune(&mut self, min: EpochNum) -> Result<(), Error> {
        let min_epoch = min.get();

        // Prune msgs journal
        let msgs = self.msgs.take().ok_or(Error::StorageClosed)?;
        let (msgs, _) = msgs.prune(min_epoch).await?;
        self.msgs = Some(msgs);

        // Prune states metadata - remove all epochs < min
        let mut states = self.states.take().ok_or(Error::StorageClosed)?;
        states.retain(|&epoch_key, _| epoch_key >= min_epoch);
        self.states = Some(states.sync().await?);

        // Remove old epoch caches
        self.epochs.retain(|&epoch, _| epoch >= min);
        Ok(())
    }

    /// Drops the journal handle so tests can observe [`Error::StorageClosed`].
    #[cfg(test)]
    pub(crate) fn close_msgs(&mut self) {
        self.msgs = None;
    }

    /// Drops the epoch metadata handle so tests can observe [`Error::StorageClosed`].
    #[cfg(test)]
    pub(crate) fn close_states(&mut self) {
        self.states = None;
    }

    /// Drops the reconciliation handle so tests can observe [`Error::StorageClosed`].
    #[cfg(test)]
    pub(crate) fn close_reconciliation(&mut self) {
        self.reconciliation = None;
    }

    /// Seals and journals caller-supplied event bytes.
    ///
    /// Recovery tests use this to persist a record that decrypts but does not decode.
    #[cfg(test)]
    pub(crate) async fn append_plaintext_event(
        &mut self,
        epoch: EpochNum,
        plaintext: &[u8],
    ) -> Result<(), Error> {
        let record = self.seal_record(RECORD_KIND_EVENT, epoch, plaintext)?;
        self.persist_event(epoch.get(), &record).await
    }

    /// Create a Dealer for the given epoch, replaying any stored acks.
    /// Returns None if we've already submitted a log this epoch.
    pub fn create_dealer<C: Signer<PublicKey = P>, M: Faults>(
        &self,
        epoch: EpochNum,
        signer: C,
        round_info: Info<V, P>,
        share: Option<Share>,
        rng_seed: Summary,
    ) -> Option<Dealer<V, C>> {
        // If we've already observed our log in a finalized block, there is nothing more to do!
        if self.has_log(epoch, &signer.public_key()) {
            return None;
        }

        // Start a new dealer
        let (mut crypto_dealer, pub_msg, priv_msgs) = CryptoDealer::start::<M>(
            Transcript::resume(rng_seed, Version::V0).noise(b"dealer-rng"),
            round_info,
            signer,
            share,
        )
        .expect("should be able to create dealer");

        // If we already finalized and persisted our signed log before a crash, restore it
        // verbatim and keep `dealer: None` so late acks cannot produce a conflicting log.
        if let Some(finalized) = self.finalized_log(epoch) {
            return Some(Dealer {
                dealer: None,
                pub_msg,
                unsent: BTreeMap::new(),
                finalized: Some(finalized),
            });
        }

        // Replay stored acks
        let mut unsent: BTreeMap<P, DealerPrivMsg> = priv_msgs.into_iter().collect();
        for (player, ack) in self.acks(epoch) {
            if unsent.contains_key(&player)
                && crypto_dealer
                    .receive_player_ack(player.clone(), ack)
                    .is_ok()
            {
                unsent.remove(&player);
                debug!(?epoch, ?player, "replayed player ack");
            }
        }

        Some(Dealer::new(Some(crypto_dealer), pub_msg, unsent))
    }

    /// Create a Player for the given epoch by resuming from persisted state.
    pub fn create_player<C: Signer<PublicKey = P>, M: Faults>(
        &self,
        epoch: EpochNum,
        signer: C,
        round_info: Info<V, P>,
    ) -> Result<Player<V, C>, CreatePlayerError> {
        let logs = self.logs(epoch);
        let dealings = self.dealings(epoch);
        let (crypto_player, acks) =
            CryptoPlayer::resume::<M>(round_info, signer, &logs, dealings).map_err(|err| {
                if matches!(
                    err,
                    commonware_cryptography::bls12381::dkg::feldman_desmedt::Error::MissingPlayerDealing
                ) {
                    CreatePlayerError::MissingPlayerDealing
                } else {
                    CreatePlayerError::Crypto(err)
                }
            })?;
        for dealer in acks.keys() {
            debug!(?epoch, ?dealer, "restored committed dealer message");
        }

        Ok(Player {
            player: crypto_player,
            acks,
            unpersisted: BTreeMap::new(),
        })
    }
}

/// Internal state for a dealer in the current round.
pub struct Dealer<V: Variant, C: Signer> {
    dealer: Option<CryptoDealer<V, C>>,
    pub_msg: DealerPubMsg<V>,
    unsent: BTreeMap<C::PublicKey, DealerPrivMsg>,
    finalized: Option<SignedDealerLog<V, C::PublicKey>>,
}

impl<V: Variant, C: Signer> Dealer<V, C> {
    pub const fn new(
        dealer: Option<CryptoDealer<V, C>>,
        pub_msg: DealerPubMsg<V>,
        unsent: BTreeMap<C::PublicKey, DealerPrivMsg>,
    ) -> Self {
        Self {
            dealer,
            pub_msg,
            unsent,
            finalized: None,
        }
    }

    /// Handle an incoming ack from a player.
    ///
    /// If the ack is valid and new, persists it to storage.
    /// Returns true if the ack was successfully processed.
    pub async fn handle<E>(
        &mut self,
        storage: &mut Storage<E, V, C::PublicKey>,
        epoch: EpochNum,
        player: C::PublicKey,
        ack: PlayerAck<C::PublicKey>,
    ) -> bool
    where
        E: Clock + RuntimeStorage + Metrics + CryptoRng,
    {
        if !self.unsent.contains_key(&player) {
            return false;
        }
        // Finalize takes the dealer view and leaves `unsent` populated. A late ack must not
        // be journaled: restart replays every stored ack into a new dealer and can sign a
        // different log than the one this process already produced.
        let Some(dealer) = self.dealer.as_mut() else {
            return false;
        };
        // Rejection leaves the dealer unchanged. Journaling it would keep this player's slot,
        // so recovery would skip it while a later valid ack could be applied only in memory.
        if dealer
            .receive_player_ack(player.clone(), ack.clone())
            .is_err()
        {
            return false;
        }
        // The view now records the ack and cannot drop just that player. Persist before
        // reporting success. A failed fsync drops the whole view so finalize cannot sign a
        // log the journal does not contain.
        match storage.append_ack(epoch, player.clone(), ack).await {
            Ok(true) | Ok(false) => {
                self.unsent.remove(&player);
                true
            }
            Err(err) => {
                error!(?epoch, ?player, %err, "failed to persist DKG ack");
                self.dealer = None;
                false
            }
        }
    }

    /// Finalize the dealer, persist the signed log so restarts cannot equivocate,
    /// and cache it for inclusion in a block.
    pub async fn finalize<E, M>(
        &mut self,
        storage: &mut Storage<E, V, C::PublicKey>,
        epoch: EpochNum,
    ) -> Result<(), Error>
    where
        E: Clock + RuntimeStorage + Metrics + CryptoRng,
        M: Faults,
    {
        if self.finalized.is_some() {
            return Ok(());
        }

        // Even after the finalized_log is taken, we won't attempt to finalize again
        // because the dealer will be None.
        if let Some(dealer) = self.dealer.take() {
            let log = dealer.finalize::<M>();
            storage.append_finalized_log(epoch, log.clone()).await?;
            self.finalized = Some(log);
        }
        Ok(())
    }

    /// Returns a clone of the finalized log if it exists.
    pub fn finalized(&self) -> Option<SignedDealerLog<V, C::PublicKey>> {
        self.finalized.clone()
    }

    /// Takes and returns the finalized log, leaving None in its place.
    pub const fn take_finalized(&mut self) -> Option<SignedDealerLog<V, C::PublicKey>> {
        self.finalized.take()
    }

    /// Returns shares to distribute to players.
    ///
    /// Returns an iterator of (player, pub_msg, priv_msg) tuples for each player
    /// that hasn't yet acknowledged their share.
    pub fn shares_to_distribute(
        &self,
    ) -> impl Iterator<Item = (C::PublicKey, DealerPubMsg<V>, DealerPrivMsg)> + '_ {
        self.unsent
            .iter()
            .map(|(player, priv_msg)| (player.clone(), self.pub_msg.clone(), priv_msg.clone()))
    }
}

/// Unpersisted dealing and ack awaiting retry after a transient storage failure.
type PendingDealing<V, P> = (DealerPubMsg<V>, DealerPrivMsg, PlayerAck<P>);

/// Internal state for a player in the current round.
pub struct Player<V: Variant, C: Signer> {
    player: CryptoPlayer<V, C>,
    /// Acks we've generated and durably persisted, keyed by dealer. Once we generate
    /// an ack for a dealer, we will not generate a different one (to avoid conflicting votes).
    acks: BTreeMap<C::PublicKey, PlayerAck<C::PublicKey>>,
    /// Dealings already committed inside `self.player` whose journal write failed.
    /// Retried on redelivery so a transient storage error never permanently drops the ack.
    unpersisted: BTreeMap<C::PublicKey, PendingDealing<V, C::PublicKey>>,
}

/// Public DKG output together with this player's secret share.
type PlayerOutput<V, P> = (Output<V, P>, Share);

impl<V: Variant, C: Signer> Player<V, C> {
    /// Handle an incoming dealer message.
    ///
    /// If this is a new valid dealer message, persists it to storage before returning.
    pub async fn handle<E, M>(
        &mut self,
        storage: &mut Storage<E, V, C::PublicKey>,
        epoch: EpochNum,
        dealer: C::PublicKey,
        pub_msg: DealerPubMsg<V>,
        priv_msg: DealerPrivMsg,
    ) -> Option<PlayerAck<C::PublicKey>>
    where
        E: Clock + RuntimeStorage + Metrics + CryptoRng,
        M: Faults,
    {
        // If we've already persisted and generated an ack, return the cached version.
        if let Some(ack) = self.acks.get(&dealer) {
            return Some(ack.clone());
        }

        // If a previous call committed the dealing in `self.player` but failed to persist it,
        // retry persisting that exact dealing before emitting the ack.
        if let Some((saved_pub, saved_priv, saved_ack)) = self.unpersisted.get(&dealer) {
            if let Err(err) = storage
                .append_dealing(epoch, dealer.clone(), saved_pub.clone(), saved_priv.clone())
                .await
            {
                error!(?epoch, ?dealer, %err, "failed to persist retried DKG dealing");
                return None;
            }
            let ack = saved_ack.clone();
            self.unpersisted.remove(&dealer);
            self.acks.insert(dealer, ack.clone());
            return Some(ack);
        }

        // Otherwise generate a new ack. `dealer_message` records the dealing in `self.player`
        // before we can persist it, so stash it in `self.unpersisted` if persistence fails.
        let Ok(Some(ack)) = self.player.dealer_message::<M>(
            dealer.clone(),
            pub_msg.clone(),
            priv_msg.clone(),
        ) else {
            return None;
        };
        if let Err(err) = storage
            .append_dealing(epoch, dealer.clone(), pub_msg.clone(), priv_msg.clone())
            .await
        {
            error!(?epoch, ?dealer, %err, "failed to persist DKG dealing");
            self.unpersisted.insert(dealer, (pub_msg, priv_msg, ack));
            return None;
        }
        self.acks.insert(dealer, ack.clone());
        Some(ack)
    }

    /// Finalize the player's participation in the DKG round.
    pub fn finalize<M: Faults>(
        self,
        rng: &mut impl CryptoRng,
        logs: Logs<V, C::PublicKey, M>,
        strategy: &impl Strategy,
    ) -> Result<PlayerOutput<V, C::PublicKey>, FinalizeError<C::PublicKey>>
    where
        C::PublicKey: BatchVerifier,
    {
        self.player.finalize::<M>(rng, logs, strategy)
    }
}
