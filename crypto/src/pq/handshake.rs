//! Epoch-aware p2p handshake.
//!
//! Classical epochs delegate to SAKE V1, so a peer that still runs
//! `commonware_stream::sake::Sake` accepts the bytes. Post-quantum epochs
//! authenticate with ML-DSA-65 and mix an X25519 shared secret with an
//! ML-KEM-768 shared secret in the transcript CUPS uses for its record keys.

use super::era::{accepts_era, dial_era, HandshakeEra};
use super::identity::{
    IdentityError, MlDsa65Public, MlDsa65Secret, MlDsa65Signature, ML_DSA_65_PUBLIC_BYTES,
    ML_DSA_65_SIGNATURE_BYTES,
};
use commonware_codec::{DecodeExt, DecodeFixed, Encode, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{
    ed25519,
    handshake::sake::{self, listen_end, listen_start, Ack, Context, Names, Syn},
    transcript::{Summary, Transcript},
    Signer,
};
use commonware_cryptography_curve25519::key_exchange::{PublicKey as X25519Public, SecretKey};
use commonware_math::algebra::Random;
use commonware_runtime::{Clock, Sink, Stream};
use commonware_stream::{
    cups::{self, Cups},
    sake::{self as stream_sake, Sake, X25519},
    utils::codec::{self, recv_frame, send_frame},
    Handshake, Upgrader,
};
use commonware_utils::{vec::NonEmptyVec, DurationExt, SystemTimeExt};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use rand_core::CryptoRng;
use std::{
    collections::HashMap,
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use zeroize::Zeroize;

/// ML-KEM-768 encapsulation key length, FIPS 203.
const ML_KEM_768_ENCAPSULATION_BYTES: usize = 1184;
/// ML-KEM-768 ciphertext length, FIPS 203.
const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1088;
/// ML-KEM-768 shared secret length, FIPS 203.
const ML_KEM_768_SHARED_BYTES: usize = 32;

const PROTOCOL_NAMESPACE: &[u8] = b"_NUNCHI_P2P_PQ_HANDSHAKE";
const SIGNING_NAMESPACE: &[u8] = b"_NUNCHI_P2P_PQ_SIGNATURE";
const CONFIRMATION_L2D: &[u8] = b"confirmation_l2d";
const CONFIRMATION_D2L: &[u8] = b"confirmation_d2l";
/// Mode byte committed under [`PROTOCOL_NAMESPACE`].
/// 1 = ML-DSA-65, ML-KEM-768, and X25519.
const MODE: u8 = 1;

/// How one connection authenticates.
///
/// [`HandshakeSuite::Classical`] is SAKE V1 with an Ed25519 key and X25519.
/// Discovery registers that suite for a peer named only by its Ed25519 key.
/// [`HandshakeSuite::Hybrid`] authenticates with ML-DSA-65 and mixes X25519
/// with ML-KEM-768. A listener tells the two apart by the first frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeSuite {
    /// SAKE V1. The bytes match `commonware_stream::sake::Sake`.
    Classical,
    /// ML-DSA-65, ML-KEM-768, and X25519.
    Hybrid,
}

impl HandshakeSuite {
    const fn era(self) -> HandshakeEra {
        match self {
            Self::Classical => HandshakeEra::Classical,
            Self::Hybrid => HandshakeEra::PostQuantum,
        }
    }
}

/// Discovery registers this for a peer it knows only by an Ed25519 name.
///
/// That stays SAKE V1. A post-quantum epoch registers [`HandshakeSuite::Hybrid`]
/// with `track_suites` instead.
impl commonware_p2p::authenticated::Named<ed25519::PublicKey> for HandshakeSuite {
    fn named(_: &ed25519::PublicKey) -> Self {
        Self::Classical
    }
}

type RecordLayer = Cups<UpgradingHandshake, commonware_cryptography::ChaCha20Poly1305>;

/// CUPS record layer over [`UpgradingHandshake`].
///
/// The suite is [`HandshakeSuite`], so `track` keeps registering SAKE V1 for
/// peers named by an Ed25519 key.
#[derive(Clone)]
pub struct ValidatorCups {
    inner: RecordLayer,
}

impl ValidatorCups {
    /// Runs `handshake`, then CUPS V1 records sealed by ChaCha20-Poly1305.
    pub const fn new(handshake: UpgradingHandshake) -> Self {
        Self {
            inner: Cups::new(handshake, cups::Version::V1),
        }
    }

    /// Record the consensus epoch. Clones of this layer share it.
    pub fn observe_epoch(&self, epoch: u64) {
        self.inner.handshake.observe_epoch(epoch);
    }
}

/// SAKE V1 record layer used by nodes that have not scheduled an upgrade.
pub fn classical_cups(signer: ed25519::PrivateKey) -> ValidatorCups {
    ValidatorCups::new(UpgradingHandshake::classical(signer))
}

fn cups_suite(suite: HandshakeSuite) -> cups::Suite<HandshakeSuite> {
    cups::Suite {
        handshake: suite,
        version: None,
    }
}

impl Upgrader for ValidatorCups {
    const MAX_SIZE: u32 = <RecordLayer as Upgrader>::MAX_SIZE;

    type Name = ed25519::PublicKey;
    type Suite = HandshakeSuite;
    type Error = Error;
    type Sender<I: Stream, O: Sink> = <RecordLayer as Upgrader>::Sender<I, O>;
    type Receiver<I: Stream, O: Sink> = <RecordLayer as Upgrader>::Receiver<I, O>;

    fn name(&self) -> Self::Name {
        self.inner.name()
    }

    async fn dial<E, I, O>(
        self,
        context: E,
        namespace: &[u8],
        max_message_size: u32,
        peer: Self::Name,
        suite: Self::Suite,
        stream: I,
        sink: O,
    ) -> Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        self.inner
            .dial(
                context,
                namespace,
                max_message_size,
                peer,
                cups_suite(suite),
                stream,
                sink,
            )
            .await
    }

    async fn listen<E, I, O, B, F>(
        self,
        context: E,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<(Self::Name, Self::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::Name) -> F + Send,
        F: Future<Output = Option<NonEmptyVec<Self::Suite>>> + Send,
    {
        let (peer, suite, sender, receiver) = self
            .inner
            .listen(
                context,
                namespace,
                max_message_size,
                |name| {
                    let accepted = bouncer(name);
                    async move {
                        let accepted = accepted.await?;
                        let suites = accepted
                            .into_iter()
                            .map(cups_suite)
                            .collect::<Vec<_>>();
                        NonEmptyVec::try_from(suites).ok()
                    }
                },
                stream,
                sink,
            )
            .await?;
        Ok((peer, suite.handshake, sender, receiver))
    }
}

impl commonware_p2p::authenticated::discovery::Upgrader for ValidatorCups {
    fn sign(
        &self,
        namespace: &[u8],
        message: &[u8],
    ) -> <ed25519::PublicKey as commonware_cryptography::Verifier>::Signature {
        commonware_p2p::authenticated::discovery::Upgrader::sign(&self.inner, namespace, message)
    }
}

/// Failure of an [`UpgradingHandshake`] attempt.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("classical handshake: {0}")]
    Classical(#[from] commonware_stream::sake::Error),
    #[error("sake: {0}")]
    Sake(#[source] commonware_cryptography::handshake::sake::Error),
    #[error("frame: {0}")]
    Frame(#[from] codec::Error),
    #[error("decode: {0}")]
    Codec(#[from] commonware_codec::Error),
    #[error("identity: {0}")]
    Identity(#[from] IdentityError),
    #[error("peer has no ml-dsa-65 key")]
    UnknownPeer,
    #[error("this handshake has no ml-dsa-65 key")]
    MissingIdentity,
    #[error("peer offered a handshake era this epoch does not accept")]
    EraRejected,
    #[error("ml-dsa-65 signature did not verify")]
    InvalidSignature,
    #[error("x25519 exchange was not contributory")]
    InvalidEphemeralKey,
    #[error("ml-kem-768 encapsulation key was rejected")]
    InvalidEncapsulationKey,
    #[error("ml-kem-768 decapsulation failed")]
    DecapsulationFailed,
    #[error("key confirmation did not match")]
    InvalidConfirmation,
    #[error("peer timestamp {0} is outside the accepted window")]
    InvalidTimestamp(u64),
    #[error("randomness source failed")]
    Rng,
}

/// Handshake that dials [`dial_era`] for the epoch stored by [`Self::observe_epoch`].
///
/// A configured upgrade accepts the hybrid suite at every epoch, so a peer
/// that has already upgraded can dial a node still sitting at epoch 0. SAKE
/// is accepted through the upgrade epoch and refused after it.
#[derive(Clone)]
pub struct UpgradingHandshake {
    signer: ed25519::PrivateKey,
    ml_dsa: Option<MlDsa65Secret>,
    peers: Arc<HashMap<ed25519::PublicKey, MlDsa65Public>>,
    upgrade_epoch: u64,
    epoch: Arc<AtomicU64>,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
}

impl core::fmt::Debug for UpgradingHandshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UpgradingHandshake")
            .field("public_key", &self.signer.public_key())
            .field("upgrade_epoch", &self.upgrade_epoch)
            .field("epoch", &self.epoch.load(Ordering::Acquire))
            .finish()
    }
}

impl UpgradingHandshake {
    /// SAKE V1 until a caller adds a post-quantum identity.
    ///
    /// The synchrony window matches the coins and bridge chain nodes: five
    /// seconds of future drift and ten seconds of age.
    pub fn classical(signer: ed25519::PrivateKey) -> Self {
        Self {
            signer,
            ml_dsa: None,
            peers: Arc::new(HashMap::new()),
            upgrade_epoch: u64::MAX,
            epoch: Arc::new(AtomicU64::new(0)),
            synchrony_bound: Duration::from_secs(5),
            max_handshake_age: Duration::from_secs(10),
        }
    }

    /// Classical SAKE before `upgrade_epoch`, then the hybrid handshake.
    ///
    /// `peers` maps each Ed25519 peer name to the ML-DSA-65 key that peer
    /// signs the post-quantum handshake with. The local `ml_dsa` key is the
    /// one those peers expect for [`ed25519::PrivateKey::public_key`].
    pub fn post_quantum(
        signer: ed25519::PrivateKey,
        ml_dsa: MlDsa65Secret,
        peers: HashMap<ed25519::PublicKey, MlDsa65Public>,
        upgrade_epoch: u64,
    ) -> Self {
        Self {
            signer,
            ml_dsa: Some(ml_dsa),
            peers: Arc::new(peers),
            upgrade_epoch,
            epoch: Arc::new(AtomicU64::new(0)),
            synchrony_bound: Duration::from_secs(5),
            max_handshake_age: Duration::from_secs(10),
        }
    }

    /// Record the consensus epoch this process has entered.
    ///
    /// Clones share the epoch. A node that never calls this stays at epoch 0.
    /// With an upgrade configured, that epoch still accepts a hybrid dial.
    pub fn observe_epoch(&self, epoch: u64) {
        self.epoch.store(epoch, Ordering::Release);
    }

    /// Epoch currently selected for new handshakes.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Era this node dials at the epoch recorded by [`Self::observe_epoch`].
    pub fn current_era(&self) -> HandshakeEra {
        dial_era(self.epoch(), self.upgrade_epoch)
    }

    pub(crate) fn accepts(&self, offered: HandshakeEra) -> bool {
        accepts_era(self.epoch(), self.upgrade_epoch, offered)
    }

    fn sake(&self) -> Sake<ed25519::PrivateKey> {
        Sake {
            name: self.signer.public_key(),
            signer: self.signer.clone(),
            kem: X25519,
            synchrony_bound: self.synchrony_bound,
            max_handshake_age: self.max_handshake_age,
            version: sake::Version::V1,
        }
    }

    fn timestamp_window(&self, now: u64) -> core::ops::Range<u64> {
        now.saturating_sub(self.max_handshake_age.as_millis_u64())
            ..now.saturating_add(self.synchrony_bound.as_millis_u64())
    }
}

impl commonware_p2p::authenticated::discovery::Handshake for UpgradingHandshake {
    fn sign(
        &self,
        namespace: &[u8],
        message: &[u8],
    ) -> <ed25519::PublicKey as commonware_cryptography::Verifier>::Signature {
        self.signer.sign(namespace, message)
    }
}

fn keyed_suite() -> stream_sake::Suite<ed25519::PublicKey> {
    stream_sake::Suite::Keyed {
        version: Some(sake::Version::V1),
    }
}

impl Handshake for UpgradingHandshake {
    type Name = ed25519::PublicKey;
    type Suite = HandshakeSuite;
    type Error = Error;

    fn name(&self) -> Self::Name {
        self.signer.public_key()
    }

    async fn dial<E, I, O>(
        self,
        context: E,
        namespace: &[u8],
        peer: Self::Name,
        suite: Self::Suite,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<Transcript, Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        if !self.accepts(suite.era()) {
            return Err(Error::EraRejected);
        }
        match suite {
            HandshakeSuite::Classical => Ok(self
                .sake()
                .dial(context, namespace, peer, keyed_suite(), stream, sink)
                .await?),
            HandshakeSuite::Hybrid => dial_pq(self, context, namespace, peer, stream, sink).await,
        }
    }

    async fn listen<E, I, O, B, F, T>(
        self,
        mut context: E,
        namespace: &[u8],
        bouncer: B,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(Self::Name, Self::Suite, T, Transcript), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::Name) -> F + Send,
        F: Future<Output = Option<NonEmptyVec<(Self::Suite, T)>>> + Send,
        T: Send,
    {
        // A classical-only handshake is SAKE, including the prelude. Branching
        // below is only required once a post-quantum era can be offered.
        if self.ml_dsa.is_none() {
            let (peer, _, value, transcript) = self
                .sake()
                .listen(
                    context,
                    namespace,
                    |name| {
                        let accepted = bouncer(name);
                        async move {
                            let accepted = accepted.await?;
                            let classical = accepted
                                .into_iter()
                                .filter_map(|(suite, value)| match suite {
                                    HandshakeSuite::Classical => Some((keyed_suite(), value)),
                                    HandshakeSuite::Hybrid => None,
                                })
                                .collect::<Vec<_>>();
                            NonEmptyVec::try_from(classical).ok()
                        }
                    },
                    stream,
                    sink,
                )
                .await?;
            return Ok((peer, HandshakeSuite::Classical, value, transcript));
        }

        let peer = recv_fixed::<ed25519::PublicKey, _>(stream).await?;
        let Some(accepted) = bouncer(peer.clone()).await else {
            return Err(
                commonware_stream::sake::Error::PeerRejected(peer.encode().to_vec()).into(),
            );
        };

        let frame = recv_frame(stream, frame_limit(PqSyn::SIZE)).await?;
        let len = bytes::Buf::remaining(&frame);
        if len == Syn::<ed25519::Signature>::SIZE {
            let Some(value) = value_for(accepted, HandshakeSuite::Classical) else {
                return Err(Error::EraRejected);
            };
            if !self.accepts(HandshakeEra::Classical) {
                return Err(Error::EraRejected);
            }
            let syn = Syn::<ed25519::Signature>::decode(frame)?;
            let transcript =
                finish_classical_listen(self, context, namespace, peer.clone(), syn, stream, sink)
                    .await?;
            return Ok((peer, HandshakeSuite::Classical, value, transcript));
        }
        if len == PqSyn::SIZE {
            let Some(value) = value_for(accepted, HandshakeSuite::Hybrid) else {
                return Err(Error::EraRejected);
            };
            if !self.accepts(HandshakeEra::PostQuantum) {
                return Err(Error::EraRejected);
            }
            let syn = PqSyn::decode(frame)?;
            let transcript =
                finish_pq_listen(self, &mut context, namespace, peer.clone(), syn, stream, sink)
                    .await?;
            return Ok((peer, HandshakeSuite::Hybrid, value, transcript));
        }
        Err(Error::EraRejected)
    }
}

fn value_for<T>(accepted: NonEmptyVec<(HandshakeSuite, T)>, wanted: HandshakeSuite) -> Option<T> {
    accepted.into_iter().find_map(|(suite, value)| {
        if suite == wanted {
            Some(value)
        } else {
            None
        }
    })
}

async fn finish_classical_listen<E, I, O>(
    handshake: UpgradingHandshake,
    context: E,
    namespace: &[u8],
    peer: ed25519::PublicKey,
    syn: Syn<ed25519::Signature>,
    stream: &mut I,
    sink: &mut O,
) -> Result<Transcript, Error>
where
    E: Clock + CryptoRng,
    I: Stream,
    O: Sink,
{
    let now = context.current().epoch().as_millis_u64();
    let dialer = peer.encode();
    let listener = handshake.signer.public_key().encode();
    let names = Names::listening(listener.as_ref(), dialer.as_ref());
    let ctx = Context::new(
        namespace,
        now,
        handshake.timestamp_window(now),
        handshake.signer.clone(),
        peer.clone(),
        sake::Version::V1,
        names,
    );
    let (state, syn_ack) = listen_start(context, ctx, syn).map_err(Error::Sake)?;
    send_fixed(sink, &syn_ack).await?;
    let ack = recv_fixed::<Ack, _>(stream).await?;
    listen_end(state, ack).map_err(Error::Sake)
}

async fn dial_pq<E, I, O>(
    handshake: UpgradingHandshake,
    mut context: E,
    namespace: &[u8],
    peer: ed25519::PublicKey,
    stream: &mut I,
    sink: &mut O,
) -> Result<Transcript, Error>
where
    E: Clock + CryptoRng,
    I: Stream,
    O: Sink,
{
    let secret = handshake.ml_dsa.clone().ok_or(Error::MissingIdentity)?;
    let peer_ml_dsa = handshake
        .peers
        .get(&peer)
        .cloned()
        .ok_or(Error::UnknownPeer)?;
    send_fixed(sink, &handshake.signer.public_key()).await?;

    let now = context.current().epoch().as_millis_u64();
    let (x_secret, x_public) = ephemeral_x25519(&mut context)?;
    let (kem_secret, kem_public) = ephemeral_kem(&mut context)?;
    let kem_public_bytes = encapsulation_bytes(&kem_public)?;
    let x_public_bytes = x25519_bytes(&x_public);
    let ml_dsa_bytes = secret.public_key().to_bytes();

    let mut transcript = pq_transcript(namespace);
    commit_dialer(
        &mut transcript,
        now,
        &peer,
        &handshake.signer.public_key(),
        &x_public_bytes,
        &kem_public_bytes,
        &ml_dsa_bytes,
    );
    let signature = sign_transcript(&secret, &transcript)?;
    send_fixed(
        sink,
        &PqSyn {
            time_ms: now,
            x25519: x_public_bytes,
            encapsulation_key: kem_public_bytes,
            ml_dsa: ml_dsa_bytes,
            signature: signature.to_bytes(),
        },
    )
    .await?;

    let syn_ack = recv_fixed::<PqSynAck, _>(stream).await?;
    if !handshake.timestamp_window(now).contains(&syn_ack.time_ms) {
        return Err(Error::InvalidTimestamp(syn_ack.time_ms));
    }
    let listener_ml_dsa = MlDsa65Public::from_bytes(&syn_ack.ml_dsa)?;
    if listener_ml_dsa != peer_ml_dsa {
        return Err(Error::InvalidSignature);
    }
    commit_listener(
        &mut transcript,
        syn_ack.time_ms,
        &syn_ack.x25519,
        &syn_ack.ciphertext,
        &syn_ack.ml_dsa,
    );
    if !verify_transcript(&listener_ml_dsa, &transcript, &syn_ack.signature)? {
        return Err(Error::InvalidSignature);
    }

    let x_shared = x_secret
        .exchange(&x25519_public(&syn_ack.x25519)?)
        .ok_or(Error::InvalidEphemeralKey)?;
    let kem_shared = decapsulate(&kem_secret, &syn_ack.ciphertext)?;
    let mut x_copy = *x_shared.as_bytes();
    let mut kem_copy = kem_shared;
    mix_secrets(&mut transcript, &x_copy, &kem_copy);
    x_copy.zeroize();
    kem_copy.zeroize();
    let confirmation_l2d = transcript.fork(CONFIRMATION_L2D).summarize();
    let confirmation_d2l = transcript.fork(CONFIRMATION_D2L).summarize();
    if syn_ack.confirmation != confirmation_l2d {
        return Err(Error::InvalidConfirmation);
    }
    send_fixed(
        sink,
        &PqAck {
            confirmation: confirmation_d2l,
        },
    )
    .await?;
    Ok(transcript)
}

async fn finish_pq_listen<E, I, O>(
    handshake: UpgradingHandshake,
    context: &mut E,
    namespace: &[u8],
    peer: ed25519::PublicKey,
    syn: PqSyn,
    stream: &mut I,
    sink: &mut O,
) -> Result<Transcript, Error>
where
    E: Clock + CryptoRng,
    I: Stream,
    O: Sink,
{
    let secret = handshake.ml_dsa.clone().ok_or(Error::MissingIdentity)?;
    let expected = handshake
        .peers
        .get(&peer)
        .cloned()
        .ok_or(Error::UnknownPeer)?;
    let dialer_ml_dsa = MlDsa65Public::from_bytes(&syn.ml_dsa)?;
    if dialer_ml_dsa != expected {
        return Err(Error::InvalidSignature);
    }

    let now = context.current().epoch().as_millis_u64();
    if !handshake.timestamp_window(now).contains(&syn.time_ms) {
        return Err(Error::InvalidTimestamp(syn.time_ms));
    }
    let mut transcript = pq_transcript(namespace);
    commit_dialer(
        &mut transcript,
        syn.time_ms,
        &handshake.signer.public_key(),
        &peer,
        &syn.x25519,
        &syn.encapsulation_key,
        &syn.ml_dsa,
    );
    if !verify_transcript(&dialer_ml_dsa, &transcript, &syn.signature)? {
        return Err(Error::InvalidSignature);
    }

    let (x_secret, x_public) = ephemeral_x25519(context)?;
    let x_public_bytes = x25519_bytes(&x_public);
    let (ciphertext, kem_shared) = encapsulate(context, &syn.encapsulation_key)?;
    let ml_dsa_bytes = secret.public_key().to_bytes();
    commit_listener(
        &mut transcript,
        now,
        &x_public_bytes,
        &ciphertext,
        &ml_dsa_bytes,
    );
    let signature = sign_transcript(&secret, &transcript)?;

    let x_shared = x_secret
        .exchange(&x25519_public(&syn.x25519)?)
        .ok_or(Error::InvalidEphemeralKey)?;
    let mut x_copy = *x_shared.as_bytes();
    let mut kem_copy = kem_shared;
    mix_secrets(&mut transcript, &x_copy, &kem_copy);
    x_copy.zeroize();
    kem_copy.zeroize();
    let confirmation_l2d = transcript.fork(CONFIRMATION_L2D).summarize();
    let confirmation_d2l = transcript.fork(CONFIRMATION_D2L).summarize();
    send_fixed(
        sink,
        &PqSynAck {
            time_ms: now,
            x25519: x_public_bytes,
            ciphertext,
            ml_dsa: ml_dsa_bytes,
            signature: signature.to_bytes(),
            confirmation: confirmation_l2d,
        },
    )
    .await?;
    let ack = recv_fixed::<PqAck, _>(stream).await?;
    if ack.confirmation != confirmation_d2l {
        return Err(Error::InvalidConfirmation);
    }
    Ok(transcript)
}

fn pq_transcript(namespace: &[u8]) -> Transcript {
    let mut transcript =
        Transcript::new(namespace, commonware_cryptography::transcript::Version::V1)
            .fork(PROTOCOL_NAMESPACE);
    transcript.commit([MODE].as_slice());
    transcript
}

fn commit_dialer(
    transcript: &mut Transcript,
    time_ms: u64,
    listener: &ed25519::PublicKey,
    dialer: &ed25519::PublicKey,
    x25519: &[u8; 32],
    encapsulation_key: &[u8; ML_KEM_768_ENCAPSULATION_BYTES],
    ml_dsa: &[u8; ML_DSA_65_PUBLIC_BYTES],
) {
    transcript
        .commit(time_ms.encode())
        .commit(listener.encode())
        .commit(dialer.encode())
        .commit(x25519.as_slice())
        .commit(encapsulation_key.as_slice())
        .commit(ml_dsa.as_slice());
}

fn commit_listener(
    transcript: &mut Transcript,
    time_ms: u64,
    x25519: &[u8; 32],
    ciphertext: &[u8; ML_KEM_768_CIPHERTEXT_BYTES],
    ml_dsa: &[u8; ML_DSA_65_PUBLIC_BYTES],
) {
    transcript
        .commit(time_ms.encode())
        .commit(x25519.as_slice())
        .commit(ciphertext.as_slice())
        .commit(ml_dsa.as_slice());
}

fn mix_secrets(transcript: &mut Transcript, x25519: &[u8; 32], kem: &[u8; ML_KEM_768_SHARED_BYTES]) {
    transcript.commit(x25519.as_slice()).commit(kem.as_slice());
}

fn sign_transcript(
    secret: &MlDsa65Secret,
    transcript: &Transcript,
) -> Result<MlDsa65Signature, Error> {
    let summary = transcript.summarize().encode();
    Ok(secret.sign(SIGNING_NAMESPACE, summary.as_ref())?)
}

fn verify_transcript(
    public: &MlDsa65Public,
    transcript: &Transcript,
    signature: &[u8; ML_DSA_65_SIGNATURE_BYTES],
) -> Result<bool, Error> {
    let summary = transcript.summarize().encode();
    let signature = MlDsa65Signature::from_bytes(signature)?;
    Ok(public.verify(SIGNING_NAMESPACE, summary.as_ref(), &signature))
}

fn ephemeral_x25519(rng: &mut impl CryptoRng) -> Result<(SecretKey, X25519Public), Error> {
    let secret = SecretKey::random(&mut *rng);
    let public = secret.public_key();
    Ok((secret, public))
}

fn x25519_bytes(public: &X25519Public) -> [u8; 32] {
    let encoded = public.encode();
    let mut out = [0u8; 32];
    out.copy_from_slice(encoded.as_ref());
    out
}

fn x25519_public(bytes: &[u8; 32]) -> Result<X25519Public, Error> {
    X25519Public::decode_fixed(*bytes).map_err(Error::Codec)
}

fn ephemeral_kem(
    rng: &mut impl CryptoRng,
) -> Result<(DecapsulationKey<MlKem768>, EncapsulationKey<MlKem768>), Error> {
    let mut seed = [0u8; 64];
    rng.try_fill_bytes(&mut seed).map_err(|_| Error::Rng)?;
    let key = DecapsulationKey::<MlKem768>::from_seed(seed.as_slice().try_into().map_err(|_| Error::Rng)?);
    let public = key.encapsulation_key().clone();
    seed.zeroize();
    Ok((key, public))
}

fn encapsulation_bytes(
    key: &EncapsulationKey<MlKem768>,
) -> Result<[u8; ML_KEM_768_ENCAPSULATION_BYTES], Error> {
    use ml_kem::KeyExport;
    let encoded = key.to_bytes();
    let mut out = [0u8; ML_KEM_768_ENCAPSULATION_BYTES];
    let slice: &[u8] = encoded.as_ref();
    if slice.len() != out.len() {
        return Err(Error::InvalidEncapsulationKey);
    }
    out.copy_from_slice(slice);
    Ok(out)
}

fn encapsulate(
    rng: &mut impl CryptoRng,
    encapsulation_key: &[u8; ML_KEM_768_ENCAPSULATION_BYTES],
) -> Result<([u8; ML_KEM_768_CIPHERTEXT_BYTES], [u8; ML_KEM_768_SHARED_BYTES]), Error> {
    use ml_kem::Encapsulate;
    let key_bytes = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(encapsulation_key.as_slice())
        .map_err(|_| Error::InvalidEncapsulationKey)?;
    let key = EncapsulationKey::<MlKem768>::new(&key_bytes)
        .map_err(|_| Error::InvalidEncapsulationKey)?;
    let (ciphertext, shared) = key.encapsulate_with_rng(rng);
    Ok((copy_array(&ciphertext)?, copy_shared(&shared)?))
}

fn decapsulate(
    secret: &DecapsulationKey<MlKem768>,
    ciphertext: &[u8; ML_KEM_768_CIPHERTEXT_BYTES],
) -> Result<[u8; ML_KEM_768_SHARED_BYTES], Error> {
    use ml_kem::Decapsulate;
    let ciphertext = ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext.as_slice())
        .map_err(|_| Error::DecapsulationFailed)?;
    let shared = secret.decapsulate(&ciphertext);
    copy_shared(&shared)
}

fn copy_array<T>(value: &T) -> Result<[u8; ML_KEM_768_CIPHERTEXT_BYTES], Error>
where
    T: AsRef<[u8]>,
{
    let slice: &[u8] = value.as_ref();
    let mut out = [0u8; ML_KEM_768_CIPHERTEXT_BYTES];
    if slice.len() != out.len() {
        return Err(Error::DecapsulationFailed);
    }
    out.copy_from_slice(slice);
    Ok(out)
}

fn copy_shared<T>(value: &T) -> Result<[u8; ML_KEM_768_SHARED_BYTES], Error>
where
    T: AsRef<[u8]>,
{
    let slice: &[u8] = value.as_ref();
    let mut out = [0u8; ML_KEM_768_SHARED_BYTES];
    if slice.len() != out.len() {
        return Err(Error::DecapsulationFailed);
    }
    out.copy_from_slice(slice);
    Ok(out)
}

struct PqSyn {
    time_ms: u64,
    x25519: [u8; 32],
    encapsulation_key: [u8; ML_KEM_768_ENCAPSULATION_BYTES],
    ml_dsa: [u8; ML_DSA_65_PUBLIC_BYTES],
    signature: [u8; ML_DSA_65_SIGNATURE_BYTES],
}

impl FixedSize for PqSyn {
    const SIZE: usize = u64::SIZE
        + 32
        + ML_KEM_768_ENCAPSULATION_BYTES
        + ML_DSA_65_PUBLIC_BYTES
        + ML_DSA_65_SIGNATURE_BYTES;
}

impl Write for PqSyn {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.time_ms.write(buf);
        buf.put_slice(&self.x25519);
        buf.put_slice(&self.encapsulation_key);
        buf.put_slice(&self.ml_dsa);
        buf.put_slice(&self.signature);
    }
}

impl Read for PqSyn {
    type Cfg = ();

    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            time_ms: u64::read(buf)?,
            x25519: read_array(buf)?,
            encapsulation_key: read_array(buf)?,
            ml_dsa: read_array(buf)?,
            signature: read_array(buf)?,
        })
    }
}

struct PqAck {
    confirmation: Summary,
}

impl FixedSize for PqAck {
    const SIZE: usize = Summary::SIZE;
}

impl Write for PqAck {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.confirmation.write(buf);
    }
}

impl Read for PqAck {
    type Cfg = ();

    fn read_cfg(
        buf: &mut impl commonware_codec::Buf,
        _: &(),
    ) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            confirmation: Summary::read(buf)?,
        })
    }
}

struct PqSynAck {
    time_ms: u64,
    x25519: [u8; 32],
    ciphertext: [u8; ML_KEM_768_CIPHERTEXT_BYTES],
    ml_dsa: [u8; ML_DSA_65_PUBLIC_BYTES],
    signature: [u8; ML_DSA_65_SIGNATURE_BYTES],
    confirmation: Summary,
}

impl FixedSize for PqSynAck {
    const SIZE: usize = u64::SIZE
        + 32
        + ML_KEM_768_CIPHERTEXT_BYTES
        + ML_DSA_65_PUBLIC_BYTES
        + ML_DSA_65_SIGNATURE_BYTES
        + Summary::SIZE;
}

impl Write for PqSynAck {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.time_ms.write(buf);
        buf.put_slice(&self.x25519);
        buf.put_slice(&self.ciphertext);
        buf.put_slice(&self.ml_dsa);
        buf.put_slice(&self.signature);
        self.confirmation.write(buf);
    }
}

impl Read for PqSynAck {
    type Cfg = ();

    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            time_ms: u64::read(buf)?,
            x25519: read_array(buf)?,
            ciphertext: read_array(buf)?,
            ml_dsa: read_array(buf)?,
            signature: read_array(buf)?,
            confirmation: Summary::read(buf)?,
        })
    }
}

fn read_array<const N: usize>(
    buf: &mut impl commonware_codec::Buf,
) -> Result<[u8; N], commonware_codec::Error> {
    if bytes::Buf::remaining(buf) < N {
        return Err(commonware_codec::Error::EndOfBuffer);
    }
    let mut out = [0u8; N];
    bytes::Buf::copy_to_slice(buf, &mut out);
    Ok(out)
}

fn frame_limit(size: usize) -> u32 {
    u32::try_from(size).expect("handshake frame fits in a u32")
}

async fn send_fixed<M, T>(sink: &mut T, message: &M) -> Result<(), Error>
where
    M: Encode + FixedSize,
    T: Sink,
{
    send_frame(sink, message.encode(), frame_limit(M::SIZE)).await?;
    Ok(())
}

async fn recv_fixed<M, T>(stream: &mut T) -> Result<M, Error>
where
    M: DecodeExt<()> + FixedSize,
    T: Stream,
{
    let frame = recv_frame(stream, frame_limit(M::SIZE)).await?;
    Ok(M::decode(frame)?)
}
