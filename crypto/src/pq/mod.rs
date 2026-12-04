//! Post-quantum identity and p2p handshake.
//!
//! # What moved
//!
//! [`MlDsa65Secret`] is ML-DSA-65 (FIPS 204), the signature scheme used to
//! authenticate the post-quantum handshake. The handshake itself is hybrid:
//! ML-KEM-768 (FIPS 203) and X25519 both contribute to the transcript, so the
//! record keys stay confidential if either exchange holds. Peer names stay
//! Ed25519 public keys, which is what the DKG and the discovery network
//! already use as a stable identity.
//!
//! [`UpgradingHandshake`] runs the suite the caller names.
//! [`HandshakeSuite::Classical`] is SAKE V1, and those bytes match
//! `commonware_stream::sake::Sake`. [`HandshakeSuite::Hybrid`] authenticates
//! with ML-DSA-65 and mixes ML-KEM-768 with X25519. [`UpgradingHandshake::observe_epoch`]
//! records the consensus epoch, and the node refuses a suite that epoch does
//! not accept. A configured upgrade accepts the hybrid suite at every epoch,
//! so a node still on SAKE, or one that has not yet learned the epoch, can
//! finish a hybrid dial from a peer that has already upgraded. SAKE is
//! accepted through the upgrade epoch and refused after it.
//! `upgrade_epoch == u64::MAX` accepts only SAKE. [`suite::SuiteManager`]
//! registers the hybrid suite underneath SAKE before the upgrade, so a node
//! that has not switched still accepts a hybrid dial. From the upgrade epoch
//! on it registers the hybrid suite, and SAKE stays acceptable until discovery
//! evicts the last classical peer set.
//!
//! # What stayed classical
//!
//! * Account signatures are Ed25519 or P-256. An ML-DSA public key is 1952
//!   bytes and a signature is 3309 bytes. Folding that into the account key
//!   enum would make a 256-signer authorization larger than
//!   `nunchi_chain::MAX_BLOCK_TX_BYTES`, which the coin, oracle, and
//!   authority transaction bounds rely on.
//! * There is no post-quantum threshold scheme. Before the upgrade epoch the
//!   DKG orchestrator signs BLS12-381 threshold certificates. From that epoch
//!   on, each validator signs an ML-DSA-65 certificate with its own key.
//!   `nunchi_dkg::upgrade` is the marshal scheme that stores both. An upgrade
//!   epoch of `u64::MAX` never leaves BLS.
//! * Record encryption stays ChaCha20-Poly1305. The symmetric cipher is not
//!   the harvest-now-decrypt-later exposure; the key exchange was.
//! * Discovery gossip is signed by the Ed25519 peer name. That signature is
//!   how the network names a validator, and it is separate from the handshake
//!   that authenticates a connection.
//!
//! # Migration
//!
//! Deploy a binary that constructs [`UpgradingHandshake`] before the upgrade
//! epoch, with every validator's ML-DSA-65 public key in the peer map. Call
//! [`UpgradingHandshake::observe_epoch`] with the consensus epoch the node has
//! entered. Leave the upgrade epoch at `u64::MAX`, and leave discovery on
//! `track`, to keep today's SAKE bytes. Register [`HandshakeSuite::Hybrid`]
//! only once every validator is running this code. A node that is still
//! dialing SAKE after the upgrade epoch cannot complete that dial. It can
//! still accept the hybrid dial a peer that has upgraded opens.
//!
//! ML-DSA and ML-KEM here are the RustCrypto implementations. They follow
//! FIPS 204 and FIPS 203 and have not had an independent audit. Signing is
//! the deterministic FIPS 204 variant (the random seed is 32 zero bytes) so
//! the same key and message always produce the same signature.
//!
//! # Examples
//!
//! ```
//! use nunchi_crypto::pq::MlDsa65Secret;
//!
//! let secret = MlDsa65Secret::from_seed(7);
//! let public = secret.public_key();
//! let signature = secret.sign(b"nunchi-pq-example", b"payload").unwrap();
//! assert!(public.verify(b"nunchi-pq-example", b"payload", &signature));
//! ```

mod era;
mod handshake;
mod identity;
mod suite;

pub use era::{
    accepts_era, dial_era, CertificateSuite, EpochCryptography, HandshakeEra,
};
pub use handshake::{
    classical_cups, Error as HandshakeError, HandshakeSuite, UpgradingHandshake, ValidatorCups,
};
pub use identity::{IdentityError, MlDsa65Public, MlDsa65Secret, MlDsa65Signature};
pub use suite::{dial_set_id, peer_sets_for_epoch, suite_for_epoch, EpochPeerSets, SuiteManager};

#[cfg(test)]
mod tests;
