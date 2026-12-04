//! ML-DSA-65 keys.
//!
//! A private key is the 32-byte FIPS 204 seed. It is expanded once and the
//! expansion is what signs. Signatures are the deterministic FIPS 204 variant:
//! the per-signature random seed is 32 zero bytes, and the context string is
//! empty. The signed message is `commonware_utils::union_unique(namespace, message)`,
//! so a signature from one namespace does not verify in another.

use commonware_utils::union_unique;
use ml_dsa::{MlDsa65, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroize;

/// ML-DSA-65 public key length, FIPS 204.
pub const ML_DSA_65_PUBLIC_BYTES: usize = 1952;
/// ML-DSA-65 signature length, FIPS 204.
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;

/// Failure to decode or verify an ML-DSA-65 key or signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IdentityError {
    #[error("ml-dsa-65 public key is not a valid encoding")]
    InvalidPublicKey,
    #[error("ml-dsa-65 signature is not a valid encoding")]
    InvalidSignature,
    #[error("ml-dsa-65 signing failed")]
    SigningFailed,
}

/// ML-DSA-65 public key.
#[derive(Clone, PartialEq)]
pub struct MlDsa65Public {
    key: VerifyingKey<MlDsa65>,
}

impl core::fmt::Debug for MlDsa65Public {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlDsa65Public")
    }
}

impl MlDsa65Public {
    /// Decode a public key.
    ///
    /// FIPS 204 public keys of the right length decode without a range check.
    /// Verification rejects a key that cannot verify.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != ML_DSA_65_PUBLIC_BYTES {
            return Err(IdentityError::InvalidPublicKey);
        }
        let mut encoded = [0u8; ML_DSA_65_PUBLIC_BYTES];
        encoded.copy_from_slice(bytes);
        let key = VerifyingKey::<MlDsa65>::decode(&encoded_public(&encoded)?);
        Ok(Self { key })
    }

    /// Encode this public key.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_BYTES] {
        let encoded = self.key.encode();
        let mut out = [0u8; ML_DSA_65_PUBLIC_BYTES];
        out.copy_from_slice(encoded.as_ref());
        out
    }

    /// Verify `signature` over `union_unique(namespace, message)`.
    pub fn verify(&self, namespace: &[u8], message: &[u8], signature: &MlDsa65Signature) -> bool {
        let payload = union_unique(namespace, message);
        self.key
            .verify_with_context(&payload, &[], &signature.signature)
    }
}

/// ML-DSA-65 signature.
#[derive(Clone, PartialEq)]
pub struct MlDsa65Signature {
    signature: Signature<MlDsa65>,
}

impl core::fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlDsa65Signature")
    }
}

impl MlDsa65Signature {
    /// Decode a signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != ML_DSA_65_SIGNATURE_BYTES {
            return Err(IdentityError::InvalidSignature);
        }
        let mut encoded = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        encoded.copy_from_slice(bytes);
        let signature = Signature::<MlDsa65>::decode(&encoded_signature(&encoded)?)
            .ok_or(IdentityError::InvalidSignature)?;
        Ok(Self { signature })
    }

    /// Encode this signature.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_SIGNATURE_BYTES] {
        let encoded = self.signature.encode();
        let mut out = [0u8; ML_DSA_65_SIGNATURE_BYTES];
        out.copy_from_slice(encoded.as_ref());
        out
    }
}

/// ML-DSA-65 private key.
///
/// The seed is kept inside the signing key so the same seed expands to the
/// same signer. The expansion stays on the heap: an inlined ML-DSA-65 key is
/// large enough to overflow the stack of a handshake task.
#[derive(Clone)]
pub struct MlDsa65Secret {
    key: SigningKey<MlDsa65>,
}

impl core::fmt::Debug for MlDsa65Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlDsa65Secret")
    }
}

impl MlDsa65Secret {
    /// Expand a key from a 32-byte seed.
    pub fn from_bytes(mut seed: [u8; 32]) -> Self {
        let key = SigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from(seed));
        seed.zeroize();
        Self { key }
    }

    /// Expand a key from `seed`.
    ///
    /// The seed is written into the first eight bytes of the 32-byte ML-DSA
    /// seed and the rest are zeros. This is for tests and examples.
    pub fn from_seed(seed: u64) -> Self {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&seed.to_le_bytes());
        Self::from_bytes(bytes)
    }

    /// Public key for this seed.
    pub fn public_key(&self) -> MlDsa65Public {
        MlDsa65Public {
            key: self.key.as_ref().clone(),
        }
    }

    /// Sign `union_unique(namespace, message)` with the deterministic variant.
    pub fn sign(
        &self,
        namespace: &[u8],
        message: &[u8],
    ) -> Result<MlDsa65Signature, IdentityError> {
        let payload = union_unique(namespace, message);
        let signature = self
            .key
            .expanded_key()
            .sign_deterministic(&payload, &[])
            .map_err(|_| IdentityError::SigningFailed)?;
        Ok(MlDsa65Signature { signature })
    }
}

fn encoded_public(
    bytes: &[u8; ML_DSA_65_PUBLIC_BYTES],
) -> Result<ml_dsa::EncodedVerifyingKey<MlDsa65>, IdentityError> {
    ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice())
        .map_err(|_| IdentityError::InvalidPublicKey)
}

fn encoded_signature(
    bytes: &[u8; ML_DSA_65_SIGNATURE_BYTES],
) -> Result<ml_dsa::EncodedSignature<MlDsa65>, IdentityError> {
    ml_dsa::EncodedSignature::<MlDsa65>::try_from(bytes.as_slice())
        .map_err(|_| IdentityError::InvalidSignature)
}
