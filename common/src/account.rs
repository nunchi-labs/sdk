use commonware_codec::{
    DecodeExt, Encode, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, RangeCfg, Read,
    ReadExt, Write,
};
use commonware_cryptography::{sha256::Digest, Hasher, Sha256};
use nunchi_crypto::PublicKey;
use std::{fmt, str::FromStr};
use thiserror::Error;

const ADDRESS_DOMAIN: &[u8] = b"nunchi/account/v1";
const ADDRESS_EXTERNAL: u8 = 0;
const ADDRESS_MULTISIG: u8 = 1;
const ADDRESS_RESERVED: u8 = 2;

/// Bech32 human-readable prefix for account addresses.
pub const ADDRESS_HRP: &str = "nch";

/// A unified Nunchi account address.
///
/// Addresses are derived identifiers, not public keys. Different account kinds
/// hash typed material into the same fixed-width address space.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Address(Digest);

impl Address {
    /// Derive an external-account address from a curve-tagged public key.
    pub fn external(public_key: &PublicKey) -> Self {
        Self::derive(ADDRESS_EXTERNAL, &public_key.encode())
    }

    /// Derive a multisig account's bootstrap address from its initial policy.
    pub fn multisig(policy: &MultisigPolicy) -> Self {
        Self::derive(ADDRESS_MULTISIG, &policy.encode())
    }

    /// Derive a deterministic module-owned address from a static `label`.
    ///
    /// Reserved addresses live in a domain disjoint from external and multisig accounts, so no
    /// public key or policy can ever collide with one. Funds sent to a reserved address cannot be
    /// spent by any signature; a module (for example the bridge escrow) moves them programmatically.
    pub fn reserved(label: &[u8]) -> Self {
        Self::derive(ADDRESS_RESERVED, label)
    }

    /// Encode this address using Nunchi's Bech32 human-facing format.
    pub fn to_bech32(&self) -> String {
        let hrp = bech32::Hrp::parse(ADDRESS_HRP).expect("static address HRP is valid");
        bech32::encode::<bech32::Bech32>(hrp, self.encode().as_ref())
            .expect("fixed-width address always encodes")
    }

    /// Decode a Nunchi Bech32 address.
    ///
    /// Accepts only canonical BIP-173 Bech32 checksums with zero trailing padding bits.
    /// An all-uppercase string is the same address as its lowercase form. Mixed case is rejected.
    pub fn from_bech32(value: &str) -> Result<Self, Bech32Error> {
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32>(value)
            .map_err(Bech32Error::Decode)?;
        // `CheckedHrpstring` keeps the caller's HRP casing and rejects mixed-case strings.
        // BIP-173 treats an all-uppercase address as equivalent to lowercase.
        if !checked.hrp().as_str().eq_ignore_ascii_case(ADDRESS_HRP) {
            return Err(Bech32Error::WrongHrp {
                expected: ADDRESS_HRP,
                actual: checked.hrp().to_string(),
            });
        }
        checked
            .validate_segwit_padding()
            .map_err(Bech32Error::Padding)?;
        let bytes: Vec<u8> = checked.byte_iter().collect();
        if bytes.len() != Self::SIZE {
            return Err(Bech32Error::WrongLength {
                expected: Self::SIZE,
                actual: bytes.len(),
            });
        }
        Self::decode(bytes).map_err(Bech32Error::Codec)
    }

    fn derive(kind: u8, material: &[u8]) -> Self {
        let mut hasher = Sha256::default();
        hasher.update(ADDRESS_DOMAIN);
        hasher.update(&[kind]);
        hasher.update(material);
        Self(hasher.finalize().1)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_bech32())
    }
}

impl FromStr for Address {
    type Err = Bech32Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bech32(s)
    }
}

impl From<PublicKey> for Address {
    fn from(value: PublicKey) -> Self {
        Self::external(&value)
    }
}

impl Write for Address {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.0.write(buf);
    }
}

impl Read for Address {
    type Cfg = ();

    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self(Digest::read(buf)?))
    }
}

impl FixedSize for Address {
    const SIZE: usize = Digest::SIZE;
}

/// Invalid Bech32 address encoding.
#[derive(Debug, Error)]
pub enum Bech32Error {
    #[error("invalid bech32 address: {0}")]
    Decode(#[from] bech32::primitives::decode::CheckedHrpstringError),
    #[error("invalid bech32 padding: {0}")]
    Padding(#[from] bech32::primitives::decode::PaddingError),
    #[error("invalid address HRP: expected {expected}, got {actual}")]
    WrongHrp {
        expected: &'static str,
        actual: String,
    },
    #[error("invalid address length: expected {expected} bytes, got {actual}")]
    WrongLength { expected: usize, actual: usize },
    #[error("invalid address bytes: {0}")]
    Codec(CodecError),
}

/// Maximum number of signers a threshold multisig policy can carry.
pub const MAX_MULTISIG_SIGNERS: usize = 256;

/// A threshold multisig policy over Nunchi public keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultisigPolicy {
    threshold: u16,
    signers: Vec<PublicKey>,
}

impl MultisigPolicy {
    pub fn new(threshold: u16, mut signers: Vec<PublicKey>) -> Result<Self, AccountPolicyError> {
        if threshold == 0 {
            return Err(AccountPolicyError::ZeroThreshold);
        }
        if signers.len() > MAX_MULTISIG_SIGNERS {
            return Err(AccountPolicyError::TooManySigners {
                max: MAX_MULTISIG_SIGNERS,
                actual: signers.len(),
            });
        }
        if threshold as usize > signers.len() {
            return Err(AccountPolicyError::ThresholdExceedsSigners {
                threshold,
                signers: signers.len(),
            });
        }
        let original_signers = signers.len();
        signers.sort_by_cached_key(|signer| signer.encode().as_ref().to_vec());
        signers.dedup();
        if signers.len() != original_signers {
            return Err(AccountPolicyError::DuplicateSigner);
        }

        Ok(Self { threshold, signers })
    }

    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    pub fn signers(&self) -> &[PublicKey] {
        &self.signers
    }

    pub fn contains(&self, signer: &PublicKey) -> bool {
        let target = signer.encode();
        self.signers
            .binary_search_by(|candidate| candidate.encode().as_ref().cmp(target.as_ref()))
            .is_ok()
    }
}

impl Write for MultisigPolicy {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.threshold.write(buf);
        self.signers.write(buf);
    }
}

impl Read for MultisigPolicy {
    type Cfg = ();

    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let threshold = u16::read(buf)?;
        let signers =
            Vec::<PublicKey>::read_cfg(buf, &(RangeCfg::new(1..=MAX_MULTISIG_SIGNERS), ()))?;
        if signers
            .windows(2)
            .any(|pair| pair[0].encode().as_ref() >= pair[1].encode().as_ref())
        {
            return Err(CodecError::Invalid(
                "multisig policy",
                "signers must be strictly sorted",
            ));
        }
        Self::new(threshold, signers).map_err(|_| CodecError::Invalid("multisig policy", "invalid"))
    }
}

impl EncodeSize for MultisigPolicy {
    fn encode_size(&self) -> usize {
        self.threshold.encode_size() + self.signers.encode_size()
    }
}

impl MaxEncodeSize for MultisigPolicy {
    const MAX_ENCODE_SIZE: usize =
        u16::SIZE + crate::items_bound(MAX_MULTISIG_SIGNERS, PublicKey::MAX_ENCODE_SIZE);
}

/// Invalid account policy configuration.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum AccountPolicyError {
    #[error("multisig threshold must be greater than zero")]
    ZeroThreshold,
    #[error("multisig threshold {threshold} exceeds signer count {signers}")]
    ThresholdExceedsSigners { threshold: u16, signers: usize },
    #[error("multisig signers must be unique")]
    DuplicateSigner,
    #[error("multisig has {actual} signers, but the maximum is {max}")]
    TooManySigners { max: usize, actual: usize },
}
