use commonware_codec::{DecodeExt, Encode, FixedSize};
use nunchi_crypto::PrivateKey;
use std::str::FromStr;

use crate::{Address, Bech32Error, MultisigPolicy, ADDRESS_HRP};

#[test]
fn addresses_share_a_fixed_width_space_and_roundtrip() {
    let ed = PrivateKey::ed25519_from_seed(1).public_key();
    let secp = PrivateKey::secp256r1_from_seed(1).public_key();
    let ed_address = Address::external(&ed);
    let secp_address = Address::external(&secp);

    assert_eq!(
        ed_address.encode().len(),
        commonware_cryptography::sha256::Digest::SIZE
    );
    assert_eq!(
        secp_address.encode().len(),
        commonware_cryptography::sha256::Digest::SIZE
    );
    assert_ne!(ed_address, secp_address);
    assert_eq!(
        Address::decode(ed_address.encode()).unwrap(),
        ed_address
    );
}

#[test]
fn address_derivation_separates_external_and_multisig_accounts() {
    let signer = PrivateKey::ed25519_from_seed(1).public_key();
    let policy = MultisigPolicy::new(1, vec![signer.clone()]).unwrap();

    assert_ne!(Address::external(&signer), Address::multisig(&policy));
}

#[test]
fn reserved_addresses_are_deterministic_and_disjoint_from_accounts() {
    let escrow = Address::reserved(b"nunchi/bridge/escrow/v1");

    // Deterministic for a given label, distinct across labels.
    assert_eq!(escrow, Address::reserved(b"nunchi/bridge/escrow/v1"));
    assert_ne!(escrow, Address::reserved(b"nunchi/bridge/other"));

    // A reserved address can never collide with an external or multisig account, even if the label
    // happens to match the material those derivations hash.
    let signer = PrivateKey::ed25519_from_seed(1).public_key();
    let policy = MultisigPolicy::new(1, vec![signer.clone()]).unwrap();
    assert_ne!(escrow, Address::external(&signer));
    assert_ne!(escrow, Address::multisig(&policy));
    assert_ne!(
        Address::reserved(&signer.encode()),
        Address::external(&signer)
    );
}

#[test]
fn external_address_roundtrips_through_bech32() {
    let signer = PrivateKey::ed25519_from_seed(1).public_key();
    let address = Address::external(&signer);
    let encoded = address.to_bech32();

    assert!(encoded.starts_with(&format!("{ADDRESS_HRP}1")));
    assert_eq!(Address::from_bech32(&encoded).unwrap(), address);
}

#[test]
fn multisig_address_roundtrips_through_bech32() {
    let alice = PrivateKey::ed25519_from_seed(1).public_key();
    let bob = PrivateKey::secp256r1_from_seed(2).public_key();
    let policy = MultisigPolicy::new(2, vec![alice, bob]).unwrap();
    let address = Address::multisig(&policy);

    assert_eq!(Address::from_bech32(&address.to_bech32()).unwrap(), address);
}

#[test]
fn display_and_fromstr_use_bech32_address_encoding() {
    let signer = PrivateKey::ed25519_from_seed(1).public_key();
    let address = Address::external(&signer);

    assert_eq!(address.to_string(), address.to_bech32());
    assert_eq!(Address::from_str(&address.to_string()).unwrap(), address);
}

#[test]
fn bech32_address_accepts_uppercase_and_rejects_mixed_case() {
    let signer = PrivateKey::ed25519_from_seed(1).public_key();
    let address = Address::external(&signer);
    let encoded = address.to_bech32();

    assert_eq!(
        Address::from_bech32(&encoded.to_ascii_uppercase()).unwrap(),
        address
    );

    let mut mixed = encoded.into_bytes();
    mixed[0] = mixed[0].to_ascii_uppercase();
    let mixed = String::from_utf8(mixed).unwrap();
    assert!(matches!(
        Address::from_bech32(&mixed),
        Err(Bech32Error::Decode(_))
    ));
}

#[test]
fn bech32_address_rejects_wrong_hrp() {
    let signer = PrivateKey::ed25519_from_seed(1).public_key();
    let address = Address::external(&signer);
    let hrp = bech32::Hrp::parse("bad").unwrap();
    let wrong = bech32::encode::<bech32::Bech32>(hrp, address.encode().as_ref()).unwrap();

    assert!(matches!(
        Address::from_bech32(&wrong),
        Err(Bech32Error::WrongHrp { .. })
    ));
}

#[test]
fn bech32_address_rejects_bad_checksum() {
    let signer = PrivateKey::ed25519_from_seed(1).public_key();
    let address = Address::external(&signer);
    let mut encoded = address.to_bech32();
    let last = encoded.pop().unwrap();
    encoded.push(if last == 'q' { 'p' } else { 'q' });

    assert!(matches!(
        Address::from_bech32(&encoded),
        Err(Bech32Error::Decode(_))
    ));
}

#[test]
fn bech32_address_rejects_wrong_payload_length() {
    let hrp = bech32::Hrp::parse(ADDRESS_HRP).unwrap();
    let encoded = bech32::encode::<bech32::Bech32>(hrp, &[1, 2, 3]).unwrap();

    assert!(matches!(
        Address::from_bech32(&encoded),
        Err(Bech32Error::WrongLength {
            expected: Address::SIZE,
            actual: 3,
        })
    ));
}

#[test]
fn bech32_address_rejects_empty_string() {
    assert!(matches!(
        Address::from_bech32(""),
        Err(Bech32Error::Decode(_))
    ));
}

#[test]
fn bech32_address_rejects_bech32m_and_non_zero_padding() {
    use bech32::{ByteIterExt, Fe32, Fe32IterExt};

    let signer = PrivateKey::ed25519_from_seed(7).public_key();
    let address = Address::external(&signer);
    let hrp = bech32::Hrp::parse(ADDRESS_HRP).unwrap();

    // Bech32m checksum must be rejected.
    let bech32m = bech32::encode::<bech32::Bech32m>(hrp, address.encode().as_ref()).unwrap();
    assert!(matches!(
        Address::from_bech32(&bech32m),
        Err(Bech32Error::Decode(_))
    ));

    // Non-zero trailing 4-bit padding with a valid Bech32 checksum must be rejected.
    let mut fes: Vec<Fe32> = address.encode().iter().copied().bytes_to_fes().collect();
    let last = fes.last_mut().expect("non-empty fe32 payload");
    *last = Fe32::try_from(last.to_u8() | 1).unwrap();
    let non_canonical: String = fes.into_iter().with_checksum::<bech32::Bech32>(&hrp).chars().collect();
    assert!(matches!(
        Address::from_bech32(&non_canonical),
        Err(Bech32Error::Padding(_))
    ));
}

#[test]
fn multisig_policy_decode_rejects_unsorted_signers() {
    use commonware_codec::{DecodeExt, Write};

    let alice = PrivateKey::ed25519_from_seed(1).public_key();
    let bob = PrivateKey::secp256r1_from_seed(2).public_key();
    let mut canonical = [alice, bob];
    canonical.sort_by_cached_key(|signer| signer.encode().as_ref().to_vec());

    // Manually encode signers in reverse canonical order.
    let mut reversed_bytes = Vec::new();
    2u16.write(&mut reversed_bytes);
    vec![canonical[1].clone(), canonical[0].clone()].write(&mut reversed_bytes);

    assert!(MultisigPolicy::decode(reversed_bytes).is_err());
}
