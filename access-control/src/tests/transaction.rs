use crate::{AccessControlOperation, RoleId, ScopeId};
use commonware_codec::{DecodeExt, Encode, EncodeSize};
use nunchi_common::Address;
use nunchi_crypto::PrivateKey;

fn account(seed: u64) -> Address {
    Address::external(&PrivateKey::ed25519_from_seed(seed).public_key())
}

#[test]
fn operation_codec_uses_stable_tags() {
    let scope = ScopeId::module(b"example");
    let operations = [
        AccessControlOperation::GrantRole {
            scope,
            role: RoleId::new(1),
            account: account(1),
        },
        AccessControlOperation::RevokeRole {
            scope,
            role: RoleId::new(1),
            account: account(1),
        },
        AccessControlOperation::TransferScopeOwner {
            scope,
            new_owner: account(2),
        },
    ];

    for (tag, operation) in operations.into_iter().enumerate() {
        let encoded = operation.encode();
        assert_eq!(encoded[0], tag as u8);
        assert_eq!(encoded.len(), operation.encode_size());
        assert_eq!(AccessControlOperation::decode(encoded).unwrap(), operation);
    }
    assert!(AccessControlOperation::decode(commonware_codec::Copying(&[99])).is_err());
}
