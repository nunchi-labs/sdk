use commonware_codec::{DecodeExt, Encode, EncodeSize, Error, Read, ReadExt, Write};
use nunchi_crypto::PrivateKey;

use crate::{AccountSignature, Address, Authorization, MultisigPolicy, Operation, Transaction};

#[derive(Clone, Debug, Eq, PartialEq)]
struct TestOperation(u8);

impl Write for TestOperation {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.0.write(buf);
    }
}

impl Read for TestOperation {
    type Cfg = ();

    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &Self::Cfg) -> Result<Self, Error> {
        Ok(Self(u8::read(buf)?))
    }
}

impl EncodeSize for TestOperation {
    fn encode_size(&self) -> usize {
        self.0.encode_size()
    }
}

impl Operation for TestOperation {
    const NAMESPACE: &'static [u8] = b"nunchi-common/test-operation";
}

#[test]
fn ed25519_transaction_signs_verifies_and_roundtrips() {
    let signer = PrivateKey::ed25519_from_seed(7);
    let tx = Transaction::sign(&signer, 3, TestOperation(42));

    assert_eq!(tx.account_id, Address::external(&signer.public_key()));
    assert_eq!(tx.verify(), Ok(()));
    assert_eq!(Transaction::decode(tx.encode()).unwrap(), tx);
}

#[test]
fn secp256r1_transaction_signs_verifies_and_roundtrips() {
    let signer = PrivateKey::secp256r1_from_seed(7);
    let tx = Transaction::sign(&signer, 3, TestOperation(42));

    assert_eq!(tx.account_id, Address::external(&signer.public_key()));
    assert_eq!(tx.verify(), Ok(()));
    assert_eq!(Transaction::decode(tx.encode()).unwrap(), tx);
}

#[test]
fn transaction_verification_rejects_tampered_payload() {
    let signer = PrivateKey::ed25519_from_seed(7);
    let mut tx = Transaction::sign(&signer, 3, TestOperation(42));
    tx.payload.operation = TestOperation(43);

    assert_eq!(
        tx.verify(),
        Err(nunchi_crypto::SignatureError::InvalidSignature)
    );
}

#[test]
fn transaction_verification_rejects_mismatched_signature_curve() {
    let signer = PrivateKey::ed25519_from_seed(7);
    let other = PrivateKey::secp256r1_from_seed(9);
    let mut tx = Transaction::sign(&signer, 3, TestOperation(42));
    tx.authorization = Authorization::Single {
        signer: Box::new(signer.public_key()),
        signature: other.sign(TestOperation::NAMESPACE, &tx.payload.encode()),
    };

    assert_eq!(
        tx.verify(),
        Err(nunchi_crypto::SignatureError::IncompatibleKey)
    );
}

#[test]
fn transaction_decode_rejects_mismatched_signature_curve() {
    let signer = PrivateKey::ed25519_from_seed(7);
    let other = PrivateKey::secp256r1_from_seed(9);
    let mut tx = Transaction::sign(&signer, 3, TestOperation(42));
    tx.authorization = Authorization::Single {
        signer: Box::new(signer.public_key()),
        signature: other.sign(TestOperation::NAMESPACE, &tx.payload.encode()),
    };

    assert!(Transaction::<TestOperation>::decode(tx.encode()).is_err());
}

#[test]
fn multisig_transaction_signs_verifies_and_roundtrips() {
    let alice = PrivateKey::ed25519_from_seed(1);
    let bob = PrivateKey::secp256r1_from_seed(2);
    let policy = MultisigPolicy::new(2, vec![alice.public_key(), bob.public_key()]).unwrap();
    let account_id = Address::multisig(&policy);
    let tx = Transaction::sign_multisig(account_id, policy, &[&alice, &bob], 0, TestOperation(42));

    assert_eq!(tx.verify(), Ok(()));
    assert_eq!(Transaction::decode(tx.encode()).unwrap(), tx);
}

#[test]
fn multisig_authorization_rejects_non_canonical_signature_order() {
    let alice = PrivateKey::ed25519_from_seed(1);
    let bob = PrivateKey::secp256r1_from_seed(2);
    let policy = MultisigPolicy::new(2, vec![alice.public_key(), bob.public_key()]).unwrap();
    let account_id = Address::multisig(&policy);
    let mut tx =
        Transaction::sign_multisig(account_id, policy, &[&alice, &bob], 0, TestOperation(42));

    let Authorization::Multisig { signatures, .. } = &mut tx.authorization else {
        panic!("expected multisig authorization");
    };
    signatures.reverse();

    assert_eq!(
        tx.verify(),
        Err(nunchi_crypto::SignatureError::IncompatibleKey)
    );
}

#[test]
fn single_authorization_rejects_wrong_address() {
    let alice = PrivateKey::ed25519_from_seed(1);
    let bob = PrivateKey::ed25519_from_seed(2);
    let mut tx = Transaction::sign(&alice, 0, TestOperation(42));
    tx.account_id = Address::external(&bob.public_key());

    assert_eq!(
        tx.verify(),
        Err(nunchi_crypto::SignatureError::IncompatibleKey)
    );
}

#[test]
fn single_signature_cannot_be_repackaged_as_multisig_authorization() {
    let alice = PrivateKey::ed25519_from_seed(1);
    let mut tx = Transaction::sign(&alice, 0, TestOperation(42));
    let Authorization::Single { signer, signature } = tx.authorization else {
        panic!("expected single authorization");
    };
    let policy = MultisigPolicy::new(1, vec![(*signer).clone()]).unwrap();
    tx.account_id = Address::multisig(&policy);
    tx.authorization = Authorization::Multisig {
        policy,
        signatures: vec![AccountSignature {
            signer: *signer,
            signature,
        }],
    };

    assert_eq!(
        tx.verify(),
        Err(nunchi_crypto::SignatureError::InvalidSignature)
    );
}

#[test]
fn multisig_authorization_rejects_policy_that_does_not_derive_account() {
    let alice = PrivateKey::ed25519_from_seed(1);
    let bob = PrivateKey::secp256r1_from_seed(2);
    let victim = Address::external(&alice.public_key());
    let forged = MultisigPolicy::new(1, vec![bob.public_key()]).unwrap();

    let tx = Transaction::sign_multisig(victim, forged, &[&bob], 0, TestOperation(42));

    assert_eq!(
        tx.verify(),
        Err(nunchi_crypto::SignatureError::IncompatibleKey)
    );
}

#[test]
fn multisig_authorization_rejects_rebound_weaker_policy() {
    let alice = PrivateKey::ed25519_from_seed(1);
    let bob = PrivateKey::secp256r1_from_seed(2);
    let policy = MultisigPolicy::new(2, vec![alice.public_key(), bob.public_key()]).unwrap();
    let account_id = Address::multisig(&policy);
    let mut tx = Transaction::sign_multisig(
        account_id,
        policy,
        &[&alice, &bob],
        0,
        TestOperation(42),
    );

    let Authorization::Multisig { signatures, .. } = tx.authorization else {
        panic!("expected multisig authorization");
    };
    let alice_signature = signatures
        .into_iter()
        .find(|signature| signature.signer == alice.public_key())
        .expect("alice signature");
    let weaker = MultisigPolicy::new(1, vec![alice.public_key()]).unwrap();
    tx.authorization = Authorization::Multisig {
        policy: weaker,
        signatures: vec![alice_signature],
    };

    assert_eq!(
        tx.verify(),
        Err(nunchi_crypto::SignatureError::IncompatibleKey)
    );
}

#[test]
fn multisig_authorization_rejects_excess_signatures() {
    let alice = PrivateKey::ed25519_from_seed(1);
    let bob = PrivateKey::secp256r1_from_seed(2);
    let carol = PrivateKey::ed25519_from_seed(3);
    let policy = MultisigPolicy::new(
        2,
        vec![alice.public_key(), bob.public_key(), carol.public_key()],
    )
    .unwrap();
    let account_id = Address::multisig(&policy);

    let exact = Transaction::sign_multisig(
        account_id.clone(),
        policy.clone(),
        &[&alice, &bob],
        0,
        TestOperation(42),
    );
    assert_eq!(exact.verify(), Ok(()));

    let excess = Transaction::sign_multisig(
        account_id,
        policy,
        &[&alice, &bob, &carol],
        0,
        TestOperation(42),
    );
    assert_eq!(
        excess.verify(),
        Err(nunchi_crypto::SignatureError::InvalidSignature)
    );
}
