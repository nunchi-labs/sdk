use super::MemoryState;
use crate::{
    CustomAccountGenesis, CustomError, CustomGenesis, CustomLedger, CustomOperation, Transaction,
};
use commonware_codec::{Encode, MaxEncodeSize};
use commonware_formatting::hex;
use nunchi_common::{Address, MultisigPolicy, NoopEventSink};
use nunchi_crypto::PrivateKey;

#[test]
fn ledger_applies_signed_transactions() {
    let mut state = MemoryState::default();
    futures::executor::block_on(async {
        let signer = PrivateKey::ed25519_from_seed(1);
        let account = Address::external(&signer.public_key());
        let set = Transaction::sign(&signer, 0, CustomOperation::SetValue { value: 42 });
        let clear = Transaction::sign(&signer, 1, CustomOperation::ClearValue);

        let mut ledger = CustomLedger::new(&mut state);
        ledger.apply_transaction(&set, NoopEventSink).await.unwrap();
        assert_eq!(ledger.value(&account).await.unwrap(), Some(42));
        assert_eq!(ledger.nonce(&account).await.unwrap(), 1);

        ledger.apply_transaction(&clear, NoopEventSink).await.unwrap();
        assert_eq!(ledger.value(&account).await.unwrap(), None);
        assert_eq!(ledger.nonce(&account).await.unwrap(), 2);
    });
}

#[test]
fn ledger_rejects_multisig_authorization_for_another_account() {
    let mut state = MemoryState::default();
    futures::executor::block_on(async {
        let attacker = PrivateKey::ed25519_from_seed(1);
        let victim = Address::external(&PrivateKey::ed25519_from_seed(2).public_key());
        let policy = MultisigPolicy::new(1, vec![attacker.public_key()]).unwrap();
        let tx = Transaction::sign_multisig(
            victim.clone(),
            policy,
            &[&attacker],
            0,
            CustomOperation::SetValue { value: 42 },
        );
        assert!(tx.verify().is_err());

        let mut ledger = CustomLedger::new(&mut state);
        assert!(matches!(
            ledger
                .apply_transaction(&tx, NoopEventSink)
                .await
                .unwrap_err(),
            crate::CustomError::BadSignature(_)
        ));
        assert_eq!(ledger.value(&victim).await.unwrap(), None);
        assert_eq!(ledger.nonce(&victim).await.unwrap(), 0);
    });
}

#[test]
fn apply_genesis_is_atomic_and_rejects_duplicates() {
    let mut state = MemoryState::default();
    futures::executor::block_on(async {
        let alice = Address::external(&PrivateKey::ed25519_from_seed(1).public_key());
        let alice_hex = hex(&alice.encode());

        let mut ledger = CustomLedger::new(&mut state);
        let duplicate = CustomGenesis {
            accounts: vec![
                CustomAccountGenesis {
                    account: alice_hex.clone(),
                    value: 1,
                },
                CustomAccountGenesis {
                    account: alice_hex.clone(),
                    value: 2,
                },
            ],
        };
        assert!(matches!(
            ledger.apply_genesis(&duplicate).await,
            Err(CustomError::InvalidGenesis(_))
        ));
        assert_eq!(ledger.value(&alice).await.unwrap(), None);

        let trailing_bad = CustomGenesis {
            accounts: vec![
                CustomAccountGenesis {
                    account: alice_hex,
                    value: 5,
                },
                CustomAccountGenesis {
                    account: "not-hex".to_string(),
                    value: 9,
                },
            ],
        };
        assert!(matches!(
            ledger.apply_genesis(&trailing_bad).await,
            Err(CustomError::InvalidGenesis(_))
        ));
        assert_eq!(ledger.value(&alice).await.unwrap(), None);
    });
}

#[test]
fn operation_max_encode_size_covers_variants() {
    assert!(
        CustomOperation::SetValue { value: u64::MAX }.encode().len()
            <= CustomOperation::MAX_ENCODE_SIZE
    );
    assert!(CustomOperation::ClearValue.encode().len() <= CustomOperation::MAX_ENCODE_SIZE);
}
