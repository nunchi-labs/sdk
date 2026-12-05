use std::{collections::BTreeMap, future::Future};

use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{sha256::Digest, Hasher, Sha256};
use commonware_runtime::{deterministic, Runner as _};
use nunchi_common::{Address, MultisigPolicy, RuntimeContext, StateError, StateStore};
use nunchi_crypto::PrivateKey;

use crate::{
    IntervalKey, NamespaceId, OracleDB, OracleError, OracleGenesis, OracleLedger, OracleOperation,
    Transaction, MAX_PAYLOAD_SIZE, MAX_PROOF_SIZE,
};

#[derive(Default)]
struct MemoryStore {
    values: BTreeMap<Digest, Option<Vec<u8>>>,
}

fn run_test<F, Fut>(test: F)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    deterministic::Runner::default().start(|_| test());
}

impl StateStore for MemoryStore {
    async fn get(&self, key: &Digest) -> Result<Option<Vec<u8>>, StateError> {
        Ok(self.values.get(key).cloned().flatten())
    }

    fn set(&mut self, key: Digest, value: Vec<u8>) {
        self.values.insert(key, Some(value));
    }

    fn remove(&mut self, key: Digest) {
        self.values.insert(key, None);
    }
}

fn id(seed: &'static [u8]) -> Digest {
    Sha256::hash(&[seed])
}

fn namespace() -> NamespaceId {
    NamespaceId(id(b"namespace"))
}

fn other_namespace() -> NamespaceId {
    NamespaceId(id(b"other-namespace"))
}

fn context(timestamp_ms: u64) -> RuntimeContext {
    RuntimeContext {
        epoch: 0,
        height: 7,
        timestamp_ms,
        block_digest: None,
    }
}

fn sign(signer: &PrivateKey, nonce: u64, operation: OracleOperation) -> Transaction {
    Transaction::sign(signer, nonce, operation)
}

fn append_tx(
    writer: &PrivateKey,
    nonce: u64,
    namespace: NamespaceId,
    interval: u64,
    payload: Vec<u8>,
) -> Transaction {
    append_tx_with_proof(writer, nonce, namespace, interval, payload, None)
}

fn append_tx_with_proof(
    writer: &PrivateKey,
    nonce: u64,
    namespace: NamespaceId,
    interval: u64,
    payload: Vec<u8>,
    proof: Option<Vec<u8>>,
) -> Transaction {
    sign(
        writer,
        nonce,
        OracleOperation::AppendRecord {
            namespace,
            interval: IntervalKey::new(interval),
            payload,
            proof,
        },
    )
}

#[test]
fn writer_appends_to_unconfigured_namespace() {
    run_test(|| async {
        let writer = PrivateKey::from_seed(2);
        let mut ledger = OracleLedger::new(MemoryStore::default());

        let tx = append_tx(&writer, 0, namespace(), 3, b"\xffprice? no idea".to_vec());
        ledger.apply_transaction(&tx, context(1_000)).await.unwrap();

        let records = ledger
            .records_by_namespace(&namespace(), IntervalKey::new(3), IntervalKey::new(3))
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].writer, Address::external(&writer.public_key()));
        assert_eq!(records[0].namespace, namespace());
        assert_eq!(records[0].interval, IntervalKey::new(3));
        assert_eq!(records[0].payload, b"\xffprice? no idea");
        assert_eq!(records[0].written_at_height, 7);
        assert_eq!(records[0].written_at_ms, 1_000);
    });
}

#[test]
fn multiple_writers_append_to_same_namespace() {
    run_test(|| async {
        let first = PrivateKey::from_seed(2);
        let second = PrivateKey::from_seed(3);
        let mut ledger = OracleLedger::new(MemoryStore::default());

        ledger
            .apply_transaction(
                &append_tx(&first, 0, namespace(), 3, b"first".to_vec()),
                context(1_000),
            )
            .await
            .unwrap();
        ledger
            .apply_transaction(
                &append_tx(&second, 0, namespace(), 3, b"second".to_vec()),
                context(1_100),
            )
            .await
            .unwrap();

        let records = ledger
            .records_by_namespace(&namespace(), IntervalKey::new(3), IntervalKey::new(3))
            .await
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].payload, b"first");
        assert_eq!(records[1].payload, b"second");
    });
}

#[test]
fn multiple_payload_formats_coexist_without_decoding() {
    run_test(|| async {
        let writer = PrivateKey::from_seed(2);
        let mut ledger = OracleLedger::new(MemoryStore::default());

        let signed_price_like = (-123_i128).encode().as_ref().to_vec();
        let text_like = br#"{"kind":"research","score":42}"#.to_vec();
        ledger
            .apply_transaction(
                &append_tx(&writer, 0, namespace(), 10, signed_price_like.clone()),
                context(1_000),
            )
            .await
            .unwrap();
        ledger
            .apply_transaction(
                &append_tx(&writer, 1, namespace(), 10, text_like.clone()),
                context(1_100),
            )
            .await
            .unwrap();

        let records = ledger
            .records_by_namespace(&namespace(), IntervalKey::new(10), IntervalKey::new(10))
            .await
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].payload, signed_price_like);
        assert_eq!(records[1].payload, text_like);
    });
}

#[test]
fn query_by_writer_spans_intervals() {
    run_test(|| async {
        let writer = PrivateKey::from_seed(2);
        let mut ledger = OracleLedger::new(MemoryStore::default());
        ledger
            .apply_transaction(
                &append_tx(&writer, 0, namespace(), 1, b"one".to_vec()),
                context(1_000),
            )
            .await
            .unwrap();
        ledger
            .apply_transaction(
                &append_tx(&writer, 1, other_namespace(), 3, b"three".to_vec()),
                context(3_000),
            )
            .await
            .unwrap();

        let records = ledger
            .records_by_writer(
                &Address::external(&writer.public_key()),
                IntervalKey::new(1),
                IntervalKey::new(3),
            )
            .await
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].payload, b"one");
        assert_eq!(records[1].payload, b"three");
    });
}

#[test]
fn payload_and_proof_limits_are_global() {
    run_test(|| async {
        let writer = PrivateKey::from_seed(2);
        let mut ledger = OracleLedger::new(MemoryStore::default());

        let payload = vec![0; MAX_PAYLOAD_SIZE + 1];
        let err = ledger
            .apply_transaction(
                &append_tx(&writer, 0, namespace(), 1, payload),
                context(1_000),
            )
            .await
            .unwrap_err();
        assert_eq!(err, OracleError::PayloadTooLarge);

        let proof = Some(vec![0; MAX_PROOF_SIZE + 1]);
        let err = ledger
            .apply_transaction(
                &append_tx_with_proof(&writer, 0, namespace(), 1, Vec::new(), proof),
                context(1_000),
            )
            .await
            .unwrap_err();
        assert_eq!(err, OracleError::ProofTooLarge);
    });
}

#[test]
fn transaction_codec_round_trips() {
    let writer = PrivateKey::from_seed(1);
    let tx = append_tx(&writer, 0, namespace(), 3, b"payload".to_vec());
    let encoded = tx.encode();

    assert_eq!(Transaction::decode(encoded).unwrap(), tx);
}

#[test]
fn multisig_authorization_cannot_impersonate_another_account() {
    run_test(|| async {
        let attacker = PrivateKey::from_seed(2);
        let victim = Address::external(&PrivateKey::from_seed(3).public_key());
        let policy = MultisigPolicy::new(1, vec![attacker.public_key()]).unwrap();
        let tx = Transaction::sign_multisig(
            victim.clone(),
            policy,
            &[&attacker],
            0,
            OracleOperation::AppendRecord {
                namespace: namespace(),
                interval: IntervalKey::new(1),
                payload: b"forged".to_vec(),
                proof: None,
            },
        );
        assert!(tx.verify().is_err());

        let mut ledger = OracleLedger::new(MemoryStore::default());
        assert_eq!(
            ledger
                .apply_transaction(&tx, context(1_000))
                .await
                .unwrap_err(),
            OracleError::UnsupportedAuthorization
        );
        assert_eq!(ledger.db().nonce(&victim).await.unwrap(), 0);
        assert!(ledger
            .records_by_writer(&victim, IntervalKey::new(1), IntervalKey::new(1))
            .await
            .unwrap()
            .is_empty());

        let writer = PrivateKey::from_seed(4);
        let policy = MultisigPolicy::new(1, vec![writer.public_key()]).unwrap();
        let account = Address::multisig(&policy);
        let bound = Transaction::sign_multisig(
            account.clone(),
            policy,
            &[&writer],
            0,
            OracleOperation::AppendRecord {
                namespace: namespace(),
                interval: IntervalKey::new(1),
                payload: b"bound".to_vec(),
                proof: None,
            },
        );
        ledger
            .apply_transaction(&bound, context(1_000))
            .await
            .expect("policy-derived multisig");
        assert_eq!(ledger.db().nonce(&account).await.unwrap(), 1);
    });
}

#[test]
fn genesis_is_noop_for_permissionless_oracle() {
    run_test(|| async {
        let writer = PrivateKey::from_seed(2);
        let mut ledger = OracleLedger::new(MemoryStore::default());

        ledger.apply_genesis(&OracleGenesis {}).await.unwrap();
        ledger
            .apply_transaction(
                &append_tx(&writer, 0, namespace(), 1, b"from-genesis".to_vec()),
                context(1_000),
            )
            .await
            .unwrap();

        let records = ledger
            .records_by_namespace(&namespace(), IntervalKey::new(1), IntervalKey::new(1))
            .await
            .unwrap();
        assert_eq!(records[0].payload, b"from-genesis");
    });
}

#[test]
fn append_rejects_multisig_for_another_account() {
    run_test(|| async {
        let victim_key = PrivateKey::from_seed(1);
        let attacker = PrivateKey::from_seed(2);
        let victim = Address::external(&victim_key.public_key());
        let policy = MultisigPolicy::new(1, vec![attacker.public_key()]).unwrap();
        let tx = Transaction::sign_multisig(
            victim.clone(),
            policy,
            &[&attacker],
            0,
            OracleOperation::AppendRecord {
                namespace: namespace(),
                interval: IntervalKey::new(1),
                payload: b"forged".to_vec(),
                proof: None,
            },
        );
        assert!(tx.verify().is_err());

        let mut ledger = OracleLedger::new(MemoryStore::default());
        let err = ledger
            .apply_transaction(&tx, context(1_000))
            .await
            .unwrap_err();
        assert_eq!(err, OracleError::UnsupportedAuthorization);
        assert!(ledger
            .records_by_writer(&victim, IntervalKey::new(1), IntervalKey::new(1))
            .await
            .unwrap()
            .is_empty());
    });
}

#[test]
fn single_authorization_cannot_impersonate_another_account() {
    run_test(|| async {
        let attacker = PrivateKey::from_seed(2);
        let victim = Address::external(&PrivateKey::from_seed(3).public_key());
        let mut tx = append_tx(&attacker, 0, namespace(), 1, b"spoofed".to_vec());
        tx.account_id = victim.clone();

        let mut ledger = OracleLedger::new(MemoryStore::default());
        let err = ledger
            .apply_transaction(&tx, context(1_000))
            .await
            .unwrap_err();
        assert_eq!(err, OracleError::UnsupportedAuthorization);
        assert!(ledger
            .records_by_writer(&victim, IntervalKey::new(1), IntervalKey::new(1))
            .await
            .unwrap()
            .is_empty());
    });
}

#[test]
fn nonce_overflow_precedes_record_write() {
    run_test(|| async {
        let writer = PrivateKey::from_seed(2);
        let writer_addr = Address::external(&writer.public_key());
        let mut store = MemoryStore::default();
        store.set_nonce(&writer_addr, u64::MAX);
        let mut ledger = OracleLedger::new(store);

        let tx = append_tx(&writer, u64::MAX, namespace(), 1, b"overflow".to_vec());
        let err = ledger
            .apply_transaction(&tx, context(1_000))
            .await
            .unwrap_err();
        assert_eq!(err, OracleError::NonceOverflow);
        assert!(ledger
            .records_by_writer(&writer_addr, IntervalKey::new(1), IntervalKey::new(1))
            .await
            .unwrap()
            .is_empty());
    });
}

#[test]
fn namespace_bucket_cap_prevents_unindexed_writes_and_query_is_bounded() {
    run_test(|| async {
        let first_writer = PrivateKey::from_seed(10);
        let second_writer = PrivateKey::from_seed(11);
        let second_addr = Address::external(&second_writer.public_key());
        let mut ledger = OracleLedger::new(MemoryStore::default());

        // Fill the shared (namespace, interval=1) bucket completely.
        for nonce in 0..crate::MAX_RECORDS_PER_BUCKET as u64 {
            ledger
                .apply_transaction(
                    &append_tx(&first_writer, nonce, namespace(), 1, vec![1]),
                    context(1_000),
                )
                .await
                .unwrap();
        }

        // Neither the original writer nor a new signer may persist hidden
        // records past MAX_RECORDS_PER_BUCKET in the saturated bucket.
        assert_eq!(
            ledger
                .apply_transaction(
                    &append_tx(
                        &first_writer,
                        crate::MAX_RECORDS_PER_BUCKET as u64,
                        namespace(),
                        1,
                        vec![1],
                    ),
                    context(1_000),
                )
                .await
                .unwrap_err(),
            OracleError::IndexFull
        );
        assert_eq!(
            ledger
                .apply_transaction(
                    &append_tx(&second_writer, 0, namespace(), 1, b"overflow".to_vec()),
                    context(2_000),
                )
                .await
                .unwrap_err(),
            OracleError::IndexFull
        );
        assert!(ledger
            .records_by_writer(&second_addr, IntervalKey::new(1), IntervalKey::new(1))
            .await
            .unwrap()
            .is_empty());

        // The rejected write did not advance second_writer's nonce, so writing
        // to the next interval with nonce 0 succeeds.
        ledger
            .apply_transaction(
                &append_tx(&second_writer, 0, namespace(), 2, b"second-bucket".to_vec()),
                context(3_000),
            )
            .await
            .unwrap();
        let records = ledger
            .records_by_writer(&second_addr, IntervalKey::new(2), IntervalKey::new(2))
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].payload, b"second-bucket");

        // Spanning two buckets whose combined record count exceeds MAX_QUERY_RECORDS fails.
        let err = ledger
            .records_by_namespace(&namespace(), IntervalKey::new(1), IntervalKey::new(2))
            .await
            .unwrap_err();
        assert!(matches!(err, OracleError::InvalidQuery(_)));
    });
}
