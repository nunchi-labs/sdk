use crate::{
    protector::{ProtectionError, SealedRecord, StorageProtector},
    state::{
        CreatePlayerError, Dealer, Epoch as EpochState, Error as StorageError, Reconciliation,
        ReconciliationPhase, Storage,
    },
};
use bytes::Bytes;
use commonware_codec::{Encode, RangeCfg, ReadExt};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::{
            DealerPrivMsg, DealerPubMsg, Info, Player, PlayerAck, Reveal,
        },
        primitives::{
            group::{Private, Scalar, Share},
            sharing::Mode,
            variant::MinPk,
        },
    },
    ed25519::{self},
    sha256::Digest,
    transcript::Summary,
    Signer,
};
use commonware_macros::test_traced;
use commonware_math::algebra::{Random, Ring};
use commonware_runtime::{
    buffer::paged::{page_size, CacheRef},
    deterministic, Clock, Metrics, ReadOptions, Runner, Storage as RuntimeStorage,
    Supervisor as _,
};
use commonware_storage::{
    journal::segmented::variable::{Config as SVConfig, Journal as SVJournal},
    metadata::{Config as MetadataConfig, Metadata},
    Context as StorageContext,
};
use commonware_utils::{ordered::Set, test_rng, TestRng, N3f1, Participant, NZU32, NZUsize};
use rand::CryptoRng;
use std::collections::BTreeMap;

const TEST_NAMESPACE: &[u8] = b"test_dkg";
const TEST_STORAGE_KEY: [u8; 32] = [7u8; 32];
const WRONG_STORAGE_KEY: [u8; 32] = [8u8; 32];

fn create_test_signers(n: usize) -> Vec<ed25519::PrivateKey> {
    (0..n)
        .map(|i| {
            let mut rng = TestRng::new(i as u64);
            ed25519::PrivateKey::random(&mut rng)
        })
        .collect()
}

fn create_round_info(signers: &[ed25519::PrivateKey]) -> Info<MinPk, ed25519::PublicKey> {
    let players = Set::from_iter_dedup(signers.iter().map(|s| s.public_key()));
    let dealers = players.clone();
    Info::new::<N3f1>(
        TEST_NAMESPACE,
        0,
        None,
        Mode::NonZeroCounter,
            Reveal::V1,
        dealers,
        players,
    )
    .expect("valid info")
}

async fn init_storage<E>(
    context: E,
    partition: &str,
    key: [u8; 32],
    namespace: Vec<u8>,
    public_key: ed25519::PublicKey,
) -> Storage<E, MinPk, ed25519::PublicKey>
where
    E: Clock + RuntimeStorage + Metrics + CryptoRng,
{
    Storage::<_, MinPk, ed25519::PublicKey>::init(
        context,
        partition,
        StorageProtector::new(key),
        namespace,
        public_key,
        NZU32!(10),
        crate::MAX_SUPPORTED_MODE,
    )
    .await
    .expect("storage init should succeed")
}

fn epoch_state<E>(
    context: &mut E,
    round: u64,
    share: Option<Share>,
) -> EpochState<MinPk, ed25519::PublicKey>
where
    E: CryptoRng,
{
    EpochState {
        round,
        rng_seed: Summary::random(context),
        output: None,
        share,
    }
}

fn test_dealing(
    signers: &[ed25519::PrivateKey],
) -> (ed25519::PublicKey, DealerPubMsg<MinPk>, DealerPrivMsg) {
    let round_info = create_round_info(signers);
    let dealer_signer = signers[0].clone();
    let player = signers[1].public_key();
    let mut rng = test_rng();
    let (_crypto_dealer, pub_msg, priv_msgs) =
        commonware_cryptography::bls12381::dkg::feldman_desmedt::Dealer::<MinPk, _>::start::<
            N3f1,
        >(&mut rng, round_info, dealer_signer.clone(), None)
        .expect("valid dealer");
    let priv_msg = priv_msgs
        .into_iter()
        .find(|(candidate, _)| *candidate == player)
        .map(|(_, priv_msg)| priv_msg)
        .expect("player should have a share");
    (dealer_signer.public_key(), pub_msg, priv_msg)
}

fn finalized_dealer_log(
    signers: &[ed25519::PrivateKey],
    dealer_index: usize,
) -> (
    ed25519::PublicKey,
    commonware_cryptography::bls12381::dkg::feldman_desmedt::DealerLog<
        MinPk,
        ed25519::PublicKey,
    >,
) {
    let round_info = create_round_info(signers);
    let dealer_signer = signers[dealer_index].clone();
    let dealer_pk = dealer_signer.public_key();
    let mut rng = test_rng();
    let (mut dealer, pub_msg, priv_msgs) =
        commonware_cryptography::bls12381::dkg::feldman_desmedt::Dealer::<MinPk, _>::start::<
            N3f1,
        >(&mut rng, round_info.clone(), dealer_signer, None)
        .expect("valid dealer");
    for (player_pk, priv_msg) in priv_msgs {
        let player_signer = signers
            .iter()
            .find(|candidate| candidate.public_key() == player_pk)
            .expect("player signer should exist")
            .clone();
        let mut player = Player::new(round_info.clone(), player_signer).expect("valid player");
        let ack = player
            .dealer_message::<N3f1>(dealer_pk.clone(), pub_msg.clone(), priv_msg)
            .expect("valid dealing")
            .expect("dealing should be acknowledged");
        dealer.receive_player_ack(player_pk, ack).unwrap();
    }
    let signed = dealer.finalize::<N3f1>();
    signed
        .check(&round_info)
        .expect("finalized log should check")
}

async fn corrupt_epoch_record<E>(context: E, partition: &str, epoch: Epoch)
where
    E: StorageContext,
{
    let mut metadata = Metadata::<_, u64, SealedRecord>::init(
        context,
        MetadataConfig {
            partition: format!("{partition}_states"),
            codec_config: RangeCfg::from(..),
        },
    )
    .await
    .expect("metadata init should succeed");
    let record = metadata
        .get_mut(&epoch.get())
        .expect("epoch record should exist");
    let mut ciphertext = record.ciphertext.to_vec();
    let byte = ciphertext
        .first_mut()
        .expect("sealed record should have ciphertext");
    *byte ^= 1;
    record.ciphertext = Bytes::from(ciphertext);
    let _ = metadata.sync().await.expect("metadata sync should succeed");
}

async fn append_corrupt_journal_event<E>(context: E, partition: &str, epoch: Epoch)
where
    E: Clock + RuntimeStorage + Metrics,
{
    let page_cache = CacheRef::new(page_size(1 << 12), NZUsize!(1 << 13));
    let mut replay = SVJournal::init(
        context,
        SVConfig {
            partition: format!("{partition}_msgs"),
            compression: None,
            codec_config: RangeCfg::from(..),
            page_cache,
            write_buffer: NZUsize!(1 << 12),
            replay_buffer: NZUsize!(1 << 20),
        },
        ReadOptions::default(),
    )
    .await
    .expect("journal init should succeed");
    while let Some(result) = replay.next().await {
        result.expect("journal replay should succeed");
    }
    let msgs = replay.finish().expect("journal replay should finish");
    let record = SealedRecord {
        version: 0,
        nonce: [0u8; 12],
        ciphertext: Bytes::from_static(b"corrupt-dkg-event"),
    };
    let (msgs, _, _) = msgs
        .append(epoch.get(), &record)
        .await
        .expect("append corrupt event");
    let _ = msgs.sync(epoch.get()).await.expect("journal sync should succeed");
}

fn assert_open_failure<T>(result: Result<T, StorageError>, message: &str) {
    match result {
        Err(StorageError::Protection(ProtectionError::Open)) => {}
        Err(err) => panic!("expected protection open failure, got {err}"),
        Ok(_) => panic!("{message}"),
    }
}

#[test_traced]
fn storage_recovers_sealed_metadata_and_journal_records() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "sealed_recovery";
        let epoch = Epoch::new(1);
        let state = epoch_state(
            &mut context,
            7,
            Some(Share::new(Participant::new(1), Private::new(Scalar::one()))),
        );
        let (dealer, pub_msg, priv_msg) = test_dealing(&signers);

        let mut storage = init_storage(
            context.child("storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
        )
        .await;
        storage
            .set_epoch(epoch, state.clone())
            .await
            .expect("set epoch should succeed");
        storage
            .append_dealing(epoch, dealer.clone(), pub_msg.clone(), priv_msg.clone())
            .await
            .expect("append dealing should succeed");
        drop(storage);

        let recovered = init_storage(
            context.child("recovered_storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key,
        )
        .await;

        let (recovered_epoch, recovered_state) =
            recovered.epoch().expect("epoch should recover");
        assert_eq!(recovered_epoch, epoch);
        assert_eq!(recovered_state.round, state.round);
        assert_eq!(recovered_state.rng_seed, state.rng_seed);
        assert_eq!(recovered_state.share, state.share);
        assert_eq!(
            recovered.dealings(epoch),
            vec![(dealer, pub_msg, priv_msg)]
        );
    });
}

#[test_traced]
fn storage_recovery_rejects_wrong_key() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "wrong_key_recovery";

        let mut storage = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("storage"),
            partition,
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");
        storage
            .set_epoch(
                Epoch::zero(),
                EpochState {
                    round: 0,
                    rng_seed: Summary::random(&mut context),
                    output: None,
                    share: None,
                },
            )
            .await
            .expect("set epoch should succeed");
        drop(storage);

        let result = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("wrong_key_storage"),
            partition,
            StorageProtector::new(WRONG_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            public_key,
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await;

        match result {
            Err(StorageError::Protection(ProtectionError::Open)) => {}
            Err(err) => panic!("expected protection open failure, got {err}"),
            Ok(_) => panic!("wrong key should fail closed"),
        }
    });
}

#[test_traced]
fn storage_recovery_rejects_wrong_associated_data() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "wrong_ad_recovery";

        let mut storage = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("storage"),
            partition,
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");
        storage
            .set_epoch(
                Epoch::zero(),
                EpochState {
                    round: 0,
                    rng_seed: Summary::random(&mut context),
                    output: None,
                    share: None,
                },
            )
            .await
            .expect("set epoch should succeed");
        drop(storage);

        let result = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("wrong_ad_storage"),
            partition,
            StorageProtector::new(TEST_STORAGE_KEY),
            b"wrong_namespace".to_vec(),
            public_key,
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await;

        match result {
            Err(StorageError::Protection(ProtectionError::Open)) => {}
            Err(err) => panic!("expected protection open failure, got {err}"),
            Ok(_) => panic!("wrong associated data should fail closed"),
        }
    });
}

#[test_traced]
fn storage_recovery_rejects_corrupted_record() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "corrupted_record_recovery";
        let epoch = Epoch::zero();

        let mut storage = init_storage(
            context.child("storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
        )
        .await;
        storage
            .set_epoch(epoch, epoch_state(&mut context, 0, None))
            .await
            .expect("set epoch should succeed");
        drop(storage);

        corrupt_epoch_record(context.child("metadata"), partition, epoch).await;

        let result = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("corrupted_storage"),
            partition,
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            public_key,
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await;
        assert_open_failure(result, "corrupted record should fail closed");
    });
}

#[test_traced]
fn storage_recovery_rejects_corrupted_journal_event() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "corrupted_journal_recovery";
        let epoch = Epoch::zero();
        let (dealer, pub_msg, priv_msg) = test_dealing(&signers);

        let mut storage = init_storage(
            context.child("storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
        )
        .await;
        storage
            .set_epoch(epoch, epoch_state(&mut context, 0, None))
            .await
            .expect("set epoch should succeed");
        storage
            .append_dealing(epoch, dealer, pub_msg, priv_msg)
            .await
            .expect("append dealing should succeed");
        drop(storage);

        append_corrupt_journal_event(context.child("journal"), partition, epoch).await;

        let result = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("corrupted_journal_storage"),
            partition,
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            public_key,
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await;
        assert_open_failure(result, "corrupted journal event should fail closed");
    });
}

#[test_traced]
fn storage_prune_removes_old_sealed_records_after_restart() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "pruned_sealed_records";
        let (dealer, pub_msg, priv_msg) = test_dealing(&signers);

        let mut storage = init_storage(
            context.child("storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
        )
        .await;
        for raw_epoch in 0..=2 {
            let epoch = Epoch::new(raw_epoch);
            storage
                .set_epoch(epoch, epoch_state(&mut context, raw_epoch, None))
                .await
                .expect("set epoch should succeed");
            storage
                .append_dealing(epoch, dealer.clone(), pub_msg.clone(), priv_msg.clone())
                .await
                .expect("append dealing should succeed");
        }
        storage
            .prune(Epoch::new(2))
            .await
            .expect("prune should succeed");
        drop(storage);

        let recovered = init_storage(
            context.child("recovered_storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key,
        )
        .await;

        let (recovered_epoch, recovered_state) =
            recovered.epoch().expect("epoch should recover");
        assert_eq!(recovered_epoch, Epoch::new(2));
        assert_eq!(recovered_state.round, 2);
        assert!(recovered.dealings(Epoch::zero()).is_empty());
        assert!(recovered.dealings(Epoch::new(1)).is_empty());
        assert_eq!(
            recovered.dealings(Epoch::new(2)),
            vec![(dealer, pub_msg, priv_msg)]
        );
    });
}

#[test_traced]
fn storage_recovers_no_share_observer_epoch() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "no_share_observer_epoch";
        let epoch = Epoch::new(3);
        let participants = Set::from_iter_dedup(signers.iter().map(|s| s.public_key()));
        let (output, _) =
            commonware_cryptography::bls12381::dkg::feldman_desmedt::deal::<MinPk, _, N3f1>(
                &mut context,
                Mode::NonZeroCounter,
                participants,
            )
            .expect("deal should succeed");

        let state = EpochState {
            round: 3,
            rng_seed: Summary::random(&mut context),
            output: Some(output),
            share: None,
        };
        let mut storage = init_storage(
            context.child("storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
        )
        .await;
        storage
            .set_epoch(epoch, state)
            .await
            .expect("set epoch should succeed");
        drop(storage);

        let recovered = init_storage(
            context.child("recovered_storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key,
        )
        .await;
        let (recovered_epoch, recovered_state) =
            recovered.epoch().expect("epoch should recover");
        assert_eq!(recovered_epoch, epoch);
        assert_eq!(recovered_state.round, 3);
        assert!(recovered_state.output.is_some());
        assert!(recovered_state.share.is_none());
    });
}

#[test_traced]
fn storage_recovers_reconciliation_phase_from_separate_partition() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "reconciliation_marker";
        let marker = Reconciliation {
            format_version: crate::STATE_FORMAT_VERSION,
            checkpoint_digest: Digest([9; 32]),
            target_epoch: Epoch::new(15),
            phase: ReconciliationPhase::Importing,
        };

        let mut storage = init_storage(
            context.child("storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
        )
        .await;
        storage
            .set_reconciliation(marker.clone())
            .await
            .expect("reconciliation marker should persist");
        drop(storage);

        let mut recovered = init_storage(
            context.child("recovered_storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key,
        )
        .await;
        assert_eq!(recovered.reconciliation(), Some(marker.clone()));

        let complete = Reconciliation {
            phase: ReconciliationPhase::Complete,
            ..marker
        };
        recovered
            .set_reconciliation(complete.clone())
            .await
            .expect("completed marker should persist");
        drop(recovered);

        let recovered = init_storage(
            context.child("completed_storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            signers[0].public_key(),
        )
        .await;
        assert_eq!(recovered.reconciliation(), Some(complete));
    });
}

#[test_traced]
fn create_player_returns_missing_dealing_for_imported_public_logs() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let player_signer = signers[1].clone();
        let player_pk = player_signer.public_key();
        let partition = "missing_player_dealing";
        let epoch = Epoch::zero();
        let round_info = create_round_info(&signers);
        let (dealer_pk, log) = finalized_dealer_log(&signers, 0);

        let mut storage = init_storage(
            context.child("storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            player_pk,
        )
        .await;
        storage
            .set_epoch(epoch, epoch_state(&mut context, 0, None))
            .await
            .expect("set epoch should succeed");
        storage
            .append_log(epoch, dealer_pk, log)
            .await
            .expect("append log should succeed");

        match storage.create_player::<ed25519::PrivateKey, N3f1>(
            epoch,
            player_signer,
            round_info,
        ) {
            Err(CreatePlayerError::MissingPlayerDealing) => {}
            Err(err) => panic!("expected missing private dealing, got {err}"),
            Ok(_) => panic!("missing private dealing should be reported"),
        }
    });
}

#[test_traced]
fn test_dealer_handle_returns_false_when_player_not_in_unsent() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let signers = create_test_signers(4);
        let round_info = create_round_info(&signers);

        let mut storage = Storage::<_, MinPk, _>::init(
            context.child("storage"),
            "test",
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            signers[0].public_key(),
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");

        let dealer_signer = signers[0].clone();
        let mut rng = test_rng();
        let (crypto_dealer, pub_msg, priv_msgs) =
            commonware_cryptography::bls12381::dkg::feldman_desmedt::Dealer::<MinPk, _>::start::<
                N3f1,
            >(&mut rng, round_info, dealer_signer, None)
            .expect("valid dealer");

        let unsent: BTreeMap<_, _> = priv_msgs.into_iter().collect();
        let mut dealer = Dealer::new(Some(crypto_dealer), pub_msg, unsent);

        let unknown_player = {
            let mut rng = TestRng::new(100);
            ed25519::PrivateKey::random(&mut rng).public_key()
        };
        let mut encoded = signers[1].sign(b"ns", b"msg").encode();
        let fake_ack = PlayerAck::read(&mut encoded).expect("valid ack");

        let result = dealer
            .handle(&mut storage, Epoch::zero(), unknown_player, fake_ack)
            .await;

        assert!(
            !result,
            "handle should return false when player not in unsent"
        );
        assert!(
            storage.acks(Epoch::zero()).is_empty(),
            "rejected ack must not be journaled"
        );
    });
}

#[test_traced]
fn test_dealer_handle_returns_false_when_crypto_dealer_is_none() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let signers = create_test_signers(4);
        let round_info = create_round_info(&signers);

        let mut storage = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("storage"),
            "test",
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            signers[0].public_key(),
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");

        let dealer_signer = signers[0].clone();
        let mut rng = test_rng();
        let (_crypto_dealer, pub_msg, priv_msgs) =
            commonware_cryptography::bls12381::dkg::feldman_desmedt::Dealer::<MinPk, _>::start::<
                N3f1,
            >(&mut rng, round_info, dealer_signer, None)
            .expect("valid dealer");

        let player = signers[1].public_key();
        let mut unsent: BTreeMap<_, _> = priv_msgs.into_iter().collect();
        unsent.insert(player.clone(), DealerPrivMsg::new(Scalar::one()));

        let mut dealer = Dealer::<MinPk, ed25519::PrivateKey>::new(None, pub_msg, unsent);

        let sig = signers[1].sign(b"ns", b"msg");
        let mut encoded = sig.encode();
        let fake_ack: PlayerAck<ed25519::PublicKey> =
            PlayerAck::read(&mut encoded).expect("valid ack");

        let result = dealer
            .handle(&mut storage, Epoch::zero(), player, fake_ack)
            .await;

        assert!(
            !result,
            "handle should return false when crypto dealer is None"
        );
        assert!(
            storage.acks(Epoch::zero()).is_empty(),
            "an ack for a missing dealer must not be journaled"
        );
    });
}

#[test_traced]
fn test_late_ack_after_finalize_is_not_persisted() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let signers = create_test_signers(4);
        let round_info = create_round_info(&signers);

        let mut storage = Storage::<_, MinPk, _>::init(
            context.child("storage"),
            "test",
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            signers[0].public_key(),
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");

        let dealer_signer = signers[0].clone();
        let mut rng = test_rng();
        let (crypto_dealer, pub_msg, priv_msgs) =
            commonware_cryptography::bls12381::dkg::feldman_desmedt::Dealer::<MinPk, _>::start::<
                N3f1,
            >(&mut rng, round_info.clone(), dealer_signer.clone(), None)
            .expect("valid dealer");

        let unsent: BTreeMap<_, _> = priv_msgs.into_iter().collect();
        let mut dealer = Dealer::new(Some(crypto_dealer), pub_msg.clone(), unsent);

        let player_signer = signers[1].clone();
        let player_pk = player_signer.public_key();
        let player_priv_msg = dealer
            .shares_to_distribute()
            .find(|(player, _, _)| *player == player_pk)
            .map(|(_, _, priv_msg)| priv_msg)
            .expect("player should have a share");

        let mut crypto_player = Player::new(round_info, player_signer).expect("valid player");
        let ack = crypto_player
            .dealer_message::<N3f1>(dealer_signer.public_key(), pub_msg, player_priv_msg)
            .expect("valid dealing")
            .expect("valid ack");

        dealer
            .finalize::<_, N3f1>(&mut storage, Epoch::zero())
            .await
            .expect("dealer finalize should persist");
        let log = dealer.finalized().expect("finalized log");

        let result = dealer
            .handle(&mut storage, Epoch::zero(), player_pk, ack)
            .await;

        assert!(!result, "late ack must not be applied after finalize");
        assert!(
            storage.acks(Epoch::zero()).is_empty(),
            "late ack must not be journaled"
        );
        assert_eq!(dealer.finalized().expect("log").encode(), log.encode());
    });
}

#[test_traced]
fn test_dealer_handle_returns_true_for_valid_ack() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let signers = create_test_signers(4);
        let round_info = create_round_info(&signers);

        let mut storage = Storage::<_, MinPk, _>::init(
            context.child("storage"),
            "test",
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            signers[0].public_key(),
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");

        let dealer_signer = signers[0].clone();
        let mut rng = test_rng();
        let (crypto_dealer, pub_msg, priv_msgs) =
            commonware_cryptography::bls12381::dkg::feldman_desmedt::Dealer::<MinPk, _>::start::<
                N3f1,
            >(&mut rng, round_info.clone(), dealer_signer.clone(), None)
            .expect("valid dealer");

        let unsent: BTreeMap<_, _> = priv_msgs.into_iter().collect();
        let mut dealer = Dealer::new(Some(crypto_dealer), pub_msg.clone(), unsent);

        let player_signer = signers[1].clone();
        let player_pk = player_signer.public_key();
        let player_priv_msg = dealer
            .shares_to_distribute()
            .find(|(p, _, _)| *p == player_pk)
            .map(|(_, _, priv_msg)| priv_msg)
            .expect("player should have a share");

        let mut crypto_player =
            commonware_cryptography::bls12381::dkg::feldman_desmedt::Player::new(
                round_info,
                player_signer,
            )
            .expect("valid player");
        let ack = crypto_player
            .dealer_message::<N3f1>(
                dealer_signer.public_key(),
                pub_msg,
                player_priv_msg,
            )
            .expect("valid dealing")
            .expect("valid ack");

        let result = dealer
            .handle(&mut storage, Epoch::zero(), player_pk, ack)
            .await;

        assert!(result, "handle should return true for valid ack");
    });
}

#[test_traced]
fn test_dealer_handle_returns_false_for_duplicate_ack() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let signers = create_test_signers(4);
        let round_info = create_round_info(&signers);

        let mut storage = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("storage"),
            "test",
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            signers[0].public_key(),
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");

        let dealer_signer = signers[0].clone();
        let mut rng = test_rng();
        let (crypto_dealer, pub_msg, priv_msgs) =
            commonware_cryptography::bls12381::dkg::feldman_desmedt::Dealer::<MinPk, _>::start::<
                N3f1,
            >(&mut rng, round_info.clone(), dealer_signer.clone(), None)
            .expect("valid dealer");

        let unsent: BTreeMap<_, _> = priv_msgs.into_iter().collect();
        let mut dealer = Dealer::new(Some(crypto_dealer), pub_msg.clone(), unsent);

        let player_signer = signers[1].clone();
        let player_pk = player_signer.public_key();
        let player_priv_msg = dealer
            .shares_to_distribute()
            .find(|(p, _, _)| *p == player_pk)
            .map(|(_, _, priv_msg)| priv_msg)
            .expect("player should have a share");

        let mut crypto_player =
            commonware_cryptography::bls12381::dkg::feldman_desmedt::Player::new(
                round_info,
                player_signer,
            )
            .expect("valid player");
        let ack = crypto_player
            .dealer_message::<N3f1>(
                dealer_signer.public_key(),
                pub_msg,
                player_priv_msg,
            )
            .expect("valid dealing")
            .expect("valid ack");

        let result = dealer
            .handle(&mut storage, Epoch::zero(), player_pk.clone(), ack.clone())
            .await;
        assert!(result, "first ack should succeed");

        let result = dealer
            .handle(&mut storage, Epoch::zero(), player_pk, ack)
            .await;
        assert!(!result, "duplicate ack should return false");
    });
}

#[test_traced]
fn invalid_ack_does_not_change_the_recovered_dealer_log() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let round_info = create_round_info(&signers);
        let epoch = Epoch::zero();
        let dealer_signer = signers[0].clone();
        let dealer_pk = dealer_signer.public_key();
        let seed = Summary::random(&mut context);

        let mut storage = init_storage(
            context.child("storage"),
            "invalid_ack_recovery",
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            dealer_pk.clone(),
        )
        .await;
        let mut dealer = storage
            .create_dealer::<_, N3f1>(
                epoch,
                dealer_signer.clone(),
                round_info.clone(),
                None,
                seed,
            )
            .expect("dealer");

        let player_signer = signers[1].clone();
        let player_pk = player_signer.public_key();
        let (pub_msg, priv_msg) = dealer
            .shares_to_distribute()
            .find(|(player, _, _)| *player == player_pk)
            .map(|(_, pub_msg, priv_msg)| (pub_msg, priv_msg))
            .expect("player share");
        let mut encoded = player_signer.sign(b"ns", b"msg").encode();
        let fake_ack = PlayerAck::read(&mut encoded).expect("ack bytes");
        assert!(
            !dealer
                .handle(&mut storage, epoch, player_pk.clone(), fake_ack)
                .await,
            "invalid ack must be rejected"
        );
        assert!(
            storage.acks(epoch).is_empty(),
            "rejected ack must not occupy the player slot"
        );

        let mut crypto_player = Player::new(round_info.clone(), player_signer).expect("player");
        let ack = crypto_player
            .dealer_message::<N3f1>(dealer_pk, pub_msg, priv_msg)
            .expect("valid dealing")
            .expect("valid ack");
        assert!(
            dealer
                .handle(&mut storage, epoch, player_pk.clone(), ack.clone())
                .await,
            "later valid ack must be applied"
        );
        assert_eq!(storage.acks(epoch), vec![(player_pk.clone(), ack)]);

        let mut recovered = storage
            .create_dealer::<_, N3f1>(epoch, dealer_signer, round_info, None, seed)
            .expect("recovered dealer");
        assert!(
            recovered
                .shares_to_distribute()
                .all(|(player, _, _)| player != player_pk),
            "recovery must replay the valid ack"
        );
        dealer
            .finalize::<_, N3f1>(&mut storage, epoch)
            .await
            .expect("dealer finalize should persist");
        recovered
            .finalize::<_, N3f1>(&mut storage, epoch)
            .await
            .expect("recovered dealer finalize should succeed");
        assert_eq!(
            dealer.finalized().expect("live log").encode(),
            recovered.finalized().expect("recovered log").encode(),
            "restart must sign the same dealer log"
        );
    });
}

#[test_traced]
fn finalized_dealer_log_persists_across_restart_and_rejects_late_acks() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let round_info = create_round_info(&signers);
        let dealer_signer = signers[0].clone();
        let dealer_pk = dealer_signer.public_key();
        let epoch = Epoch::zero();
        let partition = "dealer_finalize_restart";
        let seed = Summary::random(&mut context);

        let mut storage = Storage::<_, MinPk, _>::init(
            context.child("storage_1"),
            partition,
            StorageProtector::new(TEST_STORAGE_KEY),
            b"dkg_test_namespace".to_vec(),
            dealer_pk.clone(),
            NZU32!(4),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");

        let mut dealer = storage
            .create_dealer::<_, N3f1>(epoch, dealer_signer.clone(), round_info.clone(), None, seed)
            .expect("dealer should be created");

        let player_signer = signers[1].clone();
        let player_pk = player_signer.public_key();
        let (pub_msg, priv_msg) = dealer
            .shares_to_distribute()
            .find(|(player, _, _)| *player == player_pk)
            .map(|(_, pub_msg, priv_msg)| (pub_msg, priv_msg))
            .expect("player should have a share");

        // Finalize before receiving player 1's ack, then simulate a crash before block inclusion.
        dealer
            .finalize::<_, N3f1>(&mut storage, epoch)
            .await
            .expect("finalize should persist");
        let log_before_crash = dealer.finalized().expect("finalized log");
        drop(dealer);
        drop(storage);

        let mut recovered_storage = Storage::<_, MinPk, _>::init(
            context.child("storage_2"),
            partition,
            StorageProtector::new(TEST_STORAGE_KEY),
            b"dkg_test_namespace".to_vec(),
            dealer_pk.clone(),
            NZU32!(4),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage recovery should succeed");

        let mut recovered_dealer = recovered_storage
            .create_dealer::<_, N3f1>(epoch, dealer_signer, round_info.clone(), None, seed)
            .expect("recovered dealer should still expose persisted finalized log");

        let mut crypto_player = Player::new(round_info, player_signer).expect("valid player");
        let late_ack = crypto_player
            .dealer_message::<N3f1>(dealer_pk, pub_msg, priv_msg)
            .expect("valid dealing")
            .expect("valid ack");

        assert!(
            !recovered_dealer
                .handle(&mut recovered_storage, epoch, player_pk, late_ack)
                .await,
            "late ack after crash must be rejected once finalized log was persisted"
        );
        recovered_dealer
            .finalize::<_, N3f1>(&mut recovered_storage, epoch)
            .await
            .expect("re-finalize should be a no-op");
        let log_after_crash = recovered_dealer.finalized().expect("recovered log");
        assert_eq!(
            log_before_crash.encode(),
            log_after_crash.encode(),
            "dealer must not equivocate across crash/restart after finalize"
        );
    });
}

#[test_traced]
fn closed_storage_handles_return_storage_closed() {
    let executor = deterministic::Runner::default();
    executor.start(|mut context| async move {
        let signers = create_test_signers(4);
        let round_info = create_round_info(&signers);
        let dealer_signer = signers[0].clone();
        let player_signer = signers[1].clone();
        let epoch = Epoch::zero();
        let seed = Summary::random(&mut context);
        let (dealer_pk, pub_msg, priv_msg) = test_dealing(&signers);
        let marker = Reconciliation {
            format_version: crate::STATE_FORMAT_VERSION,
            checkpoint_digest: Digest([9; 32]),
            target_epoch: Epoch::new(3),
            phase: ReconciliationPhase::Importing,
        };

        let mut storage = init_storage(
            context.child("reconciliation"),
            "closed_reconciliation",
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            dealer_signer.public_key(),
        )
        .await;
        storage.close_reconciliation();
        assert!(matches!(
            storage.set_reconciliation(marker).await,
            Err(StorageError::StorageClosed)
        ));

        let mut storage = init_storage(
            context.child("states"),
            "closed_states",
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            dealer_signer.public_key(),
        )
        .await;
        storage.close_states();
        assert!(matches!(
            storage
                .set_epoch(epoch, epoch_state(&mut context, 0, None))
                .await,
            Err(StorageError::StorageClosed)
        ));

        let mut storage = init_storage(
            context.child("prune_msgs"),
            "closed_prune_msgs",
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            dealer_signer.public_key(),
        )
        .await;
        storage.close_msgs();
        assert!(matches!(
            storage.prune(Epoch::new(1)).await,
            Err(StorageError::StorageClosed)
        ));

        let mut storage = init_storage(
            context.child("prune_states"),
            "closed_prune_states",
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            dealer_signer.public_key(),
        )
        .await;
        storage.close_states();
        assert!(matches!(
            storage.prune(Epoch::new(1)).await,
            Err(StorageError::StorageClosed)
        ));

        let mut storage = init_storage(
            context.child("finalize"),
            "closed_finalize",
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            dealer_signer.public_key(),
        )
        .await;
        let mut dealer = storage
            .create_dealer::<_, N3f1>(
                epoch,
                dealer_signer.clone(),
                round_info.clone(),
                None,
                seed,
            )
            .expect("dealer should be created");
        storage.close_msgs();
        assert!(matches!(
            dealer.finalize::<_, N3f1>(&mut storage, epoch).await,
            Err(StorageError::StorageClosed)
        ));
        assert!(
            dealer.finalized().is_none(),
            "a log that failed to persist must not be cached"
        );

        let mut storage = init_storage(
            context.child("player"),
            "closed_player",
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            player_signer.public_key(),
        )
        .await;
        let player_pk = player_signer.public_key();
        let mut player = storage
            .create_player::<ed25519::PrivateKey, N3f1>(epoch, player_signer, round_info)
            .expect("player should be created");
        storage.close_msgs();
        assert!(
            player
                .handle::<_, N3f1>(
                    &mut storage,
                    epoch,
                    dealer_pk.clone(),
                    pub_msg.clone(),
                    priv_msg.clone(),
                )
                .await
                .is_none(),
            "a dealing that fails to persist must not be acknowledged"
        );
        assert!(
            storage.dealings(epoch).is_empty(),
            "failed dealing persistence must leave the journal unchanged"
        );
        assert!(matches!(
            storage
                .append_dealing(epoch, dealer_pk.clone(), pub_msg.clone(), priv_msg.clone())
                .await,
            Err(StorageError::StorageClosed)
        ));
        drop(storage);

        // Once storage is available again, redelivering the dealing must persist it
        // and emit the cached ack instead of permanently losing it.
        let mut recovered = init_storage(
            context.child("player_recovered"),
            "closed_player",
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            player_pk,
        )
        .await;
        let ack = player
            .handle::<_, N3f1>(
                &mut recovered,
                epoch,
                dealer_pk.clone(),
                pub_msg.clone(),
                priv_msg.clone(),
            )
            .await
            .expect("retried dealing must persist and return its ack");
        assert_eq!(recovered.dealings(epoch).len(), 1);
        assert_eq!(
            player
                .handle::<_, N3f1>(&mut recovered, epoch, dealer_pk, pub_msg, priv_msg)
                .await,
            Some(ack),
            "subsequent deliveries must return the same cached ack"
        );
    });
}

#[test_traced]
fn truncated_finalized_dealer_record_fails_recovery() {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let signers = create_test_signers(4);
        let public_key = signers[0].public_key();
        let partition = "truncated_finalized_log";
        let epoch = Epoch::zero();

        let mut storage = init_storage(
            context.child("storage"),
            partition,
            TEST_STORAGE_KEY,
            TEST_NAMESPACE.to_vec(),
            public_key.clone(),
        )
        .await;
        storage
            .append_plaintext_event(epoch, &[3])
            .await
            .expect("truncated finalized-log record should seal");
        drop(storage);

        let result = Storage::<_, MinPk, ed25519::PublicKey>::init(
            context.child("recovered"),
            partition,
            StorageProtector::new(TEST_STORAGE_KEY),
            TEST_NAMESPACE.to_vec(),
            public_key,
            NZU32!(10),
            crate::MAX_SUPPORTED_MODE,
        )
        .await;
        assert!(
            matches!(result, Err(StorageError::Decode(_))),
            "a truncated finalized dealer log should fail closed on recovery"
        );
    });
}
