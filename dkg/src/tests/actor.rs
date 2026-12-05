use super::super::*;
use crate::state::{Epoch as EpochState, Storage};
use crate::{
    orchestrator::Message, protector::StorageProtector, ContinueOnUpdate, PeerConfig, PostUpdate,
    Update, UpdateCallBack,
};
use bytes::BufMut;
use commonware_codec::Buf;
use commonware_actor::{mailbox, Feedback};
use commonware_codec::{Encode, EncodeSize, Error as CodecError, Read, ReadExt, Write};
use commonware_consensus::marshal::Update as MarshalUpdate;
use commonware_consensus::types::Epoch;
use commonware_consensus::{types::Height, Heightable, Reporter};
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::{
            deal, Dealer, DealerLog, DealerPrivMsg, DealerPubMsg, Info, Player, Reveal,
        },
        primitives::{group::Share, sharing::Mode, variant::MinSig},
    },
    ed25519::{PrivateKey, PublicKey as Ed25519PublicKey},
    sha256::{self, Sha256},
    transcript::Summary,
    Digest as _, Digestible, Hasher, PublicKey, Signer,
};
use commonware_macros::test_traced;
use commonware_math::algebra::Random;
use commonware_p2p::{utils::mocks::inert_channel, PeerSetSubscription, Provider};
use commonware_runtime::{deterministic, Clock, Runner, Supervisor as _};
use commonware_utils::{
    acknowledgement::Exact, channel::mpsc, Acknowledgement, N3f1, NZUsize, TryCollect, NZU32,
    NZU64,
};
use core::marker::PhantomData;
use futures::channel::oneshot;
use std::{collections::BTreeMap, future::Future, pin::Pin, time::Duration};

const TEST_STORAGE_KEY: [u8; 32] = [7u8; 32];

#[test]
fn static_secondaries_are_tracked_and_dealers_are_filtered() {
    let dealer = PrivateKey::from_seed(1).public_key();
    let observer = PrivateKey::from_seed(2).public_key();
    let other_player = PrivateKey::from_seed(3).public_key();
    let dealers = commonware_utils::ordered::Set::from_iter_dedup([dealer.clone()]);
    let players = commonware_utils::ordered::Set::from_iter_dedup([
        dealer.clone(),
        other_player.clone(),
    ]);
    let secondaries = commonware_utils::ordered::Set::from_iter_dedup([
        dealer.clone(),
        observer.clone(),
    ]);
    let tracked = crate::actor::tracked_peers(
        dealers,
        &players,
        &Default::default(),
        &secondaries,
    );

    assert!(tracked.primary.position(&dealer).is_some());
    assert!(tracked.secondary.position(&dealer).is_none());
    assert!(tracked.secondary.position(&observer).is_some());
    assert!(tracked.secondary.position(&other_player).is_some());
}

#[derive(Clone)]
struct TestBlock {
    height: Height,
    parent: sha256::Digest,
    reshare_log: Option<crate::DealerLog>,
}

impl Write for TestBlock {
    fn write(&self, writer: &mut impl BufMut) {
        self.height.write(writer);
        self.parent.write(writer);
    }
}

impl Read for TestBlock {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            height: Height::read(reader)?,
            parent: sha256::Digest::read(reader)?,
            reshare_log: None,
        })
    }
}

impl EncodeSize for TestBlock {
    fn encode_size(&self) -> usize {
        self.height.encode_size() + self.parent.encode_size()
    }
}

impl Digestible for TestBlock {
    type Digest = sha256::Digest;

    fn digest(&self) -> Self::Digest {
        sha256::Digest::EMPTY
    }
}

impl Heightable for TestBlock {
    fn height(&self) -> Height {
        self.height
    }
}

impl commonware_consensus::Block for TestBlock {
    fn parent(&self) -> Self::Digest {
        self.parent
    }
}

impl crate::ReshareBlock for TestBlock {
    fn reshare_log(&self) -> Option<&crate::DealerLog> {
        self.reshare_log.as_ref()
    }
}

#[derive(Clone, Debug)]
struct NoopManager<P: PublicKey>(PhantomData<P>);

impl<P: PublicKey> Default for NoopManager<P> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<P: PublicKey> Provider for NoopManager<P> {
    type PublicKey = P;

    async fn peer_set(&mut self, _: u64) -> Option<commonware_p2p::TrackedPeers<Self::PublicKey>> {
        None
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::PublicKey> {
        let (_, rx) = mpsc::unbounded_channel();
        rx
    }
}

impl<P: PublicKey> commonware_p2p::Manager for NoopManager<P> {
    fn track<R>(&mut self, _: u64, _: R) -> Feedback
    where
        R: Into<commonware_p2p::TrackedPeers<Self::PublicKey>> + Send,
    {
        Feedback::Ok
    }
}

fn peer_config(
    total: u64,
    per_round: Vec<u32>,
) -> (
    PeerConfig<Ed25519PublicKey>,
    BTreeMap<Ed25519PublicKey, PrivateKey>,
) {
    let participants = (0..total)
        .map(|seed| {
            let signer = PrivateKey::from_seed(seed);
            (signer.public_key(), signer)
        })
        .collect::<BTreeMap<_, _>>();
    let peer_config = PeerConfig {
        num_participants_per_round: per_round,
        participants: participants.keys().cloned().try_collect().unwrap(),
    };
    (peer_config, participants)
}

fn finalized_dkg_log(
    namespace: &[u8],
    epoch: Epoch,
    dealers: commonware_utils::ordered::Set<Ed25519PublicKey>,
    players: commonware_utils::ordered::Set<Ed25519PublicKey>,
    participants: &BTreeMap<Ed25519PublicKey, PrivateKey>,
    dealer_pk: &Ed25519PublicKey,
) -> DealerLog<MinSig, Ed25519PublicKey> {
    let round = commonware_cryptography::bls12381::dkg::feldman_desmedt::Info::new::<N3f1>(
        namespace,
        epoch.get(),
        None,
        Mode::NonZeroCounter,
            Reveal::V1,
        dealers,
        players,
    )
    .expect("round info should be valid");
    let dealer_signer = participants
        .get(dealer_pk)
        .cloned()
        .expect("dealer signer should exist");
    let (mut dealer, public, private) = Dealer::<MinSig, _>::start::<N3f1>(
        commonware_utils::test_rng(),
        round.clone(),
        dealer_signer,
        None,
    )
    .expect("dealer should start");

    for (player_pk, private) in private {
        let player_signer = participants
            .get(&player_pk)
            .cloned()
            .expect("player signer should exist");
        let mut player = Player::new(round.clone(), player_signer).expect("player should start");
        let ack = player
            .dealer_message::<N3f1>(dealer_pk.clone(), public.clone(), private)
            .expect("valid dealing")
            .expect("dealing should be acknowledged");
        dealer.receive_player_ack(player_pk, ack).unwrap();
    }

    dealer
        .finalize::<N3f1>()
        .check(&round)
        .expect("finalized log should check")
        .1
}

fn assert_recovered_storage_controls_dkg_mode_on_restart(execution: Execution, suffix: &str) {
    let executor = deterministic::Runner::seeded(8);
    executor.start(|mut context| async move {
        const RECOVERED_EPOCH: u64 = 5;
        const RECOVERED_ROUND: u64 = 5;
        let (peer_config, participants) = peer_config(6, vec![4]);
        let first_player = peer_config
            .dealers(RECOVERED_ROUND)
            .iter()
            .next()
            .cloned()
            .expect("recovered dealer exists");
        let signer = participants
            .get(&first_player)
            .cloned()
            .expect("signer should exist");
        let (output, shares) = deal::<MinSig, _, N3f1>(
            &mut context,
            Mode::NonZeroCounter,
            peer_config.dealers(RECOVERED_ROUND),
        )
        .expect("deal should succeed");
        let share = shares.get_value(&first_player).cloned();
        let partition_prefix = format!("recovered_restart_{suffix}_{first_player}");

        let mut storage = Storage::<_, MinSig, Ed25519PublicKey>::init(
            context.child("seed_storage"),
            &partition_prefix,
            StorageProtector::new(TEST_STORAGE_KEY),
            b"test_dkg".to_vec(),
            first_player.clone(),
            NZU32!(peer_config.max_participants_per_round()),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");
        storage
            .set_epoch(
                Epoch::new(RECOVERED_EPOCH),
                EpochState {
                    round: RECOVERED_ROUND,
                    rng_seed: Summary::random(&mut context),
                    output: Some(output),
                    share,
                },
            )
            .await
            .expect("set epoch should succeed");
        drop(storage);

        let (actor, _mailbox) = Actor::<_, _, TestBlock>::new(
            context.child("actor"),
            Config {
                manager: NoopManager::<Ed25519PublicKey>::default(),
                signer,
                mailbox_size: NZUsize!(8),
                execution,
                partition_prefix,
                peer_config: peer_config.clone(),
                secondary_nodes: Default::default(),
                max_supported_mode: crate::MAX_SUPPORTED_MODE,
                namespace: b"test_dkg".to_vec(),
                storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
                epoch_length: NZU64!(200),
            },
        );
        let (sender, receiver) = inert_channel(&peer_config.participants);
        let (orchestrator_sender, mut orchestrator_receiver) =
            mailbox::new(context.child("orchestrator_mailbox"), NZUsize!(4));
        let handle = actor.start(
            None,
            None,
            crate::orchestrator::Mailbox::new(orchestrator_sender),
            (sender, receiver),
            ContinueOnUpdate::boxed(),
        );

        let Some(Message::Enter(transition)) = orchestrator_receiver.recv().await else {
            panic!("actor should emit an epoch transition");
        };
        assert_eq!(transition.epoch, Epoch::new(RECOVERED_EPOCH));
        assert!(transition.poly.is_some());
        assert_eq!(transition.dealers, peer_config.dealers(RECOVERED_ROUND));

        handle.abort();
        let _ = handle.await;
    });
}

#[test_traced]
fn default_execution_recovered_storage_controls_dkg_mode_on_restart() {
    assert_recovered_storage_controls_dkg_mode_on_restart(Execution::default(), "shared");
}

#[test_traced]
fn dedicated_execution_recovered_storage_controls_dkg_mode_on_restart() {
    assert_recovered_storage_controls_dkg_mode_on_restart(Execution::Dedicated, "dedicated");
}

#[test_traced]
fn legacy_missing_player_dealing_exits_actor() {
    let executor = deterministic::Runner::seeded(9);
    executor.start(|mut context| async move {
        let namespace = b"test_dkg".to_vec();
        let epoch = Epoch::zero();
        let (peer_config, participants) = peer_config(4, vec![4]);
        let self_pk = peer_config
            .participants
            .iter()
            .next()
            .cloned()
            .expect("participant exists");
        let signer = participants
            .get(&self_pk)
            .cloned()
            .expect("signer should exist");
        let dealer_pk = peer_config
            .participants
            .iter()
            .find(|candidate| **candidate != self_pk)
            .cloned()
            .expect("dealer exists");
        let log = finalized_dkg_log(
            &namespace,
            epoch,
            peer_config.participants.clone(),
            peer_config.dealers(0),
            &participants,
            &dealer_pk,
        );
        let partition_prefix = format!("legacy_missing_player_dealing_{self_pk}");

        let mut storage = Storage::<_, MinSig, Ed25519PublicKey>::init(
            context.child("seed_storage"),
            &partition_prefix,
            StorageProtector::new(TEST_STORAGE_KEY),
            namespace.clone(),
            self_pk.clone(),
            NZU32!(peer_config.max_participants_per_round()),
            crate::MAX_SUPPORTED_MODE,
        )
        .await
        .expect("storage init should succeed");
        storage
            .set_epoch(
                epoch,
                EpochState {
                    round: 0,
                    rng_seed: Summary::random(&mut context),
                    output: None,
                    share: None,
                },
            )
            .await
            .expect("set epoch should succeed");
        storage
            .append_log(epoch, dealer_pk, log)
            .await
            .expect("append log should succeed");
        drop(storage);

        let (actor, _mailbox) = Actor::<_, _, TestBlock>::new(
            context.child("actor"),
            Config {
                manager: NoopManager::<Ed25519PublicKey>::default(),
                signer,
                mailbox_size: NZUsize!(8),
                execution: Execution::default(),
                partition_prefix,
                peer_config: peer_config.clone(),
                secondary_nodes: Default::default(),
                max_supported_mode: crate::MAX_SUPPORTED_MODE,
                namespace,
                storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
                epoch_length: NZU64!(200),
            },
        );
        let (sender, receiver) = inert_channel(&peer_config.participants);
        let (orchestrator_sender, mut orchestrator_receiver) =
            mailbox::new(context.child("orchestrator_mailbox"), NZUsize!(4));
        let handle = actor.start(
            None,
            None,
            crate::orchestrator::Mailbox::new(orchestrator_sender),
            (sender, receiver),
            ContinueOnUpdate::boxed(),
        );

        let Some(Message::Enter(transition)) = orchestrator_receiver.recv().await else {
            panic!("actor should emit an epoch transition before detecting bad player state");
        };
        assert_eq!(transition.epoch, epoch);

        commonware_macros::select! {
            _ = handle => {},
            _ = context.sleep(std::time::Duration::from_secs(1)) => {
                panic!("legacy actor should fail closed instead of continuing shareless");
            },
        }
    });
}

struct CaptureUpdate {
    tx: Option<oneshot::Sender<Update<MinSig, Ed25519PublicKey>>>,
}

struct ForwardUpdate {
    tx: Option<oneshot::Sender<Update<MinSig, Ed25519PublicKey>>>,
}

impl UpdateCallBack<MinSig, Ed25519PublicKey> for ForwardUpdate {
    fn on_update(
        &mut self,
        update: Update<MinSig, Ed25519PublicKey>,
    ) -> Pin<Box<dyn Future<Output = PostUpdate> + Send>> {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(update);
        }
        Box::pin(async { PostUpdate::Continue })
    }
}

impl UpdateCallBack<MinSig, Ed25519PublicKey> for CaptureUpdate {
    fn on_update(
        &mut self,
        update: Update<MinSig, Ed25519PublicKey>,
    ) -> Pin<Box<dyn Future<Output = PostUpdate> + Send>> {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(update);
        }
        Box::pin(async { PostUpdate::Stop })
    }
}

fn signed_reshare_log(
    namespace: &[u8],
    output: &commonware_cryptography::bls12381::dkg::feldman_desmedt::Output<
        MinSig,
        Ed25519PublicKey,
    >,
    dealers: commonware_utils::ordered::Set<Ed25519PublicKey>,
    players: commonware_utils::ordered::Set<Ed25519PublicKey>,
    participants: &BTreeMap<Ed25519PublicKey, PrivateKey>,
    shares: &commonware_utils::ordered::Map<Ed25519PublicKey, Share>,
    dealer_pk: &Ed25519PublicKey,
) -> crate::DealerLog {
    let round = commonware_cryptography::bls12381::dkg::feldman_desmedt::Info::new::<N3f1>(
        namespace,
        0,
        Some(output.clone()),
        Mode::NonZeroCounter,
        Reveal::V1,
        dealers,
        players,
    )
    .expect("reshare round info should be valid");
    let dealer_signer = participants
        .get(dealer_pk)
        .cloned()
        .expect("dealer signer should exist");
    let share = shares.get_value(dealer_pk).cloned();
    let (mut dealer, public, private) = Dealer::<MinSig, _>::start::<N3f1>(
        commonware_utils::test_rng(),
        round.clone(),
        dealer_signer,
        share,
    )
    .expect("reshare dealer should start");

    for (player_pk, private) in private {
        let player_signer = participants
            .get(&player_pk)
            .cloned()
            .expect("player signer should exist");
        let mut player = Player::new(round.clone(), player_signer).expect("player should start");
        let ack = player
            .dealer_message::<N3f1>(dealer_pk.clone(), public.clone(), private)
            .expect("valid dealing")
            .expect("dealing should be acknowledged");
        dealer.receive_player_ack(player_pk, ack).unwrap();
    }

    dealer.finalize::<N3f1>()
}

fn test_block(height: u64, reshare_log: Option<crate::DealerLog>) -> TestBlock {
    TestBlock {
        height: Height::new(height),
        parent: sha256::Digest::EMPTY,
        reshare_log,
    }
}

#[test_traced]
fn public_transition_continues_shareless_when_player_dealing_is_missing() {
    let executor = deterministic::Runner::seeded(11);
    executor.start(|mut context| async move {
        const EPOCH_LENGTH: u64 = 4;
        let namespace = b"test_dkg".to_vec();
        let (peer_config, participants) = peer_config(4, vec![3, 4]);
        let dealers = peer_config.dealers(0);
        let players = peer_config.dealers(1);
        let self_pk = players
            .iter()
            .find(|player| dealers.position(player).is_none())
            .cloned()
            .expect("round-1 players include a node that was not a round-0 dealer");
        let signer = participants
            .get(&self_pk)
            .cloned()
            .expect("signer should exist");
        let (output, shares) = deal::<MinSig, _, N3f1>(
            &mut context,
            Mode::NonZeroCounter,
            dealers.clone(),
        )
        .expect("deal should succeed");
        let logs: Vec<_> = dealers
            .iter()
            .map(|dealer_pk| {
                signed_reshare_log(
                    &namespace,
                    &output,
                    dealers.clone(),
                    players.clone(),
                    &participants,
                    &shares,
                    dealer_pk,
                )
            })
            .collect();
        let partition_prefix = format!("missing_player_finalize_{self_pk}");

        let (actor, mut mailbox) = Actor::<_, _, TestBlock>::new(
            context.child("actor"),
            Config {
                manager: NoopManager::<Ed25519PublicKey>::default(),
                signer,
                mailbox_size: NZUsize!(16),
                execution: Execution::default(),
                partition_prefix,
                peer_config: peer_config.clone(),
                secondary_nodes: Default::default(),
                max_supported_mode: crate::MAX_SUPPORTED_MODE,
                namespace,
                storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
                epoch_length: NZU64!(EPOCH_LENGTH),
            },
        );
        let (sender, receiver) = inert_channel(&peer_config.participants);
        let (orchestrator_sender, mut orchestrator_receiver) =
            mailbox::new(context.child("orchestrator_mailbox"), NZUsize!(4));
        let (update_tx, update_rx) = oneshot::channel();
        let handle = actor.start(
            Some(output),
            None,
            crate::orchestrator::Mailbox::new(orchestrator_sender),
            (sender, receiver),
            Box::new(CaptureUpdate {
                tx: Some(update_tx),
            }),
        );

        let Some(Message::Enter(transition)) = orchestrator_receiver.recv().await else {
            panic!("actor should enter the recovered epoch");
        };
        assert_eq!(transition.epoch, Epoch::zero());

        for height in 0..EPOCH_LENGTH {
            let log = logs.get(height as usize).cloned();
            let (ack, waiter) = Exact::handle();
            assert!(mailbox
                .report(MarshalUpdate::Block(
                    {
                        let block = test_block(height, log);
                        commonware_cryptography::Digested::precomputed(
                            block.clone(),
                            block.digest(),
                        )
                    },
                    ack,
                ))
                .accepted());
            waiter.await.expect("finalized block should be acknowledged");
        }

        let update = update_rx.await.expect("actor should report a DKG update");
        let Update::Success {
            epoch,
            share: next_share,
            ..
        } = update
        else {
            panic!("expected a successful public DKG transition");
        };
        assert_eq!(epoch, Epoch::zero());
        assert!(
            next_share.is_none(),
            "player without local dealings should continue shareless"
        );

        handle.abort();
        let _ = handle.await;
    });
}

#[test_traced]
fn initial_dkg_success_keeps_round_zero_for_rotating_committee() {
    let executor = deterministic::Runner::seeded(21);
    executor.start(|context| async move {
        const EPOCH_LENGTH: u64 = 10;
        // Rotating committee: 5 participants, 4 per round so dealers(1) != dealers(0).
        let (peer_config, participants) = peer_config(5, vec![4]);
        let namespace = b"initial_dkg_rotating_committee".to_vec();
        let dealers = peer_config.participants.clone();
        let players = peer_config.dealers(0);
        // Pick an observer not in `players` so `observe` drives epoch-0 completion.
        let self_pk = peer_config
            .participants
            .iter()
            .find(|pk| players.position(pk).is_none())
            .cloned()
            .expect("observer participant should exist");
        let signer = participants
            .get(&self_pk)
            .cloned()
            .expect("signer should exist");

        let round = commonware_cryptography::bls12381::dkg::feldman_desmedt::Info::new::<N3f1>(
            &namespace,
            0,
            None,
            Mode::NonZeroCounter,
            Reveal::V1,
            dealers.clone(),
            players.clone(),
        )
        .expect("round info should be valid");

        let logs: Vec<_> = dealers
            .iter()
            .map(|dealer_pk| {
                let dealer_signer = participants
                    .get(dealer_pk)
                    .cloned()
                    .expect("dealer signer should exist");
                let (mut dealer, public, private) = Dealer::<MinSig, _>::start::<N3f1>(
                    commonware_utils::test_rng(),
                    round.clone(),
                    dealer_signer,
                    None,
                )
                .expect("dealer should start");
                for (player_pk, private) in private {
                    let player_signer = participants
                        .get(&player_pk)
                        .cloned()
                        .expect("player signer should exist");
                    let mut player =
                        Player::new(round.clone(), player_signer).expect("player should start");
                    let ack = player
                        .dealer_message::<N3f1>(dealer_pk.clone(), public.clone(), private)
                        .expect("valid dealing")
                        .expect("valid ack");
                    dealer.receive_player_ack(player_pk, ack).unwrap();
                }
                dealer.finalize::<N3f1>()
            })
            .collect();

        let (actor, mut mailbox) = Actor::<_, _, TestBlock>::new(
            context.child("actor"),
            Config {
                manager: NoopManager::<Ed25519PublicKey>::default(),
                signer,
                mailbox_size: NZUsize!(16),
                execution: Execution::default(),
                partition_prefix: "initial_dkg_rotating".to_string(),
                peer_config: peer_config.clone(),
                secondary_nodes: Default::default(),
                max_supported_mode: crate::MAX_SUPPORTED_MODE,
                namespace,
                storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
                epoch_length: NZU64!(EPOCH_LENGTH),
            },
        );
        let (sender, receiver) = inert_channel(&peer_config.participants);
        let (orchestrator_sender, mut orchestrator_receiver) =
            mailbox::new(context.child("orchestrator_mailbox"), NZUsize!(4));
        let handle = actor.start(
            None,
            None,
            crate::orchestrator::Mailbox::new(orchestrator_sender),
            (sender, receiver),
            Box::new(ContinueOnUpdate),
        );

        let Some(Message::Enter(epoch0)) = orchestrator_receiver.recv().await else {
            panic!("actor should enter epoch 0");
        };
        assert_eq!(epoch0.epoch, Epoch::zero());

        for height in 0..EPOCH_LENGTH {
            let log = logs.get(height as usize).cloned();
            let (ack, waiter) = Exact::handle();
            assert!(mailbox
                .report(MarshalUpdate::Block(
                    {
                        let block = test_block(height, log);
                        commonware_cryptography::Digested::precomputed(
                            block.clone(),
                            block.digest(),
                        )
                    },
                    ack,
                ))
                .accepted());
            waiter.await.expect("finalized block should be acknowledged");
        }

        // Epoch 0 exits before epoch 1 enters with dealers(0) == output.players().
        let Some(Message::Exit(exited)) = orchestrator_receiver.recv().await else {
            panic!("actor should exit epoch 0");
        };
        assert_eq!(exited, Epoch::zero());
        let Some(Message::Enter(epoch1)) = orchestrator_receiver.recv().await else {
            panic!("actor should enter epoch 1");
        };
        assert_eq!(epoch1.epoch, Epoch::new(1));
        assert_eq!(epoch1.dealers, peer_config.dealers(0));

        handle.abort();
        let _ = handle.await;
    });
}

#[test_traced]
fn newer_authenticated_checkpoint_supersedes_interrupted_import() {
    let executor = deterministic::Runner::seeded(22);
    executor.start(|mut context| async move {
        const EPOCH_LENGTH: u64 = 10;
        let (peer_config, participants) = peer_config(4, vec![4]);
        let namespace = b"reconcile_interrupted_import".to_vec();
        let self_pk = peer_config.participants.iter().next().cloned().unwrap();
        let signer = participants.get(&self_pk).cloned().unwrap();
        let partition_prefix = "reconcile_interrupted_import".to_string();

        let (output, _shares) = deal::<MinSig, _, N3f1>(
            &mut context,
            Mode::NonZeroCounter,
            peer_config.dealers(0),
        )
        .expect("deal should succeed");
        let protocol_config = crate::DkgProtocolConfig {
            state_format_version: crate::STATE_FORMAT_VERSION,
            namespace: namespace.clone(),
            epoch_length: NZU64!(EPOCH_LENGTH),
            participants: peer_config.participants.clone(),
            num_participants_per_round: peer_config.num_participants_per_round.clone(),
            mode: Mode::NonZeroCounter,
            mode_version: 0,
            fault_model: crate::public::N3F1_FAULT_MODEL,
            trusted_initial_identity: *output.public().public(),
        };
        let mut checkpoint =
            crate::PublicCheckpoint::genesis(&protocol_config, output.clone()).unwrap();
        checkpoint.epoch = Epoch::new(6);
        checkpoint.activation_height = Height::new(59);

        // Simulate a crash mid-import of an earlier epoch (5).
        {
            let mut storage = Storage::<_, MinSig, _>::init(
                context.child("pre_crash_storage"),
                &partition_prefix,
                StorageProtector::new(TEST_STORAGE_KEY),
                namespace.clone(),
                self_pk.clone(),
                NZU32!(4),
                crate::MAX_SUPPORTED_MODE,
            )
            .await
            .expect("storage init should succeed");
            storage
                .set_reconciliation(crate::state::Reconciliation {
                    format_version: crate::STATE_FORMAT_VERSION,
                    checkpoint_digest: sha256::Digest::from([9u8; 32]),
                    target_epoch: Epoch::new(5),
                    phase: crate::state::ReconciliationPhase::Importing,
                })
                .await
                .expect("set importing marker");
        }

        let (actor, _mailbox) = Actor::<_, _, TestBlock>::new(
            context.child("actor"),
            Config {
                manager: NoopManager::<Ed25519PublicKey>::default(),
                signer,
                mailbox_size: NZUsize!(16),
                execution: Execution::default(),
                partition_prefix,
                peer_config: peer_config.clone(),
                secondary_nodes: Default::default(),
                max_supported_mode: crate::MAX_SUPPORTED_MODE,
                namespace,
                storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
                epoch_length: NZU64!(EPOCH_LENGTH),
            },
        );
        let (sender, receiver) = inert_channel(&peer_config.participants);
        let (orchestrator_sender, mut orchestrator_receiver) =
            mailbox::new(context.child("orchestrator_mailbox"), NZUsize!(4));
        let handle = actor.start_authenticated(
            crate::AuthenticatedBootstrap {
                config: protocol_config,
                checkpoint,
                logs: Vec::new(),
                initial_share: None,
            },
            crate::orchestrator::Mailbox::new(orchestrator_sender),
            (sender, receiver),
            Box::new(ContinueOnUpdate),
        );

        let Some(Message::Enter(transition)) = orchestrator_receiver.recv().await else {
            panic!("newer checkpoint should supersede interrupted earlier import");
        };
        assert_eq!(transition.epoch, Epoch::new(6));

        handle.abort();
        let _ = handle.await;
    });
}

struct InitialPlayerCeremony {
    peer_config: PeerConfig<Ed25519PublicKey>,
    signer: PrivateKey,
    self_pk: Ed25519PublicKey,
    players: commonware_utils::ordered::Set<Ed25519PublicKey>,
    logs: Vec<crate::DealerLog>,
    dealings: Vec<(Ed25519PublicKey, DealerPubMsg<MinSig>, DealerPrivMsg)>,
    own_log: crate::DealerLog,
}

fn initial_player_ceremony(namespace: &[u8]) -> InitialPlayerCeremony {
    let (peer_config, participants) = peer_config(5, vec![4]);
    let dealers = peer_config.participants.clone();
    let players = peer_config.dealers(0);
    let self_pk = players
        .iter()
        .next()
        .cloned()
        .expect("round-0 player should exist");
    let signer = participants
        .get(&self_pk)
        .cloned()
        .expect("signer should exist");
    let round = Info::new::<N3f1>(
        namespace,
        0,
        None,
        Mode::NonZeroCounter,
        Reveal::V1,
        dealers.clone(),
        players.clone(),
    )
    .expect("round info should be valid");

    let mut logs = Vec::new();
    let mut dealings = Vec::new();
    let mut own_log = None;
    for dealer_pk in dealers.iter() {
        let dealer_signer = participants
            .get(dealer_pk)
            .cloned()
            .expect("dealer signer should exist");
        let (mut dealer, public, private) = Dealer::<MinSig, _>::start::<N3f1>(
            commonware_utils::test_rng(),
            round.clone(),
            dealer_signer,
            None,
        )
        .expect("dealer should start");
        let private: Vec<_> = private.into_iter().collect();
        let player_priv = private
            .iter()
            .find(|(player_pk, _)| player_pk == &self_pk)
            .map(|(_, priv_msg)| priv_msg.clone())
            .expect("every dealer should deal to the selected player");
        for (player_pk, priv_msg) in private {
            let player_signer = participants
                .get(&player_pk)
                .cloned()
                .expect("player signer should exist");
            let mut player =
                Player::new(round.clone(), player_signer).expect("player should start");
            let ack = player
                .dealer_message::<N3f1>(dealer_pk.clone(), public.clone(), priv_msg)
                .expect("valid dealing")
                .expect("valid ack");
            dealer.receive_player_ack(player_pk, ack).unwrap();
        }
        dealings.push((dealer_pk.clone(), public, player_priv));
        let signed = dealer.finalize::<N3f1>();
        if dealer_pk == &self_pk {
            own_log = Some(signed.clone());
        }
        logs.push(signed);
    }

    InitialPlayerCeremony {
        peer_config,
        signer,
        self_pk,
        players,
        logs,
        dealings,
        own_log: own_log.expect("selected player is a dealer in the initial round"),
    }
}

async fn seed_initial_player<E>(
    context: E,
    partition: &str,
    namespace: &[u8],
    ceremony: &InitialPlayerCeremony,
    persist_dealings: bool,
) where
    E: commonware_runtime::Storage + Clock + commonware_runtime::Metrics + rand::CryptoRng,
{
    let mut storage = Storage::<_, MinSig, _>::init(
        context,
        partition,
        StorageProtector::new(TEST_STORAGE_KEY),
        namespace.to_vec(),
        ceremony.self_pk.clone(),
        NZU32!(4),
        crate::MAX_SUPPORTED_MODE,
    )
    .await
    .expect("seed storage should init");
    if persist_dealings {
        for (dealer, pub_msg, priv_msg) in &ceremony.dealings {
            storage
                .append_dealing(
                    Epoch::zero(),
                    dealer.clone(),
                    pub_msg.clone(),
                    priv_msg.clone(),
                )
                .await
                .expect("player dealing should persist");
        }
    }
    storage
        .append_finalized_log(Epoch::zero(), ceremony.own_log.clone())
        .await
        .expect("finalized dealer log should persist");
}

async fn finish_initial_epoch(
    context: commonware_runtime::deterministic::Context,
    namespace: Vec<u8>,
    ceremony: InitialPlayerCeremony,
    partition: String,
) -> Update<MinSig, Ed25519PublicKey> {
    let (update_tx, update_rx) = oneshot::channel();
    let (actor, mut mailbox) = Actor::<_, _, TestBlock>::new(
        context.child("actor"),
        Config {
            manager: NoopManager::<Ed25519PublicKey>::default(),
            signer: ceremony.signer.clone(),
            mailbox_size: NZUsize!(16),
            execution: Execution::default(),
            partition_prefix: partition,
            peer_config: ceremony.peer_config.clone(),
            secondary_nodes: Default::default(),
            max_supported_mode: crate::MAX_SUPPORTED_MODE,
            namespace,
            storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
            epoch_length: NZU64!(10),
        },
    );
    let (sender, receiver) = inert_channel(&ceremony.peer_config.participants);
    let (orchestrator_sender, mut orchestrator_receiver) =
        mailbox::new(context.child("orchestrator_mailbox"), NZUsize!(4));
    let handle = actor.start(
        None,
        None,
        crate::orchestrator::Mailbox::new(orchestrator_sender),
        (sender, receiver),
        Box::new(ForwardUpdate { tx: Some(update_tx) }),
    );

    let entered = commonware_macros::select! {
        msg = orchestrator_receiver.recv() => msg,
        _ = context.sleep(Duration::from_secs(5)) => None,
    };
    let Some(Message::Enter(epoch0)) = entered else {
        panic!("actor should enter epoch 0");
    };
    assert_eq!(epoch0.epoch, Epoch::zero());

    for height in 0..10 {
        let log = ceremony.logs.get(height as usize).cloned();
        let (ack, waiter) = Exact::handle();
        assert!(mailbox
            .report(MarshalUpdate::Block(
                {
                    let block = test_block(height, log);
                    commonware_cryptography::Digested::precomputed(block.clone(), block.digest())
                },
                ack,
            ))
            .accepted());
        waiter
            .await
            .expect("finalized block should be acknowledged");
    }

    let exited = commonware_macros::select! {
        msg = orchestrator_receiver.recv() => msg,
        _ = context.sleep(Duration::from_secs(5)) => None,
    };
    let Some(Message::Exit(exited)) = exited else {
        panic!("actor should exit epoch 0");
    };
    assert_eq!(exited, Epoch::zero());
    let entered = commonware_macros::select! {
        msg = orchestrator_receiver.recv() => msg,
        _ = context.sleep(Duration::from_secs(5)) => None,
    };
    let Some(Message::Enter(epoch1)) = entered else {
        panic!("actor should enter epoch 1");
    };
    assert_eq!(epoch1.epoch, Epoch::new(1));
    assert_eq!(
        epoch1.dealers, ceremony.players,
        "epoch 1 dealers must stay on the initial player set"
    );

    let update = update_rx
        .await
        .expect("actor should report the epoch outcome");
    handle.abort();
    let _ = handle.await;
    update
}

#[test_traced]
fn initial_dkg_player_success_keeps_round_zero_and_share() {
    let executor = deterministic::Runner::seeded(23);
    executor.start(|context| async move {
        let namespace = b"initial_dkg_player_share".to_vec();
        let ceremony = initial_player_ceremony(&namespace);
        let self_pk = ceremony.self_pk.clone();
        seed_initial_player(
            context.child("seed"),
            "initial_dkg_player_share",
            &namespace,
            &ceremony,
            true,
        )
        .await;

        let update = finish_initial_epoch(
            context,
            namespace,
            ceremony,
            "initial_dkg_player_share".to_string(),
        )
        .await;
        let Update::Success {
            epoch,
            output,
            share: Some(share),
        } = update
        else {
            panic!("player with every dealing should finish the initial DKG with a share");
        };
        assert_eq!(epoch, Epoch::zero());
        crate::validate_share(&output, &self_pk, &share).expect("share should match the output");
    });
}

#[test_traced]
fn initial_dkg_missing_player_dealing_observes_shareless_success() {
    let executor = deterministic::Runner::seeded(24);
    executor.start(|context| async move {
        let namespace = b"initial_dkg_missing_dealing".to_vec();
        let ceremony = initial_player_ceremony(&namespace);
        seed_initial_player(
            context.child("seed"),
            "initial_dkg_missing_dealing",
            &namespace,
            &ceremony,
            false,
        )
        .await;

        let update = finish_initial_epoch(
            context,
            namespace,
            ceremony,
            "initial_dkg_missing_dealing".to_string(),
        )
        .await;
        let Update::Success {
            epoch,
            share: None,
            ..
        } = update
        else {
            panic!("missing local dealings should fall back to a shareless public output");
        };
        assert_eq!(epoch, Epoch::zero());
    });
}

fn checkpoint_at_epoch_six(
    context: &mut impl rand::CryptoRng,
    namespace: &[u8],
    peer_config: &PeerConfig<Ed25519PublicKey>,
) -> (
    crate::DkgProtocolConfig<MinSig, Ed25519PublicKey>,
    crate::PublicCheckpoint<MinSig, Ed25519PublicKey>,
) {
    let (output, _shares) = deal::<MinSig, _, N3f1>(
        context,
        Mode::NonZeroCounter,
        peer_config.dealers(0),
    )
    .expect("deal should succeed");
    let protocol_config = crate::DkgProtocolConfig {
        state_format_version: crate::STATE_FORMAT_VERSION,
        namespace: namespace.to_vec(),
        epoch_length: NZU64!(10),
        participants: peer_config.participants.clone(),
        num_participants_per_round: peer_config.num_participants_per_round.clone(),
        mode: Mode::NonZeroCounter,
        mode_version: 0,
        fault_model: crate::public::N3F1_FAULT_MODEL,
        trusted_initial_identity: *output.public().public(),
    };
    let mut checkpoint =
        crate::PublicCheckpoint::genesis(&protocol_config, output).expect("genesis checkpoint");
    checkpoint.epoch = Epoch::new(6);
    checkpoint.activation_height = Height::new(59);
    (protocol_config, checkpoint)
}

async fn import_marker<E>(
    context: E,
    partition: &str,
    namespace: &[u8],
    public_key: &Ed25519PublicKey,
    target_epoch: Epoch,
    digest: sha256::Digest,
) where
    E: commonware_runtime::Storage + Clock + commonware_runtime::Metrics + rand::CryptoRng,
{
    let mut storage = Storage::<_, MinSig, _>::init(
        context,
        partition,
        StorageProtector::new(TEST_STORAGE_KEY),
        namespace.to_vec(),
        public_key.clone(),
        NZU32!(4),
        crate::MAX_SUPPORTED_MODE,
    )
    .await
    .expect("storage init should succeed");
    storage
        .set_reconciliation(crate::state::Reconciliation {
            format_version: crate::STATE_FORMAT_VERSION,
            checkpoint_digest: digest,
            target_epoch,
            phase: crate::state::ReconciliationPhase::Importing,
        })
        .await
        .expect("set importing marker");
}

#[test_traced]
fn same_epoch_import_resumes_when_checkpoint_digest_matches() {
    let executor = deterministic::Runner::seeded(25);
    executor.start(|mut context| async move {
        let (peer_config, participants) = peer_config(4, vec![4]);
        let namespace = b"reconcile_same_digest".to_vec();
        let self_pk = peer_config.participants.iter().next().cloned().unwrap();
        let signer = participants.get(&self_pk).cloned().unwrap();
        let (protocol_config, checkpoint) =
            checkpoint_at_epoch_six(&mut context, &namespace, &peer_config);
        let digest = Sha256::hash(&[checkpoint.encode().as_ref()]);
        import_marker(
            context.child("pre_crash_storage"),
            "reconcile_same_digest",
            &namespace,
            &self_pk,
            checkpoint.epoch,
            digest,
        )
        .await;

        let (actor, _mailbox) = Actor::<_, _, TestBlock>::new(
            context.child("actor"),
            Config {
                manager: NoopManager::<Ed25519PublicKey>::default(),
                signer,
                mailbox_size: NZUsize!(16),
                execution: Execution::default(),
                partition_prefix: "reconcile_same_digest".to_string(),
                peer_config: peer_config.clone(),
                secondary_nodes: Default::default(),
                max_supported_mode: crate::MAX_SUPPORTED_MODE,
                namespace,
                storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
                epoch_length: NZU64!(10),
            },
        );
        let (sender, receiver) = inert_channel(&peer_config.participants);
        let (orchestrator_sender, mut orchestrator_receiver) =
            mailbox::new(context.child("orchestrator_mailbox"), NZUsize!(4));
        let handle = actor.start_authenticated(
            crate::AuthenticatedBootstrap {
                config: protocol_config,
                checkpoint,
                logs: Vec::new(),
                initial_share: None,
            },
            crate::orchestrator::Mailbox::new(orchestrator_sender),
            (sender, receiver),
            Box::new(ContinueOnUpdate),
        );

        let entered = commonware_macros::select! {
            msg = orchestrator_receiver.recv() => msg,
            _ = context.sleep(Duration::from_secs(5)) => None,
        };
        let Some(Message::Enter(transition)) = entered else {
            panic!("matching checkpoint should resume an in-progress import");
        };
        assert_eq!(transition.epoch, Epoch::new(6));
        handle.abort();
        let _ = handle.await;
    });
}

#[test_traced]
fn interrupted_import_rejects_rollback_and_same_epoch_conflict() {
    let executor = deterministic::Runner::seeded(26);
    executor.start(|mut context| async move {
        let (peer_config, participants) = peer_config(4, vec![4]);
        let namespace = b"reconcile_import_conflict".to_vec();
        let self_pk = peer_config.participants.iter().next().cloned().unwrap();
        let signer = participants.get(&self_pk).cloned().unwrap();
        let (protocol_config, checkpoint) =
            checkpoint_at_epoch_six(&mut context, &namespace, &peer_config);
        let real_digest = Sha256::hash(&[checkpoint.encode().as_ref()]);

        // Same epoch, different authenticated checkpoint.
        {
            let partition = "reconcile_same_epoch_conflict";
            import_marker(
                context.child("same_epoch_marker"),
                partition,
                &namespace,
                &self_pk,
                checkpoint.epoch,
                sha256::Digest::from([9u8; 32]),
            )
            .await;
            let (actor, _mailbox) = Actor::<_, _, TestBlock>::new(
                context.child("same_epoch_actor"),
                Config {
                    manager: NoopManager::<Ed25519PublicKey>::default(),
                    signer: signer.clone(),
                    mailbox_size: NZUsize!(16),
                    execution: Execution::default(),
                    partition_prefix: partition.to_string(),
                    peer_config: peer_config.clone(),
                    secondary_nodes: Default::default(),
                    max_supported_mode: crate::MAX_SUPPORTED_MODE,
                    namespace: namespace.clone(),
                    storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
                    epoch_length: NZU64!(10),
                },
            );
            let (sender, receiver) = inert_channel(&peer_config.participants);
            let (orchestrator_sender, mut orchestrator_receiver) =
                mailbox::new(context.child("same_epoch_orchestrator"), NZUsize!(4));
            let handle = actor.start_authenticated(
                crate::AuthenticatedBootstrap {
                    config: protocol_config.clone(),
                    checkpoint: checkpoint.clone(),
                    logs: Vec::new(),
                    initial_share: None,
                },
                crate::orchestrator::Mailbox::new(orchestrator_sender),
                (sender, receiver),
                Box::new(ContinueOnUpdate),
            );
            commonware_macros::select! {
                _ = handle => {},
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("same-epoch digest conflict should stop the actor");
                },
            }
            let msg = commonware_macros::select! {
                msg = orchestrator_receiver.recv() => msg,
                _ = context.sleep(Duration::from_millis(50)) => {
                    panic!("actor should drop the orchestrator mailbox after the conflict");
                },
            };
            assert!(msg.is_none(), "conflicting import should not enter an epoch");

            let storage = Storage::<_, MinSig, _>::init(
                context.child("same_epoch_check"),
                partition,
                StorageProtector::new(TEST_STORAGE_KEY),
                namespace.clone(),
                self_pk.clone(),
                NZU32!(4),
                crate::MAX_SUPPORTED_MODE,
            )
            .await
            .expect("storage should reopen");
            let marker = storage.reconciliation().expect("marker should remain");
            assert_eq!(marker.target_epoch, checkpoint.epoch);
            assert_eq!(marker.checkpoint_digest, sha256::Digest::from([9u8; 32]));
            assert_eq!(marker.phase, crate::state::ReconciliationPhase::Importing);
            assert_ne!(marker.checkpoint_digest, real_digest);
        }

        // Authenticated epoch moved backward from the in-progress import.
        {
            let partition = "reconcile_rollback_conflict";
            import_marker(
                context.child("rollback_marker"),
                partition,
                &namespace,
                &self_pk,
                Epoch::new(7),
                real_digest,
            )
            .await;
            let (actor, _mailbox) = Actor::<_, _, TestBlock>::new(
                context.child("rollback_actor"),
                Config {
                    manager: NoopManager::<Ed25519PublicKey>::default(),
                    signer,
                    mailbox_size: NZUsize!(16),
                    execution: Execution::default(),
                    partition_prefix: partition.to_string(),
                    peer_config: peer_config.clone(),
                    secondary_nodes: Default::default(),
                    max_supported_mode: crate::MAX_SUPPORTED_MODE,
                    namespace: namespace.clone(),
                    storage_protector: StorageProtector::new(TEST_STORAGE_KEY),
                    epoch_length: NZU64!(10),
                },
            );
            let (sender, receiver) = inert_channel(&peer_config.participants);
            let (orchestrator_sender, mut orchestrator_receiver) =
                mailbox::new(context.child("rollback_orchestrator"), NZUsize!(4));
            let handle = actor.start_authenticated(
                crate::AuthenticatedBootstrap {
                    config: protocol_config,
                    checkpoint,
                    logs: Vec::new(),
                    initial_share: None,
                },
                crate::orchestrator::Mailbox::new(orchestrator_sender),
                (sender, receiver),
                Box::new(ContinueOnUpdate),
            );
            commonware_macros::select! {
                _ = handle => {},
                _ = context.sleep(Duration::from_secs(5)) => {
                    panic!("rollback should stop the actor");
                },
            }
            let msg = commonware_macros::select! {
                msg = orchestrator_receiver.recv() => msg,
                _ = context.sleep(Duration::from_millis(50)) => {
                    panic!("actor should drop the orchestrator mailbox after the rollback");
                },
            };
            assert!(msg.is_none(), "rolled-back import should not enter an epoch");
        }
    });
}
