use super::{
    accepts_era, classical_cups, dial_era, dial_set_id, peer_sets_for_epoch, suite_for_epoch,
    CertificateSuite, EpochCryptography,
    HandshakeEra, HandshakeSuite, MlDsa65Secret, UpgradingHandshake,
};
use super::HandshakeError as Error;
use commonware_cryptography::{ed25519, transcript::Summary, Signer as _};
use commonware_runtime::{deterministic, mocks, Runner as _, Supervisor as _};
use commonware_stream::{
    cups::{self, Cups},
    sake::{self, Sake},
    Handshake as _, Upgrader as _,
};
use bytes::Buf;
use commonware_utils::vec::NonEmptyVec;
use futures::future::join;
use std::{collections::HashMap, time::Duration};

const NAMESPACE: &[u8] = b"_NUNCHI_PQ_TEST";
const MESSAGE: &[u8] = b"nunchi post-quantum";

fn pair(seed_a: u64, seed_b: u64, upgrade_epoch: u64) -> (UpgradingHandshake, UpgradingHandshake) {
    let ed_a = ed25519::PrivateKey::from_seed(seed_a);
    let ed_b = ed25519::PrivateKey::from_seed(seed_b);
    let pq_a = MlDsa65Secret::from_seed(seed_a);
    let pq_b = MlDsa65Secret::from_seed(seed_b);
    let peers = HashMap::from([
        (ed_a.public_key(), pq_a.public_key()),
        (ed_b.public_key(), pq_b.public_key()),
    ]);
    (
        UpgradingHandshake::post_quantum(ed_a, pq_a, peers.clone(), upgrade_epoch),
        UpgradingHandshake::post_quantum(ed_b, pq_b, peers, upgrade_epoch),
    )
}

#[test]
fn ml_dsa_65_signs_verifies_and_rejects_tampering() {
    let secret = MlDsa65Secret::from_seed(7);
    let public = secret.public_key();
    let signature = secret.sign(NAMESPACE, MESSAGE).unwrap();
    assert!(public.verify(NAMESPACE, MESSAGE, &signature));
    assert_eq!(signature, secret.sign(NAMESPACE, MESSAGE).unwrap());
    assert!(!public.verify(b"other-namespace", MESSAGE, &signature));
    assert!(!public.verify(NAMESPACE, b"other-message", &signature));

    let mut tampered = signature.to_bytes();
    tampered[0] ^= 0x01;
    let tampered = crate::pq::MlDsa65Signature::from_bytes(&tampered).unwrap();
    assert!(!public.verify(NAMESPACE, MESSAGE, &tampered));

    let encoded = public.to_bytes();
    let decoded = crate::pq::MlDsa65Public::from_bytes(&encoded).unwrap();
    assert!(decoded.verify(NAMESPACE, MESSAGE, &signature));
    assert!(crate::pq::MlDsa65Public::from_bytes(&[0; 4]).is_err());
    assert_eq!(
        MlDsa65Secret::from_seed(7).public_key().to_bytes(),
        encoded
    );
}

#[test]
fn epoch_window_matches_the_upgrade_plan() {
    assert_eq!(dial_era(8, 10), HandshakeEra::Classical);
    assert_eq!(dial_era(10, 10), HandshakeEra::PostQuantum);
    // Hybrid is acceptable in every epoch once an upgrade is configured.
    // A joiner still at epoch 0 has to take the dial of a peer that moved on.
    assert!(accepts_era(0, 10, HandshakeEra::Classical));
    assert!(accepts_era(0, 10, HandshakeEra::PostQuantum));
    assert!(accepts_era(8, 10, HandshakeEra::Classical));
    assert!(accepts_era(8, 10, HandshakeEra::PostQuantum));
    assert!(accepts_era(10, 10, HandshakeEra::Classical));
    assert!(accepts_era(10, 10, HandshakeEra::PostQuantum));
    assert!(!accepts_era(11, 10, HandshakeEra::Classical));
    assert!(accepts_era(11, 10, HandshakeEra::PostQuantum));
    assert!(accepts_era(0, u64::MAX, HandshakeEra::Classical));
    assert!(!accepts_era(0, u64::MAX, HandshakeEra::PostQuantum));

    let plan = EpochCryptography::classical();
    assert_eq!(plan.handshake_era(4), HandshakeEra::Classical);
    assert_eq!(
        plan.certificates(4),
        CertificateSuite::Bls12381Threshold
    );
    let upgrading = EpochCryptography { upgrade_epoch: 10 };
    assert_eq!(
        upgrading.certificates(9),
        CertificateSuite::Bls12381Threshold
    );
    assert_eq!(upgrading.certificates(10), CertificateSuite::MlDsa65);
    assert_eq!(upgrading.certificates(11), CertificateSuite::MlDsa65);
}

#[test]
fn handshake_agrees_across_the_epoch_upgrade() {
    deterministic::Runner::seeded(42).start(|context| async move {
        // Before the upgrade the node dials SAKE. That handshake completes.
        let (dialer, listener) = pair(1, 2, 10);
        dialer.observe_epoch(8);
        listener.observe_epoch(8);
        let (dialed, listened) = run_handshake(&context, dialer, listener).await;
        assert_eq!(dialed.unwrap(), listened.unwrap());

        // A joiner that has not observed an epoch still accepts the hybrid
        // dial of a peer that has already upgraded.
        let (dialer, listener) = pair(5, 6, 10);
        dialer.observe_epoch(11);
        let (dialed, listened) = run_handshake(&context, dialer, listener).await;
        assert_eq!(dialed.unwrap(), listened.unwrap());

        // The overlap accepts the era each side dials.
        let (dialer, listener) = pair(1, 2, 10);
        dialer.observe_epoch(9);
        listener.observe_epoch(10);
        let (dialed, listened) = run_handshake(&context, dialer, listener).await;
        assert_eq!(dialed.unwrap(), listened.unwrap());

        let (dialer, listener) = pair(1, 2, 10);
        dialer.observe_epoch(10);
        listener.observe_epoch(9);
        let (dialed, listened) = run_handshake(&context, dialer, listener).await;
        assert_eq!(dialed.unwrap(), listened.unwrap());

        // After the overlap, a classical dial is refused and the post-quantum
        // dial still agrees, including the CUPS record keys derived from it.
        let (dialer, listener) = pair(1, 2, 10);
        dialer.observe_epoch(8);
        listener.observe_epoch(11);
        let (dialed, listened) = run_handshake(&context, dialer, listener).await;
        assert!(dialed.is_err());
        assert!(listened.is_err());

        let (dialer, listener) = pair(3, 4, 10);
        dialer.observe_epoch(11);
        listener.observe_epoch(11);
        let payload = run_cups(&context, dialer, listener).await;
        assert_eq!(payload, b"nunchi");
    });
}

#[test]
fn classical_handshake_matches_sake() {
    deterministic::Runner::seeded(7).start(|context| async move {
        let signer = ed25519::PrivateKey::from_seed(1);
        let peer = ed25519::PrivateKey::from_seed(2);
        let upgrading = UpgradingHandshake::classical(signer.clone());
        let sake = Sake {
            name: peer.public_key(),
            signer: peer.clone(),
            kem: sake::X25519,
            synchrony_bound: Duration::from_secs(5),
            max_handshake_age: Duration::from_secs(10),
            version: sake::Version::V1,
        };
        let (dial_sink, listen_stream) = mocks::Channel::init();
        let (listen_sink, dial_stream) = mocks::Channel::init();
        let dial_context = context.child("dial");
        let listen_context = context.child("listen");
        let peer_key = peer.public_key();
        let expected = signer.public_key();
        let dial = async move {
            let mut stream = dial_stream;
            let mut sink = dial_sink;
            upgrading
                .dial(
                    dial_context,
                    NAMESPACE,
                    peer_key,
                    HandshakeSuite::Classical,
                    &mut stream,
                    &mut sink,
                )
                .await
                .map(|transcript| transcript.summarize())
        };
        let listen = async move {
            let mut stream = listen_stream;
            let mut sink = listen_sink;
            sake.listen(
                listen_context,
                NAMESPACE,
                move |key| async move {
                    if key != expected {
                        return None;
                    }
                    Some(NonEmptyVec::new((
                        sake::Suite::Keyed {
                            version: Some(sake::Version::V1),
                        },
                        (),
                    )))
                },
                &mut stream,
                &mut sink,
            )
            .await
            .map(|(_, _, _, transcript)| transcript.summarize())
        };
        let (dialed, listened) = join(dial, listen).await;
        assert_eq!(dialed.unwrap(), listened.unwrap());

        // The record-layer constructor used by the chain nodes is that same
        // classical handshake.
        let _ = classical_cups(ed25519::PrivateKey::from_seed(5));
    });
}

fn offered(handshake: &UpgradingHandshake) -> HandshakeSuite {
    match handshake.current_era() {
        HandshakeEra::Classical => HandshakeSuite::Classical,
        HandshakeEra::PostQuantum => HandshakeSuite::Hybrid,
    }
}

fn accepted(handshake: &UpgradingHandshake) -> Vec<HandshakeSuite> {
    let mut suites = Vec::new();
    if handshake.accepts(HandshakeEra::PostQuantum) {
        suites.push(HandshakeSuite::Hybrid);
    }
    if handshake.accepts(HandshakeEra::Classical) {
        suites.push(HandshakeSuite::Classical);
    }
    let dialed = offered(handshake);
    suites.sort_by_key(|suite| *suite != dialed);
    suites
}

async fn run_handshake(
    context: &deterministic::Context,
    dialer: UpgradingHandshake,
    listener: UpgradingHandshake,
) -> (Result<Summary, Error>, Result<Summary, Error>) {
    let (dial_sink, listen_stream) = mocks::Channel::init();
    let (listen_sink, dial_stream) = mocks::Channel::init();
    let peer = listener.name();
    let expected = dialer.name();
    let offered = offered(&dialer);
    let accepted = accepted(&listener);
    let dial_context = context.child("dial");
    let listen_context = context.child("listen");
    let dial = async move {
        let mut stream = dial_stream;
        let mut sink = dial_sink;
        dialer
            .dial(
                dial_context,
                NAMESPACE,
                peer,
                offered,
                &mut stream,
                &mut sink,
            )
            .await
            .map(|transcript| transcript.summarize())
    };
    let listen = async move {
        let mut stream = listen_stream;
        let mut sink = listen_sink;
        listener
            .listen(
                listen_context,
                NAMESPACE,
                move |key| async move {
                    if key != expected {
                        return None;
                    }
                    NonEmptyVec::try_from(
                        accepted
                            .into_iter()
                            .map(|suite| (suite, ()))
                            .collect::<Vec<_>>(),
                    )
                    .ok()
                },
                &mut stream,
                &mut sink,
            )
            .await
            .map(|(_, _, _, transcript)| transcript.summarize())
    };
    join(dial, listen).await
}

async fn run_cups(
    context: &deterministic::Context,
    dialer: UpgradingHandshake,
    listener: UpgradingHandshake,
) -> Vec<u8> {
    let offered = cups::Suite {
        handshake: offered(&dialer),
        version: None,
    };
    let accepted = accepted(&listener)
        .into_iter()
        .map(|handshake| cups::Suite {
            handshake,
            version: None,
        })
        .collect::<Vec<_>>();
    let dialer = Cups::<_, commonware_cryptography::ChaCha20Poly1305>::new(
        dialer,
        cups::Version::V1,
    );
    let listener = Cups::<_, commonware_cryptography::ChaCha20Poly1305>::new(
        listener,
        cups::Version::V1,
    );
    let (dial_sink, listen_stream) = mocks::Channel::init();
    let (listen_sink, dial_stream) = mocks::Channel::init();
    let peer = listener.name();
    let expected = dialer.name();
    let dial_context = context.child("cups_dial");
    let listen_context = context.child("cups_listen");
    let dial = async move {
        let (mut sender, _receiver) = dialer
            .dial(
                dial_context,
                NAMESPACE,
                64,
                peer,
                offered,
                dial_stream,
                dial_sink,
            )
            .await
            .unwrap();
        sender.send(b"nunchi".as_slice()).await.unwrap();
    };
    let listen = async move {
        let (_peer, _suite, _sender, mut receiver) = listener
            .listen(
                listen_context,
                NAMESPACE,
                64,
                move |key| async move {
                    if key != expected {
                        return None;
                    }
                    NonEmptyVec::try_from(accepted).ok()
                },
                listen_stream,
                listen_sink,
            )
            .await
            .unwrap();
        receiver.recv().await.unwrap()
    };
    let (_, mut payload) = join(dial, listen).await;
    let len = payload.remaining();
    payload.copy_to_bytes(len).to_vec()
}

#[test]
fn handshake_suite_follows_the_upgrade_epoch() {
    assert_eq!(suite_for_epoch(u64::MAX, 0), HandshakeSuite::Classical);
    assert_eq!(suite_for_epoch(u64::MAX, 4), HandshakeSuite::Classical);
    assert_eq!(suite_for_epoch(2, 1), HandshakeSuite::Classical);
    assert_eq!(suite_for_epoch(2, 2), HandshakeSuite::Hybrid);
    assert_eq!(suite_for_epoch(2, 3), HandshakeSuite::Hybrid);

    let off = peer_sets_for_epoch(u64::MAX, 3);
    assert_eq!(off.first, (3, HandshakeSuite::Classical));
    assert_eq!(off.second, None);
    assert_eq!(dial_set_id(u64::MAX, 3), 3);

    // The older set is hybrid and the newer set is SAKE, so the epoch dials
    // SAKE and still accepts a hybrid dial from a node that has switched.
    let before = peer_sets_for_epoch(2, 1);
    assert_eq!(before.first, (2, HandshakeSuite::Hybrid));
    assert_eq!(before.second, Some((3, HandshakeSuite::Classical)));
    assert_eq!(dial_set_id(2, 1), 3);

    let upgraded = peer_sets_for_epoch(2, 2);
    assert_eq!(upgraded.first, (4, HandshakeSuite::Hybrid));
    assert_eq!(upgraded.second, None);
    assert_eq!(dial_set_id(2, 2), 4);
}
