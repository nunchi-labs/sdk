use crate::testing::{digest, tx, TestTx};
use crate::{AdmissionError, Mempool, PoolConfig, TxStatus};
use commonware_codec::Encode;
use commonware_cryptography::{ed25519, Signer};
use commonware_p2p::{
    simulated::{self, Link, Network},
    Recipients, Sender as _,
};
use commonware_runtime::{deterministic, Clock, Metrics, Runner as _, Supervisor};
use commonware_utils::{probability, NZUsize, NZU32};
use governor::Quota;
use std::time::Duration;

#[test]
fn submit_pending_finalize_status_roundtrip() {
    deterministic::Runner::default().start(|context| async move {
        let (mempool, handle) = Mempool::new(PoolConfig::default());
        mempool.start(context);

        let expected = digest(10);
        let actual = handle.submit(tx(1, 0, 10)).await.unwrap();
        assert_eq!(actual, expected);
        assert_eq!(handle.status(expected).await, Some(TxStatus::Pending));

        let pending = handle.pending(10).await;
        assert_eq!(pending.len(), 1);

        handle.finalized(vec![expected], vec![(1, 1)], 5).await;
        assert_eq!(
            handle.status(expected).await,
            Some(TxStatus::Finalized { height: 5 })
        );
        assert!(handle.pending(10).await.is_empty());
    });
}

#[test]
fn submit_reports_rejections() {
    deterministic::Runner::default().start(|context| async move {
        let (mempool, handle) = Mempool::new(PoolConfig::default());
        mempool.start(context);

        handle.submit(tx(1, 0, 10)).await.unwrap();
        assert_eq!(
            handle.submit(tx(1, 0, 10)).await,
            Err(AdmissionError::Duplicate)
        );
    });
}

#[test]
fn metrics_are_exposed() {
    deterministic::Runner::default().start(|context| async move {
        let (mempool, handle) = Mempool::new(PoolConfig::default());
        mempool.start(context.child("mempool"));

        let expected = digest(10);
        handle.submit(tx(1, 0, 10)).await.unwrap();
        let pending = handle.pending(10).await;
        assert_eq!(pending.len(), 1);
        handle.finalized(vec![expected], vec![(1, 1)], 5).await;
        context.sleep(Duration::from_millis(1)).await;

        let encoded = context.encode();
        assert!(encoded.contains("mempool_transactions"));
        assert!(encoded.contains("mempool_ready_transactions"));
        assert!(encoded.contains("mempool_submissions"));
        assert!(encoded.contains("mempool_pending_returned_transactions"));
        assert!(encoded.contains("mempool_submit_duration_seconds"));
    });
}

#[test]
fn status_unknown_digest_is_none() {
    deterministic::Runner::default().start(|context| async move {
        let (mempool, handle) = Mempool::<crate::testing::TestTx>::new(PoolConfig::default());
        mempool.start(context);
        assert_eq!(handle.status(digest(404)).await, None);
    });
}

#[test]
fn p2p_gossips_submitted_transactions() {
    deterministic::Runner::default().start(|context| async move {
        let key_a = ed25519::PrivateKey::from_seed(1);
        let key_b = ed25519::PrivateKey::from_seed(2);
        let peer_a = key_a.public_key();
        let peer_b = key_b.public_key();
        let (network, oracle) = Network::<_, ed25519::PublicKey>::new_with_peers(
            context.child("network"),
            simulated::Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            [peer_a.clone(), peer_b.clone()],
        )
        .await;
        network.start();
        let channel = 7;
        let quota = Quota::per_second(NZU32!(u32::MAX));
        let p2p_a = oracle
            .control(peer_a.clone())
            .register(channel, quota)
            .await
            .unwrap();
        let p2p_b = oracle
            .control(peer_b.clone())
            .register(channel, quota)
            .await
            .unwrap();
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        oracle
            .add_link(peer_a.clone(), peer_b.clone(), link.clone())
            .await
            .unwrap();
        oracle.add_link(peer_b, peer_a, link).await.unwrap();
        let (mempool_a, handle_a) = Mempool::new(PoolConfig::default());
        let (mempool_b, handle_b) = Mempool::<TestTx>::new(PoolConfig::default());
        mempool_a.start_p2p(context.child("mempool_a"), p2p_a);
        mempool_b.start_p2p(context.child("mempool_b"), p2p_b);
        context.sleep(Duration::from_millis(1)).await;

        let expected = digest(10);
        let actual = handle_a.submit(tx(1, 0, 10)).await.unwrap();
        assert_eq!(actual, expected);

        for _ in 0..100 {
            if handle_b.status(expected).await == Some(TxStatus::Pending) {
                return;
            }
            context.sleep(Duration::from_millis(5)).await;
        }
        panic!("gossiped transaction did not reach peer");
    });
}

#[test]
fn handle_seed_state_updates_committed_nonces() {
    deterministic::Runner::default().start(|context| async move {
        let (mempool, handle) = Mempool::new(PoolConfig::default());
        mempool.start(context);

        handle.seed_state(10, vec![(1, 3)]).await;
        assert_eq!(
            handle.submit(tx(1, 2, 10)).await,
            Err(AdmissionError::StaleNonce {
                nonce: 2,
                committed: 3
            })
        );
        handle.submit(tx(1, 3, 11)).await.unwrap();
        let pending = handle.pending(10).await;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, 11);
    });
}

#[test]
fn p2p_rejects_oversized_and_trailing_bytes() {
    deterministic::Runner::default().start(|context| async move {
        let key_a = ed25519::PrivateKey::from_seed(11);
        let key_b = ed25519::PrivateKey::from_seed(12);
        let peer_a = key_a.public_key();
        let peer_b = key_b.public_key();
        let (network, oracle) = Network::<_, ed25519::PublicKey>::new_with_peers(
            context.child("network"),
            simulated::Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            [peer_a.clone(), peer_b.clone()],
        )
        .await;
        network.start();
        let channel = 7;
        let quota = Quota::per_second(NZU32!(u32::MAX));
        let (mut sender_a, _receiver_a) = oracle
            .control(peer_a.clone())
            .register(channel, quota)
            .await
            .unwrap();
        let p2p_b = oracle
            .control(peer_b.clone())
            .register(channel, quota)
            .await
            .unwrap();
        let link = Link {
            latency: Duration::from_millis(5),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        oracle
            .add_link(peer_a.clone(), peer_b.clone(), link.clone())
            .await
            .unwrap();
        oracle.add_link(peer_b, peer_a, link).await.unwrap();

        let cfg = PoolConfig {
            max_tx_bytes: 128,
            ..PoolConfig::default()
        };
        let (mempool_b, handle_b) = Mempool::<TestTx>::new(cfg);
        mempool_b.start_p2p(context.child("mempool_b"), p2p_b);
        context.sleep(Duration::from_millis(1)).await;

        // Frame with trailing garbage byte must be rejected by strict decode.
        let mut with_trailing = tx(1, 0, 100).encode().to_vec();
        with_trailing.push(0xAA);
        let _ = sender_a.send(Recipients::All, with_trailing, false);

        // Oversized frame must be rejected before decode.
        let oversized = vec![0u8; 256];
        let _ = sender_a.send(Recipients::All, oversized, false);

        // Valid frame still goes through cleanly.
        let valid_tx = tx(2, 0, 200);
        let _ = sender_a.send(Recipients::All, valid_tx.encode(), false);

        for _ in 0..100 {
            if handle_b.status(digest(200)).await == Some(TxStatus::Pending) {
                assert_eq!(handle_b.status(digest(100)).await, None);
                return;
            }
            context.sleep(Duration::from_millis(5)).await;
        }
        panic!("valid gossiped transaction did not reach peer");
    });
}

#[test]
fn seed_state_through_handle_prunes_stale_nonces() {
    deterministic::Runner::default().start(|context| async move {
        let (mempool, handle) = Mempool::new(PoolConfig::default());
        mempool.start(context);

        handle.submit(tx(1, 0, 10)).await.unwrap();
        handle.submit(tx(1, 1, 11)).await.unwrap();
        handle.submit(tx(1, 2, 12)).await.unwrap();

        handle.seed_state(42, vec![(1, 2)]).await;

        let pending = handle.pending(10).await;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, 12);
    });
}
