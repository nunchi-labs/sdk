use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use commonware_codec::{Decode, Encode, RangeCfg};
use commonware_cryptography::sha256;
use commonware_cryptography::{Hasher, Sha256};
use commonware_macros::select;
use commonware_runtime::{deterministic, Clock as _, Runner as _, Spawner as _, Supervisor as _};
use commonware_storage::{merkle::Proof, mmr::Family};

use crate::state_db::{
    max_state_proof_encode_size, verify_state_proof, verify_state_update, CommitState, Namespace,
    QmdbState, StateError, StateProof, StateProofCfg, StateStore, MAX_STATE_VALUE_SIZE,
};

#[test]
fn state_proof_bound_covers_merkle_proof_width() {
    let digests = 4_096;
    let proof = Proof::<Family, sha256::Digest>::max_encode_size(digests);
    let operations = 4_096;
    let value_len = 65_536;
    let bound = max_state_proof_encode_size(digests, operations, value_len);
    assert!(bound >= proof);
    assert!(bound > proof + operations);
}

#[test]
fn state_proof_roundtrips_and_rejects_wrong_root() {
    deterministic::Runner::default().start(|context| async move {
        let mut state = QmdbState::init(context, "state-proof-test")
            .await
            .expect("init state");

        // Write a namespaced key, then commit to obtain the authenticated root.
        let ns = Namespace::new(b"test-ns");
        state.set(ns.key(0u8, b"account-1"), b"balance".to_vec());
        let root = state.commit().await.expect("commit");

        // Prove the committed operations and verify against the root.
        let bounds = state.operation_bounds();
        let proof = state
            .proof(bounds.start, NonZeroU64::new(1024).unwrap())
            .await
            .expect("generate proof");

        // Positive: the proof verifies against the committed root, over a non-empty
        // authenticated operation set.
        assert!(verify_state_proof(&proof, &root));
        assert!(!proof.operations().is_empty());

        // Negative: an unrelated root must not verify.
        assert!(!verify_state_proof(&proof, &Sha256::hash(&[b"not-the-root"])));

        assert!(state
            .proof(bounds.end, NonZeroU64::new(1).unwrap())
            .await
            .is_err());

        // Negative: once the state advances, the stale proof no longer verifies against the
        // new committed root; the proof is bound to the exact committed state.
        state.set(ns.key(0u8, b"account-2"), b"other".to_vec());
        let new_root = state.commit().await.expect("second commit");
        assert_ne!(root, new_root);
        assert!(!verify_state_proof(&proof, &new_root));
    });
}

#[test]
fn historical_proof_verifies_against_past_root() {
    deterministic::Runner::default().start(|context| async move {
        let mut state = QmdbState::init(context, "historical-proof-test")
            .await
            .expect("init state");
        let ns = Namespace::new(b"test-ns");
        let key1 = ns.key(0u8, b"account-1");

        // Commit R1, then capture its root and operation count (the historical size that
        // produced that root).
        state.set(key1, b"balance".to_vec());
        let root1 = state.commit().await.expect("first commit");
        let bounds1 = state.operation_bounds();
        let size1 = bounds1.end;

        // Advance the state to a distinct root R2.
        state.set(ns.key(0u8, b"account-2"), b"other".to_vec());
        let root2 = state.commit().await.expect("second commit");
        assert_ne!(root1, root2);

        // A proof generated as-of R1's size verifies against the historical root R1, even though
        // the state has since advanced to R2.
        let proof = state
            .historical_proof(size1, bounds1.start, NonZeroU64::new(1024).unwrap())
            .await
            .expect("historical proof");

        // The proof reports the operation range it starts at, so a caller can line it up against a
        // block's state range.
        assert_eq!(proof.start(), bounds1.start);
        assert!(verify_state_proof(&proof, &root1));

        // It authenticates the account-1 update that existed as of R1...
        assert!(verify_state_update(&proof, &root1, &key1, b"balance"));

        // ...but does not verify against the newer root R2: the proof is bound to the historical
        // state it was generated against.
        assert!(!verify_state_proof(&proof, &root2));
    });
}

#[test]
fn verify_state_update_checks_operation_membership() {
    deterministic::Runner::default().start(|context| async move {
        let mut state = QmdbState::init(context, "state-update-membership-test")
            .await
            .expect("init state");
        let ns = Namespace::new(b"test-ns");
        let key = ns.key(0u8, b"account-1");

        state.set(key, b"balance".to_vec());
        let root = state.commit().await.expect("commit");

        let bounds = state.operation_bounds();
        let proof = state
            .proof(bounds.start, NonZeroU64::new(1024).unwrap())
            .await
            .expect("generate proof");

        // The proof itself is valid against the committed root; verify_state_update layers an
        // operation-membership check on top of that.
        assert!(verify_state_proof(&proof, &root));

        // Positive: the exact committed key/value is authenticated by the proof.
        assert!(verify_state_update(&proof, &root, &key, b"balance"));

        // Negative: the proof verifies against the root, but it contains no operation writing a
        // different value to the key, so membership fails.
        assert!(!verify_state_update(&proof, &root, &key, b"wrong-value"));

        // Negative: likewise for a key that was never written.
        let absent = ns.key(0u8, b"account-absent");
        assert!(!verify_state_update(&proof, &root, &absent, b"balance"));

        // Negative: a wrong root fails outright, regardless of membership.
        assert!(!verify_state_update(
            &proof,
            &Sha256::hash(&[b"not-the-root"]),
            &key,
            b"balance"
        ));
    });
}

#[test]
fn state_proof_codec_roundtrips() {
    deterministic::Runner::default().start(|context| async move {
        let mut state = QmdbState::init(context, "state-proof-codec-test")
            .await
            .expect("init state");
        let ns = Namespace::new(b"test-ns");
        let key = ns.key(0u8, b"account-1");

        state.set(key, b"balance".to_vec());
        let root = state.commit().await.expect("commit");

        let bounds = state.operation_bounds();
        let proof = state
            .proof(bounds.start, NonZeroU64::new(1024).unwrap())
            .await
            .expect("generate proof");

        // Encode, then decode with generous bounds, and confirm the decoded proof is fully
        // equivalent: it verifies against the root and authenticates the same update.
        let encoded = proof.encode();
        let cfg = StateProofCfg {
            max_proof_digests: 1024,
            operations: RangeCfg::new(0..=1024usize),
            value_len: RangeCfg::new(0..=4096usize),
        };
        let decoded = StateProof::decode_cfg(encoded, &cfg).expect("decode state proof");

        assert!(verify_state_proof(&decoded, &root));
        assert!(verify_state_update(&decoded, &root, &key, b"balance"));
        assert_eq!(decoded.operations().len(), proof.operations().len());
    });
}

#[test]
fn max_operation_bytes_matches_commit_floor_layout() {
    use commonware_codec::EncodeSize;
    use commonware_storage::{merkle::Location, mmr::Family};

    use crate::state_db::{max_qmdb_operation_bytes, QmdbOperation};

    let value = vec![7u8; 32];
    let floor = Location::<Family>::new(u64::MAX);
    let commit = QmdbOperation::Commit(Some(value.clone()), floor);
    assert_eq!(
        commit.encode_size(),
        1 + (1 + value.encode_size()) + floor.encode_size()
    );
    assert!(max_qmdb_operation_bytes() > MAX_STATE_VALUE_SIZE);
}

#[test]
fn empty_sync_target_matches_fresh_database() {
    deterministic::Runner::default().start(|context| async move {
        let state = QmdbState::init(context, "empty-sync-target-test")
            .await
            .expect("init state");
        assert_eq!(
            QmdbState::<deterministic::Context>::empty_sync_target(),
            state.sync_target()
        );
    });
}

#[test]
fn state_commit_rejects_oversized_values() {
    deterministic::Runner::default().start(|context| async move {
        let mut state = QmdbState::init(context, "state-value-bound-test")
            .await
            .expect("init state");
        let key = Namespace::new(b"test-ns").key(0u8, b"oversized");
        state.set(key, vec![0; MAX_STATE_VALUE_SIZE + 1]);

        assert!(matches!(
            state.commit().await,
            Err(StateError::ValueTooLarge {
                size,
                max: MAX_STATE_VALUE_SIZE,
            }) if size == MAX_STATE_VALUE_SIZE + 1
        ));

        // The rejected write must not drop the database handle.
        state.set(key, b"ok".to_vec());
        state.commit().await.expect("commit after rejected value");
        assert_eq!(state.get(&key).await.expect("get").expect("value"), b"ok");
    });
}

#[test]
fn state_commit_cancellation_during_staging_preserves_db_and_overlay() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Waker};

    deterministic::Runner::default().start(|context| async move {
        let mut state = QmdbState::init(context, "state-cancel-test")
            .await
            .expect("init state");
        let key = Namespace::new(b"test-ns").key(0u8, b"cancel-key");
        state.set(key, b"pending".to_vec());

        // Poll commit once and drop it if pending; whether it completed or was cancelled
        // mid-flight, subsequent reads and commits must not panic.
        {
            let mut commit_fut = Box::pin(state.commit());
            let mut cx = TaskContext::from_waker(Waker::noop());
            let _ = Pin::as_mut(&mut commit_fut).poll(&mut cx);
        }

        // Sync observers must not panic while a cancelled commit still owns the handle.
        let _ = state.operation_bounds();
        let _ = state.sync_target();
        assert_eq!(
            state.get(&key).await.expect("get after cancel").as_deref(),
            Some(b"pending".as_slice())
        );
        state
            .commit()
            .await
            .expect("commit after cancel should succeed");
        assert_eq!(
            state.get(&key).await.expect("get after commit").as_deref(),
            Some(b"pending".as_slice())
        );
    });
}

#[test]
fn state_commit_cancellation_during_flush_keeps_the_database() {
    use std::future::{poll_fn, Future};
    use std::pin::Pin;
    use std::sync::atomic::Ordering;
    use std::task::Poll;

    deterministic::Runner::default().start(|context| async move {
        let mut state = QmdbState::init(context, "state-cancel-flush-test")
            .await
            .expect("init state");
        let key = Namespace::new(b"test-ns").key(0u8, b"flush-key");
        state.set(key, b"pending".to_vec());
        let bounds_before = state.operation_bounds();
        let flush_installed = state.flush_installed_flag();

        // Drive commit until `apply_batch`/`commit` own the database, then drop that future.
        // The consuming future stays on the state, so the handle is not dropped with the caller.
        {
            let mut commit_fut = Box::pin(state.commit());
            poll_fn(|cx| match Pin::as_mut(&mut commit_fut).poll(cx) {
                Poll::Ready(result) => {
                    result.expect("commit finished before the consuming flush was cancellable");
                    Poll::Ready(())
                }
                Poll::Pending => {
                    if flush_installed.load(Ordering::Acquire) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }
            })
            .await;
        }

        assert!(flush_installed.load(Ordering::Acquire));
        assert_eq!(state.operation_bounds(), bounds_before);
        let _ = state.sync_target();
        assert_eq!(
            state.get(&key).await.expect("staged read").as_deref(),
            Some(b"pending".as_slice())
        );
        // A read that misses the parked batch finishes that flush and must not panic.
        let other = Namespace::new(b"test-ns").key(0u8, b"other");
        assert_eq!(state.get(&other).await.expect("unstaged read"), None);
        assert!(!flush_installed.load(Ordering::Acquire));
        assert_ne!(state.operation_bounds(), bounds_before);
        assert_eq!(
            state.get(&key).await.expect("committed read").as_deref(),
            Some(b"pending".as_slice())
        );

        let next = Namespace::new(b"test-ns").key(0u8, b"after-cancel");
        state.set(next, b"next".to_vec());
        state.commit().await.expect("commit after resumed flush");
        assert_eq!(
            state.get(&next).await.expect("later read").as_deref(),
            Some(b"next".as_slice())
        );
    });
}

#[test]
fn overlapping_reads_all_resume_after_cancelled_flush() {
    use std::future::{poll_fn, Future};
    use std::pin::Pin;
    use std::task::Poll;

    deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
        let mut state = QmdbState::init(context.child("state"), "state-flush-waiters")
            .await
            .expect("init state");
        let key = Namespace::new(b"test-ns").key(0u8, b"flush-key");
        state.set(key, b"pending".to_vec());
        let (release, gate_waker) = state.flush_gate();
        release.store(false, Ordering::Release);
        let flush_installed = state.flush_installed_flag();

        {
            let mut commit_fut = Box::pin(state.commit());
            poll_fn(|cx| match Pin::as_mut(&mut commit_fut).poll(cx) {
                Poll::Ready(result) => {
                    result.expect("commit finished before the consuming flush was cancellable");
                    Poll::Ready(())
                }
                Poll::Pending => {
                    if flush_installed.load(Ordering::Acquire) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }
            })
            .await;
        }
        assert!(flush_installed.load(Ordering::Acquire));

        let state = Arc::new(state);
        let entered = Arc::new(AtomicUsize::new(0));
        let missing_a = Namespace::new(b"test-ns").key(0u8, b"missing-a");
        let missing_b = Namespace::new(b"test-ns").key(0u8, b"missing-b");
        let read_a = context.child("read_a").spawn({
            let state = Arc::clone(&state);
            let entered = Arc::clone(&entered);
            move |_| async move {
                entered.fetch_add(1, Ordering::Release);
                StateStore::get(&*state, &missing_a).await
            }
        });
        let read_b = context.child("read_b").spawn({
            let state = Arc::clone(&state);
            let entered = Arc::clone(&entered);
            move |_| async move {
                entered.fetch_add(1, Ordering::Release);
                StateStore::get(&*state, &missing_b).await
            }
        });

        let mut armed = false;
        for _ in 0..50 {
            context.sleep(Duration::from_millis(1)).await;
            if entered.load(Ordering::Acquire) == 2 && gate_waker.lock().is_some() {
                // One more turn so the second reader can register on the shared flush.
                context.sleep(Duration::from_millis(1)).await;
                release.store(true, Ordering::Release);
                if let Some(waker) = gate_waker.lock().take() {
                    waker.wake();
                }
                armed = true;
                break;
            }
        }
        assert!(armed, "cancelled flush did not park for overlapping reads");

        select! {
            _ = async {
                let a = read_a.await.expect("read a task");
                let b = read_b.await.expect("read b task");
                assert_eq!(a.expect("read a"), None);
                assert_eq!(b.expect("read b"), None);
            } => {},
            _ = context.sleep(Duration::from_secs(5)) => {
                panic!("concurrent reads hung on a shared flush");
            }
        }
        assert!(!flush_installed.load(Ordering::Acquire));
        assert_eq!(
            StateStore::get(&*state, &key)
                .await
                .expect("committed read")
                .as_deref(),
            Some(b"pending".as_slice())
        );
    });
}
