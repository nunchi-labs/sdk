#[allow(dead_code)]
mod common;

use common::network::{reliable_link, TestNetworkBuilder, ValidatorConfig};
use commonware_consensus::simplex::scheme::either;
use commonware_macros::test_traced;
use commonware_runtime::{deterministic, Runner as _};
use commonware_utils::NZU64;
use nunchi_dkg::MlDsaCommittee;
use std::time::Duration;

const TEST_STACK_SIZE: usize = 16 * 1024 * 1024;

fn with_large_stack(f: impl FnOnce() + Send + 'static) {
    let handle = std::thread::Builder::new()
        .stack_size(TEST_STACK_SIZE)
        .spawn(f)
        .expect("spawn large-stack test thread");
    handle.join().expect("upgrade test thread panicked");
}

/// A four-validator chain finalizes on BLS, crosses the upgrade epoch, and
/// keeps finalizing on ML-DSA.
#[test_traced]
fn chain_finalizes_across_the_ml_dsa_upgrade() {
    with_large_stack(|| {
        let executor = deterministic::Runner::timed(Duration::from_secs(300));
        executor.start(|mut context| async move {
            // Epoch 0 is heights 0 and 1. Epoch 1, the upgrade, starts at height 2.
            // The block interval leaves the DKG room to deal the next epoch before
            // the boundary.
            let cfg = ValidatorConfig {
                epoch_length: NZU64!(2),
                min_block_interval_ms: NZU64!(1_000),
                upgrade_epoch: 1,
                ml_dsa: Some(MlDsaCommittee::from_seeds(0..4)),
                ..ValidatorConfig::default()
            };
            let mut network = TestNetworkBuilder::new(4)
                .with_initial_link(reliable_link())
                .with_validator_config(cfg)
                .build(&mut context)
                .await;
            network.start_all().await;
            network.run_until_height(4).await;

            let classical = network.stored_finalization(0, 1).await;
            let post_quantum = network.stored_finalization(0, 2).await;
            let later = network.stored_finalization(0, 3).await;
            assert!(
                matches!(classical.certificate, either::Certificate::Left(_)),
                "epoch 0 must finalize with a BLS certificate"
            );
            assert!(
                matches!(post_quantum.certificate, either::Certificate::Right(_)),
                "the upgrade epoch must finalize with an ML-DSA certificate"
            );
            assert!(
                matches!(later.certificate, either::Certificate::Right(_)),
                "the chain must keep finalizing after the upgrade"
            );
        });
    });
}
