use std::collections::BTreeMap;

use commonware_cryptography::{ed25519, sha256::Digest, Signer as _};
use commonware_runtime::Runner as _;
use nunchi_common::{state_db::StateStore, StateError};
use nunchi_crypto::PrivateKey;

use crate::{
    db::AuthorityDB, types::normalize, AuthorityError, AuthorityLedger, AuthorityOperation,
    EpochNumber, MultisigPolicy, RegistryChange, Transaction, ValidatorId, MAX_EPOCH_LOOKAHEAD,
    MAX_VALIDATORS,
};

#[derive(Default)]
struct MemoryState {
    values: BTreeMap<Digest, Vec<u8>>,
}

impl StateStore for MemoryState {
    async fn get(&self, key: &Digest) -> Result<Option<Vec<u8>>, StateError> {
        Ok(self.values.get(key).cloned())
    }

    fn set(&mut self, key: Digest, value: Vec<u8>) {
        self.values.insert(key, value);
    }

    fn remove(&mut self, key: Digest) {
        self.values.remove(&key);
    }
}

fn owner(seed: u64) -> PrivateKey {
    PrivateKey::from_seed(seed)
}

fn validator(seed: u64) -> ValidatorId {
    ed25519::PrivateKey::from_seed(seed).public_key()
}

fn policy(owners: &[PrivateKey], threshold: u16) -> MultisigPolicy {
    MultisigPolicy {
        owners: owners.iter().map(PrivateKey::public_key).collect(),
        threshold,
    }
}

async fn configured() -> (
    AuthorityLedger<MemoryState>,
    Vec<PrivateKey>,
    Vec<ValidatorId>,
) {
    let owners = vec![owner(1), owner(2), owner(3)];
    let validators = vec![validator(10), validator(11)];
    let configure = Transaction::sign(
        &owners[0],
        0,
        AuthorityOperation::Configure {
            policy: policy(&owners, 2),
            initial_validators: validators.clone(),
            epoch: 0,
        },
    );
    let mut ledger = AuthorityLedger::new(MemoryState::default());
    ledger.apply_transaction(&configure, 0).await.unwrap();
    (ledger, owners, validators)
}

async fn submit(
    ledger: &mut AuthorityLedger<MemoryState>,
    owner: &PrivateKey,
    operation: AuthorityOperation,
    current_epoch: EpochNumber,
) -> Result<(), AuthorityError> {
    let nonce = ledger.db().nonce(&owner.public_key()).await.unwrap();
    ledger
        .apply_transaction(&Transaction::sign(owner, nonce, operation), current_epoch)
        .await
}

async fn govern(
    ledger: &mut AuthorityLedger<MemoryState>,
    owners: &[PrivateKey],
    change: RegistryChange,
    effective_epoch: EpochNumber,
    current_epoch: EpochNumber,
) {
    let proposal = crate::proposal_id(&change, effective_epoch);
    submit(
        ledger,
        &owners[0],
        AuthorityOperation::Propose {
            change,
            effective_epoch,
        },
        current_epoch,
    )
    .await
    .unwrap();
    submit(
        ledger,
        &owners[1],
        AuthorityOperation::Approve { proposal },
        current_epoch,
    )
    .await
    .unwrap();
    submit(
        ledger,
        &owners[2],
        AuthorityOperation::Execute { proposal },
        current_epoch,
    )
    .await
    .unwrap();
}

#[test]
fn configure_indexes_initial_dealers_and_players() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (ledger, _, validators) = configured().await;
        let registry = ledger.epoch_registry(0).await.unwrap().unwrap();
        assert_eq!(registry.players, validators);
        assert_eq!(registry.dealers, validators);
    });
}

#[test]
fn add_validator_becomes_player_before_dealer() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, validators) = configured().await;
        let added = validator(12);
        let change = RegistryChange::AddValidator {
            validator: added.clone(),
        };
        govern(&mut ledger, &owners, change, 3, 3).await;

        let epoch_4 = ledger.epoch_registry(4).await.unwrap().unwrap();
        let epoch_5 = ledger.epoch_registry(5).await.unwrap().unwrap();
        let mut expected_players = validators.clone();
        expected_players.push(added.clone());
        expected_players = normalize(expected_players);

        assert_eq!(epoch_4.players, expected_players);
        assert_eq!(epoch_4.dealers, validators);
        assert_eq!(epoch_5.players, expected_players);
        assert_eq!(epoch_5.dealers, expected_players);
    });
}

#[test]
fn remove_validator_drops_from_next_epoch() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, validators) = configured().await;
        let removed = validators[0].clone();
        let change = RegistryChange::RemoveValidator {
            validator: removed.clone(),
        };
        govern(&mut ledger, &owners, change, 2, 2).await;

        let epoch_3 = ledger.epoch_registry(3).await.unwrap().unwrap();
        assert!(!epoch_3.players.contains(&removed));
        assert!(!epoch_3.dealers.contains(&removed));
    });
}

#[test]
fn change_refreshes_previously_materialized_epochs() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, validators) = configured().await;

        let added = validator(12);
        let add = RegistryChange::AddValidator {
            validator: added.clone(),
        };
        govern(&mut ledger, &owners, add, 3, 3).await;

        let removed = validators[0].clone();
        let remove = RegistryChange::RemoveValidator {
            validator: removed.clone(),
        };
        govern(&mut ledger, &owners, remove, 3, 3).await;

        for epoch in [4, 5] {
            let registry = ledger.epoch_registry(epoch).await.unwrap().unwrap();
            assert!(!registry.players.contains(&removed));
            assert!(!registry.dealers.contains(&removed));
            assert!(registry.players.contains(&added));
        }
    });
}

#[test]
fn removed_validator_can_be_readded() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, validators) = configured().await;
        let target = validators[0].clone();

        let remove = RegistryChange::RemoveValidator {
            validator: target.clone(),
        };
        govern(&mut ledger, &owners, remove, 0, 0).await;
        let epoch_1 = ledger.epoch_registry(1).await.unwrap().unwrap();
        assert!(!epoch_1.players.contains(&target));

        let add = RegistryChange::AddValidator {
            validator: target.clone(),
        };
        govern(&mut ledger, &owners, add, 1, 1).await;

        let epoch_2 = ledger.epoch_registry(2).await.unwrap().unwrap();
        let epoch_3 = ledger.epoch_registry(3).await.unwrap().unwrap();
        assert!(epoch_2.players.contains(&target));
        assert!(!epoch_2.dealers.contains(&target));
        assert!(epoch_3.players.contains(&target));
        assert!(epoch_3.dealers.contains(&target));
    });
}

#[test]
fn execute_after_effective_epoch_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let change = RegistryChange::AddValidator {
            validator: validator(12),
        };
        let proposal = crate::proposal_id(&change, 1);
        submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Propose {
                change,
                effective_epoch: 1,
            },
            1,
        )
        .await
        .unwrap();
        submit(
            &mut ledger,
            &owners[1],
            AuthorityOperation::Approve { proposal },
            1,
        )
        .await
        .unwrap();

        let result = submit(
            &mut ledger,
            &owners[2],
            AuthorityOperation::Execute { proposal },
            2,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::InvalidEpoch));
    });
}

#[test]
fn propose_outside_epoch_window_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        for effective_epoch in [0, 2 + MAX_EPOCH_LOOKAHEAD] {
            let result = submit(
                &mut ledger,
                &owners[0],
                AuthorityOperation::Propose {
                    change: RegistryChange::AddValidator {
                        validator: validator(12),
                    },
                    effective_epoch,
                },
                1,
            )
            .await;
            assert_eq!(result, Err(AuthorityError::InvalidEpoch));
        }
    });
}

#[test]
fn duplicate_approval_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let change = RegistryChange::AddValidator {
            validator: validator(12),
        };
        let proposal = crate::proposal_id(&change, 0);
        submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Propose {
                change,
                effective_epoch: 0,
            },
            0,
        )
        .await
        .unwrap();

        let result = submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Approve { proposal },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::ApprovalAlreadyRecorded));
    });
}

#[test]
fn execute_below_threshold_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let change = RegistryChange::AddValidator {
            validator: validator(12),
        };
        let proposal = crate::proposal_id(&change, 0);
        submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Propose {
                change,
                effective_epoch: 0,
            },
            0,
        )
        .await
        .unwrap();

        let result = submit(
            &mut ledger,
            &owners[1],
            AuthorityOperation::Execute { proposal },
            0,
        )
        .await;
        assert_eq!(
            result,
            Err(AuthorityError::InsufficientApprovals {
                required: 2,
                actual: 1,
            })
        );
    });
}

#[test]
fn nonce_mismatch_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let result = ledger
            .apply_transaction(
                &Transaction::sign(
                    &owners[0],
                    5,
                    AuthorityOperation::Propose {
                        change: RegistryChange::AddValidator {
                            validator: validator(12),
                        },
                        effective_epoch: 0,
                    },
                ),
                0,
            )
            .await;
        assert_eq!(
            result,
            Err(AuthorityError::NonceMismatch {
                owner: Box::new(owners[0].public_key()),
                expected: 1,
                actual: 5,
            })
        );
    });
}

#[test]
fn configure_rejects_empty_validator_set() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let owners = vec![owner(1), owner(2), owner(3)];
        let mut ledger = AuthorityLedger::new(MemoryState::default());
        // An empty validator set must be rejected, matching the genesis path.
        let result = submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Configure {
                policy: policy(&owners, 2),
                initial_validators: vec![],
                epoch: 0,
            },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::InvalidPolicy));
    });
}

// ----- configuration -----

#[test]
fn configure_twice_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, validators) = configured().await;
        let result = submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Configure {
                policy: policy(&owners, 2),
                initial_validators: validators,
                epoch: 0,
            },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::AlreadyConfigured));
    });
}

#[test]
fn configure_rejects_signer_outside_owner_set() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let owners = vec![owner(1), owner(2), owner(3)];
        let stranger = owner(9);
        let mut ledger = AuthorityLedger::new(MemoryState::default());
        // The signer is not part of the policy it is trying to install.
        let result = submit(
            &mut ledger,
            &stranger,
            AuthorityOperation::Configure {
                policy: policy(&owners, 2),
                initial_validators: vec![validator(10), validator(11)],
                epoch: 0,
            },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::Unauthorized));
    });
}

// ----- authorization: owner gating -----

#[test]
fn propose_before_configure_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let mut ledger = AuthorityLedger::new(MemoryState::default());
        let result = submit(
            &mut ledger,
            &owner(1),
            AuthorityOperation::Propose {
                change: RegistryChange::AddValidator {
                    validator: validator(12),
                },
                effective_epoch: 1,
            },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::NotConfigured));
    });
}

#[test]
fn non_owner_cannot_propose() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, _owners, _) = configured().await;
        let stranger = owner(9);
        let result = submit(
            &mut ledger,
            &stranger,
            AuthorityOperation::Propose {
                change: RegistryChange::AddValidator {
                    validator: validator(12),
                },
                effective_epoch: 1,
            },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::Unauthorized));
    });
}

// ----- proposal lifecycle -----

#[test]
fn duplicate_proposal_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let change = RegistryChange::AddValidator {
            validator: validator(12),
        };
        submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Propose {
                change: change.clone(),
                effective_epoch: 1,
            },
            0,
        )
        .await
        .unwrap();
        // The same change at the same epoch collides on the proposal id.
        let result = submit(
            &mut ledger,
            &owners[1],
            AuthorityOperation::Propose {
                change,
                effective_epoch: 1,
            },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::ProposalExists));
    });
}

#[test]
fn approve_unknown_proposal_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let missing = crate::proposal_id(
            &RegistryChange::AddValidator {
                validator: validator(12),
            },
            1,
        );
        let result = submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Approve { proposal: missing },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::ProposalNotFound(missing)));
    });
}

#[test]
fn execute_unknown_proposal_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let missing = crate::proposal_id(
            &RegistryChange::AddValidator {
                validator: validator(12),
            },
            1,
        );
        let result = submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Execute { proposal: missing },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::ProposalNotFound(missing)));
    });
}

#[test]
fn approve_executed_proposal_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let change = RegistryChange::AddValidator {
            validator: validator(12),
        };
        let proposal = crate::proposal_id(&change, 1);
        govern(&mut ledger, &owners, change, 1, 0).await;
        let result = submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Approve { proposal },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::ProposalAlreadyExecuted));
    });
}

#[test]
fn execute_executed_proposal_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let change = RegistryChange::AddValidator {
            validator: validator(12),
        };
        let proposal = crate::proposal_id(&change, 1);
        govern(&mut ledger, &owners, change, 1, 0).await;
        let result = submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Execute { proposal },
            0,
        )
        .await;
        assert_eq!(result, Err(AuthorityError::ProposalAlreadyExecuted));
    });
}

// ----- validator set changes (checked at execution) -----

#[test]
fn add_active_validator_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, validators) = configured().await;
        // validators[0] is already active from configuration.
        let change = RegistryChange::AddValidator {
            validator: validators[0].clone(),
        };
        let proposal = crate::proposal_id(&change, 1);
        submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Propose {
                change,
                effective_epoch: 1,
            },
            0,
        )
        .await
        .unwrap();
        submit(
            &mut ledger,
            &owners[1],
            AuthorityOperation::Approve { proposal },
            0,
        )
        .await
        .unwrap();
        let result = submit(
            &mut ledger,
            &owners[2],
            AuthorityOperation::Execute { proposal },
            0,
        )
        .await;
        assert_eq!(
            result,
            Err(AuthorityError::ValidatorAlreadyActive(Box::new(
                validators[0].clone()
            )))
        );
    });
}

#[test]
fn remove_unknown_validator_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, _) = configured().await;
        let unknown = validator(99);
        let change = RegistryChange::RemoveValidator {
            validator: unknown.clone(),
        };
        let proposal = crate::proposal_id(&change, 1);
        submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Propose {
                change,
                effective_epoch: 1,
            },
            0,
        )
        .await
        .unwrap();
        submit(
            &mut ledger,
            &owners[1],
            AuthorityOperation::Approve { proposal },
            0,
        )
        .await
        .unwrap();
        let result = submit(
            &mut ledger,
            &owners[2],
            AuthorityOperation::Execute { proposal },
            0,
        )
        .await;
        assert_eq!(
            result,
            Err(AuthorityError::UnknownValidator(Box::new(unknown)))
        );
    });
}

#[test]
fn removing_last_validator_is_rejected_and_preserves_registry() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let mut ledger = AuthorityLedger::new(MemoryState::default());
        let owner = PrivateKey::ed25519_from_seed(1);
        let sole_validator = validator(1);
        let policy = MultisigPolicy::new(1, vec![owner.public_key()]).unwrap();
        submit(
            &mut ledger,
            &owner,
            AuthorityOperation::Configure {
                policy,
                initial_validators: vec![sole_validator.clone()],
                epoch: 0,
            },
            0,
        )
        .await
        .unwrap();

        let change = RegistryChange::RemoveValidator {
            validator: sole_validator.clone(),
        };
        let proposal = crate::proposal_id(&change, 1);
        submit(
            &mut ledger,
            &owner,
            AuthorityOperation::Propose {
                change,
                effective_epoch: 1,
            },
            0,
        )
        .await
        .unwrap();
        let err = submit(
            &mut ledger,
            &owner,
            AuthorityOperation::Execute { proposal },
            0,
        )
        .await
        .unwrap_err();
        assert_eq!(err, AuthorityError::InvalidPolicy);
        assert_eq!(
            ledger.validator(&sole_validator).await.unwrap().unwrap().removed_from,
            None
        );
    });
}

#[test]
fn readding_validator_before_scheduled_removal_takes_effect_is_rejected() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (mut ledger, owners, validators) = configured().await;
        let target = validators[0].clone();

        // Schedule removal at effective_epoch = 4 -> removed_from = 5.
        let remove = RegistryChange::RemoveValidator {
            validator: target.clone(),
        };
        let remove_id = crate::proposal_id(&remove, 4);
        submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Propose {
                change: remove,
                effective_epoch: 4,
            },
            0,
        )
        .await
        .unwrap();
        submit(
            &mut ledger,
            &owners[1],
            AuthorityOperation::Approve {
                proposal: remove_id,
            },
            0,
        )
        .await
        .unwrap();
        submit(
            &mut ledger,
            &owners[2],
            AuthorityOperation::Execute {
                proposal: remove_id,
            },
            0,
        )
        .await
        .unwrap();

        // Attempt to re-add at effective_epoch = 6 while current_epoch = 2 (< removed_from 5).
        let readd = RegistryChange::AddValidator {
            validator: target.clone(),
        };
        let readd_id = crate::proposal_id(&readd, 6);
        submit(
            &mut ledger,
            &owners[0],
            AuthorityOperation::Propose {
                change: readd,
                effective_epoch: 6,
            },
            2,
        )
        .await
        .unwrap();
        submit(
            &mut ledger,
            &owners[1],
            AuthorityOperation::Approve { proposal: readd_id },
            2,
        )
        .await
        .unwrap();
        let err = submit(
            &mut ledger,
            &owners[2],
            AuthorityOperation::Execute { proposal: readd_id },
            2,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err,
            AuthorityError::ValidatorAlreadyActive(Box::new(target.clone()))
        );

        // Once current_epoch reaches 5 (removal has taken effect), re-adding succeeds.
        submit(
            &mut ledger,
            &owners[2],
            AuthorityOperation::Execute { proposal: readd_id },
            5,
        )
        .await
        .unwrap();
        assert_eq!(
            ledger.validator(&target).await.unwrap().unwrap().player_from,
            7
        );
    });
}

#[test]
fn policy_owner_cap_and_nonce_overflow_are_enforced() {
    let too_many_owners: Vec<_> = (0..=nunchi_common::MAX_MULTISIG_SIGNERS as u64)
        .map(|seed| PrivateKey::ed25519_from_seed(seed + 100).public_key())
        .collect();
    assert!(MultisigPolicy::new(1, too_many_owners).is_none());

    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let mut ledger = AuthorityLedger::new(MemoryState::default());
        let owner = PrivateKey::ed25519_from_seed(1);
        let policy = MultisigPolicy::new(1, vec![owner.public_key()]).unwrap();
        let mut db = ledger.into_inner();
        db.set_nonce(&owner.public_key(), u64::MAX);
        ledger = AuthorityLedger::new(db);

        let err = submit(
            &mut ledger,
            &owner,
            AuthorityOperation::Configure {
                policy,
                initial_validators: vec![validator(1)],
                epoch: 0,
            },
            0,
        )
        .await
        .unwrap_err();
        assert_eq!(err, AuthorityError::NonceOverflow);
        assert!(ledger.policy().await.unwrap().is_none());
    });
}

#[test]
fn seed_genesis_rejects_invalid_policy_and_validator_bounds() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let mut ledger = AuthorityLedger::new(MemoryState::default());
        let signer = owner(1);
        let validators = vec![validator(1)];

        let duplicate_owners = MultisigPolicy {
            owners: vec![signer.public_key(), signer.public_key()],
            threshold: 1,
        };
        assert_eq!(
            ledger
                .seed_genesis(duplicate_owners, validators.clone(), 0)
                .await
                .unwrap_err(),
            AuthorityError::InvalidPolicy
        );

        let zero_threshold = MultisigPolicy {
            owners: vec![signer.public_key()],
            threshold: 0,
        };
        assert_eq!(
            ledger
                .seed_genesis(zero_threshold, validators.clone(), 0)
                .await
                .unwrap_err(),
            AuthorityError::InvalidPolicy
        );

        let too_many_owners = MultisigPolicy {
            owners: (0..=nunchi_common::MAX_MULTISIG_SIGNERS as u64)
                .map(|seed| owner(seed).public_key())
                .collect(),
            threshold: 1,
        };
        assert_eq!(
            ledger
                .seed_genesis(too_many_owners, validators.clone(), 0)
                .await
                .unwrap_err(),
            AuthorityError::InvalidPolicy
        );
        assert!(ledger.policy().await.unwrap().is_none());

        let policy = policy(&[signer], 1);
        assert_eq!(
            ledger
                .seed_genesis(policy.clone(), Vec::new(), 0)
                .await
                .unwrap_err(),
            AuthorityError::InvalidPolicy
        );
        let too_many_validators: Vec<_> = (0..=MAX_VALIDATORS as u64).map(validator).collect();
        assert_eq!(too_many_validators.len(), MAX_VALIDATORS + 1);
        assert_eq!(
            ledger
                .seed_genesis(policy.clone(), too_many_validators, 0)
                .await
                .unwrap_err(),
            AuthorityError::InvalidPolicy
        );
        assert!(ledger.db().validator_index().await.unwrap().is_empty());

        ledger
            .seed_genesis(policy.clone(), validators.clone(), 0)
            .await
            .unwrap();
        ledger
            .seed_genesis(policy.clone(), validators.clone(), 0)
            .await
            .unwrap();
        assert_eq!(
            ledger
                .seed_genesis(policy, vec![validator(2)], 0)
                .await
                .unwrap_err(),
            AuthorityError::GenesisMismatch
        );
        let registry = ledger.epoch_registry(0).await.unwrap().unwrap();
        assert_eq!(registry.players, validators);
        assert_eq!(registry.dealers, validators);
    });
}

#[test]
fn add_validator_rejects_a_set_larger_than_the_maximum() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let owner = owner(1);
        let validators: Vec<_> = (0..MAX_VALIDATORS as u64).map(validator).collect();
        let mut ledger = AuthorityLedger::new(MemoryState::default());
        submit(
            &mut ledger,
            &owner,
            AuthorityOperation::Configure {
                policy: policy(std::slice::from_ref(&owner), 1),
                initial_validators: validators.clone(),
                epoch: 0,
            },
            0,
        )
        .await
        .unwrap();

        let added = validator(10_000);
        let change = RegistryChange::AddValidator {
            validator: added.clone(),
        };
        let proposal = crate::proposal_id(&change, 0);
        submit(
            &mut ledger,
            &owner,
            AuthorityOperation::Propose {
                change,
                effective_epoch: 0,
            },
            0,
        )
        .await
        .unwrap();
        assert_eq!(
            submit(
                &mut ledger,
                &owner,
                AuthorityOperation::Execute { proposal },
                0,
            )
            .await
            .unwrap_err(),
            AuthorityError::InvalidPolicy
        );
        assert!(ledger.validator(&added).await.unwrap().is_none());
        assert_eq!(
            ledger.db().validator_index().await.unwrap().len(),
            MAX_VALIDATORS
        );
        assert_eq!(
            ledger.epoch_registry(0).await.unwrap().unwrap().players.len(),
            MAX_VALIDATORS
        );
    });
}

#[test]
fn remove_validator_skips_index_entries_without_schedules() {
    commonware_runtime::deterministic::Runner::default().start(|_| async move {
        let (ledger, owners, validators) = configured().await;
        let extra = validator(99);
        let mut db = ledger.into_inner();
        let mut index = db.validator_index().await.unwrap();
        index.push(extra.clone());
        db.set_validator_index(&index);
        let mut ledger = AuthorityLedger::new(db);

        let removed = validators[0].clone();
        let kept = validators[1].clone();
        govern(
            &mut ledger,
            &owners,
            RegistryChange::RemoveValidator {
                validator: removed.clone(),
            },
            1,
            0,
        )
        .await;

        assert!(ledger.validator(&extra).await.unwrap().is_none());
        assert_eq!(
            ledger.validator(&removed).await.unwrap().unwrap().removed_from,
            Some(2)
        );
        let epoch_2 = ledger.epoch_registry(2).await.unwrap().unwrap();
        assert_eq!(epoch_2.players, vec![kept.clone()]);
        assert_eq!(epoch_2.dealers, vec![kept]);
        assert!(!epoch_2.players.contains(&extra));
        assert!(!epoch_2.players.contains(&removed));
        // The dangling index entry is ignored, not deleted.
        assert!(ledger.db().validator_index().await.unwrap().contains(&extra));
    });
}
