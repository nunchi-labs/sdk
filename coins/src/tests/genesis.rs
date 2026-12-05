use crate::{
    account::{
        external_account_id, multisig_account_id, AccountType, Address, MultisigPolicy, PrivateKey,
    },
    asset::{TokenName, TokenSymbol},
    AccountPolicy, AccountPolicyGenesis, AllocationGenesis, CoinDB, CoinSpec, CoinsGenesis,
    FeeConfig, FeeGenesis, Ledger, LedgerError, MultisigPolicyGenesis, TokenGenesis,
};
use commonware_runtime::{deterministic, Runner as _};
use nunchi_common::QmdbState;

async fn ledger(context: deterministic::Context) -> Ledger<QmdbState<deterministic::Context>> {
    let db = QmdbState::init(context, "coins-genesis-test")
        .await
        .expect("init state db");
    Ledger::new(db)
}

fn spec(supply: u128, max: Option<u128>) -> CoinSpec {
    CoinSpec::new(
        TokenSymbol::new("NCH").expect("symbol"),
        TokenName::new("Nunchi").expect("name"),
        9,
        supply,
        max,
    )
}

fn address(key: &PrivateKey) -> Address {
    external_account_id(&key.public_key())
}

// ----- happy paths -----

#[test]
fn apply_genesis_distributes_token_allocations() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let bob = address(&PrivateKey::ed25519_from_seed(2));
        let carol = address(&PrivateKey::ed25519_from_seed(3));

        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice.clone(),
                spec: spec(1_000, None),
                allocations: vec![
                    AllocationGenesis {
                        account: bob.clone(),
                        amount: 600,
                    },
                    AllocationGenesis {
                        account: carol.clone(),
                        amount: 400,
                    },
                ],
            }],
        };
        ledger.apply_genesis(&genesis).await.expect("apply genesis");

        // First token: issuer=alice, factory nonce 0, same spec -> deterministic id.
        let coin = crate::TokenFactory::derive_coin_id(&alice, 0, &spec(1_000, None));
        assert_eq!(ledger.balance(&bob, &coin).await.unwrap(), 600);
        assert_eq!(ledger.balance(&carol, &coin).await.unwrap(), 400);
        // The issuer's seed supply is fully distributed.
        assert_eq!(ledger.balance(&alice, &coin).await.unwrap(), 0);
        assert_eq!(
            ledger.token(&coin).await.unwrap().unwrap().total_supply,
            1_000
        );
    });
}

#[test]
fn apply_genesis_without_allocations_leaves_supply_with_issuer() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));

        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice.clone(),
                spec: spec(1_000, None),
                allocations: vec![],
            }],
        };
        ledger.apply_genesis(&genesis).await.expect("apply genesis");

        let coin = crate::TokenFactory::derive_coin_id(&alice, 0, &spec(1_000, None));
        assert_eq!(ledger.balance(&alice, &coin).await.unwrap(), 1_000);
        assert_eq!(
            ledger.token(&coin).await.unwrap().unwrap().total_supply,
            1_000
        );
    });
}

#[test]
fn apply_genesis_registers_multisig_account_policy() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let a = PrivateKey::ed25519_from_seed(1);
        let b = PrivateKey::ed25519_from_seed(2);
        let policy = MultisigPolicy::new(2, vec![a.public_key(), b.public_key()]).expect("policy");
        let account_id = multisig_account_id(&policy);

        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![AccountPolicyGenesis {
                account_id: account_id.clone(),
                policy: MultisigPolicyGenesis {
                    threshold: 2,
                    signers: vec![a.public_key(), b.public_key()],
                },
            }],
            tokens: vec![],
        };
        ledger.apply_genesis(&genesis).await.expect("apply genesis");

        let account = ledger.account(&account_id).await.expect("account");
        assert_eq!(account.kind, AccountType::Multisig);
    });
}

#[test]
fn apply_genesis_creates_multiple_tokens() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));

        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![
                TokenGenesis {
                    issuer: alice.clone(),
                    spec: spec(1_000, None),
                    allocations: vec![],
                },
                TokenGenesis {
                    issuer: alice.clone(),
                    spec: spec(500, None),
                    allocations: vec![],
                },
            ],
        };
        ledger.apply_genesis(&genesis).await.expect("apply genesis");

        // Tokens derive from an incrementing factory nonce, so their ids differ.
        let first = crate::TokenFactory::derive_coin_id(&alice, 0, &spec(1_000, None));
        let second = crate::TokenFactory::derive_coin_id(&alice, 1, &spec(500, None));
        assert_ne!(first, second);
        assert_eq!(ledger.balance(&alice, &first).await.unwrap(), 1_000);
        assert_eq!(ledger.balance(&alice, &second).await.unwrap(), 500);
    });
}

// ----- error paths -----

#[test]
fn apply_genesis_rejects_allocation_sum_mismatch() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let bob = address(&PrivateKey::ed25519_from_seed(2));
        let carol = address(&PrivateKey::ed25519_from_seed(3));

        // Allocations sum to 900, but the token's supply is 1_000.
        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice,
                spec: spec(1_000, None),
                allocations: vec![
                    AllocationGenesis {
                        account: bob,
                        amount: 500,
                    },
                    AllocationGenesis {
                        account: carol,
                        amount: 400,
                    },
                ],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::AllocationSumMismatch {
                expected: 1_000,
                actual: 900,
            }
        );
    });
}

#[test]
fn apply_genesis_rejects_zero_allocation_amount() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let bob = address(&PrivateKey::ed25519_from_seed(2));

        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice,
                spec: spec(1_000, None),
                allocations: vec![AllocationGenesis {
                    account: bob,
                    amount: 0,
                }],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::InvalidAmount
        );
    });
}

#[test]
fn apply_genesis_rejects_allocation_overflow() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let bob = address(&PrivateKey::ed25519_from_seed(2));
        let carol = address(&PrivateKey::ed25519_from_seed(3));

        // The allocation amounts overflow u128 when summed.
        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice,
                spec: spec(0, None),
                allocations: vec![
                    AllocationGenesis {
                        account: bob,
                        amount: u128::MAX,
                    },
                    AllocationGenesis {
                        account: carol,
                        amount: 1,
                    },
                ],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::BalanceOverflow
        );
    });
}

#[test]
fn apply_genesis_rejects_account_policy_mismatch() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let a = PrivateKey::ed25519_from_seed(1);
        let b = PrivateKey::ed25519_from_seed(2);
        // A valid policy, but registered under the wrong account id.
        let wrong = address(&PrivateKey::ed25519_from_seed(9));

        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![AccountPolicyGenesis {
                account_id: wrong.clone(),
                policy: MultisigPolicyGenesis {
                    threshold: 2,
                    signers: vec![a.public_key(), b.public_key()],
                },
            }],
            tokens: vec![],
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::AccountPolicyMismatch(Box::new(wrong))
        );
    });
}

#[test]
fn multisig_policy_genesis_rejects_invalid_threshold() {
    // A zero threshold is rejected when reconstructing the on-chain policy;
    // this is a pure check that needs no ledger.
    let signer = PrivateKey::ed25519_from_seed(1).public_key();
    let policy = MultisigPolicyGenesis {
        threshold: 0,
        signers: vec![signer],
    };
    assert!(matches!(
        policy.policy().unwrap_err(),
        LedgerError::InvalidAccountPolicy(_)
    ));
}

#[test]
fn apply_genesis_sets_fee_config() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let collector = address(&PrivateKey::ed25519_from_seed(9));

        let genesis = CoinsGenesis {
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice.clone(),
                spec: spec(1_000, None),
                allocations: vec![],
            }],
            fees: Some(FeeGenesis {
                token: 0,
                collector: collector.clone(),
                base: 10,
                per_byte: 2,
            }),
        };
        ledger.apply_genesis(&genesis).await.expect("apply genesis");

        let coin = crate::TokenFactory::derive_coin_id(&alice, 0, &spec(1_000, None));
        assert_eq!(
            ledger.fee_config().await.unwrap(),
            Some(FeeConfig {
                coin,
                collector,
                base: 10,
                per_byte: 2,
            })
        );
    });
}

#[test]
fn apply_genesis_rejects_fee_token_index_out_of_range() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let collector = address(&PrivateKey::ed25519_from_seed(9));

        let genesis = CoinsGenesis {
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice,
                spec: spec(1_000, None),
                allocations: vec![],
            }],
            fees: Some(FeeGenesis {
                token: 1,
                collector,
                base: 10,
                per_byte: 2,
            }),
        };
        assert!(matches!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::InvalidGenesis(_)
        ));
        assert_eq!(ledger.factory_nonce().await.unwrap(), 0);
        assert!(ledger.fee_config().await.unwrap().is_none());
    });
}

#[test]
fn apply_genesis_is_atomic_when_later_token_allocation_fails() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let a = PrivateKey::ed25519_from_seed(1);
        let b = PrivateKey::ed25519_from_seed(2);
        let alice = address(&a);
        let bob = address(&b);
        let policy = MultisigPolicy::new(2, vec![a.public_key(), b.public_key()]).unwrap();
        let multisig_addr = Address::multisig(&policy);

        let genesis = CoinsGenesis {
            account_policies: vec![AccountPolicyGenesis {
                account_id: multisig_addr.clone(),
                policy: MultisigPolicyGenesis {
                    threshold: 2,
                    signers: vec![a.public_key(), b.public_key()],
                },
            }],
            tokens: vec![
                TokenGenesis {
                    issuer: alice.clone(),
                    spec: spec(1_000, None),
                    allocations: vec![],
                },
                TokenGenesis {
                    issuer: alice.clone(),
                    spec: spec(500, None),
                    allocations: vec![AllocationGenesis {
                        account: bob,
                        amount: 400,
                    }],
                },
            ],
            fees: None,
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::AllocationSumMismatch {
                expected: 500,
                actual: 400,
            }
        );
        // No earlier policy or token writes should have leaked into the ledger.
        assert_eq!(ledger.factory_nonce().await.unwrap(), 0);
        assert_eq!(
            ledger.account(&multisig_addr).await.unwrap().kind,
            crate::AccountType::External
        );
        let first_coin = crate::TokenFactory::derive_coin_id(&alice, 0, &spec(1_000, None));
        assert!(ledger.token(&first_coin).await.unwrap().is_none());
    });
}

#[test]
fn apply_genesis_accepts_repeated_policy_and_matching_reregistration() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let a = PrivateKey::ed25519_from_seed(1);
        let b = PrivateKey::ed25519_from_seed(2);
        let policy = MultisigPolicy::new(2, vec![a.public_key(), b.public_key()]).unwrap();
        let account_id = multisig_account_id(&policy);
        let entry = AccountPolicyGenesis {
            account_id: account_id.clone(),
            policy: MultisigPolicyGenesis {
                threshold: 2,
                signers: vec![a.public_key(), b.public_key()],
            },
        };

        // A repeated identical policy in one genesis is the same registration,
        // not a conflicting rewrite.
        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![entry.clone(), entry.clone()],
            tokens: vec![],
        };
        ledger.apply_genesis(&genesis).await.expect("apply genesis");
        ledger.apply_genesis(&genesis).await.expect("reapply genesis");

        assert_eq!(
            ledger.db().account_policy(&account_id).await.unwrap(),
            Some(AccountPolicy::Multisig(policy))
        );
        assert_eq!(
            ledger.account(&account_id).await.unwrap().kind,
            AccountType::Multisig
        );
    });
}

#[test]
fn apply_genesis_rejects_conflicting_stored_account_policy_without_writes() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let a = PrivateKey::ed25519_from_seed(1);
        let b = PrivateKey::ed25519_from_seed(2);
        let alice = address(&a);
        let genesis_policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key()]).unwrap();
        let account_id = multisig_account_id(&genesis_policy);
        let stored = MultisigPolicy::new(1, vec![a.public_key()]).unwrap();
        let stored_policy = AccountPolicy::Multisig(stored);

        let mut db = ledger.into_inner();
        db.set_account_policy(&account_id, &stored_policy);
        ledger = Ledger::new(db);

        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![AccountPolicyGenesis {
                account_id: account_id.clone(),
                policy: MultisigPolicyGenesis {
                    threshold: 2,
                    signers: vec![a.public_key(), b.public_key()],
                },
            }],
            tokens: vec![TokenGenesis {
                issuer: alice.clone(),
                spec: spec(1_000, None),
                allocations: vec![],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::AccountPolicyMismatch(Box::new(account_id.clone()))
        );
        assert_eq!(
            ledger.db().account_policy(&account_id).await.unwrap(),
            Some(stored_policy)
        );
        assert_eq!(ledger.factory_nonce().await.unwrap(), 0);
        let coin = crate::TokenFactory::derive_coin_id(&alice, 0, &spec(1_000, None));
        assert!(ledger.token(&coin).await.unwrap().is_none());
    });
}

#[test]
fn apply_genesis_rejects_invalid_spec_and_factory_nonce_overflow() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let over_max = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice.clone(),
                spec: spec(10, Some(5)),
                allocations: vec![],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&over_max).await.unwrap_err(),
            LedgerError::MaxSupplyExceeded {
                max: 5,
                attempted: 10,
            }
        );
        assert_eq!(ledger.factory_nonce().await.unwrap(), 0);

        let mut db = ledger.into_inner();
        db.set_factory_nonce(u64::MAX);
        ledger = Ledger::new(db);
        let overflow = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice,
                spec: spec(1, None),
                allocations: vec![],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&overflow).await.unwrap_err(),
            LedgerError::NonceOverflow
        );
        assert_eq!(ledger.factory_nonce().await.unwrap(), u64::MAX);
    });
}

#[test]
fn apply_genesis_rejects_token_that_already_exists() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let a = PrivateKey::ed25519_from_seed(1);
        let b = PrivateKey::ed25519_from_seed(2);
        let alice = address(&a);
        let token_spec = spec(1_000, None);
        let coin = ledger
            .create_token(alice.clone(), token_spec.clone())
            .await
            .unwrap();
        let mut db = ledger.into_inner();
        // Rewind the factory so genesis would derive the coin that already exists.
        db.set_factory_nonce(0);
        ledger = Ledger::new(db);

        let policy = MultisigPolicy::new(2, vec![a.public_key(), b.public_key()]).unwrap();
        let account_id = multisig_account_id(&policy);
        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![AccountPolicyGenesis {
                account_id: account_id.clone(),
                policy: MultisigPolicyGenesis {
                    threshold: 2,
                    signers: vec![a.public_key(), b.public_key()],
                },
            }],
            tokens: vec![TokenGenesis {
                issuer: alice.clone(),
                spec: token_spec,
                allocations: vec![],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::DuplicateToken(coin)
        );
        assert_eq!(ledger.factory_nonce().await.unwrap(), 0);
        assert_eq!(ledger.balance(&alice, &coin).await.unwrap(), 1_000);
        assert_eq!(
            ledger.account(&account_id).await.unwrap().kind,
            AccountType::External
        );
    });
}

#[test]
fn apply_genesis_credits_repeated_recipient_and_zero_supply_token() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let bob = address(&PrivateKey::ed25519_from_seed(2));
        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![
                TokenGenesis {
                    issuer: alice.clone(),
                    spec: spec(500, None),
                    allocations: vec![
                        AllocationGenesis {
                            account: bob.clone(),
                            amount: 200,
                        },
                        AllocationGenesis {
                            account: bob.clone(),
                            amount: 300,
                        },
                    ],
                },
                TokenGenesis {
                    issuer: alice.clone(),
                    spec: spec(0, Some(0)),
                    allocations: vec![],
                },
            ],
        };
        ledger.apply_genesis(&genesis).await.expect("apply genesis");

        let funded = crate::TokenFactory::derive_coin_id(&alice, 0, &spec(500, None));
        let empty = crate::TokenFactory::derive_coin_id(&alice, 1, &spec(0, Some(0)));
        assert_eq!(ledger.balance(&bob, &funded).await.unwrap(), 500);
        assert_eq!(ledger.balance(&alice, &funded).await.unwrap(), 0);
        assert_eq!(
            ledger.token(&empty).await.unwrap().unwrap().total_supply,
            0
        );
        assert_eq!(ledger.balance(&alice, &empty).await.unwrap(), 0);
    });
}

#[test]
fn apply_genesis_rejects_issuer_balance_overflow_when_unallocated() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let token_spec = spec(1, None);
        let coin = crate::TokenFactory::derive_coin_id(&alice, 0, &token_spec);
        let mut db = ledger.into_inner();
        db.set_balance(&alice, &coin, u128::MAX);
        ledger = Ledger::new(db);

        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice.clone(),
                spec: token_spec,
                allocations: vec![],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::BalanceOverflow
        );
        assert_eq!(ledger.factory_nonce().await.unwrap(), 0);
        assert_eq!(ledger.balance(&alice, &coin).await.unwrap(), u128::MAX);
        assert!(ledger.token(&coin).await.unwrap().is_none());
    });
}

#[test]
fn apply_genesis_rejects_allocation_overflow_against_existing_balance() {
    let runner = deterministic::Runner::default();
    runner.start(|context| async move {
        let mut ledger = ledger(context).await;
        let alice = address(&PrivateKey::ed25519_from_seed(1));
        let bob = address(&PrivateKey::ed25519_from_seed(2));
        let token_spec = spec(100, None);
        let coin = crate::TokenFactory::derive_coin_id(&alice, 0, &token_spec);
        let mut db = ledger.into_inner();
        db.set_balance(&bob, &coin, u128::MAX - 50);
        ledger = Ledger::new(db);

        // The two allocations sum to the supply, but the second one cannot be
        // added to Bob's existing balance.
        let genesis = CoinsGenesis {
            fees: None,
            account_policies: vec![],
            tokens: vec![TokenGenesis {
                issuer: alice,
                spec: token_spec,
                allocations: vec![
                    AllocationGenesis {
                        account: bob.clone(),
                        amount: 40,
                    },
                    AllocationGenesis {
                        account: bob.clone(),
                        amount: 60,
                    },
                ],
            }],
        };
        assert_eq!(
            ledger.apply_genesis(&genesis).await.unwrap_err(),
            LedgerError::BalanceOverflow
        );
        assert_eq!(ledger.factory_nonce().await.unwrap(), 0);
        assert_eq!(ledger.balance(&bob, &coin).await.unwrap(), u128::MAX - 50);
        assert!(ledger.token(&coin).await.unwrap().is_none());
    });
}
