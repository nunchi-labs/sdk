//! BLS and ML-DSA certificates in one marshal.
//!
//! Before the configured upgrade epoch, the DKG orchestrator signs BLS12-381
//! threshold certificates. From that epoch on, it starts an ML-DSA-65 engine
//! instead. The ML-DSA key is separate from the Ed25519 name. [`ConsensusArchive`]
//! is the scheme marshal verifies with, so one archive holds both and a
//! restart after the upgrade can still read the certificates from before it.
//!
//! [`either::Scheme`](commonware_consensus::simplex::scheme::either::Scheme)
//! verifies and does not sign. Each epoch's engine signs with its own scheme.
//! [`Lift`] wraps those certificates onto the side [`CertificatePlan`] names
//! before they reach marshal. The side is a function of the upgrade epoch, so
//! a node that restarts with the same epoch can read every stored certificate.
//! Changing the upgrade epoch after an epoch has finalized reinterprets that
//! epoch's bytes and must not be done.
//!
//! `upgrade_epoch == u64::MAX` keeps every epoch on BLS. A chain stays on its
//! current certificates until an operator sets the epoch.

use commonware_actor::Feedback;
use commonware_consensus::{
    simplex::{
        scheme::{
            self,
            either::{self, Side},
        },
        types::{Activity, Finalization, Notarization},
    },
    types::Epoch,
    Reporter,
};
use commonware_cryptography::{
    certificate, ed25519,
    ml_dsa::{self, MlDsa65},
    Digest, Signer as _,
};
use commonware_utils::ordered::BiMap;
use std::{collections::BTreeMap, marker::PhantomData, sync::Arc};

/// BLS12-381 threshold certificates the DKG orchestrator signs.
///
/// This is [`crate::Scheme`], the classical side of [`ConsensusArchive`].
/// [`Lift`] wraps those certificates onto [`either::Certificate::Left`].
pub type BlsThreshold = crate::Scheme;

/// ML-DSA-65 certificates over the same Ed25519 participant names.
pub type MlDsaScheme = scheme::ml_dsa::Scheme<ed25519::PublicKey, MlDsa65>;

/// Scheme marshal runs on.
///
/// It verifies both certificate kinds and never signs. The orchestrator signs
/// with [`BlsThreshold`] before the upgrade epoch and with [`MlDsaScheme`]
/// from that epoch on.
pub type ConsensusArchive = either::Scheme<BlsThreshold, MlDsaScheme>;

/// Same scheme as [`ConsensusArchive`].
pub type ArchiveScheme = ConsensusArchive;

/// Certificate of either scheme, encoded exactly as that scheme encodes it.
pub type ArchiveCertificate = either::Certificate<
    <BlsThreshold as certificate::Verifier>::Certificate,
    <MlDsaScheme as certificate::Verifier>::Certificate,
>;

/// ML-DSA private key a validator signs post-quantum certificates with.
pub type MlDsaKey = ml_dsa::PrivateKey<MlDsa65>;

/// Which epochs use ML-DSA certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificatePlan {
    /// First epoch whose certificates are ML-DSA-65.
    pub upgrade_epoch: u64,
}

impl CertificatePlan {
    /// Every epoch a chain can enter stays on BLS.
    pub const fn classical() -> Self {
        Self {
            upgrade_epoch: u64::MAX,
        }
    }

    /// Side of [`ArchiveScheme`] that holds the certificates of `epoch`.
    pub const fn side(self, epoch: Epoch) -> Side {
        if epoch.get() < self.upgrade_epoch {
            Side::Left
        } else {
            Side::Right
        }
    }

    /// Records `epoch` on `schedule`.
    ///
    /// # Panics
    ///
    /// Panics if `epoch` was already recorded on the other side.
    pub fn name(self, schedule: &either::Schedule, epoch: Epoch) {
        schedule.set(epoch, self.side(epoch));
    }
}

/// Forwards one epoch's engine certificates to a reporter on an either scheme.
///
/// Votes are dropped. The archive scheme does not sign, and marshal does not
/// read votes.
pub struct Lift<S: certificate::Scheme, A: certificate::Scheme, D, R> {
    reporter: R,
    wrap: fn(S::Certificate) -> A::Certificate,
    _digest: PhantomData<D>,
}

impl<S: certificate::Scheme, A: certificate::Scheme, D: Digest, R> Lift<S, A, D, R> {
    /// Wraps each certificate with `wrap` and forwards it to `reporter`.
    pub const fn new(reporter: R, wrap: fn(S::Certificate) -> A::Certificate) -> Self {
        Self {
            reporter,
            wrap,
            _digest: PhantomData,
        }
    }

    fn notarization(&self, notarization: Notarization<S, D>) -> Notarization<A, D> {
        Notarization {
            proposal: notarization.proposal,
            certificate: (self.wrap)(notarization.certificate),
        }
    }
}

impl<S: certificate::Scheme, A: certificate::Scheme, D, R: Clone> Clone for Lift<S, A, D, R> {
    fn clone(&self) -> Self {
        Self {
            reporter: self.reporter.clone(),
            wrap: self.wrap,
            _digest: PhantomData,
        }
    }
}

impl<S, A, D, R> Reporter for Lift<S, A, D, R>
where
    S: certificate::Scheme,
    A: certificate::Scheme,
    D: Digest,
    R: Reporter<Activity = Activity<A, D>>,
{
    type Activity = Activity<S, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let activity = match activity {
            Activity::Notarization(notarization) => {
                Activity::Notarization(self.notarization(notarization))
            }
            Activity::Certification(notarization) => {
                Activity::Certification(self.notarization(notarization))
            }
            Activity::Finalization(finalization) => Activity::Finalization(Finalization {
                proposal: finalization.proposal,
                certificate: (self.wrap)(finalization.certificate),
            }),
            _ => return Feedback::Ok,
        };
        self.reporter.report(activity)
    }
}

/// Names every epoch from the configured upgrade epoch.
///
/// Epochs below the upgrade stay on BLS. The upgrade epoch and every epoch
/// after it use ML-DSA. `upgrade_epoch == u64::MAX` names every epoch BLS.
#[derive(Clone, Copy, Debug)]
pub struct PlanSelector {
    /// First epoch whose certificates are ML-DSA-65.
    pub upgrade_epoch: u64,
}

impl PlanSelector {
    /// Selector for `plan`.
    pub const fn new(plan: CertificatePlan) -> Self {
        Self {
            upgrade_epoch: plan.upgrade_epoch,
        }
    }
}

impl either::Selector for PlanSelector {
    fn side(&self, epoch: Epoch) -> Option<Side> {
        Some(CertificatePlan::side(
            CertificatePlan {
                upgrade_epoch: self.upgrade_epoch,
            },
            epoch,
        ))
    }
}

/// ML-DSA-65 identity of one validator, plus the committee it signs in.
#[derive(Clone)]
pub struct MlDsaIdentity {
    /// This validator's certificate signing key.
    pub signing_key: MlDsaKey,
    /// Ed25519 name of each validator and the ML-DSA key it signs with.
    pub participants: BiMap<ed25519::PublicKey, ml_dsa::PublicKey<MlDsa65>>,
}

impl MlDsaIdentity {
    /// Signing scheme for `namespace` when `signing_key` is in `participants`.
    ///
    /// A process that only verifies, such as a secondary, gets `None`. The
    /// orchestrator still starts the epoch on [`Self::verifier`], so it
    /// registers its channels and reports certificates without voting.
    pub fn signing_scheme(&self, namespace: &[u8]) -> Option<MlDsaScheme> {
        MlDsaScheme::signer(
            namespace,
            self.participants.clone(),
            self.signing_key.clone(),
        )
    }

    /// Signing scheme for `namespace`.
    ///
    /// # Panics
    ///
    /// Panics if `signing_key` is not one of `participants`.
    pub fn scheme(&self, namespace: &[u8]) -> MlDsaScheme {
        self.signing_scheme(namespace)
            .expect("ml-dsa signing key must belong to the committee")
    }

    /// Verifier for `namespace`. It carries no private key.
    pub fn verifier(&self, namespace: &[u8]) -> MlDsaScheme {
        MlDsaScheme::verifier(namespace, self.participants.clone())
    }
}

/// Committee of ML-DSA keys named by the same Ed25519 seeds the DKG uses.
#[derive(Clone)]
pub struct MlDsaCommittee {
    participants: BiMap<ed25519::PublicKey, ml_dsa::PublicKey<MlDsa65>>,
    keys: BTreeMap<ed25519::PublicKey, MlDsaKey>,
}

impl MlDsaCommittee {
    /// One key per seed. Seed `n` is also `ed25519::PrivateKey::from_seed(n)`.
    pub fn from_seeds(seeds: impl IntoIterator<Item = u64>) -> Self {
        let keys: Vec<_> = seeds
            .into_iter()
            .map(|seed| {
                (
                    ed25519::PrivateKey::from_seed(seed).public_key(),
                    MlDsaKey::from_seed(seed),
                )
            })
            .collect();
        let participants = BiMap::try_from(
            keys.iter()
                .map(|(name, key)| (name.clone(), key.public_key()))
                .collect::<Vec<_>>(),
        )
        .expect("validators must have distinct ml-dsa keys");
        Self {
            participants,
            keys: keys.into_iter().collect(),
        }
    }

    /// Identity of `name`, if this committee has its signing key.
    pub fn identity(&self, name: &ed25519::PublicKey) -> Option<MlDsaIdentity> {
        let signing_key = self.keys.get(name)?.clone();
        Some(MlDsaIdentity {
            signing_key,
            participants: self.participants.clone(),
        })
    }
}

/// Verifier used when no validator has opted into ML-DSA.
///
/// The selector never asks for it while the upgrade epoch is `u64::MAX`.
/// The either provider still stores a right-hand scheme so the archive codec
/// can name both sides.
pub fn placeholder_verifier(namespace: &[u8]) -> MlDsaScheme {
    let signing_key = MlDsaKey::from_seed(0);
    let name = ed25519::PrivateKey::from_seed(0).public_key();
    let participants = BiMap::try_from(vec![(name, signing_key.public_key())])
        .expect("placeholder committee has one key");
    MlDsaScheme::verifier(namespace, participants)
}

/// Wraps a BLS finalization as the left side of [`ConsensusArchive`].
pub fn lift_finalization<D: Digest>(
    finalization: Finalization<crate::Scheme, D>,
) -> Finalization<ConsensusArchive, D> {
    Finalization {
        proposal: finalization.proposal,
        certificate: either::Certificate::Left(finalization.certificate),
    }
}

/// ML-DSA finalization inside `finalization`.
///
/// The BLS orchestrator floor cannot hold this certificate. The ML-DSA engine
/// resumes at its view. A BLS finalization returns `None`.
pub fn ml_dsa_floor<D>(
    finalization: &Finalization<ConsensusArchive, D>,
) -> Option<Finalization<MlDsaScheme, D>>
where
    D: Digest + Clone,
    <MlDsaScheme as certificate::Verifier>::Certificate: Clone,
{
    match &finalization.certificate {
        either::Certificate::Right(certificate) => Some(Finalization {
            proposal: finalization.proposal.clone(),
            certificate: certificate.clone(),
        }),
        either::Certificate::Left(_) => None,
    }
}

/// Returns the BLS finalization inside `finalization`.
///
/// An ML-DSA finalization has no BLS certificate, and the result is `None`.
pub fn take_classical<D: Digest>(
    finalization: Finalization<ConsensusArchive, D>,
) -> Option<Finalization<crate::Scheme, D>> {
    match finalization.certificate {
        either::Certificate::Left(certificate) => Some(Finalization {
            proposal: finalization.proposal,
            certificate,
        }),
        either::Certificate::Right(_) => None,
    }
}

/// Shares one schedule with every clone, including the provider marshal reads.
pub fn schedule() -> either::Schedule {
    either::Schedule::new()
}

/// Verifier provider for a schedule this process has already named.
pub fn provider(
    schedule: either::Schedule,
    bls: BlsThreshold,
    ml_dsa: MlDsaScheme,
) -> either::Provider<
    certificate::ConstantProvider<BlsThreshold, Epoch>,
    certificate::ConstantProvider<MlDsaScheme, Epoch>,
> {
    either::Provider::new(
        schedule,
        certificate::ConstantProvider::new(bls),
        certificate::ConstantProvider::new(ml_dsa),
    )
}

/// Keeps the scheme of an epoch alive for as long as a provider hands it out.
pub type SharedScheme = Arc<ArchiveScheme>;

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::types::{Finalize, Proposal},
        types::{Round, View},
        Epochable as _,
    };
    use commonware_cryptography::{
        bls12381::{
            dkg::feldman_desmedt::deal,
            primitives::{sharing::Mode, variant::MinSig},
        },
        certificate::Provider as _,
        Hasher as _, Sha256, Signer,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{
        non_empty,
        ordered::{BiMap, Set},
        sync::Mutex,
        test_rng, N3f1,
    };
    use std::sync::Arc;

    const NAMESPACE: &[u8] = b"_NUNCHI_CERTIFICATE_UPGRADE";

    fn finalization<S: scheme::Scheme<commonware_cryptography::sha256::Digest>>(
        schemes: &[S],
        epoch: u64,
    ) -> Finalization<S, commonware_cryptography::sha256::Digest> {
        let proposal = Proposal::new(
            Round::new(Epoch::new(epoch), View::new(1)),
            View::zero(),
            Sha256::hash(&[b"block"]),
        );
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).expect("validator must sign"))
            .collect();
        Finalization::from_finalizes(&schemes[0], non_empty![@votes.iter()], &Sequential)
            .expect("votes of every validator must form a certificate")
    }

    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<Activity<ArchiveScheme, commonware_cryptography::sha256::Digest>>>>);

    impl Reporter for Recorder {
        type Activity = Activity<ArchiveScheme, commonware_cryptography::sha256::Digest>;

        fn report(&mut self, activity: Self::Activity) -> Feedback {
            self.0.lock().push(activity);
            Feedback::Ok
        }
    }

    /// A threshold finalization and an ML-DSA finalization land in one reporter,
    /// each verifies in its own epoch, and the threshold certificate does not
    /// verify once the schedule has moved that epoch to ML-DSA.
    #[test]
    fn bls_then_ml_dsa_certificates_share_one_schedule() {
        let names: Vec<_> = (0..4).map(ed25519::PrivateKey::from_seed).collect();
        let ml_dsa_secrets: Vec<_> = (0..4).map(MlDsaKey::from_seed).collect();
        let participants = Set::from_iter_dedup(names.iter().map(Signer::public_key));
        let (output, shares) =
            deal::<MinSig, _, N3f1>(&mut test_rng(), Mode::NonZeroCounter, participants.clone())
                .expect("the dealing must succeed");
        let bls: Vec<_> = names
            .iter()
            .map(|name| {
                let share = shares
                    .get_value(&name.public_key())
                    .expect("every participant receives a share")
                    .clone();
                BlsThreshold::signer(
                    NAMESPACE,
                    participants.clone(),
                    output.public().clone(),
                    share,
                )
                .expect("the share must belong to the committee")
            })
            .collect();
        let ml_dsa_keys = BiMap::try_from(
            names
                .iter()
                .zip(&ml_dsa_secrets)
                .map(|(name, key)| (name.public_key(), key.public_key()))
                .collect::<Vec<_>>(),
        )
        .expect("validators must have distinct keys");
        let ml_dsa: Vec<_> = ml_dsa_secrets
            .iter()
            .map(|key| {
                MlDsaScheme::signer(NAMESPACE, ml_dsa_keys.clone(), key.clone())
                    .expect("the ml-dsa key must belong to the committee")
            })
            .collect();

        let plan = CertificatePlan { upgrade_epoch: 2 };
        let recorder = Recorder::default();
        let mut left = Lift::<
            BlsThreshold,
            ArchiveScheme,
            commonware_cryptography::sha256::Digest,
            _,
        >::new(recorder.clone(), either::Certificate::Left);
        let _ = left.report(Activity::Finalization(finalization(&bls, 1)));
        let mut right = Lift::<MlDsaScheme, ArchiveScheme, commonware_cryptography::sha256::Digest, _>::new(
            recorder.clone(),
            either::Certificate::Right,
        );
        let _ = right.report(Activity::Finalization(finalization(&ml_dsa, 2)));

        let reported = recorder.0.lock();
        let [Activity::Finalization(classical), Activity::Finalization(post_quantum)] =
            reported.as_slice()
        else {
            panic!("both finalizations must be reported");
        };
        assert!(matches!(
            classical.certificate,
            either::Certificate::Left(_)
        ));
        assert!(matches!(
            post_quantum.certificate,
            either::Certificate::Right(_)
        ));

        let schedule = schedule();
        for epoch in (0..=2).map(Epoch::new) {
            plan.name(&schedule, epoch);
        }
        assert_eq!(plan.side(Epoch::new(1)), Side::Left);
        assert_eq!(plan.side(Epoch::new(2)), Side::Right);
        let provider = provider(
            schedule.clone(),
            BlsThreshold::verifier(NAMESPACE, participants, output.public().clone()),
            MlDsaScheme::verifier(NAMESPACE, ml_dsa_keys),
        );
        let mut rng = test_rng();
        for finalization in [classical, post_quantum] {
            let scheme = provider
                .scheme(finalization.epoch())
                .expect("the schedule must name the epoch");
            assert!(finalization.verify(&mut rng, scheme.as_ref(), &Sequential));
        }

        let post_quantum_epoch = provider
            .scheme(Epoch::new(2))
            .expect("the schedule must name the upgrade epoch");
        assert!(!classical.verify(
            &mut rng,
            post_quantum_epoch.as_ref(),
            &Sequential
        ));

        // Recording an epoch again on the same side is accepted.
        plan.name(&schedule, Epoch::new(1));
    }

    #[test]
    fn a_verifier_does_not_vote() {
        use commonware_cryptography::certificate::Scheme as _;

        let committee = MlDsaCommittee::from_seeds(0..1);
        let name = ed25519::PrivateKey::from_seed(0).public_key();
        let identity = committee
            .identity(&name)
            .expect("seed 0 is in the committee");
        assert!(identity.verifier(NAMESPACE).me().is_none());
        assert!(identity.signing_scheme(NAMESPACE).unwrap().me().is_some());

        let secondary = MlDsaIdentity {
            signing_key: MlDsaKey::from_seed(9),
            participants: identity.participants.clone(),
        };
        assert!(secondary.signing_scheme(NAMESPACE).is_none());
        assert!(secondary.verifier(NAMESPACE).me().is_none());
    }
}
