//! BLS and ML-DSA certificates in one marshal.
//!
//! The DKG orchestrator signs BLS12-381 threshold certificates. From the
//! upgrade epoch on, validators sign ML-DSA-65 certificates with a key that
//! is separate from the Ed25519 name. [`ArchiveScheme`] is the
//! `simplex::scheme::either` scheme marshal verifies with, so one archive
//! holds both and a restart after the upgrade can still read the certificates
//! from before it.
//!
//! [`either::Scheme`](commonware_consensus::simplex::scheme::either::Scheme)
//! verifies and does not sign. Each epoch's engine signs with its own scheme.
//! [`Lift`] wraps those certificates onto the side [`CertificatePlan`] names
//! before they reach marshal. The side of an epoch is written down before
//! marshal opens its archives, and it is never changed.

use commonware_actor::Feedback;
use commonware_consensus::{
    simplex::{
        scheme::{
            self,
            bls12381_multisig,
            either::{self, Side},
        },
        types::{Activity, Finalization, Notarization},
    },
    types::Epoch,
    Reporter,
};
use commonware_cryptography::{
    bls12381::primitives::variant::MinSig,
    certificate,
    ed25519,
    ml_dsa::{self, MlDsa65},
};
use std::sync::Arc;

/// BLS12-381 multisignature over participants named by an Ed25519 key.
///
/// This is the classical side of [`ArchiveScheme`]. It is the certificate
/// shape Commonware's upgrade example stores next to ML-DSA. The DKG engine
/// itself still signs [`crate::Scheme`], the threshold scheme, and a chain
/// that adopts this archive wraps those certificates the same way.
pub type BlsMultisig = bls12381_multisig::Scheme<ed25519::PublicKey, MinSig>;

/// ML-DSA-65 certificates over the same Ed25519 participant names.
pub type MlDsaScheme = scheme::ml_dsa::Scheme<ed25519::PublicKey, MlDsa65>;

/// Scheme marshal runs on. It verifies both certificate kinds and never signs.
pub type ArchiveScheme = either::Scheme<BlsMultisig, MlDsaScheme>;

/// Certificate of either scheme, encoded exactly as that scheme encodes it.
pub type ArchiveCertificate = either::Certificate<
    <BlsMultisig as certificate::Verifier>::Certificate,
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

/// Forwards one epoch's engine certificates to a reporter on [`ArchiveScheme`].
///
/// Votes are dropped. [`ArchiveScheme`] does not sign, and marshal does not
/// read votes.
pub struct Lift<S: certificate::Scheme, R> {
    reporter: R,
    wrap: fn(S::Certificate) -> ArchiveCertificate,
}

impl<S: certificate::Scheme, R> Lift<S, R> {
    /// Wraps each certificate with `wrap` and forwards it to `reporter`.
    pub const fn new(reporter: R, wrap: fn(S::Certificate) -> ArchiveCertificate) -> Self {
        Self { reporter, wrap }
    }

    fn notarization(
        &self,
        notarization: Notarization<S, commonware_cryptography::sha256::Digest>,
    ) -> Notarization<ArchiveScheme, commonware_cryptography::sha256::Digest> {
        Notarization {
            proposal: notarization.proposal,
            certificate: (self.wrap)(notarization.certificate),
        }
    }
}

impl<S: certificate::Scheme, R: Clone> Clone for Lift<S, R> {
    fn clone(&self) -> Self {
        Self {
            reporter: self.reporter.clone(),
            wrap: self.wrap,
        }
    }
}

impl<S, R> Reporter for Lift<S, R>
where
    S: certificate::Scheme,
    R: Reporter<Activity = Activity<ArchiveScheme, commonware_cryptography::sha256::Digest>>,
{
    type Activity = Activity<S, commonware_cryptography::sha256::Digest>;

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

/// Shares one schedule with every clone, including the provider marshal reads.
pub fn schedule() -> either::Schedule {
    either::Schedule::new()
}

/// Verifier provider for a schedule this process has already named.
pub fn provider(
    schedule: either::Schedule,
    bls: BlsMultisig,
    ml_dsa: MlDsaScheme,
) -> either::Provider<
    certificate::ConstantProvider<BlsMultisig, Epoch>,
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
        bls12381::primitives::{group::Private, ops, variant::Variant},
        certificate::Provider as _,
        Hasher as _, Sha256, Signer as _,
    };
    use commonware_math::algebra::Random as _;
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, ordered::BiMap, sync::Mutex, test_rng, TestRng};
    use std::sync::Arc;

    const NAMESPACE: &[u8] = b"_NUNCHI_CERTIFICATE_UPGRADE";

    struct Keys {
        name: ed25519::PrivateKey,
        bls: Private,
        ml_dsa: MlDsaKey,
    }

    impl Keys {
        fn from_seed(seed: u64) -> Self {
            Self {
                name: ed25519::PrivateKey::from_seed(seed),
                bls: Private::random(TestRng::new(seed)),
                ml_dsa: MlDsaKey::from_seed(seed),
            }
        }
    }

    fn participants(keys: &[Keys]) -> (BiMap<ed25519::PublicKey, <MinSig as Variant>::Public>, BiMap<ed25519::PublicKey, ml_dsa::PublicKey<MlDsa65>>) {
        let bls = BiMap::try_from(
            keys.iter()
                .map(|key| (key.name.public_key(), ops::compute_public::<MinSig>(&key.bls)))
                .collect::<Vec<_>>(),
        )
        .expect("validators must have distinct keys");
        let ml_dsa = BiMap::try_from(
            keys.iter()
                .map(|key| (key.name.public_key(), key.ml_dsa.public_key()))
                .collect::<Vec<_>>(),
        )
        .expect("validators must have distinct keys");
        (bls, ml_dsa)
    }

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

    /// A BLS finalization and an ML-DSA finalization land in one reporter, each
    /// verifies in its own epoch, and the BLS certificate does not verify once
    /// the schedule has moved that epoch to ML-DSA.
    #[test]
    fn bls_then_ml_dsa_certificates_share_one_schedule() {
        let keys: Vec<_> = (0..4).map(Keys::from_seed).collect();
        let (bls_keys, ml_dsa_keys) = participants(&keys);
        let bls: Vec<_> = keys
            .iter()
            .map(|key| {
                BlsMultisig::signer(NAMESPACE, bls_keys.clone(), key.bls.clone())
                    .expect("the bls key must belong to the committee")
            })
            .collect();
        let ml_dsa: Vec<_> = keys
            .iter()
            .map(|key| {
                MlDsaScheme::signer(NAMESPACE, ml_dsa_keys.clone(), key.ml_dsa.clone())
                    .expect("the ml-dsa key must belong to the committee")
            })
            .collect();

        let plan = CertificatePlan { upgrade_epoch: 2 };
        let recorder = Recorder::default();
        let mut left = Lift::<BlsMultisig, _>::new(recorder.clone(), either::Certificate::Left);
        let _ = left.report(Activity::Finalization(finalization(&bls, 1)));
        let mut right = Lift::<MlDsaScheme, _>::new(recorder.clone(), either::Certificate::Right);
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
            BlsMultisig::verifier(NAMESPACE, bls_keys),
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
}
