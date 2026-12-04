/// Which authenticated key exchange a peer dials for an epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeEra {
    /// SAKE V1 with an Ed25519 identity and an X25519 exchange.
    Classical,
    /// ML-DSA-65 authentication with ML-KEM-768 and X25519.
    PostQuantum,
}

/// Certificate family used inside consensus for an epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateSuite {
    /// `simplex::scheme::bls12381_threshold` over the DKG share.
    Bls12381Threshold,
    /// ML-DSA-65. Validators stay named by their Ed25519 keys.
    MlDsa65,
}

/// Handshake era and certificate family for one chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochCryptography {
    /// First epoch that dials [`HandshakeEra::PostQuantum`].
    ///
    /// `u64::MAX` keeps [`HandshakeEra::Classical`] for every epoch a chain
    /// can actually enter.
    pub upgrade_epoch: u64,
}

impl EpochCryptography {
    /// SAKE for the life of the chain, BLS12-381 threshold certificates.
    pub const fn classical() -> Self {
        Self {
            upgrade_epoch: u64::MAX,
        }
    }

    /// Handshake era dialed at `epoch`.
    pub const fn handshake_era(self, epoch: u64) -> HandshakeEra {
        dial_era(epoch, self.upgrade_epoch)
    }

    /// Certificate family used at `epoch`.
    ///
    /// Epochs before `upgrade_epoch` use BLS12-381 threshold certificates.
    /// The upgrade epoch and every epoch after it use ML-DSA-65.
    pub const fn certificates(self, epoch: u64) -> CertificateSuite {
        if epoch >= self.upgrade_epoch {
            CertificateSuite::MlDsa65
        } else {
            CertificateSuite::Bls12381Threshold
        }
    }
}

impl Default for EpochCryptography {
    fn default() -> Self {
        Self::classical()
    }
}

/// Suite a node dials at `epoch` when the upgrade begins at `upgrade_epoch`.
pub const fn dial_era(epoch: u64, upgrade_epoch: u64) -> HandshakeEra {
    if epoch >= upgrade_epoch {
        HandshakeEra::PostQuantum
    } else {
        HandshakeEra::Classical
    }
}

/// Whether a listener at `epoch` accepts `offered`.
///
/// A node that has not reached the upgrade cannot tell that the rest of the
/// network already has. Those peers dial the hybrid suite, so a configured
/// upgrade accepts it at every epoch, including epoch 0 before
/// [`super::UpgradingHandshake::observe_epoch`] runs. The node keeps dialing
/// SAKE until the upgrade epoch. SAKE is accepted through that epoch and
/// refused after it, so a peer cannot stay on the classical exchange once
/// the upgrade has passed. `upgrade_epoch == u64::MAX` accepts only SAKE.
pub const fn accepts_era(epoch: u64, upgrade_epoch: u64, offered: HandshakeEra) -> bool {
    if upgrade_epoch == u64::MAX {
        return matches!(offered, HandshakeEra::Classical);
    }
    match offered {
        HandshakeEra::PostQuantum => true,
        HandshakeEra::Classical => epoch <= upgrade_epoch,
    }
}
