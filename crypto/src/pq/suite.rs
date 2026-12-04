//! Registers the handshake suite that matches the certificate upgrade epoch.

use super::handshake::HandshakeSuite;
use commonware_actor::Feedback;
use commonware_cryptography::PublicKey;
use commonware_p2p::{
    authenticated::discovery,
    AddressableTrackedPeers, Blocker, Manager, PeerSetSubscription, Provider, TrackedPeers,
};
use commonware_utils::ordered::Map;

/// Suite a peer set at `epoch` dials.
///
/// Epochs before `upgrade_epoch` dial SAKE. The upgrade epoch and every later
/// epoch dial the hybrid suite. `upgrade_epoch == u64::MAX` dials SAKE for
/// every epoch a chain can enter.
pub const fn suite_for_epoch(upgrade_epoch: u64, epoch: u64) -> HandshakeSuite {
    if epoch < upgrade_epoch {
        HandshakeSuite::Classical
    } else {
        HandshakeSuite::Hybrid
    }
}

/// Peer sets [`SuiteManager`] registers for `epoch`, oldest first.
///
/// Discovery dials the newest set and accepts a dial under any set it still
/// tracks. A classical epoch therefore registers the hybrid suite first and
/// SAKE on top, so it dials SAKE and also accepts a hybrid dial. The upgrade
/// epoch registers only the hybrid suite. SAKE stays acceptable until the
/// last classical epoch's sets are evicted, which needs
/// `tracked_peer_sets` of at least two. `upgrade_epoch == u64::MAX` registers
/// one SAKE set at `epoch` itself.
pub const fn peer_sets_for_epoch(upgrade_epoch: u64, epoch: u64) -> EpochPeerSets {
    if upgrade_epoch == u64::MAX {
        return EpochPeerSets {
            first: (epoch, HandshakeSuite::Classical),
            second: None,
        };
    }
    let first = epoch.checked_mul(2).expect("peer set id must fit in u64");
    if epoch < upgrade_epoch {
        EpochPeerSets {
            first: (first, HandshakeSuite::Hybrid),
            second: Some((first + 1, HandshakeSuite::Classical)),
        }
    } else {
        EpochPeerSets {
            first: (first, HandshakeSuite::Hybrid),
            second: None,
        }
    }
}

/// Index of the set [`suite_for_epoch`] dials.
pub const fn dial_set_id(upgrade_epoch: u64, epoch: u64) -> u64 {
    let sets = peer_sets_for_epoch(upgrade_epoch, epoch);
    match sets.second {
        Some((id, _)) => id,
        None => sets.first.0,
    }
}

/// The one or two peer sets of an epoch, in registration order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochPeerSets {
    /// Oldest set. Discovery accepts its suite.
    pub first: (u64, HandshakeSuite),
    /// Newest set, when the epoch dials a different suite than `first`.
    pub second: Option<(u64, HandshakeSuite)>,
}

/// Discovery manager that registers [`suite_for_epoch`] instead of the
/// classical suite [`Named`](commonware_p2p::authenticated::Named) would pick.
#[derive(Clone, Debug)]
pub struct SuiteManager<C: PublicKey> {
    inner: discovery::Oracle<C, HandshakeSuite>,
    upgrade_epoch: u64,
}

impl<C: PublicKey> SuiteManager<C> {
    /// Forwards peer-set updates to `inner`, tagged with the suite of each epoch.
    pub const fn new(inner: discovery::Oracle<C, HandshakeSuite>, upgrade_epoch: u64) -> Self {
        Self {
            inner,
            upgrade_epoch,
        }
    }
}

impl<C: PublicKey> Provider for SuiteManager<C> {
    type PublicKey = C;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Self::PublicKey>> {
        self.inner
            .peer_set(dial_set_id(self.upgrade_epoch, id))
            .await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::PublicKey> {
        self.inner.subscribe().await
    }
}

impl<C: PublicKey> Manager for SuiteManager<C> {
    fn track<R>(&mut self, index: u64, peers: R) -> Feedback
    where
        R: Into<TrackedPeers<Self::PublicKey>> + Send,
    {
        let peers = peers.into();
        let sets = peer_sets_for_epoch(self.upgrade_epoch, index);
        let first = self.register(sets.first.0, sets.first.1, &peers);
        let Some((id, suite)) = sets.second else {
            return first;
        };
        // The second set is the one peers dial. Registering it after the
        // hybrid set is what lets a node still on SAKE accept a hybrid dial,
        // and a node that has switched still accept SAKE.
        let second = self.register(id, suite, &peers);
        if first == Feedback::Closed {
            first
        } else {
            second
        }
    }
}

impl<C: PublicKey> SuiteManager<C> {
    fn register(
        &mut self,
        index: u64,
        suite: HandshakeSuite,
        peers: &TrackedPeers<C>,
    ) -> Feedback {
        let peers = peers.clone();
        let primary = Map::from_iter_dedup(peers.primary.into_iter().map(|peer| (peer, suite)));
        let secondary =
            Map::from_iter_dedup(peers.secondary.into_iter().map(|peer| (peer, suite)));
        self.inner
            .track_suites(index, AddressableTrackedPeers::new(primary, secondary))
    }
}

impl<C: PublicKey> Blocker for SuiteManager<C> {
    type PublicKey = C;

    fn block(&mut self, public_key: Self::PublicKey) -> Feedback {
        Blocker::block(&mut self.inner, public_key)
    }

    fn blocked(&mut self) -> commonware_p2p::BlockedSubscription<Self::PublicKey> {
        Blocker::blocked(&mut self.inner)
    }
}
