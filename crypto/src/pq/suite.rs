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
        self.inner.peer_set(id).await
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
        let suite = suite_for_epoch(self.upgrade_epoch, index);
        let peers = peers.into();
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
