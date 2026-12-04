//! Coins-chain node-facing handles and query adapter.

use crate::{application::Application, Transaction};
use nunchi_dkg::ConsensusArchive;
use commonware_consensus::marshal::core::Mailbox as MarshalMailbox;
use commonware_cryptography::sha256::Digest;
use commonware_glue::stateful::Mailbox as StatefulMailbox;
use commonware_runtime::{Clock, Metrics, Spawner};
use commonware_storage::Context;
use jsonrpsee::core::async_trait;
use nunchi_clob::ClobMailbox;
use nunchi_coins::{rpc::CoinQuery, Address, CoinId, Ledger, LedgerError, TokenDefinition};
use nunchi_common::QmdbReader;
use nunchi_mempool::MempoolHandle;

pub use nunchi_chain::SharedAppliedHeight;

/// A coins-chain node's externally reachable handles.
#[derive(Clone)]
pub struct NodeHandle<E>
where
    E: Context + Spawner + Metrics + Clock + rand::Rng + rand::CryptoRng,
{
    pub submitter: MempoolHandle<Transaction>,
    pub clob: ClobMailbox,
    pub stateful: StatefulMailbox<E, Application>,
    pub marshal: MarshalMailbox<ConsensusArchive, crate::EngineVariant>,
    pub applied_height: SharedAppliedHeight,
}

impl<E> NodeHandle<E>
where
    E: Context + Spawner + Metrics + Clock + rand::Rng + rand::CryptoRng,
{
    pub fn new(
        submitter: MempoolHandle<Transaction>,
        clob: ClobMailbox,
        stateful: StatefulMailbox<E, Application>,
        marshal: MarshalMailbox<ConsensusArchive, crate::EngineVariant>,
        applied_height: SharedAppliedHeight,
    ) -> Self {
        Self {
            submitter,
            clob,
            stateful,
            marshal,
            applied_height,
        }
    }

    /// A read-only coin query backend over this node's committed databases, suitable for
    /// serving the coin RPC (see [`crate::rpc::module`]).
    pub fn query(&self) -> StatefulQuery<E> {
        StatefulQuery::new(self.stateful.clone())
    }
}

/// Read-only coin queries answered from the stateful actor's committed databases.
pub struct StatefulQuery<E>
where
    E: Context + Spawner + Metrics + Clock + rand::Rng + rand::CryptoRng,
{
    stateful: StatefulMailbox<E, Application>,
}

impl<E> Clone for StatefulQuery<E>
where
    E: Context + Spawner + Metrics + Clock + rand::Rng + rand::CryptoRng,
{
    fn clone(&self) -> Self {
        Self {
            stateful: self.stateful.clone(),
        }
    }
}

impl<E> StatefulQuery<E>
where
    E: Context + Spawner + Metrics + Clock + rand::Rng + rand::CryptoRng,
{
    pub fn new(stateful: StatefulMailbox<E, Application>) -> Self {
        Self { stateful }
    }

    async fn ledger(&self) -> Ledger<QmdbReader<E>> {
        Ledger::new(QmdbReader::new(self.stateful.subscribe_databases().await))
    }
}

#[async_trait]
impl<E> CoinQuery for StatefulQuery<E>
where
    E: Context
        + Spawner
        + Metrics
        + Clock
        + rand::Rng
        + rand::CryptoRng
        + Send
        + Sync
        + 'static,
{
    async fn nonce(&self, account: Address) -> Result<u64, LedgerError> {
        self.ledger().await.nonce(&account).await
    }

    async fn factory_nonce(&self) -> Result<u64, LedgerError> {
        self.ledger().await.factory_nonce().await
    }

    async fn token(&self, coin: CoinId) -> Result<Option<TokenDefinition>, LedgerError> {
        self.ledger().await.token(&coin).await
    }

    async fn balance(&self, account: Address, coin: CoinId) -> Result<u128, LedgerError> {
        self.ledger().await.balance(&account, &coin).await
    }

    async fn state_root(&self) -> Result<Digest, LedgerError> {
        let db = self.stateful.subscribe_databases().await;
        Ok(QmdbReader::new(db).root().await)
    }
}
