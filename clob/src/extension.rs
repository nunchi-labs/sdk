use std::collections::BTreeSet;

use commonware_codec::MaxEncodeSize;

use crate::{
    BookSnapshot, ClobDB, ClobLedger, ClobMailbox, ClobOperation, MatchBatch, MarketId, Order,
    OrderId,
};
use nunchi_chain::{BlockExtension, ConsensusExtension};
use nunchi_common::{Address, RuntimeContext, StateStore};
use tracing::warn;

/// Consensus extension that carries proposer CLOB matches outside the normal mempool.
#[derive(Clone, Debug)]
pub struct ClobExtension {
    mailbox: ClobMailbox,
    /// Book staged by [`ConsensusExtension::preview`] for the next proposal.
    ///
    /// Matching reads it once and then restores the committed actor state.
    preview_book: Option<BookSnapshot>,
}

impl ClobExtension {
    pub const fn new(mailbox: ClobMailbox) -> Self {
        Self {
            mailbox,
            preview_book: None,
        }
    }

    pub fn mailbox(&self) -> ClobMailbox {
        self.mailbox.clone()
    }
}

impl BlockExtension for ClobExtension {
    type Payload = MatchBatch;
    type ReadCfg = ();

    fn genesis_payload() -> Self::Payload {
        MatchBatch::default()
    }

    fn max_payload_encode_size(_cfg: &Self::ReadCfg) -> usize {
        MatchBatch::MAX_ENCODE_SIZE
    }
}

impl ConsensusExtension for ClobExtension {
    async fn prepare<S>(&mut self, state: &mut S)
    where
        S: StateStore + Send + Sync,
    {
        let known = self.mailbox.known_accounts().await;
        match load_book_snapshot(state, &known).await {
            Ok(snapshot) => {
                if let Err(error) = self.mailbox.hydrate(snapshot).await {
                    warn!(?error, "clob actor unavailable while hydrating the committed book");
                }
            }
            Err(error) => {
                warn!(?error, "failed to read the committed clob book; clearing the local matcher");
                if let Err(error) = self.mailbox.hydrate(BookSnapshot::default()).await {
                    warn!(?error, "clob actor unavailable while clearing the local matcher");
                }
            }
        }
    }

    async fn preview<S>(&mut self, state: &mut S)
    where
        S: StateStore + Send + Sync,
    {
        // The preview is consumed by the following `propose`. It is not installed
        // on the actor, so ingress keeps serving the committed book from `prepare`.
        let known = self.mailbox.known_accounts().await;
        self.preview_book = match load_book_snapshot(state, &known).await {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                warn!(?error, "failed to read the clob book staged for this proposal");
                None
            }
        };
    }

    async fn propose(&mut self, context: RuntimeContext) -> Self::Payload {
        let book = self.preview_book.take();
        self.mailbox.propose_with_book(context, book).await
    }

    async fn verify_payload(&mut self, payload: &Self::Payload) -> bool {
        payload.orders.iter().all(|tx| tx.verify().is_ok())
    }

    async fn apply_payload<S>(
        &mut self,
        state: &mut S,
        context: RuntimeContext,
        payload: &Self::Payload,
    ) -> bool
    where
        S: StateStore + Send + Sync,
    {
        if payload.is_empty() {
            return true;
        }
        let mut ledger = ClobLedger::new(state);
        ledger.apply_match_batch(payload, context).await.is_ok()
    }

    async fn commit_payload<S>(
        &mut self,
        state: &mut S,
        _context: RuntimeContext,
        payload: &Self::Payload,
    ) where
        S: StateStore + Send + Sync,
    {
        let ledger = ClobLedger::new(state);
        if let Ok(accounts) = ledger.db.nonce_accounts().await {
            if let Err(error) = self.mailbox.sync_nonce_index(accounts.clone()).await {
                warn!(?error, "failed to sync the clob nonce index");
            }
            if payload.is_empty() {
                // Normal mempool transactions such as `CreateMarket` still mutate
                // markets and creator nonces even when the match batch is empty.
                if let Ok(markets) = ledger.markets().await {
                    for market in markets {
                        if let Ok(sequence) = ledger.market_sequence(&market.id).await {
                            self.mailbox.upsert_market_state(market, sequence);
                        }
                    }
                }
                for account in accounts {
                    if let Ok(nonce) = ledger.nonce(&account).await {
                        if nonce > 0 {
                            let _ = self.mailbox.sync_nonce(account, nonce).await;
                        }
                    }
                }
                return;
            }
        }
        if payload.is_empty() {
            return;
        }
        let order_updates = order_updates(&ledger, payload).await;
        let nonce_updates = nonce_updates(&ledger, payload).await;
        let accepted_order_ids = accepted_order_ids(payload);
        for market in affected_markets(payload) {
            let Ok(Some(market_info)) = ledger.market(&market).await else {
                continue;
            };
            let Ok(sequence) = ledger.market_sequence(&market).await else {
                continue;
            };
            if let Err(error) = self
                .mailbox
                .sync_accepted(
                    market_info,
                    sequence,
                    accepted_order_ids.clone(),
                    order_updates.clone(),
                    nonce_updates.clone(),
                )
                .await
            {
                warn!(?error, "clob actor unavailable while syncing accepted payload");
            }
        }
    }
}

async fn order_updates<S>(
    ledger: &ClobLedger<&mut S>,
    payload: &MatchBatch,
) -> Vec<(OrderId, Option<Order>)>
where
    S: StateStore + Send + Sync,
{
    let mut updates = Vec::new();
    for order_id in accepted_order_ids(payload) {
        if let Ok(order) = ledger.order(&order_id).await {
            updates.push((order_id, order));
        }
    }
    updates
}

async fn nonce_updates<S>(ledger: &ClobLedger<&mut S>, payload: &MatchBatch) -> Vec<(Address, u64)>
where
    S: StateStore + Send + Sync,
{
    let mut updates = Vec::new();
    for account in accepted_accounts(payload) {
        if let Ok(nonce) = ledger.nonce(&account).await {
            updates.push((account, nonce));
        }
    }
    updates
}

fn accepted_accounts(payload: &MatchBatch) -> Vec<Address> {
    let mut accounts = BTreeSet::new();
    for tx in &payload.orders {
        accounts.insert(tx.account_id.clone());
    }
    accounts.into_iter().collect()
}

fn accepted_order_ids(payload: &MatchBatch) -> Vec<OrderId> {
    let mut orders = BTreeSet::new();
    for tx in &payload.orders {
        orders.insert(OrderId(tx.digest()));
    }
    for fill in &payload.fills {
        orders.insert(fill.maker_order);
        orders.insert(fill.taker_order);
    }
    orders.into_iter().collect()
}

async fn load_book_snapshot<S>(
    state: &mut S,
    extra_accounts: &[Address],
) -> Result<BookSnapshot, crate::ClobError>
where
    S: StateStore + Send + Sync,
{
    let ledger = ClobLedger::new(&mut *state);
    let markets = ledger.markets().await?;
    let mut snapshot = BookSnapshot::default();
    let mut accounts = BTreeSet::new();
    for market in markets {
        accounts.insert(market.created_by.clone());
        let sequence = ledger.market_sequence(&market.id).await?;
        for side in [crate::Side::Bid, crate::Side::Ask] {
            for order in ledger.book(&market.id, side).await? {
                accounts.insert(order.owner.clone());
                if order.status.is_open() && order.remaining_base > 0 {
                    snapshot.orders.push(order);
                }
            }
        }
        // Filled accounts leave the book. Their fills are the remaining record of
        // the nonce until the fill index drops them.
        for fill in ledger.market_fills(&market.id).await? {
            accounts.insert(fill.maker);
            accounts.insert(fill.taker);
        }
        snapshot.markets.push((market, sequence));
    }
    let nonce_accounts = ledger.db.nonce_accounts().await?;
    snapshot.nonce_accounts = nonce_accounts.clone();
    for account in nonce_accounts {
        accounts.insert(account);
    }
    let mut listed = BTreeSet::new();
    for account in accounts {
        let nonce = ledger.nonce(&account).await?;
        if nonce > 0 {
            listed.insert(account.clone());
            snapshot.nonces.push((account, nonce));
        }
    }
    // Pending orders and nonces the actor already holds may belong to accounts
    // that have left the book and the fill index. Read those nonces explicitly
    // so hydration does not replace them with zero.
    for account in extra_accounts {
        if listed.contains(account) {
            continue;
        }
        let nonce = ledger.nonce(account).await?;
        if nonce > 0 {
            listed.insert(account.clone());
            snapshot.nonces.push((account.clone(), nonce));
        }
    }
    Ok(snapshot)
}

fn affected_markets(payload: &MatchBatch) -> BTreeSet<MarketId> {
    let mut markets = BTreeSet::new();
    for tx in &payload.orders {
        if let ClobOperation::PlaceOrder { market, .. } = &tx.payload.operation {
            markets.insert(*market);
        }
    }
    for fill in &payload.fills {
        markets.insert(fill.market);
    }
    markets
}
