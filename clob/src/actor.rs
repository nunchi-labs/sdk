use std::collections::{BTreeMap, BTreeSet};

use crate::{
    db::MAX_NONCE_ACCOUNTS,
    engine::{validate_order, MatchCursor},
    transaction::{read_bounded_order, MAX_SIGNED_ORDER_ENCODE_SIZE},
    ClobActorSnapshot, ClobError, ClobOperation, MatchBatch, MatchEngine, Market, MarketId, Order,
    OrderId, Side, Transaction, MAX_MATCH_BATCH_FILLS, MAX_MATCH_BATCH_ORDERS,
};
use bytes::Buf;
use commonware_codec::Encode;
use commonware_cryptography::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Handle, Spawner};
use futures::{
    channel::{mpsc, oneshot},
    FutureExt, SinkExt, StreamExt,
};
use nunchi_common::{Address, RuntimeContext};
use tracing::{debug, warn};

/// Maximum total pending signed order intents retained by one CLOB actor.
pub const MAX_PENDING_ORDERS: usize = MAX_MATCH_BATCH_ORDERS * 2;
/// Maximum pending signed order intents retained per account by one CLOB actor.
pub const MAX_PENDING_ORDERS_PER_ACCOUNT: usize = 64;

/// Committed book the matcher must replay against.
///
/// Loaded from the ledger before each proposal so a restarted validator does
/// not match against an empty cache.
#[derive(Clone, Debug, Default)]
pub struct BookSnapshot {
    pub markets: Vec<(Market, u64)>,
    pub orders: Vec<Order>,
    pub nonces: Vec<(Address, u64)>,
    /// Accounts stored in the ledger nonce index, including zero-nonce placeholders.
    pub nonce_accounts: Vec<Address>,
}

/// Runtime settings for the validator-local CLOB actor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClobConfig {
    pub mailbox_size: usize,
}

impl Default for ClobConfig {
    fn default() -> Self {
        Self { mailbox_size: 1024 }
    }
}

enum Message {
    SubmitOrder {
        tx: Transaction,
        responder: oneshot::Sender<Result<(), ClobError>>,
    },
    UpsertMarket {
        market: Market,
        sequence: u64,
    },
    SyncAccepted {
        market: Market,
        sequence: u64,
        accepted_orders: Vec<OrderId>,
        order_updates: Vec<(OrderId, Option<Order>)>,
        nonce_updates: Vec<(Address, u64)>,
        responder: oneshot::Sender<Result<(), ClobError>>,
    },
    SyncNonce {
        account: Address,
        nonce: u64,
        responder: oneshot::Sender<Result<(), ClobError>>,
    },
    Propose {
        context: RuntimeContext,
        book: Option<BookSnapshot>,
        responder: oneshot::Sender<MatchBatch>,
    },
    Hydrate {
        snapshot: BookSnapshot,
        responder: oneshot::Sender<Result<(), ClobError>>,
    },
    KnownAccounts {
        responder: oneshot::Sender<Vec<Address>>,
    },
    SyncNonceIndex {
        accounts: Vec<Address>,
        responder: oneshot::Sender<Result<(), ClobError>>,
    },
}

/// Cloneable ingress handle for a running validator-local CLOB actor.
#[derive(Clone, Debug)]
pub struct ClobMailbox {
    sender: mpsc::Sender<Message>,
}

impl ClobMailbox {
    /// Submit a signed owner order intent to the local off-chain book.
    pub async fn submit_order(&self, tx: Transaction) -> Result<(), ClobError> {
        let (responder, receiver) = oneshot::channel();
        let mut sender = self.sender.clone();
        if sender.send(Message::SubmitOrder { tx, responder }).await.is_err() {
            return Err(ClobError::ActorStopped);
        }
        receiver.await.unwrap_or(Err(ClobError::ActorStopped))
    }

    /// Make market metadata available to local proposer matching.
    pub fn upsert_market(&self, market: Market) {
        self.upsert_market_state(market, 0);
    }

    /// Make market metadata and the current committed sequence available locally.
    pub fn upsert_market_state(&self, market: Market, sequence: u64) {
        let mut sender = self.sender.clone();
        if sender
            .try_send(Message::UpsertMarket { market, sequence })
            .is_err()
        {
            warn!("clob mailbox unavailable; dropping market update");
        }
    }

    /// Apply order/sequence updates for an accepted match batch.
    pub async fn sync_accepted(
        &self,
        market: Market,
        sequence: u64,
        accepted_orders: Vec<OrderId>,
        order_updates: Vec<(OrderId, Option<Order>)>,
        nonce_updates: Vec<(Address, u64)>,
    ) -> Result<(), ClobError> {
        let (responder, receiver) = oneshot::channel();
        let mut sender = self.sender.clone();
        if sender
            .send(Message::SyncAccepted {
                market,
                sequence,
                accepted_orders,
                order_updates,
                nonce_updates,
                responder,
            })
            .await
            .is_err()
        {
            return Err(ClobError::ActorStopped);
        }
        receiver.await.unwrap_or(Err(ClobError::ActorStopped))
    }

    /// Apply the committed nonce for an account after payload rejection or external sync.
    pub async fn sync_nonce(&self, account: Address, nonce: u64) -> Result<(), ClobError> {
        let (responder, receiver) = oneshot::channel();
        let mut sender = self.sender.clone();
        if sender
            .send(Message::SyncNonce {
                account,
                nonce,
                responder,
            })
            .await
            .is_err()
        {
            return Err(ClobError::ActorStopped);
        }
        receiver.await.unwrap_or(Err(ClobError::ActorStopped))
    }

    /// Replace the local nonce index after a committed block.
    pub async fn sync_nonce_index(&self, accounts: Vec<Address>) -> Result<(), ClobError> {
        let (responder, receiver) = oneshot::channel();
        let mut sender = self.sender.clone();
        if sender
            .send(Message::SyncNonceIndex {
                accounts,
                responder,
            })
            .await
            .is_err()
        {
            return Err(ClobError::ActorStopped);
        }
        receiver.await.unwrap_or(Err(ClobError::ActorStopped))
    }

    /// Drain currently matchable signed orders into one proposed batch.
    ///
    /// Fill timestamps use [`RuntimeContext::default`]. Prefer
    /// [`Self::propose_with_context`] when the block height and time are known.
    pub async fn propose(&self) -> MatchBatch {
        self.propose_with_context(RuntimeContext::default()).await
    }

    /// Drain currently matchable signed orders, stamping fills with `context`.
    pub async fn propose_with_context(&self, context: RuntimeContext) -> MatchBatch {
        self.propose_with_book(context, None).await
    }

    /// Propose against `book` when it is set, then restore the committed actor state.
    ///
    /// `book` is the post-transaction preview. Ingress keeps the committed book.
    pub(crate) async fn propose_with_book(
        &self,
        context: RuntimeContext,
        book: Option<BookSnapshot>,
    ) -> MatchBatch {
        let (responder, receiver) = oneshot::channel();
        let mut sender = self.sender.clone();
        if sender
            .send(Message::Propose {
                context,
                book,
                responder,
            })
            .await
            .is_err()
        {
            return MatchBatch::default();
        }
        receiver.await.unwrap_or_default()
    }

    /// Accounts the matcher already has a nonce for, or a pending order from.
    ///
    /// Hydration uses this so a snapshot that cannot see an account (pruned
    /// fills, missing index) does not forget a nonce this process already learned.
    pub async fn known_accounts(&self) -> Vec<Address> {
        let (responder, receiver) = oneshot::channel();
        let mut sender = self.sender.clone();
        if sender
            .send(Message::KnownAccounts { responder })
            .await
            .is_err()
        {
            return Vec::new();
        }
        receiver.await.unwrap_or_default()
    }

    /// Replace the committed book, sequences, and nonces.
    ///
    /// Pending orders that have not been committed are kept, then dropped when
    /// their nonce is already below the committed nonce.
    pub async fn hydrate(&self, snapshot: BookSnapshot) -> Result<(), ClobError> {
        let (responder, receiver) = oneshot::channel();
        let mut sender = self.sender.clone();
        if sender
            .send(Message::Hydrate { snapshot, responder })
            .await
            .is_err()
        {
            return Err(ClobError::ActorStopped);
        }
        receiver.await.unwrap_or(Err(ClobError::ActorStopped))
    }
}

/// Validator-local off-chain CLOB actor.
pub struct ClobActor {
    receiver: mpsc::Receiver<Message>,
    pending_orders: Vec<Transaction>,
    active_orders: BTreeMap<OrderId, Order>,
    markets: BTreeMap<MarketId, Market>,
    sequences: BTreeMap<MarketId, u64>,
    nonces: BTreeMap<Address, u64>,
    /// Ledger nonce index, including accounts whose nonce is still zero.
    nonce_index: BTreeSet<Address>,
}

impl ClobActor {
    pub fn new(config: ClobConfig) -> (Self, ClobMailbox) {
        let (sender, receiver) = mpsc::channel(config.mailbox_size);
        (
            Self {
                receiver,
                pending_orders: Vec::new(),
                active_orders: BTreeMap::new(),
                markets: BTreeMap::new(),
                sequences: BTreeMap::new(),
                nonces: BTreeMap::new(),
                nonce_index: BTreeSet::new(),
            },
            ClobMailbox { sender },
        )
    }

    /// Reload committed markets, resting orders, and nonces after process start.
    pub fn restore_snapshot(&mut self, snapshot: ClobActorSnapshot) {
        for (market, sequence) in snapshot.markets {
            self.sequences.insert(market.id, sequence);
            self.markets.insert(market.id, market);
        }
        for order in snapshot.orders {
            if order.status.is_open() && order.remaining_base > 0 {
                self.active_orders.insert(order.id, order);
            }
        }
        for (account, nonce) in snapshot.nonces {
            self.nonce_index.insert(account.clone());
            if nonce > 0 {
                self.nonces.insert(account, nonce);
            }
        }
    }

    pub fn start<E>(self, context: E) -> Handle<()>
    where
        E: Spawner + Send + 'static,
    {
        context.spawn(|_| self.run())
    }

    /// Spawn the actor with P2P propagation for signed order intents.
    ///
    /// Gossiped intents only enter the validator-local pending book. They do
    /// not produce fills by themselves; the selected proposer remains the sole
    /// source of match batches carried through the consensus extension.
    pub fn start_p2p<E, S, R>(self, context: E, p2p: (S, R)) -> Handle<()>
    where
        E: Spawner + Send + 'static,
        S: Sender + 'static,
        R: Receiver<PublicKey = S::PublicKey> + 'static,
    {
        context.spawn(|_| self.run_p2p(p2p))
    }

    async fn run(mut self) {
        while let Some(message) = self.receiver.next().await {
            self.handle(message);
        }
    }

    async fn run_p2p<S, R>(mut self, (mut sender, mut receiver): (S, R))
    where
        S: Sender,
        R: Receiver<PublicKey = S::PublicKey>,
    {
        loop {
            futures::select! {
                message = self.receiver.next().fuse() => {
                    let Some(message) = message else {
                        warn!("clob mailbox closed, stopping p2p actor");
                        return;
                    };
                    self.handle_with_gossip(message, &mut sender);
                },
                message = receiver.recv().fuse() => {
                    match message {
                        Ok((peer, bytes)) => self.handle_network(peer, bytes),
                        Err(error) => {
                            warn!(?error, "clob p2p receiver closed; continuing node-local");
                            self.run().await;
                            return;
                        }
                    }
                },
            }
        }
    }

    fn handle(&mut self, message: Message) {
        match message {
            Message::SubmitOrder { tx, responder } => {
                let result = self.accept_order(tx);
                let _ = responder.send(result);
            }
            Message::UpsertMarket { market, sequence } => {
                // Genesis seeding queues sequence 0 before recovery runs. Do not
                // roll a restored sequence backwards.
                let current = self.sequences.get(&market.id).copied().unwrap_or(0);
                if sequence >= current || !self.markets.contains_key(&market.id) {
                    self.sequences.insert(market.id, sequence.max(current));
                }
                self.markets.entry(market.id).or_insert(market);
            }
            Message::SyncAccepted {
                market,
                sequence,
                accepted_orders,
                order_updates,
                nonce_updates,
                responder,
            } => {
                self.sync_accepted_batch(
                    market,
                    sequence,
                    accepted_orders,
                    order_updates,
                    nonce_updates,
                );
                let _ = responder.send(Ok(()));
            }
            Message::SyncNonce {
                account,
                nonce,
                responder,
            } => {
                self.sync_nonce_state(account, nonce);
                let _ = responder.send(Ok(()));
            }
            Message::Propose {
                context,
                book,
                responder,
            } => {
                let _ = responder.send(self.propose_batch(context, book));
            }
            Message::Hydrate { snapshot, responder } => {
                self.hydrate_snapshot(snapshot);
                let _ = responder.send(Ok(()));
            }
            Message::KnownAccounts { responder } => {
                let _ = responder.send(self.known_account_ids());
            }
            Message::SyncNonceIndex {
                accounts,
                responder,
            } => {
                self.nonce_index = accounts.into_iter().collect();
                let _ = responder.send(Ok(()));
            }
        }
    }

    fn handle_with_gossip<S>(&mut self, message: Message, sender: &mut S)
    where
        S: Sender,
    {
        match message {
            Message::SubmitOrder { tx, responder } => {
                let gossip = tx.clone();
                let result = self.accept_order(tx);
                if result.is_ok() {
                    let sent = sender.send(Recipients::All, gossip.encode(), false);
                    if sent.is_empty() {
                        debug!("clob p2p broadcast accepted by no peers");
                    }
                }
                let _ = responder.send(result);
            }
            message => self.handle(message),
        }
    }

    fn handle_network<P>(&mut self, peer: P, mut bytes: commonware_runtime::IoBuf)
    where
        P: PublicKey,
    {
        if bytes.len() > MAX_SIGNED_ORDER_ENCODE_SIZE {
            debug!(
                ?peer,
                size = bytes.len(),
                max = MAX_SIGNED_ORDER_ENCODE_SIZE,
                "rejected oversized gossiped clob order intent before decode"
            );
            return;
        }
        match read_bounded_order(&mut bytes) {
            Ok(tx) if !bytes.has_remaining() => match self.accept_order(tx) {
                Ok(()) => debug!(?peer, "admitted gossiped clob order intent"),
                Err(error) => debug!(?peer, ?error, "rejected gossiped clob order intent"),
            },
            Ok(_) => warn!(?peer, "trailing bytes in gossiped clob order intent"),
            Err(error) => warn!(?peer, ?error, "invalid gossiped clob order intent"),
        }
    }

    fn known_account_ids(&self) -> Vec<Address> {
        let mut accounts = BTreeSet::new();
        accounts.extend(self.nonces.keys().cloned());
        accounts.extend(self.pending_orders.iter().map(|tx| tx.account_id.clone()));
        accounts.into_iter().collect()
    }

    fn hydrate_snapshot(&mut self, mut snapshot: BookSnapshot) {
        // The snapshot is authoritative for accounts it lists. Accounts it
        // cannot see keep the nonce this process already has, so a missing
        // index does not wipe `sync_accepted`.
        let listed = snapshot
            .nonces
            .iter()
            .map(|(account, _)| account.clone())
            .collect::<BTreeSet<_>>();
        for (account, nonce) in &self.nonces {
            if !listed.contains(account) {
                snapshot.nonces.push((account.clone(), *nonce));
            }
        }
        let _ = self.install_book(snapshot);
        self.drop_stale_pending_orders();
    }

    /// Replace the committed book and return the book that was installed before.
    fn install_book(&mut self, snapshot: BookSnapshot) -> BookSnapshot {
        let previous = BookSnapshot {
            markets: self
                .markets
                .values()
                .map(|market| {
                    (
                        market.clone(),
                        self.sequences.get(&market.id).copied().unwrap_or(0),
                    )
                })
                .collect(),
            orders: self.active_orders.values().cloned().collect(),
            nonces: self
                .nonces
                .iter()
                .map(|(account, nonce)| (account.clone(), *nonce))
                .collect(),
            nonce_accounts: self.nonce_index.iter().cloned().collect(),
        };
        self.markets.clear();
        self.sequences.clear();
        self.active_orders.clear();
        for (market, sequence) in snapshot.markets {
            self.sequences.insert(market.id, sequence);
            self.markets.insert(market.id, market);
        }
        for order in snapshot.orders {
            if order.status.is_open() && order.remaining_base > 0 {
                self.active_orders.insert(order.id, order);
            }
        }
        self.nonces.clear();
        for (account, nonce) in snapshot.nonces {
            if nonce > 0 {
                self.nonces.insert(account, nonce);
            }
        }
        self.nonce_index = snapshot.nonce_accounts.into_iter().collect();
        previous
    }

    fn propose_batch(&mut self, context: RuntimeContext, book: Option<BookSnapshot>) -> MatchBatch {
        // Matching may use the post-transaction preview. Pending-order drops still
        // follow the committed nonces, and the preview is uninstalled before return
        // so `submit_order` never observes it.
        let committed_nonces = self.nonces.clone();
        let previous = book.map(|book| self.install_book(book));
        let batch = self.propose_installed(context, &committed_nonces);
        if let Some(previous) = previous {
            let _preview = self.install_book(previous);
        }
        batch
    }

    fn propose_installed(
        &mut self,
        context: RuntimeContext,
        committed_nonces: &BTreeMap<Address, u64>,
    ) -> MatchBatch {
        if self.pending_orders.is_empty() {
            return MatchBatch::default();
        }
        let orders = self.proposal_orders(committed_nonces);
        if orders.is_empty() {
            return MatchBatch::default();
        }
        let resting_snapshots = self.active_orders.values().cloned().collect::<Vec<_>>();
        let markets = self.markets.clone();
        let sequences = self.sequences.clone();
        let mut replay = match ProposalFillCount::new(
            &resting_snapshots,
            &markets,
            sequences.clone(),
            context,
        ) {
            Ok(replay) => replay,
            Err(error) => {
                warn!(?error, "dropping invalid local clob proposal batch");
                return MatchBatch::default();
            }
        };
        let selected = select_bounded_orders(
            &orders,
            |batch| replay.fill_count(batch),
            MAX_MATCH_BATCH_ORDERS,
            MAX_MATCH_BATCH_FILLS,
        );
        if selected.is_empty() {
            if orders.len() <= MAX_MATCH_BATCH_ORDERS {
                if let Ok(result) = MatchEngine::replay_with_resting(
                    &resting_snapshots,
                    &orders,
                    &self.markets,
                    self.sequences.clone(),
                    context,
                ) {
                    self.drop_closed_pending_orders(&result.orders);
                }
            }
            return MatchBatch::default();
        }
        match MatchEngine::replay_with_resting(
            &resting_snapshots,
            &selected,
            &self.markets,
            self.sequences.clone(),
            context,
        ) {
            Ok(result) if !result.fills.is_empty() => MatchBatch {
                orders: selected,
                fills: result.fills,
            },
            Ok(result) => {
                self.drop_closed_pending_orders(&result.orders);
                MatchBatch::default()
            }
            Err(error) => {
                warn!(?error, "dropping invalid local clob proposal batch");
                MatchBatch::default()
            }
        }
    }

    fn sync_accepted_batch(
        &mut self,
        market: Market,
        sequence: u64,
        accepted_orders: Vec<OrderId>,
        order_updates: Vec<(OrderId, Option<Order>)>,
        nonce_updates: Vec<(Address, u64)>,
    ) {
        self.sequences.insert(market.id, sequence);
        self.markets.insert(market.id, market);

        let accepted = accepted_orders.into_iter().collect::<BTreeSet<_>>();
        self.pending_orders
            .retain(|tx| !accepted.contains(&OrderId(tx.digest())));

        for (order_id, update) in order_updates {
            match update {
                Some(order) if order.status.is_open() && order.remaining_base > 0 => {
                    self.active_orders.insert(order_id, order);
                }
                _ => {
                    self.active_orders.remove(&order_id);
                }
            }
        }
        for (account, nonce) in nonce_updates {
            if nonce > 0 {
                self.nonces.insert(account, nonce);
            }
        }
        self.drop_stale_pending_orders();
    }

    fn drop_closed_pending_orders(&mut self, order_updates: &BTreeMap<OrderId, Order>) {
        let closed = order_updates
            .iter()
            .filter_map(|(order_id, order)| {
                if order.status.is_open() && order.remaining_base > 0 {
                    None
                } else {
                    Some(*order_id)
                }
            })
            .collect::<BTreeSet<_>>();
        self.pending_orders
            .retain(|tx| !closed.contains(&OrderId(tx.digest())));
    }

    fn accept_order(&mut self, tx: Transaction) -> Result<(), ClobError> {
        tx.verify()?;
        let ClobOperation::PlaceOrder {
            market,
            price,
            base_quantity,
            ..
        } = &tx.payload.operation
        else {
            return Err(ClobError::InvalidOrder(
                "clob actor only accepts place-order intents",
            ));
        };
        if let Some(market_info) = self.markets.get(market) {
            validate_order(market_info, *price, *base_quantity)?;
        }
        let expected = self.expected_nonce_for_account(&tx.account_id);
        if tx.payload.nonce != expected {
            return Err(ClobError::NonceMismatch {
                account: Box::new(tx.account_id),
                expected,
                actual: tx.payload.nonce,
            });
        }
        let order_id = OrderId(tx.digest());
        if self
            .pending_orders
            .iter()
            .any(|pending| OrderId(pending.digest()) == order_id)
        {
            return Err(ClobError::InvalidOrder("duplicate pending order id"));
        }
        if self.pending_orders.len() >= MAX_PENDING_ORDERS {
            return Err(ClobError::InvalidOrder("pending order buffer is full"));
        }
        let account_pending = self
            .pending_orders
            .iter()
            .filter(|pending| pending.account_id == tx.account_id)
            .count();
        if account_pending >= MAX_PENDING_ORDERS_PER_ACCOUNT {
            return Err(ClobError::InvalidOrder(
                "account pending order limit reached",
            ));
        }
        if !self.nonce_account_admitted(&tx.account_id) {
            return Err(ClobError::NonceIndexFull);
        }
        self.pending_orders.push(tx);
        Ok(())
    }

    /// `account` is already in the nonce index, or the index still has room for it.
    fn nonce_account_admitted(&self, account: &Address) -> bool {
        if self.nonce_index.contains(account) || self.nonces.contains_key(account) {
            return true;
        }
        let mut reserved = 0usize;
        let mut seen = BTreeSet::new();
        for tx in &self.pending_orders {
            if self.nonce_index.contains(&tx.account_id) || self.nonces.contains_key(&tx.account_id)
            {
                continue;
            }
            if &tx.account_id == account {
                return true;
            }
            if seen.insert(&tx.account_id) {
                reserved += 1;
            }
        }
        self.nonce_index_occupied().saturating_add(reserved) < MAX_NONCE_ACCOUNTS
    }

    fn nonce_index_occupied(&self) -> usize {
        self.nonce_index.len().max(self.nonces.len())
    }

    fn proposal_orders(&mut self, committed_nonces: &BTreeMap<Address, u64>) -> Vec<Transaction> {
        let bases = self.nonces.clone();
        let mut expected_nonces = self.nonces.clone();
        let mut new_accounts = 0usize;
        let mut introduced = BTreeSet::new();
        let capacity = MAX_NONCE_ACCOUNTS.saturating_sub(self.nonce_index_occupied());
        let mut stale = BTreeSet::new();
        let mut orders = Vec::new();
        for tx in &self.pending_orders {
            let order_id = OrderId(tx.digest());
            let base = bases.get(&tx.account_id).copied().unwrap_or(0);
            let committed_base = committed_nonces.get(&tx.account_id).copied().unwrap_or(0);
            let expected = expected_nonces.entry(tx.account_id.clone()).or_default();
            match tx.payload.nonce.cmp(expected) {
                // A preview can move the nonce ahead of the committed book. Keep an
                // intent that is still valid there; drop it once this scan or the
                // committed nonce has moved past it.
                std::cmp::Ordering::Less => {
                    if *expected > base || tx.payload.nonce < committed_base {
                        stale.insert(order_id);
                    }
                }
                std::cmp::Ordering::Equal if self.can_locally_replay(tx) => {
                    let known = if self.nonce_index.is_empty() {
                        bases.contains_key(&tx.account_id) || introduced.contains(&tx.account_id)
                    } else {
                        self.nonce_index.contains(&tx.account_id)
                            || introduced.contains(&tx.account_id)
                    };
                    if !known && new_accounts >= capacity {
                        continue;
                    }
                    if !known {
                        new_accounts += 1;
                        introduced.insert(tx.account_id.clone());
                    }
                    orders.push(tx.clone());
                    if let Some(next) = expected.checked_add(1) {
                        *expected = next;
                    }
                }
                std::cmp::Ordering::Equal | std::cmp::Ordering::Greater => {}
            }
        }
        self.pending_orders
            .retain(|tx| !stale.contains(&OrderId(tx.digest())));
        orders
    }

    fn expected_nonce_for_account(&self, account: &Address) -> u64 {
        let mut expected = *self.nonces.get(account).unwrap_or(&0);
        for tx in &self.pending_orders {
            if &tx.account_id == account && tx.payload.nonce == expected {
                let Some(next) = expected.checked_add(1) else {
                    break;
                };
                expected = next;
            }
        }
        expected
    }

    fn can_locally_replay(&self, tx: &Transaction) -> bool {
        match &tx.payload.operation {
            ClobOperation::PlaceOrder { market, .. } => self.markets.contains_key(market),
            _ => false,
        }
    }

    fn sync_nonce_state(&mut self, account: Address, nonce: u64) {
        if nonce > 0 {
            self.nonces.insert(account, nonce);
        } else {
            self.nonces.remove(&account);
        }
        self.drop_stale_pending_orders();
    }

    fn drop_stale_pending_orders(&mut self) {
        self.pending_orders.retain(|tx| {
            self.nonces
                .get(&tx.account_id)
                .is_none_or(|expected| tx.payload.nonce >= *expected)
        });
    }
}

/// Fill counts for proposal selection.
///
/// Each call is the accepted prefix plus one candidate, or the accepted prefix again at the end.
/// The cursor commits an order once a later call keeps it, so a candidate verifies and matches once.
pub(crate) struct ProposalFillCount {
    resting: MatchCursor,
    committed: MatchCursor,
    committed_orders: Vec<Transaction>,
    speculative: Option<(Transaction, MatchCursor, usize)>,
}

impl ProposalFillCount {
    pub(crate) fn new(
        resting_orders: &[Order],
        markets: &BTreeMap<MarketId, Market>,
        sequences: BTreeMap<MarketId, u64>,
        context: RuntimeContext,
    ) -> Result<Self, ClobError> {
        let resting = MatchCursor::from_resting(resting_orders, markets, sequences, context)?;
        let committed = resting.clone();
        Ok(Self {
            resting,
            committed,
            committed_orders: Vec::new(),
            speculative: None,
        })
    }

    pub(crate) fn fill_count(&mut self, batch: &[Transaction]) -> Result<usize, ClobError> {
        if batch.is_empty() {
            return Ok(0);
        }

        if let Some((tx, cursor, fills)) = self.speculative.take() {
            let commit_at = self.committed_orders.len();
            let extends = batch.len() > commit_at
                && batch[..commit_at] == self.committed_orders[..]
                && batch[commit_at] == tx;
            if extends {
                self.committed = cursor;
                self.committed_orders.push(tx);
                if batch.len() == self.committed_orders.len() {
                    return Ok(fills);
                }
            }
        }

        if self.committed_orders.len() > batch.len()
            || batch[..self.committed_orders.len()] != self.committed_orders[..]
        {
            self.committed = self.resting.clone();
            self.committed_orders.clear();
        }

        let mut trial = self.committed.clone();
        for tx in &batch[self.committed_orders.len()..] {
            trial.push(tx)?;
        }
        trial.check_storage_limits()?;
        let fills = trial.fill_len();
        if batch.len() == self.committed_orders.len() + 1 {
            self.speculative = Some((batch[batch.len() - 1].clone(), trial, fills));
        }
        Ok(fills)
    }
}

/// Pick a nonce-valid subset that matches and fits in one batch.
///
/// A full pending set above the order cap used to make every proposal empty. Non-filling
/// orders do not consume the last free slot while later orders remain, so a crossing order
/// from another account can still be included.
pub(crate) fn select_bounded_orders(
    orders: &[Transaction],
    mut fill_count: impl FnMut(&[Transaction]) -> Result<usize, ClobError>,
    max_orders: usize,
    max_fills: usize,
) -> Vec<Transaction> {
    if max_orders == 0 || orders.is_empty() {
        return Vec::new();
    }
    let mut remaining: Vec<Transaction> = orders.to_vec();
    while !remaining.is_empty() {
        let mut chosen = Vec::new();
        // Fill count of `chosen`. The trial callback already produced it when that prefix was accepted.
        let mut chosen_fills = 0;
        let mut blocked = BTreeSet::new();
        let mut deferred_accounts = BTreeSet::new();
        let mut next_nonce = BTreeMap::new();
        let mut deferred = Vec::new();
        for (index, tx) in remaining.iter().enumerate() {
            if blocked.contains(&tx.account_id) {
                continue;
            }
            if deferred_accounts.contains(&tx.account_id) {
                deferred.push(tx.clone());
                continue;
            }
            if next_nonce
                .get(&tx.account_id)
                .is_some_and(|expected| tx.payload.nonce != *expected)
            {
                blocked.insert(tx.account_id.clone());
                continue;
            }
            if chosen.len() == max_orders {
                if next_nonce.contains_key(&tx.account_id) {
                    blocked.insert(tx.account_id.clone());
                } else {
                    deferred_accounts.insert(tx.account_id.clone());
                    deferred.push(tx.clone());
                }
                continue;
            }
            let mut trial = chosen.clone();
            trial.push(tx.clone());
            let fills = match fill_count(&trial) {
                Ok(fills) if fills <= max_fills => fills,
                Ok(_) | Err(_) => {
                    blocked.insert(tx.account_id.clone());
                    continue;
                }
            };
            let later_orders = index + 1 < remaining.len();
            if fills == chosen_fills
                && chosen.len() + 1 == max_orders
                && (later_orders || chosen_fills == 0)
            {
                if next_nonce.contains_key(&tx.account_id) {
                    blocked.insert(tx.account_id.clone());
                } else {
                    deferred_accounts.insert(tx.account_id.clone());
                    deferred.push(tx.clone());
                }
                continue;
            }
            chosen = trial;
            chosen_fills = fills;
            match tx.payload.nonce.checked_add(1) {
                Some(next) => {
                    next_nonce.insert(tx.account_id.clone(), next);
                }
                None => {
                    blocked.insert(tx.account_id.clone());
                }
            }
        }
        if let Ok(fills) = fill_count(&chosen) {
            if fills > 0 && fills <= max_fills && chosen.len() <= max_orders {
                return chosen;
            }
        }
        // Before discarding the non-filling prefix, check whether a deferred
        // account's later nonce crosses an order sitting in `chosen` within
        // `max_orders` (preserving contiguous nonces for both accounts).
        if !chosen.is_empty() && !deferred.is_empty() {
            if let Some(matched) = find_chosen_deferred_match(
                &chosen,
                &deferred,
                &mut fill_count,
                max_orders,
                max_fills,
            ) {
                return matched;
            }
        }
        // If non-filling orders filled the batch budget without matching, retry
        // on the deferred tail so later crossing pairs are not starved.
        if chosen.is_empty() || deferred.len() >= remaining.len() {
            break;
        }
        remaining = deferred;
    }
    Vec::new()
}

const MAX_CROSS_PREFIX_TRIALS: usize = 64;

type AccountCrossPrefixes = BTreeMap<Address, Vec<(usize, u128)>>;

fn find_chosen_deferred_match(
    chosen: &[Transaction],
    deferred: &[Transaction],
    fill_count: &mut impl FnMut(&[Transaction]) -> Result<usize, ClobError>,
    max_orders: usize,
    max_fills: usize,
) -> Option<Vec<Transaction>> {
    let mut chosen_by_account: BTreeMap<Address, Vec<Transaction>> = BTreeMap::new();
    // Per (market, side, account), keep only Pareto-improving (prefix_len, price)
    // points so matching always uses the shortest contiguous chosen prefix.
    let mut chosen_prefixes: BTreeMap<(MarketId, Side), AccountCrossPrefixes> = BTreeMap::new();
    for tx in chosen {
        let chain = chosen_by_account.entry(tx.account_id.clone()).or_default();
        chain.push(tx.clone());
        let prefix_len = chain.len();
        if let ClobOperation::PlaceOrder {
            market,
            side,
            price,
            ..
        } = tx.payload.operation
        {
            let entries = chosen_prefixes
                .entry((market, side))
                .or_default()
                .entry(tx.account_id.clone())
                .or_default();
            let improves = match entries.last() {
                None => true,
                Some(&(_, best)) => match side {
                    Side::Bid => price > best,
                    Side::Ask => price < best,
                },
            };
            if improves {
                entries.push((prefix_len, price));
            }
        }
    }
    if chosen_prefixes.is_empty() {
        return None;
    }

    let mut deferred_by_account: BTreeMap<Address, Vec<Transaction>> = BTreeMap::new();
    let mut deferred_stopped: BTreeSet<Address> = BTreeSet::new();
    for tx in deferred {
        if deferred_stopped.contains(&tx.account_id) {
            continue;
        }
        let chain = deferred_by_account
            .entry(tx.account_id.clone())
            .or_default();
        if let Some(prev) = chain.last() {
            if prev.payload.nonce.checked_add(1) != Some(tx.payload.nonce) {
                deferred_stopped.insert(tx.account_id.clone());
                continue;
            }
        }
        if chain.len() + 1 >= max_orders {
            deferred_stopped.insert(tx.account_id.clone());
            continue;
        }
        chain.push(tx.clone());
    }

    let mut trials = 0usize;
    for d_chain in deferred_by_account.values() {
        for (j, d_tx) in d_chain.iter().enumerate() {
            let ClobOperation::PlaceOrder {
                market,
                side,
                price,
                ..
            } = d_tx.payload.operation
            else {
                continue;
            };
            let Some(counterparties) = chosen_prefixes.get(&(market, side.opposite())) else {
                continue;
            };
            let d_prefix = &d_chain[..=j];
            for (acct_c, prefixes) in counterparties {
                let Some(&(c_prefix_len, _)) = prefixes
                    .iter()
                    .find(|&&(_, maker_price)| side.crosses(price, maker_price))
                else {
                    continue;
                };
                if c_prefix_len + d_prefix.len() > max_orders {
                    continue;
                }
                let Some(c_chain) = chosen_by_account.get(acct_c) else {
                    continue;
                };
                let c_prefix = &c_chain[..c_prefix_len];
                for (first, second) in [(c_prefix, d_prefix), (d_prefix, c_prefix)] {
                    if trials >= MAX_CROSS_PREFIX_TRIALS {
                        return None;
                    }
                    trials += 1;
                    let mut trial = Vec::with_capacity(first.len() + second.len());
                    trial.extend_from_slice(first);
                    trial.extend_from_slice(second);
                    if let Ok(fills) = fill_count(&trial) {
                        if fills > 0 && fills <= max_fills {
                            return Some(trial);
                        }
                    }
                }
            }
        }
    }
    None
}
