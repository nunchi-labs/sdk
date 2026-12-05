//! In-memory indexer for coins-chain consensus artifacts.
//!
//! The API mirrors Constantinople's binary indexer shape so configured nodes can upload
//! encoded consensus artifacts and browsers or tooling can fetch the same
//! encoded bytes for local verification.

use axum::{
    body::Bytes,
    extract::{ws::WebSocketUpgrade, DefaultBodyLimit, Path, State as AxumState},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use commonware_codec::{Decode, DecodeExt, Encode, EncodeSize, FixedSize, Write};
use commonware_consensus::{
    types::{Epoch, Round, View},
    Epochable, Viewable,
};
use commonware_cryptography::{
    bls12381::{
        dkg::feldman_desmedt::Output,
        primitives::{sharing::ModeVersion, variant::MinSig},
    },
    sha256::Digest,
    Digestible,
};
use commonware_formatting::{from_hex, hex};
use commonware_parallel::Sequential;
use commonware_utils::union;
use futures::{SinkExt, StreamExt};
use nunchi_coins_chain::{
    Block, Finalized, Identity, Notarized, PublicKey, Scheme, Seed, MAX_SUPPORTED_MODE, NAMESPACE,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    num::NonZeroU32,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{
    broadcast::{self, error::RecvError},
    Semaphore,
};
use tower_http::{
    cors::CorsLayer,
    services::{ServeDir, ServeFile},
};
use tracing::warn;

pub const LATEST: &str = "latest";
/// Largest consensus upload accepted by the indexer HTTP routes.
///
/// This matches the coins-chain spool `max_payload_bytes`. Axum's default
/// `Bytes` limit is 2 MiB, which rejects artifacts the node is allowed to send.
pub const MAX_UPLOAD_BODY_BYTES: usize = 16 * 1024 * 1024;
const DKG_OUTPUT_STATE_FILE: &str = "dkg-output.latest";
const DKG_OUTPUT_STATE_MAGIC: [u8; 4] = *b"DKG2";
const UPLOAD_PENDING: &str = "upload pending";
const CONFLICT_SEED: &str = "conflicting seed";
const CONFLICT_NOTARIZATION: &str = "conflicting notarization";
const CONFLICT_FINALIZATION: &str = "conflicting finalization";
const CONSENSUS_BROADCAST_CAPACITY: usize = 256;
const MAX_WS_CONNECTIONS: usize = 256;
const MAX_CONCURRENT_VERIFICATIONS: usize = 32;
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);

type BlockCfg = (NonZeroU32, ());
type DkgOutputCfg = (NonZeroU32, ModeVersion);
pub type DkgOutput = Output<MinSig, PublicKey>;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct ArtifactKey {
    epoch: Epoch,
    view: View,
}

#[repr(u8)]
pub enum Kind {
    Seed = 0,
    Notarization = 1,
    Finalization = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedDkgOutput {
    pub epoch: Epoch,
    pub output: DkgOutput,
    pub carried_forward: bool,
}

pub struct Store {
    seeds: BTreeMap<Round, Seed>,
    notarizations: BTreeMap<ArtifactKey, Notarized>,
    finalizations: BTreeMap<ArtifactKey, Finalized>,
    seed_uploads: BTreeSet<Round>,
    notarization_uploads: BTreeSet<ArtifactKey>,
    finalization_uploads: BTreeSet<ArtifactKey>,
    finalized_height_to_key: BTreeMap<u64, ArtifactKey>,
    blocks_by_digest: BTreeMap<Digest, Block>,
    max_observed_epoch: Epoch,
    verifier: VerifierState,
}

impl Store {
    fn new(
        initial_epoch: Epoch,
        initial_scheme: Scheme,
        initial_output: Option<DkgOutput>,
        carried_forward: bool,
    ) -> Self {
        Self {
            seeds: BTreeMap::new(),
            notarizations: BTreeMap::new(),
            finalizations: BTreeMap::new(),
            seed_uploads: BTreeSet::new(),
            notarization_uploads: BTreeSet::new(),
            finalization_uploads: BTreeSet::new(),
            finalized_height_to_key: BTreeMap::new(),
            blocks_by_digest: BTreeMap::new(),
            max_observed_epoch: initial_epoch,
            verifier: VerifierState::new(
                initial_epoch,
                initial_scheme,
                initial_output,
                carried_forward,
            ),
        }
    }
}

struct VerifierState {
    scheme: Scheme,
    latest_epoch: Epoch,
    output: Option<DkgOutput>,
    // True when `output` was carried forward unchanged from an earlier epoch
    // into `latest_epoch`, allowing a distinct reshared output for `latest_epoch`
    // to replace it even after restart.
    carried_forward: bool,
}

impl VerifierState {
    fn new(
        initial_epoch: Epoch,
        initial_scheme: Scheme,
        output: Option<DkgOutput>,
        carried_forward: bool,
    ) -> Self {
        Self {
            scheme: initial_scheme,
            latest_epoch: initial_epoch,
            carried_forward: carried_forward && output.is_some(),
            output,
        }
    }

    fn scheme(&self, _: Epoch) -> Scheme {
        self.scheme.clone()
    }

    fn install_output(
        &mut self,
        epoch: Epoch,
        output: DkgOutput,
        max_observed_epoch: Epoch,
    ) -> Result<Option<bool>, &'static str> {
        if output.public().public() != self.scheme.identity() {
            return Err("DKG output changed the threshold identity");
        }
        // Only accept DKG checkpoints for epochs already authenticated by a
        // threshold-signed consensus artifact (seed, notarization, or finalization).
        if epoch > max_observed_epoch {
            return Err("DKG output epoch is ahead of observed chain epochs");
        }
        if epoch < self.latest_epoch {
            return Ok(None);
        }
        if epoch == self.latest_epoch {
            if self.output.as_ref() == Some(&output) {
                return Ok(None);
            }
            if self.output.is_some() && !self.carried_forward {
                return Err("conflicting DKG output for current epoch");
            }
            self.output = Some(output);
            self.carried_forward = false;
            return Ok(Some(false));
        }

        // Advancing into a newer observed epoch with the identical prior output
        // may be either a carry-forward after a failed transition or a replay of
        // the public previous output. Advance and persist `latest_epoch`, but
        // keep `carried_forward = true` so a distinct reshared output for this
        // epoch is not locked out.
        let carried_forward = self.output.as_ref() == Some(&output);
        self.output = Some(output);
        self.latest_epoch = epoch;
        self.carried_forward = carried_forward;
        Ok(Some(carried_forward))
    }
}

#[derive(Clone)]
pub struct Indexer {
    participants: NonZeroU32,
    dkg_output_state_dir: Option<PathBuf>,
    persist_lock: Arc<Mutex<()>>,
    store: Arc<RwLock<Store>>,
    consensus_tx: broadcast::Sender<Bytes>,
    summary_tx: broadcast::Sender<SummaryEvent>,
    ws_slots: Arc<Semaphore>,
    verify_slots: Arc<Semaphore>,
}

impl Indexer {
    pub fn new(identity: Identity, participants: NonZeroU32) -> Self {
        let namespace = union(NAMESPACE, b"_CONSENSUS");
        let scheme = Scheme::certificate_verifier(&namespace, identity);
        Self::from_scheme(participants, Epoch::zero(), scheme, None, false)
    }

    pub fn new_from_output(output: DkgOutput, participants: NonZeroU32) -> Self {
        Self::new_from_output_at(Epoch::zero(), output, participants)
    }

    pub fn new_from_output_at(epoch: Epoch, output: DkgOutput, participants: NonZeroU32) -> Self {
        let namespace = union(NAMESPACE, b"_CONSENSUS");
        let scheme = Scheme::certificate_verifier(&namespace, *output.public().public());
        Self::from_scheme(participants, epoch, scheme, Some(output), false)
    }

    pub fn new_from_persisted(state: PersistedDkgOutput, participants: NonZeroU32) -> Self {
        let namespace = union(NAMESPACE, b"_CONSENSUS");
        let scheme = Scheme::certificate_verifier(&namespace, *state.output.public().public());
        Self::from_scheme(
            participants,
            state.epoch,
            scheme,
            Some(state.output),
            state.carried_forward,
        )
    }

    fn from_scheme(
        participants: NonZeroU32,
        initial_epoch: Epoch,
        scheme: Scheme,
        output: Option<DkgOutput>,
        carried_forward: bool,
    ) -> Self {
        let (consensus_tx, _) = broadcast::channel(CONSENSUS_BROADCAST_CAPACITY);
        let (summary_tx, _) = broadcast::channel(CONSENSUS_BROADCAST_CAPACITY);
        Self {
            participants,
            dkg_output_state_dir: None,
            persist_lock: Arc::new(Mutex::new(())),
            store: Arc::new(RwLock::new(Store::new(
                initial_epoch,
                scheme,
                output,
                carried_forward,
            ))),
            consensus_tx,
            summary_tx,
            ws_slots: Arc::new(Semaphore::new(MAX_WS_CONNECTIONS)),
            verify_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_VERIFICATIONS)),
        }
    }

    pub fn with_dkg_output_state_dir(mut self, path: PathBuf) -> Self {
        self.dkg_output_state_dir = Some(path);
        self
    }

    fn block_cfg(&self) -> BlockCfg {
        (self.participants, ())
    }

    fn dkg_output_cfg(&self) -> DkgOutputCfg {
        (self.participants, MAX_SUPPORTED_MODE)
    }

    pub fn submit_dkg_output(&self, epoch: Epoch, output: DkgOutput) -> Result<(), &'static str> {
        let installed_carried_forward = {
            let mut store = self.store.write().unwrap();
            let observed = store.max_observed_epoch;
            store
                .verifier
                .install_output(epoch, output.clone(), observed)?
        };
        if let Some(carried_forward) = installed_carried_forward {
            if let Some(path) = &self.dkg_output_state_dir {
                let _guard = self.persist_lock.lock().unwrap();
                let is_current = {
                    let store = self.store.read().unwrap();
                    store.verifier.latest_epoch == epoch
                        && store.verifier.carried_forward == carried_forward
                        && store.verifier.output.as_ref() == Some(&output)
                };
                if is_current {
                    if let Err(error) = persist_dkg_output(path, epoch, carried_forward, &output) {
                        warn!(%epoch, %error, "failed to persist DKG output");
                    }
                }
            }
        }
        Ok(())
    }

    pub fn submit_seed(&self, seed: Seed) -> Result<(), &'static str> {
        let round = seed.round();
        let view = seed.view();
        let scheme = {
            let store = self.store.read().unwrap();
            if let Some(outcome) = stored_outcome(store.seeds.get(&round), &seed, CONFLICT_SEED) {
                return outcome;
            }
            store.verifier.scheme(seed.epoch())
        };
        // Verify before taking any in-flight slot so forged artifacts cannot lock out honest nodes.
        if !seed.verify(&scheme) {
            return Err("invalid seed signature");
        }

        let mut store = self.store.write().unwrap();
        if let Some(outcome) = stored_outcome(store.seeds.get(&round), &seed, CONFLICT_SEED) {
            return outcome;
        }
        if !store.seed_uploads.insert(round) {
            return Err(UPLOAD_PENDING);
        }
        store.seed_uploads.remove(&round);
        if seed.epoch() > store.max_observed_epoch {
            store.max_observed_epoch = seed.epoch();
        }
        store.seeds.insert(round, seed.clone());

        let mut data = vec![0u8; u8::SIZE + seed.encode_size()];
        data[0] = Kind::Seed as u8;
        seed.write(&mut data[1..].as_mut());
        let _ = self.consensus_tx.send(Bytes::from(data));
        let _ = self.summary_tx.send(SummaryEvent {
            kind: "seed",
            view: Some(view.get()),
            height: None,
            digest: None,
            transaction_count: None,
            block_timestamp: None,
            observed_at: now_ms(),
        });
        Ok(())
    }

    pub fn get_seed(&self, query: &str) -> Option<Seed> {
        let store = self.store.read().unwrap();
        if query == LATEST {
            store.seeds.last_key_value().map(|(_, seed)| seed.clone())
        } else {
            let view = parse_index(query)?;
            store
                .seeds
                .iter()
                .rev()
                .find(|(round, _)| round.view() == View::new(view))
                .map(|(_, seed)| seed.clone())
        }
    }

    pub fn submit_notarization(&self, notarized: Notarized) -> Result<(), &'static str> {
        let view = notarized.proof.view();
        let epoch = notarized.proof.epoch();
        if notarized.block.header.context.round.epoch() != epoch {
            return Err("block epoch does not match proof epoch");
        }
        let key = ArtifactKey { epoch, view };
        let scheme = {
            let store = self.store.read().unwrap();
            if let Some(outcome) = stored_outcome(
                store.notarizations.get(&key),
                &notarized,
                CONFLICT_NOTARIZATION,
            ) {
                return outcome;
            }
            store.verifier.scheme(epoch)
        };
        if !notarized.verify(&scheme, &Sequential) {
            return Err("invalid notarization signature");
        }

        let mut store = self.store.write().unwrap();
        if let Some(outcome) = stored_outcome(
            store.notarizations.get(&key),
            &notarized,
            CONFLICT_NOTARIZATION,
        ) {
            return outcome;
        }
        if !store.notarization_uploads.insert(key) {
            return Err(UPLOAD_PENDING);
        }
        store.notarization_uploads.remove(&key);
        if epoch > store.max_observed_epoch {
            store.max_observed_epoch = epoch;
        }
        store
            .blocks_by_digest
            .insert(notarized.block.digest(), notarized.block.clone());
        store.notarizations.insert(key, notarized.clone());

        let mut data = vec![0u8; u8::SIZE + notarized.encode_size()];
        data[0] = Kind::Notarization as u8;
        notarized.write(&mut data[1..].as_mut());
        let _ = self.consensus_tx.send(Bytes::from(data));
        let _ = self
            .summary_tx
            .send(SummaryEvent::from_notarized("notarization", &notarized));
        Ok(())
    }

    pub fn get_notarization(&self, query: &str) -> Option<Notarized> {
        let store = self.store.read().unwrap();
        if query == LATEST {
            store
                .notarizations
                .last_key_value()
                .map(|(_, notarized)| notarized.clone())
        } else {
            let view = parse_index(query)?;
            store
                .notarizations
                .iter()
                .rev()
                .find(|(key, _)| key.view == View::new(view))
                .map(|(_, notarized)| notarized.clone())
        }
    }

    pub fn submit_finalization(&self, finalized: Finalized) -> Result<(), &'static str> {
        let view = finalized.proof.view();
        let epoch = finalized.proof.epoch();
        if finalized.block.header.context.round.epoch() != epoch {
            return Err("block epoch does not match proof epoch");
        }
        let key = ArtifactKey { epoch, view };
        let scheme = {
            let store = self.store.read().unwrap();
            if let Some(outcome) = stored_outcome(
                store.finalizations.get(&key),
                &finalized,
                CONFLICT_FINALIZATION,
            ) {
                return outcome;
            }
            store.verifier.scheme(epoch)
        };
        if !finalized.verify(&scheme, &Sequential) {
            return Err("invalid finalization signature");
        }

        let mut store = self.store.write().unwrap();
        if let Some(outcome) = stored_outcome(
            store.finalizations.get(&key),
            &finalized,
            CONFLICT_FINALIZATION,
        ) {
            return outcome;
        }
        if !store.finalization_uploads.insert(key) {
            return Err(UPLOAD_PENDING);
        }
        store.finalization_uploads.remove(&key);
        if epoch > store.max_observed_epoch {
            store.max_observed_epoch = epoch;
        }
        store
            .blocks_by_digest
            .insert(finalized.block.digest(), finalized.block.clone());
        store.finalizations.insert(key, finalized.clone());
        store
            .finalized_height_to_key
            .insert(finalized.block.header.height.get(), key);
        let mut data = vec![0u8; u8::SIZE + finalized.encode_size()];
        data[0] = Kind::Finalization as u8;
        finalized.write(&mut data[1..].as_mut());
        let _ = self.consensus_tx.send(Bytes::from(data));
        let _ = self
            .summary_tx
            .send(SummaryEvent::from_finalized("finalization", &finalized));
        Ok(())
    }

    pub fn get_finalization(&self, query: &str) -> Option<Finalized> {
        let store = self.store.read().unwrap();
        if query == LATEST {
            store
                .finalizations
                .last_key_value()
                .map(|(_, finalized)| finalized.clone())
        } else {
            let view = parse_index(query)?;
            store
                .finalizations
                .iter()
                .rev()
                .find(|(key, _)| key.view == View::new(view))
                .map(|(_, finalized)| finalized.clone())
        }
    }

    pub fn get_block(&self, query: &str) -> Option<BlockResult> {
        let store = self.store.read().unwrap();
        if query == LATEST {
            return store
                .finalizations
                .last_key_value()
                .map(|(_, finalized)| BlockResult::Finalized(finalized.clone()));
        }

        let raw = from_hex(query)?;
        if raw.len() == u64::SIZE {
            let height = u64::decode(raw).ok()?;
            store.finalized_height_to_key.get(&height).and_then(|key| {
                store
                    .finalizations
                    .get(key)
                    .map(|finalized| BlockResult::Finalized(finalized.clone()))
            })
        } else if raw.len() == Digest::SIZE {
            let digest = Digest::decode(raw).ok()?;
            store
                .blocks_by_digest
                .get(&digest)
                .map(|block| BlockResult::Block(block.clone()))
        } else {
            None
        }
    }

    pub fn consensus_subscriber(&self) -> broadcast::Receiver<Bytes> {
        self.consensus_tx.subscribe()
    }

    pub fn summary_subscriber(&self) -> broadcast::Receiver<SummaryEvent> {
        self.summary_tx.subscribe()
    }

    pub fn latest_summary(&self) -> Option<SummaryEvent> {
        let store = self.store.read().unwrap();
        store
            .finalizations
            .last_key_value()
            .map(|(_, finalized)| SummaryEvent::from_finalized("finalization", finalized))
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SummaryEvent {
    kind: &'static str,
    view: Option<u64>,
    height: Option<u64>,
    digest: Option<String>,
    transaction_count: Option<usize>,
    block_timestamp: Option<u64>,
    observed_at: u64,
}

impl SummaryEvent {
    fn from_notarized(kind: &'static str, notarized: &Notarized) -> Self {
        Self {
            kind,
            view: Some(notarized.proof.view().get()),
            height: Some(notarized.block.header.height.get()),
            digest: Some(hex(notarized.block.digest().as_ref())),
            transaction_count: Some(notarized.block.transactions.len()),
            block_timestamp: Some(notarized.block.header.timestamp),
            observed_at: now_ms(),
        }
    }

    fn from_finalized(kind: &'static str, finalized: &Finalized) -> Self {
        Self {
            kind,
            view: Some(finalized.proof.view().get()),
            height: Some(finalized.block.header.height.get()),
            digest: Some(hex(finalized.block.digest().as_ref())),
            transaction_count: Some(finalized.block.transactions.len()),
            block_timestamp: Some(finalized.block.header.timestamp),
            observed_at: now_ms(),
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum BlockResult {
    Block(Block),
    Finalized(Finalized),
}

pub struct Api {
    indexer: Arc<Indexer>,
}

impl Api {
    pub fn new(indexer: Arc<Indexer>) -> Self {
        Self { indexer }
    }

    pub fn router(self) -> Router {
        self.api_router()
    }

    pub fn router_with_frontend(self, frontend_dir: Option<PathBuf>) -> Router {
        let router = self.api_router();
        let Some(frontend_dir) = frontend_dir else {
            return router;
        };
        let index = frontend_dir.join("index.html");
        router.fallback_service(ServeDir::new(frontend_dir).fallback(ServeFile::new(index)))
    }

    fn api_router(self) -> Router {
        Router::new()
            .route("/health", get(health_check))
            .route("/seed", post(seed_upload))
            .route("/seed/{query}", get(seed_get))
            .route("/notarization", post(notarization_upload))
            .route("/notarization/{query}", get(notarization_get))
            .route("/finalization", post(finalization_upload))
            .route("/finalization/{query}", get(finalization_get))
            .route("/block/{query}", get(block_get))
            .route("/dkg-output/{epoch}", post(dkg_output_upload))
            .route("/consensus/ws", get(consensus_ws))
            .route("/consensus/summary/latest", get(consensus_summary_latest))
            .route("/consensus/summary/ws", get(consensus_summary_ws))
            .layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES))
            .layer(CorsLayer::permissive())
            .with_state(self.indexer)
    }
}

async fn health_check() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn seed_upload(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    body: Bytes,
) -> impl IntoResponse {
    let Ok(permit) = indexer.verify_slots.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS;
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Ok(seed) = Seed::decode(body) else {
            return StatusCode::BAD_REQUEST;
        };
        upload_status(indexer.submit_seed(seed))
    })
    .await
    {
        Ok(status) => status,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn seed_get(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    Path(query): Path<String>,
) -> impl IntoResponse {
    match indexer.get_seed(&query) {
        Some(seed) => (StatusCode::OK, seed.encode().to_vec()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn notarization_upload(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    body: Bytes,
) -> impl IntoResponse {
    let Ok(permit) = indexer.verify_slots.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS;
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Ok(notarized) = Notarized::decode_cfg(body, &indexer.block_cfg()) else {
            return StatusCode::BAD_REQUEST;
        };
        upload_status(indexer.submit_notarization(notarized))
    })
    .await
    {
        Ok(status) => status,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn notarization_get(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    Path(query): Path<String>,
) -> impl IntoResponse {
    match indexer.get_notarization(&query) {
        Some(notarized) => (StatusCode::OK, notarized.encode().to_vec()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn finalization_upload(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    body: Bytes,
) -> impl IntoResponse {
    let Ok(permit) = indexer.verify_slots.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS;
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Ok(finalized) = Finalized::decode_cfg(body, &indexer.block_cfg()) else {
            return StatusCode::BAD_REQUEST;
        };
        upload_status(indexer.submit_finalization(finalized))
    })
    .await
    {
        Ok(status) => status,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn finalization_get(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    Path(query): Path<String>,
) -> impl IntoResponse {
    match indexer.get_finalization(&query) {
        Some(finalized) => (StatusCode::OK, finalized.encode().to_vec()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn block_get(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    Path(query): Path<String>,
) -> impl IntoResponse {
    match indexer.get_block(&query) {
        Some(BlockResult::Block(block)) => {
            (StatusCode::OK, block.encode().to_vec()).into_response()
        }
        Some(BlockResult::Finalized(finalized)) => {
            (StatusCode::OK, finalized.encode().to_vec()).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn dkg_output_upload(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    Path(epoch): Path<u64>,
    body: Bytes,
) -> impl IntoResponse {
    let Ok(permit) = indexer.verify_slots.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS;
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match DkgOutput::decode_cfg(body, &indexer.dkg_output_cfg()) {
            Ok(output) => match indexer.submit_dkg_output(Epoch::new(epoch), output) {
                Ok(()) => StatusCode::OK,
                Err(_) => StatusCode::UNAUTHORIZED,
            },
            Err(_) => StatusCode::BAD_REQUEST,
        }
    })
    .await
    {
        Ok(status) => status,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn stored_outcome<T: Encode>(
    existing: Option<&T>,
    incoming: &T,
    conflict: &'static str,
) -> Option<Result<(), &'static str>> {
    existing.map(|existing| {
        if existing.encode().as_ref() == incoming.encode().as_ref() {
            Ok(())
        } else {
            Err(conflict)
        }
    })
}

fn upload_status(result: Result<(), &'static str>) -> StatusCode {
    match result {
        Ok(()) => StatusCode::OK,
        Err(UPLOAD_PENDING) => StatusCode::SERVICE_UNAVAILABLE,
        Err(CONFLICT_SEED | CONFLICT_NOTARIZATION | CONFLICT_FINALIZATION) => StatusCode::CONFLICT,
        Err(_) => StatusCode::UNAUTHORIZED,
    }
}

async fn consensus_ws(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let Ok(permit) = indexer.ws_slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.on_upgrade(move |socket| handle_consensus_ws(socket, indexer, permit))
        .into_response()
}

async fn consensus_summary_ws(
    AxumState(indexer): AxumState<Arc<Indexer>>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let Ok(permit) = indexer.ws_slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.on_upgrade(move |socket| handle_consensus_summary_ws(socket, indexer, permit))
        .into_response()
}

async fn consensus_summary_latest(
    AxumState(indexer): AxumState<Arc<Indexer>>,
) -> impl IntoResponse {
    match indexer.latest_summary() {
        Some(event) => Json(event).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_consensus_ws(
    socket: axum::extract::ws::WebSocket,
    indexer: Arc<Indexer>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let (mut sender, mut receiver) = socket.split();
    let mut consensus = indexer.consensus_subscriber();

    loop {
        tokio::select! {
            incoming = receiver.next() => {
                if !forward_socket_control(&mut sender, incoming).await {
                    break;
                }
            }
            message = consensus.recv() => {
                match message {
                    Ok(data) => {
                        let sent = tokio::time::timeout(
                            WS_SEND_TIMEOUT,
                            sender.send(axum::extract::ws::Message::Binary(data)),
                        )
                        .await;
                        if !matches!(sent, Ok(Ok(()))) {
                            break;
                        }
                    }
                    // A lagged broadcast skipped artifacts. Close so the client
                    // reconnects instead of treating the stream as gapless.
                    Err(RecvError::Lagged(skipped)) => {
                        warn!(skipped, "consensus websocket lagged");
                        let _ = tokio::time::timeout(
                            WS_SEND_TIMEOUT,
                            sender.send(axum::extract::ws::Message::Close(None)),
                        )
                        .await;
                        break;
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn handle_consensus_summary_ws(
    socket: axum::extract::ws::WebSocket,
    indexer: Arc<Indexer>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let (mut sender, mut receiver) = socket.split();
    let mut consensus = indexer.summary_subscriber();

    loop {
        tokio::select! {
            incoming = receiver.next() => {
                if !forward_socket_control(&mut sender, incoming).await {
                    break;
                }
            }
            message = consensus.recv() => {
                match message {
                    Ok(event) => {
                        let Ok(data) = serde_json::to_string(&event) else {
                            continue;
                        };
                        let sent = tokio::time::timeout(
                            WS_SEND_TIMEOUT,
                            sender.send(axum::extract::ws::Message::Text(data.into())),
                        )
                        .await;
                        if !matches!(sent, Ok(Ok(()))) {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        warn!(skipped, "consensus summary websocket lagged");
                        let _ = tokio::time::timeout(
                            WS_SEND_TIMEOUT,
                            sender.send(axum::extract::ws::Message::Close(None)),
                        )
                        .await;
                        break;
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn forward_socket_control<S>(
    sender: &mut S,
    incoming: Option<Result<axum::extract::ws::Message, axum::Error>>,
) -> bool
where
    S: futures::Sink<axum::extract::ws::Message, Error = axum::Error> + Unpin,
{
    match incoming {
        Some(Ok(axum::extract::ws::Message::Ping(payload))) => sender
            .send(axum::extract::ws::Message::Pong(payload))
            .await
            .is_ok(),
        Some(Ok(axum::extract::ws::Message::Close(_))) | None | Some(Err(_)) => false,
        Some(Ok(_)) => true,
    }
}

fn parse_index(query: &str) -> Option<u64> {
    let raw = from_hex(query)?;
    if raw.len() != u64::SIZE {
        return None;
    }
    u64::decode(raw).ok()
}

pub fn load_dkg_output(
    path: &FsPath,
    participants: NonZeroU32,
) -> Result<Option<(Epoch, DkgOutput)>, Box<dyn std::error::Error>> {
    Ok(load_dkg_output_state(path, participants)?.map(|state| (state.epoch, state.output)))
}

pub fn load_dkg_output_state(
    path: &FsPath,
    participants: NonZeroU32,
) -> Result<Option<PersistedDkgOutput>, Box<dyn std::error::Error>> {
    let path = path.join(DKG_OUTPUT_STATE_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let (epoch_bytes, carried_forward, output_bytes) = if bytes.starts_with(&DKG_OUTPUT_STATE_MAGIC)
    {
        let header_len = DKG_OUTPUT_STATE_MAGIC.len() + u64::SIZE + 1;
        if bytes.len() < header_len {
            return Err("invalid DKG output state".into());
        }
        let carried_forward = match bytes[DKG_OUTPUT_STATE_MAGIC.len() + u64::SIZE] {
            0 => false,
            1 => true,
            _ => return Err("invalid DKG output state".into()),
        };
        (
            &bytes[DKG_OUTPUT_STATE_MAGIC.len()..DKG_OUTPUT_STATE_MAGIC.len() + u64::SIZE],
            carried_forward,
            &bytes[header_len..],
        )
    } else {
        if bytes.len() < u64::SIZE {
            return Err("invalid DKG output state".into());
        }
        (&bytes[..u64::SIZE], false, &bytes[u64::SIZE..])
    };
    let mut epoch = [0u8; u64::SIZE];
    epoch.copy_from_slice(epoch_bytes);
    let output = DkgOutput::decode_cfg(
        commonware_codec::Copying(output_bytes),
        &(participants, MAX_SUPPORTED_MODE),
    )
    .map_err(|_| "invalid DKG output state")?;
    Ok(Some(PersistedDkgOutput {
        epoch: Epoch::new(u64::from_be_bytes(epoch)),
        output,
        carried_forward,
    }))
}

fn persist_dkg_output(
    path: &FsPath,
    epoch: Epoch,
    carried_forward: bool,
    output: &DkgOutput,
) -> io::Result<()> {
    fs::create_dir_all(path)?;
    let file = path.join(DKG_OUTPUT_STATE_FILE);
    let tmp = path.join(format!(
        "{DKG_OUTPUT_STATE_FILE}.tmp.{}.{}",
        epoch.get(),
        std::process::id()
    ));
    let mut bytes =
        Vec::with_capacity(DKG_OUTPUT_STATE_MAGIC.len() + u64::SIZE + 1 + output.encode_size());
    bytes.extend_from_slice(&DKG_OUTPUT_STATE_MAGIC);
    bytes.extend_from_slice(&epoch.get().to_be_bytes());
    bytes.push(u8::from(carried_forward));
    bytes.extend_from_slice(output.encode().as_ref());
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, file)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::marshal::coding::types::{
        coding_config_for_participants, CodedBlock,
    };
    use commonware_consensus::simplex::{
        scheme::bls12381_threshold::vrf as bls12381_threshold,
        types::{
            Finalization as ConsensusFinalization, Finalize, Notarization as ConsensusNotarization,
            Notarize, Proposal,
        },
    };
    use commonware_consensus::types::Height;
    use commonware_cryptography::{
        bls12381::{dkg::feldman_desmedt::deal, primitives::sharing::Mode},
        certificate::mocks::Fixture,
        ed25519,
        sha256::Sha256,
        Committable, Hasher, Signer,
    };
    use commonware_storage::mmr::Location;
    use commonware_utils::{
        non_empty, ordered::Set, range::NonEmptyRange, test_rng, N3f1, TestRng, NZU32,
    };
    use nunchi_coins_chain::BLOCKS_PER_EPOCH;
    use nunchi_coins_chain::{dummy_genesis_parent, Context, Seedable, StateCommitment};

    fn schemes() -> Vec<Scheme> {
        let mut rng = test_rng();
        let namespace = union(NAMESPACE, b"_CONSENSUS");
        let Fixture { schemes, .. } =
            bls12381_threshold::fixture::<MinSig, _>(&mut rng, &namespace, 4);
        schemes
    }

    fn seed(schemes: &[Scheme], epoch: u64, view: u64) -> Seed {
        let round = Round::new(Epoch::new(epoch), View::new(view));
        let proposal = Proposal::new(
            round,
            View::zero(),
            Sha256::hash(&[round.encode().as_ref()]),
        );
        let notarizes = schemes
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal.clone()).expect("sign notarize"))
            .collect::<Vec<_>>();
        ConsensusNotarization::from_notarizes(
            &schemes[0],
            non_empty![@notarizes.iter()],
            &Sequential,
        )
        .expect("build notarization")
        .seed()
    }

    fn output(seed: u64) -> DkgOutput {
        let players = Set::from_iter_dedup(
            (0..4).map(|offset| ed25519::PrivateKey::from_seed(seed + offset).public_key()),
        );
        let mut rng = TestRng::new(seed);
        deal::<MinSig, _, N3f1>(&mut rng, Mode::NonZeroCounter, players)
            .expect("deal")
            .0
    }

    fn finalized(schemes: &[Scheme], epoch: u64, view: u64, height: u64) -> Finalized {
        let round = Round::new(Epoch::new(epoch), View::new(view));
        let block = Block::new(
            Context {
                round,
                leader: ed25519::PrivateKey::from_seed(100).public_key(),
                parent: (View::zero(), dummy_genesis_parent()),
            },
            Sha256::hash(&[b"parent"]),
            Height::new(height),
            1_000,
            Vec::new(),
            None,
            Default::default(),
            StateCommitment {
                root: Sha256::hash(&[b"state"]),
                range: NonEmptyRange::new(Location::new(1)..Location::new(2)).unwrap(),
            },
        );
        let commitment = futures::executor::block_on(CodedBlock::encode(
            commonware_cryptography::Digested::precomputed(block.clone(), block.digest()),
            coding_config_for_participants(4),
            &Sequential,
        ))
        .commitment();
        let proposal = Proposal::new(round, View::zero(), commitment);
        let finalizes = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).expect("sign finalize"))
            .collect::<Vec<_>>();
        Finalized::new(
            ConsensusFinalization::from_finalizes(
                &schemes[0],
                non_empty![@finalizes.iter()],
                &Sequential,
            )
            .expect("build finalization"),
            block,
        )
    }

    #[test]
    fn seeds_with_reused_views_are_indexed_by_round() {
        let schemes = schemes();
        let indexer = Indexer::new(*schemes[0].identity(), NZU32!(4));

        indexer.submit_seed(seed(&schemes, 0, 1)).unwrap();
        indexer.submit_seed(seed(&schemes, 1, 1)).unwrap();

        let store = indexer.store.read().unwrap();
        assert_eq!(store.seeds.len(), 2);
        assert!(store
            .seeds
            .contains_key(&Round::new(Epoch::zero(), View::new(1))));
        assert!(store
            .seeds
            .contains_key(&Round::new(Epoch::new(1), View::new(1))));
    }

    #[test]
    fn finalization_after_transition_does_not_wait_for_dkg_upload() {
        let schemes = schemes();
        let indexer = Indexer::new(*schemes[0].identity(), NZU32!(4));
        let finalized = finalized(&schemes, 1, 1, BLOCKS_PER_EPOCH.get() + 1);

        indexer.submit_finalization(finalized).unwrap();

        assert!(indexer.get_finalization(LATEST).is_some());
    }

    #[test]
    fn dkg_checkpoint_cannot_change_threshold_identity() {
        let initial = output(10);
        let replacement = output(20);
        assert_ne!(initial.public().public(), replacement.public().public());
        let indexer = Indexer::new_from_output(initial, NZU32!(4));

        let result = indexer.submit_dkg_output(Epoch::new(1), replacement);

        assert_eq!(result, Err("DKG output changed the threshold identity"));
        assert_eq!(
            indexer.store.read().unwrap().verifier.latest_epoch,
            Epoch::zero()
        );
    }

    #[test]
    fn stale_dkg_checkpoint_does_not_replace_persisted_latest() {
        let path = std::env::temp_dir().join(format!(
            "coins-indexer-dkg-checkpoint-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        let output0 = output_with_players(30, 100);
        let output1 = output_with_players(30, 200);
        let output2 = output_with_players(30, 300);
        let indexer =
            Indexer::new_from_output(output0, NZU32!(4)).with_dkg_output_state_dir(path.clone());

        indexer.store.write().unwrap().max_observed_epoch = Epoch::new(2);
        indexer
            .submit_dkg_output(Epoch::new(2), output2.clone())
            .unwrap();
        indexer.submit_dkg_output(Epoch::new(1), output1).unwrap();

        let (epoch, persisted) = load_dkg_output(&path, NZU32!(4))
            .unwrap()
            .expect("persisted checkpoint");
        assert_eq!(epoch, Epoch::new(2));
        assert_eq!(persisted, output2);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn pending_duplicate_finalization_is_retryable() {
        let schemes = schemes();
        let indexer = Indexer::new(*schemes[0].identity(), NZU32!(4));
        let finalized = finalized(&schemes, 0, 1, 1);
        let key = ArtifactKey {
            epoch: finalized.proof.epoch(),
            view: finalized.proof.view(),
        };
        indexer
            .store
            .write()
            .unwrap()
            .finalization_uploads
            .insert(key);

        let result = indexer.submit_finalization(finalized);

        assert_eq!(result, Err(UPLOAD_PENDING));
        assert_eq!(upload_status(result), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn identical_finalization_is_idempotent_and_a_different_one_conflicts() {
        let schemes = schemes();
        let indexer = Indexer::new(*schemes[0].identity(), NZU32!(4));
        let first = finalized(&schemes, 0, 1, 1);
        let again = finalized(&schemes, 0, 1, 1);
        let mut other = first.clone();
        other.block.0.header.timestamp += 1;
        assert_ne!(first.encode().as_ref(), other.encode().as_ref());

        indexer.submit_finalization(first).unwrap();
        assert_eq!(indexer.submit_finalization(again), Ok(()));
        assert_eq!(
            indexer.submit_finalization(other),
            Err(CONFLICT_FINALIZATION)
        );
        assert_eq!(
            upload_status(Err(CONFLICT_FINALIZATION)),
            StatusCode::CONFLICT
        );
        assert_eq!(indexer.store.read().unwrap().finalizations.len(), 1);
    }

    #[tokio::test]
    async fn summary_websocket_delivers_events_and_completes_client_close() {
        use futures::StreamExt;

        let schemes = schemes();
        let indexer = Arc::new(Indexer::new(*schemes[0].identity(), NZU32!(4)));
        let app = Api::new(Arc::clone(&indexer)).router();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (mut socket, _) =
            tokio_tungstenite::connect_async(format!("ws://{address}/consensus/summary/ws"))
                .await
                .expect("connect summary websocket");

        indexer.submit_seed(seed(&schemes, 0, 1)).unwrap();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(2), socket.next())
            .await
            .expect("timed out waiting for a summary event")
            .expect("websocket closed before a summary event")
            .expect("summary frame");
        let text = frame.to_text().expect("text summary");
        assert!(text.contains("\"kind\":\"seed\""), "{text}");

        let closed =
            tokio::time::timeout(std::time::Duration::from_secs(2), socket.close(None)).await;
        assert!(
            closed.is_ok(),
            "server did not finish the websocket close handshake"
        );
        server.abort();
    }

    #[test]
    fn custom_epoch_length_finalizations_key_by_proof_epoch_without_conflict() {
        let schemes = schemes();
        let indexer = Indexer::new(*schemes[0].identity(), NZU32!(4));
        // Both heights (1 and 10) fall inside the old hardcoded 200_000-block epoch 0,
        // and both reuse view 1 after an epoch transition.
        let epoch0 = finalized(&schemes, 0, 1, 1);
        let epoch1 = finalized(&schemes, 1, 1, 10);

        indexer.submit_finalization(epoch0).unwrap();
        indexer.submit_finalization(epoch1).unwrap();
        assert_eq!(indexer.store.read().unwrap().finalizations.len(), 2);
    }

    fn output_with_players(rng_seed: u64, player_seed: u64) -> DkgOutput {
        let players = Set::from_iter_dedup(
            (0..4).map(|offset| ed25519::PrivateKey::from_seed(player_seed + offset).public_key()),
        );
        let mut rng = TestRng::new(rng_seed);
        deal::<MinSig, _, N3f1>(&mut rng, Mode::NonZeroCounter, players)
            .expect("deal")
            .0
    }

    #[test]
    fn unobserved_future_dkg_output_epoch_cannot_lock_out_indexer() {
        let output0 = output_with_players(31, 100);
        let output1 = output_with_players(31, 200);
        let indexer = Indexer::new_from_output(output0, NZU32!(4));

        for future_epoch in [Epoch::new(1), Epoch::new(u64::MAX)] {
            let err = indexer
                .submit_dkg_output(future_epoch, output1.clone())
                .unwrap_err();
            assert_eq!(err, "DKG output epoch is ahead of observed chain epochs");
        }
        assert_eq!(
            indexer.store.read().unwrap().verifier.latest_epoch,
            Epoch::zero()
        );

        // Once epoch 1 is observed via a verified consensus artifact, a distinct epoch-1 output is accepted.
        indexer.store.write().unwrap().max_observed_epoch = Epoch::new(1);
        indexer.submit_dkg_output(Epoch::new(1), output1).unwrap();
        assert_eq!(
            indexer.store.read().unwrap().verifier.latest_epoch,
            Epoch::new(1)
        );
    }

    #[test]
    fn carried_forward_dkg_output_advances_epoch_without_locking_out_reshared_output() {
        let path =
            std::env::temp_dir().join(format!("coins-indexer-dkg-carry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        let output0 = output_with_players(40, 100);
        let output1 = output_with_players(40, 200);
        let output_conflict = output_with_players(40, 300);
        assert_eq!(output0.public().public(), output1.public().public());
        assert_eq!(output0.public().public(), output_conflict.public().public());
        assert_ne!(output0, output1);
        assert_ne!(output1, output_conflict);

        let indexer = Indexer::new_from_output(output0.clone(), NZU32!(4))
            .with_dkg_output_state_dir(path.clone());
        indexer.store.write().unwrap().max_observed_epoch = Epoch::new(1);

        // Uploading the prior output at a new observed epoch advances and
        // persists `latest_epoch`, marked `carried_forward = true`.
        indexer
            .submit_dkg_output(Epoch::new(1), output0.clone())
            .unwrap();
        // Repeated replay at epoch 1 is a no-op and keeps `carried_forward = true`.
        indexer
            .submit_dkg_output(Epoch::new(1), output0.clone())
            .unwrap();
        let persisted = load_dkg_output_state(&path, NZU32!(4))
            .unwrap()
            .expect("carried-forward epoch-1 checkpoint persisted");
        assert_eq!(persisted.epoch, Epoch::new(1));
        assert_eq!(persisted.output, output0);
        assert!(persisted.carried_forward);

        // Even after restart, a distinct reshared output for epoch 1 replaces
        // the carried-forward checkpoint and clears `carried_forward`.
        let restarted = Indexer::new_from_persisted(persisted, NZU32!(4))
            .with_dkg_output_state_dir(path.clone());
        restarted
            .submit_dkg_output(Epoch::new(1), output1.clone())
            .unwrap();
        let persisted_after = load_dkg_output_state(&path, NZU32!(4))
            .unwrap()
            .expect("reshared epoch-1 checkpoint persisted");
        assert_eq!(persisted_after.epoch, Epoch::new(1));
        assert_eq!(persisted_after.output, output1);
        assert!(!persisted_after.carried_forward);

        // Once a fresh reshared output is installed for epoch 1, conflicting
        // outputs (including replaying output0) are rejected.
        assert_eq!(
            restarted.submit_dkg_output(Epoch::new(1), output0),
            Err("conflicting DKG output for current epoch")
        );
        assert_eq!(
            restarted.submit_dkg_output(Epoch::new(1), output_conflict),
            Err("conflicting DKG output for current epoch")
        );
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn load_dkg_output_state_supports_legacy_format_and_rejects_corrupt_headers() {
        let path =
            std::env::temp_dir().join(format!("coins-indexer-dkg-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        let output0 = output_with_players(41, 100);

        // Legacy v1 format: [epoch_be][output]
        let mut legacy = 3u64.to_be_bytes().to_vec();
        legacy.extend_from_slice(output0.encode().as_ref());
        fs::write(path.join(DKG_OUTPUT_STATE_FILE), &legacy).unwrap();
        let loaded = load_dkg_output_state(&path, NZU32!(4))
            .unwrap()
            .expect("legacy state");
        assert_eq!(loaded.epoch, Epoch::new(3));
        assert_eq!(loaded.output, output0);
        assert!(!loaded.carried_forward);

        // Truncated v2 header
        fs::write(path.join(DKG_OUTPUT_STATE_FILE), DKG_OUTPUT_STATE_MAGIC).unwrap();
        assert!(load_dkg_output_state(&path, NZU32!(4)).is_err());

        // Invalid carried_forward byte in v2 header
        let mut bad_flag = DKG_OUTPUT_STATE_MAGIC.to_vec();
        bad_flag.extend_from_slice(&3u64.to_be_bytes());
        bad_flag.push(2);
        bad_flag.extend_from_slice(output0.encode().as_ref());
        fs::write(path.join(DKG_OUTPUT_STATE_FILE), &bad_flag).unwrap();
        assert!(load_dkg_output_state(&path, NZU32!(4)).is_err());

        let _ = fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn upload_verification_concurrency_is_bounded() {
        let schemes = schemes();
        let indexer = Arc::new(Indexer::new(*schemes[0].identity(), NZU32!(4)));
        let held = indexer
            .verify_slots
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_VERIFICATIONS as u32)
            .await
            .unwrap();

        assert_eq!(
            seed_upload(AxumState(Arc::clone(&indexer)), Bytes::new())
                .await
                .into_response()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            notarization_upload(AxumState(Arc::clone(&indexer)), Bytes::new())
                .await
                .into_response()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            finalization_upload(AxumState(Arc::clone(&indexer)), Bytes::new())
                .await
                .into_response()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            dkg_output_upload(AxumState(Arc::clone(&indexer)), Path(0), Bytes::new())
                .await
                .into_response()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        drop(held);
    }
}
