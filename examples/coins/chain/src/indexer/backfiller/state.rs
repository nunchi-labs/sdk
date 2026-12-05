use crate::{
    indexer::{
        metrics::{
            estimated_block_bytes, SharedCacheSource, SharedRetentionReason, SharedStateSnapshot,
        },
        IndexerMetrics,
    },
    Block, Finalized,
};
use bytes::BufMut;
use commonware_codec::Buf;
use commonware_codec::{self, EncodeSize, FixedSize, Read, Write};
use commonware_cryptography::{sha256::Digest, Digestible};
use commonware_utils::{sync::Mutex, PrioritySet};
use std::{collections::BTreeMap, sync::Arc};

pub enum Decision {
    Skip,
    Wait,
    Proceed,
}

pub struct Candidate {
    pub height: u64,
    pub digest: Digest,
}

const ENTRY_VERSION: u8 = 1;

#[derive(Clone)]
pub struct Entry {
    pub version: u8,
    pub enqueued_at_millis: u64,
    pub encoded_len: u64,
    pub finalized: Finalized,
}

impl Entry {
    pub fn new(enqueued_at_millis: u64, finalized: Finalized) -> Self {
        let mut entry = Self {
            version: ENTRY_VERSION,
            enqueued_at_millis,
            encoded_len: 0,
            finalized,
        };
        entry.encoded_len = entry.encode_size() as u64;
        entry
    }

    pub fn height(&self) -> u64 {
        self.finalized.block.header.height.get()
    }

    pub fn digest(&self) -> Digest {
        self.finalized.block.digest()
    }
}

impl Write for Entry {
    fn write(&self, buf: &mut impl BufMut) {
        self.version.write(buf);
        self.enqueued_at_millis.write(buf);
        self.encoded_len.write(buf);
        self.finalized.write(buf);
    }
}

impl Read for Entry {
    type Cfg = <Finalized as Read>::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let version = u8::read_cfg(buf, &())?;
        if version != ENTRY_VERSION {
            return Err(commonware_codec::Error::Invalid(
                "indexer spool entry",
                "unsupported version",
            ));
        }
        let enqueued_at_millis = u64::read_cfg(buf, &())?;
        let encoded_len = u64::read_cfg(buf, &())?;
        let finalized = Finalized::read_cfg(buf, cfg)?;
        let entry = Self {
            version,
            enqueued_at_millis,
            encoded_len,
            finalized,
        };
        if entry.encode_size() as u64 != encoded_len {
            return Err(commonware_codec::Error::Invalid(
                "indexer spool entry",
                "encoded length mismatch",
            ));
        }
        Ok(entry)
    }
}

impl EncodeSize for Entry {
    fn encode_size(&self) -> usize {
        u8::SIZE + u64::SIZE + u64::SIZE + self.finalized.encode_size()
    }
}

pub struct State {
    uploaded: PrioritySet<Digest, u64>,
    acked_through: u64,
    latest_finalized: u64,
    restart_watermark: u64,
    cached_blocks: BTreeMap<Digest, CachedBlock>,
    cached_block_estimated_bytes: u64,
    certificate_uploads: BTreeMap<Digest, usize>,
    certificate_upload_refs: usize,
    queued: BTreeMap<Digest, (u64, u64, u64, u64)>,
    queued_bytes: u64,
    metrics: Option<IndexerMetrics>,
}

struct CachedBlock {
    block: Block,
    estimated_bytes: u64,
}

impl State {
    pub fn new() -> Self {
        Self {
            uploaded: PrioritySet::new(),
            acked_through: 0,
            latest_finalized: 0,
            restart_watermark: 0,
            cached_blocks: BTreeMap::new(),
            cached_block_estimated_bytes: 0,
            certificate_uploads: BTreeMap::new(),
            certificate_upload_refs: 0,
            queued: BTreeMap::new(),
            queued_bytes: 0,
            metrics: None,
        }
    }

    pub fn with_metrics(metrics: IndexerMetrics) -> Self {
        let mut state = Self::new();
        state.metrics = Some(metrics);
        state.sync_metrics();
        state
    }

    fn is_uploaded(&self, digest: &Digest) -> bool {
        self.uploaded.contains(digest)
    }

    pub fn record(&mut self, block: &Block) -> Option<Candidate> {
        let entry = Candidate {
            height: block.header.height.get(),
            digest: block.digest(),
        };
        self.observe_finalization(entry.height);
        if entry.height <= self.restart_watermark {
            self.sync_metrics();
            return None;
        }
        if self.is_uploaded(&entry.digest) {
            if self.queued.is_empty() {
                self.acked_through = self.acked_through.max(entry.height);
                self.prune();
            }
            self.sync_metrics();
            return None;
        }
        if self.queued(&entry.digest) {
            self.sync_metrics();
            return None;
        }
        self.cache_block_inner(block.clone(), SharedCacheSource::ProducerRecord);
        self.sync_metrics();
        Some(entry)
    }

    pub fn queued(&self, digest: &Digest) -> bool {
        self.queued.contains_key(digest)
    }

    pub fn mark_queued(&mut self, position: u64, entry: &Entry) {
        if let Some((_, _, old_bytes, _)) =
            self.queued
                .insert(
                    entry.digest(),
                    (
                        position,
                        entry.height(),
                        entry.encoded_len,
                        entry.enqueued_at_millis,
                    ),
                )
        {
            self.queued_bytes = self.queued_bytes.saturating_sub(old_bytes);
        }
        self.queued_bytes = self.queued_bytes.saturating_add(entry.encoded_len);
        self.sync_metrics();
    }

    pub fn recover_queued(&mut self, position: u64, entry: &Entry) {
        self.observe_finalization(entry.height());
        self.mark_queued(position, entry);
    }

    pub fn finish_queued(&mut self, digest: &Digest) {
        if let Some((_, _, bytes, _)) = self.queued.remove(digest) {
            self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
        }
        self.sync_metrics();
    }

    pub fn spool_usage(&self) -> (u64, u64) {
        (self.queued.len() as u64, self.queued_bytes)
    }

    pub fn oldest_queued(&self) -> Option<(Digest, u64, u64, u64, u64)> {
        self.queued
            .iter()
            .min_by_key(|(_, (position, _, _, _))| *position)
            .map(|(digest, (position, height, bytes, enqueued_at))| {
                (*digest, *position, *height, *bytes, *enqueued_at)
            })
    }

    pub fn expire_through(&mut self, position: u64) -> Vec<(Digest, u64, u64)> {
        let expired: Vec<_> = self
            .queued
            .iter()
            .filter(|(_, (queued_position, _, _, _))| *queued_position <= position)
            .map(|(digest, (_, height, bytes, _))| (*digest, *height, *bytes))
            .collect();
        let mut max_expired_height = 0u64;
        for (digest, height, _) in &expired {
            max_expired_height = max_expired_height.max(*height);
            self.finish_queued(digest);
        }
        if max_expired_height > 0 && self.queued.is_empty() {
            self.acked_through = self.acked_through.max(max_expired_height);
            self.prune();
            self.sync_metrics();
        }
        expired
    }

    pub fn advance_queue_floor(&mut self, height: u64) {
        self.acked_through = self.acked_through.max(height);
        self.prune();
        self.sync_metrics();
    }

    #[cfg(test)]
    pub fn restart_above(&mut self, height: u64) {
        self.restart_watermark = self.restart_watermark.max(height);
        let pruned = self
            .cached_blocks
            .iter()
            .filter_map(|(digest, cached)| {
                (cached.block.header.height.get() <= self.restart_watermark).then_some(*digest)
            })
            .collect::<Vec<_>>();
        for digest in &pruned {
            self.remove_cached_block(digest, SharedRetentionReason::Pruned);
        }
        self.shared_pruned(SharedRetentionReason::Pruned, pruned.len() as u64);
        self.sync_metrics();
    }

    pub fn mark_uploaded(&mut self, digest: Digest, height: u64) {
        self.remove_cached_block(&digest, SharedRetentionReason::Uploaded);
        if !self.uploaded.contains(&digest) {
            self.shared_pruned(SharedRetentionReason::Uploaded, 1);
        }
        self.uploaded.put(digest, height);
        self.prune();
        self.sync_metrics();
    }

    pub fn cache_block(&mut self, block: Block, source: SharedCacheSource) {
        self.cache_block_inner(block, source);
        self.sync_metrics();
    }

    #[cfg(test)]
    pub fn cached_block(&self, digest: &Digest) -> Option<Block> {
        self.cached_blocks
            .get(digest)
            .map(|cached| cached.block.clone())
    }

    pub fn should_upload(&self, digest: &Digest) -> Decision {
        if self.is_uploaded(digest) {
            Decision::Skip
        } else if self.certificate_uploads.contains_key(digest) {
            Decision::Wait
        } else {
            Decision::Proceed
        }
    }

    pub fn start_certificate_upload(&mut self, digest: Digest) {
        *self.certificate_uploads.entry(digest).or_default() += 1;
        self.certificate_upload_refs += 1;
        self.sync_metrics();
    }

    pub fn finish_certificate_upload(&mut self, digest: &Digest, uploaded_height: Option<u64>) {
        let count = self
            .certificate_uploads
            .get_mut(digest)
            .expect("missing in-flight certificate upload");
        *count -= 1;
        self.certificate_upload_refs -= 1;
        if *count == 0 {
            self.certificate_uploads.remove(digest);
        }
        if let Some(height) = uploaded_height {
            self.remove_cached_block(digest, SharedRetentionReason::CertificateFinished);
            if !self.uploaded.contains(digest) {
                self.shared_pruned(SharedRetentionReason::CertificateFinished, 1);
            }
            self.uploaded.put(*digest, height);
        }
        self.prune();
        self.sync_metrics();
    }

    fn observe_finalization(&mut self, height: u64) {
        self.latest_finalized = self.latest_finalized.max(height);
        self.prune();
    }

    fn cache_block_inner(&mut self, block: Block, source: SharedCacheSource) {
        let digest = block.digest();
        if self.cached_blocks.contains_key(&digest) {
            return;
        }

        let estimated_bytes = estimated_block_bytes(&block);
        self.cached_blocks.insert(
            digest,
            CachedBlock {
                block,
                estimated_bytes,
            },
        );
        self.cached_block_estimated_bytes = self
            .cached_block_estimated_bytes
            .saturating_add(estimated_bytes);
        if let Some(metrics) = &self.metrics {
            metrics.shared_cache_inserted(source);
        }
    }

    fn remove_cached_block(&mut self, digest: &Digest, reason: SharedRetentionReason) -> bool {
        let Some(cached) = self.cached_blocks.remove(digest) else {
            return false;
        };
        self.cached_block_estimated_bytes = self
            .cached_block_estimated_bytes
            .saturating_sub(cached.estimated_bytes);
        if let Some(metrics) = &self.metrics {
            metrics.shared_cache_removed(reason);
        }
        true
    }

    fn prune(&mut self) {
        let mut pruned = 0;
        while let Some((_, &height)) = self.uploaded.peek() {
            if height >= self.acked_through {
                break;
            }
            self.uploaded.pop();
            pruned += 1;
        }
        self.shared_pruned(SharedRetentionReason::Pruned, pruned);

        let mut cached_prune_before = self.latest_finalized;
        for digest in self.certificate_uploads.keys() {
            let Some(cached) = self.cached_blocks.get(digest) else {
                continue;
            };
            cached_prune_before = cached_prune_before.min(cached.block.header.height.get());
        }

        let pruned = self
            .cached_blocks
            .iter()
            .filter_map(|(digest, cached)| {
                (cached.block.header.height.get() < cached_prune_before).then_some(*digest)
            })
            .collect::<Vec<_>>();
        for digest in &pruned {
            self.remove_cached_block(digest, SharedRetentionReason::Pruned);
        }
        self.shared_pruned(SharedRetentionReason::Pruned, pruned.len() as u64);
    }

    fn shared_pruned(&self, reason: SharedRetentionReason, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(metrics) = &self.metrics {
            metrics.shared_pruned(reason, count);
        }
    }

    fn sync_metrics(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.shared_state(SharedStateSnapshot {
                cached_blocks: self.cached_blocks.len(),
                cached_block_estimated_bytes: self.cached_block_estimated_bytes,
                certificate_upload_digests: self.certificate_uploads.len(),
                certificate_upload_refs: self.certificate_upload_refs,
                uploaded_digests: self.uploaded.len(),
                latest_finalized_height: self.latest_finalized,
                acked_through_height: self.acked_through,
                spool_entries: self.queued.len(),
                spool_logical_bytes: self.queued_bytes,
                spool_oldest_height: self
                    .queued
                    .values()
                    .map(|(_, height, _, _)| *height)
                    .min()
                    .unwrap_or(0),
                spool_oldest_enqueued_at_millis: self
                    .queued
                    .values()
                    .map(|(_, _, _, enqueued_at)| *enqueued_at)
                    .min()
                    .unwrap_or(0),
            });
        }
    }
}

pub type SharedState = Arc<Mutex<State>>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StateCommitment, Transaction, EPOCH};
    use commonware_consensus::types::{Height, Round, View};
    use commonware_cryptography::{ed25519, Hasher, Sha256, Signer};
    use commonware_runtime::{deterministic, Metrics as _, Runner as _, Supervisor as _};
    use commonware_storage::mmr::Location;
    use commonware_utils::range::NonEmptyRange;

    fn state(height: u64) -> StateCommitment {
        StateCommitment {
            root: Sha256::hash(&[height.to_be_bytes().as_slice()]),
            range: NonEmptyRange::new(Location::new(height)..Location::new(height + 1))
                .expect("non-empty range"),
        }
    }

    fn block(view: u64, height: u64, label: &[u8]) -> Block {
        Block::new(
            crate::Context {
                round: Round::new(EPOCH, View::new(view)),
                leader: ed25519::PrivateKey::from_seed(view).public_key(),
                parent: (
                    View::new(view.saturating_sub(1)),
                    nunchi_chain::dummy_genesis_parent(),
                ),
            },
            Sha256::hash(&[label]),
            Height::new(height),
            height,
            Vec::<Transaction>::new(),
            None,
            Default::default(),
            state(height),
        )
    }

    #[test]
    fn record_caches_block_until_uploaded() {
        let mut state = State::new();
        let block = block(1, 1, b"one");
        let digest = block.digest();

        let entry = state.record(&block).expect("entry should be queued");

        assert_eq!(entry.height, 1);
        assert_eq!(entry.digest, digest);
        assert_eq!(
            state.cached_block(&digest).as_ref().map(|block| block.digest()),
            Some(digest)
        );

        state.mark_uploaded(digest, 1);

        assert!(state.record(&block).is_none());
        assert!(state.cached_block(&digest).is_none());
        assert!(matches!(state.should_upload(&digest), Decision::Skip));
    }

    #[test]
    fn duplicate_pending_finalizations_are_allowed_until_upload_succeeds() {
        let mut state = State::new();
        let block = block(5, 5, b"five");
        let digest = block.digest();

        assert!(state.record(&block).is_some());
        assert!(state.record(&block).is_some());

        state.mark_uploaded(digest, 5);

        assert!(state.record(&block).is_none());
    }

    #[test]
    fn restart_watermark_suppresses_replayed_old_blocks() {
        let mut state = State::new();
        let old = block(5, 5, b"old");
        let old_digest = old.digest();
        let tip = block(8, 8, b"tip");
        let future = block(9, 9, b"future");

        assert!(state.record(&old).is_some());
        assert!(state.record(&tip).is_some());

        state.restart_above(8);

        assert!(state.record(&old).is_none());
        assert!(state.record(&tip).is_none());
        assert!(state.cached_block(&old_digest).is_none());

        let entry = state.record(&future).expect("future block should enqueue");
        assert_eq!(entry.height, 9);
        assert_eq!(entry.digest, future.digest());
    }

    #[test]
    fn certificate_upload_blocks_backfill_then_marks_uploaded() {
        let mut state = State::new();
        let block = block(9, 9, b"nine");
        let digest = block.digest();

        state.cache_block(block.clone(), SharedCacheSource::LiveCertificate);
        state.start_certificate_upload(digest);

        assert!(matches!(state.should_upload(&digest), Decision::Wait));
        assert_eq!(
            state.cached_block(&digest).as_ref().map(|block| block.digest()),
            Some(digest)
        );

        state.finish_certificate_upload(&digest, Some(block.header.height.get()));

        assert!(matches!(state.should_upload(&digest), Decision::Skip));
        assert!(state.cached_block(&digest).is_none());
    }

    #[test]
    fn notarization_upload_does_not_satisfy_finalization_backfill() {
        let mut state = State::new();
        let block = block(9, 9, b"nine");
        let digest = block.digest();

        state.cache_block(block.clone(), SharedCacheSource::LiveCertificate);
        state.start_certificate_upload(digest);
        state.finish_certificate_upload(&digest, None);

        assert!(matches!(state.should_upload(&digest), Decision::Proceed));
        assert_eq!(
            state.cached_block(&digest).as_ref().map(|block| block.digest()),
            Some(digest)
        );
    }

    #[test]
    fn failed_certificate_upload_eventually_prunes_old_cache() {
        let mut state = State::new();
        let old = block(2, 2, b"old");
        let old_digest = old.digest();
        let newer = block(3, 3, b"newer");

        state.start_certificate_upload(old_digest);
        state.cache_block(old, SharedCacheSource::LiveCertificate);
        state.finish_certificate_upload(&old_digest, None);

        assert!(state.cached_block(&old_digest).is_some());

        state.record(&newer);

        assert!(state.cached_block(&old_digest).is_none());
    }

    #[test]
    fn uploaded_dedupe_prunes_behind_queue_floor() {
        let mut state = State::new();
        let digest_10 = Sha256::hash(&[b"10"]);
        let digest_11 = Sha256::hash(&[b"11"]);

        state.mark_uploaded(digest_10, 10);
        state.mark_uploaded(digest_11, 11);
        state.advance_queue_floor(11);

        assert!(!state.is_uploaded(&digest_10));
        assert!(state.is_uploaded(&digest_11));
    }

    #[test]
    fn metrics_track_cache_bytes_refs_and_pruning() {
        deterministic::Runner::default().start(|context| async move {
            let metrics = IndexerMetrics::register(&context.child("indexer"));
            let mut state = State::with_metrics(metrics);
            let block = block(7, 7, b"seven");
            let digest = block.digest();

            assert!(state.record(&block).is_some());
            assert!(state.record(&block).is_some());
            state.start_certificate_upload(digest);
            state.start_certificate_upload(digest);
            state.finish_certificate_upload(&digest, None);
            state.finish_certificate_upload(&digest, Some(block.header.height.get()));
            state.advance_queue_floor(block.header.height.get() + 1);

            let encoded = context.encode();
            assert!(encoded.contains("indexer_shared_cached_blocks 0"));
            assert!(encoded.contains("indexer_shared_cached_block_estimated_bytes 0"));
            assert!(encoded.contains("indexer_shared_certificate_upload_digests 0"));
            assert!(encoded.contains("indexer_shared_certificate_upload_refs 0"));
            assert!(encoded.contains("indexer_shared_uploaded_digests 0"));
            assert!(encoded.contains("indexer_shared_latest_finalized_height 7"));
            assert!(encoded.contains("indexer_shared_acked_through_height 8"));
            assert!(encoded.contains(
                "indexer_shared_cache_insert_total{source=\"producer_record\"} 1",
            ));
            assert!(encoded.contains(
                "indexer_shared_cache_remove_total{reason=\"certificate_finished\"} 1",
            ));
            assert!(encoded
                .contains("indexer_shared_prune_total{reason=\"certificate_finished\"} 1"));
            assert!(encoded.contains("indexer_shared_prune_total{reason=\"pruned\"} 1"));
        });
    }

    #[test]
    fn metrics_track_cache_byte_transitions() {
        deterministic::Runner::default().start(|context| async move {
            let metrics = IndexerMetrics::register(&context.child("indexer"));
            let mut state = State::with_metrics(metrics);
            let first = block(1, 1, b"one");
            let digest = first.digest();
            let block_bytes = estimated_block_bytes(&first);

            assert!(state.record(&first).is_some());

            let encoded = context.encode();
            assert!(encoded.contains("indexer_shared_cached_blocks 1"));
            assert!(encoded.contains(&format!(
                "indexer_shared_cached_block_estimated_bytes {block_bytes}"
            )));
            assert!(encoded.contains(
                "indexer_shared_cache_insert_total{source=\"producer_record\"} 1",
            ));

            assert!(state.record(&first).is_some());

            let encoded = context.encode();
            assert!(encoded.contains("indexer_shared_cached_blocks 1"));
            assert!(encoded.contains(&format!(
                "indexer_shared_cached_block_estimated_bytes {block_bytes}"
            )));
            assert!(encoded.contains(
                "indexer_shared_cache_insert_total{source=\"producer_record\"} 1",
            ));

            state.mark_uploaded(digest, first.header.height.get());

            let encoded = context.encode();
            assert!(encoded.contains("indexer_shared_cached_blocks 0"));
            assert!(encoded.contains("indexer_shared_cached_block_estimated_bytes 0"));
            assert!(encoded.contains(
                "indexer_shared_cache_remove_total{reason=\"uploaded\"} 1",
            ));

            let pruned = block(2, 2, b"pruned");
            let retained = block(3, 3, b"retained");
            let retained_bytes = estimated_block_bytes(&retained);

            assert!(state.record(&pruned).is_some());
            assert!(state.record(&retained).is_some());

            let encoded = context.encode();
            assert!(encoded.contains("indexer_shared_cached_blocks 1"));
            assert!(encoded.contains(&format!(
                "indexer_shared_cached_block_estimated_bytes {retained_bytes}"
            )));
            assert!(encoded.contains(
                "indexer_shared_cache_remove_total{reason=\"pruned\"} 1",
            ));
            assert!(encoded.contains("indexer_shared_prune_total{reason=\"pruned\"} 1"));
        });
    }

    #[test]
    fn live_uploaded_entries_prune_when_spool_is_empty() {
        let mut state = State::new();
        for height in 1..=10u64 {
            let b = block(height, height, &height.to_be_bytes());
            let d = b.digest();
            state.start_certificate_upload(d);
            state.finish_certificate_upload(&d, Some(height));
            // Producer observes the finalized block already uploaded by live pusher.
            assert!(state.record(&b).is_none());
        }
        // Only the latest height stays in `uploaded`; earlier heights are pruned.
        assert!(state.uploaded.len() <= 1);
    }
}
