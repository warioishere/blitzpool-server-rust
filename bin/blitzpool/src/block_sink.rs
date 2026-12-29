// SPDX-License-Identifier: AGPL-3.0-or-later

//! Block submission: [`TdpBlockSubmissionSink`] forwards a block-candidate
//! share to Core via TDP `SubmitSolution` and emits the block-found event.
//! SV1 and SV2 differ only in where the coinbase bytes come from; submit and
//! emission are one path, [`TdpBlockSubmissionSink::submit_and_emit`].

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use bp_bitcoin::BitcoinRpc;
use bp_coinbase_snapshot::ActualCoinbase;
use bp_common::{AddressId, MiningMode, StreamKind};
use bp_config::AppConfig;
use bp_group_solo_engine::engine::GroupSoloEngine;
use bp_mining_mode::MiningModeResult;
use bp_notifications::dispatcher::{BlockFoundNotice, NotificationDispatcher};
use bp_pplns_engine::engine::PplnsEngine;
use bp_share_stream::{StreamProducer, BLOCK_FOUND_STREAM_KEY};
use bp_stratum_v1::{BlockSubmissionSink as Sv1BlockSubmissionSink, ShareAccept as Sv1ShareAccept};
use bp_stratum_v2::hooks::BlockSubmissionSink as Sv2BlockSubmissionSink;
use bp_stratum_v2::mining::submit::ShareAccept as Sv2ShareAccept;
use bp_template_distribution::TdpHandle;
use redis::aio::ConnectionManager;
use sqlx::PgPool;
use tracing::{error, info, warn};

use crate::block_confirmation::{settle_block, SettleFailure};
use crate::boot::FoundationHandles;
use crate::engines::{BlitzpoolModeGate, EngineHandles};
use crate::pending_blocks::{is_pending_block, put_pending_block, PendingBlock, PendingSettlement};

/// Attempts at a block's find before a step counts as failed.
const FIND_ATTEMPTS: u32 = 3;
const FIND_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_millis(500);

/// A step a found block's booking depends on (a read, the stream publish),
/// retried so a store or node RPC blip at the find does not leave the block
/// unbooked.
async fn retry_at_find<T, E, F, Fut>(what: &'static str, mut step: F) -> Result<T, E>
where
    E: std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let mut attempt = 1;
    loop {
        match step().await {
            Err(err) if attempt < FIND_ATTEMPTS => {
                warn!(%err, attempt, what, "block-found: failed at the find; retrying");
                attempt += 1;
                tokio::time::sleep(FIND_RETRY_PAUSE).await;
            }
            result => return result,
        }
    }
}

/// The Core→Satellite block-found event: the front submits and records the
/// block, the payout Satellite applies the ledger from this. Producer and
/// consumer run the same version: a release that changes this format deploys
/// with the block-found stream fully acked. On the stream the mode travels as
/// `mode` + `group_id` + `weight_snapshot` ([`BlockFoundWire`]).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(into = "BlockFoundWire", try_from = "BlockFoundWire")]
pub(crate) struct BlockFoundEvent {
    /// Miner-authorized payout address.
    pub address: String,
    pub worker: String,
    pub session_id: String,
    /// What the apply side does with the ledger.
    pub booking: Booking,
    /// Big-endian block-hash hex: the idempotent history-row key and the
    /// confirmation-gating key.
    pub block_hash: String,
    /// 80-byte header hex (LE), stored in `blocks_entity.blockData`.
    pub block_data: String,
    /// Resolved on the Core, the only side holding the mode gate.
    pub mode: FoundMode,
    /// Derived on the Core right after submit: the chain may have advanced by
    /// the time a Satellite consumes the event.
    pub height: i32,
    /// Identity of the payout list the winning job's coinbase pays, so what is
    /// booked is what the coinbase paid. `None` when the pool did not build the
    /// coinbase.
    pub payouts_fingerprint: Option<[u8; 32]>,
    /// What the found block's coinbase actually paid, decoded on the Core;
    /// settlement books `claim − paid` from it. `None` (undecodable, or
    /// [`Booking::RecordOnly`]) makes every mode book nothing.
    pub actual_coinbase: Option<ActualCoinbase>,
}

/// The mode a block was found in, with what its settlement needs.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FoundMode {
    Solo,
    /// PPLNS settlement inputs of the winning job's distribution, resolved at
    /// the block-found instant: the Redis keys they come from are overwritten
    /// or expire before the apply side runs. `None` when the pool did not
    /// build the coinbase or the snapshot was unreadable.
    Pplns {
        weight_snapshot: Option<bp_pplns_engine::window::snapshot::StoredWeightSnapshot>,
    },
    GroupSolo(uuid::Uuid),
    Blockparty(uuid::Uuid),
}

impl FoundMode {
    pub(crate) fn mode(&self) -> MiningMode {
        match self {
            Self::Solo => MiningMode::Solo,
            Self::Pplns { .. } => MiningMode::Pplns,
            Self::GroupSolo(_) => MiningMode::GroupSolo,
            Self::Blockparty(_) => MiningMode::Blockparty,
        }
    }
}

/// The stream form of [`BlockFoundEvent`].
#[derive(serde::Serialize, serde::Deserialize)]
struct BlockFoundWire {
    address: String,
    worker: String,
    session_id: String,
    booking: Booking,
    block_hash: String,
    block_data: String,
    mode: MiningMode,
    group_id: Option<uuid::Uuid>,
    height: i32,
    weight_snapshot: Option<bp_pplns_engine::window::snapshot::StoredWeightSnapshot>,
    payouts_fingerprint: Option<[u8; 32]>,
    actual_coinbase: Option<ActualCoinbase>,
}

impl From<BlockFoundEvent> for BlockFoundWire {
    fn from(e: BlockFoundEvent) -> Self {
        let mode = e.mode.mode();
        let (group_id, weight_snapshot) = match e.mode {
            FoundMode::Solo => (None, None),
            FoundMode::Pplns { weight_snapshot } => (None, weight_snapshot),
            FoundMode::GroupSolo(g) | FoundMode::Blockparty(g) => (Some(g), None),
        };
        Self {
            mode,
            group_id,
            weight_snapshot,
            address: e.address,
            worker: e.worker,
            session_id: e.session_id,
            booking: e.booking,
            block_hash: e.block_hash,
            block_data: e.block_data,
            height: e.height,
            payouts_fingerprint: e.payouts_fingerprint,
            actual_coinbase: e.actual_coinbase,
        }
    }
}

impl TryFrom<BlockFoundWire> for BlockFoundEvent {
    type Error = bp_mining_mode::GroupMissing;

    fn try_from(w: BlockFoundWire) -> Result<Self, Self::Error> {
        let mode = match MiningModeResult::from_parts(w.mode, w.group_id)? {
            MiningModeResult::Solo => FoundMode::Solo,
            MiningModeResult::Pplns => FoundMode::Pplns {
                weight_snapshot: w.weight_snapshot,
            },
            MiningModeResult::GroupSolo(g) => FoundMode::GroupSolo(g),
            MiningModeResult::Blockparty(g) => FoundMode::Blockparty(g),
        };
        Ok(Self {
            address: w.address,
            worker: w.worker,
            session_id: w.session_id,
            booking: w.booking,
            block_hash: w.block_hash,
            block_data: w.block_data,
            mode,
            height: w.height,
            payouts_fingerprint: w.payouts_fingerprint,
            actual_coinbase: w.actual_coinbase,
        })
    }
}

/// Whether a found block goes into its mode's ledger, or is only recorded
/// (`blocks_entity` row + notification).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Booking {
    /// `reward_sats` is what the coinbase claims. Settlement only logs it and
    /// books from the block's own coinbase.
    Book { reward_sats: u64 },
    /// For a block whose distribution was never bookable, or whose pool-built
    /// SV2 custom-job coinbase did not decode.
    RecordOnly,
}

/// What identifies a JDC-found block in `blocks_entity`. `session_id` lands in
/// `varchar(8)`, and Postgres errors instead of truncating.
#[derive(Clone, Debug)]
pub(crate) struct FoundBlockRecord {
    pub(crate) miner_address: String,
    pub(crate) session_id: String,
    /// Block hash, display form.
    pub(crate) block_hash: String,
    /// The 80-byte header as hex.
    pub(crate) block_data: String,
}

/// The caller-supplied half of [`BlockFoundEvent`]; the rest is resolved on
/// the Core by [`TdpBlockSubmissionSink::emit_block_found`]. Named fields keep
/// the same-typed strings visible at the call site.
struct BlockFoundInputs {
    address: String,
    /// The mode a declaration proved the block to pay. `None` for a block found
    /// on the mining side, whose own session has registered its mode, and for
    /// one that is only recorded: then the mode gate is asked for the address,
    /// which answers Solo without a live session.
    proven_mode: Option<MiningModeResult>,
    worker: String,
    /// Lands in `varchar(8)`; Postgres errors instead of truncating.
    session_id: String,
    booking: Booking,
    /// Big-endian block-hash hex.
    block_hash: String,
    /// The 80-byte header as hex (LE), for `blocks_entity.blockData`.
    block_data: String,
    payouts_fingerprint: Option<[u8; 32]>,
    actual_coinbase: Option<ActualCoinbase>,
}

/// `BlockSubmissionSink` for SV1 and SV2: submits every block candidate to
/// Core via TDP and publishes the block-found for payout and notify. The TDP
/// submit is the authoritative path.
pub(crate) struct TdpBlockSubmissionSink {
    /// PPLNS stream handle, and the fallback when an alt stream isn't wired.
    tdp: TdpHandle,
    /// Solo / GroupSolo / Blockparty stream handles. A solution must go to
    /// the handle that issued its template_id.
    alt: HashMap<StreamKind, TdpHandle>,
    mode_gate: Arc<BlitzpoolModeGate>,
    bitcoin_rpc: BitcoinRpc,
    pool: PgPool,
    /// On the front only its PPLNS engine is set, for the snapshot read at
    /// the find; a sink without a producer runs the whole apply in-process.
    applier: BlockFoundApplier,
    /// Publishes block-found events for the Satellites. Every [`Self::wired`]
    /// sink has one; `None` only in a sink built without it, as the regtests
    /// build theirs, which applies in-process.
    block_found_producer: Option<StreamProducer<BlockFoundEvent>>,
    /// For decoding the submitted coinbase into [`ActualCoinbase`].
    network: bitcoin::Network,
}

/// The relocatable half of block-found handling: per-mode ledger writes,
/// the PPLNS pending store and notifications. Reads only the Core-stamped
/// [`BlockFoundEvent`], so it runs on a Satellite from the stream.
#[derive(Clone)]
pub(crate) struct BlockFoundApplier {
    pplns: Option<PplnsEngine>,
    group_solo: Option<GroupSoloEngine>,
    blockparty: Option<bp_blockparty_engine::BlockpartyPayouts>,
    dispatcher: Option<Arc<NotificationDispatcher>>,
    /// Pending-block store: a block is parked here by hash and settled by the
    /// confirmation watcher at `confirmation_depth`.
    redis: Option<ConnectionManager>,
    /// ext 0x0003/Implementation Notes: any settlement invalidates every
    /// published distribution, whose weights encode pre-settlement balances a
    /// JDC would otherwise pay twice. See [`crate::settlement`].
    settle: Option<crate::settlement::SettlementSignal>,
    /// The network's schedule, for the settlement subsidy gate.
    subsidy_halving_interval: u32,
}

impl TdpBlockSubmissionSink {
    pub(crate) fn new(
        tdp: TdpHandle,
        mode_gate: Arc<BlitzpoolModeGate>,
        bitcoin_rpc: BitcoinRpc,
        pool: PgPool,
    ) -> Self {
        Self {
            tdp,
            alt: HashMap::new(),
            mode_gate,
            bitcoin_rpc,
            pool,
            applier: BlockFoundApplier::new(
                None,
                None,
                None,
                None,
                None,
                None,
                bp_mining_job::subsidy_halving_interval(bitcoin::Network::Bitcoin),
            ),
            block_found_producer: None,
            network: bitcoin::Network::Bitcoin,
        }
    }

    /// The front's sink, built once and shared by its SV1, SV2 and JDP
    /// servers, so a block is published the same way whichever found it.
    /// Payout applies it from the stream (front and payout never share a
    /// process), so the front holds only the PPLNS engine, whose snapshot it
    /// reads at the find.
    pub(crate) fn wired(
        tdp: TdpHandle,
        cfg: &AppConfig,
        foundation: &FoundationHandles,
        engines: &EngineHandles,
    ) -> Self {
        Self::new(
            tdp,
            engines.mode_gate.clone(),
            foundation.bitcoin_rpc.clone(),
            foundation.db.pool().clone(),
        )
        .with_network(crate::boot::bitcoin_network(cfg.network))
        .with_alt_streams(foundation.alt_tdp.clone())
        .with_fanout(engines.pplns.clone(), None, None)
        .with_block_found_producer(StreamProducer::new(
            foundation.redis.clone(),
            BLOCK_FOUND_STREAM_KEY,
        ))
    }

    pub(crate) fn with_network(mut self, network: bitcoin::Network) -> Self {
        self.network = network;
        self.applier.subsidy_halving_interval = bp_mining_job::subsidy_halving_interval(network);
        self
    }

    pub(crate) fn with_block_found_producer(
        mut self,
        producer: StreamProducer<BlockFoundEvent>,
    ) -> Self {
        self.block_found_producer = Some(producer);
        self
    }

    /// The pending store for a sink that applies in-process.
    #[cfg(test)]
    pub(crate) fn with_redis(mut self, redis: ConnectionManager) -> Self {
        self.applier.redis = Some(redis);
        self
    }

    /// template_ids are per-connection and collide across streams, so a
    /// solution must go back through the handle its job came from.
    pub(crate) fn with_alt_streams(mut self, alt: HashMap<StreamKind, TdpHandle>) -> Self {
        self.alt = alt;
        self
    }

    /// A missing alt handle falls back to the default one loudly: the submit
    /// then fails on the template_id instead of landing an invalid block.
    fn select_handle(&self, stream: StreamKind) -> &TdpHandle {
        if stream.is_pplns() {
            return &self.tdp;
        }
        match self.alt.get(&stream) {
            Some(h) => h,
            None => {
                warn!(
                    stream = stream.as_label(),
                    "block-found: alt-stream job but no matching TDP handle wired; \
                     falling back to default handle (submit will likely fail)"
                );
                &self.tdp
            }
        }
    }

    pub(crate) fn with_fanout(
        mut self,
        pplns: Option<PplnsEngine>,
        group_solo: Option<GroupSoloEngine>,
        dispatcher: Option<Arc<NotificationDispatcher>>,
    ) -> Self {
        self.applier.pplns = pplns;
        self.applier.group_solo = group_solo;
        self.applier.dispatcher = dispatcher;
        self
    }

    /// Book a JDC-declared block: the declare-time check proved its coinbase
    /// carries the payout set `payouts_fingerprint` names, so the ledger books
    /// what the block actually paid, not a rebuilt guess.
    pub(crate) async fn book_declared_block_found(
        &self,
        record: FoundBlockRecord,
        mode: MiningModeResult,
        reward_sats: u64,
        payouts_fingerprint: [u8; 32],
        actual_coinbase: Option<ActualCoinbase>,
    ) -> bool {
        self.emit_block_found(BlockFoundInputs {
            address: record.miner_address,
            proven_mode: Some(mode),
            worker: "jdp".to_string(),
            session_id: record.session_id,
            booking: Booking::Book { reward_sats },
            block_hash: record.block_hash,
            block_data: record.block_data,
            payouts_fingerprint: Some(payouts_fingerprint),
            actual_coinbase,
        })
        .await
    }

    /// Record a declared block without booking it, when its settlement snapshot
    /// did not land and nothing can compute `claim − paid`. The block still
    /// gets its history row and notification; nothing is settled from a guess.
    pub(crate) async fn record_declared_block_without_booking(
        &self,
        record: FoundBlockRecord,
    ) -> bool {
        self.emit_block_found(BlockFoundInputs {
            address: record.miner_address,
            proven_mode: None,
            worker: "jdp".to_string(),
            session_id: record.session_id,
            booking: Booking::RecordOnly,
            block_hash: record.block_hash,
            block_data: record.block_data,
            payouts_fingerprint: None,
            actual_coinbase: None,
        })
        .await
    }

    /// Parent height + 1. Never `tip + 1`: `submit_solution` may already have
    /// connected the block, and a height one too high would book this block
    /// over the next one. `None` when the parent's height stays unreadable;
    /// the block then reaches no ledger and reconcile reports it.
    async fn derive_block_height(&self, rpc: &BitcoinRpc, header_hex: &str) -> Option<i32> {
        let prev_hash = prev_hash_display_from_header(header_hex)?;
        match retry_at_find("parent block header", || rpc.get_block_header(&prev_hash)).await {
            Ok(parent) => match parent.height {
                Some(parent_height) => Some((parent_height + 1) as i32),
                None => {
                    warn!(prev_hash, "block-found: parent header carries no height");
                    None
                }
            },
            Err(err) => {
                warn!(%err, prev_hash, "block-found: parent header unreadable");
                None
            }
        }
    }

    /// Front-side block-found: resolves mode and height, writes `blocks_entity`
    /// and publishes the [`BlockFoundEvent`]. `false` means the event was not
    /// published, so a deduping caller must not mark the block handled: a
    /// redelivery publishes it, and the `blocks_entity` write is idempotent.
    async fn emit_block_found(&self, found: BlockFoundInputs) -> bool {
        let BlockFoundInputs {
            address,
            proven_mode,
            worker,
            session_id,
            booking,
            block_hash,
            block_data,
            payouts_fingerprint,
            actual_coinbase,
        } = found;
        let known = proven_mode.or_else(|| self.mode_gate.lookup_known(&address));
        let resolved = known.unwrap_or(MiningModeResult::Solo);

        let Some(height) = self
            .derive_block_height(&self.bitcoin_rpc, &block_data)
            .await
        else {
            warn!(
                address = %address,
                "block-found: could not derive block height — skipping fan-out"
            );
            return false;
        };

        // The Redis-independent record the ledger can be reconciled against.
        // Best-effort: a failure must not abort the publish below. Only a
        // mode that is known is recorded; the reconcile reports a block
        // recorded without one.
        if let Err(err) = bp_db::insert_found_block(
            &self.pool,
            bp_db::FoundBlockInsert {
                height: height as i64,
                miner_address: &address,
                worker: &worker,
                session_id: &session_id,
                block_data: &block_data,
                mode: known.map(|r| r.mode()),
            },
        )
        .await
        {
            warn!(%err, address = %address, height, "block-found: blocks_entity insert failed");
        }

        let mode = match resolved {
            MiningModeResult::Solo => FoundMode::Solo,
            MiningModeResult::Pplns => FoundMode::Pplns {
                weight_snapshot: self
                    .pplns_weight_snapshot(&address, payouts_fingerprint, height)
                    .await,
            },
            MiningModeResult::GroupSolo(g) => FoundMode::GroupSolo(g),
            MiningModeResult::Blockparty(g) => FoundMode::Blockparty(g),
        };

        let event = BlockFoundEvent {
            address,
            worker,
            session_id,
            payouts_fingerprint,
            booking,
            block_hash,
            block_data,
            mode,
            height,
            actual_coinbase,
        };

        // Only payout books and only notify notifies, both from the stream:
        // a block whose publish keeps failing stays unbooked until a
        // redelivery publishes it, and the block reconcile reports it when it
        // owed a booking.
        match self.block_found_producer.as_ref() {
            Some(producer) => {
                match retry_at_find("block-found publish", || producer.publish(&event)).await {
                    Ok(id) => {
                        info!(
                            address = %event.address,
                            height = event.height,
                            entry_id = %id,
                            "block-found: published to stream for Satellite apply"
                        );
                        true
                    }
                    Err(err) => {
                        error!(
                            %err,
                            address = %event.address,
                            height = event.height,
                            block_hash = %event.block_hash,
                            "block-found: stream publish failed after retries — NOT booked \
                             and NOT notified; the block reconcile reports it if it owed a \
                             booking"
                        );
                        false
                    }
                }
            }
            None => {
                self.applier.apply_block_found(&event).await;
                true
            }
        }
    }

    /// PPLNS's settlement inputs, resolved at the block-found instant: the
    /// snapshot key is alive now, not at apply time, and is their only store.
    /// A coinbase the pool did not build has no snapshot; the apply side
    /// refuses to book it.
    async fn pplns_weight_snapshot(
        &self,
        address: &str,
        payouts_fingerprint: Option<[u8; 32]>,
        height: i32,
    ) -> Option<bp_pplns_engine::window::snapshot::StoredWeightSnapshot> {
        let engine = self.applier.pplns.as_ref().or_else(|| {
            warn!(
                address,
                height, "block-found: PPLNS mode but the engine is not configured"
            );
            None
        })?;
        let fingerprint = pool_built(payouts_fingerprint)?;
        match retry_at_find("pplns snapshot", || {
            engine.weight_snapshot_for_block_found(&fingerprint)
        })
        .await
        {
            Ok(Some(snap)) => Some(snap),
            Ok(None) => {
                error!(
                    address,
                    height,
                    fingerprint = %hex::encode(fingerprint),
                    "block-found: no PPLNS snapshot under the winning job's \
                     fingerprint — the block will park as unbookable once confirmed"
                );
                None
            }
            Err(err) => {
                error!(
                    %err,
                    address,
                    height,
                    fingerprint = %hex::encode(fingerprint),
                    "block-found: PPLNS snapshot read failed — the block will park as \
                     unbookable once confirmed"
                );
                None
            }
        }
    }
}

/// The payout list a found block's coinbase pays, or `None` when the pool did
/// not build that coinbase: a zeroed fingerprint marks a `SetCustomMiningJob`,
/// which has no pool distribution behind it.
fn pool_built(fingerprint: Option<[u8; 32]>) -> Option<[u8; 32]> {
    fingerprint.filter(|fp| fp != &[0u8; 32])
}

impl BlockFoundApplier {
    /// `settle` is an argument, not a builder step, so every applier states
    /// whether its bookings invalidate the published distributions: the
    /// payout ledger's does; `None` is for an applier that only notifies, or
    /// a test.
    pub(crate) fn new(
        pplns: Option<PplnsEngine>,
        group_solo: Option<GroupSoloEngine>,
        blockparty: Option<bp_blockparty_engine::BlockpartyPayouts>,
        dispatcher: Option<Arc<NotificationDispatcher>>,
        redis: Option<ConnectionManager>,
        settle: Option<crate::settlement::SettlementSignal>,
        subsidy_halving_interval: u32,
    ) -> Self {
        Self {
            pplns,
            group_solo,
            blockparty,
            dispatcher,
            redis,
            settle,
            subsidy_halving_interval,
        }
    }

    /// ext 0x0003/Implementation Notes: after a settlement, force a fresh
    /// publish so no JDC keeps declaring against weights already settled.
    async fn settle_distributions(&self) {
        if let Some(signal) = self.settle.as_ref() {
            signal.settle().await;
        }
    }

    /// Park the settlement inputs until `confirmation_depth` so an orphan
    /// never books, else apply immediately. Parking inputs, not results, lets
    /// several blocks pend at once. Never substitute another
    /// `weight_snapshot`: that books what the chain didn't pay.
    #[allow(clippy::too_many_arguments)]
    async fn gate_or_apply(
        &self,
        address_str: &str,
        height: i32,
        reward: u64,
        block_hash: &str,
        actual: Option<&bp_coinbase_snapshot::ActualCoinbase>,
        payouts_fingerprint: Option<[u8; 32]>,
        settlement: PendingSettlement,
    ) {
        let mode = settlement.label();
        // Only a coinbase the pool built pays the mode's distribution; booking
        // any other would settle, or reset a round, for a block that did not
        // pay it.
        if settlement.needs_pool_distribution() && pool_built(payouts_fingerprint).is_none() {
            error!(
                address = address_str,
                height,
                mode,
                "block-found: block on a coinbase the pool did not build — NOT booked"
            );
            return;
        }
        // Settlement is `claim − paid` against the block's own coinbase.
        let Some(actual) = actual else {
            error!(
                address = address_str,
                height,
                mode,
                "block-found: event carries no parsed coinbase — NOT booked, reprocess from \
                 the block's own coinbase"
            );
            return;
        };
        let pending = PendingBlock {
            block_hash: block_hash.to_string(),
            found_at_ms: chrono::Utc::now().timestamp_millis(),
            block_height: height,
            actual_coinbase: actual.clone(),
            settlement,
        };

        match self.redis.as_ref() {
            Some(redis) => {
                let mut conn = redis.clone();
                match put_pending_block(&mut conn, &pending).await {
                    Ok(()) => {
                        info!(
                            address = address_str,
                            height,
                            block_hash,
                            mode,
                            "block-found: distribution frozen, awaiting confirmations before apply"
                        );
                        return;
                    }
                    Err(err) => warn!(
                        %err, address = address_str, height, mode,
                        "block-found: pending-store write failed; applying immediately as fallback"
                    ),
                }
            }
            None => warn!(
                address = address_str,
                height,
                mode,
                "block-found: confirmation-gating unavailable (no Redis); applying immediately"
            ),
        }

        self.apply_now(address_str, reward, &pending).await;
    }

    /// Whether `block_hash` is parked already; `false` without Redis or when
    /// the store cannot be read, so the block is parked (again).
    async fn is_parked(&self, block_hash: &str) -> bool {
        let Some(redis) = self.redis.as_ref() else {
            return false;
        };
        let mut conn = redis.clone();
        is_pending_block(&mut conn, block_hash)
            .await
            .unwrap_or(false)
    }

    /// Fallback of [`Self::gate_or_apply`]; the same settlement the
    /// confirmation watcher runs, on the same blob it would have parked.
    async fn apply_now(&self, address_str: &str, reward: u64, pending: &PendingBlock) {
        let height = pending.block_height;
        let label = pending.settlement.label();
        let settlers = crate::block_confirmation::Settlers {
            pplns: self.pplns.as_ref(),
            group_solo: self.group_solo.as_ref(),
            blockparty: self.blockparty.as_ref(),
            subsidy_halving_interval: self.subsidy_halving_interval,
        };
        let applied = settle_block(&settlers, pending).await;
        match applied {
            Ok(history_inserted) => {
                self.settle_distributions().await;
                info!(
                    address = address_str,
                    height,
                    reward_sats = reward,
                    mode = label,
                    history_inserted,
                    "block-found: payout history applied (immediate)"
                );
            }
            Err(SettleFailure::NoEngine) => warn!(
                address = address_str,
                height,
                mode = label,
                "block-found: no engine wired for this block — NOT booked"
            ),
            Err(SettleFailure::UnusableGroup) => warn!(
                address = address_str,
                group_id = ?pending.settlement.group_id(),
                height,
                mode = label,
                "block-found: group gone — NOT booked"
            ),
            Err(SettleFailure::FoundTimeInputsMissing) => error!(
                address = address_str,
                height,
                mode = label,
                "block-found: settlement inputs not resolved at found-time and the block \
                 could not be parked; NOT booked and NOT kept anywhere"
            ),
            Err(err @ SettleFailure::RevenueBelowSubsidy { .. }) => error!(
                %err,
                address = address_str,
                height,
                mode = label,
                "block-found: NOT booked and could not be parked"
            ),
            Err(SettleFailure::Engine(err)) => warn!(
                %err, address = address_str, height,
                "block-found: immediate apply failed"
            ),
        }
    }

    /// Apply a block-found event to the per-mode ledger, then notify.
    /// [`Booking::RecordOnly`] skips only the ledger. Best-effort: a failed
    /// step is logged and the others continue.
    pub(crate) async fn apply_block_found(&self, event: &BlockFoundEvent) {
        let address_str = event.address.as_str();
        let block_hash = event.block_hash.as_str();
        let height = event.height;

        if let Err(err) = AddressId::new(address_str.to_string()) {
            warn!(
                %err,
                address = address_str,
                "block-found apply: invalid AddressId shape — skipping"
            );
            return;
        }

        match (&event.mode, event.booking) {
            (FoundMode::Solo, _) => {
                info!(
                    address = address_str,
                    height,
                    "block-found: solo mode — no engine ledger-write needed (single-payout coinbase)"
                );
            }
            (_, Booking::RecordOnly) => {
                warn!(
                    address = address_str,
                    height,
                    mode = event.mode.mode().as_str(),
                    "block-found: recorded without booking — engine ledger-write skipped"
                );
            }
            (
                FoundMode::Pplns { weight_snapshot },
                Booking::Book {
                    reward_sats: reward,
                },
            ) => {
                self.gate_or_apply(
                    address_str,
                    height,
                    reward,
                    block_hash,
                    event.actual_coinbase.as_ref(),
                    event.payouts_fingerprint,
                    PendingSettlement::Pplns {
                        weight_snapshot: weight_snapshot.clone(),
                    },
                )
                .await
            }
            (
                FoundMode::Blockparty(group_id),
                Booking::Book {
                    reward_sats: reward,
                },
            ) => {
                self.gate_or_apply(
                    address_str,
                    height,
                    reward,
                    block_hash,
                    event.actual_coinbase.as_ref(),
                    event.payouts_fingerprint,
                    PendingSettlement::Blockparty {
                        group_id: *group_id,
                    },
                )
                .await
            }
            (
                FoundMode::GroupSolo(group_id),
                Booking::Book {
                    reward_sats: reward,
                },
            ) => {
                let group_id = *group_id;
                if self.is_parked(block_hash).await {
                    // A redelivered event: the parked state is the one taken
                    // at the find.
                    info!(%group_id, height, block_hash,
                        "block-found: group-solo block already parked — left as it stands");
                } else {
                    // Taken now, so booking leaves the shares mined while the
                    // block waits for its confirmations. Without it the block
                    // still parks, so the frozen coinbase is kept.
                    let round_at_find = match self.group_solo.as_ref() {
                        Some(engine) => match retry_at_find("group-solo round", || {
                            engine.cut_round_at_find(group_id, block_hash)
                        })
                        .await
                        {
                            Ok(round_at_find) => Some(round_at_find),
                            Err(err) => {
                                error!(%err, %group_id, address = address_str, height,
                                    "block-found: group-solo round state unreadable at the \
                                     find after retries; parking the block without it");
                                None
                            }
                        },
                        None => {
                            error!(%group_id, address = address_str, height,
                                "block-found: no Group-Solo engine to take the round at the \
                                 find; the block goes on without it");
                            None
                        }
                    };
                    self.gate_or_apply(
                        address_str,
                        height,
                        reward,
                        block_hash,
                        event.actual_coinbase.as_ref(),
                        event.payouts_fingerprint,
                        PendingSettlement::GroupSolo {
                            group_id,
                            round_at_find,
                        },
                    )
                    .await;
                }
            }
        }

        self.notify_block_found(event).await;
    }

    /// Notification only: the tail of [`Self::apply_block_found`] and the entry
    /// point of the `notify` Satellite. A no-op without a dispatcher.
    pub(crate) async fn notify_block_found(&self, event: &BlockFoundEvent) {
        let Some(dispatcher) = self.dispatcher.as_ref() else {
            return;
        };
        let address_str = event.address.as_str();
        let finder = match AddressId::new(address_str.to_string()) {
            Ok(a) => a,
            Err(err) => {
                warn!(
                    %err,
                    address = address_str,
                    "block-found notify: invalid AddressId shape — skipping"
                );
                return;
            }
        };
        let height = event.height;
        let notice = block_found_notice(event, finder);
        dispatcher.notify_block_found(&notice).await;
        info!(
            address = address_str,
            height,
            payees = notice.paid.len(),
            "block-found: notifications fanned out"
        );
    }
}

#[async_trait]
impl Sv1BlockSubmissionSink for TdpBlockSubmissionSink {
    async fn submit_block(
        &self,
        accept: &Sv1ShareAccept,
        address: &str,
        worker: &str,
        session_id: &str,
        stream: StreamKind,
    ) {
        let coinbase_tx = accept
            .mining_job
            .witness_coinbase_with_extranonce(&accept.enonce1, &accept.extranonce2);
        self.submit_and_emit(
            PoolBuiltSolution {
                protocol: "sv1",
                template_id: accept.template.template_id,
                header: &accept.header,
                coinbase_tx,
                reward_sats: accept.template.coinbase_tx_value_remaining,
                payouts_fingerprint: *accept.mining_job.payouts_fingerprint(),
            },
            address,
            worker,
            session_id,
            stream,
        )
        .await;
    }
}

/// A solution on a job whose coinbase the pool built.
pub(crate) struct PoolBuiltSolution<'a> {
    /// Log label only.
    pub(crate) protocol: &'static str,
    pub(crate) template_id: u64,
    pub(crate) header: &'a [u8; 80],
    /// Witness-form coinbase of the winning job.
    pub(crate) coinbase_tx: Vec<u8>,
    /// What the job's coinbase claims, pinned at job send time.
    pub(crate) reward_sats: u64,
    pub(crate) payouts_fingerprint: [u8; 32],
}

/// `(version, header_timestamp, header_nonce)` from an assembled header. The
/// version is read back because the miner may have rolled it.
fn header_fields(header: &[u8; 80]) -> (u32, u32, u32) {
    let version = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let header_timestamp = u32::from_le_bytes([header[68], header[69], header[70], header[71]]);
    let header_nonce = u32::from_le_bytes([header[76], header[77], header[78], header[79]]);
    (version, header_timestamp, header_nonce)
}

impl TdpBlockSubmissionSink {
    /// Submit a pool-built solution, then emit the block-found. The one path
    /// SV1 and SV2 share.
    pub(crate) async fn submit_and_emit(
        &self,
        solution: PoolBuiltSolution<'_>,
        address: &str,
        worker: &str,
        session_id: &str,
        stream: StreamKind,
    ) {
        let PoolBuiltSolution {
            protocol,
            template_id,
            header,
            coinbase_tx,
            reward_sats,
            payouts_fingerprint,
        } = solution;
        let (version, header_timestamp, header_nonce) = header_fields(header);
        // Decoded before the bytes move into the submit.
        let actual = decode_actual_coinbase(&coinbase_tx, self.network);

        info!(
            protocol,
            template_id,
            version,
            header_timestamp,
            header_nonce,
            address,
            worker,
            session_id,
            ?stream,
            coinbase_tx_len = coinbase_tx.len(),
            "block-found: submitting solution via TDP"
        );

        // A failed submit means the block never reached Core: the TDP worker is
        // gone, or the node restarted since the job's template. Reporting it
        // would announce a block that is none and park a booking that cannot
        // confirm.
        if let Err(err) = self
            .select_handle(stream)
            .submit_solution(
                template_id,
                version,
                header_timestamp,
                header_nonce,
                coinbase_tx,
            )
            .await
        {
            error!(
                %err,
                protocol,
                template_id,
                address,
                worker,
                session_id,
                "block-found: TDP submit_solution failed — the block did NOT reach \
                 bitcoin-core and is lost; not reported as found"
            );
            return;
        }

        self.emit_block_found(BlockFoundInputs {
            address: address.to_string(),
            proven_mode: None,
            worker: worker.to_string(),
            session_id: session_id.to_string(),
            booking: Booking::Book { reward_sats },
            block_hash: block_hash_display(header),
            block_data: hex::encode(header),
            payouts_fingerprint: Some(payouts_fingerprint),
            actual_coinbase: actual,
        })
        .await;
    }
}

// ── SV2 block submission ─────────────────────────────────────────

#[async_trait]
impl Sv2BlockSubmissionSink for TdpBlockSubmissionSink {
    async fn submit_block(
        &self,
        accept: &Sv2ShareAccept,
        address: &str,
        worker: &str,
        session_id_hex: &str,
        stream: StreamKind,
    ) {
        // A `SetCustomMiningJob` job: the JDC propagates its own block, the
        // pool only records it. `jdp_claims_the_block` alone decides who
        // records, so the block is recorded by one side only
        // (SV2 JDP/Coinbase-only Mode never declares).
        if accept.witness_coinbase.is_empty() || accept.template_id.is_none() {
            if accept.jdp_claims_the_block {
                info!(
                    address,
                    worker,
                    session_id_hex,
                    "sv2 block-found on a declared, distribution-backed custom job \
                     — the JDP PushSolution path records and books it"
                );
                return;
            }
            // The pool reassembled this coinbase from its job and the miner's
            // extranonce, so it is the block's own coinbase; the reward comes
            // from it too, not from what the pool intended to pay.
            let actual = decode_actual_coinbase(&accept.witness_coinbase, self.network);
            let booking = match actual.as_ref() {
                Some(a) => Booking::Book {
                    reward_sats: a.total_value_sats,
                },
                None => Booking::RecordOnly,
            };
            // Zeroed unless ext 0x0003 published a distribution this coinbase
            // was proven to pay; only then is there anything to book against.
            let fingerprint = accept.payouts_fingerprint;
            warn!(
                address,
                worker,
                session_id_hex,
                submission_diff = accept.submission_difficulty.as_f64(),
                bookable = pool_built(Some(fingerprint)).is_some(),
                "sv2 block-found on a custom job the JDP path will not claim: the JDC \
                 propagates it through its own node, the pool records it here (no template_id \
                 to submit with)"
            );
            self.emit_block_found(BlockFoundInputs {
                address: address.to_string(),
                proven_mode: None,
                worker: worker.to_string(),
                session_id: session_id_hex.to_string(),
                booking,
                block_hash: block_hash_display(&accept.header),
                block_data: hex::encode(accept.header),
                payouts_fingerprint: Some(fingerprint),
                actual_coinbase: actual,
            })
            .await;
            return;
        }
        let template_id = accept.template_id.expect("checked is_some above");
        self.submit_and_emit(
            PoolBuiltSolution {
                protocol: "sv2",
                template_id,
                header: &accept.header,
                coinbase_tx: accept.witness_coinbase.clone(),
                reward_sats: accept.coinbase_tx_value_remaining,
                payouts_fingerprint: accept.payouts_fingerprint,
            },
            address,
            worker,
            session_id_hex,
            stream,
        )
        .await;
    }
}

/// The notice for a found block: what its coinbase paid each payee of its
/// mode, so each hears its own amount.
fn block_found_notice(event: &BlockFoundEvent, finder: AddressId) -> BlockFoundNotice {
    let paid = event
        .actual_coinbase
        .as_ref()
        .map(|actual| {
            actual
                .paid_to_payees(event.mode.mode())
                .into_iter()
                .filter_map(|(a, sats)| Some((AddressId::new(a).ok()?, sats)))
                .collect()
        })
        .unwrap_or_default();
    BlockFoundNotice {
        height: event.height as u64,
        mode: event.mode.mode(),
        finder,
        paid,
    }
}

/// Decode the submitted coinbase into its per-address payments. `None` unless
/// the bytes are exactly one transaction: a prefix would book the wrong outputs.
fn decode_actual_coinbase(
    witness_coinbase: &[u8],
    network: bitcoin::Network,
) -> Option<ActualCoinbase> {
    let Some(tx) = decode_whole_tx(witness_coinbase) else {
        warn!(
            len = witness_coinbase.len(),
            "block-found: submitted coinbase is not exactly one transaction — no actuals for \
             settlement"
        );
        return None;
    };
    Some(ActualCoinbase::from_coinbase(&tx, network))
}

/// Decode a transaction and require that it consumed every byte:
/// `consensus_decode` silently succeeds on a valid prefix of malformed input,
/// and anything booked from must be the whole thing.
fn decode_whole_tx(bytes: &[u8]) -> Option<bitcoin::Transaction> {
    let mut cursor = bytes;
    let tx = <bitcoin::Transaction as bitcoin::consensus::Decodable>::consensus_decode(&mut cursor)
        .ok()?;
    if !cursor.is_empty() {
        warn!(
            total = bytes.len(),
            consumed = bytes.len() - cursor.len(),
            "transaction decoded from a PREFIX only — treating as malformed"
        );
        return None;
    }
    Some(tx)
}

/// Big-endian display hash of an assembled header.
fn block_hash_display(header: &[u8; 80]) -> String {
    let mut hash = bp_share::sha256d(header);
    hash.reverse();
    hex::encode(hash)
}

/// Big-endian display hash of the parent block, the form `getblockheader`
/// expects, from a header hex.
fn prev_hash_display_from_header(header_hex: &str) -> Option<String> {
    let bytes = hex::decode(header_hex).ok()?;
    if bytes.len() < 36 {
        return None;
    }
    let mut prev = bytes[4..36].to_vec();
    prev.reverse();
    Some(hex::encode(prev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Network;
    use bp_mining_job::{build_mining_job, CoinbaseTemplate, PayoutEntry, EXTRANONCE_SLOT_LEN};

    /// Pins ext 0x0003/Implementation Notes: a Stratum-path settlement leaves
    /// no published distribution current.
    #[tokio::test(flavor = "current_thread")]
    async fn immediate_apply_settles_the_published_distributions() {
        use bp_stratum_v2::bridge::{JdpDeclaredJobRegistry, PayoutDistributionEntry};
        use bp_stratum_v2::jdp::payout_distribution::WeightedOutput;
        use bp_stratum_v2::jdp_server::{JdpServerHooks, StratumV2JdpServer};
        use bp_stratum_v2::noise::NoiseConfig;

        let bridge = std::sync::Arc::new(std::sync::RwLock::new(JdpDeclaredJobRegistry::new()));
        {
            let mut guard = bridge.write().unwrap();
            let epoch = guard.settlement_epoch();
            guard.publish_pool_wide(
                PayoutDistributionEntry {
                    distribution_id: 1,
                    built: bp_stratum_v2::bridge::BuiltPayoutDistribution {
                        pool_payout: WeightedOutput {
                            script_pubkey: vec![0x51],
                            weight: 1,
                        },
                        payouts: vec![WeightedOutput {
                            script_pubkey: vec![0x00, 0x14, 0xAA],
                            weight: 100,
                        }],
                        dust_limits: vec![546],
                        additional_outputs: vec![],
                        reference_reward_sats: 312_500_000,
                        payouts_fingerprint: Some([1u8; 32]),
                        bookable: true,
                    },
                    accounting: bp_stratum_v2::bridge::DistributionAccounting::PoolWide,
                    jdp_session_id: None,
                    published_at_ms: 1_001,
                },
                epoch,
            );
        }
        assert!(
            bridge.read().unwrap().current_pool_wide().is_some(),
            "precondition: a distribution is published and current"
        );

        let noise = NoiseConfig::new(
            "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72"
                .parse()
                .unwrap(),
            "mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n"
                .parse()
                .unwrap(),
        );
        let server = StratumV2JdpServer::spawn(
            noise,
            JdpServerHooks::no_op(),
            bridge.clone(),
            std::time::Duration::from_secs(3600),
        );

        let signal = crate::settlement::SettlementSignal::local_only();
        let _ = signal.registry_slot().set(server.distribution_handle());

        let applier = BlockFoundApplier::new(
            None,
            None,
            None,
            None,
            None,
            Some(signal),
            bp_share::SUBSIDY_HALVING_INTERVAL,
        );
        applier.settle_distributions().await;

        assert!(
            bridge.read().unwrap().current_pool_wide().is_none(),
            "a settled block must leave no distribution current — a JDC still \
             mining it would pay the pre-settlement balances a second time"
        );
        server.shutdown().await;
    }

    /// Pins that trailing bytes make the coinbase undecodable while the clean
    /// coinbase still decodes.
    #[test]
    fn a_coinbase_with_trailing_bytes_books_nothing() {
        let miner = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let job = build_mining_job(
            Network::Regtest,
            &[PayoutEntry {
                address: miner.to_string(),
                sats: 5_000_000_000,
            }],
            &CoinbaseTemplate {
                block_height: 42,
                coinbase_value_sats: 5_000_000_000,
                witness_commitment: [0x77; 32],
            },
            "BP",
            EXTRANONCE_SLOT_LEN,
            [0u8; 32],
        )
        .expect("build job");
        let mut witness = job.witness_coinbase_with_extranonce(&[0xAA; 4], &[0xBB; 8]);

        let actual = decode_actual_coinbase(&witness, Network::Regtest)
            .expect("the coinbase a job really builds must decode");
        assert_eq!(
            actual.total_value_sats, 5_000_000_000,
            "precondition: the clean bytes carry the whole payout"
        );

        witness.extend_from_slice(&[0xAB; 8]);
        assert!(
            decode_actual_coinbase(&witness, Network::Regtest).is_none(),
            "trailing bytes mean this is not the coinbase the block paid"
        );
    }

    /// Pins that settling without a JDP server is a no-op, not a panic.
    #[tokio::test(flavor = "current_thread")]
    async fn settling_without_a_jdp_server_is_a_no_op() {
        let applier = BlockFoundApplier::new(
            None,
            None,
            None,
            None,
            None,
            None,
            bp_share::SUBSIDY_HALVING_INTERVAL,
        );
        assert!(applier.settle.is_none());
        applier.settle_distributions().await;
    }

    /// Pins the reversal of `prevHash` into display order.
    #[test]
    fn prev_hash_extracted_and_reversed_to_display_order() {
        let display = "000000000033366a407ca4b736a310d343c20c494532970aa11e45b9140df5e6";
        let mut internal = hex::decode(display).unwrap();
        internal.reverse();
        let mut header = vec![0x20u8, 0x00, 0x80, 0x30];
        header.extend_from_slice(&internal);
        header.extend_from_slice(&[0u8; 44]);
        assert_eq!(
            prev_hash_display_from_header(&hex::encode(&header)).as_deref(),
            Some(display)
        );
    }

    #[test]
    fn prev_hash_rejects_short_or_malformed_header() {
        assert!(prev_hash_display_from_header("abcd").is_none());
        assert!(prev_hash_display_from_header("nothex!!").is_none());
        assert!(prev_hash_display_from_header("").is_none());
    }

    /// Pins the header offsets; distinct values so a shifted slice cannot
    /// read back right by accident.
    #[test]
    fn header_fields_reads_version_time_and_nonce_at_their_offsets() {
        let mut header = [0u8; 80];
        header[0..4].copy_from_slice(&0x2000_0004u32.to_le_bytes());
        header[68..72].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        header[72..76].copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
        header[76..80].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert_eq!(
            header_fields(&header),
            (0x2000_0004, 0x1234_5678, 0xdead_beef)
        );
    }

    /// Pins that both `Booking` forms round-trip through the event.
    #[test]
    fn booking_round_trips_through_the_event() {
        for booking in [
            Booking::Book {
                reward_sats: 312_500_000,
            },
            Booking::RecordOnly,
        ] {
            let event = BlockFoundEvent {
                booking,
                ..record_only_event()
            };
            let json = serde_json::to_string(&event).expect("serialize");
            let back: BlockFoundEvent = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back.booking, booking);
        }
    }

    fn record_only_event() -> BlockFoundEvent {
        BlockFoundEvent {
            address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
            worker: "jdp".to_string(),
            session_id: "sess1".to_string(),
            booking: Booking::RecordOnly,
            block_hash: "00000000deadbeef".to_string(),
            block_data: "ab".repeat(80),
            mode: FoundMode::Pplns {
                weight_snapshot: None,
            },
            height: 870_123,
            payouts_fingerprint: None,
            actual_coinbase: None,
        }
    }

    /// A Solo miner without a fee output is paid at output 0 and hears its
    /// amount; a PPLNS coinbase's output 0 is the pool output, not a payee.
    #[test]
    fn a_notice_names_what_the_coinbase_paid_each_payee_of_its_mode() {
        const MINER: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let finder = AddressId::new(MINER).unwrap();
        let mut event = record_only_event();
        event.actual_coinbase = Some(ActualCoinbase {
            paid_by_address: HashMap::new(),
            output_zero: Some((MINER.to_string(), 312_500_000)),
            total_value_sats: 312_500_000,
        });
        event.mode = FoundMode::Solo;
        assert_eq!(
            block_found_notice(&event, finder.clone()).paid,
            vec![(finder.clone(), 312_500_000)]
        );
        event.mode = FoundMode::Pplns {
            weight_snapshot: None,
        };
        assert!(block_found_notice(&event, finder).paid.is_empty());
    }

    /// Pins the JSON round-trip of the Core-stamped event fields.
    #[test]
    fn block_found_event_json_round_trips_with_stamped_fields() {
        let weight_snapshot = bp_pplns_engine::window::snapshot::StoredWeightSnapshot {
            entries: vec![bp_pplns_engine::window::snapshot::WeightSnapshotEntry {
                address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
                score_weight: 1_000_000_000_000,
                balance_sats: 0,
            }],
            score_total: 1_000_000_000_000,
            fee_ppm: 15_000,
            fee_address: "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"
                .to_string(),
            reference_revenue_sats: 312_500_000,
        };
        let event = BlockFoundEvent {
            actual_coinbase: None,
            payouts_fingerprint: None,
            address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
            worker: "rig1".to_string(),
            session_id: "sess1".to_string(),
            booking: Booking::Book {
                reward_sats: 312_500_000,
            },
            block_hash: "00000000deadbeef".to_string(),
            block_data: "ab".repeat(80),
            mode: FoundMode::Pplns {
                weight_snapshot: Some(weight_snapshot.clone()),
            },
            height: 870_123,
        };
        let json = serde_json::to_string(&event).expect("serialize");
        let back: BlockFoundEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.mode, event.mode);
        assert_eq!(back.height, 870_123);
        assert_eq!(
            back.booking,
            Booking::Book {
                reward_sats: 312_500_000
            }
        );
        assert_eq!(back.address, event.address);
        assert_eq!(back.block_data, event.block_data);
    }

    /// The stream carries the mode as `mode` + `group_id` + `weight_snapshot`,
    /// the form an older reader decodes, and a group mode without its group
    /// does not decode.
    #[test]
    fn the_event_wire_form_is_mode_plus_group_id_plus_snapshot() {
        let g = uuid::Uuid::from_u128(0x550e8400_e29b_41d4_a716_446655440000);
        let snapshot = bp_pplns_engine::window::snapshot::StoredWeightSnapshot {
            entries: vec![],
            score_total: 1,
            fee_ppm: 15_000,
            fee_address: "bc1qfee".to_string(),
            reference_revenue_sats: 312_500_000,
        };
        let pplns = BlockFoundEvent {
            mode: FoundMode::Pplns {
                weight_snapshot: Some(snapshot.clone()),
            },
            ..record_only_event()
        };
        let v = serde_json::to_value(&pplns).unwrap();
        assert_eq!(v["mode"], "pplns");
        assert_eq!(v["group_id"], serde_json::Value::Null);
        assert_eq!(
            v["weight_snapshot"],
            serde_json::to_value(&snapshot).unwrap()
        );
        let back: BlockFoundEvent = serde_json::from_value(v).unwrap();
        assert_eq!(back.mode, pplns.mode);

        for (mode, wire_mode, group_id) in [
            (FoundMode::Solo, "solo", serde_json::Value::Null),
            (
                FoundMode::GroupSolo(g),
                "group-solo",
                serde_json::json!(g.to_string()),
            ),
            (
                FoundMode::Blockparty(g),
                "blockparty",
                serde_json::json!(g.to_string()),
            ),
        ] {
            let event = BlockFoundEvent {
                mode: mode.clone(),
                ..record_only_event()
            };
            let v = serde_json::to_value(&event).unwrap();
            assert_eq!(v["mode"], wire_mode);
            assert_eq!(v["group_id"], group_id);
            assert_eq!(v["weight_snapshot"], serde_json::Value::Null);
            let back: BlockFoundEvent = serde_json::from_value(v).unwrap();
            assert_eq!(back.mode, mode);
        }

        let mut v = serde_json::to_value(BlockFoundEvent {
            mode: FoundMode::GroupSolo(g),
            ..record_only_event()
        })
        .unwrap();
        v["group_id"] = serde_json::Value::Null;
        let err = serde_json::from_value::<BlockFoundEvent>(v).unwrap_err();
        assert!(err.to_string().contains("without its group_id"), "{err}");
    }

    /// A block whose mode has no engine in this process is parked, not
    /// dropped: the frozen coinbase is the only record of what it paid, and
    /// the watcher books it once the engine is configured.
    #[tokio::test]
    async fn a_block_without_its_engine_is_parked() {
        let Some(mut conn) = bp_test_support::connect_redis_in_range_or_skip(
            bp_test_support::redis_db::BLITZPOOL_BIN_2,
            6,
        )
        .await
        else {
            return;
        };
        let applier = BlockFoundApplier::new(
            None,
            None,
            None,
            None,
            Some(conn.clone()),
            None,
            bp_share::SUBSIDY_HALVING_INTERVAL,
        );
        let group_id = uuid::Uuid::new_v4();
        for (hash, mode) in [
            (
                "no-engine-pplns",
                FoundMode::Pplns {
                    weight_snapshot: None,
                },
            ),
            ("no-engine-gs", FoundMode::GroupSolo(group_id)),
            ("no-engine-bp", FoundMode::Blockparty(group_id)),
        ] {
            let event = BlockFoundEvent {
                mode,
                block_hash: hash.to_string(),
                booking: Booking::Book {
                    reward_sats: 312_500_000,
                },
                payouts_fingerprint: Some([7u8; 32]),
                actual_coinbase: Some(ActualCoinbase {
                    paid_by_address: Default::default(),
                    output_zero: None,
                    total_value_sats: 312_500_000,
                }),
                ..record_only_event()
            };
            applier.apply_block_found(&event).await;
            let parked = crate::pending_blocks::pending_block_hashes(&mut conn)
                .await
                .expect("pending hashes");
            assert!(parked.contains(hash), "{hash} must be parked");
        }
        // Group-Solo has no engine to take the round with: it parks without.
        let gs = crate::pending_blocks::load_pending_blocks(&mut conn)
            .await
            .expect("pending blocks")
            .into_iter()
            .find(|pb| pb.block_hash == "no-engine-gs")
            .expect("parked");
        assert!(matches!(
            gs.settlement,
            PendingSettlement::GroupSolo {
                round_at_find: None,
                ..
            }
        ));
    }

    /// One rule for every mode that books against a pool-built distribution:
    /// a block on a coinbase the pool did not build (no or zeroed fingerprint)
    /// is not parked. A real fingerprint parks (negative control), also for a
    /// Group-Solo block whose round was unreadable at the find, so it waits for
    /// its confirmations; Blockparty, which books what the coinbase paid its
    /// roster, parks without one.
    #[tokio::test]
    async fn only_a_pool_built_coinbase_is_parked_for_booking() {
        let Some(mut conn) = bp_test_support::connect_redis_in_range_or_skip(
            bp_test_support::redis_db::BLITZPOOL_BIN_2,
            3,
        )
        .await
        else {
            return;
        };
        let applier = BlockFoundApplier::new(
            None,
            None,
            None,
            None,
            Some(conn.clone()),
            None,
            bp_share::SUBSIDY_HALVING_INTERVAL,
        );
        let actual = ActualCoinbase {
            paid_by_address: Default::default(),
            output_zero: None,
            total_value_sats: 312_500_000,
        };
        let group_id = uuid::Uuid::new_v4();
        let pplns = || PendingSettlement::Pplns {
            weight_snapshot: None,
        };
        let parked = |conn: &mut ConnectionManager, hash: &'static str| {
            let mut conn = conn.clone();
            async move {
                let hashes = crate::pending_blocks::pending_block_hashes(&mut conn)
                    .await
                    .expect("pending hashes");
                hashes.contains(hash)
            }
        };

        for (hash, fingerprint, settlement) in [
            ("pplns-none", None, pplns()),
            ("pplns-zero", Some([0u8; 32]), pplns()),
            (
                "gs-none",
                None,
                PendingSettlement::GroupSolo {
                    group_id,
                    round_at_find: None,
                },
            ),
        ] {
            applier
                .gate_or_apply("bc1q", 1, 0, hash, Some(&actual), fingerprint, settlement)
                .await;
            assert!(
                !parked(&mut conn, hash).await,
                "{hash}: a coinbase the pool did not build must not be parked for booking"
            );
        }

        for (hash, fingerprint, settlement) in [
            ("pplns-built", Some([7u8; 32]), pplns()),
            (
                "gs-built",
                Some([7u8; 32]),
                PendingSettlement::GroupSolo {
                    group_id,
                    round_at_find: None,
                },
            ),
            ("bp-none", None, PendingSettlement::Blockparty { group_id }),
        ] {
            applier
                .gate_or_apply("bc1q", 1, 0, hash, Some(&actual), fingerprint, settlement)
                .await;
            assert!(parked(&mut conn, hash).await, "{hash} must be parked");
        }
    }
}
