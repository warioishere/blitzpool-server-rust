// SPDX-License-Identifier: AGPL-3.0-or-later

//! `/api/info/*` + `/api/pool` + `/api/network` + `/api/health`.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Json,
    routing::get,
    Router,
};
use bp_common::MiningMode;
use bp_db::{
    find_found_blocks, find_high_scores, find_network_difficulty_tracker,
    find_pool_mode_hashrate_since,
};
use bp_mining_mode::MiningModeResult;
use serde::Serialize;

use crate::error::ApiError;
use crate::middleware::require_address_token;
use crate::response_cache::{JsonBytes, TtlKind};
use crate::state::{AppState, SharedState};

pub(crate) fn routes() -> Router<SharedState> {
    Router::new()
        .route("/api/info", get(info))
        .route("/api/info/chart/mode/{mode}", get(chart_mode))
        .route("/api/info/version", get(version))
        .route("/api/info/core", get(core))
        .route("/api/info/peers", get(peers))
        .route("/api/info/difficulty", get(difficulty))
        .route("/api/info/block-template", get(block_template))
        .route("/api/info/next-block-reward", get(next_block_reward))
        .route(
            "/api/client/{address}/block-template",
            get(client_block_template),
        )
        .route(
            "/api/client/{address}/next-block-payouts",
            get(client_next_block_payouts),
        )
        .route("/api/info/chart", get(chart))
        .route("/api/info/accepted", get(accepted))
        .route("/api/info/max-difficulty", get(max_difficulty))
        .route("/api/info/workers", get(workers))
        .route("/api/info/rejected", get(rejected))
        .route("/api/info/shares", get(shares))
        .route("/api/pool", get(pool))
        .route("/api/network", get(network))
        .route("/api/health", get(health))
}

// ─── /api/info/version ────────────────────────────────────────────

#[derive(Serialize)]
struct VersionResponse {
    /// `v`-prefixed so the UI renders it verbatim.
    version: String,
}

async fn version(State(state): State<SharedState>) -> Result<Json<VersionResponse>, ApiError> {
    Ok(Json(VersionResponse {
        version: format!("v{}", state.pool_version),
    }))
}

// ─── /api/info/core ───────────────────────────────────────────────

async fn core(State(state): State<SharedState>) -> Result<JsonBytes, ApiError> {
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<Box<serde_json::value::RawValue>, _, ApiError>(
            "CORE_INFO".to_string(),
            TtlKind::CoreInfo,
            async move {
                let rpc = s
                    .bitcoin_rpc
                    .as_ref()
                    .ok_or(ApiError::Unavailable("bitcoin-rpc not wired"))?;
                rpc.get_network_info_raw().await.map_err(ApiError::from)
            },
        )
        .await?;
    Ok(JsonBytes(bytes))
}

// ─── /api/info/peers ──────────────────────────────────────────────

/// `version` is the RPC `subver`, rendered verbatim by the UI.
#[derive(Serialize)]
struct PeerEntry {
    version: String,
    direction: &'static str,
    location: Option<String>,
    bytesrecv: u64,
    bytessent: u64,
    network: Option<String>,
    #[serde(serialize_with = "crate::time_range::ser_opt_f64_jsnum")]
    pingtime: Option<f64>,
}

async fn peers(State(state): State<SharedState>) -> Result<JsonBytes, ApiError> {
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<Vec<PeerEntry>, _, ApiError>(
            "PEER_INFO".to_string(),
            TtlKind::PeerInfo,
            async move {
                let rpc = s
                    .bitcoin_rpc
                    .as_ref()
                    .ok_or(ApiError::Unavailable("bitcoin-rpc not wired"))?;
                // Raw JSON, so a new `getpeerinfo` field cannot fail the endpoint.
                let raw: serde_json::Value = rpc.call("getpeerinfo", serde_json::json!([])).await?;
                let peers = raw.as_array().cloned().unwrap_or_default();
                let mut out = Vec::with_capacity(peers.len());
                for p in peers {
                    let addr = p.get("addr").and_then(|v| v.as_str()).unwrap_or_default();
                    let ip = extract_ip(addr);
                    let location = if addr.contains(".onion") {
                        Some("hidden through tor".to_string())
                    } else if addr.contains(".i2p") {
                        Some("hidden through i2p".to_string())
                    } else {
                        match (&s.geoip, ip.as_deref()) {
                            (Some(handle), Some(ip)) => {
                                if is_public_ip(ip) {
                                    handle
                                        .get_location(ip)
                                        .await
                                        .filter(|loc| loc.is_meaningful())
                                        .map(|loc| format_location(&loc))
                                } else {
                                    Some("hidden through tor".to_string())
                                }
                            }
                            _ => None,
                        }
                    };
                    let subver = p
                        .get("subver")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let inbound = p.get("inbound").and_then(|v| v.as_bool()).unwrap_or(false);
                    let bytesrecv = p.get("bytesrecv").and_then(|v| v.as_u64()).unwrap_or(0);
                    let bytessent = p.get("bytessent").and_then(|v| v.as_u64()).unwrap_or(0);
                    let network = p
                        .get("network")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let pingtime = p.get("pingtime").and_then(|v| v.as_f64());
                    out.push(PeerEntry {
                        version: subver,
                        direction: if inbound { "inbound" } else { "outbound" },
                        location,
                        bytesrecv,
                        bytessent,
                        network,
                        pingtime,
                    });
                }
                Ok(out)
            },
        )
        .await?;
    Ok(JsonBytes(bytes))
}

fn extract_ip(addr: &str) -> Option<String> {
    if let Some(stripped) = addr.strip_prefix('[') {
        stripped.split_once(']').map(|(ip, _)| ip.to_string())
    } else {
        Some(
            addr.rsplit_once(':')
                .map(|(ip, _)| ip.to_string())
                .unwrap_or_else(|| addr.to_string()),
        )
    }
}

fn is_public_ip(ip: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 {
        let a = parts[0].parse::<u8>().unwrap_or(0);
        let b = parts[1].parse::<u8>().unwrap_or(0);
        if a == 10 || a == 127 {
            return false;
        }
        if a == 172 && (16..=31).contains(&b) {
            return false;
        }
        if a == 192 && b == 168 {
            return false;
        }
        return true;
    }
    let lower = ip.to_lowercase();
    if lower == "::1" {
        return false;
    }
    if lower.starts_with("fc") || lower.starts_with("fd") {
        return false;
    }
    if lower.starts_with("fe8")
        || lower.starts_with("fe9")
        || lower.starts_with("fea")
        || lower.starts_with("feb")
    {
        return false;
    }
    !ip.is_empty()
}

fn format_location(loc: &bp_geoip::GeoLocation) -> String {
    match (&loc.city, &loc.country) {
        (Some(city), Some(country)) => format!("{city}, {country}"),
        (None, Some(country)) => country.clone(),
        (Some(city), None) => city.clone(),
        _ => String::new(),
    }
}

// ─── /api/info/difficulty ────────────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DifficultyResponse {
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    current: f64,
    #[serde(serialize_with = "crate::time_range::ser_opt_f64_jsnum")]
    previous: Option<f64>,
    updated_at: String,
}

async fn difficulty(
    State(state): State<SharedState>,
) -> Result<Json<DifficultyResponse>, ApiError> {
    let row = find_network_difficulty_tracker(&state.pool)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(DifficultyResponse {
        current: row.current_difficulty,
        previous: row.previous_difficulty,
        updated_at: crate::time_range::format_iso_ms(row.updated_at),
    }))
}

// ─── /api/info/block-template ────────────────────────────────────

async fn block_template(
    State(state): State<SharedState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Raw `getblocktemplate` passthrough: the UI's template preview needs
    // the whole document, not the SV2 subset a TDP snapshot carries.
    Ok(Json(fetch_block_template(&state).await?))
}

/// From the template's `coinbasevalue`, the same value the live coinbase is
/// built from, split into subsidy and fees.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NextBlockReward {
    reward_sats: u64,
    subsidy_sats: u64,
    fee_sats: u64,
    height: u64,
}

async fn next_block_reward(
    State(state): State<SharedState>,
) -> Result<Json<NextBlockReward>, ApiError> {
    let template = fetch_block_template(&state).await?;
    let reward_sats = template
        .get("coinbasevalue")
        .and_then(|v| v.as_u64())
        .ok_or(ApiError::Unavailable("template missing coinbasevalue"))?;
    let height = template
        .get("height")
        .and_then(|v| v.as_u64())
        .ok_or(ApiError::Unavailable("template missing height"))?;
    let subsidy_sats = crate::controllers::groups::block_subsidy_sats(height, state.network);
    let fee_sats = reward_sats.saturating_sub(subsidy_sats);
    Ok(Json(NextBlockReward {
        reward_sats,
        subsidy_sats,
        fee_sats,
        height,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PayoutInfoEntry {
    address: String,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    percent: f64,
    sats: u64,
}

impl PayoutInfoEntry {
    /// One coinbase output, with its share of `reward_sats` in percent.
    fn of_reward(address: String, sats: u64, reward_sats: u64) -> Self {
        let percent = if reward_sats == 0 {
            0.0
        } else {
            (sats as f64) * 100.0 / (reward_sats as f64)
        };
        Self {
            address,
            percent,
            sats,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientBlockTemplateResponse {
    block_template: serde_json::Value,
    mode: &'static str,
    payout_information: Vec<PayoutInfoEntry>,
    /// Set for the two group modes, `group-solo` and `blockparty`.
    #[serde(skip_serializing_if = "Option::is_none")]
    group_id: Option<String>,
    /// Zero-nonce preview block; empty when payouts are unknown, not the
    /// caller's to see (see [`PreviewViewer`]) or assembly fails, and the panel then renders only the template and mode.
    block_hex: String,
    /// Witness form, zero extranonces; same fallback as `block_hex`.
    coinbase_tx_hex: String,
    /// Group-Solo only: the member the preview names as finder (see
    /// `preview_finder`).
    #[serde(skip_serializing_if = "Option::is_none")]
    preview_finder: Option<String>,
}

/// Prefix of the `/api/client/:address/block-template` cache keys.
pub(crate) const CLIENT_BLOCK_TEMPLATE_PREFIX: &str = "CLIENT_BLOCK_TEMPLATE_";

/// Prefix of the `/api/client/:address/next-block-payouts` cache keys.
pub(crate) const CLIENT_NEXT_BLOCK_PAYOUTS_PREFIX: &str = "CLIENT_NEXT_BLOCK_PAYOUTS_";

/// The `getblocktemplate` both previews build from.
async fn fetch_block_template(s: &AppState) -> Result<serde_json::Value, ApiError> {
    let rpc = s
        .bitcoin_rpc
        .as_ref()
        .ok_or(ApiError::Unavailable("bitcoin-rpc not wired"))?;
    Ok(rpc
        .call(
            "getblocktemplate",
            serde_json::json!([{"rules": ["segwit", "taproot"]}]),
        )
        .await?)
}

/// The template's `coinbasevalue`, 0 when it has none.
fn template_reward_sats(template: &serde_json::Value) -> u64 {
    template
        .get("coinbasevalue")
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
}

/// What the next block pays when `addr` asks for a preview.
struct PayoutPreview {
    mode: MiningModeResult,
    /// The pool's own per-mode build, so the preview pays what the job would.
    built: bp_mining_job::ResolvedPayouts,
    /// Group-Solo only: the member the preview names as finder (see
    /// `preview_finder`).
    finder: Option<String>,
}

impl PayoutPreview {
    async fn build(
        s: &AppState,
        addr: &bp_common::AddressId,
        reward_sats: u64,
    ) -> Result<Self, ApiError> {
        // The mode `/api/pplns/mode/:address` reports. A Blockparty member
        // sees its party's coinbase, though one that mines anyway mines in
        // its port's mode.
        let mode = crate::mode::resolve_address_mode(s, addr).await?.mode;

        // Group-Solo names a finder from the window (see `preview_finder`);
        // every other mode builds for the asker.
        let mut finder: Option<String> = None;
        let job_for = match mode {
            MiningModeResult::GroupSolo(gid) => match s.group_solo.as_ref() {
                Some(engine) => {
                    let window = engine
                        .reader()
                        .round_stats(gid)
                        .await
                        .map(|stats| stats.per_address)
                        .unwrap_or_default();
                    let named = preview_finder(addr, &window);
                    finder = Some(named.as_str().to_string());
                    named
                }
                // Without the engine the build is empty; no finder to name.
                None => addr.clone(),
            },
            MiningModeResult::Solo | MiningModeResult::Pplns | MiningModeResult::Blockparty(_) => {
                addr.clone()
            }
        };
        let engines = bp_mode_payouts::ModeEngines {
            pplns: s.pplns.as_deref(),
            group_solo: s.group_solo.as_deref(),
            blockparty: s.blockparty.as_deref().map(|bp| bp.payouts()),
            solo_fee: &s.solo_fee,
        };
        let built = engines.payouts_at(mode, &job_for, reward_sats).await;
        Ok(Self {
            mode,
            built,
            finder,
        })
    }
}

/// Who else a Team's or Blockparty's coinbase pays is its members' business:
/// their rosters show masked addresses, and one known member address must not
/// open the rest. The holder of the asked address sees the preview in full,
/// since its own miner is sent that coinbase.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PreviewViewer {
    Holder,
    Public,
}

impl PreviewViewer {
    async fn of_request(
        s: &AppState,
        headers: &HeaderMap,
        addr: &bp_common::AddressId,
    ) -> Result<Self, ApiError> {
        match require_address_token(s, headers, addr.as_str()).await {
            Ok(_) => Ok(Self::Holder),
            Err(ApiError::LoginRequired) => Ok(Self::Public),
            Err(err) => Err(err),
        }
    }

    /// The two views are cached apart, both under the address's own prefix so
    /// one invalidation drops them. The space is what keeps them apart: an
    /// [`bp_common::AddressId`] holds none, so no requested "address" can spell
    /// the holder's key.
    fn cache_key(self, prefix: &str, addr: &bp_common::AddressId) -> String {
        match self {
            Self::Holder => format!("{prefix}{} holder", addr.as_str()),
            Self::Public => format!("{prefix}{}", addr.as_str()),
        }
    }

    fn sees_members_of(self, mode: MiningModeResult) -> bool {
        match mode {
            MiningModeResult::Solo | MiningModeResult::Pplns => true,
            MiningModeResult::GroupSolo(_) | MiningModeResult::Blockparty(_) => {
                self == Self::Holder
            }
        }
    }
}

/// `shown` as it is for the asked address, shortened for any other.
fn masked_unless_own(shown: String, own: &bp_common::AddressId) -> String {
    if shown == own.as_str() {
        shown
    } else {
        bp_common::short_address(&shown)
    }
}

/// Each output of `entries` with its share of `reward_sats`.
fn payout_information(
    entries: Vec<bp_mining_job::PayoutEntry>,
    reward_sats: u64,
) -> Vec<PayoutInfoEntry> {
    entries
        .into_iter()
        .map(|p| PayoutInfoEntry::of_reward(p.address, p.sats, reward_sats))
        .collect()
}

fn mask_members(payouts: &mut [PayoutInfoEntry], own: &bp_common::AddressId) {
    for payout in payouts {
        payout.address = masked_unless_own(std::mem::take(&mut payout.address), own);
    }
}

async fn client_block_template(
    State(state): State<SharedState>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> Result<JsonBytes, ApiError> {
    use bp_common::AddressId;

    let addr = AddressId::new(address).map_err(|_| ApiError::InvalidAddress)?;
    let viewer = PreviewViewer::of_request(&state, &headers, &addr).await?;
    let key = viewer.cache_key(CLIENT_BLOCK_TEMPLATE_PREFIX, &addr);
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<ClientBlockTemplateResponse, _, ApiError>(
            key,
            TtlKind::ClientBlockTemplate,
            async move {
                let template = fetch_block_template(&s).await?;
                let reward_sats = template_reward_sats(&template);
                let preview = PayoutPreview::build(&s, &addr, reward_sats).await?;
                // The identifier the job writes into its scriptSig, group tag
                // included.
                let tag = coinbase_tag_for(&s.pool, preview.mode).await?;
                let built = preview.built.with_coinbase_tag(tag);
                let identifier = built.coinbase_identifier(&s.pool_identifier);
                let mut payouts = payout_information(built.entries, reward_sats);
                let mut finder = preview.finder;
                let sees_members = viewer.sees_members_of(preview.mode);

                let (coinbase_tx_hex, block_hex) = if payouts.is_empty() || !sees_members {
                    (String::new(), String::new())
                } else {
                    assemble_block_preview(&template, &payouts, s.network, &identifier)
                        .unwrap_or_else(|_| (String::new(), String::new()))
                };
                if !sees_members {
                    mask_members(&mut payouts, &addr);
                    finder = finder.map(|f| masked_unless_own(f, &addr));
                }
                Ok(ClientBlockTemplateResponse {
                    block_template: template,
                    mode: preview.mode.mode().as_str(),
                    payout_information: payouts,
                    group_id: preview.mode.group_id().map(|g| g.to_string()),
                    block_hex,
                    coinbase_tx_hex,
                    preview_finder: finder,
                })
            },
        )
        .await?;
    Ok(JsonBytes(bytes))
}

/// The two fields of the block-template preview that say what it pays,
/// without the template and the assembled block.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NextBlockPayoutsResponse {
    mode: &'static str,
    payout_information: Vec<PayoutInfoEntry>,
}

async fn client_next_block_payouts(
    State(state): State<SharedState>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> Result<JsonBytes, ApiError> {
    use bp_common::AddressId;

    let addr = AddressId::new(address).map_err(|_| ApiError::InvalidAddress)?;
    let viewer = PreviewViewer::of_request(&state, &headers, &addr).await?;
    let key = viewer.cache_key(CLIENT_NEXT_BLOCK_PAYOUTS_PREFIX, &addr);
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<NextBlockPayoutsResponse, _, ApiError>(
            key,
            TtlKind::ClientBlockTemplate,
            async move {
                let reward_sats = template_reward_sats(&fetch_block_template(&s).await?);
                let preview = PayoutPreview::build(&s, &addr, reward_sats).await?;
                let mut payouts = payout_information(preview.built.entries, reward_sats);
                if !viewer.sees_members_of(preview.mode) {
                    mask_members(&mut payouts, &addr);
                }
                Ok(NextBlockPayoutsResponse {
                    mode: preview.mode.mode().as_str(),
                    payout_information: payouts,
                })
            },
        )
        .await?;
    Ok(JsonBytes(bytes))
}

/// Group-Solo preview finder: the asker if it has window shares (its own job
/// names it), else the largest window share, since a shareless address cannot
/// find the block. An empty window keeps the asker, as the real job does.
fn preview_finder(
    requester: &bp_common::AddressId,
    window: &std::collections::HashMap<String, f64>,
) -> bp_common::AddressId {
    if window
        .get(requester.as_str())
        .is_some_and(|shares| *shares > 0.0)
    {
        return requester.clone();
    }
    window
        .iter()
        .filter(|(_, shares)| **shares > 0.0)
        // Ties resolve by address so the preview does not flip between polls.
        .max_by(|(a, x), (b, y)| x.total_cmp(y).then_with(|| b.cmp(a)))
        .and_then(|(address, _)| bp_common::AddressId::new(address.clone()).ok())
        .unwrap_or_else(|| requester.clone())
}

/// The tag `mode`'s coinbase carries, from the rows the Front's coinbase tag
/// cache is built from.
async fn coinbase_tag_for(
    pool: &sqlx::PgPool,
    mode: MiningModeResult,
) -> Result<Option<bp_common::CoinbaseTag>, ApiError> {
    let Some(group_id) = mode.coinbase_tag_group() else {
        return Ok(None);
    };
    Ok(bp_db::list_group_coinbase_tags(pool)
        .await?
        .into_iter()
        .find(|(g, _)| *g == group_id)
        .and_then(|(_, tag)| bp_common::CoinbaseTag::parse(&tag).ok().flatten()))
}

/// Preview coinbase + full block from the payout list and a
/// `getblocktemplate` response. Zero extranonces and a zero nonce keep the
/// preview byte-stable across renders; it is never submitted.
fn assemble_block_preview(
    template: &serde_json::Value,
    payouts: &[PayoutInfoEntry],
    network: bitcoin::Network,
    coinbase_identifier: &str,
) -> Result<(String, String), Box<dyn std::error::Error + Send + Sync>> {
    use bitcoin::hashes::Hash;
    use bitcoin::{
        block::{Header, Version as BlockVersion},
        consensus, BlockHash, CompactTarget, Transaction, TxMerkleNode,
    };
    use bp_mining_job::{
        build_mining_job, CoinbaseTemplate, MiningJob, PayoutEntry, EXTRANONCE_SLOT_LEN,
    };
    let block_height = template
        .get("height")
        .and_then(|v| v.as_u64())
        .ok_or("missing template.height")? as u32;
    let coinbase_value_sats = template
        .get("coinbasevalue")
        .and_then(|v| v.as_u64())
        .ok_or("missing template.coinbasevalue")?;
    let dwc_hex = template
        .get("default_witness_commitment")
        .and_then(|v| v.as_str())
        .ok_or("missing template.default_witness_commitment")?;
    let dwc_bytes = hex::decode(dwc_hex)?;
    // OP_RETURN OP_PUSHBYTES_36 (4-byte magic + 32-byte commitment).
    if dwc_bytes.len() < 6 + 32 {
        return Err("default_witness_commitment too short".into());
    }
    let mut witness_commitment = [0u8; 32];
    witness_commitment.copy_from_slice(&dwc_bytes[6..6 + 32]);

    let payout_entries: Vec<PayoutEntry> = payouts
        .iter()
        .map(|p| PayoutEntry {
            address: p.address.clone(),
            sats: p.sats,
        })
        .collect();
    let cb_template = CoinbaseTemplate {
        block_height,
        coinbase_value_sats,
        witness_commitment,
    };
    let job: MiningJob = build_mining_job(
        network,
        &payout_entries,
        &cb_template,
        coinbase_identifier,
        EXTRANONCE_SLOT_LEN,
        // A preview is never submitted, so no settlement hangs off it.
        [0u8; 32],
    )
    .map_err(|e| format!("build_mining_job: {e}"))?;

    let zero_e1 = [0u8; 4];
    let zero_e2 = [0u8; 8];
    let coinbase_bytes = job.witness_coinbase_with_extranonce(&zero_e1, &zero_e2);
    let coinbase_tx_hex = hex::encode(&coinbase_bytes);

    let mut txdata: Vec<Transaction> = Vec::new();
    let coinbase_tx: Transaction = consensus::deserialize(&coinbase_bytes)
        .map_err(|e| format!("coinbase deserialize: {e}"))?;
    txdata.push(coinbase_tx);
    if let Some(arr) = template.get("transactions").and_then(|v| v.as_array()) {
        for entry in arr {
            let data_hex = entry
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or("template tx missing data")?;
            let bytes = hex::decode(data_hex)?;
            let tx: Transaction = consensus::deserialize(&bytes)?;
            txdata.push(tx);
        }
    }

    let version_raw = template
        .get("version")
        .and_then(|v| v.as_i64())
        .ok_or("missing template.version")? as i32;
    let prev_hex = template
        .get("previousblockhash")
        .and_then(|v| v.as_str())
        .ok_or("missing template.previousblockhash")?;
    let mut prev_bytes = hex::decode(prev_hex)?;
    if prev_bytes.len() != 32 {
        return Err("previousblockhash must be 32 bytes".into());
    }
    prev_bytes.reverse(); // RPC returns big-endian display order.
    let prev_blockhash = BlockHash::from_byte_array(
        <[u8; 32]>::try_from(prev_bytes.as_slice()).map_err(|_| "prevhash slice")?,
    );
    let bits_hex = template
        .get("bits")
        .and_then(|v| v.as_str())
        .ok_or("missing template.bits")?;
    let bits = CompactTarget::from_consensus(u32::from_str_radix(bits_hex, 16)?);
    let time = template
        .get("curtime")
        .or_else(|| template.get("mintime"))
        .and_then(|v| v.as_u64())
        .ok_or("missing template.curtime|mintime")? as u32;

    let merkle_root =
        bitcoin::merkle_tree::calculate_root(txdata.iter().map(bitcoin::Transaction::compute_txid))
            .map(|raw| TxMerkleNode::from_raw_hash(raw.into()))
            .unwrap_or(TxMerkleNode::all_zeros());

    let header = Header {
        version: BlockVersion::from_consensus(version_raw),
        prev_blockhash,
        merkle_root,
        time,
        bits,
        nonce: 0,
    };
    let block = bitcoin::Block { header, txdata };
    let block_hex = hex::encode(consensus::serialize(&block));
    Ok((coinbase_tx_hex, block_hex))
}

// ─── /api/pool ────────────────────────────────────────────────────

/// `fee` is always `0`; the dashboard tile still reads the key.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolResponse {
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    total_hash_rate: f64,
    block_height: Option<i64>,
    total_miners: i64,
    blocks_found: Vec<FoundBlockEntry>,
    fee: i64,
}

async fn pool(State(state): State<SharedState>) -> Result<JsonBytes, ApiError> {
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<PoolResponse, _, ApiError>(
            "POOL_INFO".to_string(),
            TtlKind::PoolInfo,
            async move {
                let total_hash_rate = crate::error::or_degraded(
                    bp_client_live::pool_hashrate(s.redis.as_ref()).await,
                    || 0.0,
                )?;
                let total_miners = bp_db::count_active_sessions(&s.pool).await?;
                let blocks_found: Vec<FoundBlockEntry> = find_found_blocks(&s.pool)
                    .await?
                    .into_iter()
                    .map(|b| FoundBlockEntry {
                        height: b.height,
                        miner_address: b.miner_address,
                        worker: b.worker,
                        session_id: b.session_id,
                    })
                    .collect();
                let block_height: Option<i64> = if let Some(rpc) = s.bitcoin_rpc.as_ref() {
                    rpc.get_block_count().await.ok().map(|h| h as i64)
                } else {
                    None
                };
                Ok(PoolResponse {
                    total_hash_rate,
                    block_height,
                    total_miners,
                    blocks_found,
                    fee: 0,
                })
            },
        )
        .await?;
    Ok(JsonBytes(bytes))
}

// ─── /api/network ─────────────────────────────────────────────────

async fn network(State(state): State<SharedState>) -> Result<JsonBytes, ApiError> {
    let rpc = state
        .bitcoin_rpc
        .as_ref()
        .ok_or(ApiError::Unavailable("bitcoin-rpc not wired"))?;
    let raw = rpc.get_mining_info_raw().await?;
    Ok(JsonBytes(bytes::Bytes::from(raw.get().as_bytes().to_vec())))
}

// ─── /api/health ──────────────────────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthResponse {
    status: &'static str,
    version: String,
    uptime: u64,
    uptime_readable: String,
    checks: HealthChecks,
    timestamp: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthChecks {
    database: &'static str,
    bitcoin: Option<&'static str>,
    /// Informational only: the share path survives a Redis blip, so a cache
    /// outage does not degrade `status`.
    cache: Option<&'static str>,
    /// A stale feed degrades `status`: without fresh templates the pool
    /// cannot hand out valid work.
    tdp: Option<&'static str>,
}

async fn health(State(state): State<SharedState>) -> Result<Json<HealthResponse>, ApiError> {
    let now = chrono::Utc::now();
    let uptime_ms = (now.timestamp_millis() - state.start_time.timestamp_millis()).max(0) as u64;
    let database = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();
    let bitcoin_ok = if let Some(rpc) = state.bitcoin_rpc.as_ref() {
        Some(rpc.get_network_info().await.is_ok())
    } else {
        None
    };
    let cache_ok = if let Some(conn) = state.redis.as_ref() {
        Some(redis_health_roundtrip(conn.clone()).await)
    } else {
        None
    };
    let tdp_fresh = state.tdp.as_ref().map(|handle| {
        let last_update_at = handle.current_snapshot().last_update_at;
        tdp_is_fresh(
            last_update_at,
            state.start_time.timestamp_millis(),
            now.timestamp_millis(),
            state.tdp_staleness_threshold_ms,
        )
    });
    let status = if database && bitcoin_ok.unwrap_or(true) && tdp_fresh.unwrap_or(true) {
        "healthy"
    } else {
        "degraded"
    };
    Ok(Json(HealthResponse {
        status,
        version: state.pool_version.to_string(),
        uptime: uptime_ms,
        uptime_readable: format_uptime(uptime_ms),
        checks: HealthChecks {
            database: if database {
                "connected"
            } else {
                "disconnected"
            },
            bitcoin: bitcoin_ok.map(|b| if b { "connected" } else { "disconnected" }),
            cache: cache_ok.map(|b| if b { "connected" } else { "disconnected" }),
            tdp: tdp_fresh.map(|fresh| if fresh { "connected" } else { "stale" }),
        },
        timestamp: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    }))
}

/// Without any template yet, age counts from `start_ms`, so a core that never
/// attaches still trips the threshold.
fn tdp_is_fresh(
    last_update_at: Option<i64>,
    start_ms: i64,
    now_ms: i64,
    threshold_ms: i64,
) -> bool {
    let last = last_update_at.unwrap_or(start_ms);
    let age_ms = (now_ms - last).max(0);
    age_ms <= threshold_ms
}

/// Write and read back, so Redis must round-trip, not just accept TCP.
async fn redis_health_roundtrip(mut conn: redis::aio::ConnectionManager) -> bool {
    use redis::AsyncCommands;
    const KEY: &str = "__health_check__";
    if conn.set_ex::<_, _, ()>(KEY, "ok", 1).await.is_err() {
        return false;
    }
    matches!(conn.get::<_, Option<String>>(KEY).await, Ok(Some(v)) if v == "ok")
}

fn format_uptime(ms: u64) -> String {
    let secs = ms / 1000;
    let mins = secs / 60;
    let hours = mins / 60;
    let days = hours / 24;
    if days > 0 {
        format!("{}d {}h", days, hours % 24)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins % 60)
    } else if mins > 0 {
        format!("{}m {}s", mins, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

// ─── /api/info/chart ──────────────────────────────────────────────
//
// The in-progress slot is excluded so the chart never ends half-filled.

use crate::time_range::{
    accepted_slot_data, chart_slot_boundaries, fold_into_slots, hashrate_chart,
    max_difficulty_slot_data, ChartPoint, Range, SlotDataResponse,
};
use axum::extract::Query;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RangeQuery {
    range: Option<String>,
}

async fn chart(
    State(state): State<SharedState>,
    Query(q): Query<RangeQuery>,
) -> Result<JsonBytes, ApiError> {
    let range = Range::parse(q.range.as_deref())?;
    let key = format!("SITE_HASHRATE_GRAPH_{}", range.label());
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<Vec<ChartPoint>, _, ApiError>(key, TtlKind::Chart, async move {
            let now = bp_common::now_ms();
            let since = now - range.window_ms();
            let rows = bp_db::find_pool_share_statistics_since(&s.pool, since).await?;
            Ok(hashrate_chart(
                &chart_slot_boundaries(since),
                rows.iter().map(|r| (r.time, r.accepted as f64)),
            ))
        })
        .await?;
    Ok(JsonBytes(bytes))
}

// ─── /api/info/accepted ───────────────────────────────────────────

async fn accepted(
    State(state): State<SharedState>,
    Query(q): Query<RangeQuery>,
) -> Result<JsonBytes, ApiError> {
    let range = Range::parse(q.range.as_deref())?;
    let key = format!("POOL_ACCEPTED_STATS_{}", range.label());
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<SlotDataResponse, _, ApiError>(key, TtlKind::Accepted, async move {
            let since = bp_common::now_ms() - range.window_ms();
            let rows = bp_db::find_pool_share_statistics_since(&s.pool, since).await?;
            Ok(accepted_slot_data(
                &chart_slot_boundaries(since),
                rows.iter().map(|r| (r.time, r.accepted as f64)),
            ))
        })
        .await?;
    Ok(JsonBytes(bytes))
}

// ─── /api/info/max-difficulty ─────────────────────────────────────

async fn max_difficulty(
    State(state): State<SharedState>,
    Query(q): Query<RangeQuery>,
) -> Result<JsonBytes, ApiError> {
    let range = Range::parse(q.range.as_deref())?;
    let key = format!("POOL_MAX_DIFFICULTY_{}", range.label());
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<SlotDataResponse, _, ApiError>(key, TtlKind::Accepted, async move {
            let since = bp_common::now_ms() - range.window_ms();
            let rows = bp_db::find_pool_share_statistics_since(&s.pool, since).await?;
            Ok(max_difficulty_slot_data(
                &chart_slot_boundaries(since),
                rows.iter().map(|r| (r.time, r.max_difficulty as f64)),
            ))
        })
        .await?;
    Ok(JsonBytes(bytes))
}

// ─── /api/info/workers ────────────────────────────────────────────

async fn workers(
    State(state): State<SharedState>,
    Query(q): Query<RangeQuery>,
) -> Result<JsonBytes, ApiError> {
    let range = Range::parse(q.range.as_deref())?;
    let key = format!("POOL_WORKER_STATS_{}", range.label());
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<SlotDataResponse, _, ApiError>(key, TtlKind::Workers, async move {
            let since = bp_common::now_ms() - range.window_ms();
            let counts = bp_db::find_pool_worker_counts_since(&s.pool, since).await?;
            Ok(worker_slots(
                &chart_slot_boundaries(since),
                counts
                    .into_iter()
                    .map(|c| (c.time, (c.addresses, c.workers))),
            ))
        })
        .await?;
    Ok(JsonBytes(bytes))
}

/// `(slot end, (addresses, workers))` counts → one bucket per slot. A row's
/// time is a slot end, so each lands on its own boundary and nothing is
/// counted twice.
fn worker_slots(
    boundaries: &[i64],
    counts: impl IntoIterator<Item = (i64, (i64, i64))>,
) -> SlotDataResponse {
    let slots = fold_into_slots(
        boundaries,
        counts,
        |(addresses, workers): &mut (i64, i64), (a, w)| {
            *addresses += a;
            *workers += w;
        },
    );
    SlotDataResponse::from_slots(slots, |(addresses, workers)| {
        BTreeMap::from([
            ("addresses".to_string(), addresses as f64),
            ("workers".to_string(), workers as f64),
        ])
    })
}

// ─── /api/info/rejected ───────────────────────────────────────────

/// Pre-filled into every slot so the UI's per-reason series stay continuous.
pub(crate) const REJECT_REASON_KEYS: &[&str] = &[
    "OtherUnknown",
    "JobNotFound",
    "DuplicateShare",
    "LowDifficultyShare",
    "UnauthorizedWorker",
    "NotSubscribed",
    "Stale",
    "VersionRollingNotAllowed",
];

/// Maps a stored reason onto its key in [`REJECT_REASON_KEYS`]; anything else
/// counts as `OtherUnknown`.
pub(crate) fn normalise_reject_reason(raw: &str) -> &'static str {
    match raw {
        "OtherUnknown" => "OtherUnknown",
        "JobNotFound" => "JobNotFound",
        "DuplicateShare" => "DuplicateShare",
        "LowDifficultyShare" => "LowDifficultyShare",
        "VersionRollingNotAllowed" => "VersionRollingNotAllowed",
        "UnauthorizedWorker" => "UnauthorizedWorker",
        "NotSubscribed" => "NotSubscribed",
        "Stale" => "Stale",
        _ => "OtherUnknown",
    }
}

async fn rejected(
    State(state): State<SharedState>,
    Query(q): Query<RangeQuery>,
) -> Result<JsonBytes, ApiError> {
    let range = Range::parse(q.range.as_deref())?;
    let key = format!("POOL_REJECTED_STATS_{}", range.label());
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<SlotDataResponse, _, ApiError>(key, TtlKind::Rejected, async move {
            let since = bp_common::now_ms() - range.window_ms();
            let rows = bp_db::find_pool_rejected_statistics_since(&s.pool, since).await?;
            Ok(rejected_slots(
                &chart_slot_boundaries(since),
                rows.iter()
                    .map(|r| (r.time, (r.reason.as_str(), r.count as f64))),
            ))
        })
        .await?;
    Ok(JsonBytes(bytes))
}

fn rejected_slots<'a>(
    boundaries: &[i64],
    samples: impl IntoIterator<Item = (i64, (&'a str, f64))>,
) -> SlotDataResponse {
    let slots = fold_into_slots(
        boundaries,
        samples,
        |seen: &mut BTreeMap<String, f64>, (reason, count)| {
            *seen
                .entry(normalise_reject_reason(reason).to_string())
                .or_default() += count;
        },
    );
    SlotDataResponse::from_slots(slots, with_all_reasons)
}

/// Every key of [`REJECT_REASON_KEYS`], defaulted, plus whatever `seen` holds.
fn with_all_reasons<X: Default>(seen: BTreeMap<String, X>) -> BTreeMap<String, X> {
    let mut counts: BTreeMap<String, X> = REJECT_REASON_KEYS
        .iter()
        .map(|&k| (k.to_string(), X::default()))
        .collect();
    counts.extend(seen);
    counts
}

/// `diff_minus_one` is the share-difficulty sum at the moment of rejection.
#[derive(Serialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RejectCounts {
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    count: f64,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    diff_minus_one: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RejectedSlot {
    time: String,
    counts: BTreeMap<String, RejectCounts>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RejectSlotsResponse {
    slot_data: Vec<RejectedSlot>,
}

/// One `(time, (reason, count, diff1))` sample per reject reason of a
/// `client_statistics_entity` row, the input [`rejected_by_reason_slots`]
/// takes. The `match` makes a new `RejectedReason` a compile error here.
pub(crate) fn client_reject_samples(
    r: &bp_db::ClientStatisticsRow,
) -> impl Iterator<Item = (i64, (&'static str, f64, f64))> + '_ {
    use bp_stats::RejectedReason as R;
    [
        R::JobNotFound,
        R::DuplicateShare,
        R::LowDifficulty,
        R::VersionRollingNotAllowed,
        R::Stale,
    ]
    .into_iter()
    .map(move |reason| {
        let (count, diff1) = match reason {
            R::JobNotFound => (
                r.rejected_job_not_found_count,
                r.rejected_job_not_found_diff1,
            ),
            R::DuplicateShare => (
                r.rejected_duplicate_share_count,
                r.rejected_duplicate_share_diff1,
            ),
            R::LowDifficulty => (
                r.rejected_low_difficulty_share_count,
                r.rejected_low_difficulty_share_diff1,
            ),
            R::VersionRollingNotAllowed => (
                r.rejected_version_rolling_count,
                r.rejected_version_rolling_diff1,
            ),
            R::Stale => (r.rejected_stale_count, r.rejected_stale_diff1),
        };
        (
            r.time,
            (reason.as_str(), f64::from(count), f64::from(diff1)),
        )
    })
}

pub(crate) fn rejected_by_reason_slots<'a>(
    boundaries: &[i64],
    samples: impl IntoIterator<Item = (i64, (&'a str, f64, f64))>,
) -> RejectSlotsResponse {
    let slots = fold_into_slots(
        boundaries,
        samples,
        |seen: &mut BTreeMap<String, RejectCounts>, (reason, count, diff1)| {
            let entry = seen
                .entry(normalise_reject_reason(reason).to_string())
                .or_default();
            entry.count += count;
            entry.diff_minus_one += diff1;
        },
    );
    RejectSlotsResponse {
        slot_data: slots
            .into_iter()
            .map(|(b, seen)| RejectedSlot {
                time: crate::time_range::format_iso_ms(b),
                counts: with_all_reasons(seen),
            })
            .collect(),
    }
}

// ─── /api/info/shares ─────────────────────────────────────────────

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SharesResponse {
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    accepted_1d: f64,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    rejected_1d: f64,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    accepted_14d: f64,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    rejected_14d: f64,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    accepted_30d: f64,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    rejected_30d: f64,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    accepted_since_block: f64,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    rejected_since_block: f64,
}

async fn shares(State(state): State<SharedState>) -> Result<JsonBytes, ApiError> {
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<SharesResponse, _, ApiError>(
            "POOL_SHARE_TOTALS".to_string(),
            TtlKind::Shares,
            async move {
                let now = bp_common::now_ms();
                const DAY: i64 = 24 * 60 * 60 * 1000;
                // With no block ever found, epoch yields the cumulative total.
                let since_block = bp_db::last_found_block_at(&s.pool).await?.unwrap_or(0);
                // One read back to the earliest window; each sum filters it.
                let rows = bp_db::find_pool_share_statistics_since(
                    &s.pool,
                    since_block.min(now - 30 * DAY),
                )
                .await?;
                let sums = |since: i64| {
                    rows.iter()
                        .filter(|r| r.time >= since)
                        .fold((0.0, 0.0), |(a, r), row| {
                            (a + row.accepted as f64, r + row.rejected as f64)
                        })
                };
                let (accepted_1d, rejected_1d) = sums(now - DAY);
                let (accepted_14d, rejected_14d) = sums(now - 14 * DAY);
                let (accepted_30d, rejected_30d) = sums(now - 30 * DAY);
                let (accepted_since_block, rejected_since_block) = sums(since_block);

                Ok(SharesResponse {
                    accepted_1d,
                    rejected_1d,
                    accepted_14d,
                    rejected_14d,
                    accepted_30d,
                    rejected_30d,
                    accepted_since_block,
                    rejected_since_block,
                })
            },
        )
        .await?;
    Ok(JsonBytes(bytes))
}

// ─── /api/info ────────────────────────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FoundBlockEntry {
    height: i64,
    miner_address: String,
    worker: String,
    session_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserAgentEntry {
    user_agent: Option<String>,
    count: i64,
    #[serde(serialize_with = "crate::time_range::ser_f32_jsnum")]
    best_difficulty: f32,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    total_hash_rate: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HighScoreEntry {
    /// ISO-8601 timestamp; null if `updatedAt` is unrepresentable.
    updated_at: Option<String>,
    #[serde(serialize_with = "crate::time_range::ser_f64_jsnum")]
    best_difficulty: f64,
    best_difficulty_user_agent: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InfoResponse {
    block_data: Vec<FoundBlockEntry>,
    user_agents: Vec<UserAgentEntry>,
    high_scores: Vec<HighScoreEntry>,
    /// Front start time as an ISO-8601 string, not a duration.
    uptime: String,
}

/// The front's boot time, so a satellite restart leaves the uptime alone.
/// Falls back to this process's own start when the key or Redis is missing.
async fn pool_started_at(state: &crate::state::AppState) -> chrono::DateTime<chrono::Utc> {
    let Some(mut conn) = state.redis.clone() else {
        return state.start_time;
    };
    match crate::core_start::read_core_started_at(&mut conn).await {
        Ok(Some(at)) => at,
        Ok(None) => state.start_time,
        Err(err) => {
            tracing::warn!(%err, "/api/info: core start time unreadable; reporting API start");
            state.start_time
        }
    }
}

/// Session rows in the shape the `userAgents` aggregation groups.
pub(crate) fn user_agent_rows(
    sessions: Vec<bp_db::ClientRow>,
) -> Vec<bp_client_live::UserAgentSessionRow> {
    sessions
        .into_iter()
        .map(|r| bp_client_live::UserAgentSessionRow {
            user_agent: r.user_agent,
            address: r.address.into_inner(),
            worker: r.client_name,
            session_id: r.session_id,
            best_difficulty: r.best_difficulty,
        })
        .collect()
}

async fn info(State(state): State<SharedState>) -> Result<JsonBytes, ApiError> {
    let s = state.clone();
    let bytes = state
        .cache
        .get_or_fetch::<InfoResponse, _, ApiError>(
            "SITE_INFO".to_string(),
            TtlKind::SiteInfo,
            async move {
                let blocks = find_found_blocks(&s.pool).await?;
                let sessions = bp_db::find_active_session_keys(&s.pool).await?;
                let rows = user_agent_rows(sessions);
                let agents = crate::error::or_degraded(
                    bp_client_live::aggregate_by_user_agent(s.redis.as_ref(), &rows).await,
                    || bp_client_live::aggregate_offline(&rows),
                )?;
                let scores = find_high_scores(&s.pool).await?;
                Ok(InfoResponse {
                    block_data: blocks
                        .into_iter()
                        .map(|b| FoundBlockEntry {
                            height: b.height,
                            miner_address: b.miner_address,
                            worker: b.worker,
                            session_id: b.session_id,
                        })
                        .collect(),
                    user_agents: agents
                        .into_iter()
                        .map(|a| UserAgentEntry {
                            user_agent: a.user_agent,
                            count: a.count,
                            best_difficulty: a.best_difficulty as f32,
                            total_hash_rate: a.total_hash_rate,
                        })
                        .collect(),
                    high_scores: scores
                        .into_iter()
                        .map(|s| HighScoreEntry {
                            updated_at: s.updated_at,
                            best_difficulty: s.best_difficulty,
                            best_difficulty_user_agent: s.best_difficulty_user_agent,
                        })
                        .collect(),
                    uptime: pool_started_at(&s)
                        .await
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                })
            },
        )
        .await?;
    Ok(JsonBytes(bytes))
}

// ─── /api/info/chart/mode/:mode ────────────────────────────────────
//
// Unknown `:mode` answers an empty array.

async fn chart_mode(
    State(state): State<SharedState>,
    Path(mode_str): Path<String>,
    Query(q): Query<RangeQuery>,
) -> Result<Json<Vec<ChartPoint>>, ApiError> {
    let mode: MiningMode = match mode_str.parse() {
        Ok(m) => m,
        Err(_) => return Ok(Json(Vec::new())),
    };
    // Defaults to the week the stats page shows.
    let range = Range::parse(Some(q.range.as_deref().unwrap_or("7d")))?;
    let since = bp_common::now_ms() - range.window_ms();
    let rows = find_pool_mode_hashrate_since(&state.pool, mode, since).await?;
    // A mode nobody mined in the window answers `[]`: the stats page reads an
    // empty series as "mode inactive" and leaves it out of the chart.
    if rows.is_empty() {
        return Ok(Json(Vec::new()));
    }
    Ok(Json(hashrate_chart(
        &chart_slot_boundaries(since),
        rows.iter().map(|r| (r.time, r.diff as f64)),
    )))
}

#[cfg(test)]
mod slot_json_tests {
    use super::*;

    const S: i64 = 600_000;
    const T0: i64 = 1_700_000_400_000;
    const BOUNDARIES: [i64; 3] = [T0, T0 + S, T0 + 2 * S];

    fn json<T: serde::Serialize>(v: &T) -> String {
        serde_json::to_string(v).unwrap()
    }

    /// `/api/info/accepted`.
    #[test]
    fn accepted_json_is_unchanged() {
        let samples = vec![
            (T0, 1.5),
            (T0, 0.1_f32 as f64),
            (T0 + S + 123, 2.0),
            (T0 - S, 99.0),
            (T0 + 3 * S, 77.0),
        ];
        assert_eq!(
            json(&accepted_slot_data(&BOUNDARIES, samples)),
            r#"{"slotData":[{"time":"2023-11-14T22:20:00.000Z","counts":{"accepted":1.6000000014901161}},{"time":"2023-11-14T22:30:00.000Z","counts":{"accepted":2}},{"time":"2023-11-14T22:40:00.000Z","counts":{"accepted":0}}]}"#
        );
    }

    /// Max-difficulty keeps the highest share per slot, not the sum or last row.
    #[test]
    fn max_difficulty_json_keeps_the_highest_share_per_slot() {
        let samples = vec![
            (T0, 500.0),
            (T0, 300.0),
            (T0 + S + 5, 7.0),
            (T0 - S, 9e9),
            (T0 + 3 * S, 1e9),
        ];
        assert_eq!(
            json(&max_difficulty_slot_data(&BOUNDARIES, samples)),
            r#"{"slotData":[{"time":"2023-11-14T22:20:00.000Z","counts":{"maxDifficulty":500}},{"time":"2023-11-14T22:30:00.000Z","counts":{"maxDifficulty":7}},{"time":"2023-11-14T22:40:00.000Z","counts":{"maxDifficulty":0}}]}"#
        );
    }

    /// `/api/info/workers` — distinct addresses and (address, worker) pairs.
    #[test]
    fn workers_json_is_unchanged() {
        let counts = vec![(T0, (2, 3)), (T0 + S, (1, 1)), (T0 + 3 * S, (1, 1))];
        assert_eq!(
            json(&worker_slots(&BOUNDARIES, counts)),
            r#"{"slotData":[{"time":"2023-11-14T22:20:00.000Z","counts":{"addresses":2,"workers":3}},{"time":"2023-11-14T22:30:00.000Z","counts":{"addresses":1,"workers":1}},{"time":"2023-11-14T22:40:00.000Z","counts":{"addresses":0,"workers":0}}]}"#
        );
    }

    /// `/api/info/rejected` — counts only, every known reason pre-filled.
    #[test]
    fn rejected_json_is_unchanged() {
        let samples = vec![
            (T0, ("JobNotFound", 2.0)),
            (T0, ("JobNotFound", 1.0)),
            (T0, ("LowDifficultyShare", 0.1_f32 as f64)),
            (T0, ("something-new", 3.0)),
            (T0 + S + 7, ("Stale", 4.0)),
            (T0 + 3 * S, ("Stale", 50.0)),
        ];
        assert_eq!(
            json(&rejected_slots(&BOUNDARIES, samples)),
            r#"{"slotData":[{"time":"2023-11-14T22:20:00.000Z","counts":{"DuplicateShare":0,"JobNotFound":3,"LowDifficultyShare":0.10000000149011612,"NotSubscribed":0,"OtherUnknown":3,"Stale":0,"UnauthorizedWorker":0,"VersionRollingNotAllowed":0}},{"time":"2023-11-14T22:30:00.000Z","counts":{"DuplicateShare":0,"JobNotFound":0,"LowDifficultyShare":0,"NotSubscribed":0,"OtherUnknown":0,"Stale":4,"UnauthorizedWorker":0,"VersionRollingNotAllowed":0}},{"time":"2023-11-14T22:40:00.000Z","counts":{"DuplicateShare":0,"JobNotFound":0,"LowDifficultyShare":0,"NotSubscribed":0,"OtherUnknown":0,"Stale":0,"UnauthorizedWorker":0,"VersionRollingNotAllowed":0}}]}"#
        );
    }

    /// A client row with every reject column at zero except the given ones.
    fn client_row(time: i64, worker: &str) -> bp_db::ClientStatisticsRow {
        bp_db::ClientStatisticsRow {
            address: bp_common::AddressId::new("bc1qalice".to_string()).unwrap(),
            client_name: worker.to_string(),
            session_id: "s".to_string(),
            time,
            shares: 0.0,
            rejected_job_not_found_count: 0,
            rejected_job_not_found_diff1: 0.0,
            rejected_duplicate_share_count: 0,
            rejected_duplicate_share_diff1: 0.0,
            rejected_low_difficulty_share_count: 0,
            rejected_low_difficulty_share_diff1: 0.0,
            rejected_version_rolling_count: 0,
            rejected_version_rolling_diff1: 0.0,
            rejected_stale_count: 0,
            rejected_stale_diff1: 0.0,
            max_difficulty: 0.0,
        }
    }

    /// The per-reason columns of `client_statistics_entity`, summed over
    /// workers, give the JSON the per-address reject rows gave: the one
    /// table the rejected charts read now carries the same numbers.
    #[test]
    fn client_reject_columns_match_the_per_reason_rows() {
        let mut a = client_row(T0, "w1");
        a.rejected_job_not_found_count = 2;
        a.rejected_job_not_found_diff1 = 1.5;
        a.rejected_stale_count = 1;
        a.rejected_stale_diff1 = 0.25;
        let mut b = client_row(T0, "w2");
        b.rejected_job_not_found_count = 1;
        b.rejected_job_not_found_diff1 = 0.5;
        b.rejected_version_rolling_count = 3;
        b.rejected_version_rolling_diff1 = 6.0;
        let mut c = client_row(T0 + S + 7, "w1");
        c.rejected_duplicate_share_count = 4;
        c.rejected_duplicate_share_diff1 = 2.0;
        c.rejected_low_difficulty_share_count = 5;
        c.rejected_low_difficulty_share_diff1 = 1.25;
        // Accepted-only row: contributes nothing.
        let d = client_row(T0 + S, "w3");
        let rows = [a, b, c, d];

        let per_reason_rows = vec![
            (T0, ("JobNotFound", 3.0, 2.0)),
            (T0, ("Stale", 1.0, 0.25)),
            (T0, ("VersionRollingNotAllowed", 3.0, 6.0)),
            (T0 + S + 7, ("DuplicateShare", 4.0, 2.0)),
            (T0 + S + 7, ("LowDifficultyShare", 5.0, 1.25)),
        ];
        assert_eq!(
            json(&rejected_by_reason_slots(
                &BOUNDARIES,
                rows.iter().flat_map(client_reject_samples)
            )),
            json(&rejected_by_reason_slots(&BOUNDARIES, per_reason_rows)),
        );
    }
}

#[cfg(test)]
mod tests {
    /// The front's start wins over the API's own; without it, the API's.
    #[tokio::test]
    async fn info_uptime_is_the_front_start_and_falls_back_to_the_api_start() {
        let Some(redis) =
            bp_test_support::connect_redis_in_range_or_skip(bp_test_support::redis_db::API, 2)
                .await
        else {
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1/unused")
            .expect("lazy pool");
        let mut state = crate::state::AppState::new(pool, "0.0.0");
        let api_start = chrono::DateTime::from_timestamp_millis(1_790_000_500_000).unwrap();
        let front_start = chrono::DateTime::from_timestamp_millis(1_790_000_000_000).unwrap();
        state.start_time = api_start;

        assert_eq!(pool_started_at(&state).await, api_start, "no Redis handle");

        state.redis = Some(redis.clone());
        assert_eq!(pool_started_at(&state).await, api_start, "key missing");

        let mut conn = redis;
        crate::core_start::write_core_started_at(&mut conn, front_start)
            .await
            .unwrap();
        assert_eq!(pool_started_at(&state).await, front_start, "key set");
    }

    /// `previewFinder` is omitted, not null, when unset.
    #[test]
    fn preview_finder_field_is_absent_unless_set() {
        let response = |finder: Option<&str>| ClientBlockTemplateResponse {
            block_template: serde_json::json!({}),
            mode: "pplns",
            payout_information: Vec::new(),
            group_id: None,
            block_hex: String::new(),
            coinbase_tx_hex: String::new(),
            preview_finder: finder.map(str::to_string),
        };
        let without = serde_json::to_value(response(None)).unwrap();
        assert!(without.get("previewFinder").is_none());
        let with = serde_json::to_value(response(Some("bc1qfinder"))).unwrap();
        assert_eq!(with["previewFinder"], "bc1qfinder");
    }

    /// The slim preview carries what it pays and nothing of the template.
    #[test]
    fn next_block_payouts_carry_only_the_mode_and_the_payouts() {
        let response = NextBlockPayoutsResponse {
            mode: "pplns",
            payout_information: payout_information(
                vec![bp_mining_job::PayoutEntry {
                    address: "bc1qminer".to_string(),
                    sats: 25,
                }],
                100,
            ),
        };
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            serde_json::json!({
                "mode": "pplns",
                "payoutInformation": [{"address": "bc1qminer", "percent": 25, "sats": 25}],
            })
        );
    }

    #[test]
    fn preview_finder_is_the_asker_only_when_it_has_window_shares() {
        use bp_common::AddressId;
        use std::collections::HashMap;
        let asker =
            AddressId::new("bc1qs84n0jqe6qdu4dzk4vjjfnnk9n8ulz5v72tts8".to_string()).unwrap();
        let top = "bc1qxd6lw5eeuv82sjl6qelac6er98grz5cnjc53v8".to_string();
        let small = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string();

        // Mining: the preview is the asker's own job.
        let mining = HashMap::from([(asker.as_str().to_string(), 5.0), (top.clone(), 3_000.0)]);
        assert_eq!(preview_finder(&asker, &mining), asker);

        // Not mining: the largest window share is the finder, not the asker.
        let idle = HashMap::from([(top.clone(), 3_673_618_500.0), (small, 1_172.0)]);
        assert_eq!(preview_finder(&asker, &idle).as_str(), top);

        // A zero entry is no share either.
        let zero = HashMap::from([(asker.as_str().to_string(), 0.0), (top.clone(), 10.0)]);
        assert_eq!(preview_finder(&asker, &zero).as_str(), top);

        // Empty window: the asker bootstraps it.
        assert_eq!(preview_finder(&asker, &HashMap::new()), asker);
    }

    use super::*;

    /// A Team's preview writes the tag its real job writes; Solo writes none.
    #[tokio::test]
    async fn a_team_preview_carries_the_teams_coinbase_tag() {
        let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
            return;
        };
        let gid = uuid::Uuid::new_v4();
        bp_db::insert_pplns_group(
            &pool,
            gid,
            &format!("preview-tag-{gid}"),
            &bp_common::AddressId::new("bc1qpreviewtagcreator").unwrap(),
            "h",
            false,
            bp_group_mgmt::group::PayoutMode::Prop,
            1,
        )
        .await
        .expect("insert team");
        sqlx::query(r#"UPDATE pplns_group SET "coinbaseTag" = 'teamtag' WHERE id = $1"#)
            .bind(gid)
            .execute(&pool)
            .await
            .expect("set tag");

        let team = coinbase_tag_for(&pool, MiningModeResult::GroupSolo(gid))
            .await
            .expect("tag read");
        let solo = coinbase_tag_for(&pool, MiningModeResult::Solo)
            .await
            .expect("tag read");
        sqlx::query("DELETE FROM pplns_group WHERE id = $1")
            .bind(gid)
            .execute(&pool)
            .await
            .ok();

        assert_eq!(team.map(|t| t.as_str().to_string()), Some("teamtag".into()));
        assert!(solo.is_none());
    }

    /// A preview row's percent is its share of the reward; a zero reward
    /// shows 0 % instead of dividing by zero.
    #[test]
    fn a_preview_row_is_its_share_of_the_reward() {
        let row = PayoutInfoEntry::of_reward("a".into(), 25, 100);
        assert_eq!((row.address.as_str(), row.sats), ("a", 25));
        assert!((row.percent - 25.0).abs() < 1e-12);
        assert_eq!(PayoutInfoEntry::of_reward("a".into(), 25, 0).percent, 0.0);
    }

    #[test]
    fn format_uptime_seconds_only() {
        assert_eq!(format_uptime(45_000), "45s");
    }

    #[test]
    fn tdp_fresh_when_recent_template() {
        let now = 1_000_000_000;
        assert!(tdp_is_fresh(Some(now - 10_000), now - 60_000, now, 120_000));
    }

    #[test]
    fn tdp_stale_when_template_older_than_threshold() {
        let now = 1_000_000_000;
        assert!(!tdp_is_fresh(
            Some(now - 300_000),
            now - 600_000,
            now,
            120_000
        ));
    }

    #[test]
    fn tdp_no_template_measures_age_from_start() {
        let now = 1_000_000_000;
        // Booted 10s ago, no template yet → still inside the window.
        assert!(tdp_is_fresh(None, now - 10_000, now, 120_000));
        // Booted 5min ago, core never fed a template → stale.
        assert!(!tdp_is_fresh(None, now - 300_000, now, 120_000));
    }

    #[test]
    fn tdp_clock_skew_backwards_is_not_stale() {
        let now = 1_000_000_000;
        assert!(tdp_is_fresh(Some(now + 5_000), now, now, 120_000));
    }

    #[test]
    fn format_uptime_minutes_and_seconds() {
        assert_eq!(format_uptime(2 * 60_000 + 30_000), "2m 30s");
    }

    #[test]
    fn format_uptime_hours_and_minutes() {
        assert_eq!(format_uptime(3 * 3_600_000 + 17 * 60_000), "3h 17m");
    }

    #[test]
    fn format_uptime_days_and_hours() {
        assert_eq!(format_uptime(2 * 86_400_000 + 5 * 3_600_000), "2d 5h");
    }

    #[test]
    fn is_public_ip_classifies_correctly() {
        // Private ranges
        assert!(!is_public_ip("10.0.0.1"));
        assert!(!is_public_ip("10.255.255.255"));
        assert!(!is_public_ip("172.16.0.1"));
        assert!(!is_public_ip("172.31.255.255"));
        assert!(!is_public_ip("192.168.1.1"));
        assert!(!is_public_ip("127.0.0.1"));
        // IPv6 loopback + ULA + link-local
        assert!(!is_public_ip("::1"));
        assert!(!is_public_ip("fc00::1"));
        assert!(!is_public_ip("fd12:3456::1"));
        assert!(!is_public_ip("fe80::1"));
        // Public ranges
        assert!(is_public_ip("8.8.8.8"));
        assert!(is_public_ip("1.1.1.1"));
        assert!(is_public_ip("2001:db8::1"));
    }

    #[test]
    fn extract_ip_handles_ipv4_with_port() {
        assert_eq!(extract_ip("1.2.3.4:8333"), Some("1.2.3.4".to_string()));
    }

    #[test]
    fn extract_ip_handles_ipv6_bracket_form() {
        assert_eq!(extract_ip("[::1]:8333"), Some("::1".to_string()));
    }

    #[test]
    fn extract_ip_handles_no_port() {
        assert_eq!(extract_ip("1.2.3.4"), Some("1.2.3.4".to_string()));
    }

    #[test]
    fn normalise_reject_reason_counts_an_unknown_reason_as_other() {
        assert_eq!(normalise_reject_reason("totally-unknown"), "OtherUnknown");
    }

    #[test]
    fn normalise_reject_reason_passthrough_camel_forms() {
        for key in REJECT_REASON_KEYS {
            assert_eq!(normalise_reject_reason(key), *key);
        }
    }
}
