// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pins the coinbase reservation against the cut: with a block packed to
//! within a few hundred WU of its limit, a coinbase cut to a budget is
//! rejected under the reservation for a budget 3 500 WU smaller and accepted
//! under the reservation for its own. The test sets the reservation on the
//! TDP handle itself; the autoscaler driver does not run here. Also pins the
//! cut telemetry the autoscaler reads.

use std::collections::HashMap;
use std::time::Duration;

use bitcoin::Network;
use bp_common::{AddressId, Sats};
use bp_mining_job::{build_mining_job_from_tdp, PayoutEntry, EXTRANONCE_SLOT_LEN};
use bp_pplns::{
    build_weight_distribution, WeightDistribution, WeightDistributionInput, WithheldValue,
};
use bp_regtest_harness::{RegtestConfig, RegtestNode};
use bp_template_distribution::{NewTemplate, TdpConfig, TdpHandle, TemplateUpdate};
use bp_test_support::poll_for_height;
use bp_test_support::wait_for_any_paired_template as wait_for_paired_template;
use serde_json::json;
use tokio::sync::broadcast;

const FEE_ADDR: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const TEST_NETWORK: Network = Network::Bitcoin;
/// Blocks mined before the test block: every fill transaction spends its own
/// matured coinbase, and there are 84 of them, so at least 184.
const SETUP_BLOCKS: u32 = 230;

/// The smaller budget, whose reservation the coinbase must not fit.
const B0_BUDGET: u32 = 50_000;
/// The budget the coinbase is cut to, and the reservation it must fit.
const B1_BUDGET: u32 = 53_500;
/// A budget no output is cut at, for the telemetry comparison.
const UNCUT_BUDGET: u32 = 350_000;
/// What the template library reserves on top of `4 × max_additional_size`,
/// for the block header, the transaction count and its own margin.
const LIBRARY_FIXED_RESERVED_WU: u32 = 1_168;
/// More than one small top-up transaction weighs: the most a packed block
/// leaves free. The coinbase must exceed the `B0` reservation by more than
/// this for its rejection to say anything.
const SMALL_TX_WU: u32 = 600;
/// P2WPKH outputs in the coinbase; stays under the 64 kB `B064K` submit limit.
const MINER_COUNT: usize = 2_000;
/// Mempool fill target, above core's `B0` tx-selection cap so it binds.
const MEMPOOL_TARGET_VBYTES: u64 = 990_000;
/// Fee rates (sat/vB) of the three fill tiers, falling, so core selects
/// large, then medium, then small.
const LARGE_FEE_RATE: u32 = 20;
const MEDIUM_FEE_RATE: u32 = 10;
const SMALL_FEE_RATE: u32 = 5;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)]
async fn a_cut_coinbase_fits_its_own_reservation_and_not_a_smaller_one() {
    let cfg = RegtestConfig::default();
    if !cfg.is_available() {
        eprintln!(
            "skipping coinbase reservation regtest — {}",
            cfg.unavailable_reason()
        );
        return;
    }

    let node = RegtestNode::start_with(cfg).await.expect("regtest start");
    node.ensure_wallet().await.expect("wallet");
    // Independent mature coinbases fund the fill txs without mempool-chain limits.
    node.generate_to_self(SETUP_BLOCKS)
        .await
        .expect("mine for maturity + funding");

    // ── Attach TDP with the B0 reservation ─────────────────────────────
    let tdp = TdpHandle::spawn(
        TdpConfig::new(node.ipc_socket_path())
            .with_fee_threshold(1)
            .with_min_interval_secs(1)
            .with_coinbase_constraints(bp_mining_job::coinbase_constraints_for_budget(B0_BUDGET)),
    )
    .expect("TdpHandle::spawn");
    // Nothing is mined below, so this prev-hash stays valid for every
    // template. The mempool is still empty, so this template's value is the
    // subsidy alone: the §4 revenue every coinbase below claims. Claiming
    // less than a later template's due is valid.
    let mut rx = tdp.subscribe();
    let (boot, prev) = wait_for_paired_template(&mut rx).await;
    let subsidy = boot.coinbase_tx_value_remaining;

    // ── Telemetry: the same demand under pressure vs with headroom ──────
    let miners = generate_p2wpkh_miners(MINER_COUNT);
    let fee_addr = AddressId::new(FEE_ADDR.to_string()).expect("fee addr");

    // At the small budget the §4 cut fires: the autoscaler's increase signal.
    let pressured = build_distribution(&miners, &fee_addr, B0_BUDGET, subsidy);
    assert!(
        pressured.budget_telemetry.utilization() >= 1.0,
        "under-budget build must report utilization ≥ 1.0 (got {})",
        pressured.budget_telemetry.utilization()
    );
    assert!(
        pressured.budget_telemetry.trimmed_count > 0,
        "under-budget build must report a firing cut"
    );

    // At the generous budget nothing is cut: the steady-state signal.
    let uncut = build_distribution(&miners, &fee_addr, UNCUT_BUDGET, subsidy);
    assert!(
        uncut.budget_telemetry.utilization() < 1.0,
        "generous build must report headroom (got {})",
        uncut.budget_telemetry.utilization()
    );
    assert_eq!(
        uncut.budget_telemetry.trimmed_count, 0,
        "generous build must not cut"
    );
    assert_eq!(
        uncut.published().count(),
        MINER_COUNT,
        "all miners must survive the generous budget"
    );
    assert_eq!(
        pressured.budget_telemetry.desired_weight, uncut.budget_telemetry.desired_weight,
        "desired_weight is a property of the demand, not the budget"
    );

    // ── The coinbase under test: cut to B1 ─────────────────────────────
    // Evaluated once at the subsidy, so both templates get the same payout
    // outputs and only the reservation decides accept vs reject.
    let dist = build_distribution(&miners, &fee_addr, B1_BUDGET, subsidy);
    assert!(
        dist.budget_telemetry.trimmed_count > 0,
        "precondition: the cut fires at B1"
    );
    let entries = dist.payout_entries_at(subsidy).expect("§4 payout vector");
    let total: u64 = entries.iter().map(|(_, s)| *s).sum();
    assert_eq!(total, subsidy, "the §4 vector must consume exactly T");
    let payouts: Vec<PayoutEntry> = entries
        .iter()
        .map(|(a, s)| PayoutEntry {
            address: a.as_str().to_string(),
            sats: *s,
        })
        .collect();
    eprintln!(
        "[reservation] distribution published {} outputs (incl. pool output)",
        payouts.len()
    );

    // ── Fill the mempool so the reservation binds, then pack it tight ──
    fill_mempool(&node, MEMPOOL_TARGET_VBYTES).await;
    top_up_mempool(&node).await;

    // ── Template under B0 (block packed) → coinbase → expect REJECT ────
    // A constraints message makes the template library build a fresh
    // template from the mempool as it stands. A fee-driven update is no use
    // here: one more transaction need not raise a tightly packed block's fees.
    let mut rx0 = tdp.subscribe();
    tdp.set_coinbase_constraints(bp_mining_job::coinbase_constraints_for_budget(B0_BUDGET))
        .await
        .expect("set_coinbase_constraints (B0 again)");
    let tpl0 = wait_for_new_template(&mut rx0).await;
    let (job0, cb_weight) = build_job(&payouts, &tpl0, dist.fingerprint);
    eprintln!(
        "[reservation] coinbase weight {cb_weight} WU; B0 reserved {} WU, B1 reserved {} WU",
        reserved_weight(B0_BUDGET),
        reserved_weight(B1_BUDGET)
    );
    assert!(
        cb_weight > reserved_weight(B0_BUDGET) + SMALL_TX_WU,
        "test setup: coinbase ({cb_weight}) must exceed the B0 reservation ({}) by more than \
         a packed block leaves free",
        reserved_weight(B0_BUDGET)
    );
    assert!(
        cb_weight <= B1_BUDGET,
        "the coinbase cut to B1 ({cb_weight} WU) must stay within its budget ({B1_BUDGET} WU)"
    );

    let before = node.current_height().await.expect("height");
    bp_test_support::solve_and_submit(&tdp, &tpl0, &prev, &job0).await;
    let advanced = poll_for_height(&node, before + 1, Duration::from_secs(8)).await;
    assert!(
        advanced.is_none(),
        "bitcoin-core MUST reject the coinbase cut to B1 under the B0 reservation (chain \
         advanced to {advanced:?}): either the block was not packed tight or the reservation \
         is larger than its budget"
    );
    let node_log = std::fs::read_to_string(node.datadir_path().join("regtest/debug.log"))
        .expect("node debug.log");
    let rejections: Vec<&str> = node_log
        .lines()
        .filter(|line| line.contains("AcceptBlock FAILED"))
        .collect();
    assert!(
        rejections
            .iter()
            .any(|line| line.contains("bad-blk-weight")),
        "the rejection must be for the block's weight; the node log has {rejections:?}"
    );
    eprintln!("[reservation] B0: block rejected for its weight (chain held at {before})");

    // ── Raise core's reservation to B1 ──────────────────────────────────
    let mut rx1 = tdp.subscribe();
    tdp.set_coinbase_constraints(bp_mining_job::coinbase_constraints_for_budget(B1_BUDGET))
        .await
        .expect("set_coinbase_constraints (raise to B1)");
    let tpl1 = wait_for_new_template(&mut rx1).await;
    let (job1, cb_weight1) = build_job(&payouts, &tpl1, dist.fingerprint);
    assert_eq!(cb_weight1, cb_weight, "the same payouts weigh the same");

    let before = node.current_height().await.expect("height");
    bp_test_support::solve_and_submit(&tdp, &tpl1, &prev, &job1).await;
    let after = poll_for_height(&node, before + 1, Duration::from_secs(20))
        .await
        .expect(
            "bitcoin-core MUST accept the coinbase cut to B1 under the B1 reservation: the \
             reservation is smaller than its budget, or the raise did not take effect",
        );
    assert_eq!(
        after,
        before + 1,
        "chain must advance by exactly 1 after the raise"
    );
    eprintln!("[reservation] B1: the same payouts accepted (chain {before} → {after})");

    tdp.shutdown().ok();
    node.shutdown().await.ok();
}

// ── helpers ─────────────────────────────────────────────────────────────

/// Build the §4 weight distribution, one share per miner.
fn build_distribution(
    miners: &[AddressId],
    fee_addr: &AddressId,
    coinbase_weight_budget: u32,
    reference_revenue_sats: u64,
) -> WeightDistribution {
    let mut address_shares: HashMap<AddressId, f64> = HashMap::with_capacity(miners.len());
    for m in miners {
        address_shares.insert(m.clone(), 1.0);
    }
    let balances: HashMap<AddressId, Sats> = HashMap::new();
    build_weight_distribution(WeightDistributionInput {
        address_shares: &address_shares,
        balances: &balances,
        fee_percent: 1.5,
        fee_address: fee_addr,
        coinbase_weight_budget,
        min_payout_sats: bp_common::Sats(bp_pplns::DUST_LIMIT_SATS as i64),
        finder_bonus_ppm: 0,
        finder_address: None,
        reference_revenue_sats,
        withheld_value: WithheldValue::ToOtherMiners,
    })
    .expect("build_weight_distribution")
}

/// The weight core holds back for a budget's reservation: the template
/// library's fixed part plus four times `max_additional_size`.
fn reserved_weight(budget: u32) -> u32 {
    bp_mining_job::coinbase_constraints_for_budget(budget)
        .max_additional_size
        .saturating_mul(4)
        .saturating_add(LIBRARY_FIXED_RESERVED_WU)
}

/// Returns `(job, coinbase_weight_wu)`.
fn build_job(
    payouts: &[PayoutEntry],
    tpl: &NewTemplate,
    fingerprint: [u8; 32],
) -> (bp_mining_job::MiningJob, u32) {
    let job = build_mining_job_from_tdp(
        TEST_NETWORK,
        payouts,
        &bp_test_support::coinbase_template_of(tpl),
        "reservation-rt",
        EXTRANONCE_SLOT_LEN,
        fingerprint,
    )
    .expect("build_mining_job_from_tdp");
    let weight = bp_test_support::coinbase_weight_wu(&job);
    (job, weight)
}

/// Fill the mempool with large multi-output txs up to `target_vbytes`.
#[allow(clippy::print_stderr)]
async fn fill_mempool(node: &RegtestNode, target_vbytes: u64) {
    const OUTPUTS_PER_TX: usize = 1_000;
    let mut recipients = serde_json::Map::with_capacity(OUTPUTS_PER_TX);
    for _ in 0..OUTPUTS_PER_TX {
        let addr = node.new_address("bech32").await.expect("addr");
        recipients.insert(addr, json!(0.0001));
    }
    let amounts = serde_json::Value::Object(recipients);

    let mut iterations = 0;
    loop {
        let info = node
            .rpc_call("getmempoolinfo", json!([]))
            .await
            .expect("getmempoolinfo");
        let vbytes = info.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
        if vbytes >= target_vbytes {
            eprintln!("[reservation] mempool filled: {vbytes} vbytes ({iterations} txs)");
            break;
        }
        let sent = node
            .wallet_call(
                "sendmany",
                json!({"dummy": "", "amounts": amounts, "fee_rate": LARGE_FEE_RATE}),
            )
            .await;
        match sent {
            Ok(_) => {}
            Err(e) => {
                // Mining to free UTXOs would empty the mempool; an under-filled
                // block accepts the first coinbase, and that assertion reports it.
                eprintln!("[reservation] sendmany stopped after {iterations} txs: {e}");
                break;
            }
        }
        iterations += 1;
        if iterations > 60 {
            eprintln!("[reservation] mempool fill hit iteration cap at {iterations} txs");
            break;
        }
    }
}

/// Pack the block tight: medium and then small transactions at falling fee
/// rates. Core selects by fee rate and keeps adding whatever still fits, so
/// the large fills go in first, the medium ones close the gap they leave to
/// under one medium, and the small ones close that to under one small. Each
/// tier holds more than the gap above it can take, so some small ones stay
/// unselected and the free space is less than one of them.
#[allow(clippy::print_stderr)]
async fn top_up_mempool(node: &RegtestNode) {
    const MEDIUM_TXS: usize = 12;
    const MEDIUM_OUTPUTS: usize = 100;
    const SMALL_TXS: usize = 40;

    let mut recipients = serde_json::Map::with_capacity(MEDIUM_OUTPUTS);
    for _ in 0..MEDIUM_OUTPUTS {
        let addr = node.new_address("bech32").await.expect("addr");
        recipients.insert(addr, json!(0.0001));
    }
    let amounts = serde_json::Value::Object(recipients);
    for _ in 0..MEDIUM_TXS {
        node.wallet_call(
            "sendmany",
            json!({"dummy": "", "amounts": amounts, "fee_rate": MEDIUM_FEE_RATE}),
        )
        .await
        .expect("medium top-up tx");
    }
    for _ in 0..SMALL_TXS {
        let addr = node.new_address("bech32").await.expect("addr");
        node.wallet_call(
            "sendtoaddress",
            json!({"address": addr, "amount": 0.0001, "fee_rate": SMALL_FEE_RATE}),
        )
        .await
        .expect("small top-up tx");
    }
    let info = node
        .rpc_call("getmempoolinfo", json!([]))
        .await
        .expect("getmempoolinfo");
    eprintln!(
        "[reservation] mempool topped up: {} vbytes, {} txs",
        info.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0),
        info.get("size").and_then(|v| v.as_u64()).unwrap_or(0)
    );
}

/// First `NewTemplate` on a fresh subscription. The tip does not move
/// between the test's templates, so the caller reuses its prev-hash.
async fn wait_for_new_template(rx: &mut broadcast::Receiver<TemplateUpdate>) -> NewTemplate {
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(750), rx.recv()).await {
            Ok(Ok(TemplateUpdate::NewTemplate(t))) => return t,
            Ok(Ok(_)) => {}
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(broadcast::error::RecvError::Closed)) => break,
            Err(_) => {}
        }
    }
    panic!("no NewTemplate observed from TDP within deadline");
}

fn generate_p2wpkh_miners(n: usize) -> Vec<AddressId> {
    bp_test_support::mainnet_p2wpkh_addresses(n, b"autoscale-budget-regtest")
        .into_iter()
        .map(|a| AddressId::new(a).expect("valid P2WPKH address"))
        .collect()
}
