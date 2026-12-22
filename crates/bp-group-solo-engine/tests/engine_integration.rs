// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::print_stderr)]
#![allow(clippy::needless_return)]

//! End-to-end integration tests for `GroupSoloEngine` against
//! docker-Redis + docker-PG.

use bp_common::AddressId;
use bp_group_solo_engine::config::GroupSoloEngineConfig;
use bp_group_solo_engine::engine::{FoundGroupBlock, GroupSoloEngine};
use bp_group_solo_engine::round::WINDOW_BUCKET_MS;
use redis::aio::ConnectionManager;
use sqlx::PgPool;
use uuid::Uuid;

/// Pool-output recipient; the weight model needs one.
const FEE_ADDR: &str = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";

/// A block at `height` booked right at its find: it covers the group's state now.
async fn found(engine: &GroupSoloEngine, group_id: Uuid, height: i32) -> FoundGroupBlock<'static> {
    let hash: &'static str = Box::leak(format!("{height:064x}").into_boxed_str());
    FoundGroupBlock {
        height,
        hash,
        round_at_find: engine
            .cut_round_at_find(group_id, hash)
            .await
            .expect("round at find"),
    }
}

struct Harness {
    engine: GroupSoloEngine,
    pool: PgPool,
    group_id: Uuid,
}

async fn spawn_or_skip(redis_db: u8, finder_bonus_ppm: Option<i32>) -> Option<Harness> {
    let pool = bp_test_support::connect_pg_or_skip().await?;
    let conn = bp_test_support::connect_redis_in_range_no_flush(
        bp_test_support::redis_db::GS_ENGINE,
        redis_db,
    )
    .await?;
    // No FLUSHDB: tests share DB indexes and are isolated by `group_id`, so a
    // flush would wipe state a sibling is still asserting on.

    let group_id = Uuid::new_v4();
    seed_group(&pool, group_id, finder_bonus_ppm).await;

    // The reset loop leaves the seeded group alone: it has no preset.
    let config = GroupSoloEngineConfig::new(AddressId::new(FEE_ADDR).unwrap());
    let engine = match GroupSoloEngine::spawn(config, conn, pool.clone()).await {
        Ok(e) => e,
        Err(e) => {
            eprintln!("engine spawn failed: {e} — skipping");
            return None;
        }
    };

    Some(Harness {
        engine,
        pool,
        group_id,
    })
}

async fn seed_group(pool: &PgPool, group_id: Uuid, finder_bonus_ppm: Option<i32>) {
    // resetRoundOnBlock = true; the default-false path has its own test. The
    // bonus column must be the one the engine reads, or every bonus test
    // silently passes as a no-bonus test.
    sqlx::query(
        r#"INSERT INTO pplns_group
             (id, name, "creatorAddress", "adminTokenHash", active,
              "createdAt", "updatedAt", "isPublic", "finderBonusPpm", "resetRoundOnBlock")
           VALUES ($1, $2, 'test_eng_creator', $3, true, 0, 0, false, $4, true)"#,
    )
    .bind(group_id)
    .bind(format!("test-group-{group_id}"))
    .bind(format!("hash-{group_id}"))
    .bind(finder_bonus_ppm)
    .execute(pool)
    .await
    .expect("seed group");
}

/// Pin that a bonus test's fixture really carries a bonus; a no-bonus
/// distribution would satisfy the flat-settlement asserts too. On an even
/// split with bonus fraction `f` the finder holds `f + (1 − f)/2`.
fn assert_finder_score_fraction(
    distribution: &bp_pplns::WeightDistribution,
    finder: &AddressId,
    expected: f64,
) {
    let total: u64 = distribution.entries.iter().map(|e| e.score_weight).sum();
    let finder_weight = distribution
        .entries
        .iter()
        .find(|e| e.address.as_str() == finder.as_str())
        .map(|e| e.score_weight)
        .expect("the finder must be in the distribution");
    let got = finder_weight as f64 / total as f64;
    assert!(
        (got - expected).abs() < 1e-6,
        "the fixture must actually carry the finder bonus: expected the \
         finder at {expected} of the score space, got {got}"
    );
}

async fn cleanup_group(pool: &PgPool, group_id: Uuid) {
    let _ = sqlx::query(r#"DELETE FROM pplns_group_block_history WHERE "groupId" = $1"#)
        .bind(group_id)
        .execute(pool)
        .await;
    let _ = sqlx::query(r#"DELETE FROM pplns_group WHERE id = $1"#)
        .bind(group_id)
        .execute(pool)
        .await;
}

async fn drop_harness(h: Harness) {
    h.engine.shutdown();
    cleanup_group(&h.pool, h.group_id).await;
}

/// A coinbase that pays exactly the distribution's §4 vector at revenue
/// `t`, as every honestly built Group-Solo job does.
fn actual_paying_exactly(
    dist: &bp_coinbase_snapshot::BuiltDistribution,
    t: u64,
) -> bp_coinbase_snapshot::ActualCoinbase {
    let entries = dist
        .distribution
        .payout_entries_at(t)
        .expect("§4 payout vector");
    let mut paid_by_address = std::collections::HashMap::new();
    for (address, sats) in entries.iter().skip(1) {
        *paid_by_address
            .entry(address.as_str().to_string())
            .or_insert(0u64) += sats;
    }
    bp_coinbase_snapshot::ActualCoinbase {
        paid_by_address,
        output_zero: None,
        total_value_sats: t,
    }
}

/// The round counts a share at its credited difficulty, while the round's
/// best share keeps the difficulty the hash reached: a share credited at
/// 4096 that solved 50M is a 50M best.
#[tokio::test]
async fn the_best_share_keeps_the_solved_difficulty() {
    let h = match spawn_or_skip(24, None).await {
        Some(h) => h,
        None => return,
    };
    h.engine
        .record_share(
            None,
            h.group_id,
            "test_best_a",
            4096.0,
            50_000_000.0,
            1_700_000_000_001,
        )
        .await
        .expect("ok");
    h.engine
        .record_share(
            None,
            h.group_id,
            "test_best_b",
            2_097_152.0,
            3_000_000.0,
            1_700_000_000_002,
        )
        .await
        .expect("ok");

    let reader = h.engine.reader();
    let stats = reader.round_stats(h.group_id).await.expect("ok");
    assert!(
        (stats.total_shares - (4096.0 + 2_097_152.0)).abs() < 1e-6,
        "{}",
        stats.total_shares
    );
    let best = reader
        .best_difficulty(h.group_id)
        .await
        .expect("ok")
        .expect("a best share");
    assert_eq!(
        (best.address.as_str(), best.difficulty),
        ("test_best_a", 50_000_000.0)
    );
    drop_harness(h).await;
}

// ── Test 1 — record_share appears in reader.round_stats ─────────────

#[tokio::test]
async fn record_share_then_round_stats_sees_it() {
    let h = match spawn_or_skip(0, None).await {
        Some(h) => h,
        None => return,
    };
    h.engine
        .record_share(
            None,
            h.group_id,
            "test_eng_a",
            75.0,
            75.0,
            1_700_000_000_001,
        )
        .await
        .expect("ok");

    let stats = h.engine.reader().round_stats(h.group_id).await.expect("ok");
    assert!((stats.total_shares - 75.0).abs() < 1e-9);
    assert!((stats.per_address["test_eng_a"] - 75.0).abs() < 1e-9);

    drop_harness(h).await;
}

// ── Test 2 — build_distribution returns payouts ────────────────────

#[tokio::test]
async fn build_distribution_returns_payouts_after_shares() {
    let h = match spawn_or_skip(1, None).await {
        Some(h) => h,
        None => return,
    };
    let a = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let b = AddressId::new("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").unwrap();
    h.engine
        .record_share(None, h.group_id, a.as_str(), 60.0, 60.0, 1_700_000_000_001)
        .await
        .unwrap();
    h.engine
        .record_share(None, h.group_id, b.as_str(), 40.0, 40.0, 1_700_000_000_002)
        .await
        .unwrap();

    let result = h
        .engine
        .build_distribution(h.group_id, 312_500_000, &a)
        .await
        .expect("ok");
    assert_eq!(result.distribution.reference_revenue_sats, 312_500_000);
    assert!(result.distribution.published().count() > 0);
    for addr in [&a, &b] {
        assert!(
            result
                .distribution
                .entries
                .iter()
                .any(|e| e.address == *addr),
            "share-holder must be in the distribution entries"
        );
    }

    drop_harness(h).await;
}

// ── Test 3 — on_block_found applies + resets round ─────────────────

#[tokio::test]
async fn on_block_found_applies_distribution_and_resets_round() {
    let h = match spawn_or_skip(2, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    h.engine
        .record_share(
            None,
            h.group_id,
            finder.as_str(),
            100.0,
            100.0,
            1_700_000_000_001,
        )
        .await
        .unwrap();
    let result = h
        .engine
        .build_distribution(h.group_id, 312_500_000, &finder)
        .await
        .expect("ok");

    let block_height = 9_995_001;
    let actual = actual_paying_exactly(&result, 312_500_000);
    let outcome = h
        .engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, block_height).await,
            &actual,
        )
        .await
        .expect("ok");
    assert!(outcome.history_inserted >= 1);

    let count: (i64,) = sqlx::query_as(
        r#"SELECT count(*) FROM pplns_group_block_history
           WHERE "groupId" = $1 AND "blockHeight" = $2"#,
    )
    .bind(h.group_id)
    .bind(block_height)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(count.0 >= 1);

    let stats = h.engine.reader().round_stats(h.group_id).await.expect("ok");
    assert_eq!(stats.total_shares, 0.0, "round wiped on block-found");
    assert!(stats.per_address.is_empty());

    drop_harness(h).await;
}

// ── A block richer than the reference revenue settles flat ──────────
// A JD-client pays against its own template revenue; the bonus is a
// proportion, so nothing can be overpaid or owed afterwards.

#[tokio::test]
async fn a_richer_block_leaves_nobody_owing() {
    let h = match spawn_or_skip(12, Some(160_000)).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let other = AddressId::new("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").unwrap();
    const T_REF: u64 = 312_500_000;
    const T_ACTUAL: u64 = 375_000_000;
    h.engine
        .record_share(
            None,
            h.group_id,
            finder.as_str(),
            100.0,
            100.0,
            1_700_000_000_001,
        )
        .await
        .unwrap();
    h.engine
        .record_share(
            None,
            h.group_id,
            other.as_str(),
            100.0,
            100.0,
            1_700_000_000_002,
        )
        .await
        .unwrap();
    let result = h
        .engine
        .build_distribution(h.group_id, T_REF, &finder)
        .await
        .expect("build");
    // 16 % bonus on an even two-way split → finder holds 0.16 + 0.42.
    assert_finder_score_fraction(&result.distribution, &finder, 0.58);

    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, 9_995_401).await,
            &actual_paying_exactly(&result, T_ACTUAL),
        )
        .await
        .expect("apply");

    let paid = actual_paying_exactly(&result, T_ACTUAL);
    let history = read_block_history(&h.pool, h.group_id, 9_995_401).await;
    for who in [&finder, &other] {
        let on_chain = paid
            .paid_by_address
            .get(who.as_str())
            .copied()
            .expect("member must be paid on a 20 %-richer block") as i64;
        assert_eq!(
            history.get(who.as_str()).copied(),
            Some(on_chain),
            "{} history row must transcribe the coinbase exactly",
            who.as_str()
        );
    }

    drop_harness(h).await;
}

/// `address → paidSats` from one block's payout history, the whole record
/// Group-Solo keeps of a found block.
async fn read_block_history(
    pool: &PgPool,
    group_id: Uuid,
    block_height: i32,
) -> std::collections::HashMap<String, i64> {
    sqlx::query_as::<_, (String, i64)>(
        r#"SELECT address, "paidSats" FROM pplns_group_block_history
           WHERE "groupId" = $1 AND "blockHeight" = $2"#,
    )
    .bind(group_id)
    .bind(block_height)
    .fetch_all(pool)
    .await
    .expect("read history")
    .into_iter()
    .collect()
}

// ── Test 3b — the block books the job's coinbase, never a rebuild ──
// A rebuild sees a round that moved since job issue; the history must still
// transcribe what the winning job's coinbase paid.
#[tokio::test]
async fn block_found_books_the_job_coinbase_after_the_round_moved() {
    let h = match spawn_or_skip(13, None).await {
        Some(h) => h,
        None => return,
    };
    let a = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let b = AddressId::new("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").unwrap();
    let reward = 312_500_000;

    h.engine
        .record_share(None, h.group_id, a.as_str(), 300.0, 300.0, 1)
        .await
        .unwrap();
    h.engine
        .record_share(None, h.group_id, b.as_str(), 100.0, 100.0, 2)
        .await
        .unwrap();
    let job = h
        .engine
        .build_distribution(h.group_id, reward, &a)
        .await
        .expect("job-time build ok");

    // One share lands between job issue and block-found: B overtakes A.
    h.engine
        .record_share(None, h.group_id, b.as_str(), 900.0, 900.0, 3)
        .await
        .unwrap();
    let rebuilt = h
        .engine
        .build_distribution(h.group_id, reward, &a)
        .await
        .expect("rebuild ok");
    let paid = actual_paying_exactly(&job, reward);
    let rebuilt_pays = actual_paying_exactly(&rebuilt, reward);
    assert_ne!(
        paid.paid_by_address, rebuilt_pays.paid_by_address,
        "the share must have moved the split, else this test proves nothing"
    );

    let height = 9_995_010;
    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, height).await,
            &paid,
        )
        .await
        .expect("apply");
    let history = read_block_history(&h.pool, h.group_id, height).await;
    let expected: std::collections::HashMap<String, i64> = paid
        .paid_by_address
        .iter()
        .map(|(addr, sats)| (addr.clone(), *sats as i64))
        .collect();
    assert_eq!(history, expected, "history transcribes the job's coinbase");

    let stats = h.engine.reader().round_stats(h.group_id).await.expect("ok");
    assert_eq!(stats.total_shares, 0.0, "round wiped on block-found");

    drop_harness(h).await;
}

// ── Test 3b4 — a redelivered apply books nothing ──────────────────
#[tokio::test]
async fn a_redelivered_apply_books_nothing() {
    let h = match spawn_or_skip(17, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let reward = 312_500_000;

    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 100.0, 1)
        .await
        .unwrap();
    let booked = h
        .engine
        .build_distribution(h.group_id, reward, &finder)
        .await
        .expect("build");

    let actual = actual_paying_exactly(&booked, reward);
    let apply = || async {
        h.engine
            .on_block_found(
                h.group_id,
                found(&h.engine, h.group_id, 9_995_021).await,
                &actual,
            )
            .await
    };
    let first = apply().await.expect("apply ok");
    assert!(
        first.history_inserted >= 1,
        "precondition: the block booked"
    );
    let again = apply()
        .await
        .expect("a redelivery is a no-op, not an error");
    assert_eq!(again.history_inserted, 0, "a redelivery must write nothing");

    drop_harness(h).await;
}

// ── Test 3b5 — a redelivered apply leaves the new round alone ──────
#[tokio::test]
async fn a_redelivered_apply_does_not_reset_the_round_again() {
    let h = match spawn_or_skip(11, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let reward = 312_500_000;

    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 100.0, 1)
        .await
        .unwrap();
    let booked = h
        .engine
        .build_distribution(h.group_id, reward, &finder)
        .await
        .expect("build");
    let actual = actual_paying_exactly(&booked, reward);
    let first = h
        .engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, 9_995_031).await,
            &actual,
        )
        .await
        .expect("apply ok");
    assert!(
        first.history_inserted >= 1,
        "precondition: the block booked"
    );
    let after_first = h.engine.reader().round_stats(h.group_id).await.unwrap();
    assert_eq!(
        after_first.total_shares, 0.0,
        "precondition: the booking moved the round on"
    );

    // The next round has started when the same block arrives again.
    h.engine
        .record_share(None, h.group_id, finder.as_str(), 40.0, 40.0, 2)
        .await
        .unwrap();
    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, 9_995_031).await,
            &actual,
        )
        .await
        .expect("a redelivery is a no-op, not an error");

    let after_replay = h.engine.reader().round_stats(h.group_id).await.unwrap();
    assert_eq!(
        after_replay.total_shares, 40.0,
        "a redelivered block must not wipe the shares mined since it was booked"
    );
    let since_block = h
        .engine
        .reader()
        .shares_since_block(h.group_id)
        .await
        .unwrap();
    assert_eq!(
        since_block, 40.0,
        "a redelivered block must not clear the shares counted since it"
    );

    drop_harness(h).await;
}

// ── Test 3b6 — a retry completes a reset the first apply did not reach ──
#[tokio::test]
async fn a_retry_completes_a_reset_the_first_apply_did_not_reach() {
    use bp_group_solo_engine::history::{apply_distribution, AuditRow};

    let h = match spawn_or_skip(16, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let reward = 312_500_000;
    let height = 9_995_041;

    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 100.0, 1)
        .await
        .unwrap();
    let booked = h
        .engine
        .build_distribution(h.group_id, reward, &finder)
        .await
        .expect("build");
    let actual = actual_paying_exactly(&booked, reward);

    // The first apply committed the block's history, then stopped before the
    // round reset.
    let rows = [AuditRow {
        address: finder.clone(),
        paid_sats: bp_common::Sats(actual.paid_by_address[finder.as_str()] as i64),
        percent: 100.0,
        shares_in_round: 100,
        total_shares_in_round: 100,
    }];
    let first = apply_distribution(&h.pool, h.group_id, height, &rows, 1)
        .await
        .expect("history booked");
    assert_eq!(
        first.history_inserted, 1,
        "precondition: the history is booked"
    );
    let before = h.engine.reader().round_stats(h.group_id).await.unwrap();
    assert_eq!(
        before.total_shares, 100.0,
        "precondition: the round was not reset yet"
    );

    let retry = h
        .engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, height).await,
            &actual,
        )
        .await
        .expect("the retry applies");
    assert_eq!(retry.history_inserted, 0, "the retry books nothing twice");
    let after = h.engine.reader().round_stats(h.group_id).await.unwrap();
    assert_eq!(
        after.total_shares, 0.0,
        "the retry must finish the reset the first apply did not reach"
    );

    drop_harness(h).await;
}

// ── Test 3c — resetRoundOnBlock=false leaves the round intact ──────
#[tokio::test]
async fn on_block_found_keeps_round_when_reset_flag_false() {
    let h = match spawn_or_skip(14, None).await {
        Some(h) => h,
        None => return,
    };
    sqlx::query(r#"UPDATE pplns_group SET "resetRoundOnBlock" = false WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("flag off");

    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 100.0, 1)
        .await
        .unwrap();
    let dist = h
        .engine
        .build_distribution(h.group_id, 312_500_000, &finder)
        .await
        .expect("ok");
    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, 9_997_001).await,
            &actual_paying_exactly(&dist, 312_500_000),
        )
        .await
        .expect("ok");

    let count: (i64,) = sqlx::query_as(
        r#"SELECT count(*) FROM pplns_group_block_history
           WHERE "groupId" = $1 AND "blockHeight" = $2"#,
    )
    .bind(h.group_id)
    .bind(9_997_001)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(count.0 >= 1, "block still booked");

    let stats = h.engine.reader().round_stats(h.group_id).await.expect("ok");
    assert_eq!(
        stats.total_shares, 100.0,
        "round must persist when resetRoundOnBlock=false"
    );
    // The flag only governs the round: the shares since the last block
    // start over at every block of the group.
    let since_block = h
        .engine
        .reader()
        .shares_since_block(h.group_id)
        .await
        .unwrap();
    assert_eq!(
        since_block, 0.0,
        "the block must start the shares-since-block count over with the flag off"
    );

    drop_harness(h).await;
}

// ── Test 3d — duplicate block-found does not double the history ──────
#[tokio::test]
async fn duplicate_block_found_does_not_double_the_history() {
    let h = match spawn_or_skip(15, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let reward = 312_500_000;
    let height = 9_998_001;

    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 100.0, 1)
        .await
        .unwrap();
    let job = h
        .engine
        .build_distribution(h.group_id, reward, &finder)
        .await
        .expect("job-time build ok");
    let actual = actual_paying_exactly(&job, reward);

    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, height).await,
            &actual,
        )
        .await
        .expect("apply 1");
    let after_first = read_block_history(&h.pool, h.group_id, height).await;
    assert_eq!(after_first.len(), 1, "one member, one history row");
    assert!(after_first[finder.as_str()] > 0);

    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, height).await,
            &actual,
        )
        .await
        .expect("apply 2 (replay) must not error");
    let after_replay = read_block_history(&h.pool, h.group_id, height).await;

    assert_eq!(
        after_first, after_replay,
        "a replayed block-found must leave the payout history exactly as the first \
         delivery wrote it"
    );

    let count: (i64,) = sqlx::query_as(
        r#"SELECT count(*) FROM pplns_group_block_history
           WHERE "groupId" = $1 AND "blockHeight" = $2 AND address = $3"#,
    )
    .bind(h.group_id)
    .bind(height)
    .bind(finder.as_str())
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(count.0, 1, "history deduped the replay");

    drop_harness(h).await;
}

// ── Test 4 — two concurrent applies of one block book it once ───────

#[tokio::test]
async fn concurrent_applies_of_one_block_book_it_once() {
    let h = match spawn_or_skip(3, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 100.0, 1)
        .await
        .unwrap();
    let dist = h
        .engine
        .build_distribution(h.group_id, 312_500_000, &finder)
        .await
        .expect("ok");
    let actual = actual_paying_exactly(&dist, 312_500_000);

    let engine1 = h.engine.clone();
    let engine2 = h.engine.clone();
    let gid = h.group_id;
    let actual1 = actual.clone();
    let actual2 = actual;
    let task1 = tokio::spawn(async move {
        engine1
            .on_block_found(gid, found(&engine1, gid, 9_995_002).await, &actual1)
            .await
    });
    let task2 = tokio::spawn(async move {
        engine2
            .on_block_found(gid, found(&engine2, gid, 9_995_002).await, &actual2)
            .await
    });

    let (r1, r2) = tokio::join!(task1, task2);
    // The UNIQUE key decides: whichever insert lands second writes nothing.
    let inserted: u64 = [r1.unwrap(), r2.unwrap()]
        .into_iter()
        .map(|r| r.expect("neither apply errors").history_inserted)
        .sum();
    assert_eq!(inserted, 1, "one member, booked exactly once");

    drop_harness(h).await;
}

// ── Test 6 — the admin's manual reset ──────────────────────────────

/// The admin's reset wipes the round although the `custom` schedule's
/// interval has not elapsed, and stamps both times. A second one inside the
/// cooldown is refused and leaves the round alone.
#[tokio::test]
async fn a_manual_reset_wipes_the_round_and_then_waits_out_its_cooldown() {
    use bp_group_solo_engine::reset::{ResetError, MANUAL_RESET_COOLDOWN_MS};
    let h = match spawn_or_skip(5, None).await {
        Some(h) => h,
        None => return,
    };
    // Reset a moment ago on a 3-day schedule: nothing scheduled is due.
    sqlx::query(
        r#"UPDATE pplns_group
           SET "roundResetPreset" = 'custom', "roundResetIntervalDays" = 3,
               "roundResetTimezone" = 'UTC',
               "lastRoundResetAt" = (EXTRACT(EPOCH FROM NOW()) * 1000)::bigint
           WHERE id = $1"#,
    )
    .bind(h.group_id)
    .execute(&h.pool)
    .await
    .expect("schedule");
    h.engine
        .record_share(None, h.group_id, "test_eng_reset_a", 50.0, 50.0, 1)
        .await
        .unwrap();
    assert_eq!(
        round_total(&h).await,
        50.0,
        "precondition: the round holds the share"
    );

    let group = bp_db::find_group(&h.pool, h.group_id)
        .await
        .unwrap()
        .unwrap();
    let reset_at = h
        .engine
        .reset_round_now(&group)
        .await
        .expect("manual reset");
    assert_eq!(round_total(&h).await, 0.0);
    let group = bp_db::find_group(&h.pool, h.group_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(group.last_round_reset_at, Some(reset_at));
    assert_eq!(group.last_manual_round_reset_at, Some(reset_at));

    h.engine
        .record_share(None, h.group_id, "test_eng_reset_a", 7.0, 7.0, 2)
        .await
        .unwrap();
    let refused = h.engine.reset_round_now(&group).await.unwrap_err();
    assert!(
        matches!(
            refused,
            ResetError::ManualResetCooldown { retry_at_ms }
                if retry_at_ms == reset_at + MANUAL_RESET_COOLDOWN_MS
        ),
        "{refused:?}"
    );
    assert_eq!(round_total(&h).await, 7.0, "a refused reset wipes nothing");

    drop_harness(h).await;
}

/// The shares the group's round holds.
async fn round_total(h: &Harness) -> f64 {
    h.engine
        .reader()
        .round_stats(h.group_id)
        .await
        .expect("stats")
        .total_shares
}

async fn make_window_group(h: &Harness) {
    sqlx::query(r#"UPDATE pplns_group SET "payoutMode" = 'window' WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("window mode");
}

/// The admin's reset empties a Window group's window, both lanes, and waits
/// out the same cooldown as a Prop group's. The best share, the shares since
/// the last block, the inactivity clock and the dedup set stay; the next
/// share counts at once.
#[tokio::test]
async fn a_manual_reset_empties_a_window_group_and_the_window_goes_on() {
    use bp_group_solo_engine::reset::ResetError;
    const MINER: &str = "test_eng_window_reset";
    let h = match spawn_or_skip(29, None).await {
        Some(h) => h,
        None => return,
    };
    make_window_group(&h).await;
    let now = chrono::Utc::now().timestamp_millis();
    // Two buckets, so the reset has more than the current one to drop.
    for (id, ts) in [("s-old", now - WINDOW_BUCKET_MS), ("s-new", now)] {
        h.engine
            .record_share(Some(id), h.group_id, MINER, 50.0, 900.0, ts)
            .await
            .unwrap();
    }
    h.engine
        .record_reject(h.group_id, MINER, 3.0)
        .await
        .unwrap();
    let reader = h.engine.reader();
    let before = reader.round_stats(h.group_id).await.unwrap();
    assert_eq!(
        (before.total_shares, before.total_rejected),
        (100.0, 3.0),
        "precondition: both lanes hold the member's work"
    );
    let timeline = reader.window_timeline(h.group_id).await.unwrap();
    assert_eq!(timeline.buckets.len(), 2, "precondition: two buckets");

    let group = bp_db::find_group(&h.pool, h.group_id)
        .await
        .unwrap()
        .unwrap();
    let reset_at = h
        .engine
        .reset_round_now(&group)
        .await
        .expect("manual reset");

    let after = reader.round_stats(h.group_id).await.unwrap();
    assert_eq!((after.total_shares, after.total_rejected), (0.0, 0.0));
    let timeline = reader.window_timeline(h.group_id).await.unwrap();
    assert!(timeline.buckets.is_empty(), "{timeline:?}");
    let best = reader.best_difficulty(h.group_id).await.unwrap();
    assert_eq!(best.map(|b| b.difficulty), Some(900.0));
    assert_eq!(reader.shares_since_block(h.group_id).await.unwrap(), 100.0);
    assert_eq!(
        h.engine
            .round()
            .read_last_accepted_share_at(&h.group_id.to_string(), MINER)
            .await
            .unwrap(),
        Some(now)
    );
    let group = bp_db::find_group(&h.pool, h.group_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(group.last_round_reset_at, Some(reset_at));
    assert_eq!(group.last_manual_round_reset_at, Some(reset_at));

    // A redelivery of a share from before the reset stays out; a new one counts.
    for (id, credited) in [("s-new", 50.0), ("s-next", 7.0)] {
        h.engine
            .record_share(Some(id), h.group_id, MINER, credited, credited, now)
            .await
            .unwrap();
    }
    assert_eq!(round_total(&h).await, 7.0);

    let refused = h.engine.reset_round_now(&group).await.unwrap_err();
    assert!(
        matches!(refused, ResetError::ManualResetCooldown { .. }),
        "{refused:?}"
    );
    assert_eq!(round_total(&h).await, 7.0, "a refused reset wipes nothing");

    drop_harness(h).await;
}

/// MONEY: a Window group's block found before a manual reset and booked after
/// it keeps the history of the window it covered, leaves the shares mined
/// since the reset whole, and the next job pays only those.
#[tokio::test]
async fn a_window_reset_while_the_block_is_parked_keeps_block_and_new_window_apart() {
    let h = match spawn_or_skip(30, None).await {
        Some(h) => h,
        None => return,
    };
    make_window_group(&h).await;
    let before = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let after = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    let reward = 312_500_000;
    let height = 9_995_061;
    let now = chrono::Utc::now().timestamp_millis();

    h.engine
        .record_share(None, h.group_id, before.as_str(), 100.0, 100.0, now)
        .await
        .unwrap();
    let dist = h
        .engine
        .build_distribution(h.group_id, reward, &before)
        .await
        .expect("build");
    let parked = found(&h.engine, h.group_id, height).await;
    assert_eq!(
        parked.round_at_find.payout_shares.get(before.as_str()),
        Some(&100.0),
        "precondition: the block covers the window before the reset"
    );

    let group = bp_db::find_group(&h.pool, h.group_id)
        .await
        .unwrap()
        .unwrap();
    h.engine
        .reset_round_now(&group)
        .await
        .expect("manual reset");
    // Both members mine on, the one the block paid included.
    for (address, credited) in [(before.as_str(), 40.0), (after, 30.0)] {
        h.engine
            .record_share(None, h.group_id, address, credited, credited, now + 1)
            .await
            .unwrap();
    }
    h.engine
        .on_block_found(h.group_id, parked, &actual_paying_exactly(&dist, reward))
        .await
        .expect("apply");

    let window = h.engine.reader().round_stats(h.group_id).await.unwrap();
    assert_eq!(window.per_address.get(before.as_str()), Some(&40.0));
    assert_eq!(window.per_address.get(after), Some(&30.0));
    assert_eq!(
        h.engine
            .reader()
            .shares_since_block(h.group_id)
            .await
            .unwrap(),
        70.0,
        "the counter, which the reset keeps, loses exactly the block's share"
    );
    let (shares, total): (i64, i64) = sqlx::query_as(
        r#"SELECT "sharesInRound", "totalSharesInRound" FROM pplns_group_block_history
           WHERE "groupId" = $1 AND "blockHeight" = $2 AND address = $3"#,
    )
    .bind(h.group_id)
    .bind(height)
    .bind(before.as_str())
    .fetch_one(&h.pool)
    .await
    .expect("the member's history row");
    assert_eq!((shares, total), (100, 100));

    let next = h
        .engine
        .build_distribution(h.group_id, reward, &before)
        .await
        .expect("next build");
    let paid = actual_paying_exactly(&next, reward).paid_by_address;
    let ratio = paid[before.as_str()] as f64 / paid[after] as f64;
    assert!(
        (ratio - 40.0 / 30.0).abs() < 1e-6,
        "the next job splits by the shares since the reset: {paid:?}"
    );

    drop_harness(h).await;
}

// ── Test 7 — record_reject is reflected in round_stats ─────────────

#[tokio::test]
async fn record_reject_updates_round_rejected_total() {
    let h = match spawn_or_skip(6, None).await {
        Some(h) => h,
        None => return,
    };
    h.engine
        .record_reject(h.group_id, "test_eng_rej", 3.0)
        .await
        .unwrap();
    h.engine
        .record_reject(h.group_id, "test_eng_rej", 2.0)
        .await
        .unwrap();

    let stats = h.engine.reader().round_stats(h.group_id).await.expect("ok");
    assert!((stats.total_rejected - 5.0).abs() < 1e-9);

    drop_harness(h).await;
}

// ── Test 9 — finder bonus + finder shares land in ONE row ──────────
#[tokio::test]
async fn on_block_found_with_finder_bonus_merges_duplicate_outputs() {
    const BONUS_PPM: i32 = 16_000;
    let h = match spawn_or_skip(8, Some(BONUS_PPM)).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let other = AddressId::new("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").unwrap();
    h.engine
        .record_share(
            None,
            h.group_id,
            finder.as_str(),
            70.0,
            70.0,
            1_700_000_000_001,
        )
        .await
        .unwrap();
    h.engine
        .record_share(
            None,
            h.group_id,
            other.as_str(),
            30.0,
            30.0,
            1_700_000_000_002,
        )
        .await
        .unwrap();

    let reward = 312_500_000;
    let result = h
        .engine
        .build_distribution(h.group_id, reward, &finder)
        .await
        .expect("build_distribution ok");

    let entries = result
        .distribution
        .payout_entries_at(reward)
        .expect("§4 payout vector");
    let finder_outputs: Vec<u64> = entries
        .iter()
        .filter(|(a, _)| *a == finder)
        .map(|(_, s)| *s)
        .collect();
    assert_eq!(
        finder_outputs.len(),
        1,
        "finder must appear in EXACTLY one §4 output (bonus folded into the weight)"
    );
    let finder_sats = finder_outputs[0];
    let other_sats = entries
        .iter()
        .find(|(a, _)| *a == other)
        .map(|(_, s)| *s)
        .expect("peer must be paid");
    // Pin the arithmetic: `finder > other · 7/3` holds from rounding alone.
    // The two miner outputs are the miner cut, so deriving the pot from
    // them keeps this independent of the pool fee.
    let pot = (finder_sats + other_sats) as u128;
    let bonus_sats = pot * BONUS_PPM as u128 / 1_000_000;
    let expected_finder = bonus_sats + (pot - bonus_sats) * 7 / 10;
    let drift = (finder_sats as i128) - (expected_finder as i128);
    assert!(
        drift.abs() <= 4,
        "finder output must be bonus + 70 % of the remainder: \
         expected ≈{expected_finder}, got {finder_sats} (off by {drift}; \
         pot={pot}, bonus={bonus_sats}). A zero bonus lands ~{} short.",
        bonus_sats * 3 / 10
    );
    let expected_finder_sats = finder_sats as i64;

    let block_height = 9_995_008;
    let outcome = h
        .engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, block_height).await,
            &actual_paying_exactly(&result, reward),
        )
        .await
        .expect("on_block_found ok");
    assert!(outcome.history_inserted >= 1);

    let history = read_block_history(&h.pool, h.group_id, block_height).await;
    assert_eq!(
        history.get(finder.as_str()).copied(),
        Some(expected_finder_sats),
        "the finder's history row must be the single bonus-inclusive output"
    );

    let finder_history_rows: (i64,) = sqlx::query_as(
        r#"SELECT count(*) FROM pplns_group_block_history
           WHERE "groupId" = $1 AND "blockHeight" = $2 AND address = $3"#,
    )
    .bind(h.group_id)
    .bind(block_height)
    .bind(finder.as_str())
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        finder_history_rows.0, 1,
        "finder must have exactly one merged coinbase history row"
    );

    drop_harness(h).await;
}

// ── Test 8 — reader.best_difficulty after share ────────────────────

#[tokio::test]
async fn reader_best_difficulty_after_shares() {
    let h = match spawn_or_skip(7, None).await {
        Some(h) => h,
        None => return,
    };
    h.engine
        .record_share(None, h.group_id, "test_eng_best_a", 50.0, 50.0, 1)
        .await
        .unwrap();
    h.engine
        .record_share(None, h.group_id, "test_eng_best_b", 200.0, 200.0, 2)
        .await
        .unwrap();

    let best = h
        .engine
        .reader()
        .best_difficulty(h.group_id)
        .await
        .expect("ok")
        .expect("some");
    assert_eq!(best.address, "test_eng_best_b");
    assert!((best.difficulty - 200.0).abs() < 1e-9);

    drop_harness(h).await;
}

// ── Core-mode spawn — read path intact ─────────────────────────────
// The Core (no background tasks) builds a group's distribution.
#[tokio::test]
async fn spawn_core_builds_distributions() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let core_conn = match connect_redis_or_skip(21).await {
        Some(c) => c,
        None => return,
    };

    let group_id = Uuid::new_v4();
    cleanup_group(&pool, group_id).await;
    seed_group_with_daily_reset(&pool, group_id).await;

    let config = || GroupSoloEngineConfig::new(AddressId::new(FEE_ADDR).unwrap());

    let core = GroupSoloEngine::spawn_core(config(), core_conn, pool.clone())
        .await
        .expect("core spawn");

    // The Core's read path still produces a distribution.
    let addr = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    core.record_share(
        None,
        group_id,
        addr.as_str(),
        100.0,
        100.0,
        1_700_000_000_000,
    )
    .await
    .expect("record_share ok");
    let result = core
        .build_distribution(group_id, 312_500_000, &addr)
        .await
        .expect("build_distribution ok");
    assert_eq!(result.distribution.reference_revenue_sats, 312_500_000);
    assert!(result.distribution.published().count() > 0);
    assert!(result
        .distribution
        .entries
        .iter()
        .any(|e| e.address == addr));

    core.shutdown();
    cleanup_group(&pool, group_id).await;
}

/// Connect a flushed Redis logical DB, or `None` to skip.
async fn connect_redis_or_skip(redis_db: u8) -> Option<ConnectionManager> {
    bp_test_support::connect_redis_in_range_or_skip(bp_test_support::redis_db::GS_ENGINE, redis_db)
        .await
}

async fn seed_group_with_daily_reset(pool: &PgPool, group_id: Uuid) {
    sqlx::query(
        r#"INSERT INTO pplns_group
             (id, name, "creatorAddress", "adminTokenHash", active,
              "createdAt", "updatedAt", "isPublic", "finderBonusPpm",
              "roundResetPreset", "roundResetTimezone")
           VALUES ($1, $2, 'test_core_creator', $3, true, 0, 0, false, NULL,
                   'daily', 'UTC')"#,
    )
    .bind(group_id)
    .bind(format!("test-core-group-{group_id}"))
    .bind(format!("hash-core-{group_id}"))
    .execute(pool)
    .await
    .expect("seed group with daily reset");
}

// ── Window mode — engine record path trims aged-out buckets ─────────
// Now-relative timestamps keep the record-path and read-path trims in step.
#[tokio::test]
async fn window_mode_record_path_trims_aged_buckets() {
    let h = match spawn_or_skip(18, None).await {
        Some(h) => h,
        None => return,
    };
    // Test-only flip before any share, which is when the engine resolves the
    // mode. No preset → 1-day window.
    sqlx::query(r#"UPDATE pplns_group SET "payoutMode" = 'window' WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("set window mode");

    let bkt = 3_600_000_i64; // 1h, matches WINDOW_BUCKET_MS
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let t_old = now - 30 * bkt; // 30h ago → outside the 24h window
    let t_new = now;

    h.engine
        .record_share(None, h.group_id, "bc1qold", 40.0, 40.0, t_old)
        .await
        .expect("record old share");
    h.engine
        .record_share(None, h.group_id, "bc1qnew", 60.0, 60.0, t_new)
        .await
        .expect("record fresh share");

    let stats = h
        .engine
        .reader()
        .round_stats(h.group_id)
        .await
        .expect("round stats");
    assert!(
        !stats.per_address.contains_key("bc1qold"),
        "30h-old share aged out of the 1-day window"
    );
    assert!(
        (stats.per_address.get("bc1qnew").copied().unwrap_or(0.0) - 60.0).abs() < 1e-9,
        "fresh share retained in the window"
    );

    drop_harness(h).await;
}

/// Book a block that pays exactly the distribution built now.
async fn book_block(h: &Harness, finder: &AddressId, height: i32) {
    let dist = h
        .engine
        .build_distribution(h.group_id, 312_500_000, finder)
        .await
        .expect("distribution");
    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, height).await,
            &actual_paying_exactly(&dist, 312_500_000),
        )
        .await
        .expect("block");
}

// ── Window mode — a block starts only the best share over ───────────
// The window is what a Window group pays from, so `resetRoundOnBlock`
// leaves it alone and clears the best share; with the switch off the best
// share stays too.
#[tokio::test]
async fn a_window_block_resets_the_best_share_and_keeps_the_window() {
    let h = match spawn_or_skip(25, None).await {
        Some(h) => h,
        None => return,
    };
    // Test-only flip before any share; the seed sets resetRoundOnBlock.
    sqlx::query(r#"UPDATE pplns_group SET "payoutMode" = 'window' WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("set window mode");
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    h.engine
        .record_share(None, h.group_id, finder.as_str(), 60.0, 900.0, now)
        .await
        .unwrap();
    let reader = h.engine.reader();
    assert!(reader.best_difficulty(h.group_id).await.unwrap().is_some());
    book_block(&h, &finder, 9_997_101).await;
    assert_eq!(
        reader.best_difficulty(h.group_id).await.unwrap(),
        None,
        "the block starts the best share over"
    );
    let stats = reader.round_stats(h.group_id).await.unwrap();
    assert!(
        (stats
            .per_address
            .get(finder.as_str())
            .copied()
            .unwrap_or(0.0)
            - 60.0)
            .abs()
            < 1e-9,
        "the window it pays from stays: {stats:?}"
    );

    // A redelivery of the same block leaves a best set since then alone.
    h.engine
        .record_share(None, h.group_id, finder.as_str(), 60.0, 700.0, now + 1)
        .await
        .unwrap();
    book_block(&h, &finder, 9_997_101).await;
    assert_eq!(
        reader
            .best_difficulty(h.group_id)
            .await
            .unwrap()
            .map(|b| b.difficulty),
        Some(700.0)
    );

    // Negative control: with the switch off the best share outlives a block.
    sqlx::query(r#"UPDATE pplns_group SET "resetRoundOnBlock" = false WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("flag off");
    book_block(&h, &finder, 9_997_102).await;
    assert_eq!(
        reader
            .best_difficulty(h.group_id)
            .await
            .unwrap()
            .map(|b| b.difficulty),
        Some(700.0)
    );

    drop_harness(h).await;
}

// ── Window mode — a reject is windowed like the share it stands next to ─
// The PROP tally never shrinks, so against a windowed share total it would
// not be a rate of anything.
#[tokio::test]
async fn window_mode_reject_is_windowed_not_tallied() {
    let h = match spawn_or_skip(22, None).await {
        Some(h) => h,
        None => return,
    };
    sqlx::query(r#"UPDATE pplns_group SET "payoutMode" = 'window' WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("set window mode");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    h.engine
        .record_share(None, h.group_id, "bc1qwin", 60.0, 60.0, now)
        .await
        .expect("record share");
    h.engine
        .record_reject(h.group_id, "bc1qwin", 3.0)
        .await
        .expect("record reject");
    h.engine
        .record_reject(h.group_id, "bc1qwin", 2.0)
        .await
        .expect("record reject");

    let stats = h.engine.reader().round_stats(h.group_id).await.expect("ok");
    assert!((stats.total_shares - 60.0).abs() < 1e-9);
    assert!(
        (stats.total_rejected - 5.0).abs() < 1e-9,
        "window-mode rejects reach round-stats via the reject lane (got {})",
        stats.total_rejected
    );
    // Negative control: the PROP tally was never written for this group.
    let tally = h
        .engine
        .round()
        .read_rejected(&h.group_id.to_string())
        .await
        .expect("read tally");
    assert!(
        tally.is_empty(),
        "window mode must not touch the PROP tally"
    );

    drop_harness(h).await;
}

// ── Window mode — a kick drops the member from the payout source ─────
// `round_stats` reads the same `read_payout_shares` as the distribution.
#[tokio::test]
async fn window_mode_kick_drops_the_member_from_the_payout_source() {
    let h = match spawn_or_skip(23, None).await {
        Some(h) => h,
        None => return,
    };
    sqlx::query(r#"UPDATE pplns_group SET "payoutMode" = 'window' WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("set window mode");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    h.engine
        .record_share(None, h.group_id, "bc1qkicked", 30.0, 30.0, now)
        .await
        .expect("record share");
    h.engine
        .record_share(None, h.group_id, "bc1qstays", 70.0, 70.0, now)
        .await
        .expect("record share");
    let before = h.engine.reader().round_stats(h.group_id).await.expect("ok");
    assert!(
        before.per_address.contains_key("bc1qkicked"),
        "precondition: the member is in the window before the kick"
    );

    let removed = h
        .engine
        .forget_member(h.group_id, "bc1qkicked")
        .await
        .expect("forget");
    assert!((removed - 30.0).abs() < 1e-9);

    let after = h.engine.reader().round_stats(h.group_id).await.expect("ok");
    assert!(
        !after.per_address.contains_key("bc1qkicked"),
        "kicked member left the window payout source"
    );
    assert!((after.per_address["bc1qstays"] - 70.0).abs() < 1e-9);

    drop_harness(h).await;
}

// ── A share for a group the database does not know ─────────────────────
// Refused, not written under a guessed PROP mode: a Window group's share in the
// PROP keys is lost to the window read. The harness's own group is the control.
#[tokio::test]
async fn a_share_for_an_unknown_group_is_refused_not_guessed() {
    let h = match spawn_or_skip(9, None).await {
        Some(h) => h,
        None => return,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let unknown = uuid::Uuid::new_v4();
    let err = h
        .engine
        .record_share(None, unknown, "bc1qunknowngroup", 10.0, 10.0, now)
        .await
        .expect_err("a group the database does not know must be refused");
    assert!(
        matches!(err, bp_group_solo_engine::engine::EngineError::GroupNotFound(g) if g == unknown),
        "{err:?}"
    );
    h.engine
        .record_share(None, h.group_id, "bc1qknowngroup", 10.0, 10.0, now)
        .await
        .expect("control: the seeded group records its share");

    drop_harness(h).await;
}

// ── Window mode — the record-path trim reads a grown window fresh ──
// A stale 1-day length would make the record-path trim delete a 25h-old
// bucket the grown 30-day window must keep, and no read can bring it back.
// Nothing tells this engine about the edit: it is made on another process.
#[tokio::test]
async fn a_grown_window_keeps_its_bucket_through_the_record_path_trim() {
    let h = match spawn_or_skip(10, None).await {
        Some(h) => h,
        None => return,
    };
    // No preset → 1-day window.
    sqlx::query(r#"UPDATE pplns_group SET "payoutMode" = 'window' WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("set window mode");

    let bkt = 3_600_000_i64; // 1h, matches WINDOW_BUCKET_MS
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let t_mid = now - 25 * bkt;

    // Trims against 1 day at its own timestamp, so it survives.
    h.engine
        .record_share(None, h.group_id, "bc1qmid", 40.0, 40.0, t_mid)
        .await
        .expect("record 25h-old share");

    // Monthly preset ⇒ 30-day window.
    sqlx::query(r#"UPDATE pplns_group SET "roundResetPreset" = 'monthly' WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("grow window to monthly");

    // Crosses a bucket boundary, so the record-path trim fires against 30 days.
    h.engine
        .record_share(None, h.group_id, "bc1qnew", 60.0, 60.0, now)
        .await
        .expect("record fresh share");

    let stats = h
        .engine
        .reader()
        .round_stats(h.group_id)
        .await
        .expect("round stats");
    assert!(
        (stats.per_address.get("bc1qmid").copied().unwrap_or(0.0) - 40.0).abs() < 1e-9,
        "25h-old share kept after the window grew to 30 days"
    );
    assert!(
        (stats.per_address.get("bc1qnew").copied().unwrap_or(0.0) - 60.0).abs() < 1e-9,
        "fresh share present in the window"
    );

    drop_harness(h).await;
}

// ── Settlement books the real revenue, not the reference ───────────

/// A block paying far off the reference revenue still books each member
/// at their exact share of the real coinbase.
#[tokio::test]
async fn a_group_block_far_off_the_reference_is_still_booked() {
    let h = match spawn_or_skip(19, Some(160_000)).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let other = AddressId::new("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").unwrap();
    const T_REF: u64 = 312_500_000;
    const T_ACTUAL: u64 = 500_000_000;
    let height: i32 = 840_801;
    const _: () = assert!(
        T_ACTUAL > T_REF + T_REF / 4,
        "the fixture must pay far off the revenue it was built against"
    );

    h.engine
        .record_share(
            None,
            h.group_id,
            finder.as_str(),
            100.0,
            100.0,
            1_700_000_000_001,
        )
        .await
        .unwrap();
    h.engine
        .record_share(
            None,
            h.group_id,
            other.as_str(),
            100.0,
            100.0,
            1_700_000_000_002,
        )
        .await
        .unwrap();
    let result = h
        .engine
        .build_distribution(h.group_id, T_REF, &finder)
        .await
        .expect("build");
    // 16 % bonus on an even two-way split → finder holds 0.16 + 0.42.
    assert_finder_score_fraction(&result.distribution, &finder, 0.58);

    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, height).await,
            &actual_paying_exactly(&result, T_ACTUAL),
        )
        .await
        .expect("a block off the reference revenue must still book");

    let paid = actual_paying_exactly(&result, T_ACTUAL);
    let history = read_block_history(&h.pool, h.group_id, height).await;
    for who in [&finder, &other] {
        let on_chain = paid
            .paid_by_address
            .get(who.as_str())
            .copied()
            .expect("member must be paid") as i64;
        assert_eq!(
            history.get(who.as_str()).copied(),
            Some(on_chain),
            "{} history row must transcribe the coinbase at 1.6× the reference",
            who.as_str()
        );
    }

    drop_harness(h).await;
}

// ── A parked block leaves the shares mined while it waits ──────────

/// MONEY: a block is booked confirmations after its find. Its booking takes
/// out the round as it stood at the find, books the history from it, and
/// leaves the work mined while it waited for the next block.
#[tokio::test]
async fn shares_mined_while_a_block_is_parked_stay_for_the_next_block() {
    let h = match spawn_or_skip(26, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let later = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    let reward = 312_500_000;
    let height = 9_995_051;

    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 100.0, 1)
        .await
        .unwrap();
    let booked = h
        .engine
        .build_distribution(h.group_id, reward, &finder)
        .await
        .expect("build");
    let actual = actual_paying_exactly(&booked, reward);
    let at_find = h
        .engine
        .cut_round_at_find(h.group_id, "parked-block")
        .await
        .expect("at find");

    // Mined while the block waits for its confirmations.
    h.engine
        .record_share(None, h.group_id, later, 30.0, 30.0, 2)
        .await
        .unwrap();
    let parked = FoundGroupBlock {
        height,
        hash: "parked-block",
        round_at_find: at_find,
    };
    h.engine
        .on_block_found(h.group_id, parked, &actual)
        .await
        .expect("apply");

    let round = h.engine.reader().round_stats(h.group_id).await.unwrap();
    assert_eq!(
        round.per_address.get(later),
        Some(&30.0),
        "the shares mined while the block was parked stay"
    );
    assert_eq!(round.total_shares, 30.0, "and only those");
    assert_eq!(
        h.engine
            .reader()
            .shares_since_block(h.group_id)
            .await
            .unwrap(),
        30.0
    );
    let (shares, total): (i64, i64) = sqlx::query_as(
        r#"SELECT "sharesInRound", "totalSharesInRound" FROM pplns_group_block_history
           WHERE "groupId" = $1 AND "blockHeight" = $2 AND address = $3"#,
    )
    .bind(h.group_id)
    .bind(height)
    .bind(finder.as_str())
    .fetch_one(&h.pool)
    .await
    .expect("the finder's history row");
    assert_eq!(
        (shares, total),
        (100, 100),
        "the history shows the round the block covered"
    );

    drop_harness(h).await;
}

/// A group dissolved while its block was parked still gets its history, and
/// its booking writes no round state back for it.
#[tokio::test]
async fn a_block_of_a_dissolved_group_writes_no_round_state() {
    let h = match spawn_or_skip(27, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let reward = 312_500_000;
    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 100.0, 1)
        .await
        .unwrap();
    let booked = h
        .engine
        .build_distribution(h.group_id, reward, &finder)
        .await
        .expect("build");
    let actual = actual_paying_exactly(&booked, reward);
    sqlx::query(r#"UPDATE pplns_group SET "dissolvedAt" = 1, active = false WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("dissolve");

    h.engine
        .on_block_found(
            h.group_id,
            found(&h.engine, h.group_id, 9_995_061).await,
            &actual,
        )
        .await
        .expect("the history still books");
    let mut conn =
        bp_test_support::connect_redis_in_range_no_flush(bp_test_support::redis_db::GS_ENGINE, 27)
            .await
            .expect("redis reachable: the harness connected");
    let settled: bool = redis::AsyncCommands::exists(
        &mut conn,
        bp_group_solo_engine::round::key_settled_blocks(&h.group_id.to_string()),
    )
    .await
    .unwrap();
    assert!(!settled, "no settled-blocks key for a group that is gone");

    drop_harness(h).await;
}

/// The block's own share is the best of its round, so the best starts over
/// at the find, not at the booking: a share mined while the block waits sets
/// the next best and survives the booking. Without `resetRoundOnBlock` the
/// best stays.
#[tokio::test]
async fn the_team_best_starts_over_at_the_find_and_the_booking_keeps_the_next_one() {
    let h = match spawn_or_skip(28, None).await {
        Some(h) => h,
        None => return,
    };
    let finder = AddressId::new("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
    let later = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    let reward = 312_500_000;
    let best = |h: &Harness| {
        let engine = h.engine.clone();
        let group_id = h.group_id;
        async move {
            engine
                .reader()
                .best_difficulty(group_id)
                .await
                .unwrap()
                .map(|b| (b.address, b.difficulty))
        }
    };

    // The block's share: credited at the share target, best at what it solved.
    h.engine
        .record_share(None, h.group_id, finder.as_str(), 100.0, 1e12, 1)
        .await
        .unwrap();
    let booked = h
        .engine
        .build_distribution(h.group_id, reward, &finder)
        .await
        .expect("build");
    let actual = actual_paying_exactly(&booked, reward);

    let parked = found(&h.engine, h.group_id, 9_995_071).await;
    assert_eq!(best(&h).await, None, "the find starts the best over");
    h.engine
        .record_share(None, h.group_id, later, 10.0, 5e6, 2)
        .await
        .unwrap();
    h.engine
        .on_block_found(h.group_id, parked, &actual)
        .await
        .expect("apply");
    assert_eq!(
        best(&h).await,
        Some((later.to_string(), 5e6)),
        "the best mined while the block waited survives its booking"
    );

    sqlx::query(r#"UPDATE pplns_group SET "resetRoundOnBlock" = false WHERE id = $1"#)
        .bind(h.group_id)
        .execute(&h.pool)
        .await
        .expect("flag off");
    let _ = found(&h.engine, h.group_id, 9_995_072).await;
    assert_eq!(
        best(&h).await,
        Some((later.to_string(), 5e6)),
        "without resetRoundOnBlock the find keeps the best"
    );

    drop_harness(h).await;
}
