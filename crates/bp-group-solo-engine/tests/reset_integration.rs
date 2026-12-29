// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::needless_return)]

//! Integration tests for `bp-group-solo-engine::reset::GroupResetRunner`
//! against docker-Redis + docker-PG. Each test uses a fresh group
//! (UUID-generated) so cross-test interference is impossible.

use std::sync::Arc;

use bp_cron_utils::TestClock;
use bp_group_solo_engine::reset::{
    GroupResetRunner, ResetError, MANUAL_RESET_COOLDOWN_MS, RESET_DEBOUNCE_MS,
};
use bp_group_solo_engine::round::GroupRoundStore;
use jiff::{SignedDuration, Timestamp};
use redis::aio::ConnectionManager;
use sqlx::PgPool;
use uuid::Uuid;

async fn connect_or_skip(redis_db: u8) -> Option<(PgPool, ConnectionManager)> {
    let pool = bp_test_support::connect_pg_or_skip().await?;
    let conn = bp_test_support::connect_redis_in_range_or_skip(
        bp_test_support::redis_db::GS_RESET,
        redis_db,
    )
    .await?;
    Some((pool, conn))
}

/// Its settings change lies ahead of every clock here, so that no sibling's
/// reset loop sees a missed reset in it.
async fn seed_group(pool: &PgPool, group_id: Uuid, last_reset_at_ms: Option<i64>) {
    sqlx::query(
        r#"INSERT INTO pplns_group
             (id, name, "creatorAddress", "adminTokenHash", active,
              "createdAt", "updatedAt", "isPublic", "lastRoundResetAt",
              "roundResetPreset", "roundResetTimezone", "roundResetIntervalDays")
           VALUES ($1, $2, $3, $4, true, 0, 4102444800000, false, $5, 'daily', 'UTC', NULL)"#,
    )
    .bind(group_id)
    .bind(format!("test-group-{group_id}"))
    .bind(format!("test_grp_reset_creator_{group_id}"))
    .bind(format!("hash-{group_id}"))
    .bind(last_reset_at_ms)
    .execute(pool)
    .await
    .expect("seed group");
}

async fn seed_group_custom(
    pool: &PgPool,
    group_id: Uuid,
    last_reset_at_ms: Option<i64>,
    interval_days: i32,
) {
    sqlx::query(
        r#"INSERT INTO pplns_group
             (id, name, "creatorAddress", "adminTokenHash", active,
              "createdAt", "updatedAt", "isPublic", "lastRoundResetAt",
              "roundResetPreset", "roundResetTimezone", "roundResetIntervalDays")
           VALUES ($1, $2, $3, $4, true, 0, 4102444800000, false, $5, 'custom', 'UTC', $6)"#,
    )
    .bind(group_id)
    .bind(format!("test-group-{group_id}"))
    .bind(format!("test_grp_reset_creator_{group_id}"))
    .bind(format!("hash-{group_id}"))
    .bind(last_reset_at_ms)
    .bind(interval_days)
    .execute(pool)
    .await
    .expect("seed group");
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

/// Held by each test that runs the loop over all groups: it would reset the
/// other one's.
static LOOP_OVER_ALL_GROUPS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn clock_at_ms(ms: i64) -> Arc<TestClock> {
    Arc::new(TestClock::new(
        Timestamp::from_millisecond(ms).expect("valid timestamp"),
    ))
}

// ── Test 1 — reset fires, wipes the round and stamps ───────────────

#[tokio::test]
async fn reset_scheduled_wipes_redis_pg_state_and_stamps() {
    let (pool, conn) = match connect_or_skip(0).await {
        Some(x) => x,
        None => return,
    };
    let group_id = Uuid::new_v4();
    seed_group(&pool, group_id, None).await;

    let round = GroupRoundStore::new(conn);
    let group_key = group_id.to_string();
    round
        .record_share(None, &group_key, "test_reset_a", 100.0, 1)
        .await
        .unwrap();

    let clock = clock_at_ms(1_700_000_000_000);
    let runner = GroupResetRunner::new(pool.clone(), round.clone(), clock);
    let fired = runner.reset_scheduled(group_id).await.expect("ok");
    assert!(fired);

    // Redis state wiped.
    assert!(round.read_by_address(&group_key).await.unwrap().is_empty());

    // lastRoundResetAt stamped to clock's now_ms.
    let last: (Option<i64>,) =
        sqlx::query_as(r#"SELECT "lastRoundResetAt" FROM pplns_group WHERE id = $1"#)
            .bind(group_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(last.0, Some(1_700_000_000_000));

    cleanup_group(&pool, group_id).await;
}

// ── Test 2 — debounce skips reset within 60s ───────────────────────

#[tokio::test]
async fn reset_debounce_skips_within_60_seconds() {
    let (pool, conn) = match connect_or_skip(1).await {
        Some(x) => x,
        None => return,
    };
    let group_id = Uuid::new_v4();
    // Last reset 30s ago.
    seed_group(&pool, group_id, Some(1_700_000_000_000 - 30_000)).await;

    let round = GroupRoundStore::new(conn);
    let clock = clock_at_ms(1_700_000_000_000);
    let runner = GroupResetRunner::new(pool.clone(), round, clock);
    let fired = runner.reset_scheduled(group_id).await.expect("ok");
    assert!(!fired, "debounce skipped the reset");

    // lastRoundResetAt unchanged.
    let last: (Option<i64>,) =
        sqlx::query_as(r#"SELECT "lastRoundResetAt" FROM pplns_group WHERE id = $1"#)
            .bind(group_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(last.0, Some(1_700_000_000_000 - 30_000));

    cleanup_group(&pool, group_id).await;
}

// ── Test 3 — debounce window boundary fires past 60s ──────────────

#[tokio::test]
async fn reset_fires_past_debounce_window() {
    let (pool, conn) = match connect_or_skip(2).await {
        Some(x) => x,
        None => return,
    };
    let group_id = Uuid::new_v4();
    // Last reset 61s ago — past the debounce window.
    seed_group(&pool, group_id, Some(1_700_000_000_000 - 61_000)).await;

    let round = GroupRoundStore::new(conn);
    let clock = clock_at_ms(1_700_000_000_000);
    let runner = GroupResetRunner::new(pool.clone(), round, clock);
    let fired = runner.reset_scheduled(group_id).await.expect("ok");
    assert!(
        fired,
        "elapsed > debounce window ({RESET_DEBOUNCE_MS}ms) — must fire"
    );

    cleanup_group(&pool, group_id).await;
}

// ── Test 4 — custom-elapsed gate prevents premature reset ──────────

#[tokio::test]
async fn reset_custom_preset_skips_if_interval_not_elapsed() {
    let (pool, conn) = match connect_or_skip(3).await {
        Some(x) => x,
        None => return,
    };
    let group_id = Uuid::new_v4();
    // Custom preset, 7d interval, last reset 2 days ago.
    let two_days_ago = 1_700_000_000_000 - 2 * 86_400_000;
    seed_group_custom(&pool, group_id, Some(two_days_ago), 7).await;

    let round = GroupRoundStore::new(conn);
    let clock = clock_at_ms(1_700_000_000_000);
    let runner = GroupResetRunner::new(pool.clone(), round, clock);
    let fired = runner.reset_scheduled(group_id).await.expect("ok");
    assert!(
        !fired,
        "custom-preset 7d interval skips when only 2d elapsed"
    );

    cleanup_group(&pool, group_id).await;
}

// ── Test 5 — custom-elapsed gate fires when threshold crossed ──────

#[tokio::test]
async fn reset_custom_preset_fires_when_interval_elapsed() {
    let (pool, conn) = match connect_or_skip(4).await {
        Some(x) => x,
        None => return,
    };
    let group_id = Uuid::new_v4();
    // 8 days ago — past the 7-day interval (with 12h DST tolerance).
    let eight_days_ago = 1_700_000_000_000 - 8 * 86_400_000;
    seed_group_custom(&pool, group_id, Some(eight_days_ago), 7).await;

    let round = GroupRoundStore::new(conn);
    let clock = clock_at_ms(1_700_000_000_000);
    let runner = GroupResetRunner::new(pool.clone(), round, clock);
    let fired = runner.reset_scheduled(group_id).await.expect("ok");
    assert!(fired);

    cleanup_group(&pool, group_id).await;
}

// ── Manual reset: the cooldown ends exactly after its 24 h ─────────

/// A manual reset is refused one millisecond before the cooldown ends and
/// allowed at its end.
#[tokio::test]
async fn a_manual_reset_is_allowed_again_when_its_cooldown_ends() {
    let (pool, conn) = match connect_or_skip(8).await {
        Some(x) => x,
        None => return,
    };
    const LAST_MANUAL: i64 = 1_700_000_000_000;
    let group_id = Uuid::new_v4();
    seed_group(&pool, group_id, Some(LAST_MANUAL)).await;
    sqlx::query(r#"UPDATE pplns_group SET "lastManualRoundResetAt" = $1 WHERE id = $2"#)
        .bind(LAST_MANUAL)
        .bind(group_id)
        .execute(&pool)
        .await
        .expect("stamp");
    let group = bp_db::find_group(&pool, group_id).await.unwrap().unwrap();
    let round = GroupRoundStore::new(conn);
    let cooldown_end = LAST_MANUAL + MANUAL_RESET_COOLDOWN_MS;

    let early = GroupResetRunner::new(pool.clone(), round.clone(), clock_at_ms(cooldown_end - 1));
    let refused = early.reset_now(&group).await.unwrap_err();
    assert!(
        matches!(refused, ResetError::ManualResetCooldown { retry_at_ms } if retry_at_ms == cooldown_end),
        "{refused:?}"
    );

    let due = GroupResetRunner::new(pool.clone(), round, clock_at_ms(cooldown_end));
    assert_eq!(due.reset_now(&group).await.expect("reset"), cooldown_end);
    let group = bp_db::find_group(&pool, group_id).await.unwrap().unwrap();
    assert_eq!(group.last_manual_round_reset_at, Some(cooldown_end));

    cleanup_group(&pool, group_id).await;
}

// ── Test 6 — nonexistent group returns GroupNotFound ───────────────

#[tokio::test]
async fn reset_nonexistent_group_returns_error() {
    let (pool, conn) = match connect_or_skip(5).await {
        Some(x) => x,
        None => return,
    };
    let round = GroupRoundStore::new(conn);
    let clock = clock_at_ms(1_700_000_000_000);
    let runner = GroupResetRunner::new(pool, round, clock);
    let missing = Uuid::new_v4();
    let err = runner.reset_scheduled(missing).await.unwrap_err();
    assert!(matches!(
        err,
        ResetError::GroupNotFound { group_id } if group_id == missing
    ));
}

// ── Test 7 — multiple groups isolated ──────────────────────────────

#[tokio::test]
async fn reset_one_group_does_not_affect_another() {
    let (pool, conn) = match connect_or_skip(6).await {
        Some(x) => x,
        None => return,
    };
    let group_a = Uuid::new_v4();
    let group_b = Uuid::new_v4();
    seed_group(&pool, group_a, None).await;
    seed_group(&pool, group_b, None).await;

    let round = GroupRoundStore::new(conn);
    round
        .record_share(None, &group_a.to_string(), "test_iso_a", 50.0, 1)
        .await
        .unwrap();
    round
        .record_share(None, &group_b.to_string(), "test_iso_b", 50.0, 2)
        .await
        .unwrap();

    let clock = clock_at_ms(1_700_000_000_000);
    let runner = GroupResetRunner::new(pool.clone(), round.clone(), clock);
    runner.reset_scheduled(group_a).await.expect("ok");

    // Group A: wiped.
    assert!(round
        .read_by_address(&group_a.to_string())
        .await
        .unwrap()
        .is_empty());
    // Group B: untouched.
    assert_eq!(
        round
            .read_by_address(&group_b.to_string())
            .await
            .unwrap()
            .len(),
        1
    );
    cleanup_group(&pool, group_a).await;
    cleanup_group(&pool, group_b).await;
}

// ── Test 8 — the loop fires a group once per midnight ──────────────

/// `reset_due_groups` resets a group whose 00:00 fell in the tick window and
/// leaves it alone in the next window, even past the 60 s debounce.
#[tokio::test]
async fn the_reset_loop_fires_a_group_once_per_midnight() {
    let _alone = LOOP_OVER_ALL_GROUPS.lock().await;
    let (pool, conn) = match connect_or_skip(7).await {
        Some(x) => x,
        None => return,
    };
    let midnight = jiff::civil::date(2026, 3, 10)
        .in_tz("Pacific/Chatham")
        .expect("a valid midnight")
        .timestamp();
    let group_id = Uuid::new_v4();
    sqlx::query(
        r#"INSERT INTO pplns_group
             (id, name, "creatorAddress", "adminTokenHash", active,
              "createdAt", "updatedAt", "isPublic", "lastRoundResetAt",
              "roundResetPreset", "roundResetTimezone", "roundResetIntervalDays")
           VALUES ($1, $2, $3, $4, true, 0, $5, false, NULL, 'daily', 'Pacific/Chatham', NULL)"#,
    )
    .bind(group_id)
    .bind(format!("test-group-{group_id}"))
    .bind(format!("test_grp_reset_creator_{group_id}"))
    .bind(format!("hash-{group_id}"))
    .bind((midnight - SignedDuration::from_hours(5)).as_millisecond())
    .execute(&pool)
    .await
    .expect("seed group");

    let since = midnight - SignedDuration::from_secs(20);
    let now = midnight + SignedDuration::from_secs(10);
    let later = now + SignedDuration::from_secs(120);
    let round = GroupRoundStore::new(conn);
    let last_reset = || async {
        let row: (Option<i64>,) =
            sqlx::query_as(r#"SELECT "lastRoundResetAt" FROM pplns_group WHERE id = $1"#)
                .bind(group_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        row.0
    };

    GroupResetRunner::new(
        pool.clone(),
        round.clone(),
        clock_at_ms(now.as_millisecond()),
    )
    .reset_due_groups(since, now)
    .await
    .expect("groups readable");
    assert_eq!(
        last_reset().await,
        Some(now.as_millisecond()),
        "the window holding the group's 00:00 resets it"
    );

    GroupResetRunner::new(pool.clone(), round, clock_at_ms(later.as_millisecond()))
        .reset_due_groups(now, later)
        .await
        .expect("groups readable");
    assert_eq!(
        last_reset().await,
        Some(now.as_millisecond()),
        "the next window, past the debounce, leaves it alone"
    );

    cleanup_group(&pool, group_id).await;
}

/// A 00:00 whose reset did not happen is made up for as soon as the loop runs
/// again, once; one from before the schedule was set is not a missed one.
#[tokio::test]
async fn a_missed_reset_is_made_up_for() {
    let _alone = LOOP_OVER_ALL_GROUPS.lock().await;
    let Some((pool, conn)) = connect_or_skip(9).await else {
        return;
    };
    let midnight = jiff::civil::date(2026, 3, 1)
        .in_tz("Pacific/Marquesas")
        .expect("a valid midnight")
        .timestamp();
    let hours = SignedDuration::from_hours;
    let seed = |name: &'static str, set_at: Timestamp| {
        let pool = pool.clone();
        async move {
            let id = Uuid::new_v4();
            sqlx::query(
                r#"INSERT INTO pplns_group
                     (id, name, "creatorAddress", "adminTokenHash", "createdAt", "updatedAt",
                      "isPublic", "roundResetPreset", "roundResetTimezone")
                   VALUES ($1, $2, $2, $2, 0, $3, false, 'monthly', 'Pacific/Marquesas')"#,
            )
            .bind(id)
            .bind(format!("{name}-{id}"))
            .bind(set_at.as_millisecond())
            .execute(&pool)
            .await
            .expect("seed group");
            id
        }
    };
    let missed = seed("missed", midnight - hours(48)).await;
    let set_later = seed("set-later", midnight + hours(1)).await;
    // Reset by hand just before the 00:00: the debounce drops the scheduled one
    // for good, not only until it is over.
    let by_hand = seed("by-hand", midnight - hours(48)).await;
    let just_before = midnight - SignedDuration::from_secs(30);
    bp_db::update_pplns_group_last_reset_at(&pool, by_hand, just_before.as_millisecond())
        .await
        .unwrap();
    let last_reset = |id: Uuid| {
        let pool = pool.clone();
        async move {
            bp_db::find_group(&pool, id)
                .await
                .unwrap()
                .unwrap()
                .last_round_reset_at
        }
    };

    // The loop starts three hours after the 00:00 of the first.
    let since = midnight + hours(3);
    let now = since + SignedDuration::from_secs(30);
    let tick = |since: Timestamp, now: Timestamp| {
        let runner = GroupResetRunner::new(
            pool.clone(),
            GroupRoundStore::new(conn.clone()),
            clock_at_ms(now.as_millisecond()),
        );
        async move {
            let applied = runner.applied_resets();
            runner.reset_due_groups(since, now).await.expect("readable");
            let n = *applied.borrow();
            n
        }
    };
    // More than a day late is too late.
    let after_two_days = midnight + hours(48);
    assert_eq!(tick(after_two_days, after_two_days + hours(1)).await, 0);

    assert_eq!(tick(since, now).await, 1);
    assert_eq!(last_reset(missed).await, Some(now.as_millisecond()));
    assert_eq!(last_reset(set_later).await, None);
    assert_eq!(
        last_reset(by_hand).await,
        Some(just_before.as_millisecond())
    );

    assert_eq!(tick(now, now + hours(2)).await, 0, "made up for once");
    assert_eq!(last_reset(missed).await, Some(now.as_millisecond()));

    cleanup_group(&pool, missed).await;
    cleanup_group(&pool, set_later).await;
    cleanup_group(&pool, by_hand).await;
}

/// A database that takes no stamp stops the wipe too, scheduled or manual;
/// the same round is wiped once the stamp can be written.
#[tokio::test]
async fn a_reset_that_cannot_be_stamped_leaves_the_round() {
    let Some((pool, conn)) = connect_or_skip(10).await else {
        return;
    };
    let group_id = Uuid::new_v4();
    seed_group(&pool, group_id, None).await;
    let key = group_id.to_string();
    let round = GroupRoundStore::new(conn);
    round
        .record_share(None, &key, "test_unstamped", 100.0, 1)
        .await
        .unwrap();
    let read_only = sqlx::postgres::PgPoolOptions::new()
        .connect_with(
            pool.connect_options()
                .as_ref()
                .clone()
                .options([("default_transaction_read_only", "on")]),
        )
        .await
        .expect("a read-only pool");
    let group = bp_db::find_group(&read_only, group_id)
        .await
        .expect("precondition: it reads")
        .unwrap();
    let clock = || clock_at_ms(1_700_000_000_000);

    let runner = GroupResetRunner::new(read_only, round.clone(), clock());
    runner
        .reset_scheduled(group_id)
        .await
        .expect_err("no stamp");
    runner.reset_now(&group).await.expect_err("no stamp");
    assert_eq!(round.read_by_address(&key).await.unwrap().len(), 1);
    assert_eq!(*runner.applied_resets().borrow(), 0);

    let runner = GroupResetRunner::new(pool.clone(), round.clone(), clock());
    assert!(runner.reset_scheduled(group_id).await.expect("reset"));
    assert!(round.read_by_address(&key).await.unwrap().is_empty());
    cleanup_group(&pool, group_id).await;
}
