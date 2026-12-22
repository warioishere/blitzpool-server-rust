// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::needless_return)]

//! Integration tests for `bp-group-solo-engine::round` against Redis; each
//! test uses its own logical DB and skips when Redis is unreachable.

use bp_group_mgmt::group::PayoutMode;
use bp_group_solo_engine::round::{
    key_applied, key_best_share, key_by_address, key_last_accepted_share_at, key_rejected_shares,
    key_settled_blocks, key_shares_since_block, key_window_buckets, key_window_by_address,
    GroupRoundStore, WindowLane, WINDOW_BUCKET_MS,
};
use redis::{aio::ConnectionManager, AsyncCommands};

async fn connect_or_skip(test_db: u8) -> Option<ConnectionManager> {
    bp_test_support::connect_redis_in_range_or_skip(bp_test_support::redis_db::GS_ROUND, test_db)
        .await
}

// ── Test 1 — record_share writes the aggregate keys atomically ─────

#[tokio::test]
async fn record_share_writes_all_keys() {
    let conn = match connect_or_skip(0).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_record1";
    let addr = "bc1qfoo";

    store
        .record_share(None, group, addr, 100.0, 1_700_000_000_000)
        .await
        .expect("ok");

    let mut conn = conn;
    let by_addr: f64 = conn
        .hget::<_, _, String>(key_by_address(group), addr)
        .await
        .unwrap()
        .parse()
        .unwrap();
    assert!((by_addr - 100.0).abs() < 1e-9);
    let last_at: i64 = conn
        .hget::<_, _, String>(key_last_accepted_share_at(group), addr)
        .await
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(last_at, 1_700_000_000_000);
}

// ── Test 2 — record_reject increments per-address rejected ─────────

#[tokio::test]
async fn record_reject_increments_per_address() {
    let conn = match connect_or_skip(1).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_reject1";

    store.record_reject(group, "bc1qfoo", 1.0).await.unwrap();
    store.record_reject(group, "bc1qfoo", 2.0).await.unwrap();
    store.record_reject(group, "bc1qbar", 5.0).await.unwrap();

    let rejected = store.read_rejected(group).await.unwrap();
    assert!((rejected["bc1qfoo"] - 3.0).abs() < 1e-9);
    assert!((rejected["bc1qbar"] - 5.0).abs() < 1e-9);
}

// ── Test 3 — read_by_address returns the maintained aggregate ──────

#[tokio::test]
async fn read_by_address_returns_aggregate() {
    let conn = match connect_or_skip(2).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_fallback1";

    store
        .record_share(None, group, "bc1qfoo", 30.0, 1700)
        .await
        .unwrap();
    store
        .record_share(None, group, "bc1qbar", 20.0, 1701)
        .await
        .unwrap();
    store
        .record_share(None, group, "bc1qfoo", 50.0, 1702)
        .await
        .unwrap();

    let result = store.read_by_address(group).await.unwrap();
    assert!((result["bc1qfoo"] - 80.0).abs() < 1e-9);
    assert!((result["bc1qbar"] - 20.0).abs() < 1e-9);
}

// ── Test 4 — a booked block preserves last-accepted-share-at

#[tokio::test]
async fn a_booked_block_preserves_last_accepted_share_at() {
    let conn = match connect_or_skip(3).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_reset_blockfound";

    // A share_id populates the dedup zset, which the reset must keep.
    store
        .record_share(Some("ep1:0"), group, "bc1qfoo", 50.0, 1_700_000_000_001)
        .await
        .unwrap();
    settle_now(&store, group, "block-1").await;

    let mut conn = conn;
    let by_addr_exists: bool = conn.exists(key_by_address(group)).await.unwrap();
    let applied_exists: bool = conn.exists(key_applied(group)).await.unwrap();
    let last_at_exists: bool = conn
        .exists(key_last_accepted_share_at(group))
        .await
        .unwrap();

    assert!(!by_addr_exists, "by-address wiped");
    assert!(
        last_at_exists,
        "last-accepted-share-at preserved across block-found reset"
    );
    // MONEY: without the markers, a batch redelivered after the reset would
    // credit the wiped round's work a second time into the fresh round.
    assert!(
        applied_exists,
        "the dedup zset must survive a round reset, or an un-ACKed satellite \
         batch is reapplied into the fresh round"
    );
}

// ── Test 5 — the calendar reset wipes the round, not the best share ──

/// The calendar reset starts the round over and keeps the best share, which
/// starts over only at a block, and `last-accepted-share-at`, the
/// kick-inactivity clock. The control: `reset_full`, for a dissolved group,
/// drops both.
#[tokio::test]
async fn the_calendar_reset_keeps_the_best_share_and_reset_full_drops_it() {
    let conn = match connect_or_skip(4).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_reset_calendar";

    store
        .record_share(Some("ep1:0"), group, "bc1qfoo", 10.0, 1_700_000_000_001)
        .await
        .unwrap();
    store.record_reject(group, "bc1qfoo", 1.0).await.unwrap();
    store
        .update_best_share_if_better(group, "bc1qfoo", 50.0, 1_700_000_000_001)
        .await
        .unwrap();
    store.reset_for_calendar(group).await.unwrap();

    let mut conn = conn;
    let by_addr_exists: bool = conn.exists(key_by_address(group)).await.unwrap();
    let last_at_exists: bool = conn
        .exists(key_last_accepted_share_at(group))
        .await
        .unwrap();
    let rejected_exists: bool = conn.exists(key_rejected_shares(group)).await.unwrap();
    let applied_exists: bool = conn.exists(key_applied(group)).await.unwrap();
    assert!(!by_addr_exists, "the round's shares wiped");
    assert!(
        last_at_exists,
        "last-accepted-share-at (the inactivity clock) survives the calendar reset"
    );
    assert!(!rejected_exists, "rejected-shares wiped");
    // Reapplying an un-ACKed batch would hand those miners an unearned start.
    assert!(
        applied_exists,
        "the dedup zset must survive a calendar reset too"
    );
    let best = store.read_best_share(group).await.unwrap();
    assert_eq!(
        best.map(|b| b.difficulty),
        Some(50.0),
        "the best share survives the calendar reset"
    );

    store.reset_full(group).await.unwrap();
    let best_exists: bool = conn.exists(key_best_share(group)).await.unwrap();
    assert!(!best_exists, "reset_full drops the best share");
    let last_at_exists: bool = conn
        .exists(key_last_accepted_share_at(group))
        .await
        .unwrap();
    assert!(!last_at_exists, "reset_full drops last-accepted-share-at");
}

// ── Test 6 — best-share only updates on improvement ────────────────

#[tokio::test]
async fn update_best_share_only_replaces_on_improvement() {
    let conn = match connect_or_skip(5).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_best1";

    assert!(store
        .update_best_share_if_better(group, "bc1qa", 100.0, 1_700_000_000_001)
        .await
        .unwrap());

    // Lower difficulty — no replacement.
    assert!(!store
        .update_best_share_if_better(group, "bc1qb", 50.0, 1_700_000_000_002)
        .await
        .unwrap());

    // Higher difficulty — replaces.
    assert!(store
        .update_best_share_if_better(group, "bc1qc", 200.0, 1_700_000_000_003)
        .await
        .unwrap());

    let best = store.read_best_share(group).await.unwrap().unwrap();
    assert_eq!(best.address, "bc1qc");
    assert!((best.difficulty - 200.0).abs() < 1e-9);
}

// ── Test 7 — forget_member subtracts contribution + cleans state ───

#[tokio::test]
async fn forget_member_subtracts_contribution() {
    let conn = match connect_or_skip(6).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_forget1";

    store
        .record_share(None, group, "bc1qa", 30.0, 1_700_000_000_001)
        .await
        .unwrap();
    store
        .record_share(None, group, "bc1qa", 20.0, 1_700_000_000_002)
        .await
        .unwrap();
    store
        .record_share(None, group, "bc1qb", 40.0, 1_700_000_000_003)
        .await
        .unwrap();

    let removed = store
        .forget_member(group, "bc1qa", PayoutMode::Prop)
        .await
        .unwrap();
    assert!((removed - 50.0).abs() < 1e-9);

    let by_addr = store.read_by_address(group).await.unwrap();
    assert!(!by_addr.contains_key("bc1qa"), "removed from aggregate");
    assert!((by_addr["bc1qb"] - 40.0).abs() < 1e-9);

    let mut conn = conn;
    let last_at_has_a: bool = conn
        .hexists(key_last_accepted_share_at(group), "bc1qa")
        .await
        .unwrap();
    assert!(!last_at_has_a, "last-accepted-share-at slot deleted");
}

// ── Test 8 — round_stats composes per-address + rejected ───────────

#[tokio::test]
async fn read_round_stats_returns_per_address_and_rejected() {
    let conn = match connect_or_skip(7).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_stats1";

    store
        .record_share(None, group, "bc1qa", 30.0, 1)
        .await
        .unwrap();
    store
        .record_share(None, group, "bc1qb", 70.0, 2)
        .await
        .unwrap();
    store.record_reject(group, "bc1qa", 5.0).await.unwrap();

    let stats = store
        .read_round_stats_for(group, PayoutMode::Prop, 0, 0)
        .await
        .unwrap();
    assert!((stats.total_shares - 100.0).abs() < 1e-9);
    assert!((stats.total_rejected - 5.0).abs() < 1e-9);
    assert_eq!(stats.per_address.len(), 2);
}

// ── Test 11 — multiple groups are isolated ─────────────────────────

#[tokio::test]
async fn multiple_groups_redis_state_is_isolated() {
    let conn = match connect_or_skip(10).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());

    store
        .record_share(None, "g_iso_a", "bc1qfoo", 100.0, 1_700_000_000_001)
        .await
        .unwrap();
    store
        .record_share(None, "g_iso_b", "bc1qbar", 50.0, 1_700_000_000_002)
        .await
        .unwrap();

    let a_by_addr = store.read_by_address("g_iso_a").await.unwrap();
    let b_by_addr = store.read_by_address("g_iso_b").await.unwrap();
    assert_eq!(a_by_addr.len(), 1);
    assert_eq!(b_by_addr.len(), 1);
    assert!(a_by_addr.contains_key("bc1qfoo"));
    assert!(b_by_addr.contains_key("bc1qbar"));

    // Reset group A doesn't touch group B.
    store.reset_full("g_iso_a").await.unwrap();
    assert!(store.read_by_address("g_iso_a").await.unwrap().is_empty());
    assert_eq!(store.read_by_address("g_iso_b").await.unwrap().len(), 1);
}

// ── Test 12 — record_share is idempotent per share_id ───────────────
#[tokio::test]
async fn record_share_is_idempotent_per_share_id() {
    let conn = match connect_or_skip(11).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_idem";
    let addr = "bc1qfoo";

    let applied = store
        .record_share(Some("ep1:0"), group, addr, 100.0, 1_700_000_000_000)
        .await
        .expect("ok");
    assert!(applied, "first apply must append");

    let replay = store
        .record_share(Some("ep1:0"), group, addr, 100.0, 1_700_000_000_000)
        .await
        .expect("ok");
    assert!(!replay, "redelivered share_id must be a deduped no-op");

    let applied2 = store
        .record_share(Some("ep1:1"), group, addr, 100.0, 1_700_000_000_001)
        .await
        .expect("ok");
    assert!(applied2, "a fresh share_id must append");

    let mut conn = conn;
    let applied_card: u64 = conn.zcard(key_applied(group)).await.unwrap();
    assert_eq!(
        applied_card, 2,
        "two distinct share_ids recorded in the dedup set"
    );

    let by: f64 = conn
        .hget::<_, _, String>(key_by_address(group), addr)
        .await
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (by - 200.0).abs() < 1e-9,
        "by-address must also exclude the dup"
    );

    // Scored by the share's own accept time, so the set can outlive a reset.
    let score: f64 = conn
        .zscore(key_applied(group), "ep1:0")
        .await
        .expect("marker present");
    assert_eq!(score, 1_700_000_000_000.0);
}

// ── The dedup marker must outlive a round reset ────────────────────
// MONEY: a share redelivered after a reset must still be deduped, or the
// wiped round's work is credited again into the fresh round.

#[tokio::test]
async fn a_redelivered_share_is_still_deduped_across_a_round_reset() {
    let conn = match connect_or_skip(16).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_dedup_reset";
    let addr = "bc1qfoo";

    // The satellite applies a share…
    assert!(store
        .record_share(Some("ep9:7"), group, addr, 100.0, 1_700_000_000_000)
        .await
        .expect("ok"));
    // …a block is found for the group and the round is wiped…
    settle_now(&store, group, "block-1").await;
    // …and only now does the batch get redelivered (the ack never landed).
    let replay = store
        .record_share(Some("ep9:7"), group, addr, 100.0, 1_700_000_000_000)
        .await
        .expect("ok");
    assert!(
        !replay,
        "a share redelivered after a reset must STILL be a deduped no-op"
    );

    let mut conn = conn;
    let by_exists: bool = conn.exists(key_by_address(group)).await.unwrap();
    assert!(
        !by_exists,
        "nor its by-address aggregate — that is the double credit"
    );

    store.reset_full(group).await.unwrap();
    assert!(
        !store
            .record_share(Some("ep9:7"), group, addr, 100.0, 1_700_000_000_000)
            .await
            .expect("ok"),
        "a full reset must not re-open the redelivery either"
    );

    // A genuinely new share still lands, so this is dedup and not a freeze.
    assert!(store
        .record_share(Some("ep9:8"), group, addr, 42.0, 1_700_000_000_001)
        .await
        .expect("ok"));
    let by: f64 = conn
        .hget::<_, _, String>(key_by_address(group), addr)
        .await
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (by - 42.0).abs() < 1e-9,
        "only the new share counts, got {by}"
    );
}

// ── Test 13 — windowed record aggregates into time buckets ──────────
#[tokio::test]
async fn windowed_record_aggregates_into_buckets() {
    let conn = match connect_or_skip(12).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_win_record";
    let bkt = WINDOW_BUCKET_MS;
    // Two shares for foo in bucket 100, one for bar in bucket 102.
    store
        .record_share_windowed(None, group, "bc1qfoo", 30.0, 100 * bkt)
        .await
        .expect("ok");
    store
        .record_share_windowed(None, group, "bc1qfoo", 20.0, 100 * bkt + 5)
        .await
        .expect("ok");
    store
        .record_share_windowed(None, group, "bc1qbar", 70.0, 102 * bkt)
        .await
        .expect("ok");

    let agg = store.read_window_by_address(group).await.unwrap();
    assert!((agg["bc1qfoo"] - 50.0).abs() < 1e-9, "foo summed in-bucket");
    assert!((agg["bc1qbar"] - 70.0).abs() < 1e-9);

    // The member list reads `last-accepted-share-at`, so window mode stamps it too.
    let foo_last = store
        .read_last_accepted_share_at(group, "bc1qfoo")
        .await
        .unwrap();
    assert_eq!(
        foo_last,
        Some(100 * bkt + 5),
        "foo last-accepted is the later of its two shares"
    );
    let bar_last = store
        .read_last_accepted_share_at(group, "bc1qbar")
        .await
        .unwrap();
    assert_eq!(bar_last, Some(102 * bkt));

    let mut conn = conn;
    let buckets: Vec<i64> = conn.zrange(key_window_buckets(group), 0, -1).await.unwrap();
    assert_eq!(buckets, vec![100, 102], "FIFO-ordered bucket ids");

    let timeline = store
        .read_window_timeline(group, 102 * bkt, 30 * bkt)
        .await
        .unwrap();
    assert_eq!(timeline.len(), 2, "two live buckets");
    assert_eq!(timeline[0].0, 100);
    assert!((timeline[0].1["bc1qfoo"] - 50.0).abs() < 1e-9);
    assert_eq!(timeline[1].0, 102);
    assert!((timeline[1].1["bc1qbar"] - 70.0).abs() < 1e-9);
}

/// MONEY: a trim that drives an address below zero must remove the field;
/// a negative value would swallow the address's next shares.
#[tokio::test]
async fn windowed_trim_does_not_strand_a_negative_entry() {
    let conn = match connect_or_skip(21).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_win_underflow";
    let bkt = WINDOW_BUCKET_MS;
    store
        .record_share_windowed(None, group, "bc1qold", 40.0, 0)
        .await
        .unwrap();
    store
        .record_share_windowed(None, group, "bc1qfresh", 60.0, 5 * bkt)
        .await
        .unwrap();
    // Forge a restore skew: the aggregate holds less than the bucket.
    let mut conn = conn;
    let _: () = conn
        .hset(key_window_by_address(group), "bc1qold", "10")
        .await
        .unwrap();
    assert!(
        (store.read_window_by_address(group).await.unwrap()["bc1qold"] - 10.0).abs() < 1e-9,
        "precondition: the aggregate must be BEHIND the bucket's 40"
    );

    store.trim_window(group, 5 * bkt, 2 * bkt).await.unwrap();

    let raw: Option<String> = conn
        .hget(key_window_by_address(group), "bc1qold")
        .await
        .unwrap();
    assert!(
        raw.is_none(),
        "the underflowed entry must be removed, found {raw:?}"
    );
    store
        .record_share_windowed(None, group, "bc1qold", 20.0, 5 * bkt)
        .await
        .unwrap();
    let after = store.read_window_by_address(group).await.unwrap();
    assert!(
        (after["bc1qold"] - 20.0).abs() < 1e-9,
        "new work counts in full after the trim: {after:?}"
    );
    assert!(
        (after["bc1qfresh"] - 60.0).abs() < 1e-9,
        "the trim took no one else down: {after:?}"
    );
}

#[tokio::test]
async fn windowed_trim_drops_aged_buckets() {
    let conn = match connect_or_skip(13).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_win_trim";
    let bkt = WINDOW_BUCKET_MS;
    // Old share in bucket 0, fresh share in bucket 5.
    store
        .record_share_windowed(None, group, "bc1qold", 40.0, 0)
        .await
        .unwrap();
    store
        .record_share_windowed(None, group, "bc1qfresh", 60.0, 5 * bkt)
        .await
        .unwrap();
    assert_eq!(store.read_window_by_address(group).await.unwrap().len(), 2);

    // now = bucket 5, window = 2 buckets → drop bucket 0.
    store.trim_window(group, 5 * bkt, 2 * bkt).await.unwrap();

    let after = store.read_window_by_address(group).await.unwrap();
    assert!(!after.contains_key("bc1qold"), "aged-out addr dropped");
    assert!((after["bc1qfresh"] - 60.0).abs() < 1e-9, "fresh addr kept");

    let mut conn = conn;
    let buckets: Vec<i64> = conn.zrange(key_window_buckets(group), 0, -1).await.unwrap();
    assert_eq!(buckets, vec![5]);
    let old_exists: bool = conn.exists("groupsolo:g_win_trim:wbucket:0").await.unwrap();
    assert!(!old_exists, "dropped bucket hash deleted");
}

// ── Test 15 — read_payout_shares(Window) trims on read (idle group) ─
#[tokio::test]
async fn read_payout_shares_window_trims_on_read() {
    let conn = match connect_or_skip(14).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_win_read";
    let bkt = WINDOW_BUCKET_MS;
    // Window shares: stale bucket 0 + fresh bucket 10.
    store
        .record_share_windowed(None, group, "bc1qstale", 10.0, 0)
        .await
        .unwrap();
    store
        .record_share_windowed(None, group, "bc1qfresh", 20.0, 10 * bkt)
        .await
        .unwrap();
    // A PROP-keyspace share for the SAME group, to prove the branch separates them.
    store
        .record_share(None, group, "bc1qprop", 99.0, 1)
        .await
        .unwrap();

    let win = store
        .read_payout_shares(group, PayoutMode::Window, 10 * bkt, 2 * bkt)
        .await
        .unwrap();
    assert!(
        !win.contains_key("bc1qstale"),
        "idle-group stale share trimmed on read"
    );
    assert!((win["bc1qfresh"] - 20.0).abs() < 1e-9);
    assert!(
        !win.contains_key("bc1qprop"),
        "window read ignores PROP keyspace"
    );

    let prop = store
        .read_payout_shares(group, PayoutMode::Prop, 10 * bkt, 2 * bkt)
        .await
        .unwrap();
    assert!((prop["bc1qprop"] - 99.0).abs() < 1e-9);
    assert!(
        !prop.contains_key("bc1qfresh"),
        "PROP read ignores window keyspace"
    );
}

// ── Test 16 — windowed record is idempotent per share_id ────────────
#[tokio::test]
async fn windowed_record_is_idempotent_per_share_id() {
    let conn = match connect_or_skip(15).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_win_idem";
    let bkt = WINDOW_BUCKET_MS;

    let applied = store
        .record_share_windowed(Some("ep1:0"), group, "bc1qfoo", 100.0, 7 * bkt)
        .await
        .expect("ok");
    assert!(applied, "first windowed apply must append");

    let replay = store
        .record_share_windowed(Some("ep1:0"), group, "bc1qfoo", 100.0, 7 * bkt)
        .await
        .expect("ok");
    assert!(
        !replay,
        "redelivered windowed share_id must be a deduped no-op"
    );

    let agg = store.read_window_by_address(group).await.unwrap();
    assert!(
        (agg["bc1qfoo"] - 100.0).abs() < 1e-9,
        "window aggregate counts the share once, not twice"
    );

    store.reset_full(group).await.unwrap();
    assert!(
        store
            .read_window_by_address(group)
            .await
            .unwrap()
            .is_empty(),
        "reset_full clears the window aggregate"
    );
    let mut conn = conn;
    let buckets: Vec<i64> = conn.zrange(key_window_buckets(group), 0, -1).await.unwrap();
    assert!(buckets.is_empty(), "reset_full drops the window index zset");
}

// ── Test 18 — a windowed reject lands in its bucket, not in the tally ─
// The PROP tally never shrinks, so against a windowed denominator it would
// not be a rate of anything.
#[tokio::test]
async fn windowed_reject_lands_in_its_bucket_and_window_aggregate() {
    let conn = match connect_or_skip(17).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_wrej_record";
    let bkt = WINDOW_BUCKET_MS;
    store
        .record_reject_windowed(group, "bc1qfoo", 3.0, 100 * bkt)
        .await
        .expect("ok");
    store
        .record_reject_windowed(group, "bc1qfoo", 2.0, 100 * bkt + 5)
        .await
        .expect("ok");
    store
        .record_reject_windowed(group, "bc1qbar", 7.0, 102 * bkt)
        .await
        .expect("ok");

    let agg = store.read_window_rejected(group).await.unwrap();
    assert!((agg["bc1qfoo"] - 5.0).abs() < 1e-9, "foo summed in-bucket");
    assert!((agg["bc1qbar"] - 7.0).abs() < 1e-9);

    let mut conn = conn;
    let buckets: Vec<i64> = conn
        .zrange(WindowLane::Rejected.index_key(group), 0, -1)
        .await
        .unwrap();
    assert_eq!(buckets, vec![100, 102], "FIFO-ordered reject bucket ids");
    let in_bucket: Option<String> = conn
        .hget(WindowLane::Rejected.bucket_key(group, 100), "bc1qfoo")
        .await
        .unwrap();
    assert_eq!(
        in_bucket.as_deref().and_then(|v| v.parse::<f64>().ok()),
        Some(5.0)
    );

    // Negative control: neither the PROP tally nor the accepted lane saw it.
    assert!(store.read_rejected(group).await.unwrap().is_empty());
    assert!(store
        .read_window_by_address(group)
        .await
        .unwrap()
        .is_empty());
}

// ── Test 19 — one trim sheds both lanes; reset drops both lanes ────
#[tokio::test]
async fn windowed_trim_and_reset_cover_the_reject_lane() {
    let conn = match connect_or_skip(18).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_wrej_trim";
    let bkt = WINDOW_BUCKET_MS;
    // Both lanes: an old bucket 0 and a fresh bucket 5.
    store
        .record_share_windowed(None, group, "bc1qold", 40.0, 0)
        .await
        .unwrap();
    store
        .record_share_windowed(None, group, "bc1qfresh", 60.0, 5 * bkt)
        .await
        .unwrap();
    store
        .record_reject_windowed(group, "bc1qold", 4.0, 0)
        .await
        .unwrap();
    store
        .record_reject_windowed(group, "bc1qfresh", 6.0, 5 * bkt)
        .await
        .unwrap();
    assert_eq!(store.read_window_rejected(group).await.unwrap().len(), 2);

    // now = bucket 5, window = 2 buckets → drop bucket 0 in BOTH lanes.
    store.trim_window(group, 5 * bkt, 2 * bkt).await.unwrap();

    let rejected = store.read_window_rejected(group).await.unwrap();
    assert!(!rejected.contains_key("bc1qold"), "aged-out reject dropped");
    assert!(
        (rejected["bc1qfresh"] - 6.0).abs() < 1e-9,
        "fresh reject kept"
    );
    let accepted = store.read_window_by_address(group).await.unwrap();
    assert!(!accepted.contains_key("bc1qold"));
    assert!((accepted["bc1qfresh"] - 60.0).abs() < 1e-9);

    let mut conn = conn;
    let buckets: Vec<i64> = conn
        .zrange(WindowLane::Rejected.index_key(group), 0, -1)
        .await
        .unwrap();
    assert_eq!(buckets, vec![5]);
    let old_exists: bool = conn
        .exists(WindowLane::Rejected.bucket_key(group, 0))
        .await
        .unwrap();
    assert!(!old_exists, "dropped reject bucket hash deleted");

    // A full reset leaves no reject-lane key behind either.
    store.reset_full(group).await.unwrap();
    for key in [
        WindowLane::Rejected.index_key(group),
        WindowLane::Rejected.aggregate_key(group),
        WindowLane::Rejected.bucket_key(group, 5),
        WindowLane::Accepted.aggregate_key(group),
    ] {
        let exists: bool = conn.exists(&key).await.unwrap();
        assert!(!exists, "{key} survived reset_full");
    }
}

// ── Test 20 — round stats: Window reads the windowed rejects, PROP the tally ─
// Tally 999, lane 5 fresh + 4 aged: Window must answer 5 and PROP 999.
#[tokio::test]
async fn round_stats_window_reads_the_reject_lane_not_the_running_tally() {
    let conn = match connect_or_skip(19).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_wrej_stats";
    let bkt = WINDOW_BUCKET_MS;
    store
        .record_share_windowed(None, group, "bc1qa", 20.0, 10 * bkt)
        .await
        .unwrap();
    store.record_reject(group, "bc1qa", 999.0).await.unwrap();
    store
        .record_reject_windowed(group, "bc1qa", 4.0, 0)
        .await
        .unwrap();
    store
        .record_reject_windowed(group, "bc1qa", 5.0, 10 * bkt)
        .await
        .unwrap();

    let win = store
        .read_round_stats_for(group, PayoutMode::Window, 10 * bkt, 2 * bkt)
        .await
        .unwrap();
    assert!((win.total_shares - 20.0).abs() < 1e-9);
    assert!(
        (win.total_rejected - 5.0).abs() < 1e-9,
        "window: fresh reject only, tally and aged bucket ignored (got {})",
        win.total_rejected
    );
    assert!((win.rejected_per_address["bc1qa"] - 5.0).abs() < 1e-9);

    let prop = store
        .read_round_stats_for(group, PayoutMode::Prop, 10 * bkt, 2 * bkt)
        .await
        .unwrap();
    assert!(
        (prop.total_rejected - 999.0).abs() < 1e-9,
        "prop: the running tally, lane ignored (got {})",
        prop.total_rejected
    );
}

// ── Test 21 — forget_member is mode-aware: a kick leaves the window too ─
// PROP forget leaves the window lanes alone; Window forget clears every
// bucket of both lanes, since `window:by-address` is the coinbase source.
#[tokio::test]
async fn forget_member_window_removes_the_address_from_both_lanes() {
    let conn = match connect_or_skip(20).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_forget_win";
    let bkt = WINDOW_BUCKET_MS;
    // Window: bc1qa in buckets 3 and 5, bc1qb in bucket 5; rejects for bc1qa.
    store
        .record_share_windowed(None, group, "bc1qa", 30.0, 3 * bkt)
        .await
        .unwrap();
    store
        .record_share_windowed(None, group, "bc1qa", 20.0, 5 * bkt)
        .await
        .unwrap();
    store
        .record_share_windowed(None, group, "bc1qb", 40.0, 5 * bkt)
        .await
        .unwrap();
    store
        .record_reject_windowed(group, "bc1qa", 7.0, 5 * bkt)
        .await
        .unwrap();
    // And a PROP-keyspace share for bc1qa in the same group.
    store
        .record_share(None, group, "bc1qa", 99.0, 1)
        .await
        .unwrap();

    // Direction 1: a PROP forget leaves the window lanes alone.
    let removed_prop = store
        .forget_member(group, "bc1qa", PayoutMode::Prop)
        .await
        .unwrap();
    assert!((removed_prop - 99.0).abs() < 1e-9);
    assert!(store.read_by_address(group).await.unwrap().is_empty());
    let win = store.read_window_by_address(group).await.unwrap();
    assert!(
        (win["bc1qa"] - 50.0).abs() < 1e-9,
        "PROP forget must not touch the window lane"
    );

    // Direction 2: a Window forget removes bc1qa from buckets + aggregates.
    let removed_win = store
        .forget_member(group, "bc1qa", PayoutMode::Window)
        .await
        .unwrap();
    assert!(
        (removed_win - 50.0).abs() < 1e-9,
        "window contribution returned"
    );

    let payout = store
        .read_payout_shares(group, PayoutMode::Window, 5 * bkt, 24 * bkt)
        .await
        .unwrap();
    assert!(
        !payout.contains_key("bc1qa"),
        "kicked member left the payout source"
    );
    assert!(
        (payout["bc1qb"] - 40.0).abs() < 1e-9,
        "the rest is unchanged"
    );
    assert!(
        !store
            .read_window_rejected(group)
            .await
            .unwrap()
            .contains_key("bc1qa"),
        "reject lane forgets the member too"
    );

    let mut conn = conn;
    for lane in [WindowLane::Accepted, WindowLane::Rejected] {
        for bid in [3, 5] {
            let present: bool = conn
                .hexists(lane.bucket_key(group, bid), "bc1qa")
                .await
                .unwrap();
            assert!(!present, "{lane:?} bucket {bid} still holds bc1qa");
        }
    }
    let last_at_has_a: bool = conn
        .hexists(key_last_accepted_share_at(group), "bc1qa")
        .await
        .unwrap();
    assert!(!last_at_has_a, "inactivity clock slot deleted");
    // The other member's bucket entries survive.
    let b_in_5: bool = conn
        .hexists(WindowLane::Accepted.bucket_key(group, 5), "bc1qb")
        .await
        .unwrap();
    assert!(b_in_5);
}

// ── What a booked block takes out ───────────────────────────────────

/// Book a block found now as a `resetRoundOnBlock` Prop group's booking does.
async fn settle_now(store: &GroupRoundStore, group: &str, hash: &str) {
    let at_find = store
        .read_round_at_find(group, PayoutMode::Prop, 0, 0)
        .await
        .unwrap();
    assert!(store
        .settle_block(group, hash, &at_find, true)
        .await
        .unwrap());
}

async fn round_of(store: &GroupRoundStore, group: &str) -> Vec<(String, f64)> {
    let mut round: Vec<(String, f64)> = store
        .read_by_address(group)
        .await
        .unwrap()
        .into_iter()
        .collect();
    round.sort_by(|a, b| a.0.cmp(&b.0));
    round
}

/// MONEY: the shares a group mines while its block waits for confirmations
/// belong to the next block, so booking must take out only what the find
/// covered: round, rejects and counter.
#[tokio::test]
async fn a_booked_block_takes_out_only_what_was_mined_before_its_find() {
    let conn = match connect_or_skip(22).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_settle_after_find";
    store
        .record_share(Some("a1"), group, "bc1qfoo", 10.0, 1_000)
        .await
        .unwrap();
    store
        .record_share(Some("a1"), group, "bc1qfoo", 10.0, 1_000)
        .await
        .unwrap();
    store.record_reject(group, "bc1qfoo", 2.0).await.unwrap();

    let at_find = store
        .read_round_at_find(group, PayoutMode::Prop, 0, 0)
        .await
        .unwrap();
    assert_eq!(
        at_find.shares_since_block, 10.0,
        "a redelivered share counts once"
    );

    // Mined after the find, while the block is parked.
    store
        .record_share(Some("a2"), group, "bc1qbar", 4.0, 3_000)
        .await
        .unwrap();

    assert!(store
        .settle_block(group, "block-a", &at_find, true)
        .await
        .unwrap());
    assert_eq!(
        round_of(&store, group).await,
        vec![("bc1qbar".to_string(), 4.0)]
    );
    assert!(
        store.read_rejected(group).await.unwrap().is_empty(),
        "the found-time rejects go"
    );
    assert_eq!(store.read_shares_since_block(group).await.unwrap(), 4.0);

    assert!(
        !store
            .settle_block(group, "block-a", &at_find, true)
            .await
            .unwrap(),
        "a redelivered booking is a no-op"
    );
    assert_eq!(
        round_of(&store, group).await,
        vec![("bc1qbar".to_string(), 4.0)]
    );

    // The calendar reset and a removed member leave the counter alone;
    // dissolving the group drops it and the settled set.
    store.reset_for_calendar(group).await.unwrap();
    store
        .forget_member(group, "bc1qbar", PayoutMode::Prop)
        .await
        .unwrap();
    assert_eq!(store.read_shares_since_block(group).await.unwrap(), 4.0);
    store.reset_full(group).await.unwrap();
    let mut conn = conn;
    let counter: bool = conn.exists(key_shares_since_block(group)).await.unwrap();
    let settled: bool = conn.exists(key_settled_blocks(group)).await.unwrap();
    assert!(
        !counter && !settled,
        "dissolving drops the counter and the settled set"
    );
}

/// Without `resetRoundOnBlock` the round stays and only the counter moves; a
/// `Window` group keeps its window either way.
#[tokio::test]
async fn a_block_takes_only_the_counter_out_of_a_round_it_does_not_reset() {
    let conn = match connect_or_skip(24).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn);
    let prop = "g_settle_flag_off";
    store
        .record_share(None, prop, "bc1qfoo", 10.0, 1)
        .await
        .unwrap();
    let cover = store
        .read_round_at_find(prop, PayoutMode::Prop, 0, 0)
        .await
        .unwrap();
    store
        .record_share(None, prop, "bc1qfoo", 5.0, 2)
        .await
        .unwrap();
    store.settle_block(prop, "p", &cover, false).await.unwrap();
    assert_eq!(
        round_of(&store, prop).await,
        vec![("bc1qfoo".to_string(), 15.0)]
    );
    assert_eq!(store.read_shares_since_block(prop).await.unwrap(), 5.0);

    let window = "g_settle_window";
    let window_ms = 3_600_000;
    let now = 10 * WINDOW_BUCKET_MS;
    store
        .record_share_windowed(Some("w1"), window, "bc1qfoo", 3.0, now)
        .await
        .unwrap();
    store
        .record_share_windowed(Some("w1"), window, "bc1qfoo", 3.0, now)
        .await
        .unwrap();
    let cover = store
        .read_round_at_find(window, PayoutMode::Window, now, window_ms)
        .await
        .unwrap();
    assert_eq!(
        cover.payout_shares.get("bc1qfoo"),
        Some(&3.0),
        "the window at the find"
    );
    store
        .record_share_windowed(Some("w2"), window, "bc1qfoo", 2.0, now)
        .await
        .unwrap();
    store
        .settle_block(window, "w", &cover, false)
        .await
        .unwrap();
    let kept = store
        .read_payout_shares(window, PayoutMode::Window, now, window_ms)
        .await
        .unwrap();
    assert_eq!(
        kept.get("bc1qfoo"),
        Some(&5.0),
        "the window pays on, untouched"
    );
    assert_eq!(store.read_shares_since_block(window).await.unwrap(), 2.0);
}

/// MONEY: a calendar reset while the block is parked has wiped the round the
/// block covered; its booking must leave the new round alone, or it takes the
/// shares mined since the reset out.
#[tokio::test]
async fn a_calendar_reset_while_the_block_is_parked_keeps_the_new_round() {
    let conn = match connect_or_skip(23).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn);
    let group = "g_settle_across_reset";
    store
        .record_share(None, group, "bc1qfoo", 100.0, 1)
        .await
        .unwrap();
    let at_find = store
        .read_round_at_find(group, PayoutMode::Prop, 0, 0)
        .await
        .unwrap();
    store.reset_for_calendar(group).await.unwrap();
    store
        .record_share(None, group, "bc1qfoo", 30.0, 2)
        .await
        .unwrap();
    store
        .record_share(None, group, "bc1qbar", 30.0, 3)
        .await
        .unwrap();

    assert!(store
        .settle_block(group, "b", &at_find, true)
        .await
        .unwrap());
    assert_eq!(
        round_of(&store, group).await,
        vec![("bc1qbar".to_string(), 30.0), ("bc1qfoo".to_string(), 30.0)],
        "the round since the reset stays whole"
    );
    assert_eq!(
        store.read_shares_since_block(group).await.unwrap(),
        60.0,
        "the counter, which the reset keeps, still loses the block's share"
    );
}

/// Large diff-1 sums do not leave float dust behind once a block takes them
/// out: the address leaves the round and the counter key goes.
#[tokio::test]
async fn a_spent_large_sum_leaves_no_float_remainder() {
    let conn = match connect_or_skip(25).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_settle_float_dust";
    for i in 0..2000 {
        store
            .record_share(None, group, "bc1qfoo", 123_456_789.123_456_7, i)
            .await
            .unwrap();
    }
    let at_find = store
        .read_round_at_find(group, PayoutMode::Prop, 0, 0)
        .await
        .unwrap();
    store
        .settle_block(group, "f", &at_find, true)
        .await
        .unwrap();
    assert!(
        round_of(&store, group).await.is_empty(),
        "no dust in the round"
    );
    let mut conn = conn;
    let counter: bool = conn.exists(key_shares_since_block(group)).await.unwrap();
    assert!(!counter, "no dust in the counter");
}

/// MONEY: a reset that runs while shares keep opening new buckets leaves
/// bucket, index and aggregate in step in both lanes. A bucket the reset
/// strands without its index entry would later be trimmed for more than the
/// aggregate holds, taking the difference out of the miner's other shares.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_among_running_shares_strands_no_bucket() {
    const ADDR: &str = "bc1qfoo";
    let conn = match connect_or_skip(26).await {
        Some(c) => c,
        None => return,
    };
    let store = GroupRoundStore::new(conn.clone());
    let group = "g_reset_race";
    let mut conn = conn;

    for round in 0..40i64 {
        let first = round * 100;
        let writer = {
            let store = store.clone();
            tokio::spawn(async move {
                for bid in first..first + 50 {
                    let ts = bid * WINDOW_BUCKET_MS;
                    store
                        .record_share_windowed(None, group, ADDR, 1.0, ts)
                        .await
                        .unwrap();
                    store
                        .record_reject_windowed(group, ADDR, 1.0, ts)
                        .await
                        .unwrap();
                }
            })
        };
        while !writer.is_finished() {
            store.reset_for_calendar(group).await.unwrap();
        }
        writer.await.unwrap();

        for lane in [WindowLane::Accepted, WindowLane::Rejected] {
            let mut in_buckets = 0.0;
            for bid in first..first + 50 {
                let key = lane.bucket_key(group, bid);
                let held: Option<f64> = conn.hget(&key, ADDR).await.unwrap();
                let indexed: Option<f64> = conn.zscore(lane.index_key(group), bid).await.unwrap();
                assert_eq!(
                    held.is_some(),
                    indexed.is_some(),
                    "{key}: a bucket lives exactly as long as its index entry"
                );
                in_buckets += held.unwrap_or(0.0);
            }
            let aggregate: Option<f64> = conn.hget(lane.aggregate_key(group), ADDR).await.unwrap();
            assert_eq!(aggregate.unwrap_or(0.0), in_buckets, "{lane:?}");
        }
        store.reset_for_calendar(group).await.unwrap();
    }
}
