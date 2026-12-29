// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::needless_return)]

//! Integration tests for `bp_group_mgmt_engine::JoinRequestService`.

use bp_common::now_ms;
use std::sync::Arc;

use bp_db::PatchField;
use bp_group_mgmt_engine::{
    expire_join_requests_once, CapturingEmailHooks, CapturingJoinRequestNotifier, GroupService,
    JoinDecisionOutcome, JoinRequestLimits, JoinRequestService, JoinRequestServiceConfig,
    JoinRequestServiceError, NoopHooks, UpdateRoundResetSettings,
};
use sqlx::PgPool;
use uuid::Uuid;

/// Coinbase ceiling high enough to stay out of the way here.
const TEST_COINBASE_CAP: u64 = 10_000;

async fn cleanup_group(pool: &PgPool, group_id: Uuid) {
    let _ = sqlx::query("DELETE FROM pplns_group_join_request WHERE \"groupId\" = $1")
        .bind(group_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM pplns_group_member WHERE \"groupId\" = $1")
        .bind(group_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM pplns_group WHERE id = $1")
        .bind(group_id)
        .execute(pool)
        .await;
}

async fn build_services(
    pool: PgPool,
    limits: JoinRequestLimits,
) -> (Arc<GroupService>, JoinRequestService, CapturingEmailHooks) {
    let (group, svc, email, _notifier) = build_services_with_notifier(pool, limits).await;
    (group, svc, email)
}

async fn build_services_with_notifier(
    pool: PgPool,
    limits: JoinRequestLimits,
) -> (
    Arc<GroupService>,
    JoinRequestService,
    CapturingEmailHooks,
    CapturingJoinRequestNotifier,
) {
    let group = Arc::new(
        GroupService::load(pool.clone(), Arc::new(NoopHooks), TEST_COINBASE_CAP)
            .await
            .expect("load group service"),
    );
    let email = CapturingEmailHooks::new();
    let notifier = CapturingJoinRequestNotifier::new();
    let svc = JoinRequestService::new(
        pool,
        group.clone(),
        Arc::new(email.clone()),
        Arc::new(notifier.clone()),
        JoinRequestServiceConfig {
            pool_base_url: Some("https://blitzpool.example".into()),
            limits,
        },
    );
    (group, svc, email, notifier)
}

async fn create_public_group(
    group_svc: &Arc<GroupService>,
    pool: &PgPool,
    suffix: &str,
) -> (Uuid, String) {
    let creator = format!("bc1qcr{suffix}");
    // Name must stay ≤64 chars (`MAX_GROUP_NAME_LEN`).
    bp_test_support::seed_signature_ownership(pool, &creator).await;
    let g = group_svc
        .create_group(&format!("g-{suffix}"), &creator)
        .await
        .expect("g");
    // Make the group public through the round-reset PATCH, not raw SQL.
    group_svc
        .update_round_reset_config(
            g.group.id,
            UpdateRoundResetSettings {
                is_public: PatchField::Set(true),
                ..Default::default()
            },
            Some(&g.admin_token),
        )
        .await
        .expect("public");
    let _ = pool;
    (g.group.id, g.admin_token)
}

// ─── happy path ──────────────────────────────────────────────────────────

#[tokio::test]
async fn create_join_request_happy_path() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, _email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, _admin) = create_public_group(&group_svc, &pool, &suffix).await;
    let requester = format!("bc1qreq{suffix}");
    bp_test_support::seed_verified_email(&pool, &requester, "req@example.com").await;

    let row = svc
        .create_join_request(group_id, &requester, Some("hi please"))
        .await
        .expect("req");
    assert_eq!(row.address.as_str(), requester.to_lowercase());
    assert_eq!(
        row.status,
        bp_group_mgmt::join_request::JoinRequestStatus::Pending
    );
    assert_eq!(row.email, "req@example.com");
    assert_eq!(row.message.as_deref(), Some("hi please"));

    cleanup_group(&pool, group_id).await;
    bp_test_support::delete_email_binding(&pool, &requester).await;
}

/// A stored request tells the Team's current admin: the creator first, the
/// new admin after a transfer (never the former one). A refused request tells
/// nobody.
#[tokio::test]
async fn a_stored_join_request_notifies_the_current_admin() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, _email, notifier) =
        build_services_with_notifier(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, admin_token) = create_public_group(&group_svc, &pool, &suffix).await;
    let creator = format!("bc1qcr{suffix}");
    let first = format!("bc1qreqa{suffix}");
    let second = format!("bc1qreqb{suffix}");
    let heir = format!("bc1qheir{suffix}");
    for a in [&first, &second] {
        bp_test_support::seed_verified_email(&pool, a, "req@example.com").await;
    }

    svc.create_join_request(group_id, &first, None)
        .await
        .expect("first request");
    let events = notifier.events_snapshot();
    assert_eq!(events.len(), 1, "one stored request, one notice");
    assert_eq!(events[0].group_id, group_id);
    assert_eq!(events[0].group_name, format!("g-{suffix}"));
    assert_eq!(events[0].admin_address.as_str(), creator);
    assert_eq!(events[0].requester_address.as_str(), first);

    // A refused request (already pending) is not stored and tells nobody.
    let dup = svc.create_join_request(group_id, &first, None).await;
    assert!(matches!(dup, Err(JoinRequestServiceError::RequestPending)));
    assert_eq!(
        notifier.events_snapshot().len(),
        1,
        "a refused request sends no notice"
    );

    group_svc
        .add_member_without_admin(group_id, &heir)
        .await
        .expect("heir joins");
    group_svc
        .transfer_creator(group_id, &heir, Some(&admin_token))
        .await
        .expect("transfer");
    svc.create_join_request(group_id, &second, None)
        .await
        .expect("second request");
    let events = notifier.events_snapshot();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[1].admin_address.as_str(),
        heir,
        "the new admin hears of it"
    );
    assert_ne!(
        events[1].admin_address.as_str(),
        creator,
        "the former admin does not"
    );

    cleanup_group(&pool, group_id).await;
    for a in [&first, &second] {
        bp_test_support::delete_email_binding(&pool, a).await;
    }
}

#[tokio::test]
async fn create_join_request_rejects_private_group_as_not_found() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, _email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let creator = format!("bc1qpr{suffix}");
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let g = group_svc
        .create_group(&format!("private-{suffix}"), &creator)
        .await
        .expect("g");
    let requester = format!("bc1qreq{suffix}");
    bp_test_support::seed_verified_email(&pool, &requester, "x@x").await;
    let err = svc
        .create_join_request(g.group.id, &requester, None)
        .await
        .expect_err("private");
    assert!(matches!(err, JoinRequestServiceError::NotFound));
    cleanup_group(&pool, g.group.id).await;
    bp_test_support::delete_email_binding(&pool, &requester).await;
}

#[tokio::test]
async fn create_join_request_rejects_unverified_email() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, _email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, _admin) = create_public_group(&group_svc, &pool, &suffix).await;
    let requester = format!("bc1qreq{suffix}");
    let err = svc
        .create_join_request(group_id, &requester, None)
        .await
        .expect_err("no email");
    assert!(matches!(err, JoinRequestServiceError::EmailNotVerified));
    cleanup_group(&pool, group_id).await;
}

#[tokio::test]
async fn create_join_request_dup_pending_surfaces_clean_error() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, _email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, _admin) = create_public_group(&group_svc, &pool, &suffix).await;
    let requester = format!("bc1qreq{suffix}");
    bp_test_support::seed_verified_email(&pool, &requester, "r@x").await;
    svc.create_join_request(group_id, &requester, None)
        .await
        .expect("first");
    let err = svc
        .create_join_request(group_id, &requester, None)
        .await
        .expect_err("dup");
    assert!(matches!(err, JoinRequestServiceError::RequestPending));
    cleanup_group(&pool, group_id).await;
    bp_test_support::delete_email_binding(&pool, &requester).await;
}

// ─── approve / reject ────────────────────────────────────────────────────

#[tokio::test]
async fn approve_request_adds_member_and_sends_email() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, admin_token) = create_public_group(&group_svc, &pool, &suffix).await;
    let requester = format!("bc1qreq{suffix}");
    bp_test_support::seed_verified_email(&pool, &requester, "r@example.com").await;
    let req = svc
        .create_join_request(group_id, &requester, None)
        .await
        .expect("req");

    svc.approve_request(group_id, req.id, Some(&admin_token))
        .await
        .expect("approve");
    let members = group_svc.list_members(group_id).await.expect("members");
    assert!(members
        .iter()
        .any(|m| m.address.as_str() == requester.to_lowercase()));
    let decisions = email.decisions_snapshot();
    assert_eq!(decisions.len(), 1);
    assert!(matches!(
        decisions[0].outcome,
        JoinDecisionOutcome::Approved(_)
    ));
    cleanup_group(&pool, group_id).await;
    bp_test_support::delete_email_binding(&pool, &requester).await;
}

/// The decision goes to the mailbox bound when it is made: not to one replaced
/// since the request, and to none for an address that proved itself by
/// signature alone.
#[tokio::test]
async fn a_decision_is_mailed_to_the_email_bound_now() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let (group_svc, svc, email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, admin) = create_public_group(&group_svc, &pool, &suffix).await;
    let rebound = format!("bc1qreb{suffix}");
    let signed = format!("bc1qsig{suffix}");
    bp_test_support::seed_verified_email(&pool, &rebound, "old@example.com").await;
    bp_test_support::seed_signature_ownership(&pool, &signed).await;
    let mut requests = Vec::new();
    for address in [&rebound, &signed] {
        let row = svc
            .create_join_request(group_id, address, None)
            .await
            .expect("request");
        requests.push(row.id);
    }

    bp_test_support::seed_verified_email(&pool, &rebound, "new@example.com").await;
    svc.approve_request(group_id, requests[0], Some(&admin))
        .await
        .expect("approve");
    svc.reject_request(group_id, requests[1], Some(&admin))
        .await
        .expect("reject");

    let to: Vec<String> = email
        .decisions_snapshot()
        .into_iter()
        .map(|d| d.to_email)
        .collect();
    assert_eq!(to, ["new@example.com"]);

    bp_test_support::delete_email_binding(&pool, &rebound).await;
    cleanup_group(&pool, group_id).await;
}

#[tokio::test]
async fn reject_request_marks_row_and_sends_email() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, admin_token) = create_public_group(&group_svc, &pool, &suffix).await;
    let requester = format!("bc1qreq{suffix}");
    bp_test_support::seed_verified_email(&pool, &requester, "r@example.com").await;
    let req = svc
        .create_join_request(group_id, &requester, None)
        .await
        .expect("req");

    svc.reject_request(group_id, req.id, Some(&admin_token))
        .await
        .expect("reject");
    let decisions = email.decisions_snapshot();
    assert_eq!(decisions.len(), 1);
    assert!(matches!(
        decisions[0].outcome,
        JoinDecisionOutcome::Rejected
    ));
    cleanup_group(&pool, group_id).await;
    bp_test_support::delete_email_binding(&pool, &requester).await;
}

#[tokio::test]
async fn list_for_group_filters_by_decided() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, _email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, admin_token) = create_public_group(&group_svc, &pool, &suffix).await;
    let r1 = format!("bc1qreqa{suffix}");
    let r2 = format!("bc1qreqb{suffix}");
    bp_test_support::seed_verified_email(&pool, &r1, "a@x").await;
    bp_test_support::seed_verified_email(&pool, &r2, "b@x").await;
    let req1 = svc.create_join_request(group_id, &r1, None).await.unwrap();
    let _req2 = svc.create_join_request(group_id, &r2, None).await.unwrap();
    svc.reject_request(group_id, req1.id, Some(&admin_token))
        .await
        .expect("reject");

    let pending = svc
        .list_for_group(group_id, Some(&admin_token), false)
        .await
        .expect("pending");
    assert_eq!(pending.len(), 1);
    let all = svc
        .list_for_group(group_id, Some(&admin_token), true)
        .await
        .expect("all");
    assert_eq!(all.len(), 2);
    cleanup_group(&pool, group_id).await;
    bp_test_support::delete_email_binding(&pool, &r1).await;
    bp_test_support::delete_email_binding(&pool, &r2).await;
}

#[tokio::test]
async fn expire_join_requests_once_flips_stale_pending() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let (group_svc, svc, _email) = build_services(pool.clone(), JoinRequestLimits::default()).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (group_id, _admin) = create_public_group(&group_svc, &pool, &suffix).await;
    let requester = format!("bc1qreq{suffix}");
    bp_test_support::seed_verified_email(&pool, &requester, "r@x").await;
    let row = svc
        .create_join_request(group_id, &requester, None)
        .await
        .expect("req");

    // Backdate createdAt to 60 days ago — past the 30d expiry window.
    sqlx::query(r#"UPDATE pplns_group_join_request SET "createdAt" = $1 WHERE id = $2"#)
        .bind(now_ms() - 60 * 24 * 60 * 60 * 1000)
        .bind(row.id)
        .execute(&pool)
        .await
        .expect("backdate");

    let n = expire_join_requests_once(&pool).await.expect("sweep");
    assert!(n >= 1);
    let status: String =
        sqlx::query_scalar("SELECT status FROM pplns_group_join_request WHERE id = $1")
            .bind(row.id)
            .fetch_one(&pool)
            .await
            .expect("present");
    assert_eq!(status, "expired");
    cleanup_group(&pool, group_id).await;
    bp_test_support::delete_email_binding(&pool, &requester).await;
}
