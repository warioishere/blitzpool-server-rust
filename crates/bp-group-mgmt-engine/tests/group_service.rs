// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::needless_return)]

//! Integration tests for `bp_group_mgmt_engine::GroupService` against the
//! local docker-PG, with a recording hooks stub instead of Redis.

use bp_common::now_ms;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bp_common::AddressId;
use bp_db::PatchField;
use bp_group_mgmt::group::{PayoutMode, RoundResetPreset};
use bp_group_mgmt_engine::{
    GroupService, GroupServiceError, GroupServiceHooks, UpdateRoundResetSettings,
};
use sqlx::PgPool;
use uuid::Uuid;

/// Coinbase ceiling high enough to stay out of tests not about it.
const TEST_COINBASE_CAP: u64 = 10_000;

/// Captures + scripts hook invocations for tests.
#[derive(Default, Debug)]
struct TestHooksState {
    last_active: Option<i64>,
    member_removed: Vec<(Uuid, String, Vec<String>)>,
    group_dissolved: Vec<Uuid>,
}

#[derive(Clone, Default, Debug)]
struct TestHooks(Arc<Mutex<TestHooksState>>);

impl TestHooks {
    fn new(last_active: Option<i64>) -> Self {
        Self(Arc::new(Mutex::new(TestHooksState {
            last_active,
            ..Default::default()
        })))
    }
    fn snapshot(&self) -> TestHooksState {
        let g = self.0.lock().unwrap();
        TestHooksState {
            last_active: g.last_active,
            member_removed: g.member_removed.clone(),
            group_dissolved: g.group_dissolved.clone(),
        }
    }
}

#[async_trait]
impl GroupServiceHooks for TestHooks {
    async fn last_active_for_member(&self, _group_id: Uuid, _address: &AddressId) -> Option<i64> {
        self.0.lock().unwrap().last_active
    }
    async fn on_member_removed(&self, group_id: Uuid, kicked: &AddressId, remaining: &[AddressId]) {
        self.0.lock().unwrap().member_removed.push((
            group_id,
            kicked.as_str().to_string(),
            remaining.iter().map(|a| a.as_str().to_string()).collect(),
        ));
    }
    async fn on_group_dissolved(&self, group_id: Uuid) {
        self.0.lock().unwrap().group_dissolved.push(group_id);
    }
}

async fn cleanup_group(pool: &PgPool, group_id: Uuid) {
    let _ = sqlx::query("DELETE FROM pplns_group_member WHERE \"groupId\" = $1")
        .bind(group_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM pplns_group WHERE id = $1")
        .bind(group_id)
        .execute(pool)
        .await;
}

// ─── create_group ──────────────────────────────────────────────────────────

#[tokio::test]
async fn create_group_happy_path_returns_token_and_seeds_creator() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let hooks = TestHooks::new(None);
    let svc = GroupService::load(pool.clone(), Arc::new(hooks.clone()), TEST_COINBASE_CAP)
        .await
        .expect("load group service");
    let name = format!("test-create-{}", Uuid::new_v4());
    let creator = format!("bc1qcreator{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let result = svc.create_group(&name, &creator).await.expect("create");
    assert!(result.admin_token.starts_with("GRP-"));
    assert_eq!(result.group.name, name);
    assert!(result.group.dissolved_at.is_none());
    let members = svc.list_members(result.group.id).await.expect("members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].role, bp_group_mgmt::group::MemberRole::Creator);
    assert_eq!(members[0].address.as_str(), creator.to_lowercase());

    cleanup_group(&pool, result.group.id).await;
}

#[tokio::test]
async fn create_group_defaults_to_prop_mode() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let hooks = TestHooks::new(None);
    let svc = GroupService::load(pool.clone(), Arc::new(hooks), TEST_COINBASE_CAP)
        .await
        .expect("load group service");
    let name = format!("test-mode-default-{}", Uuid::new_v4());
    let creator = format!("bc1qpropdef{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let result = svc.create_group(&name, &creator).await.expect("create");
    assert_eq!(
        result.group.payout_mode,
        PayoutMode::Prop,
        "default is PROP"
    );

    cleanup_group(&pool, result.group.id).await;
}

#[tokio::test]
async fn create_group_with_window_mode_persists_window() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let hooks = TestHooks::new(None);
    let svc = GroupService::load(pool.clone(), Arc::new(hooks), TEST_COINBASE_CAP)
        .await
        .expect("load group service");
    let name = format!("test-mode-window-{}", Uuid::new_v4());
    let creator = format!("bc1qwindow{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let result = svc
        .create_group_with_mode(&name, &creator, PayoutMode::Window)
        .await
        .expect("create");
    assert_eq!(result.group.payout_mode, PayoutMode::Window);

    // The mode has no edit path, so creation is the only place it is set.
    let row = svc
        .get_group(result.group.id)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(row.payout_mode, PayoutMode::Window);

    cleanup_group(&pool, result.group.id).await;
}

/// The creator needs a confirmed email or a signature proof, as a joining
/// member does. The same address is refused before it has either, so the
/// accepted creations cannot pass on a proof that was there all along.
#[tokio::test]
async fn create_group_requires_a_verified_creator() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");

    let by_signature = format!("bc1qverifsig{}", Uuid::new_v4().simple());
    let err = svc
        .create_group(&format!("unverified-{}", Uuid::new_v4()), &by_signature)
        .await
        .expect_err("an unverified creator is refused");
    assert!(
        matches!(err, GroupServiceError::EmailNotVerified),
        "{err:?}"
    );
    assert!(
        svc.get_group_for_address(&AddressId::new(by_signature.clone()).unwrap())
            .await
            .is_none(),
        "the refused address routes into no group"
    );
    bp_test_support::seed_signature_ownership(&pool, &by_signature).await;
    let g1 = svc
        .create_group(&format!("verif-sig-{}", Uuid::new_v4()), &by_signature)
        .await
        .expect("a signature proof admits the creator");

    let by_email = format!("bc1qverifmail{}", Uuid::new_v4().simple());
    let err = svc
        .create_group(&format!("unverified-{}", Uuid::new_v4()), &by_email)
        .await
        .expect_err("an unverified creator is refused");
    assert!(
        matches!(err, GroupServiceError::EmailNotVerified),
        "{err:?}"
    );
    bp_test_support::seed_verified_email(&pool, &by_email, "creator@example.com").await;
    let g2 = svc
        .create_group(&format!("verif-mail-{}", Uuid::new_v4()), &by_email)
        .await
        .expect("a confirmed email admits the creator");

    cleanup_group(&pool, g1.group.id).await;
    cleanup_group(&pool, g2.group.id).await;
    bp_test_support::delete_signature_ownership(&pool, &by_signature).await;
    bp_test_support::delete_email_binding(&pool, &by_email).await;
}

#[tokio::test]
async fn create_group_rejects_invalid_name() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let err = svc
        .create_group("ab", "bc1qx")
        .await
        .expect_err("too short");
    assert!(matches!(err, GroupServiceError::InvalidName));
    let bad_ctrl = "name\nwith\nnewlines";
    let err2 = svc
        .create_group(bad_ctrl, "bc1qx")
        .await
        .expect_err("ctrl chars");
    assert!(matches!(err2, GroupServiceError::InvalidName));
}

#[tokio::test]
async fn create_group_rejects_duplicate_name() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let name = format!("dup-{}", Uuid::new_v4());
    let creator_addr = format!("bc1qfirst{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let first = svc.create_group(&name, &creator_addr).await.expect("first");
    let err = svc
        .create_group(&name, &format!("bc1qsecond{}", Uuid::new_v4().simple()))
        .await
        .expect_err("dup");
    assert!(matches!(err, GroupServiceError::NameTaken));
    cleanup_group(&pool, first.group.id).await;
}

#[tokio::test]
async fn create_group_rejects_address_already_in_group() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let shared_addr = format!("bc1qshared{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &shared_addr).await;
    let g1 = svc
        .create_group(&format!("a-{}", Uuid::new_v4()), &shared_addr)
        .await
        .expect("g1");
    let err = svc
        .create_group(&format!("b-{}", Uuid::new_v4()), &shared_addr)
        .await
        .expect_err("dup-member");
    assert!(matches!(err, GroupServiceError::AddressInGroup));
    cleanup_group(&pool, g1.group.id).await;
}

/// The group an address routes to.
async fn routes(svc: &GroupService, address: &str) -> Option<Uuid> {
    svc.get_group_for_address(&AddressId::new(address.to_string()).unwrap())
        .await
}

// ─── add_member_without_admin ─────────────────────────────────────────────

#[tokio::test]
async fn a_group_routes_its_members_from_creation_on() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator = format!("bc1qcr{}", Uuid::new_v4().simple());
    let new_member = format!("bc1qnew{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let g = svc
        .create_group(&format!("a-{}", Uuid::new_v4()), &creator)
        .await
        .expect("g");
    // The creator alone already routes to the group …
    assert_eq!(routes(&svc, &creator).await, Some(g.group.id));
    assert_eq!(routes(&svc, &new_member).await, None);
    svc.add_member_without_admin(g.group.id, &new_member)
        .await
        .expect("add");
    // … and a joined member does too.
    assert_eq!(routes(&svc, &creator).await, Some(g.group.id));
    assert_eq!(routes(&svc, &new_member).await, Some(g.group.id));
    cleanup_group(&pool, g.group.id).await;
}

#[tokio::test]
async fn add_member_rejects_address_in_other_group() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let g1_creator = format!("bc1qg1cr{}", Uuid::new_v4().simple());
    let g2_creator = format!("bc1qg2cr{}", Uuid::new_v4().simple());
    let shared = format!("bc1qshared{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &g1_creator).await;
    let g1 = svc
        .create_group(&format!("g1-{}", Uuid::new_v4()), &g1_creator)
        .await
        .expect("g1");
    bp_test_support::seed_signature_ownership(&pool, &g2_creator).await;
    let g2 = svc
        .create_group(&format!("g2-{}", Uuid::new_v4()), &g2_creator)
        .await
        .expect("g2");
    svc.add_member_without_admin(g1.group.id, &shared)
        .await
        .expect("g1+m");
    let err = svc
        .add_member_without_admin(g2.group.id, &shared)
        .await
        .expect_err("dup-cross");
    assert!(matches!(err, GroupServiceError::AddressInGroup));
    cleanup_group(&pool, g1.group.id).await;
    cleanup_group(&pool, g2.group.id).await;
}

// ─── require_admin_token ──────────────────────────────────────────────────

#[tokio::test]
async fn require_admin_token_rejects_invalid() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator_addr = format!("bc1qauth{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("auth-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");

    assert!(matches!(
        svc.require_admin_token(g.group.id, None).await.unwrap_err(),
        GroupServiceError::MissingToken
    ));
    assert!(matches!(
        svc.require_admin_token(g.group.id, Some("bogus"))
            .await
            .unwrap_err(),
        GroupServiceError::InvalidToken
    ));
    let row = svc
        .require_admin_token(g.group.id, Some(&g.admin_token))
        .await
        .expect("valid");
    assert_eq!(row.id, g.group.id);
    cleanup_group(&pool, g.group.id).await;
}

// ─── remove_member ───────────────────────────────────────────────────────

#[tokio::test]
async fn remove_member_creator_rejected() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator = format!("bc1qrmc{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let g = svc
        .create_group(&format!("rm-{}", Uuid::new_v4()), &creator)
        .await
        .expect("g");
    let err = svc
        .remove_member(g.group.id, &creator, Some(&g.admin_token))
        .await
        .expect_err("creator");
    assert!(matches!(err, GroupServiceError::CreatorCannotBeRemoved));
    cleanup_group(&pool, g.group.id).await;
}

#[tokio::test]
async fn remove_member_inactivity_guard_then_kick_succeeds() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    // First with last_active = now (still active): expect StillActive
    let hooks_active = TestHooks::new(Some(now_ms()));
    let svc_active = GroupService::load(
        pool.clone(),
        Arc::new(hooks_active.clone()),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator = format!("bc1qrmkc{}", Uuid::new_v4().simple());
    let target = format!("bc1qrmkt{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let g = svc_active
        .create_group(&format!("rmk-{}", Uuid::new_v4()), &creator)
        .await
        .expect("g");
    svc_active
        .add_member_without_admin(g.group.id, &target)
        .await
        .expect("add");
    let err = svc_active
        .remove_member(g.group.id, &target, Some(&g.admin_token))
        .await
        .expect_err("still active");
    assert!(matches!(err, GroupServiceError::MemberStillActive { .. }));

    // Now with last_active 30 days ago: kick succeeds.
    let hooks_old = TestHooks::new(Some(now_ms() - 30 * 86_400_000));
    let svc_old = GroupService::load(pool.clone(), Arc::new(hooks_old.clone()), TEST_COINBASE_CAP)
        .await
        .expect("load group service");
    svc_old
        .remove_member(g.group.id, &target, Some(&g.admin_token))
        .await
        .expect("kick");
    let members = svc_old.list_members(g.group.id).await.expect("list");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].role, bp_group_mgmt::group::MemberRole::Creator);
    // Hook callback fired
    let snap = hooks_old.snapshot();
    assert_eq!(snap.member_removed.len(), 1);
    assert_eq!(snap.member_removed[0].0, g.group.id);

    cleanup_group(&pool, g.group.id).await;
}

#[tokio::test]
async fn the_creator_still_routes_after_the_last_member_is_removed() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    // last_active = 30 days ago so the kick-inactivity guard passes.
    let hooks = TestHooks::new(Some(now_ms() - 30 * 86_400_000));
    let svc = GroupService::load(pool.clone(), Arc::new(hooks), TEST_COINBASE_CAP)
        .await
        .expect("load group service");
    let creator = format!("bc1qrmact_c{}", Uuid::new_v4().simple());
    let member = format!("bc1qrmact_m{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let g = svc
        .create_group(&format!("rmact-{}", Uuid::new_v4()), &creator)
        .await
        .expect("g");
    svc.add_member_without_admin(g.group.id, &member)
        .await
        .expect("add");
    assert_eq!(routes(&svc, &member).await, Some(g.group.id));

    svc.remove_member(g.group.id, &member, Some(&g.admin_token))
        .await
        .expect("remove");
    assert_eq!(routes(&svc, &creator).await, Some(g.group.id));
    assert_eq!(routes(&svc, &member).await, None);

    cleanup_group(&pool, g.group.id).await;
}

// ─── transfer_creator ────────────────────────────────────────────────────

#[tokio::test]
async fn transfer_creator_rotates_role_and_token() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let old_creator = format!("bc1qtcold{}", Uuid::new_v4().simple());
    let new_creator = format!("bc1qtcnew{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &old_creator).await;
    let g = svc
        .create_group(&format!("tc-{}", Uuid::new_v4()), &old_creator)
        .await
        .expect("g");
    svc.add_member_without_admin(g.group.id, &new_creator)
        .await
        .expect("add");

    let rotated = svc
        .transfer_creator(g.group.id, &new_creator, Some(&g.admin_token))
        .await
        .expect("transfer");
    assert_ne!(rotated.admin_token, g.admin_token);
    assert_eq!(
        rotated.group.creator_address.as_str(),
        new_creator.to_lowercase()
    );
    // Old token now rejected
    assert!(matches!(
        svc.require_admin_token(g.group.id, Some(&g.admin_token))
            .await
            .unwrap_err(),
        GroupServiceError::InvalidToken
    ));
    // New token works
    svc.require_admin_token(g.group.id, Some(&rotated.admin_token))
        .await
        .expect("new ok");
    // Role swap
    let members = svc.list_members(g.group.id).await.expect("list");
    let old_role = members
        .iter()
        .find(|m| m.address.as_str() == old_creator.to_lowercase())
        .expect("old in list")
        .role
        .as_str();
    let new_role = members
        .iter()
        .find(|m| m.address.as_str() == new_creator.to_lowercase())
        .expect("new in list")
        .role
        .as_str();
    assert_eq!(old_role, "member");
    assert_eq!(new_role, "creator");
    cleanup_group(&pool, g.group.id).await;
}

#[tokio::test]
async fn transfer_creator_rejects_non_member() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator_addr = format!("bc1qtcnm{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("tcnm-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");
    let outsider = format!("bc1qoutsider{}", Uuid::new_v4().simple());
    let err = svc
        .transfer_creator(g.group.id, &outsider, Some(&g.admin_token))
        .await
        .expect_err("not member");
    assert!(matches!(err, GroupServiceError::NotMember));
    cleanup_group(&pool, g.group.id).await;
}

// ─── update_round_reset_config ───────────────────────────────────────────

#[tokio::test]
async fn update_round_reset_config_persists_the_settings() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let hooks = TestHooks::new(None);
    let svc = GroupService::load(pool.clone(), Arc::new(hooks.clone()), TEST_COINBASE_CAP)
        .await
        .expect("load group service");
    let creator_addr = format!("bc1qrr{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("rr-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");

    let row = svc
        .update_round_reset_config(
            g.group.id,
            UpdateRoundResetSettings {
                preset: PatchField::Set(RoundResetPreset::Weekly),
                interval_days: PatchField::Untouched,
                timezone: PatchField::Set("Europe/Berlin".into()),
                finder_bonus_ppm: PatchField::Set(160_000),
                is_public: PatchField::Set(true),
                reset_round_on_block: PatchField::Untouched,
                max_members: PatchField::Untouched,
                coinbase_tag: PatchField::Untouched,
            },
            Some(&g.admin_token),
        )
        .await
        .expect("update");
    assert_eq!(row.round_reset_preset.as_deref(), Some("weekly"));
    assert_eq!(row.round_reset_timezone.as_deref(), Some("Europe/Berlin"));
    assert_eq!(row.finder_bonus_ppm, Some(160_000));
    assert!(row.is_public);
    cleanup_group(&pool, g.group.id).await;
}

/// Counts the invalidations a service publishes, by kind.
#[derive(Default)]
struct CountingNotifier(Mutex<Vec<String>>);

#[async_trait]
impl bp_group_mgmt_engine::MembershipChangeNotifier for CountingNotifier {
    async fn membership_changed(&self, kind: &str) {
        self.0.lock().unwrap().push(kind.to_string());
    }
}

/// A settings change without a tag publishes a `group` invalidation too: the
/// front builds the team's coinbase from these settings.
#[tokio::test]
async fn a_settings_change_without_a_tag_reaches_the_front() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator_addr = format!("bc1qrrnotify{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("rrnotify-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");
    let notifier = Arc::new(CountingNotifier::default());
    svc.set_change_notifier(notifier.clone());

    svc.update_round_reset_config(
        g.group.id,
        UpdateRoundResetSettings {
            preset: PatchField::Untouched,
            interval_days: PatchField::Untouched,
            timezone: PatchField::Untouched,
            finder_bonus_ppm: PatchField::Set(120_000),
            is_public: PatchField::Untouched,
            reset_round_on_block: PatchField::Untouched,
            max_members: PatchField::Untouched,
            coinbase_tag: PatchField::Untouched,
        },
        Some(&g.admin_token),
    )
    .await
    .expect("update");
    assert_eq!(*notifier.0.lock().unwrap(), vec!["group".to_string()]);
    cleanup_group(&pool, g.group.id).await;
}

#[tokio::test]
async fn update_round_reset_rejects_invalid_timezone() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator_addr = format!("bc1qrrbad{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("rrbad-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");
    let err = svc
        .update_round_reset_config(
            g.group.id,
            UpdateRoundResetSettings {
                preset: PatchField::Set(RoundResetPreset::Daily),
                timezone: PatchField::Set("Mars/Sample".into()),
                ..Default::default()
            },
            Some(&g.admin_token),
        )
        .await
        .expect_err("bad tz");
    assert!(matches!(err, GroupServiceError::InvalidTimezone));
    cleanup_group(&pool, g.group.id).await;
}

#[tokio::test]
async fn update_round_reset_rejects_a_bonus_past_the_ppm_cap() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator_addr = format!("bc1qrrlow{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("rrlow-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");
    let err = svc
        .update_round_reset_config(
            g.group.id,
            UpdateRoundResetSettings {
                finder_bonus_ppm: PatchField::Set(900_000),
                ..Default::default()
            },
            Some(&g.admin_token),
        )
        .await
        .expect_err("bonus past the ppm cap");
    assert!(matches!(err, GroupServiceError::InvalidBonus));
    cleanup_group(&pool, g.group.id).await;
}

// ─── dissolve_group ──────────────────────────────────────────────────────

#[tokio::test]
async fn dissolve_group_removes_members_and_marks_row() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let hooks = TestHooks::new(None);
    let svc = GroupService::load(pool.clone(), Arc::new(hooks.clone()), TEST_COINBASE_CAP)
        .await
        .expect("load group service");
    let creator_addr = format!("bc1qdiss{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("diss-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");
    svc.add_member_without_admin(g.group.id, &format!("bc1qdissm{}", Uuid::new_v4().simple()))
        .await
        .expect("add");

    svc.dissolve_group(g.group.id, Some(&g.admin_token))
        .await
        .expect("diss");
    let row = bp_db::find_group(&pool, g.group.id)
        .await
        .expect("find")
        .expect("present");
    assert!(row.dissolved_at.is_some());
    let members = svc.list_members(g.group.id).await.expect("list");
    assert!(members.is_empty());
    let snap = hooks.snapshot();
    assert_eq!(snap.group_dissolved, vec![g.group.id]);
    cleanup_group(&pool, g.group.id).await;
}

// ─── address cache rebuild ───────────────────────────────────────────────

#[tokio::test]
async fn address_cache_reflects_membership_changes() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator = format!("bc1qcc{}", Uuid::new_v4().simple());
    let cache_addr = AddressId::new(creator.to_lowercase()).unwrap();
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let g = svc
        .create_group(&format!("cc-{}", Uuid::new_v4()), &creator)
        .await
        .expect("g");
    let entry = svc
        .get_group_for_address(&cache_addr)
        .await
        .expect("cached");
    assert_eq!(entry, g.group.id);

    // Add a member → the creator still routes
    let m = format!("bc1qccm{}", Uuid::new_v4().simple());
    svc.add_member_without_admin(g.group.id, &m)
        .await
        .expect("add");
    let entry2 = svc
        .get_group_for_address(&cache_addr)
        .await
        .expect("cached2");
    assert_eq!(entry2, g.group.id);

    // Dissolve → cache empty for this address
    svc.dissolve_group(g.group.id, Some(&g.admin_token))
        .await
        .expect("dis");
    assert!(svc.get_group_for_address(&cache_addr).await.is_none());
    cleanup_group(&pool, g.group.id).await;
}

/// A corrupt member address is skipped without failing the cache rebuild.
#[tokio::test]
async fn address_cache_rebuild_skips_invalid_address_member() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(
        pool.clone(),
        Arc::new(TestHooks::new(None)),
        TEST_COINBASE_CAP,
    )
    .await
    .expect("load group service");
    let creator = format!("bc1qok{}", Uuid::new_v4().simple());
    let good_addr = AddressId::new(creator.to_lowercase()).unwrap();
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let g = svc
        .create_group(&format!("ok-{}", Uuid::new_v4()), &creator)
        .await
        .expect("g");

    // Raw-insert a member whose address contains a space — bypasses the
    // `AddressId` guard the service normally enforces.
    let bad = format!("12CWLwaD4WmZ PKRF{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO pplns_group_member (\"groupId\", address, role) VALUES ($1, $2, 'member')",
    )
    .bind(g.group.id)
    .bind(&bad)
    .execute(&pool)
    .await
    .expect("raw insert bad member");

    // Rebuild must succeed despite the corrupt row...
    svc.rebuild_cache()
        .await
        .expect("rebuild tolerates an invalid member address");

    // ...and the good member is still routed to its group.
    let entry = svc
        .get_group_for_address(&good_addr)
        .await
        .expect("good member cached");
    assert_eq!(entry, g.group.id);

    // Sanity: the bad row really is in the DB, so rebuild had to skip it.
    let cnt: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pplns_group_member WHERE \"groupId\" = $1")
            .bind(g.group.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(cnt, 2, "group should hold the good + the bad member rows");

    cleanup_group(&pool, g.group.id).await;
}

// ─── coinbase member ceiling ─────────────────────────────────────────────
//
// Group-Solo has no ledger, so a member past the coinbase ceiling would
// earn nothing; these pin that the join path itself refuses that.

/// `maxMembers = NULL` still stops at the coinbase ceiling.
#[tokio::test]
async fn null_max_members_still_stops_at_the_coinbase_ceiling() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    // Ceiling 2: the creator plus exactly one more.
    let svc = GroupService::load(pool.clone(), Arc::new(TestHooks::new(None)), 2)
        .await
        .expect("load group service");
    let creator_addr = format!("bc1qcapnull{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("cap-null-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");
    assert_eq!(
        g.group.max_members, None,
        "precondition: the operator set no limit of their own"
    );

    svc.add_member_without_admin(g.group.id, &format!("bc1qcapa{}", Uuid::new_v4().simple()))
        .await
        .expect("second member fits under a ceiling of 2");
    let err = svc
        .add_member_without_admin(g.group.id, &format!("bc1qcapb{}", Uuid::new_v4().simple()))
        .await
        .expect_err("third member does not fit in the coinbase");
    assert!(matches!(err, GroupServiceError::GroupFull));

    cleanup_group(&pool, g.group.id).await;
}

/// Adds at the same moment do not get past the ceiling together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_adds_stop_at_the_ceiling() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let svc = Arc::new(
        GroupService::load(pool.clone(), Arc::new(TestHooks::new(None)), 3)
            .await
            .expect("load group service"),
    );
    let creator = format!("bc1qraceadd{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator).await;
    let id = svc
        .create_group(&format!("race-add-{}", Uuid::new_v4()), &creator)
        .await
        .expect("create")
        .group
        .id;
    // Holding the row makes every one of them wait inside its transaction, so
    // they overlap however fast the machine is.
    let mut gate = pool.begin().await.expect("begin");
    sqlx::query("SELECT id FROM pplns_group WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *gate)
        .await
        .expect("hold the row");
    let mut adds = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let svc = svc.clone();
        let member = format!("bc1qracemem{}", Uuid::new_v4().simple());
        adds.spawn(async move { svc.add_member_without_admin(id, &member).await });
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    gate.commit().await.expect("release the row");
    let results = adds.join_all().await;
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        2,
        "{results:?}"
    );
    assert_eq!(svc.list_members(id).await.expect("members").len(), 3);
    cleanup_group(&pool, id).await;
}

/// A tighter operator `maxMembers` binds below the coinbase ceiling.
#[tokio::test]
async fn operator_max_members_still_binds_below_the_ceiling() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(pool.clone(), Arc::new(TestHooks::new(None)), 50)
        .await
        .expect("load group service");
    let creator_addr = format!("bc1qcapop{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("cap-op-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");
    svc.update_round_reset_config(
        g.group.id,
        UpdateRoundResetSettings {
            max_members: PatchField::Set(2),
            ..Default::default()
        },
        Some(&g.admin_token),
    )
    .await
    .expect("set a tighter operator cap");

    svc.add_member_without_admin(g.group.id, &format!("bc1qcapc{}", Uuid::new_v4().simple()))
        .await
        .expect("second member fits under an operator cap of 2");
    let err = svc
        .add_member_without_admin(g.group.id, &format!("bc1qcapd{}", Uuid::new_v4().simple()))
        .await
        .expect_err("operator cap reached well below the coinbase ceiling");
    assert!(matches!(err, GroupServiceError::GroupFull));

    cleanup_group(&pool, g.group.id).await;
}

/// `maxMembers` one past the coinbase ceiling is refused, exactly at it accepted.
#[tokio::test]
async fn max_members_above_the_coinbase_ceiling_is_refused() {
    let pool = match bp_test_support::connect_pg_or_skip().await {
        Some(p) => p,
        None => return,
    };
    let svc = GroupService::load(pool.clone(), Arc::new(TestHooks::new(None)), 52)
        .await
        .expect("load group service");
    let creator_addr = format!("bc1qcappatch{}", Uuid::new_v4().simple());
    bp_test_support::seed_signature_ownership(&pool, &creator_addr).await;
    let g = svc
        .create_group(&format!("cap-patch-{}", Uuid::new_v4()), &creator_addr)
        .await
        .expect("g");

    let err = svc
        .update_round_reset_config(
            g.group.id,
            UpdateRoundResetSettings {
                max_members: PatchField::Set(53),
                ..Default::default()
            },
            Some(&g.admin_token),
        )
        .await
        .expect_err("one past the ceiling");
    assert!(matches!(err, GroupServiceError::InvalidMaxMembers));

    // ...and exactly at the ceiling is fine.
    let row = svc
        .update_round_reset_config(
            g.group.id,
            UpdateRoundResetSettings {
                max_members: PatchField::Set(52),
                ..Default::default()
            },
            Some(&g.admin_token),
        )
        .await
        .expect("at the ceiling");
    assert_eq!(row.max_members, Some(52));

    cleanup_group(&pool, g.group.id).await;
}
