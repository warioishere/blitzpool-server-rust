// SPDX-License-Identifier: AGPL-3.0-or-later

//! An address's mode, shared by `/api/pplns/mode/:address`,
//! `/api/client/:address` and the block-template preview so they cannot
//! disagree. Membership wins: a Team or Blockparty member reports that group
//! whichever port it mines on. Outside a group an address with shares in the
//! PPLNS window is PPLNS, also while it mines on the Solo port, until they
//! leave the window.

use std::sync::Arc;

use async_trait::async_trait;
use bp_common::AddressId;
use bp_group_mgmt::group::MemberRole;
use bp_group_mgmt_engine::MembershipChangeNotifier;
use bp_mining_mode::MiningModeResult;
use serde::Serialize;

use crate::error::ApiError;
use crate::response_cache::ResponseCache;
use crate::state::AppState;

const MODE_CACHE_PREFIX: &str = "PPLNS_MODE_";

/// Response-cache key of `/api/pplns/mode/:address`.
pub(crate) fn mode_cache_key(address: &AddressId) -> String {
    format!("{MODE_CACHE_PREFIX}{}", address.as_str())
}

/// Drop every cached answer that shows a mode: `/api/pplns/mode`,
/// `/api/client/:address` and the two next-block previews. All addresses,
/// because a dissolve has deleted the members it moved by the time it reports.
async fn forget_cached_modes(cache: &ResponseCache) {
    cache.invalidate_prefix(MODE_CACHE_PREFIX).await;
    cache
        .invalidate_prefix(crate::controllers::client::CLIENT_INFO_PREFIX)
        .await;
    cache
        .invalidate_prefix(crate::controllers::info::CLIENT_BLOCK_TEMPLATE_PREFIX)
        .await;
    cache
        .invalidate_prefix(crate::controllers::info::CLIENT_NEXT_BLOCK_PAYOUTS_PREFIX)
        .await;
}

/// Hooked into the Team and Blockparty services, which report every change
/// that moves an address between modes: drops the cached modes, then passes
/// the change on to `next`.
pub struct ModeCacheNotifier {
    cache: ResponseCache,
    next: Arc<dyn MembershipChangeNotifier>,
}

impl ModeCacheNotifier {
    pub fn new(cache: ResponseCache, next: Arc<dyn MembershipChangeNotifier>) -> Self {
        Self { cache, next }
    }
}

#[async_trait]
impl MembershipChangeNotifier for ModeCacheNotifier {
    async fn membership_changed(&self, kind: &str) {
        forget_cached_modes(&self.cache).await;
        self.next.membership_changed(kind).await;
    }
}

/// An address's role in its Team or Blockparty: `admin` holds the group's
/// admin token (the Team creator, the Blockparty admin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum GroupRole {
    Admin,
    Member,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AddressMode {
    pub(crate) mode: MiningModeResult,
    /// `Some` exactly when `mode` is a group mode.
    pub(crate) role: Option<GroupRole>,
}

/// The mode as the API reports it. No `groupId` means the address is in no
/// group, which is also when it may create or join one.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ModeFields {
    mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<GroupRole>,
}

impl From<AddressMode> for ModeFields {
    fn from(m: AddressMode) -> Self {
        Self {
            mode: m.mode.mode().as_str(),
            group_id: m.mode.group_id().map(|g| g.to_string()),
            role: m.role,
        }
    }
}

/// A failed read is an error, never a guess: nothing here answers Solo
/// because a lookup did not come back.
pub(crate) async fn resolve_address_mode(
    s: &AppState,
    address: &AddressId,
) -> Result<AddressMode, ApiError> {
    if let Some(member) = membership(s, address).await? {
        return Ok(member);
    }
    Ok(AddressMode {
        mode: mode_outside_groups(s, address).await?,
        role: None,
    })
}

/// The Team or Blockparty the address belongs to, any role and any party
/// status. Both dissolves delete their member rows, so a row is a live
/// membership. The same rows refuse a second group on create and join.
async fn membership(s: &AppState, address: &AddressId) -> Result<Option<AddressMode>, ApiError> {
    if let Some(member) = bp_db::find_group_member_by_address(&s.pool, address).await? {
        let role = match member.role {
            MemberRole::Creator => GroupRole::Admin,
            MemberRole::Member => GroupRole::Member,
        };
        return Ok(Some(AddressMode {
            mode: MiningModeResult::GroupSolo(member.group_id),
            role: Some(role),
        }));
    }
    Ok(bp_db::find_blockparty_member_by_address(&s.pool, address)
        .await?
        .map(|member| AddressMode {
            mode: MiningModeResult::Blockparty(member.group_id),
            role: Some(blockparty_role(&member.role)),
        }))
}

/// The Blockparty service writes `admin` for the party's admin and `member`
/// for everyone else.
fn blockparty_role(stored: &str) -> GroupRole {
    if stored == "admin" {
        GroupRole::Admin
    } else {
        GroupRole::Member
    }
}

/// PPLNS while the address has shares in the window, else Solo.
async fn mode_outside_groups(
    s: &AppState,
    address: &AddressId,
) -> Result<MiningModeResult, ApiError> {
    if let Some(engine) = s.pplns.as_ref() {
        let status = engine.reader().address_status(address.as_str()).await?;
        if in_pplns_window(status.as_ref()) {
            return Ok(MiningModeResult::Pplns);
        }
    }
    Ok(MiningModeResult::Solo)
}

/// Live window shares only: a past PPLNS miner left with a balance has
/// moved on.
fn in_pplns_window(status: Option<&bp_pplns_engine::reader::AddressStatus>) -> bool {
    status.is_some_and(|status| status.current_window_shares > 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoNext;

    #[async_trait]
    impl MembershipChangeNotifier for NoNext {
        async fn membership_changed(&self, _kind: &str) {}
    }

    /// A membership change drops every cached answer that shows a mode, and
    /// nothing else.
    #[tokio::test]
    async fn a_membership_change_drops_cached_modes_and_previews() {
        use crate::response_cache::TtlKind;
        let cache = ResponseCache::new(bp_config::ApiCacheConfig::default());
        let cached =
            |key: &'static str, v: u64| {
                let cache = cache.clone();
                async move {
                    cache
                        .get_or_fetch::<_, _, ()>(key.to_string(), TtlKind::SiteInfo, async move {
                            Ok(v)
                        })
                        .await
                        .unwrap()
                }
            };
        for key in [
            "PPLNS_MODE_a",
            "CLIENT_BLOCK_TEMPLATE_a",
            "CLIENT_NEXT_BLOCK_PAYOUTS_a",
            "CLIENT_INFO_a",
            "CLIENT_CHART_a",
        ] {
            cached(key, 1).await;
        }
        ModeCacheNotifier::new(cache.clone(), Arc::new(NoNext))
            .membership_changed("group")
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        // A dropped entry is fetched again (2); a kept one still answers 1.
        assert_eq!(&cached("PPLNS_MODE_a", 2).await[..], b"2");
        assert_eq!(&cached("CLIENT_BLOCK_TEMPLATE_a", 2).await[..], b"2");
        assert_eq!(&cached("CLIENT_NEXT_BLOCK_PAYOUTS_a", 2).await[..], b"2");
        assert_eq!(&cached("CLIENT_INFO_a", 2).await[..], b"2");
        assert_eq!(&cached("CLIENT_CHART_a", 2).await[..], b"1");
    }

    /// A fresh address per test run, so no earlier run's rows collide.
    fn fresh_address(tag: &str) -> AddressId {
        let id = uuid::Uuid::new_v4().simple().to_string();
        AddressId::new(format!("bcrt1qmode{tag}{}", &id[..20])).unwrap()
    }

    /// A Team member with shares in the PPLNS window is still reported in
    /// its Team. Negative control: the same shares on an address in no group
    /// read PPLNS, and an address without any reads Solo.
    #[tokio::test]
    async fn a_team_membership_wins_over_pplns_window_shares() {
        let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
            return;
        };
        let Some(redis) =
            bp_test_support::connect_redis_in_range_or_skip(bp_test_support::redis_db::API, 4)
                .await
        else {
            return;
        };
        let engine = bp_pplns_engine::engine::PplnsEngine::spawn_core(
            bp_pplns_engine::config::PplnsEngineConfig::new(
                AddressId::new("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").unwrap(),
            ),
            redis,
            pool.clone(),
            bp_pplns_engine::window::NetworkDifficulty::new(1_000_000.0),
        )
        .await
        .expect("engine");
        let creator = fresh_address("tc");
        let member = fresh_address("tm");
        let outsider = fresh_address("to");
        let idle = fresh_address("ti");
        for address in [&member, &outsider] {
            engine
                .record_share(None, address.as_str(), 10.0, bp_common::now_ms() as u64)
                .await
                .expect("share");
        }
        let mut s = AppState::new(pool.clone(), "0.0.0");
        s.pplns = Some(Arc::new(engine));
        let gid = uuid::Uuid::new_v4();
        bp_db::insert_pplns_group(
            &pool,
            gid,
            &format!("mode-test-{gid}"),
            &creator,
            "h",
            false,
            bp_group_mgmt::group::PayoutMode::Prop,
            1,
        )
        .await
        .expect("insert team");
        bp_db::insert_pplns_group_member(&pool, gid, &creator, MemberRole::Creator, 1)
            .await
            .expect("insert creator");
        bp_db::insert_pplns_group_member(&pool, gid, &member, MemberRole::Member, 1)
            .await
            .expect("insert member");

        let got_creator = resolve_address_mode(&s, &creator).await.unwrap();
        let got_member = resolve_address_mode(&s, &member).await.unwrap();
        let got_outsider = resolve_address_mode(&s, &outsider).await.unwrap();
        let got_idle = resolve_address_mode(&s, &idle).await.unwrap();

        sqlx::query(r#"DELETE FROM pplns_group_member WHERE "groupId" = $1"#)
            .bind(gid)
            .execute(&pool)
            .await
            .ok();
        sqlx::query("DELETE FROM pplns_group WHERE id = $1")
            .bind(gid)
            .execute(&pool)
            .await
            .ok();

        assert_eq!(
            got_outsider,
            AddressMode {
                mode: MiningModeResult::Pplns,
                role: None,
            },
            "precondition: the window share must be read"
        );
        assert_eq!(
            got_idle,
            AddressMode {
                mode: MiningModeResult::Solo,
                role: None,
            }
        );
        assert_eq!(
            got_member,
            AddressMode {
                mode: MiningModeResult::GroupSolo(gid),
                role: Some(GroupRole::Member),
            }
        );
        assert_eq!(
            got_creator,
            AddressMode {
                mode: MiningModeResult::GroupSolo(gid),
                role: Some(GroupRole::Admin),
            }
        );
    }

    /// Every Blockparty member is reported in its party, admin or not, from
    /// the draft on, before the party routes any work.
    #[tokio::test]
    async fn a_blockparty_member_is_reported_in_its_party_from_the_draft_on() {
        let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
            return;
        };
        let s = AppState::new(pool.clone(), "0.0.0");
        let admin = fresh_address("ba");
        let member = fresh_address("bm");
        let gid = uuid::Uuid::new_v4();
        bp_db::insert_blockparty_group(
            &pool,
            gid,
            &format!("mode-test-{gid}"),
            &admin,
            "h",
            bp_blockparty::BlockpartyStatus::Draft,
            1,
        )
        .await
        .expect("insert party");
        for (address, role) in [(&admin, "admin"), (&member, "member")] {
            bp_db::insert_blockparty_member(&pool, gid, address, "m@example.com", 0, role, None, 1)
                .await
                .expect("insert member");
        }

        let got_admin = resolve_address_mode(&s, &admin).await.unwrap();
        let got_member = resolve_address_mode(&s, &member).await.unwrap();

        sqlx::query(r#"DELETE FROM blockparty_member WHERE "groupId" = $1"#)
            .bind(gid)
            .execute(&pool)
            .await
            .ok();
        sqlx::query("DELETE FROM blockparty_group WHERE id = $1")
            .bind(gid)
            .execute(&pool)
            .await
            .ok();

        assert_eq!(
            got_admin,
            AddressMode {
                mode: MiningModeResult::Blockparty(gid),
                role: Some(GroupRole::Admin),
            }
        );
        assert_eq!(
            got_member,
            AddressMode {
                mode: MiningModeResult::Blockparty(gid),
                role: Some(GroupRole::Member),
            }
        );
    }

    /// Only live window shares count; a balance alone does not.
    #[test]
    fn only_live_window_shares_make_an_address_pplns() {
        use bp_pplns_engine::reader::AddressStatus;
        let with_shares = |shares: f64, balance: i64| AddressStatus {
            address: "bc1qexample".to_string(),
            balance_sats: balance,
            total_paid_sats: 0,
            current_window_shares: shares,
            current_window_percent: 0.0,
        };
        assert!(!in_pplns_window(None));
        assert!(in_pplns_window(Some(&with_shares(0.5, 0))));
        assert!(!in_pplns_window(Some(&with_shares(0.0, 12_345))));
    }

    /// No group leaves `groupId` and `role` out; the released `mode` shape
    /// is unchanged.
    #[test]
    fn mode_fields_leave_out_what_an_address_outside_groups_lacks() {
        let solo = serde_json::to_value(ModeFields::from(AddressMode {
            mode: MiningModeResult::Solo,
            role: None,
        }))
        .unwrap();
        assert_eq!(solo, serde_json::json!({ "mode": "solo" }));

        let gid = uuid::Uuid::nil();
        let team = serde_json::to_value(ModeFields::from(AddressMode {
            mode: MiningModeResult::GroupSolo(gid),
            role: Some(GroupRole::Admin),
        }))
        .unwrap();
        assert_eq!(
            team,
            serde_json::json!({ "mode": "group-solo", "groupId": gid.to_string(), "role": "admin" })
        );
    }
}
