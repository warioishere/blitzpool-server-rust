// SPDX-License-Identifier: AGPL-3.0-or-later

//! User-initiated request to join a *public* group; the admin approves or
//! rejects. Like invitations, the address must be verified by email or a
//! signature proof. The decision is mailed to the email bound to the address
//! when it is made; the row keeps the one the request was made with.

use std::sync::Arc;

use bp_db::PplnsGroupJoinRequestRow;
use bp_group_mgmt::join_request::JoinRequestStatus;
use bp_group_mgmt::token::TokenHash;
use sqlx::PgPool;
use uuid::Uuid;

use crate::email_hooks::{EmailHooks, JoinDecisionEmailContext, JoinDecisionOutcome};
use crate::error::JoinRequestServiceError;
use crate::hooks::{JoinRequestCreated, JoinRequestNotifier};
use crate::service::GroupService;
use crate::util::normalize_address;
use bp_common::{now_ms, AddressId};
use tracing::warn;

/// Multi-layer caps for join requests.
#[derive(Debug, Clone, Copy)]
pub struct JoinRequestLimits {
    /// Maximum simultaneously-pending join requests for one address
    /// across **all** groups. Default = 10.
    pub max_pending_per_address: u32,
    /// Hours of cooldown after a rejected (group, address) pair
    /// before a fresh request is allowed. Default = 24.
    pub reject_cooldown_hours: u32,
}

impl Default for JoinRequestLimits {
    fn default() -> Self {
        Self {
            max_pending_per_address: 10,
            reject_cooldown_hours: 24,
        }
    }
}

/// Configuration shared across join-request paths — base URL for the
/// approve/reject decision emails.
#[derive(Debug, Default, Clone)]
pub struct JoinRequestServiceConfig {
    pub pool_base_url: Option<String>,
    pub limits: JoinRequestLimits,
}

/// Public-banner view of one of the requester's own pending requests.
#[derive(Debug, Clone)]
pub struct PendingForAddressView {
    pub group_id: Uuid,
    pub group_name: String,
    pub created_at: i64,
}

/// Top-level join-request service.
#[derive(Clone)]
pub struct JoinRequestService {
    pool: PgPool,
    group_service: Arc<GroupService>,
    email: Arc<dyn EmailHooks>,
    notifier: Arc<dyn JoinRequestNotifier>,
    config: JoinRequestServiceConfig,
}

impl JoinRequestService {
    pub fn new(
        pool: PgPool,
        group_service: Arc<GroupService>,
        email: Arc<dyn EmailHooks>,
        notifier: Arc<dyn JoinRequestNotifier>,
        config: JoinRequestServiceConfig,
    ) -> Self {
        Self {
            pool,
            group_service,
            email,
            notifier,
            config,
        }
    }

    /// Create a join request (public, no admin token). The DB unique partial
    /// index on `(groupId, address) WHERE status='pending'` is the final
    /// guard against a concurrent duplicate; its 23505 surfaces as
    /// [`JoinRequestServiceError::RequestPending`].
    pub async fn create_join_request(
        &self,
        group_id: Uuid,
        address: &str,
        message: Option<&str>,
    ) -> Result<PplnsGroupJoinRequestRow, JoinRequestServiceError> {
        // Private and not-found answer the same, so a private group's
        // existence does not leak.
        let group = bp_db::find_group(&self.pool, group_id).await?;
        let group = match group {
            Some(g) if g.dissolved_at.is_none() && g.is_public => g,
            _ => return Err(JoinRequestServiceError::NotFound),
        };

        let normalized =
            normalize_address(address).map_err(|_| JoinRequestServiceError::InvalidAddress)?;
        // Verified by email OR a signature ownership proof; a signature-only
        // joiner has no email and is not mailed on the decision.
        let email = match bp_db::find_address_verification(&self.pool, &normalized).await? {
            Some(bp_db::AddressVerification::Email(email)) => Some(email),
            Some(bp_db::AddressVerification::Signature) => None,
            None => return Err(JoinRequestServiceError::EmailNotVerified),
        };

        if let Some(existing) = bp_db::find_group_member_by_address(&self.pool, &normalized).await?
        {
            return Err(if existing.group_id == group_id {
                JoinRequestServiceError::AlreadyMember
            } else {
                JoinRequestServiceError::AddressInGroup
            });
        }

        let pending =
            bp_db::count_pplns_group_join_requests_pending_for_address(&self.pool, &normalized)
                .await?;
        if pending as u32 >= self.config.limits.max_pending_per_address {
            return Err(JoinRequestServiceError::TooManyPending);
        }

        let recent_reject = bp_db::find_pplns_group_join_request_most_recent_rejected(
            &self.pool,
            group_id,
            &normalized,
        )
        .await?;
        if let Some(r) = recent_reject {
            if let Some(decided_at) = r.decided_at {
                let now = now_ms();
                let elapsed_h = (now - decided_at) as f64 / (60.0 * 60.0 * 1000.0);
                if elapsed_h < self.config.limits.reject_cooldown_hours as f64 {
                    let hours_left =
                        (self.config.limits.reject_cooldown_hours as f64 - elapsed_h).ceil() as u32;
                    return Err(JoinRequestServiceError::RejectCooldown { hours_left });
                }
            }
        }

        // An over-long message is silently truncated.
        let trimmed = message
            .map(|m| m.trim())
            .filter(|m| !m.is_empty())
            .map(|m| {
                let cap = bp_group_mgmt::constants::MAX_JOIN_REQUEST_MESSAGE_LEN;
                m[..m.floor_char_boundary(cap)].to_string()
            });

        let now = now_ms();
        match bp_db::insert_pplns_group_join_request(
            &self.pool,
            group.id,
            &normalized,
            email.as_deref().unwrap_or(""),
            trimmed.as_deref(),
            now,
        )
        .await
        {
            Ok(row) => {
                self.notifier
                    .join_request_created(JoinRequestCreated {
                        group_id: group.id,
                        group_name: group.name,
                        admin_address: group.creator_address,
                        requester_address: normalized,
                    })
                    .await;
                Ok(row)
            }
            Err(e) => {
                if is_unique_violation(&e) {
                    Err(JoinRequestServiceError::RequestPending)
                } else {
                    Err(e.into())
                }
            }
        }
    }

    /// Admin list of join requests. Default returns only pending;
    /// pass `include_decided=true` for audit views.
    pub async fn list_for_group(
        &self,
        group_id: Uuid,
        admin_token: Option<&str>,
        include_decided: bool,
    ) -> Result<Vec<PplnsGroupJoinRequestRow>, JoinRequestServiceError> {
        self.group_service
            .require_admin_token(group_id, admin_token)
            .await?;
        Ok(
            bp_db::list_pplns_group_join_requests_for_group(&self.pool, group_id, include_decided)
                .await?,
        )
    }

    /// Approve a pending request. Creates the membership via
    /// [`GroupService::add_member_without_admin`] (which itself
    /// guards against the address joining another group in the
    /// meantime). Emits a best-effort approval email.
    pub async fn approve_request(
        &self,
        group_id: Uuid,
        request_id: Uuid,
        admin_token: Option<&str>,
    ) -> Result<(), JoinRequestServiceError> {
        let group = self
            .group_service
            .require_admin_token(group_id, admin_token)
            .await?;
        let request =
            bp_db::find_pplns_group_join_request_pending_in_group(&self.pool, request_id, group_id)
                .await?
                .ok_or(JoinRequestServiceError::NotFound)?;

        let address = request.address.clone();
        let admin_hash = TokenHash::of_str(admin_token.unwrap_or(""));
        let now = now_ms();

        // The address may have joined another group since the request;
        // mark it rejected so the admin stops seeing it.
        let existing = bp_db::find_group_member_by_address(&self.pool, &address).await?;
        if let Some(m) = &existing {
            if m.group_id != group_id {
                bp_db::update_pplns_group_join_request_decision(
                    &self.pool,
                    request.id,
                    JoinRequestStatus::Rejected,
                    now,
                    admin_hash.as_str(),
                )
                .await?;
                return Err(JoinRequestServiceError::AddressInGroup);
            }
        }
        if existing.is_none() {
            self.group_service
                .add_member_without_admin(group_id, address.as_str())
                .await?;
        }
        bp_db::update_pplns_group_join_request_decision(
            &self.pool,
            request.id,
            JoinRequestStatus::Approved,
            now,
            admin_hash.as_str(),
        )
        .await?;

        self.mail_decision(
            &address,
            group.name,
            JoinDecisionOutcome::Approved(group.payout_mode),
            &format!("app/{}/payout-group", address.as_str()),
        )
        .await;
        Ok(())
    }

    /// Reject a pending request. Emits a best-effort rejection email.
    pub async fn reject_request(
        &self,
        group_id: Uuid,
        request_id: Uuid,
        admin_token: Option<&str>,
    ) -> Result<(), JoinRequestServiceError> {
        let group = self
            .group_service
            .require_admin_token(group_id, admin_token)
            .await?;
        let request =
            bp_db::find_pplns_group_join_request_pending_in_group(&self.pool, request_id, group_id)
                .await?
                .ok_or(JoinRequestServiceError::NotFound)?;

        let admin_hash = TokenHash::of_str(admin_token.unwrap_or(""));
        let now = now_ms();
        bp_db::update_pplns_group_join_request_decision(
            &self.pool,
            request.id,
            JoinRequestStatus::Rejected,
            now,
            admin_hash.as_str(),
        )
        .await?;

        self.mail_decision(
            &request.address,
            group.name,
            JoinDecisionOutcome::Rejected,
            "groups/public",
        )
        .await;
        Ok(())
    }

    /// Mail the decision to the email bound to `address` now, which need not
    /// be the one the request was made with. Best-effort: the decision stands
    /// without the mail, and an address without an email gets none.
    async fn mail_decision(
        &self,
        address: &AddressId,
        group_name: String,
        outcome: JoinDecisionOutcome,
        ui_path: &str,
    ) {
        let Some(base) = self.config.pool_base_url.as_deref() else {
            return;
        };
        let to_email = match bp_db::find_address_email(&self.pool, address).await {
            Ok(binding) => binding.filter(|b| b.verified_at.is_some()).map(|b| b.email),
            Err(err) => {
                warn!(%err, "join decision not mailed: the bound email is unreadable");
                None
            }
        };
        let Some(to_email) = to_email else {
            return;
        };
        self.email
            .send_join_decision(JoinDecisionEmailContext {
                to_email,
                address: address.as_str().to_string(),
                group_name,
                outcome,
                group_url: bp_common::pool_ui_link(base, ui_path),
            })
            .await;
    }

    /// Public banner data — one address's pending requests, across
    /// all groups. Drives the "you have a request pending" badge in
    /// the public directory.
    pub async fn list_for_address(
        &self,
        address: &str,
    ) -> Result<Vec<PendingForAddressView>, JoinRequestServiceError> {
        let normalized = match normalize_address(address) {
            Ok(a) => a,
            Err(_) => return Ok(Vec::new()),
        };
        let rows =
            bp_db::list_pplns_group_join_requests_pending_for_address(&self.pool, &normalized)
                .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let Some(group) = bp_db::find_group(&self.pool, r.group_id).await? else {
                continue;
            };
            if group.dissolved_at.is_some() {
                continue;
            }
            out.push(PendingForAddressView {
                group_id: r.group_id,
                group_name: group.name,
                created_at: r.created_at,
            });
        }
        Ok(out)
    }
}

/// Inspect a `DbError` for the Postgres unique-violation SQLSTATE
/// (`23505`).
fn is_unique_violation(err: &bp_db::DbError) -> bool {
    use bp_db::DbError;
    match err {
        DbError::Sqlx(sqlx::Error::Database(db_err)) => db_err.code().as_deref() == Some("23505"),
        _ => false,
    }
}
