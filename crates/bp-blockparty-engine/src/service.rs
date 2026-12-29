// SPDX-License-Identifier: AGPL-3.0-or-later

//! `BlockpartyService`: group lifecycle, token-gated mutations, routing cache.
//! Every roster or status change locks the party's row and checks the status
//! under that lock ([`BlockpartyService::begin_edit`]).
//! Invariant: every change to a party's `status` must also call
//! [`BlockpartyCache::set_admin_status`], or routing drifts from the DB and
//! refuses a confirmed party's admin (or skips its coinbase).

use std::sync::Arc;

use bp_blockparty::{
    BlockpartyStatus, DISSOLVE_COOLDOWN_MS, MAX_PERCENT_BP, MIN_PERCENT_BP, NAME_MAX_LEN,
    NAME_MIN_LEN, TOTAL_PERCENT_BP,
};
use bp_common::AddressId;
use bp_db::{BlockpartyBlockHistoryRow, BlockpartyGroupRow, BlockpartyMemberRow};
use bp_group_mgmt::token::{AdminToken, InvitationToken, TokenHash};
use bp_group_mgmt_engine::{AddressCache as PplnsAddressCache, OpenInviteTtl};
use tracing::error;
use uuid::Uuid;

use crate::cache::BlockpartyCache;
use crate::error::BlockpartyServiceError;
use crate::payouts::BlockpartyPayouts;
use crate::util::normalize_address;
use bp_common::now_ms;

// ─── Config + result types ─────────────────────────────────────────

#[derive(Debug)]
pub struct BlockpartyCreateResult {
    pub group: BlockpartyGroupRow,
    pub admin_member: BlockpartyMemberRow,
    /// Plaintext admin token — surfaces to the human exactly once.
    pub admin_token: String,
    pub pool_fee_percent: f64,
}

// ─── Service struct ────────────────────────────────────────────────

/// Exists only with a warm routing cache: [`Self::load`] is the sole
/// constructor, so a process that never reads the cache holds
/// [`BlockpartyPayouts`] instead and cannot reach a cold one.
pub struct BlockpartyService {
    payouts: BlockpartyPayouts,
    cache: BlockpartyCache,
    /// Read-only; for the mode-collision check against PPLNS groups.
    pplns_cache: PplnsAddressCache,
    /// The most members a party holds: what the Blockparty stream's fixed
    /// coinbase reservation fits. Blockparty does not weight-trim, so a
    /// larger roster would build a coinbase bitcoin-core rejects.
    max_members: u64,
    /// Publishes a `"blockparty"` invalidation on every mutation so a
    /// separate Stratum Front rebuilds its routing cache.
    change_notifier:
        Arc<std::sync::OnceLock<Arc<dyn bp_group_mgmt_engine::MembershipChangeNotifier>>>,
}

impl BlockpartyService {
    /// Builds the service and fills its routing cache from PG. `max_members`
    /// is the member ceiling a join is refused against.
    pub async fn load(
        payouts: BlockpartyPayouts,
        pplns_cache: PplnsAddressCache,
        max_members: u64,
    ) -> Result<Self, BlockpartyServiceError> {
        let service = Self {
            payouts,
            cache: BlockpartyCache::new(),
            pplns_cache,
            max_members,
            change_notifier: Arc::new(std::sync::OnceLock::new()),
        };
        service.rebuild_cache().await?;
        service.warn_about_oversized_parties().await?;
        Ok(service)
    }

    /// The parties holding more members than fit, which only a lowered budget
    /// leaves behind. Their blocks can come out overweight, so each is named.
    async fn warn_about_oversized_parties(&self) -> Result<(), BlockpartyServiceError> {
        for group in bp_db::list_blockparty_groups_non_dissolved(&self.payouts.pool).await? {
            let members =
                bp_db::list_blockparty_members_for_group(&self.payouts.pool, group.id).await?;
            if members.len() as u64 > self.max_members {
                error!(
                    group_id = %group.id,
                    members = members.len(),
                    max_members = self.max_members,
                    "blockparty: party has more members than its coinbase reservation fits; \
                     bitcoin-core can reject its block — raise [blockparty].coinbase_weight_budget"
                );
            }
        }
        Ok(())
    }

    /// Set-once. Wire on the process hosting the API writers.
    pub fn set_change_notifier(
        &self,
        notifier: Arc<dyn bp_group_mgmt_engine::MembershipChangeNotifier>,
    ) {
        let _ = self.change_notifier.set(notifier);
    }

    /// Best-effort. `"blockparty"` must match
    /// `bp_share_stream::cache_kind::BLOCKPARTY`.
    async fn notify_changed(&self) {
        if let Some(n) = self.change_notifier.get() {
            n.membership_changed("blockparty").await;
        }
    }

    pub fn cache(&self) -> BlockpartyCache {
        self.cache.clone()
    }

    /// The DB-only payout half, shared with processes that hold no cache.
    pub fn payouts(&self) -> &BlockpartyPayouts {
        &self.payouts
    }

    /// Full rebuild from PG; the state-transition methods keep the cache in
    /// sync between rebuilds.
    pub async fn rebuild_cache(&self) -> Result<(), BlockpartyServiceError> {
        self.cache.rebuild(&self.payouts.pool).await
    }

    // ─── Read paths (cache-backed, stratum hot path) ───────────────

    /// `None` unless the admin's party is `ready` or `active`.
    pub async fn routable_group_id_for_admin(&self, address: &AddressId) -> Option<Uuid> {
        self.cache.routable_group_id_for_admin(address).await
    }

    /// `Some` when `address` administers a draft or confirming party: it
    /// gets no work until every member has confirmed the splits.
    pub async fn unready_group_id_for_admin(&self, address: &AddressId) -> Option<Uuid> {
        self.cache.unready_group_id_for_admin(address).await
    }

    /// Group id of the non-dissolved party `address` is a member of.
    pub async fn member_group_id(&self, address: &AddressId) -> Option<Uuid> {
        self.cache.member_group_id(address).await
    }

    pub async fn get_group(
        &self,
        group_id: Uuid,
    ) -> Result<Option<BlockpartyGroupRow>, BlockpartyServiceError> {
        Ok(bp_db::find_blockparty_group(&self.payouts.pool, group_id).await?)
    }

    pub async fn list_members(
        &self,
        group_id: Uuid,
    ) -> Result<Vec<BlockpartyMemberRow>, BlockpartyServiceError> {
        Ok(bp_db::list_blockparty_members_for_group(&self.payouts.pool, group_id).await?)
    }

    pub async fn get_history(
        &self,
        group_id: Uuid,
    ) -> Result<Vec<BlockpartyBlockHistoryRow>, BlockpartyServiceError> {
        Ok(bp_db::list_blockparty_block_history(&self.payouts.pool, group_id).await?)
    }

    // ─── Token gating ──────────────────────────────────────────────

    /// The group, if `token` is its admin token. A dissolved group is
    /// `NotFound`.
    pub async fn require_admin_token(
        &self,
        group_id: Uuid,
        token: Option<&str>,
    ) -> Result<BlockpartyGroupRow, BlockpartyServiceError> {
        let provided = token.ok_or(BlockpartyServiceError::MissingToken)?;
        let group = bp_db::find_blockparty_group(&self.payouts.pool, group_id)
            .await?
            .ok_or(BlockpartyServiceError::NotFound)?;
        if group.status == BlockpartyStatus::Dissolved {
            return Err(BlockpartyServiceError::NotFound);
        }
        let stored = TokenHash::from_hex(group.admin_token_hash.clone());
        if !stored.verifies(provided) {
            return Err(BlockpartyServiceError::InvalidToken);
        }
        Ok(group)
    }

    pub async fn require_member_token(
        &self,
        group_id: Uuid,
        address: &AddressId,
        token: Option<&str>,
    ) -> Result<BlockpartyMemberRow, BlockpartyServiceError> {
        let provided = token.ok_or(BlockpartyServiceError::MissingMemberToken)?;
        let member = bp_db::find_blockparty_member_in_group(&self.payouts.pool, group_id, address)
            .await?
            .ok_or(BlockpartyServiceError::NotMember)?;
        let stored_hex = member
            .member_token_hash
            .as_deref()
            .ok_or(BlockpartyServiceError::MemberNotConfirmed)?;
        let stored = TokenHash::from_hex(stored_hex.to_owned());
        if !stored.verifies(provided) {
            return Err(BlockpartyServiceError::InvalidMemberToken);
        }
        Ok(member)
    }

    /// A transaction holding the party's row lock, and the party, which is
    /// editable for as long as the transaction is open.
    async fn begin_edit(
        &self,
        group_id: Uuid,
    ) -> Result<(PartyTx, BlockpartyGroupRow), BlockpartyServiceError> {
        let mut tx = self.begin().await?;
        let group = bp_db::lock_blockparty_group(&mut tx, group_id)
            .await?
            .ok_or(BlockpartyServiceError::NotFound)?;
        assert_editable(&group)?;
        Ok((tx, group))
    }

    async fn begin(&self) -> Result<PartyTx, BlockpartyServiceError> {
        Ok(self
            .payouts
            .pool
            .begin()
            .await
            .map_err(bp_db::DbError::from)?)
    }

    /// Recompute the status and commit. The caller brings the member cache in
    /// line and then calls [`Self::announce`], which reads from it.
    async fn commit_with_recompute(
        &self,
        mut tx: PartyTx,
        group_id: Uuid,
    ) -> Result<Option<RecomputeOutcome>, BlockpartyServiceError> {
        let outcome = recompute_status_in_tx(&mut tx, group_id, now_ms()).await?;
        tx.commit().await.map_err(bp_db::DbError::from)?;
        Ok(outcome)
    }

    // ─── Lifecycle ─────────────────────────────────────────────────

    /// The admin token is returned in plaintext exactly once.
    pub async fn create_group(
        &self,
        name: &str,
        admin_address: &str,
        admin_percent_bp: i32,
    ) -> Result<BlockpartyCreateResult, BlockpartyServiceError> {
        validate_name(name)?;
        validate_percent_bp(admin_percent_bp)?;
        let admin_addr = normalize_address(admin_address)?;

        let admin_email = self.verified_email(&admin_addr).await?;

        if self.pplns_cache.get(&admin_addr).await.is_some() {
            return Err(BlockpartyServiceError::AddressInPplnsGroup);
        }
        if bp_db::find_blockparty_group_by_name(&self.payouts.pool, name)
            .await?
            .is_some()
        {
            return Err(BlockpartyServiceError::NameTaken);
        }
        if bp_db::find_blockparty_group_by_admin_address(&self.payouts.pool, &admin_addr)
            .await?
            .is_some()
        {
            return Err(BlockpartyServiceError::AdminAddressTaken);
        }
        if bp_db::find_blockparty_member_by_address(&self.payouts.pool, &admin_addr)
            .await?
            .is_some()
        {
            return Err(BlockpartyServiceError::AddressInBlockparty);
        }

        let admin_token = AdminToken::generate()?;
        let admin_hash = admin_token.hash();
        let now = now_ms();
        let id = Uuid::new_v4();

        // Together, or a party would be left whose admin token nobody got.
        let mut tx = self.begin().await?;
        let group = bp_db::insert_blockparty_group(
            &mut *tx,
            id,
            name,
            &admin_addr,
            admin_hash.as_str(),
            BlockpartyStatus::Draft,
            now,
        )
        .await?;

        // Creating the party is the admin's confirmation.
        let admin_member = bp_db::insert_blockparty_member(
            &mut *tx,
            id,
            &admin_addr,
            &admin_email,
            admin_percent_bp,
            "admin",
            Some(now),
            now,
        )
        .await?;
        tx.commit().await.map_err(bp_db::DbError::from)?;

        self.cache
            .set_admin_status(&admin_addr, id, BlockpartyStatus::Draft)
            .await;
        // The front closes the admin's live connections at once: a Draft
        // party's admin gets no work.
        self.notify_changed().await;

        Ok(BlockpartyCreateResult {
            group,
            admin_member,
            admin_token: admin_token.into_inner(),
            pool_fee_percent: self.payouts.config.fee_percent,
        })
    }

    /// Create or replace the group's single join link; returns its token.
    pub async fn create_join_link(
        &self,
        group_id: Uuid,
        ttl: OpenInviteTtl,
        token: Option<&str>,
    ) -> Result<String, BlockpartyServiceError> {
        let group = self.require_admin_token(group_id, token).await?;
        assert_editable(&group)?;
        let now = now_ms();
        let expires_at = now + ttl.as_ms();
        let link = InvitationToken::generate()?;
        bp_db::upsert_blockparty_join_link(
            &self.payouts.pool,
            group_id,
            link.as_str(),
            expires_at,
            now,
        )
        .await?;
        Ok(link.as_str().to_owned())
    }

    /// Stamps `confirmationRequestedAt`. Members see the confirm prompt only
    /// after this, so nobody confirms before the real splits are assigned.
    pub async fn request_member_confirmation(
        &self,
        group_id: Uuid,
        token: Option<&str>,
    ) -> Result<(), BlockpartyServiceError> {
        let group = self.require_admin_token(group_id, token).await?;
        assert_editable(&group)?;
        bp_db::set_blockparty_confirmation_requested(&self.payouts.pool, group_id, now_ms())
            .await?;
        Ok(())
    }

    pub async fn revoke_join_link(
        &self,
        group_id: Uuid,
        token: Option<&str>,
    ) -> Result<(), BlockpartyServiceError> {
        let _ = self.require_admin_token(group_id, token).await?;
        bp_db::delete_blockparty_join_link(&self.payouts.pool, group_id).await?;
        Ok(())
    }

    /// The non-expired join link as `(token, expires_at)`, so the admin can
    /// re-display it without minting a new one.
    pub async fn active_join_link(
        &self,
        group_id: Uuid,
        token: Option<&str>,
    ) -> Result<Option<(String, i64)>, BlockpartyServiceError> {
        let _ = self.require_admin_token(group_id, token).await?;
        let link = bp_db::find_blockparty_join_link_for_group(&self.payouts.pool, group_id).await?;
        Ok(link
            .filter(|l| l.expires_at >= now_ms())
            .map(|l| (l.token, l.expires_at)))
    }

    /// Self-service join; the address proves itself by email or signature.
    /// Joins unconfirmed at a 0 % placeholder split and returns
    /// `(member_token, group_id)` for confirming the split later.
    pub async fn join_via_link(
        &self,
        link_token: &str,
        member_address: &str,
    ) -> Result<(String, Uuid), BlockpartyServiceError> {
        let link = bp_db::find_blockparty_join_link_by_token(&self.payouts.pool, link_token)
            .await?
            .ok_or(BlockpartyServiceError::NotFound)?;
        let now = now_ms();
        // Expired looks like unknown, so link validity does not leak.
        if link.expires_at < now {
            return Err(BlockpartyServiceError::NotFound);
        }
        let address = normalize_address(member_address)?;
        if self.pplns_cache.get(&address).await.is_some() {
            return Err(BlockpartyServiceError::AddressInPplnsGroup);
        }
        let email = self.verified_email(&address).await?;

        let (mut tx, group) = self.begin_edit(link.group_id).await?;
        if address == group.admin_address {
            return Err(BlockpartyServiceError::AdminCannotRejoin);
        }
        let members = bp_db::list_blockparty_members_for_group(&mut *tx, group.id).await?;
        if members.len() as u64 >= self.max_members {
            return Err(BlockpartyServiceError::BlockpartyFull);
        }

        match bp_db::insert_blockparty_member(
            &mut *tx, group.id, &address, &email, 0, "member", None, now,
        )
        .await
        {
            Ok(_) => {}
            // The address is UNIQUE over all parties.
            Err(bp_db::DbError::Sqlx(sqlx::Error::Database(db_err)))
                if db_err.code().as_deref() == Some("23505") =>
            {
                return Err(BlockpartyServiceError::AddressInBlockparty);
            }
            Err(e) => return Err(e.into()),
        }

        let t = InvitationToken::generate()?;
        let hash = t.hash();
        bp_db::update_blockparty_member_confirmed(
            &mut *tx,
            group.id,
            &address,
            None,
            Some(hash.as_str()),
            now,
        )
        .await?;

        leave_draft(&mut tx, &group, now).await?;
        let outcome = self.commit_with_recompute(tx, group.id).await?;
        self.cache.insert_member(&address, group.id).await;
        self.announce(group.id, outcome).await;

        Ok((t.as_str().to_owned(), group.id))
    }

    /// `(group, link_expires_at)` for a valid link; `None` if the link is
    /// unknown or expired or the group dissolved.
    pub async fn join_link_group(
        &self,
        link_token: &str,
    ) -> Result<Option<(BlockpartyGroupRow, i64)>, BlockpartyServiceError> {
        let link = match bp_db::find_blockparty_join_link_by_token(&self.payouts.pool, link_token)
            .await?
        {
            Some(l) => l,
            None => return Ok(None),
        };
        if link.expires_at < now_ms() {
            return Ok(None);
        }
        let group = bp_db::find_blockparty_group(&self.payouts.pool, link.group_id).await?;
        Ok(group
            .filter(|g| g.dissolved_at.is_none())
            .map(|g| (g, link.expires_at)))
    }

    pub async fn remove_member(
        &self,
        group_id: Uuid,
        member_address: &str,
        token: Option<&str>,
    ) -> Result<(), BlockpartyServiceError> {
        self.require_admin_token(group_id, token).await?;
        let address = normalize_address(member_address)?;
        let (mut tx, group) = self.begin_edit(group_id).await?;
        if address == group.admin_address {
            return Err(BlockpartyServiceError::AdminCannotBeRemoved);
        }
        let affected = bp_db::delete_blockparty_member(&mut *tx, group_id, &address).await?;
        if affected == 0 {
            return Err(BlockpartyServiceError::NotMember);
        }
        let outcome = self.commit_with_recompute(tx, group_id).await?;
        self.cache.remove_member(&address).await;
        self.announce(group_id, outcome).await;
        Ok(())
    }

    /// Non-admin members lose their confirmation and must re-confirm the new
    /// splits; authoring the edit confirms the admin.
    pub async fn update_splits(
        &self,
        group_id: Uuid,
        updates: &[(AddressId, i32)],
        token: Option<&str>,
    ) -> Result<(), BlockpartyServiceError> {
        self.require_admin_token(group_id, token).await?;

        // No total-sum check: only the changed subset arrives here.
        for (_, p) in updates {
            validate_percent_bp(*p)?;
        }

        let now = now_ms();
        let (mut tx, _) = self.begin_edit(group_id).await?;
        for (addr, pct) in updates {
            let affected = sqlx::query!(
                r#"UPDATE blockparty_member
                   SET "percentBp" = $3, "updatedAt" = $4
                   WHERE "groupId" = $1 AND address = $2"#,
                group_id,
                addr.as_str(),
                *pct,
                now,
            )
            .execute(&mut *tx)
            .await
            .map_err(|e| BlockpartyServiceError::Db(bp_db::DbError::Sqlx(e)))?
            .rows_affected();
            if affected == 0 {
                return Err(BlockpartyServiceError::NotMember);
            }
        }
        // Same TX, so splits never change without resetting confirmations.
        sqlx::query!(
            r#"UPDATE blockparty_member
               SET "confirmedAt" = NULL, "updatedAt" = $2
               WHERE "groupId" = $1 AND role <> 'admin'"#,
            group_id,
            now,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| BlockpartyServiceError::Db(bp_db::DbError::Sqlx(e)))?;
        // Stamped unconditionally so an admin row with a null confirmedAt
        // is covered too.
        sqlx::query!(
            r#"UPDATE blockparty_member
               SET "confirmedAt" = $2, "updatedAt" = $2
               WHERE "groupId" = $1 AND role = 'admin'"#,
            group_id,
            now,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| BlockpartyServiceError::Db(bp_db::DbError::Sqlx(e)))?;
        let outcome = self.commit_with_recompute(tx, group_id).await?;
        self.announce(group_id, outcome).await;
        Ok(())
    }

    /// Re-confirmation after a splits edit reset it, authenticated by the
    /// existing member token; mints no new token. `percent_bp` is the split
    /// the member was shown: only that one is confirmed.
    pub async fn confirm_as_member(
        &self,
        group_id: Uuid,
        address: &AddressId,
        percent_bp: i32,
        member_token: Option<&str>,
    ) -> Result<(), BlockpartyServiceError> {
        self.require_member_token(group_id, address, member_token)
            .await?;
        let mut tx = self.begin().await?;
        bp_db::lock_blockparty_group(&mut tx, group_id).await?;
        let member = bp_db::find_blockparty_member_in_group(&mut *tx, group_id, address)
            .await?
            .ok_or(BlockpartyServiceError::NotMember)?;
        if member.percent_bp != percent_bp {
            return Err(BlockpartyServiceError::SplitChanged);
        }
        if member.confirmed_at.is_some() {
            return Ok(()); // idempotent
        }
        let now = now_ms();
        // One TX with the status recompute: a crash between them would leave a
        // fully-confirmed party stuck in confirming, never routable.
        bp_db::update_blockparty_member_confirmed(
            &mut *tx,
            group_id,
            address,
            Some(now),
            member.member_token_hash.as_deref(),
            now,
        )
        .await?;
        let outcome = self.commit_with_recompute(tx, group_id).await?;
        self.announce(group_id, outcome).await;
        Ok(())
    }

    /// Draft to confirming, only once the splits are complete: every member
    /// at least the minimum split and the sum exactly the full cut.
    pub async fn transition_to_confirming(
        &self,
        group_id: Uuid,
        token: Option<&str>,
    ) -> Result<BlockpartyStatus, BlockpartyServiceError> {
        self.require_admin_token(group_id, token).await?;
        let mut tx = self.begin().await?;
        let group = bp_db::lock_blockparty_group(&mut tx, group_id)
            .await?
            .ok_or(BlockpartyServiceError::NotFound)?;
        let status = group.status;
        match status {
            BlockpartyStatus::Confirming | BlockpartyStatus::Ready => return Ok(status),
            BlockpartyStatus::Active | BlockpartyStatus::Dissolved => {
                return Err(BlockpartyServiceError::InvalidState)
            }
            BlockpartyStatus::Draft => {}
        }
        let members = bp_db::list_blockparty_members_for_group(&mut *tx, group_id).await?;
        if members.is_empty() {
            return Err(BlockpartyServiceError::NoMembers);
        }
        if !splits_are_complete(&members) {
            return Err(BlockpartyServiceError::InvalidSplitsSum);
        }
        leave_draft(&mut tx, &group, now_ms()).await?;
        let outcome = self.commit_with_recompute(tx, group_id).await?;
        self.announce(group_id, outcome).await;
        Ok(BlockpartyStatus::Confirming)
    }

    /// The email a member row stores for `address`, which must prove itself by
    /// a confirmed email or a signature ownership proof. The email comes from
    /// the binding, never from the client; a signature-only address stores "".
    async fn verified_email(&self, address: &AddressId) -> Result<String, BlockpartyServiceError> {
        match bp_db::find_address_verification(&self.payouts.pool, address).await? {
            Some(bp_db::AddressVerification::Email(email)) => Ok(email.to_ascii_lowercase()),
            Some(bp_db::AddressVerification::Signature) => Ok(String::new()),
            None => Err(BlockpartyServiceError::EmailNotVerified),
        }
    }

    /// Post-commit: the admin's routing cache, then the other processes.
    async fn announce(&self, group_id: Uuid, outcome: Option<RecomputeOutcome>) {
        let Some(outcome) = outcome else {
            return;
        };
        self.cache
            .set_admin_status(&outcome.admin_address, group_id, outcome.target)
            .await;
        self.notify_changed().await;
    }

    /// An active party must first be share-silent for
    /// `DISSOLVE_COOLDOWN_MS`, so no rented hashpower is in flight.
    pub async fn dissolve_group(
        &self,
        group_id: Uuid,
        token: Option<&str>,
    ) -> Result<(), BlockpartyServiceError> {
        self.require_admin_token(group_id, token).await?;
        let mut tx = self.begin().await?;
        let group = bp_db::lock_blockparty_group(&mut tx, group_id)
            .await?
            .filter(|g| g.status != BlockpartyStatus::Dissolved)
            .ok_or(BlockpartyServiceError::NotFound)?;
        if matches!(group.status, BlockpartyStatus::Active) {
            if let Some(last) = group.last_share_at {
                let now = now_ms();
                if now - last < DISSOLVE_COOLDOWN_MS {
                    return Err(BlockpartyServiceError::DissolveCooldown);
                }
            }
        }

        // Members go with the status flip in one TX: UNIQUE(address) would
        // otherwise lock them out of every later party, and the
        // custom-extranonce Solo check reads the same rows.
        let now = now_ms();
        bp_db::delete_blockparty_members_for_group(&mut *tx, group_id).await?;
        bp_db::delete_blockparty_join_link(&mut *tx, group_id).await?;
        bp_db::update_blockparty_group_dissolved(&mut *tx, group_id, now, now).await?;
        tx.commit().await.map_err(bp_db::DbError::from)?;
        self.cache
            .set_admin_status(&group.admin_address, group_id, BlockpartyStatus::Dissolved)
            .await;
        // Dissolve recomputes nothing, so `announce` has no outcome to carry.
        self.notify_changed().await;
        Ok(())
    }

    /// Returns the stored (trimmed, truncated) hint.
    pub async fn update_rental_hint(
        &self,
        group_id: Uuid,
        hint: Option<&str>,
        token: Option<&str>,
    ) -> Result<Option<String>, BlockpartyServiceError> {
        let _group = self.require_admin_token(group_id, token).await?;
        let cleaned: Option<String> = hint.and_then(|h| {
            let t = h.trim();
            if t.is_empty() {
                None
            } else {
                Some(t[..t.floor_char_boundary(64)].to_owned())
            }
        });
        bp_db::update_blockparty_group_rental_hint(
            &self.payouts.pool,
            group_id,
            cleaned.as_deref(),
            now_ms(),
        )
        .await?;
        Ok(cleaned)
    }

    /// Set or clear (`None`) the coinbase tag of the party's blocks. The front
    /// serves it from its own cache, so the change is announced.
    pub async fn update_coinbase_tag(
        &self,
        group_id: Uuid,
        tag: Option<bp_common::CoinbaseTag>,
        token: Option<&str>,
    ) -> Result<Option<bp_common::CoinbaseTag>, BlockpartyServiceError> {
        self.require_admin_token(group_id, token).await?;
        bp_db::update_blockparty_group_coinbase_tag(
            &self.payouts.pool,
            group_id,
            tag.as_ref().map(bp_common::CoinbaseTag::as_str),
            now_ms(),
        )
        .await?;
        self.notify_changed().await;
        Ok(tag)
    }

    // ─── Share / block hooks ───────────────────────────────────────

    /// Refreshes `lastShareAt` and promotes ready to active.
    pub async fn on_share_accepted(
        &self,
        admin_address: &AddressId,
    ) -> Result<(), BlockpartyServiceError> {
        let Some(entry) = self.cache.get_admin(admin_address).await else {
            return Ok(());
        };
        let routable =
            bp_db::activate_blockparty_group_on_share(&self.payouts.pool, entry.group_id, now_ms())
                .await?;
        if routable {
            self.cache
                .set_admin_status(admin_address, entry.group_id, BlockpartyStatus::Active)
                .await;
        }
        Ok(())
    }
}

type PartyTx = sqlx::Transaction<'static, sqlx::Postgres>;

/// Draft to confirming; nothing for a party past Draft. Every caller recomputes
/// the status next, whose side effects update the cache.
async fn leave_draft(
    conn: &mut sqlx::PgConnection,
    group: &BlockpartyGroupRow,
    now_ms: i64,
) -> Result<(), BlockpartyServiceError> {
    if group.status == BlockpartyStatus::Draft {
        bp_db::update_blockparty_group_status(conn, group.id, BlockpartyStatus::Confirming, now_ms)
            .await?;
    }
    Ok(())
}

// ─── Status recompute (TX-internal) ────────────────────────────────

/// What the post-commit side effects need from a recompute.
struct RecomputeOutcome {
    target: BlockpartyStatus,
    admin_address: AddressId,
}

/// Confirming becomes ready once all members are confirmed and the splits
/// are complete ([`splits_are_complete`]); other statuses are
/// untouched (`None`). Ready never falls back: nothing can unconfirm a member
/// of a party past Confirming, which is not editable. Runs in the caller's TX
/// so the status always matches the roster it was read from, and the confirm
/// paths stay atomic with their member write.
async fn recompute_status_in_tx(
    conn: &mut sqlx::PgConnection,
    group_id: Uuid,
    now_ms: i64,
) -> Result<Option<RecomputeOutcome>, BlockpartyServiceError> {
    let Some(group) = bp_db::find_blockparty_group(&mut *conn, group_id).await? else {
        return Ok(None);
    };
    let current = group.status;
    if current != BlockpartyStatus::Confirming {
        return Ok(None);
    }

    let members = bp_db::list_blockparty_members_for_group(&mut *conn, group_id).await?;
    let all_confirmed = !members.is_empty() && members.iter().all(|m| m.confirmed_at.is_some());
    // Routable only once the splits pay out exactly the miner cut: a short
    // sum would hand the rest to the pool output, an excess overpay.
    let target = if all_confirmed && splits_are_complete(&members) {
        BlockpartyStatus::Ready
    } else {
        BlockpartyStatus::Confirming
    };

    if current != target {
        bp_db::update_blockparty_group_status(&mut *conn, group_id, target, now_ms).await?;
    }

    Ok(Some(RecomputeOutcome {
        target,
        admin_address: group.admin_address,
    }))
}

// ─── Validators ────────────────────────────────────────────────────

fn validate_name(name: &str) -> Result<(), BlockpartyServiceError> {
    let trimmed = name.trim();
    if trimmed.len() < NAME_MIN_LEN || trimmed.len() > NAME_MAX_LEN {
        return Err(BlockpartyServiceError::InvalidName);
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(BlockpartyServiceError::InvalidName);
    }
    Ok(())
}

/// Every member's split at least [`MIN_PERCENT_BP`] (a joined member's 0 bp
/// placeholder is not a split yet) and the sum exactly [`TOTAL_PERCENT_BP`],
/// so the coinbase pays the miner cut out in full and no more.
fn splits_are_complete(members: &[BlockpartyMemberRow]) -> bool {
    members.iter().all(|m| m.percent_bp >= MIN_PERCENT_BP)
        && members.iter().map(|m| m.percent_bp).sum::<i32>() == TOTAL_PERCENT_BP
}

fn validate_percent_bp(bp: i32) -> Result<(), BlockpartyServiceError> {
    if !(MIN_PERCENT_BP..=MAX_PERCENT_BP).contains(&bp) {
        return Err(BlockpartyServiceError::InvalidPercent);
    }
    Ok(())
}

fn assert_editable(group: &BlockpartyGroupRow) -> Result<(), BlockpartyServiceError> {
    let status = group.status;
    if !status.is_editable() {
        return Err(BlockpartyServiceError::NotEditable);
    }
    Ok(())
}
