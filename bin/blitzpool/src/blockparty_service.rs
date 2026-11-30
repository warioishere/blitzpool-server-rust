// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared Blockparty service owner, like [`crate::group_service`]: the API and
//! the Stratum layer need the same handle so membership state and routing
//! cache stay coherent. Opt-in: without `[blockparty]` every surface falls back
//! to its Solo-equivalent default.

use std::sync::Arc;

use async_trait::async_trait;
use bp_blockparty_engine::{BlockpartyPayouts, BlockpartyService};
use bp_common::AddressId;
use bp_config::BlockpartyConfig;
use bp_pplns::max_coinbase_outputs;
use bp_share_hook::{MiningModeResult, SharedAcceptedShare, SharedAcceptedShareSink};
use thiserror::Error;
use tracing::{info, warn};

use crate::group_service::SharedGroupService;

#[derive(Debug, Error)]
pub(crate) enum BlockpartySpawnError {
    #[error("blockparty cache rebuild failed: {0}")]
    Rebuild(#[from] bp_blockparty_engine::BlockpartyServiceError),
}

pub(crate) struct SharedBlockparty {
    pub(crate) service: Arc<BlockpartyService>,
    /// Membership reader — handed to `GroupService::set_blockparty_reader`
    /// so the PPLNS-group side rejects addresses already in a Blockparty.
    pub(crate) membership_reader: Arc<dyn bp_group_mgmt_engine::BlockpartyMembershipReader>,
}

/// The cache-carrying Blockparty service over `payouts`, for the roles in
/// [`crate::membership::Membership`]. The member ceiling is what the
/// Blockparty stream's fixed reservation fits, from the same
/// [`max_coinbase_outputs`] Group-Solo derives its ceiling with.
pub(crate) async fn spawn(
    bp_cfg: &BlockpartyConfig,
    payouts: &BlockpartyPayouts,
    group_service: &SharedGroupService,
) -> Result<SharedBlockparty, BlockpartySpawnError> {
    // PplnsGroup membership cache is the cross-mode collision check
    // source of truth — share the same handle the GroupService owns.
    let pplns_cache = group_service.service.address_cache();

    let max_members = max_coinbase_outputs(bp_cfg.coinbase_weight_budget);
    info!(
        coinbase_weight_budget = bp_cfg.coinbase_weight_budget,
        max_members, "blockparty: member ceiling derived from the blockparty coinbase budget"
    );

    info!("blockparty: loading routing cache");
    let concrete =
        Arc::new(BlockpartyService::load(payouts.clone(), pplns_cache, max_members).await?);
    info!("blockparty: routing cache warm");
    // Stash the routing cache as a membership reader for the
    // GroupService bidirectional collision check.
    let membership_reader: Arc<dyn bp_group_mgmt_engine::BlockpartyMembershipReader> =
        Arc::new(concrete.cache());

    Ok(SharedBlockparty {
        service: concrete,
        membership_reader,
    })
}

/// Calls `on_share_accepted` for every Blockparty share: the first promotes
/// READY → ACTIVE, later ones refresh `lastShareAt` (the dissolve-cooldown
/// gate). Reads the producer-stamped `share.mode`, so it needs no mode gate.
/// Front only: it reads the admin from the routing cache.
pub(crate) struct BlockpartyAcceptedShareSink {
    service: Arc<BlockpartyService>,
}

impl BlockpartyAcceptedShareSink {
    pub(crate) fn new(service: Arc<BlockpartyService>) -> Self {
        Self { service }
    }
}

#[async_trait]
impl SharedAcceptedShareSink for BlockpartyAcceptedShareSink {
    async fn record_accepted(&self, share: SharedAcceptedShare<'_>) {
        let MiningModeResult::Blockparty(_) = share.mode else {
            return;
        };
        let Ok(addr) = AddressId::new(share.address.to_string()) else {
            return;
        };
        if let Err(err) = self.service.on_share_accepted(&addr).await {
            warn!(
                %err,
                address = share.address,
                "BlockpartyAcceptedShareSink: on_share_accepted failed"
            );
        }
    }
}
