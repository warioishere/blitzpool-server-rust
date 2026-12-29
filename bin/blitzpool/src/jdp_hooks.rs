// SPDX-License-Identifier: AGPL-3.0-or-later

//! Production JDP hooks. [`ProductionJdpAllocateResolver`] gives ext 0x0003
//! empty token outputs, and the base protocol one 0-sat output only for a Solo
//! miner who is exactly that output; [`ProductionJdpBlockSink`] books a pushed
//! block only if its header proves work against the pool's target.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use bitcoin::block::Header;
use bitcoin::blockdata::transaction::Transaction;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::Network as BitcoinNetwork;
use bp_common::{AddressId, StreamKind};
use bp_stratum_v2::jdp::client::{AllocateTokenContext, DeclarationRef};
use bp_stratum_v2::jdp::dynamic_outputs::{designated_output_blob, CandidateBacking};
use bp_stratum_v2::jdp::tx_validation::DeclaredTxs;
use bp_stratum_v2::jdp_server::{
    AllocateOutcome, ChainTipProvider, DeclaredJobValidator, JdpAllocateResolver,
    JdpFoundBlockSink, JdpServerHooks, PayoutDistributionSource, TemplateTxProvider,
};
use bp_template_distribution::{TdpHandle, TemplateTxCache};
use tracing::{debug, info, warn};

use crate::block_sink::FoundBlockRecord;
use crate::payout_resolver::ProductionPayoutResolver;

/// Build the production `JdpServerHooks`. A pushed solution is propagated by
/// `job_validator` and booked by the block sink.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_jdp_hooks(
    tdp: TdpHandle,
    payout_resolver: Arc<ProductionPayoutResolver>,
    template_tx_cache: Arc<TemplateTxCache>,
    network: BitcoinNetwork,
    ledger_booker: Arc<crate::block_sink::TdpBlockSubmissionSink>,
    distribution_source: Arc<dyn PayoutDistributionSource>,
    settle: crate::settlement::SettlementSignal,
    job_validator: Option<Arc<dyn DeclaredJobValidator>>,
    admission: Arc<dyn bp_share_hook::MinerAdmission>,
) -> JdpServerHooks {
    let block_sink: Arc<dyn JdpFoundBlockSink> = Arc::new(ProductionJdpBlockSink {
        booker: ledger_booker,
        chain: Arc::new(tdp.clone()),
        booked: StdMutex::new(VecDeque::new()),
        network,
        settle,
    });
    JdpServerHooks {
        allocate_resolver: Arc::new(ProductionJdpAllocateResolver {
            payout_resolver: payout_resolver as Arc<dyn bp_mining_job::PayoutResolver>,
            chain: Arc::new(tdp.clone()),
            network,
            admission,
        }),
        template_tx_provider: Arc::new(TdpTemplateTxProvider {
            cache: template_tx_cache,
        }),
        chain_tip: Arc::new(TdpChainTipProvider { tdp }),
        found_block_sink: block_sink,
        distribution_source,
        job_validator,
    }
}

// ─── 1. ProductionJdpAllocateResolver ────────────────────────────

/// Answers `AllocateMiningJobToken` from the mining paths' payout resolver, so
/// every payout guard applies here too. Resolving writes the PPLNS settlement
/// snapshot, so the reward must be [`ChainView::reference_revenue`], never an
/// estimate.
pub(crate) struct ProductionJdpAllocateResolver {
    payout_resolver: Arc<dyn bp_mining_job::PayoutResolver>,
    chain: Arc<dyn ChainView>,
    network: BitcoinNetwork,
    admission: Arc<dyn bp_share_hook::MinerAdmission>,
}

#[async_trait]
impl JdpAllocateResolver for ProductionJdpAllocateResolver {
    async fn resolve_allocate_context(
        &self,
        user_identifier: &str,
        payout_distribution_negotiated: bool,
    ) -> AllocateOutcome {
        // An address of this network, as the Stratum ports require: SV2 refuses
        // any other at channel open, so its token could never bind to a job.
        let Some((miner_address, _worker)) =
            bp_mining_job::parse_miner_identity(self.network, user_identifier)
        else {
            return AllocateOutcome::Ignored;
        };

        // Before either protocol: an address the Stratum ports refuse gets no
        // token either (e.g. the admin of a Blockparty that is not Ready,
        // which still resolves as Solo).
        if let Some(refusal) = self.admission.refusal(miner_address.as_str()).await {
            warn!(
                user_identifier,
                reason = refusal.code(),
                "JDP allocate: address refused"
            );
            return AllocateOutcome::Refused {
                reason: refusal.message(),
            };
        }

        // ext 0x0003/Negotiation: `coinbase_tx_outputs` must be empty.
        if payout_distribution_negotiated {
            return AllocateOutcome::Granted(AllocateTokenContext {
                miner_address,
                coinbase_outputs: Vec::new(),
            });
        }

        // SV2 JDP/AllocateMiningJobToken.Success. Gate 1: Solo only (the mining
        // side refuses others, fatally for a JDC), checked before resolving so a
        // refused allocate cannot rewrite the PPLNS snapshot. Unknown is served;
        // `match`, not `!= Solo`, so a new stream kind is classified deliberately.
        let servable = match bp_mining_job::PayoutResolver::resolve_stream_known(
            &*self.payout_resolver,
            &miner_address,
        ) {
            Some(StreamKind::Solo) => true,
            Some(StreamKind::Pplns | StreamKind::GroupSolo | StreamKind::Blockparty) => false,
            None => {
                debug!(
                    user_identifier,
                    "JDP allocate: no mining session for this address yet, so its mode is \
                     unknown — serving the base-protocol token on the strength of the mining \
                     side's Solo gate, which by then has a session to read"
                );
                true
            }
        };
        if !servable {
            warn!(
                user_identifier,
                "JDP allocate: base protocol is Solo-only (a shared window needs every payout \
                 slot pinned, and SV2 JDP/AllocateMiningJobToken.Success expresses one output) — refusing the token rather than \
                 issuing one every SetCustomMiningJob would be refused with; use ext 0x0003"
            );
            return AllocateOutcome::Refused {
                reason: "base-protocol JDP is served on the Solo stream only",
            };
        }

        // Gate 2: the payout must be exactly this miner, the one shape the
        // base protocol's single designated output can enforce.
        let Some(reward_sats) = self.chain.reference_revenue() else {
            warn!(
                user_identifier,
                "JDP allocate: no template yet, so no revenue to resolve the payout list at — \
                 refusing rather than resolving against a guess (the pool is serving no jobs \
                 either way; the JDC's reconnect will get a token)"
            );
            return AllocateOutcome::Refused {
                reason: "no template yet — nothing to resolve a payout list against",
            };
        };
        let payouts = bp_mining_job::PayoutResolver::resolve_payouts(
            &*self.payout_resolver,
            &miner_address,
            reward_sats,
        )
        .await;

        match payouts.entries.as_slice() {
            // `ResolvedPayouts::none()`: the "serve no job" verdict.
            [] => {
                warn!(
                    user_identifier,
                    "JDP allocate: the resolver produced no payout list at all — that is its \
                     `serving NO JOB` verdict, not a payout shape. Refusing rather than \
                     designating nobody; the cause is the failed distribution build logged \
                     above, and the JDC's reconnect gets a token once it succeeds"
                );
                return AllocateOutcome::Refused {
                    reason: "no payout list for this miner — the pool is serving it no job",
                };
            }
            // Only checkable shape: shorting the output shorts the miner itself.
            [only] if only.address == miner_address.as_str() => {}
            // Another payee: a second connection of this address registered it
            // on a PPLNS port after Gate 1 read the gate. Only "script paid" is
            // checkable, so 1 sat would pass.
            [only] => {
                warn!(
                    user_identifier,
                    routed_to = %only.address,
                    "JDP allocate: this miner's block is routed to another payee, which the base \
                     protocol cannot enforce (the JDC would satisfy the designated output with \
                     1 sat) — refusing the token; use ext 0x0003"
                );
                return AllocateOutcome::Refused {
                    reason: "base-protocol JDP cannot enforce a payout routed away from the miner",
                };
            }
            // A split: every payee but the designated one would get 0.
            entries @ [_, _, ..] => {
                warn!(
                    user_identifier,
                    payees = entries.len(),
                    "JDP allocate: base-protocol JDC whose payout needs more than one output — \
                     refusing the token (SV2 JDP/AllocateMiningJobToken.Success designates exactly one; use ext 0x0003)"
                );
                return AllocateOutcome::Refused {
                    reason: "base-protocol JDP cannot express this miner's payout split",
                };
            }
        };

        // The designated output is the miner's own address, 0 sats per SV2
        // JDP/AllocateMiningJobToken.Success.
        let script = bp_mining_job::address_to_script(self.network, miner_address.as_str())
            .expect("parse_miner_identity checked the address against this network");
        AllocateOutcome::Granted(AllocateTokenContext {
            miner_address,
            coinbase_outputs: designated_output_blob(&script),
        })
    }
}

// ─── 2. TdpTemplateTxProvider ────────────────────────────────────

/// Resolves declared wtxids against the newest template's transactions.
/// Anything missing the JDC sends via `ProvideMissingTransactions`.
pub(crate) struct TdpTemplateTxProvider {
    cache: Arc<TemplateTxCache>,
}

impl TemplateTxProvider for TdpTemplateTxProvider {
    fn declared_txs(&self, wtxid_list: &[[u8; 32]]) -> DeclaredTxs {
        self.cache
            .with_current_template_txs(|txs| DeclaredTxs::against_template(wtxid_list, txs))
    }
}

// ─── 3. TdpChainTipProvider ───────────────────────────────────────

pub(crate) struct TdpChainTipProvider {
    tdp: TdpHandle,
}

#[async_trait]
impl ChainTipProvider for TdpChainTipProvider {
    async fn current_prev_hash(&self) -> Option<[u8; 32]> {
        self.tdp
            .current_snapshot()
            .set_new_prev_hash
            .map(|s| s.prev_hash)
    }

    async fn current_target(&self) -> Option<[u8; 32]> {
        self.tdp
            .current_snapshot()
            .set_new_prev_hash
            .map(|s| s.target)
    }
}

// ─── 4. ProductionJdpBlockSink ───────────────────────────────────

/// What the pool's own node says the next block must satisfy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainDemands {
    pub prev_hash: [u8; 32],
    /// Network target from `SetNewPrevHash`; an SV2 U256, so **little-endian**.
    pub target: [u8; 32],
}

/// Why a pushed solution may not be booked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotEvidence {
    NoChainView,
    /// Built on another tip, so the matched declared job is not the one solved.
    WrongTip,
    InsufficientWork,
}

/// Only evidence may reach the payout ledger: a header on the pool's tip that
/// meets the target the pool's OWN node published, never the sender's `n_bits`.
pub(crate) fn solution_is_evidence(
    header: &Header,
    demands: Option<ChainDemands>,
) -> Result<(), NotEvidence> {
    let Some(demands) = demands else {
        return Err(NotEvidence::NoChainView);
    };
    if header.prev_blockhash.to_byte_array() != demands.prev_hash {
        return Err(NotEvidence::WrongTip);
    }
    // Both operands are little-endian; reversing either rejects every real block.
    if !bp_share::Target::from_le_bytes(demands.target)
        .is_met_by_le(&header.block_hash().to_byte_array())
    {
        return Err(NotEvidence::InsufficientWork);
    }
    Ok(())
}

/// The pool's view of what the next block must satisfy.
pub(crate) trait ChainView: Send + Sync {
    fn demands(&self) -> Option<ChainDemands>;

    /// The current template's `coinbase_tx_value_remaining`; `None` before the
    /// first template. Callers must NOT substitute an estimate.
    fn reference_revenue(&self) -> Option<u64>;
}

impl ChainView for TdpHandle {
    fn demands(&self) -> Option<ChainDemands> {
        let prev = self.current_snapshot().set_new_prev_hash?;
        Some(ChainDemands {
            prev_hash: prev.prev_hash,
            target: prev.target,
        })
    }

    fn reference_revenue(&self) -> Option<u64> {
        Some(
            self.current_snapshot()
                .new_template
                .as_ref()?
                .coinbase_tx_value_remaining,
        )
    }
}

/// Books a block the pool did not build the coinbase for. On `false` nothing
/// was written and the caller must not mark the block handled, or the JDC's
/// retry is dropped as a duplicate.
#[async_trait]
pub(crate) trait DeclaredBlockBooker: Send + Sync {
    /// Books what `actual_coinbase`, the block's own coinbase, paid, in the
    /// mode the proven distribution was built for.
    async fn book(
        &self,
        record: FoundBlockRecord,
        mode: bp_mining_mode::MiningModeResult,
        payouts_fingerprint: [u8; 32],
        actual_coinbase: bp_coinbase_snapshot::ActualCoinbase,
    ) -> bool;

    /// Record a block the pool CANNOT book: `blocks_entity` row and
    /// notification only, ledger untouched.
    async fn record_unbookable(&self, record: FoundBlockRecord) -> bool;
}

#[async_trait]
impl DeclaredBlockBooker for crate::block_sink::TdpBlockSubmissionSink {
    async fn book(
        &self,
        record: FoundBlockRecord,
        mode: bp_mining_mode::MiningModeResult,
        payouts_fingerprint: [u8; 32],
        actual_coinbase: bp_coinbase_snapshot::ActualCoinbase,
    ) -> bool {
        self.book_declared_block_found(
            record,
            mode,
            actual_coinbase.total_value_sats,
            payouts_fingerprint,
            Some(actual_coinbase),
        )
        .await
    }

    async fn record_unbookable(&self, record: FoundBlockRecord) -> bool {
        self.record_declared_block_without_booking(record).await
    }
}

/// The pool's end of a JDC-found block: identify it from its declaration and
/// book it. Propagation is the job validator's, ahead of this.
pub(crate) struct ProductionJdpBlockSink {
    booker: Arc<dyn DeclaredBlockBooker>,
    /// Booking is checked against this, never against what the JDC sent.
    chain: Arc<dyn ChainView>,
    /// Recently booked hashes, so a re-sent solution is not booked twice.
    booked: StdMutex<VecDeque<[u8; 32]>>,
    network: BitcoinNetwork,
    /// ext 0x0003/Implementation Notes settlement hook, filled in by `jdp::spawn`.
    settle: crate::settlement::SettlementSignal,
}

/// How many recently-booked block hashes are remembered for the repeat check.
const BOOKED_MEMORY: usize = 16;

impl ProductionJdpBlockSink {
    /// Read-only on purpose; see [`Self::remember_booked`].
    fn already_booked(&self, hash: &[u8; 32]) -> bool {
        self.booked
            .lock()
            .expect("booked-hash mutex")
            .contains(hash)
    }

    /// Call only after the booking reached the ledger: if it failed, the JDC's
    /// re-send is the only chance left to write it.
    fn remember_booked(&self, hash: [u8; 32]) {
        let mut booked = self.booked.lock().expect("booked-hash mutex");
        if booked.contains(&hash) {
            return;
        }
        booked.push_back(hash);
        while booked.len() > BOOKED_MEMORY {
            booked.pop_front();
        }
    }

    /// `WrongTip` also passes when the pool's node already holds this block as
    /// its tip, the ordinary case once the block has propagated.
    fn block_is_proven(
        &self,
        header: &Header,
        demands_on_arrival: Option<ChainDemands>,
    ) -> Result<(), NotEvidence> {
        match solution_is_evidence(header, demands_on_arrival) {
            Err(NotEvidence::WrongTip) => {
                let our_tip = self.chain.demands().map(|d| d.prev_hash);
                if our_tip == Some(header.block_hash().to_byte_array()) {
                    return Ok(());
                }
                Err(NotEvidence::WrongTip)
            }
            other => other,
        }
    }

    /// Book a proven solution. Settling republishes from the LIVE ledger, so a
    /// `Bookable` block is settled by the confirmation watcher after the apply;
    /// only [`CandidateBacking::UnbookableDistribution`] settles here. Both stay
    /// behind [`Self::block_is_proven`], or any JDC could invalidate distributions.
    async fn settle_and_book(
        &self,
        backing: CandidateBacking,
        miner_address: &AddressId,
        declaration: DeclarationRef,
        header: &Header,
        coinbase: &Transaction,
        demands_on_arrival: Option<ChainDemands>,
    ) {
        if let Err(reason) = self.block_is_proven(header, demands_on_arrival) {
            // Either a false claim, or the pool matched an older declaration on
            // this tip (`PushSolution` carries no token) and got the merkle wrong.
            warn!(
                miner = miner_address.as_str(),
                ?reason,
                "JDP block-found: neither settled nor booked. Either the pushed solution is a \
                 claim the client cannot back, OR the pool matched it to the wrong declaration \
                 (PushSolution carries no token; several declarations share a tip). Check \
                 whether a block at this height exists on-chain before blaming the JDC."
            );
            return;
        }
        let hash = header.block_hash();
        if self.already_booked(&hash.to_byte_array()) {
            info!(
                miner = miner_address.as_str(),
                block_hash = %hash,
                "JDP block-found: already handled; ignoring the repeat"
            );
            return;
        }
        // ext 0x0003/Implementation Notes; `Bookable` is settled by the watcher.
        if backing.settles_here() {
            self.settle.settle().await;
        }
        let booking = match backing {
            CandidateBacking::Bookable(booking) => booking,
            // Still the pool's block: record it so it shows in API and UI.
            CandidateBacking::UnbookableDistribution { distribution_id } => {
                let recorded = self
                    .booker
                    .record_unbookable(FoundBlockRecord {
                        miner_address: miner_address.as_str().to_string(),
                        session_id: declaration_session_id(declaration.jdp_session_id),
                        block_hash: hash.to_string(),
                        block_data: serialize_hex(header),
                    })
                    .await;
                if recorded {
                    self.remember_booked(hash.to_byte_array());
                }
                warn!(
                    miner = miner_address.as_str(),
                    block_hash = %hash,
                    distribution_id,
                    recorded,
                    "JDP block-found: recorded WITHOUT a ledger entry — the distribution's \
                     settlement snapshot never landed, so `claim − paid` cannot be computed. \
                     The miners were paid by the coinbase; the pool's ledger is short one \
                     reconciliation."
                );
                return;
            }
            // The mining side already records it; a second insert would duplicate.
            CandidateBacking::BaseProtocol => return,
        };
        // Book what the block's own coinbase ACTUALLY pays, never the intent.
        let actual = bp_coinbase_snapshot::ActualCoinbase::from_coinbase(coinbase, self.network);
        let booked = self
            .booker
            .book(
                FoundBlockRecord {
                    miner_address: miner_address.as_str().to_string(),
                    session_id: declaration_session_id(declaration.jdp_session_id),
                    block_hash: hash.to_string(),
                    block_data: serialize_hex(header),
                },
                booking.mode,
                booking.payouts_fingerprint,
                actual,
            )
            .await;
        if booked {
            self.remember_booked(hash.to_byte_array());
        } else {
            warn!(
                miner = miner_address.as_str(),
                block_hash = %hash,
                "JDP block-found: the booking wrote nothing — leaving the block un-recorded so a \
                 re-sent solution can still book it"
            );
        }
    }
}

#[async_trait]
impl JdpFoundBlockSink for ProductionJdpBlockSink {
    async fn book_found_block(
        &self,
        miner_address: AddressId,
        declaration: DeclarationRef,
        backing: CandidateBacking,
        coinbase: Transaction,
        header: Header,
    ) {
        info!(
            miner = miner_address.as_str(),
            token = ?declaration.new_token,
            session = %declaration_session_id(declaration.jdp_session_id),
            block_hash = %header.block_hash(),
            ?backing,
            "JDP found block received"
        );
        log_booking_status(&miner_address, backing);

        // A base-protocol block is the mining side's to record; proving it here
        // would be work for nothing.
        if !backing.paid_a_published_distribution() {
            return;
        }
        // The node may already hold this block as its tip by now;
        // `block_is_proven` accepts that.
        let demands_on_arrival = self.chain.demands();
        self.settle_and_book(
            backing,
            &miner_address,
            declaration,
            &header,
            &coinbase,
            demands_on_arrival,
        )
        .await;
    }
}

/// `blocks_entity."sessionId"` (`varchar(8)`) for a JDP block: the connection
/// id, never the token, because `sessionId` is public.
fn declaration_session_id(jdp_session_id: u32) -> String {
    format!("{jdp_session_id:08x}")
}

/// Log whether a JDC-found block is bookable (ext 0x0003/Output Verification).
fn log_booking_status(miner_address: &AddressId, backing: CandidateBacking) {
    match backing {
        CandidateBacking::Bookable(b) => info!(
            miner = miner_address.as_str(),
            distribution_id = b.distribution_id,
            reference_reward_sats = b.reference_reward_sats,
            fingerprint = %hex::encode(b.payouts_fingerprint),
            "JDP block-found: coinbase validated against a published payout distribution"
        ),
        CandidateBacking::UnbookableDistribution { distribution_id } => warn!(
            miner = miner_address.as_str(),
            distribution_id,
            "JDP block-found: coinbase pays a published distribution whose settlement \
             snapshot never landed — the distribution IS settled, the block is NOT booked"
        ),
        CandidateBacking::BaseProtocol => warn!(
            miner = miner_address.as_str(),
            "JDP block-found: base-protocol declaration — no published distribution behind \
             this coinbase, so nothing to settle and nothing to book"
        ),
    }
}

#[cfg(test)]
mod session_id_for_blocks_entity {
    use super::*;

    /// Always eight characters, the width of `blocks_entity."sessionId"`.
    #[test]
    fn a_session_id_is_always_eight_characters() {
        for id in [0u32, 1, 0xFFFF, u32::MAX, 0x1234_5678] {
            let s = declaration_session_id(id);
            assert_eq!(s.len(), 8, "session id {s:?} for id {id}");
            assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    /// Matches the `jdp-{session_id:08x}` the connection logs.
    #[test]
    fn a_session_id_joins_a_found_block_to_its_connection_log() {
        let id = 0x0000_002au32;
        assert_eq!(
            format!("jdp-{}", declaration_session_id(id)),
            format!("jdp-{id:08x}"),
            "the durable row and the connection log must name the same session"
        );
    }

    #[test]
    fn distinct_sessions_get_distinct_ids() {
        assert_ne!(declaration_session_id(1), declaration_session_id(2));
    }
}

#[cfg(test)]
mod base_allocate_tests {
    //! Base-protocol allocate (SV2 JDP/AllocateMiningJobToken.Success): who
    //! gets a token, and what is designated.
    use super::*;

    const MINER: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    const OTHER: &str = "bcrt1qvs8k07ggszru23v9p42vpg4jxts9y2k8kkujja";

    /// Deliberately not a round subsidy, so it cannot match a code constant.
    const TEMPLATE_REVENUE: u64 = 316_042_137;

    use bp_mining_job::PayoutEntry;

    /// A fixed payout list that records the reward it was asked at.
    struct FixedPayouts {
        entries: Vec<PayoutEntry>,
        asked_at: StdMutex<Vec<u64>>,
        /// Explicit: the trait default is `Pplns`, which the base path refuses.
        stream: StreamKind,
        /// `false`: the JDC allocated before its mining channel opened.
        mode_known: bool,
    }

    #[async_trait]
    impl bp_mining_job::PayoutResolver for FixedPayouts {
        async fn resolve_payouts(
            &self,
            _miner_address: &AddressId,
            reward_sats: u64,
        ) -> bp_mining_job::ResolvedPayouts {
            self.asked_at.lock().unwrap().push(reward_sats);
            bp_mining_job::ResolvedPayouts::unsnapshotted(self.entries.clone())
        }

        fn resolve_stream(&self, _miner_address: &AddressId) -> StreamKind {
            self.stream
        }

        fn resolve_stream_known(&self, _miner_address: &AddressId) -> Option<StreamKind> {
            self.mode_known.then_some(self.stream)
        }
    }

    /// Stands in for the TDP snapshot; `None` is the pre-first-template state.
    struct TemplateAt(Option<u64>);
    impl ChainView for TemplateAt {
        fn demands(&self) -> Option<ChainDemands> {
            // Never asked on the allocate path.
            None
        }
        fn reference_revenue(&self) -> Option<u64> {
            self.0
        }
    }

    /// A Solo resolver on a pool that has a template.
    fn pays(entries: &[(&str, u64)]) -> ProductionJdpAllocateResolver {
        resolver_with(entries, Some(TEMPLATE_REVENUE)).0
    }

    /// The same, plus the handle on what the resolver was asked.
    fn resolver_with(
        entries: &[(&str, u64)],
        revenue: Option<u64>,
    ) -> (ProductionJdpAllocateResolver, Arc<FixedPayouts>) {
        resolver_on(entries, revenue, StreamKind::Solo)
    }

    fn resolver_on(
        entries: &[(&str, u64)],
        revenue: Option<u64>,
        stream: StreamKind,
    ) -> (ProductionJdpAllocateResolver, Arc<FixedPayouts>) {
        resolver_on_known(entries, revenue, stream, true)
    }

    fn resolver_on_known(
        entries: &[(&str, u64)],
        revenue: Option<u64>,
        stream: StreamKind,
        mode_known: bool,
    ) -> (ProductionJdpAllocateResolver, Arc<FixedPayouts>) {
        let payouts = Arc::new(FixedPayouts {
            entries: entries
                .iter()
                .map(|(a, s)| PayoutEntry {
                    address: a.to_string(),
                    sats: *s,
                })
                .collect(),
            asked_at: StdMutex::new(Vec::new()),
            stream,
            mode_known,
        });
        (
            ProductionJdpAllocateResolver {
                payout_resolver: payouts.clone(),
                chain: Arc::new(TemplateAt(revenue)),
                network: BitcoinNetwork::Regtest,
                admission: Arc::new(bp_share_hook::NoOpSink),
            },
            payouts,
        )
    }

    fn granted(outcome: AllocateOutcome) -> AllocateTokenContext {
        match outcome {
            AllocateOutcome::Granted(ctx) => ctx,
            AllocateOutcome::Refused { reason } => panic!("refused: {reason}"),
            AllocateOutcome::Ignored => panic!("ignored"),
        }
    }

    fn designated_script(ctx: &AllocateTokenContext) -> bitcoin::ScriptBuf {
        let outputs: Vec<bitcoin::TxOut> =
            bitcoin::consensus::deserialize(&ctx.coinbase_outputs).expect("outputs must decode");
        assert_eq!(
            outputs.len(),
            1,
            "SV2 JDP/AllocateMiningJobToken.Success designates exactly ONE output"
        );
        assert_eq!(
            outputs[0].value,
            bitcoin::Amount::ZERO,
            "SV2 JDP/AllocateMiningJobToken.Success: the designated output goes out with a 0 amount — a conformant \
             JD-client overwrites it with its own template revenue, and any OTHER \
             valued output would then push the coinbase past what the block pays"
        );
        outputs[0].script_pubkey.clone()
    }

    /// A token only for an address of the pool's network, with 0x0003 as
    /// without: SV2 refuses any other at channel open, so its token could
    /// never bind to a job.
    #[tokio::test]
    async fn an_address_of_another_network_gets_no_token() {
        let resolver = pays(&[(MINER, TEMPLATE_REVENUE)]);
        for negotiated in [true, false] {
            granted(resolver.resolve_allocate_context(MINER, negotiated).await);
            let mainnet = resolver
                .resolve_allocate_context("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", negotiated)
                .await;
            assert!(
                matches!(mainnet, AllocateOutcome::Ignored),
                "negotiated = {negotiated}: a mainnet address on regtest must get no token"
            );
        }
    }

    /// Refuses every address, as admission does for an unready party's admin.
    struct RefuseAll;
    #[async_trait::async_trait]
    impl bp_share_hook::MinerAdmission for RefuseAll {
        async fn refusal(&self, _: &str) -> Option<bp_share_hook::AdmissionRefusal> {
            Some(bp_share_hook::AdmissionRefusal::BlockpartyNotReady)
        }
    }

    /// An address admission refuses gets no token in either protocol, even
    /// when it resolves as Solo and its payout is exactly itself.
    #[tokio::test]
    async fn an_unadmitted_address_gets_no_token_in_either_protocol() {
        for negotiated in [false, true] {
            let mut resolver = pays(&[(MINER, 312_500_000)]);
            assert!(
                matches!(
                    resolver.resolve_allocate_context(MINER, negotiated).await,
                    AllocateOutcome::Granted(_)
                ),
                "precondition: admitted, it gets a token (negotiated={negotiated})"
            );
            resolver.admission = Arc::new(RefuseAll);
            assert!(
                matches!(
                    resolver.resolve_allocate_context(MINER, negotiated).await,
                    AllocateOutcome::Refused { .. }
                ),
                "negotiated={negotiated}"
            );
        }
    }

    /// One payee, the miner: designated at 0 sats.
    #[tokio::test]
    async fn a_single_payee_is_designated_at_zero_sats() {
        let ctx = granted(
            pays(&[(MINER, 312_500_000)])
                .resolve_allocate_context(MINER, false)
                .await,
        );
        assert_eq!(ctx.miner_address.as_str(), MINER);
        assert_eq!(
            designated_script(&ctx),
            bp_mining_job::address_to_script(BitcoinNetwork::Regtest, MINER).unwrap()
        );
    }

    /// MONEY: a block routed AWAY from the miner (its address moved to a PPLNS
    /// port by another connection after Gate 1) is refused: the designated
    /// output is only checked as paid, so the JDC could pay it 1 sat and keep
    /// the block.
    #[tokio::test]
    async fn a_block_routed_away_from_the_miner_is_refused_on_the_base_protocol() {
        let outcome = pays(&[(OTHER, 312_500_000)])
            .resolve_allocate_context(MINER, false)
            .await;
        assert!(
            matches!(outcome, AllocateOutcome::Refused { .. }),
            "a payout routed away from the miner must refuse the token, not designate a \
             script the JDC can satisfy with 1 sat"
        );
    }

    /// Negative control for the above: the same shape is served when the payee
    /// IS the miner.
    #[tokio::test]
    async fn the_same_single_payee_shape_is_served_when_it_is_the_miner() {
        let ctx = granted(
            pays(&[(MINER, 312_500_000)])
                .resolve_allocate_context(MINER, false)
                .await,
        );
        assert_eq!(
            designated_script(&ctx),
            bp_mining_job::address_to_script(BitcoinNetwork::Regtest, MINER).unwrap()
        );
    }

    /// ext 0x0003 serves the routed payout (ext 0x0003/Output Verification enforces it).
    #[tokio::test]
    async fn a_negotiated_session_still_serves_a_routed_payout() {
        let ctx = granted(
            pays(&[(OTHER, 312_500_000)])
                .resolve_allocate_context(MINER, true)
                .await,
        );
        assert!(ctx.coinbase_outputs.is_empty());
    }

    /// A split cannot be expressed in one output, so it is refused.
    #[tokio::test]
    async fn a_split_payout_is_refused_rather_than_silently_dropped() {
        let outcome = pays(&[(OTHER, 3_125_000), (MINER, 309_375_000)])
            .resolve_allocate_context(MINER, false)
            .await;
        assert!(
            matches!(outcome, AllocateOutcome::Refused { .. }),
            "a two-payee split must be refused, not truncated to one output"
        );
    }

    /// An empty list is refused with its own reason, distinct from a split.
    #[tokio::test]
    async fn an_empty_payout_list_is_refused_as_an_absent_list_not_as_a_split() {
        let AllocateOutcome::Refused { reason: absent } =
            pays(&[]).resolve_allocate_context(MINER, false).await
        else {
            panic!("an empty payout list must be refused");
        };
        let AllocateOutcome::Refused { reason: split } =
            pays(&[(OTHER, 3_125_000), (MINER, 309_375_000)])
                .resolve_allocate_context(MINER, false)
                .await
        else {
            panic!("a two-payee split must be refused");
        };

        assert_eq!(
            absent, "no payout list for this miner — the pool is serving it no job",
            "an absent list has to be named as one"
        );
        assert_eq!(
            split, "base-protocol JDP cannot express this miner's payout split",
            "a real split still has to be named a split"
        );
        assert_ne!(
            absent, split,
            "\"no list at all\" and \"too many payees\" are opposite causes and must not \
             share a verdict text"
        );
    }

    /// ext 0x0003/Negotiation: empty outputs, served on any split.
    #[tokio::test]
    async fn a_negotiated_session_gets_no_outputs_and_is_served_on_any_split() {
        let ctx = granted(
            pays(&[(OTHER, 3_125_000), (MINER, 309_375_000)])
                .resolve_allocate_context(MINER, true)
                .await,
        );
        assert!(
            ctx.coinbase_outputs.is_empty(),
            "ext 0x0003/Negotiation requires empty coinbase_tx_outputs when 0x0003 is negotiated"
        );
    }

    /// A non-address identifier is ignored, not refused (refusing closes the
    /// connection). Only shape is checked, hence the over-long string.
    #[tokio::test]
    async fn an_unparseable_identifier_is_ignored_not_refused() {
        let outcome = pays(&[(MINER, 1)])
            .resolve_allocate_context(&"x".repeat(200), false)
            .await;
        assert!(matches!(outcome, AllocateOutcome::Ignored));
    }

    /// MONEY: resolved at the LIVE template revenue, because for PPLNS it is
    /// written into the shared settlement snapshot.
    #[tokio::test]
    async fn the_payout_list_is_resolved_at_the_live_template_revenue() {
        let (resolver, payouts) = resolver_with(&[(MINER, 1)], Some(TEMPLATE_REVENUE));
        let _ = resolver.resolve_allocate_context(MINER, false).await;
        assert_eq!(
            payouts.asked_at.lock().unwrap().as_slice(),
            &[TEMPLATE_REVENUE],
            "the resolver must be asked at the template's own revenue"
        );
        assert_ne!(
            TEMPLATE_REVENUE,
            bp_share::INITIAL_BLOCK_SUBSIDY_SATS,
            "the fixture must be able to tell the two apart"
        );
    }

    /// No template: refuse without resolving, never estimate a revenue.
    #[tokio::test]
    async fn no_template_refuses_instead_of_resolving_against_a_guess() {
        let (resolver, payouts) = resolver_with(&[(MINER, 1)], None);
        let outcome = resolver.resolve_allocate_context(MINER, false).await;
        assert!(
            matches!(outcome, AllocateOutcome::Refused { .. }),
            "no template must refuse, not serve a token off an invented revenue"
        );
        assert!(
            payouts.asked_at.lock().unwrap().is_empty(),
            "the resolver must not be CALLED at all — the call itself is the write"
        );
    }

    /// A negotiated session resolves nothing, so it is served before the first template.
    #[tokio::test]
    async fn a_negotiated_session_is_served_before_the_first_template() {
        let (resolver, payouts) = resolver_with(&[(MINER, 1)], None);
        let ctx = granted(resolver.resolve_allocate_context(MINER, true).await);
        assert!(ctx.coinbase_outputs.is_empty());
        assert!(
            payouts.asked_at.lock().unwrap().is_empty(),
            "0x0003 resolves no payout list, so it writes no snapshot either"
        );
    }

    /// Off Solo the token is refused even with a single-miner payout list, since
    /// the mining side's refusal of every job would be fatal for the JDC.
    #[tokio::test]
    async fn a_shared_stream_is_refused_a_base_protocol_token() {
        for stream in [
            StreamKind::Pplns,
            StreamKind::GroupSolo,
            StreamKind::Blockparty,
        ] {
            let (resolver, payouts) =
                resolver_on(&[(MINER, 312_500_000)], Some(TEMPLATE_REVENUE), stream);
            let outcome = resolver.resolve_allocate_context(MINER, false).await;
            assert!(
                matches!(outcome, AllocateOutcome::Refused { .. }),
                "{stream:?}: the mining side would refuse every job on this token"
            );
            // Resolving writes the PPLNS snapshot, so a refusal must not resolve.
            assert!(
                payouts.asked_at.lock().unwrap().is_empty(),
                "{stream:?}: a refused allocate must not resolve — the call itself is the write"
            );
        }
    }

    /// An unknown mode is served on the base protocol; the mining side's Solo
    /// gate still checks every job.
    #[tokio::test]
    async fn an_address_with_no_mining_session_is_served_a_base_protocol_token() {
        // Pplns behind "unknown": reading the stream would refuse.
        let (resolver, payouts) = resolver_on_known(
            &[(MINER, 312_500_000)],
            Some(TEMPLATE_REVENUE),
            StreamKind::Pplns,
            false,
        );
        let ctx = granted(resolver.resolve_allocate_context(MINER, false).await);
        assert_eq!(
            designated_script(&ctx),
            bp_mining_job::address_to_script(BitcoinNetwork::Regtest, MINER).unwrap(),
            "the designated output is the miner's own — SV2 JDP/AllocateMiningJobToken.Success has one to give"
        );
        assert_eq!(
            payouts.asked_at.lock().unwrap().as_slice(),
            &[TEMPLATE_REVENUE],
            "the payout-list guard still runs; only the stream question was unanswerable"
        );
    }

    /// Negative control: the same payout list on the Solo stream is served.
    #[tokio::test]
    async fn the_same_payout_list_is_served_on_the_solo_stream() {
        let (resolver, payouts) = resolver_on(
            &[(MINER, 312_500_000)],
            Some(TEMPLATE_REVENUE),
            StreamKind::Solo,
        );
        let ctx = granted(resolver.resolve_allocate_context(MINER, false).await);
        assert_eq!(
            designated_script(&ctx),
            bp_mining_job::address_to_script(BitcoinNetwork::Regtest, MINER).unwrap()
        );
        assert_eq!(
            payouts.asked_at.lock().unwrap().as_slice(),
            &[TEMPLATE_REVENUE],
            "a servable allocate still goes through the payout list"
        );
    }

    /// A payout routed away from the miner after Gate 1 passed it as Solo
    /// still reaches and fails the payout-list guard.
    #[tokio::test]
    async fn a_solo_stream_routed_away_from_the_miner_is_still_refused() {
        let (resolver, payouts) = resolver_on(
            &[(OTHER, 312_500_000)],
            Some(TEMPLATE_REVENUE),
            StreamKind::Solo,
        );
        let outcome = resolver.resolve_allocate_context(MINER, false).await;
        assert!(
            matches!(outcome, AllocateOutcome::Refused { .. }),
            "a payout routed away from the miner must still be caught by the payout list"
        );
        assert_eq!(
            payouts.asked_at.lock().unwrap().len(),
            1,
            "and it must have been REACHED — a stream gate that short-circuits it would \
             refuse for the wrong reason and hide the guard"
        );
    }

    /// The Solo-only rule is base-path only; a negotiated session is served anywhere.
    #[tokio::test]
    async fn a_negotiated_session_is_served_on_a_shared_stream() {
        let (resolver, payouts) = resolver_on(
            &[(OTHER, 3_125_000), (MINER, 309_375_000)],
            Some(TEMPLATE_REVENUE),
            StreamKind::Pplns,
        );
        let ctx = granted(resolver.resolve_allocate_context(MINER, true).await);
        assert!(ctx.coinbase_outputs.is_empty());
        assert!(payouts.asked_at.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::block::Version as BlockVersion;
    use bitcoin::pow::CompactTarget;
    use bitcoin::{BlockHash, TxMerkleNode};
    use bp_stratum_v2::jdp::dynamic_outputs::PayoutBooking;

    use bp_stratum_v2::jdp::dynamic_outputs::decode_solution_coinbase;

    /// Garbage bytes decline, without panic.
    #[test]
    fn a_pushed_coinbase_of_unparsable_bytes_declines() {
        assert!(decode_solution_coinbase(&[0xFF, 0xFF, 0xFF]).is_none());
    }

    /// A regtest JDC's declared coinbase off the wire, already witness-serialised.
    const JDC_DECLARED_COINBASE_WITNESS_FORM: &str = "\
02000000000101000000000000000000000000000000000000000000000000000000000000\
0000ffffffff2102b80b0e2f2f62702d6a64632d746573742f0e00000001000000000000000\
00000feffffff0288250000000000001600149b19fbdf3afc1136b235f38967276ff2e16319\
fa0000000000000000266a24aa21a9edbfb3fcf6fc1b9e46c9dc5e85fde2375dc46d51f45e6\
be619409085a2ef15b0a8012000000000000000000000000000000000000000000000000000\
00000000000000b70b0000";

    /// A witness-form coinbase decodes byte-identically, not double-wrapped.
    #[test]
    fn a_witness_serialised_declared_coinbase_decodes_verbatim() {
        let raw = hex::decode(JDC_DECLARED_COINBASE_WITNESS_FORM).expect("fixture hex");
        assert_eq!(raw.len(), 198, "fixture must be the captured bytes");

        let cb = &decode_solution_coinbase(&raw)
            .expect("the reference client's own coinbase must decode");
        assert_eq!(cb.input.len(), 1, "the coinbase input was read as data");
        assert_eq!(cb.output.len(), 2, "payout + witness commitment");
        assert_eq!(
            bitcoin::consensus::serialize(cb),
            raw,
            "the decoded coinbase must be the declared bytes, unchanged"
        );
    }

    /// A non-witness coinbase still decodes (via the wrapping).
    #[test]
    fn a_non_witness_declared_coinbase_still_decodes() {
        use bitcoin::absolute::LockTime;
        use bitcoin::transaction::Version as TxVersion;
        use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let coinbase = Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x51, 0x00, 0x00]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(5_000_000_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let raw = bitcoin::consensus::serialize(&coinbase);
        assert_ne!(raw[4], 0x00, "fixture must NOT be witness-serialised");

        let cb = decode_solution_coinbase(&raw).expect("a non-witness coinbase must still decode");
        assert_eq!(cb.input.len(), 1);
        assert_eq!(cb.output.len(), 1);
    }

    /// A re-sent solution is booked once; the memory stays bounded.
    #[tokio::test]
    async fn a_repeated_block_is_booked_only_once() {
        let sink = sink_with_halves(Arc::new(RecordingBooker::default()), None);
        assert!(!sink.already_booked(&[1u8; 32]), "first sighting");
        sink.remember_booked([1u8; 32]);
        assert!(sink.already_booked(&[1u8; 32]), "the same block again");
        assert!(!sink.already_booked(&[2u8; 32]), "a different block");

        // A repeat must not consume a second slot.
        sink.remember_booked([1u8; 32]);

        for i in 0..BOOKED_MEMORY as u8 {
            sink.remember_booked([100 + i; 32]);
        }
        assert!(
            !sink.already_booked(&[1u8; 32]),
            "past the bound the oldest is forgotten — bounded memory is the trade"
        );
    }

    /// A malformed coinbase past the length guard declines, not indexed into.
    #[test]
    fn a_malformed_but_long_pushed_coinbase_declines() {
        assert!(decode_solution_coinbase(&[0xFFu8; 64]).is_none());
    }

    // ── ProductionJdpBlockSink ──────────────────────────────────────

    #[derive(Default)]
    struct RecordingBooker {
        booked: StdMutex<Vec<(u64, [u8; 32])>>,
        hashes: StdMutex<Vec<String>>,
        modes: StdMutex<Vec<bp_mining_mode::MiningModeResult>>,
        wrote_nothing: bool,
        /// Blocks recorded WITHOUT a ledger entry, kept apart from `booked`.
        recorded: StdMutex<Vec<String>>,
        /// `blocks_entity."sessionId"` values from both paths.
        session_ids: StdMutex<Vec<String>>,
    }
    impl RecordingBooker {
        fn that_writes_nothing() -> Self {
            RecordingBooker {
                wrote_nothing: true,
                ..Default::default()
            }
        }
    }
    #[async_trait]
    impl DeclaredBlockBooker for RecordingBooker {
        async fn book(
            &self,
            record: FoundBlockRecord,
            mode: bp_mining_mode::MiningModeResult,
            fp: [u8; 32],
            actual: bp_coinbase_snapshot::ActualCoinbase,
        ) -> bool {
            self.booked
                .lock()
                .unwrap()
                .push((actual.total_value_sats, fp));
            self.modes.lock().unwrap().push(mode);
            self.session_ids.lock().unwrap().push(record.session_id);
            self.hashes.lock().unwrap().push(record.block_hash);
            !self.wrote_nothing
        }

        async fn record_unbookable(&self, record: FoundBlockRecord) -> bool {
            self.session_ids.lock().unwrap().push(record.session_id);
            self.recorded.lock().unwrap().push(record.block_hash);
            !self.wrote_nothing
        }
    }

    /// The booking call site writes the JDP session id, eight hex characters.
    #[tokio::test(flavor = "current_thread")]
    async fn the_booking_path_records_the_jdp_session_id() {
        let booker = Arc::new(RecordingBooker::default());
        let (sink, _bridge, _server) =
            sink_and_published_distribution(booker.clone(), Some(met_by_the_fixture()));

        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;

        assert_eq!(
            booker.booked.lock().unwrap().len(),
            1,
            "precondition: the booking WAS attempted — otherwise this proves nothing"
        );
        let ids = booker.session_ids.lock().unwrap().clone();
        assert_eq!(
            ids,
            vec![format!("{TEST_JDP_SESSION_ID:08x}")],
            "the durable row must carry the JDP session id, eight characters wide"
        );
        assert_eq!(ids[0].len(), 8, "blocks_entity.\"sessionId\" is varchar(8)");
        assert_eq!(
            *booker.modes.lock().unwrap(),
            vec![a_booking().mode],
            "booked in the mode the declaration proved"
        );
    }

    /// A tip and no template; booking takes revenue from the block's coinbase.
    struct FixedChain(Option<ChainDemands>);
    impl ChainView for FixedChain {
        fn demands(&self) -> Option<ChainDemands> {
            self.0
        }
        fn reference_revenue(&self) -> Option<u64> {
            None
        }
    }

    /// The header `push` below books for `nonce`. The block holds only the
    /// coinbase, so its merkle root is the coinbase's txid.
    fn pushed_header(nonce: u32) -> Header {
        let coinbase = pushed_coinbase();
        Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: BlockHash::from_byte_array([0u8; 32]),
            merkle_root: TxMerkleNode::from_byte_array(coinbase.compute_txid().to_byte_array()),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce,
        }
    }

    fn pushed_coinbase() -> Transaction {
        decode_solution_coinbase(&coinbase_bytes()).expect("fixture coinbase")
    }

    fn coinbase_bytes() -> Vec<u8> {
        use bitcoin::absolute::LockTime;
        use bitcoin::consensus::Encodable;
        use bitcoin::transaction::Version as TxVersion;
        use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
        let tx = Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x51, 0x00, 0x00]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(5_000_000_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut raw = Vec::new();
        tx.consensus_encode(&mut raw).expect("encode");
        raw
    }

    /// A sink booking into `booker` on a chain at `chain`.
    fn sink_with_halves(
        booker: Arc<RecordingBooker>,
        chain: Option<ChainDemands>,
    ) -> ProductionJdpBlockSink {
        ProductionJdpBlockSink {
            network: BitcoinNetwork::Regtest,
            booker,
            settle: crate::settlement::SettlementSignal::local_only(),
            chain: Arc::new(FixedChain(chain)),
            booked: StdMutex::new(VecDeque::new()),
        }
    }

    /// The production shape with a recording ledger.
    fn sink_with(chain: Option<ChainDemands>) -> (ProductionJdpBlockSink, Arc<RecordingBooker>) {
        let booker = Arc::new(RecordingBooker::default());
        (sink_with_halves(booker.clone(), chain), booker)
    }

    /// The JDP session every pushed candidate in these tests belongs to.
    const TEST_JDP_SESSION_ID: u32 = 0x00c0_ffee;

    async fn push(sink: &ProductionJdpBlockSink, backing: CandidateBacking, nonce: u32) {
        sink.book_found_block(
            AddressId::new("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080").unwrap(),
            DeclarationRef {
                new_token: bp_stratum_v2::tokens::Token([9u8; 16]),
                jdp_session_id: TEST_JDP_SESSION_ID,
            },
            backing,
            pushed_coinbase(),
            pushed_header(nonce),
        )
        .await;
    }

    fn a_booking() -> PayoutBooking {
        PayoutBooking {
            distribution_id: 7,
            mode: bp_mining_mode::MiningModeResult::GroupSolo(uuid::Uuid::from_u128(7)),
            payouts_fingerprint: [0x11; 32],
            reference_reward_sats: 5_000_000_000,
        }
    }

    // ── ext 0x0003/Implementation Notes settle: separate from the booking, on
    // purpose ──────────
    // Published weights encode pre-settlement balances: left standing after
    // their block, they would be paid again.

    /// A sink whose settle signal reaches a registry with one published distribution.
    fn sink_and_published_distribution(
        booker: Arc<RecordingBooker>,
        chain: Option<ChainDemands>,
    ) -> (
        ProductionJdpBlockSink,
        Arc<std::sync::RwLock<bp_stratum_v2::bridge::JdpDeclaredJobRegistry>>,
        bp_stratum_v2::jdp_server::StratumV2JdpServer,
    ) {
        use bp_stratum_v2::bridge::{JdpDeclaredJobRegistry, PayoutDistributionEntry};
        use bp_stratum_v2::jdp::payout_distribution::WeightedOutput;
        use bp_stratum_v2::jdp_server::{JdpServerHooks, StratumV2JdpServer};
        use bp_stratum_v2::noise::NoiseConfig;

        let bridge = Arc::new(std::sync::RwLock::new(JdpDeclaredJobRegistry::new()));
        {
            let mut guard = bridge.write().unwrap();
            let epoch = guard.settlement_epoch();
            guard.publish_pool_wide(
                PayoutDistributionEntry {
                    distribution_id: 7,
                    built: bp_stratum_v2::bridge::BuiltPayoutDistribution {
                        pool_payout: WeightedOutput {
                            script_pubkey: vec![0x51],
                            weight: 1,
                        },
                        payouts: vec![WeightedOutput {
                            script_pubkey: vec![0x00, 0x14, 0xAA],
                            weight: 100,
                        }],
                        dust_limits: vec![546],
                        additional_outputs: vec![],
                        reference_reward_sats: 312_500_000,
                        payouts_fingerprint: Some([0x11; 32]),
                        bookable: true,
                    },
                    accounting: bp_stratum_v2::bridge::DistributionAccounting::PoolWide,
                    jdp_session_id: None,
                    published_at_ms: 1_001,
                },
                epoch,
            );
        }
        let noise = NoiseConfig::new(
            "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72"
                .parse()
                .unwrap(),
            "mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n"
                .parse()
                .unwrap(),
        );
        let server = StratumV2JdpServer::spawn(
            noise,
            JdpServerHooks::no_op(),
            bridge.clone(),
            std::time::Duration::from_secs(3600),
        );
        let settle = crate::settlement::SettlementSignal::local_only();
        let _ = settle.registry_slot().set(server.distribution_handle());

        let sink = ProductionJdpBlockSink {
            network: BitcoinNetwork::Regtest,
            booker,
            settle,
            chain: Arc::new(FixedChain(chain)),
            booked: StdMutex::new(VecDeque::new()),
        };
        (sink, bridge, server)
    }

    /// A tip and target the fixture's header meets.
    fn met_by_the_fixture() -> ChainDemands {
        ChainDemands {
            prev_hash: [0u8; 32],
            target: [0xFFu8; 32],
        }
    }

    /// MONEY: an unbookable distribution is still settled, or its weights
    /// would be paid a second time.
    #[tokio::test(flavor = "current_thread")]
    async fn an_unbookable_distribution_is_still_settled() {
        let booker = Arc::new(RecordingBooker::default());
        let (sink, bridge, server) =
            sink_and_published_distribution(booker.clone(), Some(met_by_the_fixture()));
        assert!(
            bridge.read().unwrap().current_pool_wide().is_some(),
            "precondition: a distribution is published"
        );

        push(
            &sink,
            CandidateBacking::UnbookableDistribution { distribution_id: 7 },
            1,
        )
        .await;

        assert!(
            bridge.read().unwrap().current_pool_wide().is_none(),
            "the block paid these weights — they must stop being published"
        );
        assert!(
            booker.booked.lock().unwrap().is_empty(),
            "and nothing may be booked: there are no settlement inputs"
        );
        server.shutdown().await;
    }

    /// An unbookable block is recorded (row) but not booked (ledger).
    #[tokio::test(flavor = "current_thread")]
    async fn an_unbookable_block_is_recorded_but_not_booked() {
        let booker = Arc::new(RecordingBooker::default());
        let (sink, _bridge, server) =
            sink_and_published_distribution(booker.clone(), Some(met_by_the_fixture()));

        push(
            &sink,
            CandidateBacking::UnbookableDistribution { distribution_id: 7 },
            1,
        )
        .await;

        assert_eq!(
            booker.recorded.lock().unwrap().len(),
            1,
            "the block belongs in the pool's history even with no ledger entry"
        );
        assert!(
            booker.booked.lock().unwrap().is_empty(),
            "there are no settlement inputs — booking would invent them"
        );
        server.shutdown().await;
    }

    /// A base-protocol block is neither recorded nor booked here; the mining
    /// side records it. Pins the outcome, not the match arm.
    #[tokio::test(flavor = "current_thread")]
    async fn a_base_protocol_block_is_not_recorded_twice() {
        let booker = Arc::new(RecordingBooker::default());
        let (sink, _bridge, server) =
            sink_and_published_distribution(booker.clone(), Some(met_by_the_fixture()));

        push(&sink, CandidateBacking::BaseProtocol, 1).await;

        assert!(
            booker.recorded.lock().unwrap().is_empty(),
            "the mining side owns this one — recording it here too duplicates the row"
        );
        assert!(booker.booked.lock().unwrap().is_empty());
        server.shutdown().await;
    }

    /// MONEY: a bookable block does NOT settle here; a settle before the
    /// ledger write would republish the balances the block just paid.
    #[tokio::test(flavor = "current_thread")]
    async fn a_bookable_block_leaves_the_settle_to_its_booking() {
        let booker = Arc::new(RecordingBooker::default());
        let (sink, bridge, server) =
            sink_and_published_distribution(booker.clone(), Some(met_by_the_fixture()));

        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;

        assert_eq!(
            booker.booked.lock().unwrap().len(),
            1,
            "precondition: the booking WAS attempted — otherwise this proves nothing"
        );
        assert!(
            bridge.read().unwrap().current_pool_wide().is_some(),
            "the distribution must still stand: settling now would republish the same \
             balances, and the ledger write that makes a republish meaningful has not run"
        );
        server.shutdown().await;
    }

    /// A booking that wrote nothing settles nothing either.
    #[tokio::test(flavor = "current_thread")]
    async fn a_booking_that_wrote_nothing_settles_nothing() {
        let booker = Arc::new(RecordingBooker::that_writes_nothing());
        let (sink, bridge, server) =
            sink_and_published_distribution(booker.clone(), Some(met_by_the_fixture()));

        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;

        assert_eq!(
            booker.booked.lock().unwrap().len(),
            1,
            "precondition: the booking was attempted and reported writing nothing"
        );
        assert!(
            bridge.read().unwrap().current_pool_wide().is_some(),
            "a ledger write that did not happen cannot make a republish meaningful"
        );
        server.shutdown().await;
    }

    /// Negative controls: no settle for a base-protocol block or an unproven
    /// solution (or any JDC could wipe the published weights).
    #[tokio::test(flavor = "current_thread")]
    async fn nothing_settles_without_a_published_distribution_or_without_proof() {
        let (sink, bridge, server) =
            sink_and_published_distribution(Arc::default(), Some(met_by_the_fixture()));
        push(&sink, CandidateBacking::BaseProtocol, 1).await;
        assert!(
            bridge.read().unwrap().current_pool_wide().is_some(),
            "a base-protocol block settles nothing"
        );
        server.shutdown().await;

        // A backing that would settle, against a target the header cannot meet.
        let impossible = ChainDemands {
            prev_hash: [0u8; 32],
            target: [0u8; 32],
        };
        let (sink, bridge, server) =
            sink_and_published_distribution(Arc::default(), Some(impossible));
        push(
            &sink,
            CandidateBacking::UnbookableDistribution { distribution_id: 7 },
            1,
        )
        .await;
        assert!(
            bridge.read().unwrap().current_pool_wide().is_some(),
            "an unproven solution must not be able to invalidate a distribution"
        );
        server.shutdown().await;
    }

    /// A block the pool's node already holds as its tip is proven.
    #[tokio::test]
    async fn a_block_our_node_already_holds_as_its_tip_is_proven() {
        // Unreachable target: the proof can only be the node's acceptance.
        let mut unreachable_target = [0u8; 32];
        unreachable_target[0] = 0x01;
        let booker = Arc::new(RecordingBooker::default());
        let sink = sink_with_halves(
            booker.clone(),
            Some(ChainDemands {
                prev_hash: pushed_header(1).block_hash().to_byte_array(),
                target: unreachable_target,
            }),
        );
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        assert_eq!(booker.booked.lock().unwrap().len(), 1);
    }

    /// Any other tip stays refused; the second look is not a blanket pass.
    #[tokio::test]
    async fn a_foreign_tip_is_still_refused() {
        let booker = Arc::new(RecordingBooker::default());
        let sink = sink_with_halves(
            booker.clone(),
            Some(ChainDemands {
                prev_hash: [0x99u8; 32],
                target: [0xFFu8; 32],
            }),
        );
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        assert!(booker.booked.lock().unwrap().is_empty());
    }

    /// The booked block is the solved one: the pushed header fields over the
    /// coinbase's merkle root.
    #[tokio::test]
    async fn the_booked_block_is_the_solved_block() {
        let (sink, booker) = sink_with(Some(ChainDemands {
            prev_hash: [0u8; 32],
            target: [0xFFu8; 32],
        }));
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        assert_eq!(
            booker.hashes.lock().unwrap().clone(),
            vec![pushed_header(1).block_hash().to_string()]
        );
    }

    /// Evidence is booked with the distribution the declaration vouched for.
    #[tokio::test]
    async fn evidence_books_the_vouched_distribution() {
        let (sink, booker) = sink_with(Some(ChainDemands {
            prev_hash: [0u8; 32],
            target: [0xFFu8; 32],
        }));
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        assert_eq!(
            *booker.booked.lock().unwrap(),
            vec![(5_000_000_000, [0x11; 32])]
        );
    }

    /// A claim that did no work must not move money, however well-formed.
    #[tokio::test]
    async fn a_claim_without_work_books_nothing() {
        // Little-endian 1: the hardest target there is.
        let mut hard = [0u8; 32];
        hard[0] = 0x01;
        let (sink, booker) = sink_with(Some(ChainDemands {
            prev_hash: [0u8; 32],
            target: hard,
        }));
        push(&sink, CandidateBacking::Bookable(a_booking()), 42).await;
        assert!(booker.booked.lock().unwrap().is_empty());
    }

    /// Real work without a vouched distribution books nothing.
    #[tokio::test]
    async fn work_without_a_vouched_distribution_books_nothing() {
        let (sink, booker) = sink_with(Some(ChainDemands {
            prev_hash: [0u8; 32],
            target: [0xFFu8; 32],
        }));
        push(&sink, CandidateBacking::BaseProtocol, 1).await;
        assert!(booker.booked.lock().unwrap().is_empty());
    }

    /// A booking that wrote nothing leaves the block unmarked for the re-send.
    #[tokio::test]
    async fn a_booking_that_wrote_nothing_leaves_the_retry_open() {
        let booker = Arc::new(RecordingBooker::that_writes_nothing());
        let sink = sink_with_halves(
            booker.clone(),
            Some(ChainDemands {
                prev_hash: [0u8; 32],
                target: [0xFFu8; 32],
            }),
        );
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        assert_eq!(
            booker.booked.lock().unwrap().len(),
            2,
            "the re-send must reach the ledger again — the first attempt wrote nothing"
        );
    }

    /// Once a booking wrote, the repeat is dropped.
    #[tokio::test]
    async fn a_booking_that_wrote_suppresses_the_repeat() {
        let booker = Arc::new(RecordingBooker::default());
        let sink = sink_with_halves(
            booker.clone(),
            Some(ChainDemands {
                prev_hash: [0u8; 32],
                target: [0xFFu8; 32],
            }),
        );
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        assert_eq!(booker.booked.lock().unwrap().len(), 1);
    }

    /// A re-sent solution books once.
    #[tokio::test]
    async fn the_same_block_pushed_twice_books_once() {
        let (sink, booker) = sink_with(Some(ChainDemands {
            prev_hash: [0u8; 32],
            target: [0xFFu8; 32],
        }));
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        push(&sink, CandidateBacking::Bookable(a_booking()), 1).await;
        assert_eq!(booker.booked.lock().unwrap().len(), 1);
    }

    fn header_with(prev: [u8; 32], nonce: u32) -> Header {
        Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: BlockHash::from_byte_array(prev),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce,
        }
    }

    /// Without its own chain view the pool has nothing to check against.
    #[test]
    fn no_chain_view_is_not_evidence() {
        assert_eq!(
            solution_is_evidence(&header_with([0u8; 32], 0), None),
            Err(NotEvidence::NoChainView)
        );
    }

    /// A solution on another tip was not mined on the matched job.
    #[test]
    fn a_solution_for_another_tip_is_not_evidence() {
        let demands = ChainDemands {
            prev_hash: [0xAAu8; 32],
            target: [0xFFu8; 32],
        };
        assert_eq!(
            solution_is_evidence(&header_with([0xBBu8; 32], 0), Some(demands)),
            Err(NotEvidence::WrongTip)
        );
    }

    /// A header below the network target is a free claim, not evidence.
    #[test]
    fn a_header_that_did_no_work_is_not_evidence() {
        let demands = ChainDemands {
            prev_hash: [0u8; 32],
            // Little-endian 1: nothing passes.
            target: {
                let mut t = [0u8; 32];
                t[0] = 0x01;
                t
            },
        };
        assert_eq!(
            solution_is_evidence(&header_with([0u8; 32], 12345), Some(demands)),
            Err(NotEvidence::InsufficientWork)
        );
    }

    /// The sender's own `n_bits` cannot lower the bar.
    #[test]
    fn the_senders_own_n_bits_cannot_lower_the_bar() {
        let mut header = header_with([0u8; 32], 999);
        header.bits = CompactTarget::from_consensus(0x207f_ffff);
        let demands = ChainDemands {
            prev_hash: [0u8; 32],
            // Little-endian 1.
            target: {
                let mut t = [0u8; 32];
                t[0] = 0x01;
                t
            },
        };
        assert_eq!(
            solution_is_evidence(&header, Some(demands)),
            Err(NotEvidence::InsufficientWork),
            "a self-declared easy target must not make a claim into evidence"
        );
    }

    /// The target is read little-endian; the lopsided fixture fails any other reading.
    #[test]
    fn the_target_is_read_little_endian() {
        let mut target = [0u8; 32];
        target[31] = 0xFF; // little-endian: the most-significant byte
        let header = header_with([0u8; 32], 7);
        let hash_le = header.block_hash().to_byte_array();

        assert!(
            hash_le[31] < 0xFF,
            "fixture must sit under the target when read little-endian"
        );
        let mut hash_be = hash_le;
        hash_be.reverse();
        assert!(
            hash_be > target,
            "and must fail when the same bytes are read big-endian — otherwise \
             this test proves nothing about the byte order"
        );

        assert_eq!(
            solution_is_evidence(
                &header,
                Some(ChainDemands {
                    prev_hash: [0u8; 32],
                    target,
                })
            ),
            Ok(()),
            "work below a little-endian target is evidence"
        );
    }

    /// `block_hash()` bytes equal `bp_share::sha256d`, the form the regtests prove.
    #[test]
    fn our_hash_bytes_are_the_form_the_regtests_prove_against_core() {
        use bitcoin::consensus::Encodable;

        let header = header_with([0xABu8; 32], 42);
        let mut raw = Vec::new();
        header.consensus_encode(&mut raw).expect("encode header");
        assert_eq!(raw.len(), 80, "a block header is 80 consensus bytes");
        assert_eq!(
            header.block_hash().to_byte_array(),
            bp_share::sha256d(&raw),
            "rust-bitcoin's block_hash bytes must be the same little-endian digest the \
             regtests brute-force against, or this check no longer inherits their proof"
        );
    }

    /// Work on the current tip that meets the target is evidence.
    #[test]
    fn work_on_the_current_tip_is_evidence() {
        let demands = ChainDemands {
            prev_hash: [0u8; 32],
            target: [0xFFu8; 32],
        };
        assert_eq!(
            solution_is_evidence(&header_with([0u8; 32], 7), Some(demands)),
            Ok(())
        );
    }
}
