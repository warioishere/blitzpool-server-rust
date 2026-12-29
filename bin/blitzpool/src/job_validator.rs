// SPDX-License-Identifier: AGPL-3.0-or-later

//! Judges declared jobs and propagates pushed solutions through bitcoin-core's
//! job-declaration IPC (`checkBlock` and `submitBlock`, SV2 JDP/Job Declarator
//! Server). What a coinbase may pay is judged by `bp_stratum_v2::jdp` before a
//! declaration gets here; this module only asks the node.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::{Block, Transaction, Wtxid};
use bitcoin_core_sv2::runtime_api::job_declaration_protocol::io::{JdRequest, JdResponse};
use bitcoin_core_sv2::runtime_api::job_declaration_protocol::{
    self as jdp_runtime, BitcoinCoreSv2JDP,
};
use bp_stratum_v2::jdp::dynamic_outputs::declared_coinbase_tx;
use bp_stratum_v2::jdp_server::{DeclaredJobToValidate, DeclaredJobValidator, JobVerdict};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

/// The node could not be asked: its IPC connection is gone.
const ERR_INTERNAL: &str = "internal-error";

/// How often a boot that waits for the node says so.
const CONNECT_REMINDER: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) struct ProductionJobValidator {
    requests: async_channel::Sender<JdRequest>,
    /// Cancelled once the connection ended. Requests still queued then are
    /// neither answered nor dropped, so nothing may wait on an answer alone.
    ended: CancellationToken,
    /// Per session, the non-coinbase transactions of the declaration the node
    /// accepted last. One per session: they are a block's worth of memory.
    accepted_txs: Mutex<HashMap<u32, Vec<Transaction>>>,
}

impl ProductionJobValidator {
    /// Connect to bitcoin-core's job-declaration IPC; `Err` stops the boot.
    /// The connection is not re-established: once lost, every declaration is
    /// refused until the process restarts.
    pub(crate) async fn connect(
        socket_path: PathBuf,
        cancel: CancellationToken,
    ) -> Result<Arc<dyn DeclaredJobValidator>, String> {
        let (requests, request_rx) = async_channel::unbounded();
        let (ready_tx, ready_rx) = oneshot::channel();
        let shown_path = socket_path.display().to_string();
        let ended = cancel.child_token();
        let worker_ended = ended.clone();
        // The Cap'n Proto client is `!Send`, so it gets a thread of its own.
        std::thread::Builder::new()
            .name("bp-jdp-worker".into())
            .spawn(move || run_worker(socket_path, request_rx, worker_ended, ready_tx))
            .map_err(|e| format!("cannot spawn the job-declaration worker: {e}"))?;
        // A node in initial block download answers only once it is done, which
        // can take days; without a word the boot would look stuck.
        let mut ready_rx = ready_rx;
        let ready = loop {
            match tokio::time::timeout(CONNECT_REMINDER, &mut ready_rx).await {
                Ok(ready) => break ready,
                Err(_) => warn!(
                    socket = shown_path,
                    "jdp: still waiting for bitcoin-core's job-declaration IPC — is the node in \
                     initial block download?"
                ),
            }
        };
        ready
            .unwrap_or_else(|_| Err("the worker thread died".into()))
            .map_err(|e| {
                format!("cannot reach bitcoin-core's job-declaration IPC at {shown_path}: {e}")
            })?;
        info!(
            socket = shown_path,
            "jdp: declared jobs are validated against bitcoin-core (SV2 JDP/Job Declarator Server)"
        );
        Ok(Arc::new(Self {
            requests,
            ended,
            accepted_txs: Mutex::default(),
        }))
    }
}

fn run_worker(
    socket_path: PathBuf,
    requests: async_channel::Receiver<JdRequest>,
    ended: CancellationToken,
    ready_tx: oneshot::Sender<Result<(), String>>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("tokio runtime build failed: {e}")));
            return;
        }
    };
    tokio::task::LocalSet::new().block_on(&runtime, async move {
        // `new` returns only once the runtime is ready, so its own signal adds
        // nothing; the receiver has to live until it is sent.
        let (bootstrapped_tx, _bootstrapped_rx) = oneshot::channel();
        let node =
            match jdp_runtime::new(&socket_path, requests, ended.clone(), bootstrapped_tx).await {
                Ok(node) => node,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.to_string()));
                    return;
                }
            };
        match &node {
            BitcoinCoreSv2JDP::V30X(_) | BitcoinCoreSv2JDP::V31X(_) => warn!(
                "jdp: declared jobs are validated, but pushed solutions are NOT propagated by \
                 the pool, only by the JDC: Bitcoin Core below 32 has no IPC submitBlock (SV2 \
                 JDP/PushSolution)"
            ),
            BitcoinCoreSv2JDP::V32X(_) => {}
        }
        let _ = ready_tx.send(Ok(()));
        node.run().await;
        ended.cancel();
        error!(
            "jdp: the job-declaration IPC connection to bitcoin-core ended — every declaration \
             is refused until the process restarts"
        );
    });
}

#[async_trait]
impl DeclaredJobValidator for ProductionJobValidator {
    async fn validate_declaration(&self, job: DeclaredJobToValidate<'_>) -> JobVerdict {
        let Some(coinbase) = declared_coinbase_tx(job.coinbase_tx_prefix, job.coinbase_tx_suffix)
        else {
            return JobVerdict::Rejected("invalid-coinbase-tx".to_string());
        };
        // One that does not decode is left out, and the node reports it missing.
        let missing_txs = job
            .supplied_txs
            .unwrap_or_default()
            .iter()
            .filter_map(|tx| bitcoin::consensus::deserialize(tx).ok())
            .collect();
        let (response_tx, response_rx) = oneshot::channel();
        let request = JdRequest::DeclareMiningJob {
            version: Version::from_consensus(job.version as i32),
            coinbase_tx: coinbase.tx,
            wtxid_list: job
                .wtxid_list
                .iter()
                .map(|w| Wtxid::from_byte_array(*w))
                .collect(),
            missing_txs,
            response_tx,
        };
        let response = match self.requests.send(request).await {
            Ok(()) => self
                .ended
                .run_until_cancelled(response_rx)
                .await
                .and_then(Result::ok),
            Err(_) => None,
        };
        match response {
            Some(JdResponse::Success { txdata, .. }) => {
                self.accepted_txs
                    .lock()
                    .expect("accepted_txs lock poisoned")
                    .insert(job.session_id, txdata);
                JobVerdict::Accepted
            }
            Some(JdResponse::Error { error_code, .. }) => {
                JobVerdict::Rejected(error_code.to_string())
            }
            Some(JdResponse::MissingTransactions { .. }) => JobVerdict::NeedsTransactions,
            None => {
                error!(
                    session_id = job.session_id,
                    "jdp: bitcoin-core did not answer a declaration — refusing it"
                );
                JobVerdict::Rejected(ERR_INTERNAL.to_string())
            }
        }
    }

    async fn propagate_solution(&self, session_id: u32, coinbase: &Transaction, header: &Header) {
        let block = {
            let accepted = self
                .accepted_txs
                .lock()
                .expect("accepted_txs lock poisoned");
            let Some(txs) = accepted.get(&session_id) else {
                warn!(
                    session_id,
                    "jdp: solved block not propagated by the pool: no accepted declaration"
                );
                return;
            };
            Block {
                header: *header,
                txdata: std::iter::once(coinbase).chain(txs).cloned().collect(),
            }
        };
        // The header commits to the transactions of the job it was solved on.
        if !block.check_merkle_root() {
            info!(
                session_id,
                "jdp: solved block not propagated by the pool: it is on an older declaration, \
                 whose transactions are gone; the JDC propagates it"
            );
            return;
        }
        let block_hash = block.block_hash();
        let queued = self.requests.send(JdRequest::PushSolution { block }).await;
        match queued {
            Ok(()) if !self.ended.is_cancelled() => {
                info!(session_id, %block_hash, "jdp: solved block queued for bitcoin-core")
            }
            _ => error!(
                session_id,
                %block_hash,
                "jdp: solved block NOT propagated by the pool: the IPC connection is gone"
            ),
        }
    }

    fn session_closed(&self, session_id: u32) {
        self.accepted_txs
            .lock()
            .expect("accepted_txs lock poisoned")
            .remove(&session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::sha256d;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
    use bp_regtest_harness::{RegtestConfig, RegtestNode};

    const SLOT: usize = 8;

    /// A validator on a fresh regtest node past IBD; `None` without `bitcoin-node`.
    #[allow(clippy::print_stderr)]
    async fn real_validator() -> Option<(
        RegtestNode,
        Arc<dyn DeclaredJobValidator>,
        CancellationToken,
    )> {
        let cfg = RegtestConfig::default();
        if !cfg.is_available() {
            eprintln!(
                "skipping JDP-validation regtest — {}",
                cfg.unavailable_reason()
            );
            return None;
        }
        let node = RegtestNode::start_with(cfg).await.expect("regtest start");
        node.generate_to_self(101)
            .await
            .expect("mine 101 blocks for IBD-exit");
        let cancel = CancellationToken::new();
        let validator = ProductionJobValidator::connect(node.ipc_socket_path(), cancel.clone())
            .await
            .expect("connect");
        Some((node, validator, cancel))
    }

    /// The coinbase of an otherwise empty block at `height`, paying two miners
    /// and the pool like an ext 0x0003 distribution.
    fn coinbase(height: u32) -> Transaction {
        let mut script_sig = bitcoin::script::Builder::new()
            .push_int(i64::from(height))
            .into_script()
            .into_bytes();
        script_sig.extend_from_slice(&[0u8; SLOT]);
        // Coinbase wtxid counts as zero: sha256d(zero root || zero reserved).
        let commitment = sha256d::Hash::hash(&[0u8; 64]);
        let mut commitment_script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        commitment_script.extend_from_slice(commitment.as_byte_array());
        let pays = |payee: u8, sats| {
            let mut script = vec![0x00, 0x14];
            script.extend_from_slice(&[payee; 20]);
            TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::from_bytes(script),
            }
        };
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(script_sig),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[[0u8; 32]]),
            }],
            output: vec![
                pays(0xB1, 1_000_000),
                pays(0xA1, 60_000_000),
                pays(0xA2, 30_000_000),
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::from_bytes(commitment_script),
                },
            ],
        }
    }

    /// `(prefix, suffix)` of `tx`, with the last [`SLOT`] scriptSig bytes cut out.
    fn split_at_slot(tx: &Transaction) -> (Vec<u8>, Vec<u8>) {
        let raw = bitcoin::consensus::serialize(tx);
        // version + marker/flag + input count + outpoint + scriptSig length byte
        let slot_start = 4 + 2 + 1 + 36 + 1 + tx.input[0].script_sig.len() - SLOT;
        (
            raw[..slot_start].to_vec(),
            raw[slot_start + SLOT..].to_vec(),
        )
    }

    async fn declare(
        validator: &Arc<dyn DeclaredJobValidator>,
        coinbase: &Transaction,
        wtxid_list: &[[u8; 32]],
        supplied_txs: Option<&[&[u8]]>,
    ) -> JobVerdict {
        let (prefix, suffix) = split_at_slot(coinbase);
        validator
            .validate_declaration(DeclaredJobToValidate {
                session_id: 1,
                version: 0x2000_0000,
                coinbase_tx_prefix: &prefix,
                coinbase_tx_suffix: &suffix,
                wtxid_list,
                supplied_txs,
            })
            .await
    }

    /// `coinbase` with a mined extranonce, and a header over it that meets the
    /// regtest target on top of `node`'s tip.
    async fn solve(node: &RegtestNode, coinbase: &Transaction) -> (Transaction, Header) {
        let tip = node
            .rpc_call("getblockheader", serde_json::json!([best_hash(node).await]))
            .await
            .expect("getblockheader");
        let mut coinbase = coinbase.clone();
        let mut script_sig = coinbase.input[0].script_sig.to_bytes();
        let slot = script_sig.len() - SLOT;
        script_sig[slot..].copy_from_slice(&[0x5A; SLOT]);
        coinbase.input[0].script_sig = ScriptBuf::from_bytes(script_sig);
        let mut header = Header {
            version: Version::from_consensus(0x2000_0000),
            prev_blockhash: best_hash(node).await.parse().expect("hash"),
            merkle_root: bitcoin::TxMerkleNode::from_byte_array(
                coinbase.compute_txid().to_byte_array(),
            ),
            time: tip["time"].as_u64().expect("time") as u32 + 1,
            bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        (coinbase, header)
    }

    async fn best_hash(node: &RegtestNode) -> String {
        node.rpc_call("getbestblockhash", serde_json::json!([]))
            .await
            .expect("getbestblockhash")
            .as_str()
            .expect("a hash")
            .to_string()
    }

    async fn becomes_tip(node: &RegtestNode, header: &Header) -> bool {
        for _ in 0..50 {
            if best_hash(node).await == header.block_hash().to_string() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    /// A declared coinbase with several payouts is accepted and a block solved
    /// on it reaches the chain through the pool alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_solved_block_with_several_payouts_reaches_the_chain() {
        let Some((node, validator, cancel)) = real_validator().await else {
            return;
        };
        let height = node.current_height().await.expect("height") + 1;
        let job = coinbase(height);
        let verdict = declare(&validator, &job, &[], None).await;
        assert!(matches!(verdict, JobVerdict::Accepted), "got {verdict:?}");

        let (solved, header) = solve(&node, &job).await;
        validator.propagate_solution(2, &solved, &header).await;
        assert!(
            !becomes_tip(&node, &header).await,
            "control: a session without an accepted declaration propagates nothing"
        );
        validator.propagate_solution(1, &solved, &header).await;
        assert!(
            becomes_tip(&node, &header).await,
            "the solved block must become the tip"
        );

        cancel.cancel();
        node.shutdown().await.expect("regtest shutdown");
    }

    /// The transactions kept are the last accepted declaration's: a block on
    /// one with other transactions is not submitted, and a closed session
    /// keeps nothing.
    #[tokio::test]
    async fn only_a_block_on_the_kept_transactions_is_submitted() {
        let (requests, submitted) = async_channel::unbounded();
        let validator = ProductionJobValidator {
            requests,
            ended: CancellationToken::new(),
            accepted_txs: Mutex::default(),
        };
        let kept = unrelated_transaction(1);
        validator
            .accepted_txs
            .lock()
            .unwrap()
            .insert(1, vec![kept.clone()]);
        let coinbase = coinbase(1);
        let header_over = |txdata: Vec<Transaction>| {
            let mut block = Block {
                header: Header {
                    version: Version::TWO,
                    prev_blockhash: bitcoin::BlockHash::all_zeros(),
                    merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                    time: 0,
                    bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
                    nonce: 0,
                },
                txdata,
            };
            block.header.merkle_root = block.compute_merkle_root().expect("has transactions");
            block.header
        };

        let older = header_over(vec![coinbase.clone(), unrelated_transaction(2)]);
        validator.propagate_solution(1, &coinbase, &older).await;
        assert!(submitted.try_recv().is_err(), "an older job's block");

        let current = header_over(vec![coinbase.clone(), kept.clone()]);
        validator.propagate_solution(1, &coinbase, &current).await;
        match submitted.try_recv() {
            Ok(JdRequest::PushSolution { block }) => {
                assert_eq!(block.txdata, vec![coinbase.clone(), kept]);
            }
            _ => panic!("the block on the kept transactions must be submitted"),
        }

        validator.session_closed(1);
        validator.propagate_solution(1, &coinbase, &current).await;
        assert!(submitted.try_recv().is_err(), "a closed session's block");
    }

    /// A declaration built for the old tip is `stale-chain-tip`, the one code a
    /// JDC retries; one for the new height is accepted.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_declaration_for_the_previous_tip_is_stale() {
        let Some((node, validator, cancel)) = real_validator().await else {
            return;
        };
        let height = node.current_height().await.expect("height") + 1;
        node.generate_to_self(1).await.expect("mine a block");
        // Long enough for the runtime's `waitNext` to see the new tip.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        let verdict = declare(&validator, &coinbase(height), &[], None).await;
        assert!(
            matches!(&verdict, JobVerdict::Rejected(code) if code == "stale-chain-tip"),
            "got {verdict:?}"
        );
        let verdict = declare(&validator, &coinbase(height + 1), &[], None).await;
        assert!(matches!(verdict, JobVerdict::Accepted), "got {verdict:?}");

        cancel.cancel();
        node.shutdown().await.expect("regtest shutdown");
    }

    /// A supplied transaction counts only under the wtxid it hashes to, and
    /// one that was not declared refuses the declaration.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_supplied_transaction_that_was_not_declared_refuses_the_declaration() {
        let Some((node, validator, cancel)) = real_validator().await else {
            return;
        };
        let height = node.current_height().await.expect("height") + 1;
        let coinbase = coinbase(height);
        let other = bitcoin::consensus::serialize(&unrelated_transaction(2));
        let wtxids = [unrelated_transaction(1).compute_wtxid().to_byte_array()];

        let verdict = declare(&validator, &coinbase, &wtxids, Some(&[])).await;
        assert!(
            matches!(verdict, JobVerdict::NeedsTransactions),
            "control: the declared transaction is reported missing, got {verdict:?}"
        );
        let verdict = declare(&validator, &coinbase, &wtxids, Some(&[&other])).await;
        assert!(
            matches!(&verdict, JobVerdict::Rejected(code) if code == "invalid-job"),
            "got {verdict:?}"
        );

        cancel.cancel();
        node.shutdown().await.expect("regtest shutdown");
    }

    /// A node that is gone refuses declarations instead of leaving them open.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_node_refuses_declarations() {
        let Some((node, validator, _cancel)) = real_validator().await else {
            return;
        };
        let height = node.current_height().await.expect("height") + 1;
        node.shutdown().await.expect("regtest shutdown");
        let verdict = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            declare(&validator, &coinbase(height), &[], None),
        )
        .await
        .expect("an answer");
        assert!(
            matches!(&verdict, JobVerdict::Rejected(code) if code == ERR_INTERNAL),
            "got {verdict:?}"
        );
    }

    /// A declaration queued when the connection ends is refused, though its
    /// request is never taken off the queue.
    #[tokio::test]
    async fn a_queued_declaration_is_refused_when_the_connection_ends() {
        let (requests, queue) = async_channel::unbounded();
        let ended = CancellationToken::new();
        let validator: Arc<dyn DeclaredJobValidator> = Arc::new(ProductionJobValidator {
            requests,
            ended: ended.clone(),
            accepted_txs: Mutex::default(),
        });
        let job = coinbase(1);
        let end = async {
            while queue.is_empty() {
                tokio::task::yield_now().await;
            }
            ended.cancel();
        };
        let (verdict, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(declare(&validator, &job, &[], None), end)
        })
        .await
        .expect("must not wait forever");
        assert!(matches!(&verdict, JobVerdict::Rejected(code) if code == ERR_INTERNAL));
        assert_eq!(queue.len(), 1, "precondition: the request is still queued");
    }

    #[tokio::test]
    async fn an_unreachable_socket_fails_the_connect() {
        let result = ProductionJobValidator::connect(
            "/definitely/not/a/node.sock".into(),
            CancellationToken::new(),
        )
        .await;
        assert!(result.is_err_and(|e| e.contains("/definitely/not/a/node.sock")));
    }

    /// A non-witness tx spending a nonexistent output; `tag` makes it distinct.
    fn unrelated_transaction(tag: u32) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x11; 32]),
                    vout: tag,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_op_return([]),
            }],
        }
    }
}
