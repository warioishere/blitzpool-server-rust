// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dedicated OS thread hosting `BitcoinCoreSv2TDP` in a `LocalSet`, because the
//! upstream type is `!Send`. Two bridge tasks translate between the pool's tokio
//! channels and the TDP's `async_channel`s; one `CancellationToken` stops the TDP
//! and both bridges when the `TdpHandle` is dropped.

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;

use async_channel::{Receiver as AcReceiver, Sender as AcSender};
use bitcoin_core_sv2::runtime_api::template_distribution_protocol as tdp_runtime;
use stratum_core::{
    parsers_sv2::TemplateDistributionOwned,
    template_distribution_sv2::{
        CoinbaseOutputConstraints, RequestTransactionData, SubmitSolutionOwned,
    },
};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::{TdpCoinbaseConstraints, TdpConfig};
use crate::connection::{Connection, LiveConnection};
use crate::error::TdpError;
use crate::message::{TdpRequest, TemplateUpdate};

/// How many templates the runtime keeps open at one chain tip: all of them.
/// A `SubmitSolution` names the template its job was built from, and Core
/// rebuilds the block from that template, so a destroyed one loses the block.
/// SV1 and SV2 jobs stay valid for the whole tip (`bp-jobs-lifecycle` retires
/// them only on a new block), so every template of the tip must stay open
/// until the tip changes. The runtime logs a memory warning for this value.
const MAX_SAME_TIP_TEMPLATES: Option<usize> = Some(usize::MAX);

/// Spawns the dedicated TDP thread. Returns once the TDP's `new()` call has
/// completed (success or failure). The thread itself keeps running until
/// the cancellation token fires.
pub(crate) fn spawn_worker(
    config: TdpConfig,
    cancel: CancellationToken,
    submit_rx: mpsc::Receiver<TdpRequest>,
    templates_tx: broadcast::Sender<TemplateUpdate>,
    live: LiveConnection,
) -> Result<std::thread::JoinHandle<()>, TdpError> {
    if !config.socket_path.exists() {
        return Err(TdpError::SocketPathNotFound(config.socket_path.clone()));
    }

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

    let join = std::thread::Builder::new()
        .name("bp-tdp-worker".into())
        .spawn(move || {
            run_thread(config, cancel, submit_rx, templates_tx, live, ready_tx);
        })
        .map_err(|e| TdpError::WorkerSpawn(e.to_string()))?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(join),
        Ok(Err(reason)) => Err(TdpError::WorkerStartup(reason)),
        Err(_) => Err(TdpError::WorkerStartup(
            "worker thread exited before signalling readiness".into(),
        )),
    }
}

fn run_thread(
    config: TdpConfig,
    cancel: CancellationToken,
    submit_rx: mpsc::Receiver<TdpRequest>,
    templates_tx: broadcast::Sender<TemplateUpdate>,
    live: LiveConnection,
    ready_tx: std::sync::mpsc::SyncSender<Result<(), String>>,
) {
    let socket_path: PathBuf = config.socket_path.clone();
    // The reservation in force: seeded from config, replaced by every
    // `SetCoinbaseConstraints`, and the one each (re)connect advertises, so a
    // bitcoind restart keeps a raised reservation. Single-threaded worker.
    let coinbase_constraints = Rc::new(Cell::new(config.coinbase_constraints));
    let fee_threshold = config.fee_threshold;
    let min_interval = config.min_interval_secs;
    let reconnect_backoff = config.reconnect_backoff;

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("tokio runtime build failed: {e}")));
            cancel.cancel();
            return;
        }
    };

    let local_set = tokio::task::LocalSet::new();

    local_set.block_on(&runtime, async move {
        // `submit_rx` must survive reconnects, so `bridge_in` hands it back
        // when its connection ends.
        let mut submit_rx = submit_rx;
        // Signalled once, on the first connection outcome: a boot failure is
        // fatal, a later disconnect is recoverable and has nobody to tell.
        let mut ready_tx = Some(ready_tx);
        let mut connection = Connection::FIRST;

        loop {
            if cancel.is_cancelled() {
                break;
            }

            // Per-connection token: ends this connection's bridges without
            // tearing down the channels shared across reconnects.
            let conn_cancel = cancel.child_token();

            // Re-created per connection: the library takes ownership of one half.
            let (into_tdp_tx, into_tdp_rx) =
                async_channel::unbounded::<TemplateDistributionOwned>();
            let (from_tdp_tx, from_tdp_rx) =
                async_channel::unbounded::<TemplateDistributionOwned>();

            let tdp = match tdp_runtime::new(
                &socket_path,
                fee_threshold,
                min_interval,
                MAX_SAME_TIP_TEMPLATES,
                into_tdp_rx,
                from_tdp_tx,
                conn_cancel.clone(),
            )
            .await
            {
                Ok(tdp) => tdp,
                Err(e) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(format!("BitcoinCoreSv2TDP::new failed: {e:?}")));
                        cancel.cancel();
                        return;
                    }
                    // Miners keep the last template while bitcoin-core is down.
                    warn!(
                        socket = %socket_path.display(),
                        error = ?e,
                        backoff_secs = reconnect_backoff.as_secs(),
                        "bp-tdp-worker reconnect failed; retrying"
                    );
                    if sleep_or_cancelled(reconnect_backoff, &cancel).await {
                        break;
                    }
                    continue;
                }
            };

            info!(
                socket = %socket_path.display(),
                fee_threshold,
                min_interval,
                "bp-tdp-worker connected to bitcoin-core IPC"
            );

            // The TDP distributes no templates before it has seen
            // CoinbaseOutputConstraints, so every connection gets them.
            if let Err(e) =
                send_coinbase_constraints(&into_tdp_tx, coinbase_constraints.get()).await
            {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(format!(
                        "failed to send initial CoinbaseOutputConstraints: {e}"
                    )));
                    cancel.cancel();
                    return;
                }
                warn!(error = %e, "bp-tdp-worker: re-arming constraints after reconnect failed; retrying");
                conn_cancel.cancel();
                if sleep_or_cancelled(reconnect_backoff, &cancel).await {
                    break;
                }
                continue;
            }

            live.up(connection);
            let bridge_out_handle = {
                let conn_cancel = conn_cancel.clone();
                let templates_tx = templates_tx.clone();
                tokio::task::spawn_local(bridge_out(
                    from_tdp_rx,
                    templates_tx,
                    connection,
                    conn_cancel,
                ))
            };
            let bridge_in_handle = {
                let conn_cancel = conn_cancel.clone();
                let into_tdp_tx = into_tdp_tx.clone();
                let live = live.clone();
                let in_force = coinbase_constraints.clone();
                // Down as soon as nothing is forwarded any more, which is
                // before `run` below has wound up.
                tokio::task::spawn_local(async move {
                    let submit_rx =
                        bridge_in(submit_rx, into_tdp_tx, connection, conn_cancel, in_force).await;
                    live.down();
                    submit_rx
                })
            };

            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Ok(()));
            }

            // Returns on IPC disconnect or pool shutdown.
            let mut tdp = tdp;
            tdp.run().await;

            connection = connection.next();
            conn_cancel.cancel();
            submit_rx = match bridge_in_handle.await {
                Ok(rx) => rx,
                Err(e) => {
                    // A panicked bridge took `submit_rx` with it: the request path is dead.
                    error!(error = %e, "bp-tdp-worker: bridge_in task panicked; aborting worker");
                    cancel.cancel();
                    return;
                }
            };
            let _ = bridge_out_handle.await;

            if cancel.is_cancelled() {
                info!("bp-tdp-worker shut down cleanly");
                break;
            }

            warn!(
                backoff_secs = reconnect_backoff.as_secs(),
                "bp-tdp-worker: bitcoin-core IPC disconnected; reconnecting"
            );
            if sleep_or_cancelled(reconnect_backoff, &cancel).await {
                break;
            }
        }
    });
}

/// Returns `true` when `cancel` cut the backoff short, so the reconnect loop stops.
async fn sleep_or_cancelled(backoff: std::time::Duration, cancel: &CancellationToken) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(backoff) => false,
    }
}

async fn send_coinbase_constraints(
    into_tdp_tx: &AcSender<TemplateDistributionOwned>,
    constraints: TdpCoinbaseConstraints,
) -> Result<(), String> {
    into_tdp_tx
        .send(constraints_message(constraints))
        .await
        .map_err(|e| e.to_string())
}

fn constraints_message(constraints: TdpCoinbaseConstraints) -> TemplateDistributionOwned {
    TemplateDistributionOwned::CoinbaseOutputConstraints(CoinbaseOutputConstraints {
        coinbase_output_max_additional_size: constraints.max_additional_size,
        coinbase_output_max_additional_sigops: constraints.max_additional_sigops,
    })
}

async fn bridge_out(
    from_tdp_rx: AcReceiver<TemplateDistributionOwned>,
    templates_tx: broadcast::Sender<TemplateUpdate>,
    connection: Connection,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                debug!("bridge_out: cancellation triggered, exiting");
                return;
            }
            recv = from_tdp_rx.recv() => match recv {
                Ok(msg) => {
                    if let Some(update) = TemplateUpdate::from_upstream(&msg) {
                        // Without subscribers the template is simply dropped.
                        let _ = templates_tx.send(connection.tagged(update));
                    } else {
                        debug!("bridge_out: dropping non-outbound payload variant");
                    }
                }
                Err(_) => {
                    debug!("bridge_out: TDP outbound channel closed");
                    return;
                }
            }
        }
    }
}

/// Forwards pool requests for one connection, then returns `submit_rx` so the
/// pool-side sender stays valid across reconnects. A new reservation is kept
/// in `in_force` for the next connection to advertise.
async fn bridge_in(
    mut submit_rx: mpsc::Receiver<TdpRequest>,
    into_tdp_tx: AcSender<TemplateDistributionOwned>,
    connection: Connection,
    cancel: CancellationToken,
    in_force: Rc<Cell<TdpCoinbaseConstraints>>,
) -> mpsc::Receiver<TdpRequest> {
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                debug!("bridge_in: cancellation triggered, exiting");
                return submit_rx;
            }
            req = submit_rx.recv() => match req {
                Some(req) => {
                    let msg = match req {
                        TdpRequest::SetCoinbaseConstraints {
                            max_additional_size,
                            max_additional_sigops,
                        } => {
                            let constraints = TdpCoinbaseConstraints {
                                max_additional_size,
                                max_additional_sigops,
                            };
                            in_force.set(constraints);
                            constraints_message(constraints)
                        }
                        TdpRequest::RequestTransactionData { template_id } => {
                            let Some(template_id) = connection.node_id(template_id) else {
                                debug!(template_id, "bridge_in: template of an ended connection");
                                continue;
                            };
                            TemplateDistributionOwned::RequestTransactionData(
                                RequestTransactionData { template_id },
                            )
                        }
                        TdpRequest::SubmitSolution {
                            template_id,
                            version,
                            header_timestamp,
                            header_nonce,
                            coinbase_tx,
                        } => {
                            // Queued just as its connection ended.
                            let Some(node_id) = connection.node_id(template_id) else {
                                error!(
                                    template_id,
                                    "bridge_in: the solved block's template is from an ended \
                                     bitcoin-core connection — the block is lost"
                                );
                                continue;
                            };
                            match make_submit_solution(
                                node_id,
                                version,
                                header_timestamp,
                                header_nonce,
                                coinbase_tx,
                            ) {
                                Ok(m) => m,
                                Err(e) => {
                                    error!(
                                        error = %e,
                                        template_id,
                                        "bridge_in: rejecting malformed SubmitSolution"
                                    );
                                    continue;
                                }
                            }
                        }
                    };

                    if let Err(e) = into_tdp_tx.send(msg).await {
                        warn!(error = %e, "bridge_in: TDP inbound channel closed");
                        return submit_rx;
                    }
                }
                None => {
                    debug!("bridge_in: handle dropped, exiting");
                    return submit_rx;
                }
            }
        }
    }
}

fn make_submit_solution(
    template_id: u64,
    version: u32,
    header_timestamp: u32,
    header_nonce: u32,
    coinbase_tx: Vec<u8>,
) -> Result<TemplateDistributionOwned, String> {
    let coinbase_tx = stratum_core::binary_sv2::B064KOwned::try_from(coinbase_tx)
        .map_err(|e| format!("coinbase_tx too large for B064K: {e:?}"))?;

    Ok(TemplateDistributionOwned::SubmitSolution(
        SubmitSolutionOwned {
            template_id,
            version,
            ntime: header_timestamp,
            nonce: header_nonce,
            coinbase_tx,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_rejects_missing_socket_path() {
        let cfg = TdpConfig::new("/definitely/does/not/exist/bp-tdp.sock");
        let cancel = CancellationToken::new();
        let (_submit_tx, submit_rx) = mpsc::channel(1);
        let (templates_tx, _) = broadcast::channel::<TemplateUpdate>(4);
        let err = spawn_worker(
            cfg,
            cancel,
            submit_rx,
            templates_tx,
            LiveConnection::default(),
        )
        .expect_err("non-existent socket should fail fast");
        assert!(matches!(err, TdpError::SocketPathNotFound(_)));
    }

    #[tokio::test]
    async fn sleep_or_cancelled_returns_true_when_already_cancelled() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let stop = sleep_or_cancelled(std::time::Duration::from_secs(3600), &cancel).await;
        assert!(stop, "pre-cancelled token must short-circuit the backoff");
    }

    #[tokio::test]
    async fn sleep_or_cancelled_returns_false_after_full_backoff() {
        let cancel = CancellationToken::new();
        let stop = sleep_or_cancelled(std::time::Duration::from_millis(5), &cancel).await;
        assert!(!stop, "uncancelled backoff must elapse and report no-stop");
    }

    #[tokio::test]
    async fn sleep_or_cancelled_wakes_early_on_mid_wait_cancel() {
        let cancel = CancellationToken::new();
        let child = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            child.cancel();
        });
        let start = std::time::Instant::now();
        let stop = sleep_or_cancelled(std::time::Duration::from_secs(60), &cancel).await;
        assert!(stop, "cancel during wait must report stop");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "must wake on cancel, not wait the full backoff"
        );
    }

    /// A reservation set at runtime is the one the next connection
    /// advertises, not the boot value.
    #[tokio::test]
    async fn a_runtime_reservation_is_kept_for_the_next_connection() {
        let boot = TdpCoinbaseConstraints {
            max_additional_size: 100,
            max_additional_sigops: 0,
        };
        let in_force = Rc::new(Cell::new(boot));
        let (submit_tx, submit_rx) = mpsc::channel(4);
        let (into_tdp_tx, into_tdp_rx) = async_channel::unbounded();
        let cancel = CancellationToken::new();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let bridge = tokio::task::spawn_local(bridge_in(
                    submit_rx,
                    into_tdp_tx,
                    Connection::FIRST,
                    cancel.clone(),
                    in_force.clone(),
                ));
                submit_tx
                    .send(TdpRequest::SetCoinbaseConstraints {
                        max_additional_size: 9_000,
                        max_additional_sigops: 4,
                    })
                    .await
                    .unwrap();
                let forwarded = into_tdp_rx.recv().await.expect("forwarded to the TDP");
                assert!(matches!(
                    forwarded,
                    TemplateDistributionOwned::CoinbaseOutputConstraints(c)
                        if c.coinbase_output_max_additional_size == 9_000
                ));
                cancel.cancel();
                bridge.await.unwrap();
            })
            .await;
        let kept = in_force.get();
        assert_eq!(kept.max_additional_size, 9_000, "not the boot value");
        assert_eq!(kept.max_additional_sigops, 4);
    }

    /// A block queued as its connection ended is not submitted under the
    /// number the next connection gives another template.
    #[tokio::test]
    async fn a_solution_for_an_ended_connection_is_not_forwarded() {
        let solution = |template_id| TdpRequest::SubmitSolution {
            template_id,
            version: 0,
            header_timestamp: 0,
            header_nonce: 0,
            coinbase_tx: vec![0; 64],
        };
        let new_template = |id| {
            TemplateUpdate::RequestTransactionDataError(
                crate::message::RequestTransactionDataError {
                    template_id: id,
                    error_code: String::new(),
                },
            )
        };
        let pool_id = |connection: Connection| match connection.tagged(new_template(5)) {
            TemplateUpdate::RequestTransactionDataError(e) => e.template_id,
            _ => unreachable!(),
        };
        let now = Connection::FIRST.next();
        let (submit_tx, submit_rx) = mpsc::channel(4);
        let (into_tdp_tx, into_tdp_rx) = async_channel::unbounded();
        let in_force = Rc::new(Cell::new(TdpCoinbaseConstraints::default()));
        submit_tx
            .send(solution(pool_id(Connection::FIRST)))
            .await
            .unwrap();
        submit_tx.send(solution(pool_id(now))).await.unwrap();
        drop(submit_tx);
        bridge_in(
            submit_rx,
            into_tdp_tx,
            now,
            CancellationToken::new(),
            in_force,
        )
        .await;
        match into_tdp_rx.try_recv() {
            Ok(TemplateDistributionOwned::SubmitSolution(s)) => {
                assert_eq!(s.template_id, 5, "the node's own number");
            }
            other => panic!("the live connection's solution is forwarded, got {other:?}"),
        }
        assert!(into_tdp_rx.try_recv().is_err(), "the other one is not");
    }

    #[test]
    fn child_token_cascades_from_parent() {
        // Pool shutdown must reach the per-connection token of the reconnect loop.
        let parent = CancellationToken::new();
        let child = parent.child_token();
        assert!(!child.is_cancelled());
        parent.cancel();
        assert!(
            child.is_cancelled(),
            "child must cascade from parent cancel"
        );
    }
}
