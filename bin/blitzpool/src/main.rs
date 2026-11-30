// SPDX-License-Identifier: AGPL-3.0-or-later

// Workspace lints deny `print_stderr` to keep library diagnostics in
// `tracing`. The binary is the exception: startup errors and hints go to
// stderr too, so the operator sees them under any `RUST_LOG` filter.
#![allow(clippy::print_stderr)]

//! `blitzpool` binary entry-point: loads `AppConfig`, boots the foundation
//! handles, engines and hooks, then wires each subsystem by the process's roles.

// Process-wide allocator: glibc malloc fragments under the pool's
// small-alloc / free pattern (per-connection buffers, query results), and
// jemalloc bounds RSS. Linux only; tikv-jemallocator lacks Windows MSVC.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod api_server;
mod block_confirmation;
mod block_found_consumer;
mod block_reconcile;
mod block_sink;
mod blockparty_service;
mod boot;
mod cache_sync;
mod coinbase_autoscaler;
mod coinbase_tags;
mod crons;
mod custom_extranonce;
mod device_status;
mod device_status_consumer;
mod device_status_gate;
mod dispatcher;
mod engines;
mod group_service;
mod hooks;
mod jdp;
mod jdp_hooks;
mod join_request_notify;
mod listeners;
mod live_mode_marker;
mod live_sessions;
mod membership;
mod network_difficulty;
mod one_line_log;
mod payout_resolver;
mod pending_blocks;
mod redis_backup;
mod rejected_consumer;
mod runtime_diag;
mod satellite_consumer;
mod settlement;
mod stratum;
mod stratum_v1;
mod stratum_v2;
mod stream_monitor;
mod stream_trim;
#[cfg(test)]
mod test_fixtures;
mod tip_median_time;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use bp_config::{AppConfig, ConfigError, Role};
use clap::Parser;

use crate::api_server::{ApiServerError, ApiServerHandle};
use crate::boot::{BootError, FoundationHandles};
use crate::crons::CronHandles;
use crate::engines::{EngineError, EngineHandles};
use crate::group_service::GroupServiceSpawnError;
use crate::hooks::HooksError;
use crate::jdp::{JdpHandles, JdpSpawnError};
use crate::listeners::{ListenerHandles, ListenerSpawnError};
use crate::stratum::{StratumHandles, StratumSpawnError};

/// CLI surface, kept deliberately small.
#[derive(Debug, Parser)]
#[command(
    name = "blitzpool",
    about = "Blitzpool — Rust port of the Stratum + PPLNS + Group-Solo Bitcoin mining pool",
    version
)]
struct Cli {
    /// Path to the TOML config file. Falls back to `./blitzpool.toml`
    /// when not set; operators typically point this at a file under
    /// `.local/` so secrets stay out of git.
    #[arg(long, default_value = "./blitzpool.toml")]
    config: PathBuf,

    /// Parse the config file, log the startup summary, and exit
    /// without binding any sockets or contacting any external service.
    #[arg(long)]
    check_config: bool,

    /// Parse config, spawn the foundation handles (Postgres, Redis,
    /// BitcoinRpc, TDP, GeoIP, Metrics), then exit cleanly. Validates that
    /// a deployment can reach its external dependencies. `--check-config`
    /// short-circuits this.
    #[arg(long)]
    check_boot: bool,

    /// Like `--check-boot` but extends through engine spawning
    /// (PPLNS / Group-Solo / ShareStats / SessionPersistence).
    #[arg(long)]
    check_engines: bool,

    /// Like `--check-engines` but extends through production hook
    /// construction (SMTP adapter init, GroupServiceHooks wiring, and on the
    /// `notify` role the FCM / Web-Push adapters), so any referenced files
    /// (FCM service-account JSON, VAPID PEM) must load there.
    #[arg(long)]
    check_hooks: bool,

    /// Like `--check-hooks` but extends through binding the bp-api
    /// HTTP listener on `[api] port`. Exits as soon as the listener
    /// is up — useful for verifying the port isn't already in use.
    #[arg(long)]
    check_api: bool,

    /// Like `--check-api` but extends through binding the unified
    /// SV1+SV2 Stratum listeners and the JDP port. Exits once all
    /// listeners are up.
    #[arg(long)]
    check_stratum: bool,

    /// Skip the bitcoin-rpc `getnetworkinfo` liveness ping during
    /// boot, so the rest of the stack can be validated before the node
    /// is online. Never set in production.
    #[arg(long)]
    skip_bitcoin_rpc_liveness: bool,

    /// Skip the TDP worker spawn entirely, to verify the api / engines
    /// layer without the bitcoin-core IPC socket. No Stratum or JDP listener
    /// binds.
    #[arg(long)]
    skip_tdp: bool,

    /// Override the config's deployment roles (comma-separated:
    /// `front,api,payout,stats,notify`), so every container can mount the
    /// same config and differ only by `--roles` / `BLITZPOOL_ROLES`.
    #[arg(long, env = "BLITZPOOL_ROLES", value_delimiter = ',')]
    roles: Vec<Role>,

    /// List the available `redis_state_backup` snapshots (newest first) and
    /// exit. Connects PG only — use to pick a `--restore-at` before a restore.
    #[arg(long)]
    list_redis_backups: bool,

    /// MANUALLY restore the PPLNS + Group-Solo Redis state from a backup
    /// snapshot, then exit. Default is a dry-run (prints the plan); pass
    /// `--restore-force` to actually write. Picks the newest snapshot unless
    /// `--restore-at` is given. Never runs automatically.
    #[arg(long)]
    restore_redis_state: bool,

    /// `captured_at` (epoch ms) of the snapshot to restore. Defaults to the
    /// newest. See `--list-redis-backups`.
    #[arg(long)]
    restore_at: Option<i64>,

    /// Which scope to restore: `all` (default), `pplns`, or `groupsolo`.
    #[arg(long, default_value = "all")]
    restore_scope: String,

    /// Actually perform the restore (`RESTORE ... REPLACE`). Without this the
    /// `--restore-redis-state` run is a dry-run. Overwrites the snapshot's keys
    /// in the live Redis — keys not in the snapshot are left untouched.
    #[arg(long)]
    restore_force: bool,

    /// Print a new `[sv2] authority_privkey_hex` and its public key, then
    /// exit. Needs no config.
    #[arg(long)]
    sv2_keygen: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let cli = Cli::parse();
    if cli.sv2_keygen {
        return print_sv2_keypair();
    }
    tracing::info!(config = %cli.config.display(), "loading config");

    let mut cfg = match AppConfig::load(&cli.config) {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(%err, "config load failed");
            eprintln!("blitzpool: {err}");
            print_config_error_help(&err);
            return ExitCode::from(2);
        }
    };
    // Lets every container share one config file and differ only by roles.
    if !cli.roles.is_empty() {
        tracing::info!(roles = ?cli.roles, "roles overridden from CLI/env");
        cfg.roles = cli.roles.clone();
    }
    log_startup_summary(&cfg);

    if cli.check_config {
        tracing::info!("--check-config given; exiting after successful parse");
        return ExitCode::SUCCESS;
    }

    // Redis-state backup tools need only PG (+ Redis to restore) and no full
    // boot, so they work during recovery while the rest of the stack is down.
    if cli.list_redis_backups || cli.restore_redis_state {
        let db = match boot::spawn_pg(&cfg.database).await {
            Ok(db) => db,
            Err(err) => {
                tracing::error!(%err, "redis-state tool: postgres connect failed");
                eprintln!("blitzpool: postgres connect failed: {err}");
                return ExitCode::from(2);
            }
        };
        if cli.list_redis_backups {
            return match redis_backup::list_snapshots(db.pool()).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("blitzpool: {err}");
                    ExitCode::from(1)
                }
            };
        }
        let scope = match redis_backup::ScopeFilter::parse(&cli.restore_scope) {
            Some(scope) => scope,
            None => {
                eprintln!(
                    "blitzpool: invalid --restore-scope '{}' (expected all|pplns|groupsolo)",
                    cli.restore_scope
                );
                return ExitCode::from(2);
            }
        };
        let mut redis = match boot::spawn_redis(&cfg.redis).await {
            Ok(redis) => redis,
            Err(err) => {
                eprintln!("blitzpool: redis connect failed: {err}");
                return ExitCode::from(2);
            }
        };
        return match redis_backup::run_restore(
            db.pool(),
            &mut redis,
            cli.restore_at,
            scope,
            cli.restore_force,
        )
        .await
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("blitzpool: restore failed: {err}");
                ExitCode::from(1)
            }
        };
    }

    // After `--check-config`, since roles usually arrive via BLITZPOOL_ROLES
    // at deploy time.
    if cfg.effective_roles().is_empty() {
        tracing::error!(
            "no roles configured: set BLITZPOOL_ROLES (e.g. =front) or a `roles` \
             list in the config"
        );
        eprintln!(
            "blitzpool: no roles configured — set BLITZPOOL_ROLES (front / api / \
             payout,stats / notify) or a `roles` list in the config"
        );
        return ExitCode::from(2);
    }

    // The front produces shares to a stream a separate payout process
    // consumes; both in one process would silently drop the money path.
    if cfg.has_role(Role::Front) && cfg.has_role(Role::Payout) {
        tracing::error!(
            "invalid roles: a single process cannot run both `front` and `payout` \
             — run the front (core) and the payout back (satellite) as separate \
             processes"
        );
        eprintln!(
            "blitzpool: invalid roles — `front` and `payout` cannot share a \
             process; run them as separate core + satellite processes"
        );
        return ExitCode::from(2);
    }

    // The share statistics run on the payout process's stream consumer, so
    // one without the other would leave half of that consumer unrun.
    if cfg.has_role(Role::Stats) != cfg.has_role(Role::Payout) {
        tracing::error!(
            "invalid roles: `stats` and `payout` run together in one process — \
             configure both or neither"
        );
        eprintln!("blitzpool: invalid roles — `stats` and `payout` must be configured together");
        return ExitCode::from(2);
    }

    let boot_opts = boot::BootOptions {
        skip_bitcoin_rpc_liveness: cli.skip_bitcoin_rpc_liveness,
        skip_tdp: cli.skip_tdp,
    };
    let handles = match boot::boot(&cfg, boot_opts).await {
        Ok(h) => h,
        Err(err) => {
            tracing::error!(%err, "foundation boot failed");
            eprintln!("blitzpool: {err}");
            print_boot_error_help(&err);
            return ExitCode::from(3);
        }
    };
    log_handles_summary(&handles, cli.skip_bitcoin_rpc_liveness);

    if cli.check_boot {
        tracing::info!("--check-boot given; exiting after successful boot");
        return ExitCode::SUCCESS;
    }

    let engines = match engines::spawn(&cfg, &handles).await {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(%err, "engine spawn failed");
            eprintln!("blitzpool: {err}");
            print_engine_error_help(&err);
            return ExitCode::from(4);
        }
    };
    log_engines_summary(&engines);

    if cli.check_engines {
        tracing::info!("--check-engines given; exiting after successful engine spawn");
        return ExitCode::SUCCESS;
    }

    let production_hooks = match hooks::spawn(&cfg, &engines).await {
        Ok(h) => h,
        Err(err) => {
            tracing::error!(%err, "hooks spawn failed");
            eprintln!("blitzpool: {err}");
            print_hooks_error_help(&err);
            return ExitCode::from(5);
        }
    };

    if cli.check_hooks {
        tracing::info!("--check-hooks given; exiting after successful hook spawn");
        return ExitCode::SUCCESS;
    }

    // Each subsystem is gated on this process's roles: front = Stratum, JDP,
    // share producer; api = HTTP; accounting (payout+stats) = consumers,
    // ledger, crons; notify = dispatcher, listeners, notification fan-out.
    let is_front = cfg.has_role(Role::Front);
    let is_api = cfg.has_role(Role::Api);
    // `stats` comes with `payout` (refused otherwise above).
    let is_accounting = cfg.has_role(Role::Payout);
    let is_notify = cfg.has_role(Role::Notify);
    // Front and payout never share a process (refused above), so a front is
    // the producer of the share and block streams.
    let consumes_streams = is_accounting && !is_front;
    // A front produces the notify events (block-found, device-status) for a
    // separate notify process to consume.
    let consumes_notify_streams = is_notify && !is_front;
    // Warn so a missing separate `notify` process is noticed.
    if is_accounting && !is_notify {
        tracing::warn!(
            "roles: this process runs accounting WITHOUT notify — notifications \
             (FCM/Web-Push/Telegram/ntfy, block-found + device-status pushes, \
             best-diff/hourly/network-diff crons) are handled by a separate \
             `notify` process. Ensure one is running, or add `notify` here."
        );
    }

    // Telegram/ntfy listeners and the dispatcher belong to the `notify` role;
    // elsewhere they are inert.
    let listeners = if is_notify {
        match listeners::spawn(&cfg, &handles, &engines) {
            Ok(h) => h,
            Err(err) => {
                tracing::error!(%err, "listeners spawn failed");
                eprintln!("blitzpool: {err}");
                print_listener_error_help(&err);
                return ExitCode::from(10);
            }
        }
    } else {
        listeners::ListenerHandles::disabled()
    };
    listeners.log_summary(is_notify);

    // `None` when no transport is wired, so the `notify_*` calls are no-ops.
    let dispatcher = if is_notify {
        dispatcher::build(&handles, &production_hooks, &listeners, &cfg)
    } else {
        None
    };

    // Device-status debounce lives with the dispatcher, so every producer
    // feeds one instance and a device is judged once.
    let device_status_gate = dispatcher.as_ref().map(|_| {
        let ds = &cfg.notifications.device_status;
        crate::device_status_gate::build(
            bp_notifications::dispatcher::DeviceGateConfig {
                offline_grace: Duration::from_secs(ds.offline_grace_secs),
                online_dwell: Duration::from_secs(ds.online_dwell_secs),
                coalesce_window: Duration::from_secs(ds.coalesce_window_secs),
                recheck_interval: Duration::from_secs(ds.recheck_interval_secs),
            },
            handles.db.pool().clone(),
            handles.redis.clone(),
        )
    });

    // The group and Blockparty routing caches exist only where they are read:
    // the front's routing and the API's group endpoints.
    let membership = if is_front || is_api {
        let group = match group_service::spawn(
            &handles,
            &production_hooks,
            cfg.group_solo
                .as_ref()
                .map_or_else(bp_config::default_group_solo_coinbase_weight_budget, |g| {
                    g.coinbase_weight_budget
                }),
        )
        .await
        {
            Ok(g) => g,
            Err(err) => {
                tracing::error!(%err, "group-service spawn failed");
                eprintln!("blitzpool: {err}");
                print_group_service_error_help(&err);
                return ExitCode::from(7);
            }
        };
        let blockparty = match cfg
            .blockparty
            .as_ref()
            .zip(engines.blockparty_payouts.as_ref())
        {
            Some((bp_cfg, payouts)) => {
                match blockparty_service::spawn(bp_cfg, payouts, &group).await {
                    Ok(bp) => Some(bp),
                    Err(err) => {
                        tracing::error!(%err, "blockparty spawn failed");
                        eprintln!("blitzpool: {err}");
                        return ExitCode::from(11);
                    }
                }
            }
            None => None,
        };
        if let Some(ref bp) = blockparty {
            // The first share of a routable admin promotes the party READY →
            // ACTIVE. Only on the front: the accepted composite exists there,
            // and its party cache is the one cache_sync keeps current.
            if let Some(accepted_sink) = engines.accepted_sink.as_ref() {
                accepted_sink.push(Arc::new(
                    crate::blockparty_service::BlockpartyAcceptedShareSink::new(bp.service.clone()),
                ));
            }
            // Group joins refuse addresses already in a Blockparty.
            group
                .service
                .set_blockparty_reader(bp.membership_reader.clone());
        }
        Some(membership::Membership {
            group,
            blockparty,
            session_kicks: tokio::sync::broadcast::channel(membership::SESSION_KICKS_CAPACITY).0,
        })
    } else {
        None
    };

    let api = match membership.as_ref().filter(|_| is_api) {
        Some(m) => match api_server::spawn(&cfg, &handles, &engines, &production_hooks, m).await {
            Ok(h) => Some(h),
            Err(err) => {
                tracing::error!(%err, "api server failed to start");
                eprintln!("blitzpool: {err}");
                print_api_error_help(&err);
                return ExitCode::from(6);
            }
        },
        None => None,
    };
    log_api_summary(api.as_ref(), is_api);

    if cli.check_api {
        tracing::info!("--check-api given; exiting after api phase");
        return ExitCode::SUCCESS;
    }

    // ext 0x0003/Implementation Notes settlement fan-out: `payout` books while
    // `front` holds the JDP registry, so every booking path signals both.
    // Created before the confirmation watcher and the block-found applier,
    // which settle through it.
    let settle_signal = crate::settlement::SettlementSignal::new(handles.redis.clone());

    // One JDP bridge shared by both servers: JDP registers declared jobs, the
    // SV2 mining server resolves `SetCustomMiningJob` against them. A second
    // bridge would leave the mining side reading a registry nobody writes.
    let jdp_bridge = stratum_v2::build_bridge();

    // The groups' coinbase tags, for the front's coinbases; `cache_sync`
    // keeps them current.
    let coinbase_tags = if is_front {
        match crate::coinbase_tags::CoinbaseTagCache::load(handles.db.pool()).await {
            Ok(cache) => Some(Arc::new(cache)),
            Err(err) => {
                tracing::error!(%err, "coinbase tag cache load failed");
                eprintln!("blitzpool: {err}");
                return ExitCode::from(7);
            }
        }
    } else {
        None
    };

    // One payout resolver for SV1, SV2 and JDP, so every protocol resolves
    // the same coinbase for the same address.
    let payout_resolver = membership.as_ref().filter(|_| is_front).map(|m| {
        std::sync::Arc::new(crate::payout_resolver::ProductionPayoutResolver::new(
            engines.mode_gate.clone(),
            engines.pplns.clone(),
            engines.group_solo.clone(),
            engines.solo_fee.clone(),
            m.blockparty_service(),
            coinbase_tags.clone(),
        ))
    });

    // The front's TDP feed with its one block sink: SV1 and SV2 submit
    // through it and JDP books through it, so a block is published the same
    // way whichever found it. `None` off the front and under `--skip-tdp`.
    let front_tdp = handles.tdp.clone().filter(|_| is_front).map(|tdp| {
        let block_sink = std::sync::Arc::new(crate::block_sink::TdpBlockSubmissionSink::wired(
            tdp.clone(),
            &cfg,
            &handles,
            &engines,
        ));
        (tdp, block_sink)
    });

    let stratum = match (
        membership.as_ref().zip(payout_resolver.clone()),
        front_tdp.as_ref(),
    ) {
        (Some((m, resolver)), Some((tdp, block_sink))) => match stratum::spawn(
            &cfg,
            &handles,
            &engines,
            m,
            resolver,
            device_status_gate.clone(),
            jdp_bridge.clone(),
            tdp,
            block_sink.clone(),
        )
        .await
        {
            Ok(h) => Some(h),
            Err(err) => {
                tracing::error!(%err, "stratum spawn failed");
                eprintln!("blitzpool: {err}");
                print_stratum_error_help(&err);
                return ExitCode::from(8);
            }
        },
        (Some(_), None) => {
            tracing::warn!(
                "stratum: TDP missing (--skip-tdp); skipping unified SV1+SV2 listener bind"
            );
            Some(stratum::StratumHandles::empty())
        }
        (None, _) => None,
    };
    log_stratum_summary(stratum.as_ref(), is_front);

    if cli.check_stratum {
        tracing::info!("--check-stratum given; exiting after stratum phase");
        if let Some(stratum) = stratum {
            stratum.shutdown().await;
        }
        return ExitCode::SUCCESS;
    }

    // `/api/info` reports this as the pool's uptime.
    if stratum.is_some() {
        let mut conn = handles.redis.clone();
        if let Err(err) =
            bp_api::core_start::write_core_started_at(&mut conn, chrono::Utc::now()).await
        {
            tracing::warn!(%err, "core start time not written; /api/info uptime keeps the old value");
        }
    }

    // Maintenance crons run on accounting, notification crons on notify.
    let crons = if is_accounting || is_notify {
        let crons = crons::spawn(
            &handles,
            &production_hooks,
            &listeners,
            dispatcher.clone(),
            is_accounting,
            is_notify,
        );
        crons.log_summary();
        Some(crons)
    } else {
        tracing::info!("crons summary: not run on this process (no accounting or notify role)");
        None
    };

    // Applies parked blocks of every booking mode at `confirmation_depth` and
    // discards them on orphan, so a reorg never books a dropped block.

    let block_confirmation = if is_accounting {
        let depth = cfg
            .pplns
            .as_ref()
            .map(|p| p.confirmation_depth)
            .unwrap_or(3);
        Some(crate::block_confirmation::spawn(
            handles.tdp.clone(),
            handles.bitcoin_rpc.clone(),
            handles.redis.clone(),
            engines.pplns.clone(),
            engines.group_solo.clone(),
            engines.blockparty_payouts.clone(),
            engines.subsidy_halving_interval,
            depth,
            settle_signal.clone(),
        ))
    } else {
        None
    };

    // Keep every PPLNS engine's window size on the current network
    // difficulty: payout trims by it, api and notify show it, the front holds
    // one and does not read it. From RPC, which every role has.
    let _net_diff_refresh = engines.pplns.as_ref().map(|pplns| {
        crate::network_difficulty::spawn_refresh_task(
            handles.bitcoin_rpc.clone(),
            pplns.window().network_difficulty(),
            crate::network_difficulty::REFRESH_INTERVAL,
        )
    });

    // Best-effort backup of PPLNS + Group-Solo Redis state to Postgres for a
    // manual `--restore-redis-state`. Own connection, so the SCAN/DUMP burst
    // never touches the share hot path.
    let _redis_state_backup = if cfg.has_role(Role::Payout) {
        let backup_redis = handles
            .dedicated_redis(&cfg.redis, "redis-state-backup")
            .await;
        Some(crate::redis_backup::spawn_backup_task(
            backup_redis,
            handles.db.pool().clone(),
            crate::redis_backup::DEFAULT_INTERVAL,
            crate::redis_backup::DEFAULT_RETENTION,
        ))
    } else {
        None
    };

    // Keeps the share and device streams to what a consumer still needs. Runs
    // with the money consumer: while it is down nothing is trimmed and
    // `MAXLEN` stays the buffer.
    let _stream_trim = if cfg.has_role(Role::Payout) {
        Some(crate::stream_trim::spawn_trim_task(
            handles.redis.clone(),
            crate::stream_trim::DEFAULT_INTERVAL,
        ))
    } else {
        None
    };

    // Reports pool blocks on chain the ledger has no record of. Report only:
    // the chain does not carry the distribution behind a coinbase.
    let _block_reconcile = if cfg.has_role(Role::Payout) {
        // Every mode's fee address, since each mode pays its own: the values
        // boot validated and normalized, so they read as the coinbase pays them.
        let markers = crate::block_reconcile::PoolMarkers::new(
            [
                engines
                    .pplns
                    .as_ref()
                    .map(|e| e.config().fee_address.as_str()),
                engines.solo_fee.fee_address(),
                engines
                    .group_solo
                    .as_ref()
                    .map(|g| g.config().fee_address.as_str()),
                engines
                    .blockparty_payouts
                    .as_ref()
                    .map(|b| b.fee_address().as_str()),
            ]
            .into_iter()
            .flatten()
            .map(str::to_string),
        );
        match markers {
            Some(markers) => Some(crate::block_reconcile::spawn_reconcile_task(
                handles.bitcoin_rpc.clone(),
                handles.db.pool().clone(),
                handles.redis.clone(),
                markers,
                crate::block_reconcile::DEFAULT_INTERVAL,
                crate::block_reconcile::DEFAULT_LOOKBACK,
            )),
            None => {
                tracing::warn!(
                    "block-reconcile: SKIPPED — no pool fee address configured, so a coinbase \
                     carries no marker identifying it as this pool's. A block the ledger misses \
                     would go unnoticed."
                );
                None
            }
        }
    } else {
        None
    };

    // Only the stream consumer feeds the share-stats engine.
    let stats = consumes_streams.then(|| engines::spawn_stats(&handles));

    // Drain the accepted-share stream into the engine sinks, two consumer
    // groups by durability class.
    let satellite_consumer = if let Some(stats) = &stats {
        let sinks = engines::build_accepted_sinks(
            engines.pplns.as_ref(),
            engines.group_solo.as_ref(),
            stats,
            engines
                .session_persistence
                .as_ref()
                .expect("payout mode spawns session persistence"),
            handles.redis.clone(),
        );
        // Dedicated connections: a blocking XREAD would head-of-line-block a
        // shared multiplexed one.
        let money_redis = handles.dedicated_redis(&cfg.redis, "satellite-money").await;
        let stats_redis = handles.dedicated_redis(&cfg.redis, "satellite-stats").await;
        Some(satellite_consumer::spawn(money_redis, stats_redis, sinks))
    } else {
        None
    };

    // Block-found stream → ledger only. Notification is a separate consumer
    // on `notify`, so a notification change never restarts payout.
    let block_found_consumer = if consumes_streams {
        let applier = crate::block_sink::BlockFoundApplier::new(
            engines.pplns.clone(),
            engines.group_solo.clone(),
            engines.blockparty_payouts.clone(),
            None,
            Some(handles.redis.clone()),
            Some(settle_signal.clone()),
            engines.subsidy_halving_interval,
        );
        let bf_redis = handles
            .dedicated_redis(&cfg.redis, "block-found-ledger")
            .await;
        Some(crate::block_found_consumer::spawn(
            bf_redis,
            applier,
            crate::block_found_consumer::BlockFoundAction::Ledger,
        ))
    } else {
        None
    };

    // Block-found stream → notification only, on its own consumer group so it
    // and the ledger consumer each see every event.
    let block_found_notify_consumer = if consumes_notify_streams {
        match dispatcher.clone() {
            Some(d) => {
                let bf_notify_redis = handles
                    .dedicated_redis(&cfg.redis, "block-found-notify")
                    .await;
                let applier = crate::block_sink::BlockFoundApplier::new(
                    None,
                    None,
                    None,
                    Some(d),
                    None,
                    None,
                    engines.subsidy_halving_interval,
                );
                Some(crate::block_found_consumer::spawn(
                    bf_notify_redis,
                    applier,
                    crate::block_found_consumer::BlockFoundAction::Notify,
                ))
            }
            None => None,
        }
    } else {
        None
    };

    let rejected_consumer = if let Some(stats) = &stats {
        let sinks = engines::build_rejected_sinks(engines.group_solo.as_ref(), stats);
        let rej_redis = handles.dedicated_redis(&cfg.redis, "rejected").await;
        Some(crate::rejected_consumer::spawn(rej_redis, sinks))
    } else {
        None
    };

    // Without a dispatcher there is nothing to send; the stream trims at MAXLEN.
    let device_status_consumer = if consumes_notify_streams {
        match device_status_gate.clone() {
            Some((g, subs)) => {
                let ds_redis = handles.dedicated_redis(&cfg.redis, "device-status").await;
                Some(crate::device_status_consumer::spawn(ds_redis, g, subs))
            }
            None => None,
        }
    } else {
        None
    };

    // Join requests come from the API process whatever this process's other
    // roles, so wherever the dispatcher runs, it drains them.
    let join_request_consumer = match dispatcher.clone() {
        Some(d) => {
            let jr_redis = handles
                .dedicated_redis(&cfg.redis, "group-join-request")
                .await;
            Some(crate::join_request_notify::spawn(jr_redis, d))
        }
        None => None,
    };

    // The gate only sends from its sweeper, so a process holding the gate
    // must run one or debounced transitions are never released.
    let device_status_sweeper = match (device_status_gate.clone(), dispatcher.clone()) {
        (Some((g, subs)), Some(d)) => Some(crate::device_status_gate::spawn(
            g,
            subs,
            d,
            handles.db.pool().clone(),
        )),
        _ => None,
    };

    // The always-on front watches consumer lag so a lagging or down satellite
    // is noticed; budget is 10% of the stream cap, well before MAXLEN trims.
    let stream_monitor = if is_front {
        Some(crate::stream_monitor::spawn(
            handles.redis.clone(),
            vec![
                bp_share_stream::ACCEPTED_STREAM_KEY,
                bp_share_stream::REJECTED_STREAM_KEY,
                bp_share_stream::BLOCK_FOUND_STREAM_KEY,
                bp_share_stream::DEVICE_STATUS_STREAM_KEY,
            ],
            bp_share_stream::DEFAULT_STREAM_MAXLEN / 10,
        ))
    } else {
        None
    };

    // Runtime-stall watchdog + Redis PING probe, to tell a slow per-share XADD
    // apart as "executor starved" vs "ConnectionManager slow".
    let _runtime_diag = if is_front && cfg.debug.submit_latency {
        Some(crate::runtime_diag::spawn(handles.redis.clone()))
    } else {
        None
    };

    // Keep the front's routing caches in sync with membership changes made
    // by the api, from `cache:invalidate` plus a periodic rebuild.
    let cache_sync = match (membership.as_ref(), coinbase_tags) {
        (Some(m), Some(coinbase_tags)) => {
            // Dedicated: the blocking XREAD would stall the per-share `XADD`.
            let cache_conn = handles.dedicated_redis(&cfg.redis, "cache-sync").await;
            Some(crate::cache_sync::spawn(
                cache_conn,
                m,
                coinbase_tags,
                handles.db.pool().clone(),
                &engines,
                settle_signal.registry_slot(),
            ))
        }
        _ => None,
    };

    // A front only produces: both consumer flags exclude it.
    if is_front {
        tracing::info!(
            "stream summary: producing (this core XADDs accepted/rejected/block-found/device-status)"
        );
    } else if consumes_streams || consumes_notify_streams {
        tracing::info!(
            engine = consumes_streams,
            notify = consumes_notify_streams,
            "stream summary: consuming (accounting drains accepted/rejected/block-found-ledger; notify drains block-found-notify/device-status)"
        );
    } else {
        tracing::info!("stream summary: no stream role (read-only process — serves from Postgres)");
    }

    // The process holding the PPLNS TDP stream drives the coinbase budget.
    // The API builds distributions for its block preview without that
    // stream, so it follows the persisted value. No other role builds one.
    let budget_side = match front_tdp.as_ref() {
        Some((tdp, _)) => Some(coinbase_autoscaler::BudgetSide::Driver(tdp)),
        None if is_api => Some(coinbase_autoscaler::BudgetSide::Follower),
        None => None,
    };
    let autoscaler = match budget_side {
        Some(side) => {
            coinbase_autoscaler::maybe_spawn(
                cfg.pplns.as_ref(),
                engines.pplns.as_ref(),
                side,
                &handles.redis,
            )
            .await
        }
        None => None,
    };

    // JDP needs the TDP feed. It stays a disabled handle without it, so
    // shutdown is uniform.
    let jdp = if is_front {
        match front_tdp {
            Some((tdp_handle, jdp_ledger_booker)) => {
                // Supplies declared transactions the pool's templates already
                // carry. Spawned before jdp::spawn so it subscribes before the
                // first NewTemplate.
                let template_tx_cache = std::sync::Arc::new(
                    bp_template_distribution::TemplateTxCache::spawn(&tdp_handle),
                );
                let jdp_admission = membership
                    .as_ref()
                    .expect("the front builds membership")
                    .admission();
                let jdp = match jdp::spawn(
                    &cfg,
                    jdp_bridge,
                    tdp_handle,
                    payout_resolver
                        .clone()
                        .expect("the front builds a payout resolver with its membership"),
                    template_tx_cache,
                    jdp_ledger_booker,
                    handles.redis.clone(),
                    settle_signal.clone(),
                    jdp_admission,
                )
                .await
                {
                    Ok(h) => h,
                    Err(err) => {
                        tracing::error!(%err, "jdp spawn failed");
                        eprintln!("blitzpool: {err}");
                        print_jdp_error_help(&err);
                        return ExitCode::from(9);
                    }
                };
                jdp
            }
            None => {
                tracing::warn!(
                    "jdp spawn: TDP not available (--skip-tdp); JDP listener will not bind."
                );
                jdp::JdpHandles::disabled_for_init()
            }
        }
    } else {
        jdp::JdpHandles::disabled_for_init()
    };
    log_jdp_summary(&jdp, is_front, cfg.sv2.jdp_enabled);

    tracing::info!(
        roles = ?cfg.effective_roles(),
        api = ?api.as_ref().map(|a| a.addr),
        stratum_ports = ?stratum.as_ref().map(|s| s.ports.clone()),
        jdp = ?jdp.port,
        "bound: process live. Send SIGTERM or Ctrl+C to shut down."
    );
    let engine_shutdown = EngineShutdownHandles {
        stats,
        pplns: engines.pplns,
        group_solo: engines.group_solo,
        session_persistence: engines.session_persistence,
    };
    wait_for_shutdown(
        api,
        stratum,
        jdp,
        crons,
        listeners,
        satellite_consumer,
        block_found_consumer,
        block_found_notify_consumer,
        rejected_consumer,
        device_status_consumer,
        device_status_sweeper,
        join_request_consumer,
        stream_monitor,
        cache_sync,
        autoscaler,
        block_confirmation,
        engine_shutdown,
    )
    .await;
    ExitCode::SUCCESS
}

/// Shutdown-relevant engine handles. `stats`, held by the stream consumer,
/// consumes its handle for the final drain; `session_persistence` drains its
/// buffered touch updates.
struct EngineShutdownHandles {
    stats: Option<bp_share_stats_sink::ShareStatsEngineHandle>,
    pplns: Option<bp_pplns_engine::engine::PplnsEngine>,
    group_solo: Option<bp_group_solo_engine::engine::GroupSoloEngine>,
    session_persistence: Option<bp_session_persistence::SessionPersistenceEngineHandle>,
}

/// Block until a shutdown signal arrives or the API server task exits on its
/// own, then shut every subsystem down in order.
// One handle per subsystem; a struct would only move the list. Role-specific
// handles are `Option`, so a process shuts down only what it spawned.
#[allow(clippy::too_many_arguments)]
async fn wait_for_shutdown(
    api: Option<ApiServerHandle>,
    stratum: Option<StratumHandles>,
    jdp: JdpHandles,
    crons: Option<CronHandles>,
    listeners: ListenerHandles,
    satellite_consumer: Option<bp_share_stream::StreamConsumerHandle>,
    block_found_consumer: Option<bp_share_stream::StreamConsumerHandle>,
    block_found_notify_consumer: Option<bp_share_stream::StreamConsumerHandle>,
    rejected_consumer: Option<bp_share_stream::StreamConsumerHandle>,
    device_status_consumer: Option<bp_share_stream::StreamConsumerHandle>,
    device_status_sweeper: Option<crate::device_status_gate::DeviceStatusGateHandle>,
    join_request_consumer: Option<bp_share_stream::StreamConsumerHandle>,
    stream_monitor: Option<stream_monitor::StreamMonitorHandle>,
    cache_sync: Option<bp_share_stream::StreamConsumerHandle>,
    autoscaler: Option<coinbase_autoscaler::AutoscalerHandle>,
    block_confirmation: Option<block_confirmation::BlockConfirmationHandle>,
    engine_shutdown: EngineShutdownHandles,
) {
    use tokio::signal::unix::{signal, SignalKind};

    // Without an API the api arm is `pending()`, so only a signal shuts down.
    let api_join = async move {
        match api {
            Some(a) => {
                let res = a.join.await;
                tracing::warn!("api task ended before signal: {res:?}");
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(api_join);

    match signal(SignalKind::terminate()) {
        Ok(mut sigterm) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => tracing::info!("ctrl-c received, shutting down"),
                _ = sigterm.recv() => tracing::info!("sigterm received, shutting down"),
                _ = &mut api_join => {}
            }
        }
        Err(err) => {
            tracing::warn!(%err, "couldn't install SIGTERM handler; falling back to Ctrl-C only");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => tracing::info!("ctrl-c received, shutting down"),
                _ = &mut api_join => {}
            }
        }
    }

    // Cancel background tasks before the final drains so no tick fires
    // mid-shutdown.
    if let Some(a) = autoscaler {
        a.shutdown().await;
    }
    if let Some(bc) = block_confirmation {
        bc.shutdown().await;
    }
    if let Some(sc) = satellite_consumer {
        sc.shutdown().await;
    }
    if let Some(bfc) = block_found_consumer {
        bfc.shutdown().await;
    }
    if let Some(bfnc) = block_found_notify_consumer {
        bfnc.shutdown().await;
    }
    if let Some(rc) = rejected_consumer {
        rc.shutdown().await;
    }
    if let Some(dsc) = device_status_consumer {
        dsc.shutdown().await;
    }
    if let Some(dsg) = device_status_sweeper {
        dsg.shutdown().await;
    }
    if let Some(jrc) = join_request_consumer {
        jrc.shutdown().await;
    }
    if let Some(sm) = stream_monitor {
        sm.shutdown().await;
    }
    if let Some(cs) = cache_sync {
        cs.shutdown().await;
    }
    if let Some(s) = stratum {
        s.shutdown().await;
    }
    jdp.shutdown().await;
    if let Some(c) = crons {
        c.shutdown().await;
    }
    if let Some(p) = engine_shutdown.pplns.as_ref() {
        p.shutdown();
    }
    if let Some(g) = engine_shutdown.group_solo.as_ref() {
        g.shutdown();
    }
    if let Some(stats) = engine_shutdown.stats {
        stats.shutdown().await;
    }
    listeners.shutdown().await;
    if let Some(sp) = engine_shutdown.session_persistence.as_ref() {
        sp.shutdown().await;
    }
}

/// One-line-per-subsystem summary of what the config resolved to, before any
/// socket binds. Logs operational values (ports, hosts, toggles) and never
/// anything secret-shaped (passwords, tokens, keys).
fn log_startup_summary(cfg: &AppConfig) {
    tracing::info!(
        network = ?cfg.network,
        pool = %cfg.pool_identifier,
        "config loaded"
    );
    tracing::info!(
        host = %cfg.bitcoin_rpc.url,
        port = cfg.bitcoin_rpc.port,
        "bitcoin rpc target"
    );
    tracing::info!(
        host = %cfg.database.host,
        port = cfg.database.port,
        db = %cfg.database.database,
        pool_size = cfg.database.pool_size,
        "postgres target"
    );
    tracing::info!(
        host = %cfg.redis.host,
        port = cfg.redis.port,
        password_set = cfg.redis.password.is_some(),
        "redis target"
    );
    tracing::info!(
        api_port = cfg.api.port,
        solo = cfg.stratum.solo_port,
        solo_high_diff = cfg.stratum.solo_high_diff_port,
        "listener ports"
    );
    if let Some(pplns) = &cfg.pplns {
        tracing::info!(
            port = pplns.port,
            high_diff_port = pplns.high_diff_port,
            fee_percent = pplns.fee_percent,
            min_payout_sats = pplns.min_payout_sats,
            "pplns mode enabled"
        );
    } else {
        tracing::info!("pplns mode disabled (no [pplns] table in config)");
    }
    if cfg.sv2.jdp_enabled {
        tracing::info!(
            jdp_port = ?cfg.sv2.jdp_port,
            authority_key_set = cfg.sv2.authority_privkey_hex.is_some(),
            "sv2 jdp enabled"
        );
    }
    tracing::info!(
        smtp_configured = cfg.smtp.is_some(),
        telegram_configured = cfg.notifications.telegram.is_some(),
        ntfy_configured = cfg.notifications.ntfy.is_some(),
        web_push_configured = cfg.notifications.web_push.is_some(),
        fcm_configured = cfg.notifications.fcm.is_some(),
        "outbound channels"
    );
}

/// One-line summary after the bp-api HTTP listener is bound, or why it is not
/// run on this process.
fn log_api_summary(api: Option<&ApiServerHandle>, is_api: bool) {
    match api {
        Some(a) => tracing::info!(addr = %a.addr, "bp-api summary: listening"),
        None if !is_api => {
            tracing::info!("bp-api summary: not run on this process (no api role)")
        }
        None => tracing::info!("bp-api summary: not bound"),
    }
}

/// One-line summary after the unified SV1+SV2 listeners are bound, or why
/// none are. Empty `ports` on the front means TDP was skipped
/// (`--skip-tdp`): listeners without templates would reject every connection.
fn log_stratum_summary(stratum: Option<&StratumHandles>, is_front: bool) {
    match stratum {
        Some(h) if h.ports.is_empty() => {
            tracing::info!("stratum summary: no listeners bound (TDP skipped)")
        }
        Some(h) => {
            tracing::info!(ports = ?h.ports, "stratum summary: listening (SV1+SV2 multiplexed per port)")
        }
        None if !is_front => {
            tracing::info!("stratum summary: not run on this process (no front role)")
        }
        None => tracing::info!("stratum summary: not bound"),
    }
}

/// One-line summary after JDP spawn returns. Off the front it says *why*
/// (wrong role), since a bare "disabled" reads like a misconfiguration when
/// `jdp_enabled = true`.
fn log_jdp_summary(handles: &JdpHandles, is_front: bool, jdp_enabled: bool) {
    match handles.port {
        Some(p) => tracing::info!(port = p, "jdp summary: listening"),
        None if !is_front => tracing::info!(
            "jdp summary: not run on this process (JDP is front-only; it binds on the core)"
        ),
        None if !jdp_enabled => {
            tracing::info!("jdp summary: disabled (sv2.jdp_enabled = false)")
        }
        None => {
            tracing::info!("jdp summary: enabled but not bound (TDP unavailable on this process)")
        }
    }
}

/// Operator-friendly hint for [`StratumSpawnError`] variants.
fn print_stratum_error_help(err: &StratumSpawnError) {
    match err {
        StratumSpawnError::Bind { addr, .. } => {
            eprintln!(
                "hint: couldn't bind {addr} — port {} probably in use. \
                 Check `[stratum]` + `[pplns]` port settings against \
                 `ss -tlnp` / `lsof -i :{}`.",
                addr.port(),
                addr.port(),
            );
        }
        StratumSpawnError::Sv1(stratum_v1::StratumV1SpawnError::PortConfig { port, .. }) => {
            eprintln!(
                "hint: port {port} SV1 config rejected. Most common cause: \
                 a difficulty / target-shares value that's zero or non-finite. \
                 Re-check the corresponding `[stratum]` / `[pplns]` field."
            );
        }
        StratumSpawnError::Sv1(stratum_v1::StratumV1SpawnError::ServerConfig(_)) => {
            eprintln!(
                "hint: the server-wide SV1 config failed validation. \
                 Check `[stratum] job_retention_ms` (at least the stale-grace \
                 window) and `difficulty_check_interval_ms` (> 0)."
            );
        }
        StratumSpawnError::Sv2(stratum_v2::StratumV2SpawnError::PrivkeyMissing) => {
            eprintln!(
                "hint: SV2 needs `[sv2] authority_privkey_hex` (32-byte \
                 secp256k1 secret key, hex-encoded). Generate one with \
                 `blitzpool --sv2-keygen`."
            );
        }
        StratumSpawnError::Sv2(_) => {
            eprintln!(
                "hint: SV2 noise config init failed — verify \
                 `[sv2].authority_privkey_hex` is exactly 64 hex chars \
                 (32 raw bytes) and a valid secp256k1 scalar (1..n-1)."
            );
        }
    }
}

/// Operator-friendly hint for [`ListenerSpawnError`] variants.
fn print_listener_error_help(err: &ListenerSpawnError) {
    match err {
        ListenerSpawnError::Telegram(_) => {
            eprintln!(
                "hint: `[notifications.telegram]` is set but the bot token is \
                 empty or rejected. Check that `bot_token` points at a valid \
                 @BotFather-issued token."
            );
        }
        ListenerSpawnError::Ntfy(_) => {
            eprintln!(
                "hint: `[notifications.ntfy]` is set but the adapter rejected the \
                 config — `server_url` empty? Self-hosted instance unreachable?"
            );
        }
    }
}

/// Operator-friendly hint for [`JdpSpawnError`] variants.
fn print_jdp_error_help(err: &JdpSpawnError) {
    match err {
        JdpSpawnError::PortMissing => {
            eprintln!(
                "hint: `[sv2] jdp_enabled = true` but `jdp_port` is unset. \
                 Either set the port (default: 3335) or set \
                 `jdp_enabled = false`."
            );
        }
        JdpSpawnError::Bind { addr, .. } => {
            eprintln!(
                "hint: couldn't bind JDP listener on {addr} — port {} \
                 already in use? Check with `ss -tlnp`.",
                addr.port(),
            );
        }
        JdpSpawnError::ValidationSocket(detail) => {
            eprintln!(
                "hint: `[sv2] jdp_validation_socket_path` — {detail}\n\
                 It is normally the SAME socket as `[tdp] socket_path`, since \
                 declared-job validation is a second interface on the one node. \
                 Unset it to keep running without validation."
            );
        }
        JdpSpawnError::Sv2(_) => {
            eprintln!(
                "hint: JDP needs the same `[sv2].authority_privkey_hex` \
                 the mining-server uses (shared Noise authority)."
            );
        }
    }
}

/// Operator-friendly hint for [`ApiServerError`] variants.
fn print_api_error_help(err: &ApiServerError) {
    match err {
        ApiServerError::Bind { addr, .. } => {
            eprintln!(
                "hint: couldn't bind {addr} — port {} probably in use. \
                 Check `[api] port` against `ss -tlnp` / `lsof -i :{}` to \
                 find the conflicting process.",
                addr.port(),
                addr.port(),
            );
        }
        ApiServerError::AddressAuthSecretMissing => {
            eprintln!(
                "hint: set [api.address_auth] session_secret to the UI \
                 sidecar's SESSION_TOKEN_SECRET, or set enabled = false to \
                 keep the address routes open."
            );
        }
    }
}

/// Operator-friendly hint for [`GroupServiceSpawnError`] variants.
fn print_group_service_error_help(err: &GroupServiceSpawnError) {
    match err {
        GroupServiceSpawnError::Rebuild(_) => {
            eprintln!(
                "hint: the initial team address-cache rebuild could not read \
                 `pplns_group` / `pplns_group_member` from Postgres; check the \
                 `[database]` connection."
            );
        }
    }
}

/// Operator-friendly hint for [`HooksError`] variants.
fn print_hooks_error_help(err: &HooksError) {
    match err {
        HooksError::Smtp(_) => {
            eprintln!(
                "hint: SMTP adapter init rejected `[smtp]` — check `host` is \
                 a deliverable mailserver hostname, `from` is an RFC 5322 \
                 mailbox like \"Display <addr@example.com>\", and `secure` \
                 matches the port (true ⇒ 465, false ⇒ STARTTLS / 587)."
            );
        }
        HooksError::Fcm(_) | HooksError::FcmIo { .. } => {
            eprintln!(
                "hint: FCM init couldn't load the service-account JSON at \
                 `[notifications.fcm] service_account_path`. The file must \
                 be a Firebase Admin SDK service-account JSON the process \
                 can read."
            );
        }
        HooksError::WebPush(_) => {
            eprintln!(
                "hint: Web-Push adapter rejected the VAPID config — \
                 `[notifications.web_push] vapid_private_key` must be an \
                 ECDSA P-256 private key in PEM form (PKCS#8 or SEC1)."
            );
        }
    }
}

/// One-line-per-engine summary after [`engines::spawn`] returns.
fn log_engines_summary(e: &EngineHandles) {
    tracing::info!(
        pplns = e.pplns.is_some(),
        group_solo = e.group_solo.is_some(),
        "engine handles summary"
    );
}

/// `--sv2-keygen`: the config line and the public key, on stdout only, so the
/// output can be pasted or piped as is.
#[allow(clippy::print_stdout)]
fn print_sv2_keypair() -> ExitCode {
    match crate::stratum_v2::generate_authority_key() {
        Ok((secret_hex, public_key)) => {
            println!("[sv2]");
            println!("authority_privkey_hex = \"{secret_hex}\"");
            println!();
            println!("# Public key for SV2 miners and JD clients:");
            println!("# {public_key}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("blitzpool: no randomness for the key: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Operator-friendly hint for [`EngineError`] variants — each maps
/// to a distinct config-or-runtime symptom.
fn print_engine_error_help(err: &EngineError) {
    match err {
        EngineError::Pplns(_) | EngineError::PplnsConfig(_) => {
            eprintln!(
                "hint: check `[pplns]` fields — `fee_percent` ∈ [0.0, 100.0], \
                 `min_payout_sats` ≥ 546, `coinbase_weight_budget` above the \
                 minimum in the error."
            );
        }
        EngineError::GroupSolo(_) | EngineError::GroupSoloConfig(_) => {
            eprintln!(
                "hint: check `[group_solo]`: `fee_percent` in [0.0, 100.0], \
                 `min_payout_sats` ≥ 546, `coinbase_weight_budget` above the \
                 minimum in the error. Remove `[group_solo]` to run without \
                 Group-Solo."
            );
        }
        EngineError::ModeDisabledWithLiveGroups { section, .. } => {
            eprintln!(
                "hint: put the `[{section}]` table back into the config to keep the \
                 mode running for the existing groups."
            );
        }
        EngineError::LiveGroupCheck(_) => {
            eprintln!(
                "hint: the live-group check reads `pplns_group` and `blockparty_group` \
                 from Postgres; check the `[database]` connection."
            );
        }
        EngineError::SessionPersistence(_) => {
            eprintln!(
                "hint: the session-persistence engine failed to start; on a \
                 database error, check the `[database]` connection."
            );
        }
        EngineError::InvalidFeeAddress { section, .. } => {
            eprintln!(
                "hint: `[{section}] fee_address` must be an address of the \
                 configured `network`: check it for typos and that its prefix \
                 matches mainnet vs testnet vs regtest."
            );
        }
        EngineError::BlockpartyConfig(_) => {
            eprintln!(
                "hint: check `[blockparty]`: `fee_percent` in [0.0, 100.0], \
                 `min_payout_sats` ≥ 546, `coinbase_weight_budget` above the \
                 minimum in the error. Remove `[blockparty]` to run without \
                 Blockparty."
            );
        }
        EngineError::SoloFeePercent(_) => {
            eprintln!(
                "hint: `[solo] fee_percent` must be in [0.0, 100.0]; leave it \
                 out for no Solo fee."
            );
        }
        EngineError::CoreEpoch(_) => {
            eprintln!(
                "hint: failed to fetch the share-id epoch (`INCR core:epoch`) \
                 from Redis at engine spawn. Redis must be reachable here — \
                 check the `[redis]` URL and that the server is up."
            );
        }
    }
}

/// One-line-per-handle summary after [`boot::boot`] returns: the live-handle
/// counterpart of [`log_startup_summary`].
fn log_handles_summary(h: &FoundationHandles, skip_bitcoin_rpc_liveness: bool) {
    // db/redis are live here, since boot::boot returns Err if either fails;
    // bitcoin_rpc is live unless its liveness ping was skipped. `tdp` is
    // optional (front-only, and absent under --skip-tdp).
    tracing::info!(
        db_ready = true,
        redis_ready = true,
        bitcoin_rpc_ready = !skip_bitcoin_rpc_liveness,
        tdp_ready = h.tdp.is_some(),
        geoip = h.geoip.is_some(),
        metrics = h.metrics.is_some(),
        "foundation handles summary"
    );
}

/// Operator-friendly hint when boot fails. Each [`BootError`]
/// variant has a distinct + actionable suggestion.
fn print_boot_error_help(err: &BootError) {
    match err {
        BootError::Db(_) => {
            eprintln!(
                "hint: check `[database]` host/port/credentials in your config + \
                 that the Postgres container is reachable from this process \
                 (network firewall / docker network)."
            );
        }
        BootError::Redis(_) => {
            eprintln!(
                "hint: check `[redis]` host/port/password in your config + \
                 that the Redis container is reachable. The pool is \
                 Redis-essential — share-stats + PPLNS state both live there."
            );
        }
        BootError::BitcoinRpc(_) => {
            eprintln!(
                "hint: check `[bitcoin_rpc]` URL + credentials + that the \
                 bitcoind RPC port (default 8332 mainnet) is reachable."
            );
        }
        BootError::BitcoinRpcLiveness(_) => {
            eprintln!(
                "hint: bitcoind responded at the network layer but rejected \
                 the `getnetworkinfo` call — verify `[bitcoin_rpc] user/password` \
                 against `bitcoin.conf` rpcauth, and that the node is fully \
                 started (not in IBD)."
            );
        }
        BootError::BitcoinCoreVersionMismatch { node, .. } => {
            eprintln!(
                "hint: set `[tdp] bitcoin_core_version` to the node's major release \
                 (31 or 32; unset means 32). The node reports {node}."
            );
        }
        BootError::Tdp(_) => {
            eprintln!(
                "hint: `[tdp] socket_path` must point at the bitcoin-core IPC \
                 socket. The pool takes its templates straight from bitcoin-core \
                 over IPC, so the node must run with IPC enabled and the socket \
                 file must exist and be readable by this process."
            );
        }
    }
}

/// Operator-friendly hint when the config can't be loaded.
fn print_config_error_help(err: &ConfigError) {
    match err {
        ConfigError::Io { .. } => {
            eprintln!(
                "hint: pass --config <PATH> to point at a different file. \
                 The repo ships a template at `blitzpool.example.toml` — \
                 copy that to `.local/blitzpool.toml`, edit it and pass \
                 `--config .local/blitzpool.toml`."
            );
        }
        ConfigError::Parse { .. } => {
            eprintln!(
                "hint: the excerpt above marks where the file stops matching \
                 the schema: a misspelled or retired key, a required key that \
                 is missing, or a value of the wrong type. \
                 `blitzpool.full.example.toml` lists every section and key; \
                 after an upgrade, the release notes list the renamed keys."
            );
        }
    }
}

/// Standard tracing setup: `RUST_LOG` env-filter (default `info`),
/// line-oriented formatter to stdout, one line per event (see
/// [`one_line_log`]).
fn init_tracing() {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_writer(one_line_log::OneLinePerEvent(std::io::stdout)))
        .init();
}
