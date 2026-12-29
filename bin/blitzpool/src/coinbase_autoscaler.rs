// SPDX-License-Identifier: AGPL-3.0-or-later

//! Runtime driver for the coinbase-budget autoscaler ([`bp_pplns_engine::autoscale`]).
//! Goal: *trimmer budget ≤ bitcoin-core reservation*, so a raise asks core
//! first and a cut moves the trimmer first; an issued job keeps the coinbase
//! it was built with. A cut holds that at every instant. A raise does not:
//! the request to core is only queued when the trimmer moves (and none is
//! made while the node is away), so until the
//! template built under the larger reservation reaches a connection, a job
//! can pair the previous template with the larger cut. The value persists in
//! Redis. A process that builds PPLNS distributions without holding
//! bitcoin-core's reservation (the API, for its block preview) runs the
//! follower instead, which keeps its
//! engine at the persisted value so it cuts where the driver's process does.

use std::ops::RangeInclusive;
use std::time::Duration;

use redis::aio::ConnectionManager;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use bp_coinbase_snapshot::{
    read_coinbase_budget, write_coinbase_budget, PPLNS_COINBASE_BUDGET_KEY as BUDGET_KEY,
};
use bp_config::{CoinbaseAutoscaleConfig, PplnsConfig};
use bp_pplns_engine::autoscale::{AutoscaleDecision, AutoscaleParams, Autoscaler, LiveBudget};
use bp_pplns_engine::engine::PplnsEngine;
use bp_template_distribution::TdpHandle;

/// Shutdown handle for the spawned driver or follower task.
pub(crate) struct AutoscalerHandle {
    cancel_tx: watch::Sender<bool>,
    join: JoinHandle<()>,
}

impl AutoscalerHandle {
    /// Signal the task to stop and await its exit.
    pub(crate) async fn shutdown(self) {
        let _ = self.cancel_tx.send(true);
        let _ = self.join.await;
    }
}

/// Translate the validated TOML config + floor into the control core's params.
fn params_from_config(cfg: &CoinbaseAutoscaleConfig, floor: u32) -> AutoscaleParams {
    AutoscaleParams {
        floor,
        ceiling: cfg.max_weight_budget,
        up_threshold: cfg.up_threshold,
        down_threshold: cfg.down_threshold,
        step_factor: cfg.step_factor,
        up_debounce: cfg.up_debounce,
        down_debounce: cfg.down_debounce,
        cooldown_secs: cfg.cooldown_secs,
    }
}

/// Apply `new_budget`, coupling the trimmer budget to bitcoin-core's
/// reservation in the order the module doc describes, then persist. An aborted
/// raise leaves `live` unchanged; the caller reads what took effect back from
/// it. `false` when the budget in force is not the persisted one.
async fn apply_budget(
    new_budget: u32,
    live: &LiveBudget,
    engine: &PplnsEngine,
    tdp: &TdpHandle,
    redis: &mut ConnectionManager,
) -> bool {
    let current = live.get();
    let c = bp_mining_job::coinbase_constraints_for_budget(new_budget);

    let applied = if new_budget > current {
        // INCREASE: bitcoin-core reservation first.
        match tdp.set_coinbase_constraints(c).await {
            Ok(()) => {
                live.set(new_budget);
                engine.invalidate_distribution_cache();
                true
            }
            Err(e) => {
                error!(error = %e, current, new_budget,
                    "autoscale: raising bitcoin-core reservation failed; leaving budget unchanged");
                false
            }
        }
    } else {
        // DECREASE: trimmer budget first (it must never exceed the reservation).
        live.set(new_budget);
        engine.invalidate_distribution_cache();
        match tdp.set_coinbase_constraints(c).await {
            Ok(()) => true,
            Err(e) => {
                // Core over-reserving is safe (a little wasted block space)
                // until the next boot seeds the reservation from the
                // persisted value. Persist the lowered one, which binds.
                warn!(error = %e, current, new_budget,
                    "autoscale: lowering bitcoin-core reservation failed; trimmer lowered anyway (core over-reserves, safe)");
                true
            }
        }
    };

    if !applied {
        return true;
    }
    info!(
        current,
        new_budget, "autoscale: coinbase weight budget changed"
    );
    persist(redis, new_budget).await
}

/// `false` when the write failed. The follower and the next boot read this
/// key, so the driver tries again until it holds the budget in force.
async fn persist(redis: &mut ConnectionManager, budget: u32) -> bool {
    match write_coinbase_budget(redis, BUDGET_KEY, budget).await {
        Ok(()) => true,
        Err(e) => {
            warn!(error = %e, budget,
                "autoscale: persisting the budget failed; it applies, and the write is retried");
            false
        }
    }
}

/// The `[floor, ceiling]` band a persisted budget is clamped into. `None`
/// while the autoscaler is off: a persisted value does not apply then.
fn seed_band(pplns: &PplnsConfig) -> Option<RangeInclusive<u32>> {
    let auto = pplns.active_autoscale().ok().flatten()?;
    Some(pplns.coinbase_weight_budget..=auto.max_weight_budget)
}

/// The persisted budget clamped into `band`; the floor without one.
fn budget_seed(band: &RangeInclusive<u32>, persisted: Option<u32>) -> u32 {
    persisted.map_or(*band.start(), |p| p.clamp(*band.start(), *band.end()))
}

/// The budget bitcoin-core's reservation and the trimmer both start with:
/// the persisted live value clamped to the band when the autoscaler is on,
/// the config floor otherwise. Runs before the default TDP stream spawns, so
/// the first template already carries the reservation the trimmer cuts
/// against. An unreadable key falls back to the config floor.
pub(crate) async fn boot_budget(pplns: &PplnsConfig, redis: &mut ConnectionManager) -> u32 {
    let Some(band) = seed_band(pplns) else {
        return pplns.coinbase_weight_budget;
    };
    let persisted = match read_coinbase_budget(redis, BUDGET_KEY).await {
        Ok(persisted) => persisted,
        Err(e) => {
            warn!(error = %e, "autoscale: Redis read failed at boot; using the config budget");
            None
        }
    };
    budget_seed(&band, persisted)
}

/// Which side of the autoscaler a process runs.
pub(crate) enum BudgetSide<'a> {
    /// Holds the PPLNS TDP stream, so it moves the budget and bitcoin-core's
    /// reservation together.
    Driver(&'a TdpHandle),
    /// Builds PPLNS distributions without that stream, so it follows the
    /// persisted value.
    Follower,
}

/// Gate + spawn this process's side of the autoscaler. Returns `None` (budget stays fixed at `coinbase_weight_budget`) when
/// the feature is off or misconfigured. A bad threshold is logged and must not
/// stop mining; the fixed budget is the safe fallback. (A budget over
/// `bp_config::MAX_COINBASE_WEIGHT_BUDGET` does not get here: the config does
/// not load.) The gate is [`PplnsConfig::active_autoscale`], the same one
/// [`boot_budget`] seeds from. The engine exists exactly when `[pplns]` does.
pub(crate) async fn maybe_spawn(
    pplns_cfg: Option<&PplnsConfig>,
    engine: Option<&PplnsEngine>,
    side: BudgetSide<'_>,
    redis: &ConnectionManager,
) -> Option<AutoscalerHandle> {
    let (pplns_cfg, engine) = pplns_cfg.zip(engine)?;
    let auto_cfg = match pplns_cfg.active_autoscale() {
        Ok(Some(auto_cfg)) => auto_cfg,
        Ok(None) => return None,
        Err(e) => {
            error!(error = %e, "autoscale: invalid [pplns.coinbase_autoscale] config; staying fixed");
            return None;
        }
    };
    let floor = pplns_cfg.coinbase_weight_budget;
    Some(match side {
        BudgetSide::Driver(tdp) => {
            spawn(auto_cfg, floor, engine.clone(), tdp.clone(), redis.clone()).await
        }
        BudgetSide::Follower => spawn_follower(
            floor..=auto_cfg.max_weight_budget,
            Duration::from_secs(auto_cfg.sample_interval_secs),
            engine.clone(),
            redis.clone(),
        ),
    })
}

/// Move the engine's live budget to the persisted value, clamped into `band`.
/// A missing or unreadable key leaves the budget where it is: the driver
/// writes the key only at its start and on a change.
async fn follow_once(
    band: &RangeInclusive<u32>,
    live: &LiveBudget,
    engine: &PplnsEngine,
    redis: &mut ConnectionManager,
) {
    let persisted = match read_coinbase_budget(redis, BUDGET_KEY).await {
        Ok(Some(persisted)) => persisted,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "autoscale: follower could not read the persisted budget");
            return;
        }
    };
    let budget = budget_seed(band, Some(persisted));
    let current = live.get();
    if budget != current {
        live.set(budget);
        engine.invalidate_distribution_cache();
        info!(
            current,
            budget, "autoscale: follower adopted the persisted budget"
        );
    }
}

/// Spawn the follower task: [`follow_once`] at once and then every `interval`.
fn spawn_follower(
    band: RangeInclusive<u32>,
    interval: Duration,
    engine: PplnsEngine,
    mut redis: ConnectionManager,
) -> AutoscalerHandle {
    let live = engine.coinbase_budget();
    info!(
        floor = *band.start(),
        ceiling = *band.end(),
        interval_secs = interval.as_secs(),
        "autoscale: follower starting"
    );
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let join = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        break;
                    }
                }
                // Inside the select, so a read Redis never answers cannot
                // hold up shutdown; a dropped read leaves nothing behind.
                _ = async {
                    ticker.tick().await;
                    follow_once(&band, &live, &engine, &mut redis).await;
                } => {}
            }
        }
    });
    AutoscalerHandle { cancel_tx, join }
}

/// Persist the budget in force and spawn the driver task. The engine and
/// bitcoin-core's reservation both started from [`boot_budget`], so there is
/// nothing to move here.
async fn spawn(
    cfg: &CoinbaseAutoscaleConfig,
    floor: u32,
    engine: PplnsEngine,
    tdp: TdpHandle,
    mut redis: ConnectionManager,
) -> AutoscalerHandle {
    let params = params_from_config(cfg, floor);
    let live = engine.coinbase_budget();
    let sample_interval = Duration::from_secs(cfg.sample_interval_secs);

    let effective = live.get();
    let mut persisted = persist(&mut redis, effective).await;
    info!(
        floor = params.floor,
        ceiling = params.ceiling,
        effective,
        up = params.up_threshold,
        down = params.down_threshold,
        step = params.step_factor,
        sample_secs = cfg.sample_interval_secs,
        "autoscale: driver starting"
    );

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let join = tokio::spawn(async move {
        let mut autoscaler = Autoscaler::new(params, live.get());
        let mut ticker = tokio::time::interval(sample_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let started = tokio::time::Instant::now();
        let mut last_seq = live.sample_seq();

        loop {
            tokio::select! {
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        break;
                    }
                }
                // Inside the select, so a write Redis never answers cannot
                // hold up shutdown.
                _ = async {
                    ticker.tick().await;
                    if !persisted {
                        persisted = persist(&mut redis, live.get()).await;
                    }
                    // Skip ticks with no fresh distribution (quiet pool): a
                    // stale sample carries no new information.
                    let seq = live.sample_seq();
                    if seq == last_seq {
                        return;
                    }
                    last_seq = seq;
                    // While the node is away a raise would wait for the next
                    // connection, which starts on templates with the smaller
                    // reservation.
                    if !tdp.is_connected() {
                        return;
                    }
                    let Some(sample) = live.latest_sample() else { return; };
                    let now_secs = started.elapsed().as_secs();
                    if let AutoscaleDecision::SetBudget(n) =
                        autoscaler.observe(sample.utilization(), now_secs)
                    {
                        persisted &= apply_budget(n, &live, &engine, &tdp, &mut redis).await;
                        // Resync the control core to what actually took effect:
                        // an aborted raise leaves the budget below what
                        // observe() assumed.
                        autoscaler.set_current_budget(live.get());
                    }
                } => {}
            }
        }
        info!("autoscale: driver task stopped");
    });

    AutoscalerHandle { cancel_tx, join }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLOOR: u32 = 50_000;
    const CEILING: u32 = 200_000;

    /// `autoscale` is the body of `[pplns.coinbase_autoscale]`, if any.
    fn pplns(autoscale: Option<&str>) -> PplnsConfig {
        PplnsConfig {
            coinbase_weight_budget: FLOOR,
            coinbase_autoscale: autoscale.map(|body| toml::from_str(body).expect("parses")),
            ..crate::test_fixtures::pplns_config()
        }
    }

    fn autoscaling() -> PplnsConfig {
        pplns(Some(&format!("max_weight_budget = {CEILING}\n")))
    }

    #[test]
    fn the_seed_is_the_persisted_budget_clamped_to_the_band() {
        let band = seed_band(&autoscaling()).expect("fixture is on");
        assert_eq!(band, FLOOR..=CEILING);
        assert_eq!(budget_seed(&band, Some(150_000)), 150_000);
        assert_eq!(budget_seed(&band, Some(CEILING + 1)), CEILING);
        assert_eq!(budget_seed(&band, Some(FLOOR - 1)), FLOOR);
        assert_eq!(budget_seed(&band, None), FLOOR);
    }

    /// A key left behind by an earlier run must not size the coinbase of a
    /// pool whose autoscaler does not run. Each fixture names a ceiling above
    /// the floor where it has a section, so only the gate keeps the band away.
    #[test]
    fn there_is_no_band_while_the_autoscaler_is_off() {
        let absent = pplns(None);
        let disabled = pplns(Some(&format!(
            "enabled = false\nmax_weight_budget = {CEILING}\n"
        )));
        let invalid = pplns(Some(&format!(
            "max_weight_budget = {CEILING}\nstep_factor = 1.0\n"
        )));
        assert!(invalid.active_autoscale().is_err(), "fixture is invalid");
        for cfg in [absent, disabled, invalid] {
            assert_eq!(seed_band(&cfg), None);
        }
    }

    /// The persisted value reaches the seed only through the gate: the same
    /// key gives the clamped value with the autoscaler on and the floor with
    /// it off. A missing key and a value that is not a budget give the floor.
    #[tokio::test]
    async fn the_boot_budget_is_read_from_redis_behind_the_gate() {
        use bp_test_support::{connect_redis_in_range_or_skip, redis_db};
        use redis::AsyncCommands;
        let Some(mut redis) = connect_redis_in_range_or_skip(redis_db::BLITZPOOL_BIN_2, 8).await
        else {
            return;
        };
        assert_eq!(boot_budget(&autoscaling(), &mut redis).await, FLOOR);

        write_coinbase_budget(&mut redis, BUDGET_KEY, 150_000)
            .await
            .expect("persist");
        assert_eq!(boot_budget(&autoscaling(), &mut redis).await, 150_000);
        assert_eq!(boot_budget(&pplns(None), &mut redis).await, FLOOR);

        write_coinbase_budget(&mut redis, BUDGET_KEY, CEILING + 1)
            .await
            .expect("persist");
        assert_eq!(boot_budget(&autoscaling(), &mut redis).await, CEILING);

        let _: () = redis.set(BUDGET_KEY, "not-a-budget").await.expect("set");
        assert!(
            read_coinbase_budget(&mut redis, BUDGET_KEY).await.is_err(),
            "precondition: the value does not read as a budget"
        );
        assert_eq!(boot_budget(&autoscaling(), &mut redis).await, FLOOR);
    }

    /// A raise moves the trimmer only once the TDP worker took the request
    /// into its queue; a cut moves it first, whatever happens to the request.
    /// With a live TDP both take effect and persist. With a stopped one, whose
    /// queue is closed, the raise leaves budget and key alone and the cut
    /// still lowers and persists. Spawning the engine reads no Postgres row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::print_stderr)]
    async fn an_aborted_raise_leaves_the_trimmer_alone_and_a_cut_lowers_it_anyway() {
        use bp_common::AddressId;
        use bp_pplns_engine::config::PplnsEngineConfig;
        use bp_pplns_engine::window::NetworkDifficulty;
        use bp_regtest_harness::{RegtestConfig, RegtestNode};
        use bp_template_distribution::TdpConfig;
        use bp_test_support::{connect_redis_in_range_or_skip, redis_db};

        let regtest_cfg = RegtestConfig::default();
        if !regtest_cfg.is_available() {
            eprintln!(
                "skipping autoscaler apply-order regtest — {}",
                regtest_cfg.unavailable_reason()
            );
            return;
        }
        let Some(mut redis) = connect_redis_in_range_or_skip(redis_db::BLITZPOOL_BIN_2, 9).await
        else {
            return;
        };

        let fee_addr = bp_test_support::deterministic_p2wpkh_regtest([0xA5; 32]);
        let engine = PplnsEngine::spawn(
            PplnsEngineConfig {
                initial_coinbase_weight_budget: FLOOR,
                dust_sweep_enabled: false,
                ..PplnsEngineConfig::new(AddressId::new(fee_addr).expect("fee addr"))
            },
            redis.clone(),
            crate::test_fixtures::unconnected_pool(),
            NetworkDifficulty::new(1_000.0),
        )
        .await
        .expect("PplnsEngine::spawn");
        let live = engine.coinbase_budget();
        assert_eq!(
            live.get(),
            FLOOR,
            "precondition: the engine starts at the floor"
        );

        let node = RegtestNode::start_with(regtest_cfg)
            .await
            .expect("regtest start");
        node.generate_to_self(101).await.expect("mine for IBD-exit");
        let tdp = TdpHandle::spawn(
            TdpConfig::new(node.ipc_socket_path())
                .with_coinbase_constraints(bp_mining_job::coinbase_constraints_for_budget(FLOOR)),
        )
        .expect("TdpHandle::spawn");
        let persisted = |mut redis: ConnectionManager| async move {
            read_coinbase_budget(&mut redis, BUDGET_KEY)
                .await
                .expect("read")
        };

        // Live TDP: both directions take effect.
        apply_budget(80_000, &live, &engine, &tdp, &mut redis).await;
        assert_eq!(live.get(), 80_000);
        assert_eq!(persisted(redis.clone()).await, Some(80_000));
        apply_budget(60_000, &live, &engine, &tdp, &mut redis).await;
        assert_eq!(live.get(), 60_000);
        assert_eq!(persisted(redis.clone()).await, Some(60_000));

        // Stopped TDP: its request channel is closed, so every request fails.
        tdp.shutdown().expect("tdp shutdown");
        apply_budget(90_000, &live, &engine, &tdp, &mut redis).await;
        assert_eq!(
            live.get(),
            60_000,
            "an aborted raise leaves the trimmer alone"
        );
        assert_eq!(persisted(redis.clone()).await, Some(60_000));
        apply_budget(55_000, &live, &engine, &tdp, &mut redis).await;
        assert_eq!(live.get(), 55_000, "a cut lowers the trimmer regardless");
        assert_eq!(persisted(redis.clone()).await, Some(55_000));

        node.shutdown().await.ok();
    }

    /// The follower moves the engine to the persisted budget, clamped into
    /// the band. A missing key and a value that does not read as a budget
    /// leave the engine where it was. With the autoscaler off no follower
    /// spawns, so a stored key is ignored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_follower_keeps_the_engine_at_the_persisted_budget() {
        use bp_common::AddressId;
        use bp_pplns_engine::config::PplnsEngineConfig;
        use bp_pplns_engine::window::NetworkDifficulty;
        use bp_test_support::{connect_redis_in_range_or_skip, redis_db};
        use redis::AsyncCommands;

        let Some(mut redis) = connect_redis_in_range_or_skip(redis_db::BLITZPOOL_BIN_2, 10).await
        else {
            return;
        };
        let fee_addr = bp_test_support::deterministic_p2wpkh_regtest([0xA6; 32]);
        let engine = PplnsEngine::spawn(
            PplnsEngineConfig {
                initial_coinbase_weight_budget: FLOOR,
                dust_sweep_enabled: false,
                ..PplnsEngineConfig::new(AddressId::new(fee_addr).expect("fee addr"))
            },
            redis.clone(),
            crate::test_fixtures::unconnected_pool(),
            NetworkDifficulty::new(1_000.0),
        )
        .await
        .expect("PplnsEngine::spawn");
        let live = engine.coinbase_budget();
        let band = seed_band(&autoscaling()).expect("fixture is on");

        // Nothing persisted: the engine keeps its own value.
        follow_once(&band, &live, &engine, &mut redis).await;
        assert_eq!(live.get(), FLOOR);

        write_coinbase_budget(&mut redis, BUDGET_KEY, 150_000)
            .await
            .expect("persist");

        // The spawned task: none with the autoscaler off, one that adopts the
        // key at once with it on, and it stops when told to.
        let off = pplns(None);
        let none = maybe_spawn(Some(&off), Some(&engine), BudgetSide::Follower, &redis).await;
        assert!(none.is_none(), "autoscaler off: no follower");
        assert_eq!(live.get(), FLOOR, "a stored key is ignored while it is off");
        let follower = maybe_spawn(
            Some(&autoscaling()),
            Some(&engine),
            BudgetSide::Follower,
            &redis,
        )
        .await
        .expect("autoscaler on: a follower");
        tokio::time::timeout(Duration::from_secs(5), async {
            while live.get() != 150_000 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the follower adopts the persisted budget");
        tokio::time::timeout(Duration::from_secs(5), follower.shutdown())
            .await
            .expect("the follower stops");

        for (persisted, expected) in [(CEILING + 1, CEILING), (FLOOR - 1, FLOOR)] {
            write_coinbase_budget(&mut redis, BUDGET_KEY, persisted)
                .await
                .expect("persist");
            follow_once(&band, &live, &engine, &mut redis).await;
            assert_eq!(live.get(), expected);
        }
        write_coinbase_budget(&mut redis, BUDGET_KEY, 120_000)
            .await
            .expect("persist");
        follow_once(&band, &live, &engine, &mut redis).await;
        assert_eq!(live.get(), 120_000);

        let _: () = redis.set(BUDGET_KEY, "not-a-budget").await.expect("set");
        assert!(
            read_coinbase_budget(&mut redis, BUDGET_KEY).await.is_err(),
            "precondition: the value does not read as a budget"
        );
        follow_once(&band, &live, &engine, &mut redis).await;
        assert_eq!(live.get(), 120_000, "an unreadable value changes nothing");

        let _: () = redis.del(BUDGET_KEY).await.expect("del");
        follow_once(&band, &live, &engine, &mut redis).await;
        assert_eq!(live.get(), 120_000, "a missing key changes nothing");
    }
}
