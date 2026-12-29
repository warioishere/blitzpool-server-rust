// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scheduled round reset at 00:00 in the group's TZ per `roundResetPreset`
//! (daily, weekly on Monday, monthly on the 1st, or `custom` gated by
//! `roundResetIntervalDays`). One loop serves every group and reads the
//! groups from Postgres on each tick. The reset wipes the round's shares and
//! rejects and stamps `lastRoundResetAt`; the dedup set and each member's
//! last accepted share stay. The Team's admin can ask for the same reset at
//! once ([`GroupResetRunner::reset_now`]), with a cooldown between two.

use std::sync::Arc;
use std::time::Duration;

use bp_cron_utils::{parse_timezone, Clock};
use bp_db::{
    find_group, list_active_pplns_groups, stamp_pplns_group_manual_reset,
    update_pplns_group_last_reset_at, DbError, PplnsGroupRow,
};
use jiff::civil::{Date, Weekday};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use sqlx::PgPool;
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use uuid::Uuid;

use bp_group_mgmt::group::{PayoutMode, RoundResetPreset};

use crate::round::{GroupRoundStore, RoundError};

/// A scheduled reset is skipped if `lastRoundResetAt` is this recent,
/// so a double fire cannot wipe twice.
pub const RESET_DEBOUNCE_MS: i64 = 60_000;

/// Slack on the `custom` elapsed-check: across DST a day is 23 h or 25 h,
/// so without it an N-day schedule could miss its Nth daily fire.
pub const DST_TOLERANCE_MS: i64 = 12 * 60 * 60 * 1000;

/// How long after its 00:00 a missed reset is still made up for.
pub const MAX_RESET_DELAY: SignedDuration = SignedDuration::from_hours(24);

/// How long a Team waits between two manual resets, so its admin cannot
/// keep wiping the members' round.
pub const MANUAL_RESET_COOLDOWN_MS: i64 = 24 * 60 * 60 * 1000;

/// How often the reset loop reads the groups: while it runs and Postgres
/// answers, a reset fires within this interval of its 00:00.
pub const RESET_POLL_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum ResetError {
    #[error("db: {0}")]
    Db(#[from] DbError),
    #[error("round: {0}")]
    Round(#[from] RoundError),
    #[error("redis: {0}")]
    Redis(#[from] redis::RedisError),
    #[error("group {group_id} not found")]
    GroupNotFound { group_id: Uuid },
    #[error("invalid IANA timezone: {0:?}")]
    InvalidTimezone(String),
    #[error("invalid round-reset preset: {0:?}")]
    InvalidPreset(String),
    #[error("the last manual reset is too recent; the next is allowed at {retry_at_ms}")]
    ManualResetCooldown { retry_at_ms: i64 },
}

// ── Preset + schedule config ───────────────────────────────────────

/// One group's reset schedule, derived from its `pplns_group` row.
#[derive(Clone, Debug)]
pub struct ResetSchedule {
    pub preset: RoundResetPreset,
    pub timezone: TimeZone,
    /// Only meaningful for `Custom`.
    pub interval_days: Option<u32>,
}

impl ResetSchedule {
    /// Construct from raw DB-row fields. Returns `Ok(None)` when there is
    /// nothing to schedule: no preset, no timezone, or `custom` without an
    /// interval.
    pub fn from_row_fields(
        preset: Option<&str>,
        timezone: Option<&str>,
        interval_days: Option<u32>,
    ) -> Result<Option<Self>, ResetError> {
        let Some(preset_str) = preset else {
            return Ok(None);
        };
        let Some(tz_str) = timezone else {
            return Ok(None);
        };
        let preset = RoundResetPreset::parse(preset_str)
            .ok_or_else(|| ResetError::InvalidPreset(preset_str.to_string()))?;
        let tz = parse_timezone(tz_str)
            .ok_or_else(|| ResetError::InvalidTimezone(tz_str.to_string()))?;
        if preset == RoundResetPreset::Custom && interval_days.unwrap_or(0) < 1 {
            return Ok(None);
        }
        Ok(Some(Self {
            preset,
            timezone: tz,
            interval_days,
        }))
    }
}

/// The calendar schedule the reset loop uses for `group`: only for a not
/// dissolved Prop group (a Window group's preset is its window length).
/// `Ok(None)` when its preset, timezone or interval make no schedule.
pub fn scheduled_reset(group: &PplnsGroupRow) -> Result<Option<ResetSchedule>, ResetError> {
    if group.dissolved_at.is_some() {
        return Ok(None);
    }
    match group.payout_mode {
        PayoutMode::Window => Ok(None),
        PayoutMode::Prop => ResetSchedule::from_row_fields(
            group.round_reset_preset.as_deref(),
            group.round_reset_timezone.as_deref(),
            group
                .round_reset_interval_days
                .and_then(|i| u32::try_from(i).ok()),
        ),
    }
}

// ── Next-fire computation ───────────────────────────────────────────

/// Next reset strictly after `now`, computed in the schedule's TZ. For
/// `custom`, the first daily fire at or after
/// `last_reset_at + interval - DST_TOLERANCE`.
pub fn compute_next_fire(
    schedule: &ResetSchedule,
    last_reset_at_ms: Option<i64>,
    now: Timestamp,
) -> Timestamp {
    let tz = &schedule.timezone;
    let today = now.to_zoned_datetime(tz.clone()).date();
    let mut date = next_fire_date(&schedule.preset, today);
    if schedule.preset == RoundResetPreset::Custom {
        if let Some(last_ms) = last_reset_at_ms {
            let interval_ms = schedule.interval_days.unwrap_or(0) as i64 * 86_400_000;
            let earliest_ms = last_ms + interval_ms - DST_TOLERANCE_MS;
            for _ in 0..(schedule.interval_days.unwrap_or(1) as i64 + 2) {
                if midnight_on(tz, date).as_millisecond() >= earliest_ms {
                    break;
                }
                date = next_day(date);
            }
        }
    }
    midnight_on(tz, date)
}

/// Whether the schedule's next fire after `since` has arrived by `now`. Each
/// fire falls in exactly one window of consecutive loop ticks.
pub fn is_due(
    schedule: &ResetSchedule,
    last_reset_at_ms: Option<i64>,
    since: Timestamp,
    now: Timestamp,
) -> bool {
    compute_next_fire(schedule, last_reset_at_ms, since) <= now
}

/// The moment from which a 00:00 without a reset is one that was missed,
/// because it failed or nothing ran then: the last reset, or the last settings
/// change if that is later, since a new schedule starts with it. A 00:00 within
/// the debounce of the last reset is covered by it, and one more than
/// [`MAX_RESET_DELAY`] ago is given up: the round has long gone on.
fn outstanding_since(group: &PplnsGroupRow, now: Timestamp) -> Timestamp {
    let last = group
        .last_round_reset_at
        .map_or(0, |last| last + RESET_DEBOUNCE_MS);
    Timestamp::from_millisecond(group.updated_at.max(last))
        .unwrap_or(Timestamp::MAX)
        .max(now - MAX_RESET_DELAY)
}

/// The first date after `today` whose 00:00 the preset names. Steps by date,
/// not by 24 h: a DST day has 23 or 25.
fn next_fire_date(preset: &RoundResetPreset, today: Date) -> Date {
    let mut date = next_day(today);
    while !match preset {
        RoundResetPreset::Daily | RoundResetPreset::Custom => true,
        RoundResetPreset::Weekly => date.weekday() == Weekday::Monday,
        RoundResetPreset::Monthly => date.day() == 1,
    } {
        date = next_day(date);
    }
    date
}

fn next_day(date: Date) -> Date {
    date.tomorrow().expect("a date before the year 9999")
}

/// 00:00 local on `date`. Where a DST jump skips midnight (Chile springs
/// forward at 24:00), the time the clock jumps to; where a fall-back repeats
/// it, the earlier of the two.
fn midnight_on(tz: &TimeZone, date: Date) -> Timestamp {
    date.to_zoned_datetime(tz.clone())
        .expect("a date before the year 9999")
        .timestamp()
}

// ── Reset action ────────────────────────────────────────────────────

/// Which columns a reset stamps.
enum Stamp {
    Scheduled,
    Manual,
}

/// Resets across Redis + PG, which cannot share a transaction; see
/// `wipe_and_stamp` for the order.
pub struct GroupResetRunner<C: Clock> {
    pool: PgPool,
    round: GroupRoundStore,
    clock: Arc<C>,
    /// Counts the applied resets.
    applied: Arc<watch::Sender<u64>>,
}

impl<C: Clock> GroupResetRunner<C> {
    pub fn new(pool: PgPool, round: GroupRoundStore, clock: Arc<C>) -> Self {
        Self {
            pool,
            round,
            clock,
            applied: Arc::new(watch::Sender::new(0)),
        }
    }

    /// Changes with every applied reset, scheduled or manual: whatever was
    /// built from the round before it still pays that round.
    pub fn applied_resets(&self) -> watch::Receiver<u64> {
        self.applied.subscribe()
    }

    /// The stamp is written before the wipe and committed after it. A database
    /// that refuses the stamp thus stops the wipe: without a stamp the reset
    /// stays outstanding, and the loop would wipe the round on every tick. A
    /// failed wipe takes the stamp back, so the reset is tried again.
    async fn wipe_and_stamp(
        &self,
        group_id: Uuid,
        now_ms: i64,
        stamp: Stamp,
    ) -> Result<(), ResetError> {
        let mut tx = self.pool.begin().await.map_err(DbError::from)?;
        match stamp {
            Stamp::Scheduled => {
                update_pplns_group_last_reset_at(&mut *tx, group_id, now_ms).await?;
            }
            Stamp::Manual => {
                stamp_pplns_group_manual_reset(&mut *tx, group_id, now_ms).await?;
            }
        }
        self.round.reset_for_calendar(&group_id.to_string()).await?;
        self.applied.send_modify(|n| *n += 1);
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    /// Run one scheduled reset; `Ok(false)` when debounced or the custom
    /// interval has not elapsed.
    pub async fn reset_scheduled(&self, group_id: Uuid) -> Result<bool, ResetError> {
        let group = find_group(&self.pool, group_id)
            .await?
            .ok_or(ResetError::GroupNotFound { group_id })?;
        let now_ms = self.clock.now().as_millisecond();

        if let Some(last) = group.last_round_reset_at {
            if now_ms - last < RESET_DEBOUNCE_MS {
                debug!(
                    %group_id,
                    last_ms = last,
                    now_ms,
                    "scheduled reset debounced — last fire < 60s ago"
                );
                return Ok(false);
            }
        }

        // Custom-preset elapsed check. The reset loop gates already
        // (`is_due`); this keeps a standalone invocation from firing too early.
        if let (Some(preset_str), Some(interval_days)) = (
            group.round_reset_preset.as_deref(),
            group.round_reset_interval_days,
        ) {
            if preset_str == "custom" && interval_days > 0 {
                let interval_ms = interval_days as i64 * 86_400_000;
                let due_threshold = interval_ms - DST_TOLERANCE_MS;
                let elapsed = group
                    .last_round_reset_at
                    .map(|l| now_ms - l)
                    .unwrap_or(i64::MAX);
                if elapsed < due_threshold {
                    debug!(
                        %group_id,
                        elapsed_ms = elapsed,
                        due_threshold_ms = due_threshold,
                        "custom-preset reset skipped — interval not elapsed"
                    );
                    return Ok(false);
                }
            }
        }

        self.wipe_and_stamp(group_id, now_ms, Stamp::Scheduled)
            .await?;
        info!(%group_id, "group-solo scheduled round-reset applied");
        Ok(true)
    }

    /// Reset `group`'s round now, on its admin's request: the same wipe as a
    /// scheduled reset, whatever the schedule says. The stamp restarts the
    /// schedule's count, so a `custom` interval runs from this reset. A Window
    /// group, which has no schedule, starts its window over and keeps sliding.
    /// Refused within [`MANUAL_RESET_COOLDOWN_MS`] of the last manual reset.
    /// Returns the stamped time.
    pub async fn reset_now(&self, group: &PplnsGroupRow) -> Result<i64, ResetError> {
        let now_ms = self.clock.now().as_millisecond();
        if let Some(last) = group.last_manual_round_reset_at {
            let retry_at_ms = last + MANUAL_RESET_COOLDOWN_MS;
            if now_ms < retry_at_ms {
                return Err(ResetError::ManualResetCooldown { retry_at_ms });
            }
        }
        self.wipe_and_stamp(group.id, now_ms, Stamp::Manual).await?;
        info!(group_id = %group.id, "group-solo manual round-reset applied");
        Ok(now_ms)
    }

    /// Reset every group whose scheduled 00:00 fell in `(since, now]`, or
    /// earlier and is still outstanding (`outstanding_since`). Each group's
    /// schedule comes from its current row, so a settings change or a dissolve
    /// applies here whichever process wrote it. `Err` only when the groups
    /// could not be read; a failed single reset is logged and stays
    /// outstanding.
    pub async fn reset_due_groups(
        &self,
        since: Timestamp,
        now: Timestamp,
    ) -> Result<(), ResetError> {
        for group in list_active_pplns_groups(&self.pool).await? {
            match scheduled_reset(&group) {
                Ok(Some(schedule)) => {
                    let since = since.min(outstanding_since(&group, now));
                    if is_due(&schedule, group.last_round_reset_at, since, now) {
                        if let Err(e) = self.reset_scheduled(group.id).await {
                            warn!(group_id = %group.id, error = %e, "round-reset firing failed");
                        }
                    }
                }
                Ok(None) => {}
                // Only a row the settings validator did not write gets here,
                // and the loop reads it every tick, hence debug.
                Err(e) => {
                    debug!(group_id = %group.id, error = %e, "invalid round-reset schedule; group skipped");
                }
            }
        }
        Ok(())
    }
}

// Manual Clone: the derive would require `C: Clone`.
impl<C: Clock> Clone for GroupResetRunner<C> {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
            round: self.round.clone(),
            clock: self.clock.clone(),
            applied: self.applied.clone(),
        }
    }
}

// ── Background loop ─────────────────────────────────────────────────

/// The one reset loop: every [`RESET_POLL_INTERVAL`] it resets the groups
/// whose 00:00 passed since the previous tick or is still outstanding. A failed
/// read of the groups keeps that window open: a settings change in it would
/// hide the fire from the outstanding ones.
pub fn spawn_reset_loop<C: Clock>(
    runner: GroupResetRunner<C>,
    mut cancel_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        info!("group-solo round-reset loop started");
        let mut since = runner.clock.now();
        loop {
            if wait_or_cancel(RESET_POLL_INTERVAL, &mut cancel_rx).await {
                info!("group-solo round-reset loop stopped");
                return;
            }
            let now = runner.clock.now();
            match runner.reset_due_groups(since, now).await {
                Ok(()) => since = now,
                Err(e) => {
                    warn!(error = %e, "round-reset loop: reading the groups failed; retrying next tick");
                }
            }
        }
    })
}

async fn wait_or_cancel(wait: Duration, cancel_rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(wait) => false,
        changed = cancel_rx.changed() => changed.is_err() || *cancel_rx.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const VIENNA: &str = "Europe/Vienna";
    const ZURICH: &str = "Europe/Zurich";
    const SANTIAGO: &str = "America/Santiago";
    const UTC: &str = "UTC";

    fn at_utc(year: i16, month: i8, day: i8, hour: i8, min: i8) -> Timestamp {
        jiff::civil::date(year, month, day)
            .at(hour, min, 0, 0)
            .to_zoned_datetime(TimeZone::UTC)
            .unwrap()
            .timestamp()
    }

    fn schedule(preset: RoundResetPreset, tz: &str, interval_days: Option<u32>) -> ResetSchedule {
        ResetSchedule {
            preset,
            timezone: parse_timezone(tz).unwrap(),
            interval_days,
        }
    }

    /// `compute_next_fire` on its own thread, failed after a second instead
    /// of hanging the test run when it does not return.
    fn next_fire_or_fail(
        schedule: ResetSchedule,
        last_reset_at_ms: Option<i64>,
        now: Timestamp,
    ) -> Timestamp {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(compute_next_fire(&schedule, last_reset_at_ms, now));
        });
        rx.recv_timeout(std::time::Duration::from_secs(1))
            .expect("compute_next_fire did not return")
    }

    fn at_utc_ms(s: &str) -> Timestamp {
        s.parse().expect("valid RFC 3339 instant")
    }

    // 2026-10-25 is a 25-hour day in Central Europe (CEST → CET). Every
    // preset has to step across it to the next calendar midnight.

    #[test]
    fn monthly_across_the_dst_fall_back_lands_on_the_first() {
        let now = at_utc_ms("2026-09-30T22:00:00.060Z"); // 1 Oct 00:00 Vienna
        let next = next_fire_or_fail(schedule(RoundResetPreset::Monthly, VIENNA, None), None, now);
        assert_eq!(next, at_utc(2026, 10, 31, 23, 0)); // 1 Nov 00:00 CET
    }

    #[test]
    fn weekly_across_the_dst_fall_back_lands_on_monday() {
        let now = at_utc_ms("2026-10-18T22:00:00.060Z"); // Mon 19 Oct 00:00 Zurich
        let next = next_fire_or_fail(schedule(RoundResetPreset::Weekly, ZURICH, None), None, now);
        assert_eq!(next, at_utc(2026, 10, 25, 23, 0)); // Mon 26 Oct 00:00 CET
    }

    #[test]
    fn daily_on_the_dst_fall_back_day_moves_to_the_next_day() {
        let now = at_utc_ms("2026-10-24T22:00:00.060Z"); // 25 Oct 00:00 Zurich
        let next = next_fire_or_fail(schedule(RoundResetPreset::Daily, ZURICH, None), None, now);
        assert_eq!(next, at_utc(2026, 10, 25, 23, 0)); // 26 Oct 00:00 CET
    }

    #[test]
    fn custom_across_the_dst_fall_back_fires_at_local_midnight() {
        let last = at_utc_ms("2026-10-24T22:00:00Z"); // 25 Oct 00:00 Zurich
        let now = at_utc_ms("2026-10-24T22:00:00.060Z");
        let next = next_fire_or_fail(
            schedule(RoundResetPreset::Custom, ZURICH, Some(1)),
            Some(last.as_millisecond()),
            now,
        );
        assert_eq!(next, at_utc(2026, 10, 25, 23, 0)); // 26 Oct 00:00 CET
    }

    #[test]
    fn preset_from_wire_strings() {
        assert_eq!(
            RoundResetPreset::parse("daily").unwrap(),
            RoundResetPreset::Daily
        );
        assert_eq!(
            RoundResetPreset::parse("weekly").unwrap(),
            RoundResetPreset::Weekly
        );
        assert_eq!(
            RoundResetPreset::parse("monthly").unwrap(),
            RoundResetPreset::Monthly
        );
        assert_eq!(
            RoundResetPreset::parse("custom").unwrap(),
            RoundResetPreset::Custom
        );
        assert!(RoundResetPreset::parse("hourly").is_none());
    }

    #[test]
    fn reset_schedule_from_row_handles_missing_fields() {
        assert!(ResetSchedule::from_row_fields(None, Some("UTC"), None)
            .unwrap()
            .is_none());
        assert!(ResetSchedule::from_row_fields(Some("daily"), None, None)
            .unwrap()
            .is_none());
        assert!(
            ResetSchedule::from_row_fields(Some("custom"), Some("UTC"), Some(0))
                .unwrap()
                .is_none(),
        );
        let sched = ResetSchedule::from_row_fields(Some("daily"), Some("UTC"), None)
            .unwrap()
            .unwrap();
        assert_eq!(sched.preset, RoundResetPreset::Daily);
    }

    #[test]
    fn next_fire_daily_in_utc() {
        let s = schedule(RoundResetPreset::Daily, UTC, None);
        // At 12:00 UTC → next 00:00 UTC (tomorrow).
        let now = at_utc(2026, 5, 16, 12, 0);
        let next = compute_next_fire(&s, None, now);
        assert_eq!(next, at_utc(2026, 5, 17, 0, 0));
    }

    #[test]
    fn next_fire_daily_in_zurich_tz() {
        let s = schedule(RoundResetPreset::Daily, ZURICH, None);
        // CEST: 00:00 local is 22:00 UTC the day before.
        let now = at_utc(2026, 5, 16, 12, 0);
        let next = compute_next_fire(&s, None, now);
        assert_eq!(next, at_utc(2026, 5, 16, 22, 0));
    }

    #[test]
    fn next_fire_weekly_lands_on_monday() {
        let s = schedule(RoundResetPreset::Weekly, UTC, None);
        // 2026-05-16 = Saturday. Next Monday = 2026-05-18.
        let now = at_utc(2026, 5, 16, 12, 0);
        let next = compute_next_fire(&s, None, now);
        assert_eq!(next, at_utc(2026, 5, 18, 0, 0));
        let local = next.to_zoned_datetime(TimeZone::UTC);
        assert_eq!(local.weekday(), Weekday::Monday);
    }

    #[test]
    fn next_fire_monthly_lands_on_first() {
        let s = schedule(RoundResetPreset::Monthly, UTC, None);
        let now = at_utc(2026, 5, 16, 12, 0);
        let next = compute_next_fire(&s, None, now);
        assert_eq!(next, at_utc(2026, 6, 1, 0, 0));
    }

    #[test]
    fn next_fire_custom_no_last_reset_fires_at_next_midnight() {
        let s = schedule(RoundResetPreset::Custom, UTC, Some(7));
        let now = at_utc(2026, 5, 16, 12, 0);
        let next = compute_next_fire(&s, None, now);
        assert_eq!(next, at_utc(2026, 5, 17, 0, 0));
    }

    #[test]
    fn next_fire_custom_with_recent_last_reset_skips_until_interval_elapsed() {
        let s = schedule(RoundResetPreset::Custom, UTC, Some(7));
        let now = at_utc(2026, 5, 16, 12, 0);
        let last_ms = (now - SignedDuration::from_hours(2 * 24)).as_millisecond();
        let next = compute_next_fire(&s, Some(last_ms), now);
        let last_dt = now - SignedDuration::from_hours(2 * 24);
        let earliest =
            last_dt + SignedDuration::from_hours(7 * 24) - SignedDuration::from_hours(12);
        assert!(
            next >= earliest,
            "next ({next}) should be ≥ earliest-due ({earliest})"
        );
    }

    /// On a day without 00:00 (Chile springs forward at 24:00) the next fire
    /// is the following midnight; the precondition pins the gap exists.
    #[test]
    fn next_fire_on_a_day_without_midnight_does_not_panic() {
        assert!(
            parse_timezone(SANTIAGO)
                .unwrap()
                .to_ambiguous_timestamp(jiff::civil::date(2026, 9, 6).at(0, 0, 0, 0))
                .is_ambiguous(),
            "precondition: 2026-09-06 00:00 does not exist in America/Santiago"
        );
        let s = schedule(RoundResetPreset::Daily, SANTIAGO, None);
        // 12:00 local on the gap day (UTC-3 after the jump).
        let now = at_utc(2026, 9, 6, 15, 0);
        let next = compute_next_fire(&s, None, now);
        assert_eq!(next, at_utc(2026, 9, 7, 3, 0));
    }

    /// A 30 s tick window around 00:00 is due once, the next window is not.
    #[test]
    fn a_fire_is_due_in_exactly_one_tick_window() {
        let s = schedule(RoundResetPreset::Daily, UTC, None);
        let before = at_utc(2026, 5, 16, 23, 59) + SignedDuration::from_secs(40);
        let after = at_utc(2026, 5, 17, 0, 0) + SignedDuration::from_secs(10);
        let later = after + SignedDuration::from_secs(30);
        assert!(is_due(&s, None, before, after), "the window holding 00:00");
        assert!(!is_due(&s, None, after, later), "the following window");
        assert!(!is_due(
            &s,
            None,
            before - SignedDuration::from_secs(30),
            before
        ));
    }

    /// Weekly fires only on Monday: the same Tuesday window is due for a
    /// daily group and not for a weekly one.
    #[test]
    fn the_preset_on_the_row_decides_whether_a_window_is_due() {
        // 2026-05-19 is a Tuesday.
        let since = at_utc(2026, 5, 18, 23, 59) + SignedDuration::from_secs(40);
        let now = at_utc(2026, 5, 19, 0, 0) + SignedDuration::from_secs(10);
        let daily = schedule(RoundResetPreset::Daily, UTC, None);
        let weekly = schedule(RoundResetPreset::Weekly, UTC, None);
        assert!(is_due(&daily, None, since, now));
        assert!(!is_due(&weekly, None, since, now));
    }

    #[test]
    fn a_custom_window_is_due_only_once_the_interval_elapsed() {
        let s = schedule(RoundResetPreset::Custom, UTC, Some(3));
        let since = at_utc(2026, 5, 16, 23, 59) + SignedDuration::from_secs(40);
        let now = at_utc(2026, 5, 17, 0, 0) + SignedDuration::from_secs(10);
        let one_day_ago = at_utc(2026, 5, 16, 0, 0).as_millisecond();
        let three_days_ago = at_utc(2026, 5, 14, 0, 0).as_millisecond();
        assert!(!is_due(&s, Some(one_day_ago), since, now));
        assert!(is_due(&s, Some(three_days_ago), since, now));
    }

    fn group_row(
        preset: Option<&str>,
        payout_mode: &str,
        dissolved_at: Option<i64>,
    ) -> PplnsGroupRow {
        PplnsGroupRow {
            id: Uuid::new_v4(),
            name: "g".to_string(),
            creator_address: bp_common::AddressId::new("creator".to_string()).unwrap(),
            admin_token_hash: "hash".to_string(),
            created_at: 0,
            updated_at: 0,
            dissolved_at,
            round_reset_interval_days: None,
            round_reset_timezone: Some("UTC".to_string()),
            last_round_reset_at: None,
            last_manual_round_reset_at: None,
            finder_bonus_ppm: None,
            round_reset_preset: preset.map(str::to_string),
            is_public: false,
            reset_round_on_block: false,
            max_members: None,
            payout_mode: payout_mode.parse().unwrap(),
            coinbase_tag: None,
        }
    }

    /// The loop takes each group's schedule from its current row: a dissolved
    /// group, a cleared preset and a Window group have none.
    #[test]
    fn only_a_live_prop_group_with_a_preset_has_a_schedule() {
        assert!(scheduled_reset(&group_row(Some("daily"), "prop", None))
            .unwrap()
            .is_some());
        assert!(scheduled_reset(&group_row(Some("daily"), "prop", Some(1)))
            .unwrap()
            .is_none());
        assert!(scheduled_reset(&group_row(None, "prop", None))
            .unwrap()
            .is_none());
        assert!(scheduled_reset(&group_row(Some("daily"), "window", None))
            .unwrap()
            .is_none());
    }

    #[test]
    fn reset_runner_is_cloneable_without_c_clone_bound() {
        // Compile-time check: the manual Clone impl works for a non-Clone C.
        fn _accepts<C: Clock>(r: GroupResetRunner<C>) -> GroupResetRunner<C> {
            r.clone()
        }
    }
}
