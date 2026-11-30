// SPDX-License-Identifier: AGPL-3.0-or-later

//! Config fixtures the binary's unit tests share.

use bp_config::PplnsConfig;

/// A `[pplns]` section with the autoscaler off.
pub(crate) fn pplns_config() -> PplnsConfig {
    PplnsConfig {
        port: 3340,
        high_diff_port: 3349,
        start_difficulty: 16_384,
        target_shares_per_minute: 8,
        fee_address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".into(),
        fee_percent: 1.5,
        coinbase_weight_budget: 100_000,
        min_difficulty: 1024,
        min_payout_sats: 100_000,
        dust_sweep_enabled: true,
        abandoned_balance_days: 90,
        confirmation_depth: 3,
        bucket_shares: 10_000,
        coinbase_autoscale: None,
    }
}

/// A Postgres pool that never connects, for code paths that take a pool and
/// read no row.
pub(crate) fn unconnected_pool() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://postgres@127.0.0.1:1/none")
        .expect("lazy pool")
}
