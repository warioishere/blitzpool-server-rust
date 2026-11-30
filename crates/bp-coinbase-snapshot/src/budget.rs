// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable live coinbase weight budget, a Redis STRING with no TTL. It must
//! survive a restart, or a reboot drops to the config floor and the autoscaler
//! re-climbs from scratch. A missing key reads as `None` (config seed).

use redis::{aio::ConnectionManager, AsyncCommands, RedisError};

/// Redis key of the PPLNS live budget. The autoscaler's driver writes it;
/// the API, which builds distributions without the driver, follows it.
pub const PPLNS_COINBASE_BUDGET_KEY: &str = "pplns:coinbase_budget";

/// Persist the live budget. Overwrites any prior value; no expiry.
pub async fn write_coinbase_budget(
    conn: &mut ConnectionManager,
    key: &str,
    budget: u32,
) -> Result<(), RedisError> {
    let _: () = conn.set(key, budget).await?;
    Ok(())
}

/// Read the persisted live budget; `Ok(None)` when the key is missing.
pub async fn read_coinbase_budget(
    conn: &mut ConnectionManager,
    key: &str,
) -> Result<Option<u32>, RedisError> {
    conn.get(key).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unflushed: the tests only touch their own `test:coinbase_budget:*` keys.
    async fn conn() -> Option<ConnectionManager> {
        bp_test_support::connect_redis_in_range_no_flush(
            bp_test_support::redis_db::BLITZPOOL_BIN,
            0,
        )
        .await
    }

    #[tokio::test]
    async fn round_trips_and_overwrites() {
        let Some(mut c) = conn().await else {
            return;
        };
        let key = "test:coinbase_budget:roundtrip";
        let _: () = c.del(key).await.unwrap();

        // Missing → None.
        assert_eq!(read_coinbase_budget(&mut c, key).await.unwrap(), None);

        // Write then read back.
        write_coinbase_budget(&mut c, key, 123_456).await.unwrap();
        assert_eq!(
            read_coinbase_budget(&mut c, key).await.unwrap(),
            Some(123_456)
        );

        // Overwrite wins.
        write_coinbase_budget(&mut c, key, 200_000).await.unwrap();
        assert_eq!(
            read_coinbase_budget(&mut c, key).await.unwrap(),
            Some(200_000)
        );

        let _: () = c.del(key).await.unwrap();
    }

    #[tokio::test]
    async fn no_ttl_set_on_value() {
        let Some(mut c) = conn().await else {
            return;
        };
        let key = "test:coinbase_budget:nottl";
        write_coinbase_budget(&mut c, key, 77_000).await.unwrap();
        // TTL -1 = key exists with no expiry (must persist across restarts).
        let ttl: i64 = c.ttl(key).await.unwrap();
        assert_eq!(ttl, -1, "live budget must not expire");
        let _: () = c.del(key).await.unwrap();
    }
}
