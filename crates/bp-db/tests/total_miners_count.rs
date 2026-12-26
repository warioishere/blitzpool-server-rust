// SPDX-License-Identifier: AGPL-3.0-or-later

//! `totalMiners` in `/api/pool` counts active sessions only: a disconnected
//! session keeps its soft-deleted row until the cleanup cron removes it.
//!
//! The count spans the whole table, so the test compares differences. That
//! holds only while it is the sole test in this binary.

use bp_db::{bulk_upsert_clients, count_active_sessions, ClientUpsert};
use sqlx::PgPool;

async fn cleanup(pool: &PgPool, session_ids: &[&str]) {
    for sid in session_ids {
        let _ = sqlx::query(r#"DELETE FROM client_entity WHERE "sessionId" = $1"#)
            .bind(*sid)
            .execute(pool)
            .await;
    }
}

#[tokio::test]
async fn total_miners_skips_soft_deleted_sessions() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    // Two sessions for the same test address: one active, one soft-deleted.
    const ADDR: &str = "bc1qtotalminerscounttest";
    const SID_ACTIVE: &str = "tmca0001";
    const SID_DELETED: &str = "tmcd0002";
    cleanup(&pool, &[SID_ACTIVE, SID_DELETED]).await;
    let before = count_active_sessions(&pool).await.expect("count before");

    // Insert both as active first.
    for sid in [SID_ACTIVE, SID_DELETED] {
        bulk_upsert_clients(
            &pool,
            &[ClientUpsert {
                address: ADDR.to_string(),
                client_name: format!("worker-{sid}"),
                session_id: sid.to_string(),
                user_agent: Some("test-miner/1.0".to_string()),
                start_time_ms: 1_700_000_000_000,
            }],
        )
        .await
        .expect("bulk_upsert_clients");
    }

    let both_active = count_active_sessions(&pool).await.expect("count active");
    assert_eq!(both_active - before, 2, "both active sessions count");

    // Soft-delete the second session.
    sqlx::query(r#"UPDATE client_entity SET "deletedAt" = 1700000001000 WHERE "sessionId" = $1"#)
        .bind(SID_DELETED)
        .execute(&pool)
        .await
        .expect("soft-delete");

    let one_deleted = count_active_sessions(&pool).await.expect("count after");
    assert_eq!(
        one_deleted - before,
        1,
        "a soft-deleted session must not count"
    );

    cleanup(&pool, &[SID_ACTIVE, SID_DELETED]).await;
}
