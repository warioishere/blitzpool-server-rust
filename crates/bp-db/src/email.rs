// SPDX-License-Identifier: AGPL-3.0-or-later

//! Email binding + verification tokens for the Group-Solo invite flow.
//!
//! - `pplns_address_email` — verified email per BTC address (PK address)
//! - `pplns_email_verification` — short-lived verification tokens (PK token)

use bp_common::AddressId;
use sqlx::{postgres::PgPool, FromRow};

use crate::DbError;

#[derive(Clone, Debug, FromRow)]
pub struct AddressEmailRow {
    pub address: AddressId,
    pub email: String,
    /// Epoch-ms when the email was confirmed; `None` while pending.
    #[sqlx(rename = "verifiedAt")]
    pub verified_at: Option<i64>,
    #[sqlx(rename = "createdAt")]
    pub created_at: i64,
    #[sqlx(rename = "updatedAt")]
    pub updated_at: i64,
}

pub async fn find_address_email(
    pool: &PgPool,
    address: &AddressId,
) -> Result<Option<AddressEmailRow>, DbError> {
    sqlx::query_as!(
        AddressEmailRow,
        r#"SELECT
            address AS "address!: AddressId",
            email AS "email!",
            "verifiedAt" AS "verified_at?",
            "createdAt" AS "created_at!",
            "updatedAt" AS "updated_at!"
           FROM pplns_address_email WHERE address = $1 LIMIT 1"#,
        address.as_str()
    )
    .fetch_optional(pool)
    .await
    .map_err(DbError::from)
}

#[derive(Clone, Debug, FromRow)]
pub struct EmailVerificationRow {
    pub token: String,
    pub address: AddressId,
    pub email: String,
    /// Issue time of the address token that requested the link, which a
    /// revocation is compared to; the request's own time without a token.
    #[sqlx(rename = "createdAt")]
    pub authorized_at: i64,
    #[sqlx(rename = "expiresAt")]
    pub expires_at: i64,
}

pub async fn find_email_verification(
    pool: &PgPool,
    token: &str,
) -> Result<Option<EmailVerificationRow>, DbError> {
    sqlx::query_as!(
        EmailVerificationRow,
        r#"SELECT
            token AS "token!",
            address AS "address!: AddressId",
            email AS "email!",
            "createdAt" AS "authorized_at!",
            "expiresAt" AS "expires_at!"
           FROM pplns_email_verification WHERE token = $1 LIMIT 1"#,
        token
    )
    .fetch_optional(pool)
    .await
    .map_err(DbError::from)
}

/// The verification sent last for `address`, if it is still open.
pub async fn find_open_email_verification(
    pool: &PgPool,
    address: &AddressId,
) -> Result<Option<EmailVerificationRow>, DbError> {
    sqlx::query_as!(
        EmailVerificationRow,
        r#"SELECT
            token AS "token!",
            address AS "address!: AddressId",
            email AS "email!",
            "createdAt" AS "authorized_at!",
            "expiresAt" AS "expires_at!"
           FROM pplns_email_verification WHERE address = $1
           ORDER BY "expiresAt" DESC LIMIT 1"#,
        address.as_str()
    )
    .fetch_optional(pool)
    .await
    .map_err(DbError::from)
}

// ── Writes ──────────────────────────────────────────────────────────

/// Serialize the email writes of one address until the transaction ends: the
/// address may have no row yet that could be locked.
async fn lock_address(conn: &mut sqlx::PgConnection, address: &AddressId) -> Result<(), DbError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('address_email'), hashtext($1))")
        .bind(address.as_str())
        .execute(conn)
        .await
        .map(|_| ())
        .map_err(DbError::from)
}

/// Store a verification token as the only one of its address.
/// `authorized_at_ms` is when the address token behind the request was issued.
pub async fn replace_email_verification(
    pool: &PgPool,
    token: &str,
    address: &AddressId,
    email: &str,
    authorized_at_ms: i64,
    expires_at_ms: i64,
) -> Result<(), DbError> {
    let mut tx = pool.begin().await?;
    lock_address(&mut tx, address).await?;
    delete_verifications_for_address(&mut tx, address).await?;
    sqlx::query!(
        r#"INSERT INTO pplns_email_verification
             (token, address, email, "createdAt", "expiresAt")
           VALUES ($1, $2, $3, $4, $5)"#,
        token,
        address.as_str(),
        email,
        authorized_at_ms,
        expires_at_ms,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Redeem `verification`: bind its email to its address and drop the address's
/// tokens. `None`, and nothing bound, when the token is gone by then, because
/// it was used or a newer request replaced it.
pub async fn redeem_email_verification(
    pool: &PgPool,
    verification: &EmailVerificationRow,
    verified_at_ms: i64,
) -> Result<Option<AddressEmailRow>, DbError> {
    let address = &verification.address;
    let mut tx = pool.begin().await?;
    lock_address(&mut tx, address).await?;
    let redeemed = sqlx::query!(
        r#"DELETE FROM pplns_email_verification WHERE token = $1"#,
        verification.token,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if redeemed == 0 {
        return Ok(None);
    }
    let bound = sqlx::query_as!(
        AddressEmailRow,
        r#"INSERT INTO pplns_address_email
             (address, email, "verifiedAt", "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $3, $3)
           ON CONFLICT (address) DO UPDATE SET
             email = EXCLUDED.email,
             "verifiedAt" = EXCLUDED."verifiedAt",
             "updatedAt" = EXCLUDED."updatedAt"
           RETURNING
            address AS "address!: AddressId",
            email AS "email!",
            "verifiedAt" AS "verified_at?",
            "createdAt" AS "created_at!",
            "updatedAt" AS "updated_at!""#,
        address.as_str(),
        verification.email,
        verified_at_ms,
    )
    .fetch_one(&mut *tx)
    .await?;
    delete_verifications_for_address(&mut tx, address).await?;
    tx.commit().await?;
    Ok(Some(bound))
}

async fn delete_verifications_for_address(
    conn: &mut sqlx::PgConnection,
    address: &AddressId,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"DELETE FROM pplns_email_verification WHERE address = $1"#,
        address.as_str(),
    )
    .execute(conn)
    .await
    .map(|_| ())
    .map_err(DbError::from)
}

/// Drop one verification token that may not be redeemed any more.
pub async fn delete_email_verification_by_token(
    pool: &PgPool,
    token: &str,
) -> Result<u64, DbError> {
    let result = sqlx::query!(
        r#"DELETE FROM pplns_email_verification WHERE token = $1"#,
        token,
    )
    .execute(pool)
    .await
    .map_err(DbError::from)?;
    Ok(result.rows_affected())
}

/// Cron sweep: DELETE every verification token whose `expiresAt` is
/// past `now_ms`. Runs hourly. Returns the affected-row count for log lines.
pub async fn delete_expired_email_verifications(
    pool: &PgPool,
    now_ms: i64,
) -> Result<u64, DbError> {
    let result = sqlx::query!(
        r#"DELETE FROM pplns_email_verification WHERE "expiresAt" < $1"#,
        now_ms,
    )
    .execute(pool)
    .await
    .map_err(DbError::from)?;
    Ok(result.rows_affected())
}
