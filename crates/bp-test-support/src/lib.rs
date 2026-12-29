// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared helpers for the regtest / integration test suites, kept in one
//! place so a fix lands once. This crate is only ever a `dev-dependency`.

#![allow(clippy::print_stderr)]

use std::time::Duration;

use bp_mining_job::build_block_header;
use bp_regtest_harness::RegtestNode;
use bp_share::Target;
use bp_template_distribution::{NewTemplate, SetNewPrevHash, TemplateUpdate};
use redis::aio::ConnectionManager;
use redis::Client;
use sqlx::postgres::{PgPool, PgPoolOptions};
use tokio::sync::broadcast;

/// Overridden by `BP_REDIS_URL` / `BP_PG_URL`.
pub const REDIS_DEFAULT_URL: &str = "redis://127.0.0.1:16379";
pub const PG_DEFAULT_URL: &str = "postgres://postgres:postgres@localhost:15433/blitzpool";

/// Turns every Redis/Postgres skip into a failure. A skipped test passes, so
/// a run meant as evidence sets this to prove the services were reached.
pub const REQUIRE_SERVICES_ENV: &str = "BP_REQUIRE_TEST_SERVICES";

fn services_required() -> bool {
    value_requires_services(std::env::var(REQUIRE_SERVICES_ENV).ok().as_deref())
}

/// Any value but empty or `0` asks for failures. Split from the env read
/// because `set_var` is unsafe and the workspace denies unsafe code, so tests
/// cannot reach the rule through the environment.
fn value_requires_services(value: Option<&str>) -> bool {
    matches!(value, Some(v) if !v.is_empty() && v != "0")
}

/// Skip by default, panic under [`REQUIRE_SERVICES_ENV`].
fn skip_or_fail<T>(reason: String) -> Option<T> {
    if let Some(line) = skip_decision(services_required(), reason) {
        eprintln!("{line}");
    }
    None
}

/// [`skip_or_fail`] with the decision passed in. Returns the skip line instead
/// of printing it, so its own unit tests don't add to `grep -c skipping`.
fn skip_decision(required: bool, reason: String) -> Option<String> {
    assert!(
        !required,
        "{reason}\n{REQUIRE_SERVICES_ENV} is set, so an unreachable service is a failure \
         rather than a skip. Start the services (`docker start bp-test-pg bp-test-redis`) \
         or unset it."
    );
    Some(format!("{reason} — skipping"))
}

/// A valid regtest P2WPKH address without a live `getnewaddress`.
pub fn deterministic_p2wpkh_regtest(seed: [u8; 32]) -> String {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Address, CompressedPublicKey, Network};
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&seed).expect("non-zero, in-curve seed");
    let pk = CompressedPublicKey(sk.public_key(&secp));
    Address::p2wpkh(&pk, Network::Regtest).to_string()
}

/// Tries the first 1M nonces; enough for the trivial regtest target.
pub fn brute_force_nonce(
    version: u32,
    prev_hash: &[u8; 32],
    merkle_root: &[u8; 32],
    timestamp: u32,
    bits: u32,
    target: &Target,
) -> Option<u32> {
    for nonce in 0..1_000_000u32 {
        let header = build_block_header(
            version as i32,
            prev_hash,
            merkle_root,
            timestamp,
            bits,
            nonce,
        );
        let hash = bp_share::sha256d(&header);
        if target.is_met_by_le(&hash) {
            return Some(nonce);
        }
    }
    None
}

pub async fn poll_for_height(
    node: &RegtestNode,
    target_height: u32,
    budget: Duration,
) -> Option<u32> {
    let deadline = tokio::time::Instant::now() + budget;
    while tokio::time::Instant::now() < deadline {
        if let Ok(h) = node.current_height().await {
            if h >= target_height {
                return Some(h);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

/// A block bitcoin-core accepted, and the bytes it accepted.
pub struct AcceptedBlock {
    pub height: u32,
    /// The coinbase core validated: settlement tests read expectations from
    /// this, never from what the pool intended to pay.
    pub witness_coinbase: Vec<u8>,
    /// Big-endian hex, the shape the production block-sink computes.
    pub block_hash_hex: String,
}

/// `n` deterministic mainnet P2WPKH addresses. `tag` fills the rest of the
/// key seed, which keeps one test file's set apart from another's and the
/// seed off the all-zero key.
pub fn mainnet_p2wpkh_addresses(n: usize, tag: &[u8; 24]) -> Vec<String> {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{Address, CompressedPublicKey, KnownHrp};
    let secp = Secp256k1::new();
    (0..n)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
            seed[8..].copy_from_slice(tag);
            let sk = SecretKey::from_slice(&seed).expect("non-zero seed");
            let pk = CompressedPublicKey(sk.public_key(&secp));
            Address::p2wpkh(&pk, KnownHrp::Mainnet).to_string()
        })
        .collect()
}

/// The coinbase fields of a template, the way the job builder takes them.
pub fn coinbase_template_of(template: &NewTemplate) -> bp_mining_job::TdpCoinbaseTemplate<'_> {
    bp_mining_job::TdpCoinbaseTemplate {
        coinbase_prefix: &template.coinbase_prefix,
        coinbase_tx_version: template.coinbase_tx_version,
        coinbase_tx_input_sequence: template.coinbase_tx_input_sequence,
        coinbase_tx_value_remaining: template.coinbase_tx_value_remaining,
        coinbase_tx_outputs: &template.coinbase_tx_outputs,
        coinbase_tx_outputs_count: template.coinbase_tx_outputs_count,
        coinbase_tx_locktime: template.coinbase_tx_locktime,
    }
}

/// The job's coinbase without witness data: prefix, extranonce slot, suffix.
pub fn non_witness_coinbase(
    job: &bp_mining_job::MiningJob,
    en1: &[u8; 4],
    en2: &[u8; 8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(job.coinbase_prefix().len() + 12 + job.coinbase_suffix().len());
    out.extend_from_slice(job.coinbase_prefix());
    out.extend_from_slice(en1);
    out.extend_from_slice(en2);
    out.extend_from_slice(job.coinbase_suffix());
    out
}

/// BIP-141 weight of the job's coinbase: three times the non-witness bytes
/// plus the witness serialisation.
pub fn coinbase_weight_wu(job: &bp_mining_job::MiningJob) -> u32 {
    let en1 = [0u8; 4];
    let en2 = [0u8; 8];
    let non_witness = non_witness_coinbase(job, &en1, &en2).len() as u32;
    let witness = job.witness_coinbase_with_extranonce(&en1, &en2).len() as u32;
    non_witness.saturating_mul(3).saturating_add(witness)
}

/// A solution as it went to bitcoin-core.
pub struct SubmittedSolution {
    pub nonce: u32,
    pub merkle_root: [u8; 32],
    pub witness_coinbase: Vec<u8>,
}

/// Finds a nonce for `job` over `template` with zero extranonces and submits
/// the solution. Does not wait for the tip: a rejected solution raises no
/// error, so the caller checks the height.
pub async fn solve_and_submit(
    tdp: &bp_template_distribution::TdpHandle,
    template: &NewTemplate,
    prev_hash: &SetNewPrevHash,
    job: &bp_mining_job::MiningJob,
) -> SubmittedSolution {
    let en1 = [0u8; 4];
    let en2 = [0u8; 8];
    let coinbase_txid = job.coinbase_txid_with_extranonce(&en1, &en2);
    let merkle_root =
        bp_mining_job::merkle_root_from_coinbase(&coinbase_txid, &template.merkle_path);
    let target = Target::from_le_bytes(prev_hash.target);
    let nonce = brute_force_nonce(
        template.version,
        &prev_hash.prev_hash,
        &merkle_root,
        prev_hash.header_timestamp,
        prev_hash.n_bits,
        &target,
    )
    .expect("must find a regtest-target-matching nonce within 1M tries");
    let witness_coinbase = job.witness_coinbase_with_extranonce(&en1, &en2);
    tdp.submit_solution(
        template.template_id,
        template.version,
        prev_hash.header_timestamp,
        nonce,
        witness_coinbase.clone(),
    )
    .await
    .expect("submit_solution");
    SubmittedSolution {
        nonce,
        merkle_root,
        witness_coinbase,
    }
}

/// Mines `payouts` over `template` and requires the tip to move by one: a
/// rejected solution raises no error, the tip just stays. `fingerprint` is the
/// distribution's settlement identity (`[0u8; 32]` when the test does not
/// settle). Zero extranonces; tests expecting a reject drive the pieces themselves.
pub async fn mine_and_submit_payouts(
    node: &RegtestNode,
    tdp: &bp_template_distribution::TdpHandle,
    template: &NewTemplate,
    prev_hash: &SetNewPrevHash,
    payouts: &[bp_mining_job::PayoutEntry],
    pool_identifier: &str,
    fingerprint: [u8; 32],
) -> AcceptedBlock {
    let job = bp_mining_job::build_mining_job_from_tdp(
        bitcoin::Network::Regtest,
        payouts,
        &coinbase_template_of(template),
        pool_identifier,
        bp_mining_job::EXTRANONCE_SLOT_LEN,
        fingerprint,
    )
    .expect("build_mining_job_from_tdp");

    let before_height = node.current_height().await.expect("current_height");
    let solution = solve_and_submit(tdp, template, prev_hash, &job).await;

    let height = poll_for_height(node, before_height + 1, Duration::from_secs(20))
        .await
        .unwrap_or_else(|| {
            panic!(
                "bitcoin-core must accept the block ({pool_identifier}) — a stuck tip at \
                 {before_height} means the coinbase was rejected: outputs not summing to \
                 the template value, a dust output, or a malformed script"
            )
        });
    assert_eq!(height, before_height + 1);

    let header_bytes = build_block_header(
        template.version as i32,
        &prev_hash.prev_hash,
        &solution.merkle_root,
        prev_hash.header_timestamp,
        prev_hash.n_bits,
        solution.nonce,
    );
    let mut hash = bp_share::sha256d(&header_bytes);
    hash.reverse();

    AcceptedBlock {
        height,
        witness_coinbase: solution.witness_coinbase,
        block_hash_hex: hex_lower(&hash),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Waits for a future `NewTemplate` and its `SetNewPrevHash`, i.e. a tip change.
pub async fn wait_for_paired_template(
    rx: &mut broadcast::Receiver<TemplateUpdate>,
) -> (NewTemplate, SetNewPrevHash) {
    let res: Result<(NewTemplate, SetNewPrevHash), _> =
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut t: Option<NewTemplate> = None;
            loop {
                match rx.recv().await {
                    Ok(TemplateUpdate::NewTemplate(nt)) if nt.future_template => {
                        t = Some(nt);
                    }
                    Ok(TemplateUpdate::SetNewPrevHash(p)) => {
                        if let Some(ref nt) = t {
                            if nt.template_id == p.template_id {
                                let owned = t.take().expect("just checked");
                                return (owned, p);
                            }
                        }
                    }
                    _ => continue,
                }
            }
        })
        .await;
    res.expect("TDP must emit a paired NewTemplate + SetNewPrevHash within 10s")
}

/// Like [`wait_for_paired_template`] without requiring `future_template`, for
/// tests that re-template without a tip change.
pub async fn wait_for_any_paired_template(
    rx: &mut broadcast::Receiver<TemplateUpdate>,
) -> (NewTemplate, SetNewPrevHash) {
    let res: Result<(NewTemplate, SetNewPrevHash), _> =
        tokio::time::timeout(Duration::from_secs(15), async {
            let mut new_template: Option<NewTemplate> = None;
            let mut prev_hash: Option<SetNewPrevHash> = None;
            loop {
                match rx.recv().await {
                    Ok(TemplateUpdate::NewTemplate(t)) => new_template = Some(t),
                    Ok(TemplateUpdate::SetNewPrevHash(p)) => prev_hash = Some(p),
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => unreachable!("TDP channel closed"),
                }
                if let (Some(t), Some(p)) = (&new_template, &prev_hash) {
                    if t.template_id == p.template_id {
                        return (t.clone(), p.clone());
                    }
                }
            }
        })
        .await;
    res.expect("TDP must emit a paired NewTemplate + SetNewPrevHash before the timeout")
}

/// Deletes the group by admin address (cascading to its children), or a
/// leftover group from an interrupted run fails every later `create_group`
/// with `AdminAddressTaken`. The member delete covers addresses held in a
/// group whose admin is not in `addrs`.
pub async fn cleanup_blockparty_rows(pool: &PgPool, addrs: &[&str]) {
    for a in addrs {
        let _ = sqlx::query(r#"DELETE FROM blockparty_group WHERE "adminAddress" = $1"#)
            .bind(*a)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM blockparty_member WHERE address = $1")
            .bind(*a)
            .execute(pool)
            .await;
    }
}

/// Records a signature ownership proof for `address`, which must already be in
/// its normalized form. It verifies the address without an email binding, as
/// creating a Team or joining a group requires.
pub async fn seed_signature_ownership(pool: &PgPool, address: &str) {
    let now = 1_700_000_000_000_i64;
    sqlx::query(
        r#"INSERT INTO pplns_address_ownership
             (address, method, "scriptType", "verifiedAt", "createdAt", "updatedAt")
           VALUES ($1, 'bip322', 'p2wpkh', $2, $2, $2)
           ON CONFLICT (address) DO UPDATE SET "verifiedAt" = EXCLUDED."verifiedAt""#,
    )
    .bind(address)
    .bind(now)
    .execute(pool)
    .await
    .expect("seed signature ownership");
}

/// Removes the signature ownership proof [`seed_signature_ownership`] recorded.
pub async fn delete_signature_ownership(pool: &PgPool, address: &str) {
    let _ = sqlx::query("DELETE FROM pplns_address_ownership WHERE address = $1")
        .bind(address)
        .execute(pool)
        .await;
}

/// Binds a confirmed email to `address`, which must already be in its
/// normalized form.
pub async fn seed_verified_email(pool: &PgPool, address: &str, email: &str) {
    let now = 1_700_000_000_000_i64;
    sqlx::query(
        r#"INSERT INTO pplns_address_email (address, email, "verifiedAt", "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $3, $3)
           ON CONFLICT (address) DO UPDATE SET email = EXCLUDED.email, "verifiedAt" = EXCLUDED."verifiedAt""#,
    )
    .bind(address)
    .bind(email)
    .bind(now)
    .execute(pool)
    .await
    .expect("seed verified email");
}

/// Removes the email binding of `address` and what is waiting to become one.
pub async fn delete_email_binding(pool: &PgPool, address: &str) {
    for delete in [
        "DELETE FROM pplns_address_email WHERE address = $1",
        "DELETE FROM pplns_email_verification WHERE address = $1",
    ] {
        let _ = sqlx::query(delete).bind(address).execute(pool).await;
    }
}

/// Per-test-binary logical-DB ranges: connecting flushes the DB, so tests
/// sharing one wipe each other. A binary needs its own base here; a test needs
/// a number no sibling in the same binary uses.
pub mod redis_db {
    /// Wide enough for the largest binary's number of connects.
    pub const RANGE: u16 = 32;

    /// Index 0 of this range is used, unflushed, by the `bp-coinbase-snapshot`
    /// lib tests (namespaced keys): never flush it.
    pub const BLITZPOOL_BIN: u16 = 0;
    /// Index 31 of this range is lent to the `bp-notifications` lib tests
    /// (`/team_status`): don't claim it here.
    pub const SHARE_STREAM: u16 = RANGE;
    pub const GS_DISTRIBUTION: u16 = 2 * RANGE;
    pub const GS_ENGINE: u16 = 3 * RANGE;
    pub const GS_RESET: u16 = 4 * RANGE;
    pub const GS_ROUND: u16 = 5 * RANGE;
    pub const GS_STREAM_EQUIV: u16 = 6 * RANGE;
    pub const PPLNS_DISTRIBUTION: u16 = 7 * RANGE;
    /// Index 31 of this range is lent to the `bp-mode-payouts` lib tests:
    /// don't claim it here.
    pub const PPLNS_ENGINE: u16 = 8 * RANGE;
    pub const PPLNS_STREAM_EQUIV: u16 = 9 * RANGE;
    pub const PPLNS_WINDOW: u16 = 10 * RANGE;

    // Regtest binaries get their own ranges too: `cargo-nextest` runs binaries
    // concurrently, so a shared index would be wiped by a neighbour's flush.
    pub const RT_PPLNS_BLOCK_SUBMIT: u16 = 11 * RANGE;
    pub const RT_SPLIT_E2E: u16 = 12 * RANGE;
    pub const RT_POOL_NEUTRAL_PAYOUT: u16 = 13 * RANGE;
    pub const RT_GROUP_SOLO_BLOCK_SUBMIT: u16 = 14 * RANGE;

    /// Index 31 of this range is lent to the no-flush, write-free `bp-api`
    /// binaries `smoke.rs` and `custom_extranonce_guard.rs`: don't claim it
    /// here, and don't add a write to either without moving them apart.
    pub const SESSION_PERSISTENCE: u16 = 15 * RANGE;

    pub const API: u16 = 16 * RANGE;

    /// A second range for the `blitzpool` binary, whose first one is full.
    /// The last slice of the 576-DB test container: the next one needs
    /// `bp-test-redis` recreated with a larger `--databases`.
    pub const BLITZPOOL_BIN_2: u16 = 17 * RANGE;
}

/// The test Postgres: `BP_PG_URL`, else [`PG_DEFAULT_URL`].
pub fn pg_url() -> String {
    std::env::var("BP_PG_URL").unwrap_or_else(|_| PG_DEFAULT_URL.to_string())
}

/// The test Redis server, without a database index: `BP_REDIS_URL`, else
/// [`REDIS_DEFAULT_URL`].
pub fn redis_url() -> String {
    std::env::var("BP_REDIS_URL").unwrap_or_else(|_| REDIS_DEFAULT_URL.to_string())
}

/// A test connection with the pool's own settings
/// ([`bp_share_stream::connection_manager_config`]), so a blocking stream read
/// behaves as it does in production.
pub async fn connection_manager(client: Client) -> redis::RedisResult<ConnectionManager> {
    ConnectionManager::new_with_config(client, bp_share_stream::connection_manager_config()).await
}

/// CI's Valkey service has only 16 databases and cannot be given
/// `--databases`. Indexes are folded into what the server offers, because a
/// failed `SELECT` would read as "Redis unreachable" and silently skip.
async fn redis_database_count() -> u16 {
    static COUNT: tokio::sync::OnceCell<u16> = tokio::sync::OnceCell::const_new();
    *COUNT
        .get_or_init(|| async {
            let fallback = 16u16;
            let Ok(client) = Client::open(format!("{}/0", redis_url())) else {
                return fallback;
            };
            let Ok(Ok(mut conn)) =
                tokio::time::timeout(Duration::from_secs(2), connection_manager(client)).await
            else {
                return fallback;
            };
            match redis::cmd("CONFIG")
                .arg("GET")
                .arg("databases")
                .query_async::<Vec<String>>(&mut conn)
                .await
            {
                Ok(kv) => kv
                    .get(1)
                    .and_then(|v| v.parse::<u16>().ok())
                    .filter(|n| *n > 0)
                    .unwrap_or(fallback),
                Err(_) => fallback,
            }
        })
        .await
}

/// Flushes the DB. `base` is the binary's constant from [`redis_db`];
/// `test_db` only has to be unique among that binary's tests.
pub async fn connect_redis_in_range_or_skip(base: u16, test_db: u8) -> Option<ConnectionManager> {
    connect_redis_index_or_skip(redis_db_in_range(base, test_db).await, true).await
}

/// Like [`connect_redis_in_range_or_skip`] without the flush, for sibling tests
/// in one binary that deliberately share an index with namespaced keys. Safe
/// only while every test on that index skips the flush.
pub async fn connect_redis_in_range_no_flush(base: u16, test_db: u8) -> Option<ConnectionManager> {
    connect_redis_index_or_skip(redis_db_in_range(base, test_db).await, false).await
}

/// For harnesses that build their own connection and only need the index.
pub async fn redis_db_in_range(base: u16, test_db: u8) -> u16 {
    (base + test_db as u16) % redis_database_count().await
}

/// Connect to database `index` of the test Redis and PING it; `flush` empties
/// it first.
async fn connect_redis_index_or_skip(index: u16, flush: bool) -> Option<ConnectionManager> {
    let url = format!("{}/{index}", redis_url());
    let client = match Client::open(url.clone()) {
        Ok(c) => c,
        Err(e) => return skip_or_fail(format!("redis client open {url}: {e}")),
    };
    let mut conn =
        match tokio::time::timeout(Duration::from_secs(2), connection_manager(client)).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return skip_or_fail(format!("redis connect {url}: {e}")),
            Err(_) => return skip_or_fail(format!("redis connect timed out at {url}")),
        };
    if let Err(e) = redis::cmd("PING").query_async::<String>(&mut conn).await {
        return skip_or_fail(format!("redis PING {url} failed: {e}"));
    }
    if flush {
        if let Err(e) = redis::cmd("FLUSHDB").query_async::<()>(&mut conn).await {
            return skip_or_fail(format!("redis FLUSHDB {url} failed: {e}"));
        }
    }
    Some(conn)
}

pub async fn connect_pg_or_skip() -> Option<PgPool> {
    connect_pg_url_or_skip(&pg_url()).await
}

/// [`connect_pg_or_skip`] for another database on the test server, such as a
/// throwaway one a test creates.
pub async fn connect_pg_url_or_skip(url: &str) -> Option<PgPool> {
    match tokio::time::timeout(
        Duration::from_secs(2),
        PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(2))
            .connect(url),
    )
    .await
    {
        Ok(Ok(p)) => Some(p),
        Ok(Err(e)) => skip_or_fail(format!("PG connect {url}: {e}")),
        Err(_) => skip_or_fail(format!("PG connect timed out at {url}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Skipping stays the default for an unset or `0` value.
    #[test]
    fn an_unset_or_zero_value_still_skips() {
        for value in [None, Some(""), Some("0")] {
            assert!(
                !value_requires_services(value),
                "{value:?} must not demand services"
            );
            let line = skip_decision(value_requires_services(value), "PG down".to_string());
            assert_eq!(
                line.as_deref(),
                Some("PG down — skipping"),
                "{value:?} must skip (and say so), not panic"
            );
        }
    }

    /// With the variable set, an unreachable service fails the test.
    #[test]
    #[should_panic(expected = "BP_REQUIRE_TEST_SERVICES")]
    fn a_set_value_turns_an_unreachable_service_into_a_failure() {
        assert!(
            value_requires_services(Some("1")),
            "precondition: `1` must demand services, else the panic below proves nothing"
        );
        let _ = skip_decision(
            value_requires_services(Some("1")),
            "PG connect refused".to_string(),
        );
    }

    /// Any truthy spelling demands services.
    #[test]
    fn truthy_spellings_other_than_one_also_count() {
        for value in ["true", "yes", "always"] {
            assert!(
                value_requires_services(Some(value)),
                "`{value}` must demand services"
            );
        }
    }
}
