// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::print_stderr)]

//! A pool proof of an address turns into its address token: a verified email
//! gets a link carrying the address and the token, a verified signature gets the token in the
//! answer. Neither hands one out while the address-token check is off.
//! Because the email opens the address, replacing it needs the token too.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::to_bytes;
use axum::http::{header::AUTHORIZATION, HeaderMap, HeaderValue, Request, StatusCode};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{Address, CompressedPublicKey, Network};
use bp_api::middleware::address_auth::authorize;
use bp_api::middleware::{AddressAuth, AddressTokenSecret};
use bp_api::{
    build_router, AddressAccessContext, AppState, BindingChangeContext, EmailVerificationHooks,
    VerificationContext,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const SECRET: &str = "test-secret-for-bp-api";
const BASE_URL: &str = "https://pool.example";

#[derive(Default)]
struct CapturingHooks {
    access: Mutex<Vec<AddressAccessContext>>,
    verification: Mutex<Vec<VerificationContext>>,
    binding_change: Mutex<Vec<BindingChangeContext>>,
    /// The mail server refuses verification mails.
    mail_down: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl EmailVerificationHooks for CapturingHooks {
    async fn send_verification(&self, ctx: VerificationContext) -> bool {
        if self.mail_down.load(Ordering::Relaxed) {
            return false;
        }
        self.verification.lock().unwrap().push(ctx);
        true
    }
    async fn send_binding_change_attempt(&self, ctx: BindingChangeContext) {
        self.binding_change.lock().unwrap().push(ctx);
    }
    async fn send_address_access(&self, ctx: AddressAccessContext) {
        self.access.lock().unwrap().push(ctx);
    }
}

fn secret() -> AddressTokenSecret {
    AddressTokenSecret::new(SECRET).unwrap()
}

fn app(pool: PgPool, address_auth: AddressAuth, hooks: Arc<CapturingHooks>) -> axum::Router {
    let mut state = AppState::new(pool, "test");
    state.address_auth = address_auth;
    state.email_enabled = true;
    state.pool_base_url = Some(BASE_URL.to_string());
    state.email_verification_hooks = hooks;
    build_router(Arc::new(state))
}

/// Each call from its own client IP, so the per-IP limits stay out of the way.
async fn post(app: &axum::Router, uri: &str, body: Value) -> (StatusCode, Value) {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let req = Request::post(uri)
        .header("x-forwarded-for", format!("192.0.2.{}", n % 250))
        .header("content-type", "application/json");
    send(app, req, body.to_string()).await
}

async fn send(
    app: &axum::Router,
    req: axum::http::request::Builder,
    body: String,
) -> (StatusCode, Value) {
    let req = req.body(axum::body::Body::from(body)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn token_passes(token: &str, address: &str) -> bool {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    authorize(&secret(), &headers, address, bp_common::now_ms()).is_ok()
}

async fn request_link(app: &axum::Router, address: &str) -> (StatusCode, Value) {
    post(
        app,
        "/api/address/password-link",
        json!({ "address": address }),
    )
    .await
}

/// A mainnet address of `kind` for the key `[seed; 32]`.
fn address(seed: u8, kind: &str) -> String {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
    let pk = CompressedPublicKey(sk.public_key(&secp));
    match kind {
        "p2pkh" => Address::p2pkh(pk, Network::Bitcoin).to_string(),
        _ => Address::p2wpkh(&pk, Network::Bitcoin).to_string(),
    }
}

/// The address and token a sent link carries.
fn link_parts(ctx: &AddressAccessContext) -> (String, String) {
    let rest = ctx
        .access_url
        .strip_prefix(&format!("{BASE_URL}/address-access/"))
        .expect("link shape");
    let (address, token) = rest.split_once('/').expect("address/token");
    (address.to_string(), token.to_string())
}

#[tokio::test]
async fn a_verified_email_gets_a_link_with_the_address_and_its_token() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    // Base58 keeps its case in the link; bech32 is written lowercase.
    let base58 = address(0x31, "p2pkh");
    let bech32 = address(0x32, "p2wpkh");
    let pending = address(0x33, "p2wpkh");
    let unbound = address(0x34, "p2wpkh");
    bp_test_support::seed_verified_email(&pool, &base58, "owner@example.com").await;
    bp_test_support::seed_verified_email(&pool, &bech32, "segwit@example.com").await;
    bp_test_support::seed_verified_email(&pool, &pending, "pending@example.com").await;
    sqlx::query(r#"UPDATE pplns_address_email SET "verifiedAt" = NULL WHERE address = $1"#)
        .bind(&pending)
        .execute(&pool)
        .await
        .unwrap();
    bp_test_support::delete_email_binding(&pool, &unbound).await;

    let hooks = Arc::new(CapturingHooks::default());
    let app = app(pool.clone(), AddressAuth::Required(secret()), hooks.clone());

    let same = (StatusCode::OK, json!({ "sent": true }));
    assert_eq!(request_link(&app, &base58).await, same);
    assert_eq!(request_link(&app, &bech32.to_uppercase()).await, same);
    {
        let sent = hooks.access.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].to_email, "owner@example.com");
        assert_eq!(sent[1].to_email, "segwit@example.com");
        for (ctx, want) in sent.iter().zip([&base58, &bech32]) {
            let (linked, token) = link_parts(ctx);
            assert_eq!(&linked, want, "the normalized address");
            assert_eq!(&ctx.address, want);
            assert!(token_passes(&token, want));
            assert!(!token_passes(&token, &unbound));
        }
    }

    // The same answer without a verified email, and no mail.
    assert_eq!(request_link(&app, &pending).await, same);
    assert_eq!(request_link(&app, &unbound).await, same);
    // A second request inside the cooldown sends nothing either.
    assert_eq!(request_link(&app, &base58).await, same);
    assert_eq!(hooks.access.lock().unwrap().len(), 2);
    // Not an address of the pool's network.
    let (status, body) = request_link(&app, "bc1qnotarealaddress").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    for a in [&base58, &bech32, &pending] {
        bp_test_support::delete_email_binding(&pool, a).await;
    }
}

#[tokio::test]
async fn with_the_check_off_no_link_goes_out() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let verified = address(0x35, "p2wpkh");
    bp_test_support::seed_verified_email(&pool, &verified, "off@example.com").await;
    let hooks = Arc::new(CapturingHooks::default());
    let app = app(pool.clone(), AddressAuth::Off(None), hooks.clone());

    let (status, body) = request_link(&app, &verified).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "address-auth-disabled");
    assert!(hooks.access.lock().unwrap().is_empty());

    bp_test_support::delete_email_binding(&pool, &verified).await;
}

/// A BIP-322 signature by `sk` over `message` for `address`.
fn sign(sk: &SecretKey, address: &str, message: &str) -> String {
    let wif = bitcoin::PrivateKey::new(*sk, Network::Bitcoin).to_wif();
    bip322::sign_simple_encoded(address, message, &[wif], None).unwrap()
}

/// Challenge, sign, verify: the verify answer. `honest = false` signs another
/// message than the challenge.
async fn prove(
    app: &axum::Router,
    address: &str,
    sk: &SecretKey,
    honest: bool,
) -> (StatusCode, Value) {
    let (status, challenge) = post(
        app,
        "/api/address/ownership/challenge",
        json!({ "address": address }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let mut message = challenge["message"].as_str().unwrap().to_string();
    if !honest {
        message.push_str(" (altered)");
    }
    post(
        app,
        "/api/address/ownership/verify",
        json!({ "address": address, "signature": sign(sk, address, &message) }),
    )
    .await
}

#[tokio::test]
async fn a_verified_signature_answers_with_the_addresss_token() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x23u8; 32]).unwrap();
    let pk = CompressedPublicKey(sk.public_key(&secp));
    let address = Address::p2wpkh(&pk, Network::Bitcoin).to_string();
    let hooks = Arc::new(CapturingHooks::default());

    let on = app(pool.clone(), AddressAuth::Required(secret()), hooks.clone());
    let (status, body) = prove(&on, &address, &sk, true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["addressToken"].as_str().expect("addressToken");
    assert!(token_passes(token, &address));

    // A signature over another message proves nothing and carries no token.
    let (status, body) = prove(&on, &address, &sk, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.get("addressToken").is_none(), "{body}");

    let off = app(pool.clone(), AddressAuth::Off(None), hooks);
    let (status, body) = prove(&off, &address, &sk, true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("addressToken").is_none(), "{body}");

    bp_test_support::delete_signature_ownership(&pool, &address).await;
}

/// A redeemed challenge is consumed, and the two purposes keep separate
/// pending challenges: issuing one leaves the other in place, and a signature
/// over one redeems nothing of the other.
#[tokio::test]
async fn a_challenge_is_redeemed_once_and_only_for_its_purpose() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x5au8; 32]).unwrap();
    let pk = CompressedPublicKey(sk.public_key(&secp));
    let address = Address::p2wpkh(&pk, Network::Bitcoin).to_string();
    let app = app(
        pool.clone(),
        AddressAuth::Off(None),
        Arc::new(CapturingHooks::default()),
    );
    let challenge = |uri: &'static str| {
        let app = app.clone();
        let address = address.clone();
        async move {
            let (status, body) = post(&app, uri, json!({ "address": address })).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            body["message"].as_str().unwrap().to_string()
        }
    };
    let ownership = challenge("/api/address/ownership/challenge").await;
    let extranonce = challenge("/api/address/extranonce/challenge").await;
    let redeem = |uri: &'static str, message: &str| {
        let body = json!({ "address": address, "signature": sign(&sk, &address, message) });
        let app = app.clone();
        async move { post(&app, uri, body).await }
    };

    let (status, body) = redeem("/api/address/ownership/verify", &extranonce).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "invalid-signature");

    let (status, body) = redeem("/api/address/ownership/verify", &ownership).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = redeem("/api/address/ownership/verify", &ownership).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "no-challenge");

    let (status, body) = redeem("/api/address/extranonce/token", &extranonce).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["token"].is_string(), "{body}");

    bp_test_support::delete_signature_ownership(&pool, &address).await;
    let _ = sqlx::query("DELETE FROM pplns_extranonce_token WHERE address = $1")
        .bind(&address)
        .execute(&pool)
        .await;
}

const OLD_EMAIL: &str = "old@example.com";
const NEW_EMAIL: &str = "new@example.com";

/// Registers [`NEW_EMAIL`] for `address`, with its token from a minute ago.
async fn register_new_email(app: &axum::Router, address: &str) -> (StatusCode, Value) {
    register_email(app, address, NEW_EMAIL).await
}

/// Registers `email` for `address`, from a client IP no other call shares.
async fn register_email(app: &axum::Router, address: &str, email: &str) -> (StatusCode, Value) {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let now = bp_common::now_ms();
    let token = secret().issue(address, now - 60_000, now + 60_000);
    let req = Request::post("/api/email/register")
        .header(
            "x-forwarded-for",
            format!("198.51.100.{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        )
        .header("content-type", "application/json")
        .header(AUTHORIZATION, format!("Bearer {token}"));
    let body = json!({ "address": address, "email": email });
    send(app, req, body.to_string()).await
}

/// Opens the link of the last verification mail.
async fn open_last_link(app: &axum::Router, hooks: &CapturingHooks) -> (StatusCode, Value) {
    let url = hooks
        .verification
        .lock()
        .unwrap()
        .last()
        .expect("a verification mail")
        .verify_url
        .clone();
    let token = url.rsplit('/').next().unwrap();
    let req = Request::get(format!("/api/email/verify/{token}"));
    send(app, req, String::new()).await
}

async fn bound_email(pool: &PgPool, address: &str) -> String {
    let address = bp_common::AddressId::new(address).unwrap();
    bp_db::find_address_email(pool, &address)
        .await
        .unwrap()
        .expect("a binding")
        .email
}

#[tokio::test]
async fn a_verified_email_is_replaced_once_the_new_one_is_verified() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let address = address(0x36, "p2wpkh");
    bp_test_support::seed_verified_email(&pool, &address, OLD_EMAIL).await;
    let hooks = Arc::new(CapturingHooks::default());
    let app = app(pool.clone(), AddressAuth::Required(secret()), hooks.clone());

    let (status, body) = register_new_email(&app, &address).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    {
        let notices = hooks.binding_change.lock().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].to_email, OLD_EMAIL);
        assert!(!notices[0].refused);
    }
    assert_eq!(bound_email(&pool, &address).await, OLD_EMAIL);

    let (status, body) = open_last_link(&app, &hooks).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(bound_email(&pool, &address).await, NEW_EMAIL);

    bp_test_support::delete_email_binding(&pool, &address).await;
}

#[tokio::test]
async fn a_revocation_voids_the_link_its_revoked_token_requested() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let address = address(0x37, "p2wpkh");
    let forget_revocation = || async {
        sqlx::query(r#"DELETE FROM address_token_revocation WHERE "addressKey" = $1"#)
            .bind(&address)
            .execute(&pool)
            .await
            .unwrap();
    };
    forget_revocation().await;
    bp_test_support::seed_verified_email(&pool, &address, OLD_EMAIL).await;
    let hooks = Arc::new(CapturingHooks::default());
    let app = app(pool.clone(), AddressAuth::Required(secret()), hooks.clone());

    let (status, body) = register_new_email(&app, &address).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Older than the link, newer than the token: a notice that arrives late.
    let now = bp_common::now_ms();
    bp_db::raise_token_revoked_before(&pool, &address, now - 30_000, now)
        .await
        .unwrap();

    let (status, body) = open_last_link(&app, &hooks).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["code"], "expired");
    assert_eq!(bound_email(&pool, &address).await, OLD_EMAIL);

    forget_revocation().await;
    bp_test_support::delete_email_binding(&pool, &address).await;
}

#[tokio::test]
async fn with_the_check_off_a_verified_email_stays() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let address = address(0x38, "p2wpkh");
    bp_test_support::seed_verified_email(&pool, &address, OLD_EMAIL).await;
    let hooks = Arc::new(CapturingHooks::default());
    let app = app(pool.clone(), AddressAuth::Off(None), hooks.clone());

    let (status, body) = register_new_email(&app, &address).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "already-bound");
    assert!(hooks.binding_change.lock().unwrap()[0].refused);
    assert!(hooks.verification.lock().unwrap().is_empty());

    // Nor does a link requested while nothing was bound overwrite it.
    bp_test_support::delete_email_binding(&pool, &address).await;
    let (status, body) = register_new_email(&app, &address).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    bp_test_support::seed_verified_email(&pool, &address, OLD_EMAIL).await;
    let (status, body) = open_last_link(&app, &hooks).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(bound_email(&pool, &address).await, OLD_EMAIL);

    bp_test_support::delete_email_binding(&pool, &address).await;
}

/// Asking twice for the same email sends one mail, and its link still binds.
/// Other emails go out up to the hourly limit, which counts the address
/// whatever IP asks.
#[tokio::test]
async fn an_address_cannot_send_mail_without_end() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let address = address(0x39, "p2wpkh");
    bp_test_support::delete_email_binding(&pool, &address).await;
    let hooks = Arc::new(CapturingHooks::default());
    let app = app(pool.clone(), AddressAuth::Required(secret()), hooks.clone());
    let sent = || hooks.verification.lock().unwrap().len();

    // A mail that could not be sent is reported, and the next try sends it.
    hooks.mail_down.store(true, Ordering::Relaxed);
    let (status, body) = register_email(&app, &address, "same@example.com").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    hooks.mail_down.store(false, Ordering::Relaxed);

    for _ in 0..3 {
        let (status, body) = register_email(&app, &address, "same@example.com").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(sent(), 1);
    let (status, body) = open_last_link(&app, &hooks).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(bound_email(&pool, &address).await, "same@example.com");

    for n in 3..=10 {
        let (status, body) = register_email(&app, &address, &format!("n{n}@example.com")).await;
        assert_eq!(status, StatusCode::OK, "{n}: {body}");
    }
    // The failed one counts too.
    let (status, body) = register_email(&app, &address, "n11@example.com").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["code"], "too-many-emails");
    assert_eq!(sent(), 9);

    bp_test_support::delete_email_binding(&pool, &address).await;
}

/// A link opened as a newer request replaces it binds nothing, and requests at
/// the same moment leave one link between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_newest_verification_binds() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let address = bp_common::AddressId::new(address(0x3a, "p2wpkh")).unwrap();
    bp_test_support::delete_email_binding(&pool, address.as_str()).await;
    let now = bp_common::now_ms();
    let request = |token: String, email: &'static str| {
        let (pool, address) = (pool.clone(), address.clone());
        async move {
            bp_db::replace_email_verification(&pool, &token, &address, email, now, now + 60_000)
                .await
                .unwrap();
        }
    };
    request("verify-race-first".into(), "foreign@example.com").await;
    let opened = bp_db::find_email_verification(&pool, "verify-race-first")
        .await
        .unwrap()
        .expect("the link is good when it is opened");
    request("verify-race-second".into(), "own@example.com").await;
    let bound = bp_db::redeem_email_verification(&pool, &opened, now)
        .await
        .unwrap();
    assert!(bound.is_none(), "{bound:?}");
    assert!(bp_db::find_address_email(&pool, &address)
        .await
        .unwrap()
        .is_none());

    let mut requests = tokio::task::JoinSet::new();
    for n in 0..8 {
        requests.spawn(request(format!("verify-race-{n}"), "own@example.com"));
    }
    requests.join_all().await;
    let open: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pplns_email_verification WHERE address = $1")
            .bind(address.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(open, 1);

    let last = bp_db::find_open_email_verification(&pool, &address)
        .await
        .unwrap()
        .expect("one is open");
    let bound = bp_db::redeem_email_verification(&pool, &last, now)
        .await
        .unwrap();
    assert_eq!(bound.expect("binds").email, "own@example.com");
    bp_test_support::delete_email_binding(&pool, address.as_str()).await;
}
