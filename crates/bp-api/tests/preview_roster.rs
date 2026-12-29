// SPDX-License-Identifier: AGPL-3.0-or-later

//! The next-block previews of a Blockparty member show the other members'
//! addresses only to the holder of the asked address. Everyone else gets them
//! shortened, and no coinbase or block that carries them.

use std::sync::Arc;

use axum::body::to_bytes;
use axum::http::Request;
use bp_api::middleware::{AddressAuth, AddressTokenSecret};
use bp_api::{build_router, AppState};
use bp_blockparty_engine::{BlockpartyPayoutConfig, BlockpartyPayouts, BlockpartyService};
use bp_common::AddressId;
use bp_group_mgmt_engine::AddressCache;
use serde_json::{json, Value};
use tower::ServiceExt;

/// The admin, with the token the UI sidecar's algorithm issues for it.
const ADMIN: &str = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
const ADMIN_TOKEN: &str = "eyJhIjoiMWJ2Ym1zZXlzdHdldHF0Zm41YXU0bTRnZmc3eGphbnZuMiIsImUiOjQxMDI0NDQ4MDAwMDAsImkiOjQxMDE4NDAwMDAwMDB9.yTyt5hatkjQ1sbcTOEjU2zwXZgaw3M0iciv9F1FSvQU";
const SECRET: &str = "test-secret-for-bp-api";
const MEMBER: &str = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
const POOL_FEE: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
const PARTY: &str = "bp-test-party-preview-roster";

/// Answers every JSON-RPC call with one `getblocktemplate` result.
async fn fake_node() -> String {
    let template = json!({
        "version": 0x2000_0000,
        "previousblockhash": "00".repeat(32),
        "transactions": [],
        "coinbasevalue": 312_500_000u64,
        "bits": "1d00ffff",
        "curtime": 1_790_000_000u64,
        "height": 900_000,
        "default_witness_commitment": format!("6a24aa21a9ed{}", "11".repeat(32)),
    });
    let app = axum::Router::new().fallback(move || {
        let reply = json!({ "result": template, "error": null, "id": 0 });
        async move { axum::Json(reply) }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn get(app: &axum::Router, uri: &str, token: Option<&str>) -> Value {
    let mut req = Request::get(uri);
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{uri}: {}", resp.status());
    serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap()
}

#[tokio::test]
async fn the_previews_open_a_partys_roster_only_to_the_address_holder() {
    let Some(pool) = bp_test_support::connect_pg_or_skip().await else {
        return;
    };
    let clean = || async {
        sqlx::query("DELETE FROM blockparty_member WHERE address IN ($1, $2)")
            .bind(ADMIN)
            .bind(MEMBER)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM blockparty_group WHERE name = $1")
            .bind(PARTY)
            .execute(&pool)
            .await
            .unwrap();
        // Other suites use the same real addresses and expect no proof here.
        bp_test_support::delete_signature_ownership(&pool, ADMIN).await;
        bp_test_support::delete_email_binding(&pool, ADMIN).await;
    };
    clean().await;
    bp_test_support::seed_signature_ownership(&pool, ADMIN).await;
    bp_test_support::seed_verified_email(&pool, ADMIN, "admin@example.test").await;

    let payouts = BlockpartyPayouts::new(
        pool.clone(),
        BlockpartyPayoutConfig {
            fee_address: AddressId::new(POOL_FEE.to_string()).unwrap(),
            fee_percent: 1.0,
            min_payout_sats: bp_common::Sats(5_000),
        },
    );
    let party = BlockpartyService::load(payouts, AddressCache::new(), 41)
        .await
        .expect("load blockparty service");
    let id = party
        .create_group(PARTY, ADMIN, 6_000)
        .await
        .expect("create party")
        .group
        .id;
    bp_db::insert_blockparty_member(
        &pool,
        id,
        &AddressId::new(MEMBER.to_string()).unwrap(),
        "member@example.test",
        4_000,
        "member",
        None,
        0,
    )
    .await
    .expect("insert member");

    let mut state = AppState::new(pool.clone(), "0.0.0");
    state.address_auth = AddressAuth::Required(AddressTokenSecret::new(SECRET).unwrap());
    state.blockparty = Some(Arc::new(party));
    state.bitcoin_rpc = Some(Arc::new(
        bp_bitcoin::BitcoinRpc::new(bp_bitcoin::BitcoinRpcConfig {
            url: fake_node().await,
            auth: bp_bitcoin::RpcAuth::UserPassword {
                user: "u".into(),
                password: "p".into(),
            },
            timeout: None,
        })
        .unwrap(),
    ));
    let app = build_router(Arc::new(state));
    let payouts_uri = format!("/api/client/{ADMIN}/next-block-payouts");
    let template_uri = format!("/api/client/{ADMIN}/block-template");

    // The holder first, so a view cached for it would show up below.
    for uri in [&payouts_uri, &template_uri] {
        let full = get(&app, uri, Some(ADMIN_TOKEN)).await;
        assert!(full.to_string().contains(MEMBER), "{uri}: {full}");
    }
    let full = get(&app, &template_uri, Some(ADMIN_TOKEN)).await;
    assert!(!full["coinbaseTxHex"].as_str().unwrap().is_empty());
    assert!(!full["blockHex"].as_str().unwrap().is_empty());

    for uri in [&payouts_uri, &template_uri] {
        let public = get(&app, uri, None).await;
        assert!(!public.to_string().contains(MEMBER), "{uri}: {public}");
        let paid: Vec<&str> = public["payoutInformation"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["address"].as_str().unwrap())
            .collect();
        assert!(paid.contains(&ADMIN), "the asked address stays: {paid:?}");
        assert!(
            paid.contains(&bp_common::short_address(MEMBER).as_str()),
            "the output itself stays: {paid:?}"
        );
    }
    let public = get(&app, &template_uri, None).await;
    assert_eq!(public["coinbaseTxHex"], "");
    assert_eq!(public["blockHex"], "");

    // Nor does an "address" that spells a cache key: the full views are cached
    // at this point.
    for suffix in ["_HOLDER", "%20holder", "holder"] {
        for page in ["next-block-payouts", "block-template"] {
            let uri = format!("/api/client/{ADMIN}{suffix}/{page}");
            let req = Request::get(&uri).body(axum::body::Body::empty()).unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(!body.contains(MEMBER), "{uri}: {body}");
        }
    }

    // Another member's address is no key to the roster either.
    let uri = format!("/api/client/{MEMBER}/next-block-payouts");
    let other = get(&app, &uri, Some(ADMIN_TOKEN)).await;
    assert!(!other.to_string().contains(ADMIN), "{other}");

    clean().await;
}
