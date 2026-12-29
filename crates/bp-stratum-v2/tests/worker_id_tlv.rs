// SPDX-License-Identifier: AGPL-3.0-or-later

//! A share whose ext 0x0002 `user_identity` TLV cannot be used is answered like
//! any other: a translator carries many miners over one connection, and one
//! worker's name must not cut them off.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use bitcoin::Network;
use bp_share::Difficulty;
use bp_stratum_v2::bridge::JdpDeclaredJobRegistry;
use bp_stratum_v2::extensions::SV2_EXTENSION_TYPE_WORKER_ID;
use bp_stratum_v2::hooks::MiningServerHooks;
use bp_stratum_v2::mining::client::{PortConfig, FLAG_REQUIRES_VERSION_ROLLING};
use bp_stratum_v2::noise::NoiseConfig;
use bp_stratum_v2::server::{ServerConfig, StratumV2MiningServer};
use bp_template_distribution::TemplateUpdate;
use stratum_apps::key_utils::Secp256k1PublicKey;
use stratum_apps::network_helpers::connect_with_noise;
use stratum_core::binary_sv2::to_bytes;
use stratum_core::codec_sv2::SerializedFrame;
use stratum_core::common_messages_sv2::{Protocol, SetupConnectionOwned};
use stratum_core::extensions_sv2::RequestExtensionsOwned;
use stratum_core::mining_sv2::{SubmitSharesExtendedOwned, MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED};
use stratum_core::parsers_sv2::{
    AnyMessageOwned, CommonMessagesOwned, ExtensionsNegotiationOwned, ExtensionsOwned, MiningOwned,
    Tlv,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

mod common;
use common::{read_any_message, sv2_extranonce, write_any_message};

const SRI_TEST_PUB: &str = "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72";
const SRI_TEST_PRV: &str = "mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n";

/// Whether the connection answers a share carrying `user_identity`. The share
/// names no open channel, so an answer is a `SubmitSharesError`.
async fn is_answered(negotiate: bool, user_identity: &[u8]) -> bool {
    let (_updates_tx, updates_rx) = broadcast::channel::<TemplateUpdate>(8);
    let server = StratumV2MiningServer::spawn(
        ServerConfig::defaults_for(Network::Regtest),
        NoiseConfig::new(SRI_TEST_PUB.parse().unwrap(), SRI_TEST_PRV.parse().unwrap()),
        updates_rx,
        bp_template_distribution::TemplateSnapshot::default(),
        Vec::new(),
        MiningServerHooks::no_op(),
        Arc::new(RwLock::new(JdpDeclaredJobRegistry::new())),
        sv2_extranonce(),
        Arc::new(bp_mining_job::MiningJobCache::new()),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let accepting = server.clone();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        accepting.accept_connection(
            socket,
            PortConfig {
                network: Network::Regtest,
                min_difficulty: Difficulty(1.0e-18),
                initial_difficulty: Difficulty(1024.0),
                target_shares_per_minute: 6.0,
                vardiff_interval_ms: 60_000,
                job_lifecycle: bp_jobs_lifecycle::LifecycleConfig::DEFAULT,
            },
        );
    });
    let socket = TcpStream::connect(addr).await.expect("connect");
    let authority: Secp256k1PublicKey = SRI_TEST_PUB.parse().unwrap();
    let (mut reader, mut writer) = connect_with_noise(socket, authority)
        .await
        .expect("noise handshake")
        .into_split();

    let setup = SetupConnectionOwned {
        protocol: Protocol::MiningProtocol,
        min_version: 2,
        max_version: 2,
        flags: FLAG_REQUIRES_VERSION_ROLLING,
        endpoint_host: "127.0.0.1".to_string().try_into().unwrap(),
        endpoint_port: addr.port(),
        vendor: "tlv-test".to_string().try_into().unwrap(),
        hardware_version: "v1".to_string().try_into().unwrap(),
        firmware: "0.1".to_string().try_into().unwrap(),
        device_id: "tlv".to_string().try_into().unwrap(),
    };
    write_any_message(
        &mut writer,
        AnyMessageOwned::Common(CommonMessagesOwned::SetupConnection(setup)),
    )
    .await;
    read_any_message(&mut reader).await;
    if negotiate {
        let request = RequestExtensionsOwned {
            request_id: 1,
            requested_extensions: vec![SV2_EXTENSION_TYPE_WORKER_ID].try_into().unwrap(),
        };
        write_any_message(
            &mut writer,
            AnyMessageOwned::Extensions(ExtensionsOwned::ExtensionsNegotiation(
                ExtensionsNegotiationOwned::RequestExtensions(request),
            )),
        )
        .await;
        assert!(
            matches!(
                read_any_message(&mut reader).await,
                AnyMessageOwned::Extensions(ExtensionsOwned::ExtensionsNegotiation(
                    ExtensionsNegotiationOwned::RequestExtensionsSuccess(_)
                ))
            ),
            "precondition: ext 0x0002 is negotiated"
        );
    }

    let mut payload = to_bytes(SubmitSharesExtendedOwned {
        channel_id: 1,
        sequence_number: 1,
        job_id: 1,
        nonce: 0,
        ntime: 0,
        version: 0x2000_0000,
        extranonce: vec![0u8; 8].try_into().unwrap(),
    })
    .expect("encode the share");
    let tlv = Tlv::new(SV2_EXTENSION_TYPE_WORKER_ID, 0x01, user_identity.to_vec()).unwrap();
    payload.extend_from_slice(&tlv.encode().unwrap());
    // The channel_msg bit, the message type and the U24 length.
    let mut frame = vec![0x00, 0x80, MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED];
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    frame.extend_from_slice(&payload);
    writer
        .write_frame(SerializedFrame::from_bytes(frame.into()).expect("a frame"))
        .await
        .expect("write the share");

    let answer = tokio::time::timeout(Duration::from_secs(5), reader.read_frame())
        .await
        .expect("an answer or a closed connection");
    let answered = match answer {
        Err(_) => false,
        Ok(mut frame) => {
            let header = frame.header();
            let (message, _) = stratum_core::parsers_sv2::parse_message_frame_with_tlvs(
                header,
                frame.payload(),
                &[],
            )
            .expect("parse");
            assert!(matches!(
                message.into_owned(),
                AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(_))
            ));
            true
        }
    };
    server.shutdown().await;
    answered
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unusable_user_identity_tlv_keeps_the_connection() {
    for user_identity in [b"addr.rig1".as_slice(), "rig.räg".as_bytes(), &[b'a'; 33]] {
        for negotiated in [true, false] {
            assert!(
                is_answered(negotiated, user_identity).await,
                "{user_identity:?}, negotiated: {negotiated}"
            );
        }
    }
}
