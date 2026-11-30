// SPDX-License-Identifier: AGPL-3.0-or-later

//! BIP-54 end to end: Core's `NewTemplate` carries a compliant locktime and
//! sequence, [`build_mining_job_from_tdp`] preserves them, and core accepts
//! the block. Skipped without `bitcoin-node`.
//! See <https://github.com/bitcoin/bips/blob/master/bip-0054.md>.

use std::time::Duration;

use bitcoin::consensus::Decodable;
use bitcoin::Network;
use bp_mining_job::{
    build_mining_job_from_tdp, check_coinbase_bip54, decode_bip34_height, PayoutEntry,
    EXTRANONCE_SLOT_LEN,
};
use bp_regtest_harness::{RegtestConfig, RegtestNode};
use bp_template_distribution::{TdpConfig, TdpHandle};
use bp_test_support::{poll_for_height, wait_for_paired_template};

const MINER_ADDR: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)]
async fn coinbase_from_core31_template_is_bip54_compliant_and_accepted() {
    let cfg = RegtestConfig::default();
    if !cfg.is_available() {
        eprintln!("skipping BIP-54 regtest — {}", cfg.unavailable_reason());
        return;
    }

    let node = RegtestNode::start_with(cfg).await.expect("regtest start");
    node.generate_to_self(101)
        .await
        .expect("mine 101 for IBD-exit + coinbase maturity");

    // The startup pair can be for an already-mined height: drain it, mine one.
    let tdp = TdpHandle::spawn(
        TdpConfig::new(node.ipc_socket_path())
            .with_fee_threshold(1)
            .with_min_interval_secs(1),
    )
    .expect("TdpHandle::spawn");
    let mut rx = tdp.subscribe();
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if rx.recv().await.is_err() {
                break;
            }
        }
    })
    .await;
    node.generate_to_self(1)
        .await
        .expect("mine 1 more to trigger fresh NewTemplate");

    let (template, prev_hash) = wait_for_paired_template(&mut rx).await;

    let block_height =
        decode_bip34_height(&template.coinbase_prefix).expect("template carries a BIP-34 height");

    assert_eq!(
        template.coinbase_tx_locktime,
        block_height - 1,
        "Core's NewTemplate must set coinbase_tx_locktime = height-1"
    );
    assert_ne!(
        template.coinbase_tx_input_sequence, 0xffff_ffff,
        "Core's NewTemplate must set a non-final coinbase_tx_input_sequence"
    );

    let payouts = vec![PayoutEntry {
        address: MINER_ADDR.to_string(),
        sats: 5_000_000_000,
    }];
    let coinbase_template = bp_test_support::coinbase_template_of(&template);
    let job = build_mining_job_from_tdp(
        Network::Regtest,
        &payouts,
        &coinbase_template,
        "bip54",
        EXTRANONCE_SLOT_LEN,
        [0u8; 32],
    )
    .expect("build_mining_job_from_tdp must succeed");

    let en1 = [0u8; 4];
    let en2 = [0u8; 8];
    let non_witness = bp_test_support::non_witness_coinbase(&job, &en1, &en2);

    check_coinbase_bip54(&non_witness, block_height)
        .expect("pool-built coinbase must satisfy BIP-54");

    let tx = bitcoin::Transaction::consensus_decode(&mut non_witness.as_slice())
        .expect("coinbase must round-trip through rust-bitcoin");
    assert!(tx.is_coinbase(), "first tx must be a coinbase");
    assert_eq!(
        tx.lock_time.to_consensus_u32(),
        block_height - 1,
        "coinbase nLockTime must equal block_height - 1"
    );
    assert_ne!(
        tx.input[0].sequence.0, 0xffff_ffff,
        "coinbase nSequence must not be 0xffffffff"
    );
    assert_ne!(
        non_witness.len(),
        64,
        "coinbase witness-stripped size must not be exactly 64 bytes"
    );

    let before_height = node.current_height().await.expect("current_height");
    bp_test_support::solve_and_submit(&tdp, &template, &prev_hash, &job).await;

    let after_height = poll_for_height(&node, before_height + 1, Duration::from_secs(20))
        .await
        .expect("bitcoin-core must accept the BIP-54-compliant block");
    assert_eq!(
        after_height,
        before_height + 1,
        "chain must advance by exactly one block (got {after_height}, expected {})",
        before_height + 1
    );
    // Acceptance at `block_height` means the asserted bytes passed consensus.
    assert_eq!(
        after_height, block_height,
        "accepted tip height must match the coinbase's BIP-34 height"
    );

    tdp.shutdown().expect("TDP clean shutdown");
    node.shutdown().await.expect("regtest clean shutdown");
}
