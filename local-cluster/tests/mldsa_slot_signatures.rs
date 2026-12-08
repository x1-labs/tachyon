//! X1: ML-DSA identity anchors (`enable_mldsa_identity_anchor`) and per-slot
//! ML-DSA leader signatures in a trailing FEC set
//! (`enable_mldsa_slot_signatures`) on a three-node cluster (every feature
//! active from genesis; the gate-off variant leaves
//! `enable_mldsa_slot_signatures` inactive).
//!
//! * node 0 and node 1 run with `--mldsa-identity` (ValidatorConfig::
//!   mldsa_identity) and anchor that key on chain: each produces signed
//!   slots, which the other replays, verifies and roots;
//! * node 2 (the smallest stake) runs without an ML-DSA key. Before it is
//!   anchored its unsigned slots are accepted (leaders without an anchor are
//!   not required to sign). Then a key is anchored for it on chain (both
//!   signatures, via the vote program); from then on its slots carry no
//!   signature and the other nodes mark them dead: none is rooted, the
//!   cluster keeps rooting on node 0 and node 1.
//! * gate off: the same anchors land, but no node produces or requires a
//!   signature set; node 2's slots keep being rooted.
//!
//! A fresh three-node cluster sometimes never roots a slot (no
//! confirmation at all); this also happens with `enable_mldsa_slot_signatures`
//! inactive and no ML-DSA key on any node, so it is a property of the local
//! cluster harness, not of this feature. The test then starts a fresh cluster
//! (at most six attempts).

#![allow(clippy::arithmetic_side_effects)]

use {
    agave_feature_set::enable_mldsa_slot_signatures,
    log::info,
    serial_test::serial,
    solana_commitment_config::CommitmentConfig,
    solana_core::validator::ValidatorConfig,
    solana_keypair::Keypair,
    solana_ledger::blockstore::Blockstore,
    solana_local_cluster::{
        integration_tests::{DEFAULT_NODE_STAKE, ValidatorKeys},
        local_cluster::{ClusterConfig, DEFAULT_MINT_LAMPORTS, LocalCluster},
        validator_configs::make_identical_validator_configs,
    },
    solana_message::{VersionedMessage, v1},
    solana_net_utils::SocketAddrSpace,
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::config::{RpcSendTransactionConfig, RpcSimulateTransactionConfig},
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    std::{
        collections::HashMap,
        sync::Arc,
        thread::sleep,
        time::{Duration, Instant},
    },
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair,
        anchor::{AnchorRecord, set_anchor_instructions},
    },
};

const RUST_LOG_FILTER: &str = "error,solana_local_cluster=info,mldsa_slot_signatures=info,\
                               solana_ledger::blockstore_processor=warn,\
                               solana_send_transaction_service=warn,\
                               solana_core::replay_stage=warn,\
                               solana_turbine::broadcast_stage::standard_broadcast_run=info";

fn wait_for_root(rpc: &RpcClient, at_least: u64, timeout: Duration) -> u64 {
    try_wait_for_root(rpc, at_least, timeout)
        .unwrap_or_else(|| panic!("root did not reach {at_least}"))
}

fn try_wait_for_root(rpc: &RpcClient, at_least: u64, timeout: Duration) -> Option<u64> {
    let deadline = Instant::now() + timeout;
    let mut last_log = Instant::now();
    loop {
        let root = rpc
            .get_slot_with_commitment(CommitmentConfig::finalized())
            .unwrap_or(0);
        if root >= at_least {
            return Some(root);
        }
        if last_log.elapsed() > Duration::from_secs(15) {
            info!(
                "waiting for root {at_least}: finalized {root}, confirmed {:?}, processed {:?}",
                rpc.get_slot_with_commitment(CommitmentConfig::confirmed()),
                rpc.get_slot_with_commitment(CommitmentConfig::processed())
            );
            last_log = Instant::now();
        }
        if Instant::now() >= deadline {
            return None;
        }
        sleep(Duration::from_millis(500));
    }
}

/// Set the anchor of `vote` to `key`, signed by the node identity `node`
/// (also the fee payer); returns the slot it landed in (finalized).
fn set_anchor(rpc: &RpcClient, node: &Keypair, vote: &Pubkey, key: &MlDsaIdentityKeypair) -> u64 {
    let ixs = set_anchor_instructions(key, vote, &node.pubkey(), 0).unwrap();
    let message = v1::Message::try_compile_with_config(
        &node.pubkey(),
        &ixs,
        rpc.get_latest_blockhash().unwrap(),
        v1::TransactionConfig {
            compute_unit_limit: Some(45_000),
            loaded_accounts_data_size_limit: Some(64 * 1024),
            ..v1::TransactionConfig::empty()
        },
    )
    .unwrap();
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(message), &[node]).unwrap();
    let simulated = rpc
        .simulate_transaction_with_config(
            &tx,
            RpcSimulateTransactionConfig {
                sig_verify: true,
                commitment: Some(CommitmentConfig::confirmed()),
                ..RpcSimulateTransactionConfig::default()
            },
        )
        .unwrap()
        .value;
    info!(
        "anchor transaction simulated: err {:?}, units {:?}, logs {:?}",
        simulated.err, simulated.units_consumed, simulated.logs
    );
    let signature = rpc.send_transaction(&tx).unwrap();
    info!("anchor transaction {signature} sent");
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_send = Instant::now();
    loop {
        let status = rpc
            .get_signature_statuses(&[signature])
            .unwrap()
            .value
            .pop()
            .flatten();
        match &status {
            Some(status) => {
                assert_eq!(status.err, None, "anchor transaction failed");
                if status.satisfies_commitment(CommitmentConfig::finalized()) {
                    return status.slot;
                }
            }
            // Not seen yet: resend (the RPC forwards to the current leader;
            // a leader change can drop it), as an RPC client normally does.
            None if last_send.elapsed() > Duration::from_secs(2) => {
                let _ = rpc.send_transaction_with_config(
                    &tx,
                    RpcSendTransactionConfig {
                        skip_preflight: true,
                        ..RpcSendTransactionConfig::default()
                    },
                );
                last_send = Instant::now();
            }
            None => (),
        }
        assert!(
            Instant::now() < deadline,
            "anchor transaction {signature} not finalized: {status:?}"
        );
        sleep(Duration::from_millis(500));
    }
}

/// Start the cluster; returns it with its node keys. Restarts a cluster that
/// does not root within a minute (see the module comment).
fn start_cluster(
    slot_signatures: bool,
    id_keys: &[Arc<MlDsaIdentityKeypair>],
) -> (LocalCluster, Vec<ValidatorKeys>) {
    for attempt in 1..=6 {
        let keys: Vec<ValidatorKeys> = (0..3).map(|_| ValidatorKeys::new()).collect();
        let mut validator_configs =
            make_identical_validator_configs(&ValidatorConfig::default_for_test(), 3);
        validator_configs[0].mldsa_identity = Some(id_keys[0].clone());
        validator_configs[1].mldsa_identity = Some(id_keys[1].clone());
        // Node 2 runs without an ML-DSA key.
        let mut config = ClusterConfig {
            validator_configs,
            validator_keys: Some(keys.iter().map(|k| (k.clone(), true)).collect()),
            node_stakes: vec![
                DEFAULT_NODE_STAKE * 4,
                DEFAULT_NODE_STAKE * 4,
                DEFAULT_NODE_STAKE * 2,
            ],
            mint_lamports: DEFAULT_MINT_LAMPORTS,
            deactivated_features: if slot_signatures {
                vec![]
            } else {
                vec![enable_mldsa_slot_signatures::id()]
            },
            ..ClusterConfig::default()
        };
        let mut cluster = LocalCluster::new(&mut config, SocketAddrSpace::Unspecified);
        let rpc = RpcClient::new_socket_with_commitment(
            cluster.entry_point_info.rpc().unwrap(),
            CommitmentConfig::confirmed(),
        );
        if try_wait_for_root(&rpc, 8, Duration::from_secs(60)).is_some() {
            return (cluster, keys);
        }
        info!("attempt {attempt}: the cluster did not root a slot in 60 s; starting a new one");
        let ledgers: Vec<_> = keys
            .iter()
            .map(|k| cluster.ledger_path(&k.node_keypair.pubkey()))
            .collect();
        cluster.close_preserve_ledgers();
        for ledger in ledgers {
            let _ = std::fs::remove_dir_all(ledger);
        }
    }
    panic!("no cluster rooted a slot in six attempts");
}

fn run(slot_signatures: bool) {
    agave_logger::setup_with_default(RUST_LOG_FILTER);
    let id_keys: Vec<Arc<MlDsaIdentityKeypair>> = (0..3u8)
        .map(|i| Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[i + 1; 32]).unwrap()))
        .collect();
    let (mut cluster, keys) = start_cluster(slot_signatures, &id_keys);
    let rpc = RpcClient::new_socket_with_commitment(
        cluster.entry_point_info.rpc().unwrap(),
        CommitmentConfig::confirmed(),
    );
    let nodes: Vec<Pubkey> = keys.iter().map(|k| k.node_keypair.pubkey()).collect();
    let votes: Vec<Pubkey> = keys.iter().map(|k| k.vote_keypair.pubkey()).collect();
    let name = |leader: &Pubkey| nodes.iter().position(|n| n == leader).unwrap();

    // Phase 1: no anchors. Every leader's slots are rooted (node 2's are
    // unsigned and accepted; with the gate on, nodes 0 and 1 sign).
    let root = wait_for_root(&rpc, 40, Duration::from_secs(240));
    info!("slot signatures gate {slot_signatures}: phase 1 root {root}");

    // Anchor nodes 0 and 1 to the keys they run with, node 2 to a key it
    // does not have.
    let mut anchor_slots = vec![];
    for i in 0..3 {
        let slot = set_anchor(&rpc, &keys[i].node_keypair, &votes[i], &id_keys[i]);
        let data = rpc.get_account(&votes[i]).unwrap().data;
        let record = AnchorRecord::for_identity(&data, &nodes[i]).unwrap();
        assert_eq!(record.sequence, 1);
        info!("node {i} anchored in slot {slot}");
        anchor_slots.push(slot);
    }
    let anchored = *anchor_slots.iter().max().unwrap();

    // Phase 2: wait for enough rooted slots after the anchors.
    let root = wait_for_root(&rpc, anchored + 80, Duration::from_secs(300));
    let phase1: Vec<u64> = rpc.get_blocks(1, Some(anchor_slots[2])).unwrap();
    let phase2: Vec<u64> = rpc.get_blocks(anchored + 1, Some(root)).unwrap();
    let leaders_of = |slots: &[u64]| {
        let first = *slots.first().unwrap();
        let last = *slots.last().unwrap();
        let leaders = rpc.get_slot_leaders(first, last - first + 1).unwrap();
        let mut by_node: HashMap<usize, Vec<u64>> = HashMap::new();
        for slot in slots {
            by_node
                .entry(name(&leaders[(slot - first) as usize]))
                .or_default()
                .push(*slot);
        }
        by_node
    };
    let rooted1 = leaders_of(&phase1);
    let rooted2 = leaders_of(&phase2);
    let scheduled = rpc.get_slot_leaders(anchored + 1, root - anchored).unwrap();
    let node2_scheduled: Vec<u64> = scheduled
        .iter()
        .enumerate()
        .filter(|(_, l)| **l == nodes[2])
        .map(|(i, _)| anchored + 1 + i as u64)
        .collect();
    let count = |m: &HashMap<usize, Vec<u64>>, n: usize| m.get(&n).map_or(0, Vec::len);
    info!(
        "rooted before the anchors: node0 {} node1 {} node2 {}; after: node0 {} node1 {} node2 \
         {} (node2 scheduled {})",
        count(&rooted1, 0),
        count(&rooted1, 1),
        count(&rooted1, 2),
        count(&rooted2, 0),
        count(&rooted2, 1),
        count(&rooted2, 2),
        node2_scheduled.len()
    );
    // Before: every leader, node 2's unsigned slots included.
    assert!(count(&rooted1, 0) > 0 && count(&rooted1, 1) > 0 && count(&rooted1, 2) > 0);
    // After: nodes 0 and 1 keep producing rooted slots ...
    assert!(count(&rooted2, 0) > 0 && count(&rooted2, 1) > 0);
    assert!(!node2_scheduled.is_empty());

    // Inspect node 0's blockstore.
    let ledger = cluster.ledger_path(&nodes[0]);
    cluster.close_preserve_ledgers();
    let blockstore = Blockstore::open(&ledger).unwrap();
    let has_record = |slot: u64| {
        blockstore
            .get_slot_entries_with_shred_info_and_slot_signature(slot, 0, true, true)
            .unwrap()
            .3
            .is_some()
    };
    let signed = |m: &HashMap<usize, Vec<u64>>, n: usize| {
        m.get(&n)
            .map_or(0, |slots| slots.iter().filter(|s| has_record(**s)).count())
    };
    let full: Vec<u64> = node2_scheduled
        .iter()
        .copied()
        .filter(|s| blockstore.is_full(*s))
        .collect();
    let dead: Vec<u64> = full
        .iter()
        .copied()
        .filter(|s| blockstore.is_dead(*s))
        .collect();
    info!(
        "rooted slots with a signature set: before node0 {} node1 {} node2 {}, after node0 {} \
         node1 {} node2 {}; node 2 slots after its anchor: scheduled {}, full on node 0 {}, dead \
         on node 0 {}",
        signed(&rooted1, 0),
        signed(&rooted1, 1),
        signed(&rooted1, 2),
        signed(&rooted2, 0),
        signed(&rooted2, 1),
        signed(&rooted2, 2),
        node2_scheduled.len(),
        full.len(),
        dead.len()
    );
    if slot_signatures {
        // Every rooted slot of nodes 0 and 1 carries a signature set; node 2
        // never signs.
        for (n, rooted) in [(0, &rooted1), (1, &rooted1), (0, &rooted2), (1, &rooted2)] {
            assert_eq!(signed(rooted, n), count(rooted, n));
        }
        assert_eq!(signed(&rooted1, 2), 0);
        // Node 2 had leader slots after its anchor, none was rooted, and
        // those that arrived complete are dead (missing ML-DSA slot
        // signature). A node 2 slot on a fork from before its anchor landed
        // is not required to sign, so `dead` may be a subset of `full`.
        assert_eq!(count(&rooted2, 2), 0);
        assert!(!dead.is_empty());
    } else {
        // Gate off: no signature set anywhere, node 2's slots keep being
        // rooted after its anchor, nothing is dead for it.
        for rooted in [&rooted1, &rooted2] {
            for n in 0..3 {
                assert_eq!(signed(rooted, n), 0);
            }
        }
        assert!(count(&rooted2, 2) > 0);
        assert!(dead.is_empty());
    }
}

#[test]
#[serial]
fn test_mldsa_slot_signatures_three_nodes() {
    run(true);
}

#[test]
#[serial]
fn test_mldsa_slot_signatures_three_nodes_gate_off() {
    run(false);
}
