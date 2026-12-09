//! X1: ML-DSA identity anchors (`enable_mldsa_identity_anchor`) and per-slot
//! ML-DSA leader signatures in a trailing FEC set
//! (`enable_mldsa_slot_signatures`) on a three-node cluster (every feature
//! active from genesis; the gate-off variant leaves
//! `enable_mldsa_slot_signatures` inactive).
//!
//! * node 0 and node 1 run with `--mldsa-identity` (ValidatorConfig::
//!   mldsa_identity) and anchor that key on chain: each produces signed
//!   slots, which the other replays, verifies and roots. Node 0 also runs
//!   with a next key (`--mldsa-identity-next`) and later rotates its anchor
//!   to it: its slots after the rotation are signed with the new key and keep
//!   being rooted;
//! * node 2 (the smallest stake) runs without an ML-DSA key. Before it is
//!   anchored its unsigned slots are accepted (leaders without an anchor are
//!   not required to sign). Then a key is anchored for it on chain MID-EPOCH
//!   (both signatures, via the vote program), in block `a`. Activation delay
//!   D = 1 block: every node 2 slot built on `a` or a descendant carries no
//!   signature and is dead on the other nodes, within the same epoch (no
//!   epoch stake snapshot involved); none after `a` is rooted, its slots
//!   before `a` were. The cluster keeps rooting on node 0 and node 1.
//! * an identity change of node 1's anchored vote account is refused
//!   without the anchored key's ML-DSA signature and accepted with it
//!   (simulated: nothing changes on chain);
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
    solana_ledger::{blockstore::Blockstore, shred::mldsa_slot_root::SlotSignatureRecord},
    solana_local_cluster::{
        integration_tests::{DEFAULT_NODE_STAKE, ValidatorKeys},
        local_cluster::{ClusterConfig, DEFAULT_MINT_LAMPORTS, LocalCluster},
        validator_configs::make_identical_validator_configs,
    },
    solana_message::{Instruction, VersionedMessage, v1},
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
        anchor::{
            AnchorRecord, AnchorTarget, RecordPosition, identity_change_authorization,
            rotate_anchor_instructions, set_anchor_instructions,
        },
    },
};

const RUST_LOG_FILTER: &str =
    "error,solana_local_cluster=info,mldsa_slot_signatures=info,\
     solana_ledger::blockstore_processor=warn,solana_send_transaction_service=warn,\
     solana_core::replay_stage=warn,solana_turbine::broadcast_stage::standard_broadcast_run=info";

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

/// The v1 message of an anchor transaction (fee payer `node`).
macro_rules! anchor_message {
    ($rpc:expr, $node:expr, $ixs:expr) => {
        v1::Message::try_compile_with_config(
            &$node.pubkey(),
            $ixs,
            $rpc.get_latest_blockhash().unwrap(),
            v1::TransactionConfig {
                compute_unit_limit: Some(45_000),
                loaded_accounts_data_size_limit: Some(64 * 1024),
                ..v1::TransactionConfig::empty()
            },
        )
        .unwrap()
    };
}

/// The position (sequence, anchored slot) of the record stored in `vote`.
fn position(rpc: &RpcClient, vote: &Pubkey) -> RecordPosition {
    RecordPosition::of(
        AnchorRecord::from_vote_account_data(&rpc.get_account(vote).unwrap().data).as_ref(),
    )
}

/// The set instructions of `key` on `vote`.
fn set_instructions(
    rpc: &RpcClient,
    node: &Keypair,
    withdrawer: &Keypair,
    vote: &Pubkey,
    key: &MlDsaIdentityKeypair,
) -> [Instruction; 2] {
    let genesis = rpc.get_genesis_hash().unwrap().to_bytes();
    set_anchor_instructions(
        key,
        &genesis,
        AnchorTarget {
            vote_account: vote,
            node_identity: &node.pubkey(),
            withdrawer: &withdrawer.pubkey(),
        },
        position(rpc, vote),
    )
    .unwrap()
}

/// Set the anchor of `vote` to `key`, signed by the node identity `node`
/// (also the fee payer) and the vote account's authorized `withdrawer`;
/// returns the slot it landed in (finalized).
fn set_anchor(
    rpc: &RpcClient,
    node: &Keypair,
    withdrawer: &Keypair,
    vote: &Pubkey,
    key: &MlDsaIdentityKeypair,
) -> u64 {
    let ixs = set_instructions(rpc, node, withdrawer, vote, key);
    send_anchor(rpc, node, withdrawer, anchor_message!(rpc, node, &ixs))
}

/// Rotate the anchor of `vote` from `old` to `new`.
fn rotate_anchor(
    rpc: &RpcClient,
    node: &Keypair,
    withdrawer: &Keypair,
    vote: &Pubkey,
    old: &MlDsaIdentityKeypair,
    new: &MlDsaIdentityKeypair,
) -> u64 {
    let genesis = rpc.get_genesis_hash().unwrap().to_bytes();
    let ixs = rotate_anchor_instructions(
        old,
        new,
        &genesis,
        AnchorTarget {
            vote_account: vote,
            node_identity: &node.pubkey(),
            withdrawer: &withdrawer.pubkey(),
        },
        position(rpc, vote),
    )
    .unwrap();
    send_anchor(rpc, node, withdrawer, anchor_message!(rpc, node, &ixs))
}

/// Send an anchor transaction (fee payer `node`, signed by `node` and
/// `withdrawer`); returns the slot it landed in (finalized).
fn send_anchor(rpc: &RpcClient, node: &Keypair, withdrawer: &Keypair, message: v1::Message) -> u64 {
    let tx =
        VersionedTransaction::try_new(VersionedMessage::V1(message), &[node, withdrawer]).unwrap();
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
    next_key: &Arc<MlDsaIdentityKeypair>,
) -> (LocalCluster, Vec<ValidatorKeys>) {
    for attempt in 1..=6 {
        let keys: Vec<ValidatorKeys> = (0..3).map(|_| ValidatorKeys::new()).collect();
        let mut validator_configs =
            make_identical_validator_configs(&ValidatorConfig::default_for_test(), 3);
        validator_configs[0].mldsa_identity = Some(id_keys[0].clone());
        validator_configs[0].mldsa_identity_next = Some(next_key.clone());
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
    // Node 0's next key (rotation), ML-DSA-44 to tell the two apart.
    let next_key = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap());
    let (mut cluster, keys) = start_cluster(slot_signatures, &id_keys, &next_key);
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
    // R8: the node identity alone (without the authorized withdrawer, the
    // vote keypair in genesis) cannot set an anchor (simulated; nothing
    // lands): the withdrawer's account present but not signing, and (R9)
    // absent from the instruction.
    for absent in [false, true] {
        let mut no_withdrawer = set_instructions(
            &rpc,
            &keys[0].node_keypair,
            &keys[0].vote_keypair,
            &votes[0],
            &id_keys[0],
        );
        if absent {
            no_withdrawer[1].accounts.truncate(2);
        } else {
            no_withdrawer[1].accounts[2].is_signer = false;
        }
        let tx = VersionedTransaction::try_new(
            VersionedMessage::V1(anchor_message!(rpc, keys[0].node_keypair, &no_withdrawer)),
            &[&keys[0].node_keypair],
        )
        .unwrap();
        let refused = rpc
            .simulate_transaction_with_config(
                &tx,
                RpcSimulateTransactionConfig {
                    sig_verify: true,
                    commitment: Some(CommitmentConfig::confirmed()),
                    ..RpcSimulateTransactionConfig::default()
                },
            )
            .unwrap()
            .value
            .err;
        info!("anchor set without the withdrawer (account absent: {absent}): {refused:?}");
        let refused = format!("{refused:?}");
        assert!(
            refused.contains("InstructionError(1, MissingRequiredSignature)"),
            "{refused}"
        );
    }
    let mut anchor_slots = vec![];
    for i in 0..3 {
        let slot = set_anchor(
            &rpc,
            &keys[i].node_keypair,
            &keys[i].vote_keypair,
            &votes[i],
            &id_keys[i],
        );
        let data = rpc.get_account(&votes[i]).unwrap().data;
        let record = AnchorRecord::for_identity(&data, &nodes[i]).unwrap();
        assert_eq!(record.sequence, 1);
        // The record names the block that executed it: anchor_slot.
        assert_eq!(record.anchored_slot, slot);
        info!("node {i} anchored in slot {slot}");
        anchor_slots.push(slot);
    }
    let anchored = *anchor_slots.iter().max().unwrap();
    // Mid-epoch: node 2's anchor and the slots it is enforced on share an
    // epoch whose stake snapshot (taken before the epoch) has no anchor.
    let epoch_schedule = rpc.get_epoch_schedule().unwrap();
    let anchor_epoch = epoch_schedule.get_epoch(anchor_slots[2]);
    assert!(anchor_slots[2] > epoch_schedule.get_first_slot_in_epoch(anchor_epoch));

    // Node 0 rotates to its next key (it runs with both).
    let rotated = rotate_anchor(
        &rpc,
        &keys[0].node_keypair,
        &keys[0].vote_keypair,
        &votes[0],
        &id_keys[0],
        &next_key,
    );
    info!("node 0 rotated in slot {rotated}");
    // A rotation keeps the anchored slot (the pin).
    let record =
        AnchorRecord::for_identity(&rpc.get_account(&votes[0]).unwrap().data, &nodes[0]).unwrap();
    assert_eq!(
        (record.sequence, record.anchored_slot),
        (2, anchor_slots[0])
    );

    // R7 owner decision: node 1's vote account is anchored, so changing its
    // node identity needs the anchored key's ML-DSA signature (simulated
    // against the cluster; nothing lands). The withdrawer is the vote
    // keypair (genesis), the new identity signs too.
    let new_identity = Keypair::new();
    let update = solana_vote_interface::instruction::update_validator_identity(
        &votes[1],
        &keys[1].vote_keypair.pubkey(),
        &new_identity.pubkey(),
    );
    let record =
        AnchorRecord::for_identity(&rpc.get_account(&votes[1]).unwrap().data, &nodes[1]).unwrap();
    let authorization = identity_change_authorization(
        &id_keys[1],
        &rpc.get_genesis_hash().unwrap().to_bytes(),
        &votes[1],
        &record,
        &new_identity.pubkey(),
    )
    .unwrap();
    let simulate = |ixs: &[_]| {
        let message = anchor_message!(rpc, keys[1].node_keypair, ixs);
        let tx = VersionedTransaction::try_new(
            VersionedMessage::V1(message),
            &[&keys[1].node_keypair, &keys[1].vote_keypair, &new_identity],
        )
        .unwrap();
        rpc.simulate_transaction_with_config(
            &tx,
            RpcSimulateTransactionConfig {
                sig_verify: true,
                commitment: Some(CommitmentConfig::confirmed()),
                ..RpcSimulateTransactionConfig::default()
            },
        )
        .unwrap()
        .value
        .err
    };
    let without = simulate(std::slice::from_ref(&update));
    let with = simulate(&[authorization, update]);
    info!("identity change of an anchored vote account: without ML-DSA {without:?}, with {with:?}");
    let without = format!("{without:?}");
    assert!(
        without.contains("InstructionError(0, MissingRequiredSignature)"),
        "{without}"
    );
    assert_eq!(with, None);

    // Phase 2: wait for enough rooted slots after the anchors.
    let root = wait_for_root(&rpc, rotated.max(anchored) + 80, Duration::from_secs(300));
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
        "rooted before the anchors: node0 {} node1 {} node2 {}; after: node0 {} node1 {} node2 {} \
         (node2 scheduled {})",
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
    // The key a slot was signed with (ML-DSA public key), if any.
    let signed_with = |slot: u64| {
        blockstore
            .get_slot_entries_with_shred_info_and_slot_signature(slot, 0, true, true)
            .unwrap()
            .3
            .map(|payload| SlotSignatureRecord::decode(&payload).unwrap().public_key)
    };
    let full: Vec<u64> = node2_scheduled
        .iter()
        .copied()
        .filter(|s| blockstore.is_full(*s))
        .collect();
    // D = 1 block: node 2's slots whose parent is node 2's anchor block or a
    // rooted descendant of it (every rooted slot >= the anchor block is one)
    // must sign.
    let a2 = anchor_slots[2];
    let enforced: Vec<u64> = full
        .iter()
        .copied()
        .filter(|s| {
            let parent = blockstore.meta(*s).unwrap().unwrap().parent_slot.unwrap();
            parent >= a2 && blockstore.is_root(parent)
        })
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
    // Node 0: rooted slots before its rotation block signed with the first
    // key, those built after it (parent >= rotation block) with the next key.
    let (mut node0_old, mut node0_new) = (0, 0);
    for slot in rooted1.get(&0).into_iter().chain(rooted2.get(&0)).flatten() {
        let parent = blockstore
            .meta(*slot)
            .unwrap()
            .unwrap()
            .parent_slot
            .unwrap();
        match signed_with(*slot) {
            Some(key) if parent >= rotated => {
                assert_eq!(key, next_key.public_key(), "slot {slot}");
                node0_new += 1;
            }
            Some(key) => {
                assert_eq!(key, id_keys[0].public_key(), "slot {slot}");
                node0_old += 1;
            }
            None => (),
        }
    }
    info!(
        "node 2 anchored in slot {a2} (epoch {anchor_epoch}); enforced node 2 slots (full, parent \
         at or after it): {enforced:?}, of which dead {}; node 0 rotated in slot {rotated}: \
         rooted slots signed with the first key {node0_old}, with the next key {node0_new}",
        enforced.iter().filter(|s| blockstore.is_dead(**s)).count()
    );
    if slot_signatures {
        // Every rooted slot of nodes 0 and 1 carries a signature set; node 2
        // never signs.
        for (n, rooted) in [(0, &rooted1), (1, &rooted1), (0, &rooted2), (1, &rooted2)] {
            assert_eq!(signed(rooted, n), count(rooted, n));
        }
        // Node 0 signed with the anchored key on both sides of its rotation
        // and kept rooting after it.
        assert!(node0_old > 0 && node0_new > 0);
        // D = 1 block, mid-epoch: every node 2 slot built on its anchor block
        // or later is dead, the first of them in the anchor's epoch.
        assert!(!enforced.is_empty());
        for slot in &enforced {
            assert!(blockstore.is_dead(*slot), "node 2 slot {slot} not dead");
        }
        assert_eq!(epoch_schedule.get_epoch(enforced[0]), anchor_epoch);
        // Node 2's slots before its anchor were rooted.
        assert!(
            rooted1
                .get(&2)
                .is_some_and(|slots| slots.iter().any(|s| *s < a2))
        );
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
        assert_eq!(node0_old + node0_new, 0);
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
