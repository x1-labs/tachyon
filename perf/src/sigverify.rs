//! The `sigverify` module provides digital signature verification functions.
//! By default, signatures are verified in parallel using all available CPU
//! cores.
use {
    crate::packet::{PacketBatch, PacketFlags, PacketRefMut},
    agave_transaction_view::{
        transaction_data::TransactionData, transaction_version::TransactionVersion,
        transaction_view::SanitizedTransactionView,
    },
    rayon::prelude::*,
};

// Empirically derived to constrain max verify latency to ~8ms at lower packet counts
pub const VERIFY_PACKET_CHUNK_SIZE: usize = 128;

/// Feature flags that change which packets verify.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigverifyFeatures {
    /// v1 transactions accepted: `enable_tx_v1` (X1: and
    /// `enable_x1_tx_v1_fees`, `FeatureSnapshot::accepts_tx_v1`).
    pub enable_tx_v1: bool,
    /// X1 `enable_tx_v1_8k`: v1 transactions up to 8192 bytes (instead of
    /// 4096). Only meaningful while `enable_tx_v1` is active.
    pub enable_tx_v1_8k: bool,
    /// X1 `enable_mldsa_accounts`: native ML-DSA signers (CPU only).
    pub enable_mldsa_accounts: bool,
    /// X1 `enable_mldsa_87`: native ML-DSA-87 signers.
    pub enable_mldsa_87: bool,
}

/// `agave_feature_set::enable_tx_v1_8k::MAX_TRANSACTION_SIZE` (perf does not
/// depend on the feature-set crate; checked against it in core's tests).
pub const TX_V1_8K_MAX_TRANSACTION_SIZE: usize = 8192;

impl SigverifyFeatures {
    /// Largest v1 transaction sigverify accepts, or `None` while v1
    /// transactions are disabled (`enable_tx_v1` inactive): 4096 bytes, or
    /// 8192 bytes once `enable_tx_v1_8k` is active.
    pub fn max_v1_transaction_size(&self) -> Option<usize> {
        self.enable_tx_v1.then_some(if self.enable_tx_v1_8k {
            TX_V1_8K_MAX_TRANSACTION_SIZE
        } else {
            solana_message::v1::MAX_TRANSACTION_SIZE
        })
    }
}

/// Returns true if the signature on the packet verifies.
/// Caller must do packet.set_discard(true) if this returns false.
#[must_use]
fn verify_packet(
    packet: &mut PacketRefMut,
    reject_non_vote: bool,
    features: SigverifyFeatures,
) -> bool {
    let max_v1_transaction_size = features.max_v1_transaction_size();
    let mldsa_features = x1_mldsa_account::AccountFeatures::new(
        features.enable_mldsa_accounts,
        features.enable_mldsa_87,
    );
    // If this packet was already marked as discard, drop it
    if packet.meta().discard() {
        return false;
    }

    let Some(data) = packet.data(..) else {
        return false;
    };

    let (is_simple_vote_tx, verified) = {
        // v1 transactions are sanitized against the largest size the current
        // features allow; with v1 disabled they are dropped right after parsing.
        let Ok(view) = SanitizedTransactionView::try_new_sanitized_with_max_v1_size(
            data,
            true,
            max_v1_transaction_size.unwrap_or(solana_message::v1::MAX_TRANSACTION_SIZE),
        ) else {
            return false;
        };

        if max_v1_transaction_size.is_none() && matches!(view.version(), TransactionVersion::V1) {
            return false;
        }

        let is_simple_vote_tx = is_simple_vote_transaction_view(&view);
        if reject_non_vote && !is_simple_vote_tx {
            (is_simple_vote_tx, false)
        } else {
            let signatures = view.signatures();
            if signatures.is_empty() {
                (is_simple_vote_tx, false)
            } else {
                let message = view.message_data();
                let static_account_keys = view.static_account_keys();
                // Ed25519 slots are verified exactly as before; native ML-DSA
                // signer slots (X1 `enable_mldsa_accounts`) are verified on the
                // CPU against the auth instruction in the message.
                let verified = x1_mldsa_account::verify_transaction_signatures(
                    message,
                    signatures,
                    static_account_keys,
                    mldsa_features,
                );
                (is_simple_vote_tx, verified)
            }
        }
    };

    if is_simple_vote_tx {
        packet.meta_mut().flags |= PacketFlags::SIMPLE_VOTE_TX;
    }

    verified
}

pub fn count_packets_in_batches(batches: &[PacketBatch]) -> usize {
    batches.iter().map(|batch| batch.len()).sum()
}

pub fn count_valid_packets<'a>(batches: impl IntoIterator<Item = &'a PacketBatch>) -> usize {
    batches
        .into_iter()
        .map(|batch| batch.into_iter().filter(|p| !p.meta().discard()).count())
        .sum()
}

fn is_simple_vote_transaction_view<D: TransactionData>(view: &SanitizedTransactionView<D>) -> bool {
    // vote could have 1 or 2 sigs; zero sig has already been excluded by sanitization.
    if view.num_signatures() > 2 {
        return false;
    }

    // simple vote should only be legacy message
    if !matches!(view.version(), TransactionVersion::Legacy) {
        return false;
    }

    // skip if has more than 1 instruction
    if view.num_instructions() != 1 {
        return false;
    }

    let mut instructions = view.instructions_iter();
    let Some(instruction) = instructions.next() else {
        return false;
    };
    if instructions.next().is_some() {
        return false;
    }

    let program_id_index = usize::from(instruction.program_id_index);
    let Some(program_id) = view.static_account_keys().get(program_id_index) else {
        return false;
    };

    *program_id == solana_sdk_ids::vote::id()
}

pub fn ed25519_verify(
    thread_pool: &rayon::ThreadPool,
    batches: &mut [PacketBatch],
    reject_non_vote: bool,
    packet_count: usize,
    features: SigverifyFeatures,
) {
    debug!("CPU ECDSA for {packet_count}");
    thread_pool.install(|| {
        batches.par_iter_mut().flatten().for_each(|mut packet| {
            if !packet.meta().discard() && !verify_packet(&mut packet, reject_non_vote, features) {
                packet.meta_mut().set_discard(true);
            }
        });
    });
}

pub fn ed25519_verify_serial(
    batch: &mut PacketBatch,
    reject_non_vote: bool,
    features: SigverifyFeatures,
) {
    for mut packet in batch.iter_mut() {
        if !packet.meta().discard() && !verify_packet(&mut packet, reject_non_vote, features) {
            packet.meta_mut().set_discard(true);
        }
    }
}

pub fn mark_disabled(batches: &mut [PacketBatch], r: &[Vec<u8>]) {
    for (batch, v) in batches.iter_mut().zip(r) {
        for (mut pkt, f) in batch.iter_mut().zip(v) {
            if !pkt.meta().discard() {
                pkt.meta_mut().set_discard(*f == 0);
            }
        }
    }
}

#[cfg(feature = "dev-context-only-utils")]
pub fn threadpool_for_tests() -> rayon::ThreadPool {
    // Four threads is sufficient for unit tests
    rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .thread_name(|i| format!("solSigVerTest{i:02}"))
        .build()
        .expect("new rayon threadpool")
}

#[cfg(feature = "dev-context-only-utils")]
pub fn threadpool_for_benches() -> rayon::ThreadPool {
    let num_threads = (num_cpus::get() / 2).max(1);
    rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .thread_name(|i| format!("solSigVerBnch{i:02}"))
        .build()
        .expect("new rayon threadpool")
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {
        super::*,
        crate::{
            packet::{BytesPacket, BytesPacketBatch},
            sigverify::{self},
            test_tx::{
                new_test_tx_with_number_of_ixs, new_test_vote_tx, test_multisig_tx, test_tx,
            },
        },
        bytes::Bytes,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::{
            AccountMeta, Instruction, MESSAGE_VERSION_PREFIX, Message, MessageHeader,
            VersionedMessage, compiled_instruction::CompiledInstruction,
        },
        solana_pubkey::Pubkey,
        solana_signature::Signature,
        solana_signer::Signer,
        solana_system_interface::instruction as system_instruction,
        solana_transaction::{Transaction, versioned::VersionedTransaction},
        test_case::test_case,
    };

    fn new_test_vote_tx_v0() -> VersionedTransaction {
        let payer = Keypair::new();
        let instruction = Instruction {
            program_id: solana_vote_program::id(),
            accounts: vec![AccountMeta::new(payer.pubkey(), true)],
            data: vec![1, 2, 3],
        };
        let message = solana_message::v0::Message::try_compile(
            &payer.pubkey(),
            &[instruction],
            &[],
            Hash::new_unique(),
        )
        .unwrap();
        VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer]).unwrap()
    }

    fn test_tx_v1() -> VersionedTransaction {
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let instruction = system_instruction::transfer(&payer.pubkey(), &recipient, 1);
        let message = solana_message::v1::Message::try_compile(
            &payer.pubkey(),
            &[instruction],
            Hash::new_unique(),
        )
        .unwrap();

        VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap()
    }

    #[test]
    fn test_mark_disabled() {
        let batch_size = 1;
        let mut batch = BytesPacketBatch::with_capacity(batch_size);
        batch.resize(batch_size, BytesPacket::empty());
        let mut batches: Vec<PacketBatch> = vec![batch.into()];
        mark_disabled(&mut batches, &[vec![0]]);
        assert!(batches[0].get(0).unwrap().meta().discard());
        batches[0].get_mut(0).unwrap().meta_mut().set_discard(false);
        mark_disabled(&mut batches, &[vec![1]]);
        assert!(!batches[0].get(0).unwrap().meta().discard());
    }

    fn packet_from_num_sigs(required_num_sigs: u8, actual_num_sigs: usize) -> BytesPacket {
        let message = Message {
            header: MessageHeader {
                num_required_signatures: required_num_sigs,
                num_readonly_signed_accounts: 12,
                num_readonly_unsigned_accounts: 11,
            },
            account_keys: vec![],
            recent_blockhash: Hash::default(),
            instructions: vec![],
        };
        let mut tx = Transaction::new_unsigned(message);
        tx.signatures = vec![Signature::default(); actual_num_sigs];
        BytesPacket::from_data(None, tx).unwrap()
    }

    #[test]
    fn test_untrustworthy_sigs() {
        let required_num_sigs = 14;
        let actual_num_sigs = 5;

        let mut packet = packet_from_num_sigs(required_num_sigs, actual_num_sigs);
        assert!(!sigverify::verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_small_packet() {
        let tx = test_tx();
        let mut data = bincode::serialize(&tx).unwrap();

        data[0] = 0xff;
        data[1] = 0xff;
        data.truncate(2);

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_pubkey_too_small() {
        agave_logger::setup();
        let mut tx = test_tx();
        let sig = tx.signatures[0];
        const NUM_SIG: usize = 18;
        tx.signatures = vec![sig; NUM_SIG];
        tx.message.account_keys = vec![];
        tx.message.header.num_required_signatures = NUM_SIG as u8;
        let mut packet = BytesPacket::from_data(None, tx).unwrap();

        assert!(!verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));

        packet.meta_mut().set_discard(false);
        let mut batches = generate_packet_batches(&packet, 1, 1);
        ed25519_verify(&mut batches);
        assert!(batches[0].get(0).unwrap().meta().discard());
    }

    #[test]
    fn test_pubkey_len() {
        // See that the verify cannot walk off the end of the packet
        // trying to index into the account_keys to access pubkey.
        agave_logger::setup();

        const NUM_SIG: usize = 17;
        let keypair1 = Keypair::new();
        let pubkey1 = keypair1.pubkey();
        let mut message = Message::new(&[], Some(&pubkey1));
        message.account_keys.push(pubkey1);
        message.account_keys.push(pubkey1);
        message.header.num_required_signatures = NUM_SIG as u8;
        message.recent_blockhash = Hash::new_from_array(pubkey1.to_bytes());
        let mut tx = Transaction::new_unsigned(message);

        info!("message: {:?}", tx.message_data());
        info!("tx: {tx:?}");
        let sig = keypair1.try_sign_message(&tx.message_data()).unwrap();
        tx.signatures = vec![sig; NUM_SIG];

        let mut packet = BytesPacket::from_data(None, tx).unwrap();

        assert!(!verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));

        packet.meta_mut().set_discard(false);
        let mut batches = generate_packet_batches(&packet, 1, 1);
        ed25519_verify(&mut batches);
        assert!(batches[0].get(0).unwrap().meta().discard());
    }

    #[test]
    fn test_large_sig_len() {
        let tx = test_tx();
        let mut data = bincode::serialize(&tx).unwrap();

        // Make the signatures len huge
        data[0] = 0x7f;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_really_large_sig_len() {
        let tx = test_tx();
        let mut data = bincode::serialize(&tx).unwrap();

        // Make the signatures len huge
        data[0] = 0xff;
        data[1] = 0xff;
        data[2] = 0xff;
        data[3] = 0xff;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_invalid_pubkey_len() {
        let tx = test_tx();
        let mut data = bincode::serialize(&tx).unwrap();

        // make pubkey len huge
        const PUBKEY_OFFSET: usize =
            1 + core::mem::size_of::<Signature>() + core::mem::size_of::<MessageHeader>();
        data[PUBKEY_OFFSET] = 0x7f;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_fee_payer_is_debitable() {
        let message = Message {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 1,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![],
            recent_blockhash: Hash::default(),
            instructions: vec![],
        };
        let mut tx = Transaction::new_unsigned(message);
        tx.signatures = vec![Signature::default()];
        let mut packet = BytesPacket::from_data(None, tx).unwrap();
        assert!(!sigverify::verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));
    }

    #[test]
    fn test_unsupported_version() {
        let tx = test_tx();
        let mut data = bincode::serialize(&tx).unwrap();

        // Set message version to 2. V1 is supported by transaction-view, but
        // still explicitly feature-gated by sigverify.
        const MESSAGE_OFFSET: usize = 1 + core::mem::size_of::<Signature>();
        data[MESSAGE_OFFSET] = MESSAGE_VERSION_PREFIX + 2;

        let mut packet = BytesPacket::from_bytes(None, Bytes::from(data));
        assert!(!sigverify::verify_packet(
            &mut packet.as_mut(),
            false,
            SigverifyFeatures::default()
        ));
    }

    fn generate_bytes_packet_batches(
        packet: &BytesPacket,
        num_packets_per_batch: usize,
        num_batches: usize,
    ) -> Vec<BytesPacketBatch> {
        let batches: Vec<BytesPacketBatch> = (0..num_batches)
            .map(|_| {
                let mut packet_batch = BytesPacketBatch::with_capacity(num_packets_per_batch);
                for _ in 0..num_packets_per_batch {
                    packet_batch.push(packet.clone());
                }
                assert_eq!(packet_batch.len(), num_packets_per_batch);
                packet_batch
            })
            .collect();
        assert_eq!(batches.len(), num_batches);

        batches
    }

    fn generate_packet_batches(
        packet: &BytesPacket,
        num_packets_per_batch: usize,
        num_batches: usize,
    ) -> Vec<PacketBatch> {
        // generate packet vector
        let batches: Vec<PacketBatch> = (0..num_batches)
            .map(|_| {
                let mut packet_batch = BytesPacketBatch::with_capacity(num_packets_per_batch);
                for _ in 0..num_packets_per_batch {
                    packet_batch.push(packet.clone());
                }
                assert_eq!(packet_batch.len(), num_packets_per_batch);
                packet_batch.into()
            })
            .collect();
        assert_eq!(batches.len(), num_batches);

        batches
    }

    fn test_verify_n(n: usize, modify_data: bool) {
        let tx = test_tx();
        let mut data = bincode::serialize(&tx).unwrap();

        // jumble some data to test failure
        if modify_data {
            data[20] = data[20].wrapping_add(10);
        }

        let packet = BytesPacket::from_bytes(None, Bytes::from(data));
        let mut batches = generate_packet_batches(&packet, n, 2);

        // verify packets
        ed25519_verify(&mut batches);

        // check result
        let should_discard = modify_data;
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .all(|p| p.meta().discard() == should_discard)
        );
    }

    fn ed25519_verify(batches: &mut [PacketBatch]) {
        let threadpool = threadpool_for_tests();
        let packet_count = sigverify::count_packets_in_batches(batches);
        sigverify::ed25519_verify(
            &threadpool,
            batches,
            false,
            packet_count,
            SigverifyFeatures::default(),
        );
    }

    #[test]
    fn test_verify_tampered_sig_len() {
        let mut tx = test_tx();
        // pretend malicious leader dropped a signature...
        tx.signatures.pop();
        let packet = BytesPacket::from_data(None, tx).unwrap();

        let mut batches = generate_packet_batches(&packet, 1, 1);

        // verify packets
        ed25519_verify(&mut batches);
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .all(|p| p.meta().discard())
        );
    }

    #[test]
    fn test_verify_zero() {
        test_verify_n(0, false);
    }

    #[test]
    fn test_verify_one() {
        test_verify_n(1, false);
    }

    #[test]
    fn test_verify_seventy_one() {
        test_verify_n(71, false);
    }

    #[test]
    fn test_verify_medium_pass() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE, false);
    }

    #[test]
    fn test_verify_large_pass() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE * 32, false);
    }

    #[test]
    fn test_verify_medium_fail() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE, true);
    }

    #[test]
    fn test_verify_large_fail() {
        test_verify_n(VERIFY_PACKET_CHUNK_SIZE * 32, true);
    }

    #[test]
    fn test_verify_multisig() {
        agave_logger::setup();

        let tx = test_multisig_tx();
        let mut data = bincode::serialize(&tx).unwrap();

        let n = 4;
        let num_batches = 3;
        let packet = BytesPacket::from_bytes(None, Bytes::from(data.clone()));
        let mut batches = generate_bytes_packet_batches(&packet, n, num_batches);

        data[40] = data[40].wrapping_add(8);
        let packet = BytesPacket::from_bytes(None, Bytes::from(data.clone()));

        batches[0].push(packet);

        // verify packets
        let mut batches: Vec<PacketBatch> = batches.into_iter().map(PacketBatch::from).collect();
        ed25519_verify(&mut batches);

        // check result
        let ref_ans = 1u8;
        let mut ref_vec = vec![vec![ref_ans; n]; num_batches];
        ref_vec[0].push(0u8);
        assert!(
            batches
                .iter()
                .flat_map(|batch| batch.iter())
                .zip(ref_vec.into_iter().flatten())
                .all(|(p, discard)| {
                    if discard == 0 {
                        p.meta().discard()
                    } else {
                        !p.meta().discard()
                    }
                })
        );
    }

    #[test]
    fn test_verify_fail() {
        test_verify_n(5, true);
    }

    #[test]
    fn test_is_simple_vote_transaction() {
        agave_logger::setup();
        let mut rng = rand::rng();

        // transfer tx is not
        {
            let mut tx = test_tx();
            tx.message.instructions[0].data = vec![1, 2, 3];
            let packet = BytesPacket::from_data(None, tx).unwrap();
            let view = SanitizedTransactionView::try_new_sanitized(
                packet.as_ref().data(..).unwrap(),
                true,
            )
            .unwrap();
            assert!(!is_simple_vote_transaction_view(&view));
        }

        // single legacy vote tx is
        {
            let mut tx = new_test_vote_tx(&mut rng);
            tx.message.instructions[0].data = vec![1, 2, 3];
            let packet = BytesPacket::from_data(None, tx).unwrap();
            let view = SanitizedTransactionView::try_new_sanitized(
                packet.as_ref().data(..).unwrap(),
                true,
            )
            .unwrap();
            assert!(is_simple_vote_transaction_view(&view));
        }

        // single versioned vote tx is not
        {
            let tx = new_test_vote_tx_v0();
            let packet = BytesPacket::from_data(None, tx).unwrap();

            let view = SanitizedTransactionView::try_new_sanitized(
                packet.as_ref().data(..).unwrap(),
                true,
            )
            .unwrap();
            assert!(!is_simple_vote_transaction_view(&view));
            assert!(!packet.meta().is_simple_vote_tx());
        }

        // multiple mixed tx is not
        {
            let key = Keypair::new();
            let key1 = Pubkey::new_unique();
            let key2 = Pubkey::new_unique();
            let tx = Transaction::new_with_compiled_instructions(
                &[&key],
                &[key1, key2],
                Hash::default(),
                vec![solana_vote_program::id(), Pubkey::new_unique()],
                vec![
                    CompiledInstruction::new(3, &(), vec![0, 1]),
                    CompiledInstruction::new(4, &(), vec![0, 2]),
                ],
            );
            let packet = BytesPacket::from_data(None, tx).unwrap();
            let view = SanitizedTransactionView::try_new_sanitized(
                packet.as_ref().data(..).unwrap(),
                true,
            )
            .unwrap();
            assert!(!is_simple_vote_transaction_view(&view));
        }

        // single legacy vote tx with extra (invalid) signature is not
        {
            let mut tx = new_test_vote_tx(&mut rng);
            tx.signatures.push(Signature::default());
            tx.message.header.num_required_signatures = 3;
            tx.message.instructions[0].data = vec![1, 2, 3];
            let packet = BytesPacket::from_data(None, tx).unwrap();
            let view = SanitizedTransactionView::try_new_sanitized(
                packet.as_ref().data(..).unwrap(),
                true,
            )
            .unwrap();
            assert!(!is_simple_vote_transaction_view(&view));
        }
    }

    #[test_case(false, false; "ok_ixs_legacy")]
    #[test_case(true, false; "too_many_ixs_legacy")]
    #[test_case(false, true; "ok_ixs_versioned")]
    #[test_case(true, true; "too_many_ixs_versioned")]
    fn test_number_of_instructions(too_many_ixs: bool, is_versioned_tx: bool) {
        let mut number_of_ixs = 64;
        if too_many_ixs {
            number_of_ixs += 1;
        }

        let mut packet = if is_versioned_tx {
            let tx: VersionedTransaction = new_test_tx_with_number_of_ixs(number_of_ixs);
            BytesPacket::from_data(None, tx.clone()).unwrap()
        } else {
            let tx: Transaction = new_test_tx_with_number_of_ixs(number_of_ixs);
            BytesPacket::from_data(None, tx.clone()).unwrap()
        };

        assert_eq!(
            sigverify::verify_packet(
                &mut packet.as_mut(),
                false,
                sigverify::SigverifyFeatures::default()
            ),
            !too_many_ixs
        );
    }

    #[test_case(false, false; "tx_v1_disabled")]
    #[test_case(true, true; "tx_v1_enabled")]
    fn test_verify_packet_tx_v1_feature_gate(enable_tx_v1: bool, expected: bool) {
        let tx = test_tx_v1();
        let mut packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());

        assert_eq!(
            verify_packet(
                &mut packet.as_mut(),
                false,
                SigverifyFeatures {
                    enable_tx_v1,
                    ..SigverifyFeatures::default()
                },
            ),
            expected,
        );
    }

    /// A signed v1 transaction of exactly `size` serialized bytes.
    fn signed_v1_tx_of_size(size: usize) -> Vec<u8> {
        let payer = Keypair::new();
        let program_id = Pubkey::new_unique();
        let build = |data_len: usize| {
            let instruction = Instruction::new_with_bytes(program_id, &vec![7u8; data_len], vec![]);
            let message = solana_message::v1::Message::try_compile(
                &payer.pubkey(),
                &[instruction],
                Hash::default(),
            )
            .unwrap();
            let tx =
                VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap();
            wincode::serialize(&tx).unwrap()
        };
        let overhead = build(512).len() - 512;
        let data = build(size - overhead);
        assert_eq!(data.len(), size);
        data
    }

    fn v1_features(enable_tx_v1: bool, enable_tx_v1_8k: bool) -> SigverifyFeatures {
        SigverifyFeatures {
            enable_tx_v1,
            enable_tx_v1_8k,
            ..SigverifyFeatures::default()
        }
    }

    #[test_case(false, false, None; "v1_disabled")]
    #[test_case(false, true, None; "v1_disabled_8k_on")]
    #[test_case(true, false, Some(4096); "v1_4k")]
    #[test_case(true, true, Some(8192); "v1_8k")]
    fn test_max_v1_transaction_size(v1: bool, v1_8k: bool, expected: Option<usize>) {
        assert_eq!(v1_features(v1, v1_8k).max_v1_transaction_size(), expected);
    }

    // (size, enable_tx_v1, enable_tx_v1_8k, expected)
    #[test_case(4096, false, false, false; "v1_disabled")]
    #[test_case(4096, true, false, true; "4096_gate_off")]
    #[test_case(4097, true, false, false; "4097_gate_off")]
    #[test_case(4097, true, true, true; "4097_gate_on")]
    #[test_case(8192, true, true, true; "8192_gate_on")]
    #[test_case(8193, true, true, false; "8193_gate_on")]
    fn test_verify_packet_tx_v1_size(size: usize, v1: bool, v1_8k: bool, expected: bool) {
        let mut packet = BytesPacket::from_bytes(None, signed_v1_tx_of_size(size));
        assert_eq!(
            verify_packet(&mut packet.as_mut(), false, v1_features(v1, v1_8k)),
            expected,
        );
    }

    #[test]
    fn test_verify_packet_legacy_size_unchanged_by_8k_gate() {
        // A legacy transaction over PACKET_DATA_SIZE is rejected even with
        // the 8K v1 limit in effect.
        let payer = Keypair::new();
        let ix = Instruction::new_with_bytes(Pubkey::new_unique(), &[7u8; 1200], vec![]);
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&payer.pubkey()),
            &[&payer],
            Hash::default(),
        );
        let data = bincode::serialize(&tx).unwrap();
        assert!(data.len() > solana_packet::PACKET_DATA_SIZE);
        let mut packet = BytesPacket::from_bytes(None, data);
        assert!(!verify_packet(
            &mut packet.as_mut(),
            false,
            v1_features(true, true)
        ));
    }

    /// Integration of #63 and #67: a native ML-DSA-44 transfer verifies with
    /// `enable_tx_v1_8k` on and off (it is under 4096 bytes).
    #[test_case(false; "8k_off")]
    #[test_case(true; "8k_on")]
    fn test_verify_packet_mldsa_signer_with_8k_gate(enable_tx_v1_8k: bool) {
        let tx = mldsa_transfer_tx();
        let data = wincode::serialize(&tx).unwrap();
        assert!(data.len() <= solana_message::v1::MAX_TRANSACTION_SIZE);
        let mut packet = BytesPacket::from_bytes(None, data);
        let features = SigverifyFeatures {
            enable_tx_v1: true,
            enable_tx_v1_8k,
            enable_mldsa_accounts: true,
            enable_mldsa_87: true,
        };
        assert!(verify_packet(&mut packet.as_mut(), false, features));
    }

    fn mldsa_87_transfer_tx() -> VersionedTransaction {
        let key = x1_mldsa_account::builder::MlDsaAccountKeypair::from_seed_87(&[6u8; 32]);
        x1_mldsa_account::builder::transfer(
            &key,
            &solana_pubkey::Pubkey::new_unique(),
            42,
            solana_hash::Hash::default(),
        )
        .unwrap()
    }

    /// X1 `enable_mldsa_87`: a native ML-DSA-87 transfer (7,487 bytes)
    /// verifies only with `enable_mldsa_87` and `enable_tx_v1_8k` both on;
    /// a native ML-DSA-44 transfer does not depend on either.
    // (enable_tx_v1_8k, enable_mldsa_87, expected_87)
    #[test_case(true, true, true; "8k_on_87_on")]
    #[test_case(true, false, false; "8k_on_87_off")]
    #[test_case(false, true, false; "8k_off_87_on")]
    #[test_case(false, false, false; "8k_off_87_off")]
    fn test_verify_packet_mldsa_87_signer(
        enable_tx_v1_8k: bool,
        enable_mldsa_87: bool,
        expected_87: bool,
    ) {
        let features = SigverifyFeatures {
            enable_tx_v1: true,
            enable_tx_v1_8k,
            enable_mldsa_accounts: true,
            enable_mldsa_87,
        };
        let data87 = wincode::serialize(&mldsa_87_transfer_tx()).unwrap();
        assert_eq!(data87.len(), 7487);
        let mut packet = BytesPacket::from_bytes(None, data87);
        assert_eq!(
            verify_packet(&mut packet.as_mut(), false, features),
            expected_87
        );
        let mut packet =
            BytesPacket::from_bytes(None, wincode::serialize(&mldsa_transfer_tx()).unwrap());
        assert!(verify_packet(&mut packet.as_mut(), false, features));
    }

    #[test]
    fn test_verify_packet_mldsa_87_signer_tampered() {
        let features = SigverifyFeatures {
            enable_tx_v1: true,
            enable_tx_v1_8k: true,
            enable_mldsa_accounts: true,
            enable_mldsa_87: true,
        };
        let mut tx = mldsa_87_transfer_tx();
        if let VersionedMessage::V1(message) = &mut tx.message {
            message.instructions[0].data[4] ^= 1;
        }
        let mut packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());
        assert!(!verify_packet(&mut packet.as_mut(), false, features));
        // the accounts gate off rejects it too
        let mut packet =
            BytesPacket::from_bytes(None, wincode::serialize(&mldsa_87_transfer_tx()).unwrap());
        let off = SigverifyFeatures {
            enable_mldsa_accounts: false,
            ..features
        };
        assert!(!verify_packet(&mut packet.as_mut(), false, off));
    }

    fn mldsa_transfer_tx() -> VersionedTransaction {
        let key = x1_mldsa_account::builder::MlDsaAccountKeypair::from_seed_44(&[5u8; 32]);
        x1_mldsa_account::builder::transfer(
            &key,
            &solana_pubkey::Pubkey::new_unique(),
            42,
            solana_hash::Hash::default(),
        )
        .unwrap()
    }

    #[test_case(true, true, true; "mldsa_accounts_enabled")]
    #[test_case(true, false, false; "mldsa_accounts_disabled")]
    #[test_case(false, true, false; "tx_v1_disabled")]
    fn test_verify_packet_mldsa_signer(
        enable_tx_v1: bool,
        enable_mldsa_accounts: bool,
        expected: bool,
    ) {
        let tx = mldsa_transfer_tx();
        let mut packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());
        let features = SigverifyFeatures {
            enable_tx_v1,
            enable_mldsa_accounts,
            ..SigverifyFeatures::default()
        };
        assert_eq!(
            verify_packet(&mut packet.as_mut(), false, features),
            expected
        );
    }

    #[test]
    fn test_verify_packet_mldsa_signer_tampered() {
        let features = SigverifyFeatures {
            enable_tx_v1: true,
            enable_mldsa_accounts: true,
            ..SigverifyFeatures::default()
        };
        let mut tx = mldsa_transfer_tx();
        if let VersionedMessage::V1(message) = &mut tx.message {
            message.instructions[0].data[4] ^= 1;
        }
        let mut packet = BytesPacket::from_bytes(None, wincode::serialize(&tx).unwrap());
        assert!(!verify_packet(&mut packet.as_mut(), false, features));

        // the batch API discards it too
        let mut batch = PacketBatch::from(BytesPacketBatch::from(vec![packet]));
        ed25519_verify_serial(&mut batch, false, features);
        assert_eq!(count_valid_packets(std::iter::once(&batch)), 0);
        let good = mldsa_transfer_tx();
        let mut batch = PacketBatch::from(BytesPacketBatch::from(vec![BytesPacket::from_bytes(
            None,
            wincode::serialize(&good).unwrap(),
        )]));
        ed25519_verify_serial(&mut batch, false, features);
        assert_eq!(count_valid_packets(std::iter::once(&batch)), 1);
    }
}
