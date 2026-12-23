//! The fee of a transaction follows the compute budget the runtime grants it,
//! for every transaction version.
#![allow(clippy::arithmetic_side_effects)]

use {
    agave_feature_set::enable_tx_v1,
    solana_account::{AccountSharedData, WritableAccount},
    solana_compute_budget_interface::ComputeBudgetInstruction,
    solana_fee_calculator::FeeRateGovernor,
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_leader_schedule::SlotLeader,
    solana_message::{
        Message, VersionedMessage, v0,
        v1::{self, TransactionConfig},
    },
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank, bank_forks::BankForks, genesis_utils::create_genesis_config_with_leader,
    },
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    solana_vote_interface::{instruction::tower_sync, state::TowerSync},
    std::sync::{Arc, RwLock},
};

const MAX_LIMIT: u32 = 1_400_000;

/// A program that uses its whole compute budget: `sbpfv3_return_ok.so` with the
/// first instruction replaced by a jump to itself.
fn endless_loop_program() -> AccountSharedData {
    const TEXT_OFFSET: usize = 240;
    const MOV64_R0_IMM: u8 = 0xb7;
    const JUMP_TO_SELF: [u8; 8] = [0x05, 0, 0xff, 0xff, 0, 0, 0, 0];

    let mut elf =
        include_bytes!("../../programs/bpf_loader/test_elfs/out/sbpfv3_return_ok.so").to_vec();
    assert_eq!(elf[TEXT_OFFSET], MOV64_R0_IMM);
    elf[TEXT_OFFSET..TEXT_OFFSET + JUMP_TO_SELF.len()].copy_from_slice(&JUMP_TO_SELF);

    let mut account = AccountSharedData::new(1_000_000_000, 0, &solana_sdk_ids::bpf_loader::id());
    account.set_data_from_slice(&elf);
    account.set_executable(true);
    account
}

struct TestBank {
    bank: Arc<Bank>,
    _bank_forks: Arc<RwLock<BankForks>>,
    payer: Keypair,
    program_id: Pubkey,
    vote_pubkey: Pubkey,
}

impl TestBank {
    fn new() -> Self {
        let mut genesis = create_genesis_config_with_leader(
            1_000_000_000_000_000,
            &Pubkey::new_unique(),
            1_000_000_000_000,
        );
        genesis.genesis_config.fee_rate_governor = FeeRateGovernor::new(5_000, 0);
        let program_id = Pubkey::new_unique();
        genesis
            .genesis_config
            .add_account(program_id, endless_loop_program());

        let (bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis.genesis_config);
        let bank =
            Bank::new_from_parent_with_bank_forks(&bank_forks, bank, SlotLeader::default(), 1);
        assert!(bank.feature_set.is_active(&enable_tx_v1::id()));
        Self {
            bank,
            _bank_forks: bank_forks,
            payer: genesis.mint_keypair,
            program_id,
            vote_pubkey: genesis.voting_keypair.pubkey(),
        }
    }

    /// Commit the transaction. Returns the compute units used and the fee paid.
    fn process(&self, message: VersionedMessage) -> (u64, u64) {
        let payer = self.payer.pubkey();
        let tx = VersionedTransaction::try_new(message, &[&self.payer]).unwrap();
        let pre_balance = self.bank.get_balance(&payer);
        let committed = self.bank.process_transaction_with_metadata(tx).unwrap();
        let paid = pre_balance - self.bank.get_balance(&payer);
        (committed.executed_units, paid)
    }

    fn loop_instruction(&self) -> Instruction {
        Instruction::new_with_bytes(self.program_id, &[], vec![])
    }

    fn vote_instruction(&self) -> Instruction {
        tower_sync(
            &self.vote_pubkey,
            &self.payer.pubkey(),
            TowerSync::from(vec![(1, 1)]),
        )
    }

    fn legacy(&self, instructions: &[Instruction]) -> VersionedMessage {
        VersionedMessage::Legacy(Message::new_with_blockhash(
            instructions,
            Some(&self.payer.pubkey()),
            &self.bank.last_blockhash(),
        ))
    }

    fn v0(&self, instructions: &[Instruction]) -> VersionedMessage {
        VersionedMessage::V0(
            v0::Message::try_compile(
                &self.payer.pubkey(),
                instructions,
                &[],
                self.bank.last_blockhash(),
            )
            .unwrap(),
        )
    }

    fn v1(&self, instructions: &[Instruction], compute_unit_limit: u32) -> VersionedMessage {
        VersionedMessage::V1(
            v1::Message::try_compile_with_config(
                &self.payer.pubkey(),
                instructions,
                self.bank.last_blockhash(),
                TransactionConfig::empty()
                    .with_loaded_accounts_data_size_limit(1_000_000)
                    .with_compute_unit_limit(compute_unit_limit),
            )
            .unwrap(),
        )
    }
}

#[test]
fn test_fee_follows_granted_compute_budget() {
    let test = TestBank::new();
    let set_limit = ComputeBudgetInstruction::set_compute_unit_limit;
    let looping = test.loop_instruction();

    let with_limit = [set_limit(MAX_LIMIT), looping.clone()];
    let max_fee = (1_400_000, 14_001_500);
    assert_eq!(test.process(test.legacy(&with_limit)), max_fee);
    assert_eq!(test.process(test.v0(&with_limit)), max_fee);

    // v1 takes the limit from the header.
    for (limit, fee) in [
        (MAX_LIMIT, 14_000_000),
        (200_000, 2_000_000),
        (50_000, 500_000),
    ] {
        assert_eq!(
            test.process(test.v1(std::slice::from_ref(&looping), limit)),
            (u64::from(limit), fee)
        );
    }

    // v1 ignores `SetComputeUnitLimit`, for the budget and for the fee.
    let ignored_limit = [set_limit(1), looping];
    assert_eq!(test.process(test.v1(&ignored_limit, MAX_LIMIT)), max_fee);
}

#[test]
fn test_v1_vote_pays_a_fee() {
    let test = TestBank::new();
    let vote = [test.vote_instruction()];
    assert_eq!(test.process(test.legacy(&vote)), (2_100, 0));
    assert_eq!(test.process(test.v0(&vote)), (2_100, 0));
    assert_eq!(test.process(test.v1(&vote, MAX_LIMIT)), (2_100, 21_000));
}
