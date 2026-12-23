#![cfg(feature = "agave-unstable-api")]
use {
    agave_feature_set::{
        FeatureSet, bls_pubkey_management_in_vote_account, charge_granted_compute_budget,
        enable_secp256r1_precompile, enforce_minimum_transaction_fee,
        require_vote_submission_for_fee_exemption, validate_fee_vote_transaction_instructions,
    },
    log::{debug, trace},
    solana_bincode::limited_deserialize,
    solana_borsh::v1::try_from_slice_unchecked,
    solana_builtins_default_costs::{
        BuiltinMigrationFeatureIndex, MAYBE_BUILTIN_KEY, get_builtin_migration_feature_index,
    },
    solana_compute_budget::compute_budget_limits::{
        DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT, MAX_COMPUTE_UNIT_LIMIT,
    },
    solana_compute_budget_instruction::instructions_processor::process_compute_budget_instructions,
    solana_compute_budget_interface::ComputeBudgetInstruction,
    solana_fee_structure::FeeDetails,
    solana_packet::PACKET_DATA_SIZE,
    solana_pubkey::Pubkey,
    solana_sdk_ids::{
        bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable, compute_budget, ed25519_program,
        loader_v4, secp256k1_program, stake, system_program, vote,
    },
    solana_svm_transaction::svm_message::SVMStaticMessage,
    solana_transaction::versioned::TransactionVersion,
    solana_vote_interface::instruction::VoteInstruction,
};

/// Multiplier applied to compute units to calculate base fee.
/// Base Fee = Compute Units × BASE_FEE_MULTIPLIER
pub const BASE_FEE_MULTIPLIER: u64 = 10;

/// Minimum base fee charged to any non-vote transaction once
/// `enforce_minimum_transaction_fee` is active.
///
/// Ensures a transaction that computes zero compute units (e.g. one with no
/// instructions, or only zero-cost precompile instructions) is still charged a
/// base fee. Set to the cost of the cheapest builtin instruction (system /
/// compute budget = 150 CU × 10 = 1500), so any transaction that already carries
/// at least one builtin instruction is unaffected.
pub const MINIMUM_BASE_FEE: u64 = 1_500;

/// Bools indicating the activation of features relevant
/// to the fee calculation.
// DEVELOPER NOTE:
// This struct may become empty at some point. It is preferable to keep it
// instead of removing, since fees will naturally be changed via feature-gates
// in the future. Keeping this struct will help keep things organized.
#[derive(Copy, Clone)]
pub struct FeeFeatures {
    pub enable_secp256r1_precompile: bool,
    pub validate_fee_vote_transaction_instructions: bool,
    /// When active, a non-vote transaction is charged at least
    /// [`MINIMUM_BASE_FEE`].
    pub enforce_minimum_transaction_fee: bool,
    /// When active, the vote fee exemption requires the single vote-program
    /// instruction to be a genuine vote submission (`is_simple_vote`), not just
    /// any vote-program instruction.
    pub require_vote_submission_for_fee_exemption: bool,
    /// When active, a transaction with at least one non-builtin instruction and
    /// no compute unit limit is priced at the default compute budget the runtime
    /// grants it, so the fee follows the same budget the runtime allocates. A
    /// transaction that sets a compute unit limit is already priced at it.
    pub charge_granted_compute_budget: bool,
    /// SIMD-0387 removes the vote program from builtin cost modeling. Once
    /// active, the runtime grants a vote-program instruction the BPF default
    /// budget instead of `MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT`, so
    /// `charge_granted_compute_budget` must price that larger grant. The vote
    /// program's own flat fee cost is pinned regardless (see
    /// `get_builtin_instruction_cost`), and fee-exempt votes are unaffected.
    pub bls_pubkey_management_in_vote_account: bool,
}

impl From<&FeatureSet> for FeeFeatures {
    fn from(feature_set: &FeatureSet) -> Self {
        Self {
            enable_secp256r1_precompile: feature_set.is_active(&enable_secp256r1_precompile::ID),
            validate_fee_vote_transaction_instructions: feature_set
                .is_active(&validate_fee_vote_transaction_instructions::ID),
            enforce_minimum_transaction_fee: feature_set
                .is_active(&enforce_minimum_transaction_fee::ID),
            require_vote_submission_for_fee_exemption: feature_set
                .is_active(&require_vote_submission_for_fee_exemption::ID),
            charge_granted_compute_budget: feature_set
                .is_active(&charge_granted_compute_budget::ID),
            bls_pubkey_management_in_vote_account: feature_set
                .is_active(&bls_pubkey_management_in_vote_account::ID),
        }
    }
}

/// Builtin program compute unit costs.
/// These values match DEFAULT_COMPUTE_UNITS from each program crate.
const BUILTIN_COSTS: &[(&Pubkey, u64)] = &[
    (&vote::ID, 2_100),
    (&stake::ID, 750),
    (&system_program::ID, 150),
    (&compute_budget::ID, 150),
    (&bpf_loader::ID, 570),
    (&bpf_loader_deprecated::ID, 1_140),
    (&bpf_loader_upgradeable::ID, 2_370),
    (&loader_v4::ID, 2_000),
    (&secp256k1_program::ID, 0),
    (&ed25519_program::ID, 0),
];

/// Look up the compute unit cost for a builtin program.
fn lookup_builtin_cost(program_id: &Pubkey) -> Option<u64> {
    BUILTIN_COSTS
        .iter()
        .find(|(id, _)| *id == program_id)
        .map(|(_, cost)| *cost)
}

/// Get the cost for a builtin instruction, or None if not a builtin or has migrated to BPF.
fn get_builtin_instruction_cost(program_id: &Pubkey) -> Option<u64> {
    // Quick filter using the first byte of the pubkey
    if !MAYBE_BUILTIN_KEY[program_id.as_ref()[0] as usize] {
        return None;
    }

    match get_builtin_migration_feature_index(program_id) {
        BuiltinMigrationFeatureIndex::NotBuiltin => None,
        BuiltinMigrationFeatureIndex::BuiltinNoMigrationFeature => lookup_builtin_cost(program_id),
        BuiltinMigrationFeatureIndex::BuiltinWithMigrationFeature(_) => {
            // The vote program moved here in agave v4.0 (SIMD-0387, keyed on
            // bls_pubkey_management_in_vote_account). X1 pins the vote program
            // to its builtin cost REGARDLESS of that gate: v3.1 priced every
            // fee-paying vote-program instruction at 2,100 CU, and migrating
            // the vote program to BPF must not silently reprice them to the
            // 200,000-CU BPF default (a consensus fee change). Any other
            // migrating builtin keeps X1's historical assume-migrated rule.
            if vote::check_id(program_id) {
                lookup_builtin_cost(program_id)
            } else {
                None
            }
        }
    }
}

/// Check if a transaction is a simple vote transaction (vote transactions are fee-exempt).
///
/// When `validate_instructions` is false (legacy behavior), this checks whether the
/// vote program appears in the account keys.
///
/// When `validate_instructions` is true, this mirrors the logic of
/// `is_simple_vote_transaction_impl`: the transaction must have fewer than 3 signatures,
/// no address lookup tables (i.e. legacy message), and exactly one instruction targeting
/// the vote program.
///
/// When `require_submission_opcode` is additionally true, that single vote-program
/// instruction must also decode to a genuine vote submission
/// (`VoteInstruction::is_simple_vote`), so administrative vote-program instructions
/// such as `Withdraw`, `Authorize`, `UpdateCommission` and `InitializeAccount` are
/// charged like any other transaction.
fn is_vote_transaction(
    message: &impl SVMStaticMessage,
    validate_instructions: bool,
    require_submission_opcode: bool,
) -> bool {
    if !validate_instructions {
        // Dead on live X1: `validate_fee_vote_transaction_instructions` is
        // active on both chains. Static keys match the legacy `account_keys()`
        // check for every legacy message (lookups don't exist there).
        return message
            .static_account_keys()
            .iter()
            .any(|key| key == &vote::ID);
    }

    // Mirror is_simple_vote_transaction_impl:
    // 1. has 1 or 2 signatures
    // 2. is legacy message (no address lookup tables)
    // 3. has exactly one instruction which must target the vote program
    if message.num_transaction_signatures() >= 3 {
        return false;
    }
    if message.num_lookup_tables() > 0 {
        return false;
    }
    // A v1 transaction is never a simple vote. No gate of its own: v1 is
    // rejected before fees until `enable_tx_v1` is active.
    if is_v1(message) {
        return false;
    }

    let mut instructions = message.program_instructions_iter();
    let Some((program_id, instruction)) = instructions.next() else {
        // Zero instructions: not a vote transaction.
        return false;
    };
    if instructions.next().is_some() {
        // More than one instruction: not a simple vote transaction.
        return false;
    }
    if program_id != &vote::ID {
        return false;
    }

    if !require_submission_opcode {
        return true;
    }

    // Only a genuine vote submission (Vote / VoteSwitch / TowerSync / ...) qualifies
    // for the fee exemption; administrative vote-program instructions do not.
    limited_deserialize::<VoteInstruction>(instruction.data, PACKET_DATA_SIZE as u64)
        .map(|vote_instruction| vote_instruction.is_simple_vote())
        .unwrap_or(false)
}

/// Returns true if `message` receives the vote fee exemption (fee = 0) under the
/// given `fee_features`.
///
/// This is the same decision `calculate_fee_details` uses to zero a vote
/// transaction's fee. It is exposed so the banking stage can tell whether a
/// transaction is riding the vote fee exemption versus paying a normal fee.
pub fn is_vote_fee_exempt(message: &impl SVMStaticMessage, fee_features: FeeFeatures) -> bool {
    is_vote_transaction(
        message,
        fee_features.validate_fee_vote_transaction_instructions,
        fee_features.require_vote_submission_for_fee_exemption,
    )
}

fn is_v1(message: &impl SVMStaticMessage) -> bool {
    message.version() == TransactionVersion::Number(1)
}

/// Check if an instruction sets a custom compute unit limit.
fn is_set_compute_unit_limit(program_id: &Pubkey, data: &[u8]) -> bool {
    if compute_budget::check_id(program_id) {
        matches!(
            try_from_slice_unchecked::<ComputeBudgetInstruction>(data),
            Ok(ComputeBudgetInstruction::SetComputeUnitLimit(_))
        )
    } else {
        false
    }
}

/// Compute budget the runtime grants per builtin instruction when a transaction
/// sets no compute unit limit (`MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT` in
/// `solana-program-runtime`, which this crate does not depend on).
const MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT: u64 = 3_000;

/// Calculate the total compute units for a transaction.
///
/// Builtin instructions are priced from the flat builtin table. Non-builtin
/// instructions are priced at the BPF default, or at the requested limit when the
/// transaction sets one.
///
/// With `charge_granted_compute_budget`, a transaction with any non-builtin
/// instruction and no requested limit is priced at the default limit the runtime
/// grants: `MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT` per builtin plus the BPF
/// default per non-builtin, capped at `MAX_COMPUTE_UNIT_LIMIT`, the same default
/// the runtime computes. Builtin-only transactions keep the flat price, since
/// builtins do not use the extra budget.
///
/// That default grant is computed from this crate's own builtin classification
/// and the bank's real migration state, not `process_compute_budget_instructions`
/// with an all-enabled feature set. The vote program is the only migrating
/// builtin: the runtime grants a vote-program instruction 3,000 CU until SIMD-0387
/// (`bls_pubkey_management_in_vote_account`) activates and the BPF default after.
/// The fee follows the same gate.
///
/// A v1 transaction takes its limit from the message header and ignores
/// `SetComputeUnitLimit`, so it is priced at `compute_unit_limit`, the limit the
/// runtime grants.
fn get_transaction_cost(
    message: &impl SVMStaticMessage,
    compute_unit_limit: u32,
    fee_features: &FeeFeatures,
) -> u64 {
    // Use all features enabled for compute budget processing
    let feature_set = FeatureSet::all_enabled();

    let mut builtin_costs = 0u64;
    let mut builtin_allocation = 0u64;
    let mut bpf_costs = 0u64;
    let mut has_custom_compute_limit = false;

    for (program_id, instruction) in message.program_instructions_iter() {
        if let Some(cost) = get_builtin_instruction_cost(program_id) {
            builtin_costs = builtin_costs.saturating_add(cost);
            let allocation = if fee_features.bls_pubkey_management_in_vote_account
                && vote::check_id(program_id)
            {
                u64::from(DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT)
            } else {
                MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT
            };
            builtin_allocation = builtin_allocation.saturating_add(allocation);
            trace!("Builtin {program_id:?}: {cost} CU (total: {builtin_costs})");
        } else {
            bpf_costs = bpf_costs
                .saturating_add(DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT.into())
                .min(MAX_COMPUTE_UNIT_LIMIT.into());
            trace!("BPF {program_id:?}: assumed {bpf_costs} CU");
        }

        if is_set_compute_unit_limit(program_id, instruction.data) {
            has_custom_compute_limit = true;
        }
    }

    // Override BPF costs if a custom compute unit limit was set
    if bpf_costs > 0 && is_v1(message) {
        bpf_costs = u64::from(compute_unit_limit);
        trace!("v1 header compute limit: {bpf_costs} CU");
    } else if bpf_costs > 0
        && has_custom_compute_limit
        && let Ok(limits) =
            process_compute_budget_instructions(message.program_instructions_iter(), &feature_set)
    {
        bpf_costs = u64::from(limits.compute_unit_limit);
        trace!("Custom compute limit: {bpf_costs} CU");
    } else if bpf_costs > 0 && fee_features.charge_granted_compute_budget {
        bpf_costs = bpf_costs
            .saturating_add(builtin_allocation)
            .min(MAX_COMPUTE_UNIT_LIMIT.into());
        trace!("Granted default compute limit: {bpf_costs} CU");
    }

    let total = builtin_costs.saturating_add(bpf_costs);
    trace!("Total cost: {total} (builtin: {builtin_costs}, bpf: {bpf_costs})");
    total
}

/// Calculate fee for a transaction message.
///
/// The fee is calculated as:
/// - Base fee = compute_units × BASE_FEE_MULTIPLIER
/// - Total fee = base_fee + prioritization_fee
///
/// `compute_unit_limit` is the limit from the transaction configuration. Only v1
/// uses it: a v1 limit is in the header, which `SVMStaticMessage` does not show.
///
/// Vote transactions are exempt from fees.
pub fn calculate_fee(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    compute_unit_limit: u32,
    fee_features: FeeFeatures,
) -> u64 {
    calculate_fee_details(
        message,
        lamports_per_signature,
        prioritization_fee,
        compute_unit_limit,
        fee_features,
    )
    .total_fee()
}

/// Calculate detailed fee breakdown for a transaction message.
///
/// Returns `FeeDetails` containing the base fee and prioritization fee.
/// Vote transactions return zero fees.
pub fn calculate_fee_details(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    compute_unit_limit: u32,
    fee_features: FeeFeatures,
) -> FeeDetails {
    // A zero fee rate means a fee-less bank. Upstream used to signal this via a
    // `zero_fees_for_test` argument that the bank computed as
    // `lamports_per_signature == 0`; v4.1.2 removed that argument, and upstream
    // no longer needs it because its fee is `signature_count * lamports_per_signature`,
    // which is already 0 in that case. X1's fee is compute-unit based and ignores
    // lamports_per_signature, so without this check a fee-less bank would start
    // charging CU x 10. Derive the same condition from the rate itself.
    if lamports_per_signature == 0 {
        return FeeDetails::default();
    }

    if is_vote_transaction(
        message,
        fee_features.validate_fee_vote_transaction_instructions,
        fee_features.require_vote_submission_for_fee_exemption,
    ) {
        debug!("Vote transaction detected, fee = 0");
        return FeeDetails::default();
    }

    let compute_units = get_transaction_cost(message, compute_unit_limit, &fee_features);
    let mut base_fee = compute_units.saturating_mul(BASE_FEE_MULTIPLIER);
    if fee_features.enforce_minimum_transaction_fee {
        // Apply the minimum base fee so a transaction computing zero compute
        // units is still charged.
        base_fee = base_fee.max(MINIMUM_BASE_FEE);
    }
    let fee_details = FeeDetails::new(base_fee, prioritization_fee);

    debug!(
        "Fee: {} (base: {}, priority: {}, CU: {})",
        fee_details.total_fee(),
        base_fee,
        prioritization_fee,
        compute_units
    );

    fee_details
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_reserved_account_keys::ReservedAccountKeys,
        solana_compute_budget_interface::ComputeBudgetInstruction,
        solana_hash::Hash,
        solana_instruction::Instruction,
        solana_keypair::Keypair,
        solana_message::{
            Message, SanitizedMessage, SanitizedVersionedMessage, SimpleAddressLoader,
            VersionedMessage, v1,
        },
        solana_native_token::LAMPORTS_PER_SOL,
        solana_signer::Signer,
        solana_system_interface::instruction as system_instruction,
        solana_vote_interface::{instruction as vote_instruction, state::Vote},
        spl_memo_interface::instruction::build_memo,
        test_case::test_case,
    };

    const MICRO_LAMPORTS_PER_LAMPORT: u64 = 1_000_000;

    fn sol_to_lamports(sol: f64) -> u64 {
        (sol * LAMPORTS_PER_SOL as f64) as u64
    }

    fn new_sanitized_message(message: Message) -> SanitizedMessage {
        SanitizedMessage::try_from_legacy_message(message, &ReservedAccountKeys::empty_key_set())
            .unwrap()
    }

    fn get_prioritization_fee(compute_unit_limit: u64, compute_unit_price: u64) -> u64 {
        let micro_lamport_fee =
            (compute_unit_price as u128).saturating_mul(compute_unit_limit as u128);
        micro_lamport_fee
            .saturating_add(MICRO_LAMPORTS_PER_LAMPORT.saturating_sub(1) as u128)
            .checked_div(MICRO_LAMPORTS_PER_LAMPORT as u128)
            .and_then(|fee| u64::try_from(fee).ok())
            .unwrap_or(u64::MAX)
    }

    #[test]
    fn test_calculate_fee_simple_transfer() {
        let sender = Keypair::new();
        let receiver = Keypair::new();

        let message = new_sanitized_message(Message::new(
            &[system_instruction::transfer(
                &sender.pubkey(),
                &receiver.pubkey(),
                sol_to_lamports(1.0),
            )],
            Some(&sender.pubkey()),
        ));

        // System transfer = 150 CU × 10 = 1500
        let fee = calculate_fee(&message, 5000, 0, 0, (&FeatureSet::all_enabled()).into());
        assert_eq!(fee, 1500);
    }

    #[test_case(300, 1_000_000, 4800; "cu_limit 300, price 1M")]
    #[test_case(300, 10_000_000, 7500; "cu_limit 300, price 10M")]
    #[test_case(0, 0, 4500; "zero limit and price")]
    #[test_case(0, 1, 4500; "zero limit, price 1")]
    #[test_case(999_999, 1, 4501; "limit just under 1 lamport")]
    #[test_case(1_000_000, 1, 4501; "limit exactly 1 lamport")]
    #[test_case(1_000_001, 1, 4502; "limit just over 1 lamport")]
    #[test_case(1_000_000, 1_000_000, 1004500; "1M limit, 1M price")]
    #[test_case(1_000_000, 2_000_000, 2004500; "1M limit, 2M price")]
    #[test_case(u32::MAX, 1, 8795; "max limit, price 1")]
    #[test_case(u32::MAX, u64::MAX, u64::MAX; "max limit and price")]
    #[test_case(u32::MAX, 1_000_000, 4294971795; "max limit, 1M price")]
    #[test_case(1_000_000, u64::MAX, u64::MAX; "1M limit, max price")]
    #[test_case(100_000, 10_000_000, 1004500; "100K limit, 10M price")]
    #[test_case(1_400_000, 1_000_000, 1404500; "1.4M limit, 1M price")]
    #[test_case(1_400_000, u64::MAX, u64::MAX; "1.4M limit, max price")]
    fn test_calculate_fee_with_priority(
        compute_unit_limit: u32,
        compute_unit_price: u64,
        expected: u64,
    ) {
        agave_logger::setup();
        let sender = Keypair::new();
        let receiver = Keypair::new();

        let message = new_sanitized_message(Message::new(
            &[
                ComputeBudgetInstruction::set_compute_unit_limit(compute_unit_limit),
                ComputeBudgetInstruction::set_compute_unit_price(compute_unit_price),
                system_instruction::transfer(
                    &sender.pubkey(),
                    &receiver.pubkey(),
                    sol_to_lamports(1.0),
                ),
            ],
            Some(&sender.pubkey()),
        ));

        let prioritization_fee =
            get_prioritization_fee(compute_unit_limit.into(), compute_unit_price);
        let fee = calculate_fee(
            &message,
            5000,
            prioritization_fee,
            0,
            (&FeatureSet::all_enabled()).into(),
        );
        assert_eq!(fee, expected);
    }

    #[test]
    fn test_calculate_fee_with_bpf_memo() {
        // BPF memo without compute limit uses default 200K CU
        agave_logger::setup();
        let sender = Keypair::new();
        let receiver = Keypair::new();

        let message = new_sanitized_message(Message::new(
            &[
                system_instruction::transfer(
                    &sender.pubkey(),
                    &receiver.pubkey(),
                    sol_to_lamports(1.0),
                ),
                build_memo(&spl_memo_interface::v3::id(), b"Test memo", &[]),
            ],
            Some(&sender.pubkey()),
        ));

        // Gate off: System (150) + BPF memo (200,000) = 200,150 × 10 = 2,001,500
        let fee = calculate_fee(&message, 5000, 0, 0, fee_features_granted(false));
        assert_eq!(fee, 2001500);

        // Gate on: the memo can also spend the 3,000 CU the system instruction
        // grants, so System (150) + granted (3,000 + 200,000) = 203,150 × 10.
        let fee = calculate_fee(&message, 5000, 0, 0, fee_features_granted(true));
        assert_eq!(fee, 2031500);
        assert_eq!(
            fee,
            calculate_fee(&message, 5000, 0, 0, (&FeatureSet::all_enabled()).into())
        );
    }

    #[test_case(20_003, 1_000_000, 224533; "20K limit, 1M price")]
    #[test_case(20_003, 10_000_000, 404560; "20K limit, 10M price")]
    #[test_case(100_000, 1_000_000, 1104500; "100K limit, 1M price")]
    #[test_case(400_000, 1_000_000, 4404500; "400K limit, 1M price")]
    #[test_case(400_000, 0, 4004500; "400K limit, zero price")]
    #[test_case(1_400_000, 0, 14004500; "1.4M limit, zero price")]
    #[test_case(1_401_000, 0, 14004500; "1.401M limit, zero price")]
    #[test_case(1_401_000, 1_000_000, 15405500; "1.401M limit, 1M price")]
    fn test_calculate_fee_bpf_memo_with_compute_limits(
        compute_unit_limit: u32,
        compute_unit_price: u64,
        expected: u64,
    ) {
        agave_logger::setup();
        let sender = Keypair::new();
        let receiver = Keypair::new();

        let message = new_sanitized_message(Message::new(
            &[
                ComputeBudgetInstruction::set_compute_unit_limit(compute_unit_limit),
                ComputeBudgetInstruction::set_compute_unit_price(compute_unit_price),
                system_instruction::transfer(
                    &sender.pubkey(),
                    &receiver.pubkey(),
                    sol_to_lamports(1.0),
                ),
                build_memo(&spl_memo_interface::v3::id(), b"Test memo", &[]),
            ],
            Some(&sender.pubkey()),
        ));

        let prioritization_fee =
            get_prioritization_fee(compute_unit_limit.into(), compute_unit_price);
        let fee = calculate_fee(
            &message,
            5000,
            prioritization_fee,
            0,
            (&FeatureSet::all_enabled()).into(),
        );
        assert_eq!(fee, expected);
    }

    /// Helper to build FeeFeatures with the vote validation feature set as specified.
    /// The minimum-fee-floor and vote-submission-opcode gates default to off so the
    /// existing vote-exemption assertions exercise the currently-active mainnet behavior.
    fn fee_features_with_vote_validation(enabled: bool) -> FeeFeatures {
        FeeFeatures {
            enable_secp256r1_precompile: true,
            validate_fee_vote_transaction_instructions: enabled,
            enforce_minimum_transaction_fee: false,
            require_vote_submission_for_fee_exemption: false,
            charge_granted_compute_budget: false,
            bls_pubkey_management_in_vote_account: false,
        }
    }

    #[test]
    fn test_real_vote_transaction_is_fee_exempt() {
        // A genuine vote transaction should be fee-exempt regardless of feature gate.
        let vote_account = Keypair::new();
        let authorized_voter = Keypair::new();

        let vote = Vote::new(vec![1, 2, 3], Hash::default());
        let ix = vote_instruction::vote(&vote_account.pubkey(), &authorized_voter.pubkey(), vote);

        let message = new_sanitized_message(Message::new(&[ix], Some(&authorized_voter.pubkey())));

        // Fee-exempt with feature OFF (legacy behavior)
        let fee = calculate_fee(
            &message,
            5000,
            0,
            0,
            fee_features_with_vote_validation(false),
        );
        assert_eq!(fee, 0, "real vote tx should be fee-exempt with feature off");

        // Fee-exempt with feature ON (new behavior)
        let fee = calculate_fee(
            &message,
            5000,
            0,
            0,
            fee_features_with_vote_validation(true),
        );
        assert_eq!(fee, 0, "real vote tx should be fee-exempt with feature on");
    }

    #[test]
    fn test_vote_in_accounts_exempt_without_feature() {
        // Legacy behavior: vote program in account keys triggers fee exemption.
        let sender = Keypair::new();
        let receiver = Keypair::new();

        let mut transfer_ix = system_instruction::transfer(
            &sender.pubkey(),
            &receiver.pubkey(),
            sol_to_lamports(1.0),
        );
        transfer_ix
            .accounts
            .push(solana_instruction::AccountMeta::new_readonly(
                vote::ID,
                false,
            ));

        let message = new_sanitized_message(Message::new(&[transfer_ix], Some(&sender.pubkey())));

        let fee = calculate_fee(
            &message,
            5000,
            0,
            0,
            fee_features_with_vote_validation(false),
        );
        assert_eq!(
            fee, 0,
            "legacy behavior exempts tx with vote program in accounts"
        );
    }

    #[test]
    fn test_vote_in_accounts_charges_fee_with_feature() {
        // With instruction validation enabled, vote program in accounts alone
        // does not qualify for fee exemption.
        let sender = Keypair::new();
        let receiver = Keypair::new();

        let mut transfer_ix = system_instruction::transfer(
            &sender.pubkey(),
            &receiver.pubkey(),
            sol_to_lamports(1.0),
        );
        transfer_ix
            .accounts
            .push(solana_instruction::AccountMeta::new_readonly(
                vote::ID,
                false,
            ));

        let message = new_sanitized_message(Message::new(&[transfer_ix], Some(&sender.pubkey())));

        let fee = calculate_fee(
            &message,
            5000,
            0,
            0,
            fee_features_with_vote_validation(true),
        );
        assert_ne!(
            fee, 0,
            "instruction validation should require actual vote instruction"
        );
    }

    #[test]
    fn test_transfer_with_no_vote_charges_fee() {
        // Basic sanity check: a plain transfer is never fee-exempt.
        let sender = Keypair::new();
        let receiver = Keypair::new();

        let message = new_sanitized_message(Message::new(
            &[system_instruction::transfer(
                &sender.pubkey(),
                &receiver.pubkey(),
                sol_to_lamports(1.0),
            )],
            Some(&sender.pubkey()),
        ));

        let fee = calculate_fee(
            &message,
            5000,
            0,
            0,
            fee_features_with_vote_validation(true),
        );
        assert_ne!(fee, 0);
    }

    #[test]
    fn test_vote_with_extra_instruction_not_exempt_with_feature() {
        // A transaction with a vote instruction AND a system transfer should NOT be
        // fee-exempt under the new behavior (is_simple_vote requires exactly 1 instruction).
        let vote_account = Keypair::new();
        let authorized_voter = Keypair::new();
        let receiver = Keypair::new();

        let vote = Vote::new(vec![1], Hash::default());
        let vote_ix =
            vote_instruction::vote(&vote_account.pubkey(), &authorized_voter.pubkey(), vote);
        let transfer_ix = system_instruction::transfer(
            &authorized_voter.pubkey(),
            &receiver.pubkey(),
            sol_to_lamports(0.1),
        );

        let message = new_sanitized_message(Message::new(
            &[vote_ix, transfer_ix],
            Some(&authorized_voter.pubkey()),
        ));

        // With feature ON: multi-instruction tx is not a simple vote
        let fee = calculate_fee(
            &message,
            5000,
            0,
            0,
            fee_features_with_vote_validation(true),
        );
        assert_ne!(fee, 0, "vote + transfer should not be fee-exempt");
    }

    #[test]
    fn test_is_vote_transaction_legacy_checks_accounts() {
        let sender = Keypair::new();
        let receiver = Keypair::new();

        // Transfer without vote program in accounts
        let message = new_sanitized_message(Message::new(
            &[system_instruction::transfer(
                &sender.pubkey(),
                &receiver.pubkey(),
                sol_to_lamports(1.0),
            )],
            Some(&sender.pubkey()),
        ));
        assert!(!is_vote_transaction(&message, false, false));

        // Transfer with vote program in accounts
        let mut ix = system_instruction::transfer(
            &sender.pubkey(),
            &receiver.pubkey(),
            sol_to_lamports(1.0),
        );
        ix.accounts
            .push(solana_instruction::AccountMeta::new_readonly(
                vote::ID,
                false,
            ));
        let message = new_sanitized_message(Message::new(&[ix], Some(&sender.pubkey())));
        assert!(is_vote_transaction(&message, false, false));
    }

    #[test]
    fn test_is_vote_transaction_validated_checks_instructions() {
        let sender = Keypair::new();
        let receiver = Keypair::new();

        // Non-vote instruction with vote program in accounts — not a vote tx
        let mut ix = system_instruction::transfer(
            &sender.pubkey(),
            &receiver.pubkey(),
            sol_to_lamports(1.0),
        );
        ix.accounts
            .push(solana_instruction::AccountMeta::new_readonly(
                vote::ID,
                false,
            ));
        let message = new_sanitized_message(Message::new(&[ix], Some(&sender.pubkey())));
        assert!(!is_vote_transaction(&message, true, false));

        // Real vote instruction
        let vote_account = Keypair::new();
        let authorized_voter = Keypair::new();
        let vote = Vote::new(vec![1], Hash::default());
        let vote_ix =
            vote_instruction::vote(&vote_account.pubkey(), &authorized_voter.pubkey(), vote);
        let message =
            new_sanitized_message(Message::new(&[vote_ix], Some(&authorized_voter.pubkey())));
        assert!(is_vote_transaction(&message, true, false));
    }

    /// Build FeeFeatures with all four fee gates explicitly specified.
    fn fee_features(
        validate_instructions: bool,
        minimum_fee: bool,
        require_submission: bool,
    ) -> FeeFeatures {
        FeeFeatures {
            enable_secp256r1_precompile: true,
            validate_fee_vote_transaction_instructions: validate_instructions,
            enforce_minimum_transaction_fee: minimum_fee,
            require_vote_submission_for_fee_exemption: require_submission,
            charge_granted_compute_budget: false,
            bls_pubkey_management_in_vote_account: false,
        }
    }

    #[test]
    fn test_minimum_base_fee_floor_zero_instruction_tx() {
        // A zero-instruction transaction computes 0 CU.
        let payer = Keypair::new();
        let message = new_sanitized_message(Message::new(&[], Some(&payer.pubkey())));

        // Without the floor gate the transaction is free.
        let fee = calculate_fee(&message, 5000, 0, 0, fee_features(true, false, false));
        assert_eq!(fee, 0, "zero-instruction tx is free without the floor gate");

        // With the floor gate it is charged the minimum base fee.
        let fee = calculate_fee(&message, 5000, 0, 0, fee_features(true, true, false));
        assert_eq!(
            fee, MINIMUM_BASE_FEE,
            "zero-instruction tx must pay the minimum base fee under the floor gate"
        );
    }

    #[test]
    fn test_minimum_base_fee_floor_does_not_change_real_transfers() {
        // A normal transfer already costs 150 CU × 10 = 1500 == MINIMUM_BASE_FEE,
        // so the floor must leave it (and anything larger) unchanged.
        let sender = Keypair::new();
        let receiver = Keypair::new();
        let message = new_sanitized_message(Message::new(
            &[system_instruction::transfer(
                &sender.pubkey(),
                &receiver.pubkey(),
                sol_to_lamports(1.0),
            )],
            Some(&sender.pubkey()),
        ));

        let without_floor = calculate_fee(&message, 5000, 0, 0, fee_features(true, false, false));
        let with_floor = calculate_fee(&message, 5000, 0, 0, fee_features(true, true, false));
        assert_eq!(without_floor, 1500);
        assert_eq!(with_floor, 1500, "floor must not change a normal transfer");
    }

    #[test]
    fn test_minimum_base_fee_floor_charges_precompile_only_tx() {
        // A transaction whose only instruction is a zero-cost precompile (ed25519 /
        // secp256k1) also computes 0 CU and would otherwise be free.
        let payer = Keypair::new();
        let ix = solana_instruction::Instruction::new_with_bytes(
            solana_sdk_ids::ed25519_program::ID,
            &[],
            vec![],
        );
        let message = new_sanitized_message(Message::new(&[ix], Some(&payer.pubkey())));

        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, false, false)),
            0,
            "precompile-only tx is free without the floor gate"
        );
        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, true, false)),
            MINIMUM_BASE_FEE,
            "precompile-only tx must pay the minimum base fee under the floor gate"
        );
    }

    #[test]
    fn test_vote_withdraw_not_fee_exempt_with_opcode_gate() {
        // A Vote::Withdraw is a single vote-program instruction, so without the
        // opcode gate it qualifies for the simple-vote fee exemption.
        let vote_account = Keypair::new();
        let withdraw_authority = Keypair::new();
        let recipient = Keypair::new();
        let ix = vote_instruction::withdraw(
            &vote_account.pubkey(),
            &withdraw_authority.pubkey(),
            100,
            &recipient.pubkey(),
        );
        let message =
            new_sanitized_message(Message::new(&[ix], Some(&withdraw_authority.pubkey())));

        // Opcode gate off: a single vote-program instruction is fee-exempt.
        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, true, false)),
            0,
            "withdraw is fee-exempt without the opcode gate"
        );

        // Opcode gate ON: withdraw must pay the vote-program builtin fee (2100 CU × 10).
        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, true, true)),
            21_000,
            "withdraw must pay a fee once the opcode gate is active"
        );
    }

    #[test]
    fn test_vote_authorize_not_fee_exempt_with_opcode_gate() {
        // Authorize is another administrative vote-program instruction.
        use solana_vote_interface::state::VoteAuthorize;
        let vote_account = Keypair::new();
        let current_authority = Keypair::new();
        let new_authority = Keypair::new();
        let ix = vote_instruction::authorize(
            &vote_account.pubkey(),
            &current_authority.pubkey(),
            &new_authority.pubkey(),
            VoteAuthorize::Voter,
        );
        let message = new_sanitized_message(Message::new(&[ix], Some(&current_authority.pubkey())));

        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, true, false)),
            0,
            "authorize is fee-exempt without the opcode gate"
        );
        assert_ne!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, true, true)),
            0,
            "authorize must pay a fee once the opcode gate is active"
        );
    }

    #[test]
    fn test_real_vote_submission_stays_fee_exempt_with_all_gates() {
        // The core requirement: a genuine vote submission stays free even with the
        // floor gate AND the opcode gate active.
        let vote_account = Keypair::new();
        let authorized_voter = Keypair::new();
        let vote = Vote::new(vec![1, 2, 3], Hash::default());
        let ix = vote_instruction::vote(&vote_account.pubkey(), &authorized_voter.pubkey(), vote);
        let message = new_sanitized_message(Message::new(&[ix], Some(&authorized_voter.pubkey())));

        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, true, true)),
            0,
            "a real vote submission must remain fee-exempt with all gates active"
        );
    }

    #[test]
    fn test_vote_program_fee_pinned_to_builtin_cost() {
        // Regression for the SIMD-0387 fork vector: the vote program moved to
        // MIGRATING_BUILTINS_COSTS in agave v4.0, and X1's historical
        // assume-migrated rule would reprice a fee-paying vote-program
        // instruction from the builtin 2,100 CU (fee 21,000) to the BPF
        // default 200,000 CU (fee 2,000,000). X1 pins the vote program to its
        // builtin cost regardless of any feature set, so v3.1 fees are
        // preserved byte-for-byte.
        let vote_account = Keypair::new();
        let withdraw_authority = Keypair::new();
        let recipient = Keypair::new();
        let ix = vote_instruction::withdraw(
            &vote_account.pubkey(),
            &withdraw_authority.pubkey(),
            100,
            &recipient.pubkey(),
        );
        let message =
            new_sanitized_message(Message::new(&[ix], Some(&withdraw_authority.pubkey())));

        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, true, true)),
            21_000,
            "vote program must be priced as a builtin"
        );
        // The pin must hold even when every gate is active (all-enabled
        // feature sets are common in tests and must not reprice votes).
        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, (&FeatureSet::all_enabled()).into()),
            21_000,
            "vote fee pin must be independent of the feature set"
        );
    }

    #[test]
    fn test_tower_sync_stays_fee_exempt_with_opcode_gate() {
        // TowerSync is the modern preferred vote-submission opcode.
        use solana_vote_interface::state::TowerSync;
        let vote_account = Keypair::new();
        let authorized_voter = Keypair::new();
        let ix = vote_instruction::tower_sync(
            &vote_account.pubkey(),
            &authorized_voter.pubkey(),
            TowerSync::default(),
        );
        let message = new_sanitized_message(Message::new(&[ix], Some(&authorized_voter.pubkey())));

        assert_eq!(
            calculate_fee(&message, 5000, 0, 0, fee_features(true, true, true)),
            0,
            "TowerSync must remain fee-exempt with the opcode gate active"
        );
    }

    // charge_granted_compute_budget: the fee follows the default granted budget.

    const BUILTIN_ALLOCATION: u64 = MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT;

    /// Feature set the runtime grants the budget under: every gate on, with the
    /// vote program's SIMD-0387 eviction matching `fee_features`. The eviction is
    /// inactive on X1 mainnet and testnet today, so the tests must not default to
    /// the all-enabled set, which would hide a fee that ignores the gate.
    fn runtime_feature_set(fee_features: &FeeFeatures) -> FeatureSet {
        let mut feature_set = FeatureSet::all_enabled();
        if !fee_features.bls_pubkey_management_in_vote_account {
            feature_set.deactivate(&agave_feature_set::bls_pubkey_management_in_vote_account::id());
        }
        feature_set
    }

    /// Live X1 fee gates, with `charge_granted_compute_budget` as given.
    fn fee_features_granted(charge_granted_compute_budget: bool) -> FeeFeatures {
        FeeFeatures {
            charge_granted_compute_budget,
            ..fee_features(true, true, true)
        }
    }

    /// A minimal ed25519 precompile instruction (a builtin with a flat cost).
    fn precompile_instruction() -> Instruction {
        Instruction::new_with_bytes(solana_sdk_ids::ed25519_program::ID, &[0, 0], vec![])
    }

    fn memo() -> Instruction {
        build_memo(&spl_memo_interface::v3::id(), b"memo", &[])
    }

    /// Fee and the compute budget the runtime grants for the same message.
    fn fee_and_granted(
        instructions: &[Instruction],
        payer: &Pubkey,
        fee_features: FeeFeatures,
    ) -> (u64, u64) {
        let message = new_sanitized_message(Message::new(instructions, Some(payer)));
        let fee = calculate_fee(&message, 5000, 0, 0, fee_features);
        let granted = process_compute_budget_instructions(
            SVMStaticMessage::program_instructions_iter(&message),
            &runtime_feature_set(&fee_features),
        )
        .unwrap()
        .compute_unit_limit;
        (fee, u64::from(granted))
    }

    #[test]
    fn test_precompile_and_bpf_fee_follows_granted_budget() {
        let payer = Keypair::new().pubkey();
        let mut instructions: Vec<_> = (0..4).map(|_| precompile_instruction()).collect();
        instructions.push(memo());
        let granted_expected = 4 * BUILTIN_ALLOCATION + 200_000;

        // Gate off: the fee prices the memo at the BPF default.
        let (fee, granted) = fee_and_granted(&instructions, &payer, fee_features_granted(false));
        assert_eq!(granted, granted_expected);
        assert_eq!(fee, 2_000_000);

        // Gate on: the fee follows the default granted budget.
        let (fee, granted) = fee_and_granted(&instructions, &payer, fee_features_granted(true));
        assert_eq!(granted, granted_expected);
        assert_eq!(fee, granted_expected * BASE_FEE_MULTIPLIER);
    }

    #[test]
    fn test_system_transfers_and_bpf_fee_follows_granted_budget() {
        let sender = Keypair::new();
        let receiver = Keypair::new().pubkey();
        let mut instructions: Vec<_> = (0..40)
            .map(|_| system_instruction::transfer(&sender.pubkey(), &receiver, 1))
            .collect();
        instructions.push(memo());

        let (fee, granted) =
            fee_and_granted(&instructions, &sender.pubkey(), fee_features_granted(false));
        assert_eq!(granted, 40 * BUILTIN_ALLOCATION + 200_000);
        assert_eq!(fee, (40 * 150 + 200_000) * BASE_FEE_MULTIPLIER);

        // Gate on: each transfer's flat 150 CU plus the granted budget.
        let (fee, granted) =
            fee_and_granted(&instructions, &sender.pubkey(), fee_features_granted(true));
        assert_eq!(fee, (40 * 150 + granted) * BASE_FEE_MULTIPLIER);
    }

    #[test]
    fn test_charge_granted_budget_leaves_builtin_only_and_explicit_limits_unchanged() {
        let sender = Keypair::new();
        let receiver = Keypair::new().pubkey();
        let shapes: Vec<Vec<Instruction>> = vec![
            // Builtin-only: builtins cannot spend the extra budget.
            vec![system_instruction::transfer(&sender.pubkey(), &receiver, 1)],
            (0..4).map(|_| precompile_instruction()).collect(),
            (0..10)
                .map(|_| system_instruction::transfer(&sender.pubkey(), &receiver, 1))
                .collect(),
            // An explicit limit is already priced at the granted budget.
            vec![
                ComputeBudgetInstruction::set_compute_unit_limit(212_000),
                memo(),
            ],
            vec![
                ComputeBudgetInstruction::set_compute_unit_limit(5_000),
                ComputeBudgetInstruction::set_compute_unit_price(1),
                system_instruction::transfer(&sender.pubkey(), &receiver, 1),
                memo(),
            ],
        ];
        for instructions in shapes {
            let (off, _) =
                fee_and_granted(&instructions, &sender.pubkey(), fee_features_granted(false));
            let (on, _) =
                fee_and_granted(&instructions, &sender.pubkey(), fee_features_granted(true));
            assert_eq!(off, on, "{} instructions", instructions.len());
        }
    }

    #[test]
    fn test_fee_covers_granted_budget_with_bpf_instruction() {
        let sender = Keypair::new();
        let receiver = Keypair::new().pubkey();
        let shapes: Vec<Vec<Instruction>> = vec![
            vec![memo()],
            vec![memo(), memo(), memo()],
            vec![
                ComputeBudgetInstruction::set_compute_unit_price(1),
                system_instruction::transfer(&sender.pubkey(), &receiver, 1),
                memo(),
            ],
            (0..4)
                .map(|_| precompile_instruction())
                .chain([memo(), memo()])
                .collect(),
            // Granted budget is capped at MAX_COMPUTE_UNIT_LIMIT.
            (0..8).map(|_| memo()).collect(),
        ];
        for instructions in shapes {
            let (fee, granted) =
                fee_and_granted(&instructions, &sender.pubkey(), fee_features_granted(true));
            assert!(
                fee >= granted * BASE_FEE_MULTIPLIER,
                "fee {fee} must cover the {granted} CU granted ({} instructions)",
                instructions.len()
            );
        }
    }

    #[test]
    fn test_vote_instruction_with_bpf_is_charged_for_builtin_grant() {
        // A fee-paying vote-program instruction is a builtin on X1, so the runtime
        // grants it 3,000 CU, not the 200,000 CU an all-enabled feature set implies.
        let vote_account = Keypair::new();
        let withdraw_authority = Keypair::new();
        let recipient = Keypair::new();
        let instructions = vec![
            vote_instruction::withdraw(
                &vote_account.pubkey(),
                &withdraw_authority.pubkey(),
                100,
                &recipient.pubkey(),
            ),
            memo(),
        ];

        let (fee, granted) = fee_and_granted(
            &instructions,
            &withdraw_authority.pubkey(),
            fee_features_granted(true),
        );
        assert_eq!(granted, BUILTIN_ALLOCATION + 200_000);
        assert_eq!(fee, (2_100 + granted) * BASE_FEE_MULTIPLIER);
    }

    #[test]
    fn test_granted_default_limit_is_capped() {
        let payer = Keypair::new().pubkey();
        let mut instructions: Vec<_> = (0..7).map(|_| memo()).collect();
        instructions.extend((0..10).map(|_| precompile_instruction()));

        let (fee, granted) = fee_and_granted(&instructions, &payer, fee_features_granted(true));
        assert_eq!(granted, u64::from(MAX_COMPUTE_UNIT_LIMIT));
        assert_eq!(fee, granted * BASE_FEE_MULTIPLIER);
    }

    #[test]
    fn test_vote_instruction_with_bpf_follows_simd_0387_grant() {
        // Once SIMD-0387 evicts the vote program from builtin cost modeling, the
        // runtime grants a vote-program instruction the 200,000-CU BPF default.
        let vote_account = Keypair::new();
        let withdraw_authority = Keypair::new();
        let recipient = Keypair::new();
        let withdraw = vote_instruction::withdraw(
            &vote_account.pubkey(),
            &withdraw_authority.pubkey(),
            100,
            &recipient.pubkey(),
        );
        let evicted = FeeFeatures {
            bls_pubkey_management_in_vote_account: true,
            ..fee_features_granted(true)
        };

        let (fee, granted) = fee_and_granted(
            &[withdraw.clone(), memo()],
            &withdraw_authority.pubkey(),
            evicted,
        );
        assert_eq!(granted, 400_000);
        assert_eq!(fee, (2_100 + granted) * BASE_FEE_MULTIPLIER);

        // A vote-program instruction alone cannot spend a larger grant, so it
        // keeps its pinned builtin price.
        let (fee, _) = fee_and_granted(&[withdraw], &withdraw_authority.pubkey(), evicted);
        assert_eq!(fee, 21_000);
    }

    fn v1_message(
        payer: &Pubkey,
        instructions: &[Instruction],
        config: v1::TransactionConfig,
    ) -> SanitizedMessage {
        let message =
            v1::Message::try_compile_with_config(payer, instructions, Hash::default(), config)
                .unwrap();
        SanitizedMessage::try_new(
            SanitizedVersionedMessage::try_from(VersionedMessage::V1(message)).unwrap(),
            SimpleAddressLoader::Disabled,
            &ReservedAccountKeys::empty_key_set(),
        )
        .unwrap()
    }

    /// The v1 limit is in the message header. `SetComputeUnitLimit` does not
    /// change what a v1 transaction is granted, so it must not change its fee.
    #[test_case(50_000, None; "small header limit")]
    #[test_case(1_400_000, None; "max header limit")]
    #[test_case(1_400_000, Some(1); "ignored limit instruction")]
    #[test_case(0, None; "no header limit")]
    fn test_v1_fee_follows_the_header_limit(limit: u32, ignored_limit: Option<u32>) {
        let payer = Pubkey::new_unique();
        let mut instructions = vec![Instruction::new_with_bytes(
            Pubkey::new_unique(),
            &[],
            vec![],
        )];
        if let Some(units) = ignored_limit {
            instructions.push(ComputeBudgetInstruction::set_compute_unit_limit(units));
        }
        let message = v1_message(
            &payer,
            &instructions,
            v1::TransactionConfig::empty().with_compute_unit_limit(limit),
        );
        let builtin_cost = if ignored_limit.is_some() { 150 } else { 0 };
        let expected = u64::from(limit)
            .saturating_add(builtin_cost)
            .saturating_mul(BASE_FEE_MULTIPLIER)
            .max(MINIMUM_BASE_FEE);
        let features = FeeFeatures::from(&FeatureSet::all_enabled());
        assert_eq!(calculate_fee(&message, 5_000, 0, limit, features), expected);
    }

    #[test]
    fn test_v1_vote_is_not_fee_exempt() {
        let keypair = Keypair::new();
        let vote = vote_instruction::vote(
            &Pubkey::new_unique(),
            &keypair.pubkey(),
            Vote::new(vec![1], Hash::default()),
        );
        let features = FeeFeatures::from(&FeatureSet::all_enabled());
        let legacy = new_sanitized_message(Message::new(
            std::slice::from_ref(&vote),
            Some(&keypair.pubkey()),
        ));
        assert!(is_vote_fee_exempt(&legacy, features));
        let v1 = v1_message(&keypair.pubkey(), &[vote], v1::TransactionConfig::empty());
        assert!(!is_vote_fee_exempt(&v1, features));
    }
}
