#![cfg(feature = "agave-unstable-api")]
use {
    agave_feature_set::{
        FeatureSet, V1_DEFAULT_MAX_TRANSACTION_SIZE, enable_mldsa_87, enable_mldsa_accounts,
        enable_mldsa_fee_model, enable_mldsa_precompile, enable_secp256r1_precompile,
        enable_tx_v1_8k, enable_x1_tx_v1_fees, enforce_minimum_transaction_fee,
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
    solana_svm_transaction::{instruction::SVMInstruction, svm_message::SVMStaticMessage},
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
    /// X1 `enable_mldsa_accounts`: when active, the native ML-DSA account auth
    /// instruction (`x1_mldsa_account::id()`) is priced as a builtin at
    /// [`x1_mldsa_account::MLDSA_SIGNER_VERIFY_COMPUTE_UNITS`] per ML-DSA
    /// signer it carries, instead of the 200,000-CU non-builtin default.
    pub enable_mldsa_accounts: bool,
    /// X1 `enable_mldsa_fee_model`: when active,
    /// * an instruction to the ML-DSA precompile is priced as a builtin at
    ///   [`MLDSA_VERIFY_COMPUTE_UNITS`] per signature it declares (while
    ///   `enable_mldsa_precompile` is active), instead of the 200,000-CU
    ///   non-builtin default, and
    /// * every non-vote transaction is charged at least [`MINIMUM_BASE_FEE`],
    ///   as with `enforce_minimum_transaction_fee`, and
    /// * v1 messages follow the [v1 fee rules](FeeFeatures::v1_fee_rules).
    ///
    /// For legacy / v0 messages this gate is the only switch; for v1 messages
    /// the same rules also apply under `enable_x1_tx_v1_fees`.
    pub enable_mldsa_fee_model: bool,
    /// X1 `enable_mldsa_precompile`. The precompile is priced per signature
    /// once it is active and either the message is v1 or
    /// `enable_mldsa_fee_model` is active; otherwise its program id is an
    /// ordinary non-builtin. (The cost model charges ML-DSA signatures
    /// whenever this gate is active, independent of the fee.)
    pub enable_mldsa_precompile: bool,
    /// X1 `enable_mldsa_87`: when active, an ML-DSA-87 signature (precompile
    /// parameter set 87, native ML-DSA-87 signer) is priced at
    /// `x1_mldsa_program::MLDSA_87_VERIFY_COMPUTE_UNITS` instead of
    /// [`MLDSA_VERIFY_COMPUTE_UNITS`] (see `x1_mldsa_program::verify_compute_units`).
    pub enable_mldsa_87: bool,
    /// X1 `enable_tx_v1_8k`: when active, v1 transactions may be up to 8192
    /// bytes and every v1 byte above 4096 is charged
    /// [`V1_LARGE_TRANSACTION_LAMPORTS_PER_BYTE`].
    pub enable_tx_v1_8k: bool,
    /// X1 `enable_x1_tx_v1_fees`: while active, v1 (SIMD-0385) messages are
    /// priced under the [v1 fee rules](FeeFeatures::v1_fee_rules). The fee
    /// code reads only this gate, not `enable_tx_v1`; the node accepts v1
    /// transactions only while both are active
    /// (`FeatureSnapshot::accepts_tx_v1`).
    pub enable_x1_tx_v1_fees: bool,
}

impl FeeFeatures {
    /// Whether v1 messages are priced under the v1 fee rules:
    /// * the configured `TransactionConfig.compute_unit_limit` replaces the
    ///   assumed 200,000 CU per non-builtin instruction (exactly as a
    ///   `SetComputeUnitLimit` instruction does for legacy / v0);
    /// * compute-budget instructions inside the v1 message are ignored (they
    ///   do not set a v1 transaction's execution limits either);
    /// * the [`MINIMUM_BASE_FEE`] floor applies;
    /// * ML-DSA precompile instructions are priced per signature while
    ///   `enable_mldsa_precompile` is active.
    ///
    /// They apply whenever `enable_x1_tx_v1_fees` is active. v1 transactions
    /// are rejected unless `enable_x1_tx_v1_fees` is active together with
    /// `enable_tx_v1` (`FeatureSnapshot::accepts_tx_v1`, enforced by the bank,
    /// sigverify and RPC), so whatever order the gates are activated in there
    /// is no window in which v1 transactions execute but are priced from
    /// compute-budget instructions (a v1 transaction could otherwise run with
    /// a 1,400,000-CU configured limit and pay for 0 CU). The ML-DSA gates
    /// (`enable_mldsa_fee_model`, `enable_mldsa_precompile`) also switch them
    /// on, so ML-DSA v1 transactions are always priced by them. Legacy / v0
    /// pricing is unaffected by this.
    pub fn v1_fee_rules(&self) -> bool {
        self.enable_x1_tx_v1_fees || self.enable_mldsa_fee_model || self.enable_mldsa_precompile
    }

    /// Whether ML-DSA precompile instructions in `message` are priced per
    /// signature.
    fn price_mldsa_precompile(&self, is_v1: bool) -> bool {
        self.enable_mldsa_precompile
            && (self.enable_mldsa_fee_model || (is_v1 && self.v1_fee_rules()))
    }

    /// Whether the [`MINIMUM_BASE_FEE`] floor applies to `message`.
    fn minimum_base_fee(&self, is_v1: bool) -> bool {
        self.enforce_minimum_transaction_fee
            || self.enable_mldsa_fee_model
            || (is_v1 && self.v1_fee_rules())
    }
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
            enable_mldsa_accounts: feature_set.is_active(&enable_mldsa_accounts::ID),
            enable_mldsa_fee_model: feature_set.is_active(&enable_mldsa_fee_model::ID),
            enable_mldsa_precompile: feature_set.is_active(&enable_mldsa_precompile::ID),
            enable_mldsa_87: feature_set.is_active(&enable_mldsa_87::ID),
            enable_tx_v1_8k: feature_set.is_active(&enable_tx_v1_8k::ID),
            enable_x1_tx_v1_fees: feature_set.is_active(&enable_x1_tx_v1_fees::ID),
        }
    }
}

/// Lamports charged per v1 transaction byte above
/// [`V1_DEFAULT_MAX_TRANSACTION_SIZE`] (4096) once `enable_tx_v1_8k` is active.
///
/// 10 lamports/byte is one compute unit per byte at [`BASE_FEE_MULTIPLIER`],
/// so a maximal 8192-byte v1 transaction pays at most
/// `(8192 - 4096) * 10 = 40,960` lamports on top of its compute-unit fee.
/// Transactions that fit in 4096 bytes (all legacy / v0 transactions, and
/// every v1 transaction that was valid before the gate) pay nothing extra.
pub const V1_LARGE_TRANSACTION_LAMPORTS_PER_BYTE: u64 = 10;

/// Serialized size of a v1 transaction as used for the size surcharge.
///
/// This is the exact wire size of the transaction
/// (`1 + message.size() + 64 * num_signatures`, see
/// `solana_message::v1::Message::size`) minus its `TransactionConfig` values
/// (at most 20 bytes: priority fee (8), compute-unit limit, loaded-accounts-data
/// limit, heap size (4 each)), which `SVMStaticMessage` does not expose. Excluding them
/// keeps the formula computable from the static message alone and only ever
/// under-charges by those few bytes.
pub fn v1_billable_transaction_size(message: &impl SVMStaticMessage) -> u64 {
    const V1_PREFIX: u64 = 1;
    const HEADER: u64 = 3;
    const CONFIG_MASK: u64 = 4;
    const LIFETIME_SPECIFIER: u64 = 32;
    const NUM_INSTRUCTIONS: u64 = 1;
    const NUM_ADDRESSES: u64 = 1;
    const ADDRESS: u64 = 32;
    const INSTRUCTION_HEADER: u64 = 4; // program id index, num accounts, u16 data len
    const SIGNATURE: u64 = 64;

    let instructions = message
        .instructions_iter()
        .map(|ix| {
            INSTRUCTION_HEADER
                .saturating_add(ix.accounts.len() as u64)
                .saturating_add(ix.data.len() as u64)
        })
        .fold(0u64, u64::saturating_add);
    (V1_PREFIX + HEADER + CONFIG_MASK + LIFETIME_SPECIFIER + NUM_INSTRUCTIONS + NUM_ADDRESSES)
        .saturating_add(ADDRESS.saturating_mul(message.static_account_keys().len() as u64))
        .saturating_add(instructions)
        .saturating_add(SIGNATURE.saturating_mul(message.num_transaction_signatures()))
}

/// Size surcharge (lamports) for a transaction: zero unless `enable_tx_v1_8k`
/// is active and the transaction is a v1 transaction whose billable size
/// ([`v1_billable_transaction_size`]) exceeds 4096 bytes.
pub fn large_transaction_size_fee(
    message: &impl SVMStaticMessage,
    fee_features: FeeFeatures,
) -> u64 {
    if !fee_features.enable_tx_v1_8k || message.version() != TransactionVersion::Number(1) {
        return 0;
    }
    v1_billable_transaction_size(message)
        .saturating_sub(V1_DEFAULT_MAX_TRANSACTION_SIZE as u64)
        .saturating_mul(V1_LARGE_TRANSACTION_LAMPORTS_PER_BYTE)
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

/// Compute units charged per ML-DSA signature verified by the ML-DSA precompile
/// once `enable_mldsa_precompile` is active, for v1 messages under the v1 fee
/// rules and for every message with `enable_mldsa_fee_model` (see
/// [`FeeFeatures::v1_fee_rules`]). Same value as the cost model's
/// `MLDSA_VERIFY_COST` (480 us x 30 CU/us, sized for ML-DSA-87).
pub const MLDSA_VERIFY_COMPUTE_UNITS: u64 = x1_mldsa_program::MLDSA_VERIFY_COMPUTE_UNITS;

/// Fee-model cost of one ML-DSA precompile instruction: the number of
/// signatures it declares (its first data byte, capped at the precompile's
/// maximum of 8, as counted by the cost model:
/// `x1_mldsa_program::num_counted_signatures`) times
/// [`MLDSA_VERIFY_COMPUTE_UNITS`], plus
/// `x1_mldsa_program::MLDSA_87_EXTRA_COMPUTE_UNITS` per ML-DSA-87 record once
/// `enable_mldsa_87` is active (the per-level price,
/// `x1_mldsa_program::verify_compute_units`).
///
/// An instruction with no data, or declaring zero signatures, is charged as
/// one signature: the precompile rejects it, and it must never be cheaper
/// than a valid one (or free).
fn mldsa_instruction_cost(instruction: &SVMInstruction, enable_mldsa_87: bool) -> u64 {
    let base = x1_mldsa_program::num_counted_signatures(instruction.data)
        .max(1)
        .saturating_mul(MLDSA_VERIFY_COMPUTE_UNITS);
    if enable_mldsa_87 {
        base.saturating_add(
            x1_mldsa_program::num_mldsa_87_signatures(instruction.data)
                .saturating_mul(x1_mldsa_program::MLDSA_87_EXTRA_COMPUTE_UNITS),
        )
    } else {
        base
    }
}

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

/// Returns true if `message` receives the vote fee exemption (no compute-unit or
/// prioritization fee) under the given `fee_features`.
///
/// This is the same decision `calculate_fee_details` uses to waive a vote
/// transaction's compute-unit and prioritization fee. (An exempt v1 vote over
/// 4096 bytes still pays the `enable_tx_v1_8k` size surcharge; its exemption
/// status, and therefore vote admission, is unchanged.) It is exposed so the banking stage can tell whether a
/// transaction is riding the vote fee exemption versus paying a normal fee.
pub fn is_vote_fee_exempt(message: &impl SVMStaticMessage, fee_features: FeeFeatures) -> bool {
    is_vote_transaction(
        message,
        fee_features.validate_fee_vote_transaction_instructions,
        fee_features.require_vote_submission_for_fee_exemption,
    )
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

/// Calculate the total compute units for a transaction.
///
/// `v1_compute_unit_limit` is the transaction's configured compute-unit limit
/// (`TransactionConfiguration::compute_unit_limit`); it is used only for v1
/// messages under the v1 fee rules ([`FeeFeatures::v1_fee_rules`]).
fn get_transaction_cost(
    message: &impl SVMStaticMessage,
    v1_compute_unit_limit: Option<u32>,
    fee_features: FeeFeatures,
) -> u64 {
    // Use all features enabled for compute budget processing
    let feature_set = FeatureSet::all_enabled();

    let mut builtin_costs = 0u64;
    let mut bpf_costs = 0u64;
    let mut has_custom_compute_limit = false;
    let is_v1 = message.version() == TransactionVersion::Number(1);
    let price_mldsa = fee_features.price_mldsa_precompile(is_v1);
    // X1 native ML-DSA signers priced so far (capped per transaction).
    let mut mldsa_account_signers = x1_mldsa_account::AuthSignatureCount::default();

    for (program_id, instruction) in message.program_instructions_iter() {
        if fee_features.enable_mldsa_accounts && x1_mldsa_account::check_id(program_id) {
            // X1 native ML-DSA signers: 14,400 CU per ML-DSA-44 signer
            // signature (38,400 per ML-DSA-87 one with `enable_mldsa_87`), at
            // most MAX_AUTH_ENTRIES signers per transaction.
            let total = mldsa_account_signers.add_auth_data(instruction.data);
            let cost = total
                .compute_units(fee_features.enable_mldsa_87)
                .saturating_sub(mldsa_account_signers.compute_units(fee_features.enable_mldsa_87));
            mldsa_account_signers = total;
            builtin_costs = builtin_costs.saturating_add(cost);
            trace!("ML-DSA account auth {program_id:?}: {cost} CU (total: {builtin_costs})");
        } else if price_mldsa && x1_mldsa_program::check_id(program_id) {
            let cost = mldsa_instruction_cost(&instruction, fee_features.enable_mldsa_87);
            builtin_costs = builtin_costs.saturating_add(cost);
            trace!("ML-DSA precompile {program_id:?}: {cost} CU (total: {builtin_costs})");
        } else if let Some(cost) = get_builtin_instruction_cost(program_id) {
            builtin_costs = builtin_costs.saturating_add(cost);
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

    // v1 fee rules (`FeeFeatures::v1_fee_rules`, on whenever `enable_x1_tx_v1_fees`
    // is): a v1 transaction's compute-unit limit lives in its message header
    // (`TransactionConfig`). It replaces the assumed per-instruction cost of
    // the non-builtin instructions, the same way a `SetComputeUnitLimit`
    // instruction is honored for legacy / v0 below. Compute-budget
    // instructions inside a v1 message do not set its execution limits, so
    // they never change its fee: without a configured limit from the caller,
    // the 200,000-CU per instruction default stands.
    let v1_rules = is_v1 && fee_features.v1_fee_rules();
    if bpf_costs > 0
        && v1_rules
        && let Some(limit) = v1_compute_unit_limit
    {
        bpf_costs = u64::from(limit).min(MAX_COMPUTE_UNIT_LIMIT.into());
        trace!("v1 compute unit limit: {bpf_costs} CU");
    } else if bpf_costs > 0
        && has_custom_compute_limit
        && !v1_rules
        && let Ok(limits) =
            process_compute_budget_instructions(message.program_instructions_iter(), &feature_set)
    {
        bpf_costs = u64::from(limits.compute_unit_limit);
        trace!("Custom compute limit: {bpf_costs} CU");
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
/// Vote transactions are exempt from fees.
pub fn calculate_fee(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    fee_features: FeeFeatures,
) -> u64 {
    calculate_fee_details(
        message,
        lamports_per_signature,
        prioritization_fee,
        fee_features,
    )
    .total_fee()
}

/// [`calculate_fee`] with the transaction's configured compute-unit limit.
///
/// `compute_unit_limit` is `TransactionConfiguration::compute_unit_limit`. It
/// only affects v1 transactions, and only under the v1 fee rules
/// ([`FeeFeatures::v1_fee_rules`]: `enable_x1_tx_v1_fees` or either ML-DSA fee gate);
/// callers that have the transaction configuration should prefer this.
pub fn calculate_fee_with_compute_unit_limit(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    compute_unit_limit: Option<u32>,
    fee_features: FeeFeatures,
) -> u64 {
    calculate_fee_details_with_compute_unit_limit(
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
/// Vote transactions pay no compute-unit or prioritization fee; they only pay
/// the `enable_tx_v1_8k` size surcharge, which is 0 for every transaction of
/// 4096 bytes or less (so for every honest vote).
pub fn calculate_fee_details(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    fee_features: FeeFeatures,
) -> FeeDetails {
    calculate_fee_details_with_compute_unit_limit(
        message,
        lamports_per_signature,
        prioritization_fee,
        None,
        fee_features,
    )
}

/// [`calculate_fee_details`] with the transaction's configured compute-unit
/// limit (see [`calculate_fee_with_compute_unit_limit`]).
pub fn calculate_fee_details_with_compute_unit_limit(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    compute_unit_limit: Option<u32>,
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

    // enable_tx_v1_8k: v1 bytes above 4096 are part of the base fee (burned /
    // distributed exactly like the compute-unit part). Computed before the vote
    // exemption on purpose: the exemption waives the compute-unit fee, not the
    // size surcharge, so a v1 "vote" padded past 4096 bytes (the vote
    // instruction decoder tolerates trailing bytes) still pays for its bytes.
    // Honest votes are far below 4096 bytes and keep paying 0, and with the
    // gate off the surcharge is 0, so this is a no-op until activation.
    let size_fee = large_transaction_size_fee(message, fee_features);

    if is_vote_transaction(
        message,
        fee_features.validate_fee_vote_transaction_instructions,
        fee_features.require_vote_submission_for_fee_exemption,
    ) {
        debug!("Vote transaction detected, fee = size surcharge {size_fee}");
        return FeeDetails::new(size_fee, 0);
    }

    let compute_units = get_transaction_cost(message, compute_unit_limit, fee_features);
    let mut base_fee = compute_units.saturating_mul(BASE_FEE_MULTIPLIER);
    if fee_features.minimum_base_fee(message.version() == TransactionVersion::Number(1)) {
        // Apply the minimum base fee so a transaction computing zero compute
        // units is still charged. `enable_mldsa_fee_model` implies it for
        // every message, and the v1 fee rules (`enable_x1_tx_v1_fees` or either
        // ML-DSA gate) imply it for v1 messages: under them a v1 transaction
        // whose configured compute-unit limit is 0 prices its non-builtin
        // instructions at 0 CU. (The bank passes an unset
        // `TransactionConfig` limit as `Some(0)`; a `None` limit here keeps
        // the 200,000-CU per-instruction default.)
        base_fee = base_fee.max(MINIMUM_BASE_FEE);
    }
    // The size surcharge stacks on top of the (floored) compute-unit fee.
    base_fee = base_fee.saturating_add(size_fee);
    let fee_details = FeeDetails::new(base_fee, prioritization_fee);

    debug!(
        "Fee: {} (base: {}, priority: {}, CU: {}, size surcharge: {})",
        fee_details.total_fee(),
        base_fee,
        prioritization_fee,
        compute_units,
        size_fee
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
        solana_keypair::Keypair,
        solana_message::{Message, SanitizedMessage},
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
        let fee = calculate_fee(&message, 5000, 0, (&FeatureSet::all_enabled()).into());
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

        // System (150) + BPF memo (200,000) = 200,150 × 10 = 2,001,500
        let fee = calculate_fee(&message, 5000, 0, (&FeatureSet::all_enabled()).into());
        assert_eq!(fee, 2001500);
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
            enable_mldsa_accounts: false,
            enable_mldsa_fee_model: false,
            enable_mldsa_precompile: false,
            enable_mldsa_87: false,
            enable_tx_v1_8k: false,
            enable_x1_tx_v1_fees: false,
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
        let fee = calculate_fee(&message, 5000, 0, fee_features_with_vote_validation(false));
        assert_eq!(fee, 0, "real vote tx should be fee-exempt with feature off");

        // Fee-exempt with feature ON (new behavior)
        let fee = calculate_fee(&message, 5000, 0, fee_features_with_vote_validation(true));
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

        let fee = calculate_fee(&message, 5000, 0, fee_features_with_vote_validation(false));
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

        let fee = calculate_fee(&message, 5000, 0, fee_features_with_vote_validation(true));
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

        let fee = calculate_fee(&message, 5000, 0, fee_features_with_vote_validation(true));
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
        let fee = calculate_fee(&message, 5000, 0, fee_features_with_vote_validation(true));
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

    #[test_case(true, (150 + 14_400) * BASE_FEE_MULTIPLIER; "mldsa_accounts_on")]
    #[test_case(false, (150 + 200_000) * BASE_FEE_MULTIPLIER; "mldsa_accounts_off")]
    fn test_mldsa_account_auth_fee(enabled: bool, expected: u64) {
        let payer = Pubkey::new_unique();
        let transfer = system_instruction::transfer(&payer, &Pubkey::new_unique(), 1);
        // auth instruction: first byte = number of ML-DSA signer entries
        let auth = solana_instruction::Instruction::new_with_bytes(
            x1_mldsa_account::id(),
            &[1, 1],
            vec![],
        );
        let message = new_sanitized_message(Message::new(&[transfer, auth], Some(&payer)));
        let mut features = fee_features(true, true, true);
        features.enable_mldsa_accounts = enabled;
        assert_eq!(calculate_fee(&message, 5000, 0, features), expected);

        // A raw count byte above MAX_AUTH_ENTRIES, or several auth
        // instructions, are priced as one signer per transaction (such a
        // transaction is rejected before fees anyway).
        let transfer = system_instruction::transfer(&payer, &Pubkey::new_unique(), 1);
        let auth = solana_instruction::Instruction::new_with_bytes(
            x1_mldsa_account::id(),
            &[255, 1],
            vec![],
        );
        let message = new_sanitized_message(Message::new(&[transfer, auth.clone()], Some(&payer)));
        assert_eq!(calculate_fee(&message, 5000, 0, features), expected);
        if enabled {
            let transfer = system_instruction::transfer(&payer, &Pubkey::new_unique(), 1);
            let message = new_sanitized_message(Message::new(
                &[transfer, auth.clone(), auth.clone(), auth],
                Some(&payer),
            ));
            assert_eq!(calculate_fee(&message, 5000, 0, features), expected);
        }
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
            enable_mldsa_accounts: false,
            enable_mldsa_fee_model: false,
            enable_mldsa_precompile: false,
            enable_mldsa_87: false,
            enable_tx_v1_8k: false,
            enable_x1_tx_v1_fees: false,
        }
    }

    #[test]
    fn test_minimum_base_fee_floor_zero_instruction_tx() {
        // A zero-instruction transaction computes 0 CU.
        let payer = Keypair::new();
        let message = new_sanitized_message(Message::new(&[], Some(&payer.pubkey())));

        // Without the floor gate the transaction is free.
        let fee = calculate_fee(&message, 5000, 0, fee_features(true, false, false));
        assert_eq!(fee, 0, "zero-instruction tx is free without the floor gate");

        // With the floor gate it is charged the minimum base fee.
        let fee = calculate_fee(&message, 5000, 0, fee_features(true, true, false));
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

        let without_floor = calculate_fee(&message, 5000, 0, fee_features(true, false, false));
        let with_floor = calculate_fee(&message, 5000, 0, fee_features(true, true, false));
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
            calculate_fee(&message, 5000, 0, fee_features(true, false, false)),
            0,
            "precompile-only tx is free without the floor gate"
        );
        assert_eq!(
            calculate_fee(&message, 5000, 0, fee_features(true, true, false)),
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
            calculate_fee(&message, 5000, 0, fee_features(true, true, false)),
            0,
            "withdraw is fee-exempt without the opcode gate"
        );

        // Opcode gate ON: withdraw must pay the vote-program builtin fee (2100 CU × 10).
        assert_eq!(
            calculate_fee(&message, 5000, 0, fee_features(true, true, true)),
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
            calculate_fee(&message, 5000, 0, fee_features(true, true, false)),
            0,
            "authorize is fee-exempt without the opcode gate"
        );
        assert_ne!(
            calculate_fee(&message, 5000, 0, fee_features(true, true, true)),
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
            calculate_fee(&message, 5000, 0, fee_features(true, true, true)),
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
            calculate_fee(&message, 5000, 0, fee_features(true, true, true)),
            21_000,
            "vote program must be priced as a builtin"
        );
        // The pin must hold even when every gate is active (all-enabled
        // feature sets are common in tests and must not reprice votes).
        assert_eq!(
            calculate_fee(&message, 5000, 0, (&FeatureSet::all_enabled()).into()),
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
            calculate_fee(&message, 5000, 0, fee_features(true, true, true)),
            0,
            "TowerSync must remain fee-exempt with the opcode gate active"
        );
    }

    // ---- X1 `enable_mldsa_fee_model` ---------------------------------------

    /// `enabled`: the fee model and the precompile on; otherwise every ML-DSA
    /// gate and `enable_x1_tx_v1_fees` off (today's clusters).
    fn mldsa_fee_features(enabled: bool) -> FeeFeatures {
        FeeFeatures {
            enable_mldsa_fee_model: enabled,
            enable_mldsa_precompile: enabled,
            enable_x1_tx_v1_fees: false,
            ..fee_features(true, true, true)
        }
    }

    /// An ML-DSA precompile instruction declaring `num_signatures`. The fee
    /// model only reads the first data byte, so the rest can be anything.
    fn mldsa_ix(num_signatures: u8) -> solana_instruction::Instruction {
        solana_instruction::Instruction::new_with_bytes(
            x1_mldsa_program::id(),
            &[num_signatures, 0, 1, 2, 3],
            vec![],
        )
    }

    fn consumer_ix(payer: &Pubkey) -> solana_instruction::Instruction {
        // Any non-builtin program.
        solana_instruction::Instruction::new_with_bytes(
            Pubkey::new_unique(),
            &[7; 8],
            vec![solana_instruction::AccountMeta::new(*payer, true)],
        )
    }

    fn v1_message(
        payer: &Pubkey,
        instructions: &[solana_instruction::Instruction],
        compute_unit_limit: Option<u32>,
    ) -> SanitizedMessage {
        let message = solana_message::v1::Message::try_compile_with_config(
            payer,
            instructions,
            Hash::default(),
            solana_message::v1::TransactionConfig {
                compute_unit_limit,
                ..solana_message::v1::TransactionConfig::empty()
            },
        )
        .unwrap();
        SanitizedMessage::V1(solana_message::v1::CachedMessage::new(
            message,
            &std::collections::HashSet::new(),
        ))
    }

    #[test]
    fn test_mldsa_fee_gate_off_keeps_non_builtin_default() {
        // Gate off: today's behavior. The ML-DSA id is not a builtin, so it is
        // priced as a 200,000-CU non-builtin instruction (2,000,000 lamports)
        // and a v1 compute-unit limit is ignored.
        let payer = Pubkey::new_unique();
        let features = mldsa_fee_features(false);
        for limit in [None, Some(0), Some(10_000)] {
            let message = v1_message(&payer, &[mldsa_ix(1)], limit);
            assert_eq!(
                calculate_fee_with_compute_unit_limit(&message, 5000, 0, limit, features),
                2_000_000
            );
            assert_eq!(calculate_fee(&message, 5000, 0, features), 2_000_000);
        }
        // ML-DSA + consumer: 2 x 200,000 CU.
        let message = v1_message(&payer, &[mldsa_ix(1), consumer_ix(&payer)], Some(10_000));
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(10_000), features),
            4_000_000
        );
        // Legacy message: same.
        let legacy = new_sanitized_message(Message::new(&[mldsa_ix(2)], Some(&payer)));
        assert_eq!(calculate_fee(&legacy, 5000, 0, features), 2_000_000);
    }

    #[test]
    fn test_mldsa_fee_gate_on_charges_per_signature() {
        let payer = Pubkey::new_unique();
        let features = mldsa_fee_features(true);
        // One ML-DSA signature: 14,400 CU x 10 = 144,000 lamports, whatever the
        // v1 limit (the precompile is a builtin; the limit only replaces the
        // non-builtin assumption).
        for limit in [None, Some(0), Some(10_000)] {
            let message = v1_message(&payer, &[mldsa_ix(1)], limit);
            assert_eq!(
                calculate_fee_with_compute_unit_limit(&message, 5000, 0, limit, features),
                144_000
            );
        }
        // Several signatures, several instructions.
        let message = v1_message(&payer, &[mldsa_ix(2), mldsa_ix(1)], None);
        assert_eq!(calculate_fee(&message, 5000, 0, features), 3 * 144_000);
        // Legacy / v0: the per-signature cost applies too.
        let legacy = new_sanitized_message(Message::new(&[mldsa_ix(2)], Some(&payer)));
        assert_eq!(calculate_fee(&legacy, 5000, 0, features), 2 * 144_000);
        // An instruction with no data, or declaring zero signatures, is
        // rejected by the precompile and is charged as one signature.
        let empty = v1_message(
            &payer,
            &[solana_instruction::Instruction::new_with_bytes(
                x1_mldsa_program::id(),
                &[],
                vec![],
            )],
            None,
        );
        assert_eq!(calculate_fee(&empty, 5000, 0, features), 144_000);
        let zero = v1_message(&payer, &[mldsa_ix(0)], None);
        assert_eq!(calculate_fee(&zero, 5000, 0, features), 144_000);
        // More than the precompile maximum (8) declared: counted as 8, like
        // the cost model (the precompile rejects the instruction).
        for declared in [9, 255] {
            let over = v1_message(&payer, &[mldsa_ix(declared)], None);
            assert_eq!(calculate_fee(&over, 5000, 0, features), 8 * 144_000);
        }
        // Priority fee is added on top.
        let message = v1_message(&payer, &[mldsa_ix(1)], None);
        assert_eq!(calculate_fee(&message, 5000, 777, features), 144_777);
        assert_eq!(MLDSA_VERIFY_COMPUTE_UNITS, 14_400);
    }

    #[test]
    fn test_mldsa_fee_gate_on_honors_v1_compute_unit_limit() {
        let payer = Pubkey::new_unique();
        let features = mldsa_fee_features(true);
        let ixs = [mldsa_ix(1), consumer_ix(&payer)];
        // ML-DSA (14,400) + consumer at the v1 limit.
        let message = v1_message(&payer, &ixs, Some(10_000));
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(10_000), features),
            (14_400 + 10_000) * BASE_FEE_MULTIPLIER
        );
        // Unset v1 limit: the runtime gives the transaction 0 CU, so its
        // non-builtin instructions are priced at 0 (they cannot execute).
        let message = v1_message(&payer, &ixs, None);
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(0), features),
            144_000
        );
        // Without a configured v1 limit, a compute-budget instruction in a v1
        // message does not override the 200,000-CU default.
        let message = v1_message(
            &payer,
            &[
                ComputeBudgetInstruction::set_compute_unit_limit(1),
                consumer_ix(&payer),
            ],
            None,
        );
        assert_eq!(
            calculate_fee(&message, 5000, 0, features),
            (150 + 200_000) * BASE_FEE_MULTIPLIER
        );
        // The limit is clamped to MAX_COMPUTE_UNIT_LIMIT.
        let message = v1_message(&payer, &ixs, Some(u32::MAX));
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(u32::MAX), features),
            (14_400 + u64::from(MAX_COMPUTE_UNIT_LIMIT)) * BASE_FEE_MULTIPLIER
        );
        // Without a limit from the caller, the non-builtin default applies.
        let message = v1_message(&payer, &ixs, Some(10_000));
        assert_eq!(
            calculate_fee(&message, 5000, 0, features),
            (14_400 + 200_000) * BASE_FEE_MULTIPLIER
        );
        // A v1 transaction with only builtins ignores the limit.
        let transfer = system_instruction::transfer(&payer, &Pubkey::new_unique(), 1);
        let message = v1_message(&payer, &[transfer], Some(1_000_000));
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(1_000_000), features),
            1_500
        );
        // Legacy messages never use the caller's limit: only an explicit
        // SetComputeUnitLimit instruction overrides the BPF default.
        let legacy = new_sanitized_message(Message::new(
            &[mldsa_ix(1), consumer_ix(&payer)],
            Some(&payer),
        ));
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&legacy, 5000, 0, Some(10_000), features),
            (14_400 + 200_000) * BASE_FEE_MULTIPLIER
        );
    }
    #[test]
    fn test_mldsa_fee_gate_on_minimum_fee_without_enforce_minimum() {
        // `enable_mldsa_fee_model` on, `enforce_minimum_transaction_fee` off:
        // nothing the fee model makes cheap may become free.
        let payer = Pubkey::new_unique();
        let features = FeeFeatures {
            enforce_minimum_transaction_fee: false,
            ..mldsa_fee_features(true)
        };
        // A non-builtin instruction with an unset / zero v1 limit.
        for limit in [None, Some(0)] {
            let message = v1_message(&payer, &[consumer_ix(&payer)], limit);
            assert_eq!(
                calculate_fee_with_compute_unit_limit(
                    &message,
                    5000,
                    0,
                    Some(limit.unwrap_or(0)),
                    features
                ),
                MINIMUM_BASE_FEE
            );
        }
        // An ML-DSA precompile instruction declaring zero signatures, or with
        // no data: never cheaper than one signature.
        for data in [&[][..], &[0u8, 1, 2][..]] {
            let ix = solana_instruction::Instruction::new_with_bytes(
                x1_mldsa_program::id(),
                data,
                vec![],
            );
            let message = v1_message(&payer, &[ix], None);
            assert_eq!(
                calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(0), features),
                144_000
            );
        }
        // A transaction with no instructions.
        let message = v1_message(&payer, &[], None);
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(0), features),
            MINIMUM_BASE_FEE
        );
        // ... and never cheaper than the cheapest Ed25519-only transaction (a
        // system transfer).
        let transfer = new_sanitized_message(Message::new(
            &[system_instruction::transfer(
                &payer,
                &Pubkey::new_unique(),
                1,
            )],
            Some(&payer),
        ));
        assert_eq!(
            calculate_fee(&transfer, 5000, 0, features),
            MINIMUM_BASE_FEE
        );

        // Both gates off: unchanged (no floor; the old zero-fee behavior for
        // an instruction-less transaction).
        let off = FeeFeatures {
            enforce_minimum_transaction_fee: false,
            ..mldsa_fee_features(false)
        };
        let message = v1_message(&payer, &[], None);
        assert_eq!(calculate_fee(&message, 5000, 0, off), 0);
    }

    #[test]
    fn test_mldsa_fee_gate_on_precompile_inactive() {
        // `enable_mldsa_fee_model` on but `enable_mldsa_precompile` off: the
        // ML-DSA id is an ordinary non-builtin (as for a validator without
        // ML-DSA support), consistent with the cost model.
        let payer = Pubkey::new_unique();
        let features = FeeFeatures {
            enable_mldsa_precompile: false,
            enable_x1_tx_v1_fees: false,
            ..mldsa_fee_features(true)
        };
        let legacy = new_sanitized_message(Message::new(&[mldsa_ix(1)], Some(&payer)));
        assert_eq!(calculate_fee(&legacy, 5000, 0, features), 2_000_000);
        // In v1 it is priced from the configured limit like any non-builtin.
        let message = v1_message(&payer, &[mldsa_ix(1)], Some(10_000));
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(10_000), features),
            100_000
        );
    }
    /// v1 fee rules: a `SetComputeUnitLimit` instruction inside a v1 message
    /// only sets the fee while `enable_x1_tx_v1_fees` and both ML-DSA gates
    /// are off. That pricing is unreachable on a node: v1 transactions are
    /// rejected unless `enable_x1_tx_v1_fees` is active
    /// (`FeatureSnapshot::accepts_tx_v1`, tested in the runtime, sigverify and
    /// RPC). Under `enable_x1_tx_v1_fees` alone the v1 rules apply.
    #[test]
    fn test_v1_fee_rules_gates() {
        let payer = Pubkey::new_unique();
        let ixs = [
            mldsa_ix(8),
            mldsa_ix(8),
            consumer_ix(&payer),
            ComputeBudgetInstruction::set_compute_unit_limit(0),
        ];
        let message = v1_message(&payer, &ixs, Some(1_400_000));
        let features = |tx_v1: bool, fee_model: bool, precompile: bool| FeeFeatures {
            enable_x1_tx_v1_fees: tx_v1,
            enable_mldsa_fee_model: fee_model,
            enable_mldsa_precompile: precompile,
            ..fee_features(true, false, true)
        };
        let fee = |tx_v1: bool, fee_model: bool, precompile: bool| {
            let features = features(tx_v1, fee_model, precompile);
            assert_eq!(features.v1_fee_rules(), tx_v1 || fee_model || precompile);
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(1_400_000), features)
        };
        let limit = u64::from(MAX_COMPUTE_UNIT_LIMIT);
        // Nothing on: unchanged; the instruction sets the BPF cost to 0.
        assert_eq!(fee(false, false, false), 150 * BASE_FEE_MULTIPLIER);
        // `enable_x1_tx_v1_fees` alone (precompile off: the ML-DSA id is a non-builtin):
        // the configured limit prices the non-builtins; the instruction is
        // ignored.
        assert_eq!(fee(true, false, false), (150 + limit) * BASE_FEE_MULTIPLIER);
        assert_eq!(fee(false, true, false), (150 + limit) * BASE_FEE_MULTIPLIER);
        // Precompile on (with or without the fee model / tx_v1): 16 ML-DSA
        // signatures + the configured limit for the consumer.
        for (tx_v1, fee_model) in [(true, false), (false, false), (true, true), (false, true)] {
            assert_eq!(
                fee(tx_v1, fee_model, true),
                (150 + 16 * 14_400 + limit) * BASE_FEE_MULTIPLIER
            );
        }

        // Legacy messages keep honoring compute-budget instructions, and their
        // ML-DSA pricing still needs the fee model.
        let legacy = new_sanitized_message(Message::new(
            &[
                consumer_ix(&payer),
                ComputeBudgetInstruction::set_compute_unit_limit(0),
            ],
            Some(&payer),
        ));
        for gates in [
            (true, true, true),
            (true, false, true),
            (false, false, false),
        ] {
            assert_eq!(
                calculate_fee(&legacy, 5000, 0, features(gates.0, gates.1, gates.2)),
                150 * BASE_FEE_MULTIPLIER
            );
        }
        let legacy = new_sanitized_message(Message::new(&[mldsa_ix(1)], Some(&payer)));
        assert_eq!(
            calculate_fee(&legacy, 5000, 0, features(true, false, true)),
            2_000_000
        );
        assert_eq!(
            calculate_fee(&legacy, 5000, 0, features(true, true, true)),
            144_000
        );
    }

    /// The v1 fee rules follow `enable_x1_tx_v1_fees` (or an ML-DSA fee gate),
    /// not `enable_tx_v1` (with `enable_tx_v1` alone v1 is not accepted).
    #[test]
    fn test_v1_fee_rules_follow_x1_gate_not_enable_tx_v1() {
        let features = |active: &[Pubkey]| {
            let mut feature_set = FeatureSet::default();
            for id in active {
                feature_set.activate(id, 0);
            }
            FeeFeatures::from(&feature_set)
        };
        assert!(!features(&[]).v1_fee_rules());
        assert!(!features(&[agave_feature_set::enable_tx_v1::id()]).v1_fee_rules());
        assert!(features(&[enable_x1_tx_v1_fees::id()]).v1_fee_rules());
        assert!(
            features(&[
                agave_feature_set::enable_tx_v1::id(),
                enable_x1_tx_v1_fees::id()
            ])
            .v1_fee_rules()
        );
        assert!(features(&[enable_mldsa_fee_model::id()]).v1_fee_rules());
        assert!(features(&[enable_mldsa_precompile::id()]).v1_fee_rules());
    }

    /// `enable_x1_tx_v1_fees` active, both ML-DSA gates off: v1 messages get
    /// the v1 rules (limit priced, floor), so no v1 transaction is free or
    /// priced from compute-budget instructions.
    #[test]
    fn test_v1_fee_rules_tx_v1_only() {
        let payer = Pubkey::new_unique();
        let features = FeeFeatures {
            enable_x1_tx_v1_fees: true,
            enable_mldsa_fee_model: false,
            enable_mldsa_precompile: false,
            ..fee_features(true, false, true)
        };
        assert!(features.v1_fee_rules());
        // Unset / zero limit: 0 CU of non-builtin work, the floor applies even
        // without enforce_minimum_transaction_fee.
        let message = v1_message(&payer, &[consumer_ix(&payer)], None);
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(0), features),
            MINIMUM_BASE_FEE
        );
        // Configured limit prices the non-builtin work.
        let message = v1_message(&payer, &[consumer_ix(&payer)], Some(50_000));
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(50_000), features),
            500_000
        );
        // Legacy: unchanged (no floor without enforce_minimum_transaction_fee).
        let empty = new_sanitized_message(Message::new(&[], Some(&payer)));
        assert_eq!(calculate_fee(&empty, 5000, 0, features), 0);
    }

    /// A v1 SanitizedMessage (plus its serialized transaction size) with one
    /// payer signature and one instruction padded to `data_len` bytes.
    fn v1_sized_message(
        data_len: usize,
        config: solana_message::v1::TransactionConfig,
    ) -> (SanitizedMessage, usize) {
        let payer = Keypair::new();
        let ix = solana_instruction::Instruction::new_with_bytes(
            Pubkey::new_unique(),
            &vec![7u8; data_len],
            vec![solana_instruction::AccountMeta::new(
                Pubkey::new_unique(),
                false,
            )],
        );
        let mut message =
            solana_message::v1::Message::try_compile(&payer.pubkey(), &[ix], Hash::default())
                .unwrap();
        message.config = config;
        let versioned = solana_message::VersionedMessage::V1(message);
        let tx = solana_transaction::versioned::VersionedTransaction::try_new(
            versioned.clone(),
            &[&payer],
        )
        .unwrap();
        let size = wincode::serialized_size(&tx).unwrap() as usize;
        let sanitized = SanitizedMessage::try_new(
            solana_message::SanitizedVersionedMessage::try_new(versioned).unwrap(),
            solana_message::SimpleAddressLoader::Disabled,
            &ReservedAccountKeys::empty_key_set(),
        )
        .unwrap();
        (sanitized, size)
    }

    fn fee_features_8k(enable_tx_v1_8k: bool) -> FeeFeatures {
        FeeFeatures {
            enable_tx_v1_8k,
            ..fee_features(true, true, true)
        }
    }

    #[allow(clippy::arithmetic_side_effects)]
    #[test_case(0)]
    #[test_case(100)]
    #[test_case(4_000)]
    #[test_case(8_000)]
    fn test_v1_billable_transaction_size_matches_wire_size(data_len: usize) {
        // Without config values the billable size is the exact wire size.
        let (message, size) =
            v1_sized_message(data_len, solana_message::v1::TransactionConfig::default());
        assert_eq!(v1_billable_transaction_size(&message), size as u64);

        // Config values are excluded (here: CU limit + priority fee = 12 bytes).
        let config = solana_message::v1::TransactionConfig {
            compute_unit_limit: Some(1_000),
            priority_fee: Some(1),
            ..Default::default()
        };
        let (message, size) = v1_sized_message(data_len, config);
        assert_eq!(v1_billable_transaction_size(&message), size as u64 - 12);
    }

    #[allow(clippy::arithmetic_side_effects)]
    #[test]
    fn test_large_transaction_size_fee() {
        let at = |size: usize| {
            let (probe, probe_size) =
                v1_sized_message(512, solana_message::v1::TransactionConfig::default());
            let _ = probe;
            let (message, actual) = v1_sized_message(
                size - (probe_size - 512),
                solana_message::v1::TransactionConfig::default(),
            );
            assert_eq!(actual, size);
            message
        };
        // gate off: never a surcharge
        assert_eq!(
            large_transaction_size_fee(&at(8192), fee_features_8k(false)),
            0
        );
        // gate on
        assert_eq!(
            large_transaction_size_fee(&at(4000), fee_features_8k(true)),
            0
        );
        assert_eq!(
            large_transaction_size_fee(&at(4096), fee_features_8k(true)),
            0
        );
        assert_eq!(
            large_transaction_size_fee(&at(4097), fee_features_8k(true)),
            10
        );
        assert_eq!(
            large_transaction_size_fee(&at(8192), fee_features_8k(true)),
            40_960
        );
        // legacy: never a surcharge
        let payer = Keypair::new();
        let legacy = new_sanitized_message(Message::new(
            &[system_instruction::transfer(
                &payer.pubkey(),
                &Pubkey::new_unique(),
                1,
            )],
            Some(&payer.pubkey()),
        ));
        assert_eq!(
            large_transaction_size_fee(&legacy, fee_features_8k(true)),
            0
        );
    }

    #[test]
    fn test_calculate_fee_includes_size_surcharge() {
        let (message, size) =
            v1_sized_message(7_000, solana_message::v1::TransactionConfig::default());
        assert!(size > 4096);
        let off = calculate_fee(&message, 5000, 0, fee_features_8k(false));
        let on = calculate_fee(&message, 5000, 0, fee_features_8k(true));
        assert_eq!(on - off, (size as u64 - 4096) * 10);
        // The surcharge is part of the base fee, not the prioritization fee.
        let details = calculate_fee_details(&message, 5000, 7, fee_features_8k(true));
        assert_eq!(details.prioritization_fee(), 7);
        assert_eq!(details.transaction_fee(), on);
        // Fee-less banks stay fee-less.
        assert_eq!(calculate_fee(&message, 0, 0, fee_features_8k(true)), 0);
    }

    #[allow(clippy::arithmetic_side_effects)]
    /// Sign and sanitize a v1 message; returns it with its exact serialized
    /// transaction size and its config-value bytes.
    fn signed_v1(
        instructions: &[solana_instruction::Instruction],
        signers: &[&Keypair],
        config: solana_message::v1::TransactionConfig,
    ) -> (SanitizedMessage, u64, u64) {
        let message = solana_message::v1::Message::try_compile_with_config(
            &signers[0].pubkey(),
            instructions,
            Hash::new_from_array([3u8; 32]),
            config,
        )
        .unwrap();
        let num_signatures = u64::from(message.header.num_required_signatures);
        let message_size = message.size() as u64;
        let config_size = message.config.size() as u64;
        let versioned = solana_message::VersionedMessage::V1(message);
        let tx = solana_transaction::versioned::VersionedTransaction::try_new(
            versioned.clone(),
            signers,
        )
        .unwrap();
        let wire = wincode::serialized_size(&tx).unwrap();
        // Two independent oracles for the wire size agree.
        assert_eq!(wire, 1 + message_size + 64 * num_signatures);
        let sanitized = SanitizedMessage::try_new(
            solana_message::SanitizedVersionedMessage::try_new(versioned).unwrap(),
            solana_message::SimpleAddressLoader::Disabled,
            &ReservedAccountKeys::empty_key_set(),
        )
        .unwrap();
        (sanitized, wire, config_size)
    }

    fn full_config() -> solana_message::v1::TransactionConfig {
        solana_message::v1::TransactionConfig {
            priority_fee: Some(1_000),
            compute_unit_limit: Some(200_000),
            loaded_accounts_data_size_limit: Some(64 * 1024),
            heap_size: Some(64 * 1024),
        }
    }

    // Billable size == wire size - config bytes for richer v1 shapes.
    #[allow(clippy::arithmetic_side_effects)]
    #[test_case(false; "no_config")]
    #[test_case(true; "full_config")]
    fn test_v1_billable_size_max_signers(with_config: bool) {
        // 12 signers (v1::MAX_SIGNATURES), each moving lamports.
        let signers: Vec<Keypair> = (0..solana_message::v1::MAX_SIGNATURES)
            .map(|_| Keypair::new())
            .collect();
        let refs: Vec<&Keypair> = signers.iter().collect();
        let dest = Pubkey::new_unique();
        let ixs: Vec<_> = signers
            .iter()
            .map(|k| system_instruction::transfer(&k.pubkey(), &dest, 1))
            .collect();
        let config = if with_config {
            full_config()
        } else {
            solana_message::v1::TransactionConfig::default()
        };
        let (message, wire, config_size) = signed_v1(&ixs, &refs, config);
        assert_eq!(message.num_transaction_signatures(), 12);
        assert_eq!(config_size, if with_config { 20 } else { 0 });
        assert_eq!(v1_billable_transaction_size(&message), wire - config_size);
    }

    #[allow(clippy::arithmetic_side_effects)]
    #[test_case(false; "no_config")]
    #[test_case(true; "full_config")]
    fn test_v1_billable_size_max_instructions(with_config: bool) {
        // 64 instructions (v1::MAX_INSTRUCTIONS) across several programs, with
        // varying account counts and data lengths, adding up to ~8 KiB.
        let payer = Keypair::new();
        let programs: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
        let accounts: Vec<Pubkey> = (0..8).map(|_| Pubkey::new_unique()).collect();
        let ixs: Vec<_> = (0..usize::from(solana_message::v1::MAX_INSTRUCTIONS))
            .map(|i| {
                solana_instruction::Instruction::new_with_bytes(
                    programs[i % programs.len()],
                    &vec![i as u8; 60 + i % 37],
                    accounts
                        .iter()
                        .take(i % (accounts.len() + 1))
                        .map(|a| solana_instruction::AccountMeta::new_readonly(*a, false))
                        .collect(),
                )
            })
            .collect();
        let config = if with_config {
            full_config()
        } else {
            solana_message::v1::TransactionConfig::default()
        };
        let (message, wire, config_size) = signed_v1(&ixs, &[&payer], config);
        assert_eq!(message.instructions().len(), 64);
        assert!(wire > 4096, "{wire}");
        assert_eq!(v1_billable_transaction_size(&message), wire - config_size);
        // and the surcharge is priced off exactly that size
        assert_eq!(
            large_transaction_size_fee(&message, fee_features_8k(true)),
            (wire - config_size - 4096) * 10
        );
    }

    #[allow(clippy::arithmetic_side_effects)]
    #[test_case(false; "no_config")]
    #[test_case(true; "full_config")]
    fn test_v1_billable_size_max_addresses(with_config: bool) {
        // 64 addresses (v1::MAX_ADDRESSES): payer + program + 62 accounts, all
        // referenced by one instruction, plus a second instruction reusing them.
        let payer = Keypair::new();
        let program = Pubkey::new_unique();
        let metas: Vec<_> = (0..62)
            .map(|i| {
                if i % 2 == 0 {
                    solana_instruction::AccountMeta::new(Pubkey::new_unique(), false)
                } else {
                    solana_instruction::AccountMeta::new_readonly(Pubkey::new_unique(), false)
                }
            })
            .collect();
        let ixs = vec![
            solana_instruction::Instruction::new_with_bytes(program, &[1u8; 3_000], metas.clone()),
            solana_instruction::Instruction::new_with_bytes(
                program,
                &[2u8; 10],
                metas[..5].to_vec(),
            ),
        ];
        let config = if with_config {
            full_config()
        } else {
            solana_message::v1::TransactionConfig::default()
        };
        let (message, wire, config_size) = signed_v1(&ixs, &[&payer], config);
        assert_eq!(
            message.account_keys().len(),
            usize::from(solana_message::v1::MAX_ADDRESSES)
        );
        assert_eq!(v1_billable_transaction_size(&message), wire - config_size);
    }

    /// A v1 transaction whose only instruction is a genuine simple vote with
    /// `padding` trailing bytes appended to the instruction data.
    fn padded_v1_vote(padding: usize) -> (SanitizedMessage, u64) {
        let vote_account = Keypair::new();
        let authorized_voter = Keypair::new();
        let mut ix = vote_instruction::vote(
            &vote_account.pubkey(),
            &authorized_voter.pubkey(),
            Vote::new(vec![1, 2, 3], Hash::default()),
        );
        ix.data.extend(std::iter::repeat_n(0u8, padding));
        let (message, wire, config_size) = signed_v1(
            &[ix],
            &[&authorized_voter],
            solana_message::v1::TransactionConfig::default(),
        );
        assert_eq!(config_size, 0);
        (message, wire)
    }

    // The vote fee exemption waives the compute-unit fee, not the
    // enable_tx_v1_8k size surcharge.
    #[test]
    fn test_padded_v1_vote_pays_size_surcharge() {
        let (probe, probe_wire) = padded_v1_vote(0);
        assert!(probe_wire < 1232);
        let (vote_8k, wire) = padded_v1_vote(8192 - probe_wire as usize);
        assert_eq!(wire, 8192);

        for features in [fee_features_8k(true), fee_features_8k(false)] {
            // Both still qualify for the vote exemption (the decoder tolerates
            // trailing bytes), so exemption status / vote admission is unchanged.
            assert!(is_vote_fee_exempt(&probe, features));
            assert!(is_vote_fee_exempt(&vote_8k, features));
            // An honest small vote pays 0 either way.
            assert_eq!(calculate_fee(&probe, 5000, 0, features), 0);
            assert_eq!(
                calculate_fee_details(&probe, 5000, 0, features),
                FeeDetails::default()
            );
        }

        // Gate on: the padded vote pays exactly the size surcharge (8192 - 4096
        // bytes x 10 lamports), as base fee, and no prioritization fee.
        let details = calculate_fee_details(&vote_8k, 5000, 99, fee_features_8k(true));
        assert_eq!(details.transaction_fee(), 40_960);
        assert_eq!(details.prioritization_fee(), 0);
        assert_eq!(
            calculate_fee(&vote_8k, 5000, 0, fee_features_8k(true)),
            40_960
        );

        // Gate off: unchanged from before (0). Such a transaction cannot pass the
        // 4096-byte limit with the gate off anyway.
        assert_eq!(
            calculate_fee_details(&vote_8k, 5000, 99, fee_features_8k(false)),
            FeeDetails::default()
        );

        // A vote padded just past 4096 bytes pays per byte above 4096.
        let (vote_4097, wire) = padded_v1_vote(4097 - probe_wire as usize);
        assert_eq!(wire, 4097);
        assert_eq!(
            calculate_fee(&vote_4097, 5000, 0, fee_features_8k(true)),
            10
        );
        // Fee-less banks stay fee-less.
        assert_eq!(calculate_fee(&vote_8k, 0, 0, fee_features_8k(true)), 0);
    }

    // ---- X1 `enable_x1_tx_v1_fees`: v1 fee follows `TransactionConfig` ----

    fn fee_features_v1(enable_x1_tx_v1_fees: bool) -> FeeFeatures {
        FeeFeatures {
            enable_x1_tx_v1_fees,
            ..fee_features(true, false, false)
        }
    }

    fn non_builtin_ix() -> solana_instruction::Instruction {
        solana_instruction::Instruction::new_with_bytes(Pubkey::new_unique(), &[7; 8], vec![])
    }

    fn v1_message_with_limit(
        payer: &Keypair,
        instructions: &[solana_instruction::Instruction],
        compute_unit_limit: Option<u32>,
    ) -> SanitizedMessage {
        let config = solana_message::v1::TransactionConfig {
            compute_unit_limit,
            ..solana_message::v1::TransactionConfig::default()
        };
        signed_v1(instructions, &[payer], config).0
    }

    #[test]
    fn test_v1_fee_gate_off_keeps_instruction_pricing() {
        // Gate off: historical behaviour. The v1 limit is ignored and a
        // SetComputeUnitLimit instruction overrides the non-builtin default.
        let payer = Keypair::new();
        let features = fee_features_v1(false);
        for limit in [None, Some(0), Some(1_000_000)] {
            let message = v1_message_with_limit(&payer, &[non_builtin_ix()], limit);
            assert_eq!(
                calculate_fee_with_compute_unit_limit(&message, 5000, 0, limit, features),
                2_000_000
            );
        }
        let message = v1_message_with_limit(
            &payer,
            &[
                ComputeBudgetInstruction::set_compute_unit_limit(0),
                non_builtin_ix(),
            ],
            Some(1_400_000),
        );
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, Some(1_400_000), features),
            1_500
        );
    }

    #[test]
    fn test_v1_fee_gate_on_honors_config_compute_unit_limit() {
        let payer = Keypair::new();
        let features = fee_features_v1(true);
        let fee = |ixs: &[solana_instruction::Instruction], limit: Option<u32>| {
            let message = v1_message_with_limit(&payer, ixs, limit);
            calculate_fee_with_compute_unit_limit(&message, 5000, 0, limit, features)
        };
        // The configured limit replaces the 200,000-CU default ...
        assert_eq!(fee(&[non_builtin_ix()], Some(1_000_000)), 10_000_000);
        assert_eq!(fee(&[non_builtin_ix()], Some(5_000)), 50_000);
        assert_eq!(
            fee(&[non_builtin_ix(), non_builtin_ix()], Some(300_000)),
            3_000_000
        );
        // ... clamped to MAX_COMPUTE_UNIT_LIMIT ...
        assert_eq!(fee(&[non_builtin_ix()], Some(u32::MAX)), 14_000_000);
        // ... a zero limit still pays the minimum base fee ...
        assert_eq!(fee(&[non_builtin_ix()], Some(0)), MINIMUM_BASE_FEE);
        // ... and builtins keep their fixed cost on top.
        assert_eq!(
            fee(
                &[
                    system_instruction::transfer(&payer.pubkey(), &Pubkey::new_unique(), 1),
                    non_builtin_ix()
                ],
                Some(10_000)
            ),
            101_500
        );
        // A SetComputeUnitLimit instruction is ignored: it does not set a v1
        // transaction's limit (only its own 150 CU builtin cost counts).
        assert_eq!(
            fee(
                &[
                    ComputeBudgetInstruction::set_compute_unit_limit(0),
                    non_builtin_ix()
                ],
                Some(1_400_000)
            ),
            14_001_500
        );
        // Without the configured limit (callers of plain `calculate_fee`) the
        // instruction is still ignored and the default stands.
        let message = v1_message_with_limit(
            &payer,
            &[
                ComputeBudgetInstruction::set_compute_unit_limit(0),
                non_builtin_ix(),
            ],
            Some(1_400_000),
        );
        assert_eq!(calculate_fee(&message, 5000, 0, features), 2_001_500);
        // Priority fee is added on top; a fee-less bank stays fee-less.
        let message = v1_message_with_limit(&payer, &[non_builtin_ix()], Some(1_000));
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 5000, 777, Some(1_000), features),
            10_777
        );
        assert_eq!(
            calculate_fee_with_compute_unit_limit(&message, 0, 777, Some(1_000), features),
            0
        );
    }

    #[test]
    fn test_v1_fee_gate_does_not_change_legacy_or_v0() {
        let payer = Keypair::new();
        let cases = [
            vec![non_builtin_ix()],
            vec![
                ComputeBudgetInstruction::set_compute_unit_limit(0),
                non_builtin_ix(),
            ],
            vec![
                ComputeBudgetInstruction::set_compute_unit_limit(10_000),
                non_builtin_ix(),
            ],
            vec![],
        ];
        for ixs in cases {
            let legacy = new_sanitized_message(Message::new(&ixs, Some(&payer.pubkey())));
            let v0 = SanitizedMessage::try_new(
                solana_message::SanitizedVersionedMessage::try_new(
                    solana_message::VersionedMessage::V0(
                        solana_message::v0::Message::try_compile(
                            &payer.pubkey(),
                            &ixs,
                            &[],
                            Hash::default(),
                        )
                        .unwrap(),
                    ),
                )
                .unwrap(),
                solana_message::SimpleAddressLoader::Enabled(
                    solana_message::v0::LoadedAddresses::default(),
                ),
                &ReservedAccountKeys::empty_key_set(),
            )
            .unwrap();
            for message in [&legacy, &v0] {
                for limit in [None, Some(0), Some(1_000_000)] {
                    assert_eq!(
                        calculate_fee_with_compute_unit_limit(
                            message,
                            5000,
                            3,
                            limit,
                            fee_features_v1(true)
                        ),
                        calculate_fee(message, 5000, 3, fee_features_v1(false)),
                    );
                }
            }
        }
    }

    // ---- X1 `enable_mldsa_87`: per-level ML-DSA price -------------------

    fn auth_ix(scheme: u8) -> solana_instruction::Instruction {
        solana_instruction::Instruction::new_with_bytes(
            x1_mldsa_account::id(),
            &[1, 1, 0, scheme],
            vec![],
        )
    }

    // (enable_mldsa_87, scheme, expected CU besides the 150-CU transfer)
    #[allow(clippy::arithmetic_side_effects)]
    #[test_case(true, x1_mldsa_account::SCHEME_MLDSA_44, 14_400; "44_gate_on")]
    #[test_case(false, x1_mldsa_account::SCHEME_MLDSA_44, 14_400; "44_gate_off")]
    #[test_case(true, x1_mldsa_account::SCHEME_MLDSA_87, 38_400; "87_gate_on")]
    #[test_case(false, x1_mldsa_account::SCHEME_MLDSA_87, 14_400; "87_gate_off")]
    #[test_case(true, 2, 14_400; "65_reserved_gate_on")]
    fn test_mldsa_87_account_auth_fee(enable_mldsa_87: bool, scheme: u8, cu: u64) {
        let payer = Pubkey::new_unique();
        let transfer = system_instruction::transfer(&payer, &Pubkey::new_unique(), 1);
        let message = new_sanitized_message(Message::new(
            &[transfer.clone(), auth_ix(scheme)],
            Some(&payer),
        ));
        let features = FeeFeatures {
            enable_mldsa_accounts: true,
            enable_mldsa_87,
            ..fee_features(true, true, true)
        };
        assert_eq!(
            calculate_fee(&message, 5000, 0, features),
            (150 + cu) * BASE_FEE_MULTIPLIER
        );
        // Only the first counted signer is priced (one signer per
        // transaction), whatever the level of later auth instructions.
        let message = new_sanitized_message(Message::new(
            &[
                transfer,
                auth_ix(scheme),
                auth_ix(x1_mldsa_account::SCHEME_MLDSA_87),
            ],
            Some(&payer),
        ));
        assert_eq!(
            calculate_fee(&message, 5000, 0, features),
            (150 + cu) * BASE_FEE_MULTIPLIER
        );
    }

    fn mldsa_ix_levels(levels: &[u8]) -> solana_instruction::Instruction {
        let mut data = vec![levels.len() as u8, 0];
        for level in levels {
            data.extend_from_slice(
                &x1_mldsa_program::MlDsaSignatureOffsets {
                    parameter_set: *level,
                    ..Default::default()
                }
                .to_bytes(),
            );
        }
        solana_instruction::Instruction::new_with_bytes(x1_mldsa_program::id(), &data, vec![])
    }

    #[allow(clippy::arithmetic_side_effects)]
    #[test_case(&[44], false, 14_400; "44_off")]
    #[test_case(&[44], true, 14_400; "44_on")]
    #[test_case(&[65], true, 14_400; "65_on")]
    #[test_case(&[87], false, 14_400; "87_off")]
    #[test_case(&[87], true, 38_400; "87_on")]
    #[test_case(&[87, 44, 87], true, 38_400 * 2 + 14_400; "mixed_on")]
    #[test_case(&[87, 44, 87], false, 14_400 * 3; "mixed_off")]
    fn test_mldsa_87_precompile_fee(levels: &[u8], enable_mldsa_87: bool, cu: u64) {
        let payer = Pubkey::new_unique();
        let message = new_sanitized_message(Message::new(&[mldsa_ix_levels(levels)], Some(&payer)));
        let features = FeeFeatures {
            enable_mldsa_87,
            ..mldsa_fee_features(true)
        };
        assert_eq!(
            calculate_fee(&message, 5000, 0, features),
            cu * BASE_FEE_MULTIPLIER
        );
        // the constants come from one place
        assert_eq!(
            x1_mldsa_program::verify_compute_units(87, enable_mldsa_87),
            if enable_mldsa_87 { 38_400 } else { 14_400 }
        );
    }

    /// A native ML-DSA-87 transfer (7,487 bytes) pays the ML-DSA-87 signer
    /// price plus the `enable_tx_v1_8k` size surcharge; ML-DSA-44 is
    /// unchanged and pays no surcharge.
    #[test]
    fn test_native_transfer_fee_per_level() {
        use x1_mldsa_account::builder::{MlDsaAccountKeypair, transfer};
        let sanitize = |tx: &solana_transaction::versioned::VersionedTransaction| {
            SanitizedMessage::try_new(
                solana_message::SanitizedVersionedMessage::try_new(tx.message.clone()).unwrap(),
                solana_message::SimpleAddressLoader::Disabled,
                &ReservedAccountKeys::empty_key_set(),
            )
            .unwrap()
        };
        let features = FeeFeatures {
            enable_mldsa_accounts: true,
            enable_mldsa_87: true,
            enable_tx_v1_8k: true,
            enable_x1_tx_v1_fees: true,
            ..fee_features(true, true, true)
        };
        let to = Pubkey::new_unique();
        let tx44 = transfer(
            &MlDsaAccountKeypair::from_seed_44(&[1; 32]),
            &to,
            1,
            Hash::default(),
        )
        .unwrap();
        let tx87 = transfer(
            &MlDsaAccountKeypair::from_seed_87(&[1; 32]),
            &to,
            1,
            Hash::default(),
        )
        .unwrap();
        let size87 = wincode::serialized_size(&tx87).unwrap();
        assert_eq!(size87, 7487);
        let m44 = sanitize(&tx44);
        let m87 = sanitize(&tx87);
        assert_eq!(calculate_fee(&m44, 5000, 0, features), (150 + 14_400) * 10);
        // billable size excludes the 8 config bytes (CU limit + loaded data)
        let surcharge = (size87 - 8 - 4096) * V1_LARGE_TRANSACTION_LAMPORTS_PER_BYTE;
        assert_eq!(large_transaction_size_fee(&m87, features), surcharge);
        assert_eq!(
            calculate_fee(&m87, 5000, 0, features),
            (150 + 38_400) * 10 + surcharge
        );
        assert_eq!(surcharge, 33_830);
        // enable_mldsa_87 off: priced as before the gate (the transaction is
        // rejected at signature verification anyway)
        let off = FeeFeatures {
            enable_mldsa_87: false,
            ..features
        };
        assert_eq!(
            calculate_fee(&m87, 5000, 0, off),
            (150 + 14_400) * 10 + surcharge
        );
    }
}
