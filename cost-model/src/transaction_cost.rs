use {
    crate::block_cost_limits,
    solana_pubkey::Pubkey,
    solana_runtime_transaction::transaction_meta::TransactionMeta,
    solana_svm_transaction::svm_message::{SVMMessage, SVMStaticMessage},
    solana_transaction::versioned::TransactionVersion,
};

/// Largest `TransactionConfig` value section of a v1 message: priority fee (8)
/// plus compute-unit limit, loaded-accounts-data limit and heap size (4 each).
const V1_MAX_CONFIG_VALUE_BYTES: u64 = 20;

/// Bytes taken by a compact-u16 ("short vec") length prefix for `len`.
fn short_vec_len(len: usize) -> u64 {
    match len {
        0..=0x7f => 1,
        0x80..=0x3fff => 2,
        _ => 3,
    }
}

/// Serialized (wire) size in bytes of the transaction carrying `message`,
/// signatures included, as used by the `enable_tx_v1_8k` per-block byte
/// budget ([`block_cost_limits::MAX_BLOCK_TX_BYTES`]).
///
/// Exact for legacy and v0 transactions. For v1 transactions the
/// `TransactionConfig` values are not exposed by [`SVMStaticMessage`], so the
/// largest possible config section (20 bytes) is counted instead: an upper
/// bound that over-counts by at most 20 bytes. The value depends only on the
/// message, so the leader and every replaying validator compute the same size.
pub fn transaction_wire_size(message: &impl SVMStaticMessage) -> u64 {
    const SIGNATURE: u64 = 64;
    const ADDRESS: u64 = 32;
    const HEADER: u64 = 3;
    const BLOCKHASH: u64 = 32;

    let num_signatures = message.num_transaction_signatures();
    let num_keys = message.static_account_keys().len();
    let signatures = SIGNATURE.saturating_mul(num_signatures);
    let keys = ADDRESS.saturating_mul(num_keys as u64);

    match message.version() {
        TransactionVersion::Legacy(_) | TransactionVersion::Number(0) => {
            let instructions = message
                .instructions_iter()
                .map(|ix| {
                    1u64 // program id index
                        .saturating_add(short_vec_len(ix.accounts.len()))
                        .saturating_add(ix.accounts.len() as u64)
                        .saturating_add(short_vec_len(ix.data.len()))
                        .saturating_add(ix.data.len() as u64)
                })
                .fold(0u64, u64::saturating_add);
            let mut size = short_vec_len(num_signatures as usize)
                .saturating_add(signatures)
                .saturating_add(HEADER)
                .saturating_add(short_vec_len(num_keys))
                .saturating_add(keys)
                .saturating_add(BLOCKHASH)
                .saturating_add(short_vec_len(message.num_instructions()))
                .saturating_add(instructions);
            if message.version() == TransactionVersion::Number(0) {
                let lookups = message
                    .message_address_table_lookups()
                    .map(|lookup| {
                        ADDRESS
                            .saturating_add(short_vec_len(lookup.writable_indexes.len()))
                            .saturating_add(lookup.writable_indexes.len() as u64)
                            .saturating_add(short_vec_len(lookup.readonly_indexes.len()))
                            .saturating_add(lookup.readonly_indexes.len() as u64)
                    })
                    .fold(0u64, u64::saturating_add);
                size = size
                    .saturating_add(1) // version prefix
                    .saturating_add(short_vec_len(message.num_lookup_tables()))
                    .saturating_add(lookups);
            }
            size
        }
        _ => {
            // SIMD-0385 v1: version byte, header, config mask, lifetime
            // specifier, u8 instruction and address counts, addresses, config
            // values, per-instruction headers (program index, u8 account count,
            // u16 data length), instruction payloads, then the signatures.
            const V1_FIXED: u64 = 1 + 3 + 4 + 32 + 1 + 1;
            const V1_INSTRUCTION_HEADER: u64 = 4;
            let instructions = message
                .instructions_iter()
                .map(|ix| {
                    V1_INSTRUCTION_HEADER
                        .saturating_add(ix.accounts.len() as u64)
                        .saturating_add(ix.data.len() as u64)
                })
                .fold(0u64, u64::saturating_add);
            V1_FIXED
                .saturating_add(keys)
                .saturating_add(V1_MAX_CONFIG_VALUE_BYTES)
                .saturating_add(instructions)
                .saturating_add(signatures)
        }
    }
}

/// `TransactionCost`` is used to represent resources required to process a
/// transaction, denominated in Compute Units (CUs). Resources required to
/// process a regular transaction often include an array of variables, such as
/// execution cost, loaded bytes, write lock and read lock etc.
///
/// SimpleVote has a simpler and pre-determined format. It has:
///  - 1 or 2 signatures
///  - 2 write locks
///  - 1 vote instruction
///  - less than 32k (page size) accounts to load
///
/// Its cost therefore can be static #33269.
const SIMPLE_VOTE_USAGE_COST: u64 = 3428;

#[derive(Debug)]
pub enum TransactionCost<'a, Tx> {
    SimpleVote { transaction: &'a Tx },
    Transaction(UsageCostDetails<'a, Tx>),
}

impl<Tx: TransactionMeta> TransactionCost<'_, Tx> {
    pub fn sum(&self) -> u64 {
        #![allow(clippy::assertions_on_constants)]
        match self {
            Self::SimpleVote { .. } => {
                const _: () = assert!(
                    SIMPLE_VOTE_USAGE_COST
                        == solana_vote_program::vote_processor::DEFAULT_COMPUTE_UNITS
                            + block_cost_limits::SIGNATURE_COST
                            + 2 * block_cost_limits::WRITE_LOCK_UNITS
                            + 8
                );

                SIMPLE_VOTE_USAGE_COST
            }
            Self::Transaction(usage_cost) => usage_cost.sum(),
        }
    }

    pub fn programs_execution_cost(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => solana_vote_program::vote_processor::DEFAULT_COMPUTE_UNITS,
            Self::Transaction(usage_cost) => usage_cost.programs_execution_cost,
        }
    }

    pub fn should_track_as_simple_vote(&self) -> bool {
        match self {
            Self::SimpleVote { .. } => true,
            Self::Transaction(_) => false,
        }
    }

    pub fn data_bytes_cost(&self) -> u16 {
        match self {
            Self::SimpleVote { .. } => 0,
            Self::Transaction(usage_cost) => usage_cost.data_bytes_cost,
        }
    }

    pub fn allocated_accounts_data_size(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => 0,
            Self::Transaction(usage_cost) => usage_cost.allocated_accounts_data_size,
        }
    }

    pub fn loaded_accounts_data_size_cost(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => 8, // simple-vote loads less than 32K account data,
            // the cost round up to be one page (32K) cost: 8CU
            Self::Transaction(usage_cost) => usage_cost.loaded_accounts_data_size_cost,
        }
    }

    pub fn signature_cost(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => block_cost_limits::SIGNATURE_COST,
            Self::Transaction(usage_cost) => usage_cost.signature_cost,
        }
    }

    pub fn write_lock_cost(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => block_cost_limits::WRITE_LOCK_UNITS.saturating_mul(2),
            Self::Transaction(usage_cost) => usage_cost.write_lock_cost,
        }
    }
}

impl<Tx: SVMMessage> TransactionCost<'_, Tx> {
    pub fn writable_accounts(&self) -> impl Iterator<Item = &Pubkey> {
        let transaction = match self {
            Self::SimpleVote { transaction } => transaction,
            Self::Transaction(usage_cost) => usage_cost.transaction,
        };
        transaction
            .account_keys()
            .iter()
            .enumerate()
            .filter_map(|(index, key)| transaction.is_writable(index).then_some(key))
    }
}

impl<Tx: SVMStaticMessage> TransactionCost<'_, Tx> {
    /// Wire size of the transaction, see [`transaction_wire_size`].
    pub fn transaction_wire_size(&self) -> u64 {
        match self {
            Self::SimpleVote { transaction } => transaction_wire_size(*transaction),
            Self::Transaction(usage_cost) => transaction_wire_size(usage_cost.transaction),
        }
    }

    /// Bytes this transaction counts toward the per-block byte budget
    /// (`MAX_BLOCK_TX_BYTES`, active with `enable_tx_v1`): its wire size if it
    /// is a v1 transaction, 0 for legacy and v0 transactions and votes. Only
    /// v1 bytes count, so a block without v1 transactions (every block that
    /// was valid before `enable_tx_v1`) can never exceed the budget.
    pub fn block_budget_bytes(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => 0,
            Self::Transaction(usage_cost) => {
                if usage_cost.transaction.version() == TransactionVersion::Number(1) {
                    transaction_wire_size(usage_cost.transaction)
                } else {
                    0
                }
            }
        }
    }
}

impl<Tx: TransactionMeta> TransactionCost<'_, Tx> {
    pub fn num_transaction_signatures(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => 1,
            Self::Transaction(usage_cost) => usage_cost
                .transaction
                .signature_details()
                .num_transaction_signatures(),
        }
    }

    pub fn num_secp256k1_instruction_signatures(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => 0,
            Self::Transaction(usage_cost) => usage_cost
                .transaction
                .signature_details()
                .num_secp256k1_instruction_signatures(),
        }
    }

    pub fn num_ed25519_instruction_signatures(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => 0,
            Self::Transaction(usage_cost) => usage_cost
                .transaction
                .signature_details()
                .num_ed25519_instruction_signatures(),
        }
    }

    pub fn num_secp256r1_instruction_signatures(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => 0,
            Self::Transaction(usage_cost) => usage_cost
                .transaction
                .signature_details()
                .num_secp256r1_instruction_signatures(),
        }
    }

    pub fn num_mldsa_instruction_signatures(&self) -> u64 {
        match self {
            Self::SimpleVote { .. } => 0,
            Self::Transaction(usage_cost) => {
                usage_cost.transaction.num_mldsa_instruction_signatures()
            }
        }
    }
}

// costs are stored in number of 'compute unit's
#[derive(Debug)]
pub struct UsageCostDetails<'a, Tx> {
    pub transaction: &'a Tx,
    pub signature_cost: u64,
    pub write_lock_cost: u64,
    pub data_bytes_cost: u16,
    pub programs_execution_cost: u64,
    pub loaded_accounts_data_size_cost: u64,
    pub allocated_accounts_data_size: u64,
}

impl<Tx> UsageCostDetails<'_, Tx> {
    pub fn sum(&self) -> u64 {
        self.signature_cost
            .saturating_add(self.write_lock_cost)
            .saturating_add(u64::from(self.data_bytes_cost))
            .saturating_add(self.programs_execution_cost)
            .saturating_add(self.loaded_accounts_data_size_cost)
    }
}

#[cfg(feature = "dev-context-only-utils")]
#[derive(Debug)]
pub struct WritableKeysTransaction {
    pub writable_keys: Vec<Pubkey>,
    pub is_simple_vote: bool,
}

#[cfg(feature = "dev-context-only-utils")]
impl WritableKeysTransaction {
    pub fn new(writable_keys: Vec<Pubkey>) -> Self {
        WritableKeysTransaction {
            writable_keys,
            is_simple_vote: false,
        }
    }
}

#[cfg(feature = "dev-context-only-utils")]
impl solana_svm_transaction::svm_message::SVMStaticMessage for WritableKeysTransaction {
    fn version(&self) -> solana_transaction::versioned::TransactionVersion {
        unimplemented!("WritableKeysTransaction::version")
    }

    fn num_transaction_signatures(&self) -> u64 {
        unimplemented!("WritableKeysTransaction::num_transaction_signatures")
    }

    fn num_write_locks(&self) -> u64 {
        unimplemented!("WritableKeysTransaction::num_write_locks")
    }

    fn recent_blockhash(&self) -> &solana_hash::Hash {
        unimplemented!("WritableKeysTransaction::recent_blockhash")
    }

    fn num_instructions(&self) -> usize {
        unimplemented!("WritableKeysTransaction::num_instructions")
    }

    fn instructions_iter(
        &self,
    ) -> impl Iterator<Item = solana_svm_transaction::instruction::SVMInstruction<'_>> {
        core::iter::empty()
    }

    fn program_instructions_iter(
        &self,
    ) -> impl Iterator<
        Item = (
            &Pubkey,
            solana_svm_transaction::instruction::SVMInstruction<'_>,
        ),
    > + Clone {
        core::iter::empty()
    }

    fn static_account_keys(&self) -> &[Pubkey] {
        &self.writable_keys
    }

    fn fee_payer(&self) -> &Pubkey {
        unimplemented!("WritableKeysTransaction::fee_payer")
    }

    fn num_lookup_tables(&self) -> usize {
        unimplemented!("WritableKeysTransaction::num_lookup_tables")
    }

    fn message_address_table_lookups(
        &self,
    ) -> impl Iterator<
        Item = solana_svm_transaction::message_address_table_lookup::SVMMessageAddressTableLookup<
            '_,
        >,
    > {
        core::iter::empty()
    }
}

#[cfg(feature = "dev-context-only-utils")]
impl solana_svm_transaction::svm_message::SVMMessage for WritableKeysTransaction {
    fn account_keys(&self) -> solana_message::AccountKeys<'_> {
        solana_message::AccountKeys::new(&self.writable_keys, None)
    }

    fn is_writable(&self, _index: usize) -> bool {
        true
    }

    fn is_signer(&self, _index: usize) -> bool {
        unimplemented!("WritableKeysTransaction::is_signer")
    }

    fn is_invoked(&self, _key_index: usize) -> bool {
        unimplemented!("WritableKeysTransaction::is_invoked")
    }
}

#[cfg(feature = "dev-context-only-utils")]
impl solana_svm_transaction::svm_transaction::SVMTransaction for WritableKeysTransaction {
    fn signature(&self) -> &solana_signature::Signature {
        unimplemented!("WritableKeysTransaction::signature")
    }

    fn signatures(&self) -> &[solana_signature::Signature] {
        unimplemented!("WritableKeysTransaction::signatures")
    }
}

#[cfg(feature = "dev-context-only-utils")]
impl solana_runtime_transaction::transaction_meta::TransactionMeta for WritableKeysTransaction {
    fn implicit_read_locks(&self) -> &[solana_pubkey::Pubkey] {
        &[]
    }

    fn message_hash(&self) -> &solana_hash::Hash {
        unimplemented!("WritableKeysTransaction::message_hash")
    }

    fn is_simple_vote_transaction(&self) -> bool {
        self.is_simple_vote
    }

    fn signature_details(&self) -> &solana_message::TransactionSignatureDetails {
        const DUMMY: solana_message::TransactionSignatureDetails =
            solana_message::TransactionSignatureDetails::new(0, 0, 0, 0);
        &DUMMY
    }

    fn transaction_configuration(
        &self,
        _feature_set: &agave_feature_set::FeatureSet,
    ) -> Result<
        solana_runtime_transaction::transaction_meta::TransactionConfiguration,
        solana_transaction::TransactionError,
    > {
        unimplemented!("WritableKeysTransaction::transaction_configuration")
    }

    fn instruction_data_len(&self) -> u16 {
        unimplemented!("WritableKeysTransaction::instruction_data_len")
    }

    fn num_mldsa_instruction_signatures(&self) -> u64 {
        0
    }

    fn num_mldsa_account_signatures(&self) -> u64 {
        0
    }

    fn num_mldsa_87_instruction_signatures(&self) -> u64 {
        0
    }

    fn num_mldsa_87_account_signatures(&self) -> u64 {
        0
    }
}

#[cfg(feature = "dev-context-only-utils")]
impl solana_runtime_transaction::transaction_with_meta::TransactionWithMeta
    for WritableKeysTransaction
{
    #[allow(refining_impl_trait)]
    fn as_sanitized_transaction(
        &self,
    ) -> std::borrow::Cow<'_, solana_transaction::sanitized::SanitizedTransaction> {
        unimplemented!("WritableKeysTransaction::as_sanitized_transaction");
    }

    fn to_versioned_transaction(&self) -> solana_transaction::versioned::VersionedTransaction {
        unimplemented!("WritableKeysTransaction::to_versioned_transaction")
    }

    fn serialized_size(&self) -> usize {
        unimplemented!("WritableKeysTransaction::serialized_size")
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::cost_model::CostModel,
        agave_feature_set::{FeatureSet, bls_pubkey_management_in_vote_account},
        agave_reserved_account_keys::ReservedAccountKeys,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::SimpleAddressLoader,
        solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
        solana_transaction::{sanitized::MessageHash, versioned::VersionedTransaction},
        solana_vote::vote_transaction,
        solana_vote_program::vote_state::TowerSync,
        test_case::test_matrix,
    };

    fn get_example_transaction() -> VersionedTransaction {
        let node_keypair = Keypair::new();
        let vote_keypair = Keypair::new();
        let auth_keypair = Keypair::new();
        let transaction = vote_transaction::new_tower_sync_transaction(
            TowerSync::default(),
            Hash::default(),
            &node_keypair,
            &vote_keypair,
            &auth_keypair,
            None,
        );

        VersionedTransaction::from(transaction)
    }

    #[test_matrix(
        [false, true],
        [false, true]
    )]
    fn test_vote_transaction_cost(
        remove_simple_vote_from_cost_model: bool,
        simd_0387_enabled: bool,
    ) {
        // SIMD-0387 requires `remove_simple_vote_from_cost_model`.
        if simd_0387_enabled && !remove_simple_vote_from_cost_model {
            return;
        }

        agave_logger::setup();

        use {
            crate::block_cost_limits::INSTRUCTION_DATA_BYTES_COST,
            solana_compute_budget::compute_budget_limits::{
                DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT, MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT,
                MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES,
            },
        };

        // Create a sanitized vote transaction.
        let vote_transaction = RuntimeTransaction::try_create(
            get_example_transaction(),
            MessageHash::Compute,
            Some(true),
            SimpleAddressLoader::Disabled,
            &ReservedAccountKeys::empty_key_set(),
            true,
        )
        .unwrap();

        let mut feature_set = FeatureSet::all_enabled();
        if !remove_simple_vote_from_cost_model {
            feature_set.deactivate(&agave_feature_set::remove_simple_vote_from_cost_model::id());
        }
        if !simd_0387_enabled {
            feature_set.deactivate(&bls_pubkey_management_in_vote_account::id());
        }

        // Verify actual cost matches expected.
        let expected_cost = if !remove_simple_vote_from_cost_model {
            SIMPLE_VOTE_USAGE_COST
        } else {
            // when feature `stop-use-static-simple-vote-tx-cost` is enabled, vote transaction
            // cost is calculated based on its UsageCostDetails too:
            //
            // sample transaction has 2 signatures
            let signature_cost = 2 * block_cost_limits::SIGNATURE_COST;
            // sample transaction has 2 write lock
            let write_lock_cost = 2 * block_cost_limits::WRITE_LOCK_UNITS;
            let data_bytes_cost =
                vote_transaction.instruction_data_len() / (INSTRUCTION_DATA_BYTES_COST as u16);
            // Estimated execution cost depends on whether the Vote program is
            // tracked in cost modeling as a builtin.
            let programs_execution_cost = if simd_0387_enabled {
                // SIMD-0387: Vote program removed from builtin cost modeling.
                DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT as u64
            } else {
                MAX_BUILTIN_ALLOCATION_COMPUTE_UNIT_LIMIT as u64
            };
            // and it has default loaded_account_data_size
            let loaded_accounts_data_size_cost =
                CostModel::calculate_loaded_accounts_data_size_cost(
                    MAX_LOADED_ACCOUNTS_DATA_SIZE_BYTES.get(),
                    &feature_set,
                );
            let vote_program_usage_details = UsageCostDetails {
                transaction: &vote_transaction,
                signature_cost,
                write_lock_cost,
                data_bytes_cost,
                programs_execution_cost,
                loaded_accounts_data_size_cost,
                allocated_accounts_data_size: 0,
            };
            vote_program_usage_details.sum()
        };

        let vote_cost = CostModel::calculate_cost(&vote_transaction, &feature_set);
        assert_eq!(expected_cost, vote_cost.sum());
    }

    #[test]
    fn test_non_vote_transaction_cost() {
        agave_logger::setup();

        // Create a sanitized non-vote transaction.
        let non_vote_transaction = RuntimeTransaction::try_create(
            get_example_transaction(),
            MessageHash::Compute,
            Some(false),
            SimpleAddressLoader::Disabled,
            &ReservedAccountKeys::empty_key_set(),
            true,
        )
        .unwrap();

        // Compute expected cost.
        let signature_cost = 1440;
        let write_lock_cost = 600;
        let data_bytes_cost = 19;
        let loaded_accounts_data_size_cost = 16384;

        let compute_expected_non_vote_cost = |programs_execution_cost: u64| {
            signature_cost
                + write_lock_cost
                + data_bytes_cost
                + programs_execution_cost
                + loaded_accounts_data_size_cost
        };

        // SIMD-0387 inactive.
        // Vote program uses builtin cost modeling (3,000 CUs).
        {
            let mut feature_set = FeatureSet::all_enabled();
            feature_set.deactivate(&bls_pubkey_management_in_vote_account::id());

            let expected_non_vote_cost = compute_expected_non_vote_cost(3_000);

            let non_vote_cost = CostModel::calculate_cost(&non_vote_transaction, &feature_set);
            assert_eq!(expected_non_vote_cost, non_vote_cost.sum());
        }

        // SIMD-0387 active.
        // Vote program removed from builtin cost modeling.
        // Uses the default non-builtin cost (200,000 CUs).
        {
            let feature_set = FeatureSet::all_enabled();

            let expected_non_vote_cost = compute_expected_non_vote_cost(200_000);

            let non_vote_cost = CostModel::calculate_cost(&non_vote_transaction, &feature_set);
            assert_eq!(expected_non_vote_cost, non_vote_cost.sum());
        }
    }
}
