use {
    super::{Bank, BankStatusCache},
    agave_feature_set::FeatureSet,
    solana_account::ReadableAccount,
    solana_accounts_db::blockhash_queue::BlockhashQueue,
    solana_clock::{MAX_TRANSACTION_FORWARDING_DELAY, Slot},
    solana_compute_budget::compute_budget::SVMTransactionExecutionBudget,
    solana_fee::{FeeFeatures, calculate_fee_details_with_compute_unit_limit},
    solana_nonce::state::{Data as NonceData, DurableNonce, State as NonceState},
    solana_nonce_account as nonce_account,
    solana_program_runtime::execution_budget::SVMTransactionExecutionAndFeeBudgetLimits,
    solana_pubkey::Pubkey,
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_signature::Signature,
    solana_svm::{
        account_loader::{CheckedTransactionDetails, TransactionCheckResult},
        transaction_error_metrics::TransactionErrorMetrics,
    },
    solana_svm_transaction::svm_message::SVMMessage,
    solana_transaction::versioned::TransactionVersion,
    solana_transaction_error::{TransactionError, TransactionResult},
};

impl Bank {
    /// Checks a batch of sanitized transactions again bank for age and status
    pub fn check_transactions_with_forwarding_delay(
        &self,
        transactions: &[impl TransactionWithMeta],
        filter: &[TransactionResult<()>],
        forward_transactions_to_leader_at_slot_offset: u64,
    ) -> Vec<TransactionCheckResult> {
        let mut error_counters = TransactionErrorMetrics::default();
        // The following code also checks if the blockhash for a transaction is too old
        // The check accounts for
        //  1. Transaction forwarding delay
        //  2. The slot at which the next leader will actually process the transaction
        // Drop the transaction if it will expire by the time the next node receives and processes it
        let max_tx_fwd_delay = MAX_TRANSACTION_FORWARDING_DELAY;

        self.check_transactions(
            transactions,
            filter,
            self.max_processing_age()
                .saturating_sub(max_tx_fwd_delay)
                .saturating_sub(forward_transactions_to_leader_at_slot_offset as usize),
            false,
            &mut error_counters,
        )
    }

    pub fn check_transactions<Tx: TransactionWithMeta>(
        &self,
        sanitized_txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
        max_age: usize,
        strict_nonce_size_check: bool,
        error_counters: &mut TransactionErrorMetrics,
    ) -> Vec<TransactionCheckResult> {
        self.check_transactions_with_processed_slots(
            sanitized_txs,
            lock_results,
            max_age,
            false,
            strict_nonce_size_check,
            error_counters,
        )
        .0
    }

    pub fn check_transactions_with_processed_slots<Tx: TransactionWithMeta>(
        &self,
        sanitized_txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
        max_age: usize,
        collect_processed_slots: bool,
        strict_nonce_size_check: bool,
        error_counters: &mut TransactionErrorMetrics,
    ) -> (Vec<TransactionCheckResult>, Option<Vec<Option<Slot>>>) {
        let lock_results = self.filter_v1_transactions(sanitized_txs, lock_results);
        let lock_results = self.filter_mldsa_account_transactions(sanitized_txs, &lock_results);
        let lock_results =
            self.filter_legacy_mldsa_precompile_transactions(sanitized_txs, &lock_results);

        let lock_results = self.check_age_and_compute_budget_limits(
            sanitized_txs,
            &lock_results,
            max_age,
            strict_nonce_size_check,
            error_counters,
        );
        self.check_status_cache(
            sanitized_txs,
            lock_results,
            collect_processed_slots,
            error_counters,
        )
    }

    fn filter_v1_transactions<Tx: TransactionWithMeta>(
        &self,
        sanitized_txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
    ) -> Vec<TransactionResult<()>> {
        // Discard v1 transactions until the feature gates are activated
        // (X1: `enable_tx_v1` and `enable_x1_tx_v1_fees`).
        let accepts_tx_v1 = self.feature_set.snapshot().accepts_tx_v1();
        sanitized_txs
            .iter()
            .zip(lock_results)
            .map(|(tx, lock_result)| match lock_result {
                Err(err) => Err(err.clone()),
                Ok(())
                    if !accepts_tx_v1 && tx.borrow().version() == TransactionVersion::Number(1) =>
                {
                    Err(TransactionError::UnsupportedVersion)
                }
                Ok(()) => Ok(()),
            })
            .collect()
    }

    /// X1 native ML-DSA accounts (`enable_mldsa_accounts`), enforced per bank
    /// for every execution path (banking stage, replay, simulation):
    ///
    /// * gate off: a transaction with an ML-DSA signer slot is rejected (and
    ///   with `enable_mldsa_87` off, one with an ML-DSA-87 signer slot).
    ///   TPU sigverify reads the gate from the working bank at packet arrival;
    ///   a buffered transaction may later be executed on a fork where the gate
    ///   is not active, and replay would reject such a block.
    /// * gate on: a transaction that invokes `MLDSAAccountAuth` without any
    ///   ML-DSA signer slot is rejected. Signature verification only checks
    ///   auth entries for transactions with marker slots, and the precompile
    ///   itself only checks structure, so without this rule an Ed25519-only
    ///   transaction could carry a successful auth instruction whose ML-DSA
    ///   signature was never verified.
    ///
    ///   Exception: a transaction with an unsigned (all-zero) signature slot.
    ///   An all-zero slot is neither a marker nor a valid Ed25519 signature
    ///   (its `R` is a small-order point, which strict Ed25519 verification
    ///   rejects), so such a transaction can never pass
    ///   signature verification and never reaches this check on the banking
    ///   or replay path. It only gets here through simulation with
    ///   `sigVerify: false`, where wallets preview a native ML-DSA
    ///   transaction before it is signed; nothing is committed there.
    ///   The exception is decided by transaction content, so it also applies
    ///   on paths that skip signature verification entirely (replay with
    ///   verification disabled, test helpers): those trust their input for
    ///   Ed25519 signatures too. Its safety rests on strict Ed25519
    ///   verification on every verifying path (all of them end in
    ///   `Signature::verify`, i.e. `verify_strict`).
    ///
    /// Both are reported as `SignatureFailure`, like a failed sigverify: the
    /// transaction is not processed and pays no fee.
    fn filter_mldsa_account_transactions<Tx: TransactionWithMeta>(
        &self,
        sanitized_txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
    ) -> Vec<TransactionResult<()>> {
        let features = self.mldsa_account_features();
        sanitized_txs
            .iter()
            .zip(lock_results)
            .map(|(tx, lock_result)| {
                lock_result.clone()?;
                let tx = tx.borrow();
                let has_mldsa_signer = x1_mldsa_account::has_mldsa_slots(tx.signatures());
                let invalid = if features.enable_mldsa_accounts {
                    // `enable_mldsa_87` off: an ML-DSA-87 signer slot is
                    // rejected like any signer slot with the accounts gate off.
                    features.check_slots(tx.signatures()).is_err()
                        || !has_mldsa_signer
                            && !tx.signatures().iter().any(|s| *s == Signature::default())
                            && tx
                                .program_instructions_iter()
                                .any(|(program_id, _)| x1_mldsa_account::check_id(program_id))
                } else {
                    has_mldsa_signer
                };
                if invalid {
                    Err(TransactionError::SignatureFailure)
                } else {
                    Ok(())
                }
            })
            .collect()
    }

    /// X1 `enable_mldsa_precompile`: the ML-DSA precompile is v1-only. A
    /// legacy or v0 transaction with an instruction to
    /// `MLDSASigVerify111…` is rejected with `UnsupportedVersion` (not
    /// processed, no fee) on every path (banking stage, replay, simulation).
    ///
    /// ML-DSA signatures and public keys do not fit in a 1232-byte packet
    /// anyway (except a malformed or data-referencing instruction), and
    /// legacy / v0 pricing does not know the precompile unless
    /// `enable_mldsa_fee_model` is active: without this rule such an
    /// instruction would be priced as an ordinary 200,000-CU non-builtin by
    /// the fee and as a precompile by the cost model, depending on two gates.
    /// With the rule there is one model: the precompile is priced per
    /// signature in v1 messages (the v1 fee rules) and never runs elsewhere,
    /// so `solana-builtins-default-costs` needs no entry for it.
    ///
    /// Before the gate is active the program id is an ordinary account
    /// without a program, and such instructions fail at execution as before.
    fn filter_legacy_mldsa_precompile_transactions<Tx: TransactionWithMeta>(
        &self,
        sanitized_txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
    ) -> Vec<TransactionResult<()>> {
        if !self
            .feature_set
            .is_active(&agave_feature_set::enable_mldsa_precompile::id())
        {
            return lock_results.to_vec();
        }
        sanitized_txs
            .iter()
            .zip(lock_results)
            .map(|(tx, lock_result)| {
                lock_result.clone()?;
                let tx = tx.borrow();
                if tx.version() != TransactionVersion::Number(1)
                    && tx
                        .program_instructions_iter()
                        .any(|(program_id, _)| x1_mldsa_program::check_id(program_id))
                {
                    Err(TransactionError::UnsupportedVersion)
                } else {
                    Ok(())
                }
            })
            .collect()
    }

    fn check_age_and_compute_budget_limits<Tx: TransactionWithMeta>(
        &self,
        sanitized_txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: &[TransactionResult<()>],
        max_age: usize,
        strict_nonce_size_check: bool,
        error_counters: &mut TransactionErrorMetrics,
    ) -> Vec<TransactionCheckResult> {
        let hash_queue = self.blockhash_queue.read().unwrap();
        let last_blockhash = hash_queue.last_hash();
        let next_durable_nonce = DurableNonce::from_blockhash(&last_blockhash);

        let feature_set: &FeatureSet = &self.feature_set;
        let feature_snapshot = feature_set.snapshot();
        let fee_features = FeeFeatures::from(feature_set);

        let raise_cpi_limit = feature_snapshot.raise_cpi_nesting_limit_to_8;

        sanitized_txs
            .iter()
            .zip(lock_results)
            .map(|(tx, lock_res)| match lock_res {
                Ok(()) => {
                    let compute_budget_and_limits = tx
                        .borrow()
                        .transaction_configuration(feature_set)
                        .map(|config| {
                            let fee_details = calculate_fee_details_with_compute_unit_limit(
                                tx.borrow(),
                                self.fee_structure.lamports_per_signature,
                                config.priority_fee_lamports,
                                Some(config.compute_unit_limit),
                                fee_features,
                            );
                            if let Some(compute_budget) = self.compute_budget {
                                // This block of code is only necessary to retain legacy behavior of the code.
                                // It should be removed along with the change to favor transaction's compute budget limits
                                // over configured compute budget in Bank.
                                compute_budget.get_compute_budget_and_limits(
                                    config.loaded_accounts_data_size_limit,
                                    fee_details,
                                )
                            } else {
                                SVMTransactionExecutionAndFeeBudgetLimits {
                                    budget: SVMTransactionExecutionBudget {
                                        compute_unit_limit: u64::from(config.compute_unit_limit),
                                        heap_size: config.updated_heap_bytes,
                                        ..SVMTransactionExecutionBudget::new_with_defaults(
                                            raise_cpi_limit,
                                        )
                                    },
                                    loaded_accounts_data_size_limit: config
                                        .loaded_accounts_data_size_limit,
                                    fee_details,
                                }
                            }
                        })
                        .inspect_err(|_err| {
                            error_counters.invalid_compute_budget += 1;
                        })?;
                    self.check_transaction_age(
                        tx.borrow(),
                        max_age,
                        &next_durable_nonce,
                        &hash_queue,
                        error_counters,
                        compute_budget_and_limits,
                        strict_nonce_size_check,
                    )
                }
                Err(e) => Err(e.clone()),
            })
            .collect()
    }

    fn check_transaction_age(
        &self,
        tx: &impl SVMMessage,
        max_age: usize,
        next_durable_nonce: &DurableNonce,
        hash_queue: &BlockhashQueue,
        error_counters: &mut TransactionErrorMetrics,
        compute_budget: SVMTransactionExecutionAndFeeBudgetLimits,
        strict_nonce_size_check: bool,
    ) -> TransactionCheckResult {
        let recent_blockhash = tx.recent_blockhash();
        if hash_queue
            .get_hash_info_if_valid(recent_blockhash, max_age)
            .is_some()
        {
            Ok(CheckedTransactionDetails::new(None, compute_budget))
        } else if let Some((nonce_address, _)) =
            self.check_nonce_transaction_validity(tx, next_durable_nonce, strict_nonce_size_check)
        {
            Ok(CheckedTransactionDetails::new(
                Some(nonce_address),
                compute_budget,
            ))
        } else {
            error_counters.blockhash_not_found += 1;
            Err(TransactionError::BlockhashNotFound)
        }
    }

    pub(super) fn check_nonce_transaction_validity(
        &self,
        message: &impl SVMMessage,
        next_durable_nonce: &DurableNonce,
        strict_nonce_size_check: bool,
    ) -> Option<(Pubkey, u64)> {
        let nonce_is_advanceable = message.recent_blockhash() != next_durable_nonce.as_hash();
        if !nonce_is_advanceable {
            return None;
        }

        let (nonce_address, nonce_data) =
            self.load_message_nonce_data(message, strict_nonce_size_check)?;
        let previous_lamports_per_signature = nonce_data.get_lamports_per_signature();

        Some((nonce_address, previous_lamports_per_signature))
    }

    pub(super) fn load_message_nonce_data(
        &self,
        message: &impl SVMMessage,
        strict_nonce_size_check: bool,
    ) -> Option<(Pubkey, NonceData)> {
        let nonce_address = message.get_durable_nonce()?;
        let nonce_account = self.get_account_with_fixed_root(nonce_address)?;
        if strict_nonce_size_check && nonce_account.data().len() != NonceState::size() {
            return None;
        }
        let nonce_data =
            nonce_account::verify_nonce_account(&nonce_account, message.recent_blockhash())?;

        Some((*nonce_address, nonce_data))
    }

    fn check_status_cache<Tx: TransactionWithMeta>(
        &self,
        sanitized_txs: &[impl core::borrow::Borrow<Tx>],
        lock_results: Vec<TransactionCheckResult>,
        collect_processed_slots: bool,
        error_counters: &mut TransactionErrorMetrics,
    ) -> (Vec<TransactionCheckResult>, Option<Vec<Option<Slot>>>) {
        // Do allocation before acquiring the lock on the status cache.
        let mut check_results = Vec::with_capacity(sanitized_txs.len());
        let mut processed_slots = if collect_processed_slots {
            Some(Vec::with_capacity(sanitized_txs.len()))
        } else {
            None
        };
        // X1: read the native ML-DSA account gate once per batch.
        let check_mldsa_payload_key = self.mldsa_account_features().enable_mldsa_accounts;
        let rcache = self.status_cache.read().unwrap();

        for (sanitized_tx_ref, lock_result) in sanitized_txs.iter().zip(lock_results) {
            let sanitized_tx = sanitized_tx_ref.borrow();

            let (result, processed_slot) = if lock_result.is_ok() {
                if let Some(slot) =
                    self.get_processed_slot(sanitized_tx, &rcache, check_mldsa_payload_key)
                {
                    error_counters.already_processed += 1;
                    (Err(TransactionError::AlreadyProcessed), Some(slot))
                } else {
                    (lock_result, None)
                }
            } else {
                (lock_result, None)
            };

            check_results.push(result);
            if let Some(processed_slots) = processed_slots.as_mut() {
                processed_slots.push(processed_slot)
            }
        }

        (check_results, processed_slots)
    }

    fn get_processed_slot(
        &self,
        sanitized_tx: &impl TransactionWithMeta,
        status_cache: &BankStatusCache,
        check_mldsa_payload_key: bool,
    ) -> Option<Slot> {
        let key = sanitized_tx.message_hash();
        let transaction_blockhash = sanitized_tx.recent_blockhash();
        status_cache
            .get_status(key, transaction_blockhash, &self.ancestors)
            .or_else(|| {
                // X1 native ML-DSA accounts: also look up the signing-payload
                // key, so a re-signed copy of a processed transaction (same
                // payload, new randomized ML-DSA signature, different message
                // hash) is AlreadyProcessed. See `update_transaction_statuses`.
                // `check_mldsa_payload_key` is `enable_mldsa_accounts`, read
                // once per batch by the caller.
                if !check_mldsa_payload_key {
                    return None;
                }
                let payload_hash = sanitized_tx.mldsa_signing_payload_hash()?;
                status_cache.get_status(payload_hash, transaction_blockhash, &self.ancestors)
            })
            .map(|status| status.0)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::bank::{
            ReservedAccountKeys,
            tests::{
                get_nonce_blockhash, get_nonce_data_from_account, new_sanitized_message,
                setup_nonce_with_bank,
            },
        },
        solana_account::{
            AccountSharedData, ReadableAccount, WritableAccount, state_traits::StateMut,
        },
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::{
            Message, MessageHeader, SanitizedMessage, SanitizedVersionedMessage,
            SimpleAddressLoader, VersionedMessage,
            compiled_instruction::CompiledInstruction,
            v0::{self, LoadedAddresses, MessageAddressTableLookup},
            v1,
        },
        solana_nonce::{state::State as NonceState, versions::Versions as NonceVersions},
        solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
        solana_signer::Signer,
        solana_system_interface::{
            instruction::{self as system_instruction, SystemInstruction},
            program as system_program,
        },
        solana_transaction::{
            sanitized::{MessageHash, SanitizedTransaction},
            versioned::VersionedTransaction,
        },
        std::collections::HashSet,
    };

    #[test]
    fn test_check_nonce_transaction_validity_ok() {
        const STALE_LAMPORTS_PER_SIGNATURE: u64 = 42;
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));

        // set a spurious lamports_per_signature value
        let mut nonce_account = bank.get_account(&nonce_pubkey).unwrap();
        let nonce_data = get_nonce_data_from_account(&nonce_account).unwrap();
        nonce_account
            .set_state(&NonceVersions::new(NonceState::new_initialized(
                &nonce_data.authority,
                nonce_data.durable_nonce,
                STALE_LAMPORTS_PER_SIGNATURE,
            )))
            .unwrap();
        bank.store_account(&nonce_pubkey, &nonce_account);

        assert_eq!(
            bank.check_nonce_transaction_validity(&message, &bank.next_durable_nonce(), false),
            Some((nonce_pubkey, STALE_LAMPORTS_PER_SIGNATURE)),
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_not_nonce_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));
        assert!(
            bank.check_nonce_transaction_validity(&message, &bank.next_durable_nonce(), false)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_strict_nonce_size_check_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));

        let nonce_account = bank.get_account(&nonce_pubkey).unwrap();
        let mut resized_nonce_account = AccountSharedData::new(
            nonce_account.lamports(),
            NonceState::size() + 1,
            nonce_account.owner(),
        );
        resized_nonce_account.data_as_mut_slice()[..nonce_account.data().len()]
            .copy_from_slice(nonce_account.data());
        bank.store_account(&nonce_pubkey, &resized_nonce_account);

        assert!(
            bank.check_nonce_transaction_validity(&message, &bank.next_durable_nonce(), true)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_missing_ix_pubkey_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let mut message = Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        );
        message.instructions[0].accounts.clear();
        assert!(
            bank.check_nonce_transaction_validity(
                &new_sanitized_message(message),
                &bank.next_durable_nonce(),
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_nonce_acc_does_not_exist_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();
        let missing_keypair = Keypair::new();
        let missing_pubkey = missing_keypair.pubkey();

        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&missing_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &nonce_hash,
        ));
        assert!(
            bank.check_nonce_transaction_validity(&message, &bank.next_durable_nonce(), false)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_bad_tx_hash_fail() {
        let (bank, _mint_keypair, custodian_keypair, nonce_keypair, _) =
            setup_nonce_with_bank(10_000_000, |_| {}, 5_000_000, 250_000, None).unwrap();
        let custodian_pubkey = custodian_keypair.pubkey();
        let nonce_pubkey = nonce_keypair.pubkey();

        let message = new_sanitized_message(Message::new_with_blockhash(
            &[
                system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
                system_instruction::transfer(&custodian_pubkey, &nonce_pubkey, 100_000),
            ],
            Some(&custodian_pubkey),
            &Hash::default(),
        ));
        assert!(
            bank.check_nonce_transaction_validity(&message, &bank.next_durable_nonce(), false)
                .is_none()
        );
    }

    #[test]
    fn test_check_nonce_transaction_validity_nonce_is_alt() {
        let nonce_authority = Pubkey::new_unique();
        let (bank, _mint_keypair, _custodian_keypair, nonce_keypair, _) = setup_nonce_with_bank(
            10_000_000,
            |_| {},
            5_000_000,
            250_000,
            Some(nonce_authority),
        )
        .unwrap();

        let nonce_pubkey = nonce_keypair.pubkey();
        let nonce_hash = get_nonce_blockhash(&bank, &nonce_pubkey).unwrap();
        let loaded_addresses = LoadedAddresses {
            writable: vec![nonce_pubkey],
            readonly: vec![],
        };

        let message = SanitizedMessage::try_new(
            SanitizedVersionedMessage::try_new(VersionedMessage::V0(v0::Message {
                header: MessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                account_keys: vec![nonce_authority, system_program::id()],
                recent_blockhash: nonce_hash,
                instructions: vec![CompiledInstruction::new(
                    1, // index of system program
                    &SystemInstruction::AdvanceNonceAccount,
                    vec![
                        2, // index of alt nonce account
                        0, // index of nonce_authority
                    ],
                )],
                address_table_lookups: vec![MessageAddressTableLookup {
                    account_key: Pubkey::new_unique(),
                    writable_indexes: (0..loaded_addresses.writable.len())
                        .map(|x| x as u8)
                        .collect(),
                    readonly_indexes: (0..loaded_addresses.readonly.len())
                        .map(|x| (loaded_addresses.writable.len() + x) as u8)
                        .collect(),
                }],
            }))
            .unwrap(),
            SimpleAddressLoader::Enabled(loaded_addresses),
            &HashSet::new(),
        )
        .unwrap();

        assert_eq!(
            bank.check_nonce_transaction_validity(&message, &bank.next_durable_nonce(), false),
            None,
        );
    }

    fn make_test_tx(version: TransactionVersion) -> impl TransactionWithMeta {
        let payer = Keypair::new();
        let recipient = Pubkey::new_unique();
        let recent_blockhash = Hash::new_unique();
        let ix = system_instruction::transfer(&payer.pubkey(), &recipient, 1);

        let message = match version {
            TransactionVersion::LEGACY => {
                VersionedMessage::Legacy(Message::new(&[ix], Some(&payer.pubkey())))
            }
            TransactionVersion::Number(0) => VersionedMessage::V0(
                v0::Message::try_compile(&payer.pubkey(), &[ix], &[], recent_blockhash).unwrap(),
            ),
            TransactionVersion::Number(1) => VersionedMessage::V1(
                v1::Message::try_compile(&payer.pubkey(), &[ix], recent_blockhash).unwrap(),
            ),
            TransactionVersion::Number(other) => {
                panic!("unsupported test transaction version: {other}")
            }
        };

        let tx = VersionedTransaction::try_new(message, &[&payer]).unwrap();
        // Note: enabled loader is needed to create v0 runtime-transaction
        let address_loader =
            solana_message::SimpleAddressLoader::Enabled(solana_message::v0::LoadedAddresses {
                writable: vec![],
                readonly: vec![],
            });
        let rt = RuntimeTransaction::try_create(
            tx,
            MessageHash::Compute,
            None,
            address_loader,
            &ReservedAccountKeys::empty_key_set(),
            true,
        );
        rt.unwrap()
    }

    fn runtime_tx(tx: VersionedTransaction) -> RuntimeTransaction<SanitizedTransaction> {
        RuntimeTransaction::try_create(
            tx,
            MessageHash::Compute,
            None,
            solana_message::SimpleAddressLoader::Enabled(LoadedAddresses::default()),
            &ReservedAccountKeys::empty_key_set(),
            true,
        )
        .unwrap()
    }

    /// Native ML-DSA transfer (signature is not checked here).
    fn mldsa_account_tx() -> RuntimeTransaction<SanitizedTransaction> {
        use x1_mldsa_account::builder::{MlDsaAccountKeypair, transfer};
        let key = MlDsaAccountKeypair::from_seed_44(&[5u8; 32]);
        runtime_tx(transfer(&key, &Pubkey::new_unique(), 1, Hash::new_unique()).unwrap())
    }

    fn ed25519_v1_tx() -> RuntimeTransaction<SanitizedTransaction> {
        let payer = Keypair::new();
        let ix = system_instruction::transfer(&payer.pubkey(), &Pubkey::new_unique(), 1);
        let message = v1::Message::try_compile(&payer.pubkey(), &[ix], Hash::new_unique()).unwrap();
        runtime_tx(VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap())
    }

    /// Ed25519-only v1 transaction that carries an `MLDSAAccountAuth`
    /// instruction with an unverified (all-zero) ML-DSA signature.
    fn ed25519_tx_with_bogus_auth() -> RuntimeTransaction<SanitizedTransaction> {
        let payer = Keypair::new();
        let mut data = vec![1u8, x1_mldsa_account::AUTH_VERSION, 0, 1];
        data.resize(
            x1_mldsa_account::AUTH_HEADER_SIZE + x1_mldsa_account::AUTH_ENTRY_SIZE,
            0,
        );
        let ix =
            solana_instruction::Instruction::new_with_bytes(x1_mldsa_account::id(), &data, vec![]);
        let message = v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[ix],
            Hash::new_unique(),
            x1_mldsa_account::builder::default_config(),
        )
        .unwrap();
        runtime_tx(VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap())
    }

    #[test]
    fn test_filter_mldsa_account_transactions_gate_off() {
        let bank = Bank::default_for_tests();
        assert!(
            !bank
                .feature_set
                .is_active(&agave_feature_set::enable_mldsa_accounts::id())
        );
        let mldsa = mldsa_account_tx();
        let ed25519 = ed25519_v1_tx();
        let filtered = bank
            .filter_mldsa_account_transactions::<RuntimeTransaction<SanitizedTransaction>>(
                &[&mldsa, &ed25519],
                &[Ok(()), Ok(())],
            );
        assert_eq!(
            filtered,
            vec![Err(TransactionError::SignatureFailure), Ok(())]
        );
        // existing errors are kept
        let filtered = bank
            .filter_mldsa_account_transactions::<RuntimeTransaction<SanitizedTransaction>>(
                &[&mldsa],
                &[Err(TransactionError::AccountInUse)],
            );
        assert_eq!(filtered, vec![Err(TransactionError::AccountInUse)]);
    }

    #[test]
    fn test_filter_mldsa_account_transactions_gate_on() {
        let mut bank = Bank::default_for_tests();
        bank.activate_feature(&agave_feature_set::enable_mldsa_accounts::id());
        let mldsa = mldsa_account_tx();
        let ed25519 = ed25519_v1_tx();
        let bogus_auth = ed25519_tx_with_bogus_auth();
        let filtered = bank
            .filter_mldsa_account_transactions::<RuntimeTransaction<SanitizedTransaction>>(
                &[&mldsa, &ed25519, &bogus_auth],
                &[Ok(()), Ok(()), Ok(())],
            );
        assert_eq!(
            filtered,
            vec![Ok(()), Ok(()), Err(TransactionError::SignatureFailure)]
        );
    }

    #[test]
    fn test_filter_mldsa_account_transactions_unsigned_simulation() {
        // An unsigned native ML-DSA transaction (all-zero slot,
        // as sent to simulateTransaction with sigVerify=false) is not
        // rejected just for being unsigned.
        use x1_mldsa_account::builder::{MlDsaAccountKeypair, transfer};
        let key = MlDsaAccountKeypair::from_seed_44(&[6u8; 32]);
        let mut unsigned = transfer(&key, &Pubkey::new_unique(), 1, Hash::new_unique()).unwrap();
        unsigned.signatures[0] = Signature::default();
        let unsigned = runtime_tx(unsigned);
        for enabled in [true, false] {
            let mut bank = Bank::default_for_tests();
            if enabled {
                bank.activate_feature(&agave_feature_set::enable_mldsa_accounts::id());
            }
            let filtered = bank
                .filter_mldsa_account_transactions::<RuntimeTransaction<SanitizedTransaction>>(
                    &[&unsigned],
                    &[Ok(())],
                );
            assert_eq!(filtered, vec![Ok(())], "enabled={enabled}");
        }
        // An all-zero signature never verifies as Ed25519, so this exception
        // cannot let a transaction through sigverify.
        assert!(!Signature::default().verify(key.address().as_ref(), b"any message"));
        let ed = Keypair::new();
        assert!(!Signature::default().verify(ed.pubkey().as_ref(), b"any message"));
    }

    #[test]
    fn test_filter_v1_transactions_keeps_existing_errors() {
        let txs = vec![
            make_test_tx(TransactionVersion::LEGACY),
            make_test_tx(TransactionVersion::Number(0)),
            make_test_tx(TransactionVersion::Number(1)),
        ];
        let lock_results = vec![
            Err(TransactionError::AccountInUse),
            Err(TransactionError::TooManyAccountLocks),
            Err(TransactionError::WouldExceedMaxBlockCostLimit),
        ];

        let filtered = Bank::default_for_tests().filter_v1_transactions(&txs, &lock_results);

        assert!(matches!(filtered[0], Err(TransactionError::AccountInUse)));
        assert!(matches!(
            filtered[1],
            Err(TransactionError::TooManyAccountLocks)
        ));
        assert!(matches!(
            filtered[2],
            Err(TransactionError::WouldExceedMaxBlockCostLimit)
        ));
    }

    #[test]
    fn test_filter_v1_transactions_rejects_v1_with_ok_lock_result() {
        let txs = vec![make_test_tx(TransactionVersion::Number(1))];
        let lock_results = vec![Ok(())];

        let filtered = Bank::default_for_tests().filter_v1_transactions(&txs, &lock_results);

        assert_eq!(filtered.len(), 1);
        assert!(matches!(
            filtered[0],
            Err(TransactionError::UnsupportedVersion)
        ));
    }

    #[test]
    fn test_filter_v1_transactions_keeps_v1_when_feature_enabled() {
        let txs = vec![make_test_tx(TransactionVersion::Number(1))];
        let lock_results = vec![Ok(())];
        let mut bank = Bank::default_for_tests();
        bank.activate_feature(&agave_feature_set::enable_tx_v1::id());
        bank.activate_feature(&agave_feature_set::enable_x1_tx_v1_fees::id());

        let filtered = bank.filter_v1_transactions(&txs, &lock_results);

        assert_eq!(filtered, vec![Ok(())]);
    }

    /// X1: v1 needs `enable_x1_tx_v1_fees` as well as `enable_tx_v1`, so a
    /// misordered activation can never let v1 execute under the legacy
    /// (compute-budget-instruction) pricing.
    #[test_case::test_case(true, false; "enable_tx_v1_only")]
    #[test_case::test_case(false, true; "x1_tx_v1_fees_only")]
    fn test_filter_v1_transactions_needs_both_v1_gates(tx_v1: bool, x1_fees: bool) {
        let txs = vec![
            make_test_tx(TransactionVersion::Number(1)),
            make_test_tx(TransactionVersion::LEGACY),
        ];
        let lock_results = vec![Ok(()), Ok(())];
        let mut bank = Bank::default_for_tests();
        for (on, id) in [
            (tx_v1, agave_feature_set::enable_tx_v1::id()),
            (x1_fees, agave_feature_set::enable_x1_tx_v1_fees::id()),
        ] {
            if on {
                bank.activate_feature(&id);
            }
        }
        assert!(!bank.feature_set.snapshot().accepts_tx_v1());

        let filtered = bank.filter_v1_transactions(&txs, &lock_results);

        assert_eq!(
            filtered,
            vec![Err(TransactionError::UnsupportedVersion), Ok(())]
        );
    }

    #[test]
    fn test_filter_v1_transactions_keeps_legacy_and_v0_ok() {
        let txs = vec![
            make_test_tx(TransactionVersion::LEGACY),
            make_test_tx(TransactionVersion::Number(0)),
        ];
        let lock_results = vec![Ok(()), Ok(())];

        let filtered = Bank::default_for_tests().filter_v1_transactions(&txs, &lock_results);

        assert_eq!(filtered, vec![Ok(()), Ok(())]);
    }

    #[test]
    fn test_filter_v1_transactions_mixed_results() {
        let txs = vec![
            make_test_tx(TransactionVersion::LEGACY),
            make_test_tx(TransactionVersion::Number(1)),
            make_test_tx(TransactionVersion::Number(0)),
            make_test_tx(TransactionVersion::Number(1)),
        ];
        let lock_results = vec![
            Ok(()),
            Ok(()),
            Err(TransactionError::AccountInUse),
            Err(TransactionError::TooManyAccountLocks),
        ];

        let filtered = Bank::default_for_tests().filter_v1_transactions(&txs, &lock_results);

        assert!(matches!(filtered[0], Ok(())));
        assert!(matches!(
            filtered[1],
            Err(TransactionError::UnsupportedVersion)
        ));
        assert!(matches!(filtered[2], Err(TransactionError::AccountInUse)));
        assert!(matches!(
            filtered[3],
            Err(TransactionError::TooManyAccountLocks)
        ));
    }
}
