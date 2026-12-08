use {
    super::{ComputeBudgetInstructionDetails, RuntimeTransaction},
    crate::{
        instruction_meta::InstructionMeta,
        transaction_meta::{
            CachedTransactionMeta, TransactionConfiguration, TransactionMeta,
            VersionedTransactionConfiguration, mldsa_signing_payload_hash,
        },
        transaction_with_meta::TransactionWithMeta,
    },
    agave_transaction_view::{
        resolved_transaction_view::ResolvedTransactionView, transaction_data::TransactionData,
        transaction_version::TransactionVersion, transaction_view::SanitizedTransactionView,
    },
    solana_message::{
        LegacyMessage, MessageHeader, SanitizedMessage, TransactionSignatureDetails,
        VersionedMessage,
        compiled_instruction::CompiledInstruction,
        v0::{LoadedAddresses, LoadedMessage, MessageAddressTableLookup},
        v1,
    },
    solana_program_entrypoint::HEAP_LENGTH,
    solana_pubkey::Pubkey,
    solana_svm_transaction::svm_message::SVMMessage,
    solana_transaction::{
        sanitized::{MessageHash, SanitizedTransaction},
        simple_vote_transaction_checker::is_simple_vote_transaction_impl,
        versioned::VersionedTransaction,
    },
    solana_transaction_error::{TransactionError, TransactionResult as Result},
    std::{borrow::Cow, collections::HashSet},
};

fn is_simple_vote_transaction<D: TransactionData>(
    transaction: &SanitizedTransactionView<D>,
) -> bool {
    let signatures = transaction.signatures();
    let is_legacy_message = matches!(transaction.version(), TransactionVersion::Legacy);
    let instruction_programs = transaction
        .program_instructions_iter()
        .map(|(program_id, _ix)| program_id);

    is_simple_vote_transaction_impl(signatures, is_legacy_message, instruction_programs)
}

impl<D: TransactionData> RuntimeTransaction<SanitizedTransactionView<D>> {
    pub fn try_new(
        transaction: SanitizedTransactionView<D>,
        message_hash: MessageHash,
        is_simple_vote_tx: Option<bool>,
    ) -> Result<Self> {
        from_sanitized_transaction_view(&transaction, message_hash, is_simple_vote_tx).map(|meta| {
            RuntimeTransaction {
                implicit_read_locks: Vec::new(),
                transaction,
                meta,
            }
        })
    }
}

impl<'a, D: TransactionData> RuntimeTransaction<&'a SanitizedTransactionView<D>> {
    pub fn try_new(
        transaction: &'a SanitizedTransactionView<D>,
        message_hash: MessageHash,
        is_simple_vote_tx: Option<bool>,
    ) -> Result<Self> {
        from_sanitized_transaction_view(transaction, message_hash, is_simple_vote_tx).map(|meta| {
            RuntimeTransaction {
                implicit_read_locks: Vec::new(),
                transaction,
                meta,
            }
        })
    }
}

fn from_sanitized_transaction_view<D>(
    transaction: &SanitizedTransactionView<D>,
    message_hash: MessageHash,
    is_simple_vote_tx: Option<bool>,
) -> Result<CachedTransactionMeta>
where
    D: TransactionData,
{
    let message_hash = match message_hash {
        MessageHash::Precomputed(hash) => hash,
        MessageHash::Compute => VersionedMessage::hash_raw_message(transaction.message_data()),
    };
    let is_simple_vote_tx =
        is_simple_vote_tx.unwrap_or_else(|| is_simple_vote_transaction(transaction));

    let InstructionMeta {
        precompile_signature_details,
        instruction_data_len,
    } = InstructionMeta::try_new(transaction.program_instructions_iter())?;

    let signature_details = TransactionSignatureDetails::new(
        u64::from(transaction.num_required_signatures()),
        precompile_signature_details.num_secp256k1_instruction_signatures,
        precompile_signature_details.num_ed25519_instruction_signatures,
        precompile_signature_details.num_secp256r1_instruction_signatures,
    );
    let versioned_transaction_config =
        if let Some(transaction_config_view) = transaction.transaction_config() {
            // NOTE: only txv1 has `transaction_config_view`, which must have been validated for
            // SanitizedTransactionView.
            VersionedTransactionConfiguration::V1(TransactionConfiguration {
                priority_fee_lamports: transaction_config_view.priority_fee_lamports().unwrap_or(0),
                compute_unit_limit: transaction_config_view.compute_unit_limit().unwrap_or(0),
                loaded_accounts_data_size_limit: transaction_config_view
                    .loaded_accounts_data_size_limit()
                    .unwrap_or(0),
                updated_heap_bytes: transaction_config_view
                    .requested_heap_size()
                    .unwrap_or(HEAP_LENGTH as u32),
            })
        } else {
            VersionedTransactionConfiguration::LegacyAndV0(
                ComputeBudgetInstructionDetails::try_from(transaction.program_instructions_iter())?,
            )
        };

    Ok(CachedTransactionMeta {
        message_hash,
        is_simple_vote_transaction: is_simple_vote_tx,
        signature_details,
        versioned_transaction_config,
        instruction_data_len,
        num_mldsa_instruction_signatures: precompile_signature_details
            .num_mldsa_instruction_signatures,
        num_mldsa_account_signatures: precompile_signature_details.num_mldsa_account_signatures,
        num_mldsa_87_instruction_signatures: precompile_signature_details
            .num_mldsa_87_instruction_signatures,
        num_mldsa_87_account_signatures: precompile_signature_details
            .num_mldsa_87_account_signatures,
        mldsa_signing_payload_hash: mldsa_signing_payload_hash(
            transaction.signatures(),
            transaction.message_data(),
        ),
    })
}

impl<D: TransactionData> RuntimeTransaction<ResolvedTransactionView<D>> {
    /// Create a new `RuntimeTransaction<ResolvedTransactionView>` from a
    /// `RuntimeTransaction<SanitizedTransactionView>` that already has
    /// static metadata loaded.
    pub fn try_new(
        statically_loaded_runtime_tx: RuntimeTransaction<SanitizedTransactionView<D>>,
        loaded_addresses: Option<LoadedAddresses>,
        reserved_account_keys: &HashSet<Pubkey>,
    ) -> Result<Self> {
        let RuntimeTransaction {
            transaction,
            meta,
            implicit_read_locks,
        } = statically_loaded_runtime_tx;
        // transaction-view does not distinguish between different types of errors here.
        // return generic sanitize failure error here.
        // these transactions should be immediately dropped, and we generally
        // will not care about the specific error at this point.
        let transaction =
            ResolvedTransactionView::try_new(transaction, loaded_addresses, reserved_account_keys)
                .map_err(|_| TransactionError::SanitizeFailure)?;
        Ok(Self {
            implicit_read_locks,
            transaction,
            meta,
        })
    }
}

impl<D: TransactionData> TransactionWithMeta for RuntimeTransaction<ResolvedTransactionView<D>> {
    fn as_sanitized_transaction(&self) -> Cow<'_, SanitizedTransaction> {
        let VersionedTransaction {
            signatures,
            message,
        } = self.to_versioned_transaction();

        let is_writable_account_cache = (0..self.transaction.total_num_accounts())
            .map(|index| self.is_writable(usize::from(index)))
            .collect();

        let message = match message {
            VersionedMessage::Legacy(message) => SanitizedMessage::Legacy(LegacyMessage {
                message: Cow::Owned(message),
                is_writable_account_cache,
            }),
            VersionedMessage::V0(message) => SanitizedMessage::V0(LoadedMessage {
                message: Cow::Owned(message),
                loaded_addresses: Cow::Owned(self.loaded_addresses().unwrap().clone()),
                is_writable_account_cache,
            }),
            VersionedMessage::V1(message) => SanitizedMessage::V1(v1::CachedMessage {
                message: Cow::Owned(message),
                is_writable_account_cache,
            }),
        };

        // SAFETY:
        // - Simple conversion between different formats
        // - `ResolvedTransactionView` has undergone sanitization checks
        Cow::Owned(
            SanitizedTransaction::try_new_from_fields(
                message,
                *self.message_hash(),
                self.is_simple_vote_transaction(),
                signatures,
            )
            .expect("transaction view is sanitized"),
        )
    }

    fn to_versioned_transaction(&self) -> VersionedTransaction {
        let header = MessageHeader {
            num_required_signatures: self.num_required_signatures(),
            num_readonly_signed_accounts: self.num_readonly_signed_static_accounts(),
            num_readonly_unsigned_accounts: self.num_readonly_unsigned_static_accounts(),
        };
        let static_account_keys = self.static_account_keys().to_vec();
        let recent_blockhash = *self.recent_blockhash();
        let instructions = self
            .instructions_iter()
            .map(|ix| CompiledInstruction {
                program_id_index: ix.program_id_index,
                accounts: ix.accounts.to_vec(),
                data: ix.data.to_vec(),
            })
            .collect();

        let message = match self.version() {
            TransactionVersion::Legacy => {
                VersionedMessage::Legacy(solana_message::legacy::Message {
                    header,
                    account_keys: static_account_keys,
                    recent_blockhash,
                    instructions,
                })
            }
            TransactionVersion::V0 => VersionedMessage::V0(solana_message::v0::Message {
                header,
                account_keys: static_account_keys,
                recent_blockhash,
                instructions,
                address_table_lookups: self
                    .address_table_lookup_iter()
                    .map(|atl| MessageAddressTableLookup {
                        account_key: *atl.account_key,
                        writable_indexes: atl.writable_indexes.to_vec(),
                        readonly_indexes: atl.readonly_indexes.to_vec(),
                    })
                    .collect(),
            }),
            TransactionVersion::V1 => {
                let config_view = self.transaction_config().expect("V1 must have config_view");
                let config = solana_message::v1::TransactionConfig {
                    priority_fee: config_view.priority_fee_lamports(),
                    compute_unit_limit: config_view.compute_unit_limit(),
                    loaded_accounts_data_size_limit: config_view.loaded_accounts_data_size_limit(),
                    heap_size: config_view.requested_heap_size(),
                };
                VersionedMessage::V1(solana_message::v1::Message {
                    header,
                    config,
                    lifetime_specifier: recent_blockhash,
                    account_keys: static_account_keys,
                    instructions,
                })
            }
        };

        VersionedTransaction {
            signatures: self.signatures().to_vec(),
            message,
        }
    }

    fn serialized_size(&self) -> usize {
        self.transaction.data().len()
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_reserved_account_keys::ReservedAccountKeys,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::{AddressLookupTableAccount, SimpleAddressLoader, v0},
        solana_signature::Signature,
        solana_system_interface::instruction as system_instruction,
        solana_system_transaction as system_transaction,
    };

    #[test]
    fn test_advancing_transaction_type() {
        // Create serialized simple transfer.
        let serialized_transaction = {
            let transaction = VersionedTransaction::from(system_transaction::transfer(
                &Keypair::new(),
                &Pubkey::new_unique(),
                1,
                Hash::new_unique(),
            ));
            wincode::serialize(&transaction).unwrap()
        };

        let hash = Hash::new_unique();
        let transaction =
            SanitizedTransactionView::try_new_sanitized(&serialized_transaction[..], true).unwrap();
        let static_runtime_transaction =
            RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                transaction,
                MessageHash::Precomputed(hash),
                None,
            )
            .unwrap();

        assert_eq!(hash, *static_runtime_transaction.message_hash());
        assert!(!static_runtime_transaction.is_simple_vote_transaction());

        let dynamic_runtime_transaction =
            RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
                static_runtime_transaction,
                None,
                &ReservedAccountKeys::empty_key_set(),
            )
            .unwrap();

        assert_eq!(hash, *dynamic_runtime_transaction.message_hash());
        assert!(!dynamic_runtime_transaction.is_simple_vote_transaction());
    }

    #[test]
    fn test_mldsa_signature_count() {
        use {
            crate::transaction_meta::TransactionMeta, solana_instruction::Instruction,
            solana_signer::Signer, solana_transaction::Transaction,
        };
        let payer = Keypair::new();
        let instructions = [
            Instruction::new_with_bytes(x1_mldsa_program::id(), &[3, 0], vec![]),
            Instruction::new_with_bytes(solana_sdk_ids::ed25519_program::id(), &[1, 0], vec![]),
            Instruction::new_with_bytes(x1_mldsa_program::id(), &[2, 0], vec![]),
        ];
        let transaction = VersionedTransaction::from(Transaction::new_signed_with_payer(
            &instructions,
            Some(&payer.pubkey()),
            &[&payer],
            Hash::new_unique(),
        ));
        let bytes = wincode::serialize(&transaction).unwrap();
        let transaction_view =
            SanitizedTransactionView::try_new_sanitized(&bytes[..], true).unwrap();
        let static_runtime_transaction =
            RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                transaction_view,
                MessageHash::Compute,
                None,
            )
            .unwrap();
        assert_eq!(
            static_runtime_transaction.num_mldsa_instruction_signatures(),
            5
        );
        let signature_details = static_runtime_transaction.signature_details();
        assert_eq!(signature_details.num_ed25519_instruction_signatures(), 1);
        assert_eq!(signature_details.num_secp256r1_instruction_signatures(), 0);

        let dynamic_runtime_transaction =
            RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
                static_runtime_transaction,
                None,
                &ReservedAccountKeys::empty_key_set(),
            )
            .unwrap();
        assert_eq!(
            dynamic_runtime_transaction.num_mldsa_instruction_signatures(),
            5
        );
    }

    /// The signing-payload status-cache key: identical from the banking
    /// (transaction view) and replay (SDK) representations, distinct from the
    /// message hash, and absent for an Ed25519 transaction (the bank test
    /// `test_mldsa_resigned_transaction_is_already_processed` covers
    /// re-signed copies).
    #[test]
    fn test_mldsa_signing_payload_hash() {
        use {
            crate::transaction_meta::{
                MLDSA_SIGNING_PAYLOAD_KEY_DOMAIN, TransactionMeta, mldsa_signing_payload_hash,
            },
            solana_instruction::{AccountMeta, Instruction},
            solana_message::v1::TransactionConfig,
            solana_signer::Signer,
            x1_mldsa_account::builder::{MlDsaAccountKeypair, build_v1_transaction, transfer},
        };
        let key87 = MlDsaAccountKeypair::from_seed_87(&[4u8; 32]);
        let key44 = MlDsaAccountKeypair::from_seed_44(&[5u8; 32]);
        let co_signer = Keypair::new();
        // A richer shape: every TransactionConfig field set, several
        // instructions with data and accounts, and an Ed25519 co-signer
        // (signed after the ML-DSA signature, outside the signing payload).
        let config = TransactionConfig::empty()
            .with_priority_fee(12_345)
            .with_compute_unit_limit(250_000)
            .with_loaded_accounts_data_size_limit(128 * 1024)
            .with_heap_size(64 * 1024);
        let program = Pubkey::new_unique();
        let instructions = [
            Instruction::new_with_bytes(
                program,
                &[1, 2, 3, 4, 5],
                vec![
                    AccountMeta::new(co_signer.pubkey(), true),
                    AccountMeta::new(Pubkey::new_unique(), false),
                    AccountMeta::new_readonly(Pubkey::new_unique(), false),
                ],
            ),
            Instruction::new_with_bytes(Pubkey::new_unique(), &[9u8; 300], vec![]),
        ];
        let rich = build_v1_transaction(
            &key44,
            &instructions,
            &[&co_signer as &dyn Signer],
            Hash::new_unique(),
            config,
        )
        .unwrap();
        assert_eq!(rich.signatures.len(), 2);
        for tx in [
            transfer(&key87, &Pubkey::new_unique(), 1, Hash::new_unique()).unwrap(),
            rich,
        ] {
            let bytes = wincode::serialize(&tx).unwrap();
            let view = SanitizedTransactionView::try_new_sanitized_with_max_v1_size(
                &bytes[..],
                true,
                8192,
            )
            .unwrap();
            let from_view = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                view,
                MessageHash::Compute,
                None,
            )
            .unwrap();
            let from_sdk = RuntimeTransaction::try_create(
                tx.clone(),
                MessageHash::Compute,
                None,
                SimpleAddressLoader::Disabled,
                &ReservedAccountKeys::empty_key_set(),
                true,
            )
            .unwrap();
            let expected = solana_sha256_hasher::hashv(&[
                MLDSA_SIGNING_PAYLOAD_KEY_DOMAIN,
                &x1_mldsa_account::signing_payload(&tx.message.serialize()).unwrap(),
            ]);
            assert_eq!(from_view.mldsa_signing_payload_hash(), Some(expected));
            assert_eq!(from_sdk.mldsa_signing_payload_hash(), Some(expected));
            assert_ne!(expected, *from_sdk.message_hash());
        }

        // Ed25519 transaction: no key.
        let legacy = VersionedTransaction::from(system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            Hash::new_unique(),
        ));
        assert_eq!(
            mldsa_signing_payload_hash(&legacy.signatures, &legacy.message.serialize()),
            None
        );
    }

    #[test]
    fn test_to_versioned_transaction() {
        fn assert_translation(
            original_transaction: VersionedTransaction,
            loaded_addresses: Option<LoadedAddresses>,
            reserved_account_keys: &HashSet<Pubkey>,
        ) {
            let bytes = wincode::serialize(&original_transaction).unwrap();
            let transaction_view =
                SanitizedTransactionView::try_new_sanitized(&bytes[..], true).unwrap();
            let runtime_transaction = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                transaction_view,
                MessageHash::Compute,
                None,
            )
            .unwrap();
            let runtime_transaction = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
                runtime_transaction,
                loaded_addresses,
                reserved_account_keys,
            )
            .unwrap();

            let versioned_transaction = runtime_transaction.to_versioned_transaction();
            assert_eq!(original_transaction, versioned_transaction);
        }

        let reserved_key_set = ReservedAccountKeys::empty_key_set();

        // Simple transfer.
        let original_transaction = VersionedTransaction::from(system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            Hash::new_unique(),
        ));
        assert_translation(original_transaction, None, &reserved_key_set);

        // Simple transfer with loaded addresses.
        let payer = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let original_transaction = VersionedTransaction {
            signatures: vec![Signature::default()], // 1 signature to be valid.
            message: VersionedMessage::V0(
                v0::Message::try_compile(
                    &payer,
                    &[system_instruction::transfer(&payer, &to, 1)],
                    &[AddressLookupTableAccount {
                        key: Pubkey::new_unique(),
                        addresses: vec![to],
                    }],
                    Hash::default(),
                )
                .unwrap(),
            ),
        };
        assert_translation(
            original_transaction,
            Some(LoadedAddresses {
                writable: vec![to],
                readonly: vec![],
            }),
            &reserved_key_set,
        );
    }

    #[test]
    fn test_as_sanitized_transaction() {
        fn assert_translation(
            original_transaction: SanitizedTransaction,
            loaded_addresses: Option<LoadedAddresses>,
            reserved_account_keys: &HashSet<Pubkey>,
        ) {
            let bytes =
                wincode::serialize(&original_transaction.to_versioned_transaction()).unwrap();
            let transaction_view =
                SanitizedTransactionView::try_new_sanitized(&bytes[..], true).unwrap();
            let runtime_transaction = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
                transaction_view,
                MessageHash::Compute,
                None,
            )
            .unwrap();
            let runtime_transaction = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
                runtime_transaction,
                loaded_addresses,
                reserved_account_keys,
            )
            .unwrap();

            let sanitized_transaction = runtime_transaction.as_sanitized_transaction();
            assert_eq!(
                sanitized_transaction.message_hash(),
                original_transaction.message_hash()
            );
        }

        let reserved_key_set = ReservedAccountKeys::empty_key_set();

        // Simple transfer.
        let original_transaction = VersionedTransaction::from(system_transaction::transfer(
            &Keypair::new(),
            &Pubkey::new_unique(),
            1,
            Hash::new_unique(),
        ));
        let sanitized_transaction = SanitizedTransaction::try_create(
            original_transaction,
            MessageHash::Compute,
            None,
            SimpleAddressLoader::Disabled,
            &reserved_key_set,
        )
        .unwrap();
        assert_translation(sanitized_transaction, None, &reserved_key_set);

        // Simple transfer with loaded addresses.
        let payer = Pubkey::new_unique();
        let to = Pubkey::new_unique();
        let original_transaction = VersionedTransaction {
            signatures: vec![Signature::default()], // 1 signature to be valid.
            message: VersionedMessage::V0(
                v0::Message::try_compile(
                    &payer,
                    &[system_instruction::transfer(&payer, &to, 1)],
                    &[AddressLookupTableAccount {
                        key: Pubkey::new_unique(),
                        addresses: vec![to],
                    }],
                    Hash::default(),
                )
                .unwrap(),
            ),
        };
        let loaded_addresses = LoadedAddresses {
            writable: vec![to],
            readonly: vec![],
        };
        let sanitized_transaction = SanitizedTransaction::try_create(
            original_transaction,
            MessageHash::Compute,
            None,
            SimpleAddressLoader::Enabled(loaded_addresses.clone()),
            &reserved_key_set,
        )
        .unwrap();
        assert_translation(
            sanitized_transaction,
            Some(loaded_addresses),
            &reserved_key_set,
        );
    }

    #[test]
    fn test_serialized_size() {
        let serialized_transaction =
            wincode::serialize(&VersionedTransaction::from(system_transaction::transfer(
                &Keypair::new(),
                &Pubkey::new_unique(),
                1,
                Hash::new_unique(),
            )))
            .unwrap();
        let transaction_view =
            SanitizedTransactionView::try_new_sanitized(&serialized_transaction[..], true).unwrap();
        let runtime_transaction = RuntimeTransaction::<SanitizedTransactionView<_>>::try_new(
            transaction_view,
            MessageHash::Compute,
            None,
        )
        .unwrap();
        let runtime_transaction = RuntimeTransaction::<ResolvedTransactionView<_>>::try_new(
            runtime_transaction,
            None,
            &ReservedAccountKeys::empty_key_set(),
        )
        .unwrap();

        assert_eq!(
            runtime_transaction.serialized_size(),
            serialized_transaction.len()
        );
    }
}
