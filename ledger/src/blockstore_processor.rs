use {
    crate::{
        block_error::BlockError,
        blockstore::{Blockstore, BlockstoreError},
        blockstore_meta::SlotMeta,
        entry_notifier_service::{EntryNotification, EntryNotifierSender},
        leader_schedule_cache::LeaderScheduleCache,
        transaction_balances::compile_collected_balances,
        use_snapshot_archives_at_startup::UseSnapshotArchivesAtStartup,
    },
    ExecuteTimingType::{NumExecuteBatches, TotalBatchesLen},
    agave_votor_messages::{consensus_message::ConsensusMessage, migration::MigrationStatus},
    chrono_humanize::{Accuracy, HumanTime, Tense},
    crossbeam_channel::{Receiver, Sender},
    itertools::Itertools,
    log::*,
    rayon::{ThreadPool, prelude::*},
    scopeguard::defer,
    solana_accounts_db::{
        accounts_db::AccountsDbConfig, accounts_update_notifier_interface::AccountsUpdateNotifier,
    },
    solana_clock::Slot,
    solana_cost_model::{cost_model::CostModel, transaction_cost::TransactionCost},
    solana_entry::{
        block_component::BlockComponent,
        entry::{self, Entry, EntrySlice, EntryType, create_ticks},
    },
    solana_genesis_config::GenesisConfig,
    solana_hash::Hash,
    solana_keypair::Keypair,
    solana_measure::{measure::Measure, measure_us},
    solana_metrics::datapoint_error,
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::{Bank, PreCommitResult, TransactionBalancesSet},
        bank_forks::BankForks,
        bank_utils,
        block_component_processor::BlockComponentProcessorError,
        commitment::VOTE_THRESHOLD_SIZE,
        dependency_tracker::DependencyTracker,
        installed_scheduler_pool::BankWithScheduler,
        prioritization_fee_cache::PrioritizationFeeCache,
        runtime_config::RuntimeConfig,
        snapshot_controller::SnapshotController,
        transaction_batch::{OwnedOrBorrowed, TransactionBatch},
        vote_sender_types::{ReplayVoteMessage, ReplayVoteSendType, ReplayVoteSender},
    },
    solana_runtime_transaction::{
        runtime_transaction::RuntimeTransaction, transaction_with_meta::TransactionWithMeta,
    },
    solana_signature::Signature,
    solana_svm::{
        transaction_commit_result::{TransactionCommitResult, TransactionCommitResultExtensions},
        transaction_processing_result::ProcessedTransaction,
        transaction_processor::ExecutionRecordingConfig,
    },
    solana_svm_timings::{ExecuteTimingType, ExecuteTimings, report_execute_timings},
    solana_svm_transaction::svm_message::SVMMessage,
    solana_transaction::{
        TransactionVerificationMode, sanitized::SanitizedTransaction,
        versioned::VersionedTransaction,
    },
    solana_transaction_error::{TransactionError, TransactionResult as Result},
    solana_transaction_status::token_balances::TransactionTokenBalancesSet,
    solana_vote::{vote_account::VoteAccountsHashMap, vote_parser::is_valid_vote_only_transaction},
    std::{
        borrow::Cow,
        cmp,
        collections::{HashMap, HashSet},
        num::Saturating,
        ops::Index,
        path::PathBuf,
        result,
        sync::{Arc, Mutex, OnceLock, RwLock, atomic::AtomicBool},
        time::{Duration, Instant},
        vec::Drain,
    },
    thiserror::Error,
};
#[cfg(feature = "dev-context-only-utils")]
use {qualifier_attr::qualifiers, solana_runtime::bank::HashOverrides};

pub struct TransactionBatchWithIndexes<'a, 'b, Tx: TransactionWithMeta> {
    pub batch: TransactionBatch<'a, 'b, Tx>,
    pub transaction_indexes: Vec<usize>,
}

// `TransactionBatchWithIndexes` but without the `Drop` that prevents
// us from nicely unwinding these with manual unlocking.
pub struct LockedTransactionsWithIndexes<Tx: SVMMessage> {
    lock_results: Vec<Result<()>>,
    transactions: Vec<RuntimeTransaction<Tx>>,
    starting_index: usize,
}

struct ReplayEntry {
    entry: EntryType<RuntimeTransaction<SanitizedTransaction>>,
    starting_index: usize,
}

fn first_err(results: &[Result<()>]) -> Result<()> {
    for r in results {
        if r.is_err() {
            return r.clone();
        }
    }
    Ok(())
}

/// Result of checking a child slot's chained block ID against its parent.
pub enum ChainedBlockIdCheck {
    /// Feature not active; no validation performed.
    Inactive,
    /// Chained block ID matches (or parent has no block ID to compare).
    Pass,
    /// Definitive mismatch between child's chained merkle root and parent's block ID.
    Mismatch,
    /// Data shred 0 not received yet; cannot determine chained block ID.
    Unavailable,
}

// Includes transaction signature for unit-testing
fn do_get_first_error<T, Tx: TransactionWithMeta>(
    batch: &TransactionBatch<Tx>,
    results: &[Result<T>],
) -> Option<(Result<()>, Signature)> {
    let mut first_err = None;
    for (result, transaction) in results.iter().zip(batch.sanitized_transactions()) {
        if let Err(err) = result {
            if first_err.is_none() {
                first_err = Some((Err(err.clone()), *transaction.signature()));
            }
            warn!("Unexpected validator error: {err:?}, transaction: {transaction:?}");
            datapoint_error!(
                "validator_process_entry_error",
                (
                    "error",
                    format!("error: {err:?}, transaction: {transaction:?}"),
                    String
                )
            );
        }
    }
    first_err
}

fn get_first_error<T, Tx: TransactionWithMeta>(
    batch: &TransactionBatch<Tx>,
    commit_results: &[Result<T>],
) -> Result<()> {
    do_get_first_error(batch, commit_results)
        .map(|(error, _signature)| error)
        .unwrap_or(Ok(()))
}

#[cfg_attr(feature = "dev-context-only-utils", qualifiers(pub))]
fn create_thread_pool(num_threads: usize) -> ThreadPool {
    rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .stack_size(8 * 1024 * 1024)
        .thread_name(|i| format!("solReplayTx{i:02}"))
        .build()
        .expect("new rayon threadpool")
}

fn transaction_hash_verify_thread_pool() -> &'static ThreadPool {
    const TX_HASH_VERIFY_THREAD_POOL_SIZE: usize = 4;
    static TX_HASH_VERIFY_THREAD_POOL: OnceLock<ThreadPool> = OnceLock::new();
    TX_HASH_VERIFY_THREAD_POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(TX_HASH_VERIFY_THREAD_POOL_SIZE)
            .thread_name(|i| format!("solReplayHash{i:02}"))
            .build()
            .expect("new transaction hash verify rayon threadpool")
    })
}

pub fn execute_batch<'a>(
    batch: &'a TransactionBatchWithIndexes<impl TransactionWithMeta>,
    bank: &'a Arc<Bank>,
    transaction_status_sender: Option<&'a TransactionStatusSender>,
    replay_vote_sender: Option<&'a ReplayVoteSender>,
    replay_vote_send_type: ReplayVoteSendType,
    timings: &'a mut ExecuteTimings,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&'a PrioritizationFeeCache>,
    extra_pre_commit_callback: Option<
        impl FnOnce(&Result<ProcessedTransaction>) -> Result<Option<usize>>,
    >,
) -> Result<()> {
    let TransactionBatchWithIndexes {
        batch,
        transaction_indexes,
    } = batch;

    // extra_pre_commit_callback allows for reuse of this function between the
    // unified scheduler block production path and block verification path(s)
    //   Some(_) => unified scheduler block production path
    //   None    => block verification path(s)
    let block_verification = extra_pre_commit_callback.is_none();
    let record_transaction_meta = transaction_status_sender.is_some();
    let mut transaction_indexes = Cow::from(transaction_indexes);

    let pre_commit_callback = |_timings: &mut _, processing_results: &_| -> PreCommitResult {
        match extra_pre_commit_callback {
            None => {
                // We're entering into one of the block-verification methods.
                get_first_error(batch, processing_results)?;
                Ok(None)
            }
            Some(extra_pre_commit_callback) => {
                // We're entering into the block-production unified scheduler special case...
                // `processing_results` should always contain exactly only 1 result in that case.
                let [result] = processing_results else {
                    panic!("unexpected result count: {}", processing_results.len());
                };
                // transaction_indexes is intended to be populated later; so barely-initialized vec
                // should be provided.
                assert!(transaction_indexes.is_empty());

                // From now on, we need to freeze-lock the tpu bank, in order to prevent it from
                // freezing in the middle of this code-path. Otherwise, the assertion at the start
                // of commit_transactions() would trigger panic because it's fatal runtime
                // invariant violation.
                let freeze_lock = bank.freeze_lock();

                // `result` won't be examined at all here. Rather, `extra_pre_commit_callback` is
                // responsible for all result handling, including the very basic precondition of
                // successful execution of transactions as well.
                let committed_index = extra_pre_commit_callback(result)?;

                // The callback succeeded. Optionally, update transaction_indexes as well.
                // Refer to TaskHandler::handle()'s transaction_indexes initialization for further
                // background.
                if let Some(index) = committed_index {
                    let transaction_indexes = transaction_indexes.to_mut();
                    // Adjust the empty new vec with the exact needed capacity. Otherwise, excess
                    // cap would be reserved on `.push()` in it.
                    transaction_indexes.reserve_exact(1);
                    transaction_indexes.push(index);
                }
                // At this point, poh should have been succeeded so it's guaranteed that the bank
                // hasn't been frozen yet and we're still holding the lock. So, it's okay to pass
                // down freeze_lock without any introspection here to be unconditionally dropped
                // after commit_transactions(). This reasoning is same as
                // solana_core::banking_stage::Consumer::execute_and_commit_transactions_locked()
                Ok(Some(freeze_lock))
            }
        }
    };

    let (commit_results, balance_collector) = batch
        .bank()
        .load_execute_and_commit_transactions_with_pre_commit_callback(
            batch,
            ExecutionRecordingConfig::new_single_setting(transaction_status_sender.is_some()),
            timings,
            log_messages_bytes_limit,
            pre_commit_callback,
        )?;

    let mut check_block_costs_elapsed = Measure::start("check_block_costs");
    let tx_costs = if block_verification {
        // Block verification (including unified scheduler) case;
        // collect and check transaction costs
        let tx_costs = get_transaction_costs(bank, &commit_results, batch.sanitized_transactions());
        check_block_cost_limits(bank, &tx_costs).map(|_| tx_costs)
    } else if record_transaction_meta {
        // Unified scheduler block production case;
        // the scheduler will track costs elsewhere but costs are recalculated
        // here so they can be recorded with other transaction metadata
        Ok(get_transaction_costs(
            bank,
            &commit_results,
            batch.sanitized_transactions(),
        ))
    } else {
        // Unified scheduler block production without metadata recording
        Ok(vec![])
    };
    check_block_costs_elapsed.stop();
    timings.saturating_add_in_place(
        ExecuteTimingType::CheckBlockLimitsUs,
        check_block_costs_elapsed.as_us(),
    );
    let tx_costs = tx_costs?;

    bank_utils::find_and_send_votes(
        batch.sanitized_transactions(),
        &commit_results,
        replay_vote_sender,
        replay_vote_send_type,
    );

    if let Some(prioritization_fee_cache) = prioritization_fee_cache {
        let committed_transactions = commit_results
            .iter()
            .zip(batch.sanitized_transactions())
            .filter_map(|(commit_result, tx)| commit_result.was_committed().then_some(tx));
        prioritization_fee_cache.update(bank, committed_transactions);
    }
    if let Some(transaction_status_sender) = transaction_status_sender {
        let transactions: Vec<SanitizedTransaction> = batch
            .sanitized_transactions()
            .iter()
            .map(|tx| tx.as_sanitized_transaction().into_owned())
            .collect();

        // There are two cases where balance_collector could be None:
        // * Balance recording is disabled. If that were the case, there would
        //   be no TransactionStatusSender, and we would not be in this branch.
        // * The batch was aborted in its entirety in SVM. In that case, nothing
        //   would have been committed.
        // Therefore this should always be true.
        debug_assert!(balance_collector.is_some());

        let (balances, token_balances) =
            compile_collected_balances(balance_collector.unwrap_or_default());

        // The length of costs vector needs to be consistent with all other
        // vectors that are sent over (such as `transactions`). So, replace the
        // None elements with Some(0)
        let tx_costs = tx_costs
            .into_iter()
            .map(|tx_cost_option| tx_cost_option.map(|tx_cost| tx_cost.sum()).or(Some(0)))
            .collect();

        transaction_status_sender.send_transaction_status_batch(
            bank.slot(),
            transactions,
            commit_results,
            balances,
            token_balances,
            tx_costs,
            transaction_indexes.into_owned(),
        );
    }

    Ok(())
}

// Get actual transaction execution costs from transaction commit results
fn get_transaction_costs<'a, Tx: TransactionWithMeta>(
    bank: &Bank,
    commit_results: &[TransactionCommitResult],
    sanitized_transactions: &'a [Tx],
) -> Vec<Option<TransactionCost<'a, Tx>>> {
    assert_eq!(sanitized_transactions.len(), commit_results.len());

    commit_results
        .iter()
        .zip(sanitized_transactions)
        .map(|(commit_result, tx)| {
            if let Ok(committed_tx) = commit_result {
                Some(CostModel::calculate_cost_for_executed_transaction(
                    tx,
                    committed_tx.executed_units,
                    committed_tx.loaded_account_stats.loaded_accounts_data_size,
                    &bank.feature_set,
                ))
            } else {
                None
            }
        })
        .collect()
}

fn check_block_cost_limits<Tx: TransactionWithMeta>(
    bank: &Bank,
    tx_costs: &[Option<TransactionCost<'_, Tx>>],
) -> Result<()> {
    let mut cost_tracker = bank.write_cost_tracker().unwrap();
    for tx_cost in tx_costs.iter().flatten() {
        cost_tracker
            .try_add(tx_cost)
            .map_err(TransactionError::from)?;
    }

    Ok(())
}

#[derive(Default)]
pub struct ExecuteBatchesInternalMetrics {
    execution_timings_per_thread: HashMap<usize, ThreadExecuteTimings>,
    total_batches_len: u64,
    execute_batches_us: u64,
}

impl ExecuteBatchesInternalMetrics {
    pub fn new_with_timings_from_all_threads(execute_timings: ExecuteTimings) -> Self {
        const DUMMY_THREAD_INDEX: usize = 999;
        let mut new = Self::default();
        new.execution_timings_per_thread.insert(
            DUMMY_THREAD_INDEX,
            ThreadExecuteTimings {
                execute_timings,
                ..ThreadExecuteTimings::default()
            },
        );
        new
    }
}

fn execute_batches_internal(
    bank: &Arc<Bank>,
    replay_tx_thread_pool: &ThreadPool,
    batches: &[TransactionBatchWithIndexes<RuntimeTransaction<SanitizedTransaction>>],
    transaction_status_sender: Option<&TransactionStatusSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&PrioritizationFeeCache>,
) -> Result<ExecuteBatchesInternalMetrics> {
    assert!(!batches.is_empty());
    let execution_timings_per_thread: Mutex<HashMap<usize, ThreadExecuteTimings>> =
        Mutex::new(HashMap::new());

    let mut execute_batches_elapsed = Measure::start("execute_batches_elapsed");
    let results: Vec<Result<()>> = replay_tx_thread_pool.install(|| {
        batches
            .into_par_iter()
            .map(|transaction_batch| {
                let transaction_count =
                    transaction_batch.batch.sanitized_transactions().len() as u64;
                let mut timings = ExecuteTimings::default();
                let (result, execute_batches_us) = measure_us!(execute_batch(
                    transaction_batch,
                    bank,
                    transaction_status_sender,
                    replay_vote_sender,
                    ReplayVoteSendType::Executed {
                        replay_bank_id: bank.bank_id(),
                        replay_slot: bank.slot(),
                    },
                    &mut timings,
                    log_messages_bytes_limit,
                    prioritization_fee_cache,
                    None::<fn(&_) -> _>,
                ));

                let thread_index = replay_tx_thread_pool.current_thread_index().unwrap();
                execution_timings_per_thread
                    .lock()
                    .unwrap()
                    .entry(thread_index)
                    .and_modify(|thread_execution_time| {
                        let ThreadExecuteTimings {
                            total_thread_us,
                            total_transactions_executed,
                            execute_timings: total_thread_execute_timings,
                        } = thread_execution_time;
                        *total_thread_us += execute_batches_us;
                        *total_transactions_executed += transaction_count;
                        total_thread_execute_timings
                            .saturating_add_in_place(ExecuteTimingType::TotalBatchesLen, 1);
                        total_thread_execute_timings.accumulate(&timings);
                    })
                    .or_insert(ThreadExecuteTimings {
                        total_thread_us: Saturating(execute_batches_us),
                        total_transactions_executed: Saturating(transaction_count),
                        execute_timings: timings,
                    });
                result
            })
            .collect()
    });
    execute_batches_elapsed.stop();

    first_err(&results)?;

    Ok(ExecuteBatchesInternalMetrics {
        execution_timings_per_thread: execution_timings_per_thread.into_inner().unwrap(),
        total_batches_len: batches.len() as u64,
        execute_batches_us: execute_batches_elapsed.as_us(),
    })
}

// This fn diverts the code-path into two variants. Both must provide exactly the same set of
// validations. For this reason, this fn is deliberately inserted into the code path to be called
// inside process_entries(), so that Bank::prepare_sanitized_batch() has been called on all of
// batches already, while minimizing code duplication (thus divergent behavior risk) at the cost of
// acceptable overhead of meaningless buffering of batches for the scheduler variant.
//
// Also note that the scheduler variant can't implement the batch-level sanitization naively, due
// to the nature of individual tx processing. That's another reason of this particular placement of
// divergent point in the code-path (i.e. not one layer up with its own prepare_sanitized_batch()
// invocation).
fn process_batches(
    bank: &BankWithScheduler,
    replay_tx_thread_pool: &ThreadPool,
    locked_entries: impl ExactSizeIterator<Item = LockedTransactionsWithIndexes<SanitizedTransaction>>,
    transaction_status_sender: Option<&TransactionStatusSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    batch_execution_timing: &mut BatchExecutionTiming,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&PrioritizationFeeCache>,
) -> Result<()> {
    if bank.has_installed_scheduler() {
        debug!(
            "process_batches()/schedule_batches_for_execution({} batches)",
            locked_entries.len()
        );
        // Scheduling usually succeeds (immediately returns `Ok(())`) here without being blocked on
        // the actual transaction executions.
        //
        // As an exception, this code path could propagate the transaction execution _errors of
        // previously-scheduled transactions_ to notify the replay stage. Then, the replay stage
        // will bail out the further processing of the malformed (possibly malicious) block
        // immediately, not to waste any system resources. Note that this propagation is of early
        // hints. Even if errors won't be propagated in this way, they are guaranteed to be
        // propagated eventually via the blocking fn called
        // BankWithScheduler::wait_for_completed_scheduler().
        //
        // To recite, the returned error is completely unrelated to the argument's `locked_entries`
        // at the hand. While being awkward, the _async_ unified scheduler is abusing this existing
        // error propagation code path to the replay stage for compatibility and ease of
        // integration, exploiting the fact that the replay stage doesn't care _which transaction
        // the returned error is originating from_.
        //
        // In the future, more proper error propagation mechanism will be introduced once after we
        // fully transition to the unified scheduler for the block verification. That one would be
        // a push based one from the unified scheduler to the replay stage to eliminate the current
        // overhead: 1 read lock per batch in
        // `BankWithScheduler::schedule_transaction_executions()`.
        schedule_batches_for_execution(bank, locked_entries)
    } else {
        debug!(
            "process_batches()/execute_batches({} batches)",
            locked_entries.len()
        );
        execute_batches(
            bank,
            replay_tx_thread_pool,
            locked_entries,
            transaction_status_sender,
            replay_vote_sender,
            batch_execution_timing,
            log_messages_bytes_limit,
            prioritization_fee_cache,
        )
    }
}

fn schedule_batches_for_execution(
    bank: &BankWithScheduler,
    locked_entries: impl Iterator<Item = LockedTransactionsWithIndexes<SanitizedTransaction>>,
) -> Result<()> {
    // Track the first error encountered in the loop below, if any.
    // This error will be propagated to the replay stage, or Ok(()).
    let mut first_err = Ok(());

    for LockedTransactionsWithIndexes {
        lock_results,
        transactions,
        starting_index,
    } in locked_entries
    {
        // unlock before sending to scheduler.
        bank.unlock_accounts(transactions.iter().zip(lock_results.iter()));
        // give ownership to scheduler. capture the first error, but continue the loop
        // to unlock.
        // scheduling is skipped if we have already detected an error in this loop
        let indexes = starting_index..starting_index + transactions.len();
        // Widening usize index to OrderedTaskId (= u128) won't ever fail.
        let task_ids = indexes.map(|i| i.try_into().unwrap());
        first_err = first_err.and_then(|()| {
            bank.schedule_transaction_executions(transactions.into_iter().zip_eq(task_ids))
        });
    }
    first_err
}

fn execute_batches(
    bank: &Arc<Bank>,
    replay_tx_thread_pool: &ThreadPool,
    locked_entries: impl ExactSizeIterator<Item = LockedTransactionsWithIndexes<SanitizedTransaction>>,
    transaction_status_sender: Option<&TransactionStatusSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    timing: &mut BatchExecutionTiming,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&PrioritizationFeeCache>,
) -> Result<()> {
    if locked_entries.len() == 0 {
        return Ok(());
    }

    let tx_batches: Vec<_> = locked_entries
        .into_iter()
        .map(
            |LockedTransactionsWithIndexes {
                 lock_results,
                 transactions,
                 starting_index,
             }| {
                let ending_index = starting_index + transactions.len();
                TransactionBatchWithIndexes {
                    batch: TransactionBatch::new(
                        lock_results,
                        bank,
                        OwnedOrBorrowed::Owned(transactions),
                    ),
                    transaction_indexes: (starting_index..ending_index).collect(),
                }
            },
        )
        .collect();

    let execute_batches_internal_metrics = execute_batches_internal(
        bank,
        replay_tx_thread_pool,
        &tx_batches,
        transaction_status_sender,
        replay_vote_sender,
        log_messages_bytes_limit,
        prioritization_fee_cache,
    )?;

    // Pass false because this code-path is never touched by unified scheduler.
    timing.accumulate(execute_batches_internal_metrics, false);
    Ok(())
}

/// Process an ordered list of entries in parallel
/// 1. In order lock accounts for each entry while the lock succeeds, up to a Tick entry
/// 2. Process the locked group in parallel
/// 3. Register the `Tick` if it's available
/// 4. Update the leader scheduler, goto 1
///
/// This method is for use testing against a single Bank, and assumes `Bank::transaction_count()`
/// represents the number of transactions executed in this Bank
pub fn process_entries_for_tests(
    bank: &BankWithScheduler,
    entries: Vec<Entry>,
    transaction_status_sender: Option<&TransactionStatusSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
) -> Result<()> {
    let replay_tx_thread_pool = create_thread_pool(1);
    let validate_and_hash_transaction = {
        let bank = bank.clone_with_scheduler();
        move |versioned_tx: VersionedTransaction,
              serialized_message: &[u8]|
              -> Result<RuntimeTransaction<SanitizedTransaction>> {
            bank.verify_transaction_with_serialized_message(
                versioned_tx,
                serialized_message,
                TransactionVerificationMode::HashOnly,
            )
        }
    };

    let num_txs = entries.iter().map(|entry| entry.transactions.len()).sum();
    let entry::ValidatedHashedTransactions {
        entries,
        unverified_signatures,
    } = entry::validate_and_hash_transactions(
        entries,
        num_txs,
        &replay_tx_thread_pool,
        validate_and_hash_transaction,
    )?;
    unverified_signatures.verify(bank.mldsa_account_features())?;

    let mut entry_starting_index: usize = bank.transaction_count().try_into().unwrap();
    let mut batch_timing = BatchExecutionTiming::default();
    let replay_entries: Vec<_> = entries
        .into_iter()
        .map(|entry| {
            let starting_index = entry_starting_index;
            if let EntryType::Transactions(ref transactions) = entry {
                entry_starting_index = entry_starting_index.saturating_add(transactions.len());
            }
            ReplayEntry {
                entry,
                starting_index,
            }
        })
        .collect();

    let result = process_entries(
        bank,
        &replay_tx_thread_pool,
        replay_entries,
        transaction_status_sender,
        replay_vote_sender,
        &mut batch_timing,
        None,
        None,
    );

    debug!("process_entries: {batch_timing:?}");
    result
}

fn process_entries(
    bank: &BankWithScheduler,
    replay_tx_thread_pool: &ThreadPool,
    entries: Vec<ReplayEntry>,
    transaction_status_sender: Option<&TransactionStatusSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    batch_timing: &mut BatchExecutionTiming,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&PrioritizationFeeCache>,
) -> Result<()> {
    // accumulator for entries that can be processed in parallel
    let mut batches = vec![];
    let mut tick_hashes = vec![];

    for ReplayEntry {
        entry,
        starting_index,
    } in entries
    {
        match entry {
            EntryType::Tick(hash) => {
                // If it's a tick, save it for later
                tick_hashes.push(hash);
                if bank.is_block_boundary(bank.tick_height() + tick_hashes.len() as u64) {
                    break;
                }
            }
            EntryType::Transactions(transactions) => {
                queue_batches_with_lock_retry(
                    bank,
                    starting_index,
                    transactions,
                    &mut batches,
                    |batches| {
                        process_batches(
                            bank,
                            replay_tx_thread_pool,
                            batches,
                            transaction_status_sender,
                            replay_vote_sender,
                            batch_timing,
                            log_messages_bytes_limit,
                            prioritization_fee_cache,
                        )
                    },
                )?;
            }
        }
    }
    process_batches(
        bank,
        replay_tx_thread_pool,
        batches.into_iter(),
        transaction_status_sender,
        replay_vote_sender,
        batch_timing,
        log_messages_bytes_limit,
        prioritization_fee_cache,
    )?;
    for hash in tick_hashes {
        bank.register_tick(&hash);
    }
    Ok(())
}

/// If an entry can be locked without failure, the transactions are pushed
/// as a batch to `batches`. If the lock fails, the transactions are unlocked
/// and the batches are processed.
/// The locking process is retried, and if it fails again the block is marked
/// as dead.
/// If the lock retry succeeds, then the batch is pushed into `batches`.
fn queue_batches_with_lock_retry(
    bank: &Bank,
    starting_index: usize,
    transactions: Vec<RuntimeTransaction<SanitizedTransaction>>,
    batches: &mut Vec<LockedTransactionsWithIndexes<SanitizedTransaction>>,
    mut process_batches: impl FnMut(
        Drain<LockedTransactionsWithIndexes<SanitizedTransaction>>,
    ) -> Result<()>,
) -> Result<()> {
    // try to lock the accounts
    let lock_results = bank.try_lock_accounts(&transactions);
    let first_lock_err = first_err(&lock_results);
    if first_lock_err.is_ok() {
        batches.push(LockedTransactionsWithIndexes {
            lock_results,
            transactions,
            starting_index,
        });
        return Ok(());
    }

    // We need to unlock the transactions that succeeded to lock before the
    // retry.
    bank.unlock_accounts(transactions.iter().zip(lock_results.iter()));

    // We failed to lock, there are 2 possible reasons:
    // 1. A batch already in `batches` holds the lock.
    // 2. The batch is "self-conflicting" (i.e. the batch has account lock conflicts with itself)

    // Use the callback to process batches, and clear them.
    // Clearing the batches will `Drop` the batches which will unlock the accounts.
    process_batches(batches.drain(..))?;

    // Retry the lock
    let lock_results = bank.try_lock_accounts(&transactions);
    match first_err(&lock_results) {
        Ok(()) => {
            batches.push(LockedTransactionsWithIndexes {
                lock_results,
                transactions,
                starting_index,
            });
            Ok(())
        }
        Err(err) => {
            // We still may have succeeded to lock some accounts, unlock them.
            bank.unlock_accounts(transactions.iter().zip(lock_results.iter()));

            // An entry has account lock conflicts with *itself*, which should not happen
            // if generated by a properly functioning leader
            datapoint_error!(
                "validator_process_entry_error",
                (
                    "error",
                    format!(
                        "Lock accounts error, entry conflicts with itself, txs: {transactions:?}"
                    ),
                    String
                )
            );
            Err(err)
        }
    }
}

#[derive(Error, Debug)]
pub enum BlockstoreProcessorError {
    #[error("failed to load entries, error: {0}")]
    FailedToLoadEntries(#[from] BlockstoreError),

    #[error("failed to load meta")]
    FailedToLoadMeta,

    #[error("failed to replay bank 0, did you forget to provide a snapshot")]
    FailedToReplayBank0,

    #[error("invalid block error: {0}")]
    InvalidBlock(#[from] BlockError),

    #[error("invalid transaction error: {0}")]
    InvalidTransaction(#[from] TransactionError),

    #[error("no valid forks found")]
    NoValidForksFound,

    #[error("invalid hard fork slot {0}")]
    InvalidHardFork(Slot),

    #[error("root bank with mismatched capitalization at {0}")]
    RootBankWithMismatchedCapitalization(Slot),

    #[error("user transactions found in vote only mode bank at slot {0}")]
    UserTransactionsInVoteOnlyBank(Slot),

    #[error("invalid parent -> child chained merkle root at slot {0} parent {1}")]
    ChainedBlockIdFailure(Slot, Slot),

    #[error("block component processor error: {0}")]
    BlockComponentProcessor(#[from] BlockComponentProcessorError),

    #[error("bank hash mismatch at slot {0}: expected {1}, got {2}")]
    BankHashMismatch(Slot, Hash, Hash),
}

/// Callback for accessing bank state after each slot is confirmed while
/// processing the blockstore
pub type ProcessSlotCallback = Arc<dyn Fn(&Bank) + Sync + Send>;

#[derive(Default, Clone)]
pub struct ProcessOptions {
    /// Run PoH, transaction signature and other transaction verification on the entries.
    pub run_verification: bool,
    pub halt_at_slot: Option<Slot>,
    pub slot_callback: Option<ProcessSlotCallback>,
    pub new_hard_forks: Option<Vec<Slot>>,
    pub debug_keys: Option<Arc<HashSet<Pubkey>>>,
    pub limit_load_slot_count_from_snapshot: Option<usize>,
    pub allow_dead_slots: bool,
    pub accounts_db_skip_shrink: bool,
    pub accounts_db_force_initial_clean: bool,
    pub accounts_db_config: AccountsDbConfig,
    pub verify_index: bool,
    pub runtime_config: RuntimeConfig,
    /// true if after processing the contents of the blockstore at startup, we should run an accounts hash calc
    /// This is useful for debugging.
    pub run_final_accounts_hash_calc: bool,
    pub use_snapshot_archives_at_startup: UseSnapshotArchivesAtStartup,
    #[cfg(feature = "dev-context-only-utils")]
    pub hash_overrides: Option<HashOverrides>,
    pub abort_on_invalid_block: bool,
    pub no_block_cost_limits: bool,
}

pub(crate) fn process_blockstore_for_bank_0(
    genesis_config: &GenesisConfig,
    blockstore: &Blockstore,
    account_paths: Vec<PathBuf>,
    opts: &ProcessOptions,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    accounts_update_notifier: Option<AccountsUpdateNotifier>,
    exit: Arc<AtomicBool>,
) -> result::Result<Arc<RwLock<BankForks>>, BlockstoreProcessorError> {
    // Setup bank for slot 0
    let bank0 = Bank::new_from_genesis(
        genesis_config,
        Arc::new(opts.runtime_config.clone()),
        account_paths,
        opts.debug_keys.clone(),
        opts.accounts_db_config.clone(),
        accounts_update_notifier,
        None,
        exit,
        None,
        None,
    );
    let bank0_slot = bank0.slot();
    let bank_forks = BankForks::new_rw_arc(bank0);

    info!("Processing ledger for slot 0...");
    let replay_tx_thread_pool = create_thread_pool(num_cpus::get());
    process_bank_0(
        &bank_forks
            .read()
            .unwrap()
            .get_with_scheduler(bank0_slot)
            .unwrap(),
        blockstore,
        &replay_tx_thread_pool,
        opts,
        transaction_status_sender,
        entry_notification_sender,
        &bank_forks.read().unwrap().migration_status(),
    )?;

    Ok(bank_forks)
}

/// Process blockstore from a known root bank
#[allow(clippy::too_many_arguments)]
pub fn process_blockstore_from_root(
    blockstore: &Blockstore,
    bank_forks: &RwLock<BankForks>,
    leader_schedule_cache: &LeaderScheduleCache,
    opts: &ProcessOptions,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    snapshot_controller: Option<&SnapshotController>,
) -> result::Result<(), BlockstoreProcessorError> {
    let (start_slot, start_slot_hash) = {
        // Starting slot must be a root, and thus has no parents
        assert_eq!(bank_forks.read().unwrap().banks().len(), 1);
        let bank = bank_forks.read().unwrap().root_bank();
        #[cfg(feature = "dev-context-only-utils")]
        if let Some(hash_overrides) = &opts.hash_overrides {
            info!("Will override following slots' hashes: {hash_overrides:#?}");
            bank.set_hash_overrides(hash_overrides.clone());
        }
        if opts.no_block_cost_limits {
            warn!("setting block cost limits to MAX");
            bank.write_cost_tracker().unwrap().set_limits_max();
        }
        assert!(bank.parent().is_none());
        (bank.slot(), bank.hash())
    };

    info!("Processing ledger from slot {start_slot}...");
    let now = Instant::now();

    // Ensure start_slot is rooted for correct replay; also ensure start_slot and
    // qualifying children are marked as connected
    if blockstore.is_primary_access() {
        blockstore
            .mark_slots_as_if_rooted_normally_at_startup(
                vec![(start_slot, Some(start_slot_hash))],
                true,
            )
            .expect("Couldn't mark start_slot as root in startup");
        blockstore
            .set_and_chain_connected_on_root_and_next_slots(start_slot)
            .expect("Couldn't mark start_slot as connected during startup")
    } else {
        info!(
            "Start slot {start_slot} isn't a root, and won't be updated due to read-only \
             blockstore access"
        );
    }

    if let Ok(Some(highest_slot)) = blockstore.highest_slot() {
        info!("ledger holds data through slot {highest_slot}");
    }

    let mut timing = ExecuteTimings::default();
    let (num_slots_processed, num_new_roots_found) = if let Some(start_slot_meta) = blockstore
        .meta(start_slot)
        .unwrap_or_else(|_| panic!("Failed to get meta for slot {start_slot}"))
    {
        let replay_tx_thread_pool = create_thread_pool(num_cpus::get());
        load_frozen_forks(
            bank_forks,
            &start_slot_meta,
            blockstore,
            &replay_tx_thread_pool,
            leader_schedule_cache,
            opts,
            transaction_status_sender,
            entry_notification_sender,
            &mut timing,
            snapshot_controller,
        )?
    } else {
        // If there's no meta in the blockstore for the input `start_slot`,
        // then we started from a snapshot and are unable to process anything.
        //
        // If the ledger has any data at all, the snapshot was likely taken at
        // a slot that is not within the range of ledger min/max slot(s).
        warn!("Starting slot {start_slot} is not in Blockstore, unable to process");
        (0, 0)
    };

    let processing_time = now.elapsed();
    let num_frozen_banks = bank_forks.read().unwrap().frozen_banks().count();
    datapoint_info!(
        "process_blockstore_from_root",
        ("total_time_us", processing_time.as_micros(), i64),
        ("frozen_banks", num_frozen_banks, i64),
        ("slot", bank_forks.read().unwrap().root(), i64),
        ("num_slots_processed", num_slots_processed, i64),
        ("num_new_roots_found", num_new_roots_found, i64),
        ("forks", bank_forks.read().unwrap().banks().len(), i64),
    );

    info!("ledger processing timing: {timing:?}");
    {
        let bank_forks = bank_forks.read().unwrap();
        let mut bank_slots = bank_forks.banks().keys().copied().collect::<Vec<_>>();
        bank_slots.sort_unstable();

        info!(
            "ledger processed in {}. root slot is {}, {} bank{}: {}",
            HumanTime::from(chrono::Duration::from_std(processing_time).unwrap())
                .to_text_en(Accuracy::Precise, Tense::Present),
            bank_forks.root(),
            bank_slots.len(),
            if bank_slots.len() > 1 { "s" } else { "" },
            bank_slots.iter().map(|slot| slot.to_string()).join(", "),
        );
        assert!(bank_forks.active_bank_slots().is_empty());
    }

    Ok(())
}

/// Verify that a segment of entries has the correct number of ticks and hashes
fn verify_ticks(
    bank: &Bank,
    entries: &[Entry],
    slot_full: bool,
    tick_hash_count: &mut u64,
    migration_status: &MigrationStatus,
) -> std::result::Result<(), BlockError> {
    let next_bank_tick_height = bank.tick_height() + entries.tick_count();
    let max_bank_tick_height = bank.max_tick_height();

    if next_bank_tick_height > max_bank_tick_height {
        warn!("Too many entry ticks found in slot: {}", bank.slot());
        return Err(BlockError::TooManyTicks);
    }

    if next_bank_tick_height < max_bank_tick_height && slot_full {
        info!("Too few entry ticks found in slot: {}", bank.slot());
        return Err(BlockError::TooFewTicks);
    }

    if next_bank_tick_height == max_bank_tick_height {
        let has_trailing_entry = entries.last().map(|e| !e.is_tick()).unwrap_or_default();
        if has_trailing_entry {
            warn!("Slot: {} did not end with a tick entry", bank.slot());
            return Err(BlockError::TrailingEntry);
        }

        // X1: with `enable_mldsa_slot_signatures` the slot may end with an
        // ML-DSA slot signature FEC set after the final tick, so the final
        // tick need not be last-in-slot; replay checks that set once the
        // slot is full and does not freeze the bank before.
        if !slot_full && !mldsa_slot_signatures_active(bank) {
            warn!("Slot: {} was not marked full", bank.slot());
            return Err(BlockError::InvalidLastTick);
        }
    }

    if migration_status.should_have_alpenglow_ticks(bank.slot()) {
        return Ok(());
    }

    let hashes_per_tick = bank.hashes_per_tick().unwrap_or(0);
    if !entries.verify_tick_hash_count(tick_hash_count, hashes_per_tick) {
        warn!(
            "Tick with invalid number of hashes found in slot: {}",
            bank.slot()
        );
        return Err(BlockError::InvalidTickHashCount);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(feature = "dev-context-only-utils", qualifiers(pub))]
fn confirm_full_slot(
    blockstore: &Blockstore,
    bank: &BankWithScheduler,
    replay_tx_thread_pool: &ThreadPool,
    opts: &ProcessOptions,
    progress: &mut ConfirmationProgress,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    timing: &mut ExecuteTimings,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    let mut confirmation_timing = ConfirmationTiming::default();
    let skip_verification = !opts.run_verification;
    let slot = bank.slot();
    let bank_id = bank.bank_id();
    defer! {
        if let Some(replay_vote_sender) = replay_vote_sender {
            let _ = replay_vote_sender.send(ReplayVoteMessage::BankComplete {
                replay_bank_id: bank_id,
                replay_slot: slot,
            });
        }
    }

    confirm_slot(
        blockstore,
        bank,
        replay_tx_thread_pool,
        &mut confirmation_timing,
        progress,
        skip_verification,
        transaction_status_sender,
        entry_notification_sender,
        replay_vote_sender,
        None,
        opts.allow_dead_slots,
        opts.runtime_config.log_messages_bytes_limit,
        None,
        migration_status,
    )?;

    timing.accumulate(&confirmation_timing.batch_execute.totals);

    // X1: with `enable_mldsa_slot_signatures` a complete bank is not enough;
    // the slot must also be full and its ML-DSA slot signature checked.
    if !bank.is_complete()
        || (mldsa_slot_signatures_active(bank) && !progress.mldsa_slot_signature_checked)
    {
        return Err(BlockstoreProcessorError::InvalidBlock(
            BlockError::Incomplete,
        ));
    }

    if let Some((result, execute_time)) = bank.wait_for_completed_scheduler() {
        timing.accumulate(&execute_time);
        result?;
    }

    progress.wait_for_all_verification_results(&mut 0, &mut 0)
}

/// Measures different parts of the slot confirmation processing pipeline.
#[derive(Debug)]
pub struct ConfirmationTiming {
    /// Moment when the `ConfirmationTiming` instance was created.  Used to track the total wall
    /// clock time from the moment the first shard for the slot is received and to the moment the
    /// slot is complete.
    pub started: Instant,

    /// Wall clock time used by the slot confirmation code, including PoH/signature verification,
    /// and replay.  As replay can run in parallel with the verification, this value can not be
    /// recovered from the `replay_elapsed` and or `{poh,transaction}_verify_elapsed`.  This
    /// includes failed cases, when `confirm_slot_entries` exist with an error.  In microseconds.
    /// When unified scheduler is enabled, replay excludes the transaction execution, only
    /// accounting for task creation and submission to the scheduler.
    pub confirmation_elapsed: u64,

    /// Wall clock time used by the entry replay code.  Does not include the PoH or the transaction
    /// signature/precompiles verification, but can overlap with the PoH and signature verification.
    /// In microseconds.
    /// When unified scheduler is enabled, replay excludes the transaction execution, only
    /// accounting for task creation and submission to the scheduler.
    pub replay_elapsed: u64,

    /// Wall clock times, used for the PoH verification of entries.  In microseconds.
    pub poh_verify_elapsed: u64,

    /// Wall clock time, used for the signature verification as well as precompiles verification.
    /// In microseconds.
    pub transaction_verify_elapsed: u64,

    /// Wall clock time spent loading data sets (and entries) from the blockstore.  This does not
    /// include the case when the blockstore load failed.  In microseconds.
    pub fetch_elapsed: u64,

    /// Same as `fetch_elapsed` above, but for the case when the blockstore load fails.  In
    /// microseconds.
    pub fetch_fail_elapsed: u64,

    /// `batch_execute()` measurements.
    pub batch_execute: BatchExecutionTiming,
}

impl Default for ConfirmationTiming {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            confirmation_elapsed: 0,
            replay_elapsed: 0,
            poh_verify_elapsed: 0,
            transaction_verify_elapsed: 0,
            fetch_elapsed: 0,
            fetch_fail_elapsed: 0,
            batch_execute: BatchExecutionTiming::default(),
        }
    }
}

/// Measures times related to transaction execution in a slot.
#[derive(Debug, Default)]
pub struct BatchExecutionTiming {
    /// Time used by transaction execution.  Accumulated across multiple threads that are running
    /// `execute_batch()`.
    pub totals: ExecuteTimings,

    /// Wall clock time used by the transaction execution part of pipeline.
    /// [`ConfirmationTiming::replay_elapsed`] includes this time.  In microseconds.
    wall_clock_us: Saturating<u64>,

    /// Time used to execute transactions, via `execute_batch()`, in the thread that consumed the
    /// most time (in terms of total_thread_us) among rayon threads. Note that the slowest thread
    /// is determined each time a given group of batches is newly processed. So, this is a coarse
    /// approximation of wall-time single-threaded linearized metrics, discarding all metrics other
    /// than the arbitrary set of batches mixed with various transactions, which replayed slowest
    /// as a whole for each rayon processing session.
    ///
    /// When unified scheduler is enabled, this field isn't maintained, because it's not batched at
    /// all.
    slowest_thread: ThreadExecuteTimings,
}

impl BatchExecutionTiming {
    pub fn accumulate(
        &mut self,
        new_batch: ExecuteBatchesInternalMetrics,
        is_unified_scheduler_enabled: bool,
    ) {
        let Self {
            totals,
            wall_clock_us,
            slowest_thread,
        } = self;

        // These metric fields aren't applicable for the unified scheduler
        if !is_unified_scheduler_enabled {
            *wall_clock_us += new_batch.execute_batches_us;

            totals.saturating_add_in_place(TotalBatchesLen, new_batch.total_batches_len);
            totals.saturating_add_in_place(NumExecuteBatches, 1);
        }

        for thread_times in new_batch.execution_timings_per_thread.values() {
            totals.accumulate(&thread_times.execute_timings);
        }

        // This whole metric (replay-slot-end-to-end-stats) isn't applicable for the unified
        // scheduler.
        if !is_unified_scheduler_enabled {
            let slowest = new_batch
                .execution_timings_per_thread
                .values()
                .max_by_key(|thread_times| thread_times.total_thread_us);

            if let Some(slowest) = slowest {
                slowest_thread.accumulate(slowest);
                slowest_thread
                    .execute_timings
                    .saturating_add_in_place(NumExecuteBatches, 1);
            };
        }
    }
}

#[derive(Debug, Default)]
pub struct ThreadExecuteTimings {
    pub total_thread_us: Saturating<u64>,
    pub total_transactions_executed: Saturating<u64>,
    pub execute_timings: ExecuteTimings,
}

impl ThreadExecuteTimings {
    pub fn report_stats(&self, slot: Slot) {
        lazy! {
            datapoint_info!(
                "replay-slot-end-to-end-stats",
                ("slot", slot as i64, i64),
                ("total_thread_us", self.total_thread_us.0 as i64, i64),
                ("total_transactions_executed", self.total_transactions_executed.0 as i64, i64),
                // Everything inside the `eager!` block will be eagerly expanded before
                // evaluation of the rest of the surrounding macro.
                // Pass false because this code-path is never touched by unified scheduler.
                eager!{report_execute_timings!(self.execute_timings, false)}
            );
        };
    }

    pub fn accumulate(&mut self, other: &ThreadExecuteTimings) {
        self.execute_timings.accumulate(&other.execute_timings);
        self.total_thread_us += other.total_thread_us;
        self.total_transactions_executed += other.total_transactions_executed;
    }
}

#[derive(Default)]
pub struct ReplaySlotStats(ConfirmationTiming);
impl std::ops::Deref for ReplaySlotStats {
    type Target = ConfirmationTiming;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for ReplaySlotStats {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl ReplaySlotStats {
    pub fn report_stats(
        &self,
        slot: Slot,
        num_txs: usize,
        num_entries: usize,
        num_shreds: u64,
        bank_complete_time_us: u64,
        is_unified_scheduler_enabled: bool,
    ) {
        let confirmation_elapsed = if is_unified_scheduler_enabled {
            "confirmation_without_replay_us"
        } else {
            "confirmation_time_us"
        };
        let replay_elapsed = if is_unified_scheduler_enabled {
            "task_submission_us"
        } else {
            "replay_time"
        };
        let execute_batches_us = if is_unified_scheduler_enabled {
            None
        } else {
            Some(self.batch_execute.wall_clock_us.0 as i64)
        };

        lazy! {
            datapoint_info!(
                "replay-slot-stats",
                ("slot", slot as i64, i64),
                ("fetch_entries_time", self.fetch_elapsed as i64, i64),
                (
                    "fetch_entries_fail_time",
                    self.fetch_fail_elapsed as i64,
                    i64
                ),
                (
                    "entry_poh_verification_time",
                    self.poh_verify_elapsed as i64,
                    i64
                ),
                (
                    "entry_transaction_verification_time",
                    self.transaction_verify_elapsed as i64,
                    i64
                ),
                (confirmation_elapsed, self.confirmation_elapsed as i64, i64),
                (replay_elapsed, self.replay_elapsed as i64, i64),
                ("execute_batches_us", execute_batches_us, Option<i64>),
                (
                    "replay_total_elapsed",
                    self.started.elapsed().as_micros() as i64,
                    i64
                ),
                ("bank_complete_time_us", bank_complete_time_us, i64),
                ("total_transactions", num_txs as i64, i64),
                ("total_entries", num_entries as i64, i64),
                ("total_shreds", num_shreds as i64, i64),
                // Everything inside the `eager!` block will be eagerly expanded before
                // evaluation of the rest of the surrounding macro.
                eager!{report_execute_timings!(self.batch_execute.totals, is_unified_scheduler_enabled)}
            );
        };

        // Skip reporting replay-slot-end-to-end-stats entirely if unified scheduler is enabled,
        // because the whole metrics itself is only meaningful for rayon-based worker threads.
        //
        // See slowest_thread doc comment for details.
        if !is_unified_scheduler_enabled {
            self.batch_execute.slowest_thread.report_stats(slot);
        }

        // per_program_timings datapoints are only reported at the trace level, and all preparations
        // required to generate them can only occur when trace level is enabled.
        if log::log_enabled!(log::Level::Trace) {
            let mut per_pubkey_timings: Vec<_> = self
                .batch_execute
                .totals
                .details
                .per_program_timings
                .iter()
                .collect();
            per_pubkey_timings.sort_by_key(|b| cmp::Reverse(b.1.accumulated_us));
            let (total_us, total_units, total_count, total_errored_units, total_errored_count) =
                per_pubkey_timings.iter().fold(
                    (0, 0, 0, 0, 0),
                    |(sum_us, sum_units, sum_count, sum_errored_units, sum_errored_count), a| {
                        (
                            sum_us + a.1.accumulated_us.0,
                            sum_units + a.1.accumulated_units.0,
                            sum_count + a.1.count.0,
                            sum_errored_units + a.1.total_errored_units.0,
                            sum_errored_count + a.1.errored_txs_compute_consumed.len(),
                        )
                    },
                );

            for (pubkey, time) in per_pubkey_timings.iter().take(5) {
                datapoint_trace!(
                    "per_program_timings",
                    ("slot", slot as i64, i64),
                    ("pubkey", pubkey.to_string(), String),
                    ("execute_us", time.accumulated_us.0, i64),
                    ("accumulated_units", time.accumulated_units.0, i64),
                    ("errored_units", time.total_errored_units.0, i64),
                    ("count", time.count.0, i64),
                    (
                        "errored_count",
                        time.errored_txs_compute_consumed.len(),
                        i64
                    ),
                );
            }
            datapoint_info!(
                "per_program_timings",
                ("slot", slot as i64, i64),
                ("pubkey", "all", String),
                ("execute_us", total_us, i64),
                ("accumulated_units", total_units, i64),
                ("count", total_count, i64),
                ("errored_units", total_errored_units, i64),
                ("errored_count", total_errored_count, i64)
            );
        }
    }
}

#[derive(Default)]
pub struct ConfirmationProgress {
    pub last_entry: Hash,
    pub tick_hash_count: u64,
    pub num_shreds: u64,
    pub num_entries: usize,
    pub num_txs: usize,
    /// X1: the slot is full and passed the ML-DSA slot signature check
    /// (`enable_mldsa_slot_signatures`); replay freezes such a bank only
    /// after this is set.
    pub mldsa_slot_signature_checked: bool,
    /// X1: replay may compute the ML-DSA signed root with one merkle proof
    /// per FEC set (`shred::mldsa_slot_root::signed_slot_root_of_stored`)
    /// instead of one per data shred. The untrusted insert path (turbine,
    /// repair, erasure recovery) stores one merkle root per FEC set. Set by
    /// the replay stage for slots this node did not create as leader, whose
    /// shreds come through that path, except a slot this node led under
    /// another identity before a restart, or a ledger copied with
    /// `agave-ledger-tool blockstore copy`: those can hold trusted inserts
    /// and a FEC set with mixed roots that this walk accepts; what soundness
    /// rests on there is named at `ForkProgress::new` (solana-core,
    /// `consensus/progress_map.rs`). Default `false`: start-up replay, ledger
    /// tool and every other caller check every shred (fail closed).
    pub mldsa_slot_root_per_fec_set: bool,
    async_verification: Option<AsyncVerificationProgress>,
}

impl ConfirmationProgress {
    pub fn new(last_entry: Hash) -> Self {
        Self {
            last_entry,
            ..Self::default()
        }
    }

    pub fn new_with_async_verification(
        last_entry: Hash,
        async_verification: Option<AsyncVerificationProgress>,
    ) -> Self {
        debug_assert!(
            async_verification
                .as_ref()
                .map(|av| av.pending_jobs == 0 && av.first_error.is_none())
                .unwrap_or(true)
        );
        Self {
            last_entry,
            async_verification,
            ..Self::default()
        }
    }

    fn async_verification(&mut self) -> &mut AsyncVerificationProgress {
        self.async_verification
            .get_or_insert_with(AsyncVerificationProgress::new)
    }

    fn collect_available_verification_results(
        &mut self,
        poh_verify_elapsed: &mut u64,
        transaction_verify_elapsed: &mut u64,
    ) -> result::Result<(), BlockstoreProcessorError> {
        self.async_verification
            .as_mut()
            .map_or(Ok(()), |async_verification| {
                async_verification
                    .collect_available_results(poh_verify_elapsed, transaction_verify_elapsed)
            })
    }

    pub fn wait_for_all_verification_results(
        &mut self,
        poh_verify_elapsed: &mut u64,
        transaction_verify_elapsed: &mut u64,
    ) -> result::Result<(), BlockstoreProcessorError> {
        self.async_verification
            .as_mut()
            .map_or(Ok(()), |async_verification| {
                async_verification
                    .wait_for_all_results(poh_verify_elapsed, transaction_verify_elapsed)
            })
    }

    pub fn take_async_verification(&mut self) -> Option<AsyncVerificationProgress> {
        debug_assert!(
            self.async_verification
                .as_ref()
                .map(|av| av.pending_jobs == 0 && av.first_error.is_none())
                .unwrap_or(true)
        );
        self.async_verification.take()
    }
}

struct AsyncVerificationResult {
    poh_verify_elapsed: u64,
    transaction_verify_elapsed: u64,
    error: Option<BlockstoreProcessorError>,
}

pub struct AsyncVerificationProgress {
    sender: Sender<AsyncVerificationResult>,
    receiver: Receiver<AsyncVerificationResult>,
    pending_jobs: usize,
    first_error: Option<BlockstoreProcessorError>,
}

impl Default for AsyncVerificationProgress {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncVerificationProgress {
    // The capacity of the channel is somewhat arbitrary. At the time of this writing this is 100x
    // the number of max entries per slot on mnb. The channel will effectively never fill up, but if
    // it does, that condition is handled gracefully in spawn().
    const RESULT_CHANNEL_CAPACITY: usize = 100000;

    pub fn new() -> Self {
        let (sender, receiver) = crossbeam_channel::bounded(Self::RESULT_CHANNEL_CAPACITY);
        Self {
            sender,
            receiver,
            pending_jobs: 0,
            first_error: None,
        }
    }

    // Spawns the given work on the given thread pool. The result, once
    // available, can be collected by calling `collect_available_results()` or
    // `wait_for_all_results()`.
    fn spawn(
        &mut self,
        replay_tx_thread_pool: &ThreadPool,
        poh_verify_elapsed: &mut u64,
        transaction_verify_elapsed: &mut u64,
        work: impl FnOnce() -> AsyncVerificationResult + Send + 'static,
    ) -> result::Result<(), BlockstoreProcessorError> {
        while self.sender.is_full() {
            // Note that we spin here if the channel is full. This is fine because it can only be
            // full if we are not keeping up, in which case pulling results as fast as possible is
            // the right thing to do.
            //
            // We also really don't want sender.send(result) below to sleep, because that would
            // block rayon threads slowing down progress even more.
            self.collect_available_results(poh_verify_elapsed, transaction_verify_elapsed)?;
        }
        self.pending_jobs = self.pending_jobs.saturating_add(1);
        let sender = self.sender.clone();
        replay_tx_thread_pool.spawn(move || {
            let _ = sender.send(work());
        });
        Ok(())
    }

    // Collects all available results from the channel.
    fn collect_available_results(
        &mut self,
        poh_verify_elapsed: &mut u64,
        transaction_verify_elapsed: &mut u64,
    ) -> result::Result<(), BlockstoreProcessorError> {
        while let Ok(result) = self.receiver.try_recv() {
            self.apply_result(result, poh_verify_elapsed, transaction_verify_elapsed);
        }
        if let Some(error) = self.first_error.take() {
            return Err(error);
        }
        Ok(())
    }

    // Waits for all pending jobs to complete and collects their results.
    //
    // This MUST be called at the end of a slot.
    fn wait_for_all_results(
        &mut self,
        poh_verify_elapsed: &mut u64,
        transaction_verify_elapsed: &mut u64,
    ) -> result::Result<(), BlockstoreProcessorError> {
        while self.pending_jobs > 0 {
            let result = self.receiver.recv().map_err(|_| {
                BlockstoreProcessorError::InvalidBlock(BlockError::InvalidEntryHash)
            })?;
            self.apply_result(result, poh_verify_elapsed, transaction_verify_elapsed);
        }
        if let Some(error) = self.first_error.take() {
            return Err(error);
        }
        Ok(())
    }

    fn apply_result(
        &mut self,
        AsyncVerificationResult {
            poh_verify_elapsed: poh_us,
            transaction_verify_elapsed: tx_verify_us,
            error,
        }: AsyncVerificationResult,
        poh_verify_elapsed: &mut u64,
        transaction_verify_elapsed: &mut u64,
    ) {
        self.pending_jobs = self.pending_jobs.saturating_sub(1);
        *poh_verify_elapsed = poh_verify_elapsed.saturating_add(poh_us);
        *transaction_verify_elapsed = transaction_verify_elapsed.saturating_add(tx_verify_us);
        if self.first_error.is_none() {
            self.first_error = error;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn confirm_slot(
    blockstore: &Blockstore,
    bank: &BankWithScheduler,
    replay_tx_thread_pool: &ThreadPool,
    timing: &mut ConfirmationTiming,
    progress: &mut ConfirmationProgress,
    skip_verification: bool,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    finalization_cert_sender: Option<&Sender<Vec<ConsensusMessage>>>,
    allow_dead_slots: bool,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&PrioritizationFeeCache>,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    match bank
        .feature_set
        .is_active(&agave_feature_set::alpenglow::id())
    {
        true => confirm_slot_with_components(
            blockstore,
            bank,
            replay_tx_thread_pool,
            timing,
            progress,
            skip_verification,
            transaction_status_sender,
            entry_notification_sender,
            replay_vote_sender,
            finalization_cert_sender,
            allow_dead_slots,
            log_messages_bytes_limit,
            prioritization_fee_cache,
            migration_status,
        ),
        false => confirm_slot_with_entries(
            blockstore,
            bank,
            replay_tx_thread_pool,
            timing,
            progress,
            skip_verification,
            transaction_status_sender,
            entry_notification_sender,
            replay_vote_sender,
            allow_dead_slots,
            log_messages_bytes_limit,
            prioritization_fee_cache,
            migration_status,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn confirm_slot_with_entries(
    blockstore: &Blockstore,
    bank: &BankWithScheduler,
    replay_tx_thread_pool: &ThreadPool,
    timing: &mut ConfirmationTiming,
    progress: &mut ConfirmationProgress,
    skip_verification: bool,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    allow_dead_slots: bool,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&PrioritizationFeeCache>,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    let slot = bank.slot();
    let slot_signatures = mldsa_slot_signatures_active(bank);

    let (entries, num_shreds, slot_full, slot_signature) = {
        let mut load_elapsed = Measure::start("load_elapsed");
        let load_result = blockstore
            .get_slot_entries_with_shred_info_and_slot_signature(
                slot,
                progress.num_shreds,
                allow_dead_slots,
                slot_signatures,
            )
            .map_err(BlockstoreProcessorError::FailedToLoadEntries);
        load_elapsed.stop();
        if load_result.is_err() {
            timing.fetch_fail_elapsed += load_elapsed.as_us();
        } else {
            timing.fetch_elapsed += load_elapsed.as_us();
        }
        load_result
    }?;

    confirm_slot_entries(
        bank,
        replay_tx_thread_pool,
        (entries, num_shreds, slot_full),
        timing,
        progress,
        skip_verification,
        transaction_status_sender,
        entry_notification_sender,
        replay_vote_sender,
        log_messages_bytes_limit,
        prioritization_fee_cache,
        migration_status,
    )?;

    if slot_signatures && slot_full && !progress.mldsa_slot_signature_checked {
        check_mldsa_slot_signature(
            blockstore,
            bank,
            slot_signature.as_deref(),
            progress.mldsa_slot_root_per_fec_set,
        )?;
        progress.mldsa_slot_signature_checked = true;
    }
    Ok(())
}

/// X1: whether this bank's slot follows the ML-DSA slot signature rules
/// (`enable_mldsa_slot_signatures`; TowerBFT blocks only, the Alpenglow
/// component path does not carry the trailing FEC set).
pub fn mldsa_slot_signatures_active(bank: &Bank) -> bool {
    let gate = bank
        .feature_set
        .is_active(&agave_feature_set::enable_mldsa_slot_signatures::id());
    let alpenglow = bank
        .feature_set
        .is_active(&agave_feature_set::alpenglow::id());
    if gate && alpenglow {
        static LOGGED: std::sync::Once = std::sync::Once::new();
        LOGGED.call_once(|| {
            warn!(
                "enable_mldsa_slot_signatures is active but so is alpenglow (from slot {}): \
                 ML-DSA slot signatures are neither produced nor checked any more (TowerBFT \
                 blocks only)",
                bank.slot()
            )
        });
    }
    gate && !alpenglow
}

/// X1: the slot leader's ML-DSA identity anchor for `bank`'s slot (at most
/// one entry: vote account, level, commitment). Deterministic: it depends
/// only on the fork `bank` is on (the parent bank's state), never on gossip,
/// caches, stake or timing.
///
/// * **Which key is anchored** is read from the **parent bank**, i.e. the
///   state the slot is built on. A set or rotation executed in block `c`
///   applies to every block built on `c` (activation delay: one block); `c`
///   itself and blocks on other forks are judged by the state before it.
/// * **Which vote account speaks for the leader (the pin)**: of the parent
///   bank's vote accounts (all of them, staked or not: the stakes cache
///   holds every initialized vote account) whose node identity is the
///   leader and that hold an active anchor record for it, the one anchored
///   first: the smallest (anchored slot, vote account address). The
///   anchored slot is written by the set and kept by rotations, so once a
///   leader has an anchor, moving stake (delegation is permissionless) or
///   anchoring further vote accounts never changes its primary vote
///   account. The pinned account stops being primary only when its record
///   stops being active, which needs the anchored key (identity change:
///   the record is retired; full withdraw: the account is closed); the next
///   earliest anchored account, if any, then takes over.
/// * **Before any anchor exists** for the leader the result is empty: the
///   leader is unanchored and its slots need no signature (as with the
///   earlier most-stake rule, which also found no record then).
pub fn leader_identity_anchors(
    bank: &Bank,
    leader: &Pubkey,
) -> crate::shred::mldsa_slot_root::LeaderAnchors {
    use {solana_account::ReadableAccount, x1_mldsa_program::identity_anchor::AnchorRecord};
    let Some(parent) = bank.parent() else {
        return Vec::new();
    };
    parent
        .vote_accounts()
        .iter()
        .filter(|(_, (_, account))| account.node_pubkey() == leader)
        .filter_map(|(address, (_, account))| {
            AnchorRecord::for_identity(account.account().data(), leader)
                .map(|record| (*address, record))
        })
        .min_by_key(|(address, record)| (record.anchored_slot, *address))
        .map(|(address, record)| vec![(address, record.level, record.commitment)])
        .unwrap_or_default()
}

/// X1: replay's ML-DSA slot signature check for a full slot (see
/// `shred::mldsa_slot_root::check_slot_signature`). The root the signature
/// must cover is computed from the slot's own data shreds (the FEC sets must
/// form one chain ending with a trailing set that holds only the record),
/// never taken from the trailing set's claim; a slot whose chain does not
/// hold is invalid (dead), on every node, in live and start-up replay alike.
///
/// `per_fec_set` (live replay of a slot this node did not lead,
/// [`ConfirmationProgress::mldsa_slot_root_per_fec_set`]): one merkle proof
/// per FEC set (`signed_slot_root_of_stored`), relying on the blockstore
/// keeping one merkle root per FEC set for untrusted inserts. Otherwise one
/// proof per data shred (`signed_slot_root`), which also refuses a set with
/// mixed roots that a trusted insert (the leader's own broadcast) could have
/// stored. On a blockstore that holds one root per set both give the same
/// result.
fn check_mldsa_slot_signature(
    blockstore: &Blockstore,
    bank: &Bank,
    slot_signature: Option<&[u8]>,
    per_fec_set: bool,
) -> result::Result<(), BlockstoreProcessorError> {
    use crate::shred::mldsa_slot_root::{
        SlotSignatureError, check_slot_signature, signed_slot_root, signed_slot_root_of_stored,
    };
    let slot = bank.slot();
    // The genesis block (slot 0) is made by genesis, not by a leader.
    if slot == 0 {
        return Ok(());
    }
    let leader = *bank.leader_id();
    let invalid = |reason: &dyn std::fmt::Display| {
        warn!("slot {slot}: ML-DSA slot signature of leader {leader}: {reason}");
        BlockstoreProcessorError::InvalidBlock(BlockError::InvalidMlDsaSlotSignature)
    };
    let root = match slot_signature {
        Some(_) => {
            let shreds = blockstore
                .get_data_shreds_for_slot(slot, 0)
                .map_err(BlockstoreProcessorError::FailedToLoadEntries)?;
            let signed_root = if per_fec_set {
                signed_slot_root_of_stored(&shreds)
            } else {
                signed_slot_root(&shreds)
            };
            match signed_root {
                Ok((shred_slot, root)) if shred_slot == slot => Some(root),
                Ok((shred_slot, _)) => {
                    return Err(invalid(&format!("shreds of slot {shred_slot}")));
                }
                Err(err) => return Err(invalid(&err)),
            }
        }
        None => None,
    };
    let anchors = leader_identity_anchors(bank, &leader);
    check_slot_signature(slot_signature, slot, &leader, root.as_ref(), &anchors).map_err(|err| {
        warn!("slot {slot}: ML-DSA slot signature of leader {leader}: {err}");
        BlockstoreProcessorError::InvalidBlock(match err {
            SlotSignatureError::Missing => BlockError::MissingMlDsaSlotSignature,
            _ => BlockError::InvalidMlDsaSlotSignature,
        })
    })
}

#[allow(clippy::too_many_arguments)]
fn confirm_slot_with_components(
    blockstore: &Blockstore,
    bank: &BankWithScheduler,
    replay_tx_thread_pool: &ThreadPool,
    timing: &mut ConfirmationTiming,
    progress: &mut ConfirmationProgress,
    skip_verification: bool,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    finalization_cert_sender: Option<&Sender<Vec<ConsensusMessage>>>,
    allow_dead_slots: bool,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&PrioritizationFeeCache>,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    let slot = bank.slot();

    let (slot_components, completed_ranges, slot_full) = {
        let mut load_elapsed = Measure::start("load_elapsed");
        let load_result = blockstore
            .get_slot_components_with_shred_info(slot, progress.num_shreds, allow_dead_slots)
            .map_err(BlockstoreProcessorError::FailedToLoadEntries);
        load_elapsed.stop();
        if load_result.is_err() {
            timing.fetch_fail_elapsed += load_elapsed.as_us();
        } else {
            timing.fetch_elapsed += load_elapsed.as_us();
        }
        load_result
    }?;

    let mut processor = bank.block_component_processor.write().unwrap();

    let last_entry_batch_index = slot_components
        .iter()
        .rposition(|bc| matches!(bc, BlockComponent::EntryBatch(_)));

    for (ix, (completed_range, component)) in
        completed_ranges.iter().zip(slot_components).enumerate()
    {
        let num_shreds = completed_range.end - completed_range.start;
        let is_final = slot_full && ix == completed_ranges.len() - 1;

        match component {
            BlockComponent::EntryBatch(entries) => {
                let slot_full = slot_full && ix == last_entry_batch_index.unwrap();

                processor.on_entry_batch(migration_status, slot)?;

                confirm_slot_entries(
                    bank,
                    replay_tx_thread_pool,
                    (entries, num_shreds as u64, slot_full),
                    timing,
                    progress,
                    skip_verification,
                    transaction_status_sender,
                    entry_notification_sender,
                    replay_vote_sender,
                    log_messages_bytes_limit,
                    prioritization_fee_cache,
                    migration_status,
                )?;
            }
            BlockComponent::BlockMarker(marker) => {
                if let Some(parent_bank) = bank.parent() {
                    processor
                        .on_marker(
                            bank.clone_without_scheduler(),
                            parent_bank,
                            marker,
                            finalization_cert_sender,
                            migration_status,
                        )
                        .inspect_err(|err| {
                            warn!(
                                "BlockComponentProcessor::on_marker() for slot {slot} failed with \
                                 {err}"
                            );
                        })?;
                }
                progress.num_shreds += num_shreds as u64;
            }
        }

        // Skip block component validation for genesis block. Slot 0 is handled specially,
        // since it won't have the required block markers.
        if is_final && slot != 0 {
            processor.on_final(migration_status, slot)?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(feature = "dev-context-only-utils", qualifiers(pub))]
fn confirm_slot_entries(
    bank: &BankWithScheduler,
    replay_tx_thread_pool: &ThreadPool,
    slot_entries_load_result: (Vec<Entry>, u64, bool),
    timing: &mut ConfirmationTiming,
    progress: &mut ConfirmationProgress,
    skip_verification: bool,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    log_messages_bytes_limit: Option<usize>,
    prioritization_fee_cache: Option<&PrioritizationFeeCache>,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    let ConfirmationTiming {
        confirmation_elapsed,
        replay_elapsed,
        poh_verify_elapsed,
        transaction_verify_elapsed,
        batch_execute: batch_execute_timing,
        ..
    } = timing;

    let confirmation_elapsed_timer = Measure::start("confirmation_elapsed");
    defer! {
        *confirmation_elapsed += confirmation_elapsed_timer.end_as_us();
    };

    let slot = bank.slot();
    let (entries, num_shreds, slot_full) = slot_entries_load_result;
    let num_entries = entries.len();
    let mut entry_tx_starting_indexes = Vec::with_capacity(num_entries);
    let mut entry_tx_starting_index = progress.num_txs;
    let num_txs = entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            if let Some(entry_notification_sender) = entry_notification_sender {
                let entry_index = progress.num_entries.saturating_add(i);
                if let Err(err) = entry_notification_sender.send(EntryNotification {
                    slot,
                    index: entry_index,
                    entry: entry.into(),
                    starting_transaction_index: entry_tx_starting_index,
                }) {
                    warn!(
                        "Slot {slot}, entry {entry_index} entry_notification_sender send failed: \
                         {err:?}"
                    );
                }
            }
            let num_txs = entry.transactions.len();
            let next_tx_starting_index = entry_tx_starting_index.saturating_add(num_txs);
            entry_tx_starting_indexes.push(entry_tx_starting_index);
            entry_tx_starting_index = next_tx_starting_index;
            num_txs
        })
        .sum::<usize>();
    trace!(
        "Fetched entries for slot {slot}, num_entries: {num_entries}, num_shreds: {num_shreds}, \
         num_txs: {num_txs}, slot_full: {slot_full}",
    );

    if !skip_verification {
        let tick_hash_count = &mut progress.tick_hash_count;
        verify_ticks(bank, &entries, slot_full, tick_hash_count, migration_status).map_err(
            |err| {
                warn!(
                    "{:#?}, slot: {}, entry len: {}, tick_height: {}, last entry: {}, \
                     last_blockhash: {}, shred_index: {}, slot_full: {}",
                    err,
                    slot,
                    num_entries,
                    bank.tick_height(),
                    progress.last_entry,
                    bank.last_blockhash(),
                    num_shreds,
                    slot_full,
                );
                err
            },
        )?;
    }

    let last_entry_hash = entries.last().map(|e| e.hash);
    if !skip_verification {
        let start_hash = progress.last_entry;
        let verify_entries = entry::entries_to_verification_data(&entries);
        progress.async_verification().spawn(
            replay_tx_thread_pool,
            poh_verify_elapsed,
            transaction_verify_elapsed,
            move || {
                datapoint_debug!(
                    "verify-batch-size",
                    ("size", verify_entries.len() as i64, i64)
                );
                let state = entry::verify_entries_cpu(&verify_entries, &start_hash);
                let error = if state.status() {
                    None
                } else {
                    warn!("Ledger proof of history failed at slot: {slot}");
                    Some(BlockstoreProcessorError::InvalidBlock(
                        BlockError::InvalidEntryHash,
                    ))
                };
                AsyncVerificationResult {
                    poh_verify_elapsed: state.poh_duration_us(),
                    transaction_verify_elapsed: 0,
                    error,
                }
            },
        )?;
    }

    let validate_and_hash_transaction = {
        let bank = bank.clone_with_scheduler();
        move |versioned_tx: VersionedTransaction, serialized_message: &[u8]| {
            bank.verify_transaction_with_serialized_message(
                versioned_tx,
                serialized_message,
                TransactionVerificationMode::HashOnly,
            )
        }
    };

    let entry::ValidatedHashedTransactions {
        entries,
        unverified_signatures,
    } = match entry::validate_and_hash_transactions(
        entries,
        num_txs,
        transaction_hash_verify_thread_pool(),
        validate_and_hash_transaction,
    ) {
        Ok(txs) => txs,
        Err(err) => {
            warn!(
                "Ledger transaction hash verification failed at slot: {}",
                bank.slot()
            );
            return Err(err.into());
        }
    };
    let bank_id = bank.bank_id();
    let mldsa_account_features = bank.mldsa_account_features();
    if skip_verification {
        if let Some(replay_vote_sender) = replay_vote_sender {
            let message_hashes = unverified_signatures.vote_transaction_message_hashes();
            if !message_hashes.is_empty() {
                let _ = replay_vote_sender.send(ReplayVoteMessage::Verified {
                    replay_bank_id: bank_id,
                    replay_slot: slot,
                    message_hashes,
                });
            }
        }
    } else {
        let replay_vote_sender = replay_vote_sender.cloned();
        progress.async_verification().spawn(
            replay_tx_thread_pool,
            poh_verify_elapsed,
            transaction_verify_elapsed,
            move || {
                let verification_start = Instant::now();
                let error = unverified_signatures
                    .verify(mldsa_account_features)
                    .map_err(BlockstoreProcessorError::from)
                    .err();
                if let Some(err) = &error {
                    warn!("Ledger transaction signature verification failed at slot {slot}: {err}");
                    if let Some(replay_vote_sender) = &replay_vote_sender {
                        let _ = replay_vote_sender.send(ReplayVoteMessage::InvalidBank {
                            replay_bank_id: bank_id,
                            replay_slot: slot,
                        });
                    }
                } else if let Some(replay_vote_sender) = &replay_vote_sender {
                    let message_hashes = unverified_signatures.vote_transaction_message_hashes();
                    if !message_hashes.is_empty() {
                        let _ = replay_vote_sender.send(ReplayVoteMessage::Verified {
                            replay_bank_id: bank_id,
                            replay_slot: slot,
                            message_hashes,
                        });
                    }
                }
                AsyncVerificationResult {
                    poh_verify_elapsed: 0,
                    transaction_verify_elapsed: verification_start.elapsed().as_micros() as u64,
                    error,
                }
            },
        )?;
    }

    let mut replay_timer = Measure::start("replay_elapsed");
    let is_vote_only_bank = bank.vote_only_bank();
    let replay_entries: Vec<_> = entries
        .into_iter()
        .zip(entry_tx_starting_indexes)
        .map(|(entry, tx_starting_index)| {
            if !is_vote_only_bank {
                return Ok(ReplayEntry {
                    entry,
                    starting_index: tx_starting_index,
                });
            }

            // If bank is in vote-only mode, validate that entries contain only vote transactions
            if let EntryType::Transactions(ref transactions) = entry {
                if transactions
                    .iter()
                    .any(|tx| !is_valid_vote_only_transaction(tx))
                {
                    return Err(BlockstoreProcessorError::UserTransactionsInVoteOnlyBank(
                        bank.slot(),
                    ));
                }
            }
            Ok(ReplayEntry {
                entry,
                starting_index: tx_starting_index,
            })
        })
        .collect::<result::Result<Vec<_>, _>>()?;

    let process_result = process_entries(
        bank,
        replay_tx_thread_pool,
        replay_entries,
        transaction_status_sender,
        replay_vote_sender,
        batch_execute_timing,
        log_messages_bytes_limit,
        prioritization_fee_cache,
    )
    .map_err(BlockstoreProcessorError::from);
    replay_timer.stop();
    *replay_elapsed += replay_timer.as_us();

    process_result?;
    progress
        .collect_available_verification_results(poh_verify_elapsed, transaction_verify_elapsed)?;

    progress.num_shreds += num_shreds;
    progress.num_entries += num_entries;
    progress.num_txs += num_txs;
    if let Some(last_entry_hash) = last_entry_hash {
        progress.last_entry = last_entry_hash;
    }

    Ok(())
}

// Special handling required for processing the entries in slot 0
#[cfg_attr(feature = "dev-context-only-utils", qualifiers(pub))]
fn process_bank_0(
    bank0: &BankWithScheduler,
    blockstore: &Blockstore,
    replay_tx_thread_pool: &ThreadPool,
    opts: &ProcessOptions,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    assert_eq!(bank0.slot(), 0);
    let mut progress = ConfirmationProgress::new(bank0.last_blockhash());
    confirm_full_slot(
        blockstore,
        bank0,
        replay_tx_thread_pool,
        opts,
        &mut progress,
        None,
        entry_notification_sender,
        None,
        &mut ExecuteTimings::default(),
        migration_status,
    )
    .map_err(|err| match err {
        err @ BlockstoreProcessorError::InvalidTransaction(_) => panic!("{err}"),
        _ => BlockstoreProcessorError::FailedToReplayBank0,
    })?;
    bank0.set_block_id(Some(
        blockstore
            .get_block_id(bank0.slot(), migration_status)?
            .expect("block id for a full slot must exist"),
    ));
    bank0.freeze();
    if blockstore.is_primary_access() {
        blockstore.insert_bank_hash(bank0.slot(), bank0.hash(), false);
    }

    if let Some(transaction_status_sender) = transaction_status_sender {
        transaction_status_sender.send_transaction_status_freeze_message(bank0);
    }

    Ok(())
}

/// Clean up a failed slot and restart processing from the given genesis slot
///
/// `first_alpenglow_bank` is removed from runtime caches, and its dead status is reset
/// `pending_slots` is the current child blocks left to be processed. We clear and update
/// this with the children of `genesis_slot` instead.
fn cleanup_and_populate_pending_from_alpenglow_genesis(
    first_alpenglow_bank: &BankWithScheduler,
    genesis_slot: Slot,
    bank_forks: &RwLock<BankForks>,
    blockstore: &Blockstore,
    leader_schedule_cache: &LeaderScheduleCache,
    pending_slots: &mut Vec<(SlotMeta, Bank, Hash)>,
    opts: &ProcessOptions,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    // `first_alpenglow_bank` was processed as a TowerBFT bank. Reset it.
    let first_alpenglow_slot = first_alpenglow_bank.slot();
    let root_bank = bank_forks.read().unwrap().root_bank();
    root_bank
        .remove_unrooted_slots(&[(first_alpenglow_bank.slot(), first_alpenglow_bank.bank_id())]);
    root_bank.clear_slot_signatures(first_alpenglow_bank.slot());
    root_bank.prune_program_cache_by_deployment_slot(first_alpenglow_bank.slot());

    if blockstore.is_dead(first_alpenglow_slot) {
        if blockstore.is_primary_access() {
            blockstore.remove_dead_slot(first_alpenglow_slot).unwrap();
        } else {
            info!(
                "First alpenglow slot {first_alpenglow_slot} won't be cleared from dead due to \
                 being read-only blockstore access"
            )
        }
    }

    let genesis_slot_meta = blockstore
        .meta(genesis_slot)
        .map_err(|err| {
            error!("Failed to load meta for slot {genesis_slot}: {err:?}");
            BlockstoreProcessorError::FailedToLoadMeta
        })?
        .unwrap();

    warn!(
        "{}: load_frozen_forks() restart processing from {genesis_slot} treating further blocks \
         as Alpenglow banks",
        migration_status.my_pubkey()
    );
    // Clear current child bank frontier
    pending_slots.clear();
    // And queue up children of genesis instead
    process_next_slots(
        &bank_forks.read().unwrap().get(genesis_slot).unwrap(),
        &genesis_slot_meta,
        blockstore,
        leader_schedule_cache,
        pending_slots,
        opts,
        migration_status,
    )?;

    Ok(())
}

// Given a bank, add its children to the pending slots queue if those children slots are
// complete
fn process_next_slots(
    bank: &Arc<Bank>,
    meta: &SlotMeta,
    blockstore: &Blockstore,
    leader_schedule_cache: &LeaderScheduleCache,
    pending_slots: &mut Vec<(SlotMeta, Bank, Hash)>,
    opts: &ProcessOptions,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    if meta.next_slots.is_empty() {
        return Ok(());
    }

    // This is a fork point if there are multiple children, create a new child bank for each fork
    for next_slot in &meta.next_slots {
        if opts
            .halt_at_slot
            .is_some_and(|halt_at_slot| *next_slot > halt_at_slot)
        {
            continue;
        }
        if !opts.allow_dead_slots && blockstore.is_dead(*next_slot) {
            continue;
        }

        let next_meta = blockstore
            .meta(*next_slot)
            .map_err(|err| {
                warn!("Failed to load meta for slot {next_slot}: {err:?}");
                BlockstoreProcessorError::FailedToLoadMeta
            })?
            .unwrap();

        // Only process full slots in blockstore_processor, replay_stage
        // handles any partials
        if next_meta.is_full() {
            let next_bank = Bank::new_from_parent(
                bank.clone(),
                leader_schedule_cache
                    .slot_leader_at(*next_slot, Some(bank))
                    .unwrap(),
                *next_slot,
            );
            set_alpenglow_ticks(&next_bank, migration_status);
            trace!(
                "New bank for slot {}, parent slot is {}",
                next_slot,
                bank.slot(),
            );
            pending_slots.push((next_meta, next_bank, bank.last_blockhash()));
        }
    }

    // Reverse sort by slot, so the next slot to be processed can be popped
    pending_slots.sort_by_key(|b| cmp::Reverse(b.1.slot()));
    Ok(())
}

/// Set alpenglow bank tick height.
///
/// For alpenglow banks the bank tick height is `max_tick_height` - 1, as only the Alpentick
/// (fake tick to signal bank completion) will be present.
///
/// For PoH banks this is 0.
pub fn set_alpenglow_ticks(bank: &Bank, migration_status: &MigrationStatus) {
    if !migration_status.should_have_alpenglow_ticks(bank.slot()) {
        // PoH Bank do not adjust ticks
        return;
    }

    info!(
        "Alpenglow: Setting tick height for slot {} to {}",
        bank.slot(),
        bank.max_tick_height() - 1
    );
    bank.set_tick_height(bank.max_tick_height() - 1);
}

/// Starting with the root slot corresponding to `start_slot_meta`, iteratively
/// find and process children slots from the blockstore.
///
/// Returns a tuple (a, b) where a is the number of slots processed and b is
/// the number of newly found cluster roots.
#[allow(clippy::too_many_arguments)]
fn load_frozen_forks(
    bank_forks: &RwLock<BankForks>,
    start_slot_meta: &SlotMeta,
    blockstore: &Blockstore,
    replay_tx_thread_pool: &ThreadPool,
    leader_schedule_cache: &LeaderScheduleCache,
    opts: &ProcessOptions,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    timing: &mut ExecuteTimings,
    snapshot_controller: Option<&SnapshotController>,
) -> result::Result<(u64, usize), BlockstoreProcessorError> {
    let migration_status = bank_forks.read().unwrap().migration_status();
    let blockstore_max_root = blockstore.max_root();
    let mut root = bank_forks.read().unwrap().root();
    let max_root = std::cmp::max(root, blockstore_max_root);
    info!(
        "load_frozen_forks() bank forks root: {root}, latest root from blockstore: \
         {blockstore_max_root}, max_root: {max_root}",
    );

    // The total number of slots processed
    let mut total_slots_processed = 0;
    // The total number of newly identified root slots
    let mut total_rooted_slots = 0;

    let mut pending_slots = vec![];
    process_next_slots(
        &bank_forks
            .read()
            .unwrap()
            .get(start_slot_meta.slot)
            .unwrap(),
        start_slot_meta,
        blockstore,
        leader_schedule_cache,
        &mut pending_slots,
        opts,
        &migration_status,
    )?;

    if Some(bank_forks.read().unwrap().root()) != opts.halt_at_slot {
        let mut all_banks = HashMap::new();

        const STATUS_REPORT_INTERVAL: Duration = Duration::from_secs(2);
        let mut last_status_report = Instant::now();
        let mut slots_processed = 0;
        let mut txs = 0;
        let mut set_root_us = 0;
        let mut root_retain_us = 0;
        let mut process_single_slot_us = 0;
        let mut voting_us = 0;

        let mut async_verification = None;
        while !pending_slots.is_empty() {
            timing.details.per_program_timings.clear();
            let (meta, bank, last_entry_hash) = pending_slots.pop().unwrap();
            let slot = bank.slot();
            if last_status_report.elapsed() > STATUS_REPORT_INTERVAL {
                let secs = last_status_report.elapsed().as_secs() as f32;
                let slots_per_sec = slots_processed as f32 / secs;
                let txs_per_sec = txs as f32 / secs;
                info!(
                    "processing ledger: slot={slot}, root_slot={root} slots={slots_processed}, \
                     slots/s={slots_per_sec}, txs/s={txs_per_sec}"
                );
                debug!(
                    "processing ledger timing: set_root_us={set_root_us}, \
                     root_retain_us={root_retain_us}, \
                     process_single_slot_us:{process_single_slot_us}, voting_us: {voting_us}"
                );

                last_status_report = Instant::now();
                slots_processed = 0;
                txs = 0;
                set_root_us = 0;
                root_retain_us = 0;
                process_single_slot_us = 0;
                voting_us = 0;
            }

            let mut progress = ConfirmationProgress::new_with_async_verification(
                last_entry_hash,
                async_verification.take(),
            );
            let mut m = Measure::start("process_single_slot");
            let bank = bank_forks.write().unwrap().insert_from_ledger(bank);
            if let Err(error) = process_single_slot(
                blockstore,
                &bank,
                replay_tx_thread_pool,
                opts,
                &mut progress,
                transaction_status_sender,
                entry_notification_sender,
                None,
                timing,
                &migration_status,
            ) {
                assert!(bank_forks.write().unwrap().remove(bank.slot()).is_some());
                if opts.abort_on_invalid_block {
                    return Err(error);
                }

                // If this block was the first alpenglow block and advanced the migration phase, we can enable alpenglow.
                //
                // This bank must have failed to freeze as it is an Alpenglow block being verified as a TowerBFT one.
                // We are safe to cleanly transition to alpenglow here
                if migration_status.is_ready_to_enable() {
                    let genesis_slot = migration_status.enable_alpenglow_during_startup();

                    // We need to clear pending_slots as it might contain Alpenglow blocks initialized as TowerBFT banks.
                    // Clear and populate pending slots from alpenglow genesis
                    cleanup_and_populate_pending_from_alpenglow_genesis(
                        &bank,
                        genesis_slot,
                        bank_forks,
                        blockstore,
                        leader_schedule_cache,
                        &mut pending_slots,
                        opts,
                        &migration_status,
                    )?;
                }

                continue;
            }
            async_verification = progress.take_async_verification();
            txs += progress.num_txs;

            // Block must be frozen by this point; otherwise,
            // process_single_slot() would have errored above.
            assert!(bank.is_frozen());
            all_banks.insert(bank.slot(), bank.clone_with_scheduler());
            m.stop();
            process_single_slot_us += m.as_us();

            let mut m = Measure::start("voting");
            // If we've reached the last known root in blockstore, start looking
            // for newer cluster confirmed roots
            let new_root_bank = {
                if bank_forks.read().unwrap().root() >= max_root {
                    supermajority_root_from_vote_accounts(
                        bank.total_epoch_stake(),
                        &bank.vote_accounts(),
                    ).and_then(|supermajority_root| {
                        if supermajority_root > root {
                            // If there's a cluster confirmed root greater than our last
                            // replayed root, then because the cluster confirmed root should
                            // be descended from our last root, it must exist in `all_banks`
                            let cluster_root_bank = all_banks.get(&supermajority_root).unwrap();

                            // cluster root must be a descendant of our root, otherwise something
                            // is drastically wrong
                            assert!(cluster_root_bank.ancestors.contains_key(&root));
                            info!(
                                "blockstore processor found new cluster confirmed root: {}, observed in bank: {}",
                                cluster_root_bank.slot(), bank.slot()
                            );

                            // Ensure cluster-confirmed root and parents are set as root in blockstore
                            let mut rooted_slots = vec![];
                            let mut new_root_bank = cluster_root_bank.clone_without_scheduler();
                            loop {
                                if new_root_bank.slot() == root { break; } // Found the last root in the chain, yay!
                                assert!(new_root_bank.slot() > root);

                                rooted_slots.push((new_root_bank.slot(), Some(new_root_bank.hash())));
                                // As noted, the cluster confirmed root should be descended from
                                // our last root; therefore parent should be set
                                new_root_bank = new_root_bank.parent().unwrap();
                            }
                            total_rooted_slots += rooted_slots.len();
                            if blockstore.is_primary_access() {
                                blockstore
                                    .mark_slots_as_if_rooted_normally_at_startup(rooted_slots, true)
                                    .expect("Blockstore::mark_slots_as_if_rooted_normally_at_startup() should succeed");
                            }
                            Some(cluster_root_bank)
                        } else {
                            None
                        }
                    })
                } else if blockstore.is_root(slot) {
                    Some(&bank)
                } else {
                    None
                }
            }.filter(|new_root_bank| {
                // In the case that we've restarted while the migrationary period is going on but before alpenglow
                // is enabled, don't root blocks past the migration slot
                migration_status.should_root_during_startup(new_root_bank.slot())
            });
            m.stop();
            voting_us += m.as_us();

            if let Some(new_root_bank) = new_root_bank {
                let mut m = Measure::start("set_root");
                root = new_root_bank.slot();

                leader_schedule_cache.set_root(new_root_bank);
                new_root_bank.prune_program_cache(
                    root,
                    new_root_bank.epoch(),
                    &bank_forks.read().unwrap(),
                );
                let _ = bank_forks
                    .write()
                    .unwrap()
                    .set_root(root, snapshot_controller, None);
                m.stop();
                set_root_us += m.as_us();

                // Filter out all non descendants of the new root
                let mut m = Measure::start("filter pending slots");
                pending_slots
                    .retain(|(_, pending_bank, _)| pending_bank.ancestors.contains_key(&root));
                all_banks.retain(|_, bank| bank.ancestors.contains_key(&root));
                m.stop();
                root_retain_us += m.as_us();

                // If this root bank activated the feature flag, update migration status
                if migration_status.is_pre_feature_activation() {
                    if let Some(slot) = bank_forks
                        .read()
                        .unwrap()
                        .root_bank()
                        .feature_set
                        .activated_slot(&agave_feature_set::alpenglow::id())
                    {
                        migration_status.record_feature_activation(slot);
                    }
                }
            }

            slots_processed += 1;
            total_slots_processed += 1;

            trace!(
                "Bank for {}slot {} is complete",
                if root == slot { "root " } else { "" },
                slot,
            );

            let done_processing = opts
                .halt_at_slot
                .map(|halt_at_slot| slot >= halt_at_slot)
                .unwrap_or(false);
            if done_processing {
                if opts.run_final_accounts_hash_calc {
                    bank.run_final_hash_calc();
                }
                break;
            }

            process_next_slots(
                &bank,
                &meta,
                blockstore,
                leader_schedule_cache,
                &mut pending_slots,
                opts,
                &migration_status,
            )?;
        }
    } else if opts.run_final_accounts_hash_calc {
        bank_forks.read().unwrap().root_bank().run_final_hash_calc();
    }

    Ok((total_slots_processed, total_rooted_slots))
}

// `roots` is sorted largest to smallest by root slot
fn supermajority_root(roots: &[(Slot, u64)], total_epoch_stake: u64) -> Option<Slot> {
    if roots.is_empty() {
        return None;
    }

    // Find latest root
    let mut total = 0;
    let mut prev_root = roots[0].0;
    for (root, stake) in roots.iter() {
        assert!(*root <= prev_root);
        total += stake;
        if total as f64 / total_epoch_stake as f64 > VOTE_THRESHOLD_SIZE {
            return Some(*root);
        }
        prev_root = *root;
    }

    None
}

fn supermajority_root_from_vote_accounts(
    total_epoch_stake: u64,
    vote_accounts: &VoteAccountsHashMap,
) -> Option<Slot> {
    let mut roots_stakes: Vec<(Slot, u64)> = vote_accounts
        .values()
        .filter_map(|(stake, account)| {
            if *stake == 0 {
                return None;
            }

            Some((account.vote_state_view().root_slot()?, *stake))
        })
        .collect();

    // Sort from greatest to smallest slot
    roots_stakes.sort_unstable_by_key(|a| cmp::Reverse(a.0));

    // Find latest root
    supermajority_root(&roots_stakes, total_epoch_stake)
}

/// Validates the chained block ID for a child slot against its parent.
///
/// Returns:
/// - `Inactive`: feature not active, no validation performed
/// - `Pass`: chained block ID matches parent's block ID (or parent has no
///   block ID yet), safe to proceed with replay
/// - `Mismatch`: definitive mismatch between child's chained merkle root
///   and parent's block ID
/// - `Unavailable`: data shred 0 not received yet, cannot validate
pub fn check_chained_block_id(blockstore: &Blockstore, bank: &Bank) -> ChainedBlockIdCheck {
    let feature_snapshot = bank.feature_set.snapshot();
    if !(feature_snapshot.validate_chained_block_id || feature_snapshot.validate_chained_block_id_2)
    {
        return ChainedBlockIdCheck::Inactive;
    }

    let slot = bank.slot();
    let parent_slot = bank.parent_slot();

    let Ok(expected_parent_block_id) = blockstore.get_parent_chained_block_id(slot) else {
        return ChainedBlockIdCheck::Unavailable;
    };

    match blockstore
        .get_last_shred_merkle_root(parent_slot)
        .expect("Blockstore operations must succeed")
    {
        Some(parent_block_id) => {
            if expected_parent_block_id != parent_block_id {
                warn!(
                    "Chained merkle root mismatch for slot {slot} (parent {parent_slot}): child \
                     chains to {expected_parent_block_id}, but parent block ID is \
                     {parent_block_id}"
                );
                ChainedBlockIdCheck::Mismatch
            } else {
                ChainedBlockIdCheck::Pass
            }
        }
        None => {
            warn!(
                "{parent_slot} is missing from our blockstore, likely the snapshot slot. Skipping \
                 chained block id verification",
            );
            ChainedBlockIdCheck::Pass
        }
    }
}

// Processes and replays the contents of a single slot, returns Error
// if failed to play the slot
#[allow(clippy::too_many_arguments)]
pub fn process_single_slot(
    blockstore: &Blockstore,
    bank: &BankWithScheduler,
    replay_tx_thread_pool: &ThreadPool,
    opts: &ProcessOptions,
    progress: &mut ConfirmationProgress,
    transaction_status_sender: Option<&TransactionStatusSender>,
    entry_notification_sender: Option<&EntryNotifierSender>,
    replay_vote_sender: Option<&ReplayVoteSender>,
    timing: &mut ExecuteTimings,
    migration_status: &MigrationStatus,
) -> result::Result<(), BlockstoreProcessorError> {
    let slot = bank.slot();
    match check_chained_block_id(blockstore, bank) {
        ChainedBlockIdCheck::Inactive | ChainedBlockIdCheck::Pass => (),
        ChainedBlockIdCheck::Unavailable => {
            // no shreds to replay
            return Ok(());
        }
        ChainedBlockIdCheck::Mismatch => {
            // Mismatch, mark dead
            if blockstore.is_primary_access() {
                blockstore
                    .set_dead_slot(slot)
                    .expect("Failed to mark slot as dead in blockstore");
            } else {
                info!(
                    "Failed slot {slot} won't be marked dead due to being read-only blockstore \
                     access"
                );
            }
            return Err(BlockstoreProcessorError::ChainedBlockIdFailure(
                slot,
                bank.parent_slot(),
            ));
        }
    }

    // Mark corrupt slots as dead so validators don't replay this slot and
    // see AlreadyProcessed errors later in ReplayStage
    confirm_full_slot(
        blockstore,
        bank,
        replay_tx_thread_pool,
        opts,
        progress,
        transaction_status_sender,
        entry_notification_sender,
        replay_vote_sender,
        timing,
        migration_status,
    )
    .map_err(|err| {
        warn!("slot {slot} failed to verify: {err}");
        if blockstore.is_primary_access() {
            blockstore
                .set_dead_slot(slot)
                .expect("Failed to mark slot as dead in blockstore");
        } else {
            info!(
                "Failed slot {slot} won't be marked dead due to being read-only blockstore access"
            );
        }
        err
    })?;

    let block_id = blockstore
        .get_block_id(slot, migration_status)
        .expect("Blockstore operations must succeed")
        .expect("Full block must have block id");
    bank.set_block_id(Some(block_id));
    bank.freeze(); // all banks handled by this routine are created from complete slots

    if let Some(slot_callback) = &opts.slot_callback {
        slot_callback(bank);
    }

    if blockstore.is_primary_access() {
        blockstore.insert_bank_hash(bank.slot(), bank.hash(), false);
    }

    if let Some(transaction_status_sender) = transaction_status_sender {
        transaction_status_sender.send_transaction_status_freeze_message(bank);
    }

    Ok(())
}

type WorkSequence = u64;

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum TransactionStatusMessage {
    Batch((TransactionStatusBatch, Option<WorkSequence>)),
    Freeze(Arc<Bank>),
}

#[derive(Debug)]
pub struct TransactionStatusBatch {
    pub slot: Slot,
    pub transactions: Vec<SanitizedTransaction>,
    pub commit_results: Vec<TransactionCommitResult>,
    pub balances: TransactionBalancesSet,
    pub token_balances: TransactionTokenBalancesSet,
    pub costs: Vec<Option<u64>>,
    pub transaction_indexes: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct TransactionStatusSender {
    pub sender: Sender<TransactionStatusMessage>,
    pub dependency_tracker: Option<Arc<DependencyTracker>>,
}

impl TransactionStatusSender {
    pub fn send_transaction_status_batch(
        &self,
        slot: Slot,
        transactions: Vec<SanitizedTransaction>,
        commit_results: Vec<TransactionCommitResult>,
        balances: TransactionBalancesSet,
        token_balances: TransactionTokenBalancesSet,
        costs: Vec<Option<u64>>,
        transaction_indexes: Vec<usize>,
    ) {
        let work_sequence = self
            .dependency_tracker
            .as_ref()
            .map(|dependency_tracker| dependency_tracker.declare_work());

        if let Err(e) = self.sender.send(TransactionStatusMessage::Batch((
            TransactionStatusBatch {
                slot,
                transactions,
                commit_results,
                balances,
                token_balances,
                costs,
                transaction_indexes,
            },
            work_sequence,
        ))) {
            trace!("Slot {slot} transaction_status send batch failed: {e:?}");
        }
    }

    pub fn send_transaction_status_freeze_message(&self, bank: &Arc<Bank>) {
        if let Err(e) = self
            .sender
            .send(TransactionStatusMessage::Freeze(bank.clone()))
        {
            let slot = bank.slot();
            warn!("Slot {slot} transaction_status send freeze message failed: {e:?}");
        }
    }
}

// used for tests only
pub fn fill_blockstore_slot_with_ticks(
    blockstore: &Blockstore,
    ticks_per_slot: u64,
    slot: u64,
    parent_slot: u64,
    last_entry_hash: Hash,
) -> Hash {
    // Only slot 0 can be equal to the parent_slot
    assert!(slot.saturating_sub(1) >= parent_slot);
    let num_slots = (slot - parent_slot).max(1);
    let entries = create_ticks(num_slots * ticks_per_slot, 0, last_entry_hash);
    let last_entry_hash = entries.last().unwrap().hash;

    blockstore
        .write_entries(
            slot,
            0,
            0,
            ticks_per_slot,
            Some(parent_slot),
            true,
            &Arc::new(Keypair::new()),
            entries,
            0,
        )
        .unwrap();

    last_entry_hash
}

#[cfg(test)]
pub mod tests {
    use {
        super::*,
        crate::{
            blockstore::hashes_per_tick_for_ledger,
            blockstore_options::{AccessType, BlockstoreOptions},
            genesis_utils::{
                GenesisConfigInfo, create_genesis_config, create_genesis_config_with_leader,
            },
            shred::{ProcessShredsStats, ReedSolomonCache, Shred, Shredder},
        },
        agave_votor_messages::consensus_message::{Certificate, CertificateType},
        assert_matches::assert_matches,
        rand::{Rng, rng},
        rayon::ThreadPoolBuilder,
        solana_account::{AccountSharedData, WritableAccount},
        solana_bls_signatures::{BLS_SIGNATURE_AFFINE_SIZE, Signature as BLSSignature},
        solana_cost_model::transaction_cost::TransactionCost,
        solana_entry::{
            block_component::{BlockComponent, BlockFooterV1, BlockHeaderV1, VersionedBlockMarker},
            entry::{create_ticks, next_entry, next_entry_mut},
        },
        solana_epoch_schedule::EpochSchedule,
        solana_hash::Hash,
        solana_instruction::{Instruction, error::InstructionError},
        solana_keypair::Keypair,
        solana_leader_schedule::SlotLeader,
        solana_native_token::LAMPORTS_PER_SOL,
        solana_program_runtime::{
            declare_process_instruction, solana_sbpf::program::BuiltinFunctionDefinition,
        },
        solana_pubkey::Pubkey,
        solana_runtime::{
            bank::bank_hash_details::SlotDetails,
            genesis_utils::{
                self, ValidatorVoteKeypairs, create_genesis_config_with_vote_accounts,
            },
            installed_scheduler_pool::{
                MockInstalledScheduler, MockUninstalledScheduler, SchedulerAborted,
                SchedulingContext,
            },
        },
        solana_signer::Signer,
        solana_svm::transaction_processor::ExecutionRecordingConfig,
        solana_system_interface::error::SystemError,
        solana_system_transaction as system_transaction,
        solana_transaction::Transaction,
        solana_transaction_error::TransactionError,
        solana_vote::{vote_account::VoteAccount, vote_transaction},
        solana_vote_program::{
            self,
            vote_state::{MAX_LOCKOUT_HISTORY, TowerSync, VoteStateV4, VoteStateVersions},
        },
        std::{
            collections::BTreeSet,
            slice,
            sync::{Arc, Barrier, RwLock, atomic::Ordering},
            thread,
        },
        test_case::{test_case, test_matrix},
        trees::tr,
    };

    /// Generate a dummy alpenglow genesis certificate
    fn genesis_certificate(slot: Slot, block_id: Hash) -> Arc<Certificate> {
        Arc::new(Certificate {
            cert_type: CertificateType::Genesis(slot, block_id),
            signature: BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
            bitmap: vec![],
        })
    }

    /// Generate a dummy `MigrationStatus` in the `ReadyToEnable` phase
    fn ready_to_enable_migration_status(genesis_slot: Slot, block_id: Hash) -> MigrationStatus {
        let migration_status = MigrationStatus::default();
        let migration_slot = migration_status.record_feature_activation(0);
        assert!(genesis_slot < migration_slot);
        migration_status.set_genesis_block((genesis_slot, block_id));
        migration_status.set_genesis_certificate(genesis_certificate(genesis_slot, block_id));
        assert!(migration_status.is_ready_to_enable());
        migration_status
    }

    #[test]
    fn test_startup_replay_enable_waits_for_poh_service_when_started() {
        let genesis_slot = 1;
        let block_id = Hash::new_from_array([7; solana_hash::HASH_BYTES]);
        let migration_status = Arc::new(ready_to_enable_migration_status(genesis_slot, block_id));
        let poh_service = {
            let migration_status = Arc::clone(&migration_status);
            migration_status.set_poh_service_started();
            thread::spawn(move || {
                while !migration_status.shutdown_poh.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                migration_status.poh_service_is_shutting_down();
            })
        };

        assert_eq!(
            migration_status.enable_alpenglow_during_startup(),
            genesis_slot
        );
        poh_service.join().unwrap();

        assert!(migration_status.is_alpenglow_enabled());
        assert_eq!(
            migration_status.wait_for_migration_or_exit(&AtomicBool::new(false)),
            Some((genesis_slot, block_id))
        );
    }

    fn test_process_blockstore(
        genesis_config: &GenesisConfig,
        blockstore: &Blockstore,
        opts: &ProcessOptions,
    ) -> (Arc<RwLock<BankForks>>, LeaderScheduleCache) {
        let exit = Arc::default();
        let (bank_forks, _) = crate::bank_forks_utils::load_bank_forks_from_genesis(
            genesis_config,
            blockstore,
            Vec::new(),
            opts,
            None,
            None,
            None,
            exit,
        )
        .unwrap();

        let leader_schedule_cache =
            LeaderScheduleCache::new_from_bank(&bank_forks.read().unwrap().root_bank());

        process_blockstore_from_root(
            blockstore,
            &bank_forks,
            &leader_schedule_cache,
            opts,
            None,
            None,
            None, // snapshots are disabled
        )
        .unwrap();

        (bank_forks, leader_schedule_cache)
    }

    // Convenience wrapper to optionally process blockstore with ReadOnly access.
    //
    // Setting up the ledger for a test requires Primary access as items will need to be inserted.
    // However, once a ReadOnly access has been opened, it won't automatically see updates made by
    // the Primary access. So, open (and close) the ReadOnly access within this function to ensure
    // that "stale" ReadOnly accesses don't propagate.
    fn test_process_blockstore_with_custom_options(
        genesis_config: &GenesisConfig,
        blockstore: &Blockstore,
        opts: &ProcessOptions,
        access_type: AccessType,
    ) -> (Arc<RwLock<BankForks>>, LeaderScheduleCache) {
        match access_type {
            AccessType::Primary | AccessType::PrimaryForMaintenance => {
                // Attempting to open a second Primary access would fail, so
                // just pass the original session if it is a Primary variant
                test_process_blockstore(genesis_config, blockstore, opts)
            }
            AccessType::ReadOnly => {
                let read_only_blockstore = Blockstore::open_with_options(
                    blockstore.ledger_path(),
                    BlockstoreOptions {
                        access_type,
                        ..BlockstoreOptions::default()
                    },
                )
                .expect("Unable to open access to blockstore");
                test_process_blockstore(genesis_config, &read_only_blockstore, opts)
            }
        }
    }

    fn process_entries_for_tests_without_scheduler(
        bank: &Arc<Bank>,
        entries: Vec<Entry>,
    ) -> Result<()> {
        process_entries_for_tests(
            &BankWithScheduler::new_without_scheduler(bank.clone()),
            entries,
            None,
            None,
        )
    }

    #[test]
    fn test_process_blockstore_with_missing_hashes() {
        do_test_process_blockstore_with_missing_hashes(AccessType::Primary);
    }

    #[test]
    fn test_process_blockstore_with_missing_hashes_read_only_access() {
        do_test_process_blockstore_with_missing_hashes(AccessType::ReadOnly);
    }

    // Intentionally make slot 1 faulty and ensure that processing sees it as dead
    fn do_test_process_blockstore_with_missing_hashes(blockstore_access_type: AccessType) {
        agave_logger::setup();

        let hashes_per_tick = 4;
        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config(10_000);
        genesis_config.poh_config.hashes_per_tick = Some(hashes_per_tick);
        let ticks_per_slot = genesis_config.ticks_per_slot;

        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        let parent_slot = 0;
        let slot = 1;
        let entries = create_ticks(ticks_per_slot, 1, blockhash);
        assert_matches!(
            blockstore.write_entries(
                slot,
                0,
                0,
                ticks_per_slot,
                Some(parent_slot),
                true,
                &Arc::new(Keypair::new()),
                entries,
                0,
            ),
            Ok(_)
        );

        let (bank_forks, ..) = test_process_blockstore_with_custom_options(
            &genesis_config,
            &blockstore,
            &ProcessOptions {
                run_verification: true,
                ..ProcessOptions::default()
            },
            blockstore_access_type.clone(),
        );
        assert_eq!(frozen_bank_slots(&bank_forks.read().unwrap()), vec![0]);

        let dead_slots: Vec<Slot> = blockstore.dead_slots_iterator(0).unwrap().collect();
        match blockstore_access_type {
            // In ReadOnly access even though a dead slot
            // will be identified, it won't actually be marked dead.
            AccessType::ReadOnly => {
                assert_eq!(dead_slots.len(), 0);
            }
            AccessType::Primary | AccessType::PrimaryForMaintenance => {
                assert_eq!(&dead_slots, &[1]);
            }
        }
    }

    #[test]
    fn test_process_blockstore_with_invalid_slot_tick_count() {
        agave_logger::setup();

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;

        // Create a new ledger with slot 0 full of ticks
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        // Write slot 1 with one tick missing
        let parent_slot = 0;
        let slot = 1;
        let entries = create_ticks(ticks_per_slot - 1, 0, blockhash);
        assert_matches!(
            blockstore.write_entries(
                slot,
                0,
                0,
                ticks_per_slot,
                Some(parent_slot),
                true,
                &Arc::new(Keypair::new()),
                entries,
                0,
            ),
            Ok(_)
        );

        // Should return slot 0, the last slot on the fork that is valid
        let (bank_forks, ..) = test_process_blockstore(
            &genesis_config,
            &blockstore,
            &ProcessOptions {
                run_verification: true,
                ..ProcessOptions::default()
            },
        );
        assert_eq!(frozen_bank_slots(&bank_forks.read().unwrap()), vec![0]);

        // Write slot 2 fully
        let _last_slot2_entry_hash =
            fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 2, 0, blockhash);

        let (bank_forks, ..) = test_process_blockstore(
            &genesis_config,
            &blockstore,
            &ProcessOptions {
                run_verification: true,
                ..ProcessOptions::default()
            },
        );

        // One valid fork, one bad fork.  process_blockstore() should only return the valid fork
        assert_eq!(frozen_bank_slots(&bank_forks.read().unwrap()), vec![0, 2]);
        assert_eq!(bank_forks.read().unwrap().working_bank().slot(), 2);
        assert_eq!(bank_forks.read().unwrap().root(), 0);
    }

    /// X1 (`enable_mldsa_slot_signatures`): how slot 1 ends.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum X1SlotEnd {
        /// Final tick last-in-slot, no signature set (as before the gate).
        Unsigned,
        /// Signature set by the leader's ML-DSA key over the right root.
        Signed,
        /// Signature set by another (valid, but not anchored) key.
        SignedByOtherKey,
        /// Signature set by the anchored key over another root.
        SignedOtherRoot,
        /// F-1: the anchored key's record for ANOTHER block of the same
        /// slot (root R'), appended to this block with a trailing set that
        /// claims to chain to R'.
        ReusedRecordOtherBlock,
        /// F-1: the entries in two FEC sets, the second chained to a root
        /// that is not the first one's; the signature (anchored key) is over
        /// the real last entry root and the trailing set chains to it.
        BrokenMiddleLink,
        /// R9 (third independent review, F-1): signed by the anchored key over
        /// the right root, but data shred 1 is the one of another version
        /// of the block (same entry bytes in that shred, another merkle
        /// root), stored by a trusted insert, which skips the blockstore's
        /// one-root-per-FEC-set check. The per-FEC-set walk would accept
        /// the slot; start-up replay walks every shred and refuses it.
        TrustedMixedSet,
    }

    /// X1: replay (startup path: `confirm_full_slot`) of slot 1 led by a
    /// validator with or without an on-chain ML-DSA identity anchor, ending
    /// as `end`, with `enable_mldsa_slot_signatures` on or off. Returns
    /// (frozen slots, slot 1 dead, entries returned for RPC readers).
    fn x1_replay_slot_signature(
        gate: bool,
        anchored: bool,
        end: X1SlotEnd,
    ) -> (Vec<Slot>, bool, usize, u64) {
        use {
            crate::shred::mldsa_slot_root::SlotSignatureRecord,
            solana_account::ReadableAccount,
            x1_mldsa_identity::{Level, MlDsaIdentityKeypair},
            x1_mldsa_program::identity_anchor::{AnchorRecord, RECORD_OFFSET, commitment},
        };
        agave_logger::setup();
        let leader = Keypair::new();
        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config_with_leader(10_000_000_000, &leader.pubkey(), 1_000_000_000);
        if !gate {
            genesis_utils::deactivate_features(
                &mut genesis_config,
                &vec![agave_feature_set::enable_mldsa_slot_signatures::id()],
            );
        }
        let key = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[5; 32]).unwrap();
        let other = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[6; 32]).unwrap();
        let vote_pubkey = *genesis_config
            .accounts
            .iter()
            .find(|(_, a)| a.owner == solana_vote_program::id())
            .unwrap()
            .0;
        if anchored {
            let record = AnchorRecord {
                level: 87,
                retired: false,
                sequence: 1,
                anchored_slot: 0,
                node_identity: leader.pubkey(),
                commitment: commitment(87, key.public_key(), &leader.pubkey(), &vote_pubkey),
            };
            let account = genesis_config.accounts.get_mut(&vote_pubkey).unwrap();
            assert_eq!(account.data().len(), RECORD_OFFSET + 128);
            account.data[RECORD_OFFSET..].copy_from_slice(&record.encode());
        }
        let ticks_per_slot = genesis_config.ticks_per_slot;
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        let slot = 1;
        let entries = create_ticks(ticks_per_slot, 0, blockhash);
        let shredder = Shredder::new(slot, 0, 0, 0).unwrap();
        let cache = ReedSolomonCache::default();
        let chained = blockstore.get_last_shred_merkle_root(0).unwrap().unwrap();
        let signed = end != X1SlotEnd::Unsigned;
        // The entries in one FEC set, or in two (BrokenMiddleLink: the
        // second set chains to a made-up root).
        let batches: Vec<&[Entry]> = if end == X1SlotEnd::BrokenMiddleLink {
            let (first, second) = entries.split_at(entries.len() / 2);
            vec![first, second]
        } else {
            vec![&entries]
        };
        let (mut root, mut next_data, mut next_code) = (chained, 0, 0);
        let mut shreds: Vec<Shred> = vec![];
        for (i, batch) in batches.iter().enumerate() {
            let chained_to = if i > 0 && end == X1SlotEnd::BrokenMiddleLink {
                Hash::new_from_array([0xAB; 32])
            } else {
                root
            };
            let (data, code) = shredder.entries_to_merkle_shreds_for_tests(
                &leader,
                batch,
                !signed && i + 1 == batches.len(),
                chained_to,
                next_data,
                next_code,
                &cache,
                &mut ProcessShredsStats::default(),
            );
            root = data.last().unwrap().merkle_root().unwrap();
            next_data = data.last().unwrap().index() + 1;
            next_code = code.last().unwrap().index() + 1;
            shreds.extend(data.into_iter().chain(code));
        }
        let record_start = next_data;
        if signed {
            // ReusedRecordOtherBlock: the root of another block of the slot.
            let other_block_root = shredder
                .entries_to_merkle_shreds_for_tests(
                    &leader,
                    &create_ticks(ticks_per_slot, 0, Hash::new_unique()),
                    false,
                    chained,
                    0,
                    0,
                    &cache,
                    &mut ProcessShredsStats::default(),
                )
                .0
                .last()
                .unwrap()
                .merkle_root()
                .unwrap();
            let (signer, signed_root, trailer_chained_to) = match end {
                X1SlotEnd::SignedByOtherKey => (&other, root, root),
                X1SlotEnd::SignedOtherRoot => (&key, Hash::new_unique(), root),
                X1SlotEnd::ReusedRecordOtherBlock => (&key, other_block_root, other_block_root),
                _ => (&key, root, root),
            };
            let record =
                SlotSignatureRecord::sign(signer, leader.pubkey(), slot, signed_root, vote_pubkey);
            shreds.extend(
                shredder
                    .make_shreds_from_data_slice(
                        &leader,
                        &record.encode(),
                        true,
                        trailer_chained_to,
                        next_data,
                        next_code,
                        &cache,
                        &mut ProcessShredsStats::default(),
                    )
                    .unwrap(),
            );
        }
        let record_end = shreds
            .iter()
            .filter(|s| s.is_data())
            .map(|s| s.index() + 1)
            .max()
            .unwrap();
        if end == X1SlotEnd::TrustedMixedSet {
            use crate::shred::{
                mldsa_slot_root::{SlotRootError, signed_slot_root, signed_slot_root_of_stored},
                wire,
            };
            // Another version: only the last tick differs, so its data
            // shred 1 holds the same entry bytes under another root.
            let mut other_entries = entries.clone();
            other_entries.last_mut().unwrap().hash = Hash::new_unique();
            let (other_data, _) = shredder.entries_to_merkle_shreds_for_tests(
                &leader,
                &other_entries,
                false,
                chained,
                0,
                0,
                &cache,
                &mut ProcessShredsStats::default(),
            );
            let other1 = other_data.into_iter().find(|s| s.index() == 1).unwrap();
            let x1 = shreds
                .iter()
                .find(|s| s.is_data() && s.index() == 1)
                .unwrap();
            assert_ne!(other1.merkle_root().unwrap(), x1.merkle_root().unwrap());
            assert_eq!(
                wire::get_data(other1.payload().as_ref()).unwrap(),
                wire::get_data(x1.payload().as_ref()).unwrap()
            );
            let without_x1: Vec<_> = shreds
                .into_iter()
                .filter(|s| !(s.is_data() && s.index() == 1))
                .collect();
            blockstore.insert_shreds(without_x1, None, false).unwrap();
            blockstore.insert_shreds(vec![other1], None, true).unwrap();
            let stored = blockstore.get_data_shreds_for_slot(slot, 0).unwrap();
            assert_eq!(signed_slot_root_of_stored(&stored), Ok((slot, root)));
            assert_eq!(
                signed_slot_root(&stored),
                Err(SlotRootError::InconsistentFecSet(0))
            );
        } else {
            blockstore.insert_shreds(shreds, None, false).unwrap();
        }
        assert!(blockstore.is_full(slot));
        if signed {
            // Per-range readers (CompletedDataSetsService) get no entries
            // from the record range, and no error.
            assert_eq!(
                blockstore
                    .get_entries_in_data_block(slot, record_start..record_end, None)
                    .unwrap(),
                vec![]
            );
        }
        let rpc_entries = blockstore
            .get_slot_entries_with_shred_info(slot, 0, true)
            .map(|(entries, ..)| entries.len())
            .unwrap_or(0);

        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);
        let frozen = frozen_bank_slots(&bank_forks.read().unwrap());
        (
            frozen,
            blockstore.is_dead(slot),
            rpc_entries,
            ticks_per_slot,
        )
    }

    #[test_case(true, true, X1SlotEnd::Signed, true; "on_anchored_signed")]
    #[test_case(true, true, X1SlotEnd::Unsigned, false; "on_anchored_missing")]
    #[test_case(true, true, X1SlotEnd::SignedByOtherKey, false; "on_anchored_other_key")]
    #[test_case(true, true, X1SlotEnd::SignedOtherRoot, false; "on_anchored_other_root")]
    #[test_case(true, false, X1SlotEnd::Unsigned, true; "on_unanchored_unsigned")]
    #[test_case(true, false, X1SlotEnd::Signed, true; "on_unanchored_signed")]
    #[test_case(true, false, X1SlotEnd::SignedOtherRoot, false; "on_unanchored_bad_signature")]
    #[test_case(true, true, X1SlotEnd::ReusedRecordOtherBlock, false; "on_anchored_reused_record")]
    #[test_case(true, true, X1SlotEnd::BrokenMiddleLink, false; "on_anchored_broken_middle_link")]
    #[test_case(true, false, X1SlotEnd::ReusedRecordOtherBlock, false; "on_unanchored_reused_record")]
    #[test_case(true, false, X1SlotEnd::BrokenMiddleLink, false; "on_unanchored_broken_middle_link")]
    #[test_case(true, true, X1SlotEnd::TrustedMixedSet, false; "on_anchored_trusted_mixed_set")]
    #[test_case(true, false, X1SlotEnd::TrustedMixedSet, false; "on_unanchored_trusted_mixed_set")]
    #[test_case(false, true, X1SlotEnd::Unsigned, true; "off_anchored_unsigned")]
    #[test_case(false, true, X1SlotEnd::Signed, false; "off_anchored_signed")]
    #[test_case(false, false, X1SlotEnd::Signed, false; "off_unanchored_signed")]
    fn test_process_blockstore_mldsa_slot_signature(
        gate: bool,
        anchored: bool,
        end: X1SlotEnd,
        accepted: bool,
    ) {
        let (frozen, dead, rpc_entries, ticks_per_slot) =
            x1_replay_slot_signature(gate, anchored, end);
        if accepted {
            assert_eq!(frozen, vec![0, 1]);
            assert!(!dead);
        } else {
            assert_eq!(frozen, vec![0]);
            assert!(dead);
        }
        // Readers of entries (RPC, ledger-tool) see the slot's ticks only.
        assert_eq!(rpc_entries as u64, ticks_per_slot);
    }

    /// X1: the leader's anchor for a slot (`leader_identity_anchors`): read
    /// from the slot's PARENT bank (activation delay D = 1 block); of the
    /// vote accounts anchored for the leader, the one anchored first (R7
    /// pin), whatever the stake. Anchors are set and rotated with real
    /// transactions (vote program + ML-DSA precompile).
    mod x1_anchor_lookup {
        use {
            super::*,
            crate::shred::mldsa_slot_root::{LeaderAnchors, select_slot_signing_key},
            solana_account::ReadableAccount,
            solana_message::{VersionedMessage, v1},
            solana_runtime::genesis_utils::{
                ValidatorVoteKeypairs, create_genesis_config_with_vote_accounts,
            },
            solana_transaction::versioned::VersionedTransaction,
            x1_mldsa_identity::{
                Level, MlDsaIdentityKeypair,
                anchor::{
                    AnchorRecord, AnchorTarget, RecordPosition, anchor_commitment,
                    rotate_anchor_instructions, set_anchor_instructions,
                },
            },
            x1_mldsa_program::identity_anchor::RECORD_OFFSET,
        };

        pub(super) struct Fixture {
            pub genesis_config: GenesisConfig,
            pub mint: Keypair,
            pub leader: Keypair,
            /// The leader's first vote account (1,000 SOL of stake).
            pub vote: Pubkey,
            /// The leader's second vote account (5,000 SOL: the most stake).
            pub vote2: Pubkey,
            /// The vote accounts' authorized withdrawers (their own keypairs
            /// in genesis), by address.
            pub withdrawers: Vec<(Pubkey, Keypair)>,
            pub bank_forks: Arc<RwLock<BankForks>>,
            pub bank0: Arc<Bank>,
        }

        pub(super) fn key(seed: u8) -> MlDsaIdentityKeypair {
            MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap()
        }

        /// Genesis: `leader` with two staked vote accounts, `vote` (1,000
        /// SOL) and `vote2` (5,000 SOL), all features active; `snapshot_key`
        /// anchored on `vote` in genesis (hence in the epoch stake snapshot)
        /// if given.
        pub(super) fn fixture(snapshot_key: Option<&MlDsaIdentityKeypair>) -> Fixture {
            fixture_with(snapshot_key, 0)
        }

        /// [`fixture`] with `others` more (unstaked) vote accounts of other
        /// node identities in genesis.
        pub(super) fn fixture_with(
            snapshot_key: Option<&MlDsaIdentityKeypair>,
            others: usize,
        ) -> Fixture {
            let leader = Keypair::new();
            let keypairs = [
                ValidatorVoteKeypairs::new(leader.insecure_clone(), Keypair::new(), Keypair::new()),
                ValidatorVoteKeypairs::new(leader.insecure_clone(), Keypair::new(), Keypair::new()),
            ];
            let (vote, vote2) = (
                keypairs[0].vote_keypair.pubkey(),
                keypairs[1].vote_keypair.pubkey(),
            );
            let GenesisConfigInfo {
                mut genesis_config,
                mint_keypair,
                ..
            } = create_genesis_config_with_vote_accounts(
                1_000_000 * LAMPORTS_PER_SOL,
                &keypairs,
                vec![1_000 * LAMPORTS_PER_SOL, 5_000 * LAMPORTS_PER_SOL],
            );
            if let Some(key) = snapshot_key {
                let record = AnchorRecord {
                    level: key.level().as_u8(),
                    retired: false,
                    sequence: 1,
                    anchored_slot: 0,
                    node_identity: leader.pubkey(),
                    commitment: anchor_commitment(key, &leader.pubkey(), &vote),
                };
                genesis_config.accounts.get_mut(&vote).unwrap().data[RECORD_OFFSET..]
                    .copy_from_slice(&record.encode());
            }
            for _ in 0..others {
                let (node, vote) = (Pubkey::new_unique(), Pubkey::new_unique());
                genesis_config.add_account(
                    vote,
                    solana_vote_program::vote_state::create_v4_account_with_authorized(
                        &node,
                        &vote,
                        [0; solana_bls_signatures::pubkey::BLS_PUBLIC_KEY_COMPRESSED_SIZE],
                        &vote,
                        0,
                        &vote,
                        0,
                        &node,
                        LAMPORTS_PER_SOL,
                    ),
                );
            }
            let (bank0, bank_forks) =
                Bank::new_for_tests(&genesis_config).wrap_with_bank_forks_for_tests();
            let withdrawers = keypairs
                .iter()
                .map(|k| (k.vote_keypair.pubkey(), k.vote_keypair.insecure_clone()))
                .collect();
            Fixture {
                genesis_config,
                mint: mint_keypair,
                leader,
                vote,
                vote2,
                withdrawers,
                bank_forks,
                bank0,
            }
        }

        pub(super) fn child(f: &Fixture, parent: &Arc<Bank>, slot: Slot) -> Arc<Bank> {
            let bank = Bank::new_from_parent(parent.clone(), SlotLeader::default(), slot);
            f.bank_forks
                .write()
                .unwrap()
                .insert(bank)
                .clone_without_scheduler()
        }

        fn position(bank: &Bank, vote: &Pubkey) -> RecordPosition {
            RecordPosition::of(
                AnchorRecord::from_vote_account_data(bank.get_account(vote).unwrap().data())
                    .as_ref(),
            )
        }

        fn withdrawer<'a>(f: &'a Fixture, vote: &Pubkey) -> &'a Keypair {
            &f.withdrawers.iter().find(|(v, _)| v == vote).unwrap().1
        }

        fn target<'a>(
            vote: &'a Pubkey,
            node: &'a Pubkey,
            withdrawer: &'a Pubkey,
        ) -> AnchorTarget<'a> {
            AnchorTarget {
                vote_account: vote,
                node_identity: node,
                withdrawer,
            }
        }

        fn send(
            f: &Fixture,
            bank: &Bank,
            withdrawer: &Keypair,
            instructions: &[solana_instruction::Instruction],
        ) {
            let message = v1::Message::try_compile_with_config(
                &f.mint.pubkey(),
                instructions,
                bank.last_blockhash(),
                v1::TransactionConfig {
                    compute_unit_limit: Some(60_000),
                    loaded_accounts_data_size_limit: Some(256 * 1024),
                    ..v1::TransactionConfig::empty()
                },
            )
            .unwrap();
            let tx = VersionedTransaction::try_new(
                VersionedMessage::V1(message),
                &[&f.mint, &f.leader, withdrawer],
            )
            .unwrap();
            let result = bank
                .try_process_entry_transactions(vec![tx])
                .unwrap()
                .pop()
                .unwrap();
            assert_eq!(result, Ok(()));
        }

        /// A set transaction on `vote` executed in `bank` (the new key's
        /// proof of possession and the node identity's signature).
        pub(super) fn set_on(f: &Fixture, bank: &Bank, vote: &Pubkey, key: &MlDsaIdentityKeypair) {
            let withdrawer = withdrawer(f, vote);
            let ixs = set_anchor_instructions(
                key,
                &bank.genesis_hash().to_bytes(),
                target(vote, &f.leader.pubkey(), &withdrawer.pubkey()),
                position(bank, vote),
            )
            .unwrap();
            send(f, bank, withdrawer, &ixs);
        }

        pub(super) fn set(f: &Fixture, bank: &Bank, key: &MlDsaIdentityKeypair) {
            set_on(f, bank, &f.vote, key)
        }

        /// A rotation on `vote` executed in `bank` (signed by the anchored
        /// `old` key).
        pub(super) fn rotate_on(
            f: &Fixture,
            bank: &Bank,
            vote: &Pubkey,
            old: &MlDsaIdentityKeypair,
            new: &MlDsaIdentityKeypair,
        ) {
            let withdrawer = withdrawer(f, vote);
            let ixs = rotate_anchor_instructions(
                old,
                new,
                &bank.genesis_hash().to_bytes(),
                target(vote, &f.leader.pubkey(), &withdrawer.pubkey()),
                position(bank, vote),
            )
            .unwrap();
            send(f, bank, withdrawer, &ixs);
        }

        pub(super) fn rotate(
            f: &Fixture,
            bank: &Bank,
            old: &MlDsaIdentityKeypair,
            new: &MlDsaIdentityKeypair,
        ) {
            rotate_on(f, bank, &f.vote, old, new)
        }

        /// The anchor of `key` on `vote`.
        pub(super) fn anchored_on(
            f: &Fixture,
            vote: &Pubkey,
            key: &MlDsaIdentityKeypair,
        ) -> LeaderAnchors {
            vec![(
                *vote,
                key.level().as_u8(),
                anchor_commitment(key, &f.leader.pubkey(), vote),
            )]
        }

        pub(super) fn anchored(f: &Fixture, key: &MlDsaIdentityKeypair) -> LeaderAnchors {
            anchored_on(f, &f.vote, key)
        }

        pub(super) fn anchors(f: &Fixture, bank: &Bank) -> LeaderAnchors {
            leader_identity_anchors(bank, &f.leader.pubkey())
        }

        fn record(bank: &Bank, vote: &Pubkey) -> AnchorRecord {
            AnchorRecord::from_vote_account_data(bank.get_account(vote).unwrap().data()).unwrap()
        }

        /// What the vote program leaves after an authorized node identity
        /// change of `vote` (the record retired) or close (no account); the
        /// instruction rules themselves are tested with real transactions in
        /// the runtime's bank tests.
        fn change_identity(bank: &Bank, vote: &Pubkey, to: &Pubkey) {
            let mut account = bank.get_account(vote).unwrap();
            let retired = record(bank, vote).retire();
            account.data_as_mut_slice()[4..36].copy_from_slice(to.as_ref());
            account.data_as_mut_slice()[RECORD_OFFSET..].copy_from_slice(&retired.encode());
            bank.store_account(vote, &account);
        }

        fn point_back(bank: &Bank, vote: &Pubkey, to: &Pubkey) {
            let mut account = bank.get_account(vote).unwrap();
            account.data_as_mut_slice()[4..36].copy_from_slice(to.as_ref());
            bank.store_account(vote, &account);
        }

        fn close(bank: &Bank, vote: &Pubkey) {
            // Zero lamports, still owned by the vote program (as a full
            // withdraw leaves it): gone from accounts-db and the stakes cache.
            bank.store_account(
                vote,
                &AccountSharedData::new(0, 0, &solana_vote_program::id()),
            );
        }

        /// Delay boundary. A set executed in block c: c itself (D - 1 = 0
        /// blocks after) is judged by the state before it, c's child (D = 1)
        /// and grandchild (D + 1) by the new anchor. Slot gaps (skipped
        /// slots) do not matter: the delay counts blocks on the fork.
        #[test]
        fn test_x1_anchor_set_applies_from_the_next_block() {
            let f = fixture(None);
            let a = key(1);
            let bank1 = child(&f, &f.bank0, 1);
            assert_eq!(anchors(&f, &bank1), vec![]);
            set(&f, &bank1, &a);
            // The record names the slot of the set: anchored slot 1.
            assert_eq!(record(&bank1, &f.vote).anchored_slot, 1);
            // c = 1 itself (its own set does not apply to it).
            assert_eq!(anchors(&f, &bank1), vec![]);
            bank1.freeze();
            // c + 1 (D) and c + 2 (D + 1), and a child after skipped slots.
            let bank2 = child(&f, &bank1, 2);
            assert_eq!(anchors(&f, &bank2), anchored(&f, &a));
            bank2.freeze();
            let bank3 = child(&f, &bank2, 3);
            assert_eq!(anchors(&f, &bank3), anchored(&f, &a));
            let bank9 = child(&f, &bank1, 9);
            assert_eq!(anchors(&f, &bank9), anchored(&f, &a));
            // The epoch stake snapshot still has no record: the activation
            // does not come from the snapshot.
            let snapshot = f.bank0.epoch_vote_accounts(bank3.epoch()).unwrap();
            assert!(
                AnchorRecord::for_identity(
                    snapshot.get(&f.vote).unwrap().1.account().data(),
                    &f.leader.pubkey()
                )
                .is_none()
            );
        }

        /// A leader's own slot carrying its rotation is judged by the PARENT
        /// bank's anchor (the old key); from the next block on only the new
        /// key is anchored (the old one is revoked at once), on the same
        /// (pinned) vote account: a rotation keeps the anchored slot. The
        /// leader with both keys configured picks the right one for each
        /// slot.
        #[test]
        fn test_x1_anchor_rotation_in_the_leaders_own_slot() {
            let f = fixture(None);
            let (a, b) = (key(1), key(2));
            let bank1 = child(&f, &f.bank0, 1);
            set(&f, &bank1, &a);
            bank1.freeze();
            let bank2 = child(&f, &bank1, 2);
            rotate(&f, &bank2, &a, &b);
            assert_eq!(record(&bank2, &f.vote).anchored_slot, 1);
            assert_eq!(anchors(&f, &bank2), anchored(&f, &a));
            bank2.freeze();
            let bank3 = child(&f, &bank2, 3);
            assert_eq!(anchors(&f, &bank3), anchored(&f, &b));

            // Leader side: old + new configured.
            let keys = vec![Arc::new(a), Arc::new(b)];
            let other_vote = Pubkey::new_unique();
            let leader = f.leader.pubkey();
            let pick = |bank: &Bank| {
                select_slot_signing_key(&keys, &leader, &anchors(&f, bank), &other_vote)
                    .map(|(key, vote)| (key.public_key().to_vec(), vote))
            };
            assert_eq!(pick(&bank2), Some((keys[0].public_key().to_vec(), f.vote)));
            assert_eq!(pick(&bank3), Some((keys[1].public_key().to_vec(), f.vote)));
            // Only the old key configured: nothing to sign the rotated slot with.
            assert!(
                select_slot_signing_key(&keys[..1], &leader, &anchors(&f, &bank3), &other_vote)
                    .is_none()
            );
            // Unanchored (bank 1): the first key, with the configured vote account.
            assert_eq!(
                pick(&bank1),
                Some((keys[0].public_key().to_vec(), other_vote))
            );
        }

        /// Forks: a set or rotation counts only on the fork that executed it.
        /// Two forks with different anchors judge their own blocks by their
        /// own anchor; a fork off before the set (the set's fork abandoned)
        /// never sees it.
        #[test]
        fn test_x1_anchor_forks_diverge() {
            let f = fixture(None);
            let (a, b, c) = (key(1), key(2), key(3));
            let bank1 = child(&f, &f.bank0, 1);
            set(&f, &bank1, &a);
            bank1.freeze();
            // Fork x rotates to b, fork y to c, both from bank 1.
            let bank2 = child(&f, &bank1, 2);
            rotate(&f, &bank2, &a, &b);
            bank2.freeze();
            let bank3 = child(&f, &bank1, 3);
            rotate(&f, &bank3, &a, &c);
            bank3.freeze();
            assert_eq!(anchors(&f, &bank2), anchored(&f, &a));
            assert_eq!(anchors(&f, &bank3), anchored(&f, &a));
            let bank4 = child(&f, &bank2, 4);
            let bank5 = child(&f, &bank3, 5);
            let bank6 = child(&f, &bank1, 6);
            assert_eq!(anchors(&f, &bank4), anchored(&f, &b));
            assert_eq!(anchors(&f, &bank5), anchored(&f, &c));
            assert_eq!(anchors(&f, &bank6), anchored(&f, &a));
            // A fork that left before the set (slot 7 on slot 0): unanchored.
            let bank7 = child(&f, &f.bank0, 7);
            bank7.freeze();
            assert_eq!(anchors(&f, &child(&f, &bank7, 8)), vec![]);
        }

        /// R7 pin. The leader's primary vote account is the one anchored
        /// first, whatever the stake: `vote2` holds five times the stake of
        /// `vote` in the epoch snapshot, yet once `vote` is anchored, `vote2`
        /// (unanchored, or anchored later, even with another key) never
        /// switches enforcement off or takes over. Before any anchor, the
        /// leader is unanchored. A fork that abandons the first anchor pins
        /// whatever its own state anchored first.
        #[test]
        fn test_x1_anchor_pinned_to_the_first_anchored_vote_account() {
            let f = fixture(None);
            let (a, x) = (key(1), key(9));
            let snapshot = f.bank0.epoch_vote_accounts(0).unwrap();
            assert!(snapshot.get(&f.vote2).unwrap().0 > snapshot.get(&f.vote).unwrap().0);
            let bank1 = child(&f, &f.bank0, 1);
            assert_eq!(anchors(&f, &bank1), vec![]);
            set(&f, &bank1, &a);
            bank1.freeze();
            // The most-staked account is unanchored: still pinned to `vote`.
            let bank2 = child(&f, &bank1, 2);
            assert_eq!(anchors(&f, &bank2), anchored(&f, &a));
            // `vote2` anchored later (any key the node identity signs for):
            // still `vote`.
            set_on(&f, &bank2, &f.vote2, &x);
            bank2.freeze();
            let bank3 = child(&f, &bank2, 3);
            assert_eq!(anchors(&f, &bank3), anchored(&f, &a));
            // The fork that abandons slot 1 sees only `vote2`'s anchor.
            let bank4 = child(&f, &f.bank0, 4);
            set_on(&f, &bank4, &f.vote2, &x);
            bank4.freeze();
            assert_eq!(
                anchors(&f, &child(&f, &bank4, 5)),
                anchored_on(&f, &f.vote2, &x)
            );
        }

        /// R7 pin: two vote accounts anchored in the same slot: the smaller
        /// address is primary (on every node: a total order, independent of
        /// map iteration).
        #[test]
        fn test_x1_anchor_same_slot_tie_on_address() {
            let f = fixture(None);
            let (a, x) = (key(1), key(9));
            let bank1 = child(&f, &f.bank0, 1);
            set_on(&f, &bank1, &f.vote2, &x);
            set_on(&f, &bank1, &f.vote, &a);
            bank1.freeze();
            let expected = if f.vote < f.vote2 {
                anchored_on(&f, &f.vote, &a)
            } else {
                anchored_on(&f, &f.vote2, &x)
            };
            assert_eq!(anchors(&f, &child(&f, &bank1, 2)), expected);
        }

        /// R7 pin: the pinned account stops being primary only when its
        /// record stops being active, which needs the anchored key: node
        /// identity change (the record is retired; pointing the account back
        /// does not revive it) or close (full withdraw). The next earliest
        /// anchored account takes over; with none, the leader is unanchored.
        /// A rotation keeps the pin.
        #[test]
        fn test_x1_anchor_pinned_account_identity_change_close_rotation() {
            let f = fixture(None);
            let (a, b, x) = (key(1), key(2), key(9));
            let bank1 = child(&f, &f.bank0, 1);
            set(&f, &bank1, &a);
            bank1.freeze();
            let bank2 = child(&f, &bank1, 2);
            set_on(&f, &bank2, &f.vote2, &x);
            rotate(&f, &bank2, &a, &b);
            bank2.freeze();
            let bank3 = child(&f, &bank2, 3);
            assert_eq!(anchors(&f, &bank3), anchored(&f, &b));
            // Identity change of the pinned account: `vote2` takes over.
            change_identity(&bank3, &f.vote, &Pubkey::new_unique());
            bank3.freeze();
            let bank4 = child(&f, &bank3, 4);
            assert_eq!(anchors(&f, &bank4), anchored_on(&f, &f.vote2, &x));
            // Pointed back to the leader: the retired record stays retired.
            point_back(&bank4, &f.vote, &f.leader.pubkey());
            bank4.freeze();
            let bank5 = child(&f, &bank4, 5);
            assert_eq!(anchors(&f, &bank5), anchored_on(&f, &f.vote2, &x));
            // `vote2` closed too: no anchored account left, unanchored.
            close(&bank5, &f.vote2);
            bank5.freeze();
            assert!(!bank5.vote_accounts().contains_key(&f.vote2));
            assert_eq!(anchors(&f, &child(&f, &bank5, 6)), vec![]);
            // On the fork from bank 3's parent: close the pinned account.
            let bank7 = child(&f, &bank2, 7);
            close(&bank7, &f.vote);
            bank7.freeze();
            assert_eq!(
                anchors(&f, &child(&f, &bank7, 8)),
                anchored_on(&f, &f.vote2, &x)
            );
        }

        /// No snapshot floor (R7): a record in the epoch stake snapshot does
        /// not apply once the parent state no longer has it active (with the
        /// gate, only the anchored key can make that happen).
        #[test]
        fn test_x1_anchor_no_snapshot_floor() {
            let a = key(1);
            let f = fixture(Some(&a));
            let bank1 = child(&f, &f.bank0, 1);
            assert_eq!(anchors(&f, &bank1), anchored(&f, &a));
            change_identity(&bank1, &f.vote, &Pubkey::new_unique());
            bank1.freeze();
            assert_eq!(anchors(&f, &child(&f, &bank1, 2)), vec![]);
        }

        /// Review F-4 (a): what replay pays per slot for the pin lookup, a
        /// scan of every vote account of the parent bank, with 1k, 10k and
        /// 100k vote accounts (creating one is permissionless, for its node
        /// identity). Timing only, ignored by default; run in a release
        /// build: `cargo test --release -p solana-ledger --lib -- --ignored
        /// x1_measure --nocapture`.
        #[test]
        #[ignore]
        fn x1_measure_leader_identity_anchors_cost() {
            use std::time::{Duration, Instant};
            agave_logger::setup_with_default("info");
            let a = key(1);
            for others in [1_000, 10_000, 100_000] {
                let f = fixture_with(Some(&a), others);
                let bank1 = child(&f, &f.bank0, 1);
                let accounts = f.bank0.vote_accounts().len();
                assert!(accounts >= others);
                let unanchored = Pubkey::new_unique();
                let times = |leader: &Pubkey, expected: usize| {
                    let mut v: Vec<Duration> = (0..51)
                        .map(|_| {
                            let start = Instant::now();
                            let found = leader_identity_anchors(&bank1, leader);
                            let elapsed = start.elapsed();
                            assert_eq!(found.len(), expected);
                            elapsed
                        })
                        .collect();
                    v.sort();
                    v[v.len() / 2]
                };
                let anchored = times(&f.leader.pubkey(), 1);
                let none = times(&unanchored, 0);
                log::info!(
                    "x1-measure leader_identity_anchors: {accounts} vote accounts: anchored \
                     leader {anchored:?}, unanchored leader {none:?} (median of 51)"
                );
            }
        }

        /// Restart: a bank rebuilt from a snapshot archive gives its children
        /// the same anchors as the original bank (the lookup reads only bank
        /// state, which the snapshot carries), pin included.
        #[test]
        fn test_x1_anchor_same_after_restart_from_snapshot() {
            use {
                agave_snapshots::snapshot_config::SnapshotConfig,
                solana_runtime::{
                    runtime_config::RuntimeConfig, snapshot_bank_utils,
                    snapshot_utils::create_tmp_accounts_dir_for_tests,
                },
            };
            let f = fixture(None);
            let (a, b, x) = (key(1), key(2), key(9));
            let bank1 = child(&f, &f.bank0, 1);
            set(&f, &bank1, &a);
            bank1.freeze();
            // The snapshot bank rotates `vote` and anchors `vote2`: its
            // children see b on `vote`.
            let bank2 = child(&f, &bank1, 2);
            rotate(&f, &bank2, &a, &b);
            set_on(&f, &bank2, &f.vote2, &x);
            bank2.fill_bank_with_ticks_for_tests();
            bank2.set_block_id(Some(Hash::new_unique()));
            bank2.freeze();

            let (_accounts_tmp, accounts_dir) = create_tmp_accounts_dir_for_tests();
            let dirs: Vec<_> = (0..3).map(|_| tempfile::TempDir::new().unwrap()).collect();
            let snapshot_config = SnapshotConfig {
                full_snapshot_archives_dir: dirs[0].path().to_path_buf(),
                incremental_snapshot_archives_dir: dirs[1].path().to_path_buf(),
                bank_snapshots_dir: dirs[2].path().to_path_buf(),
                ..SnapshotConfig::default()
            };
            let archive =
                snapshot_bank_utils::bank_to_full_snapshot_archive(&snapshot_config, &bank2)
                    .unwrap();
            let restored = snapshot_bank_utils::bank_from_snapshot_archives(
                &[accounts_dir],
                &archive,
                None,
                &snapshot_config,
                &f.genesis_config,
                &RuntimeConfig::default(),
                None,
                Some(*bank2.leader()),
                None,
                false,
                false,
                false,
                solana_accounts_db::accounts_db::ACCOUNTS_DB_CONFIG_FOR_TESTING,
                None,
                Arc::default(),
            )
            .unwrap();
            assert_eq!(restored.hash(), bank2.hash());
            assert_eq!(restored.genesis_hash(), bank2.genesis_hash());
            let restored_forks = BankForks::new_rw_arc(restored);
            let restored = restored_forks.read().unwrap().root_bank();
            assert!(restored.parent().is_none());
            let original_child = child(&f, &bank2, 3);
            let restored_child = Bank::new_from_parent(restored, SlotLeader::default(), 3);
            assert_eq!(anchors(&f, &original_child), anchored(&f, &b));
            assert_eq!(anchors(&f, &restored_child), anchored(&f, &b));
        }
    }

    #[test]
    fn test_process_blockstore_with_slot_with_trailing_entry() {
        agave_logger::setup();

        let GenesisConfigInfo {
            mint_keypair,
            genesis_config,
            ..
        } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;

        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        let mut entries = create_ticks(ticks_per_slot, 0, blockhash);
        let trailing_entry = {
            let keypair = Keypair::new();
            let tx = system_transaction::transfer(&mint_keypair, &keypair.pubkey(), 1, blockhash);
            next_entry(&blockhash, 1, vec![tx])
        };
        entries.push(trailing_entry);

        // Tricks blockstore into writing the trailing entry by lying that there is one more tick
        // per slot.
        let parent_slot = 0;
        let slot = 1;
        assert_matches!(
            blockstore.write_entries(
                slot,
                0,
                0,
                ticks_per_slot + 1,
                Some(parent_slot),
                true,
                &Arc::new(Keypair::new()),
                entries,
                0,
            ),
            Ok(_)
        );

        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);
        assert_eq!(frozen_bank_slots(&bank_forks.read().unwrap()), vec![0]);
    }

    #[test]
    fn test_process_blockstore_with_incomplete_slot() {
        agave_logger::setup();

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;

        /*
          Build a blockstore in the ledger with the following fork structure:

               slot 0 (all ticks)
                 |
               slot 1 (all ticks but one)
                 |
               slot 2 (all ticks)

           where slot 1 is incomplete (missing 1 tick at the end)
        */

        // Create a new ledger with slot 0 full of ticks
        let (ledger_path, mut blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        debug!("ledger_path: {ledger_path:?}");

        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        // Write slot 1
        // slot 1, points at slot 0.  Missing one tick
        {
            let parent_slot = 0;
            let slot = 1;
            let mut entries = create_ticks(ticks_per_slot, 0, blockhash);
            blockhash = entries.last().unwrap().hash;

            // throw away last one
            entries.pop();

            assert_matches!(
                blockstore.write_entries(
                    slot,
                    0,
                    0,
                    ticks_per_slot,
                    Some(parent_slot),
                    false,
                    &Arc::new(Keypair::new()),
                    entries,
                    0,
                ),
                Ok(_)
            );
        }

        // slot 2, points at slot 1
        fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 2, 1, blockhash);

        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);

        assert_eq!(frozen_bank_slots(&bank_forks.read().unwrap()), vec![0]); // slot 1 isn't "full", we stop at slot zero

        /* Add a complete slot such that the store looks like:

                                 slot 0 (all ticks)
                               /                  \
               slot 1 (all ticks but one)        slot 3 (all ticks)
                      |
               slot 2 (all ticks)
        */
        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 3, 0, blockhash);
        // Slot 0 should not show up in the ending bank_forks_info
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);

        // slot 1 isn't "full", we stop at slot zero
        assert_eq!(frozen_bank_slots(&bank_forks.read().unwrap()), vec![0, 3]);
    }

    #[test]
    fn test_process_blockstore_with_two_forks_and_squash() {
        agave_logger::setup();

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;

        // Create a new ledger with slot 0 full of ticks
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        debug!("ledger_path: {ledger_path:?}");
        let mut last_entry_hash = blockhash;

        /*
            Build a blockstore in the ledger with the following fork structure:

                 slot 0
                   |
                 slot 1
                 /   \
            slot 2   |
               /     |
            slot 3   |
                     |
                   slot 4 <-- set_root(true)

        */
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        // Fork 1, ending at slot 3
        let last_slot1_entry_hash =
            fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 1, 0, last_entry_hash);
        last_entry_hash = fill_blockstore_slot_with_ticks(
            &blockstore,
            ticks_per_slot,
            2,
            1,
            last_slot1_entry_hash,
        );
        let last_fork1_entry_hash =
            fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 3, 2, last_entry_hash);

        // Fork 2, ending at slot 4
        let last_fork2_entry_hash = fill_blockstore_slot_with_ticks(
            &blockstore,
            ticks_per_slot,
            4,
            1,
            last_slot1_entry_hash,
        );

        info!("last_fork1_entry.hash: {last_fork1_entry_hash:?}");
        info!("last_fork2_entry.hash: {last_fork2_entry_hash:?}");

        blockstore.set_roots([0, 1, 4].iter()).unwrap();

        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);
        let bank_forks = bank_forks.read().unwrap();

        // One fork, other one is ignored b/c not a descendant of the root
        assert_eq!(frozen_bank_slots(&bank_forks), vec![4]);

        assert!(
            &bank_forks[4]
                .parents()
                .iter()
                .map(|bank| bank.slot())
                .next()
                .is_none()
        );

        // Ensure bank_forks holds the right banks
        verify_fork_infos(&bank_forks);

        assert_eq!(bank_forks.root(), 4);
    }

    #[test]
    fn test_process_blockstore_with_two_forks() {
        agave_logger::setup();

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;

        // Create a new ledger with slot 0 full of ticks
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        debug!("ledger_path: {ledger_path:?}");
        let mut last_entry_hash = blockhash;

        /*
            Build a blockstore in the ledger with the following fork structure:

                 slot 0
                   |
                 slot 1  <-- set_root(true)
                 /   \
            slot 2   |
               /     |
            slot 3   |
                     |
                   slot 4

        */
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        // Fork 1, ending at slot 3
        let last_slot1_entry_hash =
            fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 1, 0, last_entry_hash);
        last_entry_hash = fill_blockstore_slot_with_ticks(
            &blockstore,
            ticks_per_slot,
            2,
            1,
            last_slot1_entry_hash,
        );
        let last_fork1_entry_hash =
            fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 3, 2, last_entry_hash);

        // Fork 2, ending at slot 4
        let last_fork2_entry_hash = fill_blockstore_slot_with_ticks(
            &blockstore,
            ticks_per_slot,
            4,
            1,
            last_slot1_entry_hash,
        );

        info!("last_fork1_entry.hash: {last_fork1_entry_hash:?}");
        info!("last_fork2_entry.hash: {last_fork2_entry_hash:?}");

        blockstore.set_roots([0, 1].iter()).unwrap();

        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);
        let bank_forks = bank_forks.read().unwrap();

        assert_eq!(frozen_bank_slots(&bank_forks), vec![1, 2, 3, 4]);
        assert_eq!(bank_forks.working_bank().slot(), 4);
        assert_eq!(bank_forks.root(), 1);

        assert_eq!(
            &bank_forks[3]
                .parents()
                .iter()
                .map(|bank| bank.slot())
                .collect::<Vec<_>>(),
            &[2, 1]
        );
        assert_eq!(
            &bank_forks[4]
                .parents()
                .iter()
                .map(|bank| bank.slot())
                .collect::<Vec<_>>(),
            &[1]
        );

        assert_eq!(bank_forks.root(), 1);

        // Ensure bank_forks holds the right banks
        verify_fork_infos(&bank_forks);
    }

    #[test]
    fn test_process_blockstore_with_dead_slot() {
        agave_logger::setup();

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        debug!("ledger_path: {ledger_path:?}");

        /*
                   slot 0
                     |
                   slot 1
                  /     \
                 /       \
           slot 2 (dead)  \
                           \
                        slot 3
        */
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        let slot1_blockhash =
            fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 1, 0, blockhash);
        fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 2, 1, slot1_blockhash);
        blockstore.set_dead_slot(2).unwrap();
        fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 3, 1, slot1_blockhash);

        let (bank_forks, ..) =
            test_process_blockstore(&genesis_config, &blockstore, &ProcessOptions::default());
        let bank_forks = bank_forks.read().unwrap();

        assert_eq!(frozen_bank_slots(&bank_forks), vec![0, 1, 3]);
        assert_eq!(bank_forks.working_bank().slot(), 3);
        assert_eq!(
            &bank_forks[3]
                .parents()
                .iter()
                .map(|bank| bank.slot())
                .collect::<Vec<_>>(),
            &[1, 0]
        );
        verify_fork_infos(&bank_forks);
    }

    #[test]
    fn test_process_blockstore_with_dead_child() {
        agave_logger::setup();

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        debug!("ledger_path: {ledger_path:?}");

        /*
                   slot 0
                     |
                   slot 1
                  /     \
                 /       \
              slot 2      \
               /           \
           slot 4 (dead)   slot 3
        */
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        let slot1_blockhash =
            fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 1, 0, blockhash);
        let slot2_blockhash =
            fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 2, 1, slot1_blockhash);
        fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 4, 2, slot2_blockhash);
        blockstore.set_dead_slot(4).unwrap();
        fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 3, 1, slot1_blockhash);

        let (bank_forks, ..) =
            test_process_blockstore(&genesis_config, &blockstore, &ProcessOptions::default());
        let bank_forks = bank_forks.read().unwrap();

        // Should see the parent of the dead child
        assert_eq!(frozen_bank_slots(&bank_forks), vec![0, 1, 2, 3]);
        assert_eq!(bank_forks.working_bank().slot(), 3);

        assert_eq!(
            &bank_forks[3]
                .parents()
                .iter()
                .map(|bank| bank.slot())
                .collect::<Vec<_>>(),
            &[1, 0]
        );
        assert_eq!(
            &bank_forks[2]
                .parents()
                .iter()
                .map(|bank| bank.slot())
                .collect::<Vec<_>>(),
            &[1, 0]
        );
        assert_eq!(bank_forks.working_bank().slot(), 3);
        verify_fork_infos(&bank_forks);
    }

    #[test]
    fn test_root_with_all_dead_children() {
        agave_logger::setup();

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        debug!("ledger_path: {ledger_path:?}");

        /*
                   slot 0
                 /        \
                /          \
           slot 1 (dead)  slot 2 (dead)
        */
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 1, 0, blockhash);
        fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, 2, 0, blockhash);
        blockstore.set_dead_slot(1).unwrap();
        blockstore.set_dead_slot(2).unwrap();
        let (bank_forks, ..) =
            test_process_blockstore(&genesis_config, &blockstore, &ProcessOptions::default());
        let bank_forks = bank_forks.read().unwrap();

        // Should see only the parent of the dead children
        assert_eq!(frozen_bank_slots(&bank_forks), vec![0]);
        verify_fork_infos(&bank_forks);
    }

    #[test]
    fn test_process_blockstore_epoch_boundary_root() {
        agave_logger::setup();

        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let ticks_per_slot = genesis_config.ticks_per_slot;

        // Create a new ledger with slot 0 full of ticks
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        let mut last_entry_hash = blockhash;

        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        // Let `last_slot` be the number of slots in the first two epochs
        let epoch_schedule = get_epoch_schedule(&genesis_config);
        let last_slot = epoch_schedule.get_last_slot_in_epoch(1);

        // Create a single chain of slots with all indexes in the range [0, v + 1]
        for i in 1..=last_slot + 1 {
            last_entry_hash = fill_blockstore_slot_with_ticks(
                &blockstore,
                ticks_per_slot,
                i,
                i - 1,
                last_entry_hash,
            );
        }

        // Set a root on the last slot of the last confirmed epoch
        let rooted_slots: Vec<Slot> = (0..=last_slot).collect();
        blockstore.set_roots(rooted_slots.iter()).unwrap();

        // Set a root on the next slot of the confirmed epoch
        blockstore
            .set_roots(std::iter::once(&(last_slot + 1)))
            .unwrap();

        // Check that we can properly restart the ledger / leader scheduler doesn't fail
        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);
        let bank_forks = bank_forks.read().unwrap();

        // There is one fork, head is last_slot + 1
        assert_eq!(frozen_bank_slots(&bank_forks), vec![last_slot + 1]);

        // The latest root should have purged all its parents
        assert!(
            &bank_forks[last_slot + 1]
                .parents()
                .iter()
                .map(|bank| bank.slot())
                .next()
                .is_none()
        );
    }

    #[test]
    fn test_first_err() {
        assert_eq!(first_err(&[Ok(())]), Ok(()));
        assert_eq!(
            first_err(&[Ok(()), Err(TransactionError::AlreadyProcessed)]),
            Err(TransactionError::AlreadyProcessed)
        );
        assert_eq!(
            first_err(&[
                Ok(()),
                Err(TransactionError::AlreadyProcessed),
                Err(TransactionError::AccountInUse)
            ]),
            Err(TransactionError::AlreadyProcessed)
        );
        assert_eq!(
            first_err(&[
                Ok(()),
                Err(TransactionError::AccountInUse),
                Err(TransactionError::AlreadyProcessed)
            ]),
            Err(TransactionError::AccountInUse)
        );
        assert_eq!(
            first_err(&[
                Err(TransactionError::AccountInUse),
                Ok(()),
                Err(TransactionError::AlreadyProcessed)
            ]),
            Err(TransactionError::AccountInUse)
        );
    }

    #[test]
    fn test_process_empty_entry_is_registered() {
        agave_logger::setup();

        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(2);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let keypair = Keypair::new();
        let slot_entries = create_ticks(genesis_config.ticks_per_slot, 1, genesis_config.hash());
        let tx = system_transaction::transfer(
            &mint_keypair,
            &keypair.pubkey(),
            1,
            slot_entries.last().unwrap().hash,
        );

        // First, ensure the TX is rejected because of the unregistered last ID
        assert_eq!(
            bank.process_transaction(&tx),
            Err(TransactionError::BlockhashNotFound)
        );

        // Now ensure the TX is accepted despite pointing to the ID of an empty entry.
        process_entries_for_tests_without_scheduler(&bank, slot_entries).unwrap();
        assert_eq!(bank.process_transaction(&tx), Ok(()));
    }

    #[test]
    fn test_process_ledger_simple() {
        agave_logger::setup();
        let leader_pubkey = solana_pubkey::new_rand();
        let mint = 100_000;
        let hashes_per_tick_genesis = 12;
        let GenesisConfigInfo {
            mut genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(mint, &leader_pubkey, 50);
        genesis_config.poh_config.hashes_per_tick = Some(hashes_per_tick_genesis);
        let (ledger_path, mut last_entry_hash) =
            create_new_tmp_ledger_auto_delete!(&genesis_config);
        debug!("ledger_path: {ledger_path:?}");

        let deducted_from_mint = 3;
        let invalid_transfer_amount = mint + 1;
        let mut entries = vec![];
        let blockhash = genesis_config.hash();
        for _ in 0..deducted_from_mint {
            // Transfer one token from the mint to a random account
            let keypair = Keypair::new();
            let tx = system_transaction::transfer(&mint_keypair, &keypair.pubkey(), 1, blockhash);
            let entry = next_entry_mut(&mut last_entry_hash, 1, vec![tx]);
            entries.push(entry);

            // Add a second Transaction that will produce a
            // InstructionError<0, ResultWithNegativeLamports> error when processed
            let keypair2 = Keypair::new();
            let tx = system_transaction::transfer(
                &mint_keypair,
                &keypair2.pubkey(),
                invalid_transfer_amount,
                blockhash,
            );
            let entry = next_entry_mut(&mut last_entry_hash, 1, vec![tx]);
            entries.push(entry);
        }

        let hashes_per_tick = hashes_per_tick_for_ledger(&genesis_config);
        let remaining_hashes = hashes_per_tick - entries.len() as u64;
        let tick_entry = next_entry_mut(&mut last_entry_hash, remaining_hashes, vec![]);
        entries.push(tick_entry);

        // Fill up the rest of slot 1 with ticks
        entries.extend(create_ticks(
            genesis_config.ticks_per_slot - 1,
            hashes_per_tick,
            last_entry_hash,
        ));
        let last_blockhash = entries.last().unwrap().hash;

        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        blockstore
            .write_entries(
                1,
                0,
                0,
                genesis_config.ticks_per_slot,
                None,
                true,
                &Arc::new(Keypair::new()),
                entries,
                0,
            )
            .unwrap();
        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);
        let bank_forks = bank_forks.read().unwrap();

        assert_eq!(frozen_bank_slots(&bank_forks), vec![0, 1]);
        assert_eq!(bank_forks.root(), 0);
        assert_eq!(bank_forks.working_bank().slot(), 1);

        let bank = bank_forks[1].clone();
        // X1: the fee model is compute-units x 10 (`fee/src/lib.rs`,
        // BASE_FEE_MULTIPLIER) and `calculate_fee_details` ignores
        // lamports_per_signature entirely, so upstream's
        // `fee_structure().lamports_per_signature` is not what these transfers
        // were actually charged. A system transfer is 150 CU => 1500 lamports.
        let tx_fee = 1500;
        assert_eq!(
            bank.get_balance(&mint_keypair.pubkey()),
            mint - deducted_from_mint - 2 * deducted_from_mint * tx_fee
        );
        assert_eq!(bank.tick_height(), 2 * genesis_config.ticks_per_slot);
        assert_eq!(bank.last_blockhash(), last_blockhash);
    }

    #[test]
    fn test_process_ledger_with_one_tick_per_slot() {
        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config(123);
        genesis_config.ticks_per_slot = 1;
        let (ledger_path, _blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);

        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);
        let bank_forks = bank_forks.read().unwrap();

        assert_eq!(frozen_bank_slots(&bank_forks), vec![0]);
        let bank = bank_forks[0].clone();
        assert_eq!(bank.tick_height(), 1);
    }

    #[test]
    fn test_process_entries_tick() {
        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(1000);
        let bank = Arc::new(Bank::new_for_tests(&genesis_config));

        // ensure bank can process a tick
        assert_eq!(bank.tick_height(), 0);
        let tick = next_entry(&genesis_config.hash(), 1, vec![]);
        assert_eq!(
            process_entries_for_tests_without_scheduler(&bank, vec![tick]),
            Ok(())
        );
        assert_eq!(bank.tick_height(), 1);
    }

    #[test]
    fn test_process_entries_2_entries_collision() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();

        let blockhash = bank.last_blockhash();

        // ensure bank can process 2 entries that have a common account and no tick is registered
        let tx = system_transaction::transfer(
            &mint_keypair,
            &keypair1.pubkey(),
            2,
            bank.last_blockhash(),
        );
        let entry_1 = next_entry(&blockhash, 1, vec![tx]);
        let tx = system_transaction::transfer(
            &mint_keypair,
            &keypair2.pubkey(),
            2,
            bank.last_blockhash(),
        );
        let entry_2 = next_entry(&entry_1.hash, 1, vec![tx]);
        assert_eq!(
            process_entries_for_tests_without_scheduler(&bank, vec![entry_1, entry_2]),
            Ok(())
        );
        assert_eq!(bank.get_balance(&keypair1.pubkey()), 2);
        assert_eq!(bank.get_balance(&keypair2.pubkey()), 2);
        assert_eq!(bank.last_blockhash(), blockhash);
    }

    #[test]
    fn test_process_entries_2_txes_collision() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();
        let keypair3 = Keypair::new();

        // fund: put 4 in each of 1 and 2
        assert_matches!(bank.transfer(4, &mint_keypair, &keypair1.pubkey()), Ok(_));
        assert_matches!(bank.transfer(4, &mint_keypair, &keypair2.pubkey()), Ok(_));

        // construct an Entry whose 2nd transaction would cause a lock conflict with previous entry
        let entry_1_to_mint = next_entry(
            &bank.last_blockhash(),
            1,
            vec![system_transaction::transfer(
                &keypair1,
                &mint_keypair.pubkey(),
                1,
                bank.last_blockhash(),
            )],
        );

        let entry_2_to_3_mint_to_1 = next_entry(
            &entry_1_to_mint.hash,
            1,
            vec![
                system_transaction::transfer(
                    &keypair2,
                    &keypair3.pubkey(),
                    2,
                    bank.last_blockhash(),
                ), // should be fine
                system_transaction::transfer(
                    &keypair1,
                    &mint_keypair.pubkey(),
                    2,
                    bank.last_blockhash(),
                ), // will collide
            ],
        );

        assert_eq!(
            process_entries_for_tests_without_scheduler(
                &bank,
                vec![entry_1_to_mint, entry_2_to_3_mint_to_1],
            ),
            Ok(())
        );

        assert_eq!(bank.get_balance(&keypair1.pubkey()), 1);
        assert_eq!(bank.get_balance(&keypair2.pubkey()), 2);
        assert_eq!(bank.get_balance(&keypair3.pubkey()), 2);
    }

    #[test]
    fn test_process_entries_2_txes_collision_and_error() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();
        let keypair3 = Keypair::new();
        let keypair4 = Keypair::new();

        // fund: put 4 in each of 1 and 2
        assert_matches!(bank.transfer(4, &mint_keypair, &keypair1.pubkey()), Ok(_));
        assert_matches!(bank.transfer(4, &mint_keypair, &keypair2.pubkey()), Ok(_));
        assert_matches!(bank.transfer(4, &mint_keypair, &keypair4.pubkey()), Ok(_));

        let good_tx = system_transaction::transfer(
            &keypair1,
            &mint_keypair.pubkey(),
            1,
            bank.last_blockhash(),
        );

        // construct an Entry whose 2nd transaction would cause a lock conflict with previous entry
        let entry_1_to_mint = next_entry(
            &bank.last_blockhash(),
            1,
            vec![
                good_tx.clone(),
                system_transaction::transfer(
                    &keypair4,
                    &keypair4.pubkey(),
                    1,
                    Hash::default(), // Should cause a transaction failure with BlockhashNotFound
                ),
            ],
        );

        let entry_2_to_3_mint_to_1 = next_entry(
            &entry_1_to_mint.hash,
            1,
            vec![
                system_transaction::transfer(
                    &keypair2,
                    &keypair3.pubkey(),
                    2,
                    bank.last_blockhash(),
                ), // should be fine
                system_transaction::transfer(
                    &keypair1,
                    &mint_keypair.pubkey(),
                    2,
                    bank.last_blockhash(),
                ), // will collide
            ],
        );

        assert_matches!(
            process_entries_for_tests_without_scheduler(
                &bank,
                vec![entry_1_to_mint.clone(), entry_2_to_3_mint_to_1.clone()],
            ),
            Err(TransactionError::BlockhashNotFound)
        );

        // First transaction in first entry was rolled-back, so keypair1 didn't lost 1 lamport
        assert_eq!(bank.get_balance(&keypair1.pubkey()), 4);
        assert_eq!(bank.get_balance(&keypair2.pubkey()), 4);

        // Check all accounts are unlocked
        let txs1 = entry_1_to_mint.transactions;
        let txs2 = entry_2_to_3_mint_to_1.transactions;
        let batch1 = bank.prepare_entry_batch(txs1).unwrap();
        for result in batch1.lock_results() {
            assert!(result.is_ok());
        }
        // txs1 and txs2 have accounts that conflict, so we must drop txs1 first
        drop(batch1);
        let batch2 = bank.prepare_entry_batch(txs2).unwrap();
        for result in batch2.lock_results() {
            assert!(result.is_ok());
        }
        drop(batch2);

        // ensure good_tx will succeed and was just rolled back above due to other failing tx
        let entry_3 = next_entry(&entry_2_to_3_mint_to_1.hash, 1, vec![good_tx]);
        assert_matches!(
            process_entries_for_tests_without_scheduler(&bank, vec![entry_3]),
            Ok(())
        );
        // First transaction in third entry succeeded, so keypair1 lost 1 lamport
        assert_eq!(bank.get_balance(&keypair1.pubkey()), 3);
    }

    #[test]
    fn test_transaction_result_does_not_affect_bankhash() {
        agave_logger::setup();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1000);

        fn get_instruction_errors() -> Vec<InstructionError> {
            vec![
                InstructionError::GenericError,
                InstructionError::InvalidArgument,
                InstructionError::InvalidInstructionData,
                InstructionError::InvalidAccountData,
                InstructionError::AccountDataTooSmall,
                InstructionError::InsufficientFunds,
                InstructionError::IncorrectProgramId,
                InstructionError::MissingRequiredSignature,
                InstructionError::AccountAlreadyInitialized,
                InstructionError::UninitializedAccount,
                InstructionError::UnbalancedInstruction,
                InstructionError::ModifiedProgramId,
                InstructionError::ExternalAccountLamportSpend,
                InstructionError::ExternalAccountDataModified,
                InstructionError::ReadonlyLamportChange,
                InstructionError::ReadonlyDataModified,
                InstructionError::DuplicateAccountIndex,
                InstructionError::ExecutableModified,
                InstructionError::RentEpochModified,
                #[allow(deprecated)]
                InstructionError::NotEnoughAccountKeys,
                InstructionError::AccountDataSizeChanged,
                InstructionError::AccountNotExecutable,
                InstructionError::AccountBorrowFailed,
                InstructionError::AccountBorrowOutstanding,
                InstructionError::DuplicateAccountOutOfSync,
                InstructionError::Custom(0),
                InstructionError::InvalidError,
                InstructionError::ExecutableDataModified,
                InstructionError::ExecutableLamportChange,
                InstructionError::ExecutableAccountNotRentExempt,
                InstructionError::UnsupportedProgramId,
                InstructionError::CallDepth,
                InstructionError::MissingAccount,
                InstructionError::ReentrancyNotAllowed,
                InstructionError::MaxSeedLengthExceeded,
                InstructionError::InvalidSeeds,
                InstructionError::InvalidRealloc,
                InstructionError::ComputationalBudgetExceeded,
                InstructionError::PrivilegeEscalation,
                InstructionError::ProgramEnvironmentSetupFailure,
                InstructionError::ProgramFailedToComplete,
                InstructionError::ProgramFailedToCompile,
                InstructionError::Immutable,
                InstructionError::IncorrectAuthority,
                InstructionError::BorshIoError,
                InstructionError::AccountNotRentExempt,
                InstructionError::InvalidAccountOwner,
                InstructionError::ArithmeticOverflow,
                InstructionError::UnsupportedSysvar,
                InstructionError::IllegalOwner,
                InstructionError::MaxAccountsDataAllocationsExceeded,
                InstructionError::MaxAccountsExceeded,
                InstructionError::MaxInstructionTraceLengthExceeded,
                InstructionError::BuiltinProgramsMustConsumeComputeUnits,
            ]
        }

        declare_process_instruction!(MockBuiltinOk, 1, |_invoke_context| {
            // Always succeeds
            Ok(())
        });

        let mock_program_id = Pubkey::new_unique();

        let (bank, _bank_forks) = Bank::new_with_mockup_builtin_for_tests(
            &genesis_config,
            mock_program_id,
            MockBuiltinOk::register,
        );

        let tx = Transaction::new_signed_with_payer(
            &[Instruction::new_with_bincode(
                mock_program_id,
                &10,
                Vec::new(),
            )],
            Some(&mint_keypair.pubkey()),
            &[&mint_keypair],
            bank.last_blockhash(),
        );

        let entry = next_entry(&bank.last_blockhash(), 1, vec![tx]);
        let result = process_entries_for_tests_without_scheduler(&bank, vec![entry]);
        bank.freeze();
        let ok_bank_details = SlotDetails::new_from_bank(&bank, true).unwrap();
        assert!(result.is_ok());

        declare_process_instruction!(MockBuiltinErr, 1, |invoke_context| {
            let instruction_errors = get_instruction_errors();

            let instruction_context = invoke_context
                .transaction_context
                .get_current_instruction_context()
                .expect("Failed to get instruction context");
            let err = instruction_context
                .get_instruction_data()
                .first()
                .expect("Failed to get instruction data");
            Err(instruction_errors
                .get(*err as usize)
                .expect("Invalid error index")
                .clone())
        });

        // Store details to compare against subsequent iterations
        let mut err_bank_details = None;

        (0..get_instruction_errors().len()).for_each(|err| {
            let (bank, _bank_forks) = Bank::new_with_mockup_builtin_for_tests(
                &genesis_config,
                mock_program_id,
                MockBuiltinErr::register,
            );

            let tx = Transaction::new_signed_with_payer(
                &[Instruction::new_with_bincode(
                    mock_program_id,
                    &(err as u8),
                    Vec::new(),
                )],
                Some(&mint_keypair.pubkey()),
                &[&mint_keypair],
                bank.last_blockhash(),
            );

            let entry = next_entry(&bank.last_blockhash(), 1, vec![tx]);
            let bank = Arc::new(bank);
            let result = process_entries_for_tests_without_scheduler(&bank, vec![entry]);
            assert!(result.is_ok()); // No failing transaction error - only instruction errors
            bank.freeze();
            let bank_details = SlotDetails::new_from_bank(&bank, true).unwrap();

            // Transaction success/failure should not affect block hash ...
            assert_eq!(
                ok_bank_details
                    .bank_hash_components
                    .as_ref()
                    .unwrap()
                    .last_blockhash,
                bank_details
                    .bank_hash_components
                    .as_ref()
                    .unwrap()
                    .last_blockhash
            );
            // Though bankhash is not affected, bank_details should be different.
            assert_ne!(ok_bank_details, bank_details);
            // Different types of transaction failure should not affect bank hash
            if let Some(prev_bank_details) = &err_bank_details {
                assert_eq!(
                    *prev_bank_details,
                    bank_details,
                    "bank hash mismatched for tx error: {:?}",
                    get_instruction_errors()[err]
                );
            } else {
                err_bank_details = Some(bank_details);
            }
        });
    }

    #[test]
    fn test_process_entries_2nd_entry_collision_with_self_and_error() {
        agave_logger::setup();

        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1000);
        let bank = Bank::new_for_tests(&genesis_config);
        let (bank, _bank_forks) = bank.wrap_with_bank_forks_for_tests();
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();
        let keypair3 = Keypair::new();

        // fund: put some money in each of 1 and 2
        assert_matches!(bank.transfer(5, &mint_keypair, &keypair1.pubkey()), Ok(_));
        assert_matches!(bank.transfer(4, &mint_keypair, &keypair2.pubkey()), Ok(_));

        // 3 entries: first has a transfer, 2nd has a conflict with 1st, 3rd has a conflict with itself
        let entry_1_to_mint = next_entry(
            &bank.last_blockhash(),
            1,
            vec![system_transaction::transfer(
                &keypair1,
                &mint_keypair.pubkey(),
                1,
                bank.last_blockhash(),
            )],
        );
        // should now be:
        // keypair1=4
        // keypair2=4
        // keypair3=0

        let entry_2_to_3_and_1_to_mint = next_entry(
            &entry_1_to_mint.hash,
            1,
            vec![
                system_transaction::transfer(
                    &keypair2,
                    &keypair3.pubkey(),
                    2,
                    bank.last_blockhash(),
                ), // should be fine
                system_transaction::transfer(
                    &keypair1,
                    &mint_keypair.pubkey(),
                    2,
                    bank.last_blockhash(),
                ), // will collide with preceding entry
            ],
        );
        // should now be:
        // keypair1=2
        // keypair2=2
        // keypair3=2

        let entry_conflict_itself = next_entry(
            &entry_2_to_3_and_1_to_mint.hash,
            1,
            vec![
                system_transaction::transfer(
                    &keypair1,
                    &keypair3.pubkey(),
                    1,
                    bank.last_blockhash(),
                ),
                system_transaction::transfer(
                    &keypair1,
                    &keypair2.pubkey(),
                    1,
                    bank.last_blockhash(),
                ), // will collide with preceding transaction
            ],
        );
        // if successful, becomes:
        // keypair1=0
        // keypair2=3
        // keypair3=3

        // succeeds following simd83 locking, fails otherwise
        let result = process_entries_for_tests_without_scheduler(
            &bank,
            vec![
                entry_1_to_mint,
                entry_2_to_3_and_1_to_mint,
                entry_conflict_itself,
            ],
        );

        let balances = [
            bank.get_balance(&keypair1.pubkey()),
            bank.get_balance(&keypair2.pubkey()),
            bank.get_balance(&keypair3.pubkey()),
        ];

        assert!(result.is_ok());
        assert_eq!(balances, [0, 3, 3]);
    }

    #[test]
    fn test_process_entry_duplicate_transaction() {
        agave_logger::setup();

        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1000);
        let bank = Bank::new_for_tests(&genesis_config);
        let (bank, _bank_forks) = bank.wrap_with_bank_forks_for_tests();
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();

        // fund: put some money in each of 1 and 2
        assert_matches!(bank.transfer(5, &mint_keypair, &keypair1.pubkey()), Ok(_));
        assert_matches!(bank.transfer(5, &mint_keypair, &keypair2.pubkey()), Ok(_));

        // one entry, two instances of the same transaction. this entry is invalid
        // without simd83: due to lock conflicts
        // with simd83: due to message hash duplication
        let entry_1_to_2_twice = next_entry(
            &bank.last_blockhash(),
            1,
            vec![
                system_transaction::transfer(
                    &keypair1,
                    &keypair2.pubkey(),
                    1,
                    bank.last_blockhash(),
                ),
                system_transaction::transfer(
                    &keypair1,
                    &keypair2.pubkey(),
                    1,
                    bank.last_blockhash(),
                ),
            ],
        );
        // should now be:
        // keypair1=5
        // keypair2=5

        // succeeds following simd83 locking, fails otherwise
        let result = process_entries_for_tests_without_scheduler(&bank, vec![entry_1_to_2_twice]);

        let balances = [
            bank.get_balance(&keypair1.pubkey()),
            bank.get_balance(&keypair2.pubkey()),
        ];

        assert_eq!(balances, [5, 5]);
        assert_eq!(result, Err(TransactionError::AlreadyProcessed));
    }

    /// X1 native ML-DSA accounts: an original and a re-signed copy (same
    /// signing payload, new randomized ML-DSA signature, different message
    /// hash) in ONE entry. Batch replay (no scheduler) fails the entry with
    /// `AlreadyProcessed` at lock time, before executing anything, exactly as
    /// for two identical transactions (`test_process_entries_2nd_entry_collision_with_self_and_error`
    /// style): the block is not accepted. The unified scheduler (production
    /// replay) also rejects it, see `unified-scheduler-pool`. Banking drops
    /// the copy from its batch (same in-batch signing-payload check), so a
    /// leader never records such an entry.
    #[test_case::test_case(44; "mldsa_44")]
    #[test_case::test_case(87; "mldsa_87")]
    fn test_process_entries_mldsa_resigned_copy_in_same_entry(level: u8) {
        use {
            agave_feature_set as feature_set,
            solana_entry::entry::next_versioned_entry,
            solana_runtime::genesis_utils::activate_feature,
            x1_mldsa_account::builder::{MlDsaAccountKeypair, resign_hedged, transfer},
        };
        agave_logger::setup();
        let key = MlDsaAccountKeypair::from_seed_with_parameter_set(level, &[33u8; 32]).unwrap();
        let destination = solana_pubkey::new_rand();
        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config(1_000_000);
        for gate in [
            feature_set::enable_tx_v1::id(),
            feature_set::enable_tx_v1_8k::id(),
            feature_set::enable_x1_tx_v1_fees::id(),
            feature_set::enable_mldsa_accounts::id(),
            feature_set::enable_mldsa_87::id(),
        ] {
            activate_feature(&mut genesis_config, gate);
        }
        genesis_config.accounts.insert(
            key.address(),
            solana_account::Account::new(10_000_000, 0, &solana_system_interface::program::id()),
        );
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        assert!(bank.mldsa_account_features().enable_mldsa_accounts);

        let tx = transfer(&key, &destination, 1_000, bank.last_blockhash()).unwrap();
        let resigned = resign_hedged(&tx, &key, [9u8; 32]);
        assert_ne!(resigned.message.hash(), tx.message.hash());
        let entry = next_versioned_entry(&bank.last_blockhash(), 1, vec![tx, resigned]);

        let result = process_entries_for_tests_without_scheduler(&bank, vec![entry]);
        assert_eq!(result, Err(TransactionError::AlreadyProcessed));
        assert_eq!(bank.get_balance(&destination), 0);
    }

    #[test]
    fn test_process_entries_2_entries_par() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();
        let keypair3 = Keypair::new();
        let keypair4 = Keypair::new();

        //load accounts
        let tx = system_transaction::transfer(
            &mint_keypair,
            &keypair1.pubkey(),
            1,
            bank.last_blockhash(),
        );
        assert_eq!(bank.process_transaction(&tx), Ok(()));
        let tx = system_transaction::transfer(
            &mint_keypair,
            &keypair2.pubkey(),
            1,
            bank.last_blockhash(),
        );
        assert_eq!(bank.process_transaction(&tx), Ok(()));

        // ensure bank can process 2 entries that do not have a common account and no tick is registered
        let blockhash = bank.last_blockhash();
        let tx =
            system_transaction::transfer(&keypair1, &keypair3.pubkey(), 1, bank.last_blockhash());
        let entry_1 = next_entry(&blockhash, 1, vec![tx]);
        let tx =
            system_transaction::transfer(&keypair2, &keypair4.pubkey(), 1, bank.last_blockhash());
        let entry_2 = next_entry(&entry_1.hash, 1, vec![tx]);
        assert_eq!(
            process_entries_for_tests_without_scheduler(&bank, vec![entry_1, entry_2]),
            Ok(())
        );
        assert_eq!(bank.get_balance(&keypair3.pubkey()), 1);
        assert_eq!(bank.get_balance(&keypair4.pubkey()), 1);
        assert_eq!(bank.last_blockhash(), blockhash);
    }

    #[test]
    fn test_process_entry_tx_random_execution_with_error() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1_000_000_000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        const NUM_TRANSFERS_PER_ENTRY: usize = 8;
        const NUM_TRANSFERS: usize = NUM_TRANSFERS_PER_ENTRY * 32;
        // large enough to scramble locks and results

        let keypairs: Vec<_> = (0..NUM_TRANSFERS * 2).map(|_| Keypair::new()).collect();

        // give everybody one lamport
        for keypair in &keypairs {
            bank.transfer(1, &mint_keypair, &keypair.pubkey())
                .expect("funding failed");
        }
        let mut hash = bank.last_blockhash();

        let present_account_key = Keypair::new();
        let present_account = AccountSharedData::new(1, 10, &Pubkey::default());
        bank.store_account(&present_account_key.pubkey(), &present_account);

        let entries: Vec<_> = (0..NUM_TRANSFERS)
            .step_by(NUM_TRANSFERS_PER_ENTRY)
            .map(|i| {
                let mut transactions = (0..NUM_TRANSFERS_PER_ENTRY)
                    .map(|j| {
                        system_transaction::transfer(
                            &keypairs[i + j],
                            &keypairs[i + j + NUM_TRANSFERS].pubkey(),
                            1,
                            bank.last_blockhash(),
                        )
                    })
                    .collect::<Vec<_>>();

                transactions.push(system_transaction::create_account(
                    &mint_keypair,
                    &present_account_key, // puts a TX error in results
                    bank.last_blockhash(),
                    1,
                    0,
                    &solana_pubkey::new_rand(),
                ));

                next_entry_mut(&mut hash, 0, transactions)
            })
            .collect();
        assert_eq!(
            process_entries_for_tests_without_scheduler(&bank, entries),
            Ok(())
        );
    }

    #[test]
    fn test_process_entry_tx_random_execution_no_error() {
        // entropy multiplier should be big enough to provide sufficient entropy
        // but small enough to not take too much time while executing the test.
        let entropy_multiplier: usize = 25;
        let initial_lamports = 100;

        // number of accounts need to be in multiple of 4 for correct
        // execution of the test.
        let num_accounts = entropy_multiplier * 4;
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config((num_accounts + 1) as u64 * initial_lamports);

        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        let mut keypairs: Vec<Keypair> = vec![];

        for _ in 0..num_accounts {
            let keypair = Keypair::new();
            let create_account_tx = system_transaction::transfer(
                &mint_keypair,
                &keypair.pubkey(),
                0,
                bank.last_blockhash(),
            );
            assert_eq!(bank.process_transaction(&create_account_tx), Ok(()));
            assert_matches!(
                bank.transfer(initial_lamports, &mint_keypair, &keypair.pubkey()),
                Ok(_)
            );
            keypairs.push(keypair);
        }

        let mut tx_vector: Vec<Transaction> = vec![];

        for i in (0..num_accounts).step_by(4) {
            tx_vector.append(&mut vec![
                system_transaction::transfer(
                    &keypairs[i + 1],
                    &keypairs[i].pubkey(),
                    initial_lamports,
                    bank.last_blockhash(),
                ),
                system_transaction::transfer(
                    &keypairs[i + 3],
                    &keypairs[i + 2].pubkey(),
                    initial_lamports,
                    bank.last_blockhash(),
                ),
            ]);
        }

        // Transfer lamports to each other
        let entry = next_entry(&bank.last_blockhash(), 1, tx_vector);
        assert_eq!(
            process_entries_for_tests_without_scheduler(&bank, vec![entry]),
            Ok(())
        );
        bank.squash();

        // Even number keypair should have balance of 2 * initial_lamports and
        // odd number keypair should have balance of 0, which proves
        // that even in case of random order of execution, overall state remains
        // consistent.
        for (i, keypair) in keypairs.iter().enumerate() {
            if i % 2 == 0 {
                assert_eq!(bank.get_balance(&keypair.pubkey()), 2 * initial_lamports);
            } else {
                assert_eq!(bank.get_balance(&keypair.pubkey()), 0);
            }
        }
    }

    #[test]
    fn test_process_entries_2_entries_tick() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();
        let keypair3 = Keypair::new();
        let keypair4 = Keypair::new();

        //load accounts
        let tx = system_transaction::transfer(
            &mint_keypair,
            &keypair1.pubkey(),
            1,
            bank.last_blockhash(),
        );
        assert_eq!(bank.process_transaction(&tx), Ok(()));
        let tx = system_transaction::transfer(
            &mint_keypair,
            &keypair2.pubkey(),
            1,
            bank.last_blockhash(),
        );
        assert_eq!(bank.process_transaction(&tx), Ok(()));

        let blockhash = bank.last_blockhash();
        while blockhash == bank.last_blockhash() {
            bank.register_default_tick_for_test();
        }

        // ensure bank can process 2 entries that do not have a common account and tick is registered
        let tx = system_transaction::transfer(&keypair2, &keypair3.pubkey(), 1, blockhash);
        let entry_1 = next_entry(&blockhash, 1, vec![tx]);
        let tick = next_entry(&entry_1.hash, 1, vec![]);
        let tx =
            system_transaction::transfer(&keypair1, &keypair4.pubkey(), 1, bank.last_blockhash());
        let entry_2 = next_entry(&tick.hash, 1, vec![tx]);
        assert_eq!(
            process_entries_for_tests_without_scheduler(
                &bank,
                vec![entry_1, tick, entry_2.clone()],
            ),
            Ok(())
        );
        assert_eq!(bank.get_balance(&keypair3.pubkey()), 1);
        assert_eq!(bank.get_balance(&keypair4.pubkey()), 1);

        // ensure that an error is returned for an empty account (keypair2)
        let tx =
            system_transaction::transfer(&keypair2, &keypair3.pubkey(), 1, bank.last_blockhash());
        let entry_3 = next_entry(&entry_2.hash, 1, vec![tx]);
        assert_eq!(
            process_entries_for_tests_without_scheduler(&bank, vec![entry_3]),
            Err(TransactionError::AccountNotFound)
        );
    }

    #[test]
    fn test_update_transaction_statuses() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(11_000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        // Make sure instruction errors still update the signature cache
        let pubkey = solana_pubkey::new_rand();
        bank.transfer(1_000, &mint_keypair, &pubkey).unwrap();
        assert_eq!(bank.transaction_count(), 1);
        assert_eq!(bank.get_balance(&pubkey), 1_000);
        assert_eq!(
            bank.transfer(10_001, &mint_keypair, &pubkey),
            Err(TransactionError::InstructionError(
                0,
                SystemError::ResultWithNegativeLamports.into(),
            ))
        );
        assert_eq!(
            bank.transfer(10_001, &mint_keypair, &pubkey),
            Err(TransactionError::AlreadyProcessed)
        );

        // Make sure fees-only transactions still update the signature cache
        let missing_program_id = Pubkey::new_unique();
        let tx = Transaction::new_signed_with_payer(
            &[Instruction::new_with_bincode(
                missing_program_id,
                &10,
                Vec::new(),
            )],
            Some(&mint_keypair.pubkey()),
            &[&mint_keypair],
            bank.last_blockhash(),
        );
        // First process attempt will fail but still update status cache
        assert_eq!(
            bank.process_transaction(&tx),
            Err(TransactionError::ProgramAccountNotFound)
        );
        // Second attempt will be rejected since tx was already in status cache
        assert_eq!(
            bank.process_transaction(&tx),
            Err(TransactionError::AlreadyProcessed)
        );

        // Make sure other errors don't update the signature cache
        let tx = system_transaction::transfer(&mint_keypair, &pubkey, 1000, Hash::default());
        let signature = tx.signatures[0];

        // Should fail with blockhash not found
        assert_eq!(
            bank.process_transaction(&tx).map(|_| signature),
            Err(TransactionError::BlockhashNotFound)
        );

        // Should fail again with blockhash not found
        assert_eq!(
            bank.process_transaction(&tx).map(|_| signature),
            Err(TransactionError::BlockhashNotFound)
        );
    }

    #[test]
    fn test_update_transaction_statuses_fail() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(11_000);
        let bank = Bank::new_for_tests(&genesis_config);
        let (bank, _bank_forks) = bank.wrap_with_bank_forks_for_tests();
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();
        let success_tx = system_transaction::transfer(
            &mint_keypair,
            &keypair1.pubkey(),
            1,
            bank.last_blockhash(),
        );
        let test_tx = system_transaction::transfer(
            &mint_keypair,
            &keypair2.pubkey(),
            2,
            bank.last_blockhash(),
        );

        let entry_1_to_mint = next_entry(
            &bank.last_blockhash(),
            1,
            vec![
                success_tx,
                test_tx.clone(), // will collide
            ],
        );

        assert_eq!(
            process_entries_for_tests_without_scheduler(&bank, vec![entry_1_to_mint]),
            Ok(())
        );

        assert_eq!(
            bank.process_transaction(&test_tx),
            Err(TransactionError::AlreadyProcessed)
        );
    }

    #[test]
    fn test_halt_at_slot_starting_snapshot_root() {
        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(123);

        // Create roots at slots 0, 1
        let forks = tr(0) / tr(1);
        let ledger_path = get_tmp_ledger_path_auto_delete!();
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        blockstore.add_tree(
            forks,
            false,
            true,
            genesis_config.ticks_per_slot,
            genesis_config.hash(),
        );
        blockstore.set_roots([0, 1].iter()).unwrap();

        // Specify halting at slot 0
        let opts = ProcessOptions {
            run_verification: true,
            halt_at_slot: Some(0),
            ..ProcessOptions::default()
        };
        let (bank_forks, ..) = test_process_blockstore(&genesis_config, &blockstore, &opts);
        let bank_forks = bank_forks.read().unwrap();

        // Should be able to fetch slot 0 because we specified halting at slot 0, even
        // if there is a greater root at slot 1.
        assert!(bank_forks.get(0).is_some());
    }

    #[test]
    fn test_process_blockstore_from_root() {
        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config(123);

        let ticks_per_slot = 1;
        genesis_config.ticks_per_slot = ticks_per_slot;
        let (ledger_path, blockhash) = create_new_tmp_ledger_auto_delete!(&genesis_config);
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();

        /*
          Build a blockstore in the ledger with the following fork structure:

               slot 0 (all ticks)
                 |
               slot 1 (all ticks)
                 |
               slot 2 (all ticks)
                 |
               slot 3 (all ticks) -> root
                 |
               slot 4 (all ticks)
                 |
               slot 5 (all ticks) -> root
                 |
               slot 6 (all ticks)
        */

        let mut last_hash = blockhash;
        for i in 0..6 {
            last_hash =
                fill_blockstore_slot_with_ticks(&blockstore, ticks_per_slot, i + 1, i, last_hash);
        }
        blockstore.set_roots([3, 5].iter()).unwrap();

        // Set up bank1
        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis_config));
        let bank0 = bank_forks.read().unwrap().get_with_scheduler(0).unwrap();
        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };
        let replay_tx_thread_pool = create_thread_pool(1);
        process_bank_0(
            &bank0,
            &blockstore,
            &replay_tx_thread_pool,
            &opts,
            None,
            None,
            &MigrationStatus::default(),
        )
        .unwrap();
        let bank0_last_blockhash = bank0.last_blockhash();
        let bank1_child =
            Bank::new_from_parent(bank0.clone_without_scheduler(), SlotLeader::default(), 1);
        let bank1 = bank_forks.write().unwrap().insert(bank1_child);
        confirm_full_slot(
            &blockstore,
            &bank1,
            &replay_tx_thread_pool,
            &opts,
            &mut ConfirmationProgress::new(bank0_last_blockhash),
            None,
            None,
            None,
            &mut ExecuteTimings::default(),
            &MigrationStatus::default(),
        )
        .unwrap();
        bank_forks.write().unwrap().set_root(1, None, None);

        let leader_schedule_cache = LeaderScheduleCache::new_from_bank(&bank1);

        // Test process_blockstore_from_root() from slot 1 onwards
        process_blockstore_from_root(
            &blockstore,
            &bank_forks,
            &leader_schedule_cache,
            &opts,
            None,
            None,
            None, // snapshot_controller
        )
        .unwrap();

        let bank_forks = bank_forks.read().unwrap();

        assert_eq!(frozen_bank_slots(&bank_forks), vec![5, 6]);
        assert_eq!(bank_forks.working_bank().slot(), 6);
        assert_eq!(bank_forks.root(), 5);

        // Verify the parents of the head of the fork
        assert_eq!(
            &bank_forks[6]
                .parents()
                .iter()
                .map(|bank| bank.slot())
                .collect::<Vec<_>>(),
            &[5]
        );

        // Check that bank forks has the correct banks
        verify_fork_infos(&bank_forks);
    }

    #[test]
    #[ignore]
    fn test_process_entries_stress() {
        // this test throws lots of rayon threads at process_entries()
        //  finds bugs in very low-layer stuff
        agave_logger::setup();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1_000_000_000);
        let bank = Bank::new_for_tests(&genesis_config);
        let (mut bank, _bank_forks) = bank.wrap_with_bank_forks_for_tests();

        const NUM_TRANSFERS_PER_ENTRY: usize = 8;
        const NUM_TRANSFERS: usize = NUM_TRANSFERS_PER_ENTRY * 32;

        let keypairs: Vec<_> = (0..NUM_TRANSFERS * 2).map(|_| Keypair::new()).collect();

        // give everybody one lamport
        for keypair in &keypairs {
            bank.transfer(1, &mint_keypair, &keypair.pubkey())
                .expect("funding failed");
        }

        let present_account_key = Keypair::new();
        let present_account = AccountSharedData::new(1, 10, &Pubkey::default());
        bank.store_account(&present_account_key.pubkey(), &present_account);

        let mut i = 0;
        let mut hash = bank.last_blockhash();
        let mut root: Option<Arc<Bank>> = None;
        loop {
            let entries: Vec<_> = (0..NUM_TRANSFERS)
                .step_by(NUM_TRANSFERS_PER_ENTRY)
                .map(|i| {
                    next_entry_mut(&mut hash, 0, {
                        let mut transactions = (i..i + NUM_TRANSFERS_PER_ENTRY)
                            .map(|i| {
                                system_transaction::transfer(
                                    &keypairs[i],
                                    &keypairs[i + NUM_TRANSFERS].pubkey(),
                                    1,
                                    bank.last_blockhash(),
                                )
                            })
                            .collect::<Vec<_>>();

                        transactions.push(system_transaction::create_account(
                            &mint_keypair,
                            &present_account_key, // puts a TX error in results
                            bank.last_blockhash(),
                            100,
                            100,
                            &solana_pubkey::new_rand(),
                        ));
                        transactions
                    })
                })
                .collect();
            info!("paying iteration {i}");
            process_entries_for_tests_without_scheduler(&bank, entries).expect("paying failed");

            let entries: Vec<_> = (0..NUM_TRANSFERS)
                .step_by(NUM_TRANSFERS_PER_ENTRY)
                .map(|i| {
                    next_entry_mut(
                        &mut hash,
                        0,
                        (i..i + NUM_TRANSFERS_PER_ENTRY)
                            .map(|i| {
                                system_transaction::transfer(
                                    &keypairs[i + NUM_TRANSFERS],
                                    &keypairs[i].pubkey(),
                                    1,
                                    bank.last_blockhash(),
                                )
                            })
                            .collect::<Vec<_>>(),
                    )
                })
                .collect();

            info!("refunding iteration {i}");
            process_entries_for_tests_without_scheduler(&bank, entries).expect("refunding failed");

            // advance to next block
            process_entries_for_tests_without_scheduler(
                &bank,
                (0..bank.ticks_per_slot())
                    .map(|_| next_entry_mut(&mut hash, 1, vec![]))
                    .collect::<Vec<_>>(),
            )
            .expect("process ticks failed");

            if i % 16 == 0 {
                if let Some(old_root) = root {
                    old_root.squash();
                }
                root = Some(bank.clone());
            }
            i += 1;

            let slot = bank.slot() + rng().random_range(1..3);
            bank = Arc::new(Bank::new_from_parent(bank, SlotLeader::default(), slot));
        }
    }

    fn get_epoch_schedule(genesis_config: &GenesisConfig) -> EpochSchedule {
        let bank = Bank::new_for_tests(genesis_config);
        bank.epoch_schedule().clone()
    }

    fn frozen_bank_slots(bank_forks: &BankForks) -> Vec<Slot> {
        let mut slots: Vec<_> = bank_forks
            .frozen_banks()
            .map(|(slot, _bank)| slot)
            .collect();
        slots.sort_unstable();
        slots
    }

    // Check that `bank_forks` contains all the ancestors and banks for each fork identified in
    // `bank_forks_info`
    fn verify_fork_infos(bank_forks: &BankForks) {
        for slot in frozen_bank_slots(bank_forks) {
            let head_bank = &bank_forks[slot];
            let mut parents = head_bank.parents();
            parents.push(head_bank.clone());

            // Ensure the tip of each fork and all its parents are in the given bank_forks
            for parent in parents {
                let parent_bank = &bank_forks[parent.slot()];
                assert_eq!(parent_bank.slot(), parent.slot());
                assert!(parent_bank.is_frozen());
            }
        }
    }

    #[test]
    fn test_get_first_error() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(1_000_000_000);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        let present_account_key = Keypair::new();
        let present_account = AccountSharedData::new(1, 10, &Pubkey::default());
        bank.store_account(&present_account_key.pubkey(), &present_account);

        let keypair = Keypair::new();

        // Create array of two transactions which throw different errors
        let account_not_found_tx = system_transaction::transfer(
            &keypair,
            &solana_pubkey::new_rand(),
            42,
            bank.last_blockhash(),
        );
        let account_not_found_sig = account_not_found_tx.signatures[0];
        let invalid_blockhash_tx = system_transaction::transfer(
            &mint_keypair,
            &solana_pubkey::new_rand(),
            42,
            Hash::default(),
        );
        let txs = vec![account_not_found_tx, invalid_blockhash_tx];
        let batch = bank.prepare_batch_for_tests(txs);
        let (commit_results, _) = batch.bank().load_execute_and_commit_transactions(
            &batch,
            ExecutionRecordingConfig::new_single_setting(false),
            &mut ExecuteTimings::default(),
            None,
        );
        let (err, signature) = do_get_first_error(&batch, &commit_results).unwrap();
        assert_eq!(err.unwrap_err(), TransactionError::AccountNotFound);
        assert_eq!(signature, account_not_found_sig);
    }

    #[test]
    fn test_replay_vote_sender() {
        let validator_keypairs: Vec<_> =
            (0..10).map(|_| ValidatorVoteKeypairs::new_rand()).collect();
        let GenesisConfigInfo {
            genesis_config,
            voting_keypair: _,
            ..
        } = create_genesis_config_with_vote_accounts(
            1_000_000_000,
            &validator_keypairs,
            vec![100; validator_keypairs.len()],
        );
        let (bank0, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        bank0.freeze();

        let bank1_child = Bank::new_from_parent(bank0.clone(), SlotLeader::new_unique(), 1);
        let bank1 = bank_forks
            .write()
            .unwrap()
            .insert(bank1_child)
            .clone_without_scheduler();

        // The new blockhash is going to be the hash of the last tick in the block
        let bank_1_blockhash = bank1.last_blockhash();

        // Create an transaction that references the new blockhash, should still
        // be able to find the blockhash if we process transactions all in the same
        // batch
        let mut expected_successful_voter_pubkeys = BTreeSet::new();
        let vote_txs: Vec<_> = validator_keypairs
            .iter()
            .enumerate()
            .map(|(i, validator_keypairs)| {
                let tower_sync = TowerSync::new_from_slots(vec![0], bank0.hash(), None);
                if i % 3 == 0 {
                    // These votes are correct
                    expected_successful_voter_pubkeys
                        .insert(validator_keypairs.vote_keypair.pubkey());
                    vote_transaction::new_tower_sync_transaction(
                        tower_sync,
                        bank_1_blockhash,
                        &validator_keypairs.node_keypair,
                        &validator_keypairs.vote_keypair,
                        &validator_keypairs.vote_keypair,
                        None,
                    )
                } else if i % 3 == 1 {
                    // These have the wrong authorized voter
                    vote_transaction::new_tower_sync_transaction(
                        tower_sync,
                        bank_1_blockhash,
                        &validator_keypairs.node_keypair,
                        &validator_keypairs.vote_keypair,
                        &Keypair::new(),
                        None,
                    )
                } else {
                    // These have an invalid vote for non-existent bank 2
                    vote_transaction::new_tower_sync_transaction(
                        TowerSync::from(vec![(bank1.slot() + 1, 1)]),
                        bank_1_blockhash,
                        &validator_keypairs.node_keypair,
                        &validator_keypairs.vote_keypair,
                        &validator_keypairs.vote_keypair,
                        None,
                    )
                }
            })
            .collect();
        let entry = next_entry(&bank_1_blockhash, 1, vote_txs);
        let (replay_vote_sender, replay_vote_receiver) = crossbeam_channel::unbounded();
        let _ = process_entries_for_tests(
            &BankWithScheduler::new_without_scheduler(bank1),
            vec![entry],
            None,
            Some(&replay_vote_sender),
        );
        let successes: BTreeSet<Pubkey> = replay_vote_receiver
            .try_iter()
            .filter_map(|replay_vote| match replay_vote {
                ReplayVoteMessage::VerifiedExecuted((vote_pubkey, ..))
                | ReplayVoteMessage::Executed {
                    parsed_vote: (vote_pubkey, ..),
                    ..
                } => Some(vote_pubkey),
                ReplayVoteMessage::Verified { .. }
                | ReplayVoteMessage::InvalidBank { .. }
                | ReplayVoteMessage::BankComplete { .. } => None,
            })
            .collect();
        assert_eq!(successes, expected_successful_voter_pubkeys);
    }

    fn make_slot_with_vote_tx(
        blockstore: &Blockstore,
        ticks_per_slot: u64,
        tx_landed_slot: Slot,
        parent_slot: Slot,
        parent_blockhash: &Hash,
        vote_tx: Transaction,
        slot_leader_keypair: &Arc<Keypair>,
    ) {
        // Add votes to `last_slot` so that `root` will be confirmed
        let vote_entry = next_entry(parent_blockhash, 1, vec![vote_tx]);
        let mut entries = create_ticks(ticks_per_slot, 0, vote_entry.hash);
        entries.insert(0, vote_entry);
        blockstore
            .write_entries(
                tx_landed_slot,
                0,
                0,
                ticks_per_slot,
                Some(parent_slot),
                true,
                slot_leader_keypair,
                entries,
                0,
            )
            .unwrap();
    }

    fn run_test_process_blockstore_with_supermajority_root(
        blockstore_root: Option<Slot>,
        blockstore_access_type: AccessType,
    ) {
        agave_logger::setup();
        /*
            Build fork structure:
                 slot 0
                   |
                 slot 1 <- (blockstore root)
                 /    \
            slot 2    |
               |      |
            slot 4    |
                    slot 5
                      |
                `expected_root_slot`
                     /    \
                  ...    minor fork
                  /
            `last_slot`
                 |
            `really_last_slot`
        */
        let starting_fork_slot = 5;
        let mut main_fork = tr(starting_fork_slot);
        let mut main_fork_ref = main_fork.root_mut().get_mut();

        // Make enough slots to make a root slot > blockstore_root
        let expected_root_slot = starting_fork_slot + blockstore_root.unwrap_or(0);
        let really_expected_root_slot = expected_root_slot + 1;
        let last_main_fork_slot = expected_root_slot + MAX_LOCKOUT_HISTORY as u64 + 1;
        let really_last_main_fork_slot = last_main_fork_slot + 1;

        // Make `minor_fork`
        let last_minor_fork_slot = really_last_main_fork_slot + 1;
        let minor_fork = tr(last_minor_fork_slot);

        // Make 'main_fork`
        for slot in starting_fork_slot + 1..last_main_fork_slot {
            if slot - 1 == expected_root_slot {
                main_fork_ref.push_front(minor_fork.clone());
            }
            main_fork_ref.push_front(tr(slot));
            main_fork_ref = main_fork_ref.front_mut().unwrap().get_mut();
        }
        let forks = tr(0) / (tr(1) / (tr(2) / (tr(4))) / main_fork);
        let validator_keypairs = ValidatorVoteKeypairs::new_rand();
        let GenesisConfigInfo { genesis_config, .. } =
            genesis_utils::create_genesis_config_with_vote_accounts(
                10_000,
                &[&validator_keypairs],
                vec![100],
            );
        let ticks_per_slot = genesis_config.ticks_per_slot();
        let ledger_path = get_tmp_ledger_path_auto_delete!();
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        blockstore.add_tree(forks, false, true, ticks_per_slot, genesis_config.hash());

        if let Some(blockstore_root) = blockstore_root {
            blockstore
                .set_roots(std::iter::once(&blockstore_root))
                .unwrap();
        }

        let opts = ProcessOptions {
            run_verification: true,
            ..ProcessOptions::default()
        };

        let (bank_forks, ..) = test_process_blockstore_with_custom_options(
            &genesis_config,
            &blockstore,
            &opts,
            blockstore_access_type.clone(),
        );
        let bank_forks = bank_forks.read().unwrap();

        // prepare to add votes
        let last_vote_bank_hash = bank_forks.get(last_main_fork_slot - 1).unwrap().hash();
        let last_vote_blockhash = bank_forks
            .get(last_main_fork_slot - 1)
            .unwrap()
            .last_blockhash();
        let tower_sync = TowerSync::new_from_slot(last_main_fork_slot - 1, last_vote_bank_hash);
        let vote_tx = vote_transaction::new_tower_sync_transaction(
            tower_sync,
            last_vote_blockhash,
            &validator_keypairs.node_keypair,
            &validator_keypairs.vote_keypair,
            &validator_keypairs.vote_keypair,
            None,
        );

        // Add votes to `last_slot` so that `root` will be confirmed
        let leader_keypair = Arc::new(validator_keypairs.node_keypair);
        make_slot_with_vote_tx(
            &blockstore,
            ticks_per_slot,
            last_main_fork_slot,
            last_main_fork_slot - 1,
            &last_vote_blockhash,
            vote_tx,
            &leader_keypair,
        );

        let (bank_forks, ..) = test_process_blockstore_with_custom_options(
            &genesis_config,
            &blockstore,
            &opts,
            blockstore_access_type.clone(),
        );
        let bank_forks = bank_forks.read().unwrap();

        assert_eq!(bank_forks.root(), expected_root_slot);
        assert_eq!(
            bank_forks.frozen_banks().count() as u64,
            last_minor_fork_slot - really_expected_root_slot + 1
        );

        // Minor fork at `last_main_fork_slot + 1` was above the `expected_root_slot`
        // so should not have been purged
        //
        // Fork at slot 2 was purged because it was below the `expected_root_slot`
        for slot in 0..=last_minor_fork_slot {
            // this slot will be created below
            if slot == really_last_main_fork_slot {
                continue;
            }
            if slot >= expected_root_slot {
                let bank = bank_forks.get(slot).unwrap();
                assert_eq!(bank.slot(), slot);
                assert!(bank.is_frozen());
            } else {
                assert!(bank_forks.get(slot).is_none());
            }
        }

        // really prepare to add votes
        let last_vote_bank_hash = bank_forks.get(last_main_fork_slot).unwrap().hash();
        let last_vote_blockhash = bank_forks
            .get(last_main_fork_slot)
            .unwrap()
            .last_blockhash();
        let tower_sync = TowerSync::new_from_slot(last_main_fork_slot, last_vote_bank_hash);
        let vote_tx = vote_transaction::new_tower_sync_transaction(
            tower_sync,
            last_vote_blockhash,
            &leader_keypair,
            &validator_keypairs.vote_keypair,
            &validator_keypairs.vote_keypair,
            None,
        );

        // Add votes to `really_last_slot` so that `root` will be confirmed again
        make_slot_with_vote_tx(
            &blockstore,
            ticks_per_slot,
            really_last_main_fork_slot,
            last_main_fork_slot,
            &last_vote_blockhash,
            vote_tx,
            &leader_keypair,
        );

        let (bank_forks, ..) = test_process_blockstore_with_custom_options(
            &genesis_config,
            &blockstore,
            &opts,
            blockstore_access_type,
        );
        let bank_forks = bank_forks.read().unwrap();

        assert_eq!(bank_forks.root(), really_expected_root_slot);
    }

    #[test]
    fn test_process_blockstore_with_supermajority_root_without_blockstore_root() {
        run_test_process_blockstore_with_supermajority_root(None, AccessType::Primary);
    }

    #[test]
    fn test_process_blockstore_with_supermajority_root_without_blockstore_root_readonly_access() {
        run_test_process_blockstore_with_supermajority_root(None, AccessType::ReadOnly);
    }

    #[test]
    fn test_process_blockstore_with_supermajority_root_with_blockstore_root() {
        run_test_process_blockstore_with_supermajority_root(Some(1), AccessType::Primary)
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn test_supermajority_root_from_vote_accounts() {
        let convert_to_vote_accounts = |roots_stakes: Vec<(Slot, u64)>| -> VoteAccountsHashMap {
            roots_stakes
                .into_iter()
                .map(|(root, stake)| {
                    let mut vote_state = VoteStateV4::default();
                    vote_state.root_slot = Some(root);
                    let mut vote_account = AccountSharedData::new(
                        1,
                        VoteStateV4::size_of(),
                        &solana_vote_program::id(),
                    );
                    let versioned = VoteStateVersions::new_v4(vote_state);
                    VoteStateV4::serialize(&versioned, vote_account.data_as_mut_slice()).unwrap();
                    (
                        solana_pubkey::new_rand(),
                        (stake, VoteAccount::try_from(vote_account).unwrap()),
                    )
                })
                .collect()
        };

        let total_stake = 10;

        // Supermajority root should be None
        assert!(supermajority_root_from_vote_accounts(total_stake, &HashMap::default()).is_none());

        // Supermajority root should be None
        let roots_stakes = vec![(8, 1), (3, 1), (4, 1), (8, 1)];
        let accounts = convert_to_vote_accounts(roots_stakes);
        assert!(supermajority_root_from_vote_accounts(total_stake, &accounts).is_none());

        // Supermajority root should be 4, has 7/10 of the stake
        let roots_stakes = vec![(8, 1), (3, 1), (4, 1), (8, 5)];
        let accounts = convert_to_vote_accounts(roots_stakes);
        assert_eq!(
            supermajority_root_from_vote_accounts(total_stake, &accounts).unwrap(),
            4
        );

        // Supermajority root should be 8, it has 7/10 of the stake
        let roots_stakes = vec![(8, 1), (3, 1), (4, 1), (8, 6)];
        let accounts = convert_to_vote_accounts(roots_stakes);
        assert_eq!(
            supermajority_root_from_vote_accounts(total_stake, &accounts).unwrap(),
            8
        );
    }

    fn confirm_slot_entries_for_tests(
        bank: &Arc<Bank>,
        slot_entries: Vec<Entry>,
        slot_full: bool,
        prev_entry_hash: Hash,
    ) -> result::Result<(), BlockstoreProcessorError> {
        let replay_tx_thread_pool = create_thread_pool(1);
        let mut progress = ConfirmationProgress::new(prev_entry_hash);
        confirm_slot_entries(
            &BankWithScheduler::new_without_scheduler(bank.clone()),
            &replay_tx_thread_pool,
            (slot_entries, 0, slot_full),
            &mut ConfirmationTiming::default(),
            &mut progress,
            false,
            None,
            None,
            None,
            None,
            None,
            &MigrationStatus::default(),
        )?;
        progress.wait_for_all_verification_results(&mut 0, &mut 0)
    }

    fn create_test_transactions(
        mint_keypair: &Keypair,
        genesis_hash: &Hash,
    ) -> Vec<RuntimeTransaction<SanitizedTransaction>> {
        let pubkey = solana_pubkey::new_rand();
        let keypair2 = Keypair::new();
        let pubkey2 = solana_pubkey::new_rand();
        let keypair3 = Keypair::new();
        let pubkey3 = solana_pubkey::new_rand();

        vec![
            RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
                mint_keypair,
                &pubkey,
                1,
                *genesis_hash,
            )),
            RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
                &keypair2,
                &pubkey2,
                1,
                *genesis_hash,
            )),
            RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
                &keypair3,
                &pubkey3,
                1,
                *genesis_hash,
            )),
        ]
    }

    #[test]
    fn test_confirm_slot_entries_progress_num_txs_indexes() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(100 * LAMPORTS_PER_SOL);
        let genesis_hash = genesis_config.hash();
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let bank = BankWithScheduler::new_without_scheduler(bank);
        let replay_tx_thread_pool = create_thread_pool(1);
        let mut timing = ConfirmationTiming::default();
        let mut progress = ConfirmationProgress::new(genesis_hash);
        let amount = genesis_config.rent.minimum_balance(0);
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();
        let keypair3 = Keypair::new();
        let keypair4 = Keypair::new();
        bank.transfer(LAMPORTS_PER_SOL, &mint_keypair, &keypair1.pubkey())
            .unwrap();
        bank.transfer(LAMPORTS_PER_SOL, &mint_keypair, &keypair2.pubkey())
            .unwrap();

        let (transaction_status_sender, transaction_status_receiver) =
            crossbeam_channel::unbounded();
        let transaction_status_sender = TransactionStatusSender {
            sender: transaction_status_sender,
            dependency_tracker: None,
        };

        let blockhash = bank.last_blockhash();
        let tx1 = system_transaction::transfer(
            &keypair1,
            &keypair3.pubkey(),
            amount,
            bank.last_blockhash(),
        );
        let tx2 = system_transaction::transfer(
            &keypair2,
            &keypair4.pubkey(),
            amount,
            bank.last_blockhash(),
        );
        let entry = next_entry(&blockhash, 1, vec![tx1, tx2]);
        let new_hash = entry.hash;

        confirm_slot_entries(
            &bank,
            &replay_tx_thread_pool,
            (vec![entry], 0, false),
            &mut timing,
            &mut progress,
            false,
            Some(&transaction_status_sender),
            None,
            None,
            None,
            None,
            &MigrationStatus::default(),
        )
        .unwrap();
        progress
            .wait_for_all_verification_results(&mut 0, &mut 0)
            .unwrap();
        assert_eq!(progress.num_txs, 2);
        let batch = transaction_status_receiver.recv().unwrap();
        if let TransactionStatusMessage::Batch((batch, _sequence)) = batch {
            assert_eq!(batch.transactions.len(), 2);
            assert_eq!(batch.transaction_indexes.len(), 2);
            assert_eq!(batch.transaction_indexes, [0, 1]);
        } else {
            panic!("batch should have been sent");
        }

        let tx1 = system_transaction::transfer(
            &keypair1,
            &keypair3.pubkey(),
            amount + 1,
            bank.last_blockhash(),
        );
        let tx2 = system_transaction::transfer(
            &keypair2,
            &keypair4.pubkey(),
            amount + 1,
            bank.last_blockhash(),
        );
        let tx3 = system_transaction::transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            amount,
            bank.last_blockhash(),
        );
        let entry = next_entry(&new_hash, 1, vec![tx1, tx2, tx3]);

        confirm_slot_entries(
            &bank,
            &replay_tx_thread_pool,
            (vec![entry], 0, false),
            &mut timing,
            &mut progress,
            false,
            Some(&transaction_status_sender),
            None,
            None,
            None,
            None,
            &MigrationStatus::default(),
        )
        .unwrap();
        progress
            .wait_for_all_verification_results(&mut 0, &mut 0)
            .unwrap();
        assert_eq!(progress.num_txs, 5);
        let batch = transaction_status_receiver.recv().unwrap();
        if let TransactionStatusMessage::Batch((batch, _sequnce)) = batch {
            assert_eq!(batch.transactions.len(), 3);
            assert_eq!(batch.transaction_indexes.len(), 3);
            assert_eq!(batch.transaction_indexes, [2, 3, 4]);
        } else {
            panic!("batch should have been sent");
        }
    }

    #[test]
    fn test_confirm_slot_entries_async_sigverify_fail() {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(100 * LAMPORTS_PER_SOL);
        let genesis_hash = genesis_config.hash();
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);

        let mut tx =
            system_transaction::transfer(&mint_keypair, &Pubkey::new_unique(), 1, genesis_hash);
        tx.signatures[0] = solana_signature::Signature::default();
        let entry = Entry::new(&genesis_hash, 1, vec![tx]);

        assert_matches!(
            confirm_slot_entries_for_tests(&bank, vec![entry], false, genesis_hash),
            Err(BlockstoreProcessorError::InvalidTransaction(
                TransactionError::SignatureFailure
            ))
        );
    }

    #[test]
    fn test_async_verification_progress_drop() {
        let exit_barrier = Arc::new(Barrier::new(2));
        let drop_barrier = Arc::new(Barrier::new(2));

        let pool = ThreadPoolBuilder::new()
            .num_threads(1)
            .exit_handler({
                let exit_barrier = exit_barrier.clone();
                move |_| {
                    exit_barrier.wait();
                }
            })
            .build()
            .unwrap();

        let mut progress = AsyncVerificationProgress::new();
        progress
            .spawn(&pool, &mut 0, &mut 0, {
                let drop_barrier = drop_barrier.clone();
                move || {
                    // wait for the test to drop `progress` so the channel spawn() sends results to
                    // gets disconnected
                    drop_barrier.wait();
                    AsyncVerificationResult {
                        poh_verify_elapsed: 0,
                        transaction_verify_elapsed: 0,
                        error: None,
                    }
                }
            })
            .unwrap();

        // ensure that in flight or pending tasks don't panic if AsyncVerificationProgress gets
        // dropped
        drop(progress);
        drop_barrier.wait();
        drop(pool);
        exit_barrier.wait();
    }

    fn do_test_schedule_batches_for_execution(should_succeed: bool) {
        agave_logger::setup();
        let dummy_leader_pubkey = solana_pubkey::new_rand();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(500, &dummy_leader_pubkey, 100);
        let bank = Arc::new(Bank::new_for_tests(&genesis_config));
        let context = SchedulingContext::new(bank.clone());

        let txs = create_test_transactions(&mint_keypair, &genesis_config.hash());

        let mut mocked_scheduler = MockInstalledScheduler::new();
        let seq = Arc::new(Mutex::new(mockall::Sequence::new()));
        let seq_cloned = seq.clone();
        mocked_scheduler
            .expect_context()
            .times(1)
            .in_sequence(&mut seq.lock().unwrap())
            .return_const(context);
        if should_succeed {
            mocked_scheduler
                .expect_schedule_execution()
                .times(txs.len())
                .returning(|_, _| Ok(()));
        } else {
            // mocked_scheduler isn't async; so short-circuiting behavior is quite visible in that
            // .times(1) is called instead of .times(txs.len()), not like the succeeding case
            mocked_scheduler
                .expect_schedule_execution()
                .times(1)
                .returning(|_, _| Err(SchedulerAborted));
            mocked_scheduler
                .expect_recover_error_after_abort()
                .times(1)
                .returning(|| TransactionError::InsufficientFundsForFee);
        }
        mocked_scheduler
            .expect_wait_for_termination()
            .with(mockall::predicate::eq(true))
            .times(1)
            .in_sequence(&mut seq.lock().unwrap())
            .returning(move |_| {
                let mut mocked_uninstalled_scheduler = MockUninstalledScheduler::new();
                mocked_uninstalled_scheduler
                    .expect_return_to_pool()
                    .times(1)
                    .in_sequence(&mut seq_cloned.lock().unwrap())
                    .returning(|| ());
                (
                    (Ok(()), ExecuteTimings::default()),
                    Box::new(mocked_uninstalled_scheduler),
                )
            });
        let bank = BankWithScheduler::new(bank, Some(Box::new(mocked_scheduler)));

        let locked_entry = LockedTransactionsWithIndexes {
            lock_results: bank.try_lock_accounts(&txs),
            transactions: txs,
            starting_index: 0,
        };

        let replay_tx_thread_pool = create_thread_pool(1);
        let mut batch_execution_timing = BatchExecutionTiming::default();
        let result = process_batches(
            &bank,
            &replay_tx_thread_pool,
            [locked_entry].into_iter(),
            None,
            None,
            &mut batch_execution_timing,
            None,
            None,
        );
        if should_succeed {
            assert_matches!(result, Ok(()));
        } else {
            assert_matches!(result, Err(TransactionError::InsufficientFundsForFee));
        }
    }

    #[test]
    fn test_schedule_batches_for_execution_success() {
        do_test_schedule_batches_for_execution(true);
    }

    #[test]
    fn test_schedule_batches_for_execution_failure() {
        do_test_schedule_batches_for_execution(false);
    }

    enum TxResult {
        ExecutedWithSuccess,
        ExecutedWithFailure,
        NotExecuted,
    }

    #[test_matrix(
        [TxResult::ExecutedWithSuccess, TxResult::ExecutedWithFailure, TxResult::NotExecuted],
        [Ok(None), Ok(Some(4)), Err(TransactionError::CommitCancelled)]
    )]
    fn test_execute_batch_pre_commit_callback(
        tx_result: TxResult,
        poh_result: Result<Option<usize>>,
    ) {
        agave_logger::setup();
        let dummy_leader_pubkey = solana_pubkey::new_rand();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(500, &dummy_leader_pubkey, 100);
        let bank = Bank::new_for_tests(&genesis_config);
        let (bank, _bank_forks) = bank.wrap_with_bank_forks_for_tests();
        let bank = Arc::new(bank);
        let pubkey = solana_pubkey::new_rand();
        let (tx, expected_tx_result) = match tx_result {
            TxResult::ExecutedWithSuccess => (
                RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
                    &mint_keypair,
                    &pubkey,
                    1,
                    genesis_config.hash(),
                )),
                Ok(()),
            ),
            TxResult::ExecutedWithFailure => (
                RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
                    &mint_keypair,
                    &pubkey,
                    100000000,
                    genesis_config.hash(),
                )),
                Ok(()),
            ),
            TxResult::NotExecuted => (
                RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
                    &mint_keypair,
                    &pubkey,
                    1,
                    Hash::default(),
                )),
                Err(TransactionError::BlockhashNotFound),
            ),
        };
        let mut batch = TransactionBatch::new(
            vec![Ok(()); 1],
            &bank,
            OwnedOrBorrowed::Borrowed(slice::from_ref(&tx)),
        );
        batch.set_needs_unlock(false);
        let poh_with_index = matches!(&poh_result, Ok(Some(_)));
        let batch = TransactionBatchWithIndexes {
            batch,
            transaction_indexes: vec![],
        };
        let mut timing = ExecuteTimings::default();
        let (sender, receiver) = crossbeam_channel::unbounded();

        assert_eq!(bank.transaction_count(), 0);
        assert_eq!(bank.transaction_error_count(), 0);
        let should_commit = poh_result.is_ok();
        let mut is_called = false;
        let result = execute_batch(
            &batch,
            &bank,
            Some(&TransactionStatusSender {
                sender,
                dependency_tracker: None,
            }),
            None,
            ReplayVoteSendType::VerifiedExecuted,
            &mut timing,
            None,
            None,
            Some(|processing_result: &'_ Result<_>| {
                is_called = true;
                let ok = poh_result?;
                if let Err(error) = processing_result {
                    Err(error.clone())?;
                };
                Ok(ok)
            }),
        );

        // pre_commit_callback() should always be called regardless of tx_result
        assert!(is_called);

        if should_commit {
            assert_eq!(result, expected_tx_result);
            if expected_tx_result.is_ok() {
                assert_eq!(bank.transaction_count(), 1);
                if matches!(tx_result, TxResult::ExecutedWithFailure) {
                    assert_eq!(bank.transaction_error_count(), 1);
                } else {
                    assert_eq!(bank.transaction_error_count(), 0);
                }
            } else {
                assert_eq!(bank.transaction_count(), 0);
            }
        } else {
            assert_matches!(result, Err(TransactionError::CommitCancelled));
            assert_eq!(bank.transaction_count(), 0);
        }
        if poh_with_index && expected_tx_result.is_ok() {
            assert_matches!(
                receiver.try_recv(),
                Ok(TransactionStatusMessage::Batch((TransactionStatusBatch{transaction_indexes, ..}, _sequence)))
                    if transaction_indexes == vec![4_usize]
            );
        } else if should_commit && expected_tx_result.is_ok() {
            assert_matches!(
                receiver.try_recv(),
                Ok(TransactionStatusMessage::Batch((TransactionStatusBatch{transaction_indexes, ..}, _sequence)))
                    if transaction_indexes.is_empty()
            );
        } else {
            assert_matches!(receiver.try_recv(), Err(_));
        }
    }

    #[test]
    fn test_confirm_slot_entries_with_fix() {
        const HASHES_PER_TICK: u64 = 10;
        const TICKS_PER_SLOT: u64 = 2;

        let leader = SlotLeader::new_unique();

        let GenesisConfigInfo {
            mut genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config(10_000);
        genesis_config.poh_config.hashes_per_tick = Some(HASHES_PER_TICK);
        genesis_config.ticks_per_slot = TICKS_PER_SLOT;
        let genesis_hash = genesis_config.hash();

        let (slot_0_bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let hashes_per_tick = slot_0_bank.hashes_per_tick().unwrap();
        assert_eq!(slot_0_bank.slot(), 0);
        assert_eq!(slot_0_bank.tick_height(), 0);
        assert_eq!(slot_0_bank.max_tick_height(), 2);
        assert_eq!(slot_0_bank.last_blockhash(), genesis_hash);
        assert_eq!(slot_0_bank.get_hash_age(&genesis_hash), Some(0));

        let slot_0_entries = entry::create_ticks(TICKS_PER_SLOT, hashes_per_tick, genesis_hash);
        let slot_0_hash = slot_0_entries.last().unwrap().hash;
        confirm_slot_entries_for_tests(&slot_0_bank, slot_0_entries, true, genesis_hash).unwrap();
        assert_eq!(slot_0_bank.tick_height(), slot_0_bank.max_tick_height());
        assert_eq!(slot_0_bank.last_blockhash(), slot_0_hash);
        assert_eq!(slot_0_bank.get_hash_age(&genesis_hash), Some(1));
        assert_eq!(slot_0_bank.get_hash_age(&slot_0_hash), Some(0));

        let new_bank = Bank::new_from_parent(slot_0_bank, leader, 2);
        let slot_2_bank = bank_forks
            .write()
            .unwrap()
            .insert(new_bank)
            .clone_without_scheduler();
        assert_eq!(slot_2_bank.slot(), 2);
        assert_eq!(slot_2_bank.tick_height(), 2);
        assert_eq!(slot_2_bank.max_tick_height(), 6);
        assert_eq!(slot_2_bank.last_blockhash(), slot_0_hash);

        let slot_1_entries = entry::create_ticks(TICKS_PER_SLOT, hashes_per_tick, slot_0_hash);
        let slot_1_hash = slot_1_entries.last().unwrap().hash;
        confirm_slot_entries_for_tests(&slot_2_bank, slot_1_entries, false, slot_0_hash).unwrap();
        assert_eq!(slot_2_bank.tick_height(), 4);
        assert_eq!(slot_2_bank.last_blockhash(), slot_0_hash);
        assert_eq!(slot_2_bank.get_hash_age(&genesis_hash), Some(1));
        assert_eq!(slot_2_bank.get_hash_age(&slot_0_hash), Some(0));

        struct TestCase {
            recent_blockhash: Hash,
            expected_result: result::Result<(), BlockstoreProcessorError>,
        }

        let test_cases = [
            TestCase {
                recent_blockhash: slot_1_hash,
                expected_result: Err(BlockstoreProcessorError::InvalidTransaction(
                    TransactionError::BlockhashNotFound,
                )),
            },
            TestCase {
                recent_blockhash: slot_0_hash,
                expected_result: Ok(()),
            },
        ];

        // Check that slot 2 transactions can only use hashes for completed blocks.
        for TestCase {
            recent_blockhash,
            expected_result,
        } in test_cases
        {
            let slot_2_entries = {
                let to_pubkey = Pubkey::new_unique();
                let mut prev_entry_hash = slot_1_hash;
                let mut remaining_entry_hashes = hashes_per_tick;

                let tx =
                    system_transaction::transfer(&mint_keypair, &to_pubkey, 1, recent_blockhash);
                remaining_entry_hashes = remaining_entry_hashes.checked_sub(1).unwrap();
                let mut entries = vec![next_entry_mut(&mut prev_entry_hash, 1, vec![tx])];

                entries.push(next_entry_mut(
                    &mut prev_entry_hash,
                    remaining_entry_hashes,
                    vec![],
                ));
                entries.push(next_entry_mut(
                    &mut prev_entry_hash,
                    hashes_per_tick,
                    vec![],
                ));

                entries
            };

            let slot_2_hash = slot_2_entries.last().unwrap().hash;
            let result =
                confirm_slot_entries_for_tests(&slot_2_bank, slot_2_entries, true, slot_1_hash);
            match (result, expected_result) {
                (Ok(()), Ok(())) => {
                    assert_eq!(slot_2_bank.tick_height(), slot_2_bank.max_tick_height());
                    assert_eq!(slot_2_bank.last_blockhash(), slot_2_hash);
                    assert_eq!(slot_2_bank.get_hash_age(&genesis_hash), Some(2));
                    assert_eq!(slot_2_bank.get_hash_age(&slot_0_hash), Some(1));
                    assert_eq!(slot_2_bank.get_hash_age(&slot_2_hash), Some(0));
                }
                (
                    Err(BlockstoreProcessorError::InvalidTransaction(err)),
                    Err(BlockstoreProcessorError::InvalidTransaction(expected_err)),
                ) => {
                    assert_eq!(err, expected_err);
                }
                (result, expected_result) => {
                    panic!("actual result {result:?} != expected result {expected_result:?}");
                }
            }
        }
    }

    fn confirm_slot_with_block_markers_common()
    -> (Blockstore, GenesisConfig, tempfile::TempDir, ThreadPool) {
        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config(100 * LAMPORTS_PER_SOL);

        let ticks_per_slot = 1;
        genesis_config.ticks_per_slot = ticks_per_slot;

        let ledger_path = get_tmp_ledger_path_auto_delete!();
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        let keypair = Arc::new(Keypair::new());
        let reed_solomon_cache = ReedSolomonCache::default();

        let header = VersionedBlockMarker::new_block_header(BlockHeaderV1 {
            parent_slot: 0,
            parent_block_id: Hash::default(),
        });
        let header_component = BlockComponent::new_block_marker(header);

        let footer = VersionedBlockMarker::new_block_footer(BlockFooterV1 {
            bank_hash: Hash::new_unique(),
            block_producer_time_nanos: 1_000_000_000,
            block_user_agent: b"test".to_vec(),
            final_cert: None,
            skip_reward_cert: None,
            notar_reward_cert: None,
        });
        let footer_component = BlockComponent::new_block_marker(footer);

        let shredder = Shredder::new(1, 0, 0, 0).unwrap();
        let mut next_shred_index = 0u32;

        let header_shreds: Vec<Shred> = shredder
            .make_merkle_shreds_from_component(
                &keypair,
                &header_component,
                false,
                Hash::default(),
                next_shred_index,
                0,
                &reed_solomon_cache,
                &mut ProcessShredsStats::default(),
            )
            .filter(Shred::is_data)
            .collect();
        next_shred_index = header_shreds.last().unwrap().index() + 1;

        let entries = create_ticks(ticks_per_slot, 0, genesis_config.hash());
        let entry_shreds: Vec<Shred> = shredder
            .make_merkle_shreds_from_entries(
                &keypair,
                &entries,
                false,
                Hash::default(),
                next_shred_index,
                0,
                &reed_solomon_cache,
                &mut ProcessShredsStats::default(),
            )
            .filter(Shred::is_data)
            .collect();
        next_shred_index = entry_shreds.last().unwrap().index() + 1;

        let footer_shreds: Vec<Shred> = shredder
            .make_merkle_shreds_from_component(
                &keypair,
                &footer_component,
                true, // last in slot
                Hash::default(),
                next_shred_index,
                0,
                &reed_solomon_cache,
                &mut ProcessShredsStats::default(),
            )
            .filter(Shred::is_data)
            .collect();

        let mut all_shreds = header_shreds;
        all_shreds.extend(entry_shreds);
        all_shreds.extend(footer_shreds);
        blockstore.insert_shreds(all_shreds, None, true).unwrap();

        let replay_tx_thread_pool = create_thread_pool(1);

        (
            blockstore,
            genesis_config,
            ledger_path,
            replay_tx_thread_pool,
        )
    }

    #[test]
    fn test_confirm_slot_block_with_markers_fails_without_alpenglow() {
        let (blockstore, genesis_config, _ledger_path, replay_tx_thread_pool) =
            confirm_slot_with_block_markers_common();

        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis_config));
        let bank0 = bank_forks.read().unwrap().get(0).unwrap();
        let bank1 = Bank::new_from_parent(bank0.clone(), SlotLeader::default(), 1);
        assert!(
            !bank1
                .feature_set
                .is_active(&agave_feature_set::alpenglow::id())
        );
        let bank1 = bank_forks.write().unwrap().insert(bank1);

        assert!(
            confirm_slot(
                &blockstore,
                &bank1,
                &replay_tx_thread_pool,
                &mut ConfirmationTiming::default(),
                &mut ConfirmationProgress::new(bank0.last_blockhash()),
                false,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                &MigrationStatus::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn test_confirm_slot_block_with_markers_succeeds_with_alpenglow() {
        let (blockstore, genesis_config, _ledger_path, replay_tx_thread_pool) =
            confirm_slot_with_block_markers_common();

        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis_config));
        let bank0 = bank_forks.read().unwrap().get(0).unwrap();
        let mut bank1 = Bank::new_from_parent(bank0.clone(), SlotLeader::default(), 1);
        bank1.activate_feature(&agave_feature_set::alpenglow::id());
        assert!(
            bank1
                .feature_set
                .is_active(&agave_feature_set::alpenglow::id())
        );
        let bank1 = bank_forks.write().unwrap().insert(bank1);

        assert!(
            confirm_slot(
                &blockstore,
                &bank1,
                &replay_tx_thread_pool,
                &mut ConfirmationTiming::default(),
                &mut ConfirmationProgress::new(bank0.last_blockhash()),
                true,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                &MigrationStatus::post_migration_status(),
            )
            .is_ok()
        );
    }

    #[test]
    fn test_check_block_cost_limit() {
        let dummy_leader_pubkey = solana_pubkey::new_rand();
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_leader(500, &dummy_leader_pubkey, 100);
        let bank = Bank::new_for_tests(&genesis_config);

        let tx = RuntimeTransaction::from_transaction_for_tests(system_transaction::transfer(
            &mint_keypair,
            &Pubkey::new_unique(),
            1,
            genesis_config.hash(),
        ));
        let mut tx_cost = CostModel::calculate_cost(&tx, &bank.feature_set);
        let actual_execution_cu = 1;
        let actual_loaded_accounts_data_size = 64 * 1024;
        let TransactionCost::Transaction(ref mut usage_cost_details) = tx_cost else {
            unreachable!("test tx is non-vote tx");
        };
        usage_cost_details.programs_execution_cost = actual_execution_cu;
        usage_cost_details.loaded_accounts_data_size_cost =
            CostModel::calculate_loaded_accounts_data_size_cost(
                actual_loaded_accounts_data_size,
                &bank.feature_set,
            );
        // set block-limit to be able to just have one transaction
        let block_limit = tx_cost.sum();
        bank.write_cost_tracker()
            .unwrap()
            .set_limits(u64::MAX, block_limit, u64::MAX, u64::MAX);

        let tx_costs = vec![None, Some(tx_cost), None];
        // The transaction will fit when added the first time
        assert!(check_block_cost_limits(&bank, &tx_costs).is_ok());
        // But adding a second time will exceed the block limit
        assert_eq!(
            Err(TransactionError::WouldExceedMaxBlockCostLimit),
            check_block_cost_limits(&bank, &tx_costs)
        );
        // Adding another None will noop (even though the block is already full)
        assert!(check_block_cost_limits(&bank, &tx_costs[0..1]).is_ok());
    }

    // enable_tx_v1: replay enforces the per-block v1 transaction byte budget
    // (`MAX_BLOCK_TX_BYTES`), so a block packed past it with cheap v1
    // transactions is rejected, with or without enable_tx_v1_8k. With both
    // gates off the same block is accepted (compute units are the only block
    // limit, as before).
    #[test_case::test_case(true, true; "v1_and_8k_on")]
    #[test_case::test_case(true, false; "v1_on_8k_off")]
    #[test_case::test_case(false, false; "gates_off")]
    fn test_check_block_cost_limit_tx_bytes(enable_tx_v1: bool, enable_tx_v1_8k: bool) {
        use {
            solana_cost_model::block_cost_limits::MAX_BLOCK_TX_BYTES,
            solana_message::{SimpleAddressLoader, VersionedMessage, v1},
            solana_transaction::{sanitized::MessageHash, versioned::VersionedTransaction},
            std::collections::HashSet,
        };

        let GenesisConfigInfo {
            mut genesis_config, ..
        } = create_genesis_config(500);
        for (on, id) in [
            (enable_tx_v1, agave_feature_set::enable_tx_v1::id()),
            (enable_tx_v1_8k, agave_feature_set::enable_tx_v1_8k::id()),
        ] {
            if on {
                genesis_utils::activate_feature(&mut genesis_config, id);
            } else {
                genesis_utils::deactivate_features(&mut genesis_config, &vec![id]);
            }
        }
        let bank = Bank::new_for_tests(&genesis_config);
        assert_eq!(
            bank.feature_set
                .is_active(&agave_feature_set::enable_tx_v1_8k::id()),
            enable_tx_v1_8k
        );
        let budget_on = enable_tx_v1 || enable_tx_v1_8k;
        assert_eq!(
            bank.read_cost_tracker().unwrap().get_block_tx_bytes_limit(),
            budget_on.then_some(MAX_BLOCK_TX_BYTES)
        );

        // 8,127-byte v1 transactions (7,900 data bytes + 227 bytes of fixed
        // fields, keys, config, instruction header and signature) with a small
        // compute budget: ~4,300 CU each, so ~2,060 of them use ~9M CU, far
        // below the CU limits.
        let payer = Keypair::new();
        let make_tx = || {
            let ix = Instruction::new_with_bytes(
                Pubkey::new_unique(),
                &[1u8; 7_900],
                vec![solana_instruction::AccountMeta::new(
                    Pubkey::new_unique(),
                    false,
                )],
            );
            let config = v1::TransactionConfig {
                priority_fee: Some(0),
                compute_unit_limit: Some(1_000),
                loaded_accounts_data_size_limit: Some(32 * 1024),
                heap_size: Some(32 * 1024),
            };
            let message = v1::Message::try_compile_with_config(
                &payer.pubkey(),
                &[ix],
                Hash::new_unique(),
                config,
            )
            .unwrap();
            let tx =
                VersionedTransaction::try_new(VersionedMessage::V1(message), &[&payer]).unwrap();
            RuntimeTransaction::try_create(
                tx,
                MessageHash::Compute,
                None,
                SimpleAddressLoader::Disabled,
                &HashSet::new(),
                true,
            )
            .unwrap()
        };
        let probe = make_tx();
        let tx_size = CostModel::calculate_cost(&probe, &bank.feature_set).transaction_wire_size();
        assert!(tx_size > 8_000 && tx_size <= 8_192, "{tx_size}");
        let fits = MAX_BLOCK_TX_BYTES / tx_size;
        let txs: Vec<_> = (0..=fits).map(|_| make_tx()).collect();
        let tx_costs: Vec<_> = txs
            .iter()
            .map(|tx| Some(CostModel::calculate_cost(tx, &bank.feature_set)))
            .collect();

        let result = check_block_cost_limits(&bank, &tx_costs);
        let cost_tracker = bank.read_cost_tracker().unwrap();
        if budget_on {
            assert_eq!(result, Err(TransactionError::WouldExceedMaxBlockCostLimit));
            assert_eq!(cost_tracker.transaction_count(), fits);
            assert_eq!(cost_tracker.block_tx_bytes(), fits * tx_size);
            assert!(cost_tracker.block_tx_bytes() <= MAX_BLOCK_TX_BYTES);
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(cost_tracker.transaction_count(), fits + 1);
            assert_eq!(cost_tracker.block_tx_bytes(), 0);
        }
        assert!(cost_tracker.block_cost() < cost_tracker.get_block_limit());
    }

    #[test]
    fn test_check_chained_block_id() {
        use crate::shred::{ProcessShredsStats, ReedSolomonCache, Shred, Shredder};

        let ledger_path = get_tmp_ledger_path_auto_delete!();
        let blockstore = Arc::new(
            Blockstore::open(ledger_path.path())
                .expect("Expected to be able to open database ledger"),
        );

        // Helper to create and insert data shreds for a slot with a specific
        // chained merkle root.
        let insert_shreds_with_chained_merkle_root =
            |slot: Slot, parent: Slot, chained_merkle_root: Hash| {
                let entries = create_ticks(8, 1, Hash::new_unique());
                let shreds: Vec<Shred> = Shredder::new(slot, parent, 0, 0)
                    .unwrap()
                    .make_merkle_shreds_from_entries(
                        &Keypair::new(),
                        &entries,
                        true,
                        chained_merkle_root,
                        0,
                        0,
                        &ReedSolomonCache::default(),
                        &mut ProcessShredsStats::default(),
                    )
                    .filter(Shred::is_data)
                    .collect();
                blockstore.insert_shreds(shreds, None, true).unwrap();
            };

        // Create a genesis bank (slot 0) with all features active.
        let GenesisConfigInfo { genesis_config, .. } = create_genesis_config(10_000);
        let (parent_bank, _bank_forks) =
            Bank::new_for_tests(&genesis_config).wrap_with_bank_forks_for_tests();

        // Insert parent shreds at slot 0 so get_block_merkle_root returns the
        // parent's block ID.
        insert_shreds_with_chained_merkle_root(0, 0, Hash::new_unique());
        let parent_block_id = blockstore
            .get_last_shred_merkle_root(0)
            .unwrap()
            .expect("parent should have a merkle root");

        // Case 1: No shreds for child slot — should return Unavailable
        let child_bank = Bank::new_from_parent(parent_bank.clone(), SlotLeader::default(), 10);
        assert!(matches!(
            check_chained_block_id(&blockstore, &child_bank),
            ChainedBlockIdCheck::Unavailable
        ));

        // Case 2: Chained merkle root matches parent block ID — should return
        // Pass
        insert_shreds_with_chained_merkle_root(11, 0, parent_block_id);
        let child_bank = Bank::new_from_parent(parent_bank.clone(), SlotLeader::default(), 11);
        assert!(matches!(
            check_chained_block_id(&blockstore, &child_bank),
            ChainedBlockIdCheck::Pass
        ));

        // Case 3: Chained merkle root does NOT match parent block ID — should
        // return Mismatch
        insert_shreds_with_chained_merkle_root(12, 0, Hash::new_unique());
        let child_bank = Bank::new_from_parent(parent_bank.clone(), SlotLeader::default(), 12);
        assert!(matches!(
            check_chained_block_id(&blockstore, &child_bank),
            ChainedBlockIdCheck::Mismatch
        ));

        // Case 3a: With only the replacement feature active, replay should
        // still run the existing inter-slot SIMD-0340 check.
        insert_shreds_with_chained_merkle_root(14, 0, Hash::new_unique());
        let mut child_bank = Bank::new_from_parent(parent_bank.clone(), SlotLeader::default(), 14);
        child_bank.deactivate_feature(&agave_feature_set::validate_chained_block_id::id());
        child_bank.activate_feature(&agave_feature_set::validate_chained_block_id_2::id());
        assert!(matches!(
            check_chained_block_id(&blockstore, &child_bank),
            ChainedBlockIdCheck::Mismatch
        ));

        // Case 3b: With both feature gates inactive, replay should not run the
        // chained block ID check.
        let mut child_bank = Bank::new_from_parent(parent_bank.clone(), SlotLeader::default(), 14);
        child_bank.deactivate_feature(&agave_feature_set::validate_chained_block_id::id());
        child_bank.deactivate_feature(&agave_feature_set::validate_chained_block_id_2::id());
        assert!(matches!(
            check_chained_block_id(&blockstore, &child_bank),
            ChainedBlockIdCheck::Inactive
        ));

        // Case 4: Parent has no shreds (get_block_merkle_root returns Err) —
        // should return Pass regardless of chained merkle root.
        let no_shreds_parent_bank = Arc::new(Bank::new_from_parent(
            parent_bank,
            SlotLeader::default(),
            20,
        ));
        insert_shreds_with_chained_merkle_root(21, 20, Hash::new_unique());
        let child_bank = Bank::new_from_parent(no_shreds_parent_bank, SlotLeader::default(), 21);
        assert!(matches!(
            check_chained_block_id(&blockstore, &child_bank),
            ChainedBlockIdCheck::Pass
        ));
    }
}
