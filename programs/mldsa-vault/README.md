# x1-mldsa-vault

An on-chain wallet whose funds are controlled by an **ML-DSA-44** (FIPS 204, post-quantum) key, with
**no change to the base account model**. This is the *no-fork* path: it runs on any validator with
SIMD-0385 v1 transactions (`enable_tx_v1`). Native ML-DSA accounts (`enable_mldsa_accounts`) are a separate,
later prototype and do not replace this program.

Program id: `BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm` (placeholder keypair generated for this
effort; maintainers must deploy under a key they control).

## Model

* **Vault = PDA** of this program, seeds `[b"mldsa-vault", sha256(44 || initial_mldsa_pubkey)]`.
  It holds XNT as lamports and can be the owner/authority of SPL token accounts.
* **Every action is authorized by an ML-DSA signature** over
  `b"x1-mldsa-vault-v2" || cluster_id || vault || nonce || tag || payload` (empty FIPS 204 context,
  pure ML-DSA).
  The public key is **stored in the vault account**, so transactions carry only the 2420-byte signature,
  never the 1312-byte key.
* **Replay protection:** the account stores a `nonce` that is part of the signed message and increments on
  every authorized action. A reused signature fails (`SignatureInvalid`).
* **Cluster binding:** `cluster_id = sha256(b"x1-mldsa-vault-cluster" || cluster_name)` is fixed when the
  program is built (`X1_MLDSA_VAULT_CLUSTER`, e.g. `x1-mainnet`, `x1-testnet`, `x1-localnet`), written into
  the vault by `Create`, and part of every signed message. The same program id and the same ML-DSA key
  give the same vault address on every cluster, so without it a signature published on testnet could be
  replayed on mainnet. The genesis hash is not available to programs, hence the build-time name; the SBF
  build fails if the variable is not set, is empty or has leading/trailing whitespace, and **every cluster
  must be built with a distinct name**. The vault keeps the id it was created with (a later upgrade with a
  different name does not change existing vaults). A chain fork that keeps the same program and name is not
  distinguished.
  **Signing clients must derive `cluster_id` locally** from the cluster the user selected and **refuse to
  sign** if the vault's stored `cluster_id` differs (`instruction::signing_cluster_id`); never sign with
  the value read from the account (a hostile or misconfigured RPC could otherwise obtain, for example, a
  mainnet-valid signature from a wallet that believes it is on testnet).
* **Key rotation:** `RotateKey` (signed by the current key) stores a new key and increments `rotation`.
  The vault address does not change.
* **Optional hybrid policy:** `SetPolicy` can require that an Ed25519 key also signs every transaction that
  acts on the vault (ML-DSA **and** Ed25519). Enabling it requires the new Ed25519 key to co-sign.
  Whenever an Ed25519 co-signature is required, the vault instruction must be a **top-level**
  instruction of the transaction (`NotTopLevel` = Custom(14) from a CPI): signer flags are forwarded into
  CPIs, so a program the hybrid key signed for could otherwise call the vault with that signature.
  Vaults without the hybrid policy can still be called through CPI (the ML-DSA signature is the whole
  authorization).
* **The fee payer is a throwaway Ed25519 key or a relayer.** It holds no vault funds and has no authority over
  the vault: anyone may submit a correctly ML-DSA-signed action and pay its fee. Loss or compromise of the fee
  payer key cannot move vault funds; a quantum attacker who recovers the fee payer's Ed25519 secret only gains
  that key's (small) fee balance.

## Instructions

| tag | instruction | signed payload | accounts |
|---|---|---|---|
| 0 | `Create` | – (anyone may create; always policy 0) | payer (s,w), vault (w), system program |
| 1 | `Transfer` | destination ‖ lamports | fee payer (s), vault (w), destination (w) |
| 2 | `TransferToken` | token program ‖ mint ‖ source token account ‖ destination token account ‖ amount | fee payer (s), vault (w), token program, mint, source token account (w), destination token account (w) |
| 3 | `RotateKey` | new parameter set ‖ new public key | fee payer (s), vault (w) |
| 4 | `SetPolicy` | policy ‖ hybrid Ed25519 key | fee payer (s), vault (w) |
| 5 | `Prepare` | – (permissionless; fills the key cache) | vault (w) |

`TransferToken` rejects `source == destination` (a no-op that would only consume the nonce) and requires
`source` and `destination` to be writable before verifying. Token-2022 is supported only for mints **without a
transfer hook**: the vault passes just the four `TransferChecked` accounts, so a mint with the Transfer Hook
extension (which needs extra accounts) fails in the token program. `Prepare` takes exactly one byte (row mask
`0x00..=0x0f`).

Instruction data is `tag | mode | fields | signature`; see `src/instruction.rs` for the exact layout, the
account layout in `src/state.rs`, and client builders (`instruction::transfer`, `instruction::signed_message`,
`instruction::vault_address`, ...). Add the hybrid Ed25519 key as an extra signer account when the policy is hybrid.

## Signature verification

`mode` selects how the ML-DSA signature is checked (see `src/verify.rs`):

* **mode 0, inline (default).** The signature is in the vault instruction and is verified against the key in the
  vault account. The default build verifies it with a small built-in ML-DSA-44 verifier (`src/mldsa44.rs`,
  cross-checked against the `ml-dsa` crate that the precompile uses). Build with `--features syscall` to call the
  `sol_mldsa_verify` syscall instead (much cheaper; requires a validator that provides it). Only that one function
  differs; instruction format, accounts and signed message are identical.

  **Key cache.** On SBF a Keccak-f permutation costs ~12.7k CU, so a from-scratch verification (ExpandA alone is ~80
  permutations) would need ~2.3M CU, above the 1.4M limit. The vault therefore stores values derived only from its
  public key (`tr`, `NTT(t1·2^d)` and the expanded matrix `Â`, 20.5 KB), computed **on chain** from the stored key:
  `Create` / `RotateKey` compute `tr` and `NTT(t1)`, and two permissionless `Prepare` instructions (row masks
  `0b0011`, `0b1100`) compute `Â` and grow the account to its full 21,976 bytes (accounts can only be created at
  10 KiB through a CPI and grow 10 KiB per instruction). Authorized actions fail with `CacheNotReady` until the cache
  is complete. With the cache a verification costs ~0.70M CU. The syscall build ignores the cache (its
  `Create` / `RotateKey` leave the cache flags at 0) but keeps the same account size, so the program can be
  switched between the two builds in either direction: after going back from the syscall build to the
  built-in verifier, `Prepare` also recomputes `tr` / `NTT(t1)` when they are missing, so the usual two
  `Prepare` calls make such vaults usable again.
* **mode 1, precompile introspection.** The transaction includes an instruction to the ML-DSA precompile
  (`MLDSASigVerify1111…`); the vault reads the instructions sysvar and requires an entry with the vault's key,
  the exact expected message and an empty context. The precompile needs the 1312-byte key inline, so with a
  4096-byte v1 transaction **no vault action fits** (precompile data alone is 3854 bytes for a Transfer). It is
  kept for future larger transaction limits.

Measured on a local validator (mode 0, built-in verifier; layout v1 — v2 adds 32 bytes to the account and the
signed message and does not change transaction sizes; see `pq-vault/notes/RESULTS.md` for the current run):

| action | tx size | CU |
|---|---|---|
| Create | 1563 B | 0.27M |
| Prepare (2 rows), ×2 after Create / RotateKey | 217 B | 0.59M |
| Transfer | 2679 B | 0.70M |
| TransferToken | 2778 B | 0.71M |
| SetPolicy / hybrid Transfer | 2768 B / 2776 B | 0.70M |
| RotateKey | 3951 B | 1.07M |

With `--features syscall` (validated against a validator with `enable_mldsa_verify_syscall`): every authorized
action is ~16–20k CU (the syscall charges ~14.4k), `Prepare` is a no-op apart from growing the account.

Set `compute_unit_limit` (≤ 1,400,000) and `loaded_accounts_data_size_limit` in the v1 transaction config; v1
defaults both to 0.

## Build and test

```sh
cd programs/mldsa-vault
cargo test                          # host tests: verifier vs. ml-dsa crate, layouts, introspection, and
                                    # process_instruction (create/prepare/transfer/token/hybrid/rollback)
export X1_MLDSA_VAULT_CLUSTER=x1-localnet   # required for SBF builds; distinct per cluster
cargo build-sbf --arch v3           # target/deploy/x1_mldsa_vault.so (platform-tools v1.54; v0-v2 deployment
                                    # is disabled once all features are active)
cargo build-sbf --arch v3 --features syscall  # use sol_mldsa_verify instead of the built-in verifier

# local validator with enable_tx_v1 + enable_mldsa_precompile active (test-validator activates all features)
tachyon-test-validator --bind-address 127.0.0.1 --rpc-port 38899 --faucet-port 39900 --limit-ledger-size 2000000
solana -u http://127.0.0.1:38899 program deploy --program-id <program-keypair.json> target/deploy/x1_mldsa_vault.so
# end-to-end scenario with real v1 transactions (writes results.json / results-table.md)
cd ../mldsa-vault-cli && cargo run --release -- --url http://127.0.0.1:38899 --out-dir /tmp
```

The `mldsa-vault-cli` crate (`mldsa-vault-e2e`) creates a vault, funds it, transfers out with a valid signature,
checks rejection of a tampered signature, a different key, a swapped destination, a signature for another cluster
id and a replay, rotates the key, exercises the hybrid policy, moves SPL tokens out of a vault-owned token
account (rejecting a swapped source account and source == destination), and measures a precompile-mode
transaction. Each failure must carry the expected `Custom(n)` code, balances are checked, and the process exits
non-zero unless every step passed.
