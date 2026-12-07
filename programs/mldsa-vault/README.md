# x1-mldsa-vault

An on-chain wallet whose funds are controlled by an **ML-DSA-44** or **ML-DSA-87** (FIPS 204, post-quantum)
key, with **no change to the base account model**. ML-DSA-87 vaults exist only in the `--features syscall`
build (see [ML-DSA-87](#ml-dsa-87)). This is the *no-fork* path: it runs on any validator with
SIMD-0385 v1 transactions (`enable_tx_v1`). Native ML-DSA accounts (`enable_mldsa_accounts`) are a separate,
later prototype and do not replace this program.

Program id: `BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm` (placeholder keypair generated for this
effort; maintainers must deploy under a key they control).

## Model

* **Vault = PDA** of this program, seeds `[b"mldsa-vault", sha256(parameter_set || initial_mldsa_pubkey)]`
  (`parameter_set` = 44 or 87, the same byte the precompile and `sol_mldsa_verify` use). A PDA is
  `sha256(seeds || program_id || "ProgramDerivedAddress")` off the curve, so it cannot coincide with a native
  ML-DSA account address (`sha256("x1-mldsa-account-v2" || level || pk || bump)`, see
  `docs/mldsa/native-accounts.md`); the two are independent ways to hold funds with an ML-DSA key.
  It holds XNT as lamports and can be the owner/authority of SPL token accounts.
* **Every action is authorized by an ML-DSA signature** over
  `b"x1-mldsa-vault-v3" || cluster_id || vault || nonce || valid_until_slot || tag || payload`
  (pure ML-DSA with an **empty FIPS 204 context string**; domain separation is done by the `x1-mldsa-vault-v3`
  prefix inside the message, so other ML-DSA uses of the same key cannot collide with vault messages).
  The public key is **stored in the vault account**, so transactions carry only the signature (2420 bytes
  for ML-DSA-44, 4627 for ML-DSA-87), never the key (1312 / 2592 bytes).
* **Replay protection:** the account stores a `nonce` that is part of the signed message and increments on
  every authorized action. A reused signature fails (`SignatureInvalid`).
* **Expiry and Cancel.** Every signed action carries `valid_until_slot` (in the message and the instruction
  data); after that slot it fails with `Expired` (Custom 15), before any verification work. **A signature is a
  bearer authorization until its nonce is consumed or it expires:** anyone who obtains it (a relayer, an RPC
  node, a mempool observer) can submit it, with any fee payer, as long as the nonce has not moved and the slot
  has not passed. In particular an action that *failed* (e.g. insufficient funds) does not consume the nonce
  and stays valid until it expires. Clients should therefore use a short window (e.g. current slot + 150,
  about a minute; the e2e test driver uses 600), and an owner who wants to void an outstanding signature
  earlier signs a `Cancel` (tag 6, empty payload), which only consumes the nonce. The program caps the window:
  `valid_until_slot` more than 216,000 slots (`MAX_VALIDITY_SLOTS`, ~24 h) after the current slot fails with
  `ValidityTooLong` (Custom 19), so even a client bug or an RPC lying about the current slot cannot produce a
  signature that stays usable longer than about a day. The cap bounds the *length* of the usable window, not its
  *start*: a signature for a far-future slot X is refused now but becomes usable during the ~day before X. So
  clients must also sanity-check the current slot they sign against (e.g. compare several RPC nodes, or the
  slot implied by the cluster's age) and refuse to sign a window longer than the cap.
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
* **Key rotation (two-step, proof of possession).** `RotateKey` (signed by the current key A) switches the
  vault to the new key B, increments `rotation`, and keeps A as `previous_pubkey` with `rotation_pending = 1`.
  The **first successful action signed by B** (normally a `Cancel`) proves that B's holder has the secret key
  and confirms the rotation (A is erased). If B never confirms — e.g. the public key was corrupted on its way to
  the signer, so nobody holds its secret — **anyone** can send `RevertRotate` (tag 7) after 216,000 slots
  (~24 h) to restore A; before that it fails with `RevertTooEarly` (16), and with nothing pending with
  `NoPendingRotation` (17). While a rotation is pending A can no longer sign. The vault address does not change.
  **A rotation is not complete until `rotation_pending` reads 0.** After the window the revert has **no
  deadline**: until B confirms, anyone can restore A at any time, without a signature. Therefore:
  - keep A until the rotation is confirmed. If A is destroyed and the rotation is later reverted, the vault is
    controlled by a key nobody holds and its funds are locked;
  - if A may be compromised, confirm immediately. Otherwise the attacker can revert after the window and spend
    with A;
  - clients should send `RotateKey` → `Prepare` ×2 → a B-signed `Cancel` as one flow, and report failure if
    `rotation_pending` is still 1. The e2e driver checks this. A confirming action that fails, even after
    verification, leaves the rotation pending.
  *Why not both signatures in one `RotateKey`:* two 2420-byte signatures plus the 1312-byte key do not fit in
  a 4096-byte v1 transaction (and two ML-DSA-87 signatures plus its key do not fit in 8 KB either), and the built-in verifier can only verify a key whose 20.5 KB cache has been built
  on chain (a from-scratch verification is ~2.3M CU, over the 1.4M limit). The two-step flow works the same way
  in the default and `syscall` builds.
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
| 6 | `Cancel` | – (empty; consumes the nonce; confirms a pending rotation when signed by the new key) | fee payer (s), vault (w) |
| 7 | `RevertRotate` | – (permissionless; after the confirmation window) | vault (w) |

`TransferToken` rejects `source == destination` (a no-op that would only consume the nonce) and requires
`source` and `destination` to be writable before verifying. Token-2022 is supported only for mints **without a
transfer hook**: the vault passes just the four `TransferChecked` accounts, so a mint with the Transfer Hook
extension (which needs extra accounts) fails in the token program. `Prepare` takes exactly one byte (row mask
`0x00..=0x0f`); a requested row the account cannot hold yet fails with `RowNotReachable` (18) instead of being
skipped, so send `0x03` before `0x0c`.

Instruction data of signed actions is `tag | mode | valid_until_slot (u64 le) | fields | signature`; see `src/instruction.rs` for the exact layout, the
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
  `0b0011`, `0b1100`) compute `Â` and grow the account to its full 23,296 bytes (accounts can only be created at
  10 KiB through a CPI and grow 10 KiB per instruction). Authorized actions fail with `CacheNotReady` until the cache
  is complete. With the cache a verification costs ~0.70M CU. The syscall build ignores the cache (its
  `Create` / `RotateKey` leave the cache flags at 0) but keeps the same account size, so for **ML-DSA-44
  vaults** the program can be switched between the two builds in either direction: after going back from the
  syscall build to the built-in verifier, `Prepare` also recomputes `tr` / `NTT(t1)` when they are missing, so
  the usual two `Prepare` calls make such vaults usable again.
  **Once any ML-DSA-87 vault exists, the switch is one-way.** The default build has no ML-DSA-87 support, so
  it refuses every instruction on an ML-DSA-87 vault (`Transfer`, `TransferToken`, `RotateKey`, `SetPolicy`,
  `Cancel`, `Prepare`, `RevertRotate`) with `UnsupportedParameterSet` (Custom 1): the funds are frozen until
  the `syscall` build is deployed again (test `mldsa87_vault_frozen_in_default_build`). The program must then
  stay on the `syscall` build, and only the `syscall` build may be made immutable.
* **mode 1, precompile introspection.** The transaction includes an instruction to the ML-DSA precompile
  (`MLDSASigVerify1111…`); the vault reads the instructions sysvar and requires an entry with the vault's key,
  the exact expected message and an empty context. The precompile needs the 1312-byte key inline, so with a
  4096-byte v1 transaction **no vault action fits** (precompile data alone is 3854 bytes for a Transfer). It is
  kept for future larger transaction limits.

Measured on a local validator (mode 0, built-in verifier, layout v3; see `pq-vault/notes/RESULTS.md` for the
runs):

| action | tx size | CU |
|---|---|---|
| Create | 1563 B | 0.27M |
| Prepare (2 rows), ×2 after Create / RotateKey / RevertRotate | 217 B | 0.59M |
| Transfer | 2687 B | 0.70M |
| TransferToken | 2786 B | 0.72M |
| SetPolicy / hybrid Transfer | 2776 B / 2784 B | 0.70M |
| Cancel | 2646 B | 0.70M |
| RotateKey | 3959 B | 1.07M |
| RevertRotate (failing: too early / nothing pending) | 216 B | < 1k |
| RevertRotate (success; host-tested only, needs 216,000 slots) | 216 B | ~0.4M (estimate: recomputes `tr` / `NTT(t1)`); set a CU limit, the 200k default is not enough |

With `--features syscall` (validated against a validator with `enable_mldsa_verify_syscall`): every authorized
action is ~16–20k CU (the syscall charges ~14.4k), `Prepare` is a no-op apart from growing the account.

Set `compute_unit_limit` (≤ 1,400,000) and `loaded_accounts_data_size_limit` in the v1 transaction config; v1
defaults both to 0.

## ML-DSA-87

ML-DSA-87 (parameter set 87, NIST category 5) vaults are supported **only in the `--features syscall` build**,
on a cluster with `enable_tx_v1_8k` and `enable_mldsa_87` active:

* The built-in verifier is ML-DSA-44 only; the default build rejects parameter set 87 with
  `UnsupportedParameterSet` (Custom 1). ML-DSA-65 is not supported by the vault (on X1 it is verify-only).
* An ML-DSA-87 signature is 4,627 bytes, so every signed action is larger than 4,096 bytes and needs the
  8 KB v1 limit. `RotateKey` (signature + new 2,592-byte key) is the largest, ~7.5 KB.
* The account is 5,312 bytes (no key cache; `Prepare` is a no-op) and is allocated in full by `Create`.
  Rotation keeps the parameter set (87 -> 87); 44 <-> 87 is refused (`UnsupportedParameterSet`).
* `sol_mldsa_verify` accepts parameter set 87 only while `enable_mldsa_87` is active; before that every signed
  action of an ML-DSA-87 vault fails with `SyscallFailed` (Custom 12) and a precompile-mode action fails in the
  precompile. **`Create` verifies nothing and succeeds whatever the gates**, so clients must not create or
  fund an ML-DSA-87 vault until `enable_mldsa_87` is active on the cluster: funds sent earlier stay locked until
  it is.
* Cost: the syscall charges the ML-DSA-87 price (see `docs/mldsa/WHITEPAPER.md`), so an ML-DSA-87 action costs
  about 2.7x the CU of an ML-DSA-44 action in the syscall build.

`mldsa-vault-e2e --scenario mldsa87` exercises it on a local validator (create, transfer, replay, tampered and
wrong-size signatures, precompile mode, rotation, hybrid policy), with `--tx-8k on|off` and `--mldsa87-gate on|off`
stating the validator's gates.

## Versions and migration

The account layout is version 3 and the signed-message domain `x1-mldsa-vault-v3` (v2 added `cluster_id`;
v3 added `valid_until_slot` and the rotation state). The program accepts only version-3 accounts and v3
signatures. **There is no migration** from v1/v2 vaults: those versions only ever existed on local test
validators. A future layout change on a public cluster needs an explicit migration instruction.

## Security and deployment notes

* **Upgrade authority bounds the post-quantum security.** The program is upgradeable, and its upgrade
  authority is an ordinary Ed25519 key. Whoever controls that key (including a future quantum attacker who
  recovers it from its public key) can replace the program and take every vault's funds, whatever ML-DSA key
  the vaults use. Before mainnet, either make the program **immutable** (`solana program set-upgrade-authority
  --final`) after review, or hand the upgrade authority to a PQ-controlled key (e.g. an ML-DSA vault/multisig
  that signs upgrades). Until then the vault is only as quantum-safe as the upgrade authority.
* **Deploy the `syscall` build on public clusters.** The built-in verifier costs ~0.7M CU per action
  (1.07M for `RotateKey`, ~0.6M per `Prepare`) while fees are charged per signature, not per CU. A public
  cluster without CU-based fees should not run the built-in-verifier build: it makes cheap, heavy
  transactions possible. Prefer the `--features syscall` build (~16–20k CU per action) on any validator that
  provides `sol_mldsa_verify`, and use the built-in build only on localnet/test clusters or after CU-based fees
  exist.
* The program id in this repo is a placeholder; maintainers must deploy under a key they control.

## Build and test

```sh
cd programs/mldsa-vault
cargo test                          # host tests: verifier vs. ml-dsa crate, layouts, introspection, and
                                    # process_instruction (create/prepare/transfer/token/hybrid/rollback)
cargo test --features syscall       # the same for the syscall build, plus the ML-DSA-87 vault tests
export X1_MLDSA_VAULT_CLUSTER=x1-localnet   # required for SBF builds; distinct per cluster
cargo build-sbf --arch v3           # target/deploy/x1_mldsa_vault.so (platform-tools v1.54; v0-v2 deployment
                                    # is disabled once all features are active). The build prints a
                                    # stack-frame warning for mldsa44::verify_cached (5568-byte frame); it is
                                    # pre-existing (the #65 build prints it too) and the on-chain e2e passes
cargo build-sbf --arch v3 --features syscall  # use sol_mldsa_verify instead of the built-in verifier

# local validator with enable_tx_v1 + enable_mldsa_precompile active (test-validator activates all features)
tachyon-test-validator --bind-address 127.0.0.1 --rpc-port 38899 --faucet-port 39900 --limit-ledger-size 2000000
solana -u http://127.0.0.1:38899 program deploy --program-id <program-keypair.json> target/deploy/x1_mldsa_vault.so
# end-to-end scenario with real v1 transactions (writes results.json / results-table.md)
cd ../mldsa-vault-cli && cargo run --release -- --url http://127.0.0.1:38899 --out-dir /tmp
# ML-DSA-87 (syscall build deployed):
cargo run --release -- --url http://127.0.0.1:38899 --out-dir /tmp --scenario mldsa87 --cu-limit 200000
# The whole gate matrix with both builds: mldsa-tests/run.sh e2e (repository root)
```

The `mldsa-vault-cli` crate (`mldsa-vault-e2e`) creates a vault, funds it, transfers out with a valid signature,
checks rejection of a tampered signature, a different key, a swapped destination, a signature for another cluster
id and a replay, an expired action and the replay of a failed action after expiry, cancels a nonce, rotates
the key (confirmed by the new key; revert rejected before the window and after confirmation), exercises the
hybrid policy, moves SPL tokens out of a vault-owned token
account (rejecting a swapped source account and source == destination), and measures a precompile-mode
transaction, then rotates a second vault to a corrupted key (cannot be confirmed, stays revertible). Each
failure must carry the expected `Custom(n)` code, balances are checked, and the process exits
non-zero unless every step passed.

`Cargo.lock` is committed for this crate and for `mldsa-vault-cli`; build with `--locked` for reproducible
artifacts.
