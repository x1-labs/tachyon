# mldsa-cli

A command-line client for ML-DSA (FIPS 204, post-quantum signatures) on X1. It generates ML-DSA keys, derives vault and
native-account addresses, and builds, signs and sends transactions for the ML-DSA precompile
(`MLDSASigVerify11111111111111111111111111111`).

The JS/TS counterpart is [`../mldsa-js`](../mldsa-js) (`x1-mldsa-sdk`). It uses the same key files and produces
byte-identical transactions.

## Build

```sh
CARGO_BUILD_JOBS=2 cargo build -p x1-mldsa-cli        # -> target/debug/mldsa-cli
cargo test -p x1-mldsa-cli                            # unit tests (derivation, packing, tx layout)
```

## Requirements on the cluster

- `enable_tx_v1` and `enable_mldsa_precompile` must be active. An ML-DSA-44 public key plus signature is 3732 bytes,
  so these transactions only fit the 4096-byte v1 (SIMD-0385) format.
- RPC `sendTransaction` must accept 4096-byte v1 transactions. That needs tachyon PR #63, which this branch includes.
- `--payer` is an Ed25519 keypair that pays fees only. It should be a throwaway key or a relayer and must **never**
  hold vault funds.

## Key files

`mldsa-cli keygen` writes JSON with mode 0600:

```json
{ "kind": "x1-mldsa-key", "version": 1, "parameter_set": 44, "seed": "<32-byte hex>", "public_key": "<hex>" }
```

The secret is the 32-byte FIPS 204 seed (`xi`). The public key is re-derived from the seed when the file is loaded
and must match the stored value. The CLI never prints the seed.

## Commands

```sh
mldsa-cli keygen [--out mldsa-key.json] [--param 44] [--force]
mldsa-cli ed25519-keygen --out payer.json            # throwaway fee payer (Solana JSON keypair, 0600)
mldsa-cli pubkey --key mldsa-key.json [--base64]
mldsa-cli vault-address --key mldsa-key.json [--program-id BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm]
mldsa-cli native-address --key mldsa-key.json
mldsa-cli sign   --key mldsa-key.json --msg-hex 68656c6c6f [--ctx-hex ..]
mldsa-cli verify --key mldsa-key.json --msg-hex 68656c6c6f --sig-hex ..   # or --pubkey-hex .. --param 44

# Precompile-only smoke transaction (one self-contained ML-DSA-44 instruction, 3970 bytes)
mldsa-cli verify-send --url http://127.0.0.1:18899 --key mldsa-key.json --payer payer.json [--msg-hex ..]

# Hybrid: ML-DSA instruction + Ed25519 precompile instruction over the same message
mldsa-cli hybrid-send --url http://127.0.0.1:18899 --key mldsa-key.json --ed25519 ed.json \
    --payer payer.json --msg-hex 78312d6d6c647361

# Vault (program BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm; format: pq-vault notes/vault-ix.md)
mldsa-cli vault create   --url http://127.0.0.1:38899 --payer payer.json --key mldsa-key.json [--fund LAMPORTS]
mldsa-cli vault prepare  --url http://127.0.0.1:38899 --payer payer.json --key mldsa-key.json [--vault ADDR]  # after create / rotate
mldsa-cli vault show     --url http://127.0.0.1:38899 --key mldsa-key.json [--vault ADDR]
mldsa-cli vault transfer --url .. --cluster x1-mainnet --payer payer.json --key mldsa-key.json --to <PUBKEY> --lamports N
mldsa-cli vault transfer-token --url .. --payer payer.json --key mldsa-key.json --mint <MINT> \
    --dest-ata <TOKEN ACCOUNT> --amount N [--token-program ..] [--source <vault token account, default: vault ATA>]
mldsa-cli vault rotate   --url .. --payer payer.json --key old.json --new-key new.json
mldsa-cli vault set-policy --url .. --payer payer.json --key mldsa-key.json --policy 1 --new-hybrid ed.json
mldsa-cli vault cancel   --url .. --payer payer.json --key mldsa-key.json [--vault ADDR]   # consume the nonce / confirm a rotation
mldsa-cli vault revert-rotate --url .. --payer payer.json --vault ADDR   # permissionless, rotated_slot + 216000 later
mldsa-cli vault message  --key mldsa-key.json --cluster x1-localnet --nonce 0 --valid-until-slot 5000 \
    transfer --to <PUBKEY> --lamports 1000   # bytes to sign (hex); also: cancel
#   or --cluster-id <64 hex> (offline). Add --url URL to read the nonce and refuse if the vault's stored
#   cluster id differs from the selected one (--cluster is then required unless the URL is a loopback address)

# Native ML-DSA accounts (enable_mldsa_accounts)
mldsa-cli account airdrop  --url http://127.0.0.1:48899 --key mldsa-key.json --lamports 1000000000
mldsa-cli account show     --url http://127.0.0.1:48899 --key mldsa-key.json
mldsa-cli account transfer --url http://127.0.0.1:48899 --key mldsa-key.json --to <PUBKEY> --lamports ..   # no --payer
```

Options shared by `verify-send` and `hybrid-send`:

| flag | default | meaning |
|---|---|---|
| `--cu-limit` | 10000 | v1 compute-unit limit (`0` leaves it out of the tx) |
| `--loaded-data-limit` | 65536 | v1 loaded-accounts-data-size limit (`0` leaves it out) |
| `--priority-fee` | 0 | v1 priority fee in lamports (`0` leaves it out) |
| `--skip-preflight` | off | skip RPC simulation |
| `--blockhash` | from RPC | sign offline against this blockhash |
| `--dry-run` | off | print signature, size and base64; do not send |
| `--json` | off | print one JSON object: `signature, slot, ok, err, size, cu, fee` |
| `--tamper` | off | negative test: flip one bit of the ML-DSA signature, so the tx must fail |

### Transaction sizes (ML-DSA-44, default v1 config)

| tx | size |
|---|---|
| `verify-send`, 32-byte message | 3970 bytes |
| `hybrid-send`, 8-byte message | 4094 bytes (the message can be at most 10 bytes) |

`hybrid-send` keeps the message once, inside the ML-DSA instruction. The Ed25519 instruction reads it from
instruction 0, at `message_instruction_index = 0`. If the transaction is larger than 4096 bytes, the CLI refuses to
build it and prints how many bytes it is over.

## Vault commands

The CLI speaks **vault v3** (`pq-vault/notes/vault-ix.md`, agent C's round-4 program; v1/v2 accounts and
signatures are not accepted by that program). All vault actions read the vault account over RPC to get the nonce and
the current key. They refuse to run if `--key` is not the key stored in the vault, if the account is not owned by the
vault program, if the vault belongs to another cluster than `--cluster`, or if the vault policy is hybrid and neither
the payer nor `--hybrid` is the stored co-signer. They sign the message
`b"x1-mldsa-vault-v3" || cluster_id || vault || nonce || valid_until_slot || tag || payload` with an empty context
and send it in **inline** mode, where the 2420-byte signature sits inside the vault instruction.

- **Cluster binding:** `cluster_id = sha256("x1-mldsa-vault-cluster" || name)` for the cluster name the vault program
  was built with (`x1-localnet` for localnet builds). `Create` stores it in the vault account (bytes 1396..1428);
  `vault show` prints it and its name when known. A signature for one cluster does not verify on another.
  The id that is signed is **derived locally from `--cluster NAME`**, never taken from the account: an RPC node that
  is hostile or points at another cluster could otherwise obtain a signature valid there. `--cluster` is required
  for every signing command unless `--url` is a loopback address (then it defaults to `x1-localnet`), and the CLI
  refuses to sign if the vault's stored id differs.
- **Expiry:** every signature carries `valid_until_slot` = current slot + `--valid-for-slots` (default 150, about a
  minute; `--valid-until-slot N` sets it directly). Later the program fails the action with `Custom(15)` (`Expired`).
  A signature is a bearer authorization until its nonce is used or it expires; `vault cancel` consumes the nonce to
  void one that failed or never landed. The program caps the window at 216,000 slots (about 24 h; `Custom(19)`), and
  the CLI refuses to sign unless `slot <= valid_until_slot <= slot + 216000` and `--valid-for-slots` is 1..=216000.
  (Test-only exception: the hidden `--unsafe-skip-validity-check`, used by `scripts/vault-smoke.sh`, signs an explicit
  `--valid-until-slot` that is already expired, to exercise `Custom(15)`; it never waives the upper bound.)
- **Hostile RPC caveat:** the current slot and the nonce both come from the RPC. A lying node cannot make a
  signature valid for longer than the cap, but it can shift the window into the future or have you sign for a future
  nonce, so a signature that failed to land could become usable later. Use a trusted RPC; if you know bounds
  independently, pass `--max-valid-until-slot N` and `--expect-nonce N` (the CLI refuses outside them). To void an
  outstanding signature, `vault cancel` at its nonce once the vault reaches it. The CLI prints the nonce, the RPC slot
  and `valid_until_slot` before signing. Loopback detection (the `x1-localnet` default) parses the URL; a URL with
  userinfo (`http://localhost:1@host`) is not loopback.
- **Two-step rotation:** `vault rotate` (signed by the current key) switches the vault to the new key and marks the
  rotation pending. Run `vault prepare --key NEW --vault ADDR`, then confirm with `vault cancel --key NEW --vault ADDR`
  (the first action signed by the new key confirms it). Until confirmed, anyone may `vault revert-rotate` back to the
  old key after `rotated_slot + 216000` slots. `vault show` prints `rotation_pending`, `rotated_slot` and that slot.
  **Do not stop after `vault rotate`:** if you rotated because the old key may be exposed and never confirm, the old
  key becomes valid again about a day later. In automation, check `vault show` for `"rotation_pending": false`.
- **Client checks** (also for offline `vault message`): policy 0 needs the zero hybrid key, policy 1 a non-zero one;
  a transfer to the vault itself and `source == dest` token transfers are refused.
- **Token transfers:** the signed `TransferToken` payload is `token_program || mint || source || dest || amount`, so
  the debited vault token account (`--source`, default the vault's ATA) is signed. `source == dest` is refused.
- Account v3: `cluster_id` at 1396, `previous_pubkey` at 1428, `rotated_slot` at 2740, `cache_flags` at 2748,
  `rotation_pending` at 2749, key cache at 2752, full size 23296 (6912..23296 while `Prepare` is pending).

- `--mode precompile` builds a separate `MLDSASigVerify` instruction instead. No action fits in 4096 bytes this way
  today, so the CLI refuses to send it and prints how many bytes it is over.
- **After a key rotation, the vault address stays the same, but it can no longer be derived from the new key.** Pass
  `--vault ADDR` to every command that needs the address. `vault-address --key <initial key>` prints it.
- Hybrid vaults (policy 1) need `--hybrid ed.json` as a co-signer. `set-policy --policy 1` also needs
  `--new-hybrid ed.json`, and that key must co-sign too.
- `--nonce N` signs with a different nonce than the one on chain. Use it for replay tests.
- **Key cache:** the vault program verifies against a key cache stored on chain, which it derives from the stored key.
  After `create`, and again after every `rotate`, run `vault prepare`. It sends `Prepare` with row mask `0x03`, then
  `0x0c` (about 0.59M CU each), until `cache_flags == 0x1f`. Until then, actions fail with `Custom(13)`
  (`CacheNotReady`). Measured on localnet: create 0.27M CU, transfer 0.70M CU, rotate 1.07M CU.
- Vault transactions default to a compute-unit limit of 1,400,000 and a loaded-data limit of 8 MiB.
- The vault program supports ML-DSA-44 keys only: `vault-address`, `vault create` and `vault rotate --new-key` refuse
  65/87 keys, and `keygen` prints `vault address: n/a` for them.

| tx (inline mode) | size |
|---|---|
| create | about 1.5 KB |
| prepare | 217 bytes |
| transfer | 2687 bytes (2784 with a hybrid co-signer) |
| rotate | 3959 bytes |
| cancel | 2646 bytes |

## Native ML-DSA accounts

`account transfer` follows the wire format in `native-accounts/notes/native-wire.md`. The fee payer and only
signer is the native address (v2, off-curve): the first `bump` in 255..0 for which
`sha256("x1-mldsa-account-v2" || 44 || pk || bump)` is not an Ed25519 point, so no Ed25519 key can ever sign for it.
Native accounts support ML-DSA-44 only; `native-address` and `account airdrop` refuse other keys. Signature slot 0 holds
`sha256(sig) || sha256(0x01 || sig)[..24] || 0x01 || b"x1mldsa"`, with the magic at the end so no 20-byte window of the transaction id is constant (layout from native-accounts 698ce2b), and an auth instruction to `MLDSAAccountAuth111…` carries the public key and
the ML-DSA-44 signature. The signature covers the message with the auth signature bytes zeroed, using context
`x1-mldsa-account-v1`.

- A transfer is 4000 bytes, with a default compute-unit limit of 1000 and a loaded-data limit of 64 KiB.
- `--tamper` corrupts the ML-DSA signature and updates the slot hash to match, so only the ML-DSA check fails.
- The transactions are byte-identical to the native-accounts reference builder (`x1_mldsa_account::builder::transfer`),
  and its verifier accepts them.
- The validator needs `enable_mldsa_accounts` to be active. With the feature off, the transaction is rejected.

## Smoke test

```sh
tools/mldsa-cli/scripts/smoke.sh http://127.0.0.1:18899 /tmp/mldsa-smoke
```

The script creates throwaway keys and airdrops to the payer. It then sends `verify-send` and `hybrid-send`, plus a
`--tamper` version of each that must fail with `Custom(2)`. Each result is appended to `results.jsonl` with a `pass`
field. Negative rows name the exact outcome (`custom:N` = landed and failed with that code, `error:TEXT` = refused or
never confirmed with that message), so a dead validator or an unrelated error does not pass; the scripts exit 1 if any
row does not match (`scripts/lib.sh`).

```sh
tools/mldsa-cli/scripts/vault-smoke.sh http://127.0.0.1:38899 /tmp/mldsa-vault-smoke
```

This runs create and fund, prepare, then a transfer, a replay with a stale nonce (must fail), a tampered signature (must fail),
a key rotation, prepare again, and a transfer signed with the new key.
