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

# Vault (program BRh9YB57t4HBQtUnyd8F1B24TLXVziexFdeoMnQ88cJm)
mldsa-cli vault show    --url http://127.0.0.1:38899 --key mldsa-key.json
mldsa-cli vault message --key mldsa-key.json --nonce 0 transfer --to <PUBKEY> --lamports 1000
mldsa-cli vault create|transfer|transfer-token|rotate|set-policy --url .. --payer payer.json --key mldsa-key.json ...

# Native ML-DSA accounts (enable_mldsa_accounts)
mldsa-cli account airdrop  --url http://127.0.0.1:48899 --key mldsa-key.json --lamports 1000000000
mldsa-cli account transfer --url http://127.0.0.1:48899 --key mldsa-key.json --to <PUBKEY> --lamports ..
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

## Status of the vault and account commands

- `vault-address`, `native-address`, `vault message` and `vault show` work now. They use the derivations and layouts
  in `notes/INTERFACES.md`.
- `vault create|transfer|transfer-token|rotate|set-policy` and `account transfer` print the derived address, then
  exit with `not yet implemented`. They will be wired up once the vault program publishes its instruction encoding and
  the native-account work publishes its wire format.

## Smoke test

```sh
tools/mldsa-cli/scripts/smoke.sh http://127.0.0.1:18899 /tmp/mldsa-smoke
```

The script creates throwaway keys and airdrops to the payer. It then sends `verify-send` and `hybrid-send`, plus a
`--tamper` version of each that must fail. Each result is appended to `results.jsonl`.
