# mldsa-cli

A command-line client for ML-DSA (FIPS 204, post-quantum signatures) on X1. It generates ML-DSA keys, derives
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
  so these transactions only fit the v1 (SIMD-0385) format (4096 bytes).
- Anything over 4096 bytes (every ML-DSA-87 transaction: key + signature are 7219 bytes) needs `enable_tx_v1_8k`
  (v1 up to 8192 bytes). Any ML-DSA-87 object (native account, precompile parameter set 87) also needs
  `enable_mldsa_87`. Gate IDs: `docs/mldsa/rollout.md`.
- RPC `sendTransaction` must accept v1 transactions of that size. That needs tachyon PR #63, which this branch
  includes.
- `--payer` is an Ed25519 keypair that pays fees only. It should be a throwaway key or a relayer.

## Key files

`mldsa-cli keygen` writes JSON with mode 0600:

```json
{ "kind": "x1-mldsa-key", "version": 1, "parameter_set": 87, "seed": "<32-byte hex>", "public_key": "<hex>" }
```

The secret is the 32-byte FIPS 204 seed (`xi`). The public key is re-derived from the seed when the file is loaded
and must match the stored value. The CLI never prints the seed.

## Commands

```sh
mldsa-cli keygen [--out mldsa-key.json] [--param 87|44|65] [--force]   # default 87; native accounts: 87 or 44
mldsa-cli ed25519-keygen --out payer.json            # throwaway fee payer (Solana JSON keypair, 0600)
mldsa-cli pubkey --key mldsa-key.json [--base64]
mldsa-cli native-address --key mldsa-key.json
mldsa-cli sign   --key mldsa-key.json --msg-hex 68656c6c6f [--ctx-hex ..]
mldsa-cli verify --key mldsa-key.json --msg-hex 68656c6c6f --sig-hex ..   # or --pubkey-hex .. [--param 87|44|65]

# Precompile-only smoke transaction (one self-contained ML-DSA instruction; 7457 bytes at -87, 3970 at -44)
mldsa-cli verify-send --url http://127.0.0.1:18899 --key mldsa-key.json --payer payer.json [--msg-hex ..]

# Hybrid: ML-DSA instruction + Ed25519 precompile instruction over the same message
mldsa-cli hybrid-send --url http://127.0.0.1:18899 --key mldsa-key.json --ed25519 ed.json \
    --payer payer.json --msg-hex 78312d6d6c647361

# Native ML-DSA accounts (enable_mldsa_accounts; ML-DSA-87 or ML-DSA-44 keys, see below)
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
| `hybrid-send`, 8-byte message | 4094 bytes (the message can be at most 10 bytes within 4096 bytes) |

`hybrid-send` keeps the message once, inside the ML-DSA instruction. The Ed25519 instruction reads it from
instruction 0, at `message_instruction_index = 0`. If the transaction is larger than 8192 bytes (the v1 limit with
`enable_tx_v1_8k`), the CLI refuses to build it and prints how many bytes it is over. Between 4097 and 8192 bytes it
builds and sends it, with a note on stderr that the cluster needs `enable_tx_v1_8k` (4096 bytes without it).

## Native ML-DSA accounts

`account transfer` follows the wire format in `docs/mldsa/native-accounts.md`. The fee payer and only
signer is the native address (v2, off-curve): the first `bump` in 255..0 for which
`sha256("x1-mldsa-account-v2" || p || pk || bump)` is not an Ed25519 point (`p` = 44 or 87, the parameter-set byte),
so no Ed25519 key can ever sign for it. The same seed gives different addresses at the two levels.

Native accounts support ML-DSA-44 and ML-DSA-87 keys. ML-DSA-65 is not a native scheme: `native-address`,
`account airdrop` and `account transfer` refuse 65 keys. Signature slot 0 holds
`sha256(sig) || sha256(0x01 || sig)[..24] || scheme || b"x1mldsa"`, with the magic at the end so no 20-byte window of
the transaction id is constant. An auth instruction to `MLDSAAccountAuth111…`
(no accounts) carries `num_entries=1 | version=1 | signer_index | scheme | public key | signature`. The scheme tag
sets the entry size. The signature covers the message with the auth signature bytes zeroed, using context
`x1-mldsa-account-v1` at both levels.

| level | scheme tag | public key | signature | auth data | transfer | hybrid (+ Ed25519 co-signer) |
|---|---|---|---|---|---|---|
| ML-DSA-44 | 1 | 1312 | 2420 | 3736 bytes | 4000 bytes | 4114 bytes |
| ML-DSA-87 | 3 | 2592 | 4627 | 7223 bytes | 7487 bytes | 7601 bytes |

Tag 2 is reserved for ML-DSA-65 and rejected. The hybrid row is a native-account transfer plus a transfer from an
Ed25519 co-signer, which signs the final message (built with `native::build_transaction`).

- Feature gates: `enable_mldsa_accounts` for any native account. ML-DSA-87 also needs `enable_mldsa_87` and,
  because every -87 transaction is over 4096 bytes, `enable_tx_v1_8k`. With a gate off, the transaction is rejected.
  Gate IDs: `docs/mldsa/rollout.md`.
- Default compute-unit limit 1000 and loaded-data limit 64 KiB at both levels. The CLI does not hard-code fees. After
  sending, it prints the fee the cluster charged (from `getTransaction`); use `getFeeForMessage` to quote one in
  advance.
- `--tamper` corrupts the ML-DSA signature and updates the slot hash to match, so only the ML-DSA check fails.
- `native::verify_transaction` checks a built transaction locally the way the validator does (auth layout, scheme and
  entry size, slot, address, ML-DSA signature, Ed25519 co-signers). A -44 signature in a -87 entry, a 44/87 tag
  mismatch, or tag 2 all fail.
- The ML-DSA-44 transactions are byte-identical to the native-accounts reference builder
  (`x1_mldsa_account::builder::transfer`), and its verifier accepts them. The ML-DSA-87 transfer and hybrid are
  byte-identical between this CLI and the JS SDK (pinned hashes in both test suites).
- Address vectors: `testdata/native-address-v2-vectors.json` holds `vectors` (ML-DSA-44) and `vectors_87` (ML-DSA-87,
  same seeds), and both the Rust and JS tests check them.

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
tools/mldsa-cli/scripts/native-smoke.sh [--level 87|44] http://127.0.0.1:48899 /tmp/mldsa-native-smoke [GATE_OFF_URL]
```

This runs a native-account airdrop, transfers with and without preflight, and a tampered transfer (must fail).
The default `--level 87` uses an ML-DSA-87 key (`keys/native-87.json`, rows suffixed `-87`); the cluster then needs
`enable_mldsa_87` and `enable_tx_v1_8k` as well. `--level 44` uses an ML-DSA-44 key. With an ML-DSA-87 key, the gate-off row accepts any rejection unless
`GATE_OFF_EXPECT=error:TEXT` names one.
