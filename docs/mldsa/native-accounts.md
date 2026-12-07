# Native ML-DSA accounts

Status: part of the combined ML-DSA release (originally PR #67), behind the
inactive-by-default feature `enable_mldsa_accounts`
(`J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh`). The feature key is an X1
dev-team key; rotate it before the public release. Design notes and risks;
the byte-level reference is [TECH-DESIGN-GUIDE.md](TECH-DESIGN-GUIDE.md) §4.4–§6.

The ML-DSA vault program is the alternative that needs no change to
transaction processing: it verifies through the precompile or the
`sol_mldsa_verify` syscall. Native accounts are the
consensus-level next step: an ML-DSA key controls an ordinary address that can
sign and pay fees with no Ed25519 key anywhere in the transaction.

## Summary

| | |
|---|---|
| Address | v2, off-curve: first `sha256("x1-mldsa-account-v2" \|\| 44 \|\| ml_dsa_44_public_key \|\| [bump])` for bump 255, 254, ... that is **not** a valid Ed25519 point |
| Algorithm | ML-DSA-44 (FIPS 204), pure, context `"x1-mldsa-account-v1"` (unchanged; only the address domain moved to `-v2`); ML-DSA-87 with the same context behind `enable_mldsa_87`, see [mldsa-87.md](mldsa-87.md) |
| Transaction | v1 (SIMD-0385) only, 4,096 bytes (8,192 with `enable_tx_v1_8k`); layout unchanged |
| Scheme tag | in the signer's 64-byte signature slot (`commitment(sig) \|\| tag \|\| "x1mldsa"`) |
| Key + signature | one auth instruction to `MLDSAAccountAuth111111111111111111111111111` |
| Signed bytes | serialized v1 message with the auth signature bytes zeroed |
| Verification | CPU, in sigverify / replay / bank / RPC, before fees are charged |
| Cost model | `MLDSA_VERIFY_COST` = 14,400 CU per ML-DSA-44 signer; `MLDSA_87_VERIFY_COST` = 38,400 CU per ML-DSA-87 signer (`enable_mldsa_87`) |
| Fee (X1 model) | auth instruction = 14,400 CU per signer (builtin pricing) |
| Size | ML-DSA-44 native transfer = 4,000 bytes (96 bytes headroom); ML-DSA-87 = 7,487 bytes (needs `enable_tx_v1_8k`); one ML-DSA signer per tx |

Code: `mldsa-account` crate (`x1-mldsa-account`): address derivation, layout,
verifier and (feature `builder`) a transaction builder; example
`mldsa_account_smoke` (keygen / airdrop / transfer against a validator).

## Address (v2, off-curve)

```
for bump in 255, 254, ..., 0:
    h = sha256(b"x1-mldsa-account-v2" || 44 || ml_dsa_44_public_key || [bump])
    if h is not a valid compressed Ed25519 point:   # same check as Pubkey::is_on_curve
        return (Pubkey(h), bump)
# all 256 candidates on the curve (probability 2^-256): the key is unusable
```

Like a PDA, the address is forced off the Ed25519 curve, so **no Ed25519
private key exists for it**. The first prototype used the raw digest
`sha256("x1-mldsa-account-v1" || 44 || pk)`; about half of those digests are
valid Ed25519 points, and an attacker able to compute Ed25519 discrete logs
(the quantum threat this feature is about) could then derive a private key
and spend from the "post-quantum" address with an ordinary Ed25519
signature. With v2 that is impossible: an Ed25519 signature only verifies
against a key that decompresses to a curve point. The grind costs ~2 SHA-256
on average; the bump is not on the wire, verifiers recompute it from the
public key. Shared test vectors: `mldsa-account/tests/native-address-v2-vectors.json`.

## Wire format

The v1 layout is not modified. Encoding the new signer type *inside* the
existing format means every serializer, the ledger, replay, RPC and existing
decoders round-trip these transactions unchanged; a node without the feature
sees an Ed25519 signature that fails to verify, never a parse error.

Signature slot of an ML-DSA signer:

```
0   56  sha256(sig) || sha256(0x01 || sig)[..24]
56  1   scheme tag (1 = ML-DSA-44, 3 = ML-DSA-87, 2 reserved; Ed25519 = any slot without the magic)
57  7   "x1mldsa"
```

The magic's last byte puts the Ed25519 scalar `S` above the group order, so a
marker slot is never a canonical Ed25519 signature. The commitment comes first
because the status cache indexes signatures by a 20-byte slice at a random
offset: a constant prefix made all ML-DSA transaction ids collide in
`getSignatureStatuses` (found on localnet with an earlier layout).

Auth instruction data (no accounts; exactly one entry, see Risks):

```
0   1     num_entries
1   1     version = 1
2   ...   one entry: signer_index u8 | scheme u8 | public key | signature
          ML-DSA-44: 1312 + 2420 (3734 bytes); ML-DSA-87: 2592 + 4627 (7221 bytes)
```

The ML-DSA signature covers `VersionedMessage::serialize()` with the
signature bytes of every auth entry set to zero, so it binds the fee payer,
all keys, the blockhash, the config and every instruction, including the
entry's own index, scheme and public key. Verification requires: feature
active, v1 message, exactly one auth instruction referencing no accounts, a
one-to-one match between entries and ML-DSA slots,
`slot == commitment(sig) || tag || magic`, `derive_address(pk) == account_keys[i]`
(off-curve v2 address), and a valid ML-DSA signature. The verifier runs all
structural and hash checks for every slot first, then the Ed25519
signatures, and only then the ML-DSA signatures (the expensive step).

## Where it is enforced

* **TPU sigverify** (`perf::sigverify`): ML-DSA slots verified on the CPU
  together with the Ed25519 slots of the same packet; feature flag read from
  the working bank like `enable_tx_v1`. Tachyon has no GPU sigverify path; a
  GPU path would have to route packets with ML-DSA slots to the CPU (they are
  detectable from the 7-byte magic without parsing the message).
* **Replay** (`entry::UnverifiedSignatures::verify`): ML-DSA transactions are
  verified per transaction; the gate is enforced earlier in
  `Bank::verify_transaction_with_serialized_message` (all modes).
* **Bank** `verify_transaction` (banking-stage SDK path, blockstore): same
  verifier; `SignatureFailure` when the gate is off.
* **RPC** `sendTransaction` / `simulateTransaction`: same verifier for
  preflight / `sigVerify`, and a clear `InvalidParams` error ("feature
  enable_mldsa_accounts ... is not active") when the gate is off, even with
  `skipPreflight`.
* **Bank `check_transactions`** (every execution path: banking stage,
  replay, simulation): gate off, a transaction with an ML-DSA slot is
  rejected (`SignatureFailure`, no fee); this covers transactions that passed
  TPU sigverify on one fork and are executed on another where the gate is
  not active. Gate on, a transaction that invokes the auth program but has
  no ML-DSA slot is rejected the same way.
* **Simulation** with `sigVerify: false`: an unsigned transaction (all-zero
  signature slot) is simulated normally (the bank does not reject it for
  carrying an auth instruction without a marker slot, because an all-zero
  slot can never pass signature verification on a real path). Wallets can
  preview fees and effects before signing. The gate still applies: with the
  feature off the auth program does not exist.
* **Execution**: the auth instruction is a precompile registered with the
  feature; it only re-checks structure and uses no compute units. It can only
  succeed in a transaction whose ML-DSA signatures were verified (above), so
  its success always means a real ML-DSA verification ran. Programs should
  still check the signer flag of the ML-DSA address, not the presence of the
  auth instruction in the Instructions sysvar. Feature off: the program id
  does not exist (`ProgramAccountNotFound`).

## Costs and fees

Verifying the account signer (ML-DSA-44 over a ~3.8 KB message with the
context) takes ~26 us with the AWS-LC backend used on x86_64 validators
(`x1-mldsa-verify`; ML-DSA-87 ~65-70 us, a 2.41-2.65x ratio). The price was set
when the RustCrypto verifier took ~96-132 us and is kept as a conservative
anchor (ML-DSA-87 = 8/3 of it, see [mldsa-87.md](mldsa-87.md)). The
cost model charges the same `MLDSA_VERIFY_COST` (480 x 30 = 14,400 CU) as
the ML-DSA-44 precompile per auth entry (38,400 CU for ML-DSA-87), **only while `enable_mldsa_accounts` is
active**. Auth entries have their own counter
(`num_mldsa_account_signatures`); with the gate off the auth program id is
priced exactly like any unknown program, as before this feature existed.
Otherwise a validator with this code but the gate off would compute
different block costs than an older leader and could reject its blocks. The X1
fee is compute-unit based; with the feature active the auth instruction is
priced as a builtin at 14,400 CU per signer (otherwise it would be charged the
200,000-CU non-builtin default). A native transfer costs
(150 + 14,400) x 10 = 145,500 lamports.

Interaction with `enable_mldsa_fee_model` (ML-DSA precompile pricing): the two
gates price different program ids and are additive. A transaction that has a
native ML-DSA signer *and* an ML-DSA precompile instruction pays both.

## What mainnet would still need

* **Transaction size.** One ML-DSA-44 signer nearly fills a 4 KB v1
  transaction (4,000 of 4,096 bytes); `enable_tx_v1_8k` gives room for more
  instructions and for ML-DSA-87 (7,487 bytes). Multisig with several native
  ML-DSA signers is not supported (one ML-DSA signer per transaction);
  programs can use **registered keys** with `sol_mldsa_verify` instead.
  Signature aggregation is not available for lattice schemes.
* **Validator identity and vote keys.** Out of scope here. Votes are
  Ed25519 (and BLS for Alpenglow). Moving them to ML-DSA multiplies vote
  bandwidth (~2.4 KB per signature) and verify cost; this needs its own
  design (hybrid identity, vote-signature aggregation alternatives).
* **Gossip / turbine / repair.** Node identities sign gossip CRDS values and
  shreds with Ed25519. A PQ migration there is a separate protocol change.
* **GPU / SIMD sigverify.** Any accelerated sigverify must detect ML-DSA slots
  and either verify ML-DSA itself or pass them to the CPU. Packet
  prioritization must account for the ML-DSA verify cost per packet (~26 us
  for ML-DSA-44 with AWS-LC, ~65-70 us for ML-DSA-87).
* **Hardware wallets.** Ledger-class devices need ML-DSA-44 signing (~2.5 KB
  signature, larger stack/RAM), a display flow for v1 messages, and the
  zero-the-signature signing payload. Hedged (randomized) signing should be
  the default on devices; the reference builder is deterministic. Either way
  a wallet must resend the same signed bytes on retry, never re-sign (see
  "Signature malleability" below).
* **Wallets, SDKs, explorers.** Explorers should decode the auth instruction,
  show the scheme tag, and display the ML-DSA address derivation. Wallet SDKs
  need the builder (web3.js / Rust). Transaction ids still come from slot 0.
* **Ed25519 to PQ migration.** Existing Ed25519 addresses cannot be
  re-keyed in place (the address *is* the key). Paths: (1) move funds to a
  new ML-DSA address while Ed25519 is still trusted; (2) an opt-in on-chain
  "rotation record" that binds an Ed25519 address to an ML-DSA key and, after
  a cutoff, requires the ML-DSA key for that address (needs sigverify to
  read state); (3) the vault program as an interim custody layer. Programs
  that derive PDAs from user keys are unaffected (PDAs have no key).
* **Policy for Ed25519 after a quantum break.** Freezing or rate-limiting
  Ed25519-only spends is a social/governance decision; native ML-DSA
  accounts only provide the destination.

## Risks

* **New consensus-critical parser and verifier.** The v1 scanner and the
  ML-DSA verifier run on every packet that carries the magic. Both are
  bounds-checked and fuzzable, but they are new attack surface. The verifier
  is AWS-LC (`aws-lc-sys =0.47.0`, version-checked at start-up) on x86_64 and
  RustCrypto `ml-dsa =0.1.2` elsewhere, differentially tested against each
  other; the RustCrypto crate has not had an independent audit.
* **DoS.** An account-signer verify costs ~26 us (ML-DSA-44) or ~65-70 us
  (ML-DSA-87) on x86_64. Sigverify cost per packet rises;
  the magic lets the leader deprioritize or rate-limit such packets.
* **Signature-derived indexes.** Anything that indexes transactions by a
  partial signature (status cache: 20-byte slice) needs the slot to be
  high-entropy everywhere; the layout guarantees that, and a unit test checks
  every window.
* **Signature malleability / transaction id / replay.** The id commits to
  the ML-DSA signature. ML-DSA is believed strongly unforgeable, so a third
  party cannot produce a second valid signature for the same message. The
  key holder can (hedged signing). Because the ML-DSA signature is
  instruction data, a second signature gives a **different message hash**,
  and the message hash is the status-cache replay key: the re-signed
  transaction is a new transaction and executes again. Consequences:
  * **Exactly one ML-DSA signer per transaction** is enforced
    (`MAX_AUTH_ENTRIES = 1`). With two ML-DSA signers, either one could
    re-sign and replay the transaction while the other's signature stays
    valid (each signs the message with all auth signatures zeroed). One
    ML-DSA signer plus Ed25519 co-signers is safe: the Ed25519 signers sign
    the full message, including the ML-DSA signature.
  * The sole ML-DSA signer can create several valid transactions from one
    intent, against itself only. Clients must resend the same signed bytes
    on retry and never re-sign an unexpired transaction.
  * Multiple ML-DSA signers need a signature-independent dedup key (for
    example the message hash over the signing payload, gated), which
    changes a consensus value at every message-hash call site; left for a
    later design.
* **Cross-scheme confusion.** A marker slot is a non-canonical Ed25519
  signature (S >= L), so it can never be confused with a valid one.
  Addresses are domain separated from vault PDAs and are **off the Ed25519
  curve** by construction (v2 bump grind), so no Ed25519 private key exists
  for them, even for an attacker who can compute discrete logs. A raw hash
  output is not enough: about half of all 32-byte strings decode to curve
  points, which is why v1 addresses were replaced.
* **Prototype limits.** One ML-DSA signer per transaction (enforced); v1 only; RPC still
  limits non-v1 transactions to 1232 bytes; no hardware-wallet support; no
  registered-key path; feature keypair is a development key.
