# ML-DSA validator identity keys

Decision of Dec 7: validator identity keys move to ML-DSA. Anyone who can forge Ed25519 signatures can forge a
validator's gossip, its shreds as leader and its votes. This document is the design. For each part it says what this
PR builds (**BUILT**, with the tests) and what is left for later (**PHASED**, with the reason).

Owner decisions of Dec 8 (all three **DECIDED**):

1. **Durable anchor: yes.** A commitment to the ML-DSA identity key is stored in the validator's vote account, set and
   changed with both signatures (node identity Ed25519 + ML-DSA). BUILT (section 5), gate
   `enable_mldsa_identity_anchor`.
2. **Slot-signature transport: a trailing signature FEC set.** BUILT end to end on the TowerBFT block path (section
   6), gate `enable_mldsa_slot_signatures`: the leader appends it, turbine / retransmit / sigverify / repair /
   blockstore carry it as ordinary shreds, and replay rejects a slot whose anchored leader did not sign it.
3. **Votes: wait for a post-quantum Alpenglow certificate.** No ML-DSA votes are built (section 8).

Owner decisions of 2026-12-08 (later the same day, both **DECIDED**):

4. **Slot-signature bandwidth stays as built**: one extra FEC set per slot, 77,792 B on the wire, about 194 KB/s per
   node at 400 ms slots (section 6, "Costs"). Packing the record into the last entry FEC set is not planned.
5. **Anchored keys take effect one block after the change, on the same fork**, not at the next epoch stake snapshot.
   BUILT (section 6a): the key comes from the slot's parent bank, read from the leader's primary vote account in the
   epoch stake snapshot. Activation delay D = 1 block, the same for set and rotate.

Three gates, all new, all inactive by default: `enable_mldsa_identity_binding` (gossip only),
`enable_mldsa_identity_anchor` (vote program) and `enable_mldsa_slot_signatures` (block format and replay). While they
are inactive, gossip, shreds, votes, vote accounts and bank hashes are identical to a node without this code.

## Status

| part | status | where | tests |
|---|---|---|---|
| ML-DSA identity key type, key file, `mldsa-cli identity-keygen` | BUILT | `mldsa-identity/src/keypair.rs`, `tools/mldsa-cli` | `keypair::tests::*`, `mldsa-cli` tests |
| Validator flag `--mldsa-identity <PATH>` (loaded, level checked, short pk logged) | BUILT | `validator/src/commands/run/{args,execute}.rs`, `ValidatorConfig::mldsa_identity` | `validator` arg tests, e2e runs `identity-on`, `identity-off` |
| Binding record: ML-DSA key bound to the Ed25519 identity, rotation by the old ML-DSA key | BUILT | `mldsa-identity/src/binding.rs` | `binding::tests::*` |
| Binding in gossip: chunked CRDS value, gate, old-node isolation, staked-only | BUILT | `gossip/src/{crds_data,cluster_info,protocol}.rs` | `gossip` `mldsa_identity_tests::*` |
| Identity -> ML-DSA key cache (pin, refresh, rotation, replay, capacity) | BUILT | `mldsa-identity/src/cache.rs`, `core/src/mldsa_identity_service.rs` | `cache::tests::*`, service tests |
| Durable anchor: key commitment in the vote account, set / rotate with both signatures (vote-program instruction) | BUILT (`enable_mldsa_identity_anchor`) | `mldsa-program/src/identity_anchor.rs` (bytes), `programs/vote/src/mldsa_identity_anchor.rs` (rules), `mldsa-identity/src/anchor.rs` (client), `mldsa-cli identity-anchor` | `runtime` `test_mldsa_identity_anchor_*` (set, rotate, wrong ML-DSA signature, wrong identity, missing signer, replays, gate off + bank hash), `identity_anchor::tests::*`, e2e `anchor-*` |
| Pins from the on-chain anchor (root bank), precedence over gossip | BUILT | `MlDsaIdentityCache::set_onchain_anchors`, `core/src/mldsa_identity_service.rs` | `cache::tests::onchain_anchor_takes_precedence_over_gossip` |
| Per-slot ML-DSA signature over the shred merkle root: sign / verify library | BUILT | `mldsa-identity/src/slot_root.rs`, `ledger/src/shred/mldsa_slot_root.rs` | `mldsa_slot_root::tests::*` (real merkle shreds) |
| Trailing signature FEC set: leader, turbine, retransmit, sigverify, repair, blockstore | BUILT (`enable_mldsa_slot_signatures`) | `turbine/src/broadcast_stage/standard_broadcast_run.rs`, `ledger/src/blockstore.rs` | `test_slot_finish_with_mldsa_slot_signature`, `signature_fec_set_roundtrip_and_checks`, local cluster |
| Replay check: anchored leader without a valid signature -> dead slot | BUILT (`enable_mldsa_slot_signatures`) | `ledger/src/blockstore_processor.rs`, `core/src/replay_stage.rs` | `test_process_blockstore_mldsa_slot_signature::*` (10 cases), `test_dead_fork_invalid_last_tick`, local cluster `test_mldsa_slot_signatures_three_nodes`, e2e `anchor-*` |
| Anchor lookup: primary vote account (epoch stake snapshot), key from the parent bank (D = 1 block), snapshot floor | BUILT (section 6a) | `leader_identity_anchors` in `ledger/src/blockstore_processor.rs` | `x1_anchor_lookup::*` (8 tests), local cluster, e2e `anchor-on` A5, `anchor-nokey` R1 |
| Leader key choice per slot, `--mldsa-identity-next` for rotations | BUILT | `select_slot_signing_key` (`ledger/src/shred/mldsa_slot_root.rs`), broadcast stage, `ValidatorConfig::mldsa_identity_next` | `test_select_slot_signing_key`, `x1_anchor_lookup::test_x1_anchor_rotation_in_the_leaders_own_slot`, validator arg tests, local cluster (node 0 rotates), e2e `anchor-on` A5 |
| Slot signatures on the Alpenglow block path (block markers, double-merkle block id) | PHASED | – | – |
| Gossip values signed with ML-DSA (batched) | PHASED | – | – |
| Votes signed with ML-DSA | DECIDED: wait for a post-quantum Alpenglow certificate | – | – |
| QUIC TLS identity, repair requests, ping/pong on ML-DSA | PHASED | – | – |

## 1. What the identity key signs today

| use | signer | where | effect of a forged Ed25519 signature |
|---|---|---|---|
| gossip values (`CrdsValue`: ContactInfo, votes, EpochSlots, DuplicateShred, ...) | node identity | `gossip/src/crds_value.rs` | fake addresses (eclipse), fake gossip votes, fake duplicate proofs |
| prune / pull request / ping / pong | node identity | `gossip/src/protocol.rs`, `ping_pong.rs` | pruning a node out of push trees; address spoofing |
| shreds: merkle root of every FEC set (and the retransmitter signature of resigned shreds) | slot leader's identity | `ledger/src/shred/merkle.rs`, `ledger/src/sigverify_shreds.rs`, `turbine/src/sigverify_shreds.rs` | a forged block for a slot where the victim is leader (equivocation in its name) |
| repair requests | node identity | `core/src/repair/serve_repair.rs` | repair DoS in another node's name |
| TPU QUIC TLS certificate (staked QoS) | node identity | `streamer`, `tls-utils` | using a staked node's bandwidth share |
| vote transactions | authorized voter (often the identity as fee payer) | `vote` program, `core/src/voting_service.rs` | votes in the victim's name: lockouts, fork choice, rewards |

The leader schedule is keyed by the identity pubkey (`ledger/src/leader_schedule_cache.rs`, stake from vote accounts'
`node_pubkey`). That stays as it is: the ML-DSA key is looked up from the identity, never the other way round.

## 2. Sizes and measured costs

ML-DSA-87: public key 2,592 B, signature 4,627 B. ML-DSA-44: 1,312 B / 2,420 B. A gossip or shred packet is 1,232 B,
and a gossip packet carries at most 1,188 B of values (`PUSH_MESSAGE_MAX_PAYLOAD_SIZE`). No ML-DSA signature fits a
packet next to the data it signs.

Measured on this development machine (Intel Xeon, `cargo run --release -p x1-mldsa-identity --example
identity_bench -- 1000`). Signing uses RustCrypto `ml-dsa`, deterministic. Verifying uses AWS-LC through
`x1-mldsa-verify`, the same entry point as every other ML-DSA verify in the validator.

| | ML-DSA-87 | ML-DSA-44 |
|---|---|---|
| sign (slot root, deterministic) | 866 µs | 435 µs |
| verify (slot root, AWS-LC) | 62 µs | 24 µs |
| binding: assemble chunks + decode + verify | 76 µs | 31 µs |
| encoded binding (no rotation) | 7,262 B, 8 chunks | 3,775 B, 4 chunks |
| encoded binding with a rotation from an -87 key | 11,922 B, 12 chunks | 8,435 B (from -87), 9 chunks |
| slot root signature record | 4,701 B | 2,494 B |

## 3. The identity key (BUILT)

* **Key file**: the `mldsa-cli` key file (`{"kind":"x1-mldsa-key","version":1,"parameter_set":87,"seed":…,"public_key":…}`,
  the 32-byte FIPS 204 seed, mode 0600, the stored public key checked against the seed on load). An identity key must be
  level 87 (default) or 44; 65 and Ed25519 keypair files are refused. `mldsa-cli identity-keygen --out <path> [--param 44]`
  writes one and prints its short form only. `Debug` of the key prints the level and the short commitment, never the seed.
* **Short form** in logs: `87:1a2b..9f0e`, the level and the first and last four hex digits of
  `key_commitment = sha256("x1-mldsa-identity-key-v1" || level || public_key)`.
* **Contexts** (FIPS 204 context strings; the identity key signs nothing else, and nothing caller-chosen):
  `x1-mldsa-identity-binding-v1`, `x1-mldsa-identity-rotation-v1`, `x1-mldsa-slot-root-v1`,
  `x1-mldsa-identity-anchor-v1`. `mldsa-cli sign` refuses
  them, like the native-account context. The precompile and the syscall do not refuse them. A user who verifies an
  identity signature on chain gains nothing from it, and changing what the precompile accepts would need a new gate.
* **Validator flag**: `--mldsa-identity <PATH>` (also on `tachyon-test-validator`). The key is loaded and checked at
  start-up, and a bad file stops the validator. The short form is logged and the key goes into
  `ValidatorConfig::mldsa_identity`. The gate does not affect loading. It decides whether the binding is published.
* **Hot swap** (`set-identity`): the binding names the identity. When the node identity changes, the service publishes
  a new binding for the new identity with the same ML-DSA key. An operator who moves a staked identity to a standby
  machine moves the ML-DSA key file with it.

## 4. Binding the ML-DSA key to the node identity (BUILT)

### Record

```text
payload   = version:u8 (=1) || identity:[u8;32] || level:u8 || public_key || issued_at:u64 LE (ms)
            || has_rotation:u8 [|| prev_level:u8 || prev_commitment:[u8;32]]
encoded   = payload [|| rotation_signature] || signature
signature          = ML-DSA.Sign(new key,  payload, "x1-mldsa-identity-binding-v1")
rotation_signature = ML-DSA.Sign(prev key, payload, "x1-mldsa-identity-rotation-v1")
```

Each direction is signed. The ML-DSA key signs the identity: this is proof of possession, so nobody can claim
somebody else's ML-DSA key. The identity signs the record: every gossip chunk that carries it is an Ed25519-signed
`CrdsValue` from that identity, and the cache requires chunk signer == `identity`. Decoding is strict: exact lengths for
the levels named, no trailing bytes.

### Transport: a new CRDS value, chunked

`CrdsData::MlDsaIdentityBindingChunk { from, wallclock, binding_hash, index, num_chunks, bytes }` is the last variant
(bincode tag 14; v4.1 knows tags 0 to 13), with label `MlDsaIdentityBindingChunk(index, from)`. Each chunk carries at most 1,000 bytes. The
serialized value is 64 + 4 + 32 + 8 + 32 + 1 + 1 + 8 + 1,000 = 1,150 B, which fits the 1,188-byte payload of a push
or pull-response packet on its own. An ML-DSA-87 binding takes 8 chunks, -44 takes 4, and a rotation takes up to 12.
The maximum is 16 (`sanitize` rejects anything else). A node assembles the chunks it holds for an origin, picks the
newest complete set with the same `binding_hash`, checks the SHA-256, decodes, verifies with AWS-LC and applies the
cache rules.

ContactInfo was considered as the carrier and rejected. ContactInfo has TLV extensions that look forward-compatible,
but a v4.1 node keeps only the extensions it knows (`tlv::parse` in `ContactInfo::try_from`). When it relays the value
it re-serializes without the unknown ones, so the Ed25519 signature no longer verifies at the next hop. Any new
ContactInfo extension would break ContactInfo propagation through v4.1 nodes. A new CRDS value cannot do that.

### Old nodes and the gate

* **Gate inactive** (default): `ClusterInfo::push_mldsa_identity_binding` produces nothing. The ingress filter drops
  any chunk a peer sends, and the egress push and pull-response filters never forward one. Packet splitting is
  unchanged when there are no chunks (`split_crds_values` equals `split_gossip_messages` then; tested). Gossip bytes
  are identical to a node without this code.
* **Gate active**: the cluster is expected to have upgraded before activation (see the rollout rule). A v4.1 node that
  is still running cannot decode a packet that holds the new variant. bincode rejects the unknown tag and the whole
  packet is dropped, with no crash. So every chunk travels in a packet of its own (`protocol::split_crds_values`), and
  such a node loses only those packets, never a vote or a ContactInfo that shares a packet with a chunk. The cost is
  bounded waste: its pull requests never list chunk hashes, so new nodes may keep offering chunks in pull responses,
  within the existing pull-response byte budget.
* **Staked only**: chunks from unstaked origins are not forwarded or stored once the cluster has enough staked nodes,
  the same rule as other consensus-related values (`crds_filter.rs`).
* **Activation timing**: each node reads the gate from its root bank, once a second. Nodes flip within the same few
  seconds around the epoch boundary. Chunks dropped by a node that had not flipped yet come back through pull.

### Refresh and bandwidth

The binding (`issued_at` = start-up time) is signed once. Its chunks are re-pushed with a new gossip wallclock every
hour, Ed25519 only, the same bytes. That keeps them well inside the staked-value timeout, which is one epoch. A
re-push of an unchanged binding costs a receiver one hash lookup and no ML-DSA verify (the cache sees `Stale` before
verifying). Load per receiving node with N staked validators: N × 9.2 KB per hour. For N = 1,000 that is 2.6 KB/s.
A node joining the cluster pulls N × 9.2 KB once (9.2 MB for N = 1,000). Each new binding costs one ML-DSA verify:
76 µs at -87.

### Cache rules (`MlDsaIdentityCache`)

* The chunk signer must equal the binding's identity, and the binding signature must verify.
* First binding for an identity: **pinned** (trust on first use).
* Same key, larger `issued_at`: refreshed. The same or a smaller `issued_at` is `Stale`, so replaying an older
  binding has no effect.
* A different key is accepted only as a **rotation**: `prev_commitment` names the pinned key, the pinned key signed it,
  and it is newer. Anything else is `RebindWithoutRotation`.
* Capacity: 8,192 identities (`CRDS_UNIQUE_PUBKEY_CAPACITY`).

Why a later Ed25519 break cannot re-bind: the attacker can sign gossip chunks as the victim. The attacker cannot
produce the rotation signature of the victim's pinned ML-DSA key. Every node that has pinned the honest binding
refuses the forged one.

The pin alone is in memory: a node that starts after an Ed25519 break, and whose first view of a victim is the
forged binding, would pin the forged key. The durable on-chain anchor (section 5) closes that gap: it is in the bank
(and so in every snapshot), the same on every node, and survives restarts.

### Precedence: on-chain anchor over gossip

Once `enable_mldsa_identity_anchor` is active, the identity service loads the anchors from the **root bank's** vote
accounts each time the root moves and they changed (`MlDsaIdentityCache::set_onchain_anchors`; one SHA-256 per
anchored account, only when a record's magic matches):

* an identity **with** an anchor accepts only a gossip binding whose key is an anchored key (same level, and the
  anchor commitment recomputed from the binding's public key matches). That binding replaces whatever was pinned (the
  chain already authorized the key, no gossip rotation record is needed), and a pinned key that no anchor names is
  dropped as soon as the anchors are loaded;
* an identity **without** an anchor follows the trust-on-first-use rules above.

Replay never reads gossip: its slot-signature rule (section 6) uses only the bank's vote accounts, which every node has
in the same state. A gossip pin is a per-node view (it depends on what a node saw and when), so using it to accept or
reject a block would let two honest nodes disagree about the same block. The owner's wording ("a leader with a pinned
key, gossip binding or on-chain commitment") is therefore implemented as: on-chain commitment = enforced in replay;
gossip binding = pinned, logged and cross-checked against the anchor, never consensus.

## 5. Durable anchor in the vote account (BUILT, `enable_mldsa_identity_anchor`)

### Where: the last 128 bytes of the vote account

A vote account is 3,762 bytes (`VoteStateV4::size_of()`, kept equal to V3's so that no account is resized). The vote
state is bincode-serialized from offset 0 (`set_state`: bincode into the account's prefix, the rest untouched), and a
V4 state is at most 2,341 B: 2,181 B of fields at their maximum (BLS key, 31 landed votes, root, 64 epoch credits) +
40 B per authorized voter, of which the vote program keeps at most 4 (epochs current - 1 ..= current + 2, purged on
every vote and authorize). That leaves 1,293 B before the record (tested, section 13). Bytes 3,634..3,762 are
therefore never written by the vote state, and every deserializer of `VoteStateVersions` (validator, RPC, clients) ignores trailing bytes. The
record goes there: **in the vote account, with no change to the vote-state serialization, the account size or any
client parser**. Writers of vote accounts, audited:

| writer | effect on the record |
|---|---|
| every vote-program instruction (`set_state`: bincode `serialize_into` the prefix) | kept |
| fee collection, epoch rewards, timestamps (lamports / prefix) | kept |
| Alpenglow per-slot vote rewards (`runtime/src/block_component_processor/vote_reward.rs`, rebuilds the account) | kept once `enable_mldsa_identity_anchor` is active (copied over; before the gate the record cannot exist) |
| full withdraw (`deinitialize_vote_account_state`: zero-fill, account closed) | erased with the account |

A V3 serialization (and stale bytes left after a V3 -> V4 conversion) can reach this range, so the record carries a
magic and a check hash, is read only from an account whose state is V4 (tag 3), and the instruction requires V4.

### Bytes (`x1_mldsa_program::identity_anchor`, the single specification)

```text
commitment = SHA-256("x1-mldsa-identity-anchor-commitment-v1" || level:u8 (44|87) || ML-DSA public key
                     || node identity:[u8;32] || vote account:[u8;32])

record (128 B at offset 3,634):
  0..8    magic "X1MLDSAI"          8       version (1)        9      level (44|87)     10..16 zero
  16..24  sequence:u64 LE (1 for the first set, +1 per change)  24..32 slot of the last change:u64 LE
  32..64  node identity the commitment was made for           64..96 commitment
  96..128 check = SHA-256("x1-mldsa-identity-anchor-record-v1" || bytes 0..96)

vote instruction data (38 B): tag:u32 LE = 0x58314941 ("AI1X") || op:u8 (0 set, 1 rotate) || level:u8 || commitment:[u8;32]
  accounts: [0] vote account (writable), [1] node identity (signer)

signed message (107 B, ML-DSA context "x1-mldsa-identity-anchor-v1"):
  version (1) || op || vote account || node identity || level || commitment || sequence:u64 LE (the record's current
  sequence, 0 if none)
```

### Both signatures

* **Ed25519**: the node identity (the vote state's `node_pubkey`) is instruction account 1 and must sign the
  transaction.
* **ML-DSA**: the transaction carries an ML-DSA precompile instruction (`MLDSASigVerify111…`, verified by AWS-LC
  before any instruction runs; if it fails nothing of the transaction is committed). The vote program finds it through
  the transaction context: one signature, all offsets inside that instruction, context `x1-mldsa-identity-anchor-v1`,
  message = the expected 107 bytes, level = the expected level, and a public key whose commitment is the expected one:
  * **set** (op 0): the new key signs its own commitment (proof of possession). Allowed only if the account has no
    record for its current node identity.
  * **rotate** (op 1): the **anchored** key signs the successor's level and commitment.

The precompile is the right machinery inside a builtin: the syscall is for SBF programs, and native ML-DSA accounts
authorize a signer, not a message. The vote program itself never runs ML-DSA.

**Replay protection**: the message includes the sequence, which every change increments. A signed set or rotation is
valid for exactly one change of one vote account by one node identity. A replayed set over an existing record is
`AccountAlreadyInitialized`; a replayed rotation no longer matches the sequence (`MissingRequiredSignature`).

**Node identity changes** (`UpdateValidatorIdentity`): the record names the identity it was made for. After the vote
account's node identity changes, the old record no longer counts (`AnchorRecord::for_identity`), the new identity
sets its own (op 0, with the new key's proof of possession) and the sequence continues, so no message signed for the
old identity can be replayed.

**Gate off**: the vote program decodes the instruction only when `enable_mldsa_identity_anchor` is active. Before, the
tag falls through to `limited_deserialize` and fails exactly like any unknown instruction (`InvalidInstructionData`),
no account changes, and the bank hash is the same as for the same transaction with garbage instead of the anchor
instruction (`test_mldsa_identity_anchor_gate_off_bank_hash_unchanged`).

**Why its own gate** rather than `enable_mldsa_identity_binding`: the binding gate is gossip-only and can be activated or
deactivated with no ledger effect. The anchor changes vote-program execution, account state and bank hashes. Tying them
together would make the harmless gossip gate a consensus gate.

### Cost (priced honestly)

| | ML-DSA-87 | ML-DSA-44 |
|---|---|---|
| precompile verify (per signature, fee model) | 38,400 CU | 14,400 CU |
| vote-program instruction (flat, as every vote instruction) | 2,100 CU | 2,100 CU |
| transaction size (set, measured; node identity pays the fee / separate fee payer) | 7,667 B / 7,763 B: needs `enable_tx_v1_8k` | 4,180 B / 4,276 B: needs `enable_tx_v1_8k` |
| fee (set, measured on the e2e validator, `mldsa-cli identity-anchor`, CU limit 45,000) | 440,630 lamports | – |

The 2,100 CU flat price covers the vote-program side: a scan of the transaction's instructions and SHA-256 over at most
2.7 KB (two commitments and a check hash), well under the cost of the vote instructions it is priced like. The
ML-DSA verify is charged by the precompile at the per-level price of the fee model. The anchor is set once per
validator and changed rarely.

### Operator flow

1. Generate the key: `mldsa-cli identity-keygen --out id.json`.
2. Restart the validator with `--mldsa-identity id.json` (it signs slots from then on, which is harmless before the
   anchor).
3. Anchor it: `mldsa-cli identity-anchor --vote-account <VOTE> --identity <node-keypair.json> --payer <payer> --key
   id.json` (reads the record's sequence from RPC). `mldsa-cli identity-anchor-show --vote-account <VOTE>` prints the
   record.
4. Rotate: restart the validator with both keys, `--mldsa-identity old.json --mldsa-identity-next new.json`, then
   `mldsa-cli identity-anchor ... --key old.json --new-key new.json`. The rotation applies from the next block on the
   fork that carries it, and the leader signs every slot with whichever of the two keys is anchored for it (section
   6a), so the rotation can land at any time. Later, restart with `--mldsa-identity new.json` alone.

Order matters for step 3: once the anchor lands (from the next block on), a leader that does not sign its slots with
the anchored key loses them.

## 6. Shreds: one ML-DSA signature per slot (BUILT, `enable_mldsa_slot_signatures`)

The leader already signs every FEC set's merkle root with Ed25519. Each FEC set also carries the previous FEC set's
root (the chained merkle root). So the merkle root of the slot's last entry FEC set commits to the whole slot. The
leader signs that one root with the ML-DSA identity key (`x1_mldsa_identity::SlotRootSignature`):

```text
payload   = version:u8 (=1) || slot:u64 LE || leader:[u8;32] || merkle_root:[u8;32]
signature = ML-DSA.Sign(identity key, payload, "x1-mldsa-slot-root-v1")
```

### Transport: the trailing signature FEC set

With the gate active and a key configured (`--mldsa-identity`), the leader (`StandardBroadcastRun`):

1. shreds the slot's last entries (ending with the final tick) **without** the last-in-slot flag;
2. signs the merkle root of that last entry FEC set (`self.chained_merkle_root`);
3. shreds one more data payload, the slot signature record, as the slot's **final FEC set** with last-in-slot. Its
   chained merkle root is the signed root. The slot's block id (the last FEC set's root) is that set's root.

```text
record = 0u64 (an entry count of zero) || 0x5831:u16 LE (X1 marker version; not a VersionedBlockMarker version)
         || version:u8 (1) || level:u8 (44|87) || vote account:[u8;32] || ML-DSA public key || signature
         7,263 B at ML-DSA-87, 3,776 B at ML-DSA-44   (ledger/src/shred/mldsa_slot_root.rs: SlotSignatureRecord)
```

The shape of an empty block-marker batch means no entry decoder can take it for entries. Everything else is the
existing machinery, unchanged: the set is ordinary merkle data and coding shreds, Ed25519-signed by the leader like every
shred (turbine sigverify and retransmit check them as usual), erasure-coded, stored in the blockstore under the next
indices, and repaired like any other shred (by index, and by "highest shred" since it holds the last index).

**Blockstore**: `get_slot_entries_with_shred_info` (RPC `getBlock`, ledger-tool, purge) skips a final range that is
this record, so readers see the slot's entries only. Replay uses
`get_slot_entries_with_shred_info_and_slot_signature(.., accept_slot_signature)`, which returns the record separately
only when the gate is active; with the gate off the record is decoded like any batch and fails (`EmptyEntryBatch`), as
on a node without this code.

### Replay rule

With the gate active (TowerBFT block path), once a slot is **full** (`confirm_slot_with_entries`, used by replay and by
start-up / ledger-tool processing alike):

* the leader's **anchor** is read from bank state only (`leader_identity_anchors`, section 6a): the record of the
  leader's primary vote account in the epoch stake snapshot, as of the slot's **parent bank** (the snapshot's
  record if the parent holds none for the leader);
* **record present**: it must decode strictly and verify (AWS-LC) over (slot, leader, chained merkle root of the
  slot's last shred); if the leader has an anchor, its key must be an anchored key (same vote account, level and
  commitment);
* **record missing**: accepted if the leader has no anchor; otherwise the slot is rejected;
* the genesis slot (0) is exempt (it has no leader).

A rejected slot is **dead** (`BlockError::MissingMlDsaSlotSignature` / `InvalidMlDsaSlotSignature`, through the
existing `mark_dead_slot` path). Dead rather than held-incomplete: a dead slot is excluded from fork choice
deterministically and feeds the existing duplicate / ancestor-hashes repair machinery (if a correct version of the
block exists it can still be repaired and replayed), while a slot held incomplete forever would keep its descendants
pending and its leader's later blocks waiting. A slot whose signature set has **not arrived yet** is held like any slot
with missing shreds: the final tick may arrive while the slot is not yet full (`verify_ticks` no longer requires the
final tick to be last-in-slot while the gate is active), and `replay_stage` does not freeze a replayed bank until the
slot is full and the check has passed (`ConfirmationProgress::mldsa_slot_signature_checked`); `confirm_full_slot`
reports `Incomplete` until then. Own leader banks are not replayed and are unaffected.

**Leaders with no anchor** are accepted by design in this phase (they cannot be required to sign before they have a
key on chain). A record they send anyway must still verify. **Rotation**: a rotation revokes the old key from the
next block on (section 6a); the leader runs with both keys during the rotation (`--mldsa-identity-next`).

**Alpenglow** (PHASED): with the `alpenglow` feature active the block is a sequence of block components with its own
markers and a double-merkle block id; the trailing set would need a marker variant and a change to the double-merkle
leaves. The rule above applies to TowerBFT blocks only (`mldsa_slot_signatures_active` is false once `alpenglow` is
active), which is the path this cluster runs.

### Costs

* leader: one ML-DSA sign per own slot (866 µs at -87, measured; 0.2% of a core at 400 ms slots);
* every node: one verify per slot (62 µs at -87), plus the signature FEC set: 7,263 B of payload (3,776 B at -44),
  shredded as one FEC set of 32 data and 32 coding shreds at either level (merkle FEC sets are padded to 32 data
  shreds): 32 × 1,203 + 32 × 1,228 = 77,792 B on the wire per slot, about 194 KB/s (1.6 Mbit/s) received per node at
  400 ms slots, plus the usual retransmit fan-out for nodes that retransmit. Every slot already carries at least one
  such FEC set per entry batch; the signature adds one. **DECIDED (2026-12-08): kept as is.** Packing the record
  into the padding of the slot's last entry FEC set would remove most of it, but it changes the format (its own
  gate) and is not planned;
* measured on the three-node local cluster (debug build): 64 shreds per signature set; sign 15-43 ms per slot in
  the debug build (866 µs in release);
* tests: section 13.

## 6a. Anchor activation: one block after the change, on the same fork (BUILT, decided 2026-12-08)

Owner decision of 2026-12-08: a newly anchored key takes effect faster than the next epoch stake snapshot, and every
honest node reaches the same verdict on every slot.

### Rule (`leader_identity_anchors`, `ledger/src/blockstore_processor.rs`)

For a slot `s` led by `L` and built on the block `p` (its parent):

1. **Primary vote account.** Of the vote accounts in the stake snapshot of `s`'s epoch
   (`epoch_vote_accounts(epoch(s))`, the set the epoch's leader schedule was computed from) whose node identity is
   `L` and that have stake, the one with the most stake; ties go to the smallest address. If there is none, `L` has
   no anchor.
2. **Key.** The primary account's record for `L` in the state of `p`, after all of `p`'s transactions.
3. **Floor.** If `p`'s state holds no record for `L` in that account (account closed, node identity changed, record
   bytes gone), the primary account's record in the stake snapshot applies.

The result is at most one anchor (vote account, level, commitment). With an anchor, `s` must carry a valid signature
by that key. Without one, a valid signature or none is accepted, as before.

**Activation delay D = 1 block, the same for set and rotate.** A set or rotation executed in block `a` applies to
every block whose parent is `a` or a descendant of `a`. Block `a` itself, and every block on a fork without `a`, is
judged by the state before `a`. In particular, a leader's own slot that carries its set or rotation is judged by
its parent's state: the old key, or no anchor. The delay counts blocks on the fork, not slots: after skipped slots,
the next block built on `a` is already enforced. A rotation revokes the old key in the same block in which the new
key becomes valid. The record's "slot of the last change" field is `a`, so `anchor_slot + 1` is the first slot that
can be enforced.

### Why it is safe: one verdict per slot on every honest node

* **Only fork state goes in.** The verdict on `s` depends on three things: the slot's leader (from the leader
  schedule, built from the epoch stake snapshot), the epoch stake snapshot, and the state of `s`'s parent bank. All
  three are fixed by the fork `s` is built on, and every node replays `s` on the same parent, because a block names
  its parent. Gossip, the binding cache, arrival order and local timing are not inputs. A frozen parent's state never
  changes, so a verdict cannot change afterwards.
* **The parent, not the slot itself.** `s`'s own transactions never decide which key must sign `s`. The leader knows
  the answer when it starts the slot, since its working bank's parent is frozen. The broadcast stage therefore calls
  the same function on the same bank as replay (`select_slot_signing_key`), and leader and verifiers agree.
* **Forks.** Two forks with different anchors judge their blocks by their own history. A set or rotation on an
  abandoned fork never reaches the rooted fork.
* **Restarts, snapshots, ledger-tool.** A bank loaded from a snapshot carries the accounts and the epoch stakes, so
  its children compute what they computed before (tested with a snapshot archive round trip). The snapshot bank is
  the root and is never re-verified. Every slot replayed after it has its parent bank. `agave-ledger-tool verify` and
  start-up replay use the same path (`confirm_slot_with_entries`).
* **Why not D = 0** (the slot's own state). The key that must sign `s` would then depend on the transactions in
  `s`, and the leader could not know it before it had finished its block. D = 1 is the smallest delay that keeps the
  rule independent of the block being judged.
* **Why not more** (a leader window of 4 slots, a confirmation depth). The leader does not need to see its anchor
  confirmed or rooted: it signs according to the parent of the slot it is building, which it has by construction.
  The signature set is made after the slot's last entry, so no shred sent before the anchor transaction ran is
  affected. A larger D would only keep a revoked key valid for longer.

### Leader side: which key, and the rotation window

* `--mldsa-identity <current>` and, during a rotation, `--mldsa-identity-next <next>` (validator and test
  validator; `ValidatorConfig::mldsa_identity_next`; `--mldsa-identity-next` requires `--mldsa-identity`).
* For each slot the broadcast stage computes the anchor of its working bank (same function, hence the parent's
  state) and signs with the configured key whose commitment for that vote account is the anchored one. With no
  anchor it uses the first key and the configured vote account. If no configured key is anchored, it logs an error
  and the slot ends unsigned, so it will be dead. The first signed slot and every key change are logged at info
  level ("signing key changed").
* **Rotation window:** none for the operator. Both keys are loaded before the rotation is sent. The rotation can land
  in any block, including the leader's own, and the leader switches in the first block built on it. A stolen old
  key stops being accepted from that same block.
* **Set:** run with the key first (unanchored slots signed by it are accepted), then anchor it. It is enforced from
  the next block.

### Ed25519 forger: what the rule prevents and what remains

* **A new vote account naming the leader.** Creating a vote account with node identity `L` and anchoring a key on it
  needs only `L`'s Ed25519 signature and the forger's own ML-DSA key. The earlier lookup (R5) accepted any vote
  account naming `L` in the parent bank's state, so such a forger could pick the key for `L`'s slots. The rule above
  reads only `L`'s primary account in the epoch stake snapshot, which a vote account created during the epoch is not
  part of (tested).
* **A set over an existing record:** refused (op 0 is allowed only while the account has no record for its current
  node identity). A rotation needs the anchored ML-DSA key. So with Ed25519 signatures of `L` alone, the anchor of
  `L`'s primary account cannot be moved.
* **What remains** (it needs more than `L`'s key):
  * **The vote account's withdrawer.** If it is an Ed25519 key, a forger holding it can point the account at another
    identity and back (`UpdateValidatorIdentity`, also signed by the new identity, which the forger controls or
    forges). The record then names another identity, and a set may overwrite it. That takes effect from the next
    block, as with the R5 lookup. The snapshot floor covers only the state in between. An ML-DSA withdrawer (the
    native ML-DSA account path of #71) closes this. Unchanged from section 11.
  * **Stake.** A forger's vote account naming `L` with more stake than `L`'s primary account becomes the primary from
    the first epoch whose stake snapshot holds it. That is at least one full epoch later, visible on chain, and it
    needs that much stake delegated to it. With Ed25519 broken, Ed25519 stake authorities can be forged too.
    Pinning the primary account (for example, the account that anchored first stays primary until its record is
    changed with its ML-DSA key) is a decision for the owner (below).

### Gates

The lookup runs only while `enable_mldsa_slot_signatures` is active (replay and broadcast both check
`mldsa_slot_signatures_active` first). With the gate off nothing is computed, no signature set is made or accepted,
and blocks and bank hashes are as before. With `enable_mldsa_identity_anchor` inactive no record can exist, so every
leader is unanchored. The lookup changes no account and no bank hash: it reads state.

## 7. Gossip signing (PHASED)

Signing every CRDS value with ML-DSA is impossible: a 4,627-byte signature does not fit a 1,188-byte payload. The
batched alternative has each node sign, every T seconds, one root over the hashes of the values it originated in that
window. That is a chunked value: signature, a list of 32-byte hashes, about 6 chunks per root at -87 with T = 10 s.
For N = 1,000 that is about 600 chunk values per second, about 690 KB/s into every node. And a value stays
unauthenticated until its root arrives. That is costly for little gain: the values that matter (votes, blocks)
carry their own signatures, and those are what phases 2 and 3 move to ML-DSA. Recommendation: keep Ed25519 on CRDS
values; put ML-DSA on the binding (built) and, later, on ContactInfo only (one signed root per ContactInfo change,
a few per hour). PHASED until the shred and vote phases settle.

Ping/pong (address verification) and prune messages stay Ed25519. Forging them enables gossip DoS, not identity theft.

## 8. Votes (DECIDED: wait for a post-quantum Alpenglow certificate)

**Decision (owner, Dec 8): wait for a post-quantum Alpenglow certificate. ML-DSA votes are not built.** Per-vote ML-DSA
does not fit (numbers below), and a per-node aggregate over the tower would be thrown away when Alpenglow replaces
TowerBFT votes with certificates. The post-quantum step for votes is therefore a post-quantum aggregate signature in
the Alpenglow certificate, when one exists. Until then votes stay Ed25519, and the identity work above protects what
can be protected now: who the leaders are (anchor) and what they produced (slot signatures).

What works today with #71, and what does not:

* The vote program only checks that the authorized voter signed. A native ML-DSA account (`enable_mldsa_accounts`) is
  a signer of a v1 transaction once its auth instruction verifies. So an ML-DSA address can be set as
  `authorized_voter` (`VoteAuthorize::Voter`, signed by the current voter or the withdrawer). The vote program then
  updates the vote state from a v1 transaction `[auth, vote]` signed by that ML-DSA account. This PR has no dedicated
  test for that path.
* What does not work: the validator's own voting path (`core/src/voting_service.rs`, tower) builds legacy transactions
  signed with Ed25519 keypairs and sends them to TPU-vote. The vote parsers (`vote/src/vote_parser.rs`, used by the
  vote listener, optimistic confirmation and fork choice) look only at the first instruction. In a native ML-DSA
  transaction the first instruction is the auth instruction, so these votes are invisible to consensus tracking.
  They are not "simple vote" transactions either (no vote-only cost and no vote-limit handling).

Numbers for one vote per validator per slot (about 2.5 votes/s), N validators:

| | Ed25519 (today) | ML-DSA-44 voter | ML-DSA-87 voter |
|---|---|---|---|
| bytes per vote tx | < 1,232 (one packet) | ≥ 3,736 auth data + vote ix (≈ 4 KB) | ≥ 7,223 auth data + vote ix (≈ 7.5 KB, needs `enable_tx_v1_8k`) |
| block bytes per slot, N = 1,000 | < 1.2 MB | ≈ 4 MB (10 MB/s) | ≈ 7.5 MB (19 MB/s, ≈ 150 Mbit/s into every node) |
| verify CU per vote | 3,428 (simple vote total) | 14,400 | 38,400 |
| vote CU per slot, N = 1,000 | 3.4 M | 14.4 M | 38.4 M (> `MAX_VOTE_UNITS` = 36 M) |
| verify CPU per node, N = 1,000 | – | 2,500 × 24 µs = 6% of a core | 2,500 × 62 µs = 16% of a core |

ML-DSA-87 votes do not fit the vote CU budget at N = 1,000, and the bytes are at least six times today's (a vote today fits one 1,232-byte packet). A vote-sized
scheme needs aggregation: one ML-DSA signature per node per several slots over a vote root (the tower), or a
post-quantum aggregate in an Alpenglow-style certificate. The owner chose the latter (above).
What to do now: nothing in consensus. Validators that want the vote authority under a post-quantum key can set an
ML-DSA authorized voter and vote through v1. That works on chain, with the limits above (fee-paying, invisible to fork
choice).

## 9. Rollout phases and gates

| phase | gate | id | what | status |
|---|---|---|---|---|
| 0 | – | – | this binary, every gate off: no change | BUILT |
| 1 | `enable_mldsa_identity_binding` | `D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz` | bindings published, verified, cached (gossip only, no consensus effect) | BUILT |
| 2 | `enable_mldsa_identity_anchor` | `HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj` | vote-program anchor instruction (both signatures); anchors pin the gossip cache | BUILT |
| 3 | `enable_mldsa_slot_signatures` | `36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u` | leaders with a key append the signature FEC set; replay rejects slots of anchored leaders without a valid one | BUILT (TowerBFT path) |
| – | – | – | slot signatures on the Alpenglow block path | PHASED |
| – | – | – | votes: post-quantum Alpenglow certificate | DECIDED: wait |

Prerequisites: the anchor transaction needs `enable_tx_v1`, `enable_x1_tx_v1_fees`, `enable_mldsa_precompile`, and,
for both levels, `enable_tx_v1_8k` (an ML-DSA-87 set is 7,667 bytes; ML-DSA-87 keys also need `enable_mldsa_87`).
The slot-signature gate does not depend on the anchor gate (without anchors no leader is required to sign), but it is
only useful after it.

Activation rules:

* phase 1: once the stake running this binary is far above the supermajority. A v4.1 node loses only the isolated
  chunk packets; the gate can be deactivated with no ledger effect.
* phase 2: a vote-program change (consensus). Activate only when all stake runs this binary, like any feature gate
  that changes execution: an old node would fail the anchor transaction that new nodes execute, and fork off.
* phase 3: a block-format and replay change (consensus). Activate only when all stake runs this binary, and after
  operators who want an anchor run with `--mldsa-identity` (anchoring before running with the key costs the
  operator its leader slots, by design). An old node marks every slot that ends with the signature set dead
  (`EmptyEntryBatch`), so a straggler forks off at the first signed slot; new nodes are unaffected.
* Order: 1 -> 2 -> 3. Like every feature gate, an activated gate stays active; testing a gate "off" means a cluster
  where it was never activated.

## 10. Mixed-cluster safety per phase

| phase | v4.1 node | upgraded node, gate off | upgraded node, gate on |
|---|---|---|---|
| 0 | unchanged | unchanged, wire byte-identical | – |
| 1 | drops the packets holding a chunk (one chunk per packet), nothing else | drops chunks at ingress, never forwards | publishes, verifies, caches |
| 2 | consensus change: must not run after activation (fails anchor transactions that the cluster executes) | anchor instruction = unknown instruction; vote accounts and bank hash unchanged (tested) | executes set / rotate |
| 3 | consensus change: must not run after activation (marks signed slots dead) | never produces the set; a slot ending with one is dead (as on v4.1) | produces, carries, verifies, enforces for anchored leaders |

New shreds are produced only after activation (the leader checks the gate on the slot's own bank), so before the gate
activates no node ever sees a signature set, and shreds are byte-identical to a node without this code (tested: the
final tick is last-in-slot, `test_slot_finish_with_mldsa_slot_signature::without_key`, and the gate-off replay
cases).

## 11. Threat model

* **Ed25519 broken, phase 1 active**: the attacker can forge gossip values, shreds and votes exactly as before; phase 1
  adds no enforcement. The attacker cannot re-bind any pinned identity. Every node keeps the honest ML-DSA key of every
  validator it saw before the break, so phases 2 and 3 can be switched on later against keys bound before the break.
  That is why the binding goes first.
* **Ed25519 broken, phases 2 and 3 active**: forged blocks are refused for every leader with an anchor (the forger
  has no ML-DSA key whose commitment is on chain). A forger cannot move an anchor either: a rotation needs the
  anchored ML-DSA key, and a fresh set over an existing record is refused. A vote account the forger creates for the
  leader's identity is not consulted: only the leader's primary vote account in the epoch stake snapshot is (section
  6a). Forged gossip values remain possible:
  eclipse attempts and fake gossip votes (gossip votes are hints, while fork choice counts votes in blocks). Forged
  votes in blocks remain possible until the post-quantum Alpenglow certificate (section 8). Leaders without an anchor
  remain forgeable: that is the incentive to anchor.
* **Ed25519 broken, `UpdateValidatorIdentity`**: changing a vote account's node identity needs the withdrawer (and
  the new identity). If the withdrawer is an Ed25519 key, a forger with the withdrawer's key can point the vote account
  at a new identity and anchor a key for it; the vote account's stake then backs the forger's identity. Pointing it at
  another identity and back lets the forger replace the anchor of the original identity from the next block (section
  6a). Protecting the withdrawer is the native ML-DSA account path of #71 (an ML-DSA withdrawer); this PR does not
  change it.
* **ML-DSA key stolen**: the thief can sign slot roots only together with an Ed25519 signature, as long as Ed25519
  holds. The owner rotates on chain (anchored key + node identity). If the thief rotates first (it also needs the
  node identity's Ed25519 signature), the owner loses the anchor; recovery is a vote-account identity change by the
  withdrawer and a fresh set.
* **Replay of an old binding**: `Stale`. **Unknown level, oversized record, malformed chunks**: refused by
  `sanitize`, strict decode and the chunk limits.

## 12. Performance budget (ML-DSA-87, N = 1,000)

| item | cost |
|---|---|
| gossip, binding refresh (phase 1) | 2.6 KB/s in per node; one verify (76 µs) per new binding |
| anchor (phase 2) | once per validator (and per rotation): 7,667 B transaction, 40,500 CU, 440,630 lamports |
| shreds (phase 3) | one signature FEC set per slot: 7,263 B payload, 32 + 32 shreds (77,792 B, about 194 KB/s at 400 ms slots) per node; leader sign 866 µs per own slot; verify 62 µs per slot |
| votes (per-vote ML-DSA) | not viable: about 19 MB/s per node and 38.4 M CU per slot; decided: wait for a post-quantum Alpenglow certificate |

## 13. Tests (anchor and slot signatures)

* **Anchor bytes** (`x1-mldsa-program` `identity_anchor`, 5 tests; `x1-mldsa-identity` `anchor`): record encode /
  decode / check hash / V4-only, instruction decode, message layout, precompile parse (one self-contained signature
  only), commitment over every field.
* **Vote program in a bank** (`solana-runtime` `bank::tests`):
  `test_mldsa_identity_anchor_set_rotate_and_rejections`, every case a real v1 transaction through the bank with the
  ML-DSA precompile: missing node-identity signer, wrong identity, tampered ML-DSA signature, a signature by another
  key, no ML-DSA instruction; set; replayed set; a "rotation" signed by the new key itself; a rotation with a stale
  sequence; rotation by the anchored key; replayed rotation; `UpdateValidatorIdentity` keeps the record and the new
  identity sets its own with sequence 3. `test_mldsa_identity_anchor_gate_off_bank_hash_unchanged`: with the gate off
  the anchor transaction and a garbage vote instruction give the same error and the **same bank hash**; with the gate
  on the hash differs.
* **Record vs. vote-state writes** (`solana-vote-program`
  `vote_processor::tests::mldsa_identity_anchor_record`, 3 tests): the largest V4 state (BLS key, 31 landed votes, a
  root, 64 epoch credits, 4 authorized voters: the vote program keeps epochs current - 1 ..= current + 2) is
  2,341 B and ends 1,293 B before the record (36 voter entries would still fit). Over such a state the record's bytes
  are unchanged through TowerSync (root moves, a credit is earned, timestamp), Authorize (voter, reaching 4 entries;
  withdrawer), UpdateCommission, a partial Withdraw and UpdateValidatorIdentity (the record then names the old
  identity and no longer counts). A full Withdraw zero-fills the closed account (SIMD-0185). V3 -> V4 conversion: in a
  V3 account every voter-chosen byte (authorized and prior voter keys) ends more than 1.5 KB before the record
  offset, the bytes there are program-computed epoch credits, the last timestamp or padding; after conversion they
  stay in place and are not a record (magic and check hash).
* **Gossip cache precedence** (`x1-mldsa-identity` `cache`): an on-chain anchor overrides a gossip pin, a binding to
  a non-anchored key is refused, dropped pins are reported.
* **Slot signature record and FEC set** (`solana-ledger` `shred::mldsa_slot_root`): record round trip and sizes at
  both levels; the signature set as a real final FEC set (chained to the signed root, Ed25519-verified, deshredded);
  valid with and without an anchor, tampered signature, wrong root, wrong key, key not anchored, missing record.
* **Replay** (`solana-ledger` `blockstore_processor`, `test_process_blockstore_mldsa_slot_signature`, 10 cases
  through `process_blockstore_from_root`): gate on, anchored leader: signed slot frozen; missing set, other key,
  other root: dead. Gate on, unanchored leader: unsigned and signed slots frozen, a bad signature dead. Gate off: an
  unsigned slot frozen, a slot ending with a signature set dead (as on a node without this code).
* **Leader** (`solana-turbine` `test_slot_finish_with_mldsa_slot_signature`): with a key, the final tick is not
  last-in-slot and the slot ends with the signature set; without a key, shreds as before.
* **Anchor lookup, section 6a** (`solana-ledger` `blockstore_processor::tests::x1_anchor_lookup`, 8 tests; anchors
  set and rotated by real v1 transactions through the vote program and the ML-DSA precompile):
  * `test_x1_anchor_set_applies_from_the_next_block`: delay boundary. A set in block 1 gives no anchor for block 1
    itself (D - 1), the anchor for block 2 (D) and block 3 (D + 1), and for block 9 on block 1 after skipped slots.
    The record names slot 1, and the epoch stake snapshot still holds no record;
  * `test_x1_anchor_rotation_in_the_leaders_own_slot`: the block carrying the rotation is judged by the old key, its
    child only by the new key. The leader with both keys picks the old key for the first and the new key for the
    second, with only the old key it has nothing to sign the child with, and unanchored it uses its first key;
  * `test_x1_anchor_forks_diverge`: two forks rotate to different keys and each judges its children by its own key.
    A sibling without either rotation keeps the old key, and a fork from before the set has no anchor;
  * `test_x1_anchor_other_vote_accounts_of_the_leader_ignored`: a new vote account naming the leader with a record
    for it (the Ed25519-only hijack) and an unstaked one from genesis are ignored, with and without an anchor on the
    primary account;
  * `test_x1_anchor_snapshot_record_is_a_floor` (3 cases): node identity changed, record erased, account closed in
    the parent: the snapshot's record still applies;
  * `test_x1_anchor_same_after_restart_from_snapshot`: a bank rebuilt from a full snapshot archive (same bank hash,
    no parent) gives its child the same anchor as the original, the key from a rotation in the snapshot bank itself.
* **Leader key choice** (`solana-ledger` `shred::mldsa_slot_root::tests::test_select_slot_signing_key`): no anchor:
  the first key and the configured vote account; anchored: the matching key and the anchored vote account; not
  configured, other vote account, wrong level: none or the right account; what the leader signs with passes
  `check_slot_signature`, and the old key after a rotation is `NotAnchoredKey`.
* **Replay stage** (`solana-core` `test_dead_fork_invalid_last_tick`, gate on / off): with the gate off a slot whose
  final tick is not last-in-slot is still `InvalidLastTick`.
* **Three-node local cluster** (`local-cluster/tests/mldsa_slot_signatures.rs`, every feature active, nodes 0 and 1
  with keys, node 2 without; anchors set on chain for all three through the RPC / TPU path; node 0 also has a next
  key and rotates to it), two variants:
  * gate on (`test_mldsa_slot_signatures_three_nodes`, pass): before the anchors every rooted slot of nodes 0 and 1
    carried a verified signature set (59 + 44 slots) and node 2's unsigned slots were accepted (22 rooted). Node 2's
    anchor landed mid-epoch in slot 141 (epoch 2). Every node 2 slot built on 141 or a rooted descendant (142, 164,
    176, 192, 224, 252, 260, 272) is dead on node 0, the first in the anchor's own epoch: enforced one block after
    the anchor (section 6a). None of its 30 later slots was rooted (the others build on dead ones). Node 0 rotated in
    slot 191 and signed its next leader slot (200) with the new key; its rooted slots: 75 with the first key, 20
    with the next one. Nodes 0 and 1 kept rooting signed slots (36 + 67). Signing in the debug build: 8-32 ms per
    slot;
  * gate off (`..._gate_off`, pass): the same anchors land, no slot carries a signature set, node 2's slots keep
    being rooted after its anchor (22 of 22), nothing dead.

  A fresh three-node local cluster in this repository sometimes never confirms a slot (seen in about half of the
  starts, with `enable_mldsa_slot_signatures` off and no ML-DSA key on any node as well), so the test restarts a
  cluster that has not rooted slot 8 within 60 s (at most six attempts). Writing this test also found that
  `ValidatorTpuConfig::new_for_tests` (local clusters) accepted TPU streams of at most 1,232 bytes, so every larger
  v1 transaction was silently dropped; it now accepts 8,192 bytes like the validator binary.
* **e2e** (`mldsa-tests/e2e.sh`, single validator, then `agave-ledger-tool verify` over the whole ledger, which is the
  follower's replay path), 14 rows, all pass:
  * `anchor-on` (two keys, both gates on): set (7,667-byte transaction, fee 440,630 lamports); a replayed set, a
    tampered signature, a rotation signed by a non-anchored key and a wrong node identity are refused with the record
    unchanged; rotation to the next key (sequence 2), its replay refused; the leader's slots end with the signature
    set (64 shreds) and are signed with the next key from the block right after the rotation's block (slot 38 ->
    39); the whole ledger replays from genesis with every block valid;
  * `anchor-nokey` (no key, gates on): set, rotation (sequence 2), replayed rotation refused, no signature sets;
    replay accepts every slot up to the anchor's block (36) and rejects exactly the next one (37, "missing ML-DSA
    slot signature");
  * `anchor-off` (gates off, key given): the anchor instruction fails as an unknown vote instruction, no signature
    sets, the ledger replays.

## Decisions (owner, Dec 8)

1. Durable anchor: **yes**, a key commitment in the vote account, set with both signatures. BUILT (section 5), own
   gate `enable_mldsa_identity_anchor`.
2. Slot-signature transport: **trailing signature FEC set**. BUILT (section 6), gate `enable_mldsa_slot_signatures`,
   TowerBFT block path; the Alpenglow block path is PHASED.
3. Votes: **wait for a post-quantum Alpenglow certificate**. Not built (section 8).
4. Slot-signature bandwidth (2026-12-08): **kept as is**, 77,792 B per slot, about 194 KB/s per node (section 6).
5. Anchor activation (2026-12-08): **faster than the epoch snapshot, without giving up consensus safety**. BUILT
   (section 6a): one block after the change, on the same fork. Leaders run with both keys during a rotation
   (`--mldsa-identity-next`), so the old "rotation window" question is resolved: there is no window.

Open for the owner:

* Gossip pins are not used to reject blocks; only on-chain anchors are (section 4, "Precedence"). Confirm.
* Primary vote account (section 6a): the account with the most stake in the epoch stake snapshot. A forger with
  stake (or forged Ed25519 stake authorities) could make its own vote account for the leader primary from a later
  epoch. Pin it instead (the account that anchored first stays primary until changed with its ML-DSA key)?
* Identity changes (`UpdateValidatorIdentity`) of an anchored vote account by an Ed25519 withdrawer re-anchor from
  the next block. Require the anchored ML-DSA key for that change (a vote-program rule under the anchor gate), or
  rely on ML-DSA withdrawers?
* Gate keys are dev keys: rotate them before any public cluster.
