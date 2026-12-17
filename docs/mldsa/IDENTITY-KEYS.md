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
   BUILT (section 6a): the key comes from the slot's parent bank. Activation delay D = 1 block, the same for set and
   rotate.

Owner decisions of 2026-12-08 2:08 PM (both **DECIDED**, BUILT under the existing gates):

6. **Pin: the leader's primary vote account is the first vote account that anchored a key for its node identity.**
   Once an anchor exists, stake no longer selects it (section 6a): of the parent bank's vote accounts naming the leader
   with an active record, the one with the smallest (anchored slot, address).
7. **Identity change needs the anchored key.** While a vote account holds an active record, every instruction that
   changes its node identity or would remove the record (`UpdateValidatorIdentity`, the full withdraw that closes it,
   and with it the withdraw / re-initialize reset) must also carry an ML-DSA precompile signature by the anchored key
   (section 5, "Ending an anchor"), under `enable_mldsa_identity_anchor`.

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
| Anchor lookup: pinned primary vote account (first anchored), key from the parent bank (D = 1 block) | BUILT (section 6a) | `leader_identity_anchors` in `ledger/src/blockstore_processor.rs` | `x1_anchor_lookup::*` (8 tests), local cluster, e2e `anchor-on` A3/A5, `anchor-nokey` R1 |
| Identity change and close of an anchored vote account need the anchored key | BUILT (`enable_mldsa_identity_anchor`) | `programs/vote/src/{mldsa_identity_anchor,vote_processor}.rs`, `mldsa-cli identity-change`, `vote-close` | `runtime` `test_mldsa_identity_anchor_set_rotate_and_rejections`, `test_mldsa_identity_change_gate_off_unchanged`, local cluster, e2e `anchor-*` A6 |
| Replay binds the signature to the slot's shreds (walks the FEC-set chain) | BUILT (`enable_mldsa_slot_signatures`) | `signed_slot_root` (`ledger/src/shred/mldsa_slot_root.rs`), `check_mldsa_slot_signature` | `signed_slot_root_walks_the_chain`, replay cases `*_reused_record`, `*_broken_middle_link` |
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
  the 32-byte FIPS 204 seed, mode 0600, the stored public key checked against the seed on load). A key file that
  group or others can read (mode & 0o077) is refused on load with a "chmod 600" message. The seed, the file text and
  every decoded copy are zeroized when dropped (`zeroize`, and the `ml-dsa` crate's own `zeroize` feature for the
  expanded signing key). An identity key must be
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
* Capacity: 8,192 identities (`CRDS_UNIQUE_PUBKEY_CAPACITY`). The identity service evicts every pinned identity
  that is no longer staked in the root bank's epoch (`MlDsaIdentityCache::retain_identities`, run when the root
  moves), so the cache holds at most the staked set and frees room when stake leaves.
* Chunk assembly picks the newest complete set; two complete sets with the same wallclock are ordered by their
  binding hash, so every node assembles the same one (`chunks::assemble`).
* **Rotation in gossip**: a node configured with `--mldsa-identity-next` publishes the binding of whichever of its two
  keys is anchored on chain (with the anchor gate active). When that is the next key, the binding carries the
  rotation signature of the first key (`MlDsaIdentityBinding::new_rotation`), so peers that pinned the first key from
  gossip accept the switch. The service re-publishes when the anchored key changes.
* Nothing in consensus reads this cache (section 4, "Precedence"); it is a per-node view for logs and cross-checks.

Why a later Ed25519 break cannot re-bind: the attacker can sign gossip chunks as the victim. The attacker cannot
produce the rotation signature of the victim's pinned ML-DSA key. Every node that has pinned the honest binding
refuses the forged one.

The pin alone is in memory: a node that starts after an Ed25519 break, and whose first view of a victim is the
forged binding, would pin the forged key. The durable on-chain anchor (section 5) closes that gap: it is in the bank
(and so in every snapshot), the same on every node, and survives restarts.

### Precedence: on-chain anchor over gossip

Once `enable_mldsa_identity_anchor` is active, the identity service loads the anchors from the **root bank's** vote
accounts each time the root moves and they changed (`MlDsaIdentityCache::set_onchain_anchors`; one SHA-256 per
anchored account, only when a record's magic matches). It applies the same pin as replay (section 6a): one anchor per
identity, from the active record with the smallest (anchored slot, address):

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
| full withdraw (`deinitialize_vote_account_state`: zero-fill, account closed) | erased with the account; with an active record and the anchor gate on, only with the anchored key's signature (below, "Ending an anchor") |
| `UpdateValidatorIdentity` (`node_pubkey` in the prefix) | kept, and with the anchor gate on retired in the same instruction, which then needs the anchored key's signature (below) |

A V3 serialization (and stale bytes left after a V3 -> V4 conversion) can reach this range, so the record carries a
magic and a check hash, is read only from an account whose state is V4 (tag 3), and the instruction requires V4.

### Bytes (`x1_mldsa_program::identity_anchor`, the single specification)

```text
commitment = SHA-256("x1-mldsa-identity-anchor-commitment-v1" || level:u8 (44|87) || ML-DSA public key
                     || node identity:[u8;32] || vote account:[u8;32])

record (128 B at offset 3,634):
  0..8    magic "X1MLDSAI"     8 version (2)     9 level (44|87)     10 state (0 active, 1 retired)     11..16 zero
  16..24  sequence:u64 LE (1 for the first set, +1 per change, retirement included)
  24..32  anchored slot:u64 LE (the block that executed the set; a rotation keeps it: the pin, section 6a)
  32..64  node identity the commitment was made for           64..96 commitment
  96..128 check = SHA-256("x1-mldsa-identity-anchor-record-v1" || bytes 0..96)

vote instruction data (38 B): tag:u32 LE = 0x58314941 ("AI1X") || op:u8 (0 set, 1 rotate) || level:u8 || commitment:[u8;32]
  accounts: [0] vote account (writable), [1] node identity (signer), [2] authorized withdrawer (signer)

signed message (147 B, ML-DSA context "x1-mldsa-identity-anchor-v1"):
  version (3) || op || genesis hash:[u8;32] || vote account || node identity || level || subject:[u8;32]
  || sequence:u64 LE || anchored slot:u64 LE   (both of the record stored in the account, active or retired;
                                                both 0 if there is none)
  op 0 set, 1 rotate:      level and subject = the new key's level and commitment
  op 2 identity change:    level = the anchored key's, subject = the new node identity   (message only)
  op 3 close:              level = the anchored key's, subject = the recipient of the lamports (message only)
```

**Cluster binding.** The message carries the cluster's genesis hash (the bank's, through
`InvokeContext::get_genesis_hash`), so a set, rotation, identity change or close signed for one cluster is refused on
any other, even where an operator reuses the node identity and vote account keys (testnet and mainnet). Version 1
messages had no genesis hash; no version 1 record or message exists on any cluster (the gate was never active), so
the version was bumped without a migration. The commitment and the slot-signature payload are unchanged: the
commitment binds the key to a vote account and a node identity, both of which exist on one cluster's chain only
through a message that names its genesis; and a slot signature is checked only against an anchor in the slot's own
parent bank, whose chain descends from that genesis.

**Life binding (message version 3).** A close zero-fills the account, and a vote account can be created again at the
same address (the address is a keypair's or a seed's), where the record sequence starts again at 0. With the
sequence alone, an identity change or close signed by a key during one life of the address could be replayed in a
later life that anchored the same key again and reached the same sequence. Version 3 adds the stored record's
anchored slot (the block that executed its set, kept by rotations and by retirement): two lives of one address that
were anchored in different blocks never share a rotation, identity-change or close message (tested: a close
authorization from an earlier life is refused, `test_mldsa_identity_anchor_set_rotate_and_rejections`). Two lives
anchored in the **same** block (close and re-create and set again within one slot) are not told apart; that needs the
same key, the same withdrawer and the same node identity to do all of it in one block. The record layout is
unchanged (version 2).

**Exception: a first set.** An account without a record has position (sequence 0, anchored slot 0) in every life,
so the signed message of a **first set** is byte-identical in every life of the account, and the same signed set can
land again on a re-created account (the runtime test lands one set in two lives). That is accepted, not fixed (round
R9): landing it again needs the node identity's **and** the withdrawer's Ed25519 signatures again, so with Ed25519
intact only the operator can do it; an Ed25519 forger could re-anchor an old key of the operator on a re-created
account, but the same forger can already anchor a key of its own on any unanchored account, which is the anchor-first
lockout (section 5, "Lockouts"). Rotation, identity change and close are bound to one life.

**Versions and test clusters.** Record version 2 and message versions 2 and 3 replaced earlier layouts under the
same gate ids, without a migration: the gate has never been active on a public cluster. A test cluster on which an
older build activated `enable_mldsa_identity_anchor` must be reset (new genesis) before running this build: its
records (version 1) are not read and its old messages are refused.

### Signatures: node identity, withdrawer, ML-DSA key

* **Ed25519, node identity**: the node identity (the vote state's `node_pubkey`) is instruction account 1 and must
  sign the transaction.
* **Ed25519, authorized withdrawer** (owner decision R8): the vote account's `authorized_withdrawer` must sign too
  (instruction account 2 in the client builders; checked like every withdrawer authorization of the vote program,
  `MissingRequiredSignature` if it does not sign). The node identity is a hot key on the validator's machine; the
  withdrawer is usually kept cold. An anchor makes every later identity change and close need the anchored key, so a
  set by the hot key alone would let whoever holds it take those away from the withdrawer. With the withdrawer
  required, the account's owner agrees to every anchor and rotation.
* **ML-DSA**: the transaction carries an ML-DSA precompile instruction (`MLDSASigVerify111…`, verified by AWS-LC
  before any instruction runs; if it fails nothing of the transaction is committed). The vote program finds it through
  the transaction context: one signature, all offsets inside that instruction, context `x1-mldsa-identity-anchor-v1`,
  message = the expected 147 bytes, level = the expected level, and a public key whose commitment is the expected one:
  * **set** (op 0): the new key signs its own commitment (proof of possession). Allowed only if the account has no
    record for its current node identity.
  * **rotate** (op 1): the **anchored** key signs the successor's level and commitment.

The precompile is the right machinery inside a builtin: the syscall is for SBF programs, and native ML-DSA accounts
authorize a signer, not a message. The vote program itself never runs ML-DSA.

**Multisig or program-owned withdrawer.** A withdrawer that is a program address (a multisig's vault, a PDA) signs
through the program: it invokes the vote program by CPI with the PDA as a signer. That reaches the anchor instruction,
`UpdateValidatorIdentity` and `Withdraw` alike, and the vote program still finds the ML-DSA precompile instruction,
because it scans the transaction's **top-level** instructions (the precompile cannot run as an inner instruction).
Not tested. The limit is size: everything goes into one transaction of at most 8,192 bytes, and the ML-DSA part alone
is about 7.3 KB at ML-DSA-87 (a 7,804-byte set leaves under 400 bytes for the multisig program's accounts, data and
approvals), about 3.8 KB at ML-DSA-44. With ML-DSA-87, a multisig whose approvals are collected in earlier
transactions (a proposal account that the final transaction only executes) may fit; one that verifies several
signatures in the executing transaction will not. ML-DSA-44 leaves about 3.8 KB.

**Replay protection**: the message includes the sequence, which every change increments, and the anchored slot of
the stored record. A signed rotation, identity change or close is valid for exactly one change of one life of one
vote account by one node identity on one cluster; a signed first set is valid for one vote account and node identity
on one cluster, in any life of the account (above, "Exception: a first set"). A
replayed set over an existing record is `AccountAlreadyInitialized`; a replayed rotation no longer matches the
sequence (`MissingRequiredSignature`).

### Ending an anchor: identity change and close (owner decision 7)

While the vote account holds an **active** record for its current node identity and `enable_mldsa_identity_anchor`
is active, the vote program also requires, in the same transaction, an ML-DSA precompile signature by the
**anchored** key (`authorize_end_of_anchor`, the same scan as for a rotation) for:

* **`UpdateValidatorIdentity`** to a different identity (op 2, subject = the new identity). The withdrawer and the
  new identity sign as before. The record is then **retired** in the same instruction (state 1, sequence + 1, the
  node identity it was made for kept). A retired record never counts again, also not after the account is pointed
  back at the old identity, so an identity change cannot be undone to revive an old key. The new identity sets its
  own anchor (op 0, sequence continues). An update to the same identity changes nothing and needs no ML-DSA
  signature.
* **Withdraw of the whole balance**, which closes the account and zero-fills it (op 3, subject = the recipient). This
  is also the only way into the **reset path** (withdraw everything, transfer lamports back, `InitializeAccount` with
  any node identity, set a new anchor): `InitializeAccount` fails on an initialized account, and a partial withdraw
  must leave the account rent-exempt, so it never closes it. A partial withdraw needs no ML-DSA signature.

No other instruction writes the node identity or the record's bytes (section 5, "Where"; vote-state writes are the
prefix only). This is **enforced in release builds**, not only asserted: in `set_vote_account_state`, a vote state
whose serialization would reach the record of an account that holds one (active or retired) fails with
`AccountDataTooSmall` and writes nothing (an account without a record takes the upstream path unchanged), and the
anchor instruction refuses to write a record into an account whose current state reaches it
(`vote_state_never_overwrites_the_record`). Today's largest state ends 1,293 B before the record, so neither check
can fire unless an upstream layout change grows the state. The `set_vote_account_state` check is **not behind the
gate**: it keys on the record magic in the account's last 128 bytes. With the gate off no record can be written, and
no real instruction grows a V4 state to the record (largest 2,341 B of 3,634), so gate-off behaviour is unchanged in
practice; it is the one R8 change on a gate-off path. Without a record (never anchored, or
retired) these instructions behave as before. **Gate off**: nothing is checked and nothing is retired; the vote
program behaves exactly as without this code (`test_mldsa_identity_change_gate_off_unchanged`).

The signer is the anchored key, not the withdrawer: the decision makes the ML-DSA key a second factor for the account's
node identity even where the withdrawer is an Ed25519 key. Clients: `mldsa-cli identity-change --vote-account <VOTE>
--withdrawer <kp> --new-identity <kp> --key <anchored key>` and `mldsa-cli vote-close --vote-account <VOTE>
--withdrawer <kp> --recipient <addr> --key <anchored key>` (both read the record and the genesis hash over RPC; without
`--key` they send the plain vote instruction, which is refused for an anchored account).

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
| transaction size (set, signed by node identity and withdrawer; node identity pays the fee / separate fee payer) | 7,804 B / 7,900 B (bank test; R7 without the withdrawer: 7,699 / 7,795): needs `enable_tx_v1_8k` | 4,317 B / 4,413 B (bank test): needs `enable_tx_v1_8k` |
| set on the e2e validator (`mldsa-cli identity-anchor`, CU limit 45,000; node identity pays, the vote keypair signs as withdrawer) | 7,772 B, fee 441,680 lamports (R7 without the withdrawer: 7,699 B, 440,950) | – |

The 2,100 CU flat price covers the vote-program side: a scan of the transaction's instructions and SHA-256 over at most
2.7 KB (two commitments and a check hash), well under the cost of the vote instructions it is priced like. The
ML-DSA verify is charged by the precompile at the per-level price of the fee model. The anchor is set once per
validator and changed rarely.

### Operator flow

1. Generate the key: `mldsa-cli identity-keygen --out id.json`.
2. Restart the validator with `--mldsa-identity id.json` (it signs slots from then on, which is harmless before the
   anchor).
3. Anchor it: `mldsa-cli identity-anchor --vote-account <VOTE> --identity <node-keypair.json> --withdrawer
   <withdrawer-keypair.json> --payer <payer> --key id.json` (reads the record's sequence and anchored slot and the
   genesis hash over RPC). `mldsa-cli identity-anchor-show --vote-account <VOTE>` prints the record.
4. Rotate: restart the validator with both keys, `--mldsa-identity old.json --mldsa-identity-next new.json`, then
   `mldsa-cli identity-anchor ... --withdrawer <withdrawer-keypair.json> --key old.json --new-key new.json`. The rotation applies from the next block on the
   fork that carries it, and the leader signs every slot with whichever of the two keys is anchored for it (section
   6a), so the rotation can land at any time. Once the rotation is rooted, restart with `--mldsa-identity new.json`
   alone. Keep `old.json` until then: a fork without the rotation still asks for it.
5. Change the node identity or close the vote account: `mldsa-cli identity-change` / `vote-close` with `--key` set to
   the anchored key ("Ending an anchor", above).

Order matters for step 3: once the anchor lands (from the next block on), a leader that does not sign its slots with
the anchored key loses them.

**Back up the anchored key.** It is now needed for every change of the vote account's node identity and for closing
it. **If it is lost**, the anchor cannot be rotated (that needs the old key), replaced (a set over an active record is
refused) or ended (identity change and close need it), so the leader's slots on that vote account stay dead and the
account cannot be closed. Recovery is a new node identity with a new vote account, anchored with a new key, and the
stake redelegated to it; the new identity gets leader slots from the first epoch whose leader schedule includes it
(the schedule is computed one epoch ahead). The stake on the old account stays withdrawable by its stake authorities.
The independent review proposed a withdrawer-authorized reset for this case; decision 7 rules it out while the
withdrawer can be an Ed25519 key (a forger holding it could then reset the anchor), so it is left for when the
withdrawer is an ML-DSA account (KNOWN-LIMITS).

**Identity change: the gap (documented, not closed).** The node identity can be changed at any time with the current
anchored key. Three things are unprotected for a while afterwards:

* **The old identity's remaining slots.** It keeps the leader slots of the current and the next epoch (the schedule
  was computed before), but no vote account names it any more, so it has no anchor and those slots need no slot
  signature: an Ed25519 forger of the old identity can produce them. Keep the old keys until two epoch boundaries
  have passed if the old identity's machine keeps producing those slots.
* **The new identity until its own set lands.** The change retires the record; the new identity is unanchored until
  it sets its own anchor (op 0, sequence continues) in a later transaction, and its slots in between need no
  signature. Send the set right after the change; the new identity has no leader slots before the first epoch whose
  schedule includes it, so a set that lands within the same epoch closes this gap before it matters.
* **Not one transaction.** Change plus set needs two self-contained ML-DSA precompile instructions (the anchored
  key's authorization and the new key's proof of possession), each with its public key, signature and 147-byte
  message: about 7.4 KB each at ML-DSA-87. Built in the runtime test (round R9, the new identity paying, node
  identity and withdrawer signing): **15,236 B at ML-DSA-87 and 8,262 B at ML-DSA-44**, both over the 8,192-byte
  transaction limit (at -44 by 70 bytes). With the new identity also the vote account's withdrawer (one signer
  fewer, 96 bytes less) it is **8,166 B at ML-DSA-44, which fits**, and 15,140 B at ML-DSA-87 (built, R9b; sizes
  only: no test sends the combined transaction). Closing the gap in one instruction would need a new instruction
  that carries the new commitment (its own design and gate); **decided (R9b): not built**, the gap stays
  documented; a CLI helper that sends the set right after the change is optional future work.

### Lockouts (owner decision R8: kept as they are)

Two ways a validator can lose an anchored vote account, both kept by decision and documented here:

* **Lost key.** If the anchored key is lost, the anchor cannot be rotated, replaced or ended, and the leader's slots
  on that vote account stay dead (above, "Back up the anchored key"). Recovery: a new node identity and vote account.
  A withdrawer-authorized reset is deferred until withdrawers can be ML-DSA accounts (owner decision R9b).
* **Anchor first.** Whoever first anchors a key for an unanchored vote account decides the key; if that is not the
  validator, its slots are dead from the next block on and the same recovery applies. **Since R8 a set needs the
  node identity and the vote account's authorized withdrawer** (and the ML-DSA key's proof of possession). So:
  * a thief of the hot node identity key alone (a classical compromise of the validator's machine) can no longer
    anchor a key of its own: it also needs the withdrawer, which operators keep cold;
  * the validator's own node identity cannot anchor without the withdrawer's consent;
  * an attacker who can forge Ed25519 signatures (the threat this work is for) forges both keys, so against that
    attacker the risk is the same as before: an unanchored validator can be locked out. Anchoring early, while
    Ed25519 holds, remains the protection.

## 6. Shreds: one ML-DSA signature per slot (BUILT, `enable_mldsa_slot_signatures`)

The leader already signs every FEC set's merkle root with Ed25519. Each FEC set also carries the previous FEC set's
root (the chained merkle root). So the merkle root of the slot's last entry FEC set commits to the whole slot, **as
long as the chain is checked** (below, "What binds the signature to the block"). The leader signs that one root with
the ML-DSA identity key (`x1_mldsa_identity::SlotRootSignature`):

```text
payload   = version:u8 (=1) || slot:u64 LE || leader:[u8;32] || merkle_root:[u8;32]
signature = ML-DSA.Sign(identity key, payload, "x1-mldsa-slot-root-v1")
```

### Transport: the trailing signature FEC set

With the gate active and a key configured (`--mldsa-identity`), the leader (`StandardBroadcastRun`):

1. shreds the slot's last entries (ending with the final tick) **without** the last-in-slot flag;
2. signs the merkle root of that last entry FEC set (`self.chained_merkle_root`, the root it just computed, which is
   what a verifier recomputes from the shreds; `test_slot_finish_with_mldsa_slot_signature` checks the two agree);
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
this record, so readers see the slot's entries only, and `get_entries_in_data_block` returns no entries for it
(`CompletedDataSetsService` therefore sees an empty data set, with no warning per signed slot). Replay uses
`get_slot_entries_with_shred_info_and_slot_signature(.., accept_slot_signature)`, which returns the record separately
only when the gate is active (each range is deshredded once). With the gate off the slot is dead, as on a node without
this code: in live replay usually with `InvalidLastTick` (the final tick arrives before the record and is not
last-in-slot), and when the whole slot is present at once (start-up replay, ledger-tool) with `EmptyEntryBatch` (the
record decoded as an entry batch). Which error depends on arrival order; the verdict does not.

If the signature set cannot be shredded (`TooManyShreds`: the extra 32 data shreds would pass
`MAX_DATA_SHREDS_PER_SLOT`), the leader logs an error and leaves the slot without its last-in-slot shred instead of
panicking; the slot is then never full and is skipped, as any slot the leader did not finish (the leader still
broadcasts the shreds it made, which nobody can complete). Documented, not fixed: the slot's entries are already
shredded without the last-in-slot flag when this is found, and shredding them again would reuse shred indices (a
duplicate block); a real fix reserves one FEC set in the shredder's index budget, which is upstream data-path code.
It needs about 31 MB of entries in one slot (more than 32,736 data shreds). The block limits (compute units, 16 MiB of
v1 bytes) make that unlikely but do not exclude it with large legacy transactions; upstream panics at the same limit
when the entries themselves do not fit.

### Replay rule

With the gate active (TowerBFT block path), once a slot is **full** (`confirm_slot_with_entries`, used by replay and by
start-up / ledger-tool processing alike):

* the leader's **anchor** is read from bank state only (`leader_identity_anchors`, section 6a): the record of the
  active record of the leader's pinned (first anchored) vote account in the slot's **parent bank**;
* **record present**: the signed root is recomputed from the slot's data shreds (`signed_slot_root`, below); the record
  must decode strictly and verify (AWS-LC) over (slot, leader, that root); if the leader has an anchor, its key must be
  the anchored key (same vote account, level and commitment);
* **record missing**: accepted if the leader has no anchor; otherwise the slot is rejected;
* the genesis slot (0) is exempt (it has no leader).

### What binds the signature to the block

The trailing set's `chained_merkle_root` field is only the trailer's **claim** about the root before it; it is covered
by the leader's Ed25519 shred signature and nothing else. Replay therefore never takes the signed root from it.
`check_mldsa_slot_signature` reads the slot's data shreds from the blockstore and recomputes the root:

1. every shred is a merkle shred of the slot, all shreds of a FEC set agree on its merkle root and chained root,
   FEC set 0 is present, the last-in-slot shred is in the last FEC set. **Which proofs are recomputed** depends on
   how the shreds reached the blockstore (round R9, third independent review, F-1: fail closed):
   * **live replay of a slot this node did not lead** (`signed_slot_root_of_stored`): the merkle root of each FEC set
     is recomputed from the proof of its first stored shred. Sound because these shreds arrive through the
     blockstore's untrusted insert path (turbine, repair, erasure recovery), which stores a data shred only if the
     root recomputed from its own proof is the root recorded for its FEC set (`check_merkle_root_consistency`; a
     shred of another version is refused and reported as a duplicate). Not literally all of them: a slot the node
     led under another identity before a restart, or a ledger copied with `agave-ledger-tool blockstore copy`, can
     hold trusted inserts, and there a FEC set can hold mixed roots that this walk accepts (R9b note, corrected
     after the fifth review). A trusted insert records the FEC set's `MerkleRootMeta` (`check_insert_data_shred`)
     only if the set has none yet, so later untrusted shreds are checked against whichever root came first. A
     leader does not start a slot that already has **data** shreds (`PohRecorder`, `has_existing_shreds_for_slot`
     reads `SlotMeta::received`, which only data shreds update), but a coding shred records its set's root without
     touching the slot meta: with one coding shred of another version stored first, the leader starts the slot and
     its trusted data shreds land in a set whose recorded root is the other version's. Soundness there rests on
     other rules: a conflicting untrusted shred marks an unfinished slot dead (`mark_slot_dead_if_not_full`), the
     entries are bound by the chained roots and PoH, and every start-up replay and `agave-ledger-tool verify` run
     walks every shred (below). What remains is the delay stated in KNOWN-LIMITS, plus a possible split verdict on
     that one node (accepted live, dead at start-up) in a case the review could not construct. Tested for every
     untrusted path:
     `blockstore_keeps_one_merkle_root_per_fec_set` (the other version arrives later) and
     `blockstore_one_merkle_root_per_fec_set_every_untrusted_path` (the set's first shred is a coding shred, both
     versions in one batch, the other version first, coding shreds of the other version arriving to recover from,
     and recovery of the right version). One proof per set is the round-R8 speed-up (below, "Costs");
   * **everything else** (`signed_slot_root`, every shred's proof): start-up replay, `agave-ledger-tool verify`,
     and a slot this node led. Trusted inserts (the leader's own broadcast) skip the consistency check, and the
     check has one escape (the first shred named by the set's root record is missing, which needs blockstore
     cleanup to have reached the slot, i.e. at or below the root, which live replay never replays). A set with mixed
     roots stored that way is refused (tested: `on_anchored_trusted_mixed_set`, a signed slot whose data shred 1 is
     another version's, with the same entry bytes, stored by a trusted insert, is dead at start-up, while the
     per-set walk would have accepted it). The replay stage sets the choice per bank
     (`ConfirmationProgress::mldsa_slot_root_per_fec_set`, false for its own leader slots); every other caller
     gets the per-shred walk by default. Both walks give the same result on a blockstore that holds one root per
     set; `blockstore.rs` carries a comment at both places that replay depends on the rule;
2. every FEC set after the first chains to the merkle root of the FEC set before it (`BrokenChain` otherwise);
3. the trailing set holds the record and nothing else: the FEC set before it ends a data range, and the trailing set's
   only data-complete shred is its last-in-slot shred;
4. the signed root is the merkle root of the FEC set before the trailing set, the slot's last entry FEC set.

Any failure makes the slot dead (`InvalidMlDsaSlotSignature`), in live replay, start-up replay and
`agave-ledger-tool verify` alike (all three use `confirm_slot_with_entries`). Each shred's merkle proof (checked at
insertion or in replay, as above) ties it to its FEC set's root, and each root commits to the one before it, all SHA-256. So a valid ML-DSA signature covers every
entry the node replays, and the binding does not rest on Ed25519. It also does not depend on
`validate_chained_block_id` (the window service's asynchronous chained-root duplicate check, which may or may not be
active on a cluster): the check above is part of the replay verdict itself. Tested: a record copied from another
block of the same slot and leader, and a block whose chain is broken between two entry FEC sets, are dead whether or
not the leader is anchored.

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
active), which is the path this cluster runs. The switch-off is not silent: the first time a node sees both gates
active it logs one warning ("enable_mldsa_slot_signatures is active but so is alpenglow (from slot N): ML-DSA slot
signatures are neither produced nor checked any more"). It also covers the TowerBFT
blocks produced between the `alpenglow` activation and the migration slot: from the activation on, no slot needs
or carries a slot signature.

**The block id is not what is signed** (note for an Alpenglow port). The ML-DSA signature covers the merkle root of
the last **entry** FEC set, not the root of the trailing set itself, which is the slot's block id. So an Ed25519
forger can re-wrap the genuine record in a differently shredded trailing set (other padding, other coding shreds) and
obtain the same entries and bank hash under another block id. Under TowerBFT that is a duplicate-block nuisance
(handled by the existing duplicate-slot machinery), not a safety problem: every version carries the same entries.
More generally, **a forger can delay an anchored leader's slot but not forge it** (R9b note): the blockstore keeps
the first version of a FEC set that arrives, so a forger who gets one shred of another version to a node first can
keep that node from replaying the genuine slot until duplicate handling (dump and repair) resolves it. That is a
liveness effect; votes are still Ed25519, which gives such a forger stronger means anyway.
Alpenglow votes and certifies block ids, so a port must make the signature cover the block id (for example the
double-merkle root over all FEC sets, with the record outside the signed range) rather than carry this rule over
unchanged.

### Costs

* leader: one ML-DSA sign per own slot (866 µs at -87, measured; 0.2% of a core at 400 ms slots);
* every node: one verify per slot (62 µs at -87), one more read of the slot's data shreds with one merkle proof per
  FEC set to recompute the chain (one per shred at start-up replay and for the node's own slots), and the pin lookup (measured below), plus the signature FEC set: 7,263 B of payload (3,776 B at -44),
  shredded as one FEC set of 32 data and 32 coding shreds at either level (merkle FEC sets are padded to 32 data
  shreds): 32 × 1,203 + 32 × 1,228 = 77,792 B on the wire per slot, about 194 KB/s (1.6 Mbit/s) received per node at
  400 ms slots, plus the usual retransmit fan-out for nodes that retransmit. Every slot already carries at least one
  such FEC set per entry batch; the signature adds one. **DECIDED (2026-12-08): kept as is.** Packing the record
  into the padding of the slot's last entry FEC set would remove most of it, but it changes the format (its own
  gate) and is not planned;
* measured on the three-node local cluster (debug build): 64 shreds per signature set; sign 15-43 ms per slot in
  the debug build (866 µs in release);
* **replay costs per slot, release build** (independent review F-4; `x1_measure_*` tests, ignored by default, run
  with `cargo test --release -p solana-ledger --lib -- --ignored x1_measure`; medians of 9 or 51 calls; ranges over six runs):

  | measured (release build) | 1k | 10k | 100k |
  |---|---|---|---|
  | pin lookup, scan of the parent bank's vote accounts (`leader_identity_anchors`), per slot | 4-17 µs | 0.18-0.36 ms | 2.3-3.9 ms |

  | signed slot (data shreds, FEC sets) | blockstore read (warm) | chain walk, proof per shred (R7; start-up replay, own slots) | chain walk, proof per FEC set (live replay, R8) | total live (per shred) |
  |---|---|---|---|---|
  | small block (64, 2) | 14-27 µs | 77-106 µs | 3-4.5 µs | 17-32 µs (91-133 µs) |
  | 1,024 shreds (1,024, 32) | 0.21-0.28 ms | 1.28-1.55 ms | 58-73 µs | 0.27-0.35 ms (1.5-1.8 ms) |
  | full-size block (32,096, 1,003; 38.6 MB) | 12.4-15.1 ms | 43-48 ms | 3.8-7.0 ms | 16-22 ms (55-63 ms) |

  The blockstore read is a **warm** read: the tests read the shreds back right after inserting them, in the same
  process, which is the realistic case (replay has just read the same shreds for the entries); a cold read was not
  measured. The per-shred merkle walk was the material part (about 45 ms per full-size signed slot, on the replay
  thread, before the bank is frozen; any leader can trigger it by attaching a record). Live replay now recomputes one
  proof per FEC set (section 6, "What binds the signature to the block"): the walk is seven to ten times faster, the
  total about three times; what remains is mostly the second read of the shreds from RocksDB. Start-up replay,
  `agave-ledger-tool verify` and the node's own slots keep the per-shred walk (the "was" column), where the cost
  does not hold up the cluster (R9, fail closed). Reading only one shred per FEC set would also cut that, but it would make
  the verdict depend on which shreds of a set a node happens to hold (a leader can send stray coding shreds that
  only some nodes receive), so it is not done. The vote-account scan is linear in the number of vote accounts
  (about 25 µs per 1,000) and is kept: creating a vote account needs its node identity's signature and the
  rent-exempt balance (about 0.027 SOL at the default rent, refundable), so 100k accounts lock about 2,700 SOL to add
  about 3 ms per slot; a per-identity index would remove it if the count ever grows that far.
* tests: section 13.

## 6a. Anchor activation: one block after the change, on the same fork (BUILT, decided 2026-12-08)

Owner decision of 2026-12-08: a newly anchored key takes effect faster than the next epoch stake snapshot, and every
honest node reaches the same verdict on every slot.

### Rule (`leader_identity_anchors`, `ledger/src/blockstore_processor.rs`)

For a slot `s` led by `L` and built on the block `p` (its parent):

1. **Candidates.** The vote accounts in `p`'s state (the stakes cache: every initialized vote account with lamports,
   staked or not) whose node identity is `L` and that hold an **active** record made for `L`.
2. **Pin (owner decision 6).** Of those, the one anchored first: the smallest `(anchored slot, vote account address)`.
   The anchored slot is the block that executed the set; rotations keep it. Its record's key is `L`'s anchor.
3. **No candidate**: `L` has no anchor, and a valid signature or none is accepted, as before.

The result is at most one anchor (vote account, level, commitment). With an anchor, `s` must carry a valid signature
by that key.

**Activation delay D = 1 block, the same for set and rotate.** A set or rotation executed in block `a` applies to
every block whose parent is `a` or a descendant of `a`. Block `a` itself, and every block on a fork without `a`, is
judged by the state before `a`. In particular, a leader's own slot that carries its set or rotation is judged by
its parent's state: the old key, or no anchor. The delay counts blocks on the fork, not slots: after skipped slots,
the next block built on `a` is already enforced. A rotation revokes the old key in the same block in which the new
key becomes valid. The record's anchored slot is `a` for a set, so `anchored slot + 1` is the first slot that can be
enforced.

### The pin (owner decision 6)

The owner decided that the leader's primary vote account is the **first** vote account that anchored a key for its
node identity, and that stake no longer chooses it once an anchor exists. Two designs were considered:

* **A per-identity "primary anchor" record** in a new location (a PDA or sysvar keyed by node identity). It would
  name the primary account explicitly, but it is a second piece of state that must be kept consistent with the
  vote accounts (closing, identity changes, forks), a new account type and rent payer, and it gives up the "in the
  vote account" decision of Dec 8.
* **A rule over the vote accounts' own records** (built). Every record already carries what is needed: the identity
  it was made for, whether it is active, and the slot of its set. The pin is a pure function of the parent bank's
  vote accounts, so it is per fork by construction and needs no extra write.

The rule handles the cases the decision lists:

| case | result |
|---|---|
| no anchor yet for `L` | no anchor, as with the earlier most-stake rule (which also found no record then) |
| a second vote account naming `L`, unanchored, gets more stake (delegation is permissionless) | nothing changes: stake is not an input (tested) |
| a second vote account naming `L` anchors later (for example a forger's, section "Ed25519 forger") | later anchored slot: ignored while the first is active (tested) |
| two accounts anchor in the same block | smaller address wins (tested) |
| the pinned account rotates its key | anchored slot kept: still pinned, the new key applies from the next block (tested) |
| the pinned account changes its node identity | needs the anchored key (decision 7); the record is retired, so the next anchored account naming `L`, if any, is primary from the next block (tested) |
| the pinned account is closed (full withdraw) | needs the anchored key (decision 7); the account leaves the stakes cache, same as above (tested) |
| a fork abandons the first anchor | each fork computes the pin from its own state; on the fork without the set, `L` is unanchored or pinned to its own earliest account (tested) |
| restart from a snapshot | the records are account data, so a bank rebuilt from a snapshot gives the same pin (tested with a snapshot archive round trip) |

Because ending the pinned account's record needs its anchored ML-DSA key, nobody with Ed25519 keys only (the node
identity, the withdrawer, stake authorities) can move the pin once it exists. A successor takes over only after the
holder of the anchored key has ended the first anchor; that is a deliberate act of the key's owner.

**No snapshot floor any more.** The R6 rule read the primary account from the epoch stake snapshot and kept the
snapshot's record as a floor when the parent no longer had one (account closed, identity changed, record gone). The
floor existed because those exits were possible with Ed25519 keys alone. Under decision 7 each of them needs the
anchored key, so the floor would only keep a key the owner deliberately ended in force for up to an epoch (the case
the independent review raised as F-3). It was removed: the parent bank alone decides.

**Before any anchor exists.** The decision says to keep the most-stake rule until a leader has an anchor. The
most-stake rule only chose which account to read a record from; with no record anywhere it yields no anchor, exactly
like the pin rule with no candidate. So nothing is computed by stake at all, and the two rules agree on every leader
without an anchor.

### Why it is safe: one verdict per slot on every honest node

* **Only fork state goes in.** The verdict on `s` depends on two things: the slot's leader (from the leader
  schedule, built from the epoch stake snapshot) and the state of `s`'s parent bank (its vote accounts). Both are
  fixed by the fork `s` is built on, and every node replays `s` on the same parent, because a block names
  its parent. Gossip, the binding cache, arrival order and local timing are not inputs. A frozen parent's state never
  changes, so a verdict cannot change afterwards.
* **The parent, not the slot itself.** `s`'s own transactions never decide which key must sign `s`. The leader knows
  the answer when it starts the slot, since its working bank's parent is frozen. The broadcast stage therefore calls
  the same function on the same bank as replay (`select_slot_signing_key`), and leader and verifiers agree.
* **Forks.** Two forks with different anchors judge their blocks by their own history. A set or rotation on an
  abandoned fork never reaches the rooted fork.
* **Restarts, snapshots, ledger-tool.** A bank loaded from a snapshot carries the accounts (and the genesis hash, set
  from the genesis config on load), so its children compute what they computed before (tested with a snapshot archive round trip). The snapshot bank is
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
  needs only `L`'s Ed25519 signature and the forger's own ML-DSA key. Once `L` has an anchor, such an account has a
  later anchored slot and is ignored (tested). Stake delegated to it changes nothing either.
* **A set over an existing record:** refused (op 0 is allowed only while the account has no active record for its
  current node identity). A rotation needs the anchored ML-DSA key.
* **The withdrawer** (closed by decision 7): pointing the account at another identity and back, or the reset path
  (withdraw everything, transfer back, `InitializeAccount`, set), needs the anchored key's signature while the record
  is active. With the R6 rule a forger holding an Ed25519 withdrawer could re-anchor from the next block; that is no
  longer possible. So with Ed25519 keys alone (node identity, withdrawer, stake authorities) neither the anchor of
  `L`'s pinned account nor the pin itself can be moved.
* **What remains:**
  * **Unanchored validators can be locked out.** A forger with `L`'s Ed25519 key can anchor its own ML-DSA key for a
    validator that has no anchor yet (a set needs the node identity, the vote account's withdrawer and the new key's
    proof of possession; a forger of Ed25519 forges both, and on a vote account it creates the withdrawer is its
    own). From the next block `L`'s slots need the forger's key, so
    `L`'s honest blocks are dead and the forger's are accepted. Under decision 7 the honest operator cannot end that
    anchor (it needs the forger's key); recovery is a new identity and vote account. This is the strongest reason to
    anchor before Ed25519 is at risk: an anchored validator is immune to it, an unanchored one is not. (The withdrawer
    requirement of R8 stops a thief of the hot node identity key alone, not an Ed25519 forger; section 5,
    "Lockouts".)
  * **The race for the first anchor.** If the forger's set lands in the same block as the operator's first set, the
    smaller address wins. Again only before the first anchor.
  * **Leaders without an anchor** remain forgeable (their slots need no signature).

### Gates

The lookup runs only while `enable_mldsa_slot_signatures` is active (replay and broadcast both check
`mldsa_slot_signatures_active` first). With the gate off nothing is computed, no signature set is made or accepted,
and blocks and bank hashes are as before. With `enable_mldsa_identity_anchor` inactive no record can exist, so every
leader is unanchored, and decision 7's checks are skipped (vote-program behaviour and bank hashes as before, tested).
The lookup changes no account and no bank hash: it reads state. Decision 7 is part of the anchor gate (it only
applies to accounts with an active record, which only that gate can create); the pin is part of the slot-signature
gate (it is how replay and broadcast read the anchor).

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
| 2 | `enable_mldsa_identity_anchor` | `HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj` | vote-program anchor instruction (node identity, withdrawer and ML-DSA signatures); identity change and close of an anchored account need the anchored key; anchors pin the gossip cache | BUILT |
| 3 | `enable_mldsa_slot_signatures` | `36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u` | leaders with a key append the signature FEC set; replay walks the slot's FEC-set chain and rejects slots of anchored leaders without a valid signature; pinned primary vote account | BUILT (TowerBFT path) |
| – | – | – | slot signatures on the Alpenglow block path | PHASED |
| – | – | – | votes: post-quantum Alpenglow certificate | DECIDED: wait |

Prerequisites: the anchor transaction needs `enable_tx_v1`, `enable_x1_tx_v1_fees`, `enable_mldsa_precompile`, and,
for both levels, `enable_tx_v1_8k` (an ML-DSA-87 set is 7,804 bytes with the node identity paying; ML-DSA-87 keys
also need `enable_mldsa_87`).
The slot-signature gate does not depend on the anchor gate (without anchors no leader is required to sign), but it is
only useful after it. It does not depend on `validate_chained_block_id` either: replay checks the FEC-set chain of a
signed slot itself (section 6, "What binds the signature to the block").

Activation rules:

* phase 1: once the stake running this binary is far above the supermajority. A v4.1 node loses only the isolated
  chunk packets. The gate has no ledger effect, so activating it early is low-risk; like every gate it stays active
  once activated.
* phase 2: a vote-program change (consensus). Activate only when all stake runs this binary, like any feature gate
  that changes execution: an old node would fail the anchor transaction that new nodes execute, and fork off.
* phase 3: a block-format and replay change (consensus). Activate only when all stake runs this binary, and after
  operators who want an anchor run with `--mldsa-identity` (anchoring before running with the key costs the
  operator its leader slots, by design). An old node marks every slot that ends with the signature set dead
  (`InvalidLastTick` in live replay, `EmptyEntryBatch` when the whole slot is present at once), so a straggler forks
  off at the first signed slot; new nodes are unaffected.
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
* **Ed25519 broken, phases 2 and 3 active**: forged blocks are refused for every leader with an anchor. The forger
  has no ML-DSA key whose commitment is on chain, and replay checks the signature over the root it recomputes from
  the block's own shreds (section 6, "What binds the signature to the block"), so copying a leader's published
  signature record onto another block for the same slot does not help: that block is dead. What the slot signature
  does not prevent is the leader itself producing two blocks for one slot (equivocation by the key holder), as with
  Ed25519 today. A forger cannot move an anchor either: a rotation needs the anchored ML-DSA key, a fresh set over an
  existing record is refused, and identity changes and closes of an anchored account need the anchored key
  (decision 7). A vote account the forger creates for the leader's identity is not consulted once the leader has
  an anchor: the pin is the first anchored account (section 6a). An **unanchored** leader can be locked out by a
  forger who anchors first (section 6a). Forged gossip values remain possible:
  eclipse attempts and fake gossip votes (gossip votes are hints, while fork choice counts votes in blocks). Forged
  votes in blocks remain possible until the post-quantum Alpenglow certificate (section 8). Leaders without an anchor
  remain forgeable: that is the incentive to anchor.
* **Ed25519 broken, `UpdateValidatorIdentity` and the reset path**: changing an anchored vote account's node identity,
  or closing it (the first step of the withdraw / transfer / `InitializeAccount` reset), needs the anchored key's
  ML-DSA signature on top of the withdrawer (decision 7). A forger holding an Ed25519 withdrawer key can no longer
  re-anchor an anchored account. It can still withdraw down to the rent-exempt minimum and, on an account that was
  never anchored, point it anywhere; protecting the lamports is the native ML-DSA account path of #71 (an ML-DSA
  withdrawer).
* **ML-DSA key stolen**: the thief can sign slot roots only together with an Ed25519 signature, as long as Ed25519
  holds. The owner rotates on chain (anchored key + node identity). If the thief rotates first (it also needs the
  node identity's Ed25519 signature), the owner loses the anchor and, under decision 7, cannot end it either (that
  also needs the thief's key); recovery is a new identity and vote account (section 5, "Operator flow"). Keep the
  node identity keypair and the ML-DSA key on different machines or media.
* **ML-DSA key lost**: no rotation, identity change or close of that vote account is possible any more; its slots stay
  dead. Recovery is a new identity and vote account (section 5). Back up the key.
* **Other clusters**: anchor messages carry the genesis hash, so a signed set, rotation, identity change or close
  cannot be replayed on another cluster (section 5, "Cluster binding").
* **Replay of an old binding**: `Stale`. **Unknown level, oversized record, malformed chunks**: refused by
  `sanitize`, strict decode and the chunk limits.

## 12. Performance budget (ML-DSA-87, N = 1,000)

| item | cost |
|---|---|
| gossip, binding refresh (phase 1) | 2.6 KB/s in per node; one verify (76 µs) per new binding |
| anchor (phase 2) | once per validator (and per rotation): 7,772 B transaction (node identity pays; withdrawer signs), 40,500 CU, 441,680 lamports |
| shreds (phase 3) | one signature FEC set per slot: 7,263 B payload, 32 + 32 shreds (77,792 B, about 194 KB/s at 400 ms slots) per node; leader sign 866 µs per own slot; verify 62 µs per slot; replay of a signed slot: second shred read and chain walk 17-32 µs (small block) to 16-22 ms (full-size block); pin lookup 0.18-0.36 ms at 10k vote accounts |
| votes (per-vote ML-DSA) | not viable: about 19 MB/s per node and 38.4 M CU per slot; decided: wait for a post-quantum Alpenglow certificate |

## 13. Tests (anchor and slot signatures)

* **Anchor bytes** (`x1-mldsa-program` `identity_anchor`, 5 tests; `x1-mldsa-identity` `anchor`, 2 tests): record v2
  encode / decode / check hash / V4-only / retired state, the withdrawer read from a V4 account, instruction decode,
  message v3 layout (genesis hash, sequence and anchored slot, ops 2 and 3; another anchored slot gives another
  message), precompile parse (one self-contained signature only), commitment over every field; set / rotate /
  identity-change / close authorizations verify against the expected messages.
* **Vote program in a bank** (`solana-runtime` `bank::tests`):
  `test_mldsa_identity_anchor_set_rotate_and_rejections`, every case a real v1 transaction through the bank with the
  ML-DSA precompile: missing node-identity signer, wrong identity, the withdrawer not signing, absent from the
  instruction, or another key in its place (R8, `MissingRequiredSignature`), tampered ML-DSA signature, a signature
  by another key, no ML-DSA instruction; set (signed by node identity and withdrawer; prints the transaction sizes:
  7,804 / 7,900 B at -87, 4,317 / 4,413 B at -44, node identity paying / separate payer; and, built only, an
  identity change plus the new identity's set in one transaction: 15,236 B at -87, 8,262 B at -44, both over 8,192
  with a separate withdrawer; with the new identity also the withdrawer 15,140 B at -87 and 8,166 B at -44, which
  fits (R9b)); replayed set; a "rotation"
  signed by the new key itself; a rotation with a stale sequence or another anchored slot; a rotation without the
  withdrawer; a set signed for another cluster's genesis hash; rotation by the anchored key (anchored slot kept, checked
  in a child bank); replayed rotation. Decision 7, each a real transaction: `UpdateValidatorIdentity` without the
  ML-DSA instruction, signed by the rotated-away key, signed for another new identity, signed for another cluster:
  refused, record unchanged; withdraw of the whole balance (the first step of the reset path) without the ML-DSA
  instruction, with the wrong key, or signed for another recipient: refused; a partial withdraw: allowed; the signed
  identity change: accepted, record retired (sequence 3); pointing the account back at the old identity does not
  revive it; the old identity sets a new anchor (sequence 4); the signed close: account removed. Review F-2: the
  account is re-created at the same address, anchored and closed again (life 2), then re-created and anchored with
  the same key in a later block (life 3, same sequence and commitment, another anchored slot): life 2's close
  authorization is refused in life 3, the record untouched; life 3's own close goes through.
  `test_mldsa_identity_change_gate_off_unchanged`: with the gate off the same identity change and full withdraw
  succeed without any ML-DSA instruction. `test_mldsa_identity_anchor_gate_off_bank_hash_unchanged`: with the gate off
  the anchor transaction and a garbage vote instruction give the same error and the **same bank hash**; with the gate
  on the hash differs.
* **Record vs. vote-state writes** (`solana-vote-program`
  `vote_processor::tests::mldsa_identity_anchor_record`, 4 tests): the largest V4 state (BLS key, 31 landed votes, a
  root, 64 epoch credits, 4 authorized voters: the vote program keeps epochs current - 1 ..= current + 2) is
  2,341 B and ends 1,293 B before the record (36 voter entries would still fit). Over such a state the record's bytes
  are unchanged through TowerSync (root moves, a credit is earned, timestamp), Authorize (voter, reaching 4 entries;
  withdrawer), UpdateCommission, a partial Withdraw and an `UpdateValidatorIdentity` to the same identity. With the
  anchor gate on, an identity change and a full Withdraw without the anchored key's signature are refused
  (`MissingRequiredSignature`); with the gate off they go through as before (the record then names the old identity
  and no longer counts; a full Withdraw zero-fills the closed account, SIMD-0185). V3 -> V4 conversion: in a
  V3 account every voter-chosen byte (authorized and prior voter keys) ends more than 1.5 KB before the record
  offset, the bytes there are program-computed epoch credits, the last timestamp or padding; after conversion they
  stay in place and are not a record (magic and check hash). `vote_state_never_overwrites_the_record` (R8, release
  guard): a state with 36 voter entries plus an Authorize that adds a 37th would reach the record; on an account
  without a record it is written as upstream, on one with an active or a retired record it fails with
  `AccountDataTooSmall` and the record is untouched.
* **Gossip cache precedence** (`x1-mldsa-identity` `cache`): an on-chain anchor overrides a gossip pin, a binding to
  a non-anchored key is refused, dropped pins are reported; capacity is bounded and `retain_identities` frees room.
  `chunks::newest_complete_set_wins`: two complete sets with the same wallclock resolve the same way in either order.
  Service (`solana-core` `mldsa_identity_service`): `publishes_the_anchored_key_and_evicts_unstaked`, with two keys
  configured the service publishes the first key, then, once the second is anchored, a rotation binding for it
  signed by the first; an identity that is not staked in the root bank is evicted.
* **Key file** (`x1-mldsa-identity` `keypair`): `key_file_readable_by_others_is_refused` (0640, 0604, 0620, 0602, 0644
  refused; 0600 and 0400 load).
* **Slot signature record and FEC set** (`solana-ledger` `shred::mldsa_slot_root`): record round trip and sizes at
  both levels; the signature set as a real final FEC set (chained to the signed root, Ed25519-verified, deshredded);
  valid with and without an anchor, tampered signature, wrong root, wrong key, key not anchored, missing record.
  `signed_slot_root_walks_the_chain`: over real shreds of several FEC sets the recomputed root is the last entry FEC
  set's, in any shred order; a broken middle link, the trailing set of another block for the same slot, a slot without
  FEC set 0, and a trailing set chained to an entry FEC set that does not end a data range are each refused; replay's
  variant (`signed_slot_root_of_stored`, one proof per FEC set) gives the same result in every case.
  `blockstore_keeps_one_merkle_root_per_fec_set`: a data shred of another version of the block (same slot and FEC
  set, another root) is refused at insertion; the stored shreds all carry the first version's root.
  `blockstore_one_merkle_root_per_fec_set_every_untrusted_path` (R9): the same for a set whose first shred is a
  coding shred, both versions in one batch, the other version first, coding shreds of the other version (nothing of
  it recovered) and recovery of the right version (both walks give its root); a trusted insert stores a mixed set,
  which the per-shred walk refuses and the per-set walk does not see. Replay (`solana-ledger` `blockstore_processor`):
  `on_anchored_trusted_mixed_set`, `on_unanchored_trusted_mixed_set` dead at start-up; `solana-core`
  `test_mldsa_slot_root_per_fec_set_only_for_other_leaders`.
* **Replay cost timing** (`x1_measure_leader_identity_anchors_cost`, `x1_measure_signed_slot_root_cost`; ignored by
  default, release build): numbers in section 6, "Costs".
* **Replay** (`solana-ledger` `blockstore_processor`, `test_process_blockstore_mldsa_slot_signature`, 14 cases
  through `process_blockstore_from_root`): gate on, anchored leader: signed slot frozen; missing set, other key,
  other root: dead. Gate on, unanchored leader: unsigned and signed slots frozen, a bad signature dead. Gate on,
  anchored and unanchored: the leader's valid signature record copied onto another block of the same slot
  (`reused_record`), and a block whose second entry FEC set does not chain to the first (`broken_middle_link`): dead.
  These four fail with the R6 code, which took the root from the trailer. Gate off: an unsigned slot frozen, a slot
  ending with a signature set dead (as on a node without this code). Every case also checks that
  `get_entries_in_data_block` returns no entries for the record's range.
* **Leader** (`solana-turbine` `test_slot_finish_with_mldsa_slot_signature`): with a key, the final tick is not
  last-in-slot and the slot ends with the signature set, and the root the leader signed equals the root
  `signed_slot_root` recomputes from the stored shreds; without a key, shreds as before.
* **Anchor lookup, section 6a** (`solana-ledger` `blockstore_processor::tests::x1_anchor_lookup`, 8 tests; the leader
  has two vote accounts from genesis, 1,000 and 5,000 SOL of stake; anchors set and rotated by real v1 transactions
  through the vote program and the ML-DSA precompile):
  * `test_x1_anchor_set_applies_from_the_next_block`: delay boundary. A set in block 1 gives no anchor for block 1
    itself (D - 1), the anchor for block 2 (D) and block 3 (D + 1), and for block 9 on block 1 after skipped slots.
    The record's anchored slot is 1;
  * `test_x1_anchor_rotation_in_the_leaders_own_slot`: the block carrying the rotation is judged by the old key, its
    child only by the new key. The leader with both keys picks the old key for the first and the new key for the
    second, with only the old key it has nothing to sign the child with, and unanchored it uses its first key;
  * `test_x1_anchor_forks_diverge`: two forks rotate to different keys and each judges its children by its own key.
    A sibling without either rotation keeps the old key, and a fork from before the set has no anchor;
  * `test_x1_anchor_pinned_to_the_first_anchored_vote_account`: the smaller-stake account anchors first and is the
    pin; the larger one, unanchored, does not switch enforcement off, and anchoring it later (or more stake on it)
    does not move the pin;
  * `test_x1_anchor_same_slot_tie_on_address`: both accounts anchor in the same block; the smaller address is the pin;
  * `test_x1_anchor_pinned_account_identity_change_close_rotation`: a rotation of the pinned account keeps the pin;
    after its (signed) identity change the record is retired and the second anchored account is the pin from the
    next block; pointing the account back does not revive it; after a close the other account is the pin; with
    neither left the leader is unanchored;
  * `test_x1_anchor_no_snapshot_floor`: the parent alone decides; the epoch stake snapshot's record is not consulted;
  * `test_x1_anchor_same_after_restart_from_snapshot`: a bank rebuilt from a full snapshot archive (same bank hash,
    same genesis hash, no parent) gives its child the same anchor as the original, the key from a rotation in the
    snapshot bank itself.
* **Leader key choice** (`solana-ledger` `shred::mldsa_slot_root::tests::test_select_slot_signing_key`): no anchor:
  the first key and the configured vote account; anchored: the matching key and the anchored vote account; not
  configured, other vote account, wrong level: none or the right account; what the leader signs with passes
  `check_slot_signature`, and the old key after a rotation is `NotAnchoredKey`.
* **Replay stage** (`solana-core` `test_dead_fork_invalid_last_tick`, gate on / off): with the gate off a slot whose
  final tick is not last-in-slot is still `InvalidLastTick`.
* **Three-node local cluster** (`local-cluster/tests/mldsa_slot_signatures.rs`, every feature active, nodes 0 and 1
  with keys, node 2 without; anchors set on chain for all three through the RPC / TPU path; node 0 also has a next
  key and rotates to it), two variants:
  * gate on (`test_mldsa_slot_signatures_three_nodes`, pass, R9 run): an anchor set signed by node 0's identity
    without its withdrawer (the vote keypair), simulated against the cluster, is refused
    (`InstructionError(1, MissingRequiredSignature)`), with the withdrawer's account present but not signing and
    (R9) absent from the instruction; the anchors are then set with both signatures. Before the anchors every rooted
    slot of nodes 0 and 1 carried a verified signature set (59 + 52 slots) and node 2's unsigned slots were accepted
    (21 rooted). Node 2's anchor landed mid-epoch in slot 140 (epoch 2). Every node 2 slot built on 140 or a rooted
    descendant (141, 164, 176, 192, 224, 252, 260, 272) is dead on node 0, the first (141) right after the anchor's
    block: enforced one block after the anchor (section 6a). None of its 31 later slots was rooted. Node 0 rotated in
    slot 190 and signed its next leader slot with the new key; its rooted slots: 74 with the first key, 21 with the
    next one. Nodes 0 and 1 kept rooting signed slots (36 + 68). An identity change of node 1's anchored vote account
    (decision 7), simulated against the cluster: `MissingRequiredSignature` without the anchored key's ML-DSA
    signature, no error with it. Signing in the debug build: 7.5-24 ms per logged slot;
  * gate off (`..._gate_off`, pass on its re-run in R9; the first run's six fresh clusters never rooted a slot,
    the start-up flake below): the same withdrawer refusals; the same anchors land, no slot carries a signature
    set, node 2's slots keep being rooted after its anchor (21 of 21), nothing dead; the identity-change check
    behaves the same (it is part of the anchor gate, which is on).

  A fresh three-node local cluster in this repository sometimes never confirms a slot (seen in about half of the
  starts, with `enable_mldsa_slot_signatures` off and no ML-DSA key on any node as well), so the test restarts a
  cluster that has not rooted slot 8 within 60 s (at most six attempts). Writing this test also found that
  `ValidatorTpuConfig::new_for_tests` (local clusters) accepted TPU streams of at most 1,232 bytes, so every larger
  v1 transaction was silently dropped; it now accepts 8,192 bytes like the validator binary.
* **e2e** (`mldsa-tests/e2e.sh`, single validator, then `agave-ledger-tool verify` over the whole ledger, which is the
  start-up replay path, every shred's proof walked), 18 rows, all pass (R9 run):
  * `anchor-on` (two keys, both gates on): A7, a set signed by the node identity and the ML-DSA key with another key
    in the withdrawer's place, is refused (missing signature), nothing anchored (the withdrawer's account present
    but not signing, or absent from the instruction, are covered by the runtime test and the local-cluster
    simulation; `mldsa-cli` always passes a signing withdrawer, so e2e does not build them); set in slot 36 with the node
    identity and the withdrawer (the vote keypair) signing (7,772-byte transaction, fee 441,680 lamports); a replayed
    set, a tampered signature, a rotation signed by a non-anchored key, a wrong node identity and a rotation signed
    for another anchored slot are refused with the record unchanged; rotation to the next key (sequence 2, anchored slot still 36), its replay refused; A6:
    `UpdateValidatorIdentity` without the ML-DSA signature, with the rotated-away key and tampered, and a full
    withdraw without it, refused for a missing signature with the record unchanged, and the identity change signed
    by the anchored key simulates clean; the leader's slots end with the signature
    set (64 shreds) and are signed with the next key from the block right after the rotation's block (slot 38 ->
    39); the whole ledger replays from genesis with every block valid;
  * `anchor-nokey` (no key, gates on): A7 as above, set, rotation (sequence 2), replayed rotation refused, A6 as
    above, no signature sets;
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

6. Primary vote account (2026-12-08 2:08 PM): **the first vote account that anchored a key for the node identity**,
   per fork, no stake selection once an anchor exists. BUILT (section 6a, "The pin"): smallest (anchored slot,
   address) among the parent bank's vote accounts with an active record for the leader; no snapshot floor.
7. Identity change (2026-12-08 2:08 PM): **an anchored vote account's node identity change, and its close (the reset
   path), need the anchored key's ML-DSA signature**, under `enable_mldsa_identity_anchor`. BUILT (section 5,
   "Ending an anchor"); the record is retired on an identity change and cannot be revived.
8. Withdrawer on set and rotate (round R8): **a set or rotation also needs the vote account's authorized
   withdrawer's signature**. BUILT (section 5, "Signatures"); the hot node identity key alone cannot anchor a key.
9. Lockouts (round R8, owner default): **the lost-key and anchor-first lockouts are kept as they are**, documented
   (section 5, "Lockouts"). Recovery from either is a new identity and vote account.
10. Third independent review (round R9, owner approved): **replay fails closed** where the blockstore's
   one-root-per-FEC-set rule may not hold (start-up replay, ledger tool, the node's own slots walk every shred;
   section 6, "What binds the signature to the block"), and **a reused first set is accepted and documented**
   (section 5, "Exception: a first set").

Formerly open for the owner, all **decided 2026-12-08 8:43 PM (R9b)**:

11. **Identity-change gap: stays documented.** No combined change-and-set instruction (section 5, "Identity change:
    the gap"): one transaction is over 8 KB at ML-DSA-87, and at ML-DSA-44 it fits only when the new identity is
    also the withdrawer (8,166 B; 8,262 B with a separate withdrawer). A back-to-back CLI helper is optional future
    work.
12. **A reused first set stays accepted.** No message version 4 (section 5, "Exception: a first set").
13. **Gossip pins never decide block validity; only on-chain anchors do.** Confirmed (section 4, "Precedence").
14. **The dev gate keys are rotated at activation**, before any public cluster; not in #71 ([`rollout.md`](rollout.md)).
15. **A withdrawer-authorized lost-key reset is deferred** until withdrawers can be ML-DSA accounts (section 5,
    "Lockouts"; decision 7 stands).
