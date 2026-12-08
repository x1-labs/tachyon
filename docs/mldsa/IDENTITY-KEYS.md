# ML-DSA validator identity keys

Decision of Dec 7: validator identity keys move to ML-DSA. Anyone who can forge Ed25519 signatures can forge a
validator's gossip, its shreds as leader and its votes. This document is the design. For each part it says what this
PR builds (**BUILT**, with the tests) and what is left for later (**PHASED**, with the reason). Nothing here changes
consensus. The one new gate, `enable_mldsa_identity_binding`, is inactive by default. While it is inactive, gossip,
shreds and votes are byte-identical to a node without this code.

## Status

| part | status | where | tests |
|---|---|---|---|
| ML-DSA identity key type, key file, `mldsa-cli identity-keygen` | BUILT | `mldsa-identity/src/keypair.rs`, `tools/mldsa-cli` | `keypair::tests::*`, `mldsa-cli` tests |
| Validator flag `--mldsa-identity <PATH>` (loaded, level checked, short pk logged) | BUILT | `validator/src/commands/run/{args,execute}.rs`, `ValidatorConfig::mldsa_identity` | `validator` arg tests, e2e runs `identity-on`, `identity-off` |
| Binding record: ML-DSA key bound to the Ed25519 identity, rotation by the old ML-DSA key | BUILT | `mldsa-identity/src/binding.rs` | `binding::tests::*` |
| Binding in gossip: chunked CRDS value, gate, old-node isolation, staked-only | BUILT | `gossip/src/{crds_data,cluster_info,protocol}.rs` | `gossip` `mldsa_identity_tests::*` |
| Identity -> ML-DSA key cache (pin, refresh, rotation, replay, capacity) | BUILT | `mldsa-identity/src/cache.rs`, `core/src/mldsa_identity_service.rs` | `cache::tests::*`, service tests |
| Per-slot ML-DSA signature over the shred merkle root: sign / verify library | BUILT | `mldsa-identity/src/slot_root.rs`, `ledger/src/shred/mldsa_slot_root.rs` | `mldsa_slot_root::tests::*` (real merkle shreds) |
| Carrying the slot signature (turbine / repair / gossip) and acting on it in replay | PHASED | – | – |
| Durable anchor of the binding (on-chain), pin across restarts | PHASED | – | – |
| Gossip values signed with ML-DSA (batched) | PHASED | – | – |
| Votes signed with ML-DSA | PHASED | – | – |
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
  `x1-mldsa-identity-binding-v1`, `x1-mldsa-identity-rotation-v1`, `x1-mldsa-slot-root-v1`. `mldsa-cli sign` refuses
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

Limit (PHASED): the pin is in memory. A node that starts after an Ed25519 break, and whose first view of a victim is
the forged binding, pins the forged key. Two pieces close this gap:

1. **Durable anchor (PHASED)**: record `key_commitment` on chain, in the validator's vote account. A new vote
   instruction would require both the node identity's signature and a native ML-DSA signer for the same key, so the
   chain itself checks proof of possession. The commitment then comes from the epoch stakes in the snapshot, every
   node has the same anchor, and changing it requires the old ML-DSA key. This needs a vote-program change and a gate.
   It is not a separate registry, but it is on-chain state, so the owner has to decide it (see Decisions below).
2. **Persisting pins** across restarts in the ledger directory (PHASED). This is small, but it only helps nodes that
   were up before the break.

## 5. Shreds: one ML-DSA signature per slot (library BUILT, transport PHASED)

The leader already signs every FEC set's merkle root with Ed25519. Each FEC set also carries the previous FEC set's
root (the chained merkle root). So the merkle root of the slot's last FEC set (the one with the last-in-slot data
shred) commits to the whole slot. The leader signs that one root with the ML-DSA identity key:

```text
payload = version:u8 (=1) || slot:u64 LE || leader:[u8;32] || merkle_root:[u8;32]
record  = payload || level:u8 || ML-DSA.Sign(identity key, payload, "x1-mldsa-slot-root-v1")   (4,701 B at -87)
```

BUILT: `x1_mldsa_identity::SlotRootSignature` (sign, encode, decode, verify against the key bound to the expected
slot leader) and `solana_ledger::shred::mldsa_slot_root`:

* `slot_signing_root(shreds)`: the leader needs only the last FEC set.
* `verify_slot_chain(shreds)`: FEC set 0 present, each FEC set chained to the one before, and the last-in-slot shred in
  the last FEC set.
* `sign_slot`, `verify_slot`.

The tests build real chained merkle shreds with `Shredder`, in three FEC sets, and cover:

* round trip at -87 and -44;
* a tampered root;
* a signature over another block of the same slot (equivocation);
* a tampered signature;
* a missing middle FEC set, a missing first FEC set, a FEC set spliced in from another block, and no last shred;
* an ML-DSA key that is not the bound one, the wrong slot leader, a leader with no binding, and a level mismatch.

Cost per slot: the leader signs once (866 µs at -87, 0.2% of a core at 400 ms slots). Each receiver verifies once
(62 µs) and receives 4,701 B, which is 11.8 KB/s per node. One FEC set alone is 32 data shreds, about 39 KB, so the
signature is small next to the block data. The Ed25519 signature on every shred stays: it is what turbine and
sigverify check per shred, before the block is complete.

PHASED: getting the signature to every node, and what replay does with it. The options, and why none is in this PR:

* **A trailing "signature" FEC set**: the leader appends a FEC set after the last data FEC set. It carries the
  ML-DSA signature over its own chained merkle root, which is the root of the last data FEC set. The signature cannot
  sit inside the FEC set whose root it signs. Turbine, retransmit, repair and erasure recovery then carry it like any
  shreds. But it changes the block format: today `last_in_slot` ends the slot and deshredding expects entries. So it
  needs a gate, a deshred/replay change on every node, and blockstore rules for the extra set. This is the
  recommended route.
* **Gossip** (a chunked value like the binding, 5 chunks at -87): reuses this PR's transport, but gossip latency is
  seconds and bandwidth is O(N) values per slot cluster-wide. It fits metrics and slashing evidence, not per-slot
  replay.
* **Repair**: a new request type to fetch a slot's signature. Needed in either case for nodes that miss it.

Before the signature arrives (phase 2), receivers process shreds exactly as today and verify the signature when it
comes, for metrics only. In phase 3 (gate `require_mldsa_slot_signatures`, PHASED), replay would not vote on a slot
whose leader has a binding until its signature has arrived and verified. Leaders without a binding would be handled by
policy (allow until a cutoff epoch, then skip).

## 6. Gossip signing (PHASED)

Signing every CRDS value with ML-DSA is impossible: a 4,627-byte signature does not fit a 1,188-byte payload. The
batched alternative has each node sign, every T seconds, one root over the hashes of the values it originated in that
window. That is a chunked value: signature, a list of 32-byte hashes, about 6 chunks per root at -87 with T = 10 s.
For N = 1,000 that is about 600 chunk values per second, about 690 KB/s into every node. And a value stays
unauthenticated until its root arrives. That is costly for little gain: the values that matter (votes, blocks)
carry their own signatures, and those are what phases 2 and 3 move to ML-DSA. Recommendation: keep Ed25519 on CRDS
values; put ML-DSA on the binding (built) and, later, on ContactInfo only (one signed root per ContactInfo change,
a few per hour). PHASED until the shred and vote phases settle.

Ping/pong (address verification) and prune messages stay Ed25519. Forging them enables gossip DoS, not identity theft.

## 7. Votes (PHASED)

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
post-quantum aggregate in an Alpenglow-style certificate. Each needs vote-program and tower changes, so it is PHASED.
What to do now: nothing in consensus. Validators that want the vote authority under a post-quantum key can set an
ML-DSA authorized voter and vote through v1. That works on chain, with the limits above (fee-paying, invisible to fork
choice).

## 8. Rollout phases and gates

| phase | gate | id | what | status |
|---|---|---|---|---|
| 0 | – | – | this binary, every gate off: no change | BUILT |
| 1 | `enable_mldsa_identity_binding` | `D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz` | bindings published, verified, cached; no consensus effect | BUILT |
| 2 | `enable_mldsa_slot_signatures` (new) | – | leaders publish per-slot signatures (trailing FEC set); receivers verify, metrics only | PHASED |
| 3 | `require_mldsa_identity` (new) | – | durable on-chain anchor; replay requires a valid slot signature for leaders with a binding; cutoff for leaders without | PHASED |
| 4 | – | – | votes and ContactInfo on ML-DSA (aggregated) | PHASED |

Activation rule for phase 1: activate only once the stake running this binary is far above the supermajority. A v4.1
node does not fork or crash because of it. It loses only the isolated chunk packets. Since nothing in consensus reads
the bindings, the gate can be deactivated (or never activated) without any ledger effect. Order: after the account
gates, or independently, since nothing depends on them.

## 9. Mixed-cluster safety per phase

| phase | v4.1 node | upgraded node, gate off | upgraded node, gate on |
|---|---|---|---|
| 0 | unchanged | unchanged, wire byte-identical | – |
| 1 | drops the packets holding a chunk (one chunk per packet), nothing else | drops chunks at ingress, never forwards | publishes, verifies, caches |
| 2 (PHASED) | must not see the trailing FEC set: needs all stake upgraded (consensus change) | – | – |
| 3 (PHASED) | a consensus change: a v4.1 node would vote on slots the others reject | – | – |

## 10. Threat model

* **Ed25519 broken, phase 1 active**: the attacker can forge gossip values, shreds and votes exactly as before; phase 1
  adds no enforcement. The attacker cannot re-bind any pinned identity. Every node keeps the honest ML-DSA key of every
  validator it saw before the break, so phases 2 and 3 can be switched on later against keys bound before the break.
  That is why the binding goes first.
* **Ed25519 broken, phase 3 active**: forged blocks are refused for leaders with a binding. Forged gossip values
  remain possible: eclipse attempts and fake gossip votes (gossip votes are hints, while fork choice counts votes in
  blocks). Forged votes in blocks still need phase 4.
* **ML-DSA key stolen**: the thief can sign slot roots only together with an Ed25519 signature, as long as Ed25519
  holds. The owner rotates with a rotation signature, and the pin moves to the new key. If the thief rotates first,
  the owner loses the binding. Recovery then needs the durable anchor's governance (PHASED).
* **Replay of an old binding**: `Stale`. **Unknown level, oversized record, malformed chunks**: refused by
  `sanitize`, strict decode and the chunk limits.

## 11. Performance budget (ML-DSA-87, N = 1,000)

| item | cost |
|---|---|
| gossip, binding refresh (phase 1) | 2.6 KB/s in per node; one verify (76 µs) per new binding |
| shreds (phase 2) | 4,701 B per slot (11.8 KB/s) per node; leader sign 866 µs per own slot; verify 62 µs per slot |
| votes (phase 4, per-vote ML-DSA) | not viable: about 19 MB/s per node and 38.4 M CU per slot; needs aggregation |

## Decisions for the owner

1. Durable anchor: is a vote-account field (key commitment, set with both signatures) acceptable under "no registry"?
2. Slot-signature transport: a trailing signature FEC set (recommended), or gossip for phase 2 only?
3. Votes: per-vote ML-DSA is out at this cluster size. Aggregate per node (tower root every K slots), or wait for a
   post-quantum Alpenglow certificate?
4. Gate keys are dev keys: rotate them before any public cluster.
