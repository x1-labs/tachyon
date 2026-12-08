//! X1: publish this node's ML-DSA identity binding in gossip and verify the
//! bindings of the other nodes (`docs/mldsa/IDENTITY-KEYS.md`).
//!
//! Once a second the service reads `enable_mldsa_identity_binding` from the
//! root bank and hands it to gossip (`ClusterInfo::set_mldsa_identity_binding_active`).
//! While the gate is inactive it does nothing else, and gossip neither
//! produces, accepts nor forwards binding chunks. While it is active:
//!
//! * with an identity key (`--mldsa-identity`), it publishes the binding of
//!   that key to the current node identity, again when the identity changes
//!   (`set-identity`), and re-pushes the same bytes every
//!   [`BINDING_REFRESH_INTERVAL`];
//! * it assembles, verifies (AWS-LC) and caches the bindings in gossip
//!   ([`MlDsaIdentityCache`]: first binding pinned, rotations only when signed
//!   by the pinned key, replays ignored).
//!
//! Once `enable_mldsa_identity_anchor` is active, it also loads the on-chain
//! identity anchors (commitments in the vote accounts,
//! `x1_mldsa_program::identity_anchor`) from the root bank whenever they
//! change; they take precedence over gossip (see
//! [`MlDsaIdentityCache::set_onchain_anchors`]) and survive restarts with the
//! bank. Replay does not read this cache: its slot signature check
//! (`enable_mldsa_slot_signatures`) uses the bank's vote accounts only, so
//! every node decides the same way.

pub use x1_mldsa_identity::{MlDsaIdentityCache, MlDsaIdentityKeypair};
use {
    agave_feature_set as feature_set,
    log::{debug, info, warn},
    solana_account::ReadableAccount,
    solana_gossip::{cluster_info::ClusterInfo, crds::Cursor},
    solana_pubkey::Pubkey,
    solana_runtime::bank_forks::BankForks,
    solana_time_utils::timestamp,
    solana_vote::vote_account::VoteAccountsHashMap,
    std::{
        collections::HashMap,
        path::Path,
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, Builder, JoinHandle},
        time::{Duration, Instant},
    },
    x1_mldsa_identity::{
        CacheUpdate, IdentityError, MlDsaIdentityBinding, cache::AnchoredKey, short_key,
        short_pubkey,
    },
    x1_mldsa_program::identity_anchor::{AnchorRecord, vote_account_node_identity},
};

/// The identity anchors in `vote_accounts`: node identity -> its anchored
/// key, from the vote account anchored first for it (the same pin replay
/// uses: smallest anchored slot, then vote account address; see
/// `solana_ledger::blockstore_processor::leader_identity_anchors`). A record
/// counts only while it is active (made for the vote account's current node
/// identity, not retired).
pub fn onchain_anchors(vote_accounts: &VoteAccountsHashMap) -> HashMap<Pubkey, Vec<AnchoredKey>> {
    let mut pinned: HashMap<Pubkey, ((u64, Pubkey), AnchoredKey)> = HashMap::new();
    for (vote_account, (_stake, account)) in vote_accounts {
        let data = account.account().data();
        let Some(node) = vote_account_node_identity(data) else {
            continue;
        };
        let Some(record) = AnchorRecord::for_identity(data, &node) else {
            continue;
        };
        let order = (record.anchored_slot, *vote_account);
        let key = AnchoredKey {
            vote_account: *vote_account,
            level: record.level,
            commitment: record.commitment,
        };
        match pinned.get(&node) {
            Some((first, _)) if *first <= order => (),
            _ => {
                pinned.insert(node, (order, key));
            }
        }
    }
    pinned
        .into_iter()
        .map(|(node, (_, key))| (node, vec![key]))
        .collect()
}

/// How often the gate is read and new chunks are processed.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How often the (unchanged) binding is pushed again with a new gossip
/// wallclock. Staked gossip values time out after one epoch.
pub const BINDING_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);

/// Load and check an ML-DSA identity key file (`--mldsa-identity`): level 87
/// or 44, public key consistent with the seed. Logs the short form only.
pub fn load_identity_key(path: &Path) -> Result<Arc<MlDsaIdentityKeypair>, String> {
    let key = MlDsaIdentityKeypair::read_key_file(path)
        .map_err(|e| format!("ML-DSA identity key {}: {e}", path.display()))?;
    info!(
        "ML-DSA identity key {} (ML-DSA-{}) loaded from {}",
        key.short(),
        key.level().as_u8(),
        path.display()
    );
    Ok(Arc::new(key))
}

struct Published {
    identity: Pubkey,
    /// Commitment of the published key.
    commitment: [u8; 32],
    encoded: Vec<u8>,
    pushed_at: Instant,
}

/// The service's state, separate from the thread so tests can drive it.
pub(crate) struct State {
    /// `--mldsa-identity`, then `--mldsa-identity-next` if configured.
    keys: Vec<Arc<MlDsaIdentityKeypair>>,
    cache: Arc<RwLock<MlDsaIdentityCache>>,
    cursor: Cursor,
    published: Option<Published>,
    refresh_interval: Duration,
    anchors: HashMap<Pubkey, Vec<AnchoredKey>>,
}

impl State {
    pub(crate) fn new(
        keys: Vec<Arc<MlDsaIdentityKeypair>>,
        cache: Arc<RwLock<MlDsaIdentityCache>>,
    ) -> Self {
        Self {
            keys,
            cache,
            cursor: Cursor::default(),
            published: None,
            refresh_interval: BINDING_REFRESH_INTERVAL,
            anchors: HashMap::new(),
        }
    }

    /// Load the on-chain anchors (empty while `enable_mldsa_identity_anchor`
    /// is inactive). On a change, pins that conflict are dropped and the
    /// gossip bindings of anchored identities are checked again.
    pub(crate) fn update_anchors(
        &mut self,
        cluster_info: &ClusterInfo,
        anchors: HashMap<Pubkey, Vec<AnchoredKey>>,
    ) {
        if anchors == self.anchors {
            return;
        }
        let dropped = self
            .cache
            .write()
            .unwrap()
            .set_onchain_anchors(anchors.clone());
        for identity in &dropped {
            warn!(
                "ML-DSA identity binding of {} dropped: not the on-chain anchored key",
                short_pubkey(identity)
            );
        }
        info!(
            "ML-DSA identity anchors loaded: {} identities",
            anchors.len()
        );
        if cluster_info.mldsa_identity_binding_active() {
            for identity in anchors.keys() {
                if self.cache.read().unwrap().get(identity).is_some() {
                    continue;
                }
                let chunks = cluster_info.get_mldsa_identity_binding_chunks(identity);
                if chunks.is_empty() {
                    continue;
                }
                self.apply(identity, &chunks);
            }
        }
        self.anchors = anchors;
    }

    /// Drop cached bindings of identities that are no longer staked
    /// (gossip binding values are staked-only), so the cache never fills
    /// up with identities that left.
    pub(crate) fn evict_unstaked(&mut self, is_staked: impl Fn(&Pubkey) -> bool) {
        let dropped = self.cache.write().unwrap().retain_identities(is_staked);
        if !dropped.is_empty() {
            info!(
                "ML-DSA identity bindings evicted: {} identities no longer staked",
                dropped.len()
            );
        }
    }

    /// The configured key to publish for `identity`: the one anchored on
    /// chain for it (so during a rotation with `--mldsa-identity-next`, the
    /// next key once the rotation is on chain), else the first.
    fn publish_index(&self, identity: &Pubkey) -> usize {
        self.anchors
            .get(identity)
            .and_then(|anchors| {
                self.keys.iter().position(|key| {
                    anchors
                        .iter()
                        .any(|a| a.matches(identity, key.level(), key.public_key()))
                })
            })
            .unwrap_or(0)
    }

    pub(crate) fn run_once(&mut self, cluster_info: &ClusterInfo, active: bool, now: Instant) {
        if active != cluster_info.mldsa_identity_binding_active() {
            info!("enable_mldsa_identity_binding active: {active}");
        }
        cluster_info.set_mldsa_identity_binding_active(active);
        if !active {
            return;
        }
        self.publish(cluster_info, now);
        self.ingest(cluster_info);
    }

    fn publish(&mut self, cluster_info: &ClusterInfo, now: Instant) {
        let identity = cluster_info.id();
        let index = self.publish_index(&identity);
        let Some(key) = self.keys.get(index).cloned() else {
            return;
        };
        let commitment = key.commitment();
        let fresh = match &self.published {
            Some(p) if p.identity == identity && p.commitment == commitment => {
                if now.saturating_duration_since(p.pushed_at) < self.refresh_interval {
                    return;
                }
                false
            }
            _ => true,
        };
        let encoded = if fresh {
            match index {
                0 => MlDsaIdentityBinding::new(identity, &key, timestamp()),
                // The next key, anchored now: a rotation binding endorsed by
                // the previous key, which peers that pinned it accept.
                _ => MlDsaIdentityBinding::new_rotation(identity, &key, &self.keys[0], timestamp()),
            }
            .encode()
        } else {
            self.published
                .take()
                .expect("refresh of a published binding")
                .encoded
        };
        match cluster_info.push_mldsa_identity_binding(&encoded) {
            Ok(num_chunks) => {
                if fresh {
                    info!(
                        "published ML-DSA identity binding {} for {} ({} bytes, {num_chunks} \
                         chunks)",
                        key.short(),
                        short_pubkey(&identity),
                        encoded.len()
                    );
                } else {
                    debug!("refreshed ML-DSA identity binding ({num_chunks} chunks)");
                }
                self.published = Some(Published {
                    identity,
                    commitment,
                    encoded,
                    pushed_at: now,
                });
            }
            Err(e) => warn!("ML-DSA identity binding not published: {e}"),
        }
    }

    fn ingest(&mut self, cluster_info: &ClusterInfo) {
        for origin in cluster_info.get_mldsa_identity_binding_origins(&mut self.cursor) {
            let chunks = cluster_info.get_mldsa_identity_binding_chunks(&origin);
            self.apply(&origin, &chunks);
        }
    }

    fn apply(&mut self, origin: &Pubkey, chunks: &[x1_mldsa_identity::chunks::BindingChunk]) {
        let origin = *origin;
        {
            let result = self.cache.write().unwrap().insert_chunks(&origin, chunks);
            match result {
                Ok(update) => {
                    let cache = self.cache.read().unwrap();
                    let bound = cache.get(&origin).expect("just inserted");
                    let what = match update {
                        CacheUpdate::New => "verified",
                        CacheUpdate::Rotated => "rotated",
                        CacheUpdate::Refreshed => {
                            debug!(
                                "ML-DSA identity binding of {} refreshed",
                                short_pubkey(&origin)
                            );
                            return;
                        }
                    };
                    info!(
                        "{what} ML-DSA identity binding: {} -> {}",
                        short_pubkey(&origin),
                        short_key(bound.level, &bound.public_key)
                    );
                }
                // A refresh of a known binding, or chunks still arriving.
                Err(IdentityError::Stale) => (),
                Err(IdentityError::Malformed("incomplete chunk set")) => (),
                Err(e) => warn!(
                    "ML-DSA identity binding of {} refused: {e}",
                    short_pubkey(&origin)
                ),
            }
        }
    }
}

pub struct MlDsaIdentityService {
    thread_hdl: JoinHandle<()>,
}

impl MlDsaIdentityService {
    pub fn new(
        cluster_info: Arc<ClusterInfo>,
        bank_forks: Arc<RwLock<BankForks>>,
        keys: Vec<Arc<MlDsaIdentityKeypair>>,
        cache: Arc<RwLock<MlDsaIdentityCache>>,
        exit: Arc<AtomicBool>,
    ) -> Self {
        let mut state = State::new(keys, cache);
        let mut anchors_slot = u64::MAX;
        let thread_hdl = Builder::new()
            .name("solMlDsaIdent".to_string())
            .spawn(move || {
                while !exit.load(Ordering::Relaxed) {
                    let root_bank = bank_forks.read().unwrap().root_bank();
                    let active = root_bank
                        .feature_set
                        .is_active(&feature_set::enable_mldsa_identity_binding::id());
                    state.run_once(&cluster_info, active, Instant::now());
                    if root_bank.slot() != anchors_slot {
                        anchors_slot = root_bank.slot();
                        let anchors = if root_bank
                            .feature_set
                            .is_active(&feature_set::enable_mldsa_identity_anchor::id())
                        {
                            onchain_anchors(&root_bank.vote_accounts())
                        } else {
                            HashMap::new()
                        };
                        state.update_anchors(&cluster_info, anchors);
                        let staked = root_bank.current_epoch_staked_nodes();
                        state.evict_unstaked(|identity| {
                            staked.get(identity).is_some_and(|stake| *stake > 0)
                        });
                    }
                    thread::sleep(POLL_INTERVAL);
                }
            })
            .unwrap();
        Self { thread_hdl }
    }

    pub fn join(self) -> thread::Result<()> {
        self.thread_hdl.join()
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_gossip::{
            contact_info::ContactInfo,
            crds::GossipRoute,
            crds_data::{CrdsData, MlDsaIdentityBindingChunk},
            crds_value::CrdsValue,
        },
        solana_keypair::Keypair,
        solana_net_utils::SocketAddrSpace,
        solana_signer::Signer,
        x1_mldsa_identity::{Level, chunks},
    };

    fn new_cluster_info(keypair: Arc<Keypair>) -> ClusterInfo {
        let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), timestamp());
        ClusterInfo::new(contact_info, keypair, SocketAddrSpace::Unspecified)
    }

    fn key(level: Level, seed: u8) -> Arc<MlDsaIdentityKeypair> {
        Arc::new(MlDsaIdentityKeypair::from_seed(level, &[seed; 32]).unwrap())
    }

    fn num_chunks_in_crds(cluster_info: &ClusterInfo) -> usize {
        cluster_info
            .get_mldsa_identity_binding_origins(&mut Cursor::default())
            .iter()
            .map(|origin| cluster_info.get_mldsa_identity_binding_chunks(origin).len())
            .sum()
    }

    /// Chunk values of `binding`, signed in gossip by `signer`.
    fn chunk_values(signer: &Keypair, binding: &MlDsaIdentityBinding) -> Vec<CrdsValue> {
        chunks::split(&binding.encode(), timestamp())
            .unwrap()
            .into_iter()
            .map(|c| {
                let data = CrdsData::MlDsaIdentityBindingChunk(
                    MlDsaIdentityBindingChunk::from_chunk(signer.pubkey(), c),
                );
                CrdsValue::new(data, signer)
            })
            .collect()
    }

    fn insert(cluster_info: &ClusterInfo, values: Vec<CrdsValue>) {
        let mut crds = cluster_info.gossip.crds.write().unwrap();
        for v in values {
            crds.insert(v, timestamp(), GossipRoute::LocalMessage)
                .unwrap();
        }
    }

    #[test]
    fn load_identity_key_checks_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.json");
        let k = MlDsaIdentityKeypair::generate(Level::MlDsa87).unwrap();
        k.write_key_file(&path, false).unwrap();
        let loaded = load_identity_key(&path).unwrap();
        assert_eq!(loaded.public_key(), k.public_key());
        // An Ed25519 keypair file is not an ML-DSA identity key.
        let ed = dir.path().join("ed.json");
        solana_keypair::write_keypair_file(&Keypair::new(), &ed).unwrap();
        assert!(load_identity_key(&ed).is_err());
        assert!(load_identity_key(&dir.path().join("missing.json")).is_err());
    }

    #[test]
    fn gate_off_nothing_is_produced() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let mut state = State::new(vec![key(Level::MlDsa87, 1)], cache.clone());
        state.run_once(&cluster_info, false, Instant::now());
        assert!(!cluster_info.mldsa_identity_binding_active());
        cluster_info.flush_push_queue();
        assert_eq!(num_chunks_in_crds(&cluster_info), 0);
        // Pushing directly is refused while the gate is off.
        let b = MlDsaIdentityBinding::new(node.pubkey(), &key(Level::MlDsa87, 1), 1);
        assert_eq!(cluster_info.push_mldsa_identity_binding(&b.encode()), Ok(0));
        cluster_info.flush_push_queue();
        assert_eq!(num_chunks_in_crds(&cluster_info), 0);
        assert!(cache.read().unwrap().is_empty());
    }

    #[test]
    fn gate_on_publishes_and_verifies_own_and_peer_bindings() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let own = key(Level::MlDsa87, 1);
        let mut state = State::new(vec![own.clone()], cache.clone());
        let t0 = Instant::now();
        state.run_once(&cluster_info, true, t0);
        assert!(cluster_info.mldsa_identity_binding_active());
        cluster_info.flush_push_queue();
        assert_eq!(num_chunks_in_crds(&cluster_info), 8);
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&node.pubkey())
                .unwrap()
                .commitment,
            own.commitment()
        );

        // A peer's ML-DSA-44 binding arrives through gossip.
        let peer = Keypair::new();
        let peer_key = key(Level::MlDsa44, 2);
        let binding = MlDsaIdentityBinding::new(peer.pubkey(), &peer_key, 10);
        let values = chunk_values(&peer, &binding);
        assert_eq!(values.len(), 4);
        insert(&cluster_info, values[..3].to_vec());
        state.run_once(&cluster_info, true, t0);
        assert!(cache.read().unwrap().get(&peer.pubkey()).is_none());
        insert(&cluster_info, values[3..].to_vec());
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache.read().unwrap().get(&peer.pubkey()).unwrap().level,
            Level::MlDsa44
        );

        // Somebody who can sign as the peer (Ed25519) re-binds it to their own
        // ML-DSA key with a newer binding: refused, the pin stays.
        let forged = MlDsaIdentityBinding::new(peer.pubkey(), &key(Level::MlDsa87, 3), 20);
        insert(&cluster_info, chunk_values(&peer, &forged));
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&peer.pubkey())
                .unwrap()
                .commitment,
            peer_key.commitment()
        );

        // A binding relayed under another node's gossip signature is refused.
        let other = Keypair::new();
        let stolen = MlDsaIdentityBinding::new(peer.pubkey(), &peer_key, 30);
        insert(&cluster_info, chunk_values(&other, &stolen));
        state.run_once(&cluster_info, true, t0);
        assert!(cache.read().unwrap().get(&other.pubkey()).is_none());

        // The peer rotates with its pinned key's signature: accepted.
        let next = key(Level::MlDsa87, 4);
        let rotated = MlDsaIdentityBinding::new_rotation(peer.pubkey(), &next, &peer_key, 40);
        insert(&cluster_info, chunk_values(&peer, &rotated));
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&peer.pubkey())
                .unwrap()
                .commitment,
            next.commitment()
        );
    }

    /// F-5: with `--mldsa-identity-next`, the service publishes the key
    /// anchored on chain for its identity: the first key until the rotation
    /// is on chain, then a rotation binding for the next key (endorsed by
    /// the first), which a cache that pinned the first key accepts. Unstaked
    /// identities are evicted from the cache.
    #[test]
    fn publishes_the_anchored_key_and_evicts_unstaked() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let (own, next) = (key(Level::MlDsa87, 1), key(Level::MlDsa44, 2));
        let mut state = State::new(vec![own.clone(), next.clone()], cache.clone());
        let vote = Pubkey::new_unique();
        let anchor = |k: &MlDsaIdentityKeypair| {
            HashMap::from([(
                node.pubkey(),
                vec![AnchoredKey {
                    vote_account: vote,
                    level: k.level().as_u8(),
                    commitment: x1_mldsa_identity::anchor::anchor_commitment(
                        k,
                        &node.pubkey(),
                        &vote,
                    ),
                }],
            )])
        };
        let t0 = Instant::now();
        // Unanchored: the first key.
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            state.published.as_ref().unwrap().commitment,
            own.commitment()
        );
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&node.pubkey())
                .unwrap()
                .commitment,
            own.commitment()
        );
        // Anchored to the first key: unchanged.
        state.update_anchors(&cluster_info, anchor(&own));
        state.run_once(&cluster_info, true, t0);
        assert_eq!(
            state.published.as_ref().unwrap().commitment,
            own.commitment()
        );
        // Rotation on chain: the rotation binding for the next key.
        state.update_anchors(&cluster_info, anchor(&next));
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(1));
        let published = state.published.as_ref().unwrap();
        assert_eq!(published.commitment, next.commitment());
        let binding = MlDsaIdentityBinding::decode(&published.encoded).unwrap();
        binding
            .verify_rotation(own.level(), own.public_key())
            .unwrap();
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(1));
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&node.pubkey())
                .unwrap()
                .commitment,
            next.commitment()
        );
        // The identity is no longer staked: evicted.
        state.evict_unstaked(|identity| *identity != node.pubkey());
        assert!(cache.read().unwrap().get(&node.pubkey()).is_none());
    }

    #[test]
    fn refresh_and_identity_change() {
        let node = Arc::new(Keypair::new());
        let cluster_info = new_cluster_info(node.clone());
        let cache = Arc::new(RwLock::new(MlDsaIdentityCache::new()));
        let own = key(Level::MlDsa87, 1);
        let mut state = State::new(vec![own.clone()], cache.clone());
        state.refresh_interval = Duration::from_secs(60);
        let t0 = Instant::now();
        state.run_once(&cluster_info, true, t0);
        let first = state.published.as_ref().unwrap().encoded.clone();
        cluster_info.flush_push_queue();
        let wallclock = |ci: &ClusterInfo| {
            ci.get_mldsa_identity_binding_chunks(&ci.id())
                .iter()
                .map(|c| c.wallclock)
                .max()
                .unwrap()
        };
        let w0 = wallclock(&cluster_info);
        // Within the interval nothing is pushed again.
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(30));
        assert!(
            cluster_info
                .get_mldsa_identity_binding_origins(&mut Cursor::default())
                .len()
                == 1
        );
        // After it, the same bytes are pushed with a newer wallclock.
        std::thread::sleep(Duration::from_millis(2));
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(61));
        cluster_info.flush_push_queue();
        assert_eq!(state.published.as_ref().unwrap().encoded, first);
        assert!(wallclock(&cluster_info) > w0);
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(61));

        // set-identity: a new binding for the new identity, same ML-DSA key.
        let new_identity = Arc::new(Keypair::new());
        cluster_info.set_keypair(new_identity.clone());
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(62));
        let published = state.published.as_ref().unwrap();
        assert_eq!(published.identity, new_identity.pubkey());
        assert_ne!(published.encoded, first);
        cluster_info.flush_push_queue();
        state.run_once(&cluster_info, true, t0 + Duration::from_secs(62));
        assert_eq!(
            cache
                .read()
                .unwrap()
                .get(&new_identity.pubkey())
                .unwrap()
                .commitment,
            own.commitment()
        );
    }
}
