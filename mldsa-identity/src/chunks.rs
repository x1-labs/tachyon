//! Splitting an encoded binding into gossip-sized chunks and putting it back
//! together.
//!
//! A gossip packet carries at most `PACKET_DATA_SIZE - 44 = 1,188` bytes of
//! values (`gossip::protocol::PUSH_MESSAGE_MAX_PAYLOAD_SIZE`). An ML-DSA-87
//! binding is 7,262 bytes, so it is cut into chunks of [`MAX_CHUNK_BYTES`]:
//! a chunk value (64-byte Ed25519 signature, 4-byte variant tag, 32-byte
//! origin, 8-byte wallclock, 32-byte binding hash, index, count, 8-byte
//! length prefix and 1,000 bytes) is 1,150 bytes and fits a packet alone.
//!
//! Every chunk names the SHA-256 of the whole encoded binding, its index and
//! the chunk count. [`assemble`] takes whatever chunks a node holds for one
//! origin, picks the newest complete set and checks the hash; the caller
//! then decodes and verifies the binding.

use crate::IdentityError;

/// Payload bytes per chunk (the last chunk may be shorter).
pub const MAX_CHUNK_BYTES: usize = 1000;
/// Maximum chunks per binding. An ML-DSA-87 binding takes 8, one with an
/// ML-DSA-87 rotation 12, ML-DSA-44 4.
pub const MAX_CHUNKS: u8 = 16;
/// Largest encoded binding that can be carried.
pub const MAX_ENCODED_BINDING_SIZE: usize = MAX_CHUNK_BYTES * MAX_CHUNKS as usize;

/// One chunk of an encoded binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingChunk {
    /// SHA-256 of the whole encoded binding.
    pub binding_hash: [u8; 32],
    pub index: u8,
    pub num_chunks: u8,
    /// Gossip wallclock of the value carrying the chunk.
    pub wallclock: u64,
    pub bytes: Vec<u8>,
}

/// SHA-256 of an encoded binding.
pub fn binding_hash(encoded: &[u8]) -> [u8; 32] {
    solana_sha256_hasher::hash(encoded).to_bytes()
}

/// Whether a chunk has a possible shape: `index < num_chunks <= MAX_CHUNKS`,
/// 1..=MAX_CHUNK_BYTES bytes, and every chunk but the last exactly
/// `MAX_CHUNK_BYTES`.
pub fn is_well_formed(index: u8, num_chunks: u8, len: usize) -> bool {
    num_chunks != 0
        && num_chunks <= MAX_CHUNKS
        && index < num_chunks
        && (1..=MAX_CHUNK_BYTES).contains(&len)
        && (index.saturating_add(1) == num_chunks || len == MAX_CHUNK_BYTES)
}

/// Cut an encoded binding into chunks stamped with `wallclock`.
pub fn split(encoded: &[u8], wallclock: u64) -> Result<Vec<BindingChunk>, IdentityError> {
    if encoded.is_empty() {
        return Err(IdentityError::Malformed("empty binding"));
    }
    if encoded.len() > MAX_ENCODED_BINDING_SIZE {
        return Err(IdentityError::Oversized(encoded.len()));
    }
    let binding_hash = binding_hash(encoded);
    let parts: Vec<&[u8]> = encoded.chunks(MAX_CHUNK_BYTES).collect();
    let num_chunks = u8::try_from(parts.len()).expect("at most MAX_CHUNKS chunks");
    Ok(parts
        .into_iter()
        .zip(0u8..)
        .map(|(bytes, index)| BindingChunk {
            binding_hash,
            index,
            num_chunks,
            wallclock,
            bytes: bytes.to_vec(),
        })
        .collect())
}

/// Put a binding back together from the chunks held for one origin.
///
/// Chunks are grouped by `(binding_hash, num_chunks)`; among the groups with
/// every index present (and well-formed), the one whose newest chunk has the
/// largest wallclock wins. Returns the encoded binding if its SHA-256 equals
/// the group's hash, `None` otherwise or if no group is complete.
pub fn assemble<'a>(chunks: impl IntoIterator<Item = &'a BindingChunk>) -> Option<Vec<u8>> {
    use std::collections::HashMap;
    /// `(binding_hash, num_chunks)`.
    type GroupKey = ([u8; 32], u8);
    /// Newest wallclock in the group and the chunk bytes by index.
    type Group<'a> = (u64, Vec<Option<&'a [u8]>>);
    let mut groups: HashMap<GroupKey, Group<'a>> = HashMap::new();
    for c in chunks {
        if !is_well_formed(c.index, c.num_chunks, c.bytes.len()) {
            continue;
        }
        let (newest, parts) = groups
            .entry((c.binding_hash, c.num_chunks))
            .or_insert_with(|| (0, vec![None; usize::from(c.num_chunks)]));
        *newest = (*newest).max(c.wallclock);
        parts[usize::from(c.index)] = Some(&c.bytes);
    }
    // The complete group with the newest wallclock; equal wallclocks: the
    // larger binding hash (a total order, not `HashMap` iteration order).
    let ((hash, _), (_, parts)) = groups
        .into_iter()
        .filter(|(_, (_, parts))| parts.iter().all(Option::is_some))
        .max_by_key(|((hash, _), (newest, _))| (*newest, *hash))?;
    let encoded: Vec<u8> = parts.into_iter().flatten().flatten().copied().collect();
    (binding_hash(&encoded) == hash).then_some(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_assemble() {
        let enc: Vec<u8> = (0..7262u32).map(|i| i as u8).collect();
        let chunks = split(&enc, 5).unwrap();
        assert_eq!(chunks.len(), 8);
        assert!(chunks[..7].iter().all(|c| c.bytes.len() == 1000));
        assert_eq!(chunks[7].bytes.len(), 262);
        // Any order.
        let rev: Vec<_> = chunks.iter().rev().cloned().collect();
        assert_eq!(assemble(&rev).unwrap(), enc);
        // Missing chunk.
        assert_eq!(assemble(&chunks[1..]), None);
        // Tampered chunk: the hash does not match.
        let mut bad = chunks.clone();
        bad[3].bytes[0] ^= 1;
        assert_eq!(assemble(&bad), None);
    }

    #[test]
    fn newest_complete_set_wins() {
        let a: Vec<u8> = vec![1; 2500];
        let b: Vec<u8> = vec![2; 2500];
        let old = split(&a, 10).unwrap();
        let new = split(&b, 20).unwrap();
        let mut all = old.clone();
        all.extend(new.iter().cloned());
        assert_eq!(assemble(&all).unwrap(), b);
        // The newer set incomplete: the complete older one is returned.
        let mut partial = old;
        partial.extend(new[..2].iter().cloned());
        assert_eq!(assemble(&partial).unwrap(), a);
        // Two complete sets with the same wallclock: the larger binding hash
        // wins, in any input order.
        let tie_a = split(&a, 30).unwrap();
        let tie_b = split(&b, 30).unwrap();
        let winner = if tie_a[0].binding_hash > tie_b[0].binding_hash {
            &a
        } else {
            &b
        };
        let mut ab = tie_a.clone();
        ab.extend(tie_b.iter().cloned());
        let mut ba = tie_b;
        ba.extend(tie_a);
        assert_eq!(&assemble(&ab).unwrap(), winner);
        assert_eq!(&assemble(&ba).unwrap(), winner);
    }

    #[test]
    fn oversized_and_malformed() {
        assert_eq!(
            split(&vec![0; MAX_ENCODED_BINDING_SIZE + 1], 0),
            Err(IdentityError::Oversized(MAX_ENCODED_BINDING_SIZE + 1))
        );
        assert_eq!(
            split(&vec![0; MAX_ENCODED_BINDING_SIZE], 0).unwrap().len(),
            16
        );
        assert!(split(&[], 0).is_err());
        assert!(is_well_formed(0, 1, 1));
        assert!(!is_well_formed(0, 0, 1));
        assert!(!is_well_formed(1, 1, 1));
        assert!(!is_well_formed(0, 17, 1000));
        assert!(!is_well_formed(0, 2, 999));
        assert!(!is_well_formed(1, 2, 1001));
        assert!(!is_well_formed(0, 1, 0));
        // Ill-formed chunks are ignored by assemble.
        let mut c = split(&[7; 1500], 0).unwrap();
        c[0].bytes.push(0);
        assert_eq!(assemble(&c), None);
    }
}
