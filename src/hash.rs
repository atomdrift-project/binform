//! Maps and sets keyed by addresses, hashed in one multiplication.
//!
//! Recovery and the call walk keep most of what they know by address, and
//! ask for it at every instruction that calls, branches or jumps. With the
//! standard library's SipHash those questions were a tenth of a large
//! binary's recovery (the 110 MB of code in a Frida binding: 3.5 million
//! references, each hashed two or three times). A key here is one word, so
//! one multiplication folded on itself mixes it as well as a table needs.
//!
//! The input is hostile, and a file chooses its own addresses: each table
//! is keyed by a number drawn the way the standard library draws its own,
//! so that no file can be made whose addresses all land in one bucket.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher, RandomState};

/// A map by address (or any key that hashes as a few words).
pub(crate) type Map<K, V> = HashMap<K, V, Keyed>;

/// A set of addresses.
pub(crate) type Set<K> = HashSet<K, Keyed>;

/// An odd multiplier with no pattern to its bits: the golden ratio's.
const MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;

/// What makes the hashers of one table: the key they start from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Keyed(u64);

impl Default for Keyed {
    /// A key no file can guess: the standard library's own random state,
    /// hashed once. Made per table, not per lookup.
    fn default() -> Self {
        Self(RandomState::new().hash_one(MULTIPLIER))
    }
}

impl BuildHasher for Keyed {
    type Hasher = Folded;

    fn build_hasher(&self) -> Folded {
        Folded(self.0)
    }
}

/// A hasher that folds each word in with one widening multiplication.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Folded(u64);

impl Folded {
    /// Mix `word` in: the two halves of a 128-bit product, folded together,
    /// depend on every bit of both factors, high and low alike (a table
    /// takes its bucket from the low bits and its tag from the high ones).
    fn fold(&mut self, word: u64) {
        let (low, high) = (self.0 ^ word).carrying_mul(MULTIPLIER, 0);
        self.0 = low ^ high;
    }
}

impl Hasher for Folded {
    fn finish(&self) -> u64 {
        self.0
    }

    /// Any other key, a word at a time; the last, short one is padded with
    /// zeros and told apart by the length folded in after it.
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(size_of::<u64>()) {
            let mut word = [0_u8; size_of::<u64>()];
            for (to, &from) in word.iter_mut().zip(chunk) {
                *to = from;
            }
            self.fold(u64::from_le_bytes(word));
        }
        self.fold(bytes.len() as u64);
    }

    fn write_u8(&mut self, n: u8) {
        self.fold(u64::from(n));
    }

    fn write_u16(&mut self, n: u16) {
        self.fold(u64::from(n));
    }

    fn write_u32(&mut self, n: u32) {
        self.fold(u64::from(n));
    }

    fn write_u64(&mut self, n: u64) {
        self.fold(n);
    }

    fn write_usize(&mut self, n: usize) {
        self.fold(n as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses a few bytes apart, as instructions are, spread over the
    /// buckets and the tags of a table: neither the low seven bits nor the
    /// high seven repeat more than chance allows.
    #[test]
    fn neighbouring_addresses_spread() {
        let keyed = Keyed::default();
        let (mut low, mut high) = ([0_u32; 128], [0_u32; 128]);
        let count = 1_u32 << 16;
        for i in 0..u64::from(count) {
            let hash = keyed.hash_one(0x40_1000 + 4 * i);
            low[(hash & 127) as usize] += 1;
            high[(hash >> 57) as usize] += 1;
        }
        let mean = count / 128;
        for seen in low.into_iter().chain(high) {
            assert!(
                seen > mean / 2 && seen < mean * 2,
                "{seen} of a mean {mean}"
            );
        }
    }

    /// Two tables hash the same address apart, and one table hashes it the
    /// same each time.
    #[test]
    fn each_table_has_its_own_key() {
        let (one, other) = (Keyed::default(), Keyed::default());
        assert_eq!(one.hash_one(0x1000_u64), one.hash_one(0x1000_u64));
        assert_ne!(one.hash_one(0x1000_u64), other.hash_one(0x1000_u64));
    }

    /// Keys of other shapes hash by their bytes and their length.
    #[test]
    fn byte_strings_differ_by_length() {
        let keyed = Keyed::default();
        let hash = |bytes: &[u8]| {
            let mut hasher = keyed.build_hasher();
            hasher.write(bytes);
            hasher.finish()
        };
        assert_ne!(hash(&[0]), hash(&[0, 0]));
        assert_ne!(hash(b"12345678"), hash(b"123456789"));
        let mut set: Set<u64> = Set::default();
        assert!(set.insert(7) && !set.insert(7) && set.contains(&7));
        let mut map: Map<u64, u8> = Map::default();
        map.insert(1, 2);
        assert_eq!(map.get(&1), Some(&2));
    }
}
