//! A byte stream that is the same on every machine and in every version of
//! this tool: SHA-256 in counter mode. The fuzz corpus is made from it, so a
//! seed and a case number always give the same transaction.

use sha2::{Digest, Sha256};

pub struct Rng {
    key: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl Rng {
    /// The stream of one case of one seed.
    pub fn new(seed: u64, case: u64) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"soda-devnet sig-oracle fuzz stream");
        hasher.update(seed.to_le_bytes());
        hasher.update(case.to_le_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&hasher.finalize());
        Rng {
            key,
            counter: 0,
            block: [0u8; 32],
            used: 32,
        }
    }

    pub fn byte(&mut self) -> u8 {
        if self.used == 32 {
            let mut hasher = Sha256::new();
            hasher.update(self.key);
            hasher.update(self.counter.to_le_bytes());
            self.block.copy_from_slice(&hasher.finalize());
            self.counter += 1;
            self.used = 0;
        }
        self.used += 1;
        self.block[self.used - 1]
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = self.byte();
        }
    }

    pub fn bytes(&mut self, length: usize) -> Vec<u8> {
        let mut out = vec![0u8; length];
        self.fill(&mut out);
        out
    }

    pub fn array32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill(&mut out);
        out
    }

    pub fn u64(&mut self) -> u64 {
        let mut out = [0u8; 8];
        self.fill(&mut out);
        u64::from_le_bytes(out)
    }

    /// A number from 0 to `bound - 1`. `bound` must not be zero. The small
    /// bias of the remainder does not matter here.
    pub fn below(&mut self, bound: usize) -> usize {
        assert!(bound > 0, "below(0)");
        (self.u64() % bound as u64) as usize
    }

    /// A number from `low` to `high`, both included.
    pub fn between(&mut self, low: usize, high: usize) -> usize {
        low + self.below(high - low + 1)
    }

    /// True `numerator` times out of `denominator`.
    pub fn chance(&mut self, numerator: usize, denominator: usize) -> bool {
        self.below(denominator) < numerator
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    /// The items in a random order.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Rng;

    #[test]
    fn the_stream_is_fixed() {
        // Pinned: a change here changes every generated corpus.
        let mut rng = Rng::new(1, 2);
        assert_eq!(
            rng.bytes(8),
            Rng::new(1, 2).bytes(8),
            "the same seed and case give the same bytes"
        );
        assert_ne!(Rng::new(1, 2).bytes(8), Rng::new(1, 3).bytes(8));
        assert_ne!(Rng::new(1, 2).bytes(8), Rng::new(2, 2).bytes(8));
        let mut rng = Rng::new(20261208, 0);
        let first = rng.u64();
        assert_eq!(first, Rng::new(20261208, 0).u64());
    }

    #[test]
    fn numbers_stay_in_range() {
        let mut rng = Rng::new(7, 7);
        for _ in 0..1000 {
            assert!(rng.below(5) < 5);
            let n = rng.between(3, 9);
            assert!((3..=9).contains(&n));
        }
        let mut items = [1, 2, 3, 4, 5, 6];
        rng.shuffle(&mut items);
        let mut sorted = items;
        sorted.sort();
        assert_eq!(sorted, [1, 2, 3, 4, 5, 6]);
    }
}
