//! 64-bit SimHash (Charikar) over character 4-gram shingles.
//!
//! Each shingle is hashed; every bit position accumulates +1/-1 votes; the sign
//! of each column becomes one fingerprint bit. Texts that differ by a few words
//! land within a small Hamming distance, so spam floods that shuffle or tweak a
//! message still collide. Works for any script because it uses characters.

use sha2::{Digest, Sha256};

pub fn simhash(canonical: &str) -> u64 {
    let chars: Vec<char> = canonical.chars().filter(|c| !c.is_whitespace()).collect();
    if chars.is_empty() { return 0; }
    let k = 4.min(chars.len());
    let mut votes = [0i32; 64];
    let mut buf = String::new();
    for w in chars.windows(k) {
        buf.clear();
        buf.extend(w.iter());
        let d = Sha256::digest(buf.as_bytes());
        let h = u64::from_be_bytes(d[..8].try_into().unwrap());
        for (i, v) in votes.iter_mut().enumerate() {
            if h >> i & 1 == 1 { *v += 1 } else { *v -= 1 }
        }
    }
    votes.iter().enumerate().fold(0u64, |acc, (i, v)| if *v > 0 { acc | 1 << i } else { acc })
}

pub fn hamming(a: u64, b: u64) -> u32 { (a ^ b).count_ones() }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn near_duplicates_are_close() {
        let a = simhash("the cafeteria food has been cold every single day this week and nobody fixes it");
        let b = simhash("the cafeteria food has been cold every single day this week and nobody fixes it!!");
        let c = simhash("we need more water fountains on the second floor near the science labs please");
        assert!(hamming(a, b) <= 6, "{}", hamming(a, b));
        assert!(hamming(a, c) > 12, "{}", hamming(a, c));
    }
}
