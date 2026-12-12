//! Receipts: the poster's way to look a post up later ("我的貼文").
//!
//!   token = base32( r[15] | HMAC-SHA256(key, "veil-receipt-v1" | r)[..5] )   32 characters
//!
//! * 120 random bits in `r`: finding someone else's receipt by guessing takes ~2^119 tries.
//! * A 40-bit MAC: a made-up token is refused after one HMAC, before the database is touched,
//!   so a flood of random tokens costs the server microseconds each and learns nothing. The
//!   comparison is constant-time.
//! * The database keeps SHA-256(r) only: a copy of it can't be used to query anything.
//! * Every status request also carries a proof of work whose difficulty rises with the number
//!   of status requests in the last 10 minutes (pow.rs, purpose "status").
//!
//! The outcome is shown only from `reveal_at`, a random minute between 08:00 and 23:00 Taiwan
//! time on the day the review delay ends, which is also when a clean post goes live. Before
//! that every receipt reads "審核中", whatever the checks decided and however fast.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32
const R_LEN: usize = 15;
const MAC_LEN: usize = 5;

pub struct Receipts { key: [u8; 32] }

impl Receipts {
    pub fn new(key: [u8; 32]) -> Self { Receipts { key } }

    fn mac(&self, r: &[u8]) -> [u8; MAC_LEN] {
        let mut m = HmacSha256::new_from_slice(&self.key).unwrap();
        m.update(b"veil-receipt-v1");
        m.update(r);
        m.finalize().into_bytes()[..MAC_LEN].try_into().unwrap()
    }

    /// A new receipt: the token for the poster and the id stored in the database.
    pub fn mint(&self) -> (String, [u8; 32]) {
        let mut raw = [0u8; R_LEN + MAC_LEN];
        getrandom::getrandom(&mut raw[..R_LEN]).expect("rng");
        let mac = self.mac(&raw[..R_LEN]);
        raw[R_LEN..].copy_from_slice(&mac);
        (encode(&raw), Sha256::digest(&raw[..R_LEN]).into())
    }

    /// The database id for a token, or None for anything this server did not mint.
    pub fn open(&self, token: &str) -> Option<[u8; 32]> {
        let raw = decode(token)?;
        if raw.len() != R_LEN + MAC_LEN { return None; }
        let expect = self.mac(&raw[..R_LEN]);
        if subtle::ConstantTimeEq::ct_eq(&expect[..], &raw[R_LEN..]).unwrap_u8() != 1 { return None; }
        Some(Sha256::digest(&raw[..R_LEN]).into())
    }
}

/// 20 bytes -> 32 characters, shown in groups of four ("K7Q2-M9XA-...").
fn encode(b: &[u8]) -> String {
    let (mut acc, mut n, mut out) = (0u32, 0, String::new());
    for &x in b {
        acc = (acc << 8) | x as u32; n += 8;
        while n >= 5 { n -= 5; out.push(ALPHABET[((acc >> n) & 31) as usize] as char); }
    }
    if n > 0 { out.push(ALPHABET[((acc << (5 - n)) & 31) as usize] as char); }
    out.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")
}

/// Lenient: case, spaces and dashes don't matter, O reads as 0 and I/L as 1.
fn decode(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut n, mut out) = (0u32, 0, Vec::new());
    let mut count = 0;
    for c in s.chars().filter(|c| !matches!(c, '-' | ' ')) {
        let c = match c.to_ascii_uppercase() { 'O' => '0', 'I' | 'L' => '1', c => c };
        let v = ALPHABET.iter().position(|&a| a as char == c)? as u32;
        count += 1;
        if count > 32 { return None; }
        acc = (acc << 5) | v; n += 5;
        if n >= 8 { n -= 8; out.push((acc >> n) as u8); }
        acc &= (1 << n) - 1;
    }
    (count == 32).then_some(out)
}

/// When the outcome is shown and a clean post goes live. With the usual one-day delay: a
/// random minute between 08:00 and 23:00 Taiwan time (UTC+8) on the next day, like a person
/// working through the queue. Shorter delays (testing) keep a small random spread.
pub fn reveal_time(created: i64, delay_hours: u32) -> i64 {
    let mut b = [0u8; 4];
    getrandom::getrandom(&mut b).expect("rng");
    let rnd = u32::from_be_bytes(b) as i64;
    if delay_hours < 24 {
        let d = delay_hours as i64 * 3600;
        return created + d + rnd % (d / 4).clamp(1, 3600);
    }
    const TW: i64 = 8 * 3600;
    let target = created + delay_hours as i64 * 3600;
    let day = (target + TW).div_euclid(86_400) * 86_400 - TW; // 00:00 in Taiwan on that day
    (day + 8 * 3600 + rnd % (15 * 3600)).max(created + 3600)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tokens_roundtrip_and_forgeries_fail() {
        let r = Receipts::new([7; 32]);
        let (t, id) = r.mint();
        assert_eq!(t.len(), 39);
        assert_eq!(r.open(&t), Some(id));
        assert_eq!(r.open(&t.to_lowercase().replace('-', " ")), Some(id));
        // one character changed: the MAC no longer matches
        let mut bad: Vec<char> = t.chars().collect();
        bad[0] = if bad[0] == 'A' { 'B' } else { 'A' };
        assert_eq!(r.open(&bad.into_iter().collect::<String>()), None);
        assert_eq!(Receipts::new([8; 32]).open(&t), None);
        assert_eq!(r.open("hello"), None);
        assert_eq!(r.open(&format!("{t}AB")), None);
    }
    #[test]
    fn reveal_is_the_next_day_between_8_and_23_taiwan_time() {
        for created in [1_765_400_000i64, 1_765_440_000, 1_765_465_000, 1_765_486_000] {
            for _ in 0..200 {
                let r = reveal_time(created, 24);
                let local = |t: i64| (t + 8 * 3600).div_euclid(86_400);
                let hour = (r + 8 * 3600).rem_euclid(86_400) / 3600;
                assert_eq!(local(r), local(created) + 1, "next calendar day in Taiwan");
                assert!((8..23).contains(&hour), "hour {hour}");
                assert!(r >= created + 3600);
            }
        }
    }
}
