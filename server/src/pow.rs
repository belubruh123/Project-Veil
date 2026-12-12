//! Anti-spam proof-of-work (Hashcash over SHA-256) with stateless challenges.
//!
//! Behind Tor every visitor shares the same IP, so per-IP rate limits are
//! useless. Instead each post costs CPU time:
//!
//!   token = base64url( rand[9] | expiry u32 | bits u8 | purpose u8 | HMAC-SHA256(key, ..)[..12] )
//!   find nonce such that  SHA-256( token ":" nonce )  has >= `bits` leading zero bits
//!
//! * The server stores nothing when issuing (the HMAC proves it minted the token).
//! * Each token is spendable once (replay cache until it expires).
//! * Difficulty adapts to load: bits = base + floor(log2(1 + n/10)), where n is
//!   the number of submissions in the last 10 minutes. A normal post costs
//!   ~1 s of browser CPU; during a flood every extra bit doubles the cost.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

pub const PURPOSE_POST: u8 = 1;
pub const PURPOSE_REPORT: u8 = 2;
/// looking up receipts ("我的貼文"): cheap for one person, costly for a flood
pub const PURPOSE_STATUS: u8 = 3;
const TTL: u32 = 600;
const MAC_LEN: usize = 12;
const PAYLOAD_LEN: usize = 15;

pub struct Pow {
    key: [u8; 32],
    used: Mutex<HashMap<[u8; 9], u32>>,
    recent: Mutex<VecDeque<u32>>,
    /// status requests in the last 10 minutes, counted apart so lookups don't make posting harder
    recent_status: Mutex<VecDeque<u32>>,
}

pub fn now() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as u32
}

pub fn leading_zero_bits(h: &[u8]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 { n += 8; } else { n += b.leading_zeros(); break; }
    }
    n
}

impl Pow {
    pub fn new(key: [u8; 32]) -> Self {
        Pow { key, used: Mutex::new(HashMap::new()), recent: Mutex::new(VecDeque::new()), recent_status: Mutex::new(VecDeque::new()) }
    }

    fn mac(&self, payload: &[u8]) -> [u8; MAC_LEN] {
        let mut m = HmacSha256::new_from_slice(&self.key).unwrap();
        m.update(payload);
        let full = m.finalize().into_bytes();
        full[..MAC_LEN].try_into().unwrap()
    }

    /// Current difficulty for `base` bits given recent load.
    pub fn bits(&self, base: u8, purpose: u8) -> u8 {
        let cutoff = now().saturating_sub(600);
        if purpose == PURPOSE_STATUS {
            // 4 bits under a post (~16k hashes, a blink in a browser), plus one bit for every
            // doubling of lookups beyond 30 per 10 minutes, up to 2^10 times the cost
            let mut r = self.recent_status.lock().unwrap();
            while r.front().is_some_and(|t| *t < cutoff) { r.pop_front(); }
            let extra = ((1.0 + r.len() as f64 / 30.0).log2().floor() as u8).min(10);
            return base.saturating_sub(4).saturating_add(extra).clamp(8, 30);
        }
        let mut r = self.recent.lock().unwrap();
        while r.front().is_some_and(|t| *t < cutoff) { r.pop_front(); }
        let extra = ((1.0 + r.len() as f64 / 10.0).log2().floor() as u8).min(6);
        let b = base.saturating_add(extra);
        if purpose == PURPOSE_REPORT { b.saturating_sub(2) } else { b }.clamp(8, 30)
    }

    pub fn note_status(&self) {
        let mut r = self.recent_status.lock().unwrap();
        r.push_back(now());
        if r.len() > 100_000 { r.pop_front(); }
    }

    pub fn note_submission(&self) {
        let mut r = self.recent.lock().unwrap();
        r.push_back(now());
        if r.len() > 10_000 { r.pop_front(); }
    }

    pub fn issue(&self, base: u8, purpose: u8) -> (String, u8, u32) {
        let bits = self.bits(base, purpose);
        let exp = now() + TTL;
        let mut p = [0u8; PAYLOAD_LEN + MAC_LEN];
        getrandom::getrandom(&mut p[..9]).expect("rng");
        p[9..13].copy_from_slice(&exp.to_be_bytes());
        p[13] = bits;
        p[14] = purpose;
        let mac = self.mac(&p[..PAYLOAD_LEN]);
        p[PAYLOAD_LEN..].copy_from_slice(&mac);
        (B64.encode(p), bits, exp)
    }

    pub fn verify(&self, token: &str, nonce: &str, purpose: u8) -> Result<(), &'static str> {
        let raw = B64.decode(token).map_err(|_| "bad token")?;
        if raw.len() != PAYLOAD_LEN + MAC_LEN { return Err("bad token"); }
        let expect = self.mac(&raw[..PAYLOAD_LEN]);
        if subtle::ConstantTimeEq::ct_eq(&expect[..], &raw[PAYLOAD_LEN..]).unwrap_u8() != 1 { return Err("bad token"); }
        let exp = u32::from_be_bytes(raw[9..13].try_into().unwrap());
        let bits = raw[13] as u32;
        if raw[14] != purpose { return Err("wrong token purpose"); }
        if exp < now() { return Err("challenge expired, please try again"); }
        if nonce.is_empty() || nonce.len() > 12 || !nonce.bytes().all(|b| b.is_ascii_digit()) { return Err("bad nonce"); }
        let mut h = Sha256::new();
        h.update(token.as_bytes());
        h.update(b":");
        h.update(nonce.as_bytes());
        if leading_zero_bits(&h.finalize()) < bits { return Err("proof of work invalid"); }
        let id: [u8; 9] = raw[..9].try_into().unwrap();
        let mut used = self.used.lock().unwrap();
        if used.contains_key(&id) { return Err("challenge already used"); }
        if used.len() > 200_000 { let t = now(); used.retain(|_, e| *e >= t); }
        used.insert(id, exp);
        Ok(())
    }

    pub fn sweep(&self) {
        let t = now();
        self.used.lock().unwrap().retain(|_, e| *e >= t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solve(token: &str, bits: u8) -> String {
        for n in 0u64.. {
            let s = n.to_string();
            let h = Sha256::digest(format!("{token}:{s}").as_bytes());
            if leading_zero_bits(&h) >= bits as u32 { return s; }
        }
        unreachable!()
    }

    #[test]
    fn roundtrip_and_replay() {
        let p = Pow::new([7u8; 32]);
        let (t, bits, _) = p.issue(10, PURPOSE_POST);
        assert_eq!(t.len(), 36);
        let n = solve(&t, bits);
        assert_eq!(p.verify(&t, &n, PURPOSE_REPORT), Err("wrong token purpose"));
        assert!(p.verify(&t, &n, PURPOSE_POST).is_ok());
        assert_eq!(p.verify(&t, &n, PURPOSE_POST), Err("challenge already used"));
    }

    #[test]
    fn rejects_forged_tokens() {
        let p = Pow::new([7u8; 32]);
        let (t, _, _) = p.issue(10, PURPOSE_POST);
        let mut raw = B64.decode(&t).unwrap();
        raw[13] = 1; // try to lower the difficulty
        let forged = B64.encode(raw);
        assert_eq!(p.verify(&forged, "1", PURPOSE_POST), Err("bad token"));
    }

    #[test]
    fn difficulty_grows_with_load() {
        let p = Pow::new([1u8; 32]);
        assert_eq!(p.bits(20, PURPOSE_POST), 20);
        for _ in 0..30 { p.note_submission(); }
        assert_eq!(p.bits(20, PURPOSE_POST), 22); // log2(1+3) = 2
    }
}
