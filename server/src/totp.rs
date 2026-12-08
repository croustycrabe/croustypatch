//! Time-based one-time passwords (RFC 6238, HMAC-SHA1, 6 digits, 30 s steps), the profile every authenticator app
//! (Google Authenticator, Aegis, 2FAS, Authy ...) understands, plus single-use recovery codes.
//!
//! Pure functions only: storage, encryption at rest and the HTTP flow live in `auth`.
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;

pub const STEP_SECS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Accepted clock drift, in steps, on each side of "now" (+-30 s).
pub const WINDOW: i64 = 1;
pub const SECRET_BYTES: usize = 20;
pub const RECOVERY_CODES: usize = 10;

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Recovery codes avoid look-alike characters (no 0/o, 1/l/i).
const RECOVERY_ALPHABET: &[u8; 32] = b"abcdefghjkmnpqrstuvwxyz23456789a";

pub fn generate_secret() -> [u8; SECRET_BYTES] {
    let mut s = [0u8; SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut s);
    s
}

/// RFC 4648 base32, no padding (what authenticator apps expect).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut buf, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for ch in s.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        let v = B32.iter().position(|&b| b as char == ch.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// RFC 4226 HOTP with the given number of digits (6 for authenticators, 8 in the RFC 6238 vectors).
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    bin % 10u32.pow(digits)
}

pub fn step_at(unix_secs: i64) -> i64 {
    unix_secs.div_euclid(STEP_SECS)
}

pub fn code_for_step(secret: &[u8], step: i64) -> String {
    format!("{:0width$}", hotp(secret, step.max(0) as u64, DIGITS), width = DIGITS as usize)
}

/// Check `code` against the steps around `now`. Returns the matched time-step so the caller can store it:
/// a step at or below `last_step` is refused, so a code (typed over a shoulder, or replayed) works once.
pub fn verify(secret: &[u8], code: &str, now_unix: i64, last_step: Option<i64>) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = step_at(now_unix);
    let mut hit = None;
    // Every step is evaluated (no early exit) so timing does not reveal which one matched.
    for step in (now - WINDOW)..=(now + WINDOW) {
        let ok = croustypatch_common::crypto::ct_eq(code_for_step(secret, step).as_bytes(), code.as_bytes());
        if ok && last_step.is_none_or(|l| step > l) {
            hit = Some(hit.map_or(step, |h: i64| h.max(step)));
        }
    }
    hit
}

/// `otpauth://totp/Issuer:account?secret=...&issuer=Issuer&algorithm=SHA1&digits=6&period=30`
pub fn otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    let iss = pct(issuer);
    format!("otpauth://totp/{iss}:{}?secret={secret_b32}&issuer={iss}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}", pct(account))
}

fn pct(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// "xxxxx-xxxxx" with 50 bits of entropy.
pub fn new_recovery_code() -> String {
    let mut b = [0u8; 10];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let s: String = b.iter().map(|x| RECOVERY_ALPHABET[(*x & 31) as usize] as char).collect();
    format!("{}-{}", &s[..5], &s[5..])
}

/// Canonical form used for hashing: lower case, separators and spaces dropped.
pub fn normalize_recovery(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

pub fn looks_like_recovery(code: &str) -> bool {
    normalize_recovery(code).len() == 10
}
