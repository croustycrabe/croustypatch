//! Tests for `totp`: RFC 6238 vectors, base32, clock drift, replay and recovery codes.
use croustypatch_server::totp::*;

/// RFC 6238 appendix B: the SHA-1 seed is the ASCII string "12345678901234567890"; the vectors use 8 digits.
const SEED: &[u8] = b"12345678901234567890";

#[test]
fn rfc6238_sha1_vectors() {
    for (t, expected) in [
        (59i64, 94287082u32),
        (1111111109, 7081804),
        (1111111111, 14050471),
        (1234567890, 89005924),
        (2000000000, 69279037),
        (20000000000, 65353130),
    ] {
        assert_eq!(hotp(SEED, step_at(t) as u64, 8), expected, "T={t}");
    }
}

#[test]
fn rfc4226_hotp_vectors() {
    // RFC 4226 appendix D, 6 digits
    let expected = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
    for (counter, want) in expected.iter().enumerate() {
        assert_eq!(hotp(SEED, counter as u64, 6), *want);
    }
}

#[test]
fn base32_roundtrip_and_known_values() {
    // RFC 4648 test vectors (padding stripped)
    for (raw, enc) in [("f", "MY"), ("fo", "MZXQ"), ("foo", "MZXW6"), ("foob", "MZXW6YQ"), ("fooba", "MZXW6YTB"), ("foobar", "MZXW6YTBOI")] {
        assert_eq!(base32_encode(raw.as_bytes()), enc);
        assert_eq!(base32_decode(enc).unwrap(), raw.as_bytes());
    }
    assert_eq!(base32_decode("mzxw 6ytb-oi=").unwrap(), b"foobar", "case, spaces and padding are tolerated");
    assert!(base32_decode("not base32 !").is_none());
    let s = generate_secret();
    assert_eq!(s.len(), SECRET_BYTES);
    assert_eq!(base32_decode(&base32_encode(&s)).unwrap(), s);
}

#[test]
fn accepts_one_step_of_drift_each_way_but_no_more() {
    let now = 1_700_000_000i64;
    let step = step_at(now);
    for (offset, ok) in [(-2, false), (-1, true), (0, true), (1, true), (2, false)] {
        let code = code_for_step(SEED, step + offset);
        assert_eq!(verify(SEED, &code, now, None).is_some(), ok, "offset {offset}");
    }
    // spaces in the middle (authenticators group digits as "123 456")
    let c = code_for_step(SEED, step);
    assert_eq!(verify(SEED, &format!("{} {}", &c[..3], &c[3..]), now, None), Some(step));
}

#[test]
fn a_code_works_once_replay_is_rejected() {
    let now = 1_700_000_000i64;
    let step = step_at(now);
    let code = code_for_step(SEED, step);
    let hit = verify(SEED, &code, now, None).expect("first use");
    assert_eq!(hit, step);
    assert_eq!(verify(SEED, &code, now, Some(hit)), None, "same code again");
    // an older code inside the window is refused once a newer step was used
    let older = code_for_step(SEED, step - 1);
    assert_eq!(verify(SEED, &older, now, Some(hit)), None);
    // the next step is fine
    let newer = code_for_step(SEED, step + 1);
    assert_eq!(verify(SEED, &newer, now, Some(hit)), Some(step + 1));
}

#[test]
fn malformed_codes_are_rejected() {
    let now = 1_700_000_000i64;
    for bad in ["", "12345", "1234567", "abcdef", "12 34 5x", "-----"] {
        assert_eq!(verify(SEED, bad, now, None), None, "{bad:?}");
    }
}

#[test]
fn otpauth_uri_is_escaped() {
    let u = otpauth_uri("Crousty Patch", "a.b@example.org", "JBSWY3DPEHPK3PXP");
    assert_eq!(
        u,
        "otpauth://totp/Crousty%20Patch:a.b%40example.org?secret=JBSWY3DPEHPK3PXP&issuer=Crousty%20Patch&algorithm=SHA1&digits=6&period=30"
    );
}

#[test]
fn recovery_codes_are_distinct_and_normalised() {
    let codes: Vec<String> = (0..50).map(|_| new_recovery_code()).collect();
    let set: std::collections::HashSet<_> = codes.iter().collect();
    assert_eq!(set.len(), codes.len());
    for c in &codes {
        assert_eq!(c.len(), 11);
        assert_eq!(&c[5..6], "-");
        assert!(looks_like_recovery(c));
        assert_eq!(normalize_recovery(&c.to_uppercase()), normalize_recovery(c), "case-insensitive");
        assert!(!c.contains(['0', 'o', '1', 'l', 'i']), "no look-alike characters in {c}");
    }
    assert!(!looks_like_recovery("123456"), "a TOTP code is not a recovery code");
}
