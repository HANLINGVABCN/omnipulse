//! Zero-dependency cryptographic primitives built on top of `sha2` and `rand`:
//! - Constant-time byte comparison
//! - PBKDF2-HMAC-SHA256 password hashing (RFC 2898 / NIST SP 800-132)
//! - RFC 3548 / 4648 Base32 encoding & decoding
//! - Standard SHA-1 & HMAC-SHA1 for RFC 4226 HOTP / RFC 6238 TOTP 2FA
//! - High-entropy URL-safe random token / path prefix & recovery code generation

use rand::RngCore;
use sha2::{Digest, Sha256};

pub const PBKDF2_ITERATIONS: u32 = 100_000;
const URLSAFE_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

pub fn random_hex(num_bytes: usize) -> String {
    hex_encode(&random_bytes(num_bytes))
}

pub fn random_urlsafe(len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut rng = rand::rngs::OsRng;
    for _ in 0..len {
        let idx = (rng.next_u32() as usize) % URLSAFE_ALPHABET.len();
        out.push(URLSAFE_ALPHABET[idx] as char);
    }
    out
}

pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    hex_encode(&digest)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        block_key[..32].copy_from_slice(&h);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block_input = Vec::with_capacity(salt.len() + 4);
    block_input.extend_from_slice(salt);
    block_input.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block_input);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (o, &b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    out
}

pub fn hash_password(password: &str) -> (String, String) {
    let salt = random_bytes(16);
    let hash = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS);
    (hex_encode(&salt), hex_encode(&hash))
}

pub fn verify_password(password: &str, salt_hex: &str, hash_hex: &str) -> bool {
    let Some(salt) = hex_decode(salt_hex) else {
        return false;
    };
    let Some(expected) = hex_decode(hash_hex) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let derived = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS);
    constant_time_eq(&derived, &expected)
}

// ---------- FIPS 180-4 SHA-1 & RFC 2104 HMAC-SHA1 (for standard TOTP) ----------

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let h = sha1_digest(key);
        block_key[..20].copy_from_slice(&h);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha1_digest(&inner);

    let mut outer = Vec::with_capacity(84);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}

// ---------- RFC 4648 Base32 & RFC 6238 TOTP ----------

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8 + 4) / 5);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in data {
        buffer = (buffer << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for ch in text.chars() {
        if ch == '=' || ch == ' ' || ch == '-' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8 - b'A') as u32,
            '2'..='7' => (ch as u8 - b'2' + 26) as u32,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

pub fn generate_totp_secret() -> String {
    base32_encode(&random_bytes(20))
}

pub fn hotp_code(secret_bytes: &[u8], counter: u64) -> String {
    let hash = hmac_sha1(secret_bytes, &counter.to_be_bytes());
    let offset = (hash[19] & 0x0f) as usize;
    let bin_code = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    format!("{:06}", bin_code % 1_000_000)
}

/// Returns matched time-step counter if valid within `[-window, +window]`.
pub fn verify_totp_at(secret_b32: &str, code: &str, unix_secs: u64, window: i64) -> Option<u64> {
    let cleaned: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if cleaned.len() != 6 || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret = base32_decode(secret_b32)?;
    let step = (unix_secs / 30) as i64;
    for delta in -window..=window {
        let candidate_step = step + delta;
        if candidate_step < 0 {
            continue;
        }
        let expected = hotp_code(&secret, candidate_step as u64);
        if constant_time_eq(cleaned.as_bytes(), expected.as_bytes()) {
            return Some(candidate_step as u64);
        }
    }
    None
}

pub fn totp_uri(issuer: &str, username: &str, secret_b32: &str) -> String {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    let enc_issuer = utf8_percent_encode(issuer, NON_ALPHANUMERIC).to_string();
    let enc_user = utf8_percent_encode(username, NON_ALPHANUMERIC).to_string();
    format!(
        "otpauth://totp/{enc_issuer}:{enc_user}?secret={secret_b32}&issuer={enc_issuer}&algorithm=SHA1&digits=6&period=30"
    )
}

pub fn generate_recovery_codes(count: usize) -> Vec<String> {
    let mut rng = rand::rngs::OsRng;
    let mut codes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut raw = String::with_capacity(11);
        for i in 0..10 {
            if i == 5 {
                raw.push('-');
            }
            let idx = (rng.next_u32() as usize) % RECOVERY_ALPHABET.len();
            raw.push(RECOVERY_ALPHABET[idx] as char);
        }
        codes.push(raw);
    }
    codes
}

pub fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn hash_recovery_code(code: &str) -> String {
    let norm = normalize_recovery_code(code);
    sha256_hex(format!("shellpilot-recovery-v1:{norm}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_sha256_matches_rfc_test_vector() {
        // RFC 7914 / PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=1 -> 120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b
        let d1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex_encode(&d1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // c=2 -> ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43
        let d2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex_encode(&d2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn hotp_and_totp_match_rfc4226_and_rfc6238_vectors() {
        // RFC 4226 Appendix D: secret = "12345678901234567890"
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489",
        ];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(hotp_code(secret, counter as u64), *code);
        }
        // RFC 6238 Appendix B (SHA1, time=59 -> step=1 -> 94287082 -> last 6 digits = 287082)
        let b32 = base32_encode(secret);
        assert_eq!(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(verify_totp_at(&b32, "287082", 59, 0), Some(1));
        assert_eq!(verify_totp_at(&b32, "287082", 89, 1), Some(1));
        assert_eq!(verify_totp_at(&b32, "000000", 59, 1), None);
    }

    #[test]
    fn password_hash_and_verify_roundtrip() {
        let (salt, hash) = hash_password("MyStrongP@ss123");
        assert!(verify_password("MyStrongP@ss123", &salt, &hash));
        assert!(!verify_password("wrong", &salt, &hash));
    }
}
