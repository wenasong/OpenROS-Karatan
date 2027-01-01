//! Pure-Rust Curve25519 Weierstrass EC-SRP5 validator derivation and persistence encoding.
//!
//! Storing the irreversible EC-SRP5 verifier (`<salt_hex>:<x_gamma_hex>`) alongside the
//! PBKDF2 / Linux `crypt(3)` (`$6$`) password hash allows WinBox 3/4 EC-SRP5 login to
//! work seamlessly without ever keeping plaintext passwords on disk (`config.json`).

use std::fs::File;
use std::io::Read;

use num_bigint::BigUint;
use sha2::{Digest, Sha256};

const P_HEX: &str = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED";
const A_HEX: &str = "2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA984914A144";
const MONT_A: u64 = 486_662;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point {
    pub x: BigUint,
    pub y: BigUint,
}

fn prime_p() -> BigUint {
    BigUint::parse_bytes(P_HEX.as_bytes(), 16).unwrap()
}

fn curve_a() -> BigUint {
    BigUint::parse_bytes(A_HEX.as_bytes(), 16).unwrap()
}

fn mod_inv(a: &BigUint, p: &BigUint) -> BigUint {
    let two = BigUint::from(2u32);
    a.modpow(&(p - &two), p)
}

fn conv_to_m(p: &BigUint) -> BigUint {
    let inv3 = mod_inv(&BigUint::from(3u32), p);
    (BigUint::from(MONT_A) * inv3) % p
}

fn sqrt_mod_p(a_in: &BigUint, p: &BigUint) -> Option<(BigUint, BigUint)> {
    let zero = BigUint::from(0u32);
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    let a = a_in % p;
    if a == zero {
        return Some((zero.clone(), zero));
    }
    let exp = (p - &one) >> 1;
    if a.modpow(&exp, p) != one {
        return None;
    }

    // Tonelli-Shanks for p ≡ 1 (mod 4)
    let mut q = p - &one;
    let mut s = 0u32;
    while (&q & &one) == zero {
        s += 1;
        q >>= 1;
    }
    let mut z = two.clone();
    while z.modpow(&exp, p) == one {
        z += &one;
    }
    let mut c = z.modpow(&q, p);
    let mut x = a.modpow(&((&q + &one) >> 1), p);
    let mut t = a.modpow(&q, p);
    let mut m = s;

    while t != one {
        let mut i = 1u32;
        let mut e = (&t * &t) % p;
        while e != one {
            e = (&e * &e) % p;
            i += 1;
        }
        let shift = 1u32 << (m - i - 1);
        let b = c.modpow(&BigUint::from(shift), p);
        x = (&x * &b) % p;
        let b2 = (&b * &b) % p;
        t = (&t * &b2) % p;
        c = b2;
        m = i;
    }
    let neg = p - &x;
    Some((x, neg))
}

/// Lift a Montgomery x-coordinate with parity bit into Weierstrass curve coordinates.
pub fn lift_x(x_mont: &BigUint, parity: u8) -> Option<Point> {
    let p = prime_p();
    let x = x_mont % &p;
    let x2 = (&x * &x) % &p;
    let x3 = (&x2 * &x) % &p;
    let y2 = (x3 + BigUint::from(MONT_A) * x2 + &x) % &p;
    let xw = (&x + conv_to_m(&p)) % &p;
    let (y0, y1) = sqrt_mod_p(&y2, &p)?;
    let chosen_y = if (y0.bit(0) as u8) == (parity & 1) {
        y0
    } else {
        y1
    };
    Some(Point { x: xw, y: chosen_y })
}

pub fn ec_add(p1: Option<&Point>, p2: Option<&Point>) -> Option<Point> {
    let (Some(a), Some(b)) = (p1, p2) else {
        return p1.cloned().or_else(|| p2.cloned());
    };
    let p = prime_p();
    if a.x == b.x && (&a.y + &b.y) % &p == BigUint::from(0u32) {
        return None;
    }
    let lam = if a == b {
        let num = (BigUint::from(3u32) * &a.x * &a.x + curve_a()) % &p;
        let den = (BigUint::from(2u32) * &a.y) % &p;
        (num * mod_inv(&den, &p)) % &p
    } else {
        let num = (&b.y + &p - &a.y) % &p;
        let den = (&b.x + &p - &a.x) % &p;
        (num * mod_inv(&den, &p)) % &p
    };
    let x3 = ((&lam * &lam) % &p + &p + &p - &a.x - &b.x) % &p;
    let y3 = ((&lam * ((&a.x + &p - &x3) % &p)) % &p + &p - &a.y) % &p;
    Some(Point { x: x3, y: y3 })
}

pub fn ec_neg(pt: &Point) -> Point {
    let p = prime_p();
    Point {
        x: pt.x.clone(),
        y: (&p - (&pt.y % &p)) % &p,
    }
}

pub fn ec_mul(k: &BigUint, pt: &Point) -> Option<Point> {
    let mut res: Option<Point> = None;
    let mut addend = Some(pt.clone());
    for bit in 0..k.bits() {
        if k.bit(bit) {
            res = ec_add(res.as_ref(), addend.as_ref());
        }
        addend = ec_add(addend.as_ref(), addend.as_ref());
    }
    res
}

pub fn generator_g() -> Point {
    lift_x(&BigUint::from(9u32), 0).expect("Curve25519 generator x=9 is valid")
}

pub fn to_montgomery(pt: &Point) -> ([u8; 32], u8) {
    let p = prime_p();
    let conv_from_m = &p - conv_to_m(&p);
    let x = (&pt.x + conv_from_m) % &p;
    let raw = x.to_bytes_be();
    let mut out = [0u8; 32];
    let offset = 32usize.saturating_sub(raw.len());
    out[offset..].copy_from_slice(&raw);
    (out, pt.y.bit(0) as u8)
}

/// Hash-to-curve `redp1` used by MikroTik EC-SRP5 (ECPEPKGP-SRP-B).
pub fn redp1(x_in: &[u8], parity: u8) -> Point {
    let mut x = BigUint::from_bytes_be(&Sha256::digest(x_in));
    let one = BigUint::from(1u32);
    loop {
        let mut buf = [0u8; 32];
        let raw = x.to_bytes_be();
        let off = 32usize.saturating_sub(raw.len());
        buf[off..].copy_from_slice(&raw[raw.len().saturating_sub(32)..]);
        let x2 = Sha256::digest(buf);
        if let Some(pt) = lift_x(&BigUint::from_bytes_be(&x2), parity) {
            return pt;
        }
        x += &one;
    }
}

pub fn password_validator_priv(username: &str, password: &str, salt: &[u8]) -> [u8; 32] {
    let inner = Sha256::digest(format!("{username}:{password}").as_bytes());
    let mut outer = Sha256::new();
    outer.update(salt);
    outer.update(inner);
    outer.finalize().into()
}

/// Derive the 33-byte WinBox EC-SRP5 password validator (`x_gamma = x_mont[32] || parity[1]`).
pub fn make_validator(username: &str, password: &str, salt: &[u8]) -> [u8; 33] {
    let priv_bytes = password_validator_priv(username, password, salt);
    let k = BigUint::from_bytes_be(&priv_bytes);
    let pt = ec_mul(&k, &generator_g()).expect("non-zero validator scalar");
    let (x, parity) = to_montgomery(&pt);
    let mut out = [0u8; 33];
    out[..32].copy_from_slice(&x);
    out[32] = parity;
    out
}

/// Fill `out` with cryptographic random bytes from `/dev/urandom` (with time/hash fallback).
pub fn fill_random(out: &mut [u8]) {
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(out).is_ok()
    {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut seed = Sha256::digest(nanos.to_le_bytes()).to_vec();
    for chunk in out.chunks_mut(32) {
        let take = chunk.len().min(seed.len());
        chunk[..take].copy_from_slice(&seed[..take]);
        seed = Sha256::digest(&seed).to_vec();
    }
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Encode an irreversible WinBox EC-SRP5 verifier (`<salt_hex>:<x_gamma_hex>`) for storage in
/// `config.json` without keeping plaintext passwords on disk.
pub fn encode_winbox_verifier(username: &str, password: &str) -> String {
    let mut salt = [0u8; 16];
    fill_random(&mut salt);
    let xg = make_validator(username, password, &salt);
    format!("{}:{}", hex_encode_lower(&salt), hex_encode_lower(&xg))
}

/// Decode a stored `<salt_hex>:<x_gamma_hex>` WinBox EC-SRP5 verifier.
pub fn decode_winbox_verifier(raw: &str) -> Option<([u8; 16], [u8; 33])> {
    let (salt_hex, xg_hex) = raw.split_once(':')?;
    let salt_vec = hex_decode(salt_hex)?;
    let xg_vec = hex_decode(xg_hex)?;
    let salt: [u8; 16] = salt_vec.try_into().ok()?;
    let xg: [u8; 33] = xg_vec.try_into().ok()?;
    Some((salt, xg))
}
