//! Authentication, RBAC (`/user`, `/user group`), and `/certificate` registry for OpenROS-Rust.
//!
//! - Password hashing uses salted PBKDF2-HMAC-SHA256 with constant-time verification (`subtle`).
//! - Built-in RouterOS groups: `full`, `write`, `read`.
//! - Supports policies: `read`, `write`, `api`, `winbox`, `web`, `rest-api`, `ssh`, `sensitive`,
//!   `password`, `policy`, `reboot`, `local`, `test`.

pub mod winbox_srp;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

const PBKDF2_ITERS: u32 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    Local,
    Ssh,
    Ftp,
    Reboot,
    Read,
    Write,
    Policy,
    Test,
    Winbox,
    Password,
    Web,
    Sensitive,
    Api,
    RestApi,
}

impl Policy {
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::Local,
            Self::Ssh,
            Self::Ftp,
            Self::Reboot,
            Self::Read,
            Self::Write,
            Self::Policy,
            Self::Test,
            Self::Winbox,
            Self::Password,
            Self::Web,
            Self::Sensitive,
            Self::Api,
            Self::RestApi,
        ])
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "ssh" => Ok(Self::Ssh),
            "ftp" => Ok(Self::Ftp),
            "reboot" => Ok(Self::Reboot),
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "policy" => Ok(Self::Policy),
            "test" => Ok(Self::Test),
            "winbox" => Ok(Self::Winbox),
            "password" => Ok(Self::Password),
            "web" => Ok(Self::Web),
            "sensitive" => Ok(Self::Sensitive),
            "api" => Ok(Self::Api),
            "rest-api" => Ok(Self::RestApi),
            other => Err(format!("unknown user policy '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserGroup {
    pub name: String,
    pub policies: BTreeSet<Policy>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAccount {
    pub name: String,
    pub group: String,
    pub password_hash: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateRecord {
    pub name: String,
    pub common_name: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub is_ca: bool,
    #[serde(default)]
    pub acme: bool,
    #[serde(default)]
    pub scep_url: String,
    #[serde(default)]
    pub cert_path: String,
    #[serde(default)]
    pub key_path: String,
    #[serde(default)]
    pub fingerprint_sha256: String,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for i in (0..raw.len()).step_by(2) {
        let byte = u8::from_str_radix(&raw[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

fn derive_salt(username: &str) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.update(nanos.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let digest = h.finalize();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest[..16]);
    salt
}

/// Hash a password with PBKDF2-HMAC-SHA256 using an explicit 16-byte salt.
pub fn hash_password_with_salt(password: &str, salt: &[u8]) -> String {
    let mut dk = [0u8; 32];
    let _ = pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt, PBKDF2_ITERS, &mut dk);
    format!(
        "pbkdf2_sha256${PBKDF2_ITERS}${}${}",
        hex_encode(salt),
        hex_encode(&dk)
    )
}

/// Hash a password with PBKDF2-HMAC-SHA256 using a fresh random 16-byte salt.
pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    winbox_srp::fill_random(&mut salt);
    hash_password_with_salt(password, &salt)
}

/// Sentinel stored in the `password` field when password login is locked (e.g. SSH-key-only
/// cloud-init user or exported/imported user without a password).
pub const LOCKED_PASSWORD_HASH: &str = "!";

/// Returns true if `raw` is a locked-password sentinel (`"!"` or `"*"`) that must never be
/// hashed or accepted for password authentication.
pub fn is_locked_password(raw: &str) -> bool {
    matches!(raw, "!" | "*")
}

/// Returns true if `raw` is already an irreversible stored password hash (`pbkdf2_sha256$...`
/// or Linux `crypt(3)` such as `$6$...`).
///
/// This checks the full structure of the hash, not just its prefix: a plaintext password an
/// admin happens to choose that merely *starts with* `$6$` or `pbkdf2_sha256$` (e.g.
/// `$6$ReallyStrongPassword123`) must still be treated as plaintext and hashed, never persisted
/// verbatim. Matching on prefix alone previously let exactly that slip through as if it were
/// already a hash.
pub fn is_stored_password_hash(raw: &str) -> bool {
    is_pbkdf2_hash(raw) || is_crypt_hash(raw)
}

fn is_pbkdf2_hash(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("pbkdf2_sha256$") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('$').collect();
    let [iters, salt, digest] = parts.as_slice() else {
        return false;
    };
    !iters.is_empty()
        && iters.bytes().all(|b| b.is_ascii_digit())
        && salt.len() == 32
        && salt.bytes().all(|b| b.is_ascii_hexdigit())
        && digest.len() == 64
        && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Convert a user-supplied password into `(stored_password_hash, optional_winbox_verifier)` so
/// plaintext passwords are never persisted at rest.
///
/// - If `raw_password` is already a stored hash (`pbkdf2_sha256$...` or `$6$...`), it is preserved
///   verbatim and no verifier can be derived (`None`).
/// - If `raw_password` is plaintext (including empty), returns a salted PBKDF2 hash (or empty for
///   blank password compatibility) plus an irreversible EC-SRP5 verifier for WinBox 3/4 login.
pub fn prepare_user_credentials(username: &str, raw_password: &str) -> (String, Option<String>) {
    if is_locked_password(raw_password) {
        (LOCKED_PASSWORD_HASH.to_string(), None)
    } else if is_stored_password_hash(raw_password) {
        (raw_password.to_string(), None)
    } else if raw_password.is_empty() {
        (String::new(), None)
    } else {
        (
            hash_password(raw_password),
            Some(winbox_srp::encode_winbox_verifier(username, raw_password)),
        )
    }
}

/// Returns true if `raw` is already a standard Linux `crypt(3)` hash (`$6$`, `$5$`, `$1$`, `$2*`, `$y$`),
/// such as SHA-512 crypt hashes emitted by Proxmox VE / IDVE Cloud-Init.
///
/// Checks the full `$id$salt$digest` structure (and, for `$2*`/bcrypt, the rounds field and
/// combined salt+digest field), not just the leading `$id$` marker -- a plaintext password that
/// merely starts with e.g. `$6$` must not be mistaken for an existing hash.
pub fn is_crypt_hash(raw: &str) -> bool {
    const B64: &str = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let is_crypt_b64 = |s: &str| !s.is_empty() && s.chars().all(|c| B64.contains(c));

    if let Some(rest) = raw
        .strip_prefix("$6$")
        .or_else(|| raw.strip_prefix("$5$"))
        .or_else(|| raw.strip_prefix("$1$"))
    {
        let digest_len = if raw.starts_with("$6$") {
            86
        } else if raw.starts_with("$5$") {
            43
        } else {
            22
        };
        // Optional `rounds=N$` parameter (glibc sha256/sha512-crypt only).
        let rest = if let Some(after_rounds) = rest.strip_prefix("rounds=") {
            match after_rounds.split_once('$') {
                Some((n, tail)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => tail,
                _ => return false,
            }
        } else {
            rest
        };
        let Some((salt, digest)) = rest.rsplit_once('$') else {
            return false;
        };
        return salt.len() <= 16
            && is_crypt_b64(salt)
            && digest.len() == digest_len
            && is_crypt_b64(digest);
    }
    if let Some(rest) = raw
        .strip_prefix("$2a$")
        .or_else(|| raw.strip_prefix("$2b$"))
        .or_else(|| raw.strip_prefix("$2y$"))
    {
        let Some((rounds, combined)) = rest.split_once('$') else {
            return false;
        };
        return rounds.len() == 2
            && rounds.bytes().all(|b| b.is_ascii_digit())
            && combined.len() == 53
            && is_crypt_b64(combined);
    }
    if let Some(rest) = raw.strip_prefix("$y$") {
        // yescrypt's own parameter encoding varies with cost settings and isn't produced
        // anywhere in this codebase; require the same `param$salt$digest` shape and a
        // realistic minimum length rather than a scheme-exact one.
        let parts: Vec<&str> = rest.split('$').collect();
        return parts.len() == 3 && parts.iter().all(|p| is_crypt_b64(p)) && rest.len() >= 20;
    }
    false
}

const CRYPT_B64_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn crypt_b64_from_24bit(out: &mut String, b2: u8, b1: u8, b0: u8, n: usize) {
    let mut w: u32 = ((b2 as u32) << 16) | ((b1 as u32) << 8) | (b0 as u32);
    for _ in 0..n {
        out.push(CRYPT_B64_ALPHABET[(w & 0x3f) as usize] as char);
        w >>= 6;
    }
}

fn crypt_repeat_bytes(digest: &[u8], target_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_len);
    let mut rem = target_len;
    while rem >= digest.len() {
        out.extend_from_slice(digest);
        rem -= digest.len();
    }
    if rem > 0 {
        out.extend_from_slice(&digest[..rem]);
    }
    out
}

fn sha512_crypt_raw(password: &[u8], salt: &[u8], rounds: usize) -> [u8; 64] {
    let salt = &salt[..salt.len().min(16)];
    let rounds = rounds.clamp(1000, 999_999_999);

    let mut ctx_b = Sha512::new();
    ctx_b.update(password);
    ctx_b.update(salt);
    ctx_b.update(password);
    let b: [u8; 64] = ctx_b.finalize().into();

    let mut ctx_a = Sha512::new();
    ctx_a.update(password);
    ctx_a.update(salt);
    let mut rem = password.len();
    while rem >= 64 {
        ctx_a.update(b);
        rem -= 64;
    }
    if rem > 0 {
        ctx_a.update(&b[..rem]);
    }
    let mut n = password.len();
    while n > 0 {
        if (n & 1) != 0 {
            ctx_a.update(b);
        } else {
            ctx_a.update(password);
        }
        n >>= 1;
    }
    let mut c: [u8; 64] = ctx_a.finalize().into();

    let mut ctx_dp = Sha512::new();
    for _ in 0..password.len() {
        ctx_dp.update(password);
    }
    let dp: [u8; 64] = ctx_dp.finalize().into();
    let p_bytes = crypt_repeat_bytes(&dp, password.len());

    let mut ctx_ds = Sha512::new();
    for _ in 0..(16 + c[0] as usize) {
        ctx_ds.update(salt);
    }
    let ds: [u8; 64] = ctx_ds.finalize().into();
    let s_bytes = crypt_repeat_bytes(&ds, salt.len());

    for i in 0..rounds {
        let mut ctx_c = Sha512::new();
        if (i & 1) != 0 {
            ctx_c.update(&p_bytes);
        } else {
            ctx_c.update(c);
        }
        if i % 3 != 0 {
            ctx_c.update(&s_bytes);
        }
        if i % 7 != 0 {
            ctx_c.update(&p_bytes);
        }
        if (i & 1) != 0 {
            ctx_c.update(c);
        } else {
            ctx_c.update(&p_bytes);
        }
        c = ctx_c.finalize().into();
    }
    c
}

fn sha256_crypt_raw(password: &[u8], salt: &[u8], rounds: usize) -> [u8; 32] {
    let salt = &salt[..salt.len().min(16)];
    let rounds = rounds.clamp(1000, 999_999_999);

    let mut ctx_b = Sha256::new();
    ctx_b.update(password);
    ctx_b.update(salt);
    ctx_b.update(password);
    let b: [u8; 32] = ctx_b.finalize().into();

    let mut ctx_a = Sha256::new();
    ctx_a.update(password);
    ctx_a.update(salt);
    let mut rem = password.len();
    while rem >= 32 {
        ctx_a.update(b);
        rem -= 32;
    }
    if rem > 0 {
        ctx_a.update(&b[..rem]);
    }
    let mut n = password.len();
    while n > 0 {
        if (n & 1) != 0 {
            ctx_a.update(b);
        } else {
            ctx_a.update(password);
        }
        n >>= 1;
    }
    let mut c: [u8; 32] = ctx_a.finalize().into();

    let mut ctx_dp = Sha256::new();
    for _ in 0..password.len() {
        ctx_dp.update(password);
    }
    let dp: [u8; 32] = ctx_dp.finalize().into();
    let p_bytes = crypt_repeat_bytes(&dp, password.len());

    let mut ctx_ds = Sha256::new();
    for _ in 0..(16 + c[0] as usize) {
        ctx_ds.update(salt);
    }
    let ds: [u8; 32] = ctx_ds.finalize().into();
    let s_bytes = crypt_repeat_bytes(&ds, salt.len());

    for i in 0..rounds {
        let mut ctx_c = Sha256::new();
        if (i & 1) != 0 {
            ctx_c.update(&p_bytes);
        } else {
            ctx_c.update(c);
        }
        if i % 3 != 0 {
            ctx_c.update(&s_bytes);
        }
        if i % 7 != 0 {
            ctx_c.update(&p_bytes);
        }
        if (i & 1) != 0 {
            ctx_c.update(c);
        } else {
            ctx_c.update(&p_bytes);
        }
        c = ctx_c.finalize().into();
    }
    c
}

fn format_sha512_crypt(password: &str, salt: &str, rounds: Option<usize>) -> String {
    let salt_trim = &salt[..salt.len().min(16)];
    let effective_rounds = rounds.unwrap_or(5000).clamp(1000, 999_999_999);
    let c = sha512_crypt_raw(password.as_bytes(), salt_trim.as_bytes(), effective_rounds);
    let mut out = String::with_capacity(128);
    out.push_str("$6$");
    if let Some(r) = rounds {
        out.push_str(&format!("rounds={}$", r.clamp(1000, 999_999_999)));
    }
    out.push_str(salt_trim);
    out.push('$');
    const GROUPS: [(usize, usize, usize); 21] = [
        (0, 21, 42),
        (22, 43, 1),
        (44, 2, 23),
        (3, 24, 45),
        (25, 46, 4),
        (47, 5, 26),
        (6, 27, 48),
        (28, 49, 7),
        (50, 8, 29),
        (9, 30, 51),
        (31, 52, 10),
        (53, 11, 32),
        (12, 33, 54),
        (34, 55, 13),
        (56, 14, 35),
        (15, 36, 57),
        (37, 58, 16),
        (59, 17, 38),
        (18, 39, 60),
        (40, 61, 19),
        (62, 20, 41),
    ];
    for (b2, b1, b0) in GROUPS {
        crypt_b64_from_24bit(&mut out, c[b2], c[b1], c[b0], 4);
    }
    crypt_b64_from_24bit(&mut out, 0, 0, c[63], 2);
    out
}

fn format_sha256_crypt(password: &str, salt: &str, rounds: Option<usize>) -> String {
    let salt_trim = &salt[..salt.len().min(16)];
    let effective_rounds = rounds.unwrap_or(5000).clamp(1000, 999_999_999);
    let c = sha256_crypt_raw(password.as_bytes(), salt_trim.as_bytes(), effective_rounds);
    let mut out = String::with_capacity(80);
    out.push_str("$5$");
    if let Some(r) = rounds {
        out.push_str(&format!("rounds={}$", r.clamp(1000, 999_999_999)));
    }
    out.push_str(salt_trim);
    out.push('$');
    const GROUPS: [(usize, usize, usize); 10] = [
        (0, 10, 20),
        (21, 1, 11),
        (12, 22, 2),
        (3, 13, 23),
        (24, 4, 14),
        (15, 25, 5),
        (6, 16, 26),
        (27, 7, 17),
        (18, 28, 8),
        (9, 19, 29),
    ];
    for (b2, b1, b0) in GROUPS {
        crypt_b64_from_24bit(&mut out, c[b2], c[b1], c[b0], 4);
    }
    crypt_b64_from_24bit(&mut out, 0, c[31], c[30], 3);
    out
}

/// Generate a pure-Rust Linux SHA-512 `crypt(3)` (`$6$...`) password hash suitable for `/etc/passwd`.
/// Does not invoke external `mkpasswd` (avoiding BusyBox prompt output corruption).
pub fn hash_linux_sha512_crypt(password: &str) -> String {
    let raw_salt = derive_salt(password);
    let salt: String = raw_salt
        .iter()
        .map(|&b| CRYPT_B64_ALPHABET[(b & 0x3f) as usize] as char)
        .collect();
    format_sha512_crypt(password, &salt, None)
}

fn parse_sha_crypt_salt(rest: &str) -> Option<(Option<usize>, &str)> {
    let (salt_part, digest) = rest.rsplit_once('$')?;
    if salt_part.is_empty() || digest.is_empty() {
        return None;
    }
    if let Some(after_rounds) = salt_part.strip_prefix("rounds=") {
        let (r_str, salt) = after_rounds.split_once('$')?;
        let r = r_str.parse::<usize>().ok()?;
        if salt.is_empty() {
            return None;
        }
        Some((Some(r), salt))
    } else {
        Some((None, salt_part))
    }
}

fn verify_linux_crypt(password: &str, stored_hash: &str) -> bool {
    if let Some(rest) = stored_hash.strip_prefix("$6$") {
        let Some((rounds, salt)) = parse_sha_crypt_salt(rest) else {
            return false;
        };
        let computed = format_sha512_crypt(password, salt, rounds);
        return computed.len() == stored_hash.len()
            && bool::from(computed.as_bytes().ct_eq(stored_hash.as_bytes()));
    }
    if let Some(rest) = stored_hash.strip_prefix("$5$") {
        let Some((rounds, salt)) = parse_sha_crypt_salt(rest) else {
            return false;
        };
        let computed = format_sha256_crypt(password, salt, rounds);
        return computed.len() == stored_hash.len()
            && bool::from(computed.as_bytes().ct_eq(stored_hash.as_bytes()));
    }

    let Some(rest) = stored_hash.strip_prefix("$1$") else {
        return false;
    };
    let Some((salt_part, _digest)) = rest.rsplit_once('$') else {
        return false;
    };
    if salt_part.is_empty() {
        return false;
    }

    let run_mkpasswd = |prog: &str, extra_arg: Option<&str>| -> Option<String> {
        let mut cmd = std::process::Command::new(prog);
        if let Some(sub) = extra_arg {
            cmd.arg(sub);
        }
        let mut child = cmd
            .args(["-m", "md5", "-S", salt_part])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(password.as_bytes());
            let _ = stdin.write_all(b"\n");
        }
        let out = child.wait_with_output().ok()?;
        if !out.status.success() {
            return None;
        }
        // Strip any BusyBox "Password: " prompt emitted to stdout
        let raw = String::from_utf8_lossy(&out.stdout);
        raw.split_whitespace()
            .rfind(|tok| tok.starts_with("$1$"))
            .map(ToString::to_string)
    };

    let computed =
        run_mkpasswd("mkpasswd", None).or_else(|| run_mkpasswd("busybox", Some("mkpasswd")));
    let Some(computed) = computed else {
        return false;
    };
    computed.len() == stored_hash.len()
        && bool::from(computed.as_bytes().ct_eq(stored_hash.as_bytes()))
}

/// Verify a password against a stored `pbkdf2_sha256$...` or Linux `crypt(3)` (`$6$`/`$5$`/`$1$`) hash in constant time.
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    if is_crypt_hash(stored_hash) {
        return verify_linux_crypt(password, stored_hash);
    }
    let parts: Vec<&str> = stored_hash.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return false;
    };
    let (Some(salt), Some(expected)) = (hex_decode(parts[2]), hex_decode(parts[3])) else {
        return false;
    };
    if expected.len() != 32 || iters == 0 {
        return false;
    }
    let mut computed = [0u8; 32];
    let _ = pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, iters, &mut computed);
    bool::from(computed.ct_eq(expected.as_slice()))
}

/// [`verify_password`] for clients that send the password with every request (HTTP Basic).
///
/// The stored hashes are slow on purpose, which made every WebFig request cost a full PBKDF2
/// run. A successful check is remembered for a few minutes as a keyed digest, never as the
/// password. The stored hash is part of the digest, so a changed password is not accepted from
/// memory, and failures are never remembered, so guessing stays as slow as before. Callers still
/// look the account up first, which rejects disabled and removed users.
pub fn verify_password_repeated(password: &str, stored_hash: &str) -> bool {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    const KEEP: Duration = Duration::from_secs(300);
    const MAX_ENTRIES: usize = 64;
    type Seen = Mutex<Vec<([u8; 32], Instant)>>;
    static SEEN: OnceLock<Option<([u8; 32], Seen)>> = OnceLock::new();

    let Some((key, seen)) = SEEN.get_or_init(|| {
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).ok()?;
        Some((key, Mutex::new(Vec::new())))
    }) else {
        return verify_password(password, stored_hash);
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&(stored_hash.len() as u64).to_be_bytes());
    mac.update(stored_hash.as_bytes());
    mac.update(password.as_bytes());
    let digest: [u8; 32] = mac.finalize().into_bytes().into();

    {
        let mut seen = seen.lock().expect("password digests poisoned");
        seen.retain(|(_, at)| at.elapsed() < KEEP);
        if seen.iter().any(|(d, _)| bool::from(d.ct_eq(&digest))) {
            return true;
        }
    }
    if !verify_password(password, stored_hash) {
        return false;
    }
    let mut seen = seen.lock().expect("password digests poisoned");
    if seen.len() >= MAX_ENTRIES {
        seen.remove(0);
    }
    seen.push((digest, Instant::now()));
    true
}

pub fn validate_username(user: &str) -> Result<(), String> {
    let bytes = user.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 31
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(format!("invalid username '{user}'"));
    }
    // OR-33: Prevent creating user accounts with reserved internal actor names.
    if matches!(
        user.to_ascii_lowercase().as_str(),
        "root" | "system" | "cli" | "boot" | "startup" | "cloud-init" | "scheduler"
    ) {
        return Err(format!("reserved username '{user}' is not allowed"));
    }
    Ok(())
}

/// Pre-generated dummy PBKDF2-HMAC-SHA256 hash (100,000 iterations) used to equalize login
/// response timing when a username does not exist or is disabled/locked (Issue #139).
const DUMMY_PBKDF2_HASH: &str = "pbkdf2_sha256$100000$00112233445566778899aabbccddeeff$0000000000000000000000000000000000000000000000000000000000000000";

/// Run a dummy PBKDF2 verification matching the cost of a real user check so callers that
/// split `lookup_credentials` + `verify_password` outside the `AuthStore` mutex do not leak
/// username existence via response timing (Issue #139).
pub fn dummy_verify_password(password: &str) {
    let _ = verify_password(password, DUMMY_PBKDF2_HASH);
}

/// Central RBAC user, group, and certificate store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthStore {
    groups: BTreeMap<String, UserGroup>,
    users: BTreeMap<String, UserAccount>,
    certificates: BTreeMap<String, CertificateRecord>,
    /// Per-source-IP brute-force tracker: `peer_ip -> (consecutive_failures, last_failure_unix_secs)`.
    #[serde(skip)]
    login_failures: BTreeMap<String, (u32, u64)>,
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::with_admin_password("")
    }
}

impl AuthStore {
    /// Initialize with standard RouterOS groups (`full`, `write`, `read`) and an `admin` account.
    pub fn with_admin_password(admin_password: &str) -> Self {
        let mut groups = BTreeMap::new();
        groups.insert(
            "full".into(),
            UserGroup {
                name: "full".into(),
                policies: Policy::all(),
                comment: "Full administrative access".into(),
            },
        );
        let mut write_policies = Policy::all();
        write_policies.remove(&Policy::Policy);
        write_policies.remove(&Policy::Sensitive);
        groups.insert(
            "write".into(),
            UserGroup {
                name: "write".into(),
                policies: write_policies,
                comment: "Read/write network configuration".into(),
            },
        );
        groups.insert(
            "read".into(),
            UserGroup {
                name: "read".into(),
                policies: BTreeSet::from([
                    Policy::Local,
                    Policy::Ssh,
                    Policy::Read,
                    Policy::Winbox,
                    Policy::Web,
                    Policy::Api,
                    Policy::RestApi,
                ]),
                comment: "Read-only monitoring access".into(),
            },
        );

        let mut store = Self {
            groups,
            users: BTreeMap::new(),
            certificates: BTreeMap::new(),
            login_failures: BTreeMap::new(),
        };
        let salt = derive_salt("admin");
        store.users.insert(
            "admin".into(),
            UserAccount {
                name: "admin".into(),
                group: "full".into(),
                password_hash: hash_password_with_salt(admin_password, &salt),
                disabled: false,
                comment: "System default administrator".into(),
            },
        );
        store
    }

    /// Returns `Some(remaining_lockout_secs)` if `peer_ip` has exceeded 5 consecutive
    /// failed login attempts within the last 300 seconds (5-minute brute-force lockout).
    pub fn is_ip_locked(&self, peer_ip: &str) -> Option<u64> {
        if peer_ip.is_empty() || peer_ip == "127.0.0.1" || peer_ip == "::1" {
            return None;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(&(fails, last_ts)) = self.login_failures.get(peer_ip)
            && fails >= 5
        {
            let elapsed = now.saturating_sub(last_ts);
            if elapsed < 300 {
                return Some(300 - elapsed);
            }
        }
        None
    }

    pub fn record_login_failure(&mut self, peer_ip: &str) {
        if peer_ip.is_empty() || peer_ip == "127.0.0.1" || peer_ip == "::1" {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = self
            .login_failures
            .entry(peer_ip.to_string())
            .or_insert((0, now));
        if now.saturating_sub(entry.1) >= 300 {
            entry.0 = 1;
        } else {
            entry.0 = entry.0.saturating_add(1);
        }
        entry.1 = now;
        if self.login_failures.len() > 2048 {
            self.login_failures
                .retain(|_, &mut (_, ts)| now.saturating_sub(ts) < 300);
        }
    }

    pub fn record_login_success(&mut self, peer_ip: &str) {
        self.login_failures.remove(peer_ip);
    }

    pub fn add_group(&mut self, group: UserGroup) -> Result<(), String> {
        validate_username(&group.name)?;
        self.groups.insert(group.name.clone(), group);
        Ok(())
    }

    pub fn add_user(
        &mut self,
        name: &str,
        group: &str,
        password: &str,
        comment: &str,
    ) -> Result<(), String> {
        validate_username(name)?;
        if !self.groups.contains_key(group) {
            return Err(format!("unknown user group '{group}'"));
        }
        if password.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
            return Err("password cannot contain NUL or newline".into());
        }
        let password_hash = if is_locked_password(password) {
            LOCKED_PASSWORD_HASH.to_string()
        } else if is_stored_password_hash(password) {
            password.to_string()
        } else {
            let salt = derive_salt(name);
            hash_password_with_salt(password, &salt)
        };
        self.users.insert(
            name.to_string(),
            UserAccount {
                name: name.to_string(),
                group: group.to_string(),
                password_hash,
                disabled: false,
                comment: comment.to_string(),
            },
        );
        Ok(())
    }

    pub fn set_user_disabled(&mut self, name: &str, disabled: bool) -> Result<(), String> {
        let user = self
            .users
            .get_mut(name)
            .ok_or_else(|| format!("unknown user '{name}'"))?;
        user.disabled = disabled;
        Ok(())
    }

    pub fn remove_user(&mut self, name: &str) -> Result<(), String> {
        self.users
            .remove(name)
            .ok_or_else(|| format!("unknown user '{name}'"))?;
        Ok(())
    }

    /// Rebuild groups and users atomically from `/user/group` and `/user` table rows.
    pub fn sync_from_tables(
        &mut self,
        group_rows: &[BTreeMap<String, String>],
        user_rows: &[BTreeMap<String, String>],
    ) {
        let mut fresh = Self::with_admin_password("");
        for g in group_rows {
            if let Some(name) = g.get("name")
                && !name.trim().is_empty()
            {
                // An explicit `policy` field is authoritative, even when it grants
                // nothing (empty, or only tokens that do not parse): replacing the
                // group with that empty set is what revokes a built-in group's
                // default policies. Only a row without the field at all keeps the
                // built-in defaults seeded above.
                if let Some(p_raw) = g.get("policy") {
                    let mut policies = BTreeSet::new();
                    for tok in p_raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if let Ok(pol) = Policy::parse(tok) {
                            policies.insert(pol);
                        }
                    }
                    let _ = fresh.add_group(UserGroup {
                        name: name.clone(),
                        policies,
                        comment: g.get("comment").cloned().unwrap_or_default(),
                    });
                }
            }
        }
        if !user_rows.is_empty() {
            fresh.users.clear();
            for u in user_rows {
                let Some(name) = u.get("name") else {
                    continue;
                };
                let group = u.get("group").map(String::as_str).unwrap_or("read");
                let password = u.get("password").map(String::as_str).unwrap_or("");
                let comment = u.get("comment").map(String::as_str).unwrap_or("");
                let disabled = u.get("disabled").map(String::as_str) == Some("yes");
                if fresh.add_user(name, group, password, comment).is_ok() && disabled {
                    let _ = fresh.set_user_disabled(name, true);
                }
            }
        }
        self.groups = fresh.groups;
        self.users = fresh.users;
    }

    /// OR-36: Look up `(canonical_username, stored_password_hash)` quickly under lock so
    /// callers can run expensive PBKDF2 / SHA-crypt verification OUTSIDE the `AuthStore` mutex.
    pub fn lookup_credentials(
        &self,
        username: &str,
        password: &str,
        required_policy: Policy,
    ) -> Result<(String, String), String> {
        let canonical = if username == "root" {
            "admin"
        } else {
            username
        };
        let user = self
            .users
            .get(canonical)
            .ok_or_else(|| "invalid user name or password".to_string())?;
        if user.disabled || is_locked_password(&user.password_hash) {
            return Err("invalid user name or password".into());
        }
        if password.is_empty() && required_policy != Policy::Local {
            return Err("blank password login is not allowed over the network".into());
        }
        if !self.has_policy(canonical, required_policy) {
            return Err(format!(
                "user '{canonical}' lacks required policy '{required_policy:?}'"
            ));
        }
        Ok((canonical.to_string(), user.password_hash.clone()))
    }

    /// Authenticate `username` + `password` and enforce `required_policy`.
    /// Note: `root` is accepted as an alias for `admin` (matching OpenROS).
    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
        required_policy: Policy,
    ) -> Result<String, String> {
        let canonical = if username == "root" {
            "admin"
        } else {
            username
        };
        // OR-01: Never accept blank passwords over network protocols; allow blank password
        // login only on the local console (`Policy::Local`) so an operator can set an initial password.
        if password.is_empty() && required_policy != Policy::Local {
            return Err("blank password login is not allowed over the network".into());
        }
        let Some(user) = self.users.get(canonical) else {
            // Issue #139: Equalize timing for unknown usernames so login latency cannot enumerate accounts.
            dummy_verify_password(password);
            return Err("invalid user name or password".into());
        };
        if user.disabled || is_locked_password(&user.password_hash) {
            dummy_verify_password(password);
            return Err("invalid user name or password".into());
        }
        if !verify_password(password, &user.password_hash) {
            return Err("invalid user name or password".into());
        }
        if !self.has_policy(canonical, required_policy) {
            return Err(format!(
                "user '{canonical}' lacks required policy '{required_policy:?}'"
            ));
        }
        Ok(canonical.to_string())
    }

    pub fn has_policy(&self, username: &str, policy: Policy) -> bool {
        let canonical = if username == "root" {
            "admin"
        } else {
            username
        };
        let Some(user) = self.users.get(canonical) else {
            return false;
        };
        if user.disabled {
            return false;
        }
        self.groups
            .get(&user.group)
            .is_some_and(|g| g.policies.contains(&policy))
    }

    pub fn list_users(&self) -> Vec<&UserAccount> {
        self.users.values().collect()
    }

    pub fn list_groups(&self) -> Vec<&UserGroup> {
        self.groups.values().collect()
    }

    pub fn add_certificate(&mut self, cert: CertificateRecord) -> Result<(), String> {
        if cert.name.trim().is_empty() {
            return Err("certificate name cannot be empty".into());
        }
        self.certificates.insert(cert.name.clone(), cert);
        Ok(())
    }

    pub fn list_certificates(&self) -> Vec<&CertificateRecord> {
        self.certificates.values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_rbac_policies_enforced() {
        let mut store = AuthStore::with_admin_password("super-secret-123");
        assert_eq!(
            store
                .authenticate("admin", "super-secret-123", Policy::Winbox)
                .unwrap(),
            "admin"
        );
        // root aliases admin
        assert_eq!(
            store
                .authenticate("root", "super-secret-123", Policy::Api)
                .unwrap(),
            "admin"
        );
        assert!(store.authenticate("admin", "wrong", Policy::Api).is_err());

        store
            .add_user("monitor", "read", "readonly-pass-12", "NOC viewer")
            .unwrap();
        assert!(
            store
                .authenticate("monitor", "readonly-pass-12", Policy::RestApi)
                .is_ok()
        );
        assert!(
            store
                .authenticate("monitor", "readonly-pass-12", Policy::Write)
                .is_err()
        );

        store.set_user_disabled("monitor", true).unwrap();
        assert!(
            store
                .authenticate("monitor", "readonly-pass-12", Policy::Read)
                .is_err()
        );
    }

    #[test]
    fn certificate_registry_stores_ca_and_acme() {
        let mut store = AuthStore::default();
        store
            .add_certificate(CertificateRecord {
                name: "local-ca".into(),
                common_name: "OpenROS Local CA".into(),
                issuer: "OpenROS Local CA".into(),
                is_ca: true,
                acme: false,
                scep_url: String::new(),
                cert_path: "/etc/openros/certs/ca.crt".into(),
                key_path: "/etc/openros/certs/ca.key".into(),
                fingerprint_sha256: "ab".repeat(32),
            })
            .unwrap();
        assert_eq!(store.list_certificates().len(), 1);
    }

    #[test]
    fn verifies_proxmox_sha512_crypt_hash() {
        // Exact SHA-512 crypt hash for "hello" with rounds=4096$testsalt
        let hash = "$6$rounds=4096$testsalt$7T7zDYN/7i9k9DrQ5ozs5WYJ4KP0TH/jHwOYU4Yl5idWOMGsBCuHn/IYroZ0YrbiEpzDQ54Z8oPe/sdM0Hs7x0";
        assert!(is_crypt_hash(hash));
        let mut store = AuthStore::default();
        store
            .add_user("dionipe", "full", hash, "cloud-init")
            .unwrap();
        assert_eq!(
            store.authenticate("dionipe", "hello", Policy::Web).unwrap(),
            "dionipe"
        );
        assert!(store.authenticate("dionipe", "wrong", Policy::Web).is_err());

        // Generated SHA-512 crypt hash roundtrip (used for Dropbear /etc/passwd)
        let generated = hash_linux_sha512_crypt("OpenROS-Secret!42");
        assert!(generated.starts_with("$6$"));
        assert!(!generated.contains(':'));
        assert!(!generated.contains(' '));
        assert!(verify_password("OpenROS-Secret!42", &generated));
        assert!(!verify_password("wrong", &generated));
    }

    #[test]
    fn plaintext_passwords_merely_shaped_like_a_hash_are_still_hashed_not_stored_verbatim() {
        // A password an admin actually chose that happens to *start with* a known hash
        // prefix must never be mistaken for an already-hashed value and persisted as-is.
        for plaintext in [
            "$6$ReallyStrongPassword123",
            "$2b$NotActuallyBcryptEither",
            "pbkdf2_sha256$ThisIsJustAPassword",
            "$1$short",
            "$y$tooshort",
        ] {
            assert!(
                !is_stored_password_hash(plaintext),
                "{plaintext:?} must not be classified as an existing hash"
            );
            let (stored, verifier) = prepare_user_credentials("bob", plaintext);
            assert_ne!(
                stored, plaintext,
                "{plaintext:?} must be hashed, not stored verbatim"
            );
            assert!(verify_password(plaintext, &stored));
            assert!(verifier.is_some());
        }

        // Real hashes in every supported format must still be recognized and preserved.
        let real_pbkdf2 = hash_password("whatever");
        assert!(is_stored_password_hash(&real_pbkdf2));
        let real_sha512_crypt = hash_linux_sha512_crypt("whatever");
        assert!(is_stored_password_hash(&real_sha512_crypt));
        let cloud_init_fixture = "$6$rounds=4096$testsalt$7T7zDYN/7i9k9DrQ5ozs5WYJ4KP0TH/jHwOYU4Yl5idWOMGsBCuHn/IYroZ0YrbiEpzDQ54Z8oPe/sdM0Hs7x0";
        assert!(is_stored_password_hash(cloud_init_fixture));
        let (stored, verifier) = prepare_user_credentials("bob", &real_pbkdf2);
        assert_eq!(
            stored, real_pbkdf2,
            "an existing hash must be kept verbatim"
        );
        assert!(verifier.is_none(), "no verifier can be derived from a hash");
    }

    #[test]
    fn or01_blank_password_rejected_over_network_allowed_on_local_console() {
        let store = AuthStore::with_admin_password("");
        for net_policy in [
            Policy::RestApi,
            Policy::Api,
            Policy::Winbox,
            Policy::Web,
            Policy::Ssh,
        ] {
            assert!(
                store.authenticate("admin", "", net_policy).is_err(),
                "blank password must be rejected for network policy {net_policy:?}"
            );
        }
        assert_eq!(
            store.authenticate("admin", "", Policy::Local).unwrap(),
            "admin",
            "local console login with default blank admin password must still work"
        );
    }

    #[test]
    fn or15_locked_password_rejected_everywhere() {
        let mut store = AuthStore::with_admin_password("adminpw");
        store.add_user("ops", "full", "!", "ssh-only").unwrap();
        assert!(store.authenticate("ops", "", Policy::Local).is_err());
        assert!(store.authenticate("ops", "!", Policy::Local).is_err());
        assert!(store.authenticate("ops", "", Policy::RestApi).is_err());
        assert!(store.authenticate("ops", "!", Policy::RestApi).is_err());
    }

    #[test]
    fn explicit_empty_group_policy_does_not_inherit_builtin_policies() {
        // An explicit `policy=` on a built-in group row is authoritative: clearing it
        // (or leaving only tokens that grant nothing) must revoke the group's
        // policies, not silently restore the built-in defaults.
        for cleared in ["", "!write"] {
            let groups = vec![BTreeMap::from([
                ("name".to_string(), "write".to_string()),
                ("policy".to_string(), cleared.to_string()),
            ])];
            let users = vec![BTreeMap::from([
                ("name".to_string(), "noc".to_string()),
                ("group".to_string(), "write".to_string()),
                ("password".to_string(), "noc-pass-123".to_string()),
            ])];
            let mut store = AuthStore::default();
            store.sync_from_tables(&groups, &users);
            assert!(
                !store.has_policy("noc", Policy::Write),
                "policy={cleared:?} must not keep the built-in write policies"
            );
            assert!(
                store
                    .authenticate("noc", "noc-pass-123", Policy::RestApi)
                    .is_err(),
                "policy={cleared:?} must not keep rest-api access"
            );
        }
    }

    #[test]
    fn or33_reserved_internal_usernames_are_rejected() {
        for name in [
            "root",
            "system",
            "cli",
            "boot",
            "startup",
            "cloud-init",
            "scheduler",
        ] {
            assert!(
                validate_username(name).is_err(),
                "reserved username '{name}' must be rejected"
            );
        }
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("noc-ops").is_ok());
    }

    #[test]
    fn repeated_password_checks_are_fast_and_follow_password_changes() {
        let old = hash_password("first-Secret1");
        assert!(!verify_password_repeated("wrong", &old));
        assert!(verify_password_repeated("first-Secret1", &old));

        let started = std::time::Instant::now();
        assert!(verify_password("first-Secret1", &old));
        let full = started.elapsed();
        let started = std::time::Instant::now();
        assert!(verify_password_repeated("first-Secret1", &old));
        assert!(started.elapsed() < full / 5);

        // Still refused after a good login, and the old password dies with the old hash.
        assert!(!verify_password_repeated("wrong", &old));
        let new = hash_password("second-Secret2");
        assert!(!verify_password_repeated("first-Secret1", &new));
        assert!(verify_password_repeated("second-Secret2", &new));
    }
}
