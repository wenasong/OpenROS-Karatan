//! Authenticated encrypted binary backup format (`OROSBK01`) for `/system backup save|load|verify`.
//!
//! Uses Encrypt-then-MAC (AES-256-CBC + HMAC-SHA256) with keys derived via PBKDF2-HMAC-SHA256,
//! supporting both device-key backups and portable passphrase backups.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use openros_sys::StateSnapshot;
use pbkdf2::pbkdf2;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const MAGIC: &[u8; 8] = b"OROSBK01";
const VERSION: u16 = 1;
const KDF_ITERS: u32 = 50_000;
const HEADER_LEN: usize = 8 + 2 + 1 + 16 + 16; // magic + version + flags + salt + iv = 43 bytes
const TAG_LEN: usize = 32;

/// Group that may read backup files besides root. The daemon lists in it the
/// accounts that are allowed to download backups.
pub const BACKUP_GID: u32 = 61000;
/// Fixed password that earlier releases used when none was given.
pub const LEGACY_DEVICE_SECRET: &[u8] = b"openros-device-key";

/// Whether `data` starts like a backup file, whatever the file is called.
pub fn is_backup_data(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

/// Take every backup file below `dir` away from other accounts: owner root,
/// group [`BACKUP_GID`], mode 0640. Symbolic links are not followed.
#[cfg(unix)]
pub fn protect_backups(dir: &Path) {
    protect_tree(dir, 8);
}

#[cfg(not(unix))]
pub fn protect_backups(_dir: &Path) {}

#[cfg(unix)]
fn protect_tree(dir: &Path, depth: u8) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        // `file_type` does not follow symbolic links.
        match entry.file_type() {
            Ok(kind) if kind.is_dir() && depth > 0 => protect_tree(&entry.path(), depth - 1),
            Ok(kind) if kind.is_file() => protect_file(&entry.path()),
            _ => {}
        }
    }
}

#[cfg(unix)]
fn protect_file(path: &Path) {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};

    let Ok(seen) = fs::symlink_metadata(path) else {
        return;
    };
    let done = seen.uid() == 0 && seen.gid() == BACKUP_GID && seen.mode() & 0o7777 == 0o640;
    if !seen.is_file() || done {
        return;
    }
    // Never follow a link or wait on a pipe or device put in its place.
    let Ok(mut file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return;
    };
    // The name may have been swapped for a link since it was looked at.
    let same = file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.dev() == seen.dev() && m.ino() == seen.ino());
    let mut head = [0u8; MAGIC.len()];
    if !same || file.read_exact(&mut head).is_err() || !is_backup_data(&head) {
        return;
    }
    // Without the right to change the owner, only the owner keeps access.
    let mode = match fchown(&file, Some(0), Some(BACKUP_GID)) {
        Ok(()) => 0o640,
        Err(_) => 0o600,
    };
    if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode)) {
        eprintln!("warning: cannot protect backup '{}': {e}", path.display());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupMode {
    DeviceKey = 0,
    PortablePassphrase = 1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupMetadata {
    pub version: u16,
    pub mode: BackupMode,
    pub payload_bytes: usize,
    pub identity: String,
}

fn derive_keys(secret: &[u8], salt: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut km = [0u8; 64];
    let _ = pbkdf2::<HmacSha256>(secret, salt, KDF_ITERS, &mut km);
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&km[..32]);
    mac_key.copy_from_slice(&km[32..64]);
    (enc_key, mac_key)
}

fn pseudo_random_bytes(label: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.update(nanos.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.finalize().into()
}

/// Encrypt a [`StateSnapshot`] into the authenticated binary `OROSBK01` envelope.
pub fn encode_backup(
    snapshot: &StateSnapshot,
    secret: &[u8],
    mode: BackupMode,
) -> Result<Vec<u8>, String> {
    if secret.is_empty() {
        return Err("backup encryption secret cannot be empty".into());
    }
    let plaintext = serde_json::to_vec(snapshot)
        .map_err(|e| format!("failed to serialize backup snapshot: {e}"))?;

    let rnd = pseudo_random_bytes(snapshot.identity.as_bytes());
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    salt.copy_from_slice(&rnd[..16]);
    iv.copy_from_slice(&rnd[16..32]);

    let (enc_key, mac_key) = derive_keys(secret, &salt);

    let mut ct = vec![0u8; plaintext.len() + 16];
    ct[..plaintext.len()].copy_from_slice(&plaintext);
    let ct_len = Aes256CbcEnc::new(&enc_key.into(), &iv.into())
        .encrypt_padded_mut::<Pkcs7>(&mut ct, plaintext.len())
        .expect("buffer sized for PKCS7")
        .len();
    ct.truncate(ct_len);

    let mut out = Vec::with_capacity(HEADER_LEN + ct.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.push(mode as u8);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);

    let mut mac = HmacSha256::new_from_slice(&mac_key).unwrap();
    mac.update(&out);
    let tag = mac.finalize().into_bytes();
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Verify and decrypt an `OROSBK01` backup buffer.
pub fn decode_backup(
    data: &[u8],
    secret: &[u8],
) -> Result<(BackupMetadata, StateSnapshot), String> {
    if data.len() < HEADER_LEN + 16 + TAG_LEN {
        return Err("backup file is truncated".into());
    }
    if &data[0..8] != MAGIC {
        return Err("invalid backup magic (expected OROSBK01)".into());
    }
    let version = u16::from_be_bytes([data[8], data[9]]);
    if version != VERSION {
        return Err(format!("unsupported backup version {version}"));
    }
    let mode = match data[10] {
        0 => BackupMode::DeviceKey,
        1 => BackupMode::PortablePassphrase,
        other => return Err(format!("unknown backup mode {other}")),
    };
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    salt.copy_from_slice(&data[11..27]);
    iv.copy_from_slice(&data[27..43]);

    let (enc_key, mac_key) = derive_keys(secret, &salt);
    let body = &data[..data.len() - TAG_LEN];
    let tag = &data[data.len() - TAG_LEN..];

    let mut mac = HmacSha256::new_from_slice(&mac_key).unwrap();
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(tag)) {
        return Err("backup authentication failed (wrong passphrase or corrupted file)".into());
    }

    let mut ct = data[HEADER_LEN..data.len() - TAG_LEN].to_vec();
    let pt = Aes256CbcDec::new(&enc_key.into(), &iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut ct)
        .map_err(|_| "backup decryption padding error".to_string())?;
    let snapshot: StateSnapshot =
        serde_json::from_slice(pt).map_err(|e| format!("corrupted backup payload: {e}"))?;
    let meta = BackupMetadata {
        version,
        mode,
        payload_bytes: pt.len(),
        identity: snapshot.identity.clone(),
    };
    Ok((meta, snapshot))
}

pub fn save_backup(
    path: &Path,
    snapshot: &StateSnapshot,
    secret: &[u8],
    mode: BackupMode,
) -> Result<(), String> {
    let bytes = encode_backup(snapshot, secret, mode)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create backup dir '{}': {e}", parent.display()))?;
    }
    let failed = |e| format!("failed to write backup '{}': {e}", path.display());
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    // A new file is private from the start; protect_file then lets the group in.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    std::io::Write::write_all(&mut options.open(path).map_err(failed)?, &bytes).map_err(failed)?;
    #[cfg(unix)]
    protect_file(path);
    Ok(())
}

pub fn verify_backup(path: &Path, secret: &[u8]) -> Result<BackupMetadata, String> {
    let data =
        fs::read(path).map_err(|e| format!("failed to read backup '{}': {e}", path.display()))?;
    let (meta, _) = decode_backup(&data, secret)?;
    Ok(meta)
}

pub fn load_backup(path: &Path, secret: &[u8]) -> Result<StateSnapshot, String> {
    let data =
        fs::read(path).map_err(|e| format!("failed to read backup '{}': {e}", path.display()))?;
    let (_, snap) = decode_backup(&data, secret)?;
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::{MockBackend, SystemBackend};

    #[cfg(unix)]
    #[test]
    fn protect_backups_goes_by_content_and_skips_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("openros-protect-{}", std::process::id()));
        let outside = dir.join("outside.bin");
        let files = dir.join("files");
        fs::create_dir_all(files.join("sub")).unwrap();
        let write = |path: &Path, data: &[u8]| {
            fs::write(path, data).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        };
        write(&files.join("sub/renamed.txt"), b"OROSBK01 rest");
        write(&files.join("notes.backup"), b"just text");
        write(&outside, b"OROSBK01 rest");
        symlink(&outside, files.join("link.backup")).unwrap();

        protect_backups(&files);

        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&files.join("sub/renamed.txt")) & 0o007, 0);
        assert_eq!(mode(&files.join("notes.backup")), 0o644);
        assert_eq!(mode(&outside), 0o644);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_save_verify_load_and_tamper_detection() {
        let mut backend = MockBackend::new();
        backend.set_identity("prod-core".into()).unwrap();
        backend
            .add_address("10.10.0.1/24".into(), "ether1".into(), "uplink".into())
            .unwrap();
        let snap = backend.snapshot();

        let mut blob = encode_backup(
            &snap,
            b"portable-passphrase-123",
            BackupMode::PortablePassphrase,
        )
        .unwrap();
        let (meta, decoded) = decode_backup(&blob, b"portable-passphrase-123").unwrap();
        assert_eq!(meta.mode, BackupMode::PortablePassphrase);
        assert_eq!(meta.identity, "prod-core");
        assert_eq!(decoded, snap);

        // Wrong passphrase must fail
        assert!(decode_backup(&blob, b"wrong-pass").is_err());

        // Single bit flip in ciphertext must fail HMAC
        blob[HEADER_LEN + 2] ^= 0x80;
        assert!(decode_backup(&blob, b"portable-passphrase-123").is_err());
    }
}
