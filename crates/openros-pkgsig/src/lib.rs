//! Ed25519 signature verification for `.orospkg` release packages.
//!
//! A package carries `SHA256SUMS` (sha256 of every payload file) plus `SHA256SUMS.sig`,
//! a raw 64-byte Ed25519 signature over the exact `SHA256SUMS` bytes. The public key is
//! embedded in the initramfs (`/pkg-pubkey`, 64 hex chars) and the rootfs
//! (`/etc/openros/pkg-pubkey`), so PID 1 can verify a package before touching the boot
//! partition. Signing is done at release time with OpenSSL:
//! `openssl pkeyutl -sign -inkey pkg-signing.key -rawin -in SHA256SUMS -out SHA256SUMS.sig`.

use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};

/// Decode a 64-char hex text (whitespace tolerated) or raw 32-byte public key file.
pub fn parse_pubkey(raw: &[u8]) -> Result<[u8; 32], String> {
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw).map_err(|_| "public key is not UTF-8 hex".to_string())?;
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() != 64 {
        return Err(format!(
            "public key must be 64 hex chars or 32 raw bytes (got {} chars)",
            compact.len()
        ));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16)
            .map_err(|_| "public key contains non-hex characters".to_string())?;
    }
    Ok(out)
}

/// Verify a raw 64-byte Ed25519 signature over `msg` with a 32-byte public key.
pub fn verify_message(pubkey: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> Result<(), String> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|e| format!("invalid public key: {e}"))?;
    let sig = Signature::from_bytes(sig);
    vk.verify_strict(msg, &sig)
        .map_err(|e| format!("signature verification failed: {e}"))
}

/// Verify `data_path` against a raw 64-byte signature file and a pubkey file
/// (64 hex chars or 32 raw bytes).
pub fn verify_file(pubkey_path: &Path, sig_path: &Path, data_path: &Path) -> Result<(), String> {
    let pk_raw = std::fs::read(pubkey_path)
        .map_err(|e| format!("cannot read public key {}: {e}", pubkey_path.display()))?;
    let pubkey = parse_pubkey(&pk_raw)?;
    let sig_raw = std::fs::read(sig_path)
        .map_err(|e| format!("cannot read signature {}: {e}", sig_path.display()))?;
    let sig: [u8; 64] = sig_raw
        .as_slice()
        .try_into()
        .map_err(|_| format!("signature {} is not 64 bytes", sig_path.display()))?;
    let data = std::fs::read(data_path)
        .map_err(|e| format!("cannot read {}: {e}", data_path.display()))?;
    verify_message(&pubkey, &sig, &data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn sign_verify_roundtrip_and_tamper_reject() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key().to_bytes();
        let msg = b"payload";
        let sig = sk.sign(msg).to_bytes();
        verify_message(&vk, &sig, msg).expect("valid signature must verify");
        assert!(verify_message(&vk, &sig, b"tampered").is_err());
        let mut bad = sig;
        bad[0] ^= 0xff;
        assert!(verify_message(&vk, &bad, msg).is_err());
    }

    #[test]
    fn pubkey_hex_and_raw_parse() {
        let raw = [0xabu8; 32];
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(parse_pubkey(hex.as_bytes()).unwrap(), raw);
        assert_eq!(parse_pubkey(format!("{hex}\n").as_bytes()).unwrap(), raw);
        assert_eq!(parse_pubkey(&raw).unwrap(), raw);
        assert!(parse_pubkey(b"zz").is_err());
    }
}
