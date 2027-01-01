//! Curve25519 Weierstrass EC-SRP5 handshake, validator & HKDF stream key derivation for WinBox 3/4.
//!
//! Pure Curve25519 validator math lives in `openros_auth::winbox_srp` so `openros-engine` and
//! `openros-proto-rest` can persist irreversible EC-SRP5 verifiers without keeping plaintext
//! passwords on disk.

use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub use openros_auth::winbox_srp::{
    Point, ec_add, ec_mul, ec_neg, fill_random, generator_g, lift_x, make_validator,
    password_validator_priv, redp1, to_montgomery,
};

type HmacSha1 = Hmac<Sha1>;

fn hkdf_sha1(msg: &[u8]) -> [u8; 36] {
    let mut m1 = HmacSha1::new_from_slice(&[0u8; 64]).unwrap();
    m1.update(msg);
    let h1 = m1.finalize().into_bytes();

    let mut out = [0u8; 36];
    let mut prev: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    for i in [1u8, 2u8] {
        let mut m2 = HmacSha1::new_from_slice(&h1).unwrap();
        m2.update(&prev);
        m2.update(&[i]);
        let h2 = m2.finalize().into_bytes();
        let take = (36 - pos).min(h2.len());
        out[pos..pos + take].copy_from_slice(&h2[..take]);
        pos += take;
        prev = h2.to_vec();
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamKeys {
    pub tx_aes: [u8; 16],
    pub rx_aes: [u8; 16],
    pub tx_hmac: [u8; 20],
    pub rx_hmac: [u8; 20],
}

/// Derive WinBox AES-128-CBC and HMAC-SHA1 keys from shared secret `sha256(z)`.
pub fn gen_stream_keys(server: bool, secret: &[u8]) -> StreamKeys {
    const MAGIC2: &[u8] =
        b"On the client side, this is the send key; on the server side, it is the receive key.";
    const MAGIC3: &[u8] =
        b"On the client side, this is the receive key; on the server side, it is the send key.";

    let (tx_magic, rx_magic) = if server {
        (MAGIC3, MAGIC2)
    } else {
        (MAGIC2, MAGIC3)
    };

    let derive = |magic: &[u8]| {
        let mut h = Sha1::new();
        h.update(secret);
        h.update([0x00u8; 40]);
        h.update(magic);
        h.update([0xF2u8; 40]);
        let digest = h.finalize();
        hkdf_sha1(&digest[..16])
    };

    let send = derive(tx_magic);
    let recv = derive(rx_magic);
    StreamKeys {
        tx_aes: send[..16].try_into().unwrap(),
        rx_aes: recv[..16].try_into().unwrap(),
        tx_hmac: send[16..36].try_into().unwrap(),
        rx_hmac: recv[16..36].try_into().unwrap(),
    }
}

/// Server-side EC-SRP5 handshake state machine.
pub struct SrpServer {
    pub username: String,
    x_w_a: [u8; 32],
    x_w_a_parity: u8,
    x_w_b: [u8; 32],
    x_gamma: [u8; 32],
    server_priv: [u8; 32],
}

impl SrpServer {
    /// Process stage 0 handshake body (`username\0 + x_w_a[32] + parity[1]`).
    /// Returns the stage 0 reply body (`x_w_b[32] + parity[1] + salt[16]`).
    pub fn stage0<F>(body: &[u8], lookup: F) -> Result<(Self, Vec<u8>), String>
    where
        F: FnOnce(&str) -> Option<([u8; 16], [u8; 33])>,
    {
        let nul = body
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| "missing username NUL terminator".to_string())?;
        let username = String::from_utf8_lossy(&body[..nul]).into_owned();
        let x_a = &body[nul + 1..];
        if x_a.len() != 33 {
            return Err(format!("invalid client public key length {}", x_a.len()));
        }
        let (salt, xg) = lookup(&username).ok_or_else(|| "authentication failed".to_string())?;

        let mut x_w_a = [0u8; 32];
        x_w_a.copy_from_slice(&x_a[..32]);
        let x_w_a_parity = x_a[32];

        let mut x_gamma = [0u8; 32];
        x_gamma.copy_from_slice(&xg[..32]);

        let mut server_priv = [0u8; 32];
        fill_random(&mut server_priv);

        let b_int = BigUint::from_bytes_be(&server_priv);
        let pub_pt = ec_mul(&b_int, &generator_g()).ok_or("invalid server scalar")?;
        let gamma_pt = redp1(&x_gamma, 0);
        let pt = ec_add(Some(&gamma_pt), Some(&pub_pt)).ok_or("point at infinity")?;
        let (x_w_b, x_w_b_parity) = to_montgomery(&pt);

        let mut reply = Vec::with_capacity(33 + 16);
        reply.extend_from_slice(&x_w_b);
        reply.push(x_w_b_parity);
        reply.extend_from_slice(&salt);

        Ok((
            Self {
                username,
                x_w_a,
                x_w_a_parity,
                x_w_b,
                x_gamma,
                server_priv,
            },
            reply,
        ))
    }

    /// Process stage 1 client confirmation (`32 bytes`).
    /// Returns `(server_cc[32], StreamKeys)`.
    pub fn stage1(&self, client_cc: &[u8]) -> Result<([u8; 32], StreamKeys), String> {
        if client_cc.len() != 32 {
            return Err("invalid client confirmation length".into());
        }
        let mut j_hasher = Sha256::new();
        j_hasher.update(self.x_w_a);
        j_hasher.update(self.x_w_b);
        let j: [u8; 32] = j_hasher.finalize().into();

        let b_int = BigUint::from_bytes_be(&self.server_priv);
        let j_int = BigUint::from_bytes_be(&j);
        let xg_int = BigUint::from_bytes_be(&self.x_gamma);
        let w_a = lift_x(&BigUint::from_bytes_be(&self.x_w_a), self.x_w_a_parity)
            .ok_or("invalid client curve point")?;

        let mut matched_z: Option<[u8; 32]> = None;
        for parity in [1u8, 0u8] {
            let Some(gamma) = lift_x(&xg_int, parity) else {
                continue;
            };
            let Some(j_gamma) = ec_mul(&j_int, &gamma) else {
                continue;
            };
            let Some(sum_pt) = ec_add(Some(&j_gamma), Some(&w_a)) else {
                continue;
            };
            let Some(z_pt) = ec_mul(&b_int, &sum_pt) else {
                continue;
            };
            let (cand, _) = to_montgomery(&z_pt);
            let mut h = Sha256::new();
            h.update(j);
            h.update(cand);
            let expect: [u8; 32] = h.finalize().into();
            if bool::from(expect.ct_eq(client_cc)) {
                matched_z = Some(cand);
                break;
            }
        }

        let z = matched_z.ok_or_else(|| "wrong username or password".to_string())?;
        let secret: [u8; 32] = Sha256::digest(z).into();
        let keys = gen_stream_keys(true, &secret);

        let mut scc = Sha256::new();
        scc.update(j);
        scc.update(client_cc);
        scc.update(z);
        let server_cc: [u8; 32] = scc.finalize().into();
        Ok((server_cc, keys))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_is_deterministic_and_keys_are_symmetric_between_client_and_server() {
        let salt = [0x11u8; 16];
        let v1 = make_validator("admin", "secret-pass-123", &salt);
        let v2 = make_validator("admin", "secret-pass-123", &salt);
        let v3 = make_validator("admin", "different-pass", &salt);
        assert_eq!(v1, v2);
        assert_ne!(v1, v3);
        assert!(v1[32] <= 1);

        let z = [0x42u8; 32];
        let srv = gen_stream_keys(true, &z);
        let cli = gen_stream_keys(false, &z);
        assert_eq!(srv.tx_aes, cli.rx_aes);
        assert_eq!(srv.rx_aes, cli.tx_aes);
        assert_eq!(srv.tx_hmac, cli.rx_hmac);
        assert_eq!(srv.rx_hmac, cli.tx_hmac);
    }

    #[test]
    fn full_ec_srp5_client_server_handshake_succeeds_and_rejects_wrong_password() {
        let salt = [0x33u8; 16];
        let xg = make_validator("admin", "", &salt);

        // Client stage 0: a * G
        let a_bytes = [0x22u8; 32];
        let a_int = BigUint::from_bytes_be(&a_bytes);
        let w_a_pt = ec_mul(&a_int, &generator_g()).unwrap();
        let (x_w_a, x_w_a_par) = to_montgomery(&w_a_pt);

        let mut s0_body = b"admin\0".to_vec();
        s0_body.extend_from_slice(&x_w_a);
        s0_body.push(x_w_a_par);

        let (server, s0_reply) =
            SrpServer::stage0(&s0_body, |u| (u == "admin").then_some((salt, xg))).unwrap();
        assert_eq!(s0_reply.len(), 49);

        let x_w_b = &s0_reply[..32];
        let x_w_b_par = s0_reply[32];
        let recv_salt = &s0_reply[33..49];
        assert_eq!(recv_salt, &salt);

        // Client stage 1: compute Z = (a + J * i) * (W_b - redp1(x_gamma, 0))
        let i_priv = password_validator_priv("admin", "", recv_salt);
        let i_int = BigUint::from_bytes_be(&i_priv);
        let gamma_pt = ec_mul(&i_int, &generator_g()).unwrap();
        let (xg_cli, _) = to_montgomery(&gamma_pt);

        let w_b_pt = lift_x(&BigUint::from_bytes_be(x_w_b), x_w_b_par).unwrap();
        let mask_pt = redp1(&xg_cli, 0);
        let pub_b = ec_add(Some(&w_b_pt), Some(&ec_neg(&mask_pt))).unwrap();

        let mut j_h = Sha256::new();
        j_h.update(x_w_a);
        j_h.update(x_w_b);
        let j: [u8; 32] = j_h.finalize().into();
        let exp = &a_int + BigUint::from_bytes_be(&j) * &i_int;
        let z_pt = ec_mul(&exp, &pub_b).unwrap();
        let (z_cli, _) = to_montgomery(&z_pt);

        let mut cc_h = Sha256::new();
        cc_h.update(j);
        cc_h.update(z_cli);
        let client_cc: [u8; 32] = cc_h.finalize().into();

        let (server_cc, srv_keys) = server.stage1(&client_cc).unwrap();
        let cli_secret: [u8; 32] = Sha256::digest(z_cli).into();
        let cli_keys = gen_stream_keys(false, &cli_secret);

        let mut expect_scc = Sha256::new();
        expect_scc.update(j);
        expect_scc.update(client_cc);
        expect_scc.update(z_cli);
        assert_eq!(server_cc.as_slice(), expect_scc.finalize().as_slice());
        assert_eq!(srv_keys.tx_aes, cli_keys.rx_aes);
        assert_eq!(srv_keys.rx_aes, cli_keys.tx_aes);

        // Wrong confirmation must fail
        let mut bad_cc = client_cc;
        bad_cc[0] ^= 0xFF;
        assert!(server.stage1(&bad_cc).is_err());
    }
}
