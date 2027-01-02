//! VPN & Tunnel management for OpenROS-Rust:
//! - **WireGuard**: Curve25519 keypair generation, peer management, and disjoint `allowed-address` validation
//! - **IPsec (`strongSwan`/`swanctl`)**: Strong-crypto validation (rejecting MD5/SHA-1/DES/weak DH) & `swanctl.conf` renderer
//! - **Tunnels**: PPPoE, L2TP, OpenVPN, GRE, IPIP, and VXLAN typed configs & validators
//! - **Tailscale Connector**: Exit Node, public Funnel / tailnet Serve, Subnet Router, and Headscale controller

pub mod tailscale;

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ---- WireGuard Curve25519 X25519 keygen (pure safe Rust) ----

const P_HEX: &str = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED";

fn x25519_scalar_base_mult(priv_key: &[u8; 32]) -> [u8; 32] {
    let mut k = *priv_key;
    // RFC 7748 clamping
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let p = BigUint::parse_bytes(P_HEX.as_bytes(), 16).unwrap();
    let a24 = BigUint::from(121_665u32);
    let x_1 = BigUint::from(9u32);
    let mut x_2 = BigUint::from(1u32);
    let mut z_2 = BigUint::from(0u32);
    let mut x_3 = x_1.clone();
    let mut z_3 = BigUint::from(1u32);
    let mut swap = false;

    for t in (0..255).rev() {
        let k_t = ((k[t / 8] >> (t % 8)) & 1) == 1;
        if swap ^ k_t {
            std::mem::swap(&mut x_2, &mut x_3);
            std::mem::swap(&mut z_2, &mut z_3);
        }
        swap = k_t;

        let a = (&x_2 + &z_2) % &p;
        let aa = (&a * &a) % &p;
        let b = (&x_2 + &p - &z_2) % &p;
        let bb = (&b * &b) % &p;
        let e = (&aa + &p - &bb) % &p;
        let c = (&x_3 + &z_3) % &p;
        let d = (&x_3 + &p - &z_3) % &p;
        let da = (&d * &a) % &p;
        let cb = (&c * &b) % &p;

        let da_plus_cb = (&da + &cb) % &p;
        x_3 = (&da_plus_cb * &da_plus_cb) % &p;
        let da_minus_cb = (&da + &p - &cb) % &p;
        z_3 = (&x_1 * ((&da_minus_cb * &da_minus_cb) % &p)) % &p;
        x_2 = (&aa * &bb) % &p;
        z_2 = (&e * ((&aa + (&a24 * &e) % &p) % &p)) % &p;
    }

    if swap {
        std::mem::swap(&mut x_2, &mut x_3);
        std::mem::swap(&mut z_2, &mut z_3);
    }

    let z2_inv = z_2.modpow(&(&p - BigUint::from(2u32)), &p);
    let u = (&x_2 * &z2_inv) % &p;
    let raw = u.to_bytes_le();
    let mut out = [0u8; 32];
    let take = raw.len().min(32);
    out[..take].copy_from_slice(&raw[..take]);
    out
}

/// Fill 32 cryptographically strong random bytes from `/dev/urandom` (with SHA-256 fallback).
fn random_32_bytes(seed_label: &str) -> [u8; 32] {
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read as _;
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    let mut h = Sha256::new();
    h.update(seed_label.as_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.update(nanos.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.finalize().into()
}

/// Generate a WireGuard `(private_key_b64, public_key_b64)` pair.
pub fn generate_wireguard_keypair(seed_label: &str) -> (String, String) {
    let mut priv_bytes = random_32_bytes(seed_label);
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;

    let pub_bytes = x25519_scalar_base_mult(&priv_bytes);
    (
        base64::engine::general_purpose::STANDARD.encode(priv_bytes),
        base64::engine::general_purpose::STANDARD.encode(pub_bytes),
    )
}

/// Generate a random 32-byte base64 WireGuard preshared key.
pub fn generate_wireguard_preshared_key() -> String {
    let bytes = random_32_bytes("wg-psk");
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Validate a base64-encoded 32-byte WireGuard key (public or preshared).
pub fn validate_wireguard_key(key_b64: &str) -> Result<(), String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(key_b64.trim())
        .map_err(|_| "invalid base64 WireGuard key".to_string())?;
    if raw.len() != 32 {
        return Err("WireGuard key must decode to 32 bytes".to_string());
    }
    Ok(())
}

/// Derive the Curve25519 WireGuard base64 public key from an existing base64 private key.
pub fn derive_wireguard_public_key(private_key_b64: &str) -> Result<String, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(private_key_b64.trim())
        .map_err(|_| "invalid base64 WireGuard private-key".to_string())?;
    let mut priv_bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| "WireGuard private-key must decode to 32 bytes".to_string())?;
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;
    let pub_bytes = x25519_scalar_base_mult(&priv_bytes);
    Ok(base64::engine::general_purpose::STANDARD.encode(pub_bytes))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardInterface {
    pub name: String,
    pub listen_port: u16,
    pub private_key: String,
    pub public_key: String,
    pub mtu: u16,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardPeer {
    pub interface: String,
    pub public_key: String,
    pub allowed_addresses: Vec<String>,
    #[serde(default)]
    pub endpoint_address: String,
    #[serde(default)]
    pub endpoint_port: u16,
    #[serde(default)]
    pub persistent_keepalive: u16,
    #[serde(default)]
    pub disabled: bool,
}

fn parse_ipv4_cidr_range(cidr: &str) -> Result<(u32, u32), String> {
    let (ip_s, pfx_s) = cidr
        .split_once('/')
        .ok_or_else(|| format!("expected CIDR '{cidr}'"))?;
    let ip = Ipv4Addr::from_str(ip_s).map_err(|_| format!("invalid IPv4 '{ip_s}'"))?;
    let pfx: u32 = pfx_s
        .parse()
        .map_err(|_| format!("invalid prefix '{pfx_s}'"))?;
    if pfx > 32 {
        return Err(format!("prefix out of range '{cidr}'"));
    }
    let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    Ok((start, end))
}

/// Validate that all enabled peers on the same WireGuard interface have disjoint `allowed-address` ranges.
pub fn validate_wireguard_peers(peers: &[WireGuardPeer]) -> Result<(), String> {
    let mut per_iface: std::collections::BTreeMap<&str, Vec<(u32, u32, &str)>> =
        std::collections::BTreeMap::new();
    for peer in peers.iter().filter(|p| !p.disabled) {
        let key_bytes = base64::engine::general_purpose::STANDARD
            .decode(&peer.public_key)
            .map_err(|_| format!("invalid base64 WireGuard public-key '{}'", peer.public_key))?;
        if key_bytes.len() != 32 {
            return Err("WireGuard public-key must decode to 32 bytes".into());
        }
        let ranges = per_iface.entry(&peer.interface).or_default();
        for cidr in &peer.allowed_addresses {
            let (s, e) = parse_ipv4_cidr_range(cidr)?;
            for &(os, oe, other_cidr) in ranges.iter() {
                if s <= oe && os <= e {
                    return Err(format!(
                        "overlapping WireGuard allowed-address '{cidr}' and '{other_cidr}' on '{}'",
                        peer.interface
                    ));
                }
            }
            ranges.push((s, e, cidr.as_str()));
        }
    }
    Ok(())
}

// ---- IPsec (strongSwan / swanctl.conf) ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecChild {
    pub name: String,
    pub local_ts: String,
    pub remote_ts: String,
    pub esp_proposal: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecPeer {
    pub name: String,
    pub remote_address: String,
    pub local_address: String,
    pub ike_proposal: String,
    pub esp_proposal: String,
    pub psk: String,
    pub local_ts: String,
    pub remote_ts: String,
    #[serde(default)]
    pub children: Vec<IpsecChild>,
    #[serde(default)]
    pub pools: Vec<String>,
    #[serde(default)]
    pub passive: bool,
    /// Dead Peer Detection interval in seconds (`0` disables DPD).
    #[serde(default)]
    pub dpd_interval_secs: u64,
    #[serde(default)]
    pub disabled: bool,
}

const WEAK_ALGOS: &[&str] = &[
    "md5", "sha1", "des", "3des", "modp768", "modp1024", "modp1536",
];

fn validate_proposal(prop: &str) -> Result<(), String> {
    let lower = prop.to_ascii_lowercase();
    for weak in WEAK_ALGOS {
        if lower.split(['-', ',']).any(|tok| tok == *weak) {
            return Err(format!(
                "refused weak IPsec algorithm '{weak}' in proposal '{prop}'"
            ));
        }
    }
    Ok(())
}

/// A `swanctl.conf` value must not end its line, open or close a section, or start a comment.
fn validate_setting(value: &str) -> Result<(), String> {
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '{' | '}' | '"' | '#'))
    {
        return Err(format!(
            "invalid character in IPsec setting '{}'",
            value.escape_debug()
        ));
    }
    Ok(())
}

fn validate_section_name(name: &str) -> Result<(), String> {
    validate_setting(name)?;
    if name.is_empty() || name.contains([' ', '=']) {
        return Err(format!("invalid IPsec name '{}'", name.escape_debug()));
    }
    Ok(())
}

/// An address, `address/prefix` or `dynamic`, optionally followed by `[protocol/port]`.
fn is_selector(value: &str) -> bool {
    let value = match value.strip_suffix(']').and_then(|v| v.split_once('[')) {
        Some((head, ports))
            if ports
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '%')) =>
        {
            head
        }
        _ => value,
    };
    if value == "dynamic" {
        return true;
    }
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    IpAddr::from_str(address).is_ok_and(|ip| {
        prefix.is_none_or(|p| {
            p.parse::<u8>()
                .is_ok_and(|p| p <= if ip.is_ipv4() { 32 } else { 128 })
        })
    })
}

/// Validate IPsec peer proposals (refusing weak algorithms like MD5, SHA-1, DES, DH < 2048).
pub fn validate_ipsec_peer(peer: &IpsecPeer) -> Result<(), String> {
    IpAddr::from_str(&peer.remote_address)
        .map_err(|_| format!("invalid IPsec remote-address '{}'", peer.remote_address))?;
    validate_section_name(&peer.name)?;
    if !peer.local_address.is_empty() && IpAddr::from_str(&peer.local_address).is_err() {
        return Err(format!(
            "invalid IPsec local-address '{}'",
            peer.local_address.escape_debug()
        ));
    }
    let selectors = [&peer.local_ts, &peer.remote_ts].into_iter().chain(
        peer.children
            .iter()
            .flat_map(|c| [&c.local_ts, &c.remote_ts]),
    );
    for selector in selectors {
        if !selector.split(',').all(|part| is_selector(part.trim())) {
            return Err(format!(
                "invalid IPsec traffic selector '{}'",
                selector.escape_debug()
            ));
        }
    }
    if peer.psk.chars().any(char::is_control) {
        return Err("IPsec pre-shared key must be a single line".into());
    }
    let mut values = vec![
        &peer.local_address,
        &peer.ike_proposal,
        &peer.esp_proposal,
        &peer.local_ts,
        &peer.remote_ts,
    ];
    values.extend(&peer.pools);
    for child in &peer.children {
        validate_section_name(&child.name)?;
        values.extend([&child.local_ts, &child.remote_ts, &child.esp_proposal]);
    }
    values.into_iter().try_for_each(|v| validate_setting(v))?;
    validate_proposal(&peer.ike_proposal)?;
    validate_proposal(&peer.esp_proposal)?;
    for child in &peer.children {
        validate_proposal(&child.esp_proposal)?;
    }
    if peer.psk.len() < 12 {
        return Err("IPsec pre-shared key must be at least 12 characters".into());
    }
    Ok(())
}

/// Render a `swanctl.conf` file for strongSwan from validated IPsec peers.
pub fn render_swanctl_config(peers: &[IpsecPeer]) -> Result<String, String> {
    render_swanctl_config_with_pools(peers, &[])
}

/// [T-01] Render a `swanctl.conf` file with optional virtual IP `pools` for Mode Config road-warriors.
pub fn render_swanctl_config_with_pools(
    peers: &[IpsecPeer],
    pools: &[(String, String)],
) -> Result<String, String> {
    for (name, addrs) in pools {
        validate_section_name(name)?;
        validate_setting(addrs)?;
    }
    let mut out = String::from("# Generated by OpenROS-Rust\nconnections {\n");
    for p in peers.iter().filter(|p| !p.disabled) {
        validate_ipsec_peer(p)?;
        out.push_str(&format!("  {} {{\n", p.name));
        out.push_str("    version = 2\n");
        if !p.local_address.is_empty() {
            out.push_str(&format!("    local_addrs = {}\n", p.local_address));
        }
        out.push_str(&format!("    remote_addrs = {}\n", p.remote_address));
        if !p.pools.is_empty() {
            out.push_str(&format!("    pools = {}\n", p.pools.join(",")));
        }
        out.push_str(&format!("    proposals = {}\n", p.ike_proposal));
        out.push_str("    local { auth = psk }\n");
        out.push_str("    remote { auth = psk }\n");
        // Keep retrying a peer that is down (strongSwan gives up after one try by default).
        if !p.passive {
            out.push_str("    keyingtries = 0\n");
        }
        if p.dpd_interval_secs > 0 {
            out.push_str(&format!("    dpd_delay = {}s\n", p.dpd_interval_secs));
        }
        let (start_action, dpd_action) = if p.passive {
            ("none", "clear")
        } else {
            ("start", "start")
        };
        out.push_str("    children {\n");
        if p.children.is_empty() {
            out.push_str(&format!("      {} {{\n", p.name));
            out.push_str(&format!("        local_ts = {}\n", p.local_ts));
            out.push_str(&format!("        remote_ts = {}\n", p.remote_ts));
            out.push_str(&format!("        esp_proposals = {}\n", p.esp_proposal));
            out.push_str(&format!("        start_action = {start_action}\n"));
            out.push_str(&format!("        dpd_action = {dpd_action}\n"));
            out.push_str("      }\n");
        } else {
            for ch in &p.children {
                out.push_str(&format!("      {} {{\n", ch.name));
                out.push_str(&format!("        local_ts = {}\n", ch.local_ts));
                out.push_str(&format!("        remote_ts = {}\n", ch.remote_ts));
                out.push_str(&format!("        esp_proposals = {}\n", ch.esp_proposal));
                out.push_str(&format!("        start_action = {start_action}\n"));
                out.push_str(&format!("        dpd_action = {dpd_action}\n"));
                out.push_str("      }\n");
            }
        }
        out.push_str("    }\n  }\n");
    }
    out.push_str("}\n");
    if !pools.is_empty() {
        out.push_str("pools {\n");
        for (name, addrs) in pools {
            out.push_str(&format!("  {name} {{\n"));
            out.push_str(&format!("    addrs = {addrs}\n"));
            out.push_str("  }\n");
        }
        out.push_str("}\n");
    }
    out.push_str("secrets {\n");
    for p in peers.iter().filter(|p| !p.disabled) {
        out.push_str(&format!("  ike-{} {{\n", p.name));
        // [F-01] Include both remote and local/%any IDs so strongSwan matches the PSK
        // both when initiating and when responding to IKEv2 peers.
        out.push_str(&format!("    id-1 = {}\n", p.remote_address));
        if !p.local_address.is_empty() {
            out.push_str(&format!("    id-2 = {}\n", p.local_address));
        } else {
            out.push_str("    id-2 = %any\n");
        }
        out.push_str(&format!(
            "    secret = \"{}\"\n",
            p.psk.replace('\\', "\\\\").replace('"', "\\\"")
        ));
        out.push_str("  }\n");
    }
    out.push_str("}\n");
    Ok(out)
}

// ---- Tunnels (PPPoE, L2TP, OpenVPN, GRE, IPIP, VXLAN) ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelSpec {
    Gre {
        name: String,
        local: String,
        remote: String,
    },
    Ipip {
        name: String,
        local: String,
        remote: String,
    },
    Vxlan {
        name: String,
        vni: u32,
        port: u16,
        local: String,
    },
    PppoeClient {
        name: String,
        interface: String,
        user: String,
    },
    L2tpClient {
        name: String,
        connect_to: String,
        use_ipsec: bool,
    },
    OpenVpnClient {
        name: String,
        connect_to: String,
        port: u16,
        verify_cert: bool,
    },
}

impl TunnelSpec {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            TunnelSpec::Vxlan { vni, port, .. } => {
                if *vni == 0 || *vni > 16_777_215 {
                    return Err(format!("VXLAN VNI {vni} out of range (1..=16777215)"));
                }
                if *port == 0 {
                    return Err("VXLAN UDP port must be non-zero".into());
                }
                Ok(())
            }
            TunnelSpec::Gre { remote, .. } | TunnelSpec::Ipip { remote, .. } => {
                IpAddr::from_str(remote)
                    .map(|_| ())
                    .map_err(|_| format!("invalid tunnel remote '{remote}'"))
            }
            TunnelSpec::PppoeClient {
                interface, user, ..
            } => {
                if interface.is_empty() || user.is_empty() {
                    return Err("PPPoE client requires interface and user".into());
                }
                Ok(())
            }
            TunnelSpec::L2tpClient { connect_to, .. }
            | TunnelSpec::OpenVpnClient { connect_to, .. } => {
                if connect_to.is_empty() {
                    return Err("VPN client requires connect-to address".into());
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swanctl_values_cannot_change_the_file_structure() {
        let good = IpsecPeer {
            name: "branch1".into(),
            remote_address: "203.0.113.5".into(),
            local_address: String::new(),
            ike_proposal: "aes256-sha256-modp2048".into(),
            esp_proposal: "aes256gcm16-ecp384".into(),
            psk: "secret with space # {}".into(),
            local_ts: "10.0.0.0/24, dynamic[17/1701]".into(),
            remote_ts: "10.1.0.0/24".into(),
            children: Vec::new(),
            pools: Vec::new(),
            passive: false,
            dpd_interval_secs: 8,
            disabled: false,
        };
        assert!(render_swanctl_config(std::slice::from_ref(&good)).is_ok());
        for bad in ["10.0.0.0/24 } x {", "a\nb = c", "10.0.0.0/24 # x", "a\"b"] {
            let mut peer = good.clone();
            peer.local_ts = bad.into();
            assert!(render_swanctl_config(&[peer]).is_err(), "{bad:?}");
            let mut peer = good.clone();
            peer.local_address = bad.into();
            assert!(render_swanctl_config(&[peer]).is_err(), "{bad:?}");
            let mut peer = good.clone();
            peer.name = bad.into();
            assert!(render_swanctl_config(&[peer]).is_err(), "{bad:?}");
            let pools = [("pool1".to_string(), bad.to_string())];
            assert!(render_swanctl_config_with_pools(&[], &pools).is_err());
        }
    }

    #[test]
    fn wireguard_keygen_and_disjoint_peer_validation() {
        let (priv1, pub1) = generate_wireguard_keypair("wg0-peer1");
        let (_, pub2) = generate_wireguard_keypair("wg0-peer2");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&priv1)
                .unwrap()
                .len(),
            32
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&pub1)
                .unwrap()
                .len(),
            32
        );

        let peers_ok = vec![
            WireGuardPeer {
                interface: "wg0".into(),
                public_key: pub1.clone(),
                allowed_addresses: vec!["10.60.0.2/32".into()],
                endpoint_address: "198.51.100.2".into(),
                endpoint_port: 51820,
                persistent_keepalive: 25,
                disabled: false,
            },
            WireGuardPeer {
                interface: "wg0".into(),
                public_key: pub2.clone(),
                allowed_addresses: vec!["10.60.0.3/32".into()],
                endpoint_address: String::new(),
                endpoint_port: 0,
                persistent_keepalive: 0,
                disabled: false,
            },
        ];
        assert!(validate_wireguard_peers(&peers_ok).is_ok());

        // Overlapping /24 and /32 on same interface must be rejected
        let mut peers_bad = peers_ok;
        peers_bad[1].allowed_addresses = vec!["10.60.0.0/24".into()];
        assert!(validate_wireguard_peers(&peers_bad).is_err());
    }

    #[test]
    fn ipsec_swanctl_rejects_weak_crypto_and_renders_strong_config() {
        let weak = IpsecPeer {
            name: "legacy".into(),
            remote_address: "203.0.113.10".into(),
            local_address: "198.51.100.1".into(),
            ike_proposal: "aes128-sha1-modp1024".into(),
            esp_proposal: "aes256gcm16-modp2048".into(),
            psk: "very-strong-secret-key".into(),
            local_ts: "192.168.88.0/24".into(),
            remote_ts: "192.168.99.0/24".into(),
            children: Vec::new(),
            pools: Vec::new(),
            passive: false,
            dpd_interval_secs: 8,
            disabled: false,
        };
        assert!(render_swanctl_config(&[weak]).is_err());

        let strong = IpsecPeer {
            name: "branch1".into(),
            remote_address: "203.0.113.10".into(),
            local_address: "198.51.100.1".into(),
            ike_proposal: "aes256gcm16-prfsha384-ecp384".into(),
            esp_proposal: "aes256gcm16-ecp384".into(),
            psk: "very-strong-secret-key".into(),
            local_ts: "192.168.88.0/24".into(),
            remote_ts: "192.168.99.0/24".into(),
            children: Vec::new(),
            pools: Vec::new(),
            passive: false,
            dpd_interval_secs: 8,
            disabled: false,
        };
        let conf = render_swanctl_config(std::slice::from_ref(&strong)).unwrap();
        assert!(conf.contains("branch1 {"));
        assert!(conf.contains("esp_proposals = aes256gcm16-ecp384"));
        assert!(conf.contains("keyingtries = 0"));
        assert!(conf.contains("dpd_delay = 8s"));
        assert!(conf.contains("dpd_action = start"));

        // A trailing backslash must not escape the closing quote of `secret`.
        let tricky = IpsecPeer {
            psk: r#"rahasia"uji\coba\"#.into(),
            passive: true,
            dpd_interval_secs: 0,
            ..strong
        };
        let conf = render_swanctl_config(&[tricky]).unwrap();
        assert!(conf.contains(r#"secret = "rahasia\"uji\\coba\\""#));
        assert!(conf.contains("dpd_action = clear"));
        assert!(!conf.contains("keyingtries"));
        assert!(!conf.contains("dpd_delay"));
    }
}
