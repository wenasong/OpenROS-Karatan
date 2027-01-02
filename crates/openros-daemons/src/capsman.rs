//! RFC 5415 CAPWAP / MikroTik CAPsMAN Controller Daemon (UDP 5246 Control / UDP 5247 Data).
//!
//! Provides a pure-Rust, zero-unsafe async CAPsMAN listener for OpenROS-Rust:
//! - Listens on UDP 5246 (Control) and UDP 5247 (Data) when `/caps-man/manager` is enabled.
//! - Parses RFC 5415 CAPWAP Discovery Request (Message Type 1) and responds with
//!   CAPWAP Discovery Response (Message Type 2) containing AC Descriptor, AC Name,
//!   and Control IPv4 Address.
//! - Tracks discovered/connected Remote CAPs, Radios, and Registration Table entries,
//!   persisting live runtime snapshots to `/run/openros-capsman-state.json` for
//!   WinBox 4 (`[88, 158]`, `[88, 159]`, `[88, 156]`) and WebFig.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

pub const CAPSMAN_CTRL_PORT: u16 = 5246;
pub const CAPSMAN_DATA_PORT: u16 = 5247;
pub const CAPSMAN_STATE_PATH: &str = "/run/openros-capsman-state.json";

/// RFC 5415 CAPWAP Control Message Types.
pub const CAPWAP_DISCOVERY_REQUEST: u32 = 1;
pub const CAPWAP_DISCOVERY_RESPONSE: u32 = 2;
pub const CAPWAP_JOIN_REQUEST: u32 = 3;
pub const CAPWAP_JOIN_RESPONSE: u32 = 4;
pub const CAPWAP_CONFIG_STATUS_REQUEST: u32 = 5;
pub const CAPWAP_CONFIG_STATUS_RESPONSE: u32 = 6;
pub const CAPWAP_CHANGE_STATE_REQUEST: u32 = 11;
pub const CAPWAP_CHANGE_STATE_RESPONSE: u32 = 12;
pub const CAPWAP_ECHO_REQUEST: u32 = 13;
pub const CAPWAP_ECHO_RESPONSE: u32 = 14;

/// RFC 5415 Message Element Types.
const ELEM_AC_DESCRIPTOR: u16 = 1;
const ELEM_AC_NAME: u16 = 4;
const ELEM_CONTROL_IPV4_ADDR: u16 = 10;
const ELEM_WTP_BOARD_DATA: u16 = 35;
const ELEM_WTP_DESCRIPTOR: u16 = 37;
const ELEM_WTP_NAME: u16 = 45;
const ELEM_VENDOR_SPECIFIC: u16 = 37_000; // placeholder guard; RFC 5415 is 37? No, 37=WTP Desc, 38=WTP Fallback, 37=Desc, 37->keep standard 37 & 37

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapsmanManagerConfig {
    pub enabled: bool,
    pub identity: String,
    pub control_ip: String,
    pub require_peer_certificate: bool,
    pub package_path: String,
    pub upgrade_policy: String,
    pub allowed_interfaces: Vec<String>,
    pub forbidden_interfaces: Vec<String>,
    /// [F-29] Subnets (IPv4, prefix_len) of allowed interfaces for source filtering.
    #[serde(default)]
    pub allowed_subnets: Vec<(Ipv4Addr, u8)>,
    /// [F-29] Subnets (IPv4, prefix_len) of forbidden interfaces for source filtering.
    #[serde(default)]
    pub forbidden_subnets: Vec<(Ipv4Addr, u8)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteCapEntry {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub board: String,
    pub serial: String,
    pub version: String,
    pub identity: String,
    pub base_mac: String,
    pub state: String,
    pub radios: u32,
    pub last_seen_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapsRadioEntry {
    pub radio_mac: String,
    pub remote_cap_name: String,
    pub remote_cap_identity: String,
    pub interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapsRegistrationEntry {
    pub interface: String,
    pub ssid: String,
    pub mac_address: String,
    pub eap_identity: String,
    pub tx_rate: String,
    pub rx_rate: String,
    pub uptime_secs: u32,
    pub last_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CapsmanLiveSnapshot {
    pub enabled: bool,
    pub ctrl_port: u16,
    pub data_port: u16,
    pub discovery_requests: u64,
    pub control_packets: u64,
    pub data_packets: u64,
    pub remote_caps: Vec<RemoteCapEntry>,
    pub radios: Vec<CapsRadioEntry>,
    pub registrations: Vec<CapsRegistrationEntry>,
}

#[derive(Debug, Default)]
pub struct CapsmanState {
    pub config: CapsmanManagerConfig,
    pub discovery_requests: u64,
    pub control_packets: u64,
    pub data_packets: u64,
    pub remote_caps: BTreeMap<String, RemoteCapEntry>,
    pub radios: BTreeMap<String, CapsRadioEntry>,
    pub registrations: Vec<CapsRegistrationEntry>,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct CapwapControlPacket {
    pub msg_type: u32,
    pub seq_num: u8,
    pub wtp_name: String,
    pub board: String,
    pub serial: String,
    pub base_mac: String,
    pub version: String,
    pub radios: u32,
}

/// Parse an RFC 5415 CAPWAP Control packet (header + control header + message elements).
pub fn parse_capwap_control(raw: &[u8]) -> Option<CapwapControlPacket> {
    // Minimum: 8-byte CAPWAP preamble/header + 8-byte control header = 16 bytes
    if raw.len() < 16 {
        return None;
    }
    let preamble = raw[0];
    let version = (preamble >> 4) & 0x0F;
    let ptype = preamble & 0x0F;
    if version != 0 || ptype != 0 {
        return None; // Plaintext CAPWAP header (DTLS is ptype=1)
    }
    let hlen_words = ((raw[1] >> 3) & 0x1F) as usize;
    let hdr_len = hlen_words.saturating_mul(4);
    if hdr_len < 8 || hdr_len + 8 > raw.len() {
        return None;
    }
    let ctrl = &raw[hdr_len..];
    let msg_type = u32::from_be_bytes([ctrl[0], ctrl[1], ctrl[2], ctrl[3]]);
    let seq_num = ctrl[4];
    let elem_len = u16::from_be_bytes([ctrl[5], ctrl[6]]) as usize;
    let elem_end = (hdr_len + 8 + elem_len.saturating_sub(3)).min(raw.len());

    let mut wtp_name = String::new();
    let mut board = String::new();
    let mut serial = String::new();
    let mut base_mac = String::new();
    let mut ver_str = String::new();
    let mut radios = 1u32;

    let mut pos = hdr_len + 8;
    while pos + 4 <= elem_end {
        let etype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let elen = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > raw.len() {
            break;
        }
        let val = &raw[pos..pos + elen];
        pos += elen;
        match etype {
            ELEM_WTP_NAME => {
                wtp_name = String::from_utf8_lossy(val)
                    .trim_matches('\0')
                    .trim()
                    .to_string();
            }
            ELEM_WTP_DESCRIPTOR if val.len() >= 2 => {
                radios = u32::from(val[0]).max(1);
            }
            ELEM_WTP_BOARD_DATA if val.len() >= 8 => {
                // 4-byte vendor ID + sub-elements (type u16, len u16, data)
                let mut sp = 4usize;
                while sp + 4 <= val.len() {
                    let st = u16::from_be_bytes([val[sp], val[sp + 1]]);
                    let sl = u16::from_be_bytes([val[sp + 2], val[sp + 3]]) as usize;
                    sp += 4;
                    if sp + sl > val.len() {
                        break;
                    }
                    let sv = &val[sp..sp + sl];
                    sp += sl;
                    match st {
                        0 => board = String::from_utf8_lossy(sv).trim_matches('\0').to_string(),
                        1 => serial = String::from_utf8_lossy(sv).trim_matches('\0').to_string(),
                        3 if sv.len() == 6 => {
                            base_mac = format!(
                                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                                sv[0], sv[1], sv[2], sv[3], sv[4], sv[5]
                            );
                        }
                        4 => ver_str = String::from_utf8_lossy(sv).trim_matches('\0').to_string(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    Some(CapwapControlPacket {
        msg_type,
        seq_num,
        wtp_name,
        board,
        serial,
        base_mac,
        version: ver_str,
        radios,
    })
}

/// Build an RFC 5415 CAPWAP Control Response (Discovery Response / Join Response / Echo Response).
pub fn build_capwap_response(
    resp_type: u32,
    seq_num: u8,
    ac_name: &str,
    control_ip: Ipv4Addr,
    active_wtps: u16,
) -> Vec<u8> {
    let mut elems = Vec::new();
    let _ = ELEM_VENDOR_SPECIFIC;

    // 1. AC Descriptor (Type 1): Stations(2), Limit(2), ActiveWTPs(2), MaxWTPs(2), Security(1), R-MAC(1), Res(1), DTLS(1)
    let mut desc = Vec::with_capacity(12);
    desc.extend_from_slice(&0u16.to_be_bytes()); // stations
    desc.extend_from_slice(&2048u16.to_be_bytes()); // limit
    desc.extend_from_slice(&active_wtps.to_be_bytes());
    desc.extend_from_slice(&512u16.to_be_bytes()); // max WTPs
    desc.push(0x04); // X.509 / PSK capability bit
    desc.push(1); // R-MAC field supported
    desc.push(0); // reserved
    desc.push(0x04); // Clear-text / DTLS policy
    elems.extend_from_slice(&ELEM_AC_DESCRIPTOR.to_be_bytes());
    elems.extend_from_slice(&(desc.len() as u16).to_be_bytes());
    elems.extend_from_slice(&desc);

    // 2. AC Name (Type 4)
    let name_bytes = ac_name.as_bytes();
    elems.extend_from_slice(&ELEM_AC_NAME.to_be_bytes());
    elems.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    elems.extend_from_slice(name_bytes);

    // 3. CAPWAP Control IPv4 Address (Type 10): 4-byte IP + 2-byte WTP count
    elems.extend_from_slice(&ELEM_CONTROL_IPV4_ADDR.to_be_bytes());
    elems.extend_from_slice(&6u16.to_be_bytes());
    elems.extend_from_slice(&control_ip.octets());
    elems.extend_from_slice(&active_wtps.to_be_bytes());

    // 8-byte CAPWAP header (version=0, type=0, hlen=2 words = 8 bytes)
    let mut out = vec![0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    // 8-byte Control Header: msg_type(4), seq(1), msg_elem_len(2) = elems.len()+3, flags(1)
    out.extend_from_slice(&resp_type.to_be_bytes());
    out.push(seq_num);
    out.extend_from_slice(&((elems.len() + 3) as u16).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&elems);
    out
}

impl CapsmanState {
    pub fn snapshot(&self) -> CapsmanLiveSnapshot {
        CapsmanLiveSnapshot {
            enabled: self.config.enabled,
            ctrl_port: CAPSMAN_CTRL_PORT,
            data_port: CAPSMAN_DATA_PORT,
            discovery_requests: self.discovery_requests,
            control_packets: self.control_packets,
            data_packets: self.data_packets,
            remote_caps: self.remote_caps.values().cloned().collect(),
            radios: self.radios.values().cloned().collect(),
            registrations: self.registrations.clone(),
        }
    }

    pub fn write_state_json(&self, path: &Path) {
        if let Ok(json) = serde_json::to_string_pretty(&self.snapshot()) {
            let _ = std::fs::write(path, json);
        }
    }

    /// Process a UDP 5246 CAPWAP / CAPsMAN control packet and return an optional response payload.
    pub fn handle_control_packet(&mut self, raw: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
        if !self.config.enabled {
            return None;
        }
        // [F-29] Enforce `/caps-man/manager/interface` forbid=yes ACLs (including interface=all)
        let in_subnet = |ip: Ipv4Addr, net: Ipv4Addr, pfx: u8| -> bool {
            if pfx == 0 {
                return true;
            }
            let mask = !0u32 << (32 - pfx.min(32));
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        };
        let forbid_all = self.config.forbidden_interfaces.iter().any(|i| i == "all");
        if let std::net::IpAddr::V4(peer_v4) = peer.ip() {
            let explicitly_allowed = self
                .config
                .allowed_subnets
                .iter()
                .any(|&(net, pfx)| in_subnet(peer_v4, net, pfx));
            let explicitly_forbidden = self
                .config
                .forbidden_subnets
                .iter()
                .any(|&(net, pfx)| in_subnet(peer_v4, net, pfx));
            if explicitly_forbidden && !explicitly_allowed {
                return None;
            }
            if forbid_all && !explicitly_allowed {
                return None;
            }
        } else if forbid_all && self.config.allowed_interfaces.is_empty() {
            return None;
        }
        self.control_packets = self.control_packets.saturating_add(1);
        let pkt = parse_capwap_control(raw)?;

        // OR-70: Fail closed when `require-peer-certificate` is enabled — raw unauthenticated
        // UDP CAPWAP packets carry no verified DTLS client certificate and must not join.
        if self.config.require_peer_certificate && pkt.msg_type != CAPWAP_DISCOVERY_REQUEST {
            return None;
        }

        let peer_ip = peer.ip().to_string();
        let cap_key = if !pkt.base_mac.is_empty() {
            format!("cap-{}", pkt.base_mac)
        } else {
            format!("cap-{peer_ip}")
        };
        // OR-70: Cap remote CAP and radio tables to 1024 entries to prevent memory exhaustion.
        if self.remote_caps.len() >= 1024 && !self.remote_caps.contains_key(&cap_key) {
            return None;
        }
        let identity = if !pkt.wtp_name.is_empty() {
            pkt.wtp_name.clone()
        } else {
            cap_key.clone()
        };

        let next_state = match pkt.msg_type {
            CAPWAP_DISCOVERY_REQUEST => {
                self.discovery_requests = self.discovery_requests.saturating_add(1);
                "Discovered"
            }
            CAPWAP_JOIN_REQUEST => "Joined",
            CAPWAP_CONFIG_STATUS_REQUEST => "Configured",
            CAPWAP_CHANGE_STATE_REQUEST => "Run",
            CAPWAP_ECHO_REQUEST => "Run",
            _ => "Connected",
        };

        let entry = self
            .remote_caps
            .entry(cap_key.clone())
            .or_insert_with(|| RemoteCapEntry {
                name: cap_key.clone(),
                address: peer_ip.clone(),
                port: peer.port(),
                board: if pkt.board.is_empty() {
                    "MikroTik CAP".into()
                } else {
                    pkt.board.clone()
                },
                serial: pkt.serial.clone(),
                version: if pkt.version.is_empty() {
                    "7.x".into()
                } else {
                    pkt.version.clone()
                },
                identity: identity.clone(),
                base_mac: pkt.base_mac.clone(),
                state: next_state.into(),
                radios: pkt.radios,
                last_seen_epoch: now_epoch(),
            });
        entry.address = peer_ip;
        entry.port = peer.port();
        entry.state = next_state.into();
        entry.last_seen_epoch = now_epoch();
        if !pkt.wtp_name.is_empty() {
            entry.identity = pkt.wtp_name.clone();
        }

        if !pkt.base_mac.is_empty()
            && (self.radios.len() < 1024 || self.radios.contains_key(&pkt.base_mac))
        {
            self.radios
                .entry(pkt.base_mac.clone())
                .or_insert_with(|| CapsRadioEntry {
                    radio_mac: pkt.base_mac.clone(),
                    remote_cap_name: cap_key.clone(),
                    remote_cap_identity: identity.clone(),
                    interface: String::new(),
                });
        }

        let resp_type = match pkt.msg_type {
            CAPWAP_DISCOVERY_REQUEST => CAPWAP_DISCOVERY_RESPONSE,
            CAPWAP_JOIN_REQUEST => CAPWAP_JOIN_RESPONSE,
            CAPWAP_CONFIG_STATUS_REQUEST => CAPWAP_CONFIG_STATUS_RESPONSE,
            CAPWAP_CHANGE_STATE_REQUEST => CAPWAP_CHANGE_STATE_RESPONSE,
            CAPWAP_ECHO_REQUEST => CAPWAP_ECHO_RESPONSE,
            _ => return None,
        };
        let ctrl_ip = self
            .config
            .control_ip
            .parse::<Ipv4Addr>()
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let ac_name = if self.config.identity.is_empty() {
            "OpenROS-CAPsMAN"
        } else {
            &self.config.identity
        };
        Some(build_capwap_response(
            resp_type,
            pkt.seq_num,
            ac_name,
            ctrl_ip,
            self.remote_caps.len().min(u16::MAX as usize) as u16,
        ))
    }
}

pub fn read_live_snapshot(path: &Path) -> CapsmanLiveSnapshot {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Run the async CAPsMAN UDP 5246 (Control) and UDP 5247 (Data) listeners.
pub async fn serve_udp(
    ctrl_addr: SocketAddr,
    data_addr: SocketAddr,
    state: Arc<Mutex<CapsmanState>>,
) -> std::io::Result<()> {
    let ctrl_sock = UdpSocket::bind(ctrl_addr).await?;
    let _ = ctrl_sock.set_broadcast(true);
    let data_sock = UdpSocket::bind(data_addr).await?;

    let state_data = Arc::clone(&state);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((_n, _peer)) = data_sock.recv_from(&mut buf).await {
            if let Ok(mut g) = state_data.lock()
                && g.config.enabled
            {
                g.data_packets = g.data_packets.saturating_add(1);
            }
        }
    });

    let mut buf = [0u8; 2048];
    let mut last_flush = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(10))
        .unwrap_or_else(std::time::Instant::now);
    loop {
        let (n, peer) = ctrl_sock.recv_from(&mut buf).await?;
        let resp = {
            let mut g = state.lock().expect("capsman mutex poisoned");
            let r = g.handle_control_packet(&buf[..n], peer);
            // OR-70: Debounce CAPsMAN state JSON persistence to at most once every 5s.
            if Path::new("/run").is_dir()
                && last_flush.elapsed() >= std::time::Duration::from_secs(5)
            {
                last_flush = std::time::Instant::now();
                g.write_state_json(Path::new(CAPSMAN_STATE_PATH));
            }
            r
        };
        if let Some(payload) = resp {
            let _ = ctrl_sock.send_to(&payload, peer).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_discovery_request(seq: u8, name: &str, mac: [u8; 6]) -> Vec<u8> {
        let mut elems = Vec::new();
        // WTP Name (45)
        elems.extend_from_slice(&ELEM_WTP_NAME.to_be_bytes());
        elems.extend_from_slice(&(name.len() as u16).to_be_bytes());
        elems.extend_from_slice(name.as_bytes());
        // WTP Board Data (35): 4-byte vendor + sub-opt 0 (board) + sub-opt 3 (base MAC)
        let mut bd = vec![0x00, 0x00, 0x3A, 0x8C]; // MikroTik Enterprise ID 14988
        let board = b"cAP ac";
        bd.extend_from_slice(&0u16.to_be_bytes());
        bd.extend_from_slice(&(board.len() as u16).to_be_bytes());
        bd.extend_from_slice(board);
        bd.extend_from_slice(&3u16.to_be_bytes());
        bd.extend_from_slice(&6u16.to_be_bytes());
        bd.extend_from_slice(&mac);
        elems.extend_from_slice(&ELEM_WTP_BOARD_DATA.to_be_bytes());
        elems.extend_from_slice(&(bd.len() as u16).to_be_bytes());
        elems.extend_from_slice(&bd);

        let mut pkt = vec![0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        pkt.extend_from_slice(&CAPWAP_DISCOVERY_REQUEST.to_be_bytes());
        pkt.push(seq);
        pkt.extend_from_slice(&((elems.len() + 3) as u16).to_be_bytes());
        pkt.push(0);
        pkt.extend_from_slice(&elems);
        pkt
    }

    #[test]
    fn capwap_discovery_request_registers_remote_cap_and_builds_response() {
        let mut st = CapsmanState {
            config: CapsmanManagerConfig {
                enabled: true,
                identity: "OpenROS-Core".into(),
                control_ip: "192.168.88.1".into(),
                ..Default::default()
            },
            ..Default::default()
        };

        let req = make_discovery_request(7, "AP-Lantai-2", [0x48, 0xA9, 0x8A, 0x11, 0x22, 0x33]);
        let peer: SocketAddr = "192.168.88.50:54321".parse().unwrap();
        let resp = st.handle_control_packet(&req, peer).unwrap();
        let parsed = parse_capwap_control(&resp).unwrap();
        assert_eq!(parsed.msg_type, CAPWAP_DISCOVERY_RESPONSE);
        assert_eq!(parsed.seq_num, 7);
        assert!(resp.windows(12).any(|w| w == b"OpenROS-Core"));
        assert_eq!(st.discovery_requests, 1);
        assert_eq!(st.remote_caps.len(), 1);
        assert_eq!(st.radios.len(), 1);
        let cap = st.remote_caps.values().next().unwrap();
        assert_eq!(cap.identity, "AP-Lantai-2");
        assert_eq!(cap.board, "cAP ac");
        assert_eq!(cap.base_mac, "48:A9:8A:11:22:33");
    }
}
