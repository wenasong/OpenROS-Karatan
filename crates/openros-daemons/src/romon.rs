//! MikroTik RoMON (Router Management Overlay Network, EtherType `0x88BF`)
//! wire-format codec, state tracker, and live L2 passive discovery listener.
//!
//! Wire format verified against RouterOS 7.24.4 captures (`EtherType 0x88BF`,
//! multicast destination MAC `01:80:C2:00:88:BF`):
//!
//! - Unencrypted Discovery frame (`type = 0x01`, `sub = 0x00`, payload 84 bytes,
//!   Ethernet frame 98 bytes = `0x0062`):
//!   - `[0..4]`   : `0x01, 0x00, frame_len_be16 (0x0062)`
//!   - `[4..28]`  : 24-byte auth/nonce block (all zeros when no secret)
//!   - `[28..34]` : Source RoMON ID (6 bytes)
//!   - `[34..40]` : Destination RoMON ID (`FF:FF:FF:FF:FF:FF` broadcast)
//!   - `[40..48]` : 8-byte flags/reserved
//!   - `[48..50]` : Inner TLV header (`0x01, 0x22` = Discovery, 34 bytes)
//!   - `[50..56]` : Originator RoMON ID (6 bytes)
//!   - `[56..72]` : 16-byte reserved/path
//!   - `[72..74]` : Port sequence / port index (`u16` big-endian)
//!   - `[74..76]` : Interface L2MTU (`u16` big-endian, e.g. `0x063C` = 1596)
//!   - `[76..78]` : Port Cost (`u16` big-endian, e.g. `0x0064` = 100)
//!   - `[78..84]` : Interface MAC address (6 bytes)
//! - Secret-protected frame (`type = 0x05`, `sub = 0x01`, payload 44 bytes):
//!   encrypted payload; source Ethernet MAC is still visible for L2 peer presence.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Standard RoMON EtherType (`35007` decimal).
pub const ROMON_ETHERTYPE: u16 = 0x88BF;

/// Standard RoMON L2 multicast destination MAC (`01:80:C2:00:88:BF`).
pub const ROMON_MULTICAST_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x88, 0xBF];

/// Live JSON snapshot of discovered RoMON peers shared across CLI, REST/WebFig, and WinBox 4.
pub const ROMON_PEERS_PATH: &str = "/run/openros-romon-peers.json";

/// Live JSON snapshot of recent RoMON Ping Replies (`(session_id, seq) -> rtt_epoch_us`).
pub const ROMON_PING_REPLIES_PATH: &str = "/run/openros-romon-ping-replies.json";

/// Encode a MikroTik RouterOS 7-compatible `type=0x03` RoMON Ping Request (`opcode=1`) or Reply (`opcode=2`).
#[allow(clippy::too_many_arguments)]
pub fn encode_ping_frame(
    dst_eth_mac: [u8; 6],
    src_eth_mac: [u8; 6],
    src_romon_id: [u8; 6],
    dst_romon_id: [u8; 6],
    port_index: u16,
    session_id: u16,
    opcode: u16,
    seq: u32,
    pkt_size: usize,
) -> Vec<u8> {
    let body_len = pkt_size.clamp(4, 1400).saturating_sub(4);
    let pl_len = 64 + body_len;
    let total_eth_len = (14 + pl_len) as u16;
    let mut pl = vec![0u8; pl_len];
    pl[0] = 0x03;
    pl[1] = 0x00;
    pl[2..4].copy_from_slice(&total_eth_len.to_be_bytes());
    pl[28..34].copy_from_slice(&src_romon_id);
    pl[34..40].copy_from_slice(&dst_romon_id);
    pl[40] = 0x01; // hop count = 1
    pl[41] = 0x00; // hop index = 0
    pl[48..50].copy_from_slice(&port_index.to_be_bytes());
    pl[50..56].copy_from_slice(&dst_eth_mac);
    pl[56..58].copy_from_slice(&session_id.to_be_bytes());
    pl[58..60].copy_from_slice(&opcode.to_be_bytes());
    pl[60..64].copy_from_slice(&seq.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + pl.len());
    frame.extend_from_slice(&dst_eth_mac);
    frame.extend_from_slice(&src_eth_mac);
    frame.extend_from_slice(&ROMON_ETHERTYPE.to_be_bytes());
    frame.extend_from_slice(&pl);
    frame
}

/// Decoded `type=0x03` RoMON Ping Request/Reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RomonPingPacket {
    pub src_romon_id: [u8; 6],
    pub dst_romon_id: [u8; 6],
    pub session_id: u16,
    pub opcode: u16, // 1 = Request, 2 = Reply
    pub seq: u32,
    pub pkt_size: usize,
}

/// Parse a `type=0x03` RoMON Ping payload.
pub fn decode_ping_payload(payload: &[u8]) -> Option<RomonPingPacket> {
    if payload.len() < 64 || payload[0] != 0x03 {
        return None;
    }
    let hops = payload[40] as usize;
    let ping_off = 46 + hops.max(1) * 10;
    if ping_off + 8 > payload.len() {
        return None;
    }
    let mut src_romon_id = [0u8; 6];
    let mut dst_romon_id = [0u8; 6];
    src_romon_id.copy_from_slice(&payload[28..34]);
    dst_romon_id.copy_from_slice(&payload[34..40]);
    let session_id = u16::from_be_bytes([payload[ping_off], payload[ping_off + 1]]);
    let opcode = u16::from_be_bytes([payload[ping_off + 2], payload[ping_off + 3]]);
    let seq = u32::from_be_bytes([
        payload[ping_off + 4],
        payload[ping_off + 5],
        payload[ping_off + 6],
        payload[ping_off + 7],
    ]);
    let pkt_size = payload.len().saturating_sub(ping_off + 4);
    Some(RomonPingPacket {
        src_romon_id,
        dst_romon_id,
        session_id,
        opcode,
        seq,
        pkt_size,
    })
}

/// Record a received RoMON Ping Reply timestamp (microseconds since epoch) to `/run/openros-romon-ping-replies.json`.
pub fn record_ping_reply(session_id: u16, seq: u32) {
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    let mut map: BTreeMap<String, u64> = std::fs::read_to_string(ROMON_PING_REPLIES_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    map.insert(format!("{session_id}:{seq}"), now_us);
    // Prune entries older than 30 seconds
    map.retain(|_, ts| now_us.saturating_sub(*ts) < 30_000_000);
    if let Ok(json) = serde_json::to_string(&map) {
        let tmp = format!("{ROMON_PING_REPLIES_PATH}.tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, ROMON_PING_REPLIES_PATH);
        }
    }
}

/// Check if a RoMON Ping Reply for `(session_id, seq)` was received, returning its timestamp in µs.
pub fn take_ping_reply_us(session_id: u16, seq: u32) -> Option<u64> {
    let map: BTreeMap<String, u64> = std::fs::read_to_string(ROMON_PING_REPLIES_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    map.get(&format!("{session_id}:{seq}")).copied()
}

/// Default path for the static RoMON L2 frame transmitter helper.
pub const DEFAULT_ROMON_TX_BIN: &str = "/sbin/openros-romon-tx";

/// Default path for the static RoMON L2 frame receiver helper.
pub const DEFAULT_ROMON_RX_BIN: &str = "/sbin/openros-romon-rx";

fn resolve_bin_path(env_override: Option<&str>, default_path: &str) -> String {
    env_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_path)
        .to_string()
}

/// Resolve the RoMON TX helper binary path (`OPENROS_ROMON_TX_BIN` or `/sbin/openros-romon-tx`).
pub fn romon_tx_bin() -> String {
    resolve_bin_path(
        std::env::var("OPENROS_ROMON_TX_BIN").ok().as_deref(),
        DEFAULT_ROMON_TX_BIN,
    )
}

/// Resolve the RoMON RX helper binary path (`OPENROS_ROMON_RX_BIN` or `/sbin/openros-romon-rx`).
pub fn romon_rx_bin() -> String {
    resolve_bin_path(
        std::env::var("OPENROS_ROMON_RX_BIN").ok().as_deref(),
        DEFAULT_ROMON_RX_BIN,
    )
}

/// Encode a raw L2 RoMON Ethernet frame as a `[u16_be len][raw_frame]` record for
/// `openros-romon-tx --stream <ifname>`.
///
/// Returns `None` if the frame is shorter than a 14-byte Ethernet header or exceeds 2048 bytes.
pub fn encode_stream_record(frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < 14 || frame.len() > 2048 {
        return None;
    }
    let len = frame.len() as u16;
    let mut rec = Vec::with_capacity(2 + frame.len());
    rec.extend_from_slice(&len.to_be_bytes());
    rec.extend_from_slice(frame);
    Some(rec)
}

struct PersistentTxChild {
    child: Child,
    stdin: Option<ChildStdin>,
}

impl PersistentTxChild {
    fn spawn(tx_bin: &str, ifname: &str) -> std::io::Result<Self> {
        let mut child = Command::new(tx_bin)
            .args(["--stream", ifname])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take();
        Ok(Self { child, stdin })
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn write_record(&mut self, record: &[u8]) -> std::io::Result<()> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "romon-tx stdin closed",
            ));
        };
        stdin.write_all(record)?;
        stdin.flush()
    }

    #[cfg(test)]
    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for PersistentTxChild {
    fn drop(&mut self) {
        // Close stdin first so `openros-romon-tx --stream` sees EOF and exits 0 cleanly.
        let _ = self.stdin.take();
        for _ in 0..20 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Validate a Linux interface name before passing it as a CLI argument to `openros-romon-tx`.
pub fn validate_romon_ifname(ifname: &str) -> bool {
    !ifname.is_empty()
        && ifname.len() <= 15
        && !ifname.starts_with('-')
        && ifname != "."
        && ifname != ".."
        && !ifname.contains("..")
        && ifname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn transmit_oneshot(tx_bin: &str, ifname: &str, frame: &[u8]) -> bool {
    if !validate_romon_ifname(ifname) {
        return false;
    }
    if let Ok(mut tx) = Command::new(tx_bin)
        .arg(ifname)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = tx.stdin.take()
            && stdin.write_all(frame).is_err()
        {
            let _ = tx.wait();
            return false;
        }
        return tx.wait().map(|s| s.success()).unwrap_or(false);
    }
    false
}

/// Per-interface pool of persistent `openros-romon-tx --stream <ifname>` helper processes.
///
/// Automatically respawns a helper on pipe/process failure and falls back to legacy one-shot
/// `openros-romon-tx <ifname>` if `--stream` is unsupported or fails.
#[derive(Default)]
pub struct RomonTxPool {
    streams: BTreeMap<(String, String), PersistentTxChild>,
    legacy_only_bins: BTreeSet<String>,
}

impl RomonTxPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Transmit `frame` on `ifname` using `tx_bin`, preferring persistent `--stream` mode.
    pub fn transmit(&mut self, tx_bin: &str, ifname: &str, frame: &[u8]) -> bool {
        if !validate_romon_ifname(ifname) {
            return false;
        }
        if !std::path::Path::new(tx_bin).exists() {
            return false;
        }
        let Some(record) = encode_stream_record(frame) else {
            return false;
        };

        if self.legacy_only_bins.contains(tx_bin) {
            return transmit_oneshot(tx_bin, ifname, frame);
        }

        let key = (tx_bin.to_string(), ifname.to_string());

        // Fast path: reuse an existing live persistent `--stream` pipe.
        // Broken pipe or exited child is dropped/reaped on fall-through and respawned below.
        if let Some(mut existing) = self.streams.remove(&key)
            && existing.is_alive()
            && existing.write_record(&record).is_ok()
        {
            self.streams.insert(key, existing);
            return true;
        }

        // Spawn (or respawn) persistent `--stream <ifname>` child.
        if let Ok(mut child) = PersistentTxChild::spawn(tx_bin, ifname) {
            let write_ok = child.write_record(&record).is_ok();
            // Brief settle check on initial spawn only (0ms on subsequent frames) to detect
            // legacy binaries rejecting `--stream` or immediate `if_nametoindex`/`socket` errors.
            std::thread::sleep(Duration::from_millis(20));
            if write_ok && child.is_alive() {
                self.streams.insert(key, child);
                return true;
            }
        }

        // Fallback to legacy one-shot `openros-romon-tx <ifname>`.
        if transmit_oneshot(tx_bin, ifname, frame) {
            self.legacy_only_bins.insert(tx_bin.to_string());
            true
        } else {
            false
        }
    }

    /// Close all active persistent TX pipes (sending EOF so helpers exit 0 cleanly).
    pub fn close_all(&mut self) {
        self.streams.clear();
    }

    #[cfg(test)]
    fn active_stream_pid(&self, tx_bin: &str, ifname: &str) -> Option<u32> {
        self.streams
            .get(&(tx_bin.to_string(), ifname.to_string()))
            .map(PersistentTxChild::pid)
    }
}

static ROMON_TX_POOL: OnceLock<Mutex<RomonTxPool>> = OnceLock::new();

fn global_tx_pool() -> &'static Mutex<RomonTxPool> {
    ROMON_TX_POOL.get_or_init(|| Mutex::new(RomonTxPool::new()))
}

fn close_all_tx_streams() {
    if let Ok(mut pool) = global_tx_pool().lock() {
        pool.close_all();
    }
}

/// Transmit a raw L2 RoMON frame via persistent `/sbin/openros-romon-tx --stream <ifname>`
/// (falling back to legacy one-shot `/sbin/openros-romon-tx <ifname>` when `--stream` is unavailable).
pub fn transmit_raw_frame(ifname: &str, frame: &[u8]) -> bool {
    let tx_bin = romon_tx_bin();
    let Ok(mut pool) = global_tx_pool().lock() else {
        return false;
    };
    pool.transmit(&tx_bin, ifname, frame)
}

/// Decoded RoMON L2 frame (`0x01` Discovery Request, `0x02` Discovery Reply, `0x05` Encrypted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RomonFrame {
    pub frame_type: u8,
    pub sub_type: u8,
    pub src_romon_id: [u8; 6],
    pub dst_romon_id: [u8; 6],
    pub originator_id: [u8; 6],
    pub port_index: u16,
    pub l2mtu: u16,
    pub cost: u16,
    pub hops: u32,
    pub path: Vec<[u8; 6]>,
    pub port_mac: [u8; 6],
    pub identity: String,
    pub version: String,
    pub board: String,
    pub uptime_secs: u32,
    pub encrypted: bool,
}

/// Configured RoMON port rule (`/tool romon port`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RomonPortConfig {
    pub interface: String,
    pub forbid: bool,
    pub cost: u32,
    pub secrets: Vec<String>,
    pub disabled: bool,
}

/// Discovered RoMON neighbor entry (shown in WinBox `[127, 4]`, WebFig, and `/tool romon discover`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RomonPeer {
    pub address: String,
    #[serde(default)]
    pub next_hop_mac: String,
    #[serde(default)]
    pub ifname: String,
    pub cost: u32,
    pub hops: u32,
    pub path: Vec<String>,
    pub l2mtu: u32,
    pub identity: String,
    pub version: String,
    pub board: String,
    pub uptime_secs: u32,
    pub active: bool,
    pub encrypted: bool,
    pub last_seen_epoch: u64,
}

/// Runtime RoMON daemon state.
#[derive(Debug, Clone, Default)]
pub struct RomonState {
    pub enabled: bool,
    pub configured_id: Option<[u8; 6]>,
    pub current_id: [u8; 6],
    pub identity: String,
    pub secrets: Vec<String>,
    pub ports: Vec<RomonPortConfig>,
    pub peers: BTreeMap<[u8; 6], RomonPeer>,
}

impl RomonState {
    pub fn effective_id(&self) -> [u8; 6] {
        if let Some(id) = self.configured_id
            && id != [0u8; 6]
        {
            return id;
        }
        self.current_id
    }

    pub fn is_port_allowed(&self, iface: &str) -> (bool, u32) {
        // Explicit interface rule overrides `all`
        if let Some(rule) = self
            .ports
            .iter()
            .find(|p| !p.disabled && p.interface.eq_ignore_ascii_case(iface))
        {
            return (!rule.forbid, if rule.cost == 0 { 100 } else { rule.cost });
        }
        if let Some(rule) = self
            .ports
            .iter()
            .find(|p| !p.disabled && p.interface.eq_ignore_ascii_case("all"))
        {
            return (!rule.forbid, if rule.cost == 0 { 100 } else { rule.cost });
        }
        (false, 100)
    }

    pub fn prune_expired(&mut self, now_epoch: u64) {
        self.peers
            .retain(|_, p| now_epoch.saturating_sub(p.last_seen_epoch) <= 90);
    }
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

/// Detect the router's default RoMON ID from the first non-loopback network interface MAC.
pub fn detect_default_romon_id() -> [u8; 6] {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return [0x02, 0x4F, 0x52, 0x00, 0x00, 0x01];
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != "lo")
        .collect();
    names.sort();
    for name in names {
        let path = format!("/sys/class/net/{name}/address");
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Some(mac) = parse_mac(&raw)
            && mac != [0u8; 6]
        {
            return mac;
        }
    }
    [0x02, 0x4F, 0x52, 0x00, 0x00, 0x01]
}

/// Encode a MikroTik RouterOS 7-compatible 98-byte Ethernet RoMON Discovery frame
/// (`EtherType 0x88BF`, destination `01:80:C2:00:88:BF`).
pub fn encode_discovery_frame(
    src_mac: [u8; 6],
    romon_id: [u8; 6],
    port_index: u16,
    l2mtu: u16,
    cost: u16,
) -> [u8; 98] {
    let mut frame = [0u8; 98];
    // Ethernet header (14 bytes)
    frame[0..6].copy_from_slice(&ROMON_MULTICAST_MAC);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&ROMON_ETHERTYPE.to_be_bytes());
    // RoMON payload (84 bytes starting at offset 14)
    let p = &mut frame[14..];
    p[0] = 0x01; // unencrypted RoMON
    p[1] = 0x00;
    p[2..4].copy_from_slice(&98u16.to_be_bytes()); // total Ethernet frame length (0x0062)
    // p[4..28] = 24 zero bytes
    p[28..34].copy_from_slice(&romon_id);
    p[34..40].copy_from_slice(&[0xFF; 6]); // broadcast RoMON ID
    // p[40..48] = 8 zero bytes
    p[48] = 0x01; // Discovery TLV
    p[49] = 0x22; // 34 bytes
    p[50..56].copy_from_slice(&romon_id);
    p[72..74].copy_from_slice(&port_index.to_be_bytes());
    p[74..76].copy_from_slice(&l2mtu.to_be_bytes());
    p[76..78].copy_from_slice(&cost.to_be_bytes());
    p[78..84].copy_from_slice(&src_mac);
    frame
}

/// Encode a MikroTik RouterOS 7-compatible unicast `type=0x02` RoMON Discovery Reply
/// carrying the echoed requester hop TLV (`0x01`, if provided), our hop TLV (`0x01`),
/// Identity (`0x03`), Version (`0x04`), Board (`0x05`), and Uptime (`0x06`) TLVs.
#[allow(clippy::too_many_arguments)]
pub fn encode_discovery_reply(
    dst_eth_mac: [u8; 6],
    src_eth_mac: [u8; 6],
    dst_romon_id: [u8; 6],
    src_romon_id: [u8; 6],
    requester_tlv: Option<&[u8]>,
    port_index: u16,
    l2mtu: u16,
    cost: u16,
    identity: &str,
    board: &str,
    uptime_secs: u32,
) -> Vec<u8> {
    let mut pl = Vec::with_capacity(192);
    // [0..4]: type=0x02, sub=0x00, total_eth_len_be16 (patched at end)
    pl.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
    // [4..28]: 24 zero bytes
    pl.extend_from_slice(&[0u8; 24]);
    // [28..34]: destination (requester) RoMON ID
    pl.extend_from_slice(&dst_romon_id);
    // [34..40]: source (our) RoMON ID
    pl.extend_from_slice(&src_romon_id);
    // [40..48]: 8 zero bytes
    pl.extend_from_slice(&[0u8; 8]);
    // Echo requester's 0x01 0x22 TLV first (exact RouterOS 7.24.4 format)
    if let Some(req_tlv) = requester_tlv
        && req_tlv.len() == 36
        && req_tlv[0] == 0x01
        && req_tlv[1] == 0x22
    {
        pl.extend_from_slice(req_tlv);
    }
    // TLV 0x01 (len 0x22 = 34 bytes): our hop entry
    let mut hop = [0u8; 34];
    hop[0..6].copy_from_slice(&src_romon_id);
    hop[8..10].copy_from_slice(&port_index.to_be_bytes());
    hop[10..12].copy_from_slice(&l2mtu.to_be_bytes());
    hop[12..14].copy_from_slice(&cost.to_be_bytes());
    hop[14..20].copy_from_slice(&src_eth_mac);
    pl.push(0x01);
    pl.push(0x22);
    pl.extend_from_slice(&hop);
    // TLV 0x03: Identity
    let id_bytes = identity.as_bytes();
    let id_len = id_bytes.len().min(64);
    pl.push(0x03);
    pl.push(id_len as u8);
    pl.extend_from_slice(&id_bytes[..id_len]);
    // TLV 0x04: Version (7.3.0 stable = 07 03 'f' 00)
    pl.extend_from_slice(&[0x04, 0x04, 7, 3, b'f', 0]);
    // TLV 0x05: Board
    let bd_bytes = board.as_bytes();
    let bd_len = bd_bytes.len().min(64);
    pl.push(0x05);
    pl.push(bd_len as u8);
    pl.extend_from_slice(&bd_bytes[..bd_len]);
    // TLV 0x06: Uptime (u32 BE seconds)
    pl.push(0x06);
    pl.push(0x04);
    pl.extend_from_slice(&uptime_secs.to_be_bytes());

    let total_len = (14 + pl.len()) as u16;
    pl[2..4].copy_from_slice(&total_len.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + pl.len());
    frame.extend_from_slice(&dst_eth_mac);
    frame.extend_from_slice(&src_eth_mac);
    frame.extend_from_slice(&ROMON_ETHERTYPE.to_be_bytes());
    frame.extend_from_slice(&pl);
    frame
}

fn read_uptime_secs() -> u32 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map(|f| f as u32)
        .unwrap_or(0)
}

/// Decode a RoMON payload (bytes immediately following EtherType `0x88BF`).
/// `eth_src` is the Ethernet source MAC address from the L2 header.
pub fn decode_romon_payload(eth_src: [u8; 6], payload: &[u8]) -> Option<RomonFrame> {
    if payload.len() < 4 {
        return None;
    }
    let frame_type = payload[0];
    let sub_type = payload[1];

    // Type 0x02: RoMON Discovery Reply with TLVs (0x01 hop, 0x03 identity, 0x04 version, 0x05 board, 0x06 uptime)
    if frame_type == 0x02 && payload.len() >= 52 {
        let mut dst_romon_id = [0u8; 6];
        let mut src_romon_id = [0u8; 6];
        dst_romon_id.copy_from_slice(&payload[28..34]);
        src_romon_id.copy_from_slice(&payload[34..40]);
        let mut identity = String::new();
        let mut version = String::new();
        let mut board = String::new();
        let mut uptime_secs = 0u32;
        let mut total_cost = 0u32;
        let mut min_l2mtu = 0u16;
        let mut path = Vec::new();
        let mut pos = 48usize;
        // Some 0x02 replies have a 10-byte prefix before TLV 0x01 (when payload[48] == 0x00)
        if pos + 10 < payload.len() && payload[pos] == 0x00 && payload[pos + 10] == 0x01 {
            pos += 10;
        }
        while pos + 2 <= payload.len() {
            let t = payload[pos];
            let l = payload[pos + 1] as usize;
            pos += 2;
            if pos + l > payload.len() {
                break;
            }
            let val = &payload[pos..pos + l];
            pos += l;
            match t {
                0x01 if l == 34 => {
                    let mut hop_id = [0u8; 6];
                    hop_id.copy_from_slice(&val[0..6]);
                    if hop_id != [0u8; 6] && !path.contains(&hop_id) {
                        path.push(hop_id);
                    }
                    // Cost & L2MTU can sit at offset 10..14 (reply hop) or 24..28 (orig hop)
                    let c1 = u16::from_be_bytes([val[12], val[13]]);
                    let c2 = u16::from_be_bytes([val[26], val[27]]);
                    let m1 = u16::from_be_bytes([val[10], val[11]]);
                    let m2 = u16::from_be_bytes([val[24], val[25]]);
                    let c = if c1 > 0 && c1 <= 10000 { c1 } else { c2 };
                    let m = if (512..=9600).contains(&m1) { m1 } else { m2 };
                    total_cost += if c == 0 { 100 } else { c as u32 };
                    if m >= 512 && (min_l2mtu == 0 || m < min_l2mtu) {
                        min_l2mtu = m;
                    }
                }
                0x03 => {
                    identity = String::from_utf8_lossy(val).trim().to_string();
                }
                0x04 if l >= 4 => {
                    version = format!("{}.{}.{}", val[0], val[1], val[3]);
                }
                0x05 => {
                    board = String::from_utf8_lossy(val).trim().to_string();
                }
                0x06 if l == 4 => {
                    uptime_secs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                }
                _ => {}
            }
        }
        let orig = if src_romon_id != [0u8; 6] {
            src_romon_id
        } else {
            eth_src
        };
        if path.is_empty() {
            path.push(orig);
        }
        let hops = path.len().max(1) as u32;
        return Some(RomonFrame {
            frame_type,
            sub_type,
            src_romon_id: orig,
            dst_romon_id,
            originator_id: orig,
            port_index: 0,
            l2mtu: if min_l2mtu == 0 { 1500 } else { min_l2mtu },
            cost: if total_cost == 0 {
                100
            } else {
                total_cost.min(u16::MAX as u32) as u16
            },
            hops,
            path,
            port_mac: eth_src,
            identity,
            version,
            board,
            uptime_secs,
            encrypted: false,
        });
    }

    if frame_type == 0x01 && payload.len() >= 84 {
        let mut src_romon_id = [0u8; 6];
        let mut dst_romon_id = [0u8; 6];
        src_romon_id.copy_from_slice(&payload[28..34]);
        dst_romon_id.copy_from_slice(&payload[34..40]);

        // Direct 84-byte beacon has TLV `0x01 0x22` at offset 48; forwarded 94-byte beacon
        // has a 10-byte hop prefix at 48..58 followed by `0x01 0x22` at offset 58.
        let tlv_off = if payload[48] == 0x01 && payload[49] == 0x22 {
            48usize
        } else if payload.len() >= 94 && payload[58] == 0x01 && payload[59] == 0x22 {
            58usize
        } else {
            return None;
        };
        let mut originator_id = [0u8; 6];
        let mut port_mac = [0u8; 6];
        if tlv_off == 48 {
            originator_id.copy_from_slice(&payload[50..56]);
            let port_index = u16::from_be_bytes([payload[72], payload[73]]);
            let l2mtu = u16::from_be_bytes([payload[74], payload[75]]);
            let cost = u16::from_be_bytes([payload[76], payload[77]]);
            port_mac.copy_from_slice(&payload[78..84]);
            let effective_orig = if originator_id != [0u8; 6] {
                originator_id
            } else if src_romon_id != [0u8; 6] {
                src_romon_id
            } else {
                eth_src
            };
            return Some(RomonFrame {
                frame_type,
                sub_type,
                src_romon_id,
                dst_romon_id,
                originator_id: effective_orig,
                port_index,
                l2mtu: if l2mtu == 0 { 1500 } else { l2mtu },
                cost: if cost == 0 { 100 } else { cost },
                hops: 1,
                path: vec![effective_orig],
                port_mac: if port_mac == [0u8; 6] {
                    eth_src
                } else {
                    port_mac
                },
                identity: String::new(),
                version: String::new(),
                board: String::new(),
                uptime_secs: 0,
                encrypted: false,
            });
        } else {
            // Forwarded 94-byte multi-hop 0x01 frame: originator is in src_romon_id (payload[28..34])
            let mut hop_id = [0u8; 6];
            hop_id.copy_from_slice(&payload[60..66]);
            let l2mtu = u16::from_be_bytes([payload[70], payload[71]]);
            let cost = u16::from_be_bytes([payload[72], payload[73]]);
            let effective_orig = if src_romon_id != [0u8; 6] {
                src_romon_id
            } else {
                hop_id
            };
            let mut path = Vec::new();
            if hop_id != [0u8; 6] && hop_id != effective_orig {
                path.push(hop_id);
            }
            path.push(effective_orig);
            return Some(RomonFrame {
                frame_type,
                sub_type,
                src_romon_id,
                dst_romon_id,
                originator_id: effective_orig,
                port_index: 0,
                l2mtu: if (512..=9600).contains(&l2mtu) {
                    l2mtu
                } else {
                    1500
                },
                cost: if (1..=10000).contains(&cost) {
                    cost.saturating_add(100)
                } else {
                    200
                },
                hops: path.len() as u32,
                path,
                port_mac: eth_src,
                identity: String::new(),
                version: String::new(),
                board: String::new(),
                uptime_secs: 0,
                encrypted: false,
            });
        }
    }
    // Encrypted / secret-protected RoMON frame (`type = 0x05`)
    if frame_type == 0x05 && payload.len() >= 12 {
        return Some(RomonFrame {
            frame_type,
            sub_type,
            src_romon_id: eth_src,
            dst_romon_id: [0xFF; 6],
            originator_id: eth_src,
            port_index: 0,
            l2mtu: 1500,
            cost: 100,
            hops: 1,
            path: vec![eth_src],
            port_mac: eth_src,
            identity: String::new(),
            version: "RoMON (secret)".into(),
            board: String::new(),
            uptime_secs: 0,
            encrypted: true,
        });
    }
    None
}

/// Extract `(eth_src_mac, romon_payload)` from a raw Ethernet or Linux SLL/SLL2 packet.
pub fn extract_romon_from_packet(linktype: u32, pkt: &[u8]) -> Option<([u8; 6], &[u8])> {
    let (eth_src, mut pos) = match linktype {
        1 => {
            // DLT_EN10MB: dst(6) + src(6) + ethertype(2)
            if pkt.len() < 14 {
                return None;
            }
            let mut src = [0u8; 6];
            src.copy_from_slice(&pkt[6..12]);
            (src, 12usize)
        }
        113 => {
            // DLT_LINUX_SLL (16 bytes): addr_len at 4..6, addr at 6..12, proto at 14..16
            if pkt.len() < 16 {
                return None;
            }
            let mut src = [0u8; 6];
            src.copy_from_slice(&pkt[6..12]);
            (src, 14usize)
        }
        276 => {
            // DLT_LINUX_SLL2 (20 bytes): proto at 0..2, addr at 12..18
            if pkt.len() < 20 {
                return None;
            }
            let mut src = [0u8; 6];
            src.copy_from_slice(&pkt[12..18]);
            let et = u16::from_be_bytes([pkt[0], pkt[1]]);
            if et == ROMON_ETHERTYPE {
                return Some((src, &pkt[20..]));
            }
            if et == 0x8100 && pkt.len() >= 24 {
                let inner_et = u16::from_be_bytes([pkt[22], pkt[23]]);
                if inner_et == ROMON_ETHERTYPE {
                    return Some((src, &pkt[24..]));
                }
            }
            return None;
        }
        _ => return None,
    };

    if pos + 2 > pkt.len() {
        return None;
    }
    let mut et = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    pos += 2;
    // Unwrap up to 2 802.1Q / QinQ VLAN tags
    for _ in 0..2 {
        if (et == 0x8100 || et == 0x88A8) && pos + 4 <= pkt.len() {
            et = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
            pos += 4;
        } else {
            break;
        }
    }
    if et == ROMON_ETHERTYPE && pos < pkt.len() {
        Some((eth_src, &pkt[pos..]))
    } else {
        None
    }
}

/// Read the latest discovered RoMON peers from `/run/openros-romon-peers.json`.
pub fn read_romon_peers() -> Vec<RomonPeer> {
    let Ok(raw) = std::fs::read_to_string(ROMON_PEERS_PATH) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<RomonPeer>>(&raw).unwrap_or_default()
}

/// Atomically persist discovered RoMON peers to `/run/openros-romon-peers.json`.
pub fn write_romon_peers(peers: &[RomonPeer]) {
    if let Ok(json) = serde_json::to_string(peers) {
        let tmp = format!("{ROMON_PEERS_PATH}.tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, ROMON_PEERS_PATH);
        }
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Spawn a safe background L2 RoMON discovery listener (RX) and periodic
/// beacon advertiser (TX via `/sbin/openros-romon-tx`), 100% safe Rust.
pub fn spawn_romon_listener(state: Arc<Mutex<RomonState>>) {
    // 1. Periodic L2 0x88BF Discovery TX beacon thread
    let tx_state = Arc::clone(&state);
    std::thread::Builder::new()
        .name("openros-romon-tx".into())
        .spawn(move || {
            let mut port_seq: u16 = 1;
            loop {
                std::thread::sleep(Duration::from_secs(3));
                let (enabled, romon_id, snapshot_state) = {
                    let Ok(s) = tx_state.lock() else {
                        continue;
                    };
                    (s.enabled, s.effective_id(), s.clone())
                };
                if !enabled || romon_id == [0u8; 6] {
                    close_all_tx_streams();
                    continue;
                }
                let tx_bin = romon_tx_bin();
                if !std::path::Path::new(&tx_bin).exists() {
                    continue;
                }
                let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
                    continue;
                };
                let mut ifaces: Vec<String> = entries
                    .flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| n != "lo")
                    .collect();
                ifaces.sort();
                for (idx, ifname) in ifaces.iter().enumerate() {
                    let (allowed, cost) = snapshot_state.is_port_allowed(ifname);
                    if !allowed {
                        continue;
                    }
                    let oper =
                        std::fs::read_to_string(format!("/sys/class/net/{ifname}/operstate"))
                            .unwrap_or_default();
                    if oper.trim() != "up" && oper.trim() != "unknown" {
                        continue;
                    }
                    let Some(if_mac) =
                        std::fs::read_to_string(format!("/sys/class/net/{ifname}/address"))
                            .ok()
                            .and_then(|s| parse_mac(&s))
                            .filter(|m| *m != [0u8; 6])
                    else {
                        continue;
                    };
                    let l2mtu = std::fs::read_to_string(format!("/sys/class/net/{ifname}/mtu"))
                        .ok()
                        .and_then(|s| s.trim().parse::<u16>().ok())
                        .unwrap_or(1500)
                        .max(1500);
                    let frame = encode_discovery_frame(
                        if_mac,
                        romon_id,
                        port_seq.wrapping_add(idx as u16),
                        l2mtu,
                        cost.min(u16::MAX as u32) as u16,
                    );
                    let _ = transmit_raw_frame(ifname, &frame);
                }
                port_seq = port_seq.wrapping_add(1);
            }
        })
        .ok();

    // 2. Live L2 0x88BF Discovery RX manager (spawns per-interface tcpdump listeners
    //    because `-i any` Linux cooked v2 rejects `vlan and ether proto 0x88bf`).
    std::thread::Builder::new()
        .name("openros-romon-rx-mgr".into())
        .spawn(move || {
            let mut active_ifaces: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            loop {
                let (enabled, snap_state) = {
                    let Ok(s) = state.lock() else {
                        std::thread::sleep(Duration::from_secs(2));
                        continue;
                    };
                    (s.enabled, s.clone())
                };
                if !enabled {
                    if let Ok(mut s) = state.lock()
                        && !s.peers.is_empty()
                    {
                        s.peers.clear();
                        write_romon_peers(&[]);
                    }
                    active_ifaces.clear();
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }

                if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
                    for e in entries.flatten() {
                        let Ok(ifname) = e.file_name().into_string() else {
                            continue;
                        };
                        if ifname == "lo" || active_ifaces.contains(&ifname) {
                            continue;
                        }
                        let (allowed, _) = snap_state.is_port_allowed(&ifname);
                        if !allowed {
                            continue;
                        }
                        let oper =
                            std::fs::read_to_string(format!("/sys/class/net/{ifname}/operstate"))
                                .unwrap_or_default();
                        if oper.trim() != "up" && oper.trim() != "unknown" {
                            continue;
                        }
                        active_ifaces.insert(ifname.clone());
                        let st_clone = Arc::clone(&state);
                        spawn_iface_romon_rx(ifname, st_clone);
                    }
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        })
        .ok();
}

fn spawn_iface_romon_rx(ifname: String, state: Arc<Mutex<RomonState>>) {
    std::thread::Builder::new()
        .name(format!("romon-rx-{ifname}"))
        .spawn(move || {
            loop {
                let enabled = state.lock().map(|s| s.enabled).unwrap_or(false);
                if !enabled {
                    return;
                }
                let rx_bin = romon_rx_bin();
                if !std::path::Path::new(&rx_bin).exists() {
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                }

                let child = Command::new(&rx_bin)
                    .arg(&ifname)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn();

                let Ok(mut child) = child else {
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                };
                let Some(mut stdout) = child.stdout.take() else {
                    let _ = child.kill();
                    let _ = child.wait();
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                };

                let mut len_hdr = [0u8; 2];
                let mut buf = vec![0u8; 2048];
                while stdout.read_exact(&mut len_hdr).is_ok() {
                    let incl_len = u16::from_be_bytes(len_hdr) as usize;
                    if incl_len == 0
                        || incl_len > buf.len()
                        || stdout.read_exact(&mut buf[..incl_len]).is_err()
                    {
                        break;
                    }

                    let still_enabled = state.lock().map(|s| s.enabled).unwrap_or(false);
                    if !still_enabled {
                        break;
                    }

                    if let Some((eth_src, payload)) = extract_romon_from_packet(1, &buf[..incl_len])
                    {
                        // Handle RoMON Ping Request (opcode=1) & Ping Reply (opcode=2) (`type=0x03`)
                        if let Some(ping) = decode_ping_payload(payload) {
                            let (own_id, has_secrets) = state
                                .lock()
                                .map(|s| (s.effective_id(), !s.secrets.is_empty()))
                                .unwrap_or(([0u8; 6], false));
                            // OR-68: Refuse plaintext RoMON pings when secrets are configured.
                            if has_secrets {
                                continue;
                            }
                            if ping.opcode == 1 && ping.dst_romon_id == own_id {
                                if let Some(if_mac) = std::fs::read_to_string(format!(
                                    "/sys/class/net/{ifname}/address"
                                ))
                                .ok()
                                .and_then(|s| parse_mac(&s))
                                .filter(|m| *m != [0u8; 6])
                                {
                                    let reply = encode_ping_frame(
                                        eth_src,
                                        if_mac,
                                        own_id,
                                        ping.src_romon_id,
                                        1,
                                        ping.session_id,
                                        2, // Echo Reply
                                        ping.seq,
                                        ping.pkt_size,
                                    );
                                    let _ = transmit_raw_frame(&ifname, &reply);
                                }
                            } else if ping.opcode == 2 && ping.dst_romon_id == own_id {
                                record_ping_reply(ping.session_id, ping.seq);
                            }
                            continue;
                        }
                        if let Some(frame) = decode_romon_payload(eth_src, payload) {
                            let now = now_epoch();
                            let mut reply_info: Option<([u8; 6], String, u32)> = None;
                            if let Ok(mut s) = state.lock() {
                                // OR-68: Enforce RoMON secrets symmetrically: reject encrypted
                                // frames when no secret is set, and reject plaintext frames when
                                // secrets ARE configured.
                                if frame.encrypted && s.secrets.is_empty() {
                                    continue;
                                }
                                if !frame.encrypted && !s.secrets.is_empty() {
                                    continue;
                                }
                                let own_id = s.effective_id();
                                if frame.originator_id != own_id && frame.originator_id != [0u8; 6]
                                {
                                    // OR-68: Cap RoMON peer table to 1024 entries (prune expired first).
                                    s.prune_expired(now);
                                    if s.peers.len() >= 1024
                                        && !s.peers.contains_key(&frame.originator_id)
                                    {
                                        continue;
                                    }
                                    let addr = format_mac(&frame.originator_id);
                                    let prev = s.peers.get(&frame.originator_id).cloned();
                                    // Filter out our own ID from path if echoed in type=0x02 reply
                                    let path_strs: Vec<String> = frame
                                        .path
                                        .iter()
                                        .filter(|id| **id != own_id)
                                        .map(format_mac)
                                        .collect();
                                    let hops = path_strs.len().max(1) as u32;
                                    let entry = RomonPeer {
                                        address: addr.clone(),
                                        next_hop_mac: format_mac(&eth_src),
                                        ifname: ifname.clone(),
                                        cost: frame.cost as u32,
                                        hops,
                                        path: if path_strs.is_empty() {
                                            vec![addr]
                                        } else {
                                            path_strs
                                        },
                                        l2mtu: frame.l2mtu as u32,
                                        identity: if !frame.identity.is_empty() {
                                            frame.identity.clone()
                                        } else {
                                            prev.as_ref()
                                                .map(|p| p.identity.clone())
                                                .unwrap_or_default()
                                        },
                                        version: if !frame.version.is_empty() {
                                            frame.version.clone()
                                        } else {
                                            prev.as_ref()
                                                .map(|p| p.version.clone())
                                                .filter(|v| !v.is_empty())
                                                .unwrap_or_else(|| "RouterOS".into())
                                        },
                                        board: if !frame.board.is_empty() {
                                            frame.board.clone()
                                        } else {
                                            prev.as_ref()
                                                .map(|p| p.board.clone())
                                                .unwrap_or_default()
                                        },
                                        uptime_secs: if frame.uptime_secs > 0 {
                                            frame.uptime_secs
                                        } else {
                                            prev.as_ref().map(|p| p.uptime_secs).unwrap_or(0)
                                        },
                                        active: true,
                                        encrypted: frame.encrypted,
                                        last_seen_epoch: now,
                                    };
                                    s.peers.insert(frame.originator_id, entry);
                                    // OR-68: Debounce peers JSON flush to at most once every 5s.
                                    static LAST_ROMON_FLUSH: std::sync::atomic::AtomicU64 =
                                        std::sync::atomic::AtomicU64::new(0);
                                    let prev_flush =
                                        LAST_ROMON_FLUSH.load(std::sync::atomic::Ordering::Relaxed);
                                    if now.saturating_sub(prev_flush) >= 5 {
                                        LAST_ROMON_FLUSH
                                            .store(now, std::sync::atomic::Ordering::Relaxed);
                                        let snapshot: Vec<RomonPeer> =
                                            s.peers.values().cloned().collect();
                                        write_romon_peers(&snapshot);
                                    }

                                    if frame.frame_type == 0x01 && !frame.encrypted {
                                        let (allowed, cost) = s.is_port_allowed(&ifname);
                                        if allowed {
                                            let ident = if s.identity.is_empty() {
                                                "OpenROS".into()
                                            } else {
                                                s.identity.clone()
                                            };
                                            reply_info = Some((own_id, ident, cost));
                                        }
                                    }
                                }
                            }
                            if let Some((own_id, ident, cost)) = reply_info
                                && std::path::Path::new(&romon_tx_bin()).exists()
                                && let Some(if_mac) = std::fs::read_to_string(format!(
                                    "/sys/class/net/{ifname}/address"
                                ))
                                .ok()
                                .and_then(|s| parse_mac(&s))
                                .filter(|m| *m != [0u8; 6])
                            {
                                let l2mtu =
                                    std::fs::read_to_string(format!("/sys/class/net/{ifname}/mtu"))
                                        .ok()
                                        .and_then(|s| s.trim().parse::<u16>().ok())
                                        .unwrap_or(1500)
                                        .max(1500);
                                let req_tlv = if payload.len() >= 84
                                    && payload[48] == 0x01
                                    && payload[49] == 0x22
                                {
                                    Some(&payload[48..84])
                                } else {
                                    None
                                };
                                let reply = encode_discovery_reply(
                                    eth_src,
                                    if_mac,
                                    frame.originator_id,
                                    own_id,
                                    req_tlv,
                                    1,
                                    l2mtu,
                                    cost.min(u16::MAX as u32) as u16,
                                    &ident,
                                    "OpenROS-Rust x86_64",
                                    read_uptime_secs(),
                                );
                                let _ = transmit_raw_frame(&ifname, &reply);
                            }
                        }
                    }
                }

                let _ = child.kill();
                let _ = child.wait();
                std::thread::sleep(Duration::from_secs(2));
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_real_routeros_7244_discovery_frame() {
        // Exact 84-byte RoMON payload captured from MikroTik RouterOS 7.24.4 (DC:2C:6E:C3:1B:A8)
        let eth_src = [0xDC, 0x2C, 0x6E, 0xC3, 0x1B, 0xA8];
        let full = encode_discovery_frame(eth_src, eth_src, 0x0008, 1596, 100);
        assert_eq!(&full[0..6], &ROMON_MULTICAST_MAC);
        assert_eq!(&full[12..14], &[0x88, 0xBF]);
        assert_eq!(&full[14..18], &[0x01, 0x00, 0x00, 0x62]);
        assert_eq!(&full[14 + 48..14 + 50], &[0x01, 0x22]);
        assert_eq!(&full[14 + 74..14 + 78], &[0x06, 0x3C, 0x00, 0x64]);

        let (src, payload) = extract_romon_from_packet(1, &full).expect("ethernet extract");
        assert_eq!(src, eth_src);
        let decoded = decode_romon_payload(src, payload).expect("decode romon");
        assert_eq!(decoded.originator_id, eth_src);
        assert_eq!(decoded.l2mtu, 1596);
        assert_eq!(decoded.cost, 100);
        assert_eq!(decoded.port_index, 8);
        assert!(!decoded.encrypted);
    }

    #[test]
    fn decode_vlan_tagged_encrypted_romon_frame() {
        // 802.1Q VLAN 10 + EtherType 0x88BF + type 0x05 sub 0x01
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&ROMON_MULTICAST_MAC);
        pkt.extend_from_slice(&[0xCC, 0x2D, 0xE0, 0x5C, 0xA7, 0x20]);
        pkt.extend_from_slice(&[0x81, 0x00, 0x00, 0x0A]);
        pkt.extend_from_slice(&[0x88, 0xBF]);
        pkt.extend_from_slice(&[0x05, 0x01, 0x00, 0x3A, 0, 0, 0, 0, 0, 0x23, 0x5C, 0xA5]);

        let (src, payload) = extract_romon_from_packet(1, &pkt).expect("vlan extract");
        let decoded = decode_romon_payload(src, payload).expect("decode encrypted");
        assert!(decoded.encrypted);
        assert_eq!(decoded.originator_id, [0xCC, 0x2D, 0xE0, 0x5C, 0xA7, 0x20]);
    }

    #[test]
    fn roundtrip_type02_discovery_reply_with_identity_version_board_uptime() {
        let dst_mac = [0xCC, 0x2D, 0xE0, 0x5C, 0xA7, 0x20];
        let src_mac = [0x02, 0x1D, 0xBE, 0xF9, 0xE1, 0x18];
        let dst_id = [0, 0, 0, 0, 0, 1];
        let src_id = [0, 0, 0, 0, 0, 3];
        let frame = encode_discovery_reply(
            dst_mac,
            src_mac,
            dst_id,
            src_id,
            None,
            1,
            1500,
            100,
            "OpenROS",
            "OpenROS-Rust x86_64",
            12345,
        );
        let (eth_src, pl) = extract_romon_from_packet(1, &frame).expect("extract 0x02");
        assert_eq!(eth_src, src_mac);
        let decoded = decode_romon_payload(eth_src, pl).expect("decode 0x02");
        assert_eq!(decoded.frame_type, 0x02);
        assert_eq!(decoded.originator_id, src_id);
        assert_eq!(decoded.identity, "OpenROS");
        assert_eq!(decoded.version, "7.3.0");
        assert_eq!(decoded.board, "OpenROS-Rust x86_64");
        assert_eq!(decoded.uptime_secs, 12345);
        assert_eq!(decoded.l2mtu, 1500);
        assert_eq!(decoded.cost, 100);
    }

    #[test]
    fn encodes_stream_record_length_prefix_and_bounds() {
        assert_eq!(encode_stream_record(&[]), None);
        assert_eq!(encode_stream_record(&[0u8; 13]), None);
        assert_eq!(encode_stream_record(&[0u8; 2049]), None);

        let min_frame = [0xAAu8; 14];
        let rec_min = encode_stream_record(&min_frame).expect("14-byte frame valid");
        assert_eq!(&rec_min[0..2], &14u16.to_be_bytes());
        assert_eq!(&rec_min[2..], &min_frame);

        let mac = [0x02, 0x1D, 0xBE, 0xF9, 0xE1, 0x18];
        let disc = encode_discovery_frame(mac, mac, 1, 1500, 100);
        let rec_disc = encode_stream_record(&disc).expect("98-byte discovery frame valid");
        assert_eq!(rec_disc.len(), 2 + 98);
        assert_eq!(&rec_disc[0..2], &[0x00, 0x62]);
        assert_eq!(&rec_disc[2..], &disc);

        let max_frame = vec![0x55u8; 2048];
        let rec_max = encode_stream_record(&max_frame).expect("2048-byte frame valid");
        assert_eq!(rec_max.len(), 2 + 2048);
        assert_eq!(&rec_max[0..2], &2048u16.to_be_bytes());
    }

    #[test]
    fn resolves_romon_bin_env_overrides_and_defaults() {
        assert_eq!(
            resolve_bin_path(None, DEFAULT_ROMON_TX_BIN),
            "/sbin/openros-romon-tx"
        );
        assert_eq!(
            resolve_bin_path(Some(""), DEFAULT_ROMON_TX_BIN),
            "/sbin/openros-romon-tx"
        );
        assert_eq!(
            resolve_bin_path(Some("   "), DEFAULT_ROMON_RX_BIN),
            "/sbin/openros-romon-rx"
        );
        assert_eq!(
            resolve_bin_path(Some("/tmp/custom-tx"), DEFAULT_ROMON_TX_BIN),
            "/tmp/custom-tx"
        );
        assert_eq!(
            resolve_bin_path(Some(" /tmp/custom-rx "), DEFAULT_ROMON_RX_BIN),
            "/tmp/custom-rx"
        );
    }

    #[cfg(unix)]
    struct TestTempDir(std::path::PathBuf);

    #[cfg(unix)]
    impl TestTempDir {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "openros-romon-test-{label}-{}-{n}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create test temp dir");
            Self(path)
        }

        fn write_executable(&self, name: &str, body: &str) -> std::path::PathBuf {
            let path = self.0.join(name);
            // Written by a child process: a test forking in parallel could inherit a descriptor
            // opened here for writing, and running the script then fails with "text file busy".
            let status = Command::new("sh")
                .args(["-c", "printf %s \"$2\" > \"$1\" && chmod 755 \"$1\"", "sh"])
                .arg(&path)
                .arg(body)
                .status()
                .expect("run sh to write mock script");
            assert!(status.success(), "write mock script");
            path
        }
    }

    #[cfg(unix)]
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn persistent_tx_pool_reuses_pipe_and_respawns_on_error() {
        let dir = TestTempDir::new("stream");
        let pid_log = dir.0.join("pids.log");
        let data_log = dir.0.join("frames.bin");
        // `dd` writes every read straight away. Some `cat` implementations (uutils) hold data back
        // until EOF, so the kill below would lose a frame the pool did deliver.
        let script = dir.write_executable(
            "mock-romon-tx.sh",
            &format!(
                "#!/bin/sh\nif [ \"$1\" != \"--stream\" ] || [ -z \"$2\" ]; then\n  exit 2\nfi\nprintf '%s:%s\\n' \"$$\" \"$2\" >> '{}'\nexec dd bs=4096 status=none >> '{}'\n",
                pid_log.display(),
                data_log.display(),
            ),
        );
        let script_str = script.to_str().expect("utf8 path");

        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let f1 = encode_discovery_frame(mac, mac, 1, 1500, 100);
        let f2 = encode_discovery_frame(mac, mac, 2, 1500, 100);
        let f3 = encode_discovery_frame(mac, mac, 3, 1500, 100);

        let mut pool = RomonTxPool::new();
        assert!(pool.transmit(script_str, "ether1", &f1));
        let pid1 = pool
            .active_stream_pid(script_str, "ether1")
            .expect("persistent stream active after frame 1");

        // Second frame must reuse the exact same persistent process (no fork+exec).
        assert!(pool.transmit(script_str, "ether1", &f2));
        let pid2 = pool
            .active_stream_pid(script_str, "ether1")
            .expect("persistent stream still active after frame 2");
        assert_eq!(pid1, pid2);

        // Wait until the helper has stored f1+f2 before simulating a sudden crash.
        let stored = [&f1, &f2].map(|f| encode_stream_record(f).unwrap().len());
        let stored = stored.iter().sum::<usize>() as u64;
        for _ in 0..400 {
            if std::fs::metadata(&data_log).is_ok_and(|m| m.len() >= stored) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        // Kill the active helper process to simulate a crash / broken pipe.
        let _ = Command::new("kill")
            .args(["-KILL", &pid1.to_string()])
            .status();
        std::thread::sleep(Duration::from_millis(25));

        // Next transmit must automatically respawn a fresh persistent process and succeed.
        assert!(pool.transmit(script_str, "ether1", &f3));
        let pid3 = pool
            .active_stream_pid(script_str, "ether1")
            .expect("persistent stream respawned after crash");
        assert_ne!(pid3, pid1);

        // Closing the pool sends EOF so the helper exits cleanly.
        pool.close_all();

        let pids_txt = std::fs::read_to_string(&pid_log).expect("read pid log");
        let pid_lines: Vec<&str> = pids_txt.lines().collect();
        assert_eq!(
            pid_lines.len(),
            2,
            "expected exactly 2 spawns (initial + 1 respawn), got: {pid_lines:?}"
        );
        assert!(pid_lines.iter().all(|l| l.ends_with(":ether1")));

        let captured = std::fs::read(&data_log).expect("read captured stream data");
        let mut expected = Vec::new();
        expected.extend_from_slice(&encode_stream_record(&f1).unwrap());
        expected.extend_from_slice(&encode_stream_record(&f2).unwrap());
        expected.extend_from_slice(&encode_stream_record(&f3).unwrap());
        assert_eq!(captured, expected);
    }

    #[cfg(unix)]
    #[test]
    fn persistent_tx_pool_falls_back_to_legacy_oneshot() {
        let dir = TestTempDir::new("legacy");
        let if_log = dir.0.join("ifaces.log");
        let data_log = dir.0.join("raw.bin");
        let script = dir.write_executable(
            "mock-legacy-romon-tx.sh",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"--stream\" ]; then\n  exit 3\nfi\nprintf '%s\\n' \"$1\" >> '{}'\nexec cat >> '{}'\n",
                if_log.display(),
                data_log.display(),
            ),
        );
        let script_str = script.to_str().expect("utf8 path");

        let mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let f1 = encode_discovery_frame(mac, mac, 1, 1500, 100);
        let f2 = encode_discovery_frame(mac, mac, 2, 1500, 100);

        let mut pool = RomonTxPool::new();
        assert!(pool.transmit(script_str, "ether2", &f1));
        assert_eq!(pool.active_stream_pid(script_str, "ether2"), None);
        assert!(pool.transmit(script_str, "ether2", &f2));
        assert_eq!(pool.active_stream_pid(script_str, "ether2"), None);

        let ifaces = std::fs::read_to_string(&if_log).expect("read iface log");
        assert_eq!(ifaces.lines().collect::<Vec<_>>(), vec!["ether2", "ether2"]);

        let captured = std::fs::read(&data_log).expect("read raw fallback data");
        let mut expected = Vec::new();
        expected.extend_from_slice(&f1);
        expected.extend_from_slice(&f2);
        assert_eq!(captured, expected);
    }

    #[test]
    fn romon_ifname_validation_rejects_flags_and_traversal() {
        assert!(validate_romon_ifname("ether1"));
        assert!(validate_romon_ifname("vlan.100"));
        assert!(validate_romon_ifname("br-lan_0"));
        assert!(!validate_romon_ifname(""));
        assert!(!validate_romon_ifname("--help"));
        assert!(!validate_romon_ifname("-i"));
        assert!(!validate_romon_ifname(".."));
        assert!(!validate_romon_ifname("eth..0"));
        assert!(!validate_romon_ifname("eth/0"));
        assert!(!validate_romon_ifname("waytoolonginterfacename"));

        let mut pool = RomonTxPool::new();
        assert!(!pool.transmit("/bin/true", "--help", &[0u8; 64]));
        assert!(!transmit_oneshot("/bin/true", "-bad", &[0u8; 64]));
    }
}
