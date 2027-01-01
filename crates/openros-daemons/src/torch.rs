//! Real-time interface traffic Torch engine (safe Rust PCAP stream parser + bidirectional flow aggregator).
//!
//! Captures live wire frames from any Linux interface (`ether*`, `bridge*`, `vlan*`, `l2tp-*`,
//! `pptp-*`, `ovpn-*`, `wg*`, etc.) via the FTLC-compiled static helper `/sbin/openros-torch-cap <iface> 128`
//! by default (automatically falling back to `tcpdump -i <iface> -U -n -s 128 -w -` if absent)
//! without any `unsafe` code, extracting Ethernet protocol, 802.1Q VLAN ID, DSCP, IPv4/IPv6
//! endpoints, TCP/UDP ports, exact wire-length Tx/Rx bitrates, and packet rates.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct TorchFilter {
    pub show_src_ip: bool,
    pub src_ipv4: Option<(Ipv4Addr, u32, bool)>, // (net, mask, invert)
    pub show_dst_ip: bool,
    pub dst_ipv4: Option<(Ipv4Addr, u32, bool)>,
    pub show_src_ip6: bool,
    pub src_ipv6: Option<(Ipv6Addr, u8, bool)>,
    pub show_dst_ip6: bool,
    pub dst_ipv6: Option<(Ipv6Addr, u8, bool)>,
    pub show_mac_proto: bool,
    pub mac_proto: Option<u16>, // None = all (3)
    pub show_ip_proto: bool,
    pub ip_proto: Option<u8>, // None = any (256)
    pub show_port: bool,
    pub port: Option<u16>, // None = any (0)
    pub show_vlan: bool,
    pub vlan: Option<u16>, // None = any (65535)
    pub show_dscp: bool,
    pub dscp: Option<u8>, // None = any (255)
}

impl TorchFilter {
    pub fn show_all() -> Self {
        Self {
            show_src_ip: true,
            show_dst_ip: true,
            show_src_ip6: true,
            show_dst_ip6: true,
            show_mac_proto: true,
            show_ip_proto: true,
            show_port: true,
            show_vlan: true,
            show_dscp: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub eth_proto: u16,
    pub vlan_id: Option<u16>,
    pub ip_proto: Option<u8>,
    pub dscp: Option<u8>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub wire_len: u32,
    pub is_tx: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    eth_proto: Option<u16>,
    ip_proto: Option<u8>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    vlan_id: Option<u16>,
    dscp: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct TorchFlowRow {
    pub id: u32,
    pub eth_proto: Option<u16>,
    pub ip_proto: Option<u8>,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub vlan_id: Option<u16>,
    pub dscp: Option<u8>,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub tx_pps: u32,
    pub rx_pps: u32,
}

#[derive(Debug, Clone, Default)]
pub struct TorchSnapshot {
    pub rows: Vec<TorchFlowRow>,
    pub total_tx_bps: u64,
    pub total_rx_bps: u64,
    pub total_tx_pps: u32,
    pub total_rx_pps: u32,
}

struct FlowEntry {
    id: u32,
    cur_tx_bytes: u64,
    cur_rx_bytes: u64,
    cur_tx_pkts: u32,
    cur_rx_pkts: u32,
    rate_tx_bps: u64,
    rate_rx_bps: u64,
    rate_tx_pps: u32,
    rate_rx_pps: u32,
    last_seen: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct IfaceIdentity {
    pub mac: Option<[u8; 6]>,
    pub ipv4s: Vec<Ipv4Addr>,
    pub ipv6s: Vec<Ipv6Addr>,
}

impl IfaceIdentity {
    pub fn from_sys(iface: &str) -> Self {
        let mut id = Self::default();
        if let Ok(raw) = std::fs::read_to_string(format!("/sys/class/net/{iface}/address")) {
            let parts: Vec<u8> = raw
                .trim()
                .split(':')
                .filter_map(|p| u8::from_str_radix(p, 16).ok())
                .collect();
            if parts.len() == 6 && parts.iter().any(|&b| b != 0) {
                id.mac = Some([parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]]);
            }
        }
        // Read local IPv4s/IPv6s assigned to this interface (useful for L3 tunnels like l2tp-*, ovpn-*, wg*)
        if let Ok(out) = Command::new("/sbin/ip")
            .args(["-o", "-4", "addr", "show", "dev", iface])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                if let Some(after) = line.split("inet ").nth(1)
                    && let Some(tok) = after.split_whitespace().next()
                {
                    let ip_s = tok.split('/').next().unwrap_or(tok);
                    if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                        id.ipv4s.push(ip);
                    }
                }
            }
        }
        if let Ok(out) = Command::new("/sbin/ip")
            .args(["-o", "-6", "addr", "show", "dev", iface])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                if let Some(after) = line.split("inet6 ").nth(1)
                    && let Some(tok) = after.split_whitespace().next()
                {
                    let ip_s = tok.split('/').next().unwrap_or(tok);
                    if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                        id.ipv6s.push(ip);
                    }
                }
            }
        }
        id
    }
}

/// Parse one captured packet frame given its PCAP `linktype` (DLT) and `wire_len`.
pub fn parse_pcap_frame(
    linktype: u32,
    frame: &[u8],
    wire_len: u32,
    iface_id: &IfaceIdentity,
) -> Option<ParsedPacket> {
    let mut eth_proto: u16;
    let mut off: usize;
    let mut is_tx: Option<bool> = None;

    match linktype {
        // DLT_EN10MB (Ethernet)
        1 => {
            if frame.len() < 14 {
                return None;
            }
            if let Some(local_mac) = iface_id.mac {
                is_tx = Some(frame[6..12] == local_mac);
            }
            eth_proto = u16::from_be_bytes([frame[12], frame[13]]);
            off = 14;
        }
        // DLT_LINUX_SLL (Linux cooked v1)
        113 => {
            if frame.len() < 16 {
                return None;
            }
            let pkttype = u16::from_be_bytes([frame[0], frame[1]]);
            is_tx = Some(pkttype == 4); // PACKET_OUTGOING
            eth_proto = u16::from_be_bytes([frame[14], frame[15]]);
            off = 16;
        }
        // DLT_LINUX_SLL2 (Linux cooked v2)
        276 => {
            if frame.len() < 20 {
                return None;
            }
            eth_proto = u16::from_be_bytes([frame[0], frame[1]]);
            is_tx = Some(frame[10] == 4); // PACKET_OUTGOING
            off = 20;
        }
        // DLT_RAW (12 or 101: raw IPv4/IPv6, e.g. tun / ovpn / wg / ppp)
        12 | 101 => {
            if frame.is_empty() {
                return None;
            }
            eth_proto = match frame[0] >> 4 {
                4 => 0x0800,
                6 => 0x86DD,
                _ => return None,
            };
            off = 0;
        }
        // DLT_PPP (9)
        9 => {
            if frame.len() < 2 {
                return None;
            }
            let (p, start) = if frame[0] == 0xFF && frame[1] == 0x03 && frame.len() >= 4 {
                (u16::from_be_bytes([frame[2], frame[3]]), 4)
            } else {
                (u16::from_be_bytes([frame[0], frame[1]]), 2)
            };
            eth_proto = match p {
                0x0021 => 0x0800,
                0x0057 => 0x86DD,
                _ => p,
            };
            off = start;
        }
        _ => return None,
    }

    // Peel 802.1Q / 802.1ad VLAN tags
    let mut vlan_id = None;
    while matches!(eth_proto, 0x8100 | 0x88A8) && off + 4 <= frame.len() {
        let tci = u16::from_be_bytes([frame[off], frame[off + 1]]);
        vlan_id = Some(tci & 0x0FFF);
        eth_proto = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
        off += 4;
    }

    let mut ip_proto = None;
    let mut dscp = None;
    let mut src_ip = None;
    let mut dst_ip = None;
    let mut src_port = None;
    let mut dst_port = None;

    match eth_proto {
        0x0800 if off + 20 <= frame.len() => {
            let ihl = ((frame[off] & 0x0F) as usize) * 4;
            if ihl >= 20 && off + ihl <= frame.len() {
                dscp = Some(frame[off + 1] >> 2);
                let proto = frame[off + 9];
                ip_proto = Some(proto);
                let sip = Ipv4Addr::new(
                    frame[off + 12],
                    frame[off + 13],
                    frame[off + 14],
                    frame[off + 15],
                );
                let dip = Ipv4Addr::new(
                    frame[off + 16],
                    frame[off + 17],
                    frame[off + 18],
                    frame[off + 19],
                );
                src_ip = Some(IpAddr::V4(sip));
                dst_ip = Some(IpAddr::V4(dip));
                if is_tx.is_none() {
                    is_tx = Some(iface_id.ipv4s.contains(&sip));
                }
                let l4 = off + ihl;
                if matches!(proto, 6 | 17 | 132) && l4 + 4 <= frame.len() {
                    src_port = Some(u16::from_be_bytes([frame[l4], frame[l4 + 1]]));
                    dst_port = Some(u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]));
                }
            }
        }
        0x86DD if off + 40 <= frame.len() => {
            let tc = ((frame[off] & 0x0F) << 4) | (frame[off + 1] >> 4);
            dscp = Some(tc >> 2);
            let proto = frame[off + 6];
            ip_proto = Some(proto);
            let mut sb = [0u8; 16];
            let mut db = [0u8; 16];
            sb.copy_from_slice(&frame[off + 8..off + 24]);
            db.copy_from_slice(&frame[off + 24..off + 40]);
            let sip = Ipv6Addr::from(sb);
            let dip = Ipv6Addr::from(db);
            src_ip = Some(IpAddr::V6(sip));
            dst_ip = Some(IpAddr::V6(dip));
            if is_tx.is_none() {
                is_tx = Some(iface_id.ipv6s.contains(&sip));
            }
            let l4 = off + 40;
            if matches!(proto, 6 | 17 | 132) && l4 + 4 <= frame.len() {
                src_port = Some(u16::from_be_bytes([frame[l4], frame[l4 + 1]]));
                dst_port = Some(u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]));
            }
        }
        0x0806 if off + 28 <= frame.len() => {
            // ARP: sender IP at +14..+18, target IP at +24..+28
            let sip = Ipv4Addr::new(
                frame[off + 14],
                frame[off + 15],
                frame[off + 16],
                frame[off + 17],
            );
            let dip = Ipv4Addr::new(
                frame[off + 24],
                frame[off + 25],
                frame[off + 26],
                frame[off + 27],
            );
            src_ip = Some(IpAddr::V4(sip));
            dst_ip = Some(IpAddr::V4(dip));
        }
        _ => {}
    }

    Some(ParsedPacket {
        eth_proto,
        vlan_id,
        ip_proto,
        dscp,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        wire_len,
        is_tx: is_tx.unwrap_or(false),
    })
}

fn ipv4_matches(ip: Ipv4Addr, net: Ipv4Addr, mask: u32, invert: bool) -> bool {
    let m = (u32::from(ip) & mask) == (u32::from(net) & mask);
    if invert { !m } else { m }
}

fn ipv6_matches(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8, invert: bool) -> bool {
    let mask = if prefix == 0 {
        0u128
    } else if prefix >= 128 {
        u128::MAX
    } else {
        !0u128 << (128 - prefix)
    };
    let m = (u128::from(ip) & mask) == (u128::from(net) & mask);
    if invert { !m } else { m }
}

fn packet_matches_filter(pkt: &ParsedPacket, f: &TorchFilter) -> bool {
    if let Some(mp) = f.mac_proto
        && pkt.eth_proto != mp
    {
        return false;
    }
    if let Some(ip) = f.ip_proto
        && pkt.ip_proto != Some(ip)
    {
        return false;
    }
    if let Some(p) = f.port
        && pkt.src_port != Some(p)
        && pkt.dst_port != Some(p)
    {
        return false;
    }
    if let Some(v) = f.vlan
        && pkt.vlan_id != Some(v)
    {
        return false;
    }
    if let Some(d) = f.dscp
        && pkt.dscp != Some(d)
    {
        return false;
    }
    if let Some((net, mask, inv)) = f.src_ipv4 {
        match pkt.src_ip {
            Some(IpAddr::V4(ip)) if ipv4_matches(ip, net, mask, inv) => {}
            _ => return false,
        }
    }
    if let Some((net, mask, inv)) = f.dst_ipv4 {
        match pkt.dst_ip {
            Some(IpAddr::V4(ip)) if ipv4_matches(ip, net, mask, inv) => {}
            _ => return false,
        }
    }
    if let Some((net, pfx, inv)) = f.src_ipv6 {
        match pkt.src_ip {
            Some(IpAddr::V6(ip)) if ipv6_matches(ip, net, pfx, inv) => {}
            _ => return false,
        }
    }
    if let Some((net, pfx, inv)) = f.dst_ipv6 {
        match pkt.dst_ip {
            Some(IpAddr::V6(ip)) if ipv6_matches(ip, net, pfx, inv) => {}
            _ => return false,
        }
    }
    true
}

/// Maximum concurrent tracked flows in [`TorchAggregator`] to prevent OOM on low-RAM routers.
pub const MAX_TORCH_FLOWS: usize = 4_096;

pub struct TorchAggregator {
    filter: TorchFilter,
    timeout: Duration,
    next_id: u32,
    flows: BTreeMap<FlowKey, FlowEntry>,
    last_tick: Instant,
}

impl TorchAggregator {
    pub fn new(filter: TorchFilter, timeout: Duration) -> Self {
        Self {
            filter,
            timeout,
            next_id: 1,
            flows: BTreeMap::new(),
            last_tick: Instant::now(),
        }
    }

    pub fn ingest(&mut self, pkt: &ParsedPacket, now: Instant) {
        if !packet_matches_filter(pkt, &self.filter) {
            return;
        }
        let show_s = match pkt.src_ip {
            Some(IpAddr::V4(_)) => self.filter.show_src_ip,
            Some(IpAddr::V6(_)) => self.filter.show_src_ip6,
            None => false,
        };
        let show_d = match pkt.dst_ip {
            Some(IpAddr::V4(_)) => self.filter.show_dst_ip,
            Some(IpAddr::V6(_)) => self.filter.show_dst_ip6,
            None => false,
        };
        let fwd_key = FlowKey {
            eth_proto: self.filter.show_mac_proto.then_some(pkt.eth_proto),
            ip_proto: if self.filter.show_ip_proto {
                pkt.ip_proto
            } else {
                None
            },
            src_ip: if show_s { pkt.src_ip } else { None },
            src_port: if self.filter.show_port {
                pkt.src_port
            } else {
                None
            },
            dst_ip: if show_d { pkt.dst_ip } else { None },
            dst_port: if self.filter.show_port {
                pkt.dst_port
            } else {
                None
            },
            vlan_id: if self.filter.show_vlan {
                pkt.vlan_id
            } else {
                None
            },
            dscp: if self.filter.show_dscp {
                pkt.dscp
            } else {
                None
            },
        };
        let rev_key = FlowKey {
            eth_proto: fwd_key.eth_proto,
            ip_proto: fwd_key.ip_proto,
            src_ip: fwd_key.dst_ip,
            src_port: fwd_key.dst_port,
            dst_ip: fwd_key.src_ip,
            dst_port: fwd_key.src_port,
            vlan_id: fwd_key.vlan_id,
            dscp: fwd_key.dscp,
        };

        // Fold bidirectional conversations into one row (matching RouterOS Torch):
        // If the reverse flow already exists, credit it; otherwise use fwd_key.
        let use_key = if self.flows.contains_key(&fwd_key) {
            fwd_key
        } else if self.flows.contains_key(&rev_key) {
            rev_key
        } else {
            fwd_key
        };

        if !self.flows.contains_key(&use_key) && self.flows.len() >= MAX_TORCH_FLOWS {
            // Evict expired flows first; if still full, evict the stalest flow to bound RAM.
            self.flows
                .retain(|_, e| now.duration_since(e.last_seen) <= self.timeout);
            if self.flows.len() >= MAX_TORCH_FLOWS
                && let Some(oldest_key) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, e)| e.last_seen)
                    .map(|(k, _)| k.clone())
            {
                self.flows.remove(&oldest_key);
            }
        }

        let entry = self.flows.entry(use_key).or_insert_with(|| {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1).max(1);
            FlowEntry {
                id,
                cur_tx_bytes: 0,
                cur_rx_bytes: 0,
                cur_tx_pkts: 0,
                cur_rx_pkts: 0,
                rate_tx_bps: 0,
                rate_rx_bps: 0,
                rate_tx_pps: 0,
                rate_rx_pps: 0,
                last_seen: now,
            }
        });
        entry.last_seen = now;
        if pkt.is_tx {
            entry.cur_tx_bytes = entry.cur_tx_bytes.saturating_add(u64::from(pkt.wire_len));
            entry.cur_tx_pkts = entry.cur_tx_pkts.saturating_add(1);
        } else {
            entry.cur_rx_bytes = entry.cur_rx_bytes.saturating_add(u64::from(pkt.wire_len));
            entry.cur_rx_pkts = entry.cur_rx_pkts.saturating_add(1);
        }
    }

    /// Roll the rate bucket, expire stale flows past `timeout`, and return the live snapshot.
    pub fn snapshot(&mut self, now: Instant) -> TorchSnapshot {
        let elapsed = now.duration_since(self.last_tick).as_secs_f64();
        let roll = elapsed >= 0.45;
        let denom = elapsed.max(0.5);
        if roll {
            self.last_tick = now;
        }
        self.flows
            .retain(|_, e| now.duration_since(e.last_seen) <= self.timeout);

        let mut rows = Vec::with_capacity(self.flows.len());
        let mut total_tx_bps = 0u64;
        let mut total_rx_bps = 0u64;
        let mut total_tx_pps = 0u32;
        let mut total_rx_pps = 0u32;

        for (k, e) in &mut self.flows {
            if roll {
                e.rate_tx_bps = ((e.cur_tx_bytes as f64) * 8.0 / denom).round() as u64;
                e.rate_rx_bps = ((e.cur_rx_bytes as f64) * 8.0 / denom).round() as u64;
                e.rate_tx_pps = ((e.cur_tx_pkts as f64) / denom).round() as u32;
                e.rate_rx_pps = ((e.cur_rx_pkts as f64) / denom).round() as u32;
                e.cur_tx_bytes = 0;
                e.cur_rx_bytes = 0;
                e.cur_tx_pkts = 0;
                e.cur_rx_pkts = 0;
            }
            let (tx_bps, rx_bps, tx_pps, rx_pps) = if !roll
                && e.rate_tx_bps == 0
                && e.rate_rx_bps == 0
                && (e.cur_tx_bytes > 0 || e.cur_rx_bytes > 0)
            {
                let preview_denom = elapsed.max(0.25);
                (
                    ((e.cur_tx_bytes as f64) * 8.0 / preview_denom).round() as u64,
                    ((e.cur_rx_bytes as f64) * 8.0 / preview_denom).round() as u64,
                    ((e.cur_tx_pkts as f64) / preview_denom)
                        .round()
                        .max(if e.cur_tx_pkts > 0 { 1.0 } else { 0.0 }) as u32,
                    ((e.cur_rx_pkts as f64) / preview_denom)
                        .round()
                        .max(if e.cur_rx_pkts > 0 { 1.0 } else { 0.0 }) as u32,
                )
            } else {
                (e.rate_tx_bps, e.rate_rx_bps, e.rate_tx_pps, e.rate_rx_pps)
            };
            total_tx_bps = total_tx_bps.saturating_add(tx_bps);
            total_rx_bps = total_rx_bps.saturating_add(rx_bps);
            total_tx_pps = total_tx_pps.saturating_add(tx_pps);
            total_rx_pps = total_rx_pps.saturating_add(rx_pps);
            rows.push(TorchFlowRow {
                id: e.id,
                eth_proto: k.eth_proto,
                ip_proto: k.ip_proto,
                src_ip: k.src_ip,
                src_port: k.src_port,
                dst_ip: k.dst_ip,
                dst_port: k.dst_port,
                vlan_id: k.vlan_id,
                dscp: k.dscp,
                tx_bps,
                rx_bps,
                tx_pps,
                rx_pps,
            });
        }
        // Sort busiest flows first (cap at 256 rows to keep WinBox responsive)
        rows.sort_by_key(|a| std::cmp::Reverse(a.tx_bps + a.rx_bps));
        rows.truncate(256);

        TorchSnapshot {
            rows,
            total_tx_bps,
            total_rx_bps,
            total_tx_pps,
            total_rx_pps,
        }
    }
}

const DEFAULT_TORCH_CAP_PATHS: &[&str] =
    &["/sbin/openros-torch-cap", "/usr/sbin/openros-torch-cap"];
const DEFAULT_TCPDUMP_PATHS: &[&str] = &["/usr/bin/tcpdump", "/usr/sbin/tcpdump"];

/// Selected live packet capture backend for Torch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorchCaptureBackend {
    /// FTLC-compiled static `AF_PACKET` helper (`<bin> <iface> 128`).
    OpenrosTorchCap(String),
    /// Fallback `tcpdump` binary (`<bin> -Z root --immediate-mode -i <iface> -U -n -s 128 -w -`).
    Tcpdump(String),
}

impl TorchCaptureBackend {
    pub fn program(&self) -> &str {
        match self {
            Self::OpenrosTorchCap(p) | Self::Tcpdump(p) => p,
        }
    }

    pub fn build_command(&self, interface: &str) -> Command {
        match self {
            Self::OpenrosTorchCap(bin) => {
                let mut cmd = Command::new(bin);
                cmd.args([interface, "128"]);
                cmd
            }
            Self::Tcpdump(bin) => {
                let mut cmd = Command::new(bin);
                cmd.args([
                    "-Z",
                    "root",
                    "--immediate-mode",
                    "-i",
                    interface,
                    "-U",
                    "-n",
                    "-s",
                    "128",
                    "-w",
                    "-",
                ]);
                cmd
            }
        }
    }
}

fn resolve_tcpdump_backend_with<F>(
    tcpdump_paths: &[&str],
    mut path_exists: F,
) -> TorchCaptureBackend
where
    F: FnMut(&str) -> bool,
{
    for &path in tcpdump_paths {
        if path_exists(path) {
            return TorchCaptureBackend::Tcpdump(path.to_string());
        }
    }
    TorchCaptureBackend::Tcpdump("tcpdump".to_string())
}

fn resolve_capture_backend_with<F>(
    env_override: Option<&str>,
    torch_cap_paths: &[&str],
    tcpdump_paths: &[&str],
    mut path_exists: F,
) -> TorchCaptureBackend
where
    F: FnMut(&str) -> bool,
{
    if let Some(custom) = env_override.map(str::trim).filter(|s| !s.is_empty())
        && path_exists(custom)
    {
        return TorchCaptureBackend::OpenrosTorchCap(custom.to_string());
    }
    for &path in torch_cap_paths {
        if path_exists(path) {
            return TorchCaptureBackend::OpenrosTorchCap(path.to_string());
        }
    }
    resolve_tcpdump_backend_with(tcpdump_paths, path_exists)
}

/// Choose the active Torch capture backend:
/// 1. `OPENROS_TORCH_CAP_BIN` env var (if set and existing)
/// 2. `/sbin/openros-torch-cap` or `/usr/sbin/openros-torch-cap`
/// 3. Fallback to `/usr/bin/tcpdump`, `/usr/sbin/tcpdump`, or `tcpdump` on `PATH`
pub fn select_capture_backend() -> TorchCaptureBackend {
    let env_override = std::env::var("OPENROS_TORCH_CAP_BIN").ok();
    resolve_capture_backend_with(
        env_override.as_deref(),
        DEFAULT_TORCH_CAP_PATHS,
        DEFAULT_TCPDUMP_PATHS,
        |p| std::path::Path::new(p).exists(),
    )
}

/// Live background Torch capture session (auto-kills child capture helper when stopped or dropped).
pub struct LiveTorchHandle {
    stop_flag: Arc<AtomicBool>,
    child_pid: Arc<Mutex<Option<u32>>>,
    aggregator: Arc<Mutex<TorchAggregator>>,
    error: Arc<Mutex<Option<String>>>,
}

impl LiveTorchHandle {
    pub fn start(
        interface: String,
        filter: TorchFilter,
        timeout: Duration,
    ) -> Result<Self, String> {
        if interface.is_empty()
            || interface.len() > 32
            || interface.starts_with('-')
            || interface == "."
            || interface == ".."
            || interface.contains("..")
            || !interface
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(format!("invalid Torch interface '{interface}'"));
        }

        let primary = select_capture_backend();
        let spawn_backend = |backend: &TorchCaptureBackend| {
            backend
                .build_command(&interface)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
        };

        let (mut child, active_backend) = match spawn_backend(&primary) {
            Ok(child) => (child, primary),
            Err(primary_err) => {
                if matches!(primary, TorchCaptureBackend::OpenrosTorchCap(_)) {
                    let fallback = resolve_tcpdump_backend_with(DEFAULT_TCPDUMP_PATHS, |p| {
                        std::path::Path::new(p).exists()
                    });
                    match spawn_backend(&fallback) {
                        Ok(child) => (child, fallback),
                        Err(fallback_err) => {
                            return Err(format!(
                                "failed to start {} ({primary_err}) or fallback {} ({fallback_err}) on '{interface}'",
                                primary.program(),
                                fallback.program(),
                            ));
                        }
                    }
                } else {
                    return Err(format!(
                        "failed to start {} on '{interface}': {primary_err}",
                        primary.program(),
                    ));
                }
            }
        };

        let pid = child.id();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("{} stdout unavailable", active_backend.program()))?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let child_pid = Arc::new(Mutex::new(Some(pid)));
        let aggregator = Arc::new(Mutex::new(TorchAggregator::new(filter, timeout)));
        let error = Arc::new(Mutex::new(None));

        let stop_bg = Arc::clone(&stop_flag);
        let pid_bg = Arc::clone(&child_pid);
        let agg_bg = Arc::clone(&aggregator);
        let err_bg = Arc::clone(&error);
        let iface_id = IfaceIdentity::from_sys(&interface);

        std::thread::spawn(move || {
            let res = read_pcap_stream(stdout, &stop_bg, &agg_bg, &iface_id);
            if let Err(e) = res
                && !stop_bg.load(Ordering::Relaxed)
                && let Ok(mut eg) = err_bg.lock()
            {
                *eg = Some(e);
            }
            let _ = child.kill();
            let _ = child.wait();
            if let Ok(mut pg) = pid_bg.lock() {
                *pg = None;
            }
        });

        Ok(Self {
            stop_flag,
            child_pid,
            aggregator,
            error,
        })
    }

    pub fn poll(&self) -> Result<TorchSnapshot, String> {
        if let Ok(eg) = self.error.lock()
            && let Some(ref e) = *eg
        {
            return Err(e.clone());
        }
        let mut agg = self.aggregator.lock().expect("torch mutex poisoned");
        Ok(agg.snapshot(Instant::now()))
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Ok(mut pg) = self.child_pid.lock()
            && let Some(pid) = pg.take()
        {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status();
        }
    }
}

impl Drop for LiveTorchHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut off = 0;
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => off += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_pcap_stream<R: Read>(
    mut reader: R,
    stop: &AtomicBool,
    agg: &Arc<Mutex<TorchAggregator>>,
    iface_id: &IfaceIdentity,
) -> Result<(), String> {
    let mut ghdr = [0u8; 24];
    if !read_exact_or_eof(&mut reader, &mut ghdr).map_err(|e| format!("pcap read error: {e}"))? {
        return Ok(());
    }
    let magic = u32::from_le_bytes([ghdr[0], ghdr[1], ghdr[2], ghdr[3]]);
    let little_endian = match magic {
        0xA1B2_C3D4 | 0xA1B2_3C4D => true,
        0xD4C3_B2A1 | 0x4D3C_B2A1 => false,
        _ => return Err(format!("unrecognized pcap magic 0x{magic:08X}")),
    };
    let read_u32 = |b: &[u8]| -> u32 {
        if little_endian {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let linktype = read_u32(&ghdr[20..24]);

    let mut phdr = [0u8; 16];
    let mut pkt_buf = vec![0u8; 256];
    while !stop.load(Ordering::Relaxed) {
        match read_exact_or_eof(&mut reader, &mut phdr) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => return Err(format!("pcap header error: {e}")),
        }
        let incl_len = read_u32(&phdr[8..12]) as usize;
        let orig_len = read_u32(&phdr[12..16]);
        if incl_len > 65_536 {
            return Err(format!("invalid pcap frame length {incl_len}"));
        }
        if pkt_buf.len() < incl_len {
            pkt_buf.resize(incl_len, 0);
        }
        match read_exact_or_eof(&mut reader, &mut pkt_buf[..incl_len]) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => return Err(format!("pcap frame error: {e}")),
        }
        if let Some(parsed) = parse_pcap_frame(linktype, &pkt_buf[..incl_len], orig_len, iface_id)
            && let Ok(mut g) = agg.lock()
        {
            g.ingest(&parsed, Instant::now());
        }
    }
    Ok(())
}

/// Convenience one-shot capture for CLI `/tool torch` (captures live packets for `duration`).
pub fn sample_interface_torch(
    interface: &str,
    filter: TorchFilter,
    duration: Duration,
) -> Result<TorchSnapshot, String> {
    let handle = LiveTorchHandle::start(
        interface.to_string(),
        filter,
        duration + Duration::from_secs(2),
    )?;
    std::thread::sleep(duration.clamp(Duration::from_millis(600), Duration::from_secs(10)));
    let snap = handle.poll()?;
    handle.stop();
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vlan_tagged_ipv4_tcp_and_folds_bidirectional_flow() {
        let local_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let peer_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let id = IfaceIdentity {
            mac: Some(local_mac),
            ipv4s: vec![Ipv4Addr::new(192, 168, 200, 5)],
            ipv6s: vec![],
        };

        // Outgoing (Tx) 802.1Q VLAN 202 IPv4 TCP packet: 192.168.200.5:8291 -> 172.16.27.1:51602, DSCP=46 (EF, TOS=184)
        let mut tx_frame = Vec::new();
        tx_frame.extend_from_slice(&peer_mac);
        tx_frame.extend_from_slice(&local_mac);
        tx_frame.extend_from_slice(&[0x81, 0x00, 0x00, 202]); // VLAN 202
        tx_frame.extend_from_slice(&[0x08, 0x00]); // IPv4
        // 20-byte IPv4 header
        tx_frame.extend_from_slice(&[
            0x45,
            46 << 2,
            0x00,
            0x34,
            0,
            1,
            0,
            0,
            64,
            6,
            0,
            0,
            192,
            168,
            200,
            5,
            172,
            16,
            27,
            1,
        ]);
        // TCP ports: 8291 -> 51602
        tx_frame.extend_from_slice(&8291u16.to_be_bytes());
        tx_frame.extend_from_slice(&51602u16.to_be_bytes());

        // Incoming (Rx) reply: 172.16.27.1:51602 -> 192.168.200.5:8291
        let mut rx_frame = Vec::new();
        rx_frame.extend_from_slice(&local_mac);
        rx_frame.extend_from_slice(&peer_mac);
        rx_frame.extend_from_slice(&[0x81, 0x00, 0x00, 202]);
        rx_frame.extend_from_slice(&[0x08, 0x00]);
        rx_frame.extend_from_slice(&[
            0x45,
            46 << 2,
            0x00,
            0x34,
            0,
            2,
            0,
            0,
            64,
            6,
            0,
            0,
            172,
            16,
            27,
            1,
            192,
            168,
            200,
            5,
        ]);
        rx_frame.extend_from_slice(&51602u16.to_be_bytes());
        rx_frame.extend_from_slice(&8291u16.to_be_bytes());

        let p_tx = parse_pcap_frame(1, &tx_frame, 1000, &id).unwrap();
        assert!(p_tx.is_tx);
        assert_eq!(p_tx.eth_proto, 0x0800);
        assert_eq!(p_tx.vlan_id, Some(202));
        assert_eq!(p_tx.dscp, Some(46));
        assert_eq!(p_tx.ip_proto, Some(6));
        assert_eq!(p_tx.src_port, Some(8291));
        assert_eq!(p_tx.dst_port, Some(51602));

        let p_rx = parse_pcap_frame(1, &rx_frame, 500, &id).unwrap();
        assert!(!p_rx.is_tx);

        let mut agg = TorchAggregator::new(TorchFilter::show_all(), Duration::from_secs(3));
        let t0 = Instant::now();
        agg.ingest(&p_tx, t0);
        agg.ingest(&p_rx, t0);
        let snap = agg.snapshot(t0 + Duration::from_secs(1));
        assert_eq!(
            snap.rows.len(),
            1,
            "bidirectional packets must fold into 1 row"
        );
        assert_eq!(snap.rows[0].tx_bps, 8000);
        assert_eq!(snap.rows[0].rx_bps, 4000);
        assert_eq!(snap.rows[0].tx_pps, 1);
        assert_eq!(snap.rows[0].rx_pps, 1);
        assert_eq!(snap.total_tx_bps, 8000);
        assert_eq!(snap.total_rx_bps, 4000);
    }

    #[test]
    fn selects_openros_torch_cap_over_tcpdump_and_falls_back_when_absent() {
        // 1. When both openros-torch-cap and tcpdump exist, openros-torch-cap wins.
        let b = resolve_capture_backend_with(
            None,
            DEFAULT_TORCH_CAP_PATHS,
            DEFAULT_TCPDUMP_PATHS,
            |p| matches!(p, "/sbin/openros-torch-cap" | "/usr/bin/tcpdump"),
        );
        assert_eq!(
            b,
            TorchCaptureBackend::OpenrosTorchCap("/sbin/openros-torch-cap".to_string())
        );
        let cmd = b.build_command("ether1");
        assert_eq!(cmd.get_program(), "/sbin/openros-torch-cap");
        let args: Vec<&str> = cmd
            .get_args()
            .map(|a| a.to_str().expect("utf8 arg"))
            .collect();
        assert_eq!(args, vec!["ether1", "128"]);

        // 2. /usr/sbin/openros-torch-cap is also preferred over tcpdump.
        let b = resolve_capture_backend_with(
            None,
            DEFAULT_TORCH_CAP_PATHS,
            DEFAULT_TCPDUMP_PATHS,
            |p| matches!(p, "/usr/sbin/openros-torch-cap" | "/usr/bin/tcpdump"),
        );
        assert_eq!(
            b,
            TorchCaptureBackend::OpenrosTorchCap("/usr/sbin/openros-torch-cap".to_string())
        );

        // 3. OPENROS_TORCH_CAP_BIN env override takes priority over default paths.
        let b = resolve_capture_backend_with(
            Some("/custom/bin/openros-torch-cap"),
            DEFAULT_TORCH_CAP_PATHS,
            DEFAULT_TCPDUMP_PATHS,
            |p| {
                matches!(
                    p,
                    "/custom/bin/openros-torch-cap"
                        | "/sbin/openros-torch-cap"
                        | "/usr/bin/tcpdump"
                )
            },
        );
        assert_eq!(
            b,
            TorchCaptureBackend::OpenrosTorchCap("/custom/bin/openros-torch-cap".to_string())
        );

        // 4. Non-existent OPENROS_TORCH_CAP_BIN falls through to installed defaults / tcpdump.
        let b = resolve_capture_backend_with(
            Some("/does/not/exist"),
            DEFAULT_TORCH_CAP_PATHS,
            DEFAULT_TCPDUMP_PATHS,
            |p| p == "/usr/bin/tcpdump",
        );
        assert_eq!(
            b,
            TorchCaptureBackend::Tcpdump("/usr/bin/tcpdump".to_string())
        );
        let td_cmd = b.build_command("bridge1");
        assert_eq!(td_cmd.get_program(), "/usr/bin/tcpdump");
        let td_args: Vec<&str> = td_cmd
            .get_args()
            .map(|a| a.to_str().expect("utf8 arg"))
            .collect();
        assert_eq!(
            td_args,
            vec![
                "-Z",
                "root",
                "--immediate-mode",
                "-i",
                "bridge1",
                "-U",
                "-n",
                "-s",
                "128",
                "-w",
                "-"
            ]
        );

        // 5. Fallback to /usr/sbin/tcpdump when /usr/bin/tcpdump is absent.
        let b = resolve_capture_backend_with(
            None,
            DEFAULT_TORCH_CAP_PATHS,
            DEFAULT_TCPDUMP_PATHS,
            |p| p == "/usr/sbin/tcpdump",
        );
        assert_eq!(
            b,
            TorchCaptureBackend::Tcpdump("/usr/sbin/tcpdump".to_string())
        );

        // 6. Fallback to bare `tcpdump` on PATH when no known path exists.
        let b = resolve_capture_backend_with(
            None,
            DEFAULT_TORCH_CAP_PATHS,
            DEFAULT_TCPDUMP_PATHS,
            |_| false,
        );
        assert_eq!(b, TorchCaptureBackend::Tcpdump("tcpdump".to_string()));
    }

    #[test]
    fn parses_openros_torch_cap_pcap_stream_end_to_end() {
        let local_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let peer_mac = [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB];
        let id = IfaceIdentity {
            mac: Some(local_mac),
            ipv4s: vec![Ipv4Addr::new(10, 0, 0, 1)],
            ipv6s: vec![],
        };

        // Little-endian PCAP global header matching openros-torch-cap (magic 0xa1b2c3d4, v2.4, snaplen 128, DLT_EN10MB=1)
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes()); // magic
        pcap.extend_from_slice(&2u16.to_le_bytes()); // version_major
        pcap.extend_from_slice(&4u16.to_le_bytes()); // version_minor
        pcap.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        pcap.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        pcap.extend_from_slice(&128u32.to_le_bytes()); // snaplen
        pcap.extend_from_slice(&1u32.to_le_bytes()); // network (DLT_EN10MB)

        let push_pkt =
            |out: &mut Vec<u8>, ts_sec: u32, ts_usec: u32, orig_len: u32, frame: &[u8]| {
                out.extend_from_slice(&ts_sec.to_le_bytes());
                out.extend_from_slice(&ts_usec.to_le_bytes());
                out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
                out.extend_from_slice(&orig_len.to_le_bytes());
                out.extend_from_slice(frame);
            };

        // Frame 1 (TX): 10.0.0.1:443 -> 10.0.0.2:50000 (TCP, DSCP 10, orig_len 1500 truncated to 54)
        let mut f_tx = Vec::new();
        f_tx.extend_from_slice(&peer_mac);
        f_tx.extend_from_slice(&local_mac);
        f_tx.extend_from_slice(&[0x08, 0x00]); // IPv4
        f_tx.extend_from_slice(&[
            0x45,
            10 << 2,
            0x05,
            0xDC,
            0,
            1,
            0,
            0,
            64,
            6,
            0,
            0,
            10,
            0,
            0,
            1,
            10,
            0,
            0,
            2,
        ]);
        f_tx.extend_from_slice(&443u16.to_be_bytes());
        f_tx.extend_from_slice(&50000u16.to_be_bytes());
        f_tx.extend_from_slice(&[0u8; 16]); // rest of TCP header

        // Frame 2 (RX): 10.0.0.2:50000 -> 10.0.0.1:443 (TCP, DSCP 10, orig_len 60)
        let mut f_rx = Vec::new();
        f_rx.extend_from_slice(&local_mac);
        f_rx.extend_from_slice(&peer_mac);
        f_rx.extend_from_slice(&[0x08, 0x00]);
        f_rx.extend_from_slice(&[
            0x45,
            10 << 2,
            0x00,
            0x2E,
            0,
            2,
            0,
            0,
            64,
            6,
            0,
            0,
            10,
            0,
            0,
            2,
            10,
            0,
            0,
            1,
        ]);
        f_rx.extend_from_slice(&50000u16.to_be_bytes());
        f_rx.extend_from_slice(&443u16.to_be_bytes());
        f_rx.extend_from_slice(&[0u8; 16]);

        push_pkt(&mut pcap, 1_700_000_000, 1000, 1500, &f_tx);
        push_pkt(&mut pcap, 1_700_000_000, 2000, 60, &f_rx);

        let stop = AtomicBool::new(false);
        let agg = Arc::new(Mutex::new(TorchAggregator::new(
            TorchFilter::show_all(),
            Duration::from_secs(5),
        )));
        read_pcap_stream(std::io::Cursor::new(pcap), &stop, &agg, &id)
            .expect("read_pcap_stream must parse openros-torch-cap PCAP stream");

        let snap = {
            let mut g = agg.lock().expect("lock aggregator");
            let now = Instant::now() + Duration::from_secs(1);
            g.snapshot(now)
        };
        assert_eq!(snap.rows.len(), 1);
        let row = &snap.rows[0];
        assert_eq!(row.eth_proto, Some(0x0800));
        assert_eq!(row.ip_proto, Some(6));
        assert_eq!(row.dscp, Some(10));
        assert_eq!(row.src_ip, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert_eq!(row.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
        assert_eq!(row.src_port, Some(443));
        assert_eq!(row.dst_port, Some(50000));
        assert!(row.tx_bps > 0 && row.rx_bps > 0);
        assert_eq!(row.tx_pps, 1);
        assert_eq!(row.rx_pps, 1);
    }

    #[test]
    fn parses_live_openros_torch_cap_self_test_when_built() {
        let candidate = std::env::var("OPENROS_TORCH_CAP_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../build/native/openros-torch-cap")
            });
        if !candidate.is_file() {
            return;
        }
        let out = Command::new(&candidate)
            .args(["--self-test", "64"])
            .output()
            .expect("spawn openros-torch-cap --self-test");
        assert!(
            out.status.success(),
            "openros-torch-cap --self-test failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stop = AtomicBool::new(false);
        let agg = Arc::new(Mutex::new(TorchAggregator::new(
            TorchFilter::show_all(),
            Duration::from_secs(5),
        )));
        let id = IfaceIdentity::default();
        read_pcap_stream(std::io::Cursor::new(out.stdout), &stop, &agg, &id)
            .expect("read_pcap_stream must accept openros-torch-cap --self-test output");
        let snap = {
            let mut g = agg.lock().expect("lock aggregator");
            g.snapshot(Instant::now() + Duration::from_secs(1))
        };
        assert!(
            !snap.rows.is_empty(),
            "expected at least one aggregated flow from openros-torch-cap --self-test"
        );
        assert!(snap.total_rx_pps + snap.total_tx_pps >= 64);
    }

    #[test]
    fn torch_caps_flows_at_max_and_rejects_flag_or_traversal_interface() {
        // Reject leading '-' flags and '..' path traversal
        assert!(
            LiveTorchHandle::start(
                "--self-test".into(),
                TorchFilter::show_all(),
                Duration::from_secs(3),
            )
            .is_err()
        );
        assert!(
            LiveTorchHandle::start(
                "../eth0".into(),
                TorchFilter::show_all(),
                Duration::from_secs(3),
            )
            .is_err()
        );

        // Flow cap prevents unbounded OOM under distinct spoofed flows
        let mut agg = TorchAggregator::new(TorchFilter::show_all(), Duration::from_secs(60));
        let base = Instant::now();
        for i in 0..(MAX_TORCH_FLOWS + 128) {
            let pkt = ParsedPacket {
                eth_proto: 0x0800,
                ip_proto: Some(6),
                src_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(
                    10,
                    ((i >> 16) & 0xFF) as u8,
                    ((i >> 8) & 0xFF) as u8,
                    (i & 0xFF) as u8,
                ))),
                dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 88, 1))),
                src_port: Some(40000),
                dst_port: Some(443),
                vlan_id: None,
                dscp: None,
                wire_len: 64,
                is_tx: false,
            };
            agg.ingest(&pkt, base + Duration::from_micros(i as u64));
        }
        assert!(agg.flows.len() <= MAX_TORCH_FLOWS);
    }
}
