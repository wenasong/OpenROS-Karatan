//! RFC 2131 pure-Rust async DHCPv4 server for OpenROS-Rust (`/ip dhcp-server`).
//!
//! Replaces external `dnsmasq` with a zero-unsafe, hot-reloadable DHCPv4 server supporting:
//! - `DHCPDISCOVER` -> `DHCPOFFER`, `DHCPREQUEST` -> `DHCPACK`/`DHCPNAK`, `DHCPRELEASE`, `DHCPINFORM`
//! - Multiple IP pool ranges (`/ip pool`) and static MAC reservations (`/ip dhcp-server lease`)
//! - Dynamic lease tracking with expiry and live state snapshot
//! - Standard options: Subnet Mask (1), Router (3), DNS Servers (6), Domain Name (15),
//!   Lease Time (51), Message Type (53), Server Identifier (54).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;

const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const DHCPDISCOVER: u8 = 1;
pub const DHCPOFFER: u8 = 2;
pub const DHCPREQUEST: u8 = 3;
pub const DHCPDECLINE: u8 = 4;
pub const DHCPACK: u8 = 5;
pub const DHCPNAK: u8 = 6;
pub const DHCPRELEASE: u8 = 7;
pub const DHCPINFORM: u8 = 8;

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_HOSTNAME: u8 = 12;
const OPT_DOMAIN: u8 = 15;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_RELAY_INFO: u8 = 82;
const OPT_END: u8 = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpRelayConfig {
    pub name: String,
    pub interface: String,
    pub dhcp_servers: Vec<Ipv4Addr>,
    pub local_address: Ipv4Addr,
    pub local_address_as_src: bool,
    pub delay_threshold_secs: u16,
    pub add_relay_info: bool,
    pub relay_info_remote_id: String,
    pub vrf: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhcpRelayCounters {
    pub requests: u64,
    pub responses: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpServerConfig {
    pub name: String,
    pub interface: String,
    pub server_id: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub lease_secs: u32,
    pub ranges: Vec<(Ipv4Addr, Ipv4Addr)>,
    pub static_leases: BTreeMap<[u8; 6], Ipv4Addr>,
    /// [G-06] Custom DHCPv4 options `(code, raw_bytes)` from `/ip dhcp-server option`.
    pub custom_options: Vec<(u8, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct ActiveLease {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub server: String,
    pub hostname: String,
    pub expires_at: Instant,
}

#[derive(Debug, Default)]
pub struct DhcpServerState {
    pub configs: Vec<DhcpServerConfig>,
    pub leases: BTreeMap<(String, [u8; 6]), ActiveLease>,
    /// [G-05] Temporarily quarantined IPs after `DHCPDECLINE`.
    pub declined: BTreeMap<(String, Ipv4Addr), Instant>,
    pub relays: Vec<DhcpRelayConfig>,
    pub relay_counters: BTreeMap<String, DhcpRelayCounters>,
}

/// [G-07] Parse RouterOS duration strings strictly, supporting compound forms like
/// `"1w2d3h4m5s"`, `"1h30m"`, `"1w"`, `"00:10:00"`, or plain seconds `"600"`.
pub fn parse_lease_time_strict(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("lease-time cannot be empty".into());
    }
    if let Ok(n) = s.parse::<u32>() {
        return Ok(n.max(60));
    }
    if s.contains(':') {
        let parts: Vec<&str> = s.split(':').collect();
        // Canonical RouterOS form prefixes whole weeks/days to the clock
        // part, e.g. `1w2d03:04:05`.
        if parts.len() == 3
            && let (Some((prefix, h)), Ok(m), Ok(sec)) = (
                crate::scheduler::parse_clock_prefix(parts[0]),
                parts[1].parse::<u64>(),
                parts[2].parse::<u64>(),
            )
            && m < 60
            && sec < 60
        {
            let total = prefix
                .saturating_add(h.saturating_mul(3600))
                .saturating_add(m.saturating_mul(60))
                .saturating_add(sec);
            return Ok(u32::try_from(total).unwrap_or(u32::MAX).max(60));
        }
        return Err(format!("invalid lease-time '{raw}'"));
    }
    let mut total: u32 = 0;
    let mut num = String::new();
    let mut saw_unit = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
            continue;
        }
        let mult: u32 = match ch {
            'w' | 'W' => 604_800,
            'd' | 'D' => 86_400,
            'h' | 'H' => 3_600,
            'm' | 'M' => 60,
            's' | 'S' => 1,
            _ => return Err(format!("invalid lease-time '{raw}'")),
        };
        if num.is_empty() {
            return Err(format!("invalid lease-time '{raw}'"));
        }
        let v: u32 = num
            .parse()
            .map_err(|_| format!("invalid lease-time '{raw}'"))?;
        num.clear();
        total = total.saturating_add(v.saturating_mul(mult));
        saw_unit = true;
    }
    if !num.is_empty() || !saw_unit {
        return Err(format!("invalid lease-time '{raw}'"));
    }
    Ok(total.max(60))
}

/// Parse RouterOS duration strings like `"10m"`, `"1h30m"`, `"1w"`, `"00:10:00"`, or seconds `"600"`.
pub fn parse_lease_time_secs(raw: &str) -> u32 {
    parse_lease_time_strict(raw).unwrap_or(600)
}

/// [G-06] Parse a RouterOS `/ip dhcp-server option` value into raw wire bytes.
/// Supports single-quoted strings (`'boot.efi'`), hex (`0x05dc`), IPv4 (`1.2.3.4`),
/// or decimal integer (auto-sized 1/2/4 bytes).
pub fn parse_dhcp_option_value(raw: &str) -> Option<Vec<u8>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        return Some(inner.as_bytes().to_vec());
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let clean: String = hex
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':')
            .collect();
        // OR-37: Verify ASCII hex before slicing 2-byte chunks so multi-byte UTF-8 never panics.
        if clean.is_empty()
            || !clean.is_ascii()
            || !clean.len().is_multiple_of(2)
            || !clean.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let mut out = Vec::with_capacity(clean.len() / 2);
        for i in (0..clean.len()).step_by(2) {
            out.push(u8::from_str_radix(&clean[i..i + 2], 16).ok()?);
        }
        return Some(out);
    }
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        return Some(ip.octets().to_vec());
    }
    if let Ok(n) = s.parse::<u32>() {
        if n <= u8::MAX as u32 {
            return Some(vec![n as u8]);
        } else if n <= u16::MAX as u32 {
            return Some((n as u16).to_be_bytes().to_vec());
        } else {
            return Some(n.to_be_bytes().to_vec());
        }
    }
    Some(s.as_bytes().to_vec())
}

pub fn parse_mac(raw: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        Ipv4Addr::UNSPECIFIED
    } else if prefix >= 32 {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::from(!0u32 << (32 - prefix))
    }
}

#[derive(Debug, Clone)]
pub struct DhcpPacket {
    pub op: u8,
    pub xid: [u8; 4],
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub msg_type: u8,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub hostname: String,
}

pub fn parse_packet(pkt: &[u8]) -> Option<DhcpPacket> {
    if pkt.len() < 240 {
        return None;
    }
    if pkt[0] != 1 || pkt[1] != 1 || pkt[2] != 6 {
        return None;
    }
    if pkt[236..240] != MAGIC_COOKIE {
        return None;
    }
    let mut xid = [0u8; 4];
    xid.copy_from_slice(&pkt[4..8]);
    let flags = u16::from_be_bytes([pkt[10], pkt[11]]);
    let ciaddr = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let giaddr = Ipv4Addr::new(pkt[24], pkt[25], pkt[26], pkt[27]);
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&pkt[28..34]);

    let mut msg_type = 0u8;
    let mut requested_ip = None;
    let mut server_id = None;
    let mut hostname = String::new();

    let mut pos = 240usize;
    while pos < pkt.len() {
        let code = pkt[pos];
        pos += 1;
        if code == 0 {
            continue;
        }
        if code == OPT_END {
            break;
        }
        if pos >= pkt.len() {
            break;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if pos + len > pkt.len() {
            break;
        }
        let val = &pkt[pos..pos + len];
        pos += len;
        match code {
            OPT_MSG_TYPE if len == 1 => msg_type = val[0],
            OPT_REQUESTED_IP if len == 4 => {
                requested_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_SERVER_ID if len == 4 => {
                server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_HOSTNAME => {
                hostname = String::from_utf8_lossy(val).trim().to_string();
            }
            _ => {}
        }
    }

    if msg_type == 0 {
        return None;
    }
    Some(DhcpPacket {
        op: pkt[0],
        xid,
        flags,
        ciaddr,
        giaddr,
        chaddr,
        msg_type,
        requested_ip,
        server_id,
        hostname,
    })
}

fn build_reply(
    req: &DhcpPacket,
    msg_type: u8,
    yiaddr: Ipv4Addr,
    cfg: &DhcpServerConfig,
) -> Vec<u8> {
    let mut out = vec![0u8; 240];
    out[0] = 2; // BOOTREPLY
    out[1] = 1; // Ethernet
    out[2] = 6; // MAC length
    out[4..8].copy_from_slice(&req.xid);
    out[10..12].copy_from_slice(&req.flags.to_be_bytes());
    out[12..16].copy_from_slice(&req.ciaddr.octets());
    out[16..20].copy_from_slice(&yiaddr.octets());
    out[20..24].copy_from_slice(&cfg.server_id.octets());
    out[24..28].copy_from_slice(&req.giaddr.octets());
    out[28..34].copy_from_slice(&req.chaddr);
    out[236..240].copy_from_slice(&MAGIC_COOKIE);

    // Option 53: DHCP Message Type
    out.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
    // Option 54: Server Identifier
    out.extend_from_slice(&[OPT_SERVER_ID, 4]);
    out.extend_from_slice(&cfg.server_id.octets());

    if msg_type != DHCPNAK {
        if msg_type != DHCPINFORM {
            out.extend_from_slice(&[OPT_LEASE_TIME, 4]);
            out.extend_from_slice(&cfg.lease_secs.to_be_bytes());
        }
        out.extend_from_slice(&[OPT_SUBNET_MASK, 4]);
        out.extend_from_slice(&cfg.subnet_mask.octets());

        if let Some(router) = cfg.router {
            out.extend_from_slice(&[OPT_ROUTER, 4]);
            out.extend_from_slice(&router.octets());
        }
        if !cfg.dns_servers.is_empty() {
            let count = cfg.dns_servers.len().min(4);
            out.push(OPT_DNS);
            out.push((count * 4) as u8);
            for dns in &cfg.dns_servers[..count] {
                out.extend_from_slice(&dns.octets());
            }
        }
        if let Some(domain) = &cfg.domain
            && !domain.is_empty()
            && domain.len() <= 253
        {
            out.push(OPT_DOMAIN);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
        // [G-06] Append configured custom DHCP options (e.g. MTU=26, domain-search=119, etc.)
        for (code, val) in &cfg.custom_options {
            if matches!(*code, 0 | OPT_MSG_TYPE | OPT_SERVER_ID | OPT_END) || val.len() > 255 {
                continue;
            }
            out.push(*code);
            out.push(val.len() as u8);
            out.extend_from_slice(val);
        }
    }
    out.push(OPT_END);
    if out.len() < 300 {
        out.resize(300, 0);
    }
    out
}

impl DhcpServerState {
    pub fn reconfigure(&mut self, configs: Vec<DhcpServerConfig>) {
        self.configs = configs;
    }

    pub fn reconfigure_relays(&mut self, relays: Vec<DhcpRelayConfig>) {
        let names: std::collections::BTreeSet<String> =
            relays.iter().map(|r| r.name.clone()).collect();
        self.relay_counters.retain(|k, _| names.contains(k));
        for r in &relays {
            self.relay_counters.entry(r.name.clone()).or_default();
        }
        self.relays = relays;
    }

    pub fn reset_relay_counters(&mut self, name: Option<&str>) {
        if let Some(target) = name {
            if let Some(c) = self.relay_counters.get_mut(target) {
                c.requests = 0;
                c.responses = 0;
            }
        } else {
            for c in self.relay_counters.values_mut() {
                c.requests = 0;
                c.responses = 0;
            }
        }
    }

    /// Persist live DHCP Relay counters (`name\trequests\tresponses`) for WinBox & WebFig.
    pub fn write_relay_counters_tsv(&self, path: &std::path::Path) {
        let mut out = String::new();
        for (name, c) in &self.relay_counters {
            out.push_str(&format!("{name}\t{}\t{}\n", c.requests, c.responses));
        }
        let _ = std::fs::write(path, out);
    }

    /// Process a DHCPv4 packet for RFC 2131 / RFC 3046 (Option 82) Relay forwarding.
    /// Returns a list of `(destination_addr, optional_source_ip, packet_bytes)` to transmit.
    pub fn handle_relay_packet(
        &mut self,
        raw: &[u8],
        peer: SocketAddr,
    ) -> Vec<(SocketAddr, Option<Ipv4Addr>, Vec<u8>)> {
        if self.relays.is_empty() || raw.len() < 240 || raw[236..240] != MAGIC_COOKIE {
            return Vec::new();
        }
        let op = raw[0];
        let mut out_pkts = Vec::new();

        if op == 1 {
            // BOOTREQUEST (Client -> Upstream DHCP Server)
            let hops = raw[3];
            if hops >= 16 {
                return Vec::new();
            }
            let secs = u16::from_be_bytes([raw[8], raw[9]]);
            let giaddr = Ipv4Addr::new(raw[24], raw[25], raw[26], raw[27]);

            // Match relay by existing giaddr if non-zero, otherwise by peer IP subnet or first active relay
            let matching_idx: Vec<usize> = if !giaddr.is_unspecified() {
                self.relays
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.local_address == giaddr)
                    .map(|(i, _)| i)
                    .collect()
            } else if let SocketAddr::V4(v4) = peer
                && !v4.ip().is_unspecified()
            {
                let by_ip: Vec<usize> = self
                    .relays
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        let a = r.local_address.octets();
                        let b = v4.ip().octets();
                        a[0] == b[0] && a[1] == b[1] && a[2] == b[2]
                    })
                    .map(|(i, _)| i)
                    .collect();
                if by_ip.is_empty() {
                    (0..self.relays.len()).collect()
                } else {
                    by_ip
                }
            } else {
                (0..self.relays.len()).collect()
            };

            for idx in matching_idx {
                let relay = self.relays[idx].clone();
                if relay.dhcp_servers.is_empty() || secs < relay.delay_threshold_secs {
                    continue;
                }
                let mut fwd = raw.to_vec();
                fwd[3] = hops.saturating_add(1);
                if giaddr.is_unspecified() && !relay.local_address.is_unspecified() {
                    fwd[24..28].copy_from_slice(&relay.local_address.octets());
                }
                if relay.add_relay_info {
                    inject_option_82(
                        &mut fwd,
                        relay.interface.as_bytes(),
                        relay.relay_info_remote_id.as_bytes(),
                    );
                }
                let src_ip = if relay.local_address_as_src && !relay.local_address.is_unspecified()
                {
                    Some(relay.local_address)
                } else {
                    None
                };
                self.relay_counters
                    .entry(relay.name.clone())
                    .or_default()
                    .requests += 1;
                for srv in &relay.dhcp_servers {
                    out_pkts.push((
                        SocketAddr::V4(SocketAddrV4::new(*srv, 67)),
                        src_ip,
                        fwd.clone(),
                    ));
                }
            }
        } else if op == 2 {
            // BOOTREPLY (Upstream DHCP Server -> Client)
            // Only a configured upstream server may answer through this relay:
            // the socket also hears the client LAN, so accepting a BOOTREPLY
            // from any peer would let a rogue host forge an ACK (gateway/DNS
            // of its choice) that we then broadcast to clients as our own.
            // A non-zero giaddr must also name this relay, since that is the
            // address we stamped on the forwarded request; the single-relay
            // fallback remains only for giaddr left unspecified.
            let giaddr = Ipv4Addr::new(raw[24], raw[25], raw[26], raw[27]);
            let peer_ip = match peer {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                SocketAddr::V6(_) => None,
            };
            let from_configured_server =
                |r: &DhcpRelayConfig| peer_ip.is_some_and(|ip| r.dhcp_servers.contains(&ip));
            let relay = self
                .relays
                .iter()
                .find(|r| {
                    !giaddr.is_unspecified()
                        && r.local_address == giaddr
                        && from_configured_server(r)
                })
                .or_else(|| {
                    (giaddr.is_unspecified() && self.relays.len() == 1)
                        .then(|| &self.relays[0])
                        .filter(|r| from_configured_server(r))
                })
                .cloned();
            if let Some(r) = relay {
                let cleaned = strip_option_82(raw);
                self.relay_counters
                    .entry(r.name.clone())
                    .or_default()
                    .responses += 1;
                let flags = u16::from_be_bytes([cleaned[10], cleaned[11]]);
                let ciaddr = Ipv4Addr::new(cleaned[12], cleaned[13], cleaned[14], cleaned[15]);
                let dst = if (flags & 0x8000) == 0 && !ciaddr.is_unspecified() {
                    SocketAddr::V4(SocketAddrV4::new(ciaddr, 68))
                } else {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
                };
                out_pkts.push((dst, None, cleaned));
            }
        }

        out_pkts
    }

    pub fn active_leases(&self, now: Instant) -> Vec<ActiveLease> {
        self.leases
            .values()
            .filter(|l| l.expires_at > now)
            .cloned()
            .collect()
    }

    fn prune_expired(&mut self, now: Instant) {
        self.leases.retain(|_, l| l.expires_at > now);
        self.declined.retain(|_, exp| *exp > now);
    }

    fn ip_in_config(cfg: &DhcpServerConfig, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        cfg.ranges
            .iter()
            .any(|(start, end)| v >= u32::from(*start) && v <= u32::from(*end))
    }

    fn select_config(&self, req: &DhcpPacket, iface: Option<&str>) -> Option<&DhcpServerConfig> {
        let matches_iface = |c: &&DhcpServerConfig| -> bool {
            match iface {
                Some(i) => c.interface == i,
                None => true,
            }
        };
        if let Some(sid) = req.server_id
            && let Some(c) = self
                .configs
                .iter()
                .filter(matches_iface)
                .find(|c| c.server_id == sid)
        {
            return Some(c);
        }
        if let Some(rip) = req.requested_ip
            && let Some(c) = self.configs.iter().filter(matches_iface).find(|c| {
                c.static_leases.get(&req.chaddr) == Some(&rip) || Self::ip_in_config(c, rip)
            })
        {
            return Some(c);
        }
        if let Some(c) = self
            .configs
            .iter()
            .filter(matches_iface)
            .find(|c| c.static_leases.contains_key(&req.chaddr))
        {
            return Some(c);
        }
        self.configs.iter().find(matches_iface)
    }

    /// Addresses `mac` may not be offered on `cfg`: other MACs' active
    /// leases on this server, other MACs' static reservations, and
    /// addresses quarantined via DHCPDECLINE on this server.
    fn taken_ips(&self, cfg: &DhcpServerConfig, mac: [u8; 6]) -> BTreeSet<Ipv4Addr> {
        let mut taken = BTreeSet::new();
        taken.extend(
            self.leases
                .iter()
                .filter(|((server, m), _)| server == &cfg.name && *m != mac)
                .map(|(_, l)| l.ip),
        );
        taken.extend(
            cfg.static_leases
                .iter()
                .filter(|(m, _)| **m != mac)
                .map(|(_, ip)| *ip),
        );
        taken.extend(
            self.declined
                .keys()
                .filter(|(server, _)| server == &cfg.name)
                .map(|(_, ip)| *ip),
        );
        taken
    }

    fn allocate_ip(
        &self,
        cfg: &DhcpServerConfig,
        mac: [u8; 6],
        preferred: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        // 1. Static reservation wins
        if let Some(&ip) = cfg.static_leases.get(&mac) {
            return Some(ip);
        }
        // 2. Existing active lease for this MAC if still in range
        if let Some(existing) = self.leases.get(&(cfg.name.clone(), mac))
            && Self::ip_in_config(cfg, existing.ip)
        {
            return Some(existing.ip);
        }
        // Collect IPs already held by other MACs, reserved statically, or
        // quarantined via DHCPDECLINE. Built once per allocation: checking
        // every pool candidate against every lease made a DISCOVER against
        // a large, nearly-full pool cost O(pool x leases) in the lock.
        let taken = self.taken_ips(cfg, mac);
        let is_taken = |cand: Ipv4Addr| taken.contains(&cand);
        // 3. Honor client's requested IP if inside pool and free
        if let Some(ip) = preferred
            && Self::ip_in_config(cfg, ip)
            && !is_taken(ip)
        {
            return Some(ip);
        }
        // 4. First available IP in configured pool ranges
        for (start, end) in &cfg.ranges {
            let s = u32::from(*start);
            let e = u32::from(*end);
            for raw in s..=e {
                let cand = Ipv4Addr::from(raw);
                if !is_taken(cand) {
                    return Some(cand);
                }
            }
        }
        None
    }

    /// Process a single incoming DHCPv4 packet and return an optional reply packet.
    pub fn handle_packet(&mut self, raw: &[u8], now: Instant) -> Option<Vec<u8>> {
        self.handle_packet_on_iface(raw, now, None)
    }

    /// [G-02] Process an incoming DHCPv4 packet scoped to a specific receiving interface.
    pub fn handle_packet_on_iface(
        &mut self,
        raw: &[u8],
        now: Instant,
        iface: Option<&str>,
    ) -> Option<Vec<u8>> {
        self.prune_expired(now);
        if self.configs.is_empty() {
            return None;
        }
        let req = parse_packet(raw)?;
        // [G-04] Ignore DHCPREQUEST targeting a different DHCP server identifier (Option 54)
        if req.msg_type == DHCPREQUEST
            && let Some(sid) = req.server_id
            && !self
                .configs
                .iter()
                .filter(|c| iface.is_none_or(|i| c.interface == i))
                .any(|c| c.server_id == sid)
        {
            return None;
        }
        let cfg = self.select_config(&req, iface)?.clone();

        match req.msg_type {
            DHCPDISCOVER => {
                let offered = self.allocate_ip(&cfg, req.chaddr, req.requested_ip)?;
                Some(build_reply(&req, DHCPOFFER, offered, &cfg))
            }
            DHCPREQUEST => {
                let desired = req
                    .requested_ip
                    .or_else(|| (!req.ciaddr.is_unspecified()).then_some(req.ciaddr));
                let assigned = match desired {
                    Some(ip) => {
                        let static_ok = cfg.static_leases.get(&req.chaddr) == Some(&ip);
                        let taken_by_other = self.declined.contains_key(&(cfg.name.clone(), ip))
                            || self.leases.iter().any(|((server, m), l)| {
                                server == &cfg.name && *m != req.chaddr && l.ip == ip
                            })
                            || cfg
                                .static_leases
                                .iter()
                                .any(|(m, reserved)| *m != req.chaddr && *reserved == ip);
                        if (static_ok || Self::ip_in_config(&cfg, ip)) && !taken_by_other {
                            Some(ip)
                        } else {
                            None
                        }
                    }
                    None => self.allocate_ip(&cfg, req.chaddr, None),
                };
                if let Some(ip) = assigned {
                    self.leases.insert(
                        (cfg.name.clone(), req.chaddr),
                        ActiveLease {
                            ip,
                            mac: req.chaddr,
                            server: cfg.name.clone(),
                            hostname: req.hostname.clone(),
                            expires_at: now + Duration::from_secs(u64::from(cfg.lease_secs)),
                        },
                    );
                    Some(build_reply(&req, DHCPACK, ip, &cfg))
                } else {
                    Some(build_reply(&req, DHCPNAK, Ipv4Addr::UNSPECIFIED, &cfg))
                }
            }
            DHCPDECLINE => {
                // [G-05] & OR-66: Only honor DHCPDECLINE when the sender MAC actually holds an
                // active lease matching the declined IP (prevents pool exhaustion & unbounded map).
                if let Some(existing) = self.leases.get(&(cfg.name.clone(), req.chaddr))
                    && now < existing.expires_at
                {
                    let lease_ip = existing.ip;
                    let matches_ip = req.requested_ip.is_none_or(|rip| rip == lease_ip);
                    if matches_ip {
                        self.leases.remove(&(cfg.name.clone(), req.chaddr));
                        self.declined.retain(|_, exp| now < *exp);
                        if self.declined.len() < 4096 {
                            self.declined.insert(
                                (cfg.name.clone(), lease_ip),
                                now + Duration::from_secs(600),
                            );
                        }
                    }
                }
                None
            }
            DHCPRELEASE => {
                // OR-66: Only release the lease when `ciaddr` matches the active lease for `chaddr`.
                if let Some(existing) = self.leases.get(&(cfg.name.clone(), req.chaddr))
                    && (req.ciaddr == existing.ip || req.ciaddr.is_unspecified())
                {
                    self.leases.remove(&(cfg.name.clone(), req.chaddr));
                }
                None
            }
            DHCPINFORM => Some(build_reply(&req, DHCPACK, req.ciaddr, &cfg)),
            _ => None,
        }
    }

    /// [G-03] Persist active leases atomically with absolute Unix expiry timestamps.
    pub fn persist_leases(&self, path: &std::path::Path, now: Instant) {
        let Some(parent) = path.parent() else {
            return;
        };
        if !parent.is_dir() {
            return;
        }
        let epoch_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut out = String::new();
        for lease in self.active_leases(now) {
            let rem = lease.expires_at.saturating_duration_since(now).as_secs();
            let exp_epoch = epoch_now.saturating_add(rem);
            let host = lease.hostname.replace(['\t', '\n', '\r'], " ");
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                lease.ip,
                format_mac(&lease.mac),
                lease.server,
                host,
                exp_epoch
            ));
        }
        let tmp = path.with_extension("tsv.tmp");
        if std::fs::write(&tmp, out).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    /// [G-03] Reload persisted leases whose absolute Unix expiry timestamp is still in the future.
    pub fn load_leases(&mut self, path: &std::path::Path, now: Instant) {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let epoch_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        for line in raw.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 5 {
                continue;
            }
            let (Ok(ip), Some(mac), Ok(exp_epoch)) = (
                cols[0].parse::<Ipv4Addr>(),
                parse_mac(cols[1]),
                cols[4].parse::<u64>(),
            ) else {
                continue;
            };
            if exp_epoch <= epoch_now {
                continue;
            }
            let rem = exp_epoch - epoch_now;
            self.leases.insert(
                (cols[2].to_string(), mac),
                ActiveLease {
                    ip,
                    mac,
                    server: cols[2].to_string(),
                    hostname: cols[3].to_string(),
                    expires_at: now + Duration::from_secs(rem),
                },
            );
        }
    }

    /// Persist active dynamic leases to a lightweight TSV snapshot for WinBox & CLI inspection.
    pub fn write_leases_tsv(&self, path: &std::path::Path, now: Instant) {
        let mut out = String::new();
        for lease in self.active_leases(now) {
            let rem = lease.expires_at.saturating_duration_since(now).as_secs();
            let host = lease.hostname.replace(['\t', '\n', '\r'], " ");
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                lease.ip,
                format_mac(&lease.mac),
                lease.server,
                host,
                rem
            ));
        }
        let _ = std::fs::write(path, out);
    }
}

/// Run an async UDP DHCPv4 server on `bind_addr` (typically `0.0.0.0:67`).
pub async fn serve_udp(
    bind_addr: SocketAddr,
    state: Arc<Mutex<DhcpServerState>>,
    max_packets: Option<u32>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let _ = sock.set_broadcast(true);
    serve_udp_on_socket(sock, state, max_packets).await
}

/// Inject RFC 3046 Option 82 (Relay Agent Information: Sub-option 1 Circuit-ID, Sub-option 2 Remote-ID)
/// immediately before `OPT_END (255)` if Option 82 is not already present.
pub fn inject_option_82(pkt: &mut Vec<u8>, circuit_id: &[u8], remote_id: &[u8]) {
    if pkt.len() < 240 || pkt[236..240] != MAGIC_COOKIE {
        return;
    }
    // Locate OPT_END and ensure Option 82 is not duplicated
    let mut pos = 240usize;
    let mut end_pos = pkt.len();
    while pos < pkt.len() {
        let code = pkt[pos];
        if code == 0 {
            pos += 1;
            continue;
        }
        if code == OPT_END {
            end_pos = pos;
            break;
        }
        if pos + 1 >= pkt.len() {
            break;
        }
        let len = pkt[pos + 1] as usize;
        if code == OPT_RELAY_INFO {
            return; // Already carries Option 82 from downstream relay
        }
        pos += 2 + len;
    }
    let mut subopts = Vec::new();
    if !circuit_id.is_empty() {
        let n = circuit_id.len().min(120);
        subopts.push(1u8); // Agent Circuit ID
        subopts.push(n as u8);
        subopts.extend_from_slice(&circuit_id[..n]);
    }
    if !remote_id.is_empty() {
        let n = remote_id.len().min(120);
        subopts.push(2u8); // Agent Remote ID
        subopts.push(n as u8);
        subopts.extend_from_slice(&remote_id[..n]);
    }
    if subopts.is_empty() || subopts.len() > 255 {
        return;
    }
    pkt.truncate(end_pos);
    pkt.push(OPT_RELAY_INFO);
    pkt.push(subopts.len() as u8);
    pkt.extend_from_slice(&subopts);
    pkt.push(OPT_END);
    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
}

/// Strip RFC 3046 Option 82 (Relay Agent Information) from a `BOOTREPLY` before delivering to client.
pub fn strip_option_82(raw: &[u8]) -> Vec<u8> {
    if raw.len() < 240 || raw[236..240] != MAGIC_COOKIE {
        return raw.to_vec();
    }
    let mut out = raw[..240].to_vec();
    let mut pos = 240usize;
    while pos < raw.len() {
        let code = raw[pos];
        if code == 0 {
            out.push(0);
            pos += 1;
            continue;
        }
        if code == OPT_END {
            out.push(OPT_END);
            break;
        }
        if pos + 1 >= raw.len() {
            break;
        }
        let len = raw[pos + 1] as usize;
        let next = (pos + 2 + len).min(raw.len());
        if code != OPT_RELAY_INFO {
            out.extend_from_slice(&raw[pos..next]);
        }
        pos = next;
    }
    if out.last().copied() != Some(OPT_END) {
        out.push(OPT_END);
    }
    if out.len() < 300 {
        out.resize(300, 0);
    }
    out
}

/// Read live DHCP Relay counters (`name -> (requests, responses)`) from `/run/openros-dhcp-relay-counters.tsv`.
pub fn read_relay_counters_tsv(path: &std::path::Path) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    let Ok(txt) = std::fs::read_to_string(path) else {
        return out;
    };
    for line in txt.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 3
            && let (Ok(req), Ok(rep)) = (cols[1].parse::<u64>(), cols[2].parse::<u64>())
        {
            out.insert(cols[0].to_string(), (req, rep));
        }
    }
    out
}

/// [G-01] & [G-02] Manage one `SO_BINDTODEVICE` UDP:67 socket per active DHCP server/relay
/// interface so broadcast replies always egress the originating LAN/VLAN interface and never
/// leak to WAN, and multi-subnet DHCP servers + relays work simultaneously.
pub async fn serve_udp_per_interface(state: Arc<Mutex<DhcpServerState>>) {
    let mut active: BTreeMap<String, tokio::task::JoinHandle<()>> = BTreeMap::new();
    loop {
        let desired_ifaces: std::collections::BTreeSet<String> = {
            let g = state.lock().expect("dhcp server mutex poisoned");
            let mut set = std::collections::BTreeSet::new();
            for c in &g.configs {
                if !c.interface.is_empty() {
                    set.insert(c.interface.clone());
                }
            }
            for r in &g.relays {
                if !r.interface.is_empty() {
                    set.insert(r.interface.clone());
                }
            }
            set
        };

        // Stop sockets for interfaces that no longer have a DHCP server or relay
        let to_remove: Vec<String> = active
            .keys()
            .filter(|k| !desired_ifaces.contains(*k))
            .cloned()
            .collect();
        for iface in to_remove {
            if let Some(h) = active.remove(&iface) {
                h.abort();
            }
        }

        // Start a per-interface bound UDP:67 socket for each newly active interface
        for iface in desired_ifaces {
            if active.contains_key(&iface) {
                continue;
            }
            let bind_res: std::io::Result<UdpSocket> = (|| {
                let s = socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?;
                s.set_reuse_address(true)?;
                s.set_broadcast(true)?;
                s.set_nonblocking(true)?;
                #[cfg(target_os = "linux")]
                s.bind_device(Some(iface.as_bytes()))?;
                let addr: SocketAddr = "0.0.0.0:67".parse().unwrap();
                s.bind(&socket2::SockAddr::from(addr))?;
                let std_sock: std::net::UdpSocket = s.into();
                UdpSocket::from_std(std_sock)
            })();
            match bind_res {
                Ok(sock) => {
                    let st = Arc::clone(&state);
                    let if_name = iface.clone();
                    let handle = tokio::spawn(async move {
                        let _ = serve_udp_on_iface_socket(sock, st, Some(if_name), None).await;
                    });
                    active.insert(iface, handle);
                }
                Err(e) => {
                    eprintln!("warning: dhcp-server bind on {iface}:67 failed: {e}");
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

pub async fn serve_udp_on_socket(
    sock: UdpSocket,
    state: Arc<Mutex<DhcpServerState>>,
    max_packets: Option<u32>,
) -> std::io::Result<()> {
    serve_udp_on_iface_socket(sock, state, None, max_packets).await
}

async fn serve_udp_on_iface_socket(
    sock: UdpSocket,
    state: Arc<Mutex<DhcpServerState>>,
    iface: Option<String>,
    max_packets: Option<u32>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 1500];
    let mut handled = 0u32;
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let pkt = &buf[..n];
        let (reply, relay_pkts) = {
            let mut guard = state.lock().expect("dhcp server mutex poisoned");
            if std::path::Path::new("/run/openros-dhcp-relay-reset").exists() {
                let _ = std::fs::remove_file("/run/openros-dhcp-relay-reset");
                guard.reset_relay_counters(None);
            }
            let now = Instant::now();
            let is_bootreply = pkt.first().copied() == Some(2);
            let rep = if is_bootreply {
                None
            } else {
                guard.handle_packet_on_iface(pkt, now, iface.as_deref())
            };
            let rel = if rep.is_none() {
                guard.handle_relay_packet(pkt, peer)
            } else {
                Vec::new()
            };
            if std::path::Path::new("/run").is_dir() {
                guard.write_leases_tsv(std::path::Path::new("/run/openros-dhcp-leases.tsv"), now);
                guard.write_relay_counters_tsv(std::path::Path::new(
                    "/run/openros-dhcp-relay-counters.tsv",
                ));
            }
            if rep.is_some()
                || matches!(
                    parse_packet(pkt).map(|p| p.msg_type),
                    Some(DHCPRELEASE | DHCPDECLINE)
                )
            {
                guard.persist_leases(std::path::Path::new("/rw/etc/openros/dhcp-leases.tsv"), now);
            }
            (rep, rel)
        };
        if let Some(resp) = reply {
            // For real DHCP clients with 0.0.0.0 source, broadcast to 255.255.255.255:68.
            // For unicast/loopback clients (and tests), reply directly to the sender socket.
            let target = match peer {
                SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
                }
                other => other,
            };
            let _ = sock.send_to(&resp, target).await;
            handled += 1;
            if let Some(limit) = max_packets
                && handled >= limit
            {
                break;
            }
        } else if !relay_pkts.is_empty() {
            // OR-67: Use an unbound (no SO_BINDTODEVICE) socket for forwarding relayed packets
            // to upstream DHCP servers on other interfaces so kernel routing picks the egress NIC.
            for (dst, src_ip, payload) in relay_pkts {
                let mut sent = false;
                let bind_ip = src_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
                if dst.port() == 67
                    && let Ok(up_sock) = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0)).await
                {
                    let _ = up_sock.set_broadcast(true);
                    if up_sock.send_to(&payload, dst).await.is_ok() {
                        sent = true;
                    }
                } else if let Some(sip) = src_ip
                    && let Ok(src_sock) = UdpSocket::bind(SocketAddrV4::new(sip, 0)).await
                {
                    let _ = src_sock.set_broadcast(true);
                    if src_sock.send_to(&payload, dst).await.is_ok() {
                        sent = true;
                    }
                }
                if !sent {
                    let _ = sock.send_to(&payload, dst).await;
                }
            }
            handled += 1;
            if let Some(limit) = max_packets
                && handled >= limit
            {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_packet(msg_type: u8, mac: [u8; 6], requested_ip: Option<Ipv4Addr>) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1;
        pkt[1] = 1;
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        pkt[28..34].copy_from_slice(&mac);
        pkt[236..240].copy_from_slice(&MAGIC_COOKIE);
        pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
        if let Some(ip) = requested_ip {
            pkt.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
            pkt.extend_from_slice(&ip.octets());
        }
        pkt.push(OPT_END);
        pkt
    }

    fn extract_reply_type_and_ip(pkt: &[u8]) -> (u8, Ipv4Addr) {
        let yiaddr = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let mut pos = 240;
        let mut msg_type = 0;
        while pos < pkt.len() && pkt[pos] != OPT_END {
            let code = pkt[pos];
            let len = pkt[pos + 1] as usize;
            if code == OPT_MSG_TYPE && len == 1 {
                msg_type = pkt[pos + 2];
            }
            pos += 2 + len;
        }
        (msg_type, yiaddr)
    }

    #[test]
    fn dhcp_dora_flow_and_static_reservation() {
        let mut state = DhcpServerState::default();
        let static_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut static_leases = BTreeMap::new();
        static_leases.insert(static_mac, Ipv4Addr::new(192, 168, 88, 55));

        state.reconfigure(vec![DhcpServerConfig {
            name: "lan".into(),
            interface: "ether2".into(),
            server_id: Ipv4Addr::new(192, 168, 88, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Some(Ipv4Addr::new(192, 168, 88, 1)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 88, 1)],
            domain: Some("lan.local".into()),
            lease_secs: 600,
            ranges: vec![(
                Ipv4Addr::new(192, 168, 88, 100),
                Ipv4Addr::new(192, 168, 88, 110),
            )],
            static_leases,
            custom_options: vec![],
        }]);

        let now = Instant::now();
        let dyn_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let offer = state
            .handle_packet(&make_client_packet(DHCPDISCOVER, dyn_mac, None), now)
            .unwrap();
        let (t1, ip1) = extract_reply_type_and_ip(&offer);
        assert_eq!(t1, DHCPOFFER);
        assert_eq!(ip1, Ipv4Addr::new(192, 168, 88, 100));

        let ack = state
            .handle_packet(&make_client_packet(DHCPREQUEST, dyn_mac, Some(ip1)), now)
            .unwrap();
        let (t2, ip2) = extract_reply_type_and_ip(&ack);
        assert_eq!(t2, DHCPACK);
        assert_eq!(ip2, Ipv4Addr::new(192, 168, 88, 100));
        assert_eq!(state.active_leases(now).len(), 1);

        // Static MAC receives its reserved IP
        let static_offer = state
            .handle_packet(&make_client_packet(DHCPDISCOVER, static_mac, None), now)
            .unwrap();
        let (ts, ips) = extract_reply_type_and_ip(&static_offer);
        assert_eq!(ts, DHCPOFFER);
        assert_eq!(ips, Ipv4Addr::new(192, 168, 88, 55));

        // Release frees the dynamic lease
        assert!(
            state
                .handle_packet(&make_client_packet(DHCPRELEASE, dyn_mac, None), now)
                .is_none()
        );
        assert_eq!(state.active_leases(now).len(), 0);
    }

    #[test]
    fn same_mac_keeps_independent_leases_per_dhcp_server() {
        let cfg = |name: &str, interface: &str, server_id: Ipv4Addr| DhcpServerConfig {
            name: name.into(),
            interface: interface.into(),
            server_id,
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Some(server_id),
            dns_servers: vec![server_id],
            domain: None,
            lease_secs: 600,
            ranges: vec![(
                Ipv4Addr::new(192, 168, 88, 100),
                Ipv4Addr::new(192, 168, 88, 110),
            )],
            static_leases: BTreeMap::new(),
            custom_options: vec![],
        };
        let mut state = DhcpServerState::default();
        state.reconfigure(vec![
            cfg("vlan10", "ether2", Ipv4Addr::new(192, 168, 88, 1)),
            cfg("vlan20", "ether3", Ipv4Addr::new(192, 168, 88, 2)),
        ]);
        let now = Instant::now();
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ip = Ipv4Addr::new(192, 168, 88, 100);
        for iface in ["ether2", "ether3"] {
            let ack = state
                .handle_packet_on_iface(
                    &make_client_packet(DHCPREQUEST, mac, Some(ip)),
                    now,
                    Some(iface),
                )
                .unwrap();
            assert_eq!(extract_reply_type_and_ip(&ack), (DHCPACK, ip));
        }
        assert_eq!(state.active_leases(now).len(), 2);

        // Releasing on one server must not drop the other server's lease.
        assert!(
            state
                .handle_packet_on_iface(
                    &make_client_packet(DHCPRELEASE, mac, None),
                    now,
                    Some("ether2"),
                )
                .is_none()
        );
        let leases = state.active_leases(now);
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].server, "vlan20");
    }

    #[test]
    fn dhcp_request_cannot_take_static_reservation_of_another_mac() {
        let mut state = DhcpServerState::default();
        let static_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let reserved = Ipv4Addr::new(192, 168, 88, 105);
        let mut static_leases = BTreeMap::new();
        static_leases.insert(static_mac, reserved);
        state.reconfigure(vec![DhcpServerConfig {
            name: "lan".into(),
            interface: "ether2".into(),
            server_id: Ipv4Addr::new(192, 168, 88, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Some(Ipv4Addr::new(192, 168, 88, 1)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 88, 1)],
            domain: None,
            lease_secs: 600,
            ranges: vec![(
                Ipv4Addr::new(192, 168, 88, 100),
                Ipv4Addr::new(192, 168, 88, 110),
            )],
            static_leases,
            custom_options: vec![],
        }]);
        let now = Instant::now();
        let other_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let reply = state
            .handle_packet(
                &make_client_packet(DHCPREQUEST, other_mac, Some(reserved)),
                now,
            )
            .unwrap();
        let (t, _) = extract_reply_type_and_ip(&reply);
        assert_eq!(t, DHCPNAK);
        assert_eq!(state.active_leases(now).len(), 0);

        // The reservation owner still gets its address.
        let ack = state
            .handle_packet(
                &make_client_packet(DHCPREQUEST, static_mac, Some(reserved)),
                now,
            )
            .unwrap();
        let (t2, ip2) = extract_reply_type_and_ip(&ack);
        assert_eq!(t2, DHCPACK);
        assert_eq!(ip2, reserved);
    }

    #[test]
    fn dhcp_allocation_taken_set_covers_leases_static_and_declined() {
        // allocate_ip used to rescan every lease and static reservation
        // for every candidate address in the pool (and clone the server
        // name for the declined check), so a DISCOVER against a large,
        // nearly-full pool cost O(pool x leases) inside the server lock.
        // The taken set must be built once per allocation and still cover
        // exactly the same addresses: other MACs' leases on this server,
        // other MACs' static reservations, and declined addresses -- but
        // not this MAC's own lease or another server's leases.
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let other = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut static_leases = BTreeMap::new();
        static_leases.insert(other, Ipv4Addr::new(192, 168, 88, 102));
        let cfg = DhcpServerConfig {
            name: "lan".into(),
            interface: "ether2".into(),
            server_id: Ipv4Addr::new(192, 168, 88, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Some(Ipv4Addr::new(192, 168, 88, 1)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 88, 1)],
            domain: None,
            lease_secs: 600,
            ranges: vec![(
                Ipv4Addr::new(192, 168, 88, 100),
                Ipv4Addr::new(192, 168, 88, 110),
            )],
            static_leases,
            custom_options: vec![],
        };
        let now = Instant::now();
        let lease = |ip: Ipv4Addr, mac: [u8; 6], server: &str| ActiveLease {
            ip,
            mac,
            server: server.into(),
            hostname: String::new(),
            expires_at: now + Duration::from_secs(600),
        };
        let mut state = DhcpServerState::default();
        state.leases.insert(
            ("lan".into(), other),
            lease(Ipv4Addr::new(192, 168, 88, 100), other, "lan"),
        );
        state.leases.insert(
            ("other-server".into(), [0x02, 1, 2, 3, 4, 5]),
            lease(
                Ipv4Addr::new(192, 168, 88, 101),
                [0x02, 1, 2, 3, 4, 5],
                "other-server",
            ),
        );
        state.declined.insert(
            ("lan".into(), Ipv4Addr::new(192, 168, 88, 103)),
            now + Duration::from_secs(600),
        );

        let taken = state.taken_ips(&cfg, mac);
        assert!(taken.contains(&Ipv4Addr::new(192, 168, 88, 100)));
        assert!(taken.contains(&Ipv4Addr::new(192, 168, 88, 102)));
        assert!(taken.contains(&Ipv4Addr::new(192, 168, 88, 103)));
        assert!(!taken.contains(&Ipv4Addr::new(192, 168, 88, 101)));

        // A requested address that is taken is not honoured; allocation
        // falls through to the first free address in the pool.
        assert_eq!(
            state.allocate_ip(&cfg, mac, Some(Ipv4Addr::new(192, 168, 88, 102))),
            Some(Ipv4Addr::new(192, 168, 88, 101))
        );
    }

    #[test]
    fn dhcp_udp_server_replies_over_loopback() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();

            let mut st = DhcpServerState::default();
            st.reconfigure(vec![DhcpServerConfig {
                name: "test".into(),
                interface: "ether2".into(),
                server_id: Ipv4Addr::new(10, 0, 0, 1),
                subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
                router: Some(Ipv4Addr::new(10, 0, 0, 1)),
                dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
                domain: None,
                lease_secs: 300,
                ranges: vec![(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 60))],
                static_leases: BTreeMap::new(),
                custom_options: vec![],
            }]);
            let shared = Arc::new(Mutex::new(st));
            let server = tokio::spawn(serve_udp_on_socket(sock, shared, Some(1)));

            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let discover = make_client_packet(DHCPDISCOVER, [0x02, 1, 2, 3, 4, 5], None);
            client.send_to(&discover, addr).await.unwrap();

            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            server.await.unwrap().unwrap();
            let (mtype, ip) = extract_reply_type_and_ip(&buf[..n]);
            assert_eq!(mtype, DHCPOFFER);
            assert_eq!(ip, Ipv4Addr::new(10, 0, 0, 50));
        });
    }

    #[test]
    fn dhcp_relay_forwards_request_with_opt82_and_strips_on_reply() {
        let mut st = DhcpServerState::default();
        st.reconfigure_relays(vec![DhcpRelayConfig {
            name: "relay1".into(),
            interface: "ether2".into(),
            dhcp_servers: vec![Ipv4Addr::new(10, 10, 0, 2), Ipv4Addr::new(10, 10, 0, 3)],
            local_address: Ipv4Addr::new(192, 168, 50, 1),
            local_address_as_src: true,
            delay_threshold_secs: 2,
            add_relay_info: true,
            relay_info_remote_id: "router-core-1".into(),
            vrf: "main".into(),
        }]);

        let mut discover =
            make_client_packet(DHCPDISCOVER, [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01], None);
        let peer: SocketAddr = "0.0.0.0:68".parse().unwrap();

        // 1. secs=0 < delay_threshold_secs=2 -> suppressed
        assert!(st.handle_relay_packet(&discover, peer).is_empty());

        // 2. secs=3 >= delay_threshold_secs=2 -> forwarded to both upstream DHCP servers with giaddr, hops=1, Option 82
        discover[8..10].copy_from_slice(&3u16.to_be_bytes());
        let fwds = st.handle_relay_packet(&discover, peer);
        assert_eq!(fwds.len(), 2);
        assert_eq!(fwds[0].0, "10.10.0.2:67".parse::<SocketAddr>().unwrap());
        assert_eq!(fwds[0].1, Some(Ipv4Addr::new(192, 168, 50, 1)));
        assert_eq!(fwds[1].0, "10.10.0.3:67".parse::<SocketAddr>().unwrap());
        let fwd_pkt = &fwds[0].2;
        assert_eq!(fwd_pkt[3], 1); // hops incremented
        assert_eq!(&fwd_pkt[24..28], &[192, 168, 50, 1]); // giaddr set
        assert!(fwd_pkt[240..].windows(6).any(|w| w == b"ether2")); // Option 82 Circuit-ID
        assert!(fwd_pkt[240..].windows(13).any(|w| w == b"router-core-1")); // Option 82 Remote-ID
        assert_eq!(st.relay_counters["relay1"].requests, 1);

        // 3. Upstream DHCP server sends BOOTREPLY with giaddr=192.168.50.1 and echoed Option 82 -> stripped & broadcast to :68
        let mut reply = fwd_pkt.clone();
        reply[0] = 2; // BOOTREPLY
        let reps = st.handle_relay_packet(&reply, "10.10.0.2:67".parse().unwrap());
        assert_eq!(reps.len(), 1);
        assert_eq!(
            reps[0].0,
            "255.255.255.255:68".parse::<SocketAddr>().unwrap()
        );
        assert!(!reps[0].2[240..].windows(13).any(|w| w == b"router-core-1"));
        assert_eq!(st.relay_counters["relay1"].responses, 1);

        // 4. Reset counters zeroes both
        st.reset_relay_counters(Some("relay1"));
        assert_eq!(st.relay_counters["relay1"].requests, 0);
        assert_eq!(st.relay_counters["relay1"].responses, 0);
    }

    #[test]
    fn dhcp_relay_drops_bootreply_from_unconfigured_server() {
        let mut st = DhcpServerState::default();
        st.reconfigure_relays(vec![DhcpRelayConfig {
            name: "relay1".into(),
            interface: "ether2".into(),
            dhcp_servers: vec![Ipv4Addr::new(10, 10, 0, 2)],
            local_address: Ipv4Addr::new(192, 168, 50, 1),
            local_address_as_src: false,
            delay_threshold_secs: 0,
            add_relay_info: false,
            relay_info_remote_id: String::new(),
            vrf: "main".into(),
        }]);

        // A rogue host on the client LAN forges a BOOTREPLY (ACK) naming this
        // relay in giaddr. It must not be forwarded to clients as if it came
        // from the configured upstream server.
        let mut rogue = make_client_packet(DHCPACK, [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01], None);
        rogue[0] = 2; // BOOTREPLY
        rogue[24..28].copy_from_slice(&[192, 168, 50, 1]); // giaddr = relay
        assert!(
            st.handle_relay_packet(&rogue, "192.168.50.99:67".parse().unwrap())
                .is_empty(),
            "BOOTREPLY from an unconfigured server must be dropped"
        );
        assert_eq!(st.relay_counters["relay1"].responses, 0);

        // The same reply from the configured upstream server is forwarded.
        let reps = st.handle_relay_packet(&rogue, "10.10.0.2:67".parse().unwrap());
        assert_eq!(reps.len(), 1);
        assert_eq!(st.relay_counters["relay1"].responses, 1);

        // A reply whose giaddr names a different relay is not ours to forward,
        // even when it comes from the configured server.
        let mut foreign = rogue.clone();
        foreign[24..28].copy_from_slice(&[192, 168, 60, 1]);
        assert!(
            st.handle_relay_packet(&foreign, "10.10.0.2:67".parse().unwrap())
                .is_empty(),
            "BOOTREPLY for a foreign giaddr must be dropped"
        );
        assert_eq!(st.relay_counters["relay1"].responses, 1);
    }

    #[test]
    fn dhcp_batch4_server_id_decline_options_duration_and_persist() {
        assert_eq!(parse_lease_time_strict("1h30m").unwrap(), 5400);
        assert_eq!(parse_lease_time_strict("1w").unwrap(), 604_800);
        assert_eq!(parse_lease_time_strict("00:10:00").unwrap(), 600);
        assert_eq!(parse_lease_time_strict("1d02:00:00").unwrap(), 93_600);
        assert_eq!(parse_lease_time_strict("1w2d03:04:05").unwrap(), 788_645);
        assert!(parse_lease_time_strict("1x02:00:00").is_err());
        assert!(parse_lease_time_strict("1d02:75:00").is_err());
        assert!(parse_lease_time_strict("bogus").is_err());
        assert_eq!(parse_dhcp_option_value("1500").unwrap(), vec![0x05, 0xDC]);
        assert_eq!(parse_dhcp_option_value("'lan'").unwrap(), b"lan".to_vec());
        assert_eq!(parse_dhcp_option_value("0x0102").unwrap(), vec![0x01, 0x02]);

        let mut st = DhcpServerState::default();
        st.reconfigure(vec![DhcpServerConfig {
            name: "lan".into(),
            interface: "ether2".into(),
            server_id: Ipv4Addr::new(192, 168, 88, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Some(Ipv4Addr::new(192, 168, 88, 1)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 88, 1)],
            domain: None,
            lease_secs: 5400,
            ranges: vec![(
                Ipv4Addr::new(192, 168, 88, 100),
                Ipv4Addr::new(192, 168, 88, 102),
            )],
            static_leases: BTreeMap::new(),
            custom_options: vec![(26, vec![0x05, 0xDC])],
        }]);
        let now = Instant::now();
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];

        // [G-04] Request targeting another server ID must be silently ignored
        let mut other =
            make_client_packet(DHCPREQUEST, mac, Some(Ipv4Addr::new(192, 168, 88, 100)));
        other.pop();
        other.extend_from_slice(&[OPT_SERVER_ID, 4, 10, 9, 9, 9, OPT_END]);
        assert!(st.handle_packet(&other, now).is_none());

        // [G-06] Offer includes custom option 26 (MTU=1500)
        let offer = st
            .handle_packet(&make_client_packet(DHCPDISCOVER, mac, None), now)
            .unwrap();
        assert!(offer[240..].windows(4).any(|w| w == [26, 2, 0x05, 0xDC]));

        // [G-05] DHCPDECLINE quarantines .100 so next DISCOVER offers .101
        let _ = st
            .handle_packet(
                &make_client_packet(DHCPREQUEST, mac, Some(Ipv4Addr::new(192, 168, 88, 100))),
                now,
            )
            .unwrap();
        assert!(
            st.handle_packet(
                &make_client_packet(DHCPDECLINE, mac, Some(Ipv4Addr::new(192, 168, 88, 100))),
                now
            )
            .is_none()
        );
        let offer2 = st
            .handle_packet(
                &make_client_packet(DHCPDISCOVER, [0x02, 0, 0, 0, 0, 0x11], None),
                now,
            )
            .unwrap();
        assert_eq!(
            extract_reply_type_and_ip(&offer2),
            (DHCPOFFER, Ipv4Addr::new(192, 168, 88, 101))
        );

        // [G-03] Persist and reload leases
        let tmp = std::env::temp_dir().join("openros-dhcp-persist-test.tsv");
        let _ = st
            .handle_packet(
                &make_client_packet(
                    DHCPREQUEST,
                    [0x02, 0, 0, 0, 0, 0x11],
                    Some(Ipv4Addr::new(192, 168, 88, 101)),
                ),
                now,
            )
            .unwrap();
        st.persist_leases(&tmp, now);
        let mut st2 = DhcpServerState::default();
        st2.load_leases(&tmp, now);
        assert_eq!(st2.active_leases(now).len(), 1);
        assert_eq!(
            st2.active_leases(now)[0].ip,
            Ipv4Addr::new(192, 168, 88, 101)
        );
        let _ = std::fs::remove_file(&tmp);
    }
}
