//! Pure-Rust RFC 1157/3416 SNMPv1/v2c Agent (UDP port 161) for `/snmp` & `/snmp/community`.
//!
//! Serves live:
//! - MIB-II `system` (`1.3.6.1.2.1.1.*`)
//! - `IF-MIB` `ifTable` (`1.3.6.1.2.1.2.*`) & 64-bit `ifXTable` (`1.3.6.1.2.1.31.1.1.1.*`)
//! - `IP-MIB` `ipForwarding` & `ipAddrTable` (`1.3.6.1.2.1.4.*`)
//! - `HOST-RESOURCES-MIB` `hrSystem`, `hrStorage` (RAM & Disk), `hrDevice` & `hrProcessorTable` (`1.3.6.1.2.1.25.*`)
//! - `MIKROTIK-MIB` health, license, system resources & 64-bit interface stats (`1.3.6.1.4.1.14988.1.1.*`)
//!
//! Supports `GetRequest`, `GetNextRequest`, and RFC 3416 row-interleaved `GetBulkRequest`.
//! 100% safe Rust (`#![forbid(unsafe_code)]`), zero external ASN.1 crate dependencies.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;

/// Per-interface live SNMP telemetry (backing `ifTable`, `ifXTable`, and `mtxrInterfaceStatsTable`).
#[derive(Debug, Clone)]
pub struct SnmpIfaceEntry {
    pub index: u32,
    pub name: String,
    pub alias: String,
    pub kind: String,
    pub mtu: u32,
    pub mac: Vec<u8>,
    pub admin_up: bool,
    pub oper_up: bool,
    pub speed_mbps: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub rx_multicast: u64,
}

impl SnmpIfaceEntry {
    /// Received packets that were not multicast. Linux's `rx_packets`
    /// counts every received packet and `multicast` is the multicast
    /// subset of it, so the unicast counters must subtract that subset
    /// instead of reporting the total (which double-counts multicast
    /// next to `ifHCInMulticastPkts`).
    fn rx_unicast_packets(&self) -> u64 {
        self.rx_packets.saturating_sub(self.rx_multicast)
    }
}

impl Default for SnmpIfaceEntry {
    fn default() -> Self {
        Self {
            index: 1,
            name: String::new(),
            alias: String::new(),
            kind: "ether".into(),
            mtu: 1500,
            mac: Vec::new(),
            admin_up: true,
            oper_up: true,
            speed_mbps: 1000,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 0,
            tx_dropped: 0,
            rx_multicast: 0,
        }
    }
}

/// IPv4 address entry backing `IP-MIB::ipAddrTable` (`1.3.6.1.2.1.4.20.1.*`).
#[derive(Debug, Clone)]
pub struct SnmpIpAddrEntry {
    pub addr: Ipv4Addr,
    pub if_index: u32,
    pub netmask: Ipv4Addr,
}

#[derive(Debug, Clone)]
pub struct SnmpState {
    pub enabled: bool,
    pub live_linux_metrics: bool,
    pub communities: Vec<String>,
    /// [G-17] Optional per-community allowed client IP/CIDR list (empty = allow all).
    pub community_addresses: std::collections::BTreeMap<String, Vec<String>>,
    pub sys_name: String,
    pub sys_descr: String,
    pub sys_contact: String,
    pub sys_location: String,
    pub sys_note: String,
    pub board_name: String,
    pub serial_number: String,
    pub firmware_version: String,
    pub uptime_ticks: u32,
    pub cpu_model: String,
    pub cpu_loads: Vec<u32>,
    pub cpu_user_pct: u32,
    pub cpu_sys_pct: u32,
    pub cpu_idle_pct: u32,
    /// Raw Linux aggregate `/proc/stat` ticks: `[user, nice, sys, idle, iowait, irq, softirq]`.
    pub cpu_raw: [u32; 7],
    pub load_avg: [f64; 3],
    pub mem_total_kib: u64,
    pub mem_used_kib: u64,
    pub mem_buffers_kib: u64,
    pub mem_cached_kib: u64,
    pub mem_shared_kib: u64,
    pub disk_total_kib: u64,
    pub disk_used_kib: u64,
    pub process_count: u32,
    pub cpu_temp_decic: Option<i32>,
    pub ifaces: Vec<SnmpIfaceEntry>,
    pub ip_addrs: Vec<SnmpIpAddrEntry>,
}

impl Default for SnmpState {
    fn default() -> Self {
        Self {
            enabled: false,
            live_linux_metrics: false,
            communities: vec!["public".into()],
            community_addresses: std::collections::BTreeMap::new(),
            sys_name: "OpenROS".into(),
            sys_descr: format!(
                "RouterOS OpenROS-Rust {} (Linux next-20261229)",
                env!("CARGO_PKG_VERSION")
            ),
            sys_contact: String::new(),
            sys_location: String::new(),
            sys_note: String::new(),
            board_name: "OpenROS-Rust x86_64".into(),
            serial_number: "OPENROS-0001".into(),
            firmware_version: "next-20261229-openros-rust".into(),
            uptime_ticks: 0,
            cpu_model: "x86_64 CPU".into(),
            cpu_loads: vec![0],
            cpu_user_pct: 0,
            cpu_sys_pct: 0,
            cpu_idle_pct: 100,
            cpu_raw: [0; 7],
            load_avg: [0.0; 3],
            mem_total_kib: 512 * 1024,
            mem_used_kib: 64 * 1024,
            mem_buffers_kib: 0,
            mem_cached_kib: 0,
            mem_shared_kib: 0,
            disk_total_kib: 128 * 1024,
            disk_used_kib: 32 * 1024,
            process_count: 1,
            cpu_temp_decic: None,
            ifaces: Vec::new(),
            ip_addrs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpVal {
    Integer(i32),
    OctetString(Vec<u8>),
    Null,
    Oid(Vec<u32>),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

/// Previous per-core `/proc/stat` `(busy_jiffies, total_jiffies)` sample for delta CPU load %.
#[derive(Debug, Default, Clone)]
pub struct CpuSampleTracker {
    prev_cores: Vec<(u64, u64)>,
    prev_agg: Option<(u64, u64, u64, u64)>, // (user+nice, sys+irq+softirq, idle+iowait, total)
    last_sample: Option<Instant>,
}

fn ber_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn ber_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    ber_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn encode_int(v: i32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut i = 0;
    while i < 3 {
        if (bytes[i] == 0x00 && (bytes[i + 1] & 0x80) == 0)
            || (bytes[i] == 0xFF && (bytes[i + 1] & 0x80) != 0)
        {
            i += 1;
        } else {
            break;
        }
    }
    ber_tlv(0x02, &bytes[i..])
}

fn encode_u32_tagged(tag: u8, v: u32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut slice = &bytes[..];
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    let mut body = Vec::with_capacity(5);
    if slice[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(slice);
    ber_tlv(tag, &body)
}

fn encode_u64_tagged(tag: u8, v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut slice = &bytes[..];
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    let mut body = Vec::with_capacity(9);
    if slice[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(slice);
    ber_tlv(tag, &body)
}

fn encode_oid(oid: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    if oid.len() >= 2 {
        body.push((oid[0].saturating_mul(40) + oid[1]) as u8);
        for &arc in &oid[2..] {
            if arc == 0 {
                body.push(0);
            } else {
                let mut tmp = Vec::new();
                let mut v = arc;
                while v > 0 {
                    tmp.push((v & 0x7F) as u8);
                    v >>= 7;
                }
                tmp.reverse();
                for (idx, b) in tmp.iter().enumerate() {
                    body.push(if idx + 1 < tmp.len() { b | 0x80 } else { *b });
                }
            }
        }
    }
    ber_tlv(0x06, &body)
}

fn encode_val(v: &SnmpVal) -> Vec<u8> {
    match v {
        SnmpVal::Integer(n) => encode_int(*n),
        SnmpVal::OctetString(b) => ber_tlv(0x04, b),
        SnmpVal::Null => vec![0x05, 0x00],
        SnmpVal::Oid(o) => encode_oid(o),
        SnmpVal::IpAddress(ip) => ber_tlv(0x40, ip),
        SnmpVal::Counter32(n) => encode_u32_tagged(0x41, *n),
        SnmpVal::Gauge32(n) => encode_u32_tagged(0x42, *n),
        SnmpVal::TimeTicks(n) => encode_u32_tagged(0x43, *n),
        SnmpVal::Counter64(n) => encode_u64_tagged(0x46, *n),
        SnmpVal::NoSuchObject => vec![0x80, 0x00],
        SnmpVal::NoSuchInstance => vec![0x81, 0x00],
        SnmpVal::EndOfMibView => vec![0x82, 0x00],
    }
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    if *pos >= data.len() {
        return None;
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return None;
    }
    let l0 = data[*pos];
    *pos += 1;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let nbytes = (l0 & 0x7F) as usize;
        if nbytes == 0 || nbytes > 4 || *pos + nbytes > data.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..nbytes {
            l = (l << 8) | (data[*pos] as usize);
            *pos += 1;
        }
        l
    };
    if *pos + len > data.len() {
        return None;
    }
    let slice = &data[*pos..*pos + len];
    *pos += len;
    Some((tag, slice))
}

fn decode_int(body: &[u8]) -> i32 {
    if body.is_empty() {
        return 0;
    }
    let mut acc: i32 = if body[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in body {
        acc = (acc << 8) | i32::from(b);
    }
    acc
}

fn decode_oid(body: &[u8]) -> Option<Vec<u32>> {
    if body.is_empty() {
        return None;
    }
    let mut out = vec![u32::from(body[0] / 40), u32::from(body[0] % 40)];
    let mut i = 1usize;
    while i < body.len() {
        let mut val = 0u32;
        loop {
            if i >= body.len() {
                return None;
            }
            let b = body[i];
            i += 1;
            val = (val << 7) | u32::from(b & 0x7F);
            if b & 0x80 == 0 {
                break;
            }
        }
        out.push(val);
    }
    Some(out)
}

/// Convert an OpenROS interface kind into an IANA `ifType` integer.
pub fn kind_to_if_type(kind: &str) -> i32 {
    match kind {
        "ether" | "ethernet" | "macvlan" | "veth" => 6, // ethernetCsmacd
        "bridge" => 209,                                // bridge
        "vlan" => 135,                                  // l2vlan
        "bonding" => 161,                               // ieee8023adLag
        "wireguard" | "gre" | "ipip" | "6to4" | "vxlan" | "eoip" | "tun" => 131, // tunnel
        "pppoe-in" | "pppoe-out" | "l2tp-in" | "pptp-in" | "sstp-in" | "ovpn-in" | "ppp-in" => 23, // ppp
        "lo" | "loopback" => 24, // softwareLoopback
        _ => 6,
    }
}

/// Parse MAC string `"aa:bb:cc:dd:ee:ff"` into 6 raw bytes (empty for all-zero/L3 interfaces).
pub fn parse_mac_bytes(mac: &str) -> Vec<u8> {
    let bytes: Vec<u8> = mac
        .trim()
        .split(':')
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    if bytes.len() == 6 && bytes.iter().any(|&b| b != 0) {
        bytes
    } else {
        Vec::new()
    }
}

/// Encode current UTC time into RFC 2579 `DateAndTime` (8 bytes).
fn encode_rfc2579_date_utc(now_secs: u64) -> Vec<u8> {
    let days = (now_secs / 86_400) as i64;
    let rem = now_secs % 86_400;
    let hour = (rem / 3600) as u8;
    let min = ((rem % 3600) / 60) as u8;
    let sec = (rem % 60) as u8;

    // Howard Hinnant civil-from-days algorithm (UTC calendar date)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = (y + if month <= 2 { 1 } else { 0 }).clamp(1970, 9999) as u16;

    vec![
        (year >> 8) as u8,
        (year & 0xFF) as u8,
        month,
        day,
        hour,
        min,
        sec,
        0,
    ]
}

/// Scale KiB storage sizes so `hrStorageSize`/`hrStorageUsed` always fit positive `i32`.
fn scale_storage_kib(total_kib: u64, used_kib: u64) -> (i32, i32, i32) {
    let mut unit_bytes: u64 = 1024;
    let mut total_units = total_kib;
    let mut used_units = used_kib.min(total_kib);
    while total_units > i32::MAX as u64 && unit_bytes <= (1 << 24) {
        unit_bytes <<= 1;
        total_units >>= 1;
        used_units >>= 1;
    }
    (
        unit_bytes.min(i32::MAX as u64) as i32,
        total_units.min(i32::MAX as u64) as i32,
        used_units.min(i32::MAX as u64) as i32,
    )
}

/// Read live Linux `/sys/class/net/<name>` link state, speed, MTU, MAC, and 64-bit stats.
pub fn refresh_iface_from_sysfs(entry: &mut SnmpIfaceEntry) {
    let base = format!("/sys/class/net/{}", entry.name);
    if !std::path::Path::new(&base).exists() {
        return;
    }
    if let Ok(raw) = std::fs::read_to_string(format!("{base}/ifindex"))
        && let Ok(idx) = raw.trim().parse::<u32>()
        && idx > 0
    {
        entry.index = idx;
    }
    if let Ok(raw) = std::fs::read_to_string(format!("{base}/mtu"))
        && let Ok(m) = raw.trim().parse::<u32>()
        && m > 0
    {
        entry.mtu = m;
    }
    if let Ok(raw) = std::fs::read_to_string(format!("{base}/address")) {
        let parsed = parse_mac_bytes(&raw);
        if !parsed.is_empty() {
            entry.mac = parsed;
        }
    }
    // Parse IFF_UP (0x1) from /sys/class/net/<iface>/flags.
    // Note: Linux sysfs strips IFF_RUNNING from flags, so operstate + carrier determine oper_up.
    let flags_val = std::fs::read_to_string(format!("{base}/flags"))
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok());
    if let Some(fl) = flags_val {
        entry.admin_up = (fl & 0x1) != 0;
    }
    let operstate = std::fs::read_to_string(format!("{base}/operstate"))
        .ok()
        .map(|s| s.trim().to_ascii_lowercase());
    let carrier = std::fs::read_to_string(format!("{base}/carrier"))
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .map(|v| v != 0);

    if !entry.admin_up {
        entry.oper_up = false;
    } else if let Some(ref os) = operstate {
        entry.oper_up = match os.as_str() {
            "up" => true,
            // Virtual/tunnel/bridge/wireguard/ppp interfaces frequently report operstate=unknown
            // while admin UP and carrying traffic.
            "unknown" => carrier != Some(false),
            "down" | "lowerlayerdown" | "notpresent" | "testing" => false,
            _ => carrier.unwrap_or(true),
        };
    } else if let Some(c) = carrier {
        entry.oper_up = c;
    }

    // Read link speed in Mbps; virtual NICs (VirtIO, bridges, tunnels) often return -1 or EINVAL.
    let speed_mbps = std::fs::read_to_string(format!("{base}/speed"))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(u64::from(u32::MAX) as i64) as u32);
    entry.speed_mbps = speed_mbps.unwrap_or_else(|| match kind_to_if_type(&entry.kind) {
        23 => 100, // PPP / L2TP / PPTP / SSTP / OVPN
        _ => 1000, // Ethernet / VirtIO / Bridge / VLAN / WireGuard default 1 Gbps
    });

    let read_stat = |field: &str| -> u64 {
        std::fs::read_to_string(format!("{base}/statistics/{field}"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    entry.rx_bytes = read_stat("rx_bytes");
    entry.tx_bytes = read_stat("tx_bytes");
    entry.rx_packets = read_stat("rx_packets");
    entry.tx_packets = read_stat("tx_packets");
    entry.rx_errors = read_stat("rx_errors");
    entry.tx_errors = read_stat("tx_errors");
    entry.rx_dropped = read_stat("rx_dropped");
    entry.tx_dropped = read_stat("tx_dropped");
    entry.rx_multicast = read_stat("multicast");
}

/// Refresh live Linux `/proc` and `/sys` telemetry (uptime, RAM, per-core delta CPU, processes,
/// thermal sensors, and 64-bit interface counters) directly into `SnmpState`.
pub fn refresh_linux_fast_metrics(state: &mut SnmpState, cpu_tracker: &mut CpuSampleTracker) {
    if !state.live_linux_metrics {
        return;
    }

    // 1. Live uptime in TimeTicks (1/100th of a second, wrapping u32 per RFC 2578)
    if let Ok(raw) = std::fs::read_to_string("/proc/uptime")
        && let Some(secs) = raw
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
    {
        state.uptime_ticks = ((secs * 100.0) as u64 & 0xFFFF_FFFF) as u32;
    }

    // 2. Live memory from /proc/meminfo
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        let mut total = 0u64;
        let mut free = 0u64;
        let mut avail = None;
        let mut buffers = 0u64;
        let mut cached = 0u64;
        let mut shmem = 0u64;
        for line in meminfo.lines() {
            let mut it = line.split_whitespace();
            let key = it.next().unwrap_or("");
            let val = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            match key {
                "MemTotal:" => total = val,
                "MemFree:" => free = val,
                "MemAvailable:" => avail = Some(val),
                "Buffers:" => buffers = val,
                "Cached:" => cached = val,
                "Shmem:" => shmem = val,
                _ => {}
            }
        }
        if total > 0 {
            let eff_free =
                avail.unwrap_or_else(|| free.saturating_add(buffers).saturating_add(cached));
            state.mem_total_kib = total;
            state.mem_used_kib = total.saturating_sub(eff_free.min(total));
            state.mem_buffers_kib = buffers;
            state.mem_cached_kib = cached;
            state.mem_shared_kib = shmem;
        }
    }

    // 2b. Live load averages from /proc/loadavg (UCD-SNMP-MIB::laTable)
    if let Ok(raw) = std::fs::read_to_string("/proc/loadavg") {
        let vals: Vec<f64> = raw
            .split_whitespace()
            .take(3)
            .filter_map(|s| s.parse::<f64>().ok())
            .collect();
        if vals.len() == 3 {
            state.load_avg = [vals[0], vals[1], vals[2]];
        }
    }

    // 3. Live per-core & aggregate delta CPU load % from /proc/stat (sampled at >= 900ms intervals)
    let should_sample_cpu = cpu_tracker
        .last_sample
        .map(|t| t.elapsed() >= Duration::from_millis(900))
        .unwrap_or(true);
    if should_sample_cpu && let Ok(stat) = std::fs::read_to_string("/proc/stat") {
        let mut cur_cores: Vec<(u64, u64)> = Vec::new();
        for line in stat.lines() {
            let mut parts = line.split_whitespace();
            let Some(name) = parts.next() else {
                continue;
            };
            if !name.starts_with("cpu") {
                continue;
            }
            let nums: Vec<u64> = parts.filter_map(|p| p.parse().ok()).collect();
            if nums.len() < 4 {
                continue;
            }
            let user = nums.first().copied().unwrap_or(0);
            let nice = nums.get(1).copied().unwrap_or(0);
            let sys = nums.get(2).copied().unwrap_or(0);
            let idle = nums.get(3).copied().unwrap_or(0);
            let iowait = nums.get(4).copied().unwrap_or(0);
            let irq = nums.get(5).copied().unwrap_or(0);
            let softirq = nums.get(6).copied().unwrap_or(0);
            let total: u64 = nums.iter().sum();

            if name == "cpu" {
                state.cpu_raw = [
                    (user & 0xFFFF_FFFF) as u32,
                    (nice & 0xFFFF_FFFF) as u32,
                    (sys & 0xFFFF_FFFF) as u32,
                    (idle & 0xFFFF_FFFF) as u32,
                    (iowait & 0xFFFF_FFFF) as u32,
                    (irq & 0xFFFF_FFFF) as u32,
                    (softirq & 0xFFFF_FFFF) as u32,
                ];
                let agg_u = user.saturating_add(nice);
                let agg_s = sys.saturating_add(irq).saturating_add(softirq);
                let agg_i = idle.saturating_add(iowait);
                let (du, ds, di, dt) = if let Some((pu, ps, pi, pt)) = cpu_tracker.prev_agg {
                    (
                        agg_u.saturating_sub(pu),
                        agg_s.saturating_sub(ps),
                        agg_i.saturating_sub(pi),
                        total.saturating_sub(pt),
                    )
                } else {
                    (agg_u, agg_s, agg_i, total)
                };
                if let Some(up) = du.saturating_mul(100).checked_div(dt) {
                    let up = up.min(100) as u32;
                    let sp = ((ds.saturating_mul(100)) / dt).min(100) as u32;
                    let ip = ((di.saturating_mul(100)) / dt).min(100) as u32;
                    state.cpu_user_pct = up;
                    state.cpu_sys_pct = sp;
                    state.cpu_idle_pct = ip.min(100u32.saturating_sub(up.saturating_add(sp)));
                }
                cpu_tracker.prev_agg = Some((agg_u, agg_s, agg_i, total));
                continue;
            }
            let busy = total.saturating_sub(idle.saturating_add(iowait));
            cur_cores.push((busy, total));
        }
        if !cur_cores.is_empty() {
            let mut loads = Vec::with_capacity(cur_cores.len());
            for (idx, &(busy, total)) in cur_cores.iter().enumerate() {
                let pct = if let Some(&(p_busy, p_total)) = cpu_tracker.prev_cores.get(idx) {
                    let dt = total.saturating_sub(p_total);
                    let db = busy.saturating_sub(p_busy);
                    if let Some(p) = db.saturating_mul(100).checked_div(dt) {
                        p.min(100) as u32
                    } else {
                        state.cpu_loads.get(idx).copied().unwrap_or(0)
                    }
                } else {
                    busy.saturating_mul(100)
                        .checked_div(total)
                        .map(|p| p.min(100) as u32)
                        .unwrap_or(0)
                };
                loads.push(pct);
            }
            state.cpu_loads = loads;
            cpu_tracker.prev_cores = cur_cores;
            cpu_tracker.last_sample = Some(Instant::now());
        }
    }

    // 4. CPU model name (read once)
    if (state.cpu_model.is_empty() || state.cpu_model == "x86_64 CPU")
        && let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo")
    {
        for line in cpuinfo.lines() {
            if let Some((k, v)) = line.split_once(':')
                && k.trim() == "model name"
            {
                let model = v.trim();
                if !model.is_empty() {
                    state.cpu_model = model.to_string();
                    break;
                }
            }
        }
    }

    // 5. Kernel release / firmware version
    if let Ok(rel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        let r = rel.trim();
        if !r.is_empty() {
            state.firmware_version = r.to_string();
        }
    }

    // 6. Live process count from /proc
    if let Ok(rd) = std::fs::read_dir("/proc") {
        let count = rd
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
            })
            .count();
        if count > 0 {
            state.process_count = count as u32;
        }
    }

    // 7. Optional hardware temperature (thermal_zone or hwmon, in tenths of °C)
    let mut temp_decic = None;
    if let Ok(rd) = std::fs::read_dir("/sys/class/thermal") {
        for ent in rd.flatten() {
            if let Ok(raw) = std::fs::read_to_string(ent.path().join("temp"))
                && let Ok(mc) = raw.trim().parse::<i32>()
                && mc > 0
                && mc < 150_000
            {
                temp_decic = Some(mc / 100);
                break;
            }
        }
    }
    if temp_decic.is_none()
        && let Ok(rd) = std::fs::read_dir("/sys/class/hwmon")
    {
        for ent in rd.flatten() {
            if let Ok(raw) = std::fs::read_to_string(ent.path().join("temp1_input"))
                && let Ok(mc) = raw.trim().parse::<i32>()
                && mc > 0
                && mc < 150_000
            {
                temp_decic = Some(mc / 100);
                break;
            }
        }
    }
    state.cpu_temp_decic = temp_decic;

    // 8. Live 64-bit interface counters & link status from /sys/class/net/<iface>
    for iface in &mut state.ifaces {
        refresh_iface_from_sysfs(iface);
    }
}

fn build_mib(state: &SnmpState) -> BTreeMap<Vec<u32>, SnmpVal> {
    let mut mib = BTreeMap::new();

    // ---- 1. MIB-II system group (1.3.6.1.2.1.1.*) ----
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 1, 0],
        SnmpVal::OctetString(state.sys_descr.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 2, 0],
        SnmpVal::Oid(vec![1, 3, 6, 1, 4, 1, 14988, 1]),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 3, 0],
        SnmpVal::TimeTicks(state.uptime_ticks),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 4, 0],
        SnmpVal::OctetString(state.sys_contact.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 5, 0],
        SnmpVal::OctetString(state.sys_name.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 1, 6, 0],
        SnmpVal::OctetString(state.sys_location.as_bytes().to_vec()),
    );
    mib.insert(vec![1, 3, 6, 1, 2, 1, 1, 7, 0], SnmpVal::Integer(78)); // L2+L3+L4+L7 services
    mib.insert(vec![1, 3, 6, 1, 2, 1, 1, 8, 0], SnmpVal::TimeTicks(0)); // sysORLastChange
    // sysORTable (1.3.6.1.2.1.1.9.1.*) - advertised MIB capabilities
    let sys_or_entries: &[(u32, &[u32], &str)] = &[
        (1, &[1, 3, 6, 1, 6, 3, 1], "SNMPv2-MIB"),
        (2, &[1, 3, 6, 1, 2, 1, 31], "IF-MIB"),
        (3, &[1, 3, 6, 1, 2, 1, 4], "IP-MIB"),
        (4, &[1, 3, 6, 1, 2, 1, 25], "HOST-RESOURCES-MIB"),
        (5, &[1, 3, 6, 1, 4, 1, 2021], "UCD-SNMP-MIB"),
        (6, &[1, 3, 6, 1, 4, 1, 14988], "MIKROTIK-MIB"),
    ];
    for &(idx, oid_cap, descr) in sys_or_entries {
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 1, 9, 1, 1, idx],
            SnmpVal::Integer(idx as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 1, 9, 1, 2, idx],
            SnmpVal::Oid(oid_cap.to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 1, 9, 1, 3, idx],
            SnmpVal::OctetString(descr.as_bytes().to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 1, 9, 1, 4, idx],
            SnmpVal::TimeTicks(0),
        );
    }

    // ---- 2. IF-MIB ifTable (1.3.6.1.2.1.2.*) ----
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 2, 1, 0],
        SnmpVal::Integer(state.ifaces.len() as i32),
    );
    for iface in &state.ifaces {
        let i = iface.index;
        let speed_bps_32 = u64::from(iface.speed_mbps)
            .saturating_mul(1_000_000)
            .min(u64::from(u32::MAX)) as u32;
        let if_type = kind_to_if_type(&iface.kind);
        let admin_status = if iface.admin_up { 1 } else { 2 };
        let oper_status = if iface.oper_up { 1 } else { 2 };

        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 1, i],
            SnmpVal::Integer(i as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, i],
            SnmpVal::OctetString(iface.name.as_bytes().to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 3, i],
            SnmpVal::Integer(if_type),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 4, i],
            SnmpVal::Integer(iface.mtu.min(i32::MAX as u32) as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 5, i],
            SnmpVal::Gauge32(speed_bps_32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 6, i],
            SnmpVal::OctetString(iface.mac.clone()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, i],
            SnmpVal::Integer(admin_status),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, i],
            SnmpVal::Integer(oper_status),
        );
        mib.insert(vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 9, i], SnmpVal::TimeTicks(0));
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 10, i],
            SnmpVal::Counter32((iface.rx_bytes & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 11, i],
            SnmpVal::Counter32((iface.rx_unicast_packets() & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 12, i],
            SnmpVal::Counter32((iface.rx_multicast & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 13, i],
            SnmpVal::Counter32((iface.rx_dropped & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 14, i],
            SnmpVal::Counter32((iface.rx_errors & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 15, i],
            SnmpVal::Counter32(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 16, i],
            SnmpVal::Counter32((iface.tx_bytes & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 17, i],
            SnmpVal::Counter32((iface.tx_packets & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 18, i],
            SnmpVal::Counter32(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 19, i],
            SnmpVal::Counter32((iface.tx_dropped & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 20, i],
            SnmpVal::Counter32((iface.tx_errors & 0xFFFF_FFFF) as u32),
        );
        mib.insert(vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 21, i], SnmpVal::Gauge32(0));
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 22, i],
            SnmpVal::Oid(vec![0, 0]),
        );
    }

    // ---- 3. IP-MIB (1.3.6.1.2.1.4.*) ----
    mib.insert(vec![1, 3, 6, 1, 2, 1, 4, 1, 0], SnmpVal::Integer(1)); // ipForwarding = forwarding
    mib.insert(vec![1, 3, 6, 1, 2, 1, 4, 2, 0], SnmpVal::Integer(64)); // ipDefaultTTL
    for ip_e in &state.ip_addrs {
        let [a, b, c, d] = ip_e.addr.octets();
        let o_a = u32::from(a);
        let o_b = u32::from(b);
        let o_c = u32::from(c);
        let o_d = u32::from(d);
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 4, 20, 1, 1, o_a, o_b, o_c, o_d],
            SnmpVal::IpAddress([a, b, c, d]),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 4, 20, 1, 2, o_a, o_b, o_c, o_d],
            SnmpVal::Integer(ip_e.if_index as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 4, 20, 1, 3, o_a, o_b, o_c, o_d],
            SnmpVal::IpAddress(ip_e.netmask.octets()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 4, 20, 1, 4, o_a, o_b, o_c, o_d],
            SnmpVal::Integer(1),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 4, 20, 1, 5, o_a, o_b, o_c, o_d],
            SnmpVal::Integer(65535),
        );
    }

    // ---- 4. HOST-RESOURCES-MIB (1.3.6.1.2.1.25.*) ----
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // hrSystem
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 1, 1, 0],
        SnmpVal::TimeTicks(state.uptime_ticks),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 1, 2, 0],
        SnmpVal::OctetString(encode_rfc2579_date_utc(now_secs)),
    );
    mib.insert(vec![1, 3, 6, 1, 2, 1, 25, 1, 5, 0], SnmpVal::Gauge32(1)); // hrSystemNumUsers
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 1, 6, 0],
        SnmpVal::Gauge32(state.process_count.max(1)),
    );
    mib.insert(vec![1, 3, 6, 1, 2, 1, 25, 1, 7, 0], SnmpVal::Integer(0)); // hrSystemMaxProcesses

    // hrStorage: hrMemorySize.0 (KiB) + hrStorageTable (RouterOS indices: 65536=main memory, 131073=system disk)
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 2, 0],
        SnmpVal::Integer(state.mem_total_kib.min(i32::MAX as u64) as i32),
    );
    let (mem_unit, mem_size, mem_used) = scale_storage_kib(state.mem_total_kib, state.mem_used_kib);
    let mem_idx = 65_536u32;
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 1, mem_idx],
        SnmpVal::Integer(mem_idx as i32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 2, mem_idx],
        SnmpVal::Oid(vec![1, 3, 6, 1, 2, 1, 25, 2, 1, 2]), // hrStorageRam
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 3, mem_idx],
        SnmpVal::OctetString(b"main memory".to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 4, mem_idx],
        SnmpVal::Integer(mem_unit),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, mem_idx],
        SnmpVal::Integer(mem_size),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, mem_idx],
        SnmpVal::Integer(mem_used),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 7, mem_idx],
        SnmpVal::Counter32(0),
    );

    let (disk_unit, disk_size, disk_used) =
        scale_storage_kib(state.disk_total_kib, state.disk_used_kib);
    let disk_idx = 131_073u32;
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 1, disk_idx],
        SnmpVal::Integer(disk_idx as i32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 2, disk_idx],
        SnmpVal::Oid(vec![1, 3, 6, 1, 2, 1, 25, 2, 1, 4]), // hrStorageFixedDisk
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 3, disk_idx],
        SnmpVal::OctetString(b"system disk".to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 4, disk_idx],
        SnmpVal::Integer(disk_unit),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5, disk_idx],
        SnmpVal::Integer(disk_size),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, disk_idx],
        SnmpVal::Integer(disk_used),
    );
    mib.insert(
        vec![1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 7, disk_idx],
        SnmpVal::Counter32(0),
    );

    // hrDeviceTable + hrProcessorTable (1-based per CPU core)
    let cpu_loads = if state.cpu_loads.is_empty() {
        vec![0u32]
    } else {
        state.cpu_loads.clone()
    };
    for (idx0, load) in cpu_loads.iter().enumerate() {
        let c = (idx0 + 1) as u32;
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 1, c],
            SnmpVal::Integer(c as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 2, c],
            SnmpVal::Oid(vec![1, 3, 6, 1, 2, 1, 25, 3, 1, 3]), // hrDeviceProcessor
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 3, c],
            SnmpVal::OctetString(state.cpu_model.as_bytes().to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 4, c],
            SnmpVal::Oid(vec![0, 0]),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 5, c],
            SnmpVal::Integer(2),
        ); // running
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 6, c],
            SnmpVal::Counter32(0),
        );

        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 1, c],
            SnmpVal::Oid(vec![0, 0]),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, c],
            SnmpVal::Integer((*load).min(100) as i32),
        );
    }

    // ---- 5. IF-MIB ifXTable (1.3.6.1.2.1.31.1.1.1.*) - 64-bit traffic counters ----
    for iface in &state.ifaces {
        let i = iface.index;
        let is_physical = matches!(iface.kind.as_str(), "ether" | "ethernet");
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, i],
            SnmpVal::OctetString(iface.name.as_bytes().to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 2, i],
            SnmpVal::Counter32((iface.rx_multicast & 0xFFFF_FFFF) as u32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 3, i],
            SnmpVal::Counter32(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 4, i],
            SnmpVal::Counter32(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 5, i],
            SnmpVal::Counter32(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, i],
            SnmpVal::Counter64(iface.rx_bytes),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 7, i],
            SnmpVal::Counter64(iface.rx_unicast_packets()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 8, i],
            SnmpVal::Counter64(iface.rx_multicast),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 9, i],
            SnmpVal::Counter64(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10, i],
            SnmpVal::Counter64(iface.tx_bytes),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 11, i],
            SnmpVal::Counter64(iface.tx_packets),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 12, i],
            SnmpVal::Counter64(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 13, i],
            SnmpVal::Counter64(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 14, i],
            SnmpVal::Integer(1),
        ); // linkUpDownTrapEnable
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15, i],
            SnmpVal::Gauge32(iface.speed_mbps),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 16, i],
            SnmpVal::Integer(2),
        ); // promiscuousMode = false
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 17, i],
            SnmpVal::Integer(if is_physical { 1 } else { 2 }),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18, i],
            SnmpVal::OctetString(iface.alias.as_bytes().to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 19, i],
            SnmpVal::TimeTicks(0),
        );
    }
    mib.insert(vec![1, 3, 6, 1, 2, 1, 31, 1, 5, 0], SnmpVal::TimeTicks(0)); // ifTableLastChange

    // ---- 6. SNMP-FRAMEWORK-MIB (1.3.6.1.6.3.10.2.1.*) ----
    mib.insert(
        vec![1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0],
        SnmpVal::OctetString(vec![0x80, 0x00, 0x3a, 0x8c, 0x04, 0x4f, 0x52, 0x4f, 0x53]),
    );
    mib.insert(vec![1, 3, 6, 1, 6, 3, 10, 2, 1, 2, 0], SnmpVal::Integer(1)); // snmpEngineBoots
    mib.insert(
        vec![1, 3, 6, 1, 6, 3, 10, 2, 1, 3, 0],
        SnmpVal::Integer(((state.uptime_ticks / 100) as i32).max(0)),
    ); // snmpEngineTime (seconds)
    mib.insert(
        vec![1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0],
        SnmpVal::Integer(1472),
    ); // snmpEngineMaxMessageSize

    // ---- 6b. UCD-SNMP-MIB (1.3.6.1.4.1.2021.*) - Memory, Disk, Load Average & CPU Stats ----
    let mem_avail_kib = state.mem_total_kib.saturating_sub(state.mem_used_kib);
    // UCD memory (.2021.4.*)
    mib.insert(vec![1, 3, 6, 1, 4, 1, 2021, 4, 3, 0], SnmpVal::Integer(0)); // memTotalSwap
    mib.insert(vec![1, 3, 6, 1, 4, 1, 2021, 4, 4, 0], SnmpVal::Integer(0)); // memAvailSwap
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 4, 5, 0],
        SnmpVal::Integer(state.mem_total_kib.min(i32::MAX as u64) as i32),
    ); // memTotalReal
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 4, 6, 0],
        SnmpVal::Integer(mem_avail_kib.min(i32::MAX as u64) as i32),
    ); // memAvailReal
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 4, 11, 0],
        SnmpVal::Integer(mem_avail_kib.min(i32::MAX as u64) as i32),
    ); // memTotalFree
    mib.insert(vec![1, 3, 6, 1, 4, 1, 2021, 4, 12, 0], SnmpVal::Integer(0)); // memMinimumSwap
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 4, 13, 0],
        SnmpVal::Integer(state.mem_shared_kib.min(i32::MAX as u64) as i32),
    ); // memShared
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 4, 14, 0],
        SnmpVal::Integer(state.mem_buffers_kib.min(i32::MAX as u64) as i32),
    ); // memBuffer
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 4, 15, 0],
        SnmpVal::Integer(state.mem_cached_kib.min(i32::MAX as u64) as i32),
    ); // memCached

    // UCD dskTable (.2021.9.1.*)
    let disk_avail_kib = state.disk_total_kib.saturating_sub(state.disk_used_kib);
    let disk_pct = state
        .disk_used_kib
        .saturating_mul(100)
        .checked_div(state.disk_total_kib)
        .map(|p| p.min(100) as i32)
        .unwrap_or(0);
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 1, 1],
        SnmpVal::Integer(1),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 2, 1],
        SnmpVal::OctetString(b"/".to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 3, 1],
        SnmpVal::OctetString(b"system disk".to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 4, 1],
        SnmpVal::Integer(0),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 5, 1],
        SnmpVal::Integer(-1),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 6, 1],
        SnmpVal::Integer(state.disk_total_kib.min(i32::MAX as u64) as i32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 7, 1],
        SnmpVal::Integer(disk_avail_kib.min(i32::MAX as u64) as i32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 8, 1],
        SnmpVal::Integer(state.disk_used_kib.min(i32::MAX as u64) as i32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 9, 1],
        SnmpVal::Integer(disk_pct),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 10, 1],
        SnmpVal::Integer(0),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 11, 1],
        SnmpVal::Gauge32((state.disk_total_kib & 0xFFFF_FFFF) as u32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 12, 1],
        SnmpVal::Gauge32((state.disk_total_kib >> 32) as u32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 13, 1],
        SnmpVal::Gauge32((disk_avail_kib & 0xFFFF_FFFF) as u32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 14, 1],
        SnmpVal::Gauge32((disk_avail_kib >> 32) as u32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 15, 1],
        SnmpVal::Gauge32((state.disk_used_kib & 0xFFFF_FFFF) as u32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 16, 1],
        SnmpVal::Gauge32((state.disk_used_kib >> 32) as u32),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 100, 1],
        SnmpVal::Integer(0),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 9, 1, 101, 1],
        SnmpVal::OctetString(Vec::new()),
    );

    // UCD laTable (.2021.10.1.*)
    let la_names = ["Load-1", "Load-5", "Load-15"];
    for (idx0, &name) in la_names.iter().enumerate() {
        let idx = (idx0 + 1) as u32;
        let val = state.load_avg[idx0];
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 2021, 10, 1, 1, idx],
            SnmpVal::Integer(idx as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 2021, 10, 1, 2, idx],
            SnmpVal::OctetString(name.as_bytes().to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 2021, 10, 1, 3, idx],
            SnmpVal::OctetString(format!("{val:.2}").into_bytes()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 2021, 10, 1, 4, idx],
            SnmpVal::OctetString(b"12.00".to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 2021, 10, 1, 5, idx],
            SnmpVal::Integer((val * 100.0).round() as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 2021, 10, 1, 100, idx],
            SnmpVal::Integer(0),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 2021, 10, 1, 101, idx],
            SnmpVal::OctetString(Vec::new()),
        );
    }

    // UCD systemStats (.2021.11.*)
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 9, 0],
        SnmpVal::Integer(state.cpu_user_pct.min(100) as i32),
    ); // ssCpuUser
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 10, 0],
        SnmpVal::Integer(state.cpu_sys_pct.min(100) as i32),
    ); // ssCpuSystem
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 11, 0],
        SnmpVal::Integer(state.cpu_idle_pct.min(100) as i32),
    ); // ssCpuIdle
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 50, 0],
        SnmpVal::Counter32(state.cpu_raw[0]),
    ); // ssCpuRawUser
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 51, 0],
        SnmpVal::Counter32(state.cpu_raw[1]),
    ); // ssCpuRawNice
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 52, 0],
        SnmpVal::Counter32(state.cpu_raw[2]),
    ); // ssCpuRawSystem
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 53, 0],
        SnmpVal::Counter32(state.cpu_raw[3]),
    ); // ssCpuRawIdle
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 54, 0],
        SnmpVal::Counter32(state.cpu_raw[4]),
    ); // ssCpuRawWait
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 55, 0],
        SnmpVal::Counter32(state.cpu_raw[2]),
    ); // ssCpuRawKernel
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 56, 0],
        SnmpVal::Counter32(state.cpu_raw[5]),
    ); // ssCpuRawInterrupt
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 2021, 11, 61, 0],
        SnmpVal::Counter32(state.cpu_raw[6]),
    ); // ssCpuRawSoftIRQ

    // ---- 7. MIKROTIK-MIB (1.3.6.1.4.1.14988.1.1.*) ----
    // mtxrHealth (only populate when real thermal sensor is present)
    if let Some(temp) = state.cpu_temp_decic {
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 10, 0],
            SnmpVal::Integer(temp),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 11, 0],
            SnmpVal::Integer(temp),
        );
    }

    // mtxrLicense
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 4, 1, 0],
        SnmpVal::OctetString(b"OROS-RUST".to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 4, 2, 0],
        SnmpVal::OctetString(b"7.x".to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 4, 3, 0],
        SnmpVal::Integer(6),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 4, 4, 0],
        SnmpVal::OctetString(
            format!("7.3 (OpenROS-Rust {})", env!("CARGO_PKG_VERSION")).into_bytes(),
        ),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 4, 5, 0],
        SnmpVal::OctetString(Vec::new()),
    );

    // mtxrSystem
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 1, 0],
        SnmpVal::Integer(0),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 3, 0],
        SnmpVal::OctetString(state.serial_number.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 4, 0],
        SnmpVal::OctetString(state.firmware_version.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 5, 0],
        SnmpVal::OctetString(state.sys_note.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 6, 0],
        SnmpVal::OctetString(format!("OpenROS-Rust {}", env!("CARGO_PKG_VERSION")).into_bytes()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 7, 0],
        SnmpVal::OctetString(state.firmware_version.as_bytes().to_vec()),
    );
    mib.insert(
        vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 8, 0],
        SnmpVal::OctetString(state.board_name.as_bytes().to_vec()),
    );

    // mtxrInterfaceStatsTable (1.3.6.1.4.1.14988.1.1.14.1.1.*)
    for iface in &state.ifaces {
        let i = iface.index;
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 14, 1, 1, 1, i],
            SnmpVal::Integer(i as i32),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 14, 1, 1, 2, i],
            SnmpVal::OctetString(iface.name.as_bytes().to_vec()),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 14, 1, 1, 31, i],
            SnmpVal::Counter64(iface.rx_bytes),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 14, 1, 1, 32, i],
            SnmpVal::Counter64(iface.rx_packets),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 14, 1, 1, 33, i],
            SnmpVal::Counter64(iface.tx_bytes),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 14, 1, 1, 34, i],
            SnmpVal::Counter64(iface.tx_packets),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 14, 1, 1, 61, i],
            SnmpVal::Counter64(iface.rx_bytes),
        );
        mib.insert(
            vec![1, 3, 6, 1, 4, 1, 14988, 1, 1, 14, 1, 1, 62, i],
            SnmpVal::Counter64(iface.tx_bytes),
        );
    }

    mib
}

fn next_mib_entry<'a>(
    mib: &'a BTreeMap<Vec<u32>, SnmpVal>,
    after: &[u32],
    allow_counter64: bool,
) -> Option<(&'a Vec<u32>, &'a SnmpVal)> {
    mib.range((
        std::ops::Bound::Excluded(after.to_vec()),
        std::ops::Bound::Unbounded,
    ))
    .find(|(_, v)| allow_counter64 || !matches!(v, SnmpVal::Counter64(_)))
}

fn encode_vb(oid: &[u32], val: &SnmpVal) -> Vec<u8> {
    let mut vb = encode_oid(oid);
    vb.extend_from_slice(&encode_val(val));
    ber_tlv(0x30, &vb)
}

fn snmp_peer_matches_cidr(peer: std::net::IpAddr, cidr: &str) -> bool {
    let cidr = cidr.trim();
    if cidr.is_empty() || cidr == "0.0.0.0/0" || cidr == "::/0" {
        return true;
    }
    let peer = match peer {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        other => other,
    };
    let (net_s, pfx_opt) = match cidr.split_once('/') {
        Some((n, p)) => (n.trim(), Some(p.trim())),
        None => (cidr, None),
    };
    let Ok(net_ip) = net_s.parse::<std::net::IpAddr>() else {
        return false;
    };
    match (peer, net_ip) {
        (std::net::IpAddr::V4(p4), std::net::IpAddr::V4(n4)) => {
            let pfx: u32 = match pfx_opt {
                Some(ps) => match ps.parse::<u32>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            let mask = if pfx == 0 {
                0u32
            } else {
                u32::MAX.checked_shl(32 - pfx).unwrap_or(0)
            };
            (u32::from(p4) & mask) == (u32::from(n4) & mask)
        }
        (std::net::IpAddr::V6(p6), std::net::IpAddr::V6(n6)) => {
            let pfx: u32 = match pfx_opt {
                Some(ps) => match ps.parse::<u32>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            let mask = if pfx == 0 {
                0u128
            } else {
                u128::MAX.checked_shl(128 - pfx).unwrap_or(0)
            };
            (u128::from(p6) & mask) == (u128::from(n6) & mask)
        }
        _ => false,
    }
}

/// Process a single SNMPv1/v2c UDP request packet and return the encoded GetResponse packet.
pub fn handle_snmp_packet(req: &[u8], state: &SnmpState) -> Option<Vec<u8>> {
    handle_snmp_packet_from(req, state, None)
}

/// Process a single SNMPv1/v2c UDP request packet with source IP ACL enforcement (`[G-17]`).
pub fn handle_snmp_packet_from(
    req: &[u8],
    state: &SnmpState,
    peer_ip: Option<std::net::IpAddr>,
) -> Option<Vec<u8>> {
    if !state.enabled {
        return None;
    }
    let mut pos = 0usize;
    let (seq_tag, seq_body) = read_tlv(req, &mut pos)?;
    if seq_tag != 0x30 {
        return None;
    }
    let mut spos = 0usize;
    let (ver_tag, ver_body) = read_tlv(seq_body, &mut spos)?;
    if ver_tag != 0x02 {
        return None;
    }
    let version = decode_int(ver_body);
    if version != 0 && version != 1 {
        return None;
    }
    let (comm_tag, comm_body) = read_tlv(seq_body, &mut spos)?;
    if comm_tag != 0x04 {
        return None;
    }
    let community = std::str::from_utf8(comm_body).ok()?;
    if !state.communities.iter().any(|c| c == community) {
        return None;
    }
    if let Some(ip) = peer_ip
        && !ip.is_loopback()
        && let Some(allowed) = state.community_addresses.get(community)
        && !allowed.is_empty()
        && !allowed.iter().any(|c| snmp_peer_matches_cidr(ip, c))
    {
        return None;
    }
    let (pdu_tag, pdu_body) = read_tlv(seq_body, &mut spos)?;
    if !matches!(pdu_tag, 0xA0 | 0xA1 | 0xA5) {
        return None;
    }
    // GetBulkRequest (0xA5) is SNMPv2c+ only
    if pdu_tag == 0xA5 && version == 0 {
        return None;
    }
    let mut ppos = 0usize;
    let (_, req_id_b) = read_tlv(pdu_body, &mut ppos)?;
    let (_, non_rep_b) = read_tlv(pdu_body, &mut ppos)?;
    let (_, max_rep_b) = read_tlv(pdu_body, &mut ppos)?;
    let (vb_tag, vb_body) = read_tlv(pdu_body, &mut ppos)?;
    if vb_tag != 0x30 {
        return None;
    }
    let non_repeaters = decode_int(non_rep_b).max(0) as usize;
    let max_rep = if pdu_tag == 0xA5 {
        decode_int(max_rep_b).clamp(0, 64) as usize
    } else {
        1
    };

    let mut req_oids = Vec::new();
    let mut vpos = 0usize;
    while vpos < vb_body.len() {
        let Some((vt, vitem)) = read_tlv(vb_body, &mut vpos) else {
            break;
        };
        if vt != 0x30 {
            continue;
        }
        let mut ipos = 0usize;
        if let Some((ot, obody)) = read_tlv(vitem, &mut ipos)
            && ot == 0x06
            && let Some(oid) = decode_oid(obody)
        {
            req_oids.push(oid);
        }
    }

    let mib = build_mib(state);
    let allow_c64 = version != 0;
    let mut out_vbs: Vec<(Vec<u32>, SnmpVal)> = Vec::new();
    let mut err_status = 0i32;
    let mut err_index = 0i32;

    match pdu_tag {
        0xA0 => {
            // GetRequest
            for (i, oid) in req_oids.iter().enumerate() {
                if let Some(val) = mib.get(oid) {
                    if !allow_c64 && matches!(val, SnmpVal::Counter64(_)) {
                        err_status = 2; // noSuchName in SNMPv1
                        err_index = (i + 1) as i32;
                        out_vbs.push((oid.clone(), SnmpVal::Null));
                    } else {
                        out_vbs.push((oid.clone(), val.clone()));
                    }
                } else if version == 0 {
                    err_status = 2; // noSuchName
                    err_index = (i + 1) as i32;
                    out_vbs.push((oid.clone(), SnmpVal::Null));
                } else {
                    // Distinguish noSuchInstance vs noSuchObject when parent column exists
                    let has_sibling = oid.len() > 1 && {
                        let parent = &oid[..oid.len() - 1];
                        mib.range(parent.to_vec()..)
                            .next()
                            .is_some_and(|(k, _)| k.starts_with(parent))
                    };
                    out_vbs.push((
                        oid.clone(),
                        if has_sibling {
                            SnmpVal::NoSuchInstance
                        } else {
                            SnmpVal::NoSuchObject
                        },
                    ));
                }
            }
        }
        0xA1 => {
            // GetNextRequest
            for (i, oid) in req_oids.iter().enumerate() {
                if let Some((next_oid, val)) = next_mib_entry(&mib, oid, allow_c64) {
                    out_vbs.push((next_oid.clone(), val.clone()));
                } else if version == 0 {
                    err_status = 2; // noSuchName
                    err_index = (i + 1) as i32;
                    out_vbs.push((oid.clone(), SnmpVal::Null));
                } else {
                    out_vbs.push((oid.clone(), SnmpVal::EndOfMibView));
                }
            }
        }
        0xA5 => {
            // RFC 3416 §4.2.3 GetBulkRequest:
            // 1) First N = min(non_repeaters, req_oids.len()) OIDs get one GetNext each.
            let n_non_rep = non_repeaters.min(req_oids.len());
            let mut approx_bytes = 48usize + community.len();
            const MAX_UDP_PAYLOAD: usize = 1380;

            for oid in &req_oids[..n_non_rep] {
                let (k, v) = if let Some((next_oid, val)) = next_mib_entry(&mib, oid, true) {
                    (next_oid.clone(), val.clone())
                } else {
                    (oid.clone(), SnmpVal::EndOfMibView)
                };
                approx_bytes += encode_vb(&k, &v).len();
                out_vbs.push((k, v));
            }

            // 2) Remaining repeaters are stepped ROW-BY-ROW up to max_rep repetitions.
            let repeaters = &req_oids[n_non_rep..];
            if !repeaters.is_empty() && max_rep > 0 {
                let mut cursors: Vec<Vec<u32>> = repeaters.to_vec();
                let mut ended: Vec<bool> = vec![false; repeaters.len()];

                for rep in 0..max_rep {
                    let mut row: Vec<(Vec<u32>, SnmpVal)> = Vec::with_capacity(repeaters.len());
                    let mut row_bytes = 0usize;
                    let mut all_ended = true;

                    for idx in 0..repeaters.len() {
                        if ended[idx] {
                            let item = (cursors[idx].clone(), SnmpVal::EndOfMibView);
                            row_bytes += encode_vb(&item.0, &item.1).len();
                            row.push(item);
                        } else if let Some((next_oid, val)) =
                            next_mib_entry(&mib, &cursors[idx], true)
                        {
                            cursors[idx] = next_oid.clone();
                            all_ended = false;
                            let item = (next_oid.clone(), val.clone());
                            row_bytes += encode_vb(&item.0, &item.1).len();
                            row.push(item);
                        } else {
                            ended[idx] = true;
                            let item = (cursors[idx].clone(), SnmpVal::EndOfMibView);
                            row_bytes += encode_vb(&item.0, &item.1).len();
                            row.push(item);
                        }
                    }

                    // Keep response within safe single-UDP-packet MTU after at least 1 row
                    if rep > 0 && approx_bytes + row_bytes > MAX_UDP_PAYLOAD {
                        break;
                    }
                    approx_bytes += row_bytes;
                    out_vbs.extend(row);
                    if all_ended {
                        break;
                    }
                }
            }
        }
        _ => return None,
    }

    let mut vbs_encoded = Vec::new();
    for (oid, val) in out_vbs {
        vbs_encoded.extend_from_slice(&encode_vb(&oid, &val));
    }
    let mut pdu_out = Vec::new();
    // Echo request-id bytes verbatim so 5-byte unsigned request-ids from Net-SNMP/LibreNMS match
    pdu_out.extend_from_slice(&ber_tlv(0x02, req_id_b));
    pdu_out.extend_from_slice(&encode_int(err_status));
    pdu_out.extend_from_slice(&encode_int(err_index));
    pdu_out.extend_from_slice(&ber_tlv(0x30, &vbs_encoded));

    let mut msg_out = Vec::new();
    msg_out.extend_from_slice(&encode_int(version));
    msg_out.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg_out.extend_from_slice(&ber_tlv(0xA2, &pdu_out));
    Some(ber_tlv(0x30, &msg_out))
}

/// Build an SNMPv2c GetRequest packet for testing and diagnostics.
pub fn build_get_request(community: &str, req_id: i32, oid: &[u32]) -> Vec<u8> {
    let mut vb = encode_oid(oid);
    vb.extend_from_slice(&encode_val(&SnmpVal::Null));
    let vbs = ber_tlv(0x30, &ber_tlv(0x30, &vb));
    let mut pdu = encode_int(req_id);
    pdu.extend_from_slice(&encode_int(0));
    pdu.extend_from_slice(&encode_int(0));
    pdu.extend_from_slice(&vbs);
    let mut msg = encode_int(1); // SNMPv2c
    msg.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&ber_tlv(0xA0, &pdu));
    ber_tlv(0x30, &msg)
}

/// Build an SNMPv2c GetBulkRequest packet for testing and diagnostics.
pub fn build_get_bulk_request(
    community: &str,
    req_id: i32,
    non_repeaters: i32,
    max_repetitions: i32,
    oids: &[&[u32]],
) -> Vec<u8> {
    let mut vbs_body = Vec::new();
    for oid in oids {
        let mut vb = encode_oid(oid);
        vb.extend_from_slice(&encode_val(&SnmpVal::Null));
        vbs_body.extend_from_slice(&ber_tlv(0x30, &vb));
    }
    let mut pdu = encode_int(req_id);
    pdu.extend_from_slice(&encode_int(non_repeaters));
    pdu.extend_from_slice(&encode_int(max_repetitions));
    pdu.extend_from_slice(&ber_tlv(0x30, &vbs_body));
    let mut msg = encode_int(1); // SNMPv2c
    msg.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&ber_tlv(0xA5, &pdu));
    ber_tlv(0x30, &msg)
}

/// Run the async UDP SNMP agent on `bind_addr` (typically `0.0.0.0:161`).
pub async fn serve_udp(
    bind_addr: SocketAddr,
    state: Arc<Mutex<SnmpState>>,
    max_requests: Option<u32>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let mut buf = [0u8; 4096];
    let mut handled = 0u32;
    let mut cpu_tracker = CpuSampleTracker::default();
    let mut last_refresh: Option<Instant> = None;

    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let snap = {
            let mut st = state.lock().expect("snmp mutex poisoned");
            if st.enabled
                && st.live_linux_metrics
                && last_refresh
                    .map(|t| t.elapsed() >= Duration::from_millis(250))
                    .unwrap_or(true)
            {
                refresh_linux_fast_metrics(&mut st, &mut cpu_tracker);
                last_refresh = Some(Instant::now());
            }
            st.clone()
        };
        if let Some(resp) = handle_snmp_packet_from(&buf[..n], &snap, Some(peer.ip())) {
            let _ = sock.send_to(&resp, peer).await;
        }
        handled += 1;
        if let Some(limit) = max_requests
            && handled >= limit
        {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_response_varbinds(resp: &[u8]) -> Vec<(Vec<u32>, u8, Vec<u8>)> {
        let mut pos = 0;
        let (t, seq) = read_tlv(resp, &mut pos).unwrap();
        assert_eq!(t, 0x30);
        let mut sp = 0;
        let _ = read_tlv(seq, &mut sp).unwrap(); // version
        let _ = read_tlv(seq, &mut sp).unwrap(); // community
        let (pt, pdu) = read_tlv(seq, &mut sp).unwrap();
        assert_eq!(pt, 0xA2);
        let mut pp = 0;
        let _ = read_tlv(pdu, &mut pp).unwrap(); // req_id
        let _ = read_tlv(pdu, &mut pp).unwrap(); // err_status
        let _ = read_tlv(pdu, &mut pp).unwrap(); // err_index
        let (vt, vbl) = read_tlv(pdu, &mut pp).unwrap();
        assert_eq!(vt, 0x30);
        let mut out = Vec::new();
        let mut vp = 0;
        while vp < vbl.len() {
            let (it, item) = read_tlv(vbl, &mut vp).unwrap();
            assert_eq!(it, 0x30);
            let mut ip = 0;
            let (ot, ob) = read_tlv(item, &mut ip).unwrap();
            assert_eq!(ot, 0x06);
            let oid = decode_oid(ob).unwrap();
            let (val_t, val_b) = read_tlv(item, &mut ip).unwrap();
            out.push((oid, val_t, val_b.to_vec()));
        }
        out
    }

    fn decode_u64_be(b: &[u8]) -> u64 {
        let mut acc = 0u64;
        for &byte in b {
            acc = (acc << 8) | u64::from(byte);
        }
        acc
    }

    #[test]
    fn snmp_get_and_if_mib_admin_oper_and_64bit_counters() {
        let mut st = SnmpState {
            enabled: true,
            sys_name: "CoreRouter-ID".into(),
            mem_total_kib: 2_097_152,
            mem_used_kib: 524_288,
            disk_total_kib: 131_072,
            disk_used_kib: 16_384,
            cpu_loads: vec![14, 27],
            ..Default::default()
        };
        st.ifaces.push(SnmpIfaceEntry {
            index: 2,
            name: "ether1".into(),
            alias: "WAN-Uplink".into(),
            kind: "ether".into(),
            mtu: 1500,
            mac: vec![0x02, 0x1d, 0xbe, 0x22, 0x5b, 0xb1],
            admin_up: true,
            oper_up: true,
            speed_mbps: 1000,
            rx_bytes: 5_000_000_123, // > 32-bit!
            tx_bytes: 9_876_543_210,
            rx_packets: 1_234_567,
            tx_packets: 2_345_678,
            ..Default::default()
        });
        st.ip_addrs.push(SnmpIpAddrEntry {
            addr: Ipv4Addr::new(192, 168, 88, 1),
            if_index: 2,
            netmask: Ipv4Addr::new(255, 255, 255, 0),
        });

        // 1. sysName & wrong community rejection
        let req = build_get_request("public", 42, &[1, 3, 6, 1, 2, 1, 1, 5, 0]);
        let resp = handle_snmp_packet(&req, &st).expect("valid SNMP response");
        let vbs = decode_response_varbinds(&resp);
        assert_eq!(vbs[0].2, b"CoreRouter-ID");
        assert!(
            handle_snmp_packet(
                &build_get_request("wrong", 43, &[1, 3, 6, 1, 2, 1, 1, 5, 0]),
                &st
            )
            .is_none()
        );

        // 2. ifAdminStatus (.7.2) = 1 (up) and ifOperStatus (.8.2) = 1 (up)
        let admin_vbs = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 44, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 2]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(admin_vbs[0].1, 0x02);
        assert_eq!(decode_int(&admin_vbs[0].2), 1);

        let oper_vbs = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 45, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 2]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(decode_int(&oper_vbs[0].2), 1);

        // 3. 64-bit ifHCInOctets (.31.1.1.1.6.2) & ifHCOutOctets (.31.1.1.1.10.2) & ifHighSpeed (.15.2)
        let hc_in = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 46, &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 2]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(hc_in[0].1, 0x46); // Counter64
        assert_eq!(decode_u64_be(&hc_in[0].2), 5_000_000_123);

        let hc_out = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 47, &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10, 2]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(hc_out[0].1, 0x46);
        assert_eq!(decode_u64_be(&hc_out[0].2), 9_876_543_210);

        let high_spd = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 48, &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15, 2]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(high_spd[0].1, 0x42); // Gauge32
        assert_eq!(decode_u64_be(&high_spd[0].2), 1000);

        // 4. HOST-RESOURCES-MIB: hrMemorySize, hrStorageTable (65536=RAM, 131073=Disk), hrProcessorLoad
        let mem = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 49, &[1, 3, 6, 1, 2, 1, 25, 2, 2, 0]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(decode_int(&mem[0].2), 2_097_152);

        let ram_used = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 50, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6, 65536]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(decode_int(&ram_used[0].2), 524_288);

        let disk_descr = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 51, &[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 3, 131073]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(disk_descr[0].2, b"system disk");

        let cpu1 = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 52, &[1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1]),
                &st,
            )
            .unwrap(),
        );
        let cpu2 = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 53, &[1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 2]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(decode_int(&cpu1[0].2), 14);
        assert_eq!(decode_int(&cpu2[0].2), 27);

        // 4b. UCD-SNMP-MIB: memTotalReal, dskPercent, ssCpuIdle
        let ucd_mem = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 55, &[1, 3, 6, 1, 4, 1, 2021, 4, 5, 0]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(decode_int(&ucd_mem[0].2), 2_097_152);
        let ucd_dsk_pct = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 56, &[1, 3, 6, 1, 4, 1, 2021, 9, 1, 9, 1]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(decode_int(&ucd_dsk_pct[0].2), 12); // 16384 / 131072 = 12%

        // 5. MIKROTIK-MIB board name & 64-bit interface stats
        let board = decode_response_varbinds(
            &handle_snmp_packet(
                &build_get_request("public", 54, &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 7, 8, 0]),
                &st,
            )
            .unwrap(),
        );
        assert_eq!(board[0].2, b"OpenROS-Rust x86_64");
    }

    #[test]
    fn snmp_getbulk_interleaves_rows_and_honors_non_repeaters() {
        let mut st = SnmpState {
            enabled: true,
            sys_name: "BulkRouter".into(),
            ..Default::default()
        };
        for idx in 1..=2u32 {
            st.ifaces.push(SnmpIfaceEntry {
                index: idx,
                name: format!("ether{idx}"),
                admin_up: true,
                oper_up: idx == 1,
                ..Default::default()
            });
        }
        // non_repeaters=1 (sysDescr -> sysName), repeaters=[ifAdminStatus, ifOperStatus], max_rep=2
        let req = build_get_bulk_request(
            "public",
            99,
            1,
            2,
            &[
                &[1, 3, 6, 1, 2, 1, 1, 4, 0], // next is sysName (.1.5.0)
                &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7],
                &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8],
            ],
        );
        let resp = handle_snmp_packet(&req, &st).expect("bulk response");
        let vbs = decode_response_varbinds(&resp);
        // Expected order per RFC 3416:
        // [0] sysName.0
        // [1] ifAdminStatus.1, [2] ifOperStatus.1   (row 1)
        // [3] ifAdminStatus.2, [4] ifOperStatus.2   (row 2)
        assert_eq!(vbs.len(), 5);
        assert_eq!(vbs[0].0, vec![1, 3, 6, 1, 2, 1, 1, 5, 0]);
        assert_eq!(vbs[1].0, vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 1]);
        assert_eq!(vbs[2].0, vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1]);
        assert_eq!(decode_int(&vbs[2].2), 1); // ether1 UP
        assert_eq!(vbs[3].0, vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 2]);
        assert_eq!(vbs[4].0, vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 2]);
        assert_eq!(decode_int(&vbs[4].2), 2); // ether2 DOWN
    }

    #[test]
    fn snmp_full_mib_walk_and_live_linux_metrics_succeed() {
        let mut st = SnmpState {
            enabled: true,
            live_linux_metrics: true,
            ..Default::default()
        };
        // Discover at least one real interface on Linux host if present
        if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
            for (idx, ent) in rd.flatten().enumerate() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name == "lo" {
                    continue;
                }
                st.ifaces.push(SnmpIfaceEntry {
                    index: (idx + 2) as u32,
                    name,
                    ..Default::default()
                });
            }
        }
        let mut tracker = CpuSampleTracker::default();
        refresh_linux_fast_metrics(&mut st, &mut tracker);
        assert!(
            st.mem_total_kib > 0,
            "live /proc/meminfo must populate mem_total_kib"
        );
        assert!(
            !st.cpu_loads.is_empty(),
            "live /proc/stat must populate per-core cpu_loads"
        );
        if let Some(first_if) = st.ifaces.first() {
            assert!(
                first_if.speed_mbps > 0,
                "speed_mbps must be positive even on VirtIO"
            );
            assert!(
                first_if.admin_up,
                "active Linux interface should report admin_up=true"
            );
            assert!(
                first_if.oper_up,
                "active Linux interface should report oper_up=true"
            );
        }

        // Full SNMPv2c GetBulk walk from 1.3.6.1 must advance strictly monotonically and fit UDP MTU
        let mut cursor = vec![1, 3, 6, 1];
        let mut seen = 0usize;
        for step in 0..200 {
            let req = build_get_bulk_request("public", 100 + step, 0, 25, &[&cursor]);
            let resp = handle_snmp_packet(&req, &st).expect("bulk step response");
            assert!(
                resp.len() <= 1472,
                "SNMP response {}B exceeded UDP MTU",
                resp.len()
            );
            let vbs = decode_response_varbinds(&resp);
            assert!(!vbs.is_empty());
            let mut hit_end = false;
            for (oid, tag, _) in &vbs {
                if *tag == 0x82 {
                    hit_end = true;
                    break;
                }
                assert!(
                    *oid > cursor,
                    "OID must strictly increase: {oid:?} <= {cursor:?}"
                );
                cursor = oid.clone();
                seen += 1;
            }
            if hit_end {
                break;
            }
        }
        assert!(
            seen >= 30,
            "expected full MIB walk to expose >= 30 OIDs, got {seen}"
        );
    }

    #[test]
    fn rx_multicast_is_not_counted_as_unicast() {
        let mut st = SnmpState {
            enabled: true,
            ..Default::default()
        };
        st.ifaces.push(SnmpIfaceEntry {
            index: 2,
            name: "ether1".into(),
            kind: "ether".into(),
            rx_packets: 1_000,
            rx_multicast: 250,
            ..Default::default()
        });
        let mib = build_mib(&st);
        // ifInUcastPkts / ifInNUcastPkts
        assert_eq!(
            mib.get(&vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 11, 2]),
            Some(&SnmpVal::Counter32(750))
        );
        assert_eq!(
            mib.get(&vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 12, 2]),
            Some(&SnmpVal::Counter32(250))
        );
        // ifHCInUcastPkts / ifHCInMulticastPkts
        assert_eq!(
            mib.get(&vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 7, 2]),
            Some(&SnmpVal::Counter64(750))
        );
        assert_eq!(
            mib.get(&vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 8, 2]),
            Some(&SnmpVal::Counter64(250))
        );
    }
}
