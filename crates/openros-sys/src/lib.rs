//! OS abstraction layer for OpenROS-Rust.
//!
//! All kernel/network operations go through [`SystemBackend`], enabling:
//! - Linux next-20261229 (`linux-next`) backend (`rtnetlink` / `nftables` / `dnsmasq`)
//! - In-memory [`MockBackend`] for fast cross-platform development & CI testing
//! - Future alternative OS backends (e.g., FreeBSD) without touching the engine.

pub mod ethtool_sfp;
pub mod i2c;
pub mod linux;
pub mod routerboard;
pub mod wwan;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceRecord {
    pub name: String,
    pub kind: String,
    pub mtu: u32,
    pub mac: String,
    pub running: bool,
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceListRecord {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub include: String,
    #[serde(default)]
    pub exclude: String,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceListMemberRecord {
    pub id: String,
    pub list: String,
    pub interface: String,
    #[serde(default)]
    pub comment: String,
}

/// Compute the network address for an IPv4 CIDR (e.g. `192.168.88.1/24` -> `192.168.88.0`).
/// For `/32`, returns the IP itself unless an explicit peer network is specified.
pub fn compute_ipv4_network(cidr: &str) -> String {
    if let Some((IpAddr::V4(ip), prefix)) = openros_model::Value::parse_cidr(cidr) {
        let mask: u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let net = Ipv4Addr::from(u32::from(ip) & mask);
        net.to_string()
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpAddressRecord {
    pub id: String,
    pub address: String,
    #[serde(default)]
    pub network: String,
    pub interface: String,
    #[serde(default)]
    pub dynamic: bool,
    pub disabled: bool,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRecord {
    pub id: String,
    pub dst_address: String,
    pub gateway: String,
    #[serde(default)]
    pub interface: String,
    pub distance: u8,
    #[serde(default)]
    pub blackhole: bool,
    #[serde(default)]
    pub dynamic: bool,
    /// Origin of a kernel route as a RouterOS-style label (`bgp`, `connect`, `dhcp`, ...).
    /// Empty for routes configured through OpenROS.
    #[serde(default)]
    pub protocol: String,
    pub disabled: bool,
    pub comment: String,
    /// RouterOS route scope: how far this route may be used to resolve
    /// another route's gateway (connected=10, static default=30).
    #[serde(default = "default_route_scope")]
    pub scope: u8,
    /// RouterOS target-scope: the largest scope a route resolving this
    /// route's gateway may have.
    #[serde(default = "default_route_target_scope")]
    pub target_scope: u8,
    /// RouterOS check-gateway: "", "ping" or "arp". A failing check makes
    /// the route inactive without deleting its configuration.
    #[serde(default)]
    pub check_gateway: String,
    /// Runtime state: false while check-gateway fails or the gateway does
    /// not resolve. Recomputed by the daemon; persisted value is a hint.
    #[serde(default = "default_true")]
    pub active: bool,
}

pub fn default_route_scope() -> u8 {
    30
}

pub fn default_route_target_scope() -> u8 {
    10
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeRecord {
    pub id: String,
    pub name: String,
    #[serde(default = "default_mtu")]
    pub mtu: u32,
    #[serde(default)]
    pub vlan_filtering: bool,
    #[serde(default = "default_pvid")]
    pub pvid: u16,
    #[serde(default = "default_frame_types")]
    pub frame_types: String,
    #[serde(default = "default_true")]
    pub ingress_filtering: bool,
    #[serde(default = "default_protocol_mode")]
    pub protocol_mode: String,
    #[serde(default)]
    pub igmp_snooping: bool,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub comment: String,
}

fn default_mtu() -> u32 {
    1500
}

fn default_frame_types() -> String {
    "admit-all".into()
}

fn default_true() -> bool {
    true
}

fn default_protocol_mode() -> String {
    "none".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgePortRecord {
    pub id: String,
    pub bridge: String,
    pub interface: String,
    #[serde(default = "default_pvid")]
    pub pvid: u16,
    #[serde(default = "default_frame_types")]
    pub frame_types: String,
    #[serde(default = "default_true")]
    pub ingress_filtering: bool,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub comment: String,
}

fn default_pvid() -> u16 {
    1
}

#[derive(Debug, Clone, Default)]
pub struct BridgeUpdate {
    pub name: Option<String>,
    pub mtu: Option<u32>,
    pub vlan_filtering: Option<bool>,
    pub pvid: Option<u16>,
    pub frame_types: Option<String>,
    pub ingress_filtering: Option<bool>,
    pub protocol_mode: Option<String>,
    pub igmp_snooping: Option<bool>,
    pub disabled: Option<bool>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BridgePortUpdate {
    pub bridge: Option<String>,
    pub interface: Option<String>,
    pub pvid: Option<u16>,
    pub frame_types: Option<String>,
    pub ingress_filtering: Option<bool>,
    pub disabled: Option<bool>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct VlanUpdate {
    pub name: Option<String>,
    pub interface: Option<String>,
    pub vlan_id: Option<u16>,
    pub mtu: Option<u32>,
    pub disabled: Option<bool>,
    pub comment: Option<String>,
}

/// Expand a RouterOS VLAN ID list string like `"10,20-22,100"` into sorted unique VLAN IDs.
pub fn expand_vlan_ids(raw: &str) -> Vec<u16> {
    let mut set = std::collections::BTreeSet::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                for v in lo.max(1)..=hi.min(4094) {
                    set.insert(v);
                }
            }
        } else if let Ok(v) = part.parse::<u16>()
            && (1..=4094).contains(&v)
        {
            set.insert(v);
        }
    }
    set.into_iter().collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDiskInfo {
    pub slot: String,
    pub device: String,
    pub interface: String,
    pub model: String,
    pub serial: String,
    pub size_bytes: u64,
    pub fs: String,
    pub label: String,
    pub uuid: String,
    pub mount_point: String,
    pub free_bytes: Option<u64>,
    pub use_pct: Option<u32>,
    pub read_ops: u64,
    pub read_bytes: u64,
    pub write_ops: u64,
    pub write_bytes: u64,
    pub is_cdrom: bool,
}

fn parse_blkid_map() -> BTreeMap<String, (String, String, String)> {
    let mut map = BTreeMap::new();
    let blkid_bin = if std::path::Path::new("/bin/blkid").exists() {
        "/bin/blkid"
    } else if std::path::Path::new("/sbin/blkid").exists() {
        "/sbin/blkid"
    } else {
        "blkid"
    };
    let Ok(out) = std::process::Command::new(blkid_bin).output() else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((dev, rest)) = line.split_once(':') else {
            continue;
        };
        let mut fs = String::new();
        let mut label = String::new();
        let mut uuid = String::new();
        for tok in rest.split_whitespace() {
            if let Some(v) = tok.strip_prefix("TYPE=") {
                fs = v.trim_matches('"').to_string();
            } else if let Some(v) = tok.strip_prefix("LABEL=") {
                label = v.trim_matches('"').to_string();
            } else if let Some(v) = tok.strip_prefix("UUID=") {
                uuid = v.trim_matches('"').to_string();
            }
        }
        map.insert(dev.trim().to_string(), (fs, label, uuid));
    }
    map
}

pub fn df_kib(path: &str) -> Option<(u64, u64, u32)> {
    let df_bin = if std::path::Path::new("/bin/df").exists() {
        "/bin/df"
    } else {
        "df"
    };
    let out = std::process::Command::new(df_bin)
        .args(["-Pk", path])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().skip(1).last()?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 {
        return None;
    }
    let total_kib = cols[1].parse::<u64>().ok()?;
    let avail_kib = cols[3].parse::<u64>().ok()?;
    let pct = cols[4].trim_end_matches('%').parse::<u32>().unwrap_or(0);
    Some((total_kib, avail_kib, pct))
}

/// Discover attached storage block devices from Linux `/sys/block`, `/proc/mounts`, and `blkid`.
pub fn discover_block_disks() -> Vec<BlockDiskInfo> {
    let mut disks = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return disks;
    };
    let blkid = parse_blkid_map();
    let mut mounts: Vec<(String, String)> = Vec::new();
    if let Ok(m) = std::fs::read_to_string("/proc/mounts") {
        for line in m.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2 && cols[0].starts_with("/dev/") {
                mounts.push((cols[0].to_string(), cols[1].to_string()));
            }
        }
    }

    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| {
            !n.starts_with("loop")
                && !n.starts_with("ram")
                && !n.starts_with("zram")
                && !n.starts_with("dm-")
                && !n.starts_with("nbd")
        })
        .collect();
    names.sort();

    for name in names {
        let sys_dir = format!("/sys/block/{name}");
        let sectors = std::fs::read_to_string(format!("{sys_dir}/size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let size_bytes = sectors.saturating_mul(512);
        if size_bytes == 0 {
            continue;
        }
        let dev_path = format!("/dev/{name}");
        let is_cdrom = name.starts_with("sr");
        let interface = if name.starts_with("vd") {
            "virtio".to_string()
        } else if name.starts_with("nvme") {
            "nvme".to_string()
        } else if is_cdrom {
            "cdrom".to_string()
        } else if name.starts_with("mmcblk") {
            "mmc".to_string()
        } else if name.starts_with("hd") {
            "ide".to_string()
        } else {
            let dev_link = std::fs::canonicalize(format!("{sys_dir}/device"))
                .ok()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            if dev_link.contains("usb") {
                "usb".to_string()
            } else if dev_link.contains("virtio") {
                "virtio-scsi".to_string()
            } else if dev_link.contains("ata") {
                "sata".to_string()
            } else {
                "scsi".to_string()
            }
        };

        let model = std::fs::read_to_string(format!("{sys_dir}/device/model"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| match interface.as_str() {
                "virtio" => "VirtIO Block Disk".into(),
                "nvme" => "NVMe Disk".into(),
                "cdrom" => "Optical Drive".into(),
                _ => "Block Disk".into(),
            });
        let serial = std::fs::read_to_string(format!("{sys_dir}/device/serial"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        // Check whole-disk and partition mount points & blkid metadata
        let mut mount_point = String::new();
        let mut fs = String::new();
        let mut label = String::new();
        let mut uuid = String::new();

        let candidates = [
            dev_path.clone(),
            format!("{dev_path}2"),
            format!("{dev_path}p2"),
            format!("{dev_path}1"),
            format!("{dev_path}p1"),
        ];
        for cand in &candidates {
            if mount_point.is_empty()
                && let Some((_, mp)) = mounts.iter().find(|(d, _)| d == cand)
            {
                mount_point = mp.clone();
            }
            if fs.is_empty()
                && let Some((f, l, u)) = blkid.get(cand)
            {
                fs = f.clone();
                label = l.clone();
                uuid = u.clone();
            }
        }

        let (free_bytes, use_pct) = if !mount_point.is_empty() {
            if let Some((_, avail_kib, pct)) = df_kib(&mount_point) {
                (Some(avail_kib.saturating_mul(1024)), Some(pct))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let mut read_ops = 0u64;
        let mut read_bytes = 0u64;
        let mut write_ops = 0u64;
        let mut write_bytes = 0u64;
        if let Ok(stat) = std::fs::read_to_string(format!("{sys_dir}/stat")) {
            let cols: Vec<u64> = stat
                .split_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if cols.len() >= 7 {
                read_ops = cols[0];
                read_bytes = cols[2].saturating_mul(512);
                write_ops = cols[4];
                write_bytes = cols[6].saturating_mul(512);
            }
        }

        disks.push(BlockDiskInfo {
            slot: name,
            device: dev_path,
            interface,
            model,
            serial,
            size_bytes,
            fs,
            label,
            uuid,
            mount_point,
            free_bytes,
            use_pct,
            read_ops,
            read_bytes,
            write_ops,
            write_bytes,
            is_cdrom,
        });
    }
    disks
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanRecord {
    pub id: String,
    pub name: String,
    pub interface: String,
    pub vlan_id: u16,
    #[serde(default = "default_mtu")]
    pub mtu: u32,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6AddressRecord {
    pub id: String,
    pub address: String,
    pub interface: String,
    pub disabled: bool,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6RouteRecord {
    pub id: String,
    pub dst_address: String,
    pub gateway: String,
    pub distance: u8,
    pub disabled: bool,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpRecord {
    pub id: String,
    pub address: String,
    pub mac_address: String,
    pub interface: String,
    #[serde(default = "default_vrf_main")]
    pub vrf: String,
    #[serde(default = "default_arp_status")]
    pub status: String,
    pub dynamic: bool,
    pub disabled: bool,
    pub comment: String,
}

fn default_vrf_main() -> String {
    "main".into()
}

fn default_arp_status() -> String {
    "reachable".into()
}

/// Built-in IANA timezone catalog `(name, utc_offset_seconds)`.
pub const IANA_TIMEZONES: &[(&str, i32)] = &[
    ("UTC", 0),
    ("GMT", 0),
    ("Asia/Jakarta", 7 * 3600),
    ("Asia/Pontianak", 7 * 3600),
    ("Asia/Makassar", 8 * 3600),
    ("Asia/Jayapura", 9 * 3600),
    ("Asia/Singapore", 8 * 3600),
    ("Asia/Kuala_Lumpur", 8 * 3600),
    ("Asia/Bangkok", 7 * 3600),
    ("Asia/Ho_Chi_Minh", 7 * 3600),
    ("Asia/Manila", 8 * 3600),
    ("Asia/Hong_Kong", 8 * 3600),
    ("Asia/Shanghai", 8 * 3600),
    ("Asia/Taipei", 8 * 3600),
    ("Asia/Tokyo", 9 * 3600),
    ("Asia/Seoul", 9 * 3600),
    ("Asia/Kolkata", 5 * 3600 + 1800),
    ("Asia/Dhaka", 6 * 3600),
    ("Asia/Karachi", 5 * 3600),
    ("Asia/Dubai", 4 * 3600),
    ("Asia/Riyadh", 3 * 3600),
    ("Asia/Tehran", 3 * 3600 + 1800),
    ("Asia/Jerusalem", 2 * 3600),
    ("Europe/London", 0),
    ("Europe/Dublin", 0),
    ("Europe/Lisbon", 0),
    ("Europe/Amsterdam", 3600),
    ("Europe/Berlin", 3600),
    ("Europe/Paris", 3600),
    ("Europe/Rome", 3600),
    ("Europe/Madrid", 3600),
    ("Europe/Zurich", 3600),
    ("Europe/Warsaw", 3600),
    ("Europe/Athens", 2 * 3600),
    ("Europe/Helsinki", 2 * 3600),
    ("Europe/Kyiv", 2 * 3600),
    ("Europe/Istanbul", 3 * 3600),
    ("Europe/Moscow", 3 * 3600),
    ("Africa/Cairo", 2 * 3600),
    ("Africa/Johannesburg", 2 * 3600),
    ("Africa/Nairobi", 3 * 3600),
    ("Africa/Lagos", 3600),
    ("America/New_York", -5 * 3600),
    ("America/Toronto", -5 * 3600),
    ("America/Chicago", -6 * 3600),
    ("America/Mexico_City", -6 * 3600),
    ("America/Denver", -7 * 3600),
    ("America/Phoenix", -7 * 3600),
    ("America/Los_Angeles", -8 * 3600),
    ("America/Vancouver", -8 * 3600),
    ("America/Anchorage", -9 * 3600),
    ("Pacific/Honolulu", -10 * 3600),
    ("America/Sao_Paulo", -3 * 3600),
    ("America/Buenos_Aires", -3 * 3600),
    ("America/Santiago", -4 * 3600),
    ("America/Bogota", -5 * 3600),
    ("Australia/Perth", 8 * 3600),
    ("Australia/Adelaide", 9 * 3600 + 1800),
    ("Australia/Brisbane", 10 * 3600),
    ("Australia/Sydney", 10 * 3600),
    ("Australia/Melbourne", 10 * 3600),
    ("Pacific/Auckland", 12 * 3600),
    ("manual", 0),
];

pub fn timezone_offset_secs(name: &str) -> Option<i32> {
    if let Some((_, off)) = IANA_TIMEZONES
        .iter()
        .find(|(tz, _)| tz.eq_ignore_ascii_case(name.trim()))
    {
        return Some(*off);
    }
    parse_utc_offset(name)
}

pub fn parse_utc_offset(raw: &str) -> Option<i32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        (-1i32, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (1i32, r)
    } else {
        (1i32, s)
    };
    let (hh, mm) = rest.split_once(':')?;
    let h: i32 = hh.parse().ok()?;
    let m: i32 = mm.parse().ok()?;
    if h > 14 || m >= 60 {
        return None;
    }
    Some(sign * (h * 3600 + m * 60))
}

pub fn format_utc_offset(secs: i32) -> String {
    let sign = if secs < 0 { '-' } else { '+' };
    let abs_mins = secs.unsigned_abs() / 60;
    format!("{sign}{:02}:{:02}", abs_mins / 60, abs_mins % 60)
}

/// Convert Unix epoch seconds + UTC offset seconds into `(YYYY-MM-DD, HH:MM:SS)` using civil calendar math.
pub fn format_epoch_civil(unix_secs: i64, offset_secs: i32) -> (String, String) {
    let local = unix_secs + i64::from(offset_secs);
    let days = local.div_euclid(86_400);
    let sod = local.rem_euclid(86_400);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    (
        format!("{y:04}-{m:02}-{d:02}"),
        format!("{hh:02}:{mm:02}:{ss:02}"),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfRecord {
    pub id: String,
    pub name: String,
    pub interfaces: Vec<String>,
    pub table: u32,
    pub comment: String,
}

/// First routing table id handed out to a VRF created without `table=`.
pub const VRF_TABLE_ID_BASE: u32 = 100;

/// Linux reserves these routing table ids: 0 (unspec), 253 (default),
/// 254 (main) and 255 (local). A VRF must never claim one of them, or its
/// routes would land in a table the rest of the system already uses.
pub fn vrf_table_id_is_reserved(table: u32) -> bool {
    matches!(table, 0 | 253 | 254 | 255)
}

/// Lowest free VRF table id at or above [`VRF_TABLE_ID_BASE`], skipping ids
/// already owned by an existing VRF and the reserved ids. Returns `None`
/// only when the whole u32 space above the base is exhausted; the scan
/// stops after at most `existing.len() + 4` steps because every step either
/// passes an id an existing VRF owns or one of the reserved ids.
pub fn next_free_vrf_table_id(existing: &[VrfRecord]) -> Option<u32> {
    let mut candidate = VRF_TABLE_ID_BASE;
    loop {
        if !vrf_table_id_is_reserved(candidate) && !existing.iter().any(|v| v.table == candidate) {
            return Some(candidate);
        }
        candidate = candidate.checked_add(1)?;
    }
}

/// Validate a VRF about to be created against the existing ones. Sharing a
/// table id would merge two routing domains into one kernel table, so a
/// duplicate is refused instead of silently accepted.
pub fn check_vrf_add(existing: &[VrfRecord], name: &str, table: u32) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("VRF name cannot be empty".into());
    }
    if existing.iter().any(|v| v.name == name) {
        return Err(format!("VRF '{name}' already exists"));
    }
    if vrf_table_id_is_reserved(table) {
        return Err(format!(
            "VRF table {table} is reserved (0=unspec, 253=default, 254=main, 255=local)"
        ));
    }
    if let Some(owner) = existing.iter().find(|v| v.table == table) {
        return Err(format!(
            "VRF table {table} is already used by VRF '{}'",
            owner.name
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleRecord {
    pub id: String,
    pub table: String, // "filter" | "nat" | "mangle" | "raw"
    pub chain: String,
    pub action: String,
    pub params: BTreeMap<String, String>,
    pub disabled: bool,
    pub comment: String,
}

/// Largest address-list entry set accepted by an atomic replace.
/// Bounds the in-memory set a bulk refresh can install on small
/// routers; single-entry `add_address_list` is unchanged.
pub const MAX_ADDRESS_LIST_ENTRIES: usize = 300_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressListRecord {
    pub id: String,
    pub list: String,
    pub address: String,
    pub disabled: bool,
    pub comment: String,
    #[serde(default)]
    pub created_at: u32,
}

fn current_epoch_secs_u32() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpPoolRecord {
    pub id: String,
    pub name: String,
    pub ranges: String,
    #[serde(default)]
    pub next_pool: String,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolUsedRecord {
    pub id: String,
    pub pool: String,
    pub address: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub info: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub total: u32,
    pub used: u32,
    pub available: u32,
}

pub const POOL_USED_STATE_PATH: &str = "/run/openros-pool-used.json";

/// Parse all ranges of a pool (and optionally follow `next-pool` chain without cycles).
pub fn expand_pool_ranges(
    pools: &[IpPoolRecord],
    pool_name: &str,
    follow_next: bool,
) -> Vec<(String, Ipv4Addr, Ipv4Addr)> {
    let mut out = Vec::new();
    let mut visited = std::collections::BTreeSet::new();
    let mut cur = pool_name.trim().to_string();
    while !cur.is_empty() && cur != "none" && visited.insert(cur.clone()) {
        let Some(p) = pools.iter().find(|p| p.name == cur) else {
            break;
        };
        for part in p.ranges.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok((s, e)) = linux::parse_pool_range(part) {
                out.push((p.name.clone(), s, e));
            }
        }
        if !follow_next {
            break;
        }
        cur = p.next_pool.trim().to_string();
    }
    out
}

/// Count total usable addresses in a single pool (not counting next-pool).
pub fn pool_total_count(pool: &IpPoolRecord) -> u32 {
    let mut total: u64 = 0;
    for part in pool
        .ranges
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok((s, e)) = linux::parse_pool_range(part) {
            total = total.saturating_add((u32::from(e) as u64) - (u32::from(s) as u64) + 1);
        }
    }
    total.min(u32::MAX as u64) as u32
}

/// Read persisted runtime IP Pool allocations (VPN/PPP sessions) from `/run/openros-pool-used.json`.
pub fn read_runtime_pool_used() -> Vec<PoolUsedRecord> {
    std::fs::read_to_string(POOL_USED_STATE_PATH)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<PoolUsedRecord>>(&raw).ok())
        .unwrap_or_default()
}

/// Persist runtime IP Pool allocations to `/run/openros-pool-used.json`.
pub fn write_runtime_pool_used(records: &[PoolUsedRecord]) {
    if let Ok(json) = serde_json::to_string_pretty(records) {
        let _ = std::fs::write(POOL_USED_STATE_PATH, json);
    }
}

/// Combined live pool allocations: runtime VPN/PPP allocations + DHCP leases that fall inside pools.
pub fn list_all_pool_used(
    pools: &[IpPoolRecord],
    dhcp_leases: &[DhcpLeaseRecord],
) -> Vec<PoolUsedRecord> {
    let mut out = read_runtime_pool_used();
    let mut seen_ips: std::collections::BTreeSet<String> =
        out.iter().map(|r| r.address.clone()).collect();
    for lease in dhcp_leases {
        if lease.disabled || lease.address.is_empty() || seen_ips.contains(&lease.address) {
            continue;
        }
        let Ok(ip) = Ipv4Addr::from_str(&lease.address) else {
            continue;
        };
        let ip_u32 = u32::from(ip);
        for p in pools {
            let mut matched = false;
            for part in p.ranges.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok((s, e)) = linux::parse_pool_range(part)
                    && ip_u32 >= u32::from(s)
                    && ip_u32 <= u32::from(e)
                {
                    matched = true;
                    break;
                }
            }
            if matched {
                seen_ips.insert(lease.address.clone());
                out.push(PoolUsedRecord {
                    id: format!("*PU{}", out.len() + 1),
                    pool: p.name.clone(),
                    address: lease.address.clone(),
                    owner: if lease.server.is_empty() {
                        "dhcp".into()
                    } else {
                        lease.server.clone()
                    },
                    info: lease.mac_address.clone(),
                });
                break;
            }
        }
    }
    out
}

/// Compute `Total`, `Used`, `Available` counts for a pool.
pub fn compute_pool_stats(pool: &IpPoolRecord, used_records: &[PoolUsedRecord]) -> PoolStats {
    let total = pool_total_count(pool);
    let used = used_records.iter().filter(|u| u.pool == pool.name).count() as u32;
    let available = total.saturating_sub(used);
    PoolStats {
        total,
        used,
        available,
    }
}

/// One live claim on an IPv4 address, from any service (DHCP, hotspot,
/// PPPoE/L2TP/SSTP/... PPP sessions, runtime pool allocations).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PoolClaim {
    pub address: String,
    pub service: String,
    pub interface: String,
    pub user: String,
    pub mac_address: String,
}

/// Read-only inventory of one pool: unique totals plus compressed free ranges.
/// Computed with interval arithmetic only, so huge pools never expand per-IP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PoolInventory {
    pub pool: String,
    pub total: u64,
    pub used: u64,
    pub free: u64,
    /// Addresses inside the pool claimed by more than one distinct claim.
    pub conflicts: u64,
    /// Compressed free ranges, e.g. `10.0.0.12-10.0.0.20,10.0.0.30`.
    pub free_ranges: String,
}

fn merge_intervals(mut iv: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    iv.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (s, e) in iv {
        if let Some(last) = out.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
            continue;
        }
        out.push((s, e));
    }
    out
}

/// Build per-pool inventory from live claims. Overlapping pool ranges count
/// once, duplicate claims on one address count once for `used` and surface
/// in `conflicts`, and claims outside a pool never inflate its numbers.
pub fn build_pool_inventory(pools: &[IpPoolRecord], claims: &[PoolClaim]) -> Vec<PoolInventory> {
    // Distinct claims per address (identical service+user+mac merged by caller
    // enrichment; here exact duplicates collapse too).
    let mut by_addr: std::collections::BTreeMap<
        u32,
        std::collections::BTreeSet<(String, String, String)>,
    > = std::collections::BTreeMap::new();
    for c in claims {
        if let Ok(ip) = Ipv4Addr::from_str(c.address.trim()) {
            by_addr.entry(u32::from(ip)).or_default().insert((
                c.service.clone(),
                c.user.clone(),
                c.mac_address.to_ascii_lowercase(),
            ));
        }
    }
    pools
        .iter()
        .map(|pool| {
            let ranges = merge_intervals(
                pool.ranges
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .filter_map(|part| linux::parse_pool_range(part).ok())
                    .map(|(s, e)| (u32::from(s), u32::from(e)))
                    .collect(),
            );
            let total: u64 = ranges
                .iter()
                .map(|(s, e)| u64::from(*e) - u64::from(*s) + 1)
                .sum();
            let mut used = 0u64;
            let mut conflicts = 0u64;
            let mut free_parts: Vec<String> = Vec::new();
            for (s, e) in &ranges {
                let mut cur = *s;
                for (addr, owners) in by_addr.range(*s..=*e) {
                    used += 1;
                    if owners.len() > 1 {
                        conflicts += 1;
                    }
                    if *addr > cur {
                        free_parts.push(fmt_ip_range(cur, addr - 1));
                    }
                    cur = addr.saturating_add(1);
                }
                if cur <= *e {
                    free_parts.push(fmt_ip_range(cur, *e));
                }
            }
            PoolInventory {
                pool: pool.name.clone(),
                total,
                used,
                free: total.saturating_sub(used),
                conflicts,
                free_ranges: free_parts.join(","),
            }
        })
        .collect()
}

fn fmt_ip_range(start: u32, end: u32) -> String {
    if start == end {
        Ipv4Addr::from(start).to_string()
    } else {
        format!("{}-{}", Ipv4Addr::from(start), Ipv4Addr::from(end))
    }
}

/// Allocate the next free IPv4 address from `pool_name` (following `next-pool` chain if exhausted).
pub fn allocate_from_pool(
    pools: &[IpPoolRecord],
    dhcp_leases: &[DhcpLeaseRecord],
    pool_name: &str,
    owner: &str,
    info: &str,
) -> Option<(String, Ipv4Addr)> {
    let existing = list_all_pool_used(pools, dhcp_leases);
    let used_ips: std::collections::BTreeSet<Ipv4Addr> = existing
        .iter()
        .filter_map(|u| Ipv4Addr::from_str(&u.address).ok())
        .collect();
    let ranges = expand_pool_ranges(pools, pool_name, true);
    for (pname, start, end) in ranges {
        let mut cur = u32::from(start);
        let end_u = u32::from(end);
        while cur <= end_u {
            let ip = Ipv4Addr::from(cur);
            if !used_ips.contains(&ip) {
                let mut runtime = read_runtime_pool_used();
                runtime.retain(|r| !(r.owner == owner && r.info == info));
                let next_idx = runtime.len() + 1;
                runtime.push(PoolUsedRecord {
                    id: format!("*PU{next_idx}"),
                    pool: pname.clone(),
                    address: ip.to_string(),
                    owner: owner.to_string(),
                    info: info.to_string(),
                });
                write_runtime_pool_used(&runtime);
                return Some((pname, ip));
            }
            if cur == u32::MAX {
                break;
            }
            cur += 1;
        }
    }
    None
}

/// Release a runtime pool allocation by IP address or owner/info.
pub fn release_pool_allocation(address: Option<&str>, owner: Option<&str>, info: Option<&str>) {
    let mut runtime = read_runtime_pool_used();
    let before = runtime.len();
    runtime.retain(|r| {
        if let Some(a) = address
            && r.address == a
        {
            return false;
        }
        if let (Some(o), Some(i)) = (owner, info)
            && r.owner == o
            && r.info == i
        {
            return false;
        }
        true
    });
    if runtime.len() != before {
        write_runtime_pool_used(&runtime);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpClientRecord {
    pub id: String,
    pub interface: String,
    pub add_default_route: bool,
    pub use_peer_dns: bool,
    pub disabled: bool,
    pub status: String,
    pub address: String,
    pub gateway: String,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpServerRecord {
    pub id: String,
    pub name: String,
    pub interface: String,
    pub address_pool: String,
    pub lease_time: String,
    pub disabled: bool,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpNetworkRecord {
    pub id: String,
    pub address: String,
    pub gateway: String,
    pub dns_server: String,
    pub domain: String,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpLeaseRecord {
    pub id: String,
    pub address: String,
    pub mac_address: String,
    pub server: String,
    pub disabled: bool,
    pub comment: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSettings {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub allow_remote_requests: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStaticRecord {
    pub id: String,
    pub name: String,
    pub address: String,
    pub record_type: String,
    pub disabled: bool,
    pub comment: String,
    /// RouterOS `type=FWD` forward-zone target: name of an entry in `/ip dns forwarders`.
    #[serde(default)]
    pub forward_to: String,
    /// RouterOS `match-subdomain=yes` for FWD entries.
    #[serde(default)]
    pub match_subdomain: bool,
    /// RouterOS `regexp=` pattern for regex-matched static entries.
    #[serde(default)]
    pub regexp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSnapshot {
    pub version: String,
    pub kernel: String,
    pub architecture: String,
    pub uptime_secs: u64,
    pub free_memory_kib: u64,
    pub total_memory_kib: u64,
    pub cpu_count: usize,
}

/// Complete serializable state snapshot used by persistence, undo/redo, and Safe Mode rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub identity: String,
    /// A new or reset router whose default firewall is not installed yet.
    #[serde(default)]
    pub default_firewall_pending: bool,
    /// Set on new and reset routers: `www` and `api` are for HTTPS and API-SSL until the
    /// administrator says from where else. Absent in older configurations.
    #[serde(default)]
    pub management_tls_only: bool,
    pub interfaces: Vec<InterfaceRecord>,
    #[serde(default)]
    pub interface_lists: Vec<InterfaceListRecord>,
    #[serde(default)]
    pub interface_list_members: Vec<InterfaceListMemberRecord>,
    pub addresses: Vec<IpAddressRecord>,
    pub routes: Vec<RouteRecord>,
    #[serde(default)]
    pub ipv6_addresses: Vec<Ipv6AddressRecord>,
    #[serde(default)]
    pub ipv6_routes: Vec<Ipv6RouteRecord>,
    #[serde(default)]
    pub arp_entries: Vec<ArpRecord>,
    #[serde(default)]
    pub vrfs: Vec<VrfRecord>,
    pub firewall_rules: Vec<FirewallRuleRecord>,
    #[serde(default)]
    pub address_lists: Vec<AddressListRecord>,
    #[serde(default)]
    pub pools: Vec<IpPoolRecord>,
    #[serde(default)]
    pub dhcp_clients: Vec<DhcpClientRecord>,
    #[serde(default)]
    pub dhcp_servers: Vec<DhcpServerRecord>,
    #[serde(default)]
    pub dhcp_networks: Vec<DhcpNetworkRecord>,
    #[serde(default)]
    pub dhcp_leases: Vec<DhcpLeaseRecord>,
    #[serde(default)]
    pub dns: DnsSettings,
    #[serde(default)]
    pub dns_static: Vec<DnsStaticRecord>,
    #[serde(default)]
    pub bridges: Vec<BridgeRecord>,
    #[serde(default)]
    pub bridge_ports: Vec<BridgePortRecord>,
    #[serde(default)]
    pub vlans: Vec<VlanRecord>,
    #[serde(default)]
    pub generic_tables: BTreeMap<String, Vec<BTreeMap<String, String>>>,
}

/// Trait implemented by platform backends (Linux next-20261229, Mock, future FreeBSD).
pub trait SystemBackend: Send {
    fn backend_name(&self) -> &'static str;

    fn identity(&self) -> String;
    fn set_identity(&mut self, name: String) -> Result<(), String>;

    fn resources(&self) -> ResourceSnapshot;

    fn list_interfaces(&self) -> Vec<InterfaceRecord>;
    fn set_interface_disabled(&mut self, name: &str, disabled: bool) -> Result<(), String>;
    fn set_interface_mtu(&mut self, name: &str, mtu: u32) -> Result<(), String>;
    fn rename_interface(&mut self, old_name: &str, new_name: &str) -> Result<(), String>;

    /// SFP/SFP+/SFP28 module identity + real-time DDM diagnostics for an
    /// Ethernet interface (`/interface ethernet monitor`'s `sfp-*` fields).
    /// `Ok(None)` means "no module in the cage" or "kernel/driver cannot
    /// report module-eeprom" -- not an error, just nothing to show. Default
    /// implementation (used by [`MockBackend`] and any future backend that
    /// has not wired this up yet) reports no module present, so adding this
    /// method is not a breaking change for existing `SystemBackend` impls.
    fn read_sfp_diagnostics(
        &self,
        _ifname: &str,
    ) -> Result<Option<ethtool_sfp::SfpDiagnostics>, String> {
        Ok(None)
    }

    fn list_bridges(&self) -> Vec<BridgeRecord>;
    fn add_bridge(
        &mut self,
        name: String,
        mtu: u32,
        vlan_filtering: bool,
        disabled: bool,
        comment: String,
    ) -> Result<String, String>;
    fn remove_bridge(&mut self, id_or_name: &str) -> Result<(), String>;
    fn set_bridge_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String>;
    fn set_bridge(&mut self, id_or_name: &str, update: BridgeUpdate) -> Result<(), String>;

    fn list_bridge_ports(&self) -> Vec<BridgePortRecord>;
    fn add_bridge_port(
        &mut self,
        bridge: String,
        interface: String,
        pvid: u16,
        comment: String,
    ) -> Result<String, String>;
    fn remove_bridge_port(&mut self, id_or_index: &str) -> Result<(), String>;
    fn set_bridge_port(
        &mut self,
        id_or_index: &str,
        update: BridgePortUpdate,
    ) -> Result<(), String>;

    fn list_vlans(&self) -> Vec<VlanRecord>;
    fn add_vlan(
        &mut self,
        name: String,
        interface: String,
        vlan_id: u16,
        mtu: u32,
        disabled: bool,
        comment: String,
    ) -> Result<String, String>;
    fn remove_vlan(&mut self, id_or_name: &str) -> Result<(), String>;
    fn set_vlan_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String>;
    fn set_vlan(&mut self, id_or_name: &str, update: VlanUpdate) -> Result<(), String>;

    fn list_interface_lists(&self) -> Vec<InterfaceListRecord>;
    fn add_interface_list(
        &mut self,
        name: String,
        include: String,
        exclude: String,
        comment: String,
    ) -> Result<String, String>;
    fn remove_interface_list(&mut self, id_or_name: &str) -> Result<(), String>;

    fn list_interface_list_members(&self) -> Vec<InterfaceListMemberRecord>;
    fn add_interface_list_member(
        &mut self,
        list: String,
        interface: String,
        comment: String,
    ) -> Result<String, String>;
    fn remove_interface_list_member(&mut self, id_or_index: &str) -> Result<(), String>;

    fn list_addresses(&self) -> Vec<IpAddressRecord>;
    fn add_address(
        &mut self,
        address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String>;
    fn add_address_opts(
        &mut self,
        address: String,
        interface: String,
        network: Option<String>,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        let _ = (network, disabled);
        self.add_address(address, interface, comment)
    }
    fn set_address(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        interface: Option<String>,
        network: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String>;
    fn remove_address(&mut self, id_or_index: &str) -> Result<(), String>;
    fn set_address_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String>;

    fn list_routes(&self) -> Vec<RouteRecord>;
    /// Only the routes saved in the configuration, without reading the kernel route table.
    fn list_configured_routes(&self) -> Vec<RouteRecord> {
        self.list_routes()
    }
    fn add_route(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
    ) -> Result<String, String>;
    fn set_route(
        &mut self,
        id_or_index: &str,
        dst: Option<String>,
        gateway: Option<String>,
        distance: Option<u8>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String>;
    fn remove_route(&mut self, id_or_index: &str) -> Result<(), String>;
    fn set_route_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String>;
    /// add_route with RouterOS scope/target-scope/check-gateway.
    #[allow(clippy::too_many_arguments)]
    fn add_route_ext(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
        scope: u8,
        target_scope: u8,
        check_gateway: String,
    ) -> Result<String, String> {
        let _ = (scope, target_scope, check_gateway);
        self.add_route(dst, gateway, distance, comment)
    }
    #[allow(clippy::too_many_arguments)]
    fn set_route_ext(
        &mut self,
        id_or_index: &str,
        dst: Option<String>,
        gateway: Option<String>,
        distance: Option<u8>,
        disabled: Option<bool>,
        comment: Option<String>,
        scope: Option<u8>,
        target_scope: Option<u8>,
        check_gateway: Option<String>,
    ) -> Result<(), String> {
        let _ = (scope, target_scope, check_gateway);
        self.set_route(id_or_index, dst, gateway, distance, disabled, comment)
    }
    /// Mark a route active/inactive (check-gateway result) and re-render.
    fn set_route_active(&mut self, _id_or_index: &str, _active: bool) -> Result<(), String> {
        Ok(())
    }

    fn list_ipv6_addresses(&self) -> Vec<Ipv6AddressRecord>;
    fn add_ipv6_address(
        &mut self,
        address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String>;
    fn remove_ipv6_address(&mut self, id_or_index: &str) -> Result<(), String>;
    fn set_ipv6_address_disabled(
        &mut self,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String>;

    fn list_ipv6_routes(&self) -> Vec<Ipv6RouteRecord>;
    fn add_ipv6_route(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
    ) -> Result<String, String>;
    fn remove_ipv6_route(&mut self, id_or_index: &str) -> Result<(), String>;
    fn set_ipv6_route_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String>;

    fn list_arp(&self) -> Vec<ArpRecord>;
    fn add_arp(
        &mut self,
        address: String,
        mac_address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String>;
    fn remove_arp(&mut self, id_or_index: &str) -> Result<(), String>;
    fn set_arp_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        let _ = (id_or_index, disabled);
        Err("set_arp_disabled not implemented".into())
    }

    fn list_vrfs(&self) -> Vec<VrfRecord>;
    fn add_vrf(
        &mut self,
        name: String,
        interfaces: Vec<String>,
        table: u32,
        comment: String,
    ) -> Result<String, String>;
    fn remove_vrf(&mut self, id_or_name: &str) -> Result<(), String>;

    fn list_firewall_rules(&self, table: &str) -> Vec<FirewallRuleRecord>;
    fn add_firewall_rule(
        &mut self,
        table: &str,
        chain: String,
        action: String,
        params: BTreeMap<String, String>,
        comment: String,
    ) -> Result<String, String>;
    #[allow(clippy::too_many_arguments)]
    fn set_firewall_rule(
        &mut self,
        table: &str,
        id_or_index: &str,
        chain: Option<String>,
        action: Option<String>,
        params: BTreeMap<String, String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String>;
    fn move_firewall_rule(
        &mut self,
        table: &str,
        id_or_index: &str,
        destination: usize,
    ) -> Result<(), String>;
    fn remove_firewall_rule(&mut self, table: &str, id_or_index: &str) -> Result<(), String>;
    fn set_firewall_rule_disabled(
        &mut self,
        table: &str,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String>;

    fn list_address_lists(&self) -> Vec<AddressListRecord>;
    fn add_address_list(
        &mut self,
        list: String,
        address: String,
        comment: String,
    ) -> Result<String, String>;
    fn remove_address_list(&mut self, id_or_index: &str) -> Result<(), String>;
    /// Update an address-list entry in place, keeping its `.id` and position in the table.
    fn set_address_list(
        &mut self,
        id_or_index: &str,
        list: Option<String>,
        address: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String>;
    fn set_address_list_disabled(
        &mut self,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String>;
    /// Atomically replace the whole address-list entry set: every
    /// entry is validated first and the swap happens in one step, so
    /// an `Err` leaves the previous entries untouched. Entries with
    /// an empty `id` are assigned fresh ids; non-empty ids must be
    /// unique. Bulk refreshes use this instead of an add/remove
    /// sequence that could stop halfway.
    fn replace_address_lists(&mut self, entries: Vec<AddressListRecord>) -> Result<(), String>;

    fn list_pools(&self) -> Vec<IpPoolRecord>;
    fn add_pool(
        &mut self,
        name: String,
        ranges: String,
        next_pool: String,
        comment: String,
    ) -> Result<String, String>;
    fn set_pool(
        &mut self,
        id_or_name: &str,
        name: Option<String>,
        ranges: Option<String>,
        next_pool: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String>;
    fn remove_pool(&mut self, id_or_name: &str) -> Result<(), String>;

    fn list_dhcp_clients(&self) -> Vec<DhcpClientRecord>;
    fn add_dhcp_client(
        &mut self,
        interface: String,
        add_default_route: bool,
        use_peer_dns: bool,
        comment: String,
    ) -> Result<String, String>;
    fn add_dhcp_client_with_disabled(
        &mut self,
        interface: String,
        add_default_route: bool,
        use_peer_dns: bool,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        let id = self.add_dhcp_client(interface, add_default_route, use_peer_dns, comment)?;
        if disabled {
            self.set_dhcp_client_disabled(&id, true)?;
        }
        Ok(id)
    }
    fn set_dhcp_client(
        &mut self,
        id_or_index: &str,
        add_default_route: Option<bool>,
        use_peer_dns: Option<bool>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String>;
    fn renew_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String>;
    fn release_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String>;
    fn remove_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String>;
    fn set_dhcp_client_disabled(&mut self, id_or_index: &str, disabled: bool)
    -> Result<(), String>;

    fn list_dhcp_servers(&self) -> Vec<DhcpServerRecord>;
    fn add_dhcp_server(
        &mut self,
        name: String,
        interface: String,
        address_pool: String,
        lease_time: String,
        comment: String,
    ) -> Result<String, String>;
    fn remove_dhcp_server(&mut self, id_or_name: &str) -> Result<(), String>;
    fn set_dhcp_server_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String>;
    #[allow(clippy::too_many_arguments)]
    fn set_dhcp_server(
        &mut self,
        id_or_name: &str,
        name: Option<String>,
        interface: Option<String>,
        address_pool: Option<String>,
        lease_time: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String>;

    fn list_dhcp_networks(&self) -> Vec<DhcpNetworkRecord>;
    fn add_dhcp_network(
        &mut self,
        address: String,
        gateway: String,
        dns_server: String,
        domain: String,
        comment: String,
    ) -> Result<String, String>;
    fn set_dhcp_network(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        gateway: Option<String>,
        dns_server: Option<String>,
        domain: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String>;
    fn remove_dhcp_network(&mut self, id_or_index: &str) -> Result<(), String>;

    fn list_dhcp_leases(&self) -> Vec<DhcpLeaseRecord>;
    fn add_dhcp_lease(
        &mut self,
        address: String,
        mac_address: String,
        server: String,
        comment: String,
    ) -> Result<String, String>;
    fn set_dhcp_lease(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        mac_address: Option<String>,
        server: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String>;
    fn remove_dhcp_lease(&mut self, id_or_index: &str) -> Result<(), String>;

    fn dns_settings(&self) -> DnsSettings;
    fn set_dns_settings(&mut self, settings: DnsSettings) -> Result<(), String>;
    fn list_dns_static(&self) -> Vec<DnsStaticRecord>;
    fn add_dns_static(
        &mut self,
        name: String,
        address: String,
        record_type: String,
        comment: String,
    ) -> Result<String, String>;
    /// RouterOS-extended static entry: `type=FWD` with `forward-to`/`match-subdomain`, or `regexp=`.
    #[allow(clippy::too_many_arguments)]
    fn add_dns_static_ex(
        &mut self,
        name: String,
        address: String,
        record_type: String,
        comment: String,
        forward_to: String,
        match_subdomain: bool,
        regexp: String,
    ) -> Result<String, String> {
        let _ = (forward_to, match_subdomain, regexp);
        self.add_dns_static(name, address, record_type, comment)
    }
    fn remove_dns_static(&mut self, id_or_index: &str) -> Result<(), String>;
    fn set_dns_static(
        &mut self,
        id_or_index: &str,
        name: Option<String>,
        address: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let _ = (id_or_index, name, address, disabled, comment);
        Err("set_dns_static not implemented".into())
    }

    fn list_generic(&self, table: &str) -> Vec<BTreeMap<String, String>>;
    fn add_generic(
        &mut self,
        table: &str,
        fields: BTreeMap<String, String>,
    ) -> Result<String, String>;
    fn set_generic(
        &mut self,
        table: &str,
        id_or_index: &str,
        fields: BTreeMap<String, String>,
    ) -> Result<(), String>;
    fn remove_generic(&mut self, table: &str, id_or_index: &str) -> Result<(), String>;

    fn set_default_firewall_pending(&mut self, pending: bool);
    fn set_management_tls_only(&mut self, on: bool);
    fn snapshot(&self) -> StateSnapshot;
    fn restore(&mut self, snapshot: StateSnapshot) -> Result<(), String>;
}

impl SystemBackend for Box<dyn SystemBackend> {
    fn backend_name(&self) -> &'static str {
        (**self).backend_name()
    }
    fn identity(&self) -> String {
        (**self).identity()
    }
    fn set_identity(&mut self, name: String) -> Result<(), String> {
        (**self).set_identity(name)
    }
    fn resources(&self) -> ResourceSnapshot {
        (**self).resources()
    }
    fn list_interfaces(&self) -> Vec<InterfaceRecord> {
        (**self).list_interfaces()
    }
    fn set_interface_disabled(&mut self, name: &str, disabled: bool) -> Result<(), String> {
        (**self).set_interface_disabled(name, disabled)
    }
    fn set_interface_mtu(&mut self, name: &str, mtu: u32) -> Result<(), String> {
        (**self).set_interface_mtu(name, mtu)
    }
    fn rename_interface(&mut self, old_name: &str, new_name: &str) -> Result<(), String> {
        (**self).rename_interface(old_name, new_name)
    }
    fn list_bridges(&self) -> Vec<BridgeRecord> {
        (**self).list_bridges()
    }
    fn add_bridge(
        &mut self,
        name: String,
        mtu: u32,
        vlan_filtering: bool,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_bridge(name, mtu, vlan_filtering, disabled, comment)
    }
    fn remove_bridge(&mut self, id_or_name: &str) -> Result<(), String> {
        (**self).remove_bridge(id_or_name)
    }
    fn set_bridge_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String> {
        (**self).set_bridge_disabled(id_or_name, disabled)
    }
    fn set_bridge(&mut self, id_or_name: &str, update: BridgeUpdate) -> Result<(), String> {
        (**self).set_bridge(id_or_name, update)
    }
    fn list_bridge_ports(&self) -> Vec<BridgePortRecord> {
        (**self).list_bridge_ports()
    }
    fn add_bridge_port(
        &mut self,
        bridge: String,
        interface: String,
        pvid: u16,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_bridge_port(bridge, interface, pvid, comment)
    }
    fn remove_bridge_port(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_bridge_port(id_or_index)
    }
    fn set_bridge_port(
        &mut self,
        id_or_index: &str,
        update: BridgePortUpdate,
    ) -> Result<(), String> {
        (**self).set_bridge_port(id_or_index, update)
    }
    fn list_vlans(&self) -> Vec<VlanRecord> {
        (**self).list_vlans()
    }
    fn add_vlan(
        &mut self,
        name: String,
        interface: String,
        vlan_id: u16,
        mtu: u32,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_vlan(name, interface, vlan_id, mtu, disabled, comment)
    }
    fn remove_vlan(&mut self, id_or_name: &str) -> Result<(), String> {
        (**self).remove_vlan(id_or_name)
    }
    fn set_vlan_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String> {
        (**self).set_vlan_disabled(id_or_name, disabled)
    }
    fn set_vlan(&mut self, id_or_name: &str, update: VlanUpdate) -> Result<(), String> {
        (**self).set_vlan(id_or_name, update)
    }
    fn list_interface_lists(&self) -> Vec<InterfaceListRecord> {
        (**self).list_interface_lists()
    }
    fn add_interface_list(
        &mut self,
        name: String,
        include: String,
        exclude: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_interface_list(name, include, exclude, comment)
    }
    fn remove_interface_list(&mut self, id_or_name: &str) -> Result<(), String> {
        (**self).remove_interface_list(id_or_name)
    }
    fn list_interface_list_members(&self) -> Vec<InterfaceListMemberRecord> {
        (**self).list_interface_list_members()
    }
    fn add_interface_list_member(
        &mut self,
        list: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_interface_list_member(list, interface, comment)
    }
    fn remove_interface_list_member(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_interface_list_member(id_or_index)
    }
    fn list_addresses(&self) -> Vec<IpAddressRecord> {
        (**self).list_addresses()
    }
    fn add_address(
        &mut self,
        address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_address(address, interface, comment)
    }
    fn add_address_opts(
        &mut self,
        address: String,
        interface: String,
        network: Option<String>,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_address_opts(address, interface, network, disabled, comment)
    }
    fn set_address(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        interface: Option<String>,
        network: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_address(id_or_index, address, interface, network, disabled, comment)
    }
    fn remove_address(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_address(id_or_index)
    }
    fn set_address_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        (**self).set_address_disabled(id_or_index, disabled)
    }
    fn list_routes(&self) -> Vec<RouteRecord> {
        (**self).list_routes()
    }
    fn list_configured_routes(&self) -> Vec<RouteRecord> {
        (**self).list_configured_routes()
    }
    fn add_route(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_route(dst, gateway, distance, comment)
    }
    fn set_route(
        &mut self,
        id_or_index: &str,
        dst: Option<String>,
        gateway: Option<String>,
        distance: Option<u8>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_route(id_or_index, dst, gateway, distance, disabled, comment)
    }
    fn remove_route(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_route(id_or_index)
    }
    fn set_route_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        (**self).set_route_disabled(id_or_index, disabled)
    }
    #[allow(clippy::too_many_arguments)]
    fn add_route_ext(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
        scope: u8,
        target_scope: u8,
        check_gateway: String,
    ) -> Result<String, String> {
        (**self).add_route_ext(
            dst,
            gateway,
            distance,
            comment,
            scope,
            target_scope,
            check_gateway,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn set_route_ext(
        &mut self,
        id_or_index: &str,
        dst: Option<String>,
        gateway: Option<String>,
        distance: Option<u8>,
        disabled: Option<bool>,
        comment: Option<String>,
        scope: Option<u8>,
        target_scope: Option<u8>,
        check_gateway: Option<String>,
    ) -> Result<(), String> {
        (**self).set_route_ext(
            id_or_index,
            dst,
            gateway,
            distance,
            disabled,
            comment,
            scope,
            target_scope,
            check_gateway,
        )
    }
    fn set_route_active(&mut self, id_or_index: &str, active: bool) -> Result<(), String> {
        (**self).set_route_active(id_or_index, active)
    }
    fn list_ipv6_addresses(&self) -> Vec<Ipv6AddressRecord> {
        (**self).list_ipv6_addresses()
    }
    fn add_ipv6_address(
        &mut self,
        address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_ipv6_address(address, interface, comment)
    }
    fn remove_ipv6_address(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_ipv6_address(id_or_index)
    }
    fn set_ipv6_address_disabled(
        &mut self,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String> {
        (**self).set_ipv6_address_disabled(id_or_index, disabled)
    }
    fn list_ipv6_routes(&self) -> Vec<Ipv6RouteRecord> {
        (**self).list_ipv6_routes()
    }
    fn add_ipv6_route(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_ipv6_route(dst, gateway, distance, comment)
    }
    fn remove_ipv6_route(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_ipv6_route(id_or_index)
    }
    fn set_ipv6_route_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        (**self).set_ipv6_route_disabled(id_or_index, disabled)
    }
    fn list_arp(&self) -> Vec<ArpRecord> {
        (**self).list_arp()
    }
    fn add_arp(
        &mut self,
        address: String,
        mac_address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_arp(address, mac_address, interface, comment)
    }
    fn remove_arp(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_arp(id_or_index)
    }
    fn set_arp_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        (**self).set_arp_disabled(id_or_index, disabled)
    }
    fn list_vrfs(&self) -> Vec<VrfRecord> {
        (**self).list_vrfs()
    }
    fn add_vrf(
        &mut self,
        name: String,
        interfaces: Vec<String>,
        table: u32,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_vrf(name, interfaces, table, comment)
    }
    fn remove_vrf(&mut self, id_or_name: &str) -> Result<(), String> {
        (**self).remove_vrf(id_or_name)
    }
    fn list_firewall_rules(&self, table: &str) -> Vec<FirewallRuleRecord> {
        (**self).list_firewall_rules(table)
    }
    fn add_firewall_rule(
        &mut self,
        table: &str,
        chain: String,
        action: String,
        params: BTreeMap<String, String>,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_firewall_rule(table, chain, action, params, comment)
    }
    #[allow(clippy::too_many_arguments)]
    fn set_firewall_rule(
        &mut self,
        table: &str,
        id_or_index: &str,
        chain: Option<String>,
        action: Option<String>,
        params: BTreeMap<String, String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_firewall_rule(table, id_or_index, chain, action, params, disabled, comment)
    }
    fn move_firewall_rule(
        &mut self,
        table: &str,
        id_or_index: &str,
        destination: usize,
    ) -> Result<(), String> {
        (**self).move_firewall_rule(table, id_or_index, destination)
    }
    fn remove_firewall_rule(&mut self, table: &str, id_or_index: &str) -> Result<(), String> {
        (**self).remove_firewall_rule(table, id_or_index)
    }
    fn set_firewall_rule_disabled(
        &mut self,
        table: &str,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String> {
        (**self).set_firewall_rule_disabled(table, id_or_index, disabled)
    }
    fn list_address_lists(&self) -> Vec<AddressListRecord> {
        (**self).list_address_lists()
    }
    fn add_address_list(
        &mut self,
        list: String,
        address: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_address_list(list, address, comment)
    }
    fn remove_address_list(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_address_list(id_or_index)
    }
    fn set_address_list(
        &mut self,
        id_or_index: &str,
        list: Option<String>,
        address: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_address_list(id_or_index, list, address, comment)
    }
    fn set_address_list_disabled(
        &mut self,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String> {
        (**self).set_address_list_disabled(id_or_index, disabled)
    }
    fn replace_address_lists(&mut self, entries: Vec<AddressListRecord>) -> Result<(), String> {
        (**self).replace_address_lists(entries)
    }
    fn list_pools(&self) -> Vec<IpPoolRecord> {
        (**self).list_pools()
    }
    fn add_pool(
        &mut self,
        name: String,
        ranges: String,
        next_pool: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_pool(name, ranges, next_pool, comment)
    }
    fn set_pool(
        &mut self,
        id_or_name: &str,
        name: Option<String>,
        ranges: Option<String>,
        next_pool: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_pool(id_or_name, name, ranges, next_pool, comment)
    }
    fn remove_pool(&mut self, id_or_name: &str) -> Result<(), String> {
        (**self).remove_pool(id_or_name)
    }
    fn list_dhcp_clients(&self) -> Vec<DhcpClientRecord> {
        (**self).list_dhcp_clients()
    }
    fn add_dhcp_client(
        &mut self,
        interface: String,
        add_default_route: bool,
        use_peer_dns: bool,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_dhcp_client(interface, add_default_route, use_peer_dns, comment)
    }
    fn add_dhcp_client_with_disabled(
        &mut self,
        interface: String,
        add_default_route: bool,
        use_peer_dns: bool,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_dhcp_client_with_disabled(
            interface,
            add_default_route,
            use_peer_dns,
            disabled,
            comment,
        )
    }
    fn set_dhcp_client(
        &mut self,
        id_or_index: &str,
        add_default_route: Option<bool>,
        use_peer_dns: Option<bool>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_dhcp_client(
            id_or_index,
            add_default_route,
            use_peer_dns,
            disabled,
            comment,
        )
    }
    fn renew_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).renew_dhcp_client(id_or_index)
    }
    fn release_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).release_dhcp_client(id_or_index)
    }
    fn remove_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_dhcp_client(id_or_index)
    }
    fn set_dhcp_client_disabled(
        &mut self,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String> {
        (**self).set_dhcp_client_disabled(id_or_index, disabled)
    }
    fn list_dhcp_servers(&self) -> Vec<DhcpServerRecord> {
        (**self).list_dhcp_servers()
    }
    fn add_dhcp_server(
        &mut self,
        name: String,
        interface: String,
        address_pool: String,
        lease_time: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_dhcp_server(name, interface, address_pool, lease_time, comment)
    }
    fn remove_dhcp_server(&mut self, id_or_name: &str) -> Result<(), String> {
        (**self).remove_dhcp_server(id_or_name)
    }
    fn set_dhcp_server_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String> {
        (**self).set_dhcp_server_disabled(id_or_name, disabled)
    }
    fn set_dhcp_server(
        &mut self,
        id_or_name: &str,
        name: Option<String>,
        interface: Option<String>,
        address_pool: Option<String>,
        lease_time: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_dhcp_server(
            id_or_name,
            name,
            interface,
            address_pool,
            lease_time,
            disabled,
            comment,
        )
    }
    fn list_dhcp_networks(&self) -> Vec<DhcpNetworkRecord> {
        (**self).list_dhcp_networks()
    }
    fn add_dhcp_network(
        &mut self,
        address: String,
        gateway: String,
        dns_server: String,
        domain: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_dhcp_network(address, gateway, dns_server, domain, comment)
    }
    fn set_dhcp_network(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        gateway: Option<String>,
        dns_server: Option<String>,
        domain: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_dhcp_network(id_or_index, address, gateway, dns_server, domain, comment)
    }
    fn remove_dhcp_network(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_dhcp_network(id_or_index)
    }
    fn list_dhcp_leases(&self) -> Vec<DhcpLeaseRecord> {
        (**self).list_dhcp_leases()
    }
    fn add_dhcp_lease(
        &mut self,
        address: String,
        mac_address: String,
        server: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_dhcp_lease(address, mac_address, server, comment)
    }
    fn set_dhcp_lease(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        mac_address: Option<String>,
        server: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_dhcp_lease(id_or_index, address, mac_address, server, disabled, comment)
    }
    fn remove_dhcp_lease(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_dhcp_lease(id_or_index)
    }
    fn dns_settings(&self) -> DnsSettings {
        (**self).dns_settings()
    }
    fn set_dns_settings(&mut self, settings: DnsSettings) -> Result<(), String> {
        (**self).set_dns_settings(settings)
    }
    fn list_dns_static(&self) -> Vec<DnsStaticRecord> {
        (**self).list_dns_static()
    }
    fn add_dns_static(
        &mut self,
        name: String,
        address: String,
        record_type: String,
        comment: String,
    ) -> Result<String, String> {
        (**self).add_dns_static(name, address, record_type, comment)
    }
    fn add_dns_static_ex(
        &mut self,
        name: String,
        address: String,
        record_type: String,
        comment: String,
        forward_to: String,
        match_subdomain: bool,
        regexp: String,
    ) -> Result<String, String> {
        (**self).add_dns_static_ex(
            name,
            address,
            record_type,
            comment,
            forward_to,
            match_subdomain,
            regexp,
        )
    }
    fn remove_dns_static(&mut self, id_or_index: &str) -> Result<(), String> {
        (**self).remove_dns_static(id_or_index)
    }
    fn set_dns_static(
        &mut self,
        id_or_index: &str,
        name: Option<String>,
        address: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        (**self).set_dns_static(id_or_index, name, address, disabled, comment)
    }
    fn list_generic(&self, table: &str) -> Vec<BTreeMap<String, String>> {
        (**self).list_generic(table)
    }
    fn add_generic(
        &mut self,
        table: &str,
        fields: BTreeMap<String, String>,
    ) -> Result<String, String> {
        (**self).add_generic(table, fields)
    }
    fn set_generic(
        &mut self,
        table: &str,
        id_or_index: &str,
        fields: BTreeMap<String, String>,
    ) -> Result<(), String> {
        (**self).set_generic(table, id_or_index, fields)
    }
    fn remove_generic(&mut self, table: &str, id_or_index: &str) -> Result<(), String> {
        (**self).remove_generic(table, id_or_index)
    }
    fn set_default_firewall_pending(&mut self, pending: bool) {
        (**self).set_default_firewall_pending(pending)
    }
    fn set_management_tls_only(&mut self, on: bool) {
        (**self).set_management_tls_only(on)
    }
    fn snapshot(&self) -> StateSnapshot {
        (**self).snapshot()
    }
    fn restore(&mut self, snapshot: StateSnapshot) -> Result<(), String> {
        (**self).restore(snapshot)
    }
}

fn is_valid_mac(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// In-memory backend for local development, macOS, and deterministic tests.
#[derive(Debug, Clone)]
pub struct MockBackend {
    identity: String,
    default_firewall_pending: bool,
    management_tls_only: bool,
    interfaces: Vec<InterfaceRecord>,
    interface_lists: Vec<InterfaceListRecord>,
    interface_list_members: Vec<InterfaceListMemberRecord>,
    addresses: Vec<IpAddressRecord>,
    routes: Vec<RouteRecord>,
    ipv6_addresses: Vec<Ipv6AddressRecord>,
    ipv6_routes: Vec<Ipv6RouteRecord>,
    arp_entries: Vec<ArpRecord>,
    vrfs: Vec<VrfRecord>,
    firewall_rules: Vec<FirewallRuleRecord>,
    address_lists: Vec<AddressListRecord>,
    pools: Vec<IpPoolRecord>,
    dhcp_clients: Vec<DhcpClientRecord>,
    dhcp_servers: Vec<DhcpServerRecord>,
    dhcp_networks: Vec<DhcpNetworkRecord>,
    dhcp_leases: Vec<DhcpLeaseRecord>,
    dns: DnsSettings,
    dns_static: Vec<DnsStaticRecord>,
    bridges: Vec<BridgeRecord>,
    bridge_ports: Vec<BridgePortRecord>,
    vlans: Vec<VlanRecord>,
    generic_tables: BTreeMap<String, Vec<BTreeMap<String, String>>>,
    next_id: u64,
    /// Test-only fixtures for [`SystemBackend::read_sfp_diagnostics`]. Real
    /// hardware access has no analogue in `MockBackend`, so tests that want
    /// to exercise "module present" output set one of these directly rather
    /// than through any command.
    sfp_fixtures: BTreeMap<String, ethtool_sfp::SfpDiagnostics>,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn default_ip_services() -> Vec<BTreeMap<String, String>> {
    let defs = [
        ("*S1", "winbox", "8291", "0.0.0.0/0", "no"),
        ("*S2", "api", "8728", "0.0.0.0/0", "no"),
        ("*S3", "api-ssl", "8729", "0.0.0.0/0", "yes"),
        ("*S4", "www", "80", "0.0.0.0/0", "no"),
        ("*S5", "www-ssl", "443", "0.0.0.0/0", "no"),
        ("*S6", "ssh", "22", "0.0.0.0/0", "no"),
        ("*S7", "telnet", "23", "0.0.0.0/0", "yes"),
        ("*S8", "ftp", "21", "0.0.0.0/0", "yes"),
    ];
    defs.into_iter()
        .map(|(id, name, port, address, disabled)| {
            let mut row = BTreeMap::new();
            row.insert(".id".into(), id.into());
            row.insert("name".into(), name.into());
            row.insert("port".into(), port.into());
            row.insert("address".into(), address.into());
            row.insert("disabled".into(), disabled.into());
            row
        })
        .collect()
}

fn default_user_groups() -> Vec<BTreeMap<String, String>> {
    let defs = [
        (
            "*G1",
            "full",
            "local,ssh,ftp,reboot,read,write,policy,test,winbox,password,web,sensitive,api,rest-api",
            "Full administrative access",
        ),
        (
            "*G2",
            "write",
            "local,ssh,ftp,reboot,read,write,test,winbox,password,web,api,rest-api",
            "Read/write network configuration",
        ),
        (
            "*G3",
            "read",
            "local,ssh,read,winbox,web,api,rest-api",
            "Read-only monitoring access",
        ),
    ];
    defs.into_iter()
        .map(|(id, name, policy, comment)| {
            let mut row = BTreeMap::new();
            row.insert(".id".into(), id.into());
            row.insert("name".into(), name.into());
            row.insert("policy".into(), policy.into());
            row.insert("comment".into(), comment.into());
            row
        })
        .collect()
}

fn default_users() -> Vec<BTreeMap<String, String>> {
    let mut row = BTreeMap::new();
    row.insert(".id".into(), "*U1".into());
    row.insert("name".into(), "admin".into());
    row.insert("group".into(), "full".into());
    row.insert("password".into(), String::new());
    row.insert("disabled".into(), "no".into());
    row.insert("comment".into(), "System default administrator".into());
    vec![row]
}

pub fn default_ppp_profiles() -> Vec<BTreeMap<String, String>> {
    let make = |id: &str, name: &str, enc: &str| {
        let mut r = BTreeMap::new();
        r.insert(".id".into(), id.into());
        r.insert("name".into(), name.into());
        r.insert("default".into(), "yes".into());
        r.insert("local-address".into(), String::new());
        r.insert("remote-address".into(), String::new());
        r.insert("dns-server".into(), String::new());
        r.insert("wins-server".into(), String::new());
        r.insert("change-tcp-mss".into(), "yes".into());
        r.insert("use-compression".into(), "default".into());
        r.insert("use-encryption".into(), enc.into());
        r.insert("use-mpls".into(), "default".into());
        r.insert("use-ipv6".into(), "yes".into());
        r.insert("use-upnp".into(), "default".into());
        r.insert("only-one".into(), "default".into());
        r.insert("rate-limit".into(), String::new());
        r.insert("session-timeout".into(), "0".into());
        r.insert("idle-timeout".into(), "0".into());
        r.insert("comment".into(), String::new());
        r
    };
    vec![
        make("*0", "default", "default"),
        make("*FFFFFFFE", "default-encryption", "yes"),
    ]
}

pub fn default_ppp_aaa() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*A1".into());
    r.insert("use-radius".into(), "no".into());
    r.insert("accounting".into(), "yes".into());
    r.insert("interim-update".into(), "0s".into());
    vec![r]
}

pub fn default_pptp_server() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*PPTP1".into());
    r.insert("enabled".into(), "no".into());
    r.insert("max-mtu".into(), "1450".into());
    r.insert("max-mru".into(), "1450".into());
    r.insert("mrru".into(), "disabled".into());
    r.insert("keepalive-timeout".into(), "30".into());
    r.insert("default-profile".into(), "default-encryption".into());
    r.insert("authentication".into(), "mschap1,mschap2".into());
    vec![r]
}

pub fn default_l2tp_server() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*L2TP1".into());
    r.insert("enabled".into(), "no".into());
    r.insert("protocol".into(), "l2tpv2".into());
    r.insert("max-mtu".into(), "1450".into());
    r.insert("max-mru".into(), "1450".into());
    r.insert("mrru".into(), "disabled".into());
    r.insert("keepalive-timeout".into(), "30".into());
    r.insert("default-profile".into(), "default-encryption".into());
    r.insert("authentication".into(), "pap,chap,mschap1,mschap2".into());
    r.insert("use-ipsec".into(), "no".into());
    r.insert("ipsec-secret".into(), String::new());
    r.insert("caller-id-type".into(), "ip-address".into());
    r.insert("one-session-per-host".into(), "no".into());
    r.insert("allow-fast-path".into(), "no".into());
    r.insert("max-sessions".into(), "unlimited".into());
    vec![r]
}

pub fn default_sstp_server() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*SSTP1".into());
    r.insert("enabled".into(), "no".into());
    r.insert("port".into(), "443".into());
    r.insert("max-mtu".into(), "1500".into());
    r.insert("max-mru".into(), "1500".into());
    r.insert("mrru".into(), "disabled".into());
    r.insert("keepalive-timeout".into(), "60".into());
    r.insert("default-profile".into(), "default".into());
    r.insert("authentication".into(), "pap,chap,mschap1,mschap2".into());
    r.insert("certificate".into(), "none".into());
    r.insert("tls-version".into(), "any".into());
    r.insert("verify-client-certificate".into(), "no".into());
    r.insert("pfs".into(), "no".into());
    r.insert("ciphers".into(), "aes256-sha,aes256-gcm".into());
    vec![r]
}

fn default_queue_types() -> Vec<BTreeMap<String, String>> {
    let mk = |id: &str, name: &str, kind: &str, extra: &[(&str, &str)]| {
        let mut r = BTreeMap::new();
        r.insert(".id".into(), id.into());
        r.insert("name".into(), name.into());
        r.insert("kind".into(), kind.into());
        r.insert("default".into(), "yes".into());
        for (k, v) in extra {
            r.insert((*k).into(), (*v).into());
        }
        r
    };
    vec![
        mk("*FFFFFFFD", "default", "pfifo", &[("pfifo-limit", "50")]),
        mk(
            "*FFFFFFFC",
            "ethernet-default",
            "pfifo",
            &[("pfifo-limit", "50")],
        ),
        mk(
            "*FFFFFFFB",
            "wireless-default",
            "sfq",
            &[("sfq-perturb", "5"), ("sfq-allot", "1514")],
        ),
        mk("*FFFFFFFA", "synchronous-default", "red", &[]),
        mk(
            "*FFFFFFF9",
            "hotspot-default",
            "sfq",
            &[("sfq-perturb", "5"), ("sfq-allot", "1514")],
        ),
        mk(
            "*FFFFFFF8",
            "pcq-upload-default",
            "pcq",
            &[
                ("pcq-classifier", "src-address"),
                ("pcq-limit", "50"),
                ("pcq-total-limit", "2000"),
            ],
        ),
        mk(
            "*FFFFFFF7",
            "pcq-download-default",
            "pcq",
            &[
                ("pcq-classifier", "dst-address"),
                ("pcq-limit", "50"),
                ("pcq-total-limit", "2000"),
            ],
        ),
        mk("*FFFFFFF6", "only-hardware-queue", "none", &[]),
        mk(
            "*FFFFFFF5",
            "multi-queue-ethernet-default",
            "mq-pfifo",
            &[("mq-pfifo-limit", "50")],
        ),
        // *FFFFFFFE == 4294967294: WinBox 4 default Queue Type ID for Simple Queue & Queue Tree
        mk(
            "*FFFFFFFE",
            "default-small",
            "pfifo",
            &[("pfifo-limit", "10")],
        ),
        mk(
            "*FFFFFFF4",
            "fq-codel-default",
            "fq-codel",
            &[
                ("fq-codel-limit", "10240"),
                ("fq-codel-quantum", "1514"),
                ("fq-codel-ecn", "yes"),
            ],
        ),
        mk(
            "*FFFFFFF3",
            "cake-default",
            "cake",
            &[
                ("cake-diffserv", "diffserv3"),
                ("cake-flowmode", "triple-isolate"),
            ],
        ),
    ]
}

fn ensure_builtin_ppp_and_vpn_tables(
    generic_tables: &mut BTreeMap<String, Vec<BTreeMap<String, String>>>,
) {
    let qtypes = generic_tables.entry("queue/type".to_string()).or_default();
    for builtin in default_queue_types() {
        let bname = builtin.get("name").cloned().unwrap_or_default();
        if !qtypes
            .iter()
            .any(|r| r.get("name").map(String::as_str) == Some(bname.as_str()))
        {
            qtypes.push(builtin);
        }
    }
    let profiles = generic_tables.entry("ppp/profile".to_string()).or_default();
    for builtin in default_ppp_profiles() {
        let bname = builtin.get("name").cloned().unwrap_or_default();
        if !profiles
            .iter()
            .any(|r| r.get("name").map(String::as_str) == Some(bname.as_str()))
        {
            profiles.push(builtin);
        }
    }
    // Keep built-in defaults first in canonical RouterOS order
    profiles.sort_by_key(|r| match r.get("name").map(String::as_str) {
        Some("default") => 0u8,
        Some("default-encryption") => 1u8,
        _ => 2u8,
    });
    for (table, defaults) in [
        ("ppp/aaa", default_ppp_aaa()),
        ("interface/pptp-server/server", default_pptp_server()),
        ("interface/l2tp-server/server", default_l2tp_server()),
        ("interface/sstp-server/server", default_sstp_server()),
        ("ip/ipsec/settings", default_ipsec_settings()),
        ("tool/romon", default_romon_settings()),
        ("tool/romon/port", default_romon_ports()),
    ] {
        let entry = generic_tables.entry(table.to_string()).or_default();
        if entry.is_empty() {
            *entry = defaults;
        }
    }
    // Seed named RouterOS built-in presets so WebFig, REST, CLI, and WinBox 4 stay 100% in sync
    for (table, defaults) in [
        ("ip/ipsec/profile", default_ipsec_profiles()),
        ("ip/ipsec/proposal", default_ipsec_proposals()),
        ("ip/ipsec/policy/group", default_ipsec_policy_groups()),
        ("ip/ipsec/mode-config", default_ipsec_mode_configs()),
        ("ip/hotspot/profile", default_hotspot_profiles()),
        ("ip/hotspot/user/profile", default_hotspot_user_profiles()),
        ("system/logging/action", default_logging_actions()),
    ] {
        let rows = generic_tables.entry(table.to_string()).or_default();
        for builtin in defaults {
            let bname = builtin.get("name").cloned().unwrap_or_default();
            if !rows
                .iter()
                .any(|r| r.get("name").map(String::as_str) == Some(bname.as_str()))
            {
                rows.insert(0, builtin);
            }
        }
    }
    let ipsec_pols = generic_tables
        .entry("ip/ipsec/policy".to_string())
        .or_default();
    if !ipsec_pols
        .iter()
        .any(|r| r.get("default").map(String::as_str) == Some("yes"))
    {
        ipsec_pols.insert(0, default_ipsec_policy_template());
    }
    let log_rules = generic_tables
        .entry("system/logging".to_string())
        .or_default();
    if log_rules.is_empty() {
        *log_rules = default_logging_rules();
    }
}

fn default_ipsec_profiles() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*IPSEC_PROF_DEF".into());
    r.insert("name".into(), "default".into());
    r.insert("hash-algorithm".into(), "sha256".into());
    r.insert("prf-algorithm".into(), "auto".into());
    r.insert("enc-algorithm".into(), "aes-256,aes-128".into());
    r.insert("dh-group".into(), "modp2048".into());
    r.insert("proposal-check".into(), "obey".into());
    r.insert("lifetime".into(), "1d".into());
    r.insert("nat-traversal".into(), "yes".into());
    r.insert("dpd-interval".into(), "8s".into());
    r.insert("dpd-maximum-failures".into(), "4".into());
    r.insert("default".into(), "yes".into());
    vec![r]
}

fn default_ipsec_proposals() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*IPSEC_PROP_DEF".into());
    r.insert("name".into(), "default".into());
    r.insert("auth-algorithms".into(), "sha256".into());
    r.insert("enc-algorithms".into(), "aes-256-gcm,aes-256-cbc".into());
    r.insert("lifetime".into(), "30m".into());
    r.insert("pfs-group".into(), "modp2048".into());
    r.insert("disabled".into(), "no".into());
    r.insert("default".into(), "yes".into());
    vec![r]
}

fn default_ipsec_policy_groups() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*IPSEC_GRP_DEF".into());
    r.insert("name".into(), "default".into());
    r.insert("default".into(), "yes".into());
    vec![r]
}

fn default_ipsec_mode_configs() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*IPSEC_MC_DEF".into());
    r.insert("name".into(), "request-only".into());
    r.insert("responder".into(), "no".into());
    r.insert("address-prefix-length".into(), "24".into());
    r.insert("system-dns".into(), "yes".into());
    r.insert("use-responder-dns".into(), "exclusively".into());
    r.insert("default".into(), "yes".into());
    vec![r]
}

fn default_ipsec_policy_template() -> BTreeMap<String, String> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*IPSEC_POL_DEF".into());
    r.insert("template".into(), "yes".into());
    r.insert("group".into(), "default".into());
    r.insert("src-address".into(), "0.0.0.0/0".into());
    r.insert("dst-address".into(), "0.0.0.0/0".into());
    r.insert("protocol".into(), "all".into());
    r.insert("action".into(), "encrypt".into());
    r.insert("level".into(), "require".into());
    r.insert("ipsec-protocols".into(), "esp".into());
    r.insert("proposal".into(), "default".into());
    r.insert("disabled".into(), "no".into());
    r.insert("default".into(), "yes".into());
    r
}

fn default_ipsec_settings() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*IPSEC_SET1".into());
    r.insert("xauth-use-radius".into(), "no".into());
    r.insert("accounting".into(), "yes".into());
    r.insert("interim-update".into(), "0s".into());
    vec![r]
}

fn default_hotspot_profiles() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*HS_PROF_DEF".into());
    r.insert("name".into(), "default".into());
    r.insert("hotspot-address".into(), "0.0.0.0".into());
    r.insert("dns-name".into(), String::new());
    r.insert("html-directory".into(), "hotspot".into());
    r.insert("http-cookie-lifetime".into(), "3d".into());
    r.insert("login-by".into(), "cookie,http-chap".into());
    r.insert("use-radius".into(), "no".into());
    r.insert("default".into(), "yes".into());
    vec![r]
}

fn default_hotspot_user_profiles() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*HS_UPROF_DEF".into());
    r.insert("name".into(), "default".into());
    r.insert("idle-timeout".into(), "none".into());
    r.insert("keepalive-timeout".into(), "2m".into());
    r.insert("status-autorefresh".into(), "1m".into());
    r.insert("shared-users".into(), "1".into());
    r.insert("transparent-proxy".into(), "no".into());
    r.insert("default".into(), "yes".into());
    vec![r]
}

fn default_logging_actions() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*LOG_ACT_MEM".into());
    r.insert("name".into(), "memory".into());
    r.insert("target".into(), "memory".into());
    r.insert("memory-lines".into(), "1000".into());
    r.insert("memory-stop-on-full".into(), "no".into());
    r.insert("default".into(), "yes".into());
    vec![r]
}

fn default_logging_rules() -> Vec<BTreeMap<String, String>> {
    ["info", "error", "warning", "critical"]
        .iter()
        .enumerate()
        .map(|(i, topic)| {
            let mut r = BTreeMap::new();
            r.insert(".id".into(), format!("*LOG_RULE_{}", i + 1));
            r.insert("topics".into(), (*topic).into());
            r.insert("action".into(), "memory".into());
            r.insert("prefix".into(), String::new());
            r.insert("disabled".into(), "no".into());
            r.insert("default".into(), "yes".into());
            r
        })
        .collect()
}

fn default_romon_settings() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*ROMON_SET".into());
    r.insert("enabled".into(), "no".into());
    r.insert("id".into(), "00:00:00:00:00:00".into());
    r.insert("secrets".into(), String::new());
    vec![r]
}

fn default_romon_ports() -> Vec<BTreeMap<String, String>> {
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*ROMON_PORT_ALL".into());
    r.insert("interface".into(), "all".into());
    r.insert("forbid".into(), "no".into());
    r.insert("cost".into(), "100".into());
    r.insert("secrets".into(), String::new());
    r.insert("disabled".into(), "no".into());
    r.insert("default".into(), "yes".into());
    vec![r]
}

impl MockBackend {
    pub fn new() -> Self {
        let mut generic_tables = BTreeMap::new();
        generic_tables.insert("ip/service".to_string(), default_ip_services());
        generic_tables.insert("user/group".to_string(), default_user_groups());
        generic_tables.insert("user".to_string(), default_users());
        ensure_builtin_ppp_and_vpn_tables(&mut generic_tables);
        Self {
            identity: "OpenROS-Rust".to_string(),
            default_firewall_pending: false,
            management_tls_only: false,
            interfaces: vec![
                InterfaceRecord {
                    name: "ether1".into(),
                    kind: "ether".into(),
                    mtu: 1500,
                    mac: "02:00:00:00:00:01".into(),
                    running: true,
                    disabled: false,
                },
                InterfaceRecord {
                    name: "ether2".into(),
                    kind: "ether".into(),
                    mtu: 1500,
                    mac: "02:00:00:00:00:02".into(),
                    running: false,
                    disabled: false,
                },
            ],
            interface_lists: Vec::new(),
            interface_list_members: Vec::new(),
            addresses: Vec::new(),
            routes: Vec::new(),
            ipv6_addresses: Vec::new(),
            ipv6_routes: Vec::new(),
            arp_entries: Vec::new(),
            vrfs: Vec::new(),
            firewall_rules: Vec::new(),
            address_lists: Vec::new(),
            pools: Vec::new(),
            dhcp_clients: Vec::new(),
            dhcp_servers: Vec::new(),
            dhcp_networks: Vec::new(),
            dhcp_leases: Vec::new(),
            dns: DnsSettings::default(),
            dns_static: Vec::new(),
            bridges: Vec::new(),
            bridge_ports: Vec::new(),
            vlans: Vec::new(),
            generic_tables,
            next_id: 1,
            sfp_fixtures: BTreeMap::new(),
        }
    }

    /// Test-only: make `read_sfp_diagnostics(ifname)` return `d` instead of
    /// "no module present". There is no live hardware path in
    /// `MockBackend`, so this is the only way to exercise `/interface
    /// ethernet monitor`'s `sfp-*` output against a fixture.
    pub fn set_sfp_diagnostics(&mut self, ifname: &str, d: ethtool_sfp::SfpDiagnostics) {
        self.sfp_fixtures.insert(ifname.to_string(), d);
    }

    fn alloc_id(&mut self) -> String {
        let id = format!("*{:X}", self.next_id);
        self.next_id += 1;
        id
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn resolve_index_pub<T>(
        items: &[T],
        selector: &str,
        get_id: impl Fn(&T) -> &str,
    ) -> Result<usize, String> {
        Self::resolve_index(items, selector, get_id)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn add_address_unchecked(
        &mut self,
        address: String,
        interface: String,
        network: Option<String>,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        let net = network
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| compute_ipv4_network(&address));
        if let Some(existing) = self
            .addresses
            .iter_mut()
            .find(|a| a.interface == interface && a.address == address)
        {
            existing.network = net;
            existing.disabled = disabled;
            if !comment.is_empty() {
                existing.comment = comment;
            }
            return Ok(existing.id.clone());
        }
        let id = self.alloc_id();
        self.addresses.push(IpAddressRecord {
            id: id.clone(),
            address,
            network: net,
            interface,
            dynamic: false,
            disabled,
            comment,
        });
        Ok(id)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn set_address_unchecked(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        interface: Option<String>,
        network: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx =
            Self::resolve_index_or_name(&self.addresses, id_or_index, |a| &a.id, |a| &a.address)?;
        let rec = &mut self.addresses[idx];
        if let Some(addr) = address {
            rec.address = addr.clone();
            if network.is_none() {
                rec.network = compute_ipv4_network(&addr);
            }
        }
        if let Some(iface) = interface {
            rec.interface = iface;
        }
        if let Some(net) = network {
            rec.network = net;
        }
        if let Some(dis) = disabled {
            rec.disabled = dis;
        }
        if let Some(c) = comment {
            rec.comment = c;
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn resolve_index_or_name_pub<T>(
        items: &[T],
        selector: &str,
        get_id: impl Fn(&T) -> &str,
        get_name: impl Fn(&T) -> &str,
    ) -> Result<usize, String> {
        Self::resolve_index_or_name(items, selector, get_id, get_name)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn add_bridge_unchecked(
        &mut self,
        name: String,
        mtu: u32,
        vlan_filtering: bool,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        let id = self.alloc_id();
        self.bridges.push(BridgeRecord {
            id: id.clone(),
            name,
            mtu,
            vlan_filtering,
            pvid: 1,
            frame_types: default_frame_types(),
            ingress_filtering: true,
            protocol_mode: default_protocol_mode(),
            igmp_snooping: false,
            disabled,
            comment,
        });
        Ok(id)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn add_bridge_port_unchecked(
        &mut self,
        bridge: String,
        interface: String,
        pvid: u16,
        comment: String,
    ) -> Result<String, String> {
        let id = self.alloc_id();
        self.bridge_ports.push(BridgePortRecord {
            id: id.clone(),
            bridge,
            interface,
            pvid: if (1..=4094).contains(&pvid) { pvid } else { 1 },
            frame_types: default_frame_types(),
            ingress_filtering: true,
            disabled: false,
            comment,
        });
        Ok(id)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn update_bridge_unchecked(
        &mut self,
        id_or_name: &str,
        update: &BridgeUpdate,
    ) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(&self.bridges, id_or_name, |b| &b.id, |b| &b.name)?;
        let old_name = self.bridges[idx].name.clone();
        if let Some(ref new_name) = update.name
            && new_name != &old_name
        {
            if new_name.trim().is_empty() || new_name.len() > 15 {
                return Err(format!("invalid bridge name '{new_name}'"));
            }
            self.bridges[idx].name = new_name.clone();
            if let Some(iface) = self.interfaces.iter_mut().find(|i| i.name == old_name) {
                iface.name = new_name.clone();
            }
            for p in &mut self.bridge_ports {
                if p.bridge == old_name {
                    p.bridge = new_name.clone();
                }
            }
            for v in &mut self.vlans {
                if v.interface == old_name {
                    v.interface = new_name.clone();
                }
            }
            for a in &mut self.addresses {
                if a.interface == old_name {
                    a.interface = new_name.clone();
                }
            }
        }
        let br = &mut self.bridges[idx];
        if let Some(mtu) = update.mtu {
            br.mtu = mtu;
            let cur_name = br.name.clone();
            if let Some(iface) = self.interfaces.iter_mut().find(|i| i.name == cur_name) {
                iface.mtu = mtu;
            }
        }
        if let Some(vf) = update.vlan_filtering {
            br.vlan_filtering = vf;
        }
        if let Some(pvid) = update.pvid {
            if !(1..=4094).contains(&pvid) {
                return Err(format!("pvid {pvid} out of range (1..4094)"));
            }
            br.pvid = pvid;
        }
        if let Some(ref ft) = update.frame_types {
            br.frame_types = ft.clone();
        }
        if let Some(ing) = update.ingress_filtering {
            br.ingress_filtering = ing;
        }
        if let Some(ref pm) = update.protocol_mode {
            br.protocol_mode = pm.clone();
        }
        if let Some(igmp) = update.igmp_snooping {
            br.igmp_snooping = igmp;
        }
        if let Some(disabled) = update.disabled {
            br.disabled = disabled;
            let cur_name = br.name.clone();
            if let Some(iface) = self.interfaces.iter_mut().find(|i| i.name == cur_name) {
                iface.disabled = disabled;
                iface.running = !disabled;
            }
        }
        if let Some(ref comment) = update.comment {
            br.comment = comment.clone();
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn update_bridge_port_unchecked(
        &mut self,
        id_or_index: &str,
        update: &BridgePortUpdate,
    ) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(
            &self.bridge_ports,
            id_or_index,
            |p| &p.id,
            |p| &p.interface,
        )?;
        let port = &mut self.bridge_ports[idx];
        if let Some(ref br) = update.bridge {
            port.bridge = br.clone();
        }
        if let Some(ref iface) = update.interface {
            port.interface = iface.clone();
        }
        if let Some(pvid) = update.pvid {
            if !(1..=4094).contains(&pvid) {
                return Err(format!("pvid {pvid} out of range (1..4094)"));
            }
            port.pvid = pvid;
        }
        if let Some(ref ft) = update.frame_types {
            port.frame_types = ft.clone();
        }
        if let Some(ing) = update.ingress_filtering {
            port.ingress_filtering = ing;
        }
        if let Some(disabled) = update.disabled {
            port.disabled = disabled;
        }
        if let Some(ref comment) = update.comment {
            port.comment = comment.clone();
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn update_vlan_unchecked(
        &mut self,
        id_or_name: &str,
        update: &VlanUpdate,
    ) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(&self.vlans, id_or_name, |v| &v.id, |v| &v.name)?;
        let old_name = self.vlans[idx].name.clone();
        if let Some(vid) = update.vlan_id
            && !(1..=4094).contains(&vid)
        {
            return Err(format!("vlan-id {vid} out of range (1..4094)"));
        }
        if let Some(ref new_name) = update.name
            && new_name != &old_name
        {
            if new_name.trim().is_empty() || new_name.len() > 15 {
                return Err(format!("invalid vlan name '{new_name}'"));
            }
            self.vlans[idx].name = new_name.clone();
            if let Some(iface) = self.interfaces.iter_mut().find(|i| i.name == old_name) {
                iface.name = new_name.clone();
            }
            for a in &mut self.addresses {
                if a.interface == old_name {
                    a.interface = new_name.clone();
                }
            }
        }
        let vlan = &mut self.vlans[idx];
        if let Some(ref parent) = update.interface {
            vlan.interface = parent.clone();
        }
        if let Some(vid) = update.vlan_id {
            vlan.vlan_id = vid;
        }
        if let Some(mtu) = update.mtu {
            vlan.mtu = mtu;
            let cur_name = vlan.name.clone();
            if let Some(iface) = self.interfaces.iter_mut().find(|i| i.name == cur_name) {
                iface.mtu = mtu;
            }
        }
        if let Some(disabled) = update.disabled {
            vlan.disabled = disabled;
            let cur_name = vlan.name.clone();
            if let Some(iface) = self.interfaces.iter_mut().find(|i| i.name == cur_name) {
                iface.disabled = disabled;
                iface.running = !disabled;
            }
        }
        if let Some(ref comment) = update.comment {
            vlan.comment = comment.clone();
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn add_vlan_unchecked(
        &mut self,
        name: String,
        interface: String,
        vlan_id: u16,
        mtu: u32,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        let id = self.alloc_id();
        self.vlans.push(VlanRecord {
            id: id.clone(),
            name,
            interface,
            vlan_id,
            mtu,
            disabled,
            comment,
        });
        Ok(id)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn add_ipv6_address_unchecked(
        &mut self,
        address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        let id = self.alloc_id();
        self.ipv6_addresses.push(Ipv6AddressRecord {
            id: id.clone(),
            address,
            interface,
            disabled: false,
            comment,
        });
        Ok(id)
    }

    fn resolve_index<T>(
        items: &[T],
        selector: &str,
        get_id: impl Fn(&T) -> &str,
    ) -> Result<usize, String> {
        if let Ok(idx) = selector.parse::<usize>() {
            if idx < items.len() {
                return Ok(idx);
            }
            return Err(format!("item index {idx} out of range"));
        }
        items
            .iter()
            .position(|item| get_id(item) == selector)
            .ok_or_else(|| format!("no such item '{selector}'"))
    }

    fn resolve_index_or_name<T>(
        items: &[T],
        selector: &str,
        get_id: impl Fn(&T) -> &str,
        get_name: impl Fn(&T) -> &str,
    ) -> Result<usize, String> {
        if let Ok(idx) = selector.parse::<usize>() {
            if idx < items.len() {
                return Ok(idx);
            }
            return Err(format!("item index {idx} out of range"));
        }
        items
            .iter()
            .position(|item| get_id(item) == selector || get_name(item) == selector)
            .ok_or_else(|| format!("no such item '{selector}'"))
    }
}

impl SystemBackend for MockBackend {
    fn backend_name(&self) -> &'static str {
        "mock"
    }

    fn identity(&self) -> String {
        self.identity.clone()
    }

    fn set_identity(&mut self, name: String) -> Result<(), String> {
        if name.trim().is_empty() {
            return Err("identity name cannot be empty".into());
        }
        self.identity = name;
        Ok(())
    }

    fn resources(&self) -> ResourceSnapshot {
        ResourceSnapshot {
            version: format!("OpenROS-Rust {}", env!("CARGO_PKG_VERSION")),
            kernel: "Linux next-20261229".into(),
            architecture: std::env::consts::ARCH.into(),
            uptime_secs: 42,
            free_memory_kib: 96 * 1024,
            total_memory_kib: 128 * 1024,
            cpu_count: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        }
    }

    fn list_interfaces(&self) -> Vec<InterfaceRecord> {
        self.interfaces.clone()
    }

    fn set_interface_disabled(&mut self, name: &str, disabled: bool) -> Result<(), String> {
        let iface = self
            .interfaces
            .iter_mut()
            .find(|i| i.name == name)
            .ok_or_else(|| format!("no such interface '{name}'"))?;
        iface.disabled = disabled;
        if disabled {
            iface.running = false;
        }
        Ok(())
    }

    fn set_interface_mtu(&mut self, name: &str, mtu: u32) -> Result<(), String> {
        if !(68..=65535).contains(&mtu) {
            return Err(format!("invalid MTU {mtu}"));
        }
        let iface = self
            .interfaces
            .iter_mut()
            .find(|i| i.name == name)
            .ok_or_else(|| format!("no such interface '{name}'"))?;
        iface.mtu = mtu;
        Ok(())
    }

    fn read_sfp_diagnostics(
        &self,
        ifname: &str,
    ) -> Result<Option<ethtool_sfp::SfpDiagnostics>, String> {
        Ok(self.sfp_fixtures.get(ifname).cloned())
    }

    fn rename_interface(&mut self, old_name: &str, new_name: &str) -> Result<(), String> {
        if new_name.trim().is_empty() || new_name.len() > 15 {
            return Err(format!("invalid interface name '{new_name}'"));
        }
        if old_name == new_name {
            return Ok(());
        }
        if self.interfaces.iter().any(|i| i.name == new_name) {
            return Err(format!("interface '{new_name}' already exists"));
        }
        let mac = if let Some(iface) = self.interfaces.iter_mut().find(|i| i.name == old_name) {
            iface.name = new_name.to_string();
            iface.mac.clone()
        } else {
            return Err(format!("no such interface '{old_name}'"));
        };

        // [E-10] Persist hardware default-name -> custom-name mapping so renames survive reboot
        let new_map_id = self.alloc_id();
        let map_rows = self
            .generic_tables
            .entry("interface/rename-map".to_string())
            .or_default();
        if let Some(existing) = map_rows
            .iter_mut()
            .find(|r| r.get("name").map(String::as_str) == Some(old_name))
        {
            if existing.get("default-name").map(String::as_str) == Some(new_name) {
                // Renamed back to original hardware name -> remove mapping
                let orig = existing.get("default-name").cloned().unwrap_or_default();
                map_rows
                    .retain(|r| r.get("default-name").map(String::as_str) != Some(orig.as_str()));
            } else {
                existing.insert("name".into(), new_name.to_string());
            }
        } else {
            let mut row = BTreeMap::new();
            row.insert(".id".into(), new_map_id);
            row.insert("default-name".into(), old_name.to_string());
            row.insert("name".into(), new_name.to_string());
            if !mac.is_empty() {
                row.insert("mac".into(), mac);
            }
            map_rows.push(row);
        }

        let replace_opt_neg = |val: &mut String| {
            if val == old_name {
                *val = new_name.to_string();
            } else if let Some(rest) = val.strip_prefix('!')
                && rest == old_name
            {
                *val = format!("!{new_name}");
            }
        };

        for addr in &mut self.addresses {
            if addr.interface == old_name {
                addr.interface = new_name.to_string();
            }
        }
        for addr in &mut self.ipv6_addresses {
            if addr.interface == old_name {
                addr.interface = new_name.to_string();
            }
        }
        for r in &mut self.routes {
            if r.gateway == old_name {
                r.gateway = new_name.to_string();
            } else if let Some((ip, ifc)) = r.gateway.split_once('%')
                && ifc == old_name
            {
                r.gateway = format!("{ip}%{new_name}");
            }
        }
        for r in &mut self.ipv6_routes {
            if r.gateway == old_name {
                r.gateway = new_name.to_string();
            } else if let Some((ip, ifc)) = r.gateway.split_once('%')
                && ifc == old_name
            {
                r.gateway = format!("{ip}%{new_name}");
            }
        }
        for a in &mut self.arp_entries {
            if a.interface == old_name {
                a.interface = new_name.to_string();
            }
        }
        for br in &mut self.bridges {
            if br.name == old_name {
                br.name = new_name.to_string();
            }
        }
        for bp in &mut self.bridge_ports {
            if bp.bridge == old_name {
                bp.bridge = new_name.to_string();
            }
            if bp.interface == old_name {
                bp.interface = new_name.to_string();
            }
        }
        for v in &mut self.vlans {
            if v.name == old_name {
                v.name = new_name.to_string();
            }
            if v.interface == old_name {
                v.interface = new_name.to_string();
            }
        }
        for dc in &mut self.dhcp_clients {
            if dc.interface == old_name {
                dc.interface = new_name.to_string();
            }
        }
        for ds in &mut self.dhcp_servers {
            if ds.interface == old_name {
                ds.interface = new_name.to_string();
            }
        }
        for m in &mut self.interface_list_members {
            if m.interface == old_name {
                m.interface = new_name.to_string();
            }
        }
        for fw in &mut self.firewall_rules {
            for key in ["in-interface", "out-interface"] {
                if let Some(v) = fw.params.get_mut(key) {
                    replace_opt_neg(v);
                }
            }
        }
        for (tbl, rows) in &mut self.generic_tables {
            if tbl == "interface/rename-map" {
                continue;
            }
            for row in rows {
                for key in ["interface", "bridge", "in-interface", "out-interface"] {
                    if let Some(v) = row.get_mut(key) {
                        replace_opt_neg(v);
                    }
                }
            }
        }
        Ok(())
    }

    fn list_bridges(&self) -> Vec<BridgeRecord> {
        self.bridges.clone()
    }

    fn add_bridge(
        &mut self,
        name: String,
        mtu: u32,
        vlan_filtering: bool,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        if name.trim().is_empty() || name.len() > 15 {
            return Err(format!("invalid bridge name '{name}'"));
        }
        if self.interfaces.iter().any(|i| i.name == name)
            || self.bridges.iter().any(|b| b.name == name)
        {
            return Err(format!("interface '{name}' already exists"));
        }
        self.interfaces.push(InterfaceRecord {
            name: name.clone(),
            kind: "bridge".into(),
            mtu,
            mac: "02:00:00:00:00:b0".into(),
            running: !disabled,
            disabled,
        });
        self.add_bridge_unchecked(name, mtu, vlan_filtering, disabled, comment)
    }

    fn remove_bridge(&mut self, id_or_name: &str) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(&self.bridges, id_or_name, |b| &b.id, |b| &b.name)?;
        let name = self.bridges.remove(idx).name;
        self.interfaces.retain(|i| i.name != name);
        self.bridge_ports.retain(|p| p.bridge != name);
        Ok(())
    }

    fn set_bridge_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String> {
        self.set_bridge(
            id_or_name,
            BridgeUpdate {
                disabled: Some(disabled),
                ..Default::default()
            },
        )
    }

    fn set_bridge(&mut self, id_or_name: &str, update: BridgeUpdate) -> Result<(), String> {
        if let Some(ref new_name) = update.name {
            let idx =
                Self::resolve_index_or_name(&self.bridges, id_or_name, |b| &b.id, |b| &b.name)?;
            if new_name != &self.bridges[idx].name
                && self.interfaces.iter().any(|i| i.name == *new_name)
            {
                return Err(format!("interface '{new_name}' already exists"));
            }
        }
        self.update_bridge_unchecked(id_or_name, &update)
    }

    fn list_bridge_ports(&self) -> Vec<BridgePortRecord> {
        self.bridge_ports.clone()
    }

    fn add_bridge_port(
        &mut self,
        bridge: String,
        interface: String,
        pvid: u16,
        comment: String,
    ) -> Result<String, String> {
        if !self.bridges.iter().any(|b| b.name == bridge) {
            return Err(format!("bridge '{bridge}' does not exist"));
        }
        if !self.interfaces.iter().any(|i| i.name == interface) {
            return Err(format!("interface '{interface}' does not exist"));
        }
        self.add_bridge_port_unchecked(bridge, interface, pvid, comment)
    }

    fn remove_bridge_port(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(
            &self.bridge_ports,
            id_or_index,
            |p| &p.id,
            |p| &p.interface,
        )?;
        self.bridge_ports.remove(idx);
        Ok(())
    }

    fn set_bridge_port(
        &mut self,
        id_or_index: &str,
        update: BridgePortUpdate,
    ) -> Result<(), String> {
        if let Some(ref br) = update.bridge
            && !self.bridges.iter().any(|b| b.name == *br)
        {
            return Err(format!("bridge '{br}' does not exist"));
        }
        if let Some(ref iface) = update.interface
            && !self.interfaces.iter().any(|i| i.name == *iface)
        {
            return Err(format!("interface '{iface}' does not exist"));
        }
        self.update_bridge_port_unchecked(id_or_index, &update)
    }

    fn list_vlans(&self) -> Vec<VlanRecord> {
        self.vlans.clone()
    }

    fn add_vlan(
        &mut self,
        name: String,
        interface: String,
        vlan_id: u16,
        mtu: u32,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        if name.trim().is_empty() || name.len() > 15 {
            return Err(format!("invalid vlan name '{name}'"));
        }
        if !(1..=4094).contains(&vlan_id) {
            return Err(format!("vlan-id {vlan_id} out of range (1..4094)"));
        }
        if !self.interfaces.iter().any(|i| i.name == interface) {
            return Err(format!("interface '{interface}' does not exist"));
        }
        if self.interfaces.iter().any(|i| i.name == name) {
            return Err(format!("interface '{name}' already exists"));
        }
        self.interfaces.push(InterfaceRecord {
            name: name.clone(),
            kind: "vlan".into(),
            mtu,
            mac: "02:00:00:00:00:v0".into(),
            running: !disabled,
            disabled,
        });
        self.add_vlan_unchecked(name, interface, vlan_id, mtu, disabled, comment)
    }

    fn remove_vlan(&mut self, id_or_name: &str) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(&self.vlans, id_or_name, |v| &v.id, |v| &v.name)?;
        let name = self.vlans.remove(idx).name;
        self.interfaces.retain(|i| i.name != name);
        Ok(())
    }

    fn set_vlan_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String> {
        self.set_vlan(
            id_or_name,
            VlanUpdate {
                disabled: Some(disabled),
                ..Default::default()
            },
        )
    }

    fn set_vlan(&mut self, id_or_name: &str, update: VlanUpdate) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(&self.vlans, id_or_name, |v| &v.id, |v| &v.name)?;
        if let Some(ref new_name) = update.name
            && new_name != &self.vlans[idx].name
            && self.interfaces.iter().any(|i| i.name == *new_name)
        {
            return Err(format!("interface '{new_name}' already exists"));
        }
        if let Some(ref parent) = update.interface
            && !self.interfaces.iter().any(|i| i.name == *parent)
        {
            return Err(format!("interface '{parent}' does not exist"));
        }
        self.update_vlan_unchecked(id_or_name, &update)
    }

    fn list_interface_lists(&self) -> Vec<InterfaceListRecord> {
        self.interface_lists.clone()
    }

    fn add_interface_list(
        &mut self,
        name: String,
        include: String,
        exclude: String,
        comment: String,
    ) -> Result<String, String> {
        if name.trim().is_empty() {
            return Err("interface list name cannot be empty".into());
        }
        if self.interface_lists.iter().any(|l| l.name == name) {
            return Err(format!("interface list '{name}' already exists"));
        }
        let id = self.alloc_id();
        self.interface_lists.push(InterfaceListRecord {
            id: id.clone(),
            name,
            include,
            exclude,
            comment,
        });
        Ok(id)
    }

    fn remove_interface_list(&mut self, id_or_name: &str) -> Result<(), String> {
        let idx =
            Self::resolve_index_or_name(&self.interface_lists, id_or_name, |l| &l.id, |l| &l.name)?;
        self.interface_lists.remove(idx);
        Ok(())
    }

    fn list_interface_list_members(&self) -> Vec<InterfaceListMemberRecord> {
        self.interface_list_members.clone()
    }

    fn add_interface_list_member(
        &mut self,
        list: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        if !self.interface_lists.iter().any(|l| l.name == list) {
            return Err(format!("interface list '{list}' does not exist"));
        }
        if !self.interfaces.iter().any(|i| i.name == interface) {
            return Err(format!("interface '{interface}' does not exist"));
        }
        let id = self.alloc_id();
        self.interface_list_members.push(InterfaceListMemberRecord {
            id: id.clone(),
            list,
            interface,
            comment,
        });
        Ok(id)
    }

    fn remove_interface_list_member(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.interface_list_members, id_or_index, |m| &m.id)?;
        self.interface_list_members.remove(idx);
        Ok(())
    }

    fn list_addresses(&self) -> Vec<IpAddressRecord> {
        self.addresses.clone()
    }

    fn add_address(
        &mut self,
        address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        self.add_address_opts(address, interface, None, false, comment)
    }

    fn add_address_opts(
        &mut self,
        address: String,
        interface: String,
        network: Option<String>,
        disabled: bool,
        comment: String,
    ) -> Result<String, String> {
        if !self.interfaces.iter().any(|i| i.name == interface) {
            return Err(format!("interface '{interface}' does not exist"));
        }
        if !matches!(
            openros_model::Value::parse_cidr(&address),
            Some((IpAddr::V4(_), _))
        ) {
            return Err(format!("invalid IPv4 CIDR address '{address}'"));
        }
        self.add_address_unchecked(address, interface, network, disabled, comment)
    }

    fn set_address(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        interface: Option<String>,
        network: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        if let Some(ref addr) = address
            && !matches!(
                openros_model::Value::parse_cidr(addr),
                Some((IpAddr::V4(_), _))
            )
        {
            return Err(format!("invalid IPv4 CIDR address '{addr}'"));
        }
        if let Some(ref iface) = interface
            && !self.interfaces.iter().any(|i| i.name == *iface)
        {
            return Err(format!("interface '{iface}' does not exist"));
        }
        self.set_address_unchecked(id_or_index, address, interface, network, disabled, comment)
    }

    fn remove_address(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx =
            Self::resolve_index_or_name(&self.addresses, id_or_index, |a| &a.id, |a| &a.address)?;
        self.addresses.remove(idx);
        Ok(())
    }

    fn set_address_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        let idx =
            Self::resolve_index_or_name(&self.addresses, id_or_index, |a| &a.id, |a| &a.address)?;
        self.addresses[idx].disabled = disabled;
        Ok(())
    }

    fn list_routes(&self) -> Vec<RouteRecord> {
        self.routes.clone()
    }

    fn add_route(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
    ) -> Result<String, String> {
        self.add_route_ext(
            dst,
            gateway,
            distance,
            comment,
            default_route_scope(),
            default_route_target_scope(),
            String::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn add_route_ext(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
        scope: u8,
        target_scope: u8,
        check_gateway: String,
    ) -> Result<String, String> {
        if openros_model::Value::parse_cidr(&dst).is_none() {
            return Err(format!("invalid dst-address '{dst}'"));
        }
        let is_blackhole = gateway.eq_ignore_ascii_case("blackhole");
        let id = self.alloc_id();
        self.routes.push(RouteRecord {
            id: id.clone(),
            dst_address: dst,
            gateway,
            interface: String::new(),
            distance,
            blackhole: is_blackhole,
            dynamic: false,
            protocol: String::new(),
            disabled: false,
            comment,
            scope,
            target_scope,
            check_gateway,
            active: true,
        });
        Ok(id)
    }

    fn set_route(
        &mut self,
        id_or_index: &str,
        dst: Option<String>,
        gateway: Option<String>,
        distance: Option<u8>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx =
            Self::resolve_index_or_name(&self.routes, id_or_index, |r| &r.id, |r| &r.dst_address)?;
        if let Some(d) = dst {
            if openros_model::Value::parse_cidr(&d).is_none() {
                return Err(format!("invalid dst-address '{d}'"));
            }
            self.routes[idx].dst_address = d;
        }
        if let Some(g) = gateway {
            self.routes[idx].gateway = g;
        }
        if let Some(dist) = distance {
            self.routes[idx].distance = dist;
        }
        if let Some(dis) = disabled {
            self.routes[idx].disabled = dis;
        }
        if let Some(c) = comment {
            self.routes[idx].comment = c;
        }
        Ok(())
    }

    fn remove_route(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.routes, id_or_index, |r| &r.id)?;
        self.routes.remove(idx);
        Ok(())
    }

    fn set_route_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        let idx = Self::resolve_index(&self.routes, id_or_index, |r| &r.id)?;
        self.routes[idx].disabled = disabled;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn set_route_ext(
        &mut self,
        id_or_index: &str,
        dst: Option<String>,
        gateway: Option<String>,
        distance: Option<u8>,
        disabled: Option<bool>,
        comment: Option<String>,
        scope: Option<u8>,
        target_scope: Option<u8>,
        check_gateway: Option<String>,
    ) -> Result<(), String> {
        self.set_route(id_or_index, dst, gateway, distance, disabled, comment)?;
        let idx =
            Self::resolve_index_or_name(&self.routes, id_or_index, |r| &r.id, |r| &r.dst_address)?;
        if let Some(v) = scope {
            self.routes[idx].scope = v;
        }
        if let Some(v) = target_scope {
            self.routes[idx].target_scope = v;
        }
        if let Some(v) = check_gateway {
            self.routes[idx].check_gateway = v;
            self.routes[idx].active = true;
        }
        Ok(())
    }

    fn set_route_active(&mut self, id_or_index: &str, active: bool) -> Result<(), String> {
        let idx = Self::resolve_index(&self.routes, id_or_index, |r| &r.id)?;
        self.routes[idx].active = active;
        Ok(())
    }

    fn list_ipv6_addresses(&self) -> Vec<Ipv6AddressRecord> {
        self.ipv6_addresses.clone()
    }

    fn add_ipv6_address(
        &mut self,
        address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        if !self.interfaces.iter().any(|i| i.name == interface) {
            return Err(format!("interface '{interface}' does not exist"));
        }
        match openros_model::Value::parse_cidr(&address) {
            Some((IpAddr::V6(_), _)) => {}
            _ => return Err(format!("invalid IPv6 CIDR '{address}'")),
        }
        let id = self.alloc_id();
        self.ipv6_addresses.push(Ipv6AddressRecord {
            id: id.clone(),
            address,
            interface,
            disabled: false,
            comment,
        });
        Ok(id)
    }

    fn remove_ipv6_address(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.ipv6_addresses, id_or_index, |a| &a.id)?;
        self.ipv6_addresses.remove(idx);
        Ok(())
    }

    fn set_ipv6_address_disabled(
        &mut self,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String> {
        let idx = Self::resolve_index(&self.ipv6_addresses, id_or_index, |a| &a.id)?;
        self.ipv6_addresses[idx].disabled = disabled;
        Ok(())
    }

    fn list_ipv6_routes(&self) -> Vec<Ipv6RouteRecord> {
        self.ipv6_routes.clone()
    }

    fn add_ipv6_route(
        &mut self,
        dst: String,
        gateway: String,
        distance: u8,
        comment: String,
    ) -> Result<String, String> {
        match openros_model::Value::parse_cidr(&dst) {
            Some((IpAddr::V6(_), _)) => {}
            _ => return Err(format!("invalid IPv6 dst-address '{dst}'")),
        }
        let id = self.alloc_id();
        self.ipv6_routes.push(Ipv6RouteRecord {
            id: id.clone(),
            dst_address: dst,
            gateway,
            distance,
            disabled: false,
            comment,
        });
        Ok(id)
    }

    fn remove_ipv6_route(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.ipv6_routes, id_or_index, |r| &r.id)?;
        self.ipv6_routes.remove(idx);
        Ok(())
    }

    fn set_ipv6_route_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        let idx = Self::resolve_index(&self.ipv6_routes, id_or_index, |r| &r.id)?;
        self.ipv6_routes[idx].disabled = disabled;
        Ok(())
    }

    fn list_arp(&self) -> Vec<ArpRecord> {
        self.arp_entries.clone()
    }

    fn add_arp(
        &mut self,
        address: String,
        mac_address: String,
        interface: String,
        comment: String,
    ) -> Result<String, String> {
        if Ipv4Addr::from_str(&address).is_err() {
            return Err(format!("invalid IPv4 ARP address '{address}'"));
        }
        if !is_valid_mac(&mac_address) {
            return Err(format!("invalid MAC address '{mac_address}'"));
        }
        if !self.interfaces.iter().any(|i| i.name == interface) {
            return Err(format!("interface '{interface}' does not exist"));
        }
        let id = self.alloc_id();
        self.arp_entries.push(ArpRecord {
            id: id.clone(),
            address,
            mac_address: mac_address.to_ascii_uppercase(),
            interface,
            vrf: "main".into(),
            status: "permanent".into(),
            dynamic: false,
            disabled: false,
            comment,
        });
        Ok(id)
    }

    fn remove_arp(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.arp_entries, id_or_index, |a| &a.id)?;
        self.arp_entries.remove(idx);
        Ok(())
    }

    fn set_arp_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
        let idx = Self::resolve_index(&self.arp_entries, id_or_index, |a| &a.id)?;
        self.arp_entries[idx].disabled = disabled;
        Ok(())
    }

    fn list_vrfs(&self) -> Vec<VrfRecord> {
        self.vrfs.clone()
    }

    fn add_vrf(
        &mut self,
        name: String,
        interfaces: Vec<String>,
        table: u32,
        comment: String,
    ) -> Result<String, String> {
        check_vrf_add(&self.vrfs, &name, table)?;
        let id = self.alloc_id();
        self.vrfs.push(VrfRecord {
            id: id.clone(),
            name,
            interfaces,
            table,
            comment,
        });
        Ok(id)
    }

    fn remove_vrf(&mut self, id_or_name: &str) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(&self.vrfs, id_or_name, |v| &v.id, |v| &v.name)?;
        self.vrfs.remove(idx);
        Ok(())
    }

    fn list_firewall_rules(&self, table: &str) -> Vec<FirewallRuleRecord> {
        self.firewall_rules
            .iter()
            .filter(|r| r.table == table)
            .cloned()
            .collect()
    }

    fn add_firewall_rule(
        &mut self,
        table: &str,
        chain: String,
        action: String,
        params: BTreeMap<String, String>,
        comment: String,
    ) -> Result<String, String> {
        let id = self.alloc_id();
        self.firewall_rules.push(FirewallRuleRecord {
            id: id.clone(),
            table: table.to_string(),
            chain,
            action,
            params,
            disabled: false,
            comment,
        });
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    fn set_firewall_rule(
        &mut self,
        table: &str,
        id_or_index: &str,
        chain: Option<String>,
        action: Option<String>,
        params: BTreeMap<String, String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let table_indices: Vec<usize> = self
            .firewall_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.table == table)
            .map(|(i, _)| i)
            .collect();
        let pos = if let Ok(idx) = id_or_index.parse::<usize>() {
            *table_indices
                .get(idx)
                .ok_or_else(|| format!("rule index {idx} out of range"))?
        } else {
            table_indices
                .into_iter()
                .find(|&i| self.firewall_rules[i].id == id_or_index)
                .ok_or_else(|| format!("no such firewall rule '{id_or_index}'"))?
        };
        let rule = &mut self.firewall_rules[pos];
        if let Some(c) = chain {
            rule.chain = c;
        }
        if let Some(a) = action {
            rule.action = a;
        }
        for (k, v) in params {
            if v.is_empty() {
                rule.params.remove(&k);
            } else {
                rule.params.insert(k, v);
            }
        }
        if let Some(d) = disabled {
            rule.disabled = d;
        }
        if let Some(c) = comment {
            rule.comment = c;
        }
        Ok(())
    }

    fn move_firewall_rule(
        &mut self,
        table: &str,
        id_or_index: &str,
        destination: usize,
    ) -> Result<(), String> {
        let table_indices: Vec<usize> = self
            .firewall_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.table == table)
            .map(|(i, _)| i)
            .collect();
        let src_table_pos = if let Ok(idx) = id_or_index.parse::<usize>() {
            if idx >= table_indices.len() {
                return Err(format!("rule index {idx} out of range"));
            }
            idx
        } else {
            table_indices
                .iter()
                .position(|&i| self.firewall_rules[i].id == id_or_index)
                .ok_or_else(|| format!("no such firewall rule '{id_or_index}'"))?
        };
        let src_global = table_indices[src_table_pos];
        let insert_at = if destination >= table_indices.len() {
            // Move after the last rule in this table
            let last_global = *table_indices.last().unwrap_or(&0);
            let item = self.firewall_rules.remove(src_global);
            let pos = last_global.min(self.firewall_rules.len());
            self.firewall_rules.insert(pos, item);
            return Ok(());
        } else {
            let dest_global = table_indices[destination];
            // [C-05] Place strictly BEFORE destination; when moving down, removing src_global
            // shifts dest_global left by 1.
            if src_global < dest_global {
                dest_global - 1
            } else {
                dest_global
            }
        };
        let item = self.firewall_rules.remove(src_global);
        let insert_at = insert_at.min(self.firewall_rules.len());
        self.firewall_rules.insert(insert_at, item);
        Ok(())
    }

    fn remove_firewall_rule(&mut self, table: &str, id_or_index: &str) -> Result<(), String> {
        let table_indices: Vec<usize> = self
            .firewall_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.table == table)
            .map(|(i, _)| i)
            .collect();
        let pos = if let Ok(idx) = id_or_index.parse::<usize>() {
            *table_indices
                .get(idx)
                .ok_or_else(|| format!("rule index {idx} out of range"))?
        } else {
            table_indices
                .into_iter()
                .find(|&i| self.firewall_rules[i].id == id_or_index)
                .ok_or_else(|| format!("no such firewall rule '{id_or_index}'"))?
        };
        self.firewall_rules.remove(pos);
        Ok(())
    }

    fn set_firewall_rule_disabled(
        &mut self,
        table: &str,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String> {
        let table_indices: Vec<usize> = self
            .firewall_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.table == table)
            .map(|(i, _)| i)
            .collect();
        let pos = if let Ok(idx) = id_or_index.parse::<usize>() {
            *table_indices
                .get(idx)
                .ok_or_else(|| format!("rule index {idx} out of range"))?
        } else {
            table_indices
                .into_iter()
                .find(|&i| self.firewall_rules[i].id == id_or_index)
                .ok_or_else(|| format!("no such firewall rule '{id_or_index}'"))?
        };
        self.firewall_rules[pos].disabled = disabled;
        Ok(())
    }

    fn list_address_lists(&self) -> Vec<AddressListRecord> {
        self.address_lists.clone()
    }

    fn add_address_list(
        &mut self,
        list: String,
        address: String,
        comment: String,
    ) -> Result<String, String> {
        if list.trim().is_empty() {
            return Err("address-list name cannot be empty".into());
        }
        if address.trim().is_empty() {
            return Err("address-list entry address cannot be empty".into());
        }
        let id = self.alloc_id();
        self.address_lists.push(AddressListRecord {
            id: id.clone(),
            list,
            address,
            disabled: false,
            comment,
            created_at: current_epoch_secs_u32(),
        });
        Ok(id)
    }

    fn remove_address_list(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.address_lists, id_or_index, |a| &a.id)?;
        self.address_lists.remove(idx);
        Ok(())
    }

    fn set_address_list(
        &mut self,
        id_or_index: &str,
        list: Option<String>,
        address: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx = Self::resolve_index(&self.address_lists, id_or_index, |a| &a.id)?;
        // Validate before touching the record so a rejected edit leaves the entry untouched,
        // matching the checks add_address_list applies.
        if list.as_ref().is_some_and(|l| l.trim().is_empty()) {
            return Err("address-list name cannot be empty".into());
        }
        if address.as_ref().is_some_and(|a| a.trim().is_empty()) {
            return Err("address-list entry address cannot be empty".into());
        }
        let rec = &mut self.address_lists[idx];
        if let Some(l) = list {
            rec.list = l;
        }
        if let Some(a) = address {
            rec.address = a;
        }
        if let Some(c) = comment {
            rec.comment = c;
        }
        Ok(())
    }

    fn set_address_list_disabled(
        &mut self,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String> {
        let idx = Self::resolve_index(&self.address_lists, id_or_index, |a| &a.id)?;
        self.address_lists[idx].disabled = disabled;
        Ok(())
    }

    fn replace_address_lists(&mut self, mut entries: Vec<AddressListRecord>) -> Result<(), String> {
        // Validate everything before touching live state: any error
        // below leaves the previous entry set exactly as it was.
        if entries.len() > MAX_ADDRESS_LIST_ENTRIES {
            return Err(format!(
                "{} address-list entries exceeds the {MAX_ADDRESS_LIST_ENTRIES} entry limit",
                entries.len()
            ));
        }
        let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for entry in &entries {
            if entry.list.trim().is_empty() {
                return Err("address-list name cannot be empty".into());
            }
            if entry.address.trim().is_empty() {
                return Err("address-list entry address cannot be empty".into());
            }
            if !entry.id.is_empty() && !seen.insert(entry.id.as_str()) {
                return Err(format!("duplicate address-list id '{}'", entry.id));
            }
        }
        // Assign ids to new entries, skipping ids already present in
        // the replacement set. `alloc_id` always advances, and at
        // most `entries.len()` ids are taken, so this terminates.
        let mut taken: std::collections::BTreeSet<String> =
            seen.into_iter().map(str::to_string).collect();
        for entry in &mut entries {
            if entry.id.is_empty() {
                loop {
                    let id = self.alloc_id();
                    if taken.insert(id.clone()) {
                        entry.id = id;
                        break;
                    }
                }
            }
        }
        // New or legacy entries without a timestamp get the swap time.
        let now = current_epoch_secs_u32();
        for entry in &mut entries {
            if entry.created_at == 0 {
                entry.created_at = now;
            }
        }
        self.address_lists = entries;
        Ok(())
    }

    fn list_pools(&self) -> Vec<IpPoolRecord> {
        self.pools.clone()
    }

    fn add_pool(
        &mut self,
        name: String,
        ranges: String,
        next_pool: String,
        comment: String,
    ) -> Result<String, String> {
        if name.trim().is_empty() {
            return Err("pool name cannot be empty".into());
        }
        if self.pools.iter().any(|p| p.name == name) {
            return Err(format!("pool '{name}' already exists"));
        }
        for part in ranges.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            linux::parse_pool_range(part)?;
        }
        let id = self.alloc_id();
        self.pools.push(IpPoolRecord {
            id: id.clone(),
            name,
            ranges,
            next_pool,
            comment,
        });
        Ok(id)
    }

    fn set_pool(
        &mut self,
        id_or_name: &str,
        name: Option<String>,
        ranges: Option<String>,
        next_pool: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(&self.pools, id_or_name, |p| &p.id, |p| &p.name)?;
        if let Some(ref new_name) = name {
            if new_name.trim().is_empty() {
                return Err("pool name cannot be empty".into());
            }
            if self
                .pools
                .iter()
                .enumerate()
                .any(|(i, p)| i != idx && p.name == *new_name)
            {
                return Err(format!("pool '{new_name}' already exists"));
            }
        }
        if let Some(ref new_ranges) = ranges {
            for part in new_ranges
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                linux::parse_pool_range(part)?;
            }
        }
        let rec = &mut self.pools[idx];
        if let Some(n) = name {
            rec.name = n;
        }
        if let Some(r) = ranges {
            rec.ranges = r;
        }
        if let Some(np) = next_pool {
            rec.next_pool = if np == "none" { String::new() } else { np };
        }
        if let Some(c) = comment {
            rec.comment = c;
        }
        Ok(())
    }

    fn remove_pool(&mut self, id_or_name: &str) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(&self.pools, id_or_name, |p| &p.id, |p| &p.name)?;
        self.pools.remove(idx);
        Ok(())
    }

    fn list_dhcp_clients(&self) -> Vec<DhcpClientRecord> {
        self.dhcp_clients.clone()
    }

    fn add_dhcp_client(
        &mut self,
        interface: String,
        add_default_route: bool,
        use_peer_dns: bool,
        comment: String,
    ) -> Result<String, String> {
        if !self.interfaces.iter().any(|i| i.name == interface) {
            return Err(format!("interface '{interface}' does not exist"));
        }
        let id = self.alloc_id();
        self.dhcp_clients.push(DhcpClientRecord {
            id: id.clone(),
            interface,
            add_default_route,
            use_peer_dns,
            disabled: false,
            status: "searching".into(),
            address: String::new(),
            gateway: String::new(),
            comment,
        });
        Ok(id)
    }

    fn set_dhcp_client(
        &mut self,
        id_or_index: &str,
        add_default_route: Option<bool>,
        use_peer_dns: Option<bool>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(
            &self.dhcp_clients,
            id_or_index,
            |c| &c.id,
            |c| &c.interface,
        )?;
        let rec = &mut self.dhcp_clients[idx];
        if let Some(v) = add_default_route {
            rec.add_default_route = v;
        }
        if let Some(v) = use_peer_dns {
            rec.use_peer_dns = v;
        }
        if let Some(v) = disabled {
            rec.disabled = v;
            rec.status = if v { "stopped" } else { "searching" }.into();
        }
        if let Some(c) = comment {
            rec.comment = c;
        }
        Ok(())
    }

    fn renew_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(
            &self.dhcp_clients,
            id_or_index,
            |c| &c.id,
            |c| &c.interface,
        )?;
        if !self.dhcp_clients[idx].disabled {
            self.dhcp_clients[idx].status = "renewing".into();
        }
        Ok(())
    }

    fn release_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index_or_name(
            &self.dhcp_clients,
            id_or_index,
            |c| &c.id,
            |c| &c.interface,
        )?;
        self.dhcp_clients[idx].status = "searching".into();
        self.dhcp_clients[idx].address.clear();
        self.dhcp_clients[idx].gateway.clear();
        Ok(())
    }

    fn remove_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.dhcp_clients, id_or_index, |c| &c.id)?;
        self.dhcp_clients.remove(idx);
        Ok(())
    }

    fn set_dhcp_client_disabled(
        &mut self,
        id_or_index: &str,
        disabled: bool,
    ) -> Result<(), String> {
        let idx = Self::resolve_index(&self.dhcp_clients, id_or_index, |c| &c.id)?;
        self.dhcp_clients[idx].disabled = disabled;
        self.dhcp_clients[idx].status = if disabled { "stopped" } else { "searching" }.into();
        Ok(())
    }

    fn list_dhcp_servers(&self) -> Vec<DhcpServerRecord> {
        self.dhcp_servers.clone()
    }

    fn add_dhcp_server(
        &mut self,
        name: String,
        interface: String,
        address_pool: String,
        lease_time: String,
        comment: String,
    ) -> Result<String, String> {
        if !self.interfaces.iter().any(|i| i.name == interface) {
            return Err(format!("interface '{interface}' does not exist"));
        }
        if address_pool != "static-only" && !self.pools.iter().any(|p| p.name == address_pool) {
            return Err(format!("address pool '{address_pool}' does not exist"));
        }
        let id = self.alloc_id();
        self.dhcp_servers.push(DhcpServerRecord {
            id: id.clone(),
            name,
            interface,
            address_pool,
            lease_time,
            disabled: false,
            comment,
        });
        Ok(id)
    }

    fn remove_dhcp_server(&mut self, id_or_name: &str) -> Result<(), String> {
        let idx =
            Self::resolve_index_or_name(&self.dhcp_servers, id_or_name, |s| &s.id, |s| &s.name)?;
        self.dhcp_servers.remove(idx);
        Ok(())
    }

    fn set_dhcp_server_disabled(&mut self, id_or_name: &str, disabled: bool) -> Result<(), String> {
        let idx =
            Self::resolve_index_or_name(&self.dhcp_servers, id_or_name, |s| &s.id, |s| &s.name)?;
        self.dhcp_servers[idx].disabled = disabled;
        Ok(())
    }

    fn set_dhcp_server(
        &mut self,
        id_or_name: &str,
        name: Option<String>,
        interface: Option<String>,
        address_pool: Option<String>,
        lease_time: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx =
            Self::resolve_index_or_name(&self.dhcp_servers, id_or_name, |s| &s.id, |s| &s.name)?;
        if let Some(ref iface) = interface
            && !self.interfaces.iter().any(|i| i.name == *iface)
        {
            return Err(format!("interface '{iface}' does not exist"));
        }
        if let Some(ref pool) = address_pool
            && pool != "static-only"
            && !self.pools.iter().any(|p| p.name == *pool)
        {
            return Err(format!("address pool '{pool}' does not exist"));
        }
        let rec = &mut self.dhcp_servers[idx];
        if let Some(v) = name {
            rec.name = v;
        }
        if let Some(v) = interface {
            rec.interface = v;
        }
        if let Some(v) = address_pool {
            rec.address_pool = v;
        }
        if let Some(v) = lease_time {
            rec.lease_time = v;
        }
        if let Some(v) = disabled {
            rec.disabled = v;
        }
        if let Some(v) = comment {
            rec.comment = v;
        }
        Ok(())
    }

    fn list_dhcp_networks(&self) -> Vec<DhcpNetworkRecord> {
        self.dhcp_networks.clone()
    }

    fn add_dhcp_network(
        &mut self,
        address: String,
        gateway: String,
        dns_server: String,
        domain: String,
        comment: String,
    ) -> Result<String, String> {
        if openros_model::Value::parse_cidr(&address).is_none() {
            return Err(format!("invalid DHCP network CIDR '{address}'"));
        }
        let id = self.alloc_id();
        self.dhcp_networks.push(DhcpNetworkRecord {
            id: id.clone(),
            address,
            gateway,
            dns_server,
            domain,
            comment,
        });
        Ok(id)
    }

    fn set_dhcp_network(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        gateway: Option<String>,
        dns_server: Option<String>,
        domain: Option<String>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx = Self::resolve_index(&self.dhcp_networks, id_or_index, |n| &n.id)?;
        if let Some(ref addr) = address
            && openros_model::Value::parse_cidr(addr).is_none()
        {
            return Err(format!("invalid DHCP network CIDR '{addr}'"));
        }
        let rec = &mut self.dhcp_networks[idx];
        if let Some(v) = address {
            rec.address = v;
        }
        if let Some(v) = gateway {
            rec.gateway = v;
        }
        if let Some(v) = dns_server {
            rec.dns_server = v;
        }
        if let Some(v) = domain {
            rec.domain = v;
        }
        if let Some(v) = comment {
            rec.comment = v;
        }
        Ok(())
    }

    fn remove_dhcp_network(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.dhcp_networks, id_or_index, |n| &n.id)?;
        self.dhcp_networks.remove(idx);
        Ok(())
    }

    fn list_dhcp_leases(&self) -> Vec<DhcpLeaseRecord> {
        self.dhcp_leases.clone()
    }

    fn add_dhcp_lease(
        &mut self,
        address: String,
        mac_address: String,
        server: String,
        comment: String,
    ) -> Result<String, String> {
        if Ipv4Addr::from_str(&address).is_err() {
            return Err(format!("invalid lease IPv4 address '{address}'"));
        }
        if !is_valid_mac(&mac_address) {
            return Err(format!("invalid lease MAC address '{mac_address}'"));
        }
        let id = self.alloc_id();
        self.dhcp_leases.push(DhcpLeaseRecord {
            id: id.clone(),
            address,
            mac_address: mac_address.to_ascii_lowercase(),
            server,
            disabled: false,
            comment,
        });
        Ok(id)
    }

    fn set_dhcp_lease(
        &mut self,
        id_or_index: &str,
        address: Option<String>,
        mac_address: Option<String>,
        server: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx = Self::resolve_index(&self.dhcp_leases, id_or_index, |l| &l.id)?;
        if let Some(ref addr) = address
            && !addr.is_empty()
            && Ipv4Addr::from_str(addr).is_err()
        {
            return Err(format!("invalid lease IPv4 address '{addr}'"));
        }
        if let Some(ref mac) = mac_address
            && !mac.is_empty()
            && !is_valid_mac(mac)
        {
            return Err(format!("invalid lease MAC address '{mac}'"));
        }
        let rec = &mut self.dhcp_leases[idx];
        if let Some(v) = address {
            rec.address = v;
        }
        if let Some(v) = mac_address {
            rec.mac_address = v.to_ascii_lowercase();
        }
        if let Some(v) = server {
            rec.server = v;
        }
        if let Some(v) = disabled {
            rec.disabled = v;
        }
        if let Some(v) = comment {
            rec.comment = v;
        }
        Ok(())
    }

    fn remove_dhcp_lease(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.dhcp_leases, id_or_index, |l| &l.id)?;
        self.dhcp_leases.remove(idx);
        Ok(())
    }

    fn dns_settings(&self) -> DnsSettings {
        self.dns.clone()
    }

    fn set_dns_settings(&mut self, settings: DnsSettings) -> Result<(), String> {
        for srv in &settings.servers {
            if IpAddr::from_str(srv).is_err() {
                return Err(format!("invalid DNS server IP '{srv}'"));
            }
        }
        self.dns = settings;
        sync_etc_resolv_conf(&self.dns.servers);
        Ok(())
    }

    fn list_dns_static(&self) -> Vec<DnsStaticRecord> {
        self.dns_static.clone()
    }

    fn add_dns_static(
        &mut self,
        name: String,
        address: String,
        record_type: String,
        comment: String,
    ) -> Result<String, String> {
        self.add_dns_static_ex(
            name,
            address,
            record_type,
            comment,
            String::new(),
            false,
            String::new(),
        )
    }

    fn add_dns_static_ex(
        &mut self,
        name: String,
        address: String,
        record_type: String,
        comment: String,
        forward_to: String,
        match_subdomain: bool,
        regexp: String,
    ) -> Result<String, String> {
        let is_fwd = record_type.eq_ignore_ascii_case("FWD");
        if is_fwd {
            if forward_to.trim().is_empty() {
                return Err("FWD static record requires forward-to".into());
            }
            if name.trim().is_empty() && regexp.trim().is_empty() {
                return Err("DNS static name cannot be empty".into());
            }
        } else {
            if name.trim().is_empty() && regexp.trim().is_empty() {
                return Err("DNS static name cannot be empty".into());
            }
            if !regexp.trim().is_empty() && regex::Regex::new(&regexp).is_err() {
                return Err(format!("invalid regexp '{regexp}'"));
            }
            if IpAddr::from_str(&address).is_err() {
                return Err(format!("invalid DNS static address '{address}'"));
            }
        }
        let id = self.alloc_id();
        self.dns_static.push(DnsStaticRecord {
            id: id.clone(),
            name,
            address,
            record_type,
            disabled: false,
            comment,
            forward_to,
            match_subdomain,
            regexp,
        });
        Ok(id)
    }

    fn remove_dns_static(&mut self, id_or_index: &str) -> Result<(), String> {
        let idx = Self::resolve_index(&self.dns_static, id_or_index, |d| &d.id)?;
        self.dns_static.remove(idx);
        Ok(())
    }

    fn set_dns_static(
        &mut self,
        id_or_index: &str,
        name: Option<String>,
        address: Option<String>,
        disabled: Option<bool>,
        comment: Option<String>,
    ) -> Result<(), String> {
        let idx = Self::resolve_index(&self.dns_static, id_or_index, |d| &d.id)?;
        if let Some(a) = address {
            if IpAddr::from_str(&a).is_err() {
                return Err(format!("invalid DNS static address '{a}'"));
            }
            self.dns_static[idx].record_type = if a.contains(':') { "AAAA" } else { "A" }.into();
            self.dns_static[idx].address = a;
        }
        if let Some(n) = name {
            self.dns_static[idx].name = n;
        }
        if let Some(d) = disabled {
            self.dns_static[idx].disabled = d;
        }
        if let Some(c) = comment {
            self.dns_static[idx].comment = c;
        }
        Ok(())
    }

    fn list_generic(&self, table: &str) -> Vec<BTreeMap<String, String>> {
        self.generic_tables.get(table).cloned().unwrap_or_default()
    }

    fn add_generic(
        &mut self,
        table: &str,
        mut fields: BTreeMap<String, String>,
    ) -> Result<String, String> {
        // [F-07] Reject duplicate WireGuard listen-port across active interfaces
        if table == "interface/wireguard"
            && fields.get("disabled").map(String::as_str) != Some("yes")
        {
            let new_port = fields
                .get("listen-port")
                .map(String::as_str)
                .filter(|s| !s.is_empty() && *s != "0")
                .unwrap_or("13231");
            if let Some(existing) = self.generic_tables.get(table) {
                for r in existing {
                    if r.get("disabled").map(String::as_str) == Some("yes") {
                        continue;
                    }
                    let port = r
                        .get("listen-port")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty() && *s != "0")
                        .unwrap_or("13231");
                    if port == new_port {
                        let other = r.get("name").map(String::as_str).unwrap_or("?");
                        return Err(format!(
                            "wireguard listen-port {new_port} is already in use by interface '{other}'"
                        ));
                    }
                }
            }
        }
        // [F-06] Reject duplicate/overlapping allowed-address across active WireGuard peers on the same interface
        if table == "interface/wireguard/peers"
            && fields.get("disabled").map(String::as_str) != Some("yes")
            && let (Some(iface), Some(allowed)) =
                (fields.get("interface"), fields.get("allowed-address"))
        {
            let new_cidrs: Vec<&str> = allowed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(existing) = self.generic_tables.get(table) {
                for r in existing {
                    if r.get("disabled").map(String::as_str) == Some("yes")
                        || r.get("interface").map(String::as_str) != Some(iface.as_str())
                    {
                        continue;
                    }
                    let existing_cidrs = r.get("allowed-address").map(String::as_str).unwrap_or("");
                    for ec in existing_cidrs
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if new_cidrs.contains(&ec) {
                            return Err(format!(
                                "wireguard allowed-address '{ec}' is already assigned to another peer on '{iface}'"
                            ));
                        }
                    }
                }
            }
        }
        let id = self.alloc_id();
        fields.insert(".id".into(), id.clone());
        fields
            .entry("disabled".into())
            .or_insert_with(|| "no".into());
        self.generic_tables
            .entry(table.to_string())
            .or_default()
            .push(fields);
        Ok(id)
    }

    fn set_generic(
        &mut self,
        table: &str,
        id_or_index: &str,
        fields: BTreeMap<String, String>,
    ) -> Result<(), String> {
        let rows = self
            .generic_tables
            .get_mut(table)
            .ok_or_else(|| format!("no items in '/{table}'"))?;
        let idx = Self::resolve_index_or_name(
            rows,
            id_or_index,
            |r| r.get(".id").map(String::as_str).unwrap_or(""),
            |r| r.get("name").map(String::as_str).unwrap_or(""),
        )?;
        if table == "ppp/profile"
            && rows[idx].get("default").map(String::as_str) == Some("yes")
            && let Some(new_name) = fields.get("name")
            && rows[idx].get("name").map(String::as_str) != Some(new_name.as_str())
        {
            return Err("cannot rename default PPP profile".into());
        }
        // [F-07] Validate listen-port uniqueness on wireguard set
        if table == "interface/wireguard" {
            let mut candidate = rows[idx].clone();
            for (k, v) in &fields {
                candidate.insert(k.clone(), v.clone());
            }
            if candidate.get("disabled").map(String::as_str) != Some("yes") {
                let new_port = candidate
                    .get("listen-port")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty() && *s != "0")
                    .unwrap_or("13231");
                for (i, r) in rows.iter().enumerate() {
                    if i == idx || r.get("disabled").map(String::as_str) == Some("yes") {
                        continue;
                    }
                    let port = r
                        .get("listen-port")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty() && *s != "0")
                        .unwrap_or("13231");
                    if port == new_port {
                        let other = r.get("name").map(String::as_str).unwrap_or("?");
                        return Err(format!(
                            "wireguard listen-port {new_port} is already in use by interface '{other}'"
                        ));
                    }
                }
            }
        }
        // [F-06] Validate allowed-address uniqueness on wireguard peer set
        if table == "interface/wireguard/peers" {
            let mut candidate = rows[idx].clone();
            for (k, v) in &fields {
                candidate.insert(k.clone(), v.clone());
            }
            if candidate.get("disabled").map(String::as_str) != Some("yes")
                && let (Some(iface), Some(allowed)) =
                    (candidate.get("interface"), candidate.get("allowed-address"))
            {
                let new_cidrs: Vec<&str> = allowed
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                for (i, r) in rows.iter().enumerate() {
                    if i == idx
                        || r.get("disabled").map(String::as_str) == Some("yes")
                        || r.get("interface").map(String::as_str) != Some(iface.as_str())
                    {
                        continue;
                    }
                    let existing_cidrs = r.get("allowed-address").map(String::as_str).unwrap_or("");
                    for ec in existing_cidrs
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if new_cidrs.contains(&ec) {
                            return Err(format!(
                                "wireguard allowed-address '{ec}' is already assigned to another peer on '{iface}'"
                            ));
                        }
                    }
                }
            }
        }
        for (k, v) in fields {
            if k != ".id" {
                rows[idx].insert(k, v);
            }
        }
        Ok(())
    }

    fn remove_generic(&mut self, table: &str, id_or_index: &str) -> Result<(), String> {
        let rows = self
            .generic_tables
            .get_mut(table)
            .ok_or_else(|| format!("no items in '/{table}'"))?;
        let idx = Self::resolve_index_or_name(
            rows,
            id_or_index,
            |r| r.get(".id").map(String::as_str).unwrap_or(""),
            |r| r.get("name").map(String::as_str).unwrap_or(""),
        )?;
        if table == "ppp/profile" && rows[idx].get("default").map(String::as_str) == Some("yes") {
            return Err("cannot remove default PPP profile".into());
        }
        if table == "queue/type" && rows[idx].get("default").map(String::as_str) == Some("yes") {
            return Err("cannot remove default queue type".into());
        }
        rows.remove(idx);
        Ok(())
    }

    fn set_default_firewall_pending(&mut self, pending: bool) {
        self.default_firewall_pending = pending;
    }
    fn set_management_tls_only(&mut self, on: bool) {
        self.management_tls_only = on;
    }

    fn snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            identity: self.identity.clone(),
            default_firewall_pending: self.default_firewall_pending,
            management_tls_only: self.management_tls_only,
            interfaces: self.interfaces.clone(),
            interface_lists: self.interface_lists.clone(),
            interface_list_members: self.interface_list_members.clone(),
            addresses: self.addresses.clone(),
            routes: self.routes.clone(),
            ipv6_addresses: self.ipv6_addresses.clone(),
            ipv6_routes: self.ipv6_routes.clone(),
            arp_entries: self.arp_entries.clone(),
            vrfs: self.vrfs.clone(),
            firewall_rules: self.firewall_rules.clone(),
            address_lists: self.address_lists.clone(),
            pools: self.pools.clone(),
            dhcp_clients: self.dhcp_clients.clone(),
            dhcp_servers: self.dhcp_servers.clone(),
            dhcp_networks: self.dhcp_networks.clone(),
            dhcp_leases: self.dhcp_leases.clone(),
            dns: self.dns.clone(),
            dns_static: self.dns_static.clone(),
            bridges: self.bridges.clone(),
            bridge_ports: self.bridge_ports.clone(),
            vlans: self.vlans.clone(),
            generic_tables: self.generic_tables.clone(),
        }
    }

    fn restore(&mut self, snapshot: StateSnapshot) -> Result<(), String> {
        self.identity = snapshot.identity;
        self.default_firewall_pending = snapshot.default_firewall_pending;
        self.management_tls_only = snapshot.management_tls_only;
        self.interfaces = snapshot.interfaces;
        self.interface_lists = snapshot.interface_lists;
        self.interface_list_members = snapshot.interface_list_members;
        self.addresses = snapshot.addresses;
        self.routes = snapshot.routes;
        self.ipv6_addresses = snapshot.ipv6_addresses;
        self.ipv6_routes = snapshot.ipv6_routes;
        self.arp_entries = snapshot.arp_entries;
        self.vrfs = snapshot.vrfs;
        self.firewall_rules = snapshot.firewall_rules;
        for rule in &mut self.firewall_rules {
            rule.params.remove("place-before");
        }
        self.address_lists = snapshot.address_lists;
        // Backfill pre-created_at configs so WinBox can still show a timestamp.
        let now = current_epoch_secs_u32();
        for entry in &mut self.address_lists {
            if entry.created_at == 0 {
                entry.created_at = now;
            }
        }
        self.pools = snapshot.pools;
        self.dhcp_clients = snapshot.dhcp_clients;
        self.dhcp_servers = snapshot.dhcp_servers;
        self.dhcp_networks = snapshot.dhcp_networks;
        self.dhcp_leases = snapshot.dhcp_leases;
        self.dns = snapshot.dns;
        sync_etc_resolv_conf(&self.dns.servers);
        self.dns_static = snapshot.dns_static;
        self.bridges = snapshot.bridges;
        self.bridge_ports = snapshot.bridge_ports;
        self.vlans = snapshot.vlans;
        self.generic_tables = snapshot.generic_tables;
        if !self.generic_tables.contains_key("ip/service") {
            self.generic_tables
                .insert("ip/service".to_string(), default_ip_services());
        }
        if !self.generic_tables.contains_key("user/group") {
            self.generic_tables
                .insert("user/group".to_string(), default_user_groups());
        }
        if !self.generic_tables.contains_key("user") {
            self.generic_tables
                .insert("user".to_string(), default_users());
        }
        ensure_builtin_ppp_and_vpn_tables(&mut self.generic_tables);

        // [K-06] Advance `next_id` past all restored `*<hex>` IDs and deduplicate any
        // colliding IDs per table so post-reboot items never collide with existing ones.
        let parse_hex_id = |id: &str| -> Option<u64> {
            let rest = id.strip_prefix('*')?;
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(rest, 16).ok()
        };
        // Built-in rows (PPP profiles, queue types) use RouterOS's reserved ids `*FFFFFFxx`.
        // Counting them would move the counter to `*FFFFFFFF`, which WinBox reads as "no
        // object": the first item added after boot would then never be listed.
        const RESERVED_ID_FLOOR: u64 = 0xFFFF_0000;
        let mut max_id = self.next_id.saturating_sub(1);
        let mut scan = |id: &str| {
            if let Some(v) = parse_hex_id(id)
                && v < RESERVED_ID_FLOOR
            {
                max_id = max_id.max(v);
            }
        };
        for r in &self.interface_lists {
            scan(&r.id);
        }
        for r in &self.interface_list_members {
            scan(&r.id);
        }
        for r in &self.addresses {
            scan(&r.id);
        }
        for r in &self.routes {
            scan(&r.id);
        }
        for r in &self.ipv6_addresses {
            scan(&r.id);
        }
        for r in &self.ipv6_routes {
            scan(&r.id);
        }
        for r in &self.arp_entries {
            scan(&r.id);
        }
        for r in &self.vrfs {
            scan(&r.id);
        }
        for r in &self.firewall_rules {
            scan(&r.id);
        }
        for r in &self.address_lists {
            scan(&r.id);
        }
        for r in &self.pools {
            scan(&r.id);
        }
        for r in &self.dhcp_clients {
            scan(&r.id);
        }
        for r in &self.dhcp_servers {
            scan(&r.id);
        }
        for r in &self.dhcp_networks {
            scan(&r.id);
        }
        for r in &self.dhcp_leases {
            scan(&r.id);
        }
        for r in &self.dns_static {
            scan(&r.id);
        }
        for r in &self.bridges {
            scan(&r.id);
        }
        for r in &self.bridge_ports {
            scan(&r.id);
        }
        for r in &self.vlans {
            scan(&r.id);
        }
        for rows in self.generic_tables.values() {
            for r in rows {
                if let Some(id) = r.get(".id") {
                    scan(id);
                }
            }
        }
        self.next_id = self.next_id.max(max_id.saturating_add(1)).max(1);

        // Self-heal duplicate IDs per table (e.g. from pre-0.7.0 config.json)
        let mut next = self.next_id;
        let mut alloc = || -> String {
            let id = format!("*{:X}", next);
            next = next.saturating_add(1);
            id
        };
        macro_rules! dedup_vec {
            ($vec:expr) => {{
                let mut seen = std::collections::BTreeSet::new();
                for item in &mut $vec {
                    if item.id.is_empty() || !seen.insert(item.id.clone()) {
                        item.id = alloc();
                    }
                }
            }};
        }
        dedup_vec!(self.interface_lists);
        dedup_vec!(self.interface_list_members);
        dedup_vec!(self.addresses);
        dedup_vec!(self.routes);
        dedup_vec!(self.ipv6_addresses);
        dedup_vec!(self.ipv6_routes);
        dedup_vec!(self.arp_entries);
        dedup_vec!(self.vrfs);
        dedup_vec!(self.firewall_rules);
        dedup_vec!(self.address_lists);
        dedup_vec!(self.pools);
        dedup_vec!(self.dhcp_clients);
        dedup_vec!(self.dhcp_servers);
        dedup_vec!(self.dhcp_networks);
        dedup_vec!(self.dhcp_leases);
        dedup_vec!(self.dns_static);
        dedup_vec!(self.bridges);
        dedup_vec!(self.bridge_ports);
        dedup_vec!(self.vlans);
        for rows in self.generic_tables.values_mut() {
            let mut seen = std::collections::BTreeSet::new();
            for r in rows.iter_mut() {
                let cur = r.get(".id").cloned().unwrap_or_default();
                if cur.is_empty() || !seen.insert(cur) {
                    r.insert(".id".into(), alloc());
                }
            }
        }
        self.next_id = next;
        Ok(())
    }
}

fn sync_etc_resolv_conf(servers: &[String]) {
    let mut out = String::from("# Generated by OpenROS-Rust /ip dns\n");
    if servers.is_empty() {
        out.push_str("nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
    } else {
        for s in servers {
            let t = s.trim();
            if !t.is_empty() {
                out.push_str(&format!("nameserver {t}\n"));
            }
        }
    }
    let _ = std::fs::write("/etc/resolv.conf", out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_inventory_counts_unique_used_free_and_conflicts() {
        let pools = vec![IpPoolRecord {
            id: "*1".into(),
            name: "pool1".into(),
            ranges: "10.0.0.10-10.0.0.19,10.0.0.15-10.0.0.20".into(),
            next_pool: String::new(),
            comment: String::new(),
        }];
        let claim = |addr: &str, svc: &str, user: &str| PoolClaim {
            address: addr.into(),
            service: svc.into(),
            interface: String::new(),
            user: user.into(),
            mac_address: String::new(),
        };
        let claims = vec![
            claim("10.0.0.10", "dhcp", "aa:bb"),
            claim("10.0.0.11", "pppoe", "budi"),
            claim("10.0.0.11", "hotspot", "sari"),
            claim("10.0.0.99", "l2tp", "luar"),
        ];
        let inv = build_pool_inventory(&pools, &claims);
        assert_eq!(inv.len(), 1);
        assert_eq!(inv[0].total, 11);
        assert_eq!(inv[0].used, 2);
        assert_eq!(inv[0].free, 9);
        assert_eq!(inv[0].conflicts, 1);
        assert_eq!(inv[0].free_ranges, "10.0.0.12-10.0.0.20");
    }

    #[test]
    fn restore_does_not_count_reserved_builtin_ids() {
        let saved = MockBackend::new().snapshot();
        let mut backend = MockBackend::new();
        backend.restore(saved).expect("restore");
        let id = backend
            .add_address_opts(
                "192.0.2.10/32".into(),
                "ether1".into(),
                None,
                false,
                String::new(),
            )
            .expect("add");
        let n = u64::from_str_radix(id.trim_start_matches('*'), 16).expect("hex id");
        assert!(n < 0xFFFF_0000, "first id after restore is {id}");
    }

    #[test]
    fn identity_and_interface_validation() {
        let mut backend = MockBackend::new();
        assert_eq!(backend.backend_name(), "mock");
        assert!(backend.set_identity("   ".into()).is_err());
        backend.set_identity("core-rtr".into()).unwrap();
        assert_eq!(backend.identity(), "core-rtr");

        assert!(backend.set_interface_mtu("ether1", 50).is_err());
        assert!(backend.set_interface_mtu("ether99", 1500).is_err());
        backend.set_interface_mtu("ether1", 9000).unwrap();
        backend.set_interface_disabled("ether1", true).unwrap();

        let ether1 = backend
            .list_interfaces()
            .into_iter()
            .find(|i| i.name == "ether1")
            .unwrap();
        assert_eq!(ether1.mtu, 9000);
        assert!(ether1.disabled);
        assert!(!ether1.running);
    }

    #[test]
    fn address_and_route_crud_by_index_and_id() {
        let mut backend = MockBackend::new();
        assert!(
            backend
                .add_address("192.168.1.1/24".into(), "ether99".into(), String::new())
                .is_err()
        );
        assert!(
            backend
                .add_address("not-a-cidr".into(), "ether1".into(), String::new())
                .is_err()
        );

        let id1 = backend
            .add_address("192.168.88.1/24".into(), "ether1".into(), "LAN".into())
            .unwrap();
        backend.set_address_disabled(&id1, true).unwrap();
        assert!(backend.list_addresses()[0].disabled);
        backend.remove_address("0").unwrap();
        assert!(backend.list_addresses().is_empty());

        let r_id = backend
            .add_route(
                "0.0.0.0/0".into(),
                "192.168.88.254".into(),
                1,
                "default".into(),
            )
            .unwrap();
        backend.set_route_disabled("0", true).unwrap();
        assert!(backend.list_routes()[0].disabled);
        backend.remove_route(&r_id).unwrap();
        assert!(backend.list_routes().is_empty());
    }

    #[test]
    fn replace_address_lists_is_atomic_and_assigns_ids() {
        let mut backend = MockBackend::new();
        let keep_id = backend
            .add_address_list("mgmt".into(), "192.0.2.0/24".into(), "manual".into())
            .unwrap();
        let before = backend.list_address_lists();

        // Duplicate ids and empty fields are rejected with the old
        // set untouched.
        let dup = vec![
            AddressListRecord {
                id: keep_id.clone(),
                list: "mgmt".into(),
                address: "192.0.2.0/24".into(),
                disabled: false,
                comment: String::new(),
                created_at: 0,
            },
            AddressListRecord {
                id: keep_id.clone(),
                list: "mgmt".into(),
                address: "198.51.100.0/24".into(),
                disabled: false,
                comment: String::new(),
                created_at: 0,
            },
        ];
        assert!(backend.replace_address_lists(dup).is_err());
        assert_eq!(backend.list_address_lists(), before);

        // Empty ids get fresh unique ids in the same swap.
        let mut next = before.clone();
        next.push(AddressListRecord {
            id: String::new(),
            list: "AS13335".into(),
            address: "1.1.1.0/24".into(),
            disabled: false,
            comment: "asn-fetch AS13335 ripestat 2027-01-02T00:00:00Z".into(),
            created_at: 0,
        });
        backend.replace_address_lists(next).unwrap();
        let after = backend.list_address_lists();
        assert_eq!(after.len(), 2);
        assert_eq!(after[0].id, keep_id);
        assert!(!after[1].id.is_empty() && after[1].id != keep_id);
        assert!(after[1].created_at > 0);
    }

    #[test]
    fn firewall_tables_are_isolated_and_snapshot_restores() {
        let mut backend = MockBackend::new();
        let snap = backend.snapshot();

        backend
            .add_firewall_rule(
                "filter",
                "input".into(),
                "drop".into(),
                BTreeMap::new(),
                "drop all".into(),
            )
            .unwrap();
        let nat_id = backend
            .add_firewall_rule(
                "nat",
                "srcnat".into(),
                "masquerade".into(),
                BTreeMap::new(),
                "wan nat".into(),
            )
            .unwrap();

        backend
            .set_firewall_rule_disabled("nat", "0", true)
            .unwrap();
        assert!(!backend.list_firewall_rules("filter")[0].disabled);
        assert!(backend.list_firewall_rules("nat")[0].disabled);

        backend.remove_firewall_rule("nat", &nat_id).unwrap();
        assert_eq!(backend.list_firewall_rules("filter").len(), 1);
        assert!(backend.list_firewall_rules("nat").is_empty());

        backend.restore(snap).unwrap();
        assert!(backend.list_firewall_rules("filter").is_empty());
    }

    #[test]
    fn ipv6_arp_vrf_and_interface_lists_work() {
        let mut backend = MockBackend::new();
        backend
            .add_ipv6_address("2001:db8::1/64".into(), "ether1".into(), String::new())
            .unwrap();
        backend
            .add_ipv6_route("::/0".into(), "2001:db8::fe".into(), 1, String::new())
            .unwrap();
        backend
            .add_arp(
                "192.168.88.10".into(),
                "02:11:22:33:44:55".into(),
                "ether2".into(),
                String::new(),
            )
            .unwrap();
        backend
            .add_vrf("mgmt".into(), vec!["ether2".into()], 100, String::new())
            .unwrap();
        backend
            .add_interface_list("WAN".into(), String::new(), String::new(), String::new())
            .unwrap();
        backend
            .add_interface_list_member("WAN".into(), "ether1".into(), String::new())
            .unwrap();

        assert_eq!(backend.list_ipv6_addresses().len(), 1);
        assert_eq!(backend.list_ipv6_routes().len(), 1);
        assert_eq!(backend.list_arp().len(), 1);
        assert_eq!(backend.list_vrfs().len(), 1);
        assert_eq!(backend.list_interface_list_members().len(), 1);
    }

    #[test]
    fn address_list_creation_time_is_stored_backfilled_and_deserialized() {
        let mut backend = MockBackend::new();
        backend
            .add_address_list("Test".into(), "192.0.2.1".into(), String::new())
            .unwrap();
        let entries = backend.list_address_lists();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].created_at > 0);

        let mut json = serde_json::to_value(&entries[0]).unwrap();
        json.as_object_mut().unwrap().remove("created_at");
        let parsed: AddressListRecord = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.created_at, 0);

        let mut snap = backend.snapshot();
        snap.address_lists[0].created_at = 0;
        backend.restore(snap).unwrap();
        assert!(backend.list_address_lists()[0].created_at > 0);
    }
}
