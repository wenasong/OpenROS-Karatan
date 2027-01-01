//! Linux Netfilter Connection Tracking (`nf_conntrack`) auto-tuning and live sysctl manager.
//!
//! - Automatically scales `nf_conntrack_max` based on system RAM (`/proc/meminfo`) when
//!   `max-entries` is not explicitly pinned, preventing `nf_conntrack: table full` on busy
//!   NAT/CGNAT routers.
//! - Applies RouterOS-friendly defaults (e.g. `tcp-established-timeout=1d` instead of Linux's
//!   5-day default) and synchronizes `/ip/firewall/connection/tracking` settings live to
//!   `/proc/sys/net/netfilter/nf_conntrack_*`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

pub const CONNTRACK_TABLE: &str = "ip/firewall/connection/tracking";

const SYSCTL_ROOT: &str = "/proc/sys/net/netfilter";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConntrackSettings {
    pub enabled: String, // "auto" | "yes" | "no"
    pub loose_tcp_tracking: bool,
    pub liberal_tcp_tracking: bool,
    pub tcp_syn_sent_timeout: u32,
    pub tcp_syn_received_timeout: u32,
    pub tcp_established_timeout: u32,
    pub tcp_fin_wait_timeout: u32,
    pub tcp_close_wait_timeout: u32,
    pub tcp_last_ack_timeout: u32,
    pub tcp_time_wait_timeout: u32,
    pub tcp_close_timeout: u32,
    pub tcp_max_retrans_timeout: u32,
    pub tcp_unacked_timeout: u32,
    pub udp_timeout: u32,
    pub udp_stream_timeout: u32,
    pub icmp_timeout: u32,
    pub generic_timeout: u32,
    /// `0` means auto-scale from available RAM.
    pub configured_max_entries: u32,
    /// Effective active `nf_conntrack_max` (live or recommended).
    pub max_entries: u32,
    pub total_entries: u32,
    pub total_ipv4_entries: u32,
    pub total_ipv6_entries: u32,
    pub hash_buckets: u32,
    pub recommended_max_entries: u32,
}

impl Default for ConntrackSettings {
    fn default() -> Self {
        let rec = recommended_conntrack_max_from_host();
        Self {
            enabled: "auto".into(),
            loose_tcp_tracking: true,
            liberal_tcp_tracking: false,
            tcp_syn_sent_timeout: 5,
            tcp_syn_received_timeout: 5,
            tcp_established_timeout: 86_400, // 1d (RouterOS standard vs Linux 5d)
            tcp_fin_wait_timeout: 10,
            tcp_close_wait_timeout: 10,
            tcp_last_ack_timeout: 10,
            tcp_time_wait_timeout: 10,
            tcp_close_timeout: 10,
            tcp_max_retrans_timeout: 300,
            tcp_unacked_timeout: 300,
            udp_timeout: 10,
            udp_stream_timeout: 180, // 3m
            icmp_timeout: 10,
            generic_timeout: 600, // 10m
            configured_max_entries: 0,
            max_entries: rec,
            total_entries: 0,
            total_ipv4_entries: 0,
            total_ipv6_entries: 0,
            hash_buckets: rec / 4,
            recommended_max_entries: rec,
        }
    }
}

/// Compute a generous, RAM-safe `nf_conntrack_max` limit from total memory in KiB.
///
/// Each conntrack entry consumes ~320 bytes of kernel slab memory, so 524,288 entries uses
/// ~160 MiB at 100% saturation (safe on 2 GiB RAM), 256 MiB routers use 65,536, 128 MiB
/// routers use 16,384 (~5 MiB slab), and 64 MiB embedded boards (e.g. MikroTik RBmAP2nD)
/// use 4,096 (~1.2 MiB slab, 1,024 hash buckets) to leave ample RAM for openrosd.
pub fn recommended_conntrack_max_from_mem_kib(mem_kib: u64) -> u32 {
    let mib = mem_kib / 1024;
    if mib <= 96 {
        4_096
    } else if mib <= 192 {
        16_384
    } else if mib <= 300 {
        65_536
    } else if mib <= 600 {
        131_072
    } else if mib <= 1200 {
        262_144
    } else if mib <= 2500 {
        524_288
    } else if mib <= 5000 {
        1_048_576
    } else if mib <= 10_000 {
        2_097_152
    } else {
        4_194_304
    }
}

pub fn host_mem_total_kib() -> u64 {
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:")
                && let Some(n) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
            {
                return n;
            }
        }
    }
    512 * 1024
}

pub fn recommended_conntrack_max_from_host() -> u32 {
    recommended_conntrack_max_from_mem_kib(host_mem_total_kib())
}

/// Parse RouterOS duration formats (`1d`, `2h`, `10m`, `30s`, `1d02:30:00`, `00:10:00`, or raw seconds).
pub fn parse_duration_secs(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u32>() {
        return Some(n);
    }
    // Support HH:MM:SS or NdHH:MM:SS
    if s.contains(':') {
        let (days, hms) = if let Some((d_part, rest)) = s.split_once('d') {
            (d_part.trim().parse::<u32>().ok()?, rest.trim())
        } else {
            (0, s)
        };
        let parts: Vec<&str> = hms.split(':').collect();
        if parts.len() == 3 {
            let h: u32 = parts[0].parse().ok()?;
            let m: u32 = parts[1].parse().ok()?;
            let sec: u32 = parts[2].parse().ok()?;
            return Some(days * 86_400 + h * 3_600 + m * 60 + sec);
        }
        return None;
    }
    // Support compound units like 1d2h30m10s
    let mut total = 0u64;
    let mut num_buf = String::new();
    let mut parsed_any = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
        } else if !num_buf.is_empty() {
            let n: u64 = num_buf.parse().ok()?;
            num_buf.clear();
            let mult = match ch {
                'w' | 'W' => 604_800,
                'd' | 'D' => 86_400,
                'h' | 'H' => 3_600,
                'm' | 'M' => 60,
                's' | 'S' => 1,
                _ => return None,
            };
            total = total.saturating_add(n.saturating_mul(mult));
            parsed_any = true;
        } else if !ch.is_whitespace() {
            return None;
        }
    }
    if !num_buf.is_empty() {
        let n: u64 = num_buf.parse().ok()?;
        total = total.saturating_add(n);
        parsed_any = true;
    }
    parsed_any.then_some(total.min(u32::MAX as u64) as u32)
}

/// Format seconds in clean RouterOS interval notation (`1d`, `10m`, `3m`, `10s`, etc.).
pub fn format_duration_ros(secs: u32) -> String {
    if secs == 0 {
        return "0s".into();
    }
    if secs.is_multiple_of(86_400) {
        return format!("{}d", secs / 86_400);
    }
    if secs.is_multiple_of(3_600) {
        return format!("{}h", secs / 3_600);
    }
    if secs.is_multiple_of(60) {
        return format!("{}m", secs / 60);
    }
    format!("{secs}s")
}

fn parse_yes(row: &BTreeMap<String, String>, key: &str, default: bool) -> bool {
    match row.get(key).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("yes" | "true" | "1") => true,
        Some("no" | "false" | "0") => false,
        _ => default,
    }
}

fn read_sysctl_u32(name: &str) -> Option<u32> {
    fs::read_to_string(format!("{SYSCTL_ROOT}/{name}"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn write_sysctl_u32(name: &str, val: u32) {
    let p = format!("{SYSCTL_ROOT}/{name}");
    if Path::new(&p).exists() {
        let _ = fs::write(&p, format!("{val}\n"));
    }
}

impl ConntrackSettings {
    pub fn from_row(row: Option<&BTreeMap<String, String>>) -> Self {
        let mut s = Self::default();
        if let Some(r) = row {
            if let Some(en) = r.get("enabled").filter(|v| !v.trim().is_empty()) {
                s.enabled = match en.trim().to_ascii_lowercase().as_str() {
                    "yes" | "true" | "1" => "yes".into(),
                    "no" | "false" | "0" => "no".into(),
                    _ => "auto".into(),
                };
            }
            s.loose_tcp_tracking = parse_yes(r, "loose-tcp-tracking", s.loose_tcp_tracking);
            s.liberal_tcp_tracking = parse_yes(r, "liberal-tcp-tracking", s.liberal_tcp_tracking);

            let upd = |k: &str, dst: &mut u32| {
                if let Some(v) = r.get(k).and_then(|s| parse_duration_secs(s)) {
                    *dst = v.max(1);
                }
            };
            upd("tcp-syn-sent-timeout", &mut s.tcp_syn_sent_timeout);
            upd("tcp-syn-received-timeout", &mut s.tcp_syn_received_timeout);
            upd("tcp-established-timeout", &mut s.tcp_established_timeout);
            upd("tcp-fin-wait-timeout", &mut s.tcp_fin_wait_timeout);
            upd("tcp-close-wait-timeout", &mut s.tcp_close_wait_timeout);
            upd("tcp-last-ack-timeout", &mut s.tcp_last_ack_timeout);
            upd("tcp-time-wait-timeout", &mut s.tcp_time_wait_timeout);
            upd("tcp-close-timeout", &mut s.tcp_close_timeout);
            upd("tcp-max-retrans-timeout", &mut s.tcp_max_retrans_timeout);
            upd("tcp-unacked-timeout", &mut s.tcp_unacked_timeout);
            upd("udp-timeout", &mut s.udp_timeout);
            upd("udp-stream-timeout", &mut s.udp_stream_timeout);
            upd("icmp-timeout", &mut s.icmp_timeout);
            upd("generic-timeout", &mut s.generic_timeout);

            if let Some(m) = r.get("max-entries").map(String::as_str) {
                let t = m.trim();
                if t.eq_ignore_ascii_case("auto") || t == "0" || t.is_empty() {
                    s.configured_max_entries = 0;
                    s.max_entries = s.recommended_max_entries;
                } else if let Ok(n) = t.parse::<u32>() {
                    let clamped = n.clamp(4_096, 16_777_216);
                    s.configured_max_entries = clamped;
                    s.max_entries = clamped;
                }
            }
        }
        s
    }

    pub fn to_row(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("enabled".into(), self.enabled.clone());
        m.insert(
            "loose-tcp-tracking".into(),
            if self.loose_tcp_tracking { "yes" } else { "no" }.into(),
        );
        m.insert(
            "liberal-tcp-tracking".into(),
            if self.liberal_tcp_tracking {
                "yes"
            } else {
                "no"
            }
            .into(),
        );
        m.insert(
            "tcp-syn-sent-timeout".into(),
            format_duration_ros(self.tcp_syn_sent_timeout),
        );
        m.insert(
            "tcp-syn-received-timeout".into(),
            format_duration_ros(self.tcp_syn_received_timeout),
        );
        m.insert(
            "tcp-established-timeout".into(),
            format_duration_ros(self.tcp_established_timeout),
        );
        m.insert(
            "tcp-fin-wait-timeout".into(),
            format_duration_ros(self.tcp_fin_wait_timeout),
        );
        m.insert(
            "tcp-close-wait-timeout".into(),
            format_duration_ros(self.tcp_close_wait_timeout),
        );
        m.insert(
            "tcp-last-ack-timeout".into(),
            format_duration_ros(self.tcp_last_ack_timeout),
        );
        m.insert(
            "tcp-time-wait-timeout".into(),
            format_duration_ros(self.tcp_time_wait_timeout),
        );
        m.insert(
            "tcp-close-timeout".into(),
            format_duration_ros(self.tcp_close_timeout),
        );
        m.insert(
            "tcp-max-retrans-timeout".into(),
            format_duration_ros(self.tcp_max_retrans_timeout),
        );
        m.insert(
            "tcp-unacked-timeout".into(),
            format_duration_ros(self.tcp_unacked_timeout),
        );
        m.insert("udp-timeout".into(), format_duration_ros(self.udp_timeout));
        m.insert(
            "udp-stream-timeout".into(),
            format_duration_ros(self.udp_stream_timeout),
        );
        m.insert(
            "icmp-timeout".into(),
            format_duration_ros(self.icmp_timeout),
        );
        m.insert(
            "generic-timeout".into(),
            format_duration_ros(self.generic_timeout),
        );
        m.insert(
            "max-entries".into(),
            if self.configured_max_entries == 0 {
                "auto".into()
            } else {
                self.configured_max_entries.to_string()
            },
        );
        m
    }

    /// Return a printable/JSON view including live kernel counters (`max-entries`, `total-entries`, etc.).
    pub fn to_live_row(&self) -> BTreeMap<String, String> {
        let mut m = self.to_row();
        m.insert(
            "active".into(),
            if self.enabled == "no" { "no" } else { "yes" }.into(),
        );
        m.insert("max-entries".into(), self.max_entries.to_string());
        m.insert("total-entries".into(), self.total_entries.to_string());
        m.insert(
            "total-ipv4-entries".into(),
            self.total_ipv4_entries.to_string(),
        );
        m.insert(
            "total-ipv6-entries".into(),
            self.total_ipv6_entries.to_string(),
        );
        m.insert("hash-buckets".into(), self.hash_buckets.to_string());
        m.insert(
            "recommended-max-entries".into(),
            self.recommended_max_entries.to_string(),
        );
        m
    }
}

/// Apply `ConntrackSettings` live to `/proc/sys/net/netfilter/nf_conntrack_*` and hashsize.
pub fn apply_conntrack_settings(s: &ConntrackSettings) {
    if !Path::new(SYSCTL_ROOT).exists() {
        return;
    }
    let target_max = if s.configured_max_entries > 0 {
        s.configured_max_entries
    } else {
        s.recommended_max_entries
    };
    // Tune hashsize (~max/4) when sysfs allows live resizing
    let hash_path = Path::new("/sys/module/nf_conntrack/parameters/hashsize");
    if hash_path.exists() {
        let buckets = (target_max / 4).clamp(1_024, 1_048_576);
        let _ = fs::write(hash_path, format!("{buckets}\n"));
    }
    write_sysctl_u32("nf_conntrack_max", target_max);
    write_sysctl_u32(
        "nf_conntrack_tcp_loose",
        if s.loose_tcp_tracking { 1 } else { 0 },
    );
    write_sysctl_u32(
        "nf_conntrack_tcp_be_liberal",
        if s.liberal_tcp_tracking { 1 } else { 0 },
    );
    write_sysctl_u32("nf_conntrack_tcp_timeout_syn_sent", s.tcp_syn_sent_timeout);
    write_sysctl_u32(
        "nf_conntrack_tcp_timeout_syn_recv",
        s.tcp_syn_received_timeout,
    );
    write_sysctl_u32(
        "nf_conntrack_tcp_timeout_established",
        s.tcp_established_timeout,
    );
    write_sysctl_u32("nf_conntrack_tcp_timeout_fin_wait", s.tcp_fin_wait_timeout);
    write_sysctl_u32(
        "nf_conntrack_tcp_timeout_close_wait",
        s.tcp_close_wait_timeout,
    );
    write_sysctl_u32("nf_conntrack_tcp_timeout_last_ack", s.tcp_last_ack_timeout);
    write_sysctl_u32(
        "nf_conntrack_tcp_timeout_time_wait",
        s.tcp_time_wait_timeout,
    );
    write_sysctl_u32("nf_conntrack_tcp_timeout_close", s.tcp_close_timeout);
    write_sysctl_u32(
        "nf_conntrack_tcp_timeout_max_retrans",
        s.tcp_max_retrans_timeout,
    );
    write_sysctl_u32(
        "nf_conntrack_tcp_timeout_unacknowledged",
        s.tcp_unacked_timeout,
    );
    write_sysctl_u32("nf_conntrack_udp_timeout", s.udp_timeout);
    write_sysctl_u32("nf_conntrack_udp_timeout_stream", s.udp_stream_timeout);
    write_sysctl_u32("nf_conntrack_icmp_timeout", s.icmp_timeout);
    write_sysctl_u32("nf_conntrack_generic_timeout", s.generic_timeout);
}

/// Apply conntrack settings from the engine's generic tables (used on boot and after mutations).
pub fn apply_conntrack_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> ConntrackSettings {
    let row = tables.get(CONNTRACK_TABLE).and_then(|v| v.first());
    let s = ConntrackSettings::from_row(row);
    apply_conntrack_settings(&s);
    s
}

/// Read saved settings enriched with live kernel Netfilter conntrack counters.
pub fn read_live_conntrack(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
    live: bool,
) -> ConntrackSettings {
    let row = tables.get(CONNTRACK_TABLE).and_then(|v| v.first());
    let mut s = ConntrackSettings::from_row(row);
    if !live {
        return s;
    }
    if let Some(v) = read_sysctl_u32("nf_conntrack_max") {
        s.max_entries = v;
    }
    if let Some(v) = read_sysctl_u32("nf_conntrack_count") {
        s.total_entries = v;
    }
    if let Some(v) = read_sysctl_u32("nf_conntrack_buckets") {
        s.hash_buckets = v;
    }
    if let Ok(txt) = fs::read_to_string("/proc/net/nf_conntrack") {
        let mut v4 = 0u32;
        let mut v6 = 0u32;
        for line in txt.lines() {
            if line.starts_with("ipv4 ") {
                v4 = v4.saturating_add(1);
            } else if line.starts_with("ipv6 ") {
                v6 = v6.saturating_add(1);
            }
        }
        s.total_ipv4_entries = v4;
        s.total_ipv6_entries = v6;
        if s.total_entries == 0 {
            s.total_entries = v4.saturating_add(v6);
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_conntrack_max_by_ram_and_parses_ros_durations() {
        assert_eq!(recommended_conntrack_max_from_mem_kib(64 * 1024), 4_096);
        assert_eq!(recommended_conntrack_max_from_mem_kib(96 * 1024), 4_096);
        assert_eq!(recommended_conntrack_max_from_mem_kib(128 * 1024), 16_384);
        assert_eq!(recommended_conntrack_max_from_mem_kib(192 * 1024), 16_384);
        assert_eq!(recommended_conntrack_max_from_mem_kib(256 * 1024), 65_536);
        assert_eq!(recommended_conntrack_max_from_mem_kib(512 * 1024), 131_072);
        assert_eq!(recommended_conntrack_max_from_mem_kib(1024 * 1024), 262_144);
        assert_eq!(recommended_conntrack_max_from_mem_kib(2048 * 1024), 524_288);
        assert_eq!(
            recommended_conntrack_max_from_mem_kib(4096 * 1024),
            1_048_576
        );
        assert_eq!(
            recommended_conntrack_max_from_mem_kib(8192 * 1024),
            2_097_152
        );
        assert_eq!(
            recommended_conntrack_max_from_mem_kib(16_384 * 1024),
            4_194_304
        );

        assert_eq!(parse_duration_secs("1d"), Some(86_400));
        assert_eq!(parse_duration_secs("10m"), Some(600));
        assert_eq!(parse_duration_secs("3m"), Some(180));
        assert_eq!(parse_duration_secs("00:10:00"), Some(600));
        assert_eq!(parse_duration_secs("1d02:00:00"), Some(93_600));
        assert_eq!(parse_duration_secs("45"), Some(45));
        assert_eq!(format_duration_ros(86_400), "1d");
        assert_eq!(format_duration_ros(180), "3m");
    }

    #[test]
    fn parses_custom_conntrack_row_and_enforces_clamps() {
        let mut row = BTreeMap::new();
        row.insert("enabled".into(), "yes".into());
        row.insert("max-entries".into(), "1048576".into());
        row.insert("tcp-established-timeout".into(), "12h".into());
        row.insert("udp-stream-timeout".into(), "2m".into());
        row.insert("loose-tcp-tracking".into(), "no".into());

        let s = ConntrackSettings::from_row(Some(&row));
        assert_eq!(s.enabled, "yes");
        assert_eq!(s.configured_max_entries, 1_048_576);
        assert_eq!(s.max_entries, 1_048_576);
        assert_eq!(s.tcp_established_timeout, 43_200);
        assert_eq!(s.udp_stream_timeout, 120);
        assert!(!s.loose_tcp_tracking);
    }
}
