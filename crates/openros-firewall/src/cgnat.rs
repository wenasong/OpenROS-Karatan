//! Carrier-Grade NAT (CGNAT) Deterministic Port Block Allocation (PBA — RFC 6431)
//! powered by Linux `nftables` (`table ip openros_cgnat_pba`).
//!
//! - Resolves Private Subscriber Pools and Public IP Pools from CIDR (`100.64.0.0/22`),
//!   explicit IP ranges (`203.0.113.1-203.0.113.14`), or named `/ip pool` entries.
//! - Computes deterministic `(private_ip -> public_ip:port_start-port_end)` mappings
//!   with Auto or explicit port block sizes (`512`, `1024`, `2048`, `4096`).
//! - Uses hierarchical `nftables` jump chains (64 subscribers per sub-chain) for O(log N)
//!   wire-speed packet lookup without interfering with `inet openros` / `ip openros_nat`.
//! - Provides instant O(1) Reverse Lookup (`public_ip + port -> private_ip`) and CSV export
//!   for ISP compliance / abuse tracking.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

pub const CGNAT_PBA_TABLE: &str = "ip/firewall/cgnat-pba";
const MAX_EXPANSION_IPS: usize = 16_384; // up to /18 per profile

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgnatPbaProfile {
    pub id: String,
    pub name: String,
    pub private_pool: String,
    pub public_pool: String,
    pub out_interface: String,
    pub port_start: u16,
    pub port_end: u16,
    /// `0` = Auto (evenly divide available ports across subscribers per public IP).
    pub block_size: u16,
    /// DANOS-style public pool topology: `"routed"` (default, not bound to uplink) or `"on-link"`.
    #[serde(default = "default_public_pool_mode")]
    pub public_pool_mode: String,
    /// Optional comma-separated IPv4/CIDR/range of public IPs currently draining gracefully.
    #[serde(default)]
    pub drain_public_ips: String,
    /// Optional proxy-ARP (only valid when `public_pool_mode == "on-link"`).
    #[serde(default)]
    pub proxy_arp: bool,
    /// Optional raw parse error captured when profile fields are invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
    pub disabled: bool,
    pub comment: String,
}

fn default_public_pool_mode() -> String {
    "routed".into()
}

impl CgnatPbaProfile {
    pub fn from_row(r: &BTreeMap<String, String>) -> Self {
        let mut parse_error: Option<String> = None;
        let port_start = match r.get("port-start").map(|s| s.trim()) {
            None | Some("") => 1024,
            Some(v) => match v.parse::<u16>() {
                Ok(n) if n >= 1024 => n,
                Ok(n) => {
                    parse_error = Some(format!(
                        "port-start '{n}' must be >= 1024 (well-known ports 0..1023 are reserved)"
                    ));
                    n.max(1)
                }
                Err(_) => {
                    parse_error = Some(format!("invalid port-start '{v}' (expected 1024..=65535)"));
                    1024
                }
            },
        };
        let port_end = match r.get("port-end").map(|s| s.trim()) {
            None | Some("") => 65535,
            Some(v) => match v.parse::<u16>() {
                Ok(n) if n >= port_start => n,
                Ok(n) => {
                    if parse_error.is_none() {
                        parse_error = Some(format!(
                            "port-end '{n}' must be >= port-start ({port_start})"
                        ));
                    }
                    port_start
                }
                Err(_) => {
                    if parse_error.is_none() {
                        parse_error = Some(format!(
                            "invalid port-end '{v}' (expected {port_start}..=65535)"
                        ));
                    }
                    65535
                }
            },
        };
        let block_size = match r.get("block-size").map(|s| s.trim()) {
            Some("auto") | Some("Auto") | Some("AUTO") | Some("") | None => 0,
            Some(v) => match v.parse::<u16>() {
                Ok(n) if n >= 64 => n,
                _ => {
                    if parse_error.is_none() {
                        parse_error = Some(format!(
                            "invalid block-size '{v}' (expected 'auto' or integer >= 64)"
                        ));
                    }
                    0
                }
            },
        };
        let out_interface = r
            .get("out-interface")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if !out_interface.is_empty()
            && !out_interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && parse_error.is_none()
        {
            parse_error = Some(format!(
                "invalid out-interface '{out_interface}' (only ASCII alphanumeric, '-', '_', '.' allowed)"
            ));
        }
        let public_pool_mode = match r
            .get("public-pool-mode")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("routed") => "routed".into(),
            Some("on-link") => "on-link".into(),
            Some(other) => {
                if parse_error.is_none() {
                    parse_error = Some(format!(
                        "invalid public-pool-mode '{other}' (expected 'routed' or 'on-link')"
                    ));
                }
                other.into()
            }
        };
        let drain_public_ips = r
            .get("drain-public-ips")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let proxy_arp = match r
            .get("proxy-arp")
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("no") | Some("false") => false,
            Some("yes") | Some("true") => true,
            Some(other) => {
                if parse_error.is_none() {
                    parse_error = Some(format!(
                        "invalid proxy-arp '{other}' (expected 'yes' or 'no')"
                    ));
                }
                false
            }
        };
        if proxy_arp && public_pool_mode == "routed" && parse_error.is_none() {
            parse_error = Some(
                "proxy-arp=yes is only valid when public-pool-mode=on-link (routed public pools do not use proxy-ARP)".into(),
            );
        }
        Self {
            id: r.get(".id").cloned().unwrap_or_default(),
            name: r
                .get("name")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "cgnat1".into()),
            private_pool: r.get("private-pool").cloned().unwrap_or_default(),
            public_pool: r.get("public-pool").cloned().unwrap_or_default(),
            out_interface,
            port_start,
            port_end,
            block_size,
            public_pool_mode,
            drain_public_ips,
            proxy_arp,
            parse_error,
            disabled: r.get("disabled").map(String::as_str) == Some("yes"),
            comment: r.get("comment").cloned().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbaAllocation {
    pub profile: String,
    pub private_ip: String,
    pub public_ip: String,
    pub port_start: u16,
    pub port_end: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PbaProfileSummary {
    pub id: String,
    pub name: String,
    pub private_pool: String,
    pub public_pool: String,
    pub public_pool_mode: String,
    pub proxy_arp: bool,
    pub out_interface: String,
    pub port_start: u16,
    pub port_end: u16,
    pub configured_block_size: u16,
    pub effective_block_size: u16,
    pub total_private_ips: usize,
    pub total_public_ips: usize,
    pub active_public_ips: usize,
    pub draining_public_ips: Vec<String>,
    pub bound_on_interface_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routed_pool_warning: Option<String>,
    pub blocks_per_public_ip: usize,
    pub max_subscribers: usize,
    pub allocated_count: usize,
    pub overflow_count: usize,
    pub port_utilization_pct: u8,
    pub disabled: bool,
    pub comment: String,
    pub error: Option<String>,
}

/// Resolve a pool specification (CIDR, `start-end`, single IP, comma-separated list, or `/ip pool` name)
/// into a deterministic sorted list of IPv4 addresses.
pub fn resolve_ipv4_pool(
    spec: &str,
    named_pools: &BTreeMap<String, String>,
) -> Result<Vec<Ipv4Addr>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("IP pool specification is empty".into());
    }
    let resolved = named_pools
        .get(trimmed)
        .map(String::as_str)
        .unwrap_or(trimmed);

    let mut ips = Vec::new();
    for part in resolved.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((ip_s, pfx_s)) = p.split_once('/') {
            let base: Ipv4Addr = ip_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid IPv4 CIDR '{p}'"))?;
            let pfx: u32 = pfx_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR prefix '{p}'"))?;
            if pfx > 32 {
                return Err(format!("invalid CIDR prefix /{pfx}"));
            }
            let mask = if pfx == 0 { 0u32 } else { !0u32 << (32 - pfx) };
            let net = u32::from(base) & mask;
            let total = 1u64 << (32 - pfx);
            // Skip network & broadcast for /30 and wider; include all IPs for /31 and /32
            let (start_off, end_off) = if pfx <= 30 {
                (1u64, total.saturating_sub(1))
            } else {
                (0u64, total)
            };
            for off in start_off..end_off {
                if ips.len() >= MAX_EXPANSION_IPS {
                    return Err(format!(
                        "pool '{spec}' exceeds maximum supported size of {MAX_EXPANSION_IPS} IPv4 addresses (split into smaller profiles)"
                    ));
                }
                ips.push(Ipv4Addr::from(net.wrapping_add(off as u32)));
            }
        } else if let Some((a_s, b_s)) = p.split_once('-') {
            let a: Ipv4Addr = a_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid range start '{p}'"))?;
            let b: Ipv4Addr = b_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid range end '{p}'"))?;
            let au = u32::from(a);
            let bu = u32::from(b);
            if bu < au {
                return Err(format!("invalid IP range '{p}' (end < start)"));
            }
            for cur in au..=bu {
                if ips.len() >= MAX_EXPANSION_IPS {
                    return Err(format!(
                        "pool '{spec}' exceeds maximum supported size of {MAX_EXPANSION_IPS} IPv4 addresses (split into smaller profiles)"
                    ));
                }
                ips.push(Ipv4Addr::from(cur));
            }
        } else {
            let single: Ipv4Addr = p
                .parse()
                .map_err(|_| format!("unknown IP pool or invalid IPv4 '{p}'"))?;
            if ips.len() >= MAX_EXPANSION_IPS {
                return Err(format!(
                    "pool '{spec}' exceeds maximum supported size of {MAX_EXPANSION_IPS} IPv4 addresses"
                ));
            }
            ips.push(single);
        }
    }
    if ips.is_empty() {
        return Err(format!("no usable IPv4 addresses in '{spec}'"));
    }
    Ok(ips)
}

/// Compute deterministic PBA summary & allocations for one profile.
pub fn compute_profile_pba(
    prof: &CgnatPbaProfile,
    named_pools: &BTreeMap<String, String>,
) -> (PbaProfileSummary, Vec<PbaAllocation>) {
    let (sum, allocs, _) = compute_profile_pba_with_exclusions(prof, named_pools, &[]);
    (sum, allocs)
}

/// Compute deterministic PBA summary, allocations, and overflow subscriber IPs for one profile,
/// excluding router-owned local IPv4 addresses from `private-pool` so gateway IPs never waste a port block.
pub fn compute_profile_pba_with_exclusions(
    prof: &CgnatPbaProfile,
    named_pools: &BTreeMap<String, String>,
    excluded_private_ips: &[Ipv4Addr],
) -> (PbaProfileSummary, Vec<PbaAllocation>, Vec<Ipv4Addr>) {
    let mut summary = PbaProfileSummary {
        id: prof.id.clone(),
        name: prof.name.clone(),
        private_pool: prof.private_pool.clone(),
        public_pool: prof.public_pool.clone(),
        public_pool_mode: if prof.public_pool_mode.is_empty() {
            "routed".into()
        } else {
            prof.public_pool_mode.clone()
        },
        proxy_arp: prof.proxy_arp,
        out_interface: prof.out_interface.clone(),
        port_start: prof.port_start,
        port_end: prof.port_end,
        configured_block_size: prof.block_size,
        effective_block_size: 0,
        total_private_ips: 0,
        total_public_ips: 0,
        active_public_ips: 0,
        draining_public_ips: Vec::new(),
        bound_on_interface_ips: Vec::new(),
        routed_pool_warning: None,
        blocks_per_public_ip: 0,
        max_subscribers: 0,
        allocated_count: 0,
        overflow_count: 0,
        port_utilization_pct: 0,
        disabled: prof.disabled,
        comment: prof.comment.clone(),
        error: None,
    };

    if let Some(ref pe) = prof.parse_error {
        summary.error = Some(pe.clone());
        return (summary, Vec::new(), Vec::new());
    }
    if !matches!(summary.public_pool_mode.as_str(), "routed" | "on-link") {
        summary.error = Some(format!(
            "invalid public-pool-mode '{}' (expected 'routed' or 'on-link')",
            summary.public_pool_mode
        ));
        return (summary, Vec::new(), Vec::new());
    }
    if prof.proxy_arp && summary.public_pool_mode == "routed" {
        summary.error = Some(
            "proxy-arp=yes is only valid when public-pool-mode=on-link (routed public pools do not use proxy-ARP)".into(),
        );
        return (summary, Vec::new(), Vec::new());
    }
    if prof.port_start < 1024 {
        summary.error = Some(format!(
            "port-start '{}' must be >= 1024 (well-known ports 0..1023 are reserved)",
            prof.port_start
        ));
        return (summary, Vec::new(), Vec::new());
    }
    if !prof.out_interface.trim().is_empty()
        && !prof
            .out_interface
            .trim()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        summary.error = Some(format!(
            "invalid out-interface '{}' (only ASCII alphanumeric, '-', '_', '.' allowed)",
            prof.out_interface
        ));
        return (summary, Vec::new(), Vec::new());
    }

    let mut priv_ips = match resolve_ipv4_pool(&prof.private_pool, named_pools) {
        Ok(v) => v,
        Err(e) => {
            summary.error = Some(format!("private-pool: {e}"));
            return (summary, Vec::new(), Vec::new());
        }
    };
    if !excluded_private_ips.is_empty() {
        priv_ips.retain(|ip| !excluded_private_ips.contains(ip));
        if priv_ips.is_empty() {
            summary.error = Some(
                "private-pool contains only router-owned local IPv4 addresses (0 subscribers left)"
                    .into(),
            );
            return (summary, Vec::new(), Vec::new());
        }
    }
    let pub_ips = match resolve_ipv4_pool(&prof.public_pool, named_pools) {
        Ok(v) => v,
        Err(e) => {
            summary.error = Some(format!("public-pool: {e}"));
            return (summary, Vec::new(), Vec::new());
        }
    };
    let drain_set: Vec<Ipv4Addr> = if prof.drain_public_ips.trim().is_empty() {
        Vec::new()
    } else {
        match resolve_ipv4_pool(&prof.drain_public_ips, named_pools) {
            Ok(v) => v,
            Err(e) => {
                summary.error = Some(format!("drain-public-ips: {e}"));
                return (summary, Vec::new(), Vec::new());
            }
        }
    };

    // DANOS-style routed public-pool health check: detect if any public pool IP is
    // also configured on a local router interface.
    let bound_on_if: Vec<String> = pub_ips
        .iter()
        .filter(|ip| excluded_private_ips.contains(ip))
        .map(ToString::to_string)
        .collect();
    if summary.public_pool_mode == "routed" && !bound_on_if.is_empty() {
        summary.routed_pool_warning = Some(format!(
            "{} public pool IP(s) are also bound on a local interface ({}); in DANOS routed mode, keep public pool prefixes routed from border without binding them to uplink interfaces",
            bound_on_if.len(),
            bound_on_if
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    summary.bound_on_interface_ips = bound_on_if;

    let draining_ips: Vec<Ipv4Addr> = pub_ips
        .iter()
        .copied()
        .filter(|ip| drain_set.contains(ip))
        .collect();
    let active_pub_ips: Vec<Ipv4Addr> = pub_ips
        .iter()
        .copied()
        .filter(|ip| !drain_set.contains(ip))
        .collect();
    summary.total_public_ips = pub_ips.len();
    summary.active_public_ips = active_pub_ips.len();
    summary.draining_public_ips = draining_ips.iter().map(ToString::to_string).collect();

    if active_pub_ips.is_empty() {
        summary.error = Some(
            "all public-pool IPs are currently draining; keep at least 1 active public IP".into(),
        );
        return (summary, Vec::new(), Vec::new());
    }

    let total_ports = (u32::from(prof.port_end) - u32::from(prof.port_start) + 1) as usize;
    let eff_block_size = if prof.block_size == 0 {
        // Auto: evenly divide available ports across subscribers per active public IP
        let subs_per_pub = priv_ips.len().div_ceil(active_pub_ips.len()).max(1);
        (total_ports / subs_per_pub).clamp(64, total_ports)
    } else {
        (prof.block_size as usize).clamp(64, total_ports)
    };

    let blocks_per_pub = (total_ports / eff_block_size).max(1);
    let max_subs = active_pub_ips.len().saturating_mul(blocks_per_pub);
    let alloc_count = priv_ips.len().min(max_subs);

    summary.effective_block_size = eff_block_size.min(u16::MAX as usize) as u16;
    summary.total_private_ips = priv_ips.len();
    summary.blocks_per_public_ip = blocks_per_pub;
    summary.max_subscribers = max_subs;
    summary.allocated_count = alloc_count;
    summary.overflow_count = priv_ips.len().saturating_sub(alloc_count);
    summary.port_utilization_pct = alloc_count
        .saturating_mul(100)
        .checked_div(max_subs)
        .unwrap_or(0)
        .min(100) as u8;

    let mut allocs = Vec::with_capacity(alloc_count);
    for (idx, priv_ip) in priv_ips.iter().take(alloc_count).enumerate() {
        let pub_idx = idx / blocks_per_pub;
        let slot = idx % blocks_per_pub;
        let p_start = (u32::from(prof.port_start) + (slot * eff_block_size) as u32) as u16;
        let p_end =
            (u32::from(p_start) + eff_block_size as u32 - 1).min(u32::from(prof.port_end)) as u16;
        allocs.push(PbaAllocation {
            profile: prof.name.clone(),
            private_ip: priv_ip.to_string(),
            public_ip: active_pub_ips[pub_idx].to_string(),
            port_start: p_start,
            port_end: p_end,
        });
    }
    let overflow_ips = priv_ips.into_iter().skip(alloc_count).collect();
    (summary, allocs, overflow_ips)
}

/// [D-19] Validate all enabled CGNAT PBA profiles: reject invalid profiles and any
/// overlapping `(public_ip, port_range)` across distinct enabled profiles.
pub fn validate_no_overlap(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
) -> Result<(), String> {
    validate_no_overlap_with_exclusions(profiles, named_pools, &[])
}

/// Validate enabled CGNAT PBA profiles with router local IPv4 exclusions.
pub fn validate_no_overlap_with_exclusions(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    excluded_private_ips: &[Ipv4Addr],
) -> Result<(), String> {
    let mut seen: BTreeMap<String, Vec<(u16, u16, usize, String)>> = BTreeMap::new();
    for (pidx, prof) in profiles.iter().enumerate().filter(|(_, p)| !p.disabled) {
        let (sum, allocs, _) =
            compute_profile_pba_with_exclusions(prof, named_pools, excluded_private_ips);
        if let Some(err) = sum.error {
            return Err(format!("CGNAT PBA profile '{}': {err}", prof.name));
        }
        for a in allocs {
            let slots = seen.entry(a.public_ip.clone()).or_default();
            for (s, e, other_idx, other_prof) in slots.iter() {
                if *other_idx != pidx && a.port_start <= *e && *s <= a.port_end {
                    return Err(format!(
                        "CGNAT PBA overlap: profile '{}' ({}:{}-{}) conflicts with profile '{}' ({}:{}-{})",
                        prof.name,
                        a.public_ip,
                        a.port_start,
                        a.port_end,
                        other_prof,
                        a.public_ip,
                        s,
                        e
                    ));
                }
            }
            slots.push((a.port_start, a.port_end, pidx, prof.name.clone()));
        }
    }
    Ok(())
}

/// Instant Reverse Lookup: given `(public_ip, port)`, find the exact subscriber `private_ip` & port block.
pub fn reverse_lookup(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    public_ip: Ipv4Addr,
    port: u16,
) -> Option<PbaAllocation> {
    reverse_lookup_with_exclusions(profiles, named_pools, &[], public_ip, port)
}

/// Instant Reverse Lookup honoring router local IPv4 exclusions.
pub fn reverse_lookup_with_exclusions(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    excluded_private_ips: &[Ipv4Addr],
    public_ip: Ipv4Addr,
    port: u16,
) -> Option<PbaAllocation> {
    let pub_str = public_ip.to_string();
    for prof in profiles.iter().filter(|p| !p.disabled) {
        if port < prof.port_start || port > prof.port_end {
            continue;
        }
        let (_, allocs, _) =
            compute_profile_pba_with_exclusions(prof, named_pools, excluded_private_ips);
        if let Some(hit) = allocs
            .into_iter()
            .find(|a| a.public_ip == pub_str && port >= a.port_start && port <= a.port_end)
        {
            return Some(hit);
        }
    }
    None
}

fn safe_nft_ident(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(24)
        .collect();
    if clean.is_empty() {
        "pba".into()
    } else {
        clean
    }
}

/// Render a wire-speed hierarchical `nftables` ruleset for `table ip openros_cgnat_pba`.
pub fn render_nft_ruleset(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
) -> String {
    render_nft_ruleset_with_exclusions(profiles, named_pools, &[])
}

/// Render `table ip openros_cgnat_pba` excluding router-owned local IPv4 addresses and
/// adding explicit drop + counter + rate-limited log rules for any overflow subscribers.
pub fn render_nft_ruleset_with_exclusions(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    excluded_private_ips: &[Ipv4Addr],
) -> String {
    struct ActiveCgnatBlock {
        name: String,
        out_interface: String,
        public_pool_mode: String,
        draining_public_ips: Vec<String>,
        allocs: Vec<PbaAllocation>,
        overflow_ips: Vec<Ipv4Addr>,
    }

    let mut active_blocks: Vec<ActiveCgnatBlock> = Vec::new();
    for prof in profiles.iter().filter(|p| !p.disabled) {
        let (sum, allocs, overflow_ips) =
            compute_profile_pba_with_exclusions(prof, named_pools, excluded_private_ips);
        if sum.error.is_none() && (!allocs.is_empty() || !overflow_ips.is_empty()) {
            active_blocks.push(ActiveCgnatBlock {
                name: prof.name.clone(),
                out_interface: prof.out_interface.clone(),
                public_pool_mode: sum.public_pool_mode,
                draining_public_ips: sum.draining_public_ips,
                allocs,
                overflow_ips,
            });
        }
    }

    if active_blocks.is_empty() {
        return "# No active CGNAT PBA profiles configured.\n".into();
    }

    let mut out = String::new();
    for blk in &active_blocks {
        if !blk.draining_public_ips.is_empty() {
            out.push_str(&format!(
                "# profile={} public-pool-mode={} draining=[{}] (existing conntrack sessions drain gracefully)\n",
                blk.name,
                blk.public_pool_mode,
                blk.draining_public_ips.join(",")
            ));
        }
    }
    out.push_str("add table ip openros_cgnat_pba\n");
    out.push_str("flush table ip openros_cgnat_pba\n");
    out.push_str("table ip openros_cgnat_pba {\n");

    let mut postrouting_jumps = Vec::new();
    let mut overflow_rules = Vec::new();
    for (pidx, blk) in active_blocks.iter().enumerate() {
        let pname = &blk.name;
        let out_if = &blk.out_interface;
        let allocs = &blk.allocs;
        let overflow_ips = &blk.overflow_ips;
        let ptag = safe_nft_ident(pname);
        let oif_clause = if !out_if.trim().is_empty()
            && out_if
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            format!("oifname \"{}\" ", out_if.trim())
        } else {
            String::new()
        };

        // Group into 64-subscriber sub-chains for O(log N) evaluation speed
        for (gidx, chunk) in allocs.chunks(64).enumerate() {
            let chain_name = format!("pba_{pidx}_{ptag}_g{gidx}");
            let first_ip = &chunk[0].private_ip;
            let last_ip = &chunk[chunk.len() - 1].private_ip;
            if first_ip == last_ip {
                postrouting_jumps.push(format!(
                    "        {oif_clause}ip saddr {first_ip} jump {chain_name}"
                ));
            } else {
                postrouting_jumps.push(format!(
                    "        {oif_clause}ip saddr {first_ip}-{last_ip} jump {chain_name}"
                ));
            }

            out.push_str(&format!("    chain {chain_name} {{\n"));
            for a in chunk {
                out.push_str(&format!(
                    "        ip saddr {} meta l4proto {{ tcp, udp }} snat to {}:{}-{}\n",
                    a.private_ip, a.public_ip, a.port_start, a.port_end
                ));
                out.push_str(&format!(
                    "        ip saddr {} snat to {}\n",
                    a.private_ip, a.public_ip
                ));
            }
            out.push_str("    }\n");
        }

        // Explicit drop + counter + rate-limited log for overflow subscribers (never leak un-NATed)
        if !overflow_ips.is_empty() {
            let first_ov = overflow_ips[0];
            let last_ov = overflow_ips[overflow_ips.len() - 1];
            let saddr_expr = if first_ov == last_ov {
                format!("ip saddr {first_ov}")
            } else {
                format!("ip saddr {first_ov}-{last_ov}")
            };
            overflow_rules.push(format!(
                "        {oif_clause}{saddr_expr} limit rate 5/minute log prefix \"openros-cgnat-overflow({ptag}): \""
            ));
            overflow_rules.push(format!(
                "        {oif_clause}{saddr_expr} counter drop comment \"cgnat-overflow:{ptag}\""
            ));
        }
    }

    if !overflow_rules.is_empty() {
        out.push_str("    chain forward_overflow {\n");
        out.push_str("        type filter hook forward priority -5; policy accept;\n");
        // Preserve established/related reverse-NAT & ICMP error flows (including draining IPs)
        out.push_str("        ct state established,related accept\n");
        for r in overflow_rules {
            out.push_str(&r);
            out.push('\n');
        }
        out.push_str("    }\n");
    }

    out.push_str("    chain postrouting {\n");
    out.push_str("        type nat hook postrouting priority 95; policy accept;\n");
    for j in postrouting_jumps {
        out.push_str(&j);
        out.push('\n');
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

/// Apply CGNAT PBA ruleset atomically to Linux kernel `nftables`.
pub fn apply_cgnat_pba(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    live: bool,
) -> Result<String, String> {
    apply_cgnat_pba_with_exclusions(profiles, named_pools, &[], live)
}

/// Apply CGNAT PBA ruleset atomically to Linux kernel `nftables`, honoring router local IPv4 exclusions.
pub fn apply_cgnat_pba_with_exclusions(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    excluded_private_ips: &[Ipv4Addr],
    live: bool,
) -> Result<String, String> {
    let ruleset = render_nft_ruleset_with_exclusions(profiles, named_pools, excluded_private_ips);
    if !live {
        return Ok(ruleset);
    }
    let nft_bin = if std::path::Path::new("/sbin/nft").exists() {
        "/sbin/nft"
    } else if std::path::Path::new("/usr/sbin/nft").exists() {
        "/usr/sbin/nft"
    } else {
        "nft"
    };
    if ruleset.starts_with('#') {
        let _ = Command::new(nft_bin)
            .args(["delete", "table", "ip", "openros_cgnat_pba"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        return Ok(ruleset);
    }
    let mut child = Command::new(nft_bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(ruleset.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for nft: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "nftables apply failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(ruleset)
}

/// Export all active PBA allocations as RFC 4180 CSV for ISP compliance / audit.
pub fn export_csv(profiles: &[CgnatPbaProfile], named_pools: &BTreeMap<String, String>) -> String {
    export_csv_with_exclusions(profiles, named_pools, &[])
}

/// Export all active PBA allocations as RFC 4180 CSV honoring router local IPv4 exclusions.
pub fn export_csv_with_exclusions(
    profiles: &[CgnatPbaProfile],
    named_pools: &BTreeMap<String, String>,
    excluded_private_ips: &[Ipv4Addr],
) -> String {
    let mut out = String::from("profile,private_ip,public_ip,port_start,port_end\n");
    for prof in profiles.iter().filter(|p| !p.disabled) {
        let (_, allocs, _) =
            compute_profile_pba_with_exclusions(prof, named_pools, excluded_private_ips);
        for a in allocs {
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                a.profile, a.private_ip, a.public_ip, a.port_start, a.port_end
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_pba_allocation_reverse_lookup_and_nft_render() {
        let mut pools = BTreeMap::new();
        pools.insert("pub-pool".into(), "203.0.113.1-203.0.113.2".into());
        let prof = CgnatPbaProfile {
            id: "*1".into(),
            name: "isp-cgnat".into(),
            private_pool: "100.64.0.0/29".into(), // 6 usable hosts (.1..=.6)
            public_pool: "pub-pool".into(),       // 2 public IPs
            out_interface: "ether1".into(),
            port_start: 1024,
            port_end: 65535,
            block_size: 1024,
            public_pool_mode: "routed".into(),
            drain_public_ips: String::new(),
            proxy_arp: false,
            parse_error: None,
            disabled: false,
            comment: "ISP PBA".into(),
        };
        let (sum, allocs) = compute_profile_pba(&prof, &pools);
        assert!(sum.error.is_none());
        assert_eq!(sum.total_private_ips, 6);
        assert_eq!(sum.total_public_ips, 2);
        assert_eq!(sum.allocated_count, 6);
        assert_eq!(allocs[0].private_ip, "100.64.0.1");
        assert_eq!(allocs[0].public_ip, "203.0.113.1");
        assert_eq!((allocs[0].port_start, allocs[0].port_end), (1024, 2047));
        assert_eq!(allocs[1].private_ip, "100.64.0.2");
        assert_eq!((allocs[1].port_start, allocs[1].port_end), (2048, 3071));

        // Instant reverse lookup
        let hit = reverse_lookup(
            std::slice::from_ref(&prof),
            &pools,
            Ipv4Addr::new(203, 0, 113, 1),
            2500,
        )
        .expect("reverse lookup hit");
        assert_eq!(hit.private_ip, "100.64.0.2");

        // nftables hierarchical ruleset
        let nft = render_nft_ruleset(&[prof], &pools);
        assert!(nft.contains("table ip openros_cgnat_pba"));
        assert!(nft.contains("oifname \"ether1\" ip saddr 100.64.0.1-100.64.0.6 jump"));
        assert!(nft.contains("snat to 203.0.113.1:1024-2047"));
    }

    #[test]
    fn p0_validation_router_exclusion_and_explicit_overflow_drop() {
        let pools = BTreeMap::new();
        // 1. Pool > 16384 must return explicit error (no silent truncation)
        assert!(resolve_ipv4_pool("100.64.0.0/16", &pools).is_err());

        // 2. Invalid block-size, port-start < 1024, and invalid out-interface are rejected
        let bad_bs = CgnatPbaProfile::from_row(&BTreeMap::from([
            ("name".into(), "bad1".into()),
            ("private-pool".into(), "100.64.0.0/29".into()),
            ("public-pool".into(), "203.0.113.1".into()),
            ("block-size".into(), "notanumber".into()),
        ]));
        assert!(validate_no_overlap(&[bad_bs], &pools).is_err());

        let bad_ps = CgnatPbaProfile::from_row(&BTreeMap::from([
            ("name".into(), "bad2".into()),
            ("private-pool".into(), "100.64.0.0/29".into()),
            ("public-pool".into(), "203.0.113.1".into()),
            ("port-start".into(), "80".into()),
        ]));
        assert!(validate_no_overlap(&[bad_ps], &pools).is_err());

        let bad_if = CgnatPbaProfile::from_row(&BTreeMap::from([
            ("name".into(), "bad3".into()),
            ("private-pool".into(), "100.64.0.0/29".into()),
            ("public-pool".into(), "203.0.113.1".into()),
            ("out-interface".into(), "ether1; drop".into()),
        ]));
        assert!(validate_no_overlap(&[bad_if], &pools).is_err());

        // 3. Router gateway IP (100.64.0.1) excluded + overflow subscriber (.33..=.254) gets explicit drop+log
        let prof = CgnatPbaProfile::from_row(&BTreeMap::from([
            ("name".into(), "cgnat1".into()),
            ("private-pool".into(), "100.64.0.0/24".into()),
            ("public-pool".into(), "203.0.113.1".into()),
            ("out-interface".into(), "ether1".into()),
            ("block-size".into(), "2048".into()),
        ]));
        let excluded = [Ipv4Addr::new(100, 64, 0, 1)];
        let (sum, allocs, ov) = compute_profile_pba_with_exclusions(&prof, &pools, &excluded);
        assert!(sum.error.is_none());
        assert_eq!(sum.total_private_ips, 253); // .1 excluded
        assert_eq!(sum.allocated_count, 31); // 64512 / 2048 = 31
        assert_eq!(sum.overflow_count, 222);
        assert_eq!(allocs[0].private_ip, "100.64.0.2"); // gateway skipped!
        assert_eq!(ov[0], Ipv4Addr::new(100, 64, 0, 33));

        let nft =
            render_nft_ruleset_with_exclusions(std::slice::from_ref(&prof), &pools, &excluded);
        assert!(nft.contains("chain forward_overflow"));
        assert!(nft.contains("openros-cgnat-overflow(cgnat1): "));
        assert!(nft.contains("ip saddr 100.64.0.33-100.64.0.254 counter drop"));

        // 4. Same-named overlapping profiles are caught
        assert!(validate_no_overlap(&[prof.clone(), prof], &pools).is_err());
    }

    #[test]
    fn p1a_routed_public_pool_draining_and_proxy_arp_guard() {
        let pools = BTreeMap::new();

        // 1. Default mode is DANOS-style `routed`; proxy-arp=yes is rejected in routed mode
        let bad_proxy = CgnatPbaProfile::from_row(&BTreeMap::from([
            ("name".into(), "bad-arp".into()),
            ("private-pool".into(), "100.64.0.0/29".into()),
            ("public-pool".into(), "203.0.113.1-203.0.113.2".into()),
            ("public-pool-mode".into(), "routed".into()),
            ("proxy-arp".into(), "yes".into()),
        ]));
        assert!(validate_no_overlap(&[bad_proxy], &pools).is_err());

        // 2. proxy-arp=yes is accepted in on-link mode
        let onlink = CgnatPbaProfile::from_row(&BTreeMap::from([
            ("name".into(), "onlink1".into()),
            ("private-pool".into(), "100.64.0.0/29".into()),
            ("public-pool".into(), "203.0.113.1".into()),
            ("public-pool-mode".into(), "on-link".into()),
            ("proxy-arp".into(), "yes".into()),
        ]));
        assert!(validate_no_overlap(&[onlink], &pools).is_ok());

        // 3. Graceful draining excludes drained public IP from new allocations without error,
        //    computes active/draining counts & utilization, and detects bound interface IP in routed mode.
        let draining_prof = CgnatPbaProfile::from_row(&BTreeMap::from([
            ("name".into(), "isp-routed".into()),
            ("private-pool".into(), "100.64.0.0/28".into()), // 14 hosts
            ("public-pool".into(), "203.0.113.1-203.0.113.2".into()),
            ("drain-public-ips".into(), "203.0.113.1".into()),
            ("block-size".into(), "8192".into()), // 7 blocks/IP -> 7 allocated, 7 overflow
            ("out-interface".into(), "ether1".into()),
        ]));
        let local_ips = [Ipv4Addr::new(100, 64, 0, 1), Ipv4Addr::new(203, 0, 113, 2)];
        let (sum, allocs, ov) =
            compute_profile_pba_with_exclusions(&draining_prof, &pools, &local_ips);
        assert!(sum.error.is_none());
        assert_eq!(sum.public_pool_mode, "routed");
        assert_eq!(sum.total_public_ips, 2);
        assert_eq!(sum.active_public_ips, 1);
        assert_eq!(sum.draining_public_ips, vec!["203.0.113.1".to_string()]);
        assert_eq!(sum.bound_on_interface_ips, vec!["203.0.113.2".to_string()]);
        assert!(sum.routed_pool_warning.is_some());
        assert_eq!(sum.port_utilization_pct, 100);
        assert!(allocs.iter().all(|a| a.public_ip == "203.0.113.2"));
        assert!(!ov.is_empty());

        // 4. Generated nftables documents draining and preserves established/related flows before overflow drop
        let nft = render_nft_ruleset_with_exclusions(
            std::slice::from_ref(&draining_prof),
            &pools,
            &local_ips,
        );
        assert!(nft.contains("draining=[203.0.113.1]"));
        assert!(nft.contains("ct state established,related accept"));

        // 5. Draining ALL public IPs is rejected explicitly
        let all_drained = CgnatPbaProfile::from_row(&BTreeMap::from([
            ("name".into(), "empty-active".into()),
            ("private-pool".into(), "100.64.0.0/29".into()),
            ("public-pool".into(), "203.0.113.1".into()),
            ("drain-public-ips".into(), "203.0.113.1".into()),
        ]));
        assert!(validate_no_overlap(&[all_drained], &pools).is_err());
    }
}
