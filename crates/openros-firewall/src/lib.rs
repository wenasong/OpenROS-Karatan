//! RouterOS-compatible `nftables` translator and atomic applier for OpenROS-Rust.
//!
//! Mirrors the safety and semantics of OpenROS's firewall design:
//! - Only manages two dedicated tables (`inet openros` and `ip openros_nat`) — never runs
//!   `flush ruleset`.
//! - Validates every rule parameter before emitting any `nft` syntax.
//! - Supports `filter`, `nat`, `mangle`, `raw`, `address-list`, connection tracking
//!   (`established,related,untracked,invalid,new`), and `interface-list` (`include`/`exclude`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::str::FromStr;

use openros_sys::{FirewallRuleRecord, StateSnapshot};

pub mod cgnat;
pub mod conntrack;
pub mod names;

/// Encode an address-list name into a safe nftables set identifier (`addr_<hex>`).
pub fn address_list_set_name(list_name: &str) -> Result<String, String> {
    if list_name.is_empty() || list_name.len() > 64 {
        return Err(format!("invalid address-list name '{list_name}'"));
    }
    let hex: String = list_name
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("addr_{hex}"))
}

/// Deterministic non-zero 32-bit mark value for RouterOS string marks (`packet-mark`, `connection-mark`, `routing-mark`).
pub fn mark_hash_u32(name: &str) -> u32 {
    if let Ok(n) = name.parse::<u32>()
        && n > 0
    {
        return n;
    }
    let mut h: u32 = 2166136261;
    for b in name.as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(16777619);
    }
    if h == 0 { 1 } else { h }
}

fn mark_value(name: &str) -> u32 {
    if name == "no-mark" {
        0
    } else {
        mark_hash_u32(name)
    }
}

fn custom_chain_id(table: &str, chain: &str) -> Result<String, String> {
    if chain.is_empty() || chain.len() > 64 {
        return Err(format!("invalid firewall chain name '{chain}'"));
    }
    let hex: String = chain
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("usr_{table}_{hex}"))
}

fn split_negation(raw: &str) -> (bool, &str) {
    if let Some(rest) = raw.strip_prefix('!') {
        (true, rest)
    } else {
        (false, raw)
    }
}

fn validate_iface_name(name: &str) -> Result<&str, String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(format!("invalid interface name '{name}'"));
    }
    Ok(name)
}

fn validate_ipv4_or_cidr_or_range(raw: &str) -> Result<String, String> {
    if let Some((ip_s, pfx_s)) = raw.split_once('/') {
        let ip = Ipv4Addr::from_str(ip_s).map_err(|_| format!("invalid IPv4 address '{raw}'"))?;
        let pfx: u8 = pfx_s
            .parse()
            .map_err(|_| format!("invalid IPv4 prefix '{raw}'"))?;
        if pfx > 32 {
            return Err(format!("IPv4 prefix out of range '{raw}'"));
        }
        return Ok(format!("{ip}/{pfx}"));
    }
    if let Some((start_s, end_s)) = raw.split_once('-') {
        let start =
            Ipv4Addr::from_str(start_s).map_err(|_| format!("invalid IPv4 range '{raw}'"))?;
        let end = Ipv4Addr::from_str(end_s).map_err(|_| format!("invalid IPv4 range '{raw}'"))?;
        if u32::from(end) < u32::from(start) {
            return Err(format!("IPv4 range '{raw}' ends before it starts"));
        }
        return Ok(format!("{start}-{end}"));
    }
    let ip = Ipv4Addr::from_str(raw).map_err(|_| format!("invalid IPv4 address '{raw}'"))?;
    Ok(ip.to_string())
}

/// An IPv4 address, prefix, range, or the addresses of a host name.
fn ipv4_match(raw: &str) -> Result<String, String> {
    validate_ipv4_or_cidr_or_range(raw).or_else(|e| {
        if names::is_host_name(raw) {
            names::resolve(raw, false)
        } else {
            Err(e)
        }
    })
}

fn resolve_protocol(raw: &str) -> Result<(bool, String, Option<&'static str>), String> {
    let (neg, val) = split_negation(raw);
    let lower = val.to_ascii_lowercase();
    let (nft_proto, port_proto) = match lower.as_str() {
        "tcp" | "6" => ("tcp".to_string(), Some("tcp")),
        "udp" | "17" => ("udp".to_string(), Some("udp")),
        "icmp" | "1" => ("icmp".to_string(), None),
        "sctp" | "132" => ("sctp".to_string(), Some("sctp")),
        "dccp" | "33" => ("dccp".to_string(), Some("dccp")),
        "gre" | "47" => ("gre".to_string(), None),
        "ipsec-esp" | "esp" | "50" => ("esp".to_string(), None),
        "ipsec-ah" | "ah" | "51" => ("ah".to_string(), None),
        "ospf" | "89" => ("89".to_string(), None),
        "vrrp" | "112" => ("112".to_string(), None),
        other => {
            let num: u8 = other
                .parse()
                .map_err(|_| format!("unsupported protocol '{raw}'"))?;
            (num.to_string(), None)
        }
    };
    Ok((neg, nft_proto, port_proto))
}

fn format_ports(raw: &str) -> Result<(bool, String), String> {
    let (neg, val) = split_negation(raw);
    let mut parts = Vec::new();
    for item in val.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(format!("invalid port specification '{raw}'"));
        }
        if let Some((a, b)) = item.split_once('-') {
            let p1: u16 = a.parse().map_err(|_| format!("invalid port '{a}'"))?;
            let p2: u16 = b.parse().map_err(|_| format!("invalid port '{b}'"))?;
            if p1 == 0 || p2 < p1 {
                return Err(format!("invalid port range '{item}'"));
            }
            parts.push(format!("{p1}-{p2}"));
        } else {
            let p: u16 = item.parse().map_err(|_| format!("invalid port '{item}'"))?;
            if p == 0 {
                return Err(format!("invalid port '{item}'"));
            }
            parts.push(p.to_string());
        }
    }
    if parts.is_empty() {
        return Err(format!("empty port specification '{raw}'"));
    }
    let expr = if parts.len() == 1 {
        parts[0].clone()
    } else {
        format!("{{ {} }}", parts.join(", "))
    };
    Ok((neg, expr))
}

/// Resolve all member interfaces of an interface list, honoring `include` and `exclude` lists.
pub fn resolve_interface_list(
    state: &StateSnapshot,
    list_name: &str,
) -> Result<Vec<String>, String> {
    let mut visited = BTreeSet::new();
    let set = resolve_list_recursive(state, list_name, &mut visited)?;
    Ok(set.into_iter().collect())
}

fn resolve_list_recursive(
    state: &StateSnapshot,
    list_name: &str,
    visited: &mut BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    match list_name {
        "all" => return Ok(state.interfaces.iter().map(|i| i.name.clone()).collect()),
        "none" => return Ok(BTreeSet::new()),
        _ => {}
    }
    if !visited.insert(list_name.to_string()) {
        return Ok(BTreeSet::new());
    }
    let list_def = state
        .interface_lists
        .iter()
        .find(|l| l.name == list_name)
        .ok_or_else(|| format!("unknown interface list '{list_name}'"))?;

    let mut members: BTreeSet<String> = state
        .interface_list_members
        .iter()
        .filter(|m| m.list == list_name)
        .map(|m| m.interface.clone())
        .collect();

    if !list_def.include.is_empty() {
        for inc in list_def
            .include
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            members.extend(resolve_list_recursive(state, inc, visited)?);
        }
    }
    if !list_def.exclude.is_empty() {
        for exc in list_def
            .exclude
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let excluded = resolve_list_recursive(state, exc, visited)?;
            for e in excluded {
                members.remove(&e);
            }
        }
    }
    visited.remove(list_name);
    Ok(members)
}

fn format_ct_state(raw: &str) -> Result<String, String> {
    let (neg, val) = split_negation(raw);
    let mut states = Vec::new();
    for s in val.split(',').map(str::trim) {
        match s {
            "established" | "related" | "new" | "invalid" | "untracked" => states.push(s),
            _ => return Err(format!("invalid connection-state '{s}'")),
        }
    }
    if states.is_empty() {
        return Err("connection-state cannot be empty".into());
    }
    let op = if neg { "!= " } else { "" };
    if states.len() == 1 {
        Ok(format!("ct state {op}{}", states[0]))
    } else {
        Ok(format!("ct state {op}{{ {} }}", states.join(", ")))
    }
}

/// [D-02] Allowlist of firewall matcher/action parameters actually compiled by `compile_rule_expr`.
/// Any unknown or misspelled key (e.g. `src-addres=`, `content=`, `tls-host=`) is rejected so
/// rules never silently widen into "match everything".
pub fn validate_firewall_params(params: &BTreeMap<String, String>) -> Result<(), String> {
    const ALLOWED: &[&str] = &[
        "connection-state",
        "in-interface",
        "out-interface",
        "in-interface-list",
        "out-interface-list",
        "protocol",
        "src-address",
        "dst-address",
        "src-address-list",
        "dst-address-list",
        "src-port",
        "dst-port",
        "connection-mark",
        "packet-mark",
        "routing-mark",
        "reject-with",
        "jump-target",
        "new-connection-mark",
        "new-packet-mark",
        "new-routing-mark",
        "new-dscp",
        "new-ttl",
        "new-mss",
        "to-addresses",
        "to-ports",
        "log",
        "log-prefix",
        "passthrough",
        "time",
        "address-list",
        "address-list-timeout",
    ];
    for (k, v) in params {
        if v.trim().is_empty() {
            continue;
        }
        if !ALLOWED.contains(&k.as_str()) {
            return Err(format!("unsupported or unknown firewall parameter '{k}'"));
        }
        if k == "log" && !matches!(v.trim(), "yes" | "no" | "true" | "false") {
            return Err(format!("invalid log value '{v}': expected yes or no"));
        }
        if k == "passthrough" && !matches!(v.trim(), "yes" | "no" | "true" | "false") {
            return Err(format!(
                "invalid passthrough value '{v}': expected yes or no"
            ));
        }
    }
    Ok(())
}

/// RouterOS `time=` window -> nftables `meta hour` / `meta day` match.
///
/// RouterOS expresses `time=` in the router's local timezone, while nftables evaluates
/// `meta hour` in the host kernel timezone (UTC in a container). The offset is taken from
/// `/system clock time-zone-name` (or `gmt-offset` for `manual`); `OPENROS_TZ_OFFSET_MINUTES`
/// is only a fallback. No timezone source at all is an error: a silently shifted firewall
/// schedule is worse than a refused apply.
fn compile_time_match(raw: &str, state: &StateSnapshot) -> Result<String, String> {
    const DAYS: [(&str, &str); 7] = [
        ("sun", "Sunday"),
        ("mon", "Monday"),
        ("tue", "Tuesday"),
        ("wed", "Wednesday"),
        ("thu", "Thursday"),
        ("fri", "Friday"),
        ("sat", "Saturday"),
    ];
    fn parse_clock(tok: &str) -> Result<u32, String> {
        let tok = tok.trim();
        if tok.is_empty() {
            return Err("empty time value in 'time' parameter".into());
        }
        if tok.contains(':') {
            let parts: Vec<&str> = tok.split(':').collect();
            if parts.len() < 2 || parts.len() > 3 {
                return Err(format!("invalid time '{tok}'"));
            }
            let mut vals = [0u32; 3];
            for (i, part) in parts.iter().enumerate() {
                vals[i] = part
                    .parse::<u32>()
                    .map_err(|_| format!("invalid time component in '{tok}'"))?;
            }
            let (h, m, s) = (vals[0], vals[1], vals[2]);
            if m > 59 || s > 59 || h > 24 || (h == 24 && (m > 0 || s > 0)) {
                return Err(format!("time '{tok}' out of range"));
            }
            return Ok(h * 60 + m);
        }
        let mut h = 0u32;
        let mut m = 0u32;
        let mut s = 0u32;
        let mut cur = String::new();
        let mut saw_h = false;
        for ch in tok.chars() {
            if ch.is_ascii_digit() {
                cur.push(ch);
                continue;
            }
            if cur.is_empty() {
                return Err(format!("invalid time '{tok}'"));
            }
            let val: u32 = cur
                .parse()
                .map_err(|_| format!("invalid time component in '{tok}'"))?;
            cur.clear();
            match ch {
                'h' => {
                    h = val;
                    saw_h = true;
                }
                'm' => m = val,
                's' => s = val,
                _ => return Err(format!("invalid time unit '{ch}' in '{tok}'")),
            }
        }
        if !cur.is_empty() {
            let val: u32 = cur.parse().map_err(|_| format!("invalid time '{tok}'"))?;
            if saw_h {
                m = val;
            } else {
                h = val;
            }
        }
        if h > 24 || m > 59 || s > 59 || (h == 24 && (m > 0 || s > 0)) {
            return Err(format!("time '{tok}' out of range"));
        }
        Ok(h * 60 + m)
    }

    let (range_part, days_part) = match raw.split_once(',') {
        Some((r, d)) => (r.trim(), Some(d.trim())),
        None => (raw.trim(), None),
    };
    let (start_raw, end_raw) = range_part
        .split_once('-')
        .ok_or_else(|| format!("invalid 'time' window '{raw}' (expected start-end,days)"))?;
    let start_min = parse_clock(start_raw)?;
    let end_min = parse_clock(end_raw)?;
    if start_min >= end_min {
        return Err(format!(
            "'time' window '{raw}' wraps past midnight; not supported by meta hour"
        ));
    }
    // Full-day window: no time restriction, nothing to render.
    if start_min == 0 && end_min == 1440 {
        return Ok(String::new());
    }

    let offset = clock_offset_minutes(state)
        .or_else(|| {
            std::env::var("OPENROS_TZ_OFFSET_MINUTES")
                .ok()
                .and_then(|v| v.trim().parse::<i64>().ok())
        })
        .ok_or_else(|| {
            format!(
                "'time=' window '{raw}' needs a timezone: set /system clock time-zone-name \
                 (or OPENROS_TZ_OFFSET_MINUTES)"
            )
        })?;
    let utc_start = (i64::from(start_min) - offset).rem_euclid(1440) as u32;
    let utc_end = (i64::from(end_min) - offset).rem_euclid(1440) as u32;
    if utc_start >= utc_end {
        return Err(format!(
            "'time' window '{raw}' crosses midnight after UTC conversion; not supported by meta hour"
        ));
    }
    let fmt = |m: u32| format!("{:02}:{:02}", m / 60, m % 60);
    let mut out = format!("meta hour \"{}\"-{}", fmt(utc_start), fmt(utc_end));

    if let Some(days) = days_part.filter(|d| !d.is_empty()) {
        let mut idx: Vec<usize> = Vec::new();
        for token in days.split(',') {
            let token = token.trim().to_ascii_lowercase();
            if token.is_empty() {
                continue;
            }
            let find = |name: &str| -> Option<usize> {
                DAYS.iter().position(|(short, full)| {
                    short.eq_ignore_ascii_case(name) || full.eq_ignore_ascii_case(name)
                })
            };
            if let Some((lo, hi)) = token.split_once('-') {
                let lo = find(lo).ok_or_else(|| format!("invalid day in '{token}'"))?;
                let hi = find(hi).ok_or_else(|| format!("invalid day in '{token}'"))?;
                let range: Vec<usize> = if hi >= lo {
                    (lo..=hi).collect()
                } else {
                    // Wrap-around range such as mon-sun.
                    (lo..7).chain(0..=hi).collect()
                };
                for d in range {
                    if !idx.contains(&d) {
                        idx.push(d);
                    }
                }
            } else {
                let d = find(&token).ok_or_else(|| format!("invalid day '{token}' in 'time'"))?;
                if !idx.contains(&d) {
                    idx.push(d);
                }
            }
        }
        if !idx.is_empty() && idx.len() < 7 {
            let names: Vec<String> = idx.iter().map(|i| format!("\"{}\"", DAYS[*i].1)).collect();
            out.push_str(&format!(" meta day {{ {} }}", names.join(", ")));
        }
    }
    Ok(out)
}

/// RouterOS clock UTC offset in minutes (east positive) from `/system clock`.
fn clock_offset_minutes(state: &StateSnapshot) -> Option<i64> {
    let row = state.generic_tables.get("system/clock")?.first()?;
    let tz = row
        .get("time-zone-name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())?;
    let secs = if tz.eq_ignore_ascii_case("manual") {
        row.get("gmt-offset")
            .and_then(|s| openros_sys::parse_utc_offset(s))?
    } else {
        openros_sys::timezone_offset_secs(tz)?
    };
    Some(i64::from(secs) / 60)
}

/// Comment of the default rule that closes the router to its WAN port.
const DEFAULT_WAN_DROP: &str = "defconf: drop all not coming from LAN";

/// Whether the configuration still holds a default WAN drop rule.
pub fn has_default_wan_drop(state: &StateSnapshot) -> bool {
    state
        .firewall_rules
        .iter()
        .any(|r| r.comment == DEFAULT_WAN_DROP)
        || state
            .generic_tables
            .get("ipv6/firewall/filter")
            .is_some_and(|rows| {
                rows.iter()
                    .any(|r| r.get("comment").is_some_and(|c| c == DEFAULT_WAN_DROP))
            })
}

/// Match for the default WAN drop rule: the WAN port and every VLAN or PPPoE client stacked
/// on it, which is where the traffic of such a connection arrives.
fn default_wan_match(state: &StateSnapshot, wan: &str) -> String {
    let mut names = vec![wan.to_string()];
    let mut next = 0;
    while next < names.len() {
        let parent = names[next].clone();
        let vlans = state
            .vlans
            .iter()
            .filter(|v| v.interface == parent)
            .map(|v| v.name.as_str());
        let pppoe = state
            .generic_tables
            .get("interface/pppoe-client")
            .into_iter()
            .flatten()
            .filter(|c| c.get("interface").is_some_and(|i| *i == parent))
            .filter_map(|c| c.get("name").map(String::as_str));
        for child in vlans.chain(pppoe) {
            if validate_iface_name(child).is_ok() && !names.iter().any(|n| n == child) {
                names.push(child.to_string());
            }
        }
        next += 1;
    }
    let quoted: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
    match quoted.as_slice() {
        [only] => format!("iifname {only}"),
        _ => format!("iifname {{ {} }}", quoted.join(", ")),
    }
}

fn compile_rule_expr(
    rule: &FirewallRuleRecord,
    state: &StateSnapshot,
    defined_sets: &BTreeSet<String>,
) -> Result<String, String> {
    validate_firewall_params(&rule.params)?;
    let mut terms: Vec<String> = Vec::new();
    // OR-73: Restrict `/ip firewall` rules inside `table inet openros` strictly to IPv4
    // so IPv4 firewall rules never inadvertently match or drop IPv6 traffic.
    if rule.table != "nat" {
        terms.push("meta nfproto ipv4".into());
    }

    if let Some(cs) = rule.params.get("connection-state") {
        if rule.table == "raw" {
            return Err("connection-state is not valid in raw table".into());
        }
        terms.push(format_ct_state(cs)?);
    }
    if let Some(window) = rule
        .params
        .get("time")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let window_expr = compile_time_match(window, state)?;
        if !window_expr.is_empty() {
            terms.push(window_expr);
        }
    }

    if let Some(in_if) = rule.params.get("in-interface") {
        let (neg, name) = split_negation(in_if);
        validate_iface_name(name)?;
        if !neg && rule.comment == DEFAULT_WAN_DROP && rule.action == "drop" {
            terms.push(default_wan_match(state, name));
        } else {
            let op = if neg { "!= " } else { "" };
            terms.push(format!("iifname {op}\"{name}\""));
        }
    }
    if let Some(out_if) = rule.params.get("out-interface") {
        let (neg, name) = split_negation(out_if);
        validate_iface_name(name)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("oifname {op}\"{name}\""));
    }

    if let Some(in_list) = rule.params.get("in-interface-list") {
        let (neg, list_name) = split_negation(in_list);
        let ifaces = resolve_interface_list(state, list_name)?;
        if !ifaces.is_empty() {
            let op = if neg { "!= " } else { "" };
            let quoted: Vec<String> = ifaces.iter().map(|i| format!("\"{i}\"")).collect();
            terms.push(format!("iifname {op}{{ {} }}", quoted.join(", ")));
        } else if !neg {
            // [D-04] Matching an empty list can never match any packet (must stay <= 15 chars for IFNAMSIZ)
            terms.push("meta iifname \"_or_never_\"".into());
        }
    }
    if let Some(out_list) = rule.params.get("out-interface-list") {
        let (neg, list_name) = split_negation(out_list);
        let ifaces = resolve_interface_list(state, list_name)?;
        if !ifaces.is_empty() {
            let op = if neg { "!= " } else { "" };
            let quoted: Vec<String> = ifaces.iter().map(|i| format!("\"{i}\"")).collect();
            terms.push(format!("oifname {op}{{ {} }}", quoted.join(", ")));
        } else if !neg {
            terms.push("meta oifname \"_or_never_\"".into());
        }
    }

    let mut port_proto: Option<&'static str> = None;
    if let Some(proto_raw) = rule.params.get("protocol") {
        let (neg, nft_proto, pp) = resolve_protocol(proto_raw)?;
        port_proto = if neg { None } else { pp };
        let op = if neg { "!= " } else { "" };
        terms.push(format!("meta l4proto {op}{nft_proto}"));
    }

    if let Some(src) = rule.params.get("src-address") {
        let (neg, val) = split_negation(src);
        let clean = ipv4_match(val)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("ip saddr {op}{clean}"));
    }
    if let Some(dst) = rule.params.get("dst-address") {
        let (neg, val) = split_negation(dst);
        let clean = ipv4_match(val)?;
        let op = if neg { "!= " } else { "" };
        terms.push(format!("ip daddr {op}{clean}"));
    }

    if let Some(sal) = rule.params.get("src-address-list") {
        let (neg, name) = split_negation(sal);
        let set_id = address_list_set_name(name)?;
        if defined_sets.contains(&set_id) {
            let op = if neg { "!= " } else { "" };
            terms.push(format!("ip saddr {op}@{set_id}"));
        } else if !neg {
            terms.push("ip saddr 255.255.255.255/32 ip saddr != 255.255.255.255/32".into());
        }
    }
    if let Some(dal) = rule.params.get("dst-address-list") {
        let (neg, name) = split_negation(dal);
        let set_id = address_list_set_name(name)?;
        if defined_sets.contains(&set_id) {
            let op = if neg { "!= " } else { "" };
            terms.push(format!("ip daddr {op}@{set_id}"));
        } else if !neg {
            terms.push("ip daddr 255.255.255.255/32 ip daddr != 255.255.255.255/32".into());
        }
    }

    for (key, nft_field) in [("src-port", "sport"), ("dst-port", "dport")] {
        if let Some(p_raw) = rule.params.get(key) {
            let proto = port_proto
                .ok_or_else(|| format!("'{key}' requires protocol=tcp, udp, sctp, or dccp"))?;
            let (neg, expr) = format_ports(p_raw)?;
            let op = if neg { "!= " } else { "" };
            terms.push(format!("{proto} {nft_field} {op}{expr}"));
        }
    }

    if let Some(cm) = rule.params.get("connection-mark") {
        let (neg, val) = split_negation(cm);
        let op = if neg { "!= " } else { "" };
        terms.push(format!("ct mark {op}0x{:08x}", mark_value(val)));
    }
    if let Some(pm) = rule
        .params
        .get("packet-mark")
        .or_else(|| rule.params.get("routing-mark"))
    {
        let (neg, val) = split_negation(pm);
        let op = if neg { "!= " } else { "" };
        terms.push(format!("meta mark {op}0x{:08x}", mark_value(val)));
    }

    terms.push("counter".into());

    let has_flowtable = has_flowtable_devices(state);
    let action_expr = match (rule.table.as_str(), rule.action.as_str()) {
        (_, "add-src-to-address-list" | "add-dst-to-address-list") => {
            let list = rule
                .params
                .get("address-list")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{} requires address-list", rule.action))?;
            let set_id = address_list_set_name(list)?;
            let field = if rule.action == "add-src-to-address-list" {
                "saddr"
            } else {
                "daddr"
            };
            format!("add @{set_id} {{ ip {field} }}")
        }
        (_, "accept") => "accept".to_string(),
        ("filter" | "mangle" | "raw", "drop") => "drop".to_string(),
        ("filter", "reject") => match rule.params.get("reject-with").map(String::as_str) {
            None | Some("icmp-port-unreachable") => {
                "reject with icmp type port-unreachable".to_string()
            }
            Some("tcp-reset") => "reject with tcp reset".to_string(),
            Some("icmp-admin-prohibited") => "reject with icmp type admin-prohibited".to_string(),
            Some("icmp-host-unreachable") => "reject with icmp type host-unreachable".to_string(),
            Some("icmp-network-unreachable") => "reject with icmp type net-unreachable".to_string(),
            Some("icmp-protocol-unreachable") => {
                "reject with icmp type prot-unreachable".to_string()
            }
            Some("icmp-net-prohibited") => "reject with icmp type net-prohibited".to_string(),
            Some("icmp-host-prohibited") => "reject with icmp type host-prohibited".to_string(),
            Some(other) => return Err(format!("invalid reject-with '{other}'")),
        },
        ("filter", "fasttrack-connection") => {
            if has_flowtable {
                "flow offload @f".to_string()
            } else {
                "accept".to_string()
            }
        }
        (_, "jump") => {
            let tgt = rule
                .params
                .get("jump-target")
                .ok_or("jump action requires jump-target")?;
            format!("jump {}", custom_chain_id(&rule.table, tgt)?)
        }
        ("mangle", "mark-connection") => {
            let m = rule
                .params
                .get("new-connection-mark")
                .ok_or("mark-connection requires new-connection-mark")?;
            format!("ct mark set 0x{:08x}", mark_value(m))
        }
        ("mangle", "mark-packet") => {
            let m = rule
                .params
                .get("new-packet-mark")
                .ok_or("mark-packet requires new-packet-mark")?;
            format!("meta mark set 0x{:08x}", mark_value(m))
        }
        ("mangle", "mark-routing") => {
            let m = rule
                .params
                .get("new-routing-mark")
                .ok_or("mark-routing requires new-routing-mark")?;
            format!("meta mark set 0x{:08x}", mark_value(m))
        }
        ("mangle", "change-dscp") => {
            let dscp: u8 = rule
                .params
                .get("new-dscp")
                .ok_or("change-dscp requires new-dscp")?
                .parse()
                .map_err(|_| "invalid new-dscp (expected 0..=63)".to_string())?;
            if dscp > 63 {
                return Err("new-dscp must be in 0..=63".into());
            }
            format!("ip dscp set {dscp}")
        }
        ("mangle", "change-ttl") => {
            // RouterOS: new-ttl=set:64 | increment[:n] | decrement[:n].
            // A bare number keeps working as set for existing configs.
            let raw = rule
                .params
                .get("new-ttl")
                .ok_or("change-ttl requires new-ttl")?
                .trim();
            let (mode, value) = match raw.split_once(':') {
                Some((mode, value)) => (mode.trim(), Some(value.trim())),
                None => (raw, None),
            };
            let parse_value = |value: Option<&str>, default: u8| -> Result<u8, String> {
                let ttl: u8 = match value {
                    Some(value) => value.parse().map_err(|_| {
                        "invalid new-ttl (expected set:1..=255, increment[:n] or decrement[:n])"
                            .to_string()
                    })?,
                    None => default,
                };
                if ttl == 0 {
                    return Err("new-ttl must be in 1..=255".into());
                }
                Ok(ttl)
            };
            match mode {
                "set" => format!("ip ttl set {}", parse_value(value, 0)?),
                "increment" => format!("ip ttl set ip ttl + {}", parse_value(value, 1)?),
                "decrement" => format!("ip ttl set ip ttl - {}", parse_value(value, 1)?),
                _ if value.is_none() => format!("ip ttl set {}", parse_value(Some(mode), 0)?),
                _ => {
                    return Err(
                        "invalid new-ttl (expected set:1..=255, increment[:n] or decrement[:n])"
                            .into(),
                    );
                }
            }
        }
        ("nat", "masquerade") => {
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("masquerade to :{port_expr}")
            } else {
                "masquerade".to_string()
            }
        }
        ("nat", "src-nat") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("src-nat requires to-addresses")?;
            let clean = validate_ipv4_or_cidr_or_range(to)?;
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("snat to {clean}:{port_expr}")
            } else {
                format!("snat to {clean}")
            }
        }
        ("nat", "dst-nat") => {
            match rule.params.get("to-addresses") {
                Some(to) => {
                    let clean = validate_ipv4_or_cidr_or_range(to)?;
                    if let Some(tp) = rule.params.get("to-ports") {
                        let (_, port_expr) = format_ports(tp)?;
                        format!("dnat to {clean}:{port_expr}")
                    } else {
                        format!("dnat to {clean}")
                    }
                }
                // RouterOS allows dst-nat with only to-ports: redirect to a local port.
                None => match rule.params.get("to-ports") {
                    Some(tp) => {
                        let (_, port_expr) = format_ports(tp)?;
                        format!("redirect to :{port_expr}")
                    }
                    None => return Err("dst-nat requires to-addresses".into()),
                },
            }
        }
        ("nat", "netmap") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("netmap requires to-addresses")?;
            let clean_to = validate_ipv4_or_cidr_or_range(to)?;
            let is_dst = rule.chain.eq_ignore_ascii_case("dstnat");
            if clean_to.contains('/') {
                if is_dst {
                    let src_net = rule
                        .params
                        .get("dst-address")
                        .map(|s| validate_ipv4_or_cidr_or_range(s))
                        .transpose()?
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    format!("dnat ip prefix to ip daddr map {{ {src_net} : {clean_to} }}")
                } else {
                    let src_net = rule
                        .params
                        .get("src-address")
                        .map(|s| validate_ipv4_or_cidr_or_range(s))
                        .transpose()?
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    format!("snat ip prefix to ip saddr map {{ {src_net} : {clean_to} }}")
                }
            } else if is_dst {
                format!("dnat to {clean_to}")
            } else {
                format!("snat to {clean_to}")
            }
        }
        ("nat", "same") => {
            let to = rule
                .params
                .get("to-addresses")
                .ok_or("same requires to-addresses")?;
            let clean = validate_ipv4_or_cidr_or_range(to)?;
            let verb = if rule.chain.eq_ignore_ascii_case("dstnat") {
                "dnat"
            } else {
                "snat"
            };
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("{verb} to {clean}:{port_expr} persistent")
            } else {
                format!("{verb} to {clean} persistent")
            }
        }
        ("nat", "redirect") => {
            if let Some(tp) = rule.params.get("to-ports") {
                let (_, port_expr) = format_ports(tp)?;
                format!("redirect to :{port_expr}")
            } else {
                "redirect".to_string()
            }
        }
        ("raw", "notrack") => "notrack".to_string(),
        ("mangle", "change-mss") => {
            let mss = rule
                .params
                .get("new-mss")
                .ok_or("change-mss requires new-mss")?;
            if mss == "clamp-to-pmtu" {
                "tcp option maxseg size set rt mtu".to_string()
            } else {
                let n: u16 = mss
                    .parse()
                    .map_err(|_| format!("invalid new-mss '{mss}'"))?;
                format!("tcp option maxseg size set {n}")
            }
        }
        (_, "log") => {
            let prefix = rule
                .params
                .get("log-prefix")
                .map(|s| s.replace('"', ""))
                .unwrap_or_else(|| "openros".into());
            format!("log prefix \"{prefix}: \"")
        }
        (_, "return") => "return".to_string(),
        (_, "passthrough") => String::new(),
        (table, action) => {
            return Err(format!(
                "unsupported firewall action '{action}' in table '{table}'"
            ));
        }
    };
    if rule.action != "log"
        && matches!(
            rule.params.get("log").map(String::as_str),
            Some("yes" | "true")
        )
    {
        let prefix = rule
            .params
            .get("log-prefix")
            .map(|s| s.replace('"', ""))
            .unwrap_or_else(|| "openros".into());
        terms.push(format!("log prefix \"{prefix}: \""));
    }
    if !action_expr.is_empty() {
        terms.push(action_expr);
    }
    // RouterOS mangle `passthrough=no`: mangle processing ends for the
    // packet. In nftables that is `accept`: `return` inside a jumped
    // (custom) chain would resume the caller after the jump, where later
    // rules could still re-mark the packet. Terminal verdicts already stop
    // the packet, so they need nothing appended.
    if matches!(
        rule.params.get("passthrough").map(|s| s.trim()),
        Some("no" | "false")
    ) {
        if rule.table != "mangle" {
            return Err("passthrough=no is only valid in mangle".into());
        }
        // `jump`/`return` are verdicts of their own: appending `accept`
        // after `jump` renders a rule nftables rejects (failing the
        // whole ruleset load), and `return` would silently resume the
        // caller, the opposite of passthrough=no. Reject the
        // combination instead of rendering either wrong form.
        if matches!(rule.action.as_str(), "jump" | "return") {
            return Err(format!(
                "passthrough=no is not valid with action={}",
                rule.action
            ));
        }
        if !matches!(rule.action.as_str(), "accept" | "drop") {
            terms.push("accept".into());
        }
    }

    let safe_id = rule.id.replace('"', "");
    terms.push(format!("comment \"{safe_id}\""));
    Ok(terms.join(" "))
}

fn flowtable_devices(state: &StateSnapshot) -> Vec<String> {
    state
        .interfaces
        .iter()
        .filter(|i| {
            !i.disabled
                && matches!(i.kind.as_str(), "ether" | "bridge" | "vlan")
                && !matches!(i.name.as_str(), "lo" | "sit0")
        })
        .map(|i| i.name.clone())
        .collect()
}

fn has_flowtable_devices(state: &StateSnapshot) -> bool {
    !flowtable_devices(state).is_empty()
}

/// Render a complete atomic `nftables` script managing only `inet openros` and `ip openros_nat`.
/// Fails strictly on the first invalid rule or address-list entry.
///
/// Normalize a `/queue simple` target list into `(address-family, addr/prefix)` pairs,
/// skipping catch-all targets and invalid entries. Shared by the upload mark rules and the
/// download stats counters.
fn simple_queue_target_addrs(target: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for raw_t in target.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if raw_t == "0.0.0.0/0" || raw_t == "::/0" {
            continue;
        }
        if let Some((ip_s, pfx_s)) = raw_t.split_once('/') {
            if ip_s.parse::<std::net::Ipv4Addr>().is_ok()
                && pfx_s.parse::<u8>().is_ok_and(|p| p <= 32)
            {
                out.push(("ip", raw_t.to_string()));
            } else if ip_s.parse::<std::net::Ipv6Addr>().is_ok()
                && pfx_s.parse::<u8>().is_ok_and(|p| p <= 128)
            {
                out.push(("ip6", raw_t.to_string()));
            }
        } else if raw_t.parse::<std::net::Ipv4Addr>().is_ok() {
            out.push(("ip", format!("{raw_t}/32")));
        } else if raw_t.parse::<std::net::Ipv6Addr>().is_ok() {
            out.push(("ip6", format!("{raw_t}/128")));
        }
    }
    out
}
pub fn render_nftables(state: &StateSnapshot) -> Result<String, String> {
    render_nftables_inner(state, false).map(|(script, _)| script)
}

fn compile_ipv6_rule(
    r: &BTreeMap<String, String>,
    tbl_short: &str,
    state: &StateSnapshot,
) -> Result<String, String> {
    const V6_ALLOWED_KEYS: &[&str] = &[
        ".id",
        "chain",
        "action",
        "protocol",
        "src-address",
        "dst-address",
        "src-port",
        "dst-port",
        "in-interface",
        "out-interface",
        "src-address-list",
        "dst-address-list",
        "connection-state",
        "connection-mark",
        "packet-mark",
        "routing-mark",
        "new-connection-mark",
        "new-packet-mark",
        "new-routing-mark",
        "log",
        "log-prefix",
        "passthrough",
        "jump-target",
        "disabled",
        "comment",
        "numbers",
    ];
    // [D-13] Reject unknown/unsupported IPv6 matcher keys so rules never silently widen
    for (k, v) in r {
        if !v.is_empty() && !V6_ALLOWED_KEYS.contains(&k.as_str()) {
            return Err(format!("unsupported IPv6 firewall matcher/property '{k}'"));
        }
    }
    let mut terms: Vec<String> = Vec::new();
    if let Some(cs) = r.get("connection-state").filter(|s| !s.is_empty()) {
        terms.push(format_ct_state(cs)?);
    }
    if let Some(cm) = r.get("connection-mark").filter(|s| !s.is_empty()) {
        let (neg, val) = split_negation(cm);
        terms.push(format!(
            "ct mark {}0x{:08x}",
            if neg { "!= " } else { "" },
            mark_value(val)
        ));
    }
    if let Some(pm) = r
        .get("packet-mark")
        .filter(|s| !s.is_empty())
        .or_else(|| r.get("routing-mark").filter(|s| !s.is_empty()))
    {
        let (neg, val) = split_negation(pm);
        terms.push(format!(
            "meta mark {}0x{:08x}",
            if neg { "!= " } else { "" },
            mark_value(val)
        ));
    }
    if let Some(in_if) = r.get("in-interface").filter(|s| !s.is_empty()) {
        let (neg, n) = split_negation(in_if);
        validate_iface_name(n)?;
        let default_drop = r.get("comment").is_some_and(|c| c == DEFAULT_WAN_DROP)
            && r.get("action").is_some_and(|a| a == "drop");
        if !neg && default_drop {
            terms.push(default_wan_match(state, n));
        } else {
            let op = if neg { "!= " } else { "" };
            terms.push(format!("iifname {op}\"{n}\""));
        }
    }
    if let Some(out_if) = r.get("out-interface").filter(|s| !s.is_empty()) {
        let (neg, n) = split_negation(out_if);
        validate_iface_name(n)?;
        terms.push(format!("oifname {}\"{n}\"", if neg { "!= " } else { "" }));
    }
    let mut pp: Option<&'static str> = None;
    if let Some(p) = r.get("protocol").filter(|s| !s.is_empty()) {
        let (neg, val) = split_negation(p);
        let low = val.to_ascii_lowercase();
        let np = match low.as_str() {
            "icmpv6" | "icmp" | "58" => "icmpv6".to_string(),
            "tcp" | "6" => {
                if !neg {
                    pp = Some("tcp");
                }
                "tcp".to_string()
            }
            "udp" | "17" => {
                if !neg {
                    pp = Some("udp");
                }
                "udp".to_string()
            }
            other => resolve_protocol(other).map_or_else(|_| other.to_string(), |p| p.1),
        };
        terms.push(format!("meta l4proto {}{np}", if neg { "!= " } else { "" }));
    }
    if let Some(src) = r.get("src-address").filter(|s| !s.is_empty()) {
        let (neg, v) = split_negation(src);
        let v = if names::is_host_name(v) {
            names::resolve(v, true)?
        } else {
            v.to_string()
        };
        terms.push(format!("ip6 saddr {}{v}", if neg { "!= " } else { "" }));
    }
    if let Some(dst) = r.get("dst-address").filter(|s| !s.is_empty()) {
        let (neg, v) = split_negation(dst);
        let v = if names::is_host_name(v) {
            names::resolve(v, true)?
        } else {
            v.to_string()
        };
        terms.push(format!("ip6 daddr {}{v}", if neg { "!= " } else { "" }));
    }
    if let Some(sal) = r.get("src-address-list").filter(|s| !s.is_empty()) {
        let (neg, name) = split_negation(sal);
        let sid = format!("v6_{}", address_list_set_name(name)?);
        terms.push(format!("ip6 saddr {}@{sid}", if neg { "!= " } else { "" }));
    }
    if let Some(dal) = r.get("dst-address-list").filter(|s| !s.is_empty()) {
        let (neg, name) = split_negation(dal);
        let sid = format!("v6_{}", address_list_set_name(name)?);
        terms.push(format!("ip6 daddr {}@{sid}", if neg { "!= " } else { "" }));
    }
    if let Some(sp) = r.get("src-port").filter(|s| !s.is_empty()) {
        let Some(proto) = pp else {
            return Err("IPv6 src-port requires protocol=tcp or protocol=udp".into());
        };
        let (neg, pe) = format_ports(sp)?;
        terms.push(format!(
            "{proto} sport {}{pe}",
            if neg { "!= " } else { "" }
        ));
    }
    if let Some(dp) = r.get("dst-port").filter(|s| !s.is_empty()) {
        let Some(proto) = pp else {
            return Err("IPv6 dst-port requires protocol=tcp or protocol=udp".into());
        };
        let (neg, pe) = format_ports(dp)?;
        terms.push(format!(
            "{proto} dport {}{pe}",
            if neg { "!= " } else { "" }
        ));
    }
    if matches!(r.get("log").map(String::as_str), Some("yes" | "true")) {
        let prefix = r
            .get("log-prefix")
            .map(|s| s.replace('"', ""))
            .unwrap_or_else(|| "openros-v6: ".into());
        terms.push(format!("log prefix \"{prefix}\""));
    }
    terms.push("counter".into());
    // [D-12] Never fall back to `accept` for unknown IPv6 actions; support `log`/`return`.
    match r.get("action").map(String::as_str).unwrap_or("accept") {
        "accept" => terms.push("accept".into()),
        "drop" => terms.push("drop".into()),
        "reject" => terms.push("reject".into()),
        "return" => terms.push("return".into()),
        "jump" => {
            let tgt = r
                .get("jump-target")
                .filter(|v| !v.is_empty())
                .ok_or("jump action requires jump-target")?;
            terms.push(format!("jump {}", custom_chain_id(tbl_short, tgt)?));
        }
        "masquerade" => terms.push("masquerade".into()),
        "notrack" => terms.push("notrack".into()),
        action @ ("mark-connection" | "mark-packet" | "mark-routing") => {
            if tbl_short != "mangle" {
                return Err(format!(
                    "unsupported IPv6 firewall action '{action}' in ipv6/firewall/{tbl_short}"
                ));
            }
            let (key, field) = match action {
                "mark-connection" => ("new-connection-mark", "ct mark"),
                "mark-packet" => ("new-packet-mark", "meta mark"),
                _ => ("new-routing-mark", "meta mark"),
            };
            let mark = r
                .get(key)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{action} requires {key}"))?;
            terms.push(format!("{field} set 0x{:08x}", mark_value(mark)));
        }
        "log" => {
            let prefix = r
                .get("log-prefix")
                .map(|s| s.replace('"', ""))
                .unwrap_or_else(|| "openros-v6: ".into());
            terms.push(format!("log prefix \"{prefix}\""));
        }
        other => {
            return Err(format!("unsupported IPv6 firewall action '{other}'"));
        }
    }
    match r.get("passthrough").map(|s| s.trim()) {
        None | Some("" | "yes" | "true") => {}
        Some("no" | "false") => {
            if tbl_short != "mangle" {
                return Err("passthrough=no is only valid in mangle".into());
            }
            // Same verdict guard as IPv4: `jump ... accept` is not a
            // valid nftables rule, and `return` would resume the caller.
            if let Some(action @ ("jump" | "return")) = r.get("action").map(String::as_str) {
                return Err(format!("passthrough=no is not valid with action={action}"));
            }
            if !matches!(
                r.get("action").map(String::as_str),
                Some("accept" | "drop" | "reject" | "masquerade")
            ) {
                // `accept`, not `return`: passthrough=no ends
                // mangle processing; `return` from a custom
                // chain would resume the caller (see IPv4).
                terms.push("accept".into());
            }
        }
        Some(other) => {
            return Err(format!(
                "invalid passthrough value '{other}': expected yes or no"
            ));
        }
    }
    if let Some(id) = r.get(".id") {
        terms.push(format!("comment \"{}\"", id.replace('"', "")));
    }
    Ok(terms.join(" "))
}

/// Render an atomic `nftables` script resiliently: invalid individual rules or address-list
/// entries are skipped and returned as warnings so the rest of the firewall stays enforced.
pub fn render_nftables_resilient(state: &StateSnapshot) -> Result<(String, Vec<String>), String> {
    render_nftables_inner(state, true)
}

/// Jump rules whose target chain can jump back to the source chain. nftables
/// refuses to load a ruleset with looping chains, so rendering one would fail
/// the whole firewall apply instead of just the offending rule.
fn cyclic_jump_rules(state: &StateSnapshot) -> Vec<(String, String)> {
    type Node<'a> = (&'a str, &'a str);
    let mut edges: BTreeMap<Node<'_>, Vec<Node<'_>>> = BTreeMap::new();
    let mut jumps: Vec<(&FirewallRuleRecord, Node<'_>, Node<'_>)> = Vec::new();
    for rule in state.firewall_rules.iter().filter(|r| !r.disabled) {
        if rule.action != "jump"
            || !matches!(rule.table.as_str(), "filter" | "mangle" | "raw" | "nat")
        {
            continue;
        }
        let Some(target) = rule.params.get("jump-target") else {
            continue;
        };
        let from = (rule.table.as_str(), rule.chain.as_str());
        let to = (rule.table.as_str(), target.as_str());
        edges.entry(from).or_default().push(to);
        jumps.push((rule, from, to));
    }
    // A jump edge is cyclic when its target can reach its source again.
    // Chain counts are small, so plain iterative reachability is plenty and
    // avoids recursion depth surprises on hostile configs.
    let reaches = |start: Node<'_>, goal: Node<'_>| -> bool {
        let mut seen: BTreeSet<Node<'_>> = BTreeSet::new();
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            if node == goal {
                return true;
            }
            if seen.insert(node)
                && let Some(next) = edges.get(&node)
            {
                stack.extend(next.iter().copied());
            }
        }
        false
    };
    jumps
        .into_iter()
        .filter(|&(_, from, to)| reaches(to, from))
        .map(|(rule, from, to)| {
            (
                rule.id.clone(),
                format!(
                    "jump loop in {} table: chain '{}' jumps to '{}', which jumps back",
                    from.0, from.1, to.1
                ),
            )
        })
        .collect()
}

/// Every host name the enabled rules and address lists refer to.
fn host_names(state: &StateSnapshot) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut add = |value: &str| {
        let value = value.trim().trim_start_matches('!').trim();
        if names::is_host_name(value) {
            found.insert(value.to_string());
        }
    };
    for rule in state.firewall_rules.iter().filter(|r| !r.disabled) {
        for key in ["src-address", "dst-address"] {
            rule.params.get(key).into_iter().for_each(|v| add(v));
        }
    }
    for entry in state.address_lists.iter().filter(|e| !e.disabled) {
        add(&entry.address);
    }
    for (table, rows) in &state.generic_tables {
        if !table.starts_with("ipv6/firewall/") {
            continue;
        }
        for row in rows {
            if matches!(
                row.get("disabled").map(String::as_str),
                Some("yes" | "true")
            ) {
                continue;
            }
            for key in ["src-address", "dst-address", "address"] {
                row.get(key).into_iter().for_each(|v| add(v));
            }
        }
    }
    found
}

fn render_nftables_inner(
    state: &StateSnapshot,
    skip_invalid: bool,
) -> Result<(String, Vec<String>), String> {
    names::prefetch(&host_names(state));
    let mut warnings: Vec<String> = Vec::new();
    let cyclic = cyclic_jump_rules(state);
    if !skip_invalid && let Some((id, msg)) = cyclic.first() {
        return Err(format!("{msg} (rule '{id}')"));
    }
    let cyclic_ids: BTreeSet<&str> = cyclic.iter().map(|(id, _)| id.as_str()).collect();
    for (id, msg) in &cyclic {
        warnings.push(format!("skipped {msg} (rule '{id}')"));
    }
    let mut sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &state.address_lists {
        if entry.disabled {
            continue;
        }
        let set_id = match address_list_set_name(&entry.list) {
            Ok(id) => id,
            Err(e) if skip_invalid => {
                warnings.push(format!(
                    "skipped invalid address-list entry '{}' ({}): {e}",
                    entry.list, entry.address
                ));
                continue;
            }
            Err(e) => return Err(e),
        };
        let elem = match ipv4_match(&entry.address) {
            // Several addresses come back as `{ a, b }`.
            Ok(el) => el.trim_matches(['{', '}', ' ']).to_string(),
            Err(e) if skip_invalid || e.starts_with(names::UNRESOLVED) => {
                warnings.push(format!(
                    "skipped invalid address-list entry '{}' ({}): {e}",
                    entry.list, entry.address
                ));
                continue;
            }
            Err(e) => return Err(e),
        };
        sets.entry(set_id).or_default().push(elem);
    }
    // Issue #175: RouterOS puts a signed-in HotSpot client's IP into the
    // address list named by its user profile and removes it on logout.
    // Deriving the elements from the active sessions at render time gives
    // exactly that lifecycle (logout/timeout/session removal all drop it).
    {
        let empty_rows: Vec<BTreeMap<String, String>> = Vec::new();
        let hs_users = state
            .generic_tables
            .get("ip/hotspot/user")
            .unwrap_or(&empty_rows);
        let hs_profiles = state
            .generic_tables
            .get("ip/hotspot/user/profile")
            .unwrap_or(&empty_rows);
        let hs_active = state
            .generic_tables
            .get("ip/hotspot/active")
            .unwrap_or(&empty_rows);
        for session in hs_active {
            let Some(ip) = session
                .get("address")
                .and_then(|a| validate_ipv4_or_cidr_or_range(a).ok())
            else {
                continue;
            };
            // Prefer the list recorded on the session at login (covers
            // RADIUS users); otherwise resolve user -> profile.
            let recorded = session
                .get("address-list")
                .map(String::as_str)
                .unwrap_or("");
            let lists: Vec<&str> = if !recorded.trim().is_empty() {
                recorded.split(',').map(str::trim).collect()
            } else {
                let uname = session.get("user").map(String::as_str).unwrap_or("");
                let prof_name = hs_users
                    .iter()
                    .find(|u| u.get("name").map(String::as_str) == Some(uname))
                    .and_then(|u| u.get("profile"))
                    .map(String::as_str)
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or("default");
                hs_profiles
                    .iter()
                    .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
                    .and_then(|p| p.get("address-list"))
                    .map(|v| v.split(',').map(str::trim).collect())
                    .unwrap_or_default()
            };
            for list in lists.into_iter().filter(|l| !l.is_empty()) {
                match address_list_set_name(list) {
                    Ok(set_id) => {
                        let elems = sets.entry(set_id).or_default();
                        if !elems.contains(&ip) {
                            elems.push(ip.clone());
                        }
                    }
                    Err(e) if skip_invalid => {
                        warnings.push(format!(
                            "skipped invalid hotspot profile address-list '{list}': {e}"
                        ));
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
    let mut defined_sets: BTreeSet<String> = sets.keys().cloned().collect();
    // Lists fed at runtime by the RouterOS `add-src-to-address-list` and
    // `add-dst-to-address-list` actions need a dynamic nftables set; interval sets
    // (CIDR elements) cannot carry the dynamic flag.
    let mut dyn_sets: BTreeMap<String, Option<String>> = BTreeMap::new();
    for r in &state.firewall_rules {
        if r.disabled
            || (r.action != "add-src-to-address-list" && r.action != "add-dst-to-address-list")
        {
            continue;
        }
        if r.table == "nat" {
            return Err(format!(
                "{} in nat table is not supported by rule '{}' \
                 (nftables sets are table-scoped)",
                r.action, r.id
            ));
        }
        if let Some(list) = r
            .params
            .get("address-list")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let sid = address_list_set_name(list)?;
            let timeout = match r.params.get("address-list-timeout").map(|s| s.trim()) {
                None | Some("") => Some("30m".to_string()),
                Some("none") | Some("none-static") => None,
                Some(v) => Some(v.to_string()),
            };
            dyn_sets.entry(sid.clone()).or_insert(timeout);
            defined_sets.insert(sid);
        }
    }
    for (sid, elems) in &sets {
        if dyn_sets.contains_key(sid) && elems.iter().any(|e| e.contains('/') || e.contains('-')) {
            return Err(format!(
                "address-list '{sid}' mixes CIDR/range entries with dynamic add-src/add-dst-to-address-list"
            ));
        }
    }
    let wants_fasttrack = state
        .firewall_rules
        .iter()
        .any(|r| !r.disabled && r.table == "filter" && r.action == "fasttrack-connection");
    let ft_devs = flowtable_devices(state);

    let mut out = String::new();
    out.push_str("# Generated atomically by OpenROS-Rust\n");
    out.push_str("table inet openros\n");
    out.push_str("delete table inet openros\n");
    out.push_str("table ip openros_nat\n");
    out.push_str("delete table ip openros_nat\n\n");

    // 1. inet openros (sets, flowtable, user chains, raw, mangle, filter)
    out.push_str("table inet openros {\n");
    let all_set_ids: BTreeSet<String> = sets.keys().chain(dyn_sets.keys()).cloned().collect();
    for set_id in &all_set_ids {
        let elems = sets.get(set_id).map(|v| v.as_slice()).unwrap_or(&[]);
        out.push_str(&format!("  set {set_id} {{\n"));
        out.push_str("    type ipv4_addr\n");
        if let Some(timeout) = dyn_sets.get(set_id) {
            match timeout {
                Some(t) => {
                    out.push_str("    flags dynamic,timeout\n");
                    out.push_str(&format!("    timeout {t}\n"));
                }
                None => out.push_str("    flags dynamic\n"),
            }
        } else {
            out.push_str("    flags interval\n");
            out.push_str("    auto-merge\n");
        }
        if !elems.is_empty() {
            out.push_str(&format!("    elements = {{ {} }}\n", elems.join(", ")));
        }
        out.push_str("  }\n");
    }
    if wants_fasttrack && !ft_devs.is_empty() {
        let quoted: Vec<String> = ft_devs.iter().map(|d| format!("\"{d}\"")).collect();
        out.push_str(&format!(
            "  flowtable f {{\n    hook ingress priority 0;\n    devices = {{ {} }};\n  }}\n",
            quoted.join(", ")
        ));
    }

    let inet_chains: &[(&str, &str, &str, &str, i32)] = &[
        ("raw", "prerouting", "raw_prerouting", "filter", -300),
        ("raw", "output", "raw_output", "filter", -300),
        ("mangle", "prerouting", "mangle_prerouting", "filter", -150),
        ("mangle", "input", "mangle_input", "filter", -150),
        ("mangle", "forward", "mangle_forward", "filter", -150),
        ("mangle", "output", "mangle_output", "route", -150),
        (
            "mangle",
            "postrouting",
            "mangle_postrouting",
            "filter",
            -150,
        ),
        ("filter", "input", "input", "filter", 0),
        ("filter", "forward", "forward", "filter", 0),
        ("filter", "output", "output", "filter", 0),
    ];

    // Collect user-defined custom chains for inet tables (filter, mangle, raw)
    let mut inet_custom: BTreeSet<(String, String)> = BTreeSet::new();
    for rule in state.firewall_rules.iter().filter(|r| !r.disabled) {
        if matches!(rule.table.as_str(), "filter" | "mangle" | "raw") {
            let builtin = inet_chains
                .iter()
                .any(|&(t, c, _, _, _)| t == rule.table && c == rule.chain);
            if !builtin {
                inet_custom.insert((rule.table.clone(), rule.chain.clone()));
            }
            if rule.action == "jump"
                && let Some(tgt) = rule.params.get("jump-target")
            {
                inet_custom.insert((rule.table.clone(), tgt.clone()));
            }
        }
    }
    for (tbl, ch) in &inet_custom {
        let cid = match custom_chain_id(tbl, ch) {
            Ok(c) => c,
            Err(e) if skip_invalid => {
                warnings.push(format!("skipped invalid {tbl} custom chain '{ch}': {e}"));
                continue;
            }
            Err(e) => return Err(e),
        };
        out.push_str(&format!("  chain {cid} {{\n"));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == *tbl && r.chain == *ch)
        {
            if cyclic_ids.contains(rule.id.as_str()) {
                continue;
            }
            match compile_rule_expr(rule, state, &defined_sets) {
                Ok(expr) => out.push_str(&format!("    {expr}\n")),
                Err(e) if skip_invalid || e.starts_with(names::UNRESOLVED) => {
                    warnings.push(format!(
                        "skipped invalid {} {} rule '{}': {e}",
                        rule.table, rule.chain, rule.id
                    ))
                }
                Err(e) => return Err(e),
            }
        }
        out.push_str("  }\n");
    }

    for &(table, ros_chain, nft_chain, kind, prio) in inet_chains {
        out.push_str(&format!("  chain {nft_chain} {{\n"));
        out.push_str(&format!(
            "    type {kind} hook {ros_chain} priority {prio}; policy accept;\n"
        ));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == table && r.chain == ros_chain)
        {
            if cyclic_ids.contains(rule.id.as_str()) {
                continue;
            }
            match compile_rule_expr(rule, state, &defined_sets) {
                Ok(expr) => out.push_str(&format!("    {expr}\n")),
                Err(e) if skip_invalid || e.starts_with(names::UNRESOLVED) => {
                    warnings.push(format!(
                        "skipped invalid {} {} rule '{}': {e}",
                        rule.table, rule.chain, rule.id
                    ))
                }
                Err(e) => return Err(e),
            }
        }
        // [D-05] Mark Simple Queue upload traffic in mangle_prerouting (before srcnat/masquerade)
        // so tc `fw` filters on WAN egress can still rate-limit uploads when masquerade is active.
        if nft_chain == "mangle_prerouting"
            && let Some(sq_rows) = state.generic_tables.get("queue/simple")
        {
            for (idx, q) in sq_rows.iter().enumerate() {
                if q.get("disabled").map(String::as_str) == Some("yes") {
                    continue;
                }
                let max_lim = q.get("max-limit").map(String::as_str).unwrap_or("");
                let up_part = max_lim.split('/').next().unwrap_or("").trim();
                if up_part.is_empty() || up_part == "0" {
                    continue;
                }
                let target = q.get("target").map(String::as_str).unwrap_or("");
                // Must match openros_qos::simple_queue_class_ids(idx).1 (0x10 + idx*2 + 1);
                // tc `fw` filters expect 0x71000011+ so upload lands in class 7100:11+.
                let cid_up = (0x0010u16 + (idx as u16) * 2 + 1) as u32;
                let fwmark = 0x7100_0000u32 | cid_up;
                // [D-05] Upload mark for the tc fw filter plus nft counter for per-queue
                // upload stats (tagged `sq-up-<hex cid>`).
                for (fam, addr) in simple_queue_target_addrs(target) {
                    out.push_str(&format!(
                        "    {fam} saddr {addr} counter meta mark set 0x{fwmark:08x} comment \"sq-up-{cid_up:x}\"\n"
                    ));
                }
            }
        }
        out.push_str("  }\n");
    }
    // Simple-queue download stats. Dedicated forward hook (before user filter rules, so an
    // earlier `accept` cannot skip it) sees post-DNAT destination addresses; a daddr counter
    // does not depend on tc class priority either (download of one target can lose the
    // single-class classification to another queue's upload mark).
    if let Some(sq_rows) = state.generic_tables.get("queue/simple") {
        let mut lines = String::new();
        for (idx, q) in sq_rows.iter().enumerate() {
            if q.get("disabled").map(String::as_str) == Some("yes") {
                continue;
            }
            let max_lim = q.get("max-limit").map(String::as_str).unwrap_or("");
            let up_part = max_lim.split('/').next().unwrap_or("").trim();
            if up_part.is_empty() || up_part == "0" {
                continue;
            }
            let target = q.get("target").map(String::as_str).unwrap_or("");
            let cid_down = (0x0010u16 + (idx as u16) * 2) as u32;
            for (fam, addr) in simple_queue_target_addrs(target) {
                lines.push_str(&format!(
                    "    {fam} daddr {addr} counter comment \"sq-down-{cid_down:x}\"\n"
                ));
            }
        }
        if !lines.is_empty() {
            out.push_str(
                "  chain sq_stats {\n    type filter hook forward priority -200; policy accept;\n",
            );
            out.push_str(&lines);
            out.push_str("  }\n");
        }
    }
    out.push_str("}\n\n");

    // 2. ip openros_nat (user chains + dstnat, srcnat, input, output)
    out.push_str("table ip openros_nat {\n");
    // nftables sets are table-scoped: mirror address-lists actually matched by NAT rules
    // into this table as well (the inet openros copy is not visible here).
    let mut nat_sets: BTreeSet<String> = BTreeSet::new();
    for r in state
        .firewall_rules
        .iter()
        .filter(|r| !r.disabled && r.table == "nat")
    {
        for key in ["src-address-list", "dst-address-list"] {
            if let Some(v) = r.params.get(key) {
                for name in v.split(',') {
                    let name = name.trim().trim_start_matches('!').trim();
                    if !name.is_empty() {
                        nat_sets.insert(address_list_set_name(name)?);
                    }
                }
            }
        }
    }
    for set_id in &nat_sets {
        let elems = sets.get(set_id).map(|v| v.as_slice()).unwrap_or(&[]);
        out.push_str(&format!("  set {set_id} {{\n"));
        out.push_str("    type ipv4_addr\n");
        out.push_str("    flags interval\n");
        out.push_str("    auto-merge\n");
        if !elems.is_empty() {
            out.push_str(&format!("    elements = {{ {} }}\n", elems.join(", ")));
        }
        out.push_str("  }\n");
    }
    let nat_chains: &[(&str, &str, i32)] = &[
        ("dstnat", "prerouting", -100),
        ("srcnat", "postrouting", 100),
        ("input", "input", 100),
        ("output", "output", -100),
    ];
    let mut nat_custom: BTreeSet<String> = BTreeSet::new();
    for rule in state
        .firewall_rules
        .iter()
        .filter(|r| !r.disabled && r.table == "nat")
    {
        if !nat_chains.iter().any(|&(c, _, _)| c == rule.chain) {
            nat_custom.insert(rule.chain.clone());
        }
        if rule.action == "jump"
            && let Some(tgt) = rule.params.get("jump-target")
        {
            nat_custom.insert(tgt.clone());
        }
    }
    for ch in &nat_custom {
        let cid = match custom_chain_id("nat", ch) {
            Ok(c) => c,
            Err(e) if skip_invalid => {
                warnings.push(format!("skipped invalid nat custom chain '{ch}': {e}"));
                continue;
            }
            Err(e) => return Err(e),
        };
        out.push_str(&format!("  chain {cid} {{\n"));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == "nat" && r.chain == *ch)
        {
            if cyclic_ids.contains(rule.id.as_str()) {
                continue;
            }
            match compile_rule_expr(rule, state, &defined_sets) {
                Ok(expr) => out.push_str(&format!("    {expr}\n")),
                Err(e) if skip_invalid || e.starts_with(names::UNRESOLVED) => warnings.push(
                    format!("skipped invalid nat {} rule '{}': {e}", rule.chain, rule.id),
                ),
                Err(e) => return Err(e),
            }
        }
        out.push_str("  }\n");
    }
    for &(ros_chain, hook, prio) in nat_chains {
        out.push_str(&format!("  chain {ros_chain} {{\n"));
        out.push_str(&format!(
            "    type nat hook {hook} priority {prio}; policy accept;\n"
        ));
        for rule in state
            .firewall_rules
            .iter()
            .filter(|r| !r.disabled && r.table == "nat" && r.chain == ros_chain)
        {
            if cyclic_ids.contains(rule.id.as_str()) {
                continue;
            }
            match compile_rule_expr(rule, state, &defined_sets) {
                Ok(expr) => out.push_str(&format!("    {expr}\n")),
                Err(e) if skip_invalid || e.starts_with(names::UNRESOLVED) => warnings.push(
                    format!("skipped invalid nat {} rule '{}': {e}", rule.chain, rule.id),
                ),
                Err(e) => return Err(e),
            }
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");

    // 3. IPv6 Firewall (`table ip6 openros_v6`) when IPv6 firewall rules or address-lists exist
    let v6_tables = [
        "ipv6/firewall/filter",
        "ipv6/firewall/nat",
        "ipv6/firewall/mangle",
        "ipv6/firewall/raw",
        "ipv6/firewall/address-list",
    ];
    let has_v6_fw = v6_tables
        .iter()
        .any(|t| state.generic_tables.get(*t).is_some_and(|v| !v.is_empty()));
    // [D-11] Always flush `table ip6 openros_v6` even when no IPv6 rules remain, so deleting
    // the last IPv6 rule removes it from the kernel immediately.
    out.push_str("\ntable ip6 openros_v6\ndelete table ip6 openros_v6\n");
    if has_v6_fw {
        out.push_str("table ip6 openros_v6 {\n");
        let mut sets6: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(rows) = state.generic_tables.get("ipv6/firewall/address-list") {
            for r in rows {
                if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
                    continue;
                }
                if let (Some(list), Some(addr)) = (r.get("list"), r.get("address")) {
                    let set_id = format!("v6_{}", address_list_set_name(list)?);
                    let elems = sets6.entry(set_id).or_default();
                    if !names::is_host_name(addr) {
                        elems.push(addr.clone());
                        continue;
                    }
                    match names::resolve(addr, true) {
                        Ok(found) => elems.push(found.trim_matches(['{', '}', ' ']).to_string()),
                        Err(e) => warnings.push(format!(
                            "skipped IPv6 address-list entry '{list}' ({addr}): {e}"
                        )),
                    }
                }
            }
        }
        // [D-13] Pre-register any referenced IPv6 address-list as an empty set so
        // non-existent or all-disabled lists match nothing instead of widening or aborting nft.
        for tbl_key in [
            "ipv6/firewall/raw",
            "ipv6/firewall/mangle",
            "ipv6/firewall/filter",
            "ipv6/firewall/nat",
        ] {
            if let Some(rows) = state.generic_tables.get(tbl_key) {
                for r in rows {
                    if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
                        continue;
                    }
                    for lk in ["src-address-list", "dst-address-list"] {
                        if let Some(val) = r.get(lk).filter(|s| !s.is_empty()) {
                            let (_, name) = split_negation(val);
                            let sid = format!("v6_{}", address_list_set_name(name)?);
                            sets6.entry(sid).or_default();
                        }
                    }
                }
            }
        }
        for (sid, elems) in &sets6 {
            out.push_str(&format!(
                "  set {sid} {{\n    type ipv6_addr\n    flags interval\n    auto-merge\n"
            ));
            if !elems.is_empty() {
                out.push_str(&format!("    elements = {{ {} }}\n", elems.join(", ")));
            }
            out.push_str("  }\n");
        }
        let v6_chains: &[(&str, &str, &str, &str, i32)] = &[
            (
                "ipv6/firewall/raw",
                "prerouting",
                "raw_prerouting",
                "filter",
                -300,
            ),
            ("ipv6/firewall/raw", "output", "raw_output", "filter", -300),
            (
                "ipv6/firewall/mangle",
                "prerouting",
                "mangle_prerouting",
                "filter",
                -150,
            ),
            (
                "ipv6/firewall/mangle",
                "input",
                "mangle_input",
                "filter",
                -150,
            ),
            (
                "ipv6/firewall/mangle",
                "forward",
                "mangle_forward",
                "filter",
                -150,
            ),
            (
                "ipv6/firewall/mangle",
                "output",
                "mangle_output",
                "filter",
                -150,
            ),
            (
                "ipv6/firewall/mangle",
                "postrouting",
                "mangle_postrouting",
                "filter",
                -150,
            ),
            ("ipv6/firewall/filter", "input", "input", "filter", 0),
            ("ipv6/firewall/filter", "forward", "forward", "filter", 0),
            ("ipv6/firewall/filter", "output", "output", "filter", 0),
            ("ipv6/firewall/nat", "dstnat", "dstnat", "nat", -100),
            ("ipv6/firewall/nat", "srcnat", "srcnat", "nat", 100),
        ];
        // Custom chains are plain regular chains: entered only via jump,
        // falling off the end (or `return`) resumes after the jump rule,
        // exactly like RouterOS. Jump targets with no rules yet still get
        // an empty chain so the packet simply returns.
        let mut v6_custom: BTreeSet<(&str, String)> = BTreeSet::new();
        for tbl_key in [
            "ipv6/firewall/raw",
            "ipv6/firewall/mangle",
            "ipv6/firewall/filter",
            "ipv6/firewall/nat",
        ] {
            if let Some(rows) = state.generic_tables.get(tbl_key) {
                for r in rows {
                    if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
                        continue;
                    }
                    let chain = r.get("chain").map(String::as_str).unwrap_or("");
                    if !v6_chains
                        .iter()
                        .any(|&(t, ros_ch, ..)| t == tbl_key && ros_ch == chain)
                    {
                        v6_custom.insert((tbl_key, chain.to_string()));
                    }
                    if r.get("action").map(String::as_str) == Some("jump")
                        && let Some(tgt) = r.get("jump-target").filter(|v| !v.is_empty())
                    {
                        v6_custom.insert((tbl_key, tgt.clone()));
                    }
                }
            }
        }
        for (tbl_key, chain) in &v6_custom {
            let tbl_short = tbl_key.rsplit('/').next().unwrap_or(tbl_key);
            let cid = match custom_chain_id(tbl_short, chain) {
                Ok(c) => c,
                Err(e) if skip_invalid => {
                    warnings.push(format!(
                        "skipped invalid {tbl_key} custom chain '{chain}': {e}"
                    ));
                    continue;
                }
                Err(e) => return Err(e),
            };
            out.push_str(&format!("  chain {cid} {{\n"));
            if let Some(rows) = state.generic_tables.get(*tbl_key) {
                for r in rows {
                    if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true"))
                        || r.get("chain").map(String::as_str) != Some(chain.as_str())
                    {
                        continue;
                    }
                    match compile_ipv6_rule(r, tbl_short, state) {
                        Ok(line) => out.push_str(&format!("    {line}\n")),
                        Err(e) if skip_invalid || e.starts_with(names::UNRESOLVED) => {
                            let id = r.get(".id").map(String::as_str).unwrap_or("?");
                            warnings.push(format!(
                                "skipped invalid {tbl_key} {chain} rule '{id}': {e}"
                            ));
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            out.push_str("  }\n");
        }
        for &(tbl_key, ros_ch, nft_ch, kind, prio) in v6_chains {
            let hook = match ros_ch {
                "dstnat" => "prerouting",
                "srcnat" => "postrouting",
                other => other,
            };
            out.push_str(&format!("  chain {nft_ch} {{\n"));
            out.push_str(&format!(
                "    type {kind} hook {hook} priority {prio}; policy accept;\n"
            ));
            if let Some(rows) = state.generic_tables.get(tbl_key) {
                for r in rows {
                    if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
                        continue;
                    }
                    if r.get("chain").map(String::as_str) != Some(ros_ch) {
                        continue;
                    }
                    let compiled =
                        compile_ipv6_rule(r, tbl_key.rsplit('/').next().unwrap_or(tbl_key), state);
                    match compiled {
                        Ok(line) => out.push_str(&format!("    {line}\n")),
                        Err(e) if skip_invalid || e.starts_with(names::UNRESOLVED) => {
                            let id = r.get(".id").map(String::as_str).unwrap_or("?");
                            warnings.push(format!(
                                "skipped invalid {tbl_key} {ros_ch} rule '{id}': {e}"
                            ));
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            out.push_str("  }\n");
        }
        out.push_str(
            "}
",
        );
    }

    // 4. Bridge L2 Firewall (`table bridge openros_bridge`)
    // OR-25: Always emit delete-table so removing the last bridge rule flushes it from the kernel.
    out.push_str("\ntable bridge openros_bridge\ndelete table bridge openros_bridge\n");
    let has_br_fw = ["interface/bridge/filter", "interface/bridge/nat"]
        .iter()
        .any(|t| state.generic_tables.get(*t).is_some_and(|v| !v.is_empty()));
    if has_br_fw {
        out.push_str("table bridge openros_bridge {\n");
        for &(ch, hook) in &[
            ("input", "input"),
            ("forward", "forward"),
            ("output", "output"),
        ] {
            out.push_str(&format!(
                "  chain {ch} {{\n    type filter hook {hook} priority -200; policy accept;\n"
            ));
            if let Some(rows) = state.generic_tables.get("interface/bridge/filter") {
                for r in rows {
                    if r.get("disabled").map(String::as_str) == Some("yes")
                        || r.get("chain").map(String::as_str) != Some(ch)
                    {
                        continue;
                    }
                    // OR-24: Honor bridge matchers (in/out-interface, src/dst-mac-address, mac-protocol)
                    // with `!` negation and reject unknown actions instead of falling back to `accept`.
                    let compiled_br: Result<String, String> = (|| {
                        let mut terms: Vec<String> = Vec::new();
                        if let Some(iif) = r.get("in-interface").filter(|s| !s.is_empty()) {
                            let (neg, n) = split_negation(iif);
                            validate_iface_name(n)?;
                            terms.push(format!("iifname {}\"{n}\"", if neg { "!= " } else { "" }));
                        }
                        if let Some(oif) = r.get("out-interface").filter(|s| !s.is_empty()) {
                            let (neg, n) = split_negation(oif);
                            validate_iface_name(n)?;
                            terms.push(format!("oifname {}\"{n}\"", if neg { "!= " } else { "" }));
                        }
                        if let Some(smac) = r.get("src-mac-address").filter(|s| !s.is_empty()) {
                            let (neg, raw_mac) = split_negation(smac);
                            let mac = raw_mac.split('/').next().unwrap_or(raw_mac).trim();
                            if mac.split(':').count() != 6 {
                                return Err(format!("invalid bridge src-mac-address '{smac}'"));
                            }
                            terms
                                .push(format!("ether saddr {}{mac}", if neg { "!= " } else { "" }));
                        }
                        if let Some(dmac) = r.get("dst-mac-address").filter(|s| !s.is_empty()) {
                            let (neg, raw_mac) = split_negation(dmac);
                            let mac = raw_mac.split('/').next().unwrap_or(raw_mac).trim();
                            if mac.split(':').count() != 6 {
                                return Err(format!("invalid bridge dst-mac-address '{dmac}'"));
                            }
                            terms
                                .push(format!("ether daddr {}{mac}", if neg { "!= " } else { "" }));
                        }
                        if let Some(mp) = r.get("mac-protocol").filter(|s| !s.is_empty()) {
                            let (neg, val) = split_negation(mp);
                            let mp_lc = val.to_ascii_lowercase();
                            let eth_t = match mp_lc.as_str() {
                                "ip" | "ipv4" => "0x0800",
                                "ipv6" => "0x86dd",
                                "arp" => "0x0806",
                                "vlan" => "0x8100",
                                other => other,
                            };
                            terms.push(format!(
                                "ether type {}{eth_t}",
                                if neg { "!= " } else { "" }
                            ));
                        }
                        terms.push("counter".into());
                        let act = match r.get("action").map(String::as_str).unwrap_or("accept") {
                            "accept" => "accept",
                            "drop" => "drop",
                            "return" => "return",
                            "log" => "log prefix \"openros-bridge: \"",
                            other => {
                                return Err(format!("unsupported bridge filter action '{other}'"));
                            }
                        };
                        terms.push(act.into());
                        Ok(terms.join(" "))
                    })();
                    match compiled_br {
                        Ok(line) => out.push_str(&format!("    {line}\n")),
                        Err(e) if skip_invalid => {
                            let id = r.get(".id").map(String::as_str).unwrap_or("?");
                            warnings.push(format!(
                                "skipped invalid bridge filter {ch} rule '{id}': {e}"
                            ));
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            out.push_str("  }\n");
        }
        // Bridge NAT is not rendered yet; its rules must fail loudly
        // instead of silently disappearing from the ruleset.
        if let Some(rows) = state.generic_tables.get("interface/bridge/nat") {
            for r in rows {
                if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
                    continue;
                }
                let id = r.get(".id").map(String::as_str).unwrap_or("?");
                let chain = r.get("chain").map(String::as_str).unwrap_or("");
                let e = format!("unsupported bridge nat chain '{chain}' rule '{id}'");
                if skip_invalid {
                    warnings.push(format!("skipped {e}"));
                } else {
                    return Err(e);
                }
            }
        }
        out.push_str("}\n");
    }

    // 5. Hotspot Captive Portal (`table inet openros_hotspot`) when enabled Hotspot servers exist.
    //
    // The table lives in the `inet` family, not `ip`: MAC-only ip-binding rules match
    // `ether saddr`, which nftables only accepts in inet/bridge/netdev families.
    // The portal redirect must also avoid the `fib daddr type` expression: it needs
    // CONFIG_NFT_FIB_IPV4, which the shipped kernel does not enable, so the whole
    // table was rejected with ENOENT and hotspot enforcement never applied. Instead
    // the redirect explicitly excludes the hotspot server address from its profile.
    let hs_profiles: Vec<&BTreeMap<String, String>> = state
        .generic_tables
        .get("ip/hotspot/profile")
        .map(|rows| rows.iter().collect())
        .unwrap_or_default();
    let mut active_hs_ifaces: Vec<(String, Option<String>)> = Vec::new();
    if let Some(rows) = state.generic_tables.get("ip/hotspot") {
        for r in rows {
            if r.get("disabled").map(String::as_str) == Some("yes") {
                continue;
            }
            let Some(iface) = r.get("interface").filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            if active_hs_ifaces.iter().any(|(i, _)| i == iface) {
                continue;
            }
            let profile_name = r.get("profile").map(String::as_str).unwrap_or("default");
            let hotspot_addr = hs_profiles
                .iter()
                .find(|p| p.get("name").map(String::as_str) == Some(profile_name))
                .and_then(|p| p.get("hotspot-address"))
                .and_then(|raw| raw.trim().split('/').next())
                .and_then(|raw| raw.parse::<Ipv4Addr>().ok())
                .filter(|ip| !ip.is_unspecified())
                .map(|ip| ip.to_string());
            active_hs_ifaces.push((iface.clone(), hotspot_addr));
        }
    }

    // Drop the legacy `ip` family table from older releases, then our `inet` table.
    out.push_str(
        "\ntable ip openros_hotspot\ndelete table ip openros_hotspot\n\
         table inet openros_hotspot\ndelete table inet openros_hotspot\n",
    );
    if !active_hs_ifaces.is_empty() {
        let mut auth_ips: Vec<String> = Vec::new();
        let mut blocked_ips: Vec<String> = Vec::new();
        let mut auth_macs: Vec<String> = Vec::new();
        let mut blocked_macs: Vec<String> = Vec::new();
        // Entries carrying both address and mac-address match only the pair,
        // like RouterOS; neither half may authorize or block on its own.
        let mut auth_pairs: Vec<(String, String)> = Vec::new();
        let mut blocked_pairs: Vec<(String, String)> = Vec::new();

        let valid_mac = |raw: &str| -> Option<String> {
            let clean = raw.trim().to_ascii_lowercase();
            let parts: Vec<&str> = clean.split(':').collect();
            if parts.len() == 6
                && parts
                    .iter()
                    .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
                && clean != "00:00:00:00:00:00"
            {
                Some(clean)
            } else {
                None
            }
        };

        if let Some(rows) = state.generic_tables.get("ip/hotspot/active") {
            for r in rows {
                if let Some(ip) = r.get("address")
                    && let Ok(clean) = validate_ipv4_or_cidr_or_range(ip)
                    && !auth_ips.contains(&clean)
                {
                    auth_ips.push(clean);
                }
            }
        }
        if let Some(rows) = state.generic_tables.get("ip/hotspot/ip-binding") {
            for r in rows {
                if r.get("disabled").map(String::as_str) == Some("yes") {
                    continue;
                }
                let bind_type = r.get("type").map(String::as_str).unwrap_or("regular");
                let address = r
                    .get("address")
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|ip| validate_ipv4_or_cidr_or_range(ip).ok());
                let mac = r
                    .get("mac-address")
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|m| valid_mac(m));
                let has_address = r.get("address").is_some_and(|s| !s.trim().is_empty());
                let has_mac = r.get("mac-address").is_some_and(|s| !s.trim().is_empty());
                // An entry naming both halves only counts when both parse;
                // never degrade it to an address-only or MAC-only match.
                if has_address && has_mac {
                    if let (Some(ip), Some(mac)) = (address, mac) {
                        let pair = (ip, mac);
                        match bind_type {
                            "bypassed" if !auth_pairs.contains(&pair) => auth_pairs.push(pair),
                            "blocked" if !blocked_pairs.contains(&pair) => blocked_pairs.push(pair),
                            _ => {}
                        }
                    }
                } else if let Some(clean) = address {
                    match bind_type {
                        "bypassed" => {
                            if !auth_ips.contains(&clean) {
                                auth_ips.push(clean);
                            }
                        }
                        "blocked" if !blocked_ips.contains(&clean) => {
                            blocked_ips.push(clean);
                        }
                        _ => {}
                    }
                } else if let Some(mac) = mac {
                    // [F-24] Support MAC-only ip-binding entries (`bypassed` / `blocked`)
                    match bind_type {
                        "bypassed" => {
                            if !auth_macs.contains(&mac) {
                                auth_macs.push(mac);
                            }
                        }
                        "blocked" if !blocked_macs.contains(&mac) => {
                            blocked_macs.push(mac);
                        }
                        _ => {}
                    }
                }
            }
        }

        out.push_str("table inet openros_hotspot {\n");
        out.push_str(
            "  set hs_authorized {\n    type ipv4_addr\n    flags interval\n    auto-merge\n",
        );
        if !auth_ips.is_empty() {
            out.push_str(&format!("    elements = {{ {} }}\n", auth_ips.join(", ")));
        }
        out.push_str("  }\n");
        out.push_str(
            "  set hs_blocked {\n    type ipv4_addr\n    flags interval\n    auto-merge\n",
        );
        if !blocked_ips.is_empty() {
            out.push_str(&format!(
                "    elements = {{ {} }}\n",
                blocked_ips.join(", ")
            ));
        }
        out.push_str("  }\n");

        // NAT prerouting: redirect unauthorized guest HTTP traffic to router captive portal (:80)
        out.push_str("  chain hs_prerouting {\n");
        out.push_str("    type nat hook prerouting priority -105; policy accept;\n");
        for (iface, hotspot_addr) in &active_hs_ifaces {
            if validate_iface_name(iface).is_err() {
                continue;
            }
            out.push_str(&format!(
                "    iifname \"{iface}\" ip saddr @hs_authorized return\n"
            ));
            out.push_str(&format!(
                "    iifname \"{iface}\" ip saddr @hs_blocked return\n"
            ));
            for mac in &auth_macs {
                out.push_str(&format!(
                    "    iifname \"{iface}\" ether saddr {mac} return\n"
                ));
            }
            for mac in &blocked_macs {
                out.push_str(&format!(
                    "    iifname \"{iface}\" ether saddr {mac} return\n"
                ));
            }
            for (ip, mac) in auth_pairs.iter().chain(blocked_pairs.iter()) {
                out.push_str(&format!(
                    "    iifname \"{iface}\" ether saddr {mac} ip saddr {ip} return\n"
                ));
            }
            // Allow walled-garden IP accept destinations without redirecting ([C-10] honors protocol & dst-port/src-port)
            if let Some(wg_rows) = state.generic_tables.get("ip/hotspot/walled-garden/ip") {
                for r in wg_rows {
                    if r.get("disabled").map(String::as_str) == Some("yes")
                        || r.get("action").map(String::as_str).unwrap_or("accept") != "accept"
                    {
                        continue;
                    }
                    let mut terms = vec![
                        format!("iifname \"{iface}\""),
                        "meta nfproto ipv4".to_string(),
                    ];
                    if let Some(src) = r.get("src-address")
                        && let Ok(clean) = validate_ipv4_or_cidr_or_range(src)
                    {
                        terms.push(format!("ip saddr {clean}"));
                    }
                    if let Some(dst) = r.get("dst-address")
                        && let Ok(clean) = validate_ipv4_or_cidr_or_range(dst)
                    {
                        terms.push(format!("ip daddr {clean}"));
                    }
                    let mut pp: Option<&'static str> = None;
                    if let Some(proto_raw) = r.get("protocol").filter(|s| !s.trim().is_empty())
                        && let Ok((neg, nft_p, port_p)) = resolve_protocol(proto_raw)
                    {
                        pp = if neg { None } else { port_p };
                        terms.push(format!(
                            "meta l4proto {}{nft_p}",
                            if neg { "!= " } else { "" }
                        ));
                    }
                    if let Some(dp) = r.get("dst-port").filter(|s| !s.trim().is_empty())
                        && let Ok((neg, pe)) = format_ports(dp)
                    {
                        let p = pp.unwrap_or("th");
                        terms.push(format!("{p} dport {}{pe}", if neg { "!= " } else { "" }));
                    }
                    if let Some(sp) = r.get("src-port").filter(|s| !s.trim().is_empty())
                        && let Ok((neg, pe)) = format_ports(sp)
                    {
                        let p = pp.unwrap_or("th");
                        terms.push(format!("{p} sport {}{pe}", if neg { "!= " } else { "" }));
                    }
                    // OR-26: Require at least one real destination/protocol/port matcher beyond
                    // the 2 baseline terms (`iifname`, `meta nfproto ipv4`) so `dst-host`-only
                    // entries never degrade into a wildcard internet bypass.
                    if terms.len() > 2 {
                        terms.push("return".into());
                        out.push_str(&format!("    {}\n", terms.join(" ")));
                    }
                }
            }
            // Redirect guest HTTP to the portal, except traffic already addressed
            // to the hotspot server itself (no `fib` expression: see note above).
            match hotspot_addr {
                Some(addr) => out.push_str(&format!(
                    "    iifname \"{iface}\" meta nfproto ipv4 ip daddr != {addr} tcp dport 80 redirect to :80\n"
                )),
                None => out.push_str(&format!(
                    "    iifname \"{iface}\" meta nfproto ipv4 tcp dport 80 redirect to :80\n"
                )),
            }
        }
        out.push_str("  }\n");

        // Forward filter: permit authorized, DNS, DHCP, and walled-garden IPs; block unauthorized guests
        out.push_str("  chain hs_forward {\n");
        out.push_str("    type filter hook forward priority -5; policy accept;\n");
        for (iface, _) in &active_hs_ifaces {
            if validate_iface_name(iface).is_err() {
                continue;
            }
            out.push_str(&format!(
                "    iifname \"{iface}\" ip saddr @hs_blocked counter drop\n"
            ));
            for mac in &blocked_macs {
                out.push_str(&format!(
                    "    iifname \"{iface}\" ether saddr {mac} counter drop\n"
                ));
            }
            for (ip, mac) in &blocked_pairs {
                out.push_str(&format!(
                    "    iifname \"{iface}\" ether saddr {mac} ip saddr {ip} counter drop\n"
                ));
            }
            out.push_str(&format!(
                "    iifname \"{iface}\" ct state established,related accept\n"
            ));
            out.push_str(&format!(
                "    iifname \"{iface}\" meta nfproto ipv4 udp dport {{ 53, 67 }} accept\n"
            ));
            out.push_str(&format!(
                "    iifname \"{iface}\" meta nfproto ipv4 tcp dport 53 accept\n"
            ));
            if let Some(wg_rows) = state.generic_tables.get("ip/hotspot/walled-garden/ip") {
                for r in wg_rows {
                    if r.get("disabled").map(String::as_str) == Some("yes") {
                        continue;
                    }
                    let act = match r.get("action").map(String::as_str).unwrap_or("accept") {
                        "drop" => "drop",
                        "reject" => "reject",
                        _ => "accept",
                    };
                    let mut terms = vec![
                        format!("iifname \"{iface}\""),
                        "meta nfproto ipv4".to_string(),
                    ];
                    if let Some(src) = r.get("src-address")
                        && let Ok(clean) = validate_ipv4_or_cidr_or_range(src)
                    {
                        terms.push(format!("ip saddr {clean}"));
                    }
                    if let Some(dst) = r.get("dst-address")
                        && let Ok(clean) = validate_ipv4_or_cidr_or_range(dst)
                    {
                        terms.push(format!("ip daddr {clean}"));
                    }
                    // [C-10] Honor protocol, dst-port, and src-port on Walled Garden IP rules
                    let mut pp: Option<&'static str> = None;
                    if let Some(proto_raw) = r.get("protocol").filter(|s| !s.trim().is_empty())
                        && let Ok((neg, nft_p, port_p)) = resolve_protocol(proto_raw)
                    {
                        pp = if neg { None } else { port_p };
                        terms.push(format!(
                            "meta l4proto {}{nft_p}",
                            if neg { "!= " } else { "" }
                        ));
                    }
                    if let Some(dp) = r.get("dst-port").filter(|s| !s.trim().is_empty())
                        && let Ok((neg, pe)) = format_ports(dp)
                    {
                        let p = pp.unwrap_or("th");
                        terms.push(format!("{p} dport {}{pe}", if neg { "!= " } else { "" }));
                    }
                    if let Some(sp) = r.get("src-port").filter(|s| !s.trim().is_empty())
                        && let Ok((neg, pe)) = format_ports(sp)
                    {
                        let p = pp.unwrap_or("th");
                        terms.push(format!("{p} sport {}{pe}", if neg { "!= " } else { "" }));
                    }
                    // OR-26: Require at least one real matcher beyond (`iifname`, `meta nfproto ipv4`).
                    if terms.len() > 2 {
                        terms.push(act.into());
                        out.push_str(&format!("    {}\n", terms.join(" ")));
                    }
                }
            }
            out.push_str(&format!(
                "    iifname \"{iface}\" ip saddr @hs_authorized accept\n"
            ));
            for mac in &auth_macs {
                out.push_str(&format!(
                    "    iifname \"{iface}\" ether saddr {mac} accept\n"
                ));
            }
            for (ip, mac) in &auth_pairs {
                out.push_str(&format!(
                    "    iifname \"{iface}\" ether saddr {mac} ip saddr {ip} accept\n"
                ));
            }
            // Block unauthorized IPv4 AND IPv6 guest forwarding (OR-41).
            out.push_str(&format!(
                "    iifname \"{iface}\" meta nfproto ipv4 counter drop\n"
            ));
            out.push_str(&format!(
                "    iifname \"{iface}\" meta nfproto ipv6 counter drop\n"
            ));
        }
        out.push_str("  }\n");
        out.push_str("}\n");
    }

    Ok((out, warnings))
}

/// Parse `nft -j list ruleset` JSON output into `rule_id -> (packets, bytes)`.
pub fn parse_nft_counters_json(raw_json: &str) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return out;
    };
    let Some(items) = root.get("nftables").and_then(|v| v.as_array()) else {
        return out;
    };
    for item in items {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        let table = rule.get("table").and_then(|v| v.as_str()).unwrap_or("");
        if table != "openros" && table != "openros_nat" && table != "openros_v6" {
            continue;
        }
        let Some(comment) = rule.get("comment").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(exprs) = rule.get("expr").and_then(|v| v.as_array()) else {
            continue;
        };
        for expr in exprs {
            if let Some(cnt) = expr.get("counter") {
                let packets = cnt.get("packets").and_then(|v| v.as_u64()).unwrap_or(0);
                let bytes = cnt.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                out.insert(comment.to_string(), (packets, bytes));
            }
        }
    }
    out
}

/// Query live per-rule packet & byte counters from kernel `nftables` (`nft -j list ruleset`).
pub fn read_nft_rule_counters() -> BTreeMap<String, (u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = std::process::Command::new("nft")
            .args(["-j", "list", "ruleset"])
            .output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            return parse_nft_counters_json(&text);
        }
    }
    BTreeMap::new()
}

/// Atomically apply the rendered `nftables` script via `nft -f -` on Linux.
/// Returns the applied script on success.
pub fn apply_nftables(state: &StateSnapshot) -> Result<String, String> {
    let script = render_nftables(state)?;
    run_nft_script(&script)?;
    let _ = std::fs::remove_file(FAILURE_PATH);
    Ok(script)
}

/// Why the configured ruleset is not in force, written by [`apply_nftables_resilient`] so that
/// other processes (`boot-init` runs on its own) can show it.
const FAILURE_PATH: &str = "/run/openros-firewall-failure";

/// The last firewall failure that no later apply has cleared.
pub fn failure_status() -> Option<String> {
    std::fs::read_to_string(FAILURE_PATH).ok()
}

fn describe_failure(
    result: &Result<(String, Vec<String>), String>,
    loaded: bool,
) -> Option<String> {
    let first = |text: &str| text.lines().next().unwrap_or_default().to_string();
    if !loaded {
        return Some("no ruleset is loaded, packet forwarding is not switched on".into());
    }
    match result {
        Err(err) => Some(format!(
            "ruleset rejected, emergency or previous rules stay in force: {}",
            first(err)
        )),
        Ok((_, warnings)) => warnings
            .iter()
            .find(|w| w.starts_with("primary firewall apply failed"))
            .map(|w| format!("last accepted ruleset restored: {}", first(w))),
    }
}

const LAST_GOOD_NFT_PATH: &str = "/run/openros-nft-last-good.nft";

/// Minimal fail-closed emergency ruleset applied only if both current and last-good rulesets fail (OR-19).
pub fn emergency_fail_closed_ruleset() -> &'static str {
    "table inet openros\ndelete table inet openros\ntable inet openros {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    iifname \"lo\" accept\n    ct state established,related accept\n  }\n  chain forward {\n    type filter hook forward priority 0; policy drop;\n    ct state established,related accept\n  }\n}\n"
}

/// Atomically apply the `nftables` script resiliently, skipping invalid individual rules
/// instead of leaving the router with no firewall. Falls back to last-known-good or an
/// emergency fail-closed ruleset if the script cannot be rendered or `nft` rejects it (OR-19).
pub fn apply_nftables_resilient(state: &StateSnapshot) -> Result<(String, Vec<String>), String> {
    let result = apply_with_fallback(
        state,
        LAST_GOOD_NFT_PATH,
        closed_while_repairing(run_nft_script, firewall_is_loaded),
    );
    match describe_failure(&result, firewall_is_loaded()) {
        Some(why) => {
            let _ = std::fs::write(FAILURE_PATH, why);
        }
        None => {
            let _ = std::fs::remove_file(FAILURE_PATH);
        }
    }
    result
}

/// Repairing a rejected script takes several runs of `nft`. If there is no firewall in the
/// kernel yet (boot), load the emergency ruleset at the first rejection so that the router is
/// not open in the meantime. A firewall that is already loaded stays as it is.
fn closed_while_repairing(
    run: impl Fn(&str) -> Result<(), String>,
    loaded: impl Fn() -> bool,
) -> impl Fn(&str) -> Result<(), String> {
    let first_rejection = std::cell::Cell::new(true);
    move |script| {
        let result = run(script);
        if result.is_err() && first_rejection.replace(false) && !loaded() {
            let _ = run(emergency_fail_closed_ruleset());
        }
        result
    }
}

/// `true` when our filter table is in the kernel.
pub fn firewall_is_loaded() -> bool {
    std::process::Command::new("nft")
        .args(["list", "table", "inet", "openros"])
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Like [`apply_nftables_resilient`], but leaves the loaded ruleset alone when it fails.
pub fn apply_nftables_skipping_invalid(
    state: &StateSnapshot,
) -> Result<(String, Vec<String>), String> {
    apply_skipping_invalid(state, LAST_GOOD_NFT_PATH, run_nft_script)
}

fn apply_skipping_invalid(
    state: &StateSnapshot,
    last_good_path: &str,
    run: impl Fn(&str) -> Result<(), String>,
) -> Result<(String, Vec<String>), String> {
    let (mut script, mut warnings) = render_nftables_resilient(state)?;
    let mut repairs = 0;
    while let Err(err) = run(&script) {
        repairs += 1;
        if repairs > MAX_NFT_REPAIRS || !repair_rejected_rules(&mut script, &err, &mut warnings) {
            return Err(err);
        }
    }
    let _ = std::fs::write(last_good_path, &script);
    Ok((script, warnings))
}

/// How often a script that `nft` rejects is repaired before giving up on it.
const MAX_NFT_REPAIRS: usize = 64;

/// Rewrite the first rule line that `nft` named in `err`. A rule that only accepts, logs or
/// translates a packet is left out. A rule that can stop a packet, directly or through a mark
/// or an address list that later rules match, is never just left out: its chain is closed at
/// that position instead. Returns false when nothing could be repaired.
///
/// Only the first error is used: after one rejected rule `nft` can also name valid ones.
fn repair_rejected_rules(script: &mut String, err: &str, warnings: &mut Vec<String>) -> bool {
    // A first error without a line number is not a rule: do not move on to the next one.
    let Some(rejected) = err.lines().find(|l| l.contains(": Error:")).and_then(|l| {
        l.trim_start_matches("nft validation failed: ")
            .trim_start_matches("nft apply failed: ")
            .strip_prefix("/dev/stdin:")?
            .split(':')
            .next()?
            .parse::<usize>()
            .ok()
    }) else {
        return false;
    };
    let mut chain = String::new();
    let mut repaired = false;
    let mut out = String::with_capacity(script.len());
    for (index, line) in script.lines().enumerate() {
        if let Some(name) = line.trim().strip_prefix("chain ") {
            chain = name.trim_end_matches([' ', '{']).to_string();
        }
        let replacement = if rejected == index + 1 {
            replace_rule(line.trim(), &chain, warnings)
        } else {
            None
        };
        match replacement {
            Some(new) => {
                repaired = true;
                out.push_str("    ");
                out.push_str(&new);
            }
            None => out.push_str(line),
        }
        out.push('\n');
    }
    *script = out;
    repaired
}

/// The replacement for one rejected rule line, or `None` if the line is not a rule or there
/// is nothing stricter left to try.
fn replace_rule(rule: &str, chain: &str, warnings: &mut Vec<String>) -> Option<String> {
    // Quoted text (interface names, log prefixes, comments) is not part of the verdict.
    let words: Vec<&str> = rule
        .split('"')
        .step_by(2)
        .flat_map(str::split_whitespace)
        .collect();
    if !words.contains(&"counter") {
        return None;
    }
    let (body, comment) = match rule.rfind(" comment \"") {
        Some(at) => rule.split_at(at),
        None => (rule, ""),
    };
    let what = format!("nft rejected a rule in chain {chain}{comment}");
    let verdict = ["drop", "reject", "jump", "goto", "return"]
        .iter()
        .any(|verdict| words.contains(verdict));
    // Later rules may stop packets by a mark or a list that this rule sets. The upload counting
    // marks of simple queues are our own, and no rule depends on them to stop anything.
    let feeds_other_rules = !comment.starts_with(" comment \"sq-up-")
        && words
            .windows(2)
            .any(|w| w == ["mark", "set"] || (w[0] == "add" && w[1].starts_with('@')));
    if !verdict && !feeds_other_rules {
        let nat = if chain.contains("nat") {
            ", so its traffic is no longer translated or exempted"
        } else {
            ""
        };
        warnings.push(format!("{what}: it was left out{nat}"));
        return Some("# rule rejected by nft".into());
    }
    if words.contains(&"reject")
        && let Some(at) = body.rfind(" reject")
    {
        warnings.push(format!("{what}: it now drops instead of rejecting"));
        return Some(format!("{} drop{comment}", &body[..at]));
    }
    let family = if body.starts_with("meta nfproto ipv4 ") {
        "meta nfproto ipv4 "
    } else {
        ""
    };
    // Raw chains run before connection tracking. Outside prerouting a closed raw chain would
    // cut every packet the router sends, so that is left to the fallback ruleset.
    if chain.contains("raw") && chain != "raw_prerouting" {
        return None;
    }
    // Output and postrouting have no input interface, so loopback is matched both ways.
    let loopback = "iifname != \"lo\" oifname != \"lo\" counter drop";
    let closed = format!("{family}ct state != {{ established, related }} {loopback}");
    let untracked = format!("{family}{loopback}");
    let next = if body == untracked {
        return None;
    } else if body == closed || chain == "raw_prerouting" {
        untracked
    } else {
        closed
    };
    warnings.push(format!(
        "{what}: the chain now drops traffic at this position"
    ));
    Some(format!("{next}{comment}"))
}

fn apply_with_fallback(
    state: &StateSnapshot,
    last_good_path: &str,
    run: impl Fn(&str) -> Result<(), String>,
) -> Result<(String, Vec<String>), String> {
    let err = match apply_skipping_invalid(state, last_good_path, &run) {
        Ok(applied) => return Ok(applied),
        Err(err) => err,
    };
    if let Ok(last_good) = std::fs::read_to_string(last_good_path)
        && !last_good.trim().is_empty()
        && run(&last_good).is_ok()
    {
        let warnings = vec![
            format!("primary firewall apply failed: {err}"),
            "restored last-known-good firewall ruleset".into(),
        ];
        return Ok((last_good, warnings));
    }
    let _ = run(emergency_fail_closed_ruleset());
    Err(err)
}

fn run_nft_script(script: &str) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};

        // OR-19: Pre-validate with `nft -c -f -` before mutating live kernel tables.
        let mut check_child = match Command::new("nft")
            .args(["-c", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Minimal rootfs without userspace `nft` binary: keep rules persisted & exportable.
                return Ok(());
            }
            Err(e) => return Err(format!("failed to spawn nft -c: {e}")),
        };
        if let Some(mut stdin) = check_child.stdin.take() {
            let _ = stdin.write_all(script.as_bytes());
        }
        let check_out = check_child
            .wait_with_output()
            .map_err(|e| format!("failed to wait on nft -c: {e}"))?;
        if !check_out.status.success() {
            return Err(format!(
                "nft validation failed: {}",
                String::from_utf8_lossy(&check_out.stderr).trim()
            ));
        }

        let mut child = match Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(e) => return Err(format!("failed to spawn nft: {e}")),
        };
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("failed to write nft script: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting on nft: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("nft apply failed: {}", stderr.trim()));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = script;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_wan_drop_covers_vlans_and_pppoe_clients_stacked_on_the_wan() {
        let mut snap = MockBackend::new().snapshot();
        snap.vlans.push(openros_sys::VlanRecord {
            id: "*1".into(),
            name: "wanvlan".into(),
            interface: "ether1".into(),
            vlan_id: 10,
            mtu: 1500,
            disabled: false,
            comment: String::new(),
        });
        let row = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        snap.generic_tables.insert(
            "interface/pppoe-client".into(),
            vec![
                row(&[("name", "isp"), ("interface", "wanvlan")]),
                row(&[("name", "other"), ("interface", "ether2")]),
            ],
        );
        let drop = |id: &str, comment: &str| FirewallRuleRecord {
            id: id.into(),
            table: "filter".into(),
            chain: "input".into(),
            action: "drop".into(),
            params: BTreeMap::from([("in-interface".to_string(), "ether1".to_string())]),
            disabled: false,
            comment: comment.into(),
        };
        snap.firewall_rules = vec![drop("*1", DEFAULT_WAN_DROP), drop("*2", "mine")];
        snap.generic_tables.insert(
            "ipv6/firewall/filter".into(),
            vec![row(&[
                (".id", "*1"),
                ("chain", "input"),
                ("action", "drop"),
                ("in-interface", "ether1"),
                ("comment", DEFAULT_WAN_DROP),
            ])],
        );

        let (nft, warnings) = render_nftables_resilient(&snap).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let both = r#"iifname { "ether1", "wanvlan", "isp" } counter drop"#;
        assert_eq!(nft.matches(both).count(), 2, "{nft}");
        // A rule written by the administrator matches what it says.
        assert_eq!(
            nft.matches(r#"iifname "ether1" counter drop"#).count(),
            1,
            "{nft}"
        );
    }

    #[test]
    fn firewall_failures_are_described_for_status() {
        let ok = Ok((String::new(), vec!["skipped one entry".to_string()]));
        assert_eq!(super::describe_failure(&ok, true), None);
        assert!(super::describe_failure(&ok, false).is_some());
        let restored = Ok((
            String::new(),
            vec!["primary firewall apply failed: bad".to_string()],
        ));
        assert!(super::describe_failure(&restored, true).is_some());
        let rejected = Err("nft validation failed: bad\nmore".to_string());
        let why = super::describe_failure(&rejected, true).unwrap();
        assert!(why.contains("bad") && !why.contains("more"), "{why}");
    }

    use super::*;
    use openros_sys::{MockBackend, SystemBackend};

    #[test]
    fn renders_filter_nat_conntrack_and_interface_list_include_exclude() {
        let mut backend = MockBackend::new();
        backend
            .add_interface_list("ALL_LAN".into(), "all".into(), "WAN".into(), String::new())
            .unwrap();
        backend
            .add_interface_list("WAN".into(), String::new(), String::new(), String::new())
            .unwrap();
        backend
            .add_interface_list_member("WAN".into(), "ether1".into(), String::new())
            .unwrap();
        backend
            .add_address_list("mgmt".into(), "192.168.88.0/24".into(), String::new())
            .unwrap();

        let mut p1 = BTreeMap::new();
        p1.insert(
            "connection-state".into(),
            "established,related,untracked".into(),
        );
        backend
            .add_firewall_rule(
                "filter",
                "forward".into(),
                "accept".into(),
                p1,
                String::new(),
            )
            .unwrap();

        let mut p2 = BTreeMap::new();
        p2.insert("in-interface-list".into(), "WAN".into());
        p2.insert("src-address-list".into(), "!mgmt".into());
        backend
            .add_firewall_rule("filter", "forward".into(), "drop".into(), p2, String::new())
            .unwrap();

        let mut p3 = BTreeMap::new();
        p3.insert("out-interface-list".into(), "WAN".into());
        backend
            .add_firewall_rule(
                "nat",
                "srcnat".into(),
                "masquerade".into(),
                p3,
                String::new(),
            )
            .unwrap();

        let mut p4 = BTreeMap::new();
        p4.insert("in-interface-list".into(), "ALL_LAN".into());
        p4.insert("protocol".into(), "tcp".into());
        p4.insert("dst-port".into(), "80,443".into());
        backend
            .add_firewall_rule("filter", "input".into(), "accept".into(), p4, String::new())
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(script.contains("table inet openros {"));
        assert!(script.contains("table ip openros_nat {"));
        assert!(script.contains("ct state { established, related, untracked } counter accept"));
        assert!(script.contains("iifname { \"ether1\" } ip saddr != @addr_6d676d74 counter drop"));
        assert!(script.contains("oifname { \"ether1\" } counter masquerade"));
        // ALL_LAN = all - WAN = { ether2 }
        assert!(script.contains(
            "iifname { \"ether2\" } meta l4proto tcp tcp dport { 80, 443 } counter accept"
        ));
    }

    #[test]
    fn rejects_conntrack_in_raw_and_ports_without_l4_protocol() {
        let mut backend = MockBackend::new();
        let mut raw_params = BTreeMap::new();
        raw_params.insert("connection-state".into(), "established".into());
        backend
            .add_firewall_rule(
                "raw",
                "prerouting".into(),
                "drop".into(),
                raw_params,
                String::new(),
            )
            .unwrap();
        assert!(render_nftables(&backend.snapshot()).is_err());

        let mut backend2 = MockBackend::new();
        let mut bad_port = BTreeMap::new();
        bad_port.insert("dst-port".into(), "443".into());
        backend2
            .add_firewall_rule(
                "filter",
                "input".into(),
                "accept".into(),
                bad_port,
                String::new(),
            )
            .unwrap();
        assert!(render_nftables(&backend2.snapshot()).is_err());
    }

    #[test]
    fn renders_fasttrack_flowtable_custom_jump_mangle_and_parses_counters() {
        let mut backend = MockBackend::new();
        let mut ft = BTreeMap::new();
        ft.insert("connection-state".into(), "established,related".into());
        backend
            .add_firewall_rule(
                "filter",
                "forward".into(),
                "fasttrack-connection".into(),
                ft,
                String::new(),
            )
            .unwrap();
        let mut jmp = BTreeMap::new();
        jmp.insert("jump-target".into(), "custom-in".into());
        backend
            .add_firewall_rule("filter", "input".into(), "jump".into(), jmp, String::new())
            .unwrap();
        backend
            .add_firewall_rule(
                "filter",
                "custom-in".into(),
                "accept".into(),
                BTreeMap::new(),
                String::new(),
            )
            .unwrap();
        let mut mgl = BTreeMap::new();
        mgl.insert("new-packet-mark".into(), "voip".into());
        backend
            .add_firewall_rule(
                "mangle",
                "prerouting".into(),
                "mark-packet".into(),
                mgl,
                String::new(),
            )
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(script.contains("flowtable f {"));
        assert!(script.contains("flow offload @f"));
        assert!(script.contains("jump usr_filter_"));
        assert!(script.contains("chain usr_filter_"));
        assert!(script.contains("meta mark set 0x"));

        let sample_json = r#"{"nftables":[{"rule":{"table":"openros","comment":"*1","expr":[{"counter":{"packets":42,"bytes":4096}}]}}]}"#;
        let cnt = parse_nft_counters_json(sample_json);
        assert_eq!(cnt.get("*1"), Some(&(42, 4096)));
    }

    #[test]
    fn jump_loop_between_custom_chains_is_rejected_not_rendered() {
        let mut backend = MockBackend::new();
        let jump = |target: &str| {
            let mut p = BTreeMap::new();
            p.insert("jump-target".into(), target.into());
            p
        };
        // Entry jump into the loop, then a -> b -> a, plus a self-jump in b.
        backend
            .add_firewall_rule(
                "filter",
                "input".into(),
                "jump".into(),
                jump("loop-a"),
                String::new(),
            )
            .unwrap();
        backend
            .add_firewall_rule(
                "filter",
                "loop-a".into(),
                "jump".into(),
                jump("loop-b"),
                String::new(),
            )
            .unwrap();
        backend
            .add_firewall_rule(
                "filter",
                "loop-b".into(),
                "jump".into(),
                jump("loop-a"),
                String::new(),
            )
            .unwrap();
        backend
            .add_firewall_rule(
                "filter",
                "loop-b".into(),
                "jump".into(),
                jump("loop-b"),
                String::new(),
            )
            .unwrap();
        backend
            .add_firewall_rule(
                "filter",
                "loop-a".into(),
                "accept".into(),
                BTreeMap::new(),
                String::new(),
            )
            .unwrap();

        // nftables refuses to load a ruleset whose chains jump in a loop, so
        // rendering one would take the whole firewall down at apply time.
        let err = render_nftables(&backend.snapshot()).unwrap_err();
        assert!(err.contains("loop"), "unexpected error: {err}");

        // Resilient rendering keeps the rest of the firewall enforced: the
        // cyclic jumps are skipped with warnings, entry jump and accept stay.
        let (script, warnings) = render_nftables_resilient(&backend.snapshot()).unwrap();
        assert!(warnings.iter().any(|w| w.contains("loop")), "{warnings:?}");
        assert_eq!(script.matches("jump usr_filter_").count(), 1, "{script}");
        assert!(script.contains("counter accept"), "{script}");
    }

    #[test]
    fn renders_cgnat_netmap_same_and_masquerade_port_ranges() {
        let mut backend = MockBackend::new();

        let mut nm_src = BTreeMap::new();
        nm_src.insert("src-address".into(), "10.0.0.0/24".into());
        nm_src.insert("to-addresses".into(), "198.51.100.0/24".into());
        backend
            .add_firewall_rule(
                "nat",
                "srcnat".into(),
                "netmap".into(),
                nm_src,
                String::new(),
            )
            .unwrap();

        let mut nm_dst = BTreeMap::new();
        nm_dst.insert("dst-address".into(), "198.51.100.0/24".into());
        nm_dst.insert("to-addresses".into(), "10.0.0.0/24".into());
        backend
            .add_firewall_rule(
                "nat",
                "dstnat".into(),
                "netmap".into(),
                nm_dst,
                String::new(),
            )
            .unwrap();

        let mut same = BTreeMap::new();
        same.insert("src-address".into(), "100.64.0.0/22".into());
        same.insert("to-addresses".into(), "203.0.113.1-203.0.113.14".into());
        backend
            .add_firewall_rule("nat", "srcnat".into(), "same".into(), same, String::new())
            .unwrap();

        let mut masq = BTreeMap::new();
        masq.insert("protocol".into(), "tcp".into());
        masq.insert("to-ports".into(), "10000-60000".into());
        backend
            .add_firewall_rule(
                "nat",
                "srcnat".into(),
                "masquerade".into(),
                masq,
                String::new(),
            )
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(
            script.contains("snat ip prefix to ip saddr map { 10.0.0.0/24 : 198.51.100.0/24 }")
        );
        assert!(
            script.contains("dnat ip prefix to ip daddr map { 198.51.100.0/24 : 10.0.0.0/24 }")
        );
        assert!(script.contains("snat to 203.0.113.1-203.0.113.14 persistent"));
        assert!(script.contains("masquerade to :10000-60000"));
    }
    #[test]
    fn renders_hotspot_inet_table_without_fib_expression() {
        // Regression: the hotspot table used to be rendered in the `ip` family
        // with a `fib daddr type != local` redirect. The shipped kernel has no
        // CONFIG_NFT_FIB_IPV4, so nft rejected the whole table (ENOENT) and
        // hotspot enforcement silently never applied; `ether saddr` MAC-binding
        // rules are likewise invalid in the `ip` family.
        let backend = MockBackend::new();
        let mut snap = backend.snapshot();

        let mut server = BTreeMap::new();
        server.insert("name".into(), "hotspot1".into());
        server.insert("interface".into(), "ether2".into());
        server.insert("profile".into(), "hsprof1".into());
        server.insert("disabled".into(), "no".into());
        snap.generic_tables
            .insert("ip/hotspot".into(), vec![server]);

        let mut profile = BTreeMap::new();
        profile.insert("name".into(), "hsprof1".into());
        profile.insert("hotspot-address".into(), "192.168.88.1".into());
        snap.generic_tables
            .insert("ip/hotspot/profile".into(), vec![profile]);

        let mut binding = BTreeMap::new();
        binding.insert("mac-address".into(), "AA:BB:CC:DD:EE:FF".into());
        binding.insert("type".into(), "bypassed".into());
        binding.insert("disabled".into(), "no".into());
        snap.generic_tables
            .insert("ip/hotspot/ip-binding".into(), vec![binding]);

        let script = render_nftables(&snap).unwrap();
        assert!(script.contains("table inet openros_hotspot {"));
        assert!(!script.contains("fib daddr"));
        assert!(script.contains(
            "iifname \"ether2\" meta nfproto ipv4 ip daddr != 192.168.88.1 tcp dport 80 redirect to :80"
        ));
        assert!(script.contains("ether saddr aa:bb:cc:dd:ee:ff return"));
        assert!(script.contains("ether saddr aa:bb:cc:dd:ee:ff accept"));
        assert!(script.contains("iifname \"ether2\" meta nfproto ipv4 counter drop"));
    }

    #[test]
    fn ip_binding_with_address_and_mac_requires_both_to_match() {
        // RouterOS: an ip-binding entry with both address and mac-address
        // matches only that pair. Rendering the address alone would let any
        // device that takes the IP bypass (or be blocked) regardless of MAC.
        let backend = MockBackend::new();
        let mut snap = backend.snapshot();

        let mut server = BTreeMap::new();
        server.insert("name".into(), "hotspot1".into());
        server.insert("interface".into(), "ether2".into());
        server.insert("profile".into(), "hsprof1".into());
        server.insert("disabled".into(), "no".into());
        snap.generic_tables
            .insert("ip/hotspot".into(), vec![server]);

        let mut profile = BTreeMap::new();
        profile.insert("name".into(), "hsprof1".into());
        profile.insert("hotspot-address".into(), "192.168.88.1".into());
        snap.generic_tables
            .insert("ip/hotspot/profile".into(), vec![profile]);

        let mut bypass = BTreeMap::new();
        bypass.insert("address".into(), "192.168.88.10".into());
        bypass.insert("mac-address".into(), "AA:BB:CC:DD:EE:FF".into());
        bypass.insert("type".into(), "bypassed".into());
        bypass.insert("disabled".into(), "no".into());
        let mut blocked = BTreeMap::new();
        blocked.insert("address".into(), "192.168.88.11".into());
        blocked.insert("mac-address".into(), "11:22:33:44:55:66".into());
        blocked.insert("type".into(), "blocked".into());
        blocked.insert("disabled".into(), "no".into());
        snap.generic_tables
            .insert("ip/hotspot/ip-binding".into(), vec![bypass, blocked]);

        let script = render_nftables(&snap).unwrap();
        assert!(
            script.contains(
                "iifname \"ether2\" ether saddr aa:bb:cc:dd:ee:ff ip saddr 192.168.88.10 return"
            ),
            "{script}"
        );
        assert!(
            script.contains(
                "iifname \"ether2\" ether saddr aa:bb:cc:dd:ee:ff ip saddr 192.168.88.10 accept"
            ),
            "{script}"
        );
        assert!(
            script.contains(
                "iifname \"ether2\" ether saddr 11:22:33:44:55:66 ip saddr 192.168.88.11 return"
            ),
            "{script}"
        );
        assert!(
            script.contains(
                "iifname \"ether2\" ether saddr 11:22:33:44:55:66 ip saddr 192.168.88.11 counter drop"
            ),
            "{script}"
        );
        // Neither half may match on its own.
        assert!(!script.contains("elements = { 192.168.88.10"), "{script}");
        assert!(!script.contains("elements = { 192.168.88.11"), "{script}");
        assert!(
            !script.contains("ether saddr aa:bb:cc:dd:ee:ff return"),
            "{script}"
        );
        assert!(
            !script.contains("ether saddr 11:22:33:44:55:66 counter drop"),
            "{script}"
        );
    }

    #[test]
    fn hotspot_profile_address_list_contains_only_active_client_ips() {
        // Issue #175: RouterOS adds the client IP to the address list named
        // in the HotSpot user profile on login and removes it on logout.
        let backend = MockBackend::new();
        let mut snap = backend.snapshot();
        let row = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        snap.generic_tables.insert(
            "ip/hotspot/user".into(),
            vec![
                row(&[("name", "staff1"), ("profile", "staff")]),
                row(&[("name", "guest1"), ("profile", "guest")]),
            ],
        );
        snap.generic_tables.insert(
            "ip/hotspot/user/profile".into(),
            vec![
                row(&[("name", "staff"), ("address-list", "staff")]),
                row(&[("name", "guest"), ("address-list", "guest")]),
            ],
        );
        snap.generic_tables.insert(
            "ip/hotspot/active".into(),
            vec![row(&[("user", "staff1"), ("address", "10.5.50.10")])],
        );
        let staff_set = address_list_set_name("staff").unwrap();
        let script = render_nftables(&snap).unwrap();
        assert!(script.contains(&format!("set {staff_set} {{")), "{script}");
        assert!(
            script.contains("elements = { 10.5.50.10 }"),
            "active staff IP must be in the staff address-list set: {script}"
        );
        // Logged-out guest must not appear anywhere as a set element.
        snap.generic_tables
            .insert("ip/hotspot/active".into(), vec![]);
        let script = render_nftables(&snap).unwrap();
        assert!(
            !script.contains("10.5.50.10"),
            "IP must leave the list after logout: {script}"
        );
    }

    #[test]
    fn resilient_render_skips_invalid_rules_and_keeps_valid_ruleset() {
        let mut backend = MockBackend::new();
        // Rule 1: legacy invalid param (e.g. place-before=2 from older release)
        let mut bad = BTreeMap::new();
        bad.insert("place-before".into(), "2".into());
        bad.insert("protocol".into(), "icmp".into());
        backend
            .add_firewall_rule(
                "filter",
                "input".into(),
                "accept".into(),
                bad,
                String::new(),
            )
            .unwrap();
        // Rule 2: valid drop rule that must still be applied
        let mut good = BTreeMap::new();
        good.insert("in-interface".into(), "ether1".into());
        backend
            .add_firewall_rule("filter", "input".into(), "drop".into(), good, String::new())
            .unwrap();

        // Strict render still rejects the invalid rule
        assert!(render_nftables(&backend.snapshot()).is_err());

        // Resilient render skips only the invalid rule, emits a warning, and keeps the drop rule
        let (script, warnings) = render_nftables_resilient(&backend.snapshot()).unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("place-before"), "{}", warnings[0]);
        assert!(script.contains("iifname \"ether1\" counter drop"));

        // Also covers IPv6 invalid rule skipping
        let mut snap = backend.snapshot();
        let mut v6_bad = BTreeMap::new();
        v6_bad.insert(".id".into(), "*1".into());
        v6_bad.insert("chain".into(), "input".into());
        v6_bad.insert("action".into(), "accept".into());
        v6_bad.insert("bogus-key".into(), "x".into());
        let mut v6_good = BTreeMap::new();
        v6_good.insert(".id".into(), "*2".into());
        v6_good.insert("chain".into(), "input".into());
        v6_good.insert("action".into(), "drop".into());
        v6_good.insert("in-interface".into(), "ether1".into());
        snap.generic_tables
            .insert("ipv6/firewall/filter".into(), vec![v6_bad, v6_good]);
        let (script2, warnings2) = render_nftables_resilient(&snap).unwrap();
        assert_eq!(warnings2.len(), 2);
        assert!(warnings2[1].contains("bogus-key"), "{}", warnings2[1]);
        assert!(script2.contains("table ip6 openros_v6 {"));
        assert!(script2.contains("iifname \"ether1\" counter drop"));
    }

    fn clock_state(tz: &str) -> StateSnapshot {
        let mut backend = MockBackend::new();
        let mut row = BTreeMap::new();
        row.insert("time-zone-name".into(), tz.into());
        backend.add_generic("system/clock", row).unwrap();
        backend.snapshot()
    }

    #[test]
    fn time_window_compiles_with_router_clock_offset() {
        let state = clock_state("Asia/Jakarta");
        let out = compile_time_match("7h40m-23h,sun,mon,tue,wed,thu,fri,sat", &state).unwrap();
        assert!(out.starts_with("meta hour \"00:40\"-16:00"), "{out}");
        assert!(
            !out.contains("meta day"),
            "all 7 days must not filter: {out}"
        );

        let out = compile_time_match("8h-17h,mon-fri", &state).unwrap();
        assert!(out.contains("meta hour \"01:00\"-10:00"), "{out}");
        assert!(
            out.contains(
                "meta day { \"Monday\", \"Tuesday\", \"Wednesday\", \"Thursday\", \"Friday\" }"
            ),
            "{out}"
        );

        let out = compile_time_match("08:30:00-20:00:00,mon", &state).unwrap();
        assert!(out.contains("meta hour \"01:30\"-13:00"), "{out}");
        assert!(out.contains("\"Monday\""), "{out}");

        assert_eq!(compile_time_match("0h-24h", &state).unwrap(), "");
        assert!(compile_time_match("22h-2h", &state).is_err());
        assert!(compile_time_match("8h-17h,mon-sun", &state).is_ok());
    }

    #[test]
    fn dst_nat_with_only_to_ports_redirects_locally() {
        let backend = MockBackend::new();
        let mut rule = FirewallRuleRecord {
            id: "*1".into(),
            table: "nat".into(),
            chain: "dstnat".into(),
            action: "dst-nat".into(),
            params: BTreeMap::new(),
            disabled: false,
            comment: String::new(),
        };
        rule.params.insert("protocol".into(), "tcp".into());
        rule.params.insert("dst-port".into(), "8080".into());
        rule.params.insert("to-ports".into(), "8080".into());
        let mut state = backend.snapshot();
        state.firewall_rules.push(rule);
        let out = render_nftables(&state).unwrap();
        assert!(out.contains("redirect to :8080"), "{out}");
    }

    #[test]
    fn add_src_to_address_list_renders_dynamic_set() {
        let backend = MockBackend::new();
        let mut rule = FirewallRuleRecord {
            id: "*1".into(),
            table: "filter".into(),
            chain: "input".into(),
            action: "add-src-to-address-list".into(),
            params: BTreeMap::new(),
            disabled: false,
            comment: String::new(),
        };
        rule.params.insert("address-list".into(), "Kantor".into());
        rule.params
            .insert("address-list-timeout".into(), "1d".into());
        rule.params.insert("protocol".into(), "tcp".into());
        rule.params.insert("dst-port".into(), "8443".into());
        let mut state = backend.snapshot();
        state.firewall_rules.push(rule);
        let out = render_nftables(&state).unwrap();
        assert!(out.contains("flags dynamic,timeout"), "{out}");
        assert!(out.contains("timeout 1d"), "{out}");
        assert!(out.contains("add @addr_"), "{out}");
    }

    #[test]
    fn add_dst_to_address_list_renders_dynamic_set() {
        let backend = MockBackend::new();
        let mut rule = FirewallRuleRecord {
            id: "*1".into(),
            table: "filter".into(),
            chain: "forward".into(),
            action: "add-dst-to-address-list".into(),
            params: BTreeMap::new(),
            disabled: false,
            comment: String::new(),
        };
        rule.params.insert("address-list".into(), "Kantor".into());
        rule.params
            .insert("address-list-timeout".into(), "1d".into());
        rule.params.insert("protocol".into(), "tcp".into());
        rule.params.insert("dst-port".into(), "8443".into());
        let mut state = backend.snapshot();
        state.firewall_rules.push(rule);
        let out = render_nftables(&state).unwrap();
        assert!(out.contains("flags dynamic,timeout"), "{out}");
        assert!(out.contains("timeout 1d"), "{out}");
        assert!(out.contains("{ ip daddr }"), "{out}");
    }

    #[test]
    fn add_dst_to_address_list_without_timeout_uses_default() {
        let backend = MockBackend::new();
        let mut rule = FirewallRuleRecord {
            id: "*1".into(),
            table: "filter".into(),
            chain: "forward".into(),
            action: "add-dst-to-address-list".into(),
            params: BTreeMap::new(),
            disabled: false,
            comment: String::new(),
        };
        rule.params.insert("address-list".into(), "Kantor".into());
        let mut state = backend.snapshot();
        state.firewall_rules.push(rule);
        let out = render_nftables(&state).unwrap();
        assert!(out.contains("timeout 30m"), "{out}");
        assert!(out.contains("{ ip daddr }"), "{out}");
    }

    #[test]
    fn nat_address_list_matched_by_rule_is_mirrored_to_nat_table() {
        let backend = MockBackend::new();
        let mut state = backend.snapshot();
        state.address_lists.push(openros_sys::AddressListRecord {
            id: "*1".into(),
            list: "Kantor".into(),
            address: "203.0.113.0/24".into(),
            disabled: false,
            comment: String::new(),
            created_at: 0,
        });
        let mut rule = FirewallRuleRecord {
            id: "*2".into(),
            table: "nat".into(),
            chain: "dstnat".into(),
            action: "dst-nat".into(),
            params: BTreeMap::new(),
            disabled: false,
            comment: String::new(),
        };
        rule.params.insert("protocol".into(), "tcp".into());
        rule.params.insert("dst-port".into(), "8443".into());
        rule.params
            .insert("src-address-list".into(), "Kantor".into());
        rule.params
            .insert("to-addresses".into(), "192.168.100.12".into());
        rule.params.insert("to-ports".into(), "3389".into());
        state.firewall_rules.push(rule);
        let out = render_nftables(&state).unwrap();
        let nat_table = out.split("table ip openros_nat {").nth(1).unwrap();
        assert!(
            nat_table.contains("set addr_") && nat_table.contains("203.0.113.0/24"),
            "{nat_table}"
        );
    }

    #[test]
    fn simple_queue_upload_mark_matches_tc_class_id() {
        let backend = MockBackend::new();
        let mut row = BTreeMap::new();
        row.insert("name".into(), "Home".into());
        row.insert("target".into(), "192.168.44.2/32".into());
        row.insert("max-limit".into(), "10000000/10000000".into());
        let mut state = backend.snapshot();
        state
            .generic_tables
            .entry("queue/simple".into())
            .or_default()
            .push(row);
        let out = render_nftables(&state).unwrap();
        assert!(
            out.contains(
                "ip saddr 192.168.44.2/32 counter meta mark set 0x71000011 comment \"sq-up-11\""
            ),
            "{out}"
        );
        assert!(
            out.contains("chain sq_stats")
                && out.contains("ip daddr 192.168.44.2/32 counter comment \"sq-down-10\""),
            "{out}"
        );
    }

    #[test]
    fn no_mark_matches_and_clears_zero_mark() {
        let mut backend = MockBackend::new();
        let mut ft = BTreeMap::new();
        ft.insert("connection-mark".into(), "no-mark".into());
        backend
            .add_firewall_rule(
                "filter",
                "forward".into(),
                "fasttrack-connection".into(),
                ft,
                String::new(),
            )
            .unwrap();
        let mut marked = BTreeMap::new();
        marked.insert("packet-mark".into(), "!no-mark".into());
        backend
            .add_firewall_rule(
                "filter",
                "forward".into(),
                "accept".into(),
                marked,
                String::new(),
            )
            .unwrap();
        let mut clear = BTreeMap::new();
        clear.insert("new-connection-mark".into(), "no-mark".into());
        backend
            .add_firewall_rule(
                "mangle",
                "prerouting".into(),
                "mark-connection".into(),
                clear,
                String::new(),
            )
            .unwrap();
        let mut named = BTreeMap::new();
        named.insert("new-packet-mark".into(), "voip".into());
        backend
            .add_firewall_rule(
                "mangle",
                "prerouting".into(),
                "mark-packet".into(),
                named,
                String::new(),
            )
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(script.contains("ct mark 0x00000000 counter"), "{script}");
        assert!(
            script.contains("meta mark != 0x00000000 counter"),
            "{script}"
        );
        assert!(
            script.contains("counter ct mark set 0x00000000"),
            "{script}"
        );
        assert!(
            script.contains(&format!(
                "counter meta mark set 0x{:08x}",
                mark_hash_u32("voip")
            )),
            "{script}"
        );
    }

    #[test]
    fn mangle_passthrough_no_stops_further_rules() {
        let mut backend = MockBackend::new();
        let mut stop = BTreeMap::new();
        stop.insert("new-connection-mark".into(), "voip".into());
        stop.insert("passthrough".into(), "no".into());
        backend
            .add_firewall_rule(
                "mangle",
                "prerouting".into(),
                "mark-connection".into(),
                stop,
                String::new(),
            )
            .unwrap();
        let mut pass = BTreeMap::new();
        pass.insert("new-packet-mark".into(), "bulk".into());
        pass.insert("passthrough".into(), "yes".into());
        backend
            .add_firewall_rule(
                "mangle",
                "prerouting".into(),
                "mark-packet".into(),
                pass,
                String::new(),
            )
            .unwrap();

        let script = render_nftables(&backend.snapshot()).unwrap();
        assert!(
            script.contains(&format!(
                "counter ct mark set 0x{:08x} accept",
                mark_hash_u32("voip")
            )),
            "{script}"
        );
        assert!(
            !script.contains(&format!(
                "counter meta mark set 0x{:08x} accept",
                mark_hash_u32("bulk")
            )),
            "{script}"
        );

        let mut bad = BTreeMap::new();
        bad.insert("passthrough".into(), "banana".into());
        assert!(validate_firewall_params(&bad).is_err());
    }

    #[test]
    fn mangle_passthrough_no_in_custom_chain_accepts_instead_of_returning() {
        // RouterOS `passthrough=no` ends mangle processing for the packet.
        // Rendering nftables `return` inside a jumped (custom) chain would
        // resume the caller after the jump, where later rules could re-mark
        // the packet; `accept` ends the hook, matching RouterOS.
        let mut backend = MockBackend::new();
        let mut jump = BTreeMap::new();
        jump.insert("jump-target".into(), "mark-voip".into());
        backend
            .add_firewall_rule(
                "mangle",
                "prerouting".into(),
                "jump".into(),
                jump,
                String::new(),
            )
            .unwrap();
        let mut stop = BTreeMap::new();
        stop.insert("new-connection-mark".into(), "voip".into());
        stop.insert("passthrough".into(), "no".into());
        backend
            .add_firewall_rule(
                "mangle",
                "mark-voip".into(),
                "mark-connection".into(),
                stop,
                String::new(),
            )
            .unwrap();

        let mut state = backend.snapshot();
        state.generic_tables.insert(
            "ipv6/firewall/mangle".into(),
            vec![BTreeMap::from([
                (".id".to_string(), "*9".to_string()),
                ("chain".to_string(), "forward".to_string()),
                ("action".to_string(), "log".to_string()),
                ("passthrough".to_string(), "no".to_string()),
            ])],
        );
        let script = render_nftables(&state).unwrap();
        assert!(
            script.contains(&format!(
                "counter ct mark set 0x{:08x} accept",
                mark_hash_u32("voip")
            )),
            "{script}"
        );
        assert!(
            !script.contains(&format!(
                "counter ct mark set 0x{:08x} return",
                mark_hash_u32("voip")
            )),
            "{script}"
        );
        assert!(script.contains("accept comment \"*9\""), "{script}");
        assert!(!script.contains("return comment \"*9\""), "{script}");
    }

    #[test]
    fn mangle_passthrough_no_with_jump_or_return_is_rejected() {
        // `passthrough` only applies to non-verdict mangle actions. With
        // `jump` the compiler used to append `accept` after the jump
        // verdict (`jump usr_... accept`), which nftables rejects and
        // fails the whole ruleset load; with `return` it silently
        // ignored passthrough=no and resumed the caller. Both must be
        // a clear compile error instead (resilient rendering then skips
        // just that rule and keeps the rest of the firewall enforced).
        let mut backend = MockBackend::new();
        let mut jump = BTreeMap::new();
        jump.insert("jump-target".into(), "mark-voip".into());
        jump.insert("passthrough".into(), "no".into());
        backend
            .add_firewall_rule(
                "mangle",
                "prerouting".into(),
                "jump".into(),
                jump,
                String::new(),
            )
            .unwrap();
        let err = render_nftables(&backend.snapshot()).unwrap_err();
        assert!(err.contains("passthrough=no"), "{err}");

        let mut backend = MockBackend::new();
        let mut ret = BTreeMap::new();
        ret.insert("passthrough".into(), "no".into());
        backend
            .add_firewall_rule(
                "mangle",
                "mark-voip".into(),
                "return".into(),
                ret,
                String::new(),
            )
            .unwrap();
        let err = render_nftables(&backend.snapshot()).unwrap_err();
        assert!(err.contains("passthrough=no"), "{err}");

        // IPv6 mangle jump with passthrough=no is rejected the same way.
        let mut state = MockBackend::new().snapshot();
        state.generic_tables.insert(
            "ipv6/firewall/mangle".into(),
            vec![BTreeMap::from([
                (".id".to_string(), "*1".to_string()),
                ("chain".to_string(), "prerouting".to_string()),
                ("action".to_string(), "jump".to_string()),
                ("jump-target".to_string(), "mark-voip".to_string()),
                ("passthrough".to_string(), "no".to_string()),
            ])],
        );
        let err = render_nftables(&state).unwrap_err();
        assert!(err.contains("passthrough=no"), "{err}");
    }

    #[test]
    fn rules_rejected_by_nft_are_repaired_without_opening_the_chain() {
        let mut state = MockBackend::new().snapshot();
        let rule = |id: &str, chain: &str, action: &str, source: &str| {
            BTreeMap::from([
                (".id".to_string(), id.to_string()),
                ("chain".to_string(), chain.to_string()),
                ("action".to_string(), action.to_string()),
                ("src-address".to_string(), source.to_string()),
            ])
        };
        state.generic_tables.insert(
            "ipv6/firewall/mangle".into(),
            vec![
                rule("*1", "forward", "accept", "10.0.0.1"),
                rule("*2", "forward", "drop", "10.0.0.2"),
                rule("*3", "forward", "accept", "2001:db8::1"),
                rule("*4", "postrouting", "reject", "2001:db8::2"),
            ],
        );
        // Stands in for nft: names one bad line per run.
        let run = |script: &str| match script
            .lines()
            .position(|l| (l.contains("saddr 10.") || l.contains(" reject")) && !l.contains('#'))
        {
            // Like nft, also names a valid line after the bad one.
            Some(i) => Err(format!(
                "nft apply failed: /dev/stdin:{}:5-9: Error: no\n/dev/stdin:{}:5-9: Error: no",
                i + 1,
                script.lines().position(|l| l.contains("db8::1 ")).unwrap() + 1
            )),
            None => Ok(()),
        };
        let path = std::env::temp_dir().join(format!("openros-nft-repair-{}", std::process::id()));
        let path = path.to_str().unwrap();
        let (script, warnings) = apply_with_fallback(&state, path, run).unwrap();
        let _ = std::fs::remove_file(path);

        assert!(!script.contains("10.0.0."), "{script}");
        assert!(
            script.contains(
                "ct state != { established, related } iifname != \"lo\" oifname != \"lo\" counter drop comment \"*2\""
            ),
            "{script}"
        );
        assert!(
            script.contains("saddr 2001:db8::1 counter accept"),
            "{script}"
        );
        assert!(
            script.contains("saddr 2001:db8::2 counter drop"),
            "{script}"
        );
        assert_eq!(warnings.len(), 3, "{warnings:?}");
    }

    #[test]
    fn rules_that_feed_other_rules_are_closed_and_loopback_stays() {
        let repair = |chain: &str, rule: &str| {
            replace_rule(rule, chain, &mut Vec::new()).unwrap_or_default()
        };
        let closed =
            "ct state != { established, related } iifname != \"lo\" oifname != \"lo\" counter drop";
        for rule in [
            "counter meta mark set 0x00000001 comment \"*1\"",
            "counter ct mark set 0x00000001 comment \"*1\"",
            "counter add @addr_x { ip saddr } comment \"*1\"",
        ] {
            assert_eq!(
                repair("mangle_output", rule),
                format!("{closed} comment \"*1\"")
            );
        }
        let queue = "counter meta mark set 0x71000011 comment \"sq-up-11\"";
        assert_eq!(repair("mangle_prerouting", queue), "# rule rejected by nft");
        // No closing rule for a raw chain that would cut what the router sends.
        let mut warnings = Vec::new();
        assert!(replace_rule("counter drop", "raw_output", &mut warnings).is_none());
        // A first error that names no line must not move on to a later, possibly valid rule.
        let mut script = String::from("chain input {\n    counter accept\n}\n");
        let err = "nft apply failed: Error: no\n/dev/stdin:2:5-9: Error: no";
        assert!(!repair_rejected_rules(&mut script, err, &mut warnings));
    }

    #[test]
    fn emergency_ruleset_covers_the_repair_only_without_a_firewall() {
        for loaded in [false, true] {
            let runs = std::cell::RefCell::new(Vec::new());
            let run = closed_while_repairing(
                |script: &str| {
                    runs.borrow_mut().push(script.to_string());
                    Err("no".into())
                },
                || loaded,
            );
            let _ = run("first");
            let _ = run("second");
            let emergencies = runs
                .borrow()
                .iter()
                .filter(|s| *s == emergency_fail_closed_ruleset())
                .count();
            assert_eq!(emergencies, usize::from(!loaded));
        }
    }

    #[test]
    fn unrenderable_configuration_falls_back() {
        let mut state = MockBackend::new().snapshot();
        let entry = BTreeMap::from([
            ("list".to_string(), "x".repeat(65)),
            ("address".to_string(), "2001:db8::1".to_string()),
        ]);
        state
            .generic_tables
            .insert("ipv6/firewall/address-list".into(), vec![entry]);
        assert!(render_nftables_resilient(&state).is_err());

        let path = std::env::temp_dir().join(format!("openros-nft-test-{}", std::process::id()));
        let path = path.to_str().unwrap();
        let loaded = std::cell::RefCell::new(Vec::new());
        let run = |script: &str| {
            loaded.borrow_mut().push(script.to_string());
            Ok(())
        };

        let _ = std::fs::remove_file(path);
        assert!(apply_with_fallback(&state, path, run).is_err());
        assert_eq!(*loaded.borrow(), [emergency_fail_closed_ruleset()]);

        loaded.borrow_mut().clear();
        std::fs::write(path, "saved ruleset").unwrap();
        assert!(apply_with_fallback(&state, path, run).is_ok());
        assert_eq!(*loaded.borrow(), ["saved ruleset"]);

        loaded.borrow_mut().clear();
        assert!(apply_skipping_invalid(&state, path, run).is_err());
        assert!(loaded.borrow().is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn or19_or24_or25_or26_or41_or73_fail_closed_firewall_hardening() {
        let mut backend = MockBackend::new();
        backend
            .add_firewall_rule(
                "filter",
                "input".into(),
                "drop".into(),
                BTreeMap::new(),
                "v4-only".into(),
            )
            .unwrap();
        let mut state = backend.snapshot();

        // OR-25: Empty bridge filter still emits delete table bridge openros_bridge
        // OR-73: IPv4 /ip firewall rule carries `meta nfproto ipv4`
        let base_nft = render_nftables(&state).unwrap();
        assert!(base_nft.contains("delete table bridge openros_bridge"));
        assert!(base_nft.contains("meta nfproto ipv4 counter drop"));

        // OR-19: Emergency fail-closed ruleset drops unsolicited input
        assert!(emergency_fail_closed_ruleset().contains("policy drop;"));
        // Forwarding is already enabled at boot, so it must be closed here too.
        assert!(emergency_fail_closed_ruleset().contains("hook forward priority 0; policy drop;"));

        // OR-24: Bridge filter honors src-mac-address & rejects unknown actions
        let mut br_bad = BTreeMap::new();
        br_bad.insert("chain".into(), "forward".into());
        br_bad.insert("action".into(), "bogus-action".into());
        state
            .generic_tables
            .insert("interface/bridge/filter".into(), vec![br_bad]);
        assert!(render_nftables(&state).is_err());

        let mut br_ok = BTreeMap::new();
        br_ok.insert("chain".into(), "forward".into());
        br_ok.insert("src-mac-address".into(), "aa:bb:cc:dd:ee:ff".into());
        br_ok.insert("action".into(), "drop".into());
        state
            .generic_tables
            .insert("interface/bridge/filter".into(), vec![br_ok]);
        let br_nft = render_nftables(&state).unwrap();
        assert!(br_nft.contains("ether saddr aa:bb:cc:dd:ee:ff counter drop"));

        // OR-26 & OR-41: Hotspot walled-garden `dst-host` must NOT become wildcard accept,
        // and unauthenticated IPv6 guests must be dropped.
        let mut hs = BTreeMap::new();
        hs.insert("interface".into(), "ether2".into());
        hs.insert("disabled".into(), "no".into());
        state.generic_tables.insert("ip/hotspot".into(), vec![hs]);
        let mut wg_host_only = BTreeMap::new();
        wg_host_only.insert("dst-host".into(), "example.com".into());
        wg_host_only.insert("action".into(), "accept".into());
        state
            .generic_tables
            .insert("ip/hotspot/walled-garden/ip".into(), vec![wg_host_only]);
        let hs_nft = render_nftables(&state).unwrap();
        assert!(
            !hs_nft.contains("iifname \"ether2\" meta nfproto ipv4 accept"),
            "OR-26: dst-host-only walled-garden must not open full internet:\n{hs_nft}"
        );
        assert!(
            hs_nft.contains("iifname \"ether2\" meta nfproto ipv6 counter drop"),
            "OR-41: hotspot must block unauthenticated IPv6 guests"
        );
    }

    #[test]
    fn ipv6_custom_chain_jump_and_return_render_like_routeros() {
        let backend = MockBackend::new();
        let mut state = backend.snapshot();
        let row = |id: &str, chain: &str, action: &str, extra: &[(&str, &str)]| {
            let mut r = BTreeMap::new();
            r.insert(".id".into(), id.into());
            r.insert("chain".into(), chain.into());
            r.insert("action".into(), action.into());
            for (k, v) in extra {
                r.insert((*k).into(), (*v).into());
            }
            r
        };
        state.generic_tables.insert(
            "ipv6/firewall/filter".into(),
            vec![
                row("*1", "input", "jump", &[("jump-target", "check-in")]),
                row(
                    "*2",
                    "check-in",
                    "drop",
                    &[("protocol", "tcp"), ("dst-port", "23")],
                ),
                row("*3", "check-in", "return", &[]),
                row("*4", "input", "accept", &[]),
                // A custom chain nobody jumps to must not be hooked anywhere.
                row("*5", "orphan", "drop", &[]),
                // Jump to a chain with no rules yet: empty chain, packet returns.
                row("*6", "forward", "jump", &[("jump-target", "empty")]),
            ],
        );
        let nft = render_nftables(&state).unwrap();
        let check = custom_chain_id("filter", "check-in").unwrap();
        let empty = custom_chain_id("filter", "empty").unwrap();
        let orphan = custom_chain_id("filter", "orphan").unwrap();
        assert!(nft.contains(&format!("jump {check}")), "{nft}");
        assert!(nft.contains(&format!("chain {check} {{")), "{nft}");
        assert!(nft.contains("tcp dport 23 counter drop"), "{nft}");
        assert!(nft.contains("counter return"), "{nft}");
        assert!(nft.contains(&format!("chain {empty} {{")), "{nft}");
        // Orphan chain is a plain regular chain: no hook, never entered.
        let orphan_at = nft.find(&format!("chain {orphan} {{")).unwrap();
        assert!(!nft[orphan_at..orphan_at + 80].contains("hook"), "{nft}");
    }

    #[test]
    fn ipv6_mangle_and_raw_chains_are_rendered_not_dropped() {
        let backend = MockBackend::new();
        let mut state = backend.snapshot();
        let rule = |id: &str, chain: &str| {
            let mut r = BTreeMap::new();
            r.insert(".id".into(), id.into());
            r.insert("chain".into(), chain.into());
            r.insert("action".into(), "drop".into());
            let iface_key = if matches!(chain, "output" | "postrouting") {
                "out-interface"
            } else {
                "in-interface"
            };
            r.insert(iface_key.into(), "ether1".into());
            r
        };
        state.generic_tables.insert(
            "ipv6/firewall/mangle".into(),
            vec![
                rule("*1", "forward"),
                rule("*2", "input"),
                rule("*3", "output"),
                rule("*4", "postrouting"),
            ],
        );
        state
            .generic_tables
            .insert("ipv6/firewall/raw".into(), vec![rule("*5", "output")]);
        let nft = render_nftables(&state).unwrap();
        for chain in [
            "chain mangle_forward {",
            "chain mangle_input {",
            "chain mangle_output {",
            "chain mangle_postrouting {",
            "chain raw_output {",
        ] {
            assert!(nft.contains(chain), "missing {chain}:\n{nft}");
        }
        assert_eq!(nft.matches("iifname \"ether1\" counter drop").count(), 2);
        assert_eq!(
            nft.matches("oifname \"ether1\" counter drop").count(),
            3,
            "every mangle/raw rule must render:\n{nft}"
        );

        // A custom chain renders as a regular chain, not an error.
        state
            .generic_tables
            .insert("ipv6/firewall/filter".into(), vec![rule("*6", "custom")]);
        let nft = render_nftables(&state).unwrap();
        let cid = custom_chain_id("filter", "custom").unwrap();
        assert!(nft.contains(&format!("chain {cid} {{")), "{nft}");

        // Bridge NAT rules are not rendered yet; they must not vanish either.
        let mut state2 = backend.snapshot();
        state2
            .generic_tables
            .insert("interface/bridge/nat".into(), vec![rule("*7", "srcnat")]);
        assert!(render_nftables(&state2).is_err());
    }

    #[test]
    fn ipv6_mangle_mark_actions_and_matchers_render_like_ipv4() {
        let mut state = MockBackend::new().snapshot();
        let row = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>()
        };
        state.generic_tables.insert(
            "ipv6/firewall/mangle".into(),
            vec![
                row(&[
                    (".id", "*1"),
                    ("chain", "prerouting"),
                    ("action", "mark-connection"),
                    ("connection-state", "new"),
                    ("new-connection-mark", "voip-conn"),
                ]),
                row(&[
                    (".id", "*2"),
                    ("chain", "prerouting"),
                    ("action", "mark-packet"),
                    ("connection-mark", "voip-conn"),
                    ("new-packet-mark", "voip"),
                ]),
                row(&[
                    (".id", "*3"),
                    ("chain", "prerouting"),
                    ("action", "mark-routing"),
                    ("src-address", "2001:db8::/32"),
                    ("new-routing-mark", "to-isp2"),
                ]),
                row(&[
                    (".id", "*4"),
                    ("chain", "forward"),
                    ("action", "mark-connection"),
                    ("new-connection-mark", "no-mark"),
                ]),
            ],
        );
        state.generic_tables.insert(
            "ipv6/firewall/filter".into(),
            vec![
                row(&[
                    (".id", "*5"),
                    ("chain", "forward"),
                    ("action", "accept"),
                    ("packet-mark", "voip"),
                ]),
                row(&[
                    (".id", "*6"),
                    ("chain", "forward"),
                    ("action", "drop"),
                    ("connection-mark", "no-mark"),
                ]),
            ],
        );
        let script = render_nftables(&state).unwrap();
        assert!(
            script.contains(&format!(
                "ct state new counter ct mark set 0x{:08x}",
                mark_hash_u32("voip-conn")
            )),
            "{script}"
        );
        assert!(
            script.contains(&format!(
                "ct mark 0x{:08x} counter meta mark set 0x{:08x}",
                mark_hash_u32("voip-conn"),
                mark_hash_u32("voip")
            )),
            "{script}"
        );
        assert!(
            script.contains(&format!(
                "ip6 saddr 2001:db8::/32 counter meta mark set 0x{:08x}",
                mark_hash_u32("to-isp2")
            )),
            "{script}"
        );
        assert!(
            script.contains("counter ct mark set 0x00000000"),
            "{script}"
        );
        assert!(
            script.contains(&format!(
                "meta mark 0x{:08x} counter accept",
                mark_hash_u32("voip")
            )),
            "{script}"
        );
        assert!(
            script.contains("ct mark 0x00000000 counter drop"),
            "{script}"
        );

        // A mark action without its new-*-mark, or outside mangle, is an
        // error instead of a silently unmarked packet.
        let mut missing = MockBackend::new().snapshot();
        missing.generic_tables.insert(
            "ipv6/firewall/mangle".into(),
            vec![row(&[
                (".id", "*7"),
                ("chain", "prerouting"),
                ("action", "mark-packet"),
            ])],
        );
        assert!(render_nftables(&missing).is_err());
        let mut wrong_table = MockBackend::new().snapshot();
        wrong_table.generic_tables.insert(
            "ipv6/firewall/filter".into(),
            vec![row(&[
                (".id", "*8"),
                ("chain", "forward"),
                ("action", "mark-packet"),
                ("new-packet-mark", "voip"),
            ])],
        );
        assert!(render_nftables(&wrong_table).is_err());
    }

    #[test]
    fn reject_with_renders_every_routeros_value_and_rejects_unknown() {
        let backend = MockBackend::new();
        let render = |value: Option<&str>| {
            let mut rule = FirewallRuleRecord {
                id: "*1".into(),
                table: "filter".into(),
                chain: "forward".into(),
                action: "reject".into(),
                params: BTreeMap::new(),
                disabled: false,
                comment: String::new(),
            };
            if let Some(v) = value {
                rule.params.insert("reject-with".into(), v.into());
            }
            let mut state = backend.snapshot();
            state.firewall_rules.push(rule);
            render_nftables(&state)
        };
        for (value, expected) in [
            ("tcp-reset", "reject with tcp reset"),
            (
                "icmp-network-unreachable",
                "reject with icmp type net-unreachable",
            ),
            (
                "icmp-host-unreachable",
                "reject with icmp type host-unreachable",
            ),
            (
                "icmp-protocol-unreachable",
                "reject with icmp type prot-unreachable",
            ),
            (
                "icmp-port-unreachable",
                "reject with icmp type port-unreachable",
            ),
            (
                "icmp-net-prohibited",
                "reject with icmp type net-prohibited",
            ),
            (
                "icmp-host-prohibited",
                "reject with icmp type host-prohibited",
            ),
            (
                "icmp-admin-prohibited",
                "reject with icmp type admin-prohibited",
            ),
        ] {
            let nft = render(Some(value)).unwrap();
            assert!(nft.contains(expected), "{value}:\n{nft}");
        }
        // No reject-with keeps the RouterOS default.
        let nft = render(None).unwrap();
        assert!(
            nft.contains("reject with icmp type port-unreachable"),
            "{nft}"
        );
        // An unknown value must fail loudly, not silently become port-unreachable.
        assert!(render(Some("banana")).is_err());
    }

    #[test]
    fn a_name_that_does_not_resolve_leaves_only_its_own_rule_out() {
        let mut snap = MockBackend::new().snapshot();
        let rule = |id: &str, src: &str| FirewallRuleRecord {
            id: id.into(),
            table: "filter".into(),
            chain: "input".into(),
            action: "drop".into(),
            params: BTreeMap::from([("src-address".to_string(), src.to_string())]),
            disabled: false,
            comment: String::new(),
        };
        snap.firewall_rules = vec![
            rule("*1", "192.0.2.1"),
            rule("*2", "nowhere.invalid"),
            rule("*3", "localhost"),
        ];
        let row = |id: &str, src: &str| -> BTreeMap<String, String> {
            [
                (".id", id),
                ("chain", "input"),
                ("action", "drop"),
                ("src-address", src),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
        };
        snap.generic_tables.insert(
            "ipv6/firewall/filter".into(),
            vec![row("*A", "nowhere.invalid"), row("*B", "2001:db8::1")],
        );

        // The strict form does not fail either: other changes must stay possible.
        for (nft, warnings) in [
            render_nftables_resilient(&snap).unwrap(),
            (render_nftables(&snap).unwrap(), Vec::new()),
        ] {
            let first = nft.find("ip saddr 192.0.2.1 counter drop").unwrap();
            let last = nft.find("ip saddr 127.0.0.1 counter drop").unwrap();
            assert!(first < last, "{nft}");
            assert!(nft.contains("ip6 saddr 2001:db8::1 counter drop"), "{nft}");
            assert!(!nft.contains("nowhere"), "{nft}");
            assert!(warnings.is_empty() || warnings.len() == 2, "{warnings:?}");
        }
        assert!(names::is_pending("!nowhere.invalid", false));
        assert!(names::is_pending("nowhere.invalid", true));
        assert!(!names::is_pending("localhost", false));
        assert!(!names::retry().contains(&"nowhere.invalid".to_string()));
    }

    #[test]
    fn saved_addresses_keep_a_rule_in_force_while_dns_does_not_answer() {
        let path = std::env::temp_dir().join(format!("openros-{}.names", std::process::id()));
        std::fs::write(&path, "saved.invalid 192.0.2.9 192.0.2.10\n").unwrap();
        names::use_store(path.clone());
        let mut snap = MockBackend::new().snapshot();
        snap.firewall_rules = vec![FirewallRuleRecord {
            id: "*1".into(),
            table: "filter".into(),
            chain: "input".into(),
            action: "drop".into(),
            params: BTreeMap::from([("src-address".to_string(), "!saved.invalid".to_string())]),
            disabled: false,
            comment: String::new(),
        }];
        let (nft, warnings) = render_nftables_resilient(&snap).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            nft.contains("ip saddr != { 192.0.2.10, 192.0.2.9 } counter drop")
                || nft.contains("ip saddr != { 192.0.2.9, 192.0.2.10 } counter drop"),
            "{nft}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn change_ttl_accepts_routeros_set_increment_decrement() {
        let backend = MockBackend::new();
        let render = |value: &str| {
            let mut params = BTreeMap::new();
            params.insert("new-ttl".into(), value.into());
            let rule = FirewallRuleRecord {
                id: "*1".into(),
                table: "mangle".into(),
                chain: "postrouting".into(),
                action: "change-ttl".into(),
                params,
                disabled: false,
                comment: String::new(),
            };
            let mut state = backend.snapshot();
            state.firewall_rules.push(rule);
            render_nftables(&state)
        };
        for (value, expected) in [
            ("set:64", "ip ttl set 64"),
            ("increment:1", "ip ttl set ip ttl + 1"),
            ("decrement:2", "ip ttl set ip ttl - 2"),
            ("increment", "ip ttl set ip ttl + 1"),
            ("decrement", "ip ttl set ip ttl - 1"),
            ("65", "ip ttl set 65"),
        ] {
            let nft = render(value).unwrap_or_else(|e| panic!("{value}: {e}"));
            assert!(nft.contains(expected), "{value}:\n{nft}");
        }
        for value in ["set:0", "set:256", "increment:0", "banana", "set:"] {
            assert!(render(value).is_err(), "{value} must be rejected");
        }
    }
}
