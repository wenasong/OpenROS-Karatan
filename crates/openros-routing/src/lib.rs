//! Hybrid dynamic routing orchestration for OpenROS-Rust:
//!
//! - **BIRD 3 (Stable, multithreaded)** handles **BGP**, **Routing Filters**, **RPKI**, and BGP **BFD**
//!   via `/etc/bird/bird.conf` (+ optional user `/rw/etc/bird-custom.conf`) and live `birdc` control.
//! - **FRR (`mgmtd`, `zebra`, `ospfd`, `bfdd`, `ldpd`, `vtysh`)** handles **MPLS LDP**, **OSPF**,
//!   and IGP **BFD** via a managed block inside `/etc/frr/frr.conf`.
//! - **Linux Kernel MPLS** sysctls (`net.mpls.platform_labels`, `net.mpls.conf.<iface>.input`) are
//!   synchronized automatically whenever MPLS/LDP tables are updated.
//!
//! Security & safety policy:
//! - Referencing a non-existent routing filter chain explicitly emits a deny-all filter (`reject;`)
//!   so BGP prefixes are never accidentally leaked.
//! - Custom BIRD 3 config edits are syntax-checked with `bird -p` before live `birdc configure`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub const BEGIN_MARKER: &str = "! BEGIN OpenROS managed routing\n";
pub const END_MARKER: &str = "! END OpenROS managed routing\n";

pub const BIRD_CONF_PATH: &str = "/etc/bird/bird.conf";
pub const BIRD_CUSTOM_CONF_PATH: &str = "/rw/etc/bird-custom.conf";
pub const BIRD_CTL_SOCKET: &str = "/run/bird/bird.ctl";
pub const BIRD_BIN: &str = "/usr/sbin/bird";
pub const BIRDC_BIN: &str = "/usr/sbin/birdc";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpConnection {
    pub name: String,
    pub local_as: u32,
    pub remote_as: u32,
    pub remote_address: String,
    #[serde(default)]
    pub local_address: String,
    #[serde(default)]
    pub router_id: String,
    #[serde(default)]
    pub cluster_id: String,
    #[serde(default)]
    pub input_filter: String,
    #[serde(default)]
    pub output_filter: String,
    #[serde(default)]
    pub hold_time: Option<u32>,
    #[serde(default)]
    pub multihop: bool,
    #[serde(default)]
    pub passive: bool,
    #[serde(default)]
    pub next_hop_self: bool,
    #[serde(default)]
    pub route_reflector_client: bool,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub use_bfd: bool,
    #[serde(default)]
    pub redistribute_static: bool,
    #[serde(default)]
    pub redistribute_connected: bool,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfArea {
    pub name: String,
    pub area_id: String,
    pub networks: Vec<String>,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub passive_interfaces: Vec<String>,
    #[serde(default)]
    pub redistribute_static: bool,
    #[serde(default)]
    pub router_id: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingFilterRule {
    pub chain: String,
    pub prefix: String,
    pub action: String, // "accept" | "reject" | "continue" (modify only, next rule decides)
    #[serde(default)]
    pub local_pref: Option<u32>,
    #[serde(default)]
    pub med: Option<u32>,
    #[serde(default)]
    pub as_path_prepend: Option<u8>,
    #[serde(default)]
    pub community: Option<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BfdConfig {
    pub interface: String,
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    pub multiplier: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpkiCache {
    pub address: String,
    pub port: u16,
    pub preference: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsLdpConfig {
    pub router_id: String,
    pub interfaces: Vec<String>,
    pub transport_address: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub bgp: Vec<BgpConnection>,
    #[serde(default)]
    pub ospf: Vec<OspfArea>,
    #[serde(default)]
    pub filters: Vec<RoutingFilterRule>,
    #[serde(default)]
    pub bfd: Vec<BfdConfig>,
    #[serde(default)]
    pub rpki: Vec<RpkiCache>,
    #[serde(default)]
    pub mpls_ldp: Option<MplsLdpConfig>,
}

/// Live parsed BIRD 3 BGP protocol session (from `birdc show protocols all`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BirdBgpSession {
    pub protocol: String,
    pub description: String,
    pub state: String,
    pub bgp_state: String,
    pub since: String,
    /// Unix time the session entered its current state (0 = unknown).
    #[serde(default)]
    pub since_unix: i64,
    /// Seconds the session has been established (0 when it is not, or when unknown).
    #[serde(default)]
    pub uptime_secs: u64,
    /// RouterOS-style uptime text (`1d2h3m4s`), filled by [`localize_session_times`].
    #[serde(default)]
    pub uptime: String,
    pub info: String,
    pub neighbor_address: String,
    pub neighbor_as: u32,
    pub local_as: u32,
    pub neighbor_id: String,
    pub hold_timer: String,
    pub address_family: String,
    pub imported_routes: u32,
    pub exported_routes: u32,
    pub preferred_routes: u32,
    pub input_filter: String,
    pub output_filter: String,
}

/// Live BIRD 3 daemon status summary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BirdStatus {
    pub installed: bool,
    pub running: bool,
    pub version: String,
    pub router_id: String,
    pub last_reconfiguration: String,
    pub raw_status: String,
    pub sessions: Vec<BirdBgpSession>,
}

/// Live FRR daemon status summary (MPLS LDP + OSPF + BFD).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FrrStatus {
    pub installed: bool,
    pub daemons: BTreeMap<String, bool>,
    pub ldp_neighbors: Vec<BTreeMap<String, String>>,
    pub ospf_neighbors: Vec<BTreeMap<String, String>>,
    pub mpls_forwarding: Vec<BTreeMap<String, String>>,
    pub ldp_bindings_raw: String,
}

fn validate_label(name: &str, what: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!("invalid {what} name '{name}'"));
    }
    Ok(())
}

/// Convert an OpenROS name into a valid BIRD 3 identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn bird_ident(prefix: &str, raw: &str) -> String {
    let mut s = String::from(prefix);
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    if s.len() > 60 {
        s.truncate(60);
    }
    s
}

fn escape_bird_string(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn validate_cidr(cidr: &str) -> Result<(IpAddr, u8), String> {
    let trimmed = cidr.trim();
    if let Some((ip_s, plen_s)) = trimmed.split_once('/') {
        let ip =
            IpAddr::from_str(ip_s.trim()).map_err(|_| format!("invalid prefix IP '{trimmed}'"))?;
        let plen: u8 = plen_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid prefix length '{trimmed}'"))?;
        let max = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if plen > max {
            return Err(format!("prefix length out of range '{trimmed}'"));
        }
        Ok((ip, plen))
    } else {
        let ip = IpAddr::from_str(trimmed).map_err(|_| format!("invalid prefix '{trimmed}'"))?;
        let plen = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok((ip, plen))
    }
}

fn pick_bird_router_id(cfg: &RoutingConfig) -> Result<String, String> {
    for b in &cfg.bgp {
        if !b.router_id.trim().is_empty() {
            Ipv4Addr::from_str(b.router_id.trim())
                .map_err(|_| format!("invalid BGP router-id '{}'", b.router_id))?;
            return Ok(b.router_id.trim().to_string());
        }
    }
    if let Some(ldp) = &cfg.mpls_ldp
        && !ldp.router_id.trim().is_empty()
        && Ipv4Addr::from_str(ldp.router_id.trim()).is_ok()
    {
        return Ok(ldp.router_id.trim().to_string());
    }
    for o in &cfg.ospf {
        if !o.router_id.trim().is_empty() && Ipv4Addr::from_str(o.router_id.trim()).is_ok() {
            return Ok(o.router_id.trim().to_string());
        }
    }
    Ok("10.255.0.1".into())
}

/// Render a complete, syntax-valid **BIRD 3** configuration for BGP, Routing Filters, RPKI, and BFD.
///
/// Optionally appends `include "<custom_include>";` when `custom_include` is `Some(...)`.
pub fn render_bird_config(
    cfg: &RoutingConfig,
    custom_include: Option<&str>,
) -> Result<String, String> {
    let mut out = String::new();
    let router_id = pick_bird_router_id(cfg)?;

    out.push_str("# Managed by OpenROS-Rust (BIRD 3 BGP Engine)\n");
    out.push_str("# Edit via WinBox 4, WebFig, CLI, or custom include file.\n\n");
    out.push_str("log \"/run/openros-bird.log\" { info, warning, error, fatal };\n");
    // Full dates in `birdc`, so a session's uptime is exact however long it has been up.
    out.push_str("timeformat protocol iso long;\ntimeformat base iso long;\n");
    out.push_str(&format!("router id {router_id};\n\n"));

    out.push_str("protocol device {\n    scan time 10;\n}\n\n");
    out.push_str("protocol direct {\n    ipv4;\n    ipv6;\n}\n\n");
    out.push_str(
        "protocol kernel {\n    learn;\n    ipv4 {\n        import all;\n        export all;\n    };\n}\n\n",
    );
    out.push_str(
        "protocol kernel {\n    learn;\n    ipv6 {\n        import all;\n        export all;\n    };\n}\n\n",
    );

    // Emit BFD whenever BFD profiles exist or any enabled BGP peer requests BFD
    let any_bgp_bfd = cfg.bgp.iter().any(|b| !b.disabled && b.use_bfd);
    if !cfg.bfd.is_empty() || any_bgp_bfd {
        out.push_str("protocol bfd {\n");
        for b in &cfg.bfd {
            let iface = escape_bird_string(&b.interface);
            let interval = b.min_tx_ms.max(b.min_rx_ms).max(50);
            let mult = b.multiplier.max(1);
            out.push_str(&format!(
                "    interface \"{iface}\" {{\n        interval {interval} ms;\n        multiplier {mult};\n    }};\n"
            ));
        }
        out.push_str("}\n\n");
    }

    // Emit RPKI caches + ROA tables
    if !cfg.rpki.is_empty() {
        out.push_str("roa4 table rpki4;\nroa6 table rpki6;\n\n");
        for (idx, r) in cfg.rpki.iter().enumerate() {
            IpAddr::from_str(r.address.trim())
                .map_err(|_| format!("invalid RPKI cache address '{}'", r.address))?;
            let port = if r.port == 0 { 3323 } else { r.port };
            out.push_str(&format!(
                "protocol rpki rpki_{} {{\n    roa4 {{ table rpki4; }};\n    roa6 {{ table rpki6; }};\n    remote {} port {};\n    retry keep 90;\n    refresh keep 900;\n    expire keep 172800;\n}}\n\n",
                idx + 1,
                r.address.trim(),
                port
            ));
        }
    }

    // Collect all filter chains (both defined and referenced by BGP)
    let mut chains: BTreeSet<String> = BTreeSet::new();
    let mut chain_default_as: BTreeMap<String, u32> = BTreeMap::new();
    let mut extra_chain_as: BTreeSet<(String, u32)> = BTreeSet::new();
    for f in &cfg.filters {
        if !f.disabled && !f.chain.is_empty() {
            validate_label(&f.chain, "routing filter chain")?;
            chains.insert(f.chain.clone());
        }
    }
    let default_local_as: u32 = cfg
        .bgp
        .iter()
        .find(|b| !b.disabled && b.local_as > 0)
        .or_else(|| cfg.bgp.iter().find(|b| b.local_as > 0))
        .map(|b| b.local_as)
        .unwrap_or(0);
    for b in &cfg.bgp {
        if b.disabled {
            continue;
        }
        for flt in [&b.input_filter, &b.output_filter] {
            if !flt.is_empty() {
                validate_label(flt, "BGP filter")?;
                chains.insert(flt.clone());
                if b.local_as > 0 {
                    let prev = *chain_default_as.entry(flt.clone()).or_insert(b.local_as);
                    if prev != b.local_as {
                        extra_chain_as.insert((flt.clone(), b.local_as));
                    }
                }
            }
        }
    }

    let emit_filter =
        |out: &mut String, fname: &str, chain: &str, local_as: u32| -> Result<(), String> {
            out.push_str(&format!("filter {fname} {{\n"));
            let mut has_rules = false;
            for r in cfg
                .filters
                .iter()
                .filter(|r| !r.disabled && r.chain == chain)
            {
                has_rules = true;
                let (ip, plen) = validate_cidr(&r.prefix)?;
                let is_v6 = matches!(ip, IpAddr::V6(_));
                let net_type = if is_v6 { "NET_IP6" } else { "NET_IP4" };
                // "continue" is a modify-only rule: apply the sets below and let the
                // next rule in the chain decide accept/reject.
                let act = match r.action.as_str() {
                    "accept" => Some("accept"),
                    "reject" => Some("reject"),
                    "continue" => None,
                    other => return Err(format!("invalid routing filter action '{other}'")),
                };
                out.push_str(&format!(
                    "    if (net.type = {net_type} && net ~ [ {ip}/{plen}+ ]) then {{\n"
                ));
                if let Some(lp) = r.local_pref {
                    out.push_str(&format!("        bgp_local_pref = {lp};\n"));
                }
                if let Some(med) = r.med {
                    out.push_str(&format!("        bgp_med = {med};\n"));
                }
                // [S-02] Always prepend the router's own local AS (never bgp_path.first,
                // which is AS 0 for locally originated routes or a peer's AS for transit routes).
                if let Some(prep) = r.as_path_prepend
                    && local_as > 0
                {
                    for _ in 0..prep.min(10) {
                        out.push_str(&format!("        bgp_path.prepend({local_as});\n"));
                    }
                }
                if let Some(comm) = &r.community
                    && let Some((a, b)) = comm.trim().split_once(':')
                    && let (Ok(ca), Ok(cb)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>())
                {
                    out.push_str(&format!("        bgp_community.add(({ca}, {cb}));\n"));
                }
                // RTBH: RouterOS `set blackhole yes` turns an accepted route into a blackhole.
                // A modify-only rule keeps the dest for whichever later rule accepts.
                if act != Some("reject") && rule_sets_blackhole(&r.rule) {
                    out.push_str("        dest = RTD_BLACKHOLE;\n");
                }
                // [E-14] Preserve explicit `else { accept|reject }` branch from RouterOS rule syntax
                match (act, extract_rule_else_action(&r.rule)) {
                    (Some(act), Some(else_act)) => out.push_str(&format!(
                        "        {act};\n    }} else {{\n        {else_act};\n    }}\n"
                    )),
                    (Some(act), None) => out.push_str(&format!("        {act};\n    }}\n")),
                    (None, Some(else_act)) => {
                        out.push_str(&format!("    }} else {{\n        {else_act};\n    }}\n"))
                    }
                    (None, None) => out.push_str("    }\n"),
                }
            }
            if !has_rules {
                out.push_str("    # Referenced chain has no rules — explicit deny-all\n");
                out.push_str("    reject;\n");
            } else {
                out.push_str("    reject;\n");
            }
            out.push_str("}\n\n");
            Ok(())
        };

    // Emit BIRD 3 filter blocks (non-existent referenced chain => explicit reject;)
    for chain in &chains {
        let fname = bird_ident("oros_chain_", chain);
        let las = chain_default_as
            .get(chain)
            .copied()
            .unwrap_or(default_local_as);
        emit_filter(&mut out, &fname, chain, las)?;
    }
    for (chain, las) in &extra_chain_as {
        let fname = format!("{}_as{las}", bird_ident("oros_chain_", chain));
        emit_filter(&mut out, &fname, chain, *las)?;
    }

    // Emit BIRD 3 BGP protocols
    let mut used_proto_names = BTreeSet::new();
    for (idx, b) in cfg.bgp.iter().enumerate() {
        if b.local_as == 0 || b.remote_as == 0 || b.remote_address.trim().is_empty() {
            continue;
        }
        let remote_ip = IpAddr::from_str(b.remote_address.trim())
            .map_err(|_| format!("invalid BGP remote-address '{}'", b.remote_address))?;
        let mut proto_name = bird_ident("bgp_", &b.name);
        if !used_proto_names.insert(proto_name.clone()) {
            proto_name = format!("{proto_name}_{}", idx + 1);
            used_proto_names.insert(proto_name.clone());
        }
        let afi = match remote_ip {
            IpAddr::V4(_) => "ipv4",
            IpAddr::V6(_) => "ipv6",
        };
        let desc = escape_bird_string(&b.name);

        out.push_str(&format!("protocol bgp {proto_name} {{\n"));
        out.push_str(&format!("    description \"{desc}\";\n"));
        if b.disabled {
            out.push_str("    disabled;\n");
        }
        if !b.local_address.trim().is_empty() {
            let local_ip = IpAddr::from_str(b.local_address.trim())
                .map_err(|_| format!("invalid BGP local-address '{}'", b.local_address))?;
            out.push_str(&format!("    local {local_ip} as {};\n", b.local_as));
        } else {
            out.push_str(&format!("    local as {};\n", b.local_as));
        }
        out.push_str(&format!("    neighbor {remote_ip} as {};\n", b.remote_as));
        if let Some(ht) = b.hold_time
            && ht >= 3
        {
            out.push_str(&format!("    hold time {ht};\n"));
        }
        if b.passive {
            out.push_str("    passive on;\n");
        }
        if b.multihop {
            out.push_str("    multihop 255;\n");
        }
        if b.use_bfd {
            out.push_str("    bfd on;\n");
        }
        if b.route_reflector_client {
            out.push_str("    rr client;\n");
            if !b.cluster_id.trim().is_empty()
                && let Ok(cid) = Ipv4Addr::from_str(b.cluster_id.trim())
            {
                out.push_str(&format!("    rr cluster id {cid};\n"));
            }
        }
        if !b.password.is_empty() {
            out.push_str(&format!(
                "    password \"{}\";\n",
                escape_bird_string(&b.password)
            ));
        }

        out.push_str(&format!("    {afi} {{\n"));
        if b.next_hop_self {
            out.push_str("        next hop self;\n");
        }
        if !b.input_filter.is_empty() {
            let base = bird_ident("oros_chain_", &b.input_filter);
            let fname = if extra_chain_as.contains(&(b.input_filter.clone(), b.local_as)) {
                format!("{base}_as{}", b.local_as)
            } else {
                base
            };
            out.push_str(&format!("        import filter {fname};\n"));
        } else {
            out.push_str("        import all;\n");
        }
        if !b.output_filter.is_empty() {
            let base = bird_ident("oros_chain_", &b.output_filter);
            let fname = if extra_chain_as.contains(&(b.output_filter.clone(), b.local_as)) {
                format!("{base}_as{}", b.local_as)
            } else {
                base
            };
            out.push_str(&format!("        export filter {fname};\n"));
        } else if b.redistribute_static || b.redistribute_connected {
            // [E-16] Only export the route sources actually requested
            let mut srcs = Vec::new();
            if b.redistribute_static {
                srcs.push("RTS_STATIC");
            }
            if b.redistribute_connected {
                srcs.push("RTS_DEVICE");
            }
            out.push_str(&format!(
                "        export where source ~ [ {} ];\n",
                srcs.join(", ")
            ));
        } else {
            out.push_str("        export none;\n");
        }
        out.push_str("    };\n");
        out.push_str("}\n\n");
    }

    if let Some(inc) = custom_include {
        out.push_str(&format!("include \"{}\";\n", escape_bird_string(inc)));
    }

    Ok(out)
}

/// Render the managed FRR configuration block (`frr.conf` syntax) for **MPLS LDP**, **OSPF**, and **BFD**.
///
/// Note: BGP is intentionally owned by **BIRD 3** in OpenROS-Rust's Hybrid Routing architecture so
/// `bgpd` never collides on TCP port 179.
/// FRR's `vtysh`/`frr.conf` syntax is line-based (Cisco-style): each line is one statement, and
/// there is no quoting or block-delimiter to escape -- a single embedded newline is enough to
/// end the current statement and start a brand new one at any nesting level (e.g. inside
/// `router ospf` ... `exit`, breaking out to a top-level `router bgp ...` statement of the
/// attacker's own choosing). So, unlike `swanctl.conf`/BIRD (which at least need a matching
/// brace to break out of a block), every interpolated token here must be restricted to a safe,
/// single-line character set, not just "no newline".
fn validate_frr_token(value: &str, what: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '_' | '-' | ':'))
    {
        return Err(format!("invalid {what} '{value}' for FRR config"));
    }
    Ok(())
}

pub fn render_frr_config(cfg: &RoutingConfig) -> Result<String, String> {
    let mut out = String::new();
    out.push_str(BEGIN_MARKER);

    // 1. BFD (for OSPF / MPLS)
    if !cfg.bfd.is_empty() {
        out.push_str("bfd\n");
        for b in &cfg.bfd {
            validate_frr_token(&b.interface, "BFD interface")?;
            out.push_str(&format!(" profile oros_{}\n", b.interface));
            out.push_str(&format!("  transmit-interval {}\n", b.min_tx_ms));
            out.push_str(&format!("  receive-interval {}\n", b.min_rx_ms));
            out.push_str(&format!("  detect-multiplier {}\n", b.multiplier));
            out.push_str(" exit\n");
        }
        out.push_str("exit\n");
    }

    // 2. OSPF
    for o in cfg.ospf.iter().filter(|o| !o.disabled) {
        Ipv4Addr::from_str(&o.area_id)
            .map_err(|_| format!("invalid OSPF area-id '{}'", o.area_id))?;
        // [E-18] Render per-interface `ip ospf area` bindings from interface-template `interfaces=`
        for iface in &o.interfaces {
            validate_frr_token(iface, "OSPF interface")?;
            out.push_str(&format!(
                "interface {iface}\n ip ospf area {}\nexit\n",
                o.area_id
            ));
        }
        out.push_str("router ospf\n");
        if !o.router_id.is_empty() {
            Ipv4Addr::from_str(&o.router_id)
                .map_err(|_| format!("invalid OSPF router-id '{}'", o.router_id))?;
            out.push_str(&format!(" ospf router-id {}\n", o.router_id));
        }
        // OR-79: FRR rejects mixing per-interface `ip ospf area` with `router ospf` `network ... area`.
        // Emit `network` statements only when no explicit per-interface bindings were emitted.
        if o.interfaces.is_empty() {
            for net in &o.networks {
                validate_frr_token(net, "OSPF network")?;
                out.push_str(&format!(" network {net} area {}\n", o.area_id));
            }
        }
        for p in &o.passive_interfaces {
            validate_frr_token(p, "OSPF passive-interface")?;
            out.push_str(&format!(" passive-interface {p}\n"));
        }
        if o.redistribute_static {
            out.push_str(" redistribute static\n");
        }
        out.push_str("exit\n");
    }

    // 3. MPLS LDP
    if let Some(ldp) = &cfg.mpls_ldp
        && !ldp.disabled
        && !ldp.router_id.trim().is_empty()
    {
        Ipv4Addr::from_str(&ldp.router_id)
            .map_err(|_| format!("invalid MPLS LDP router-id '{}'", ldp.router_id))?;
        let transport = if ldp.transport_address.trim().is_empty() {
            ldp.router_id.as_str()
        } else {
            ldp.transport_address
                .split(',')
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(ldp.router_id.as_str())
        };
        validate_frr_token(transport, "MPLS LDP transport-address")?;
        out.push_str("mpls ldp\n");
        out.push_str(&format!(" router-id {}\n", ldp.router_id));
        out.push_str(" address-family ipv4\n");
        out.push_str(&format!("  discovery transport-address {transport}\n"));
        for iface in &ldp.interfaces {
            validate_frr_token(iface, "MPLS LDP interface")?;
            out.push_str(&format!("  interface {iface}\n"));
        }
        out.push_str(" exit-address-family\n");
        out.push_str("exit\n");
    }

    out.push_str(END_MARKER);
    Ok(out)
}

/// Splice the managed OpenROS routing block into an existing `frr.conf`, preserving manual lines.
pub fn merge_managed_frr_block(existing: &str, managed_block: &str) -> String {
    if let (Some(start), Some(end)) = (existing.find(BEGIN_MARKER), existing.find(END_MARKER))
        && start <= end
    {
        let mut out = String::new();
        out.push_str(&existing[..start]);
        out.push_str(managed_block);
        out.push_str(&existing[end + END_MARKER.len()..]);
        return out;
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(managed_block);
    out
}

/// `true` when the `then` branch of a RouterOS v7 filter rule contains `set blackhole yes`
/// (also accepts `set blackhole=yes` and `true`).
fn rule_sets_blackhole(rule_txt: &str) -> bool {
    let lower = rule_txt.to_ascii_lowercase();
    let then_part = lower.split("else").next().unwrap_or(&lower);
    let toks: Vec<&str> = then_part
        .split(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | '(' | ')' | ';' | '='))
        .filter(|s| !s.is_empty())
        .collect();
    toks.windows(3)
        .any(|w| w[0] == "set" && w[1] == "blackhole" && matches!(w[2], "yes" | "true"))
}

/// Map a filter name reported by BIRD (`oros_chain_RTBH_IN`, `oros_chain_X_as65001`, `REJECT`)
/// back to the RouterOS chain name the operator configured (`RTBH-IN`).
/// Unknown names (for example BIRD's own `REJECT`) are returned unchanged.
pub fn chain_display_name(bird_filter: &str, chains: &[String]) -> String {
    let find = |ident: &str| {
        chains
            .iter()
            .find(|c| bird_ident("oros_chain_", c) == ident)
            .cloned()
    };
    if let Some(c) = find(bird_filter) {
        return c;
    }
    // Per-AS variant emitted when one chain is shared by sessions with different local AS.
    if let Some((base, las)) = bird_filter.rsplit_once("_as")
        && !las.is_empty()
        && las.bytes().all(|b| b.is_ascii_digit())
        && let Some(c) = find(base)
    {
        return c;
    }
    bird_filter.to_string()
}

/// Names of every routing filter chain in `cfg` (defined by a rule or referenced by a BGP
/// connection), without duplicates.
pub fn configured_chain_names(cfg: &RoutingConfig) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let names = cfg.filters.iter().map(|f| f.chain.as_str()).chain(
        cfg.bgp
            .iter()
            .flat_map(|b| [b.input_filter.as_str(), b.output_filter.as_str()]),
    );
    for n in names {
        if !n.is_empty() && !out.iter().any(|c| c == n) {
            out.push(n.to_string());
        }
    }
    out
}

/// Replace BIRD filter identifiers in live sessions with the configured chain names.
pub fn humanize_session_filters(sessions: &mut [BirdBgpSession], cfg: &RoutingConfig) {
    let chains = configured_chain_names(cfg);
    for s in sessions {
        s.input_filter = chain_display_name(&s.input_filter, &chains);
        s.output_filter = chain_display_name(&s.output_filter, &chains);
    }
}

/// First terminal action (`accept` / `reject` / `drop`) in a filter rule branch, if any.
/// Whole-word match so identifiers containing those words do not count, and the first
/// one wins because it ends evaluation of the branch.
fn first_terminal_action(branch: &str) -> Option<&'static str> {
    branch
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .find_map(|tok| match tok {
            "accept" => Some("accept"),
            "reject" | "drop" => Some("reject"),
            _ => None,
        })
}

/// Extract the optional `else { accept | reject }` action from a RouterOS v7 filter rule.
fn extract_rule_else_action(rule_txt: &str) -> Option<&'static str> {
    let lower = rule_txt.to_ascii_lowercase();
    let else_pos = lower.find("else")?;
    first_terminal_action(&lower[else_pos + 4..])
}

/// Extract optional prefix / action / local-pref from a RouterOS v7 `rule` string when structured
/// fields are not explicitly set (e.g. `if (dst in 10.0.0.0/8) { set bgp-local-pref 200; accept }`).
fn parse_ros_filter_rule_fallback(
    row: &BTreeMap<String, String>,
) -> (String, String, Option<u32>, Option<u32>) {
    let rule_txt = row.get("rule").map(String::as_str).unwrap_or("");
    let mut prefix = row
        .get("prefix")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "0.0.0.0/0".into());
    let mut action = row
        .get("action")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_default();
    let mut local_pref = row.get("local-pref").and_then(|s| s.parse::<u32>().ok());
    let mut med = row.get("med").and_then(|s| s.parse::<u32>().ok());

    if !rule_txt.is_empty() {
        let lower = rule_txt.to_ascii_lowercase();
        // [E-14] Inspect ONLY the `then` branch (before `else`), so
        // `if (dst in X) { accept } else { reject }` sets `then` action to `accept`
        // and a `set` in the else branch is not applied to matching routes.
        let then_part = lower.split("else").next().unwrap_or(&lower);
        if action.is_empty() {
            let branch = if let Some(open) = then_part.find('{') {
                let inner = &then_part[open + 1..];
                inner.split('}').next().unwrap_or(inner)
            } else {
                then_part
            };
            // No terminal action means modify-only: the sets apply and the next
            // rule in the chain decides, exactly like RouterOS.
            action = first_terminal_action(branch).unwrap_or("continue").into();
        }
        // Extract first CIDR token if prefix was defaulted
        if row.get("prefix").is_none_or(|s| s.trim().is_empty()) {
            for tok in rule_txt.split(|c: char| {
                c.is_whitespace() || matches!(c, '(' | ')' | '{' | '}' | ';' | ',')
            }) {
                if tok.contains('/') && validate_cidr(tok).is_ok() {
                    prefix = tok.to_string();
                    break;
                }
            }
        }
        if local_pref.is_none()
            && let Some(pos) = then_part.find("bgp-local-pref")
        {
            let rest = &rule_txt[pos + "bgp-local-pref".len()..];
            if let Some(num) = rest
                .split(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())
                .and_then(|s| s.parse::<u32>().ok())
            {
                local_pref = Some(num);
            }
        }
        if med.is_none()
            && let Some(pos) = then_part.find("bgp-med")
        {
            let rest = &rule_txt[pos + "bgp-med".len()..];
            if let Some(num) = rest
                .split(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())
                .and_then(|s| s.parse::<u32>().ok())
            {
                med = Some(num);
            }
        }
    }
    if action.is_empty() {
        action = "accept".into();
    }
    (prefix, action, local_pref, med)
}

/// Parse a RouterOS time value into milliseconds. Accepts the canonical
/// clock form (`00:03:00`, optionally week/day-prefixed), unit suffixes
/// (`3m`, `1m30s`, `1s500ms`, `300ms`) and a bare number, which counts in
/// `plain_unit_ms` (seconds for BGP hold-time, milliseconds for BFD).
fn parse_routeros_duration_ms(raw: &str, plain_unit_ms: u64) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u64>() {
        return n.checked_mul(plain_unit_ms);
    }
    if s.contains(':') {
        let mut parts = s.split(':');
        let first = parts.next()?;
        let (mut total_ms, mut cur, mut had_digit) = (0u64, 0u64, false);
        for ch in first.chars() {
            if let Some(d) = ch.to_digit(10) {
                cur = cur.checked_mul(10)?.checked_add(d as u64)?;
                had_digit = true;
            } else if had_digit {
                let mult = match ch {
                    'w' | 'W' => 7 * 86_400_000,
                    'd' | 'D' => 86_400_000,
                    _ => return None,
                };
                total_ms = total_ms.checked_add(cur.checked_mul(mult)?)?;
                cur = 0;
                had_digit = false;
            } else {
                return None;
            }
        }
        if !had_digit {
            return None;
        }
        let rest: Option<Vec<u64>> = parts.map(|p| p.parse::<u64>().ok()).collect();
        let rest = rest?;
        let clock_ms = match rest.as_slice() {
            [m, sec] => ((cur * 60 + m) * 60 + sec) * 1_000,
            [sec] => cur * 60_000 + sec * 1_000,
            _ => return None,
        };
        return total_ms.checked_add(clock_ms);
    }
    let (mut total_ms, mut cur, mut had_digit, mut chars) =
        (0u64, 0u64, false, s.chars().peekable());
    while let Some(ch) = chars.next() {
        if let Some(d) = ch.to_digit(10) {
            cur = cur.checked_mul(10)?.checked_add(d as u64)?;
            had_digit = true;
            continue;
        }
        if !had_digit {
            return None;
        }
        let mult = match ch {
            'w' | 'W' => 7 * 86_400_000,
            'd' | 'D' => 86_400_000,
            'h' | 'H' => 3_600_000,
            'm' | 'M' if chars.peek().is_some_and(|c| matches!(c, 's' | 'S')) => {
                chars.next();
                1
            }
            'm' | 'M' => 60_000,
            's' | 'S' => 1_000,
            _ => return None,
        };
        total_ms = total_ms.checked_add(cur.checked_mul(mult)?)?;
        cur = 0;
        had_digit = false;
    }
    if had_digit {
        return None;
    }
    Some(total_ms)
}

/// Build a [`RoutingConfig`] from the engine's generic tables (`routing/*` and `mpls/ldp`).
pub fn routing_config_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> RoutingConfig {
    let is_yes = |row: &BTreeMap<String, String>, k: &str| {
        row.get(k)
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1"))
            .unwrap_or(false)
    };
    let mut cfg = RoutingConfig::default();

    let bgp_instances = tables
        .get("routing/bgp/instance")
        .cloned()
        .unwrap_or_default();
    let bgp_templates = tables
        .get("routing/bgp/template")
        .cloned()
        .unwrap_or_default();
    if let Some(rows) = tables.get("routing/bgp/connection") {
        for r in rows {
            let inst_name = r.get("instance").map(String::as_str).unwrap_or("");
            let inst = bgp_instances
                .iter()
                .find(|i| {
                    !inst_name.is_empty() && i.get("name").map(String::as_str) == Some(inst_name)
                })
                .or_else(|| bgp_instances.first());
            let tmpl_name = r.get("templates").map(String::as_str).unwrap_or("");
            let tmpl = bgp_templates.iter().find(|t| {
                !tmpl_name.is_empty() && t.get("name").map(String::as_str) == Some(tmpl_name)
            });

            let local_as: u32 = r
                .get("local-as")
                .or_else(|| r.get("as"))
                .and_then(|s| s.parse().ok())
                .filter(|&v| v > 0)
                .or_else(|| inst.and_then(|i| i.get("as")).and_then(|s| s.parse().ok()))
                .or_else(|| tmpl.and_then(|t| t.get("as")).and_then(|s| s.parse().ok()))
                .unwrap_or(0);
            let remote_as: u32 = r
                .get("remote-as")
                .or_else(|| r.get("remote.as"))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let remote_address = r
                .get("remote-address")
                .or_else(|| r.get("remote.address"))
                .cloned()
                .unwrap_or_default();
            let local_address = r
                .get("local-address")
                .or_else(|| r.get("local.address"))
                .cloned()
                .unwrap_or_default();
            let router_id = r
                .get("router-id")
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| {
                    inst.and_then(|i| i.get("router-id"))
                        .filter(|s| !s.is_empty())
                        .cloned()
                })
                .unwrap_or_default();
            let cluster_id = r
                .get("cluster-id")
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| {
                    inst.and_then(|i| i.get("cluster-id"))
                        .filter(|s| !s.is_empty())
                        .cloned()
                })
                .unwrap_or_default();
            let hold_time = r
                .get("hold-time")
                .or_else(|| tmpl.and_then(|t| t.get("hold-time")))
                .and_then(|s| parse_routeros_duration_ms(s, 1_000))
                .map(|ms| (ms / 1_000) as u32)
                .filter(|&v| v > 0);
            cfg.bgp.push(BgpConnection {
                name: r.get("name").cloned().unwrap_or_else(|| "bgp".into()),
                local_as,
                remote_as,
                remote_address,
                local_address,
                router_id,
                cluster_id,
                // OR-44: Support RouterOS 7 CLI dotted keys (`input.filter`, `input.filter-chain`,
                // `output.filter-chain`) in addition to hyphenated WebFig/WinBox keys.
                input_filter: r
                    .get("input-filter")
                    .or_else(|| r.get("input.filter"))
                    .or_else(|| r.get("input.filter-chain"))
                    .or_else(|| {
                        tmpl.and_then(|t| {
                            t.get("input-filter")
                                .or_else(|| t.get("input.filter"))
                                .or_else(|| t.get("input.filter-chain"))
                        })
                    })
                    .cloned()
                    .unwrap_or_default(),
                output_filter: r
                    .get("output-filter")
                    .or_else(|| r.get("output.filter"))
                    .or_else(|| r.get("output.filter-chain"))
                    .or_else(|| {
                        tmpl.and_then(|t| {
                            t.get("output-filter")
                                .or_else(|| t.get("output.filter"))
                                .or_else(|| t.get("output.filter-chain"))
                        })
                    })
                    .cloned()
                    .unwrap_or_default(),
                hold_time,
                multihop: is_yes(r, "multihop") || tmpl.is_some_and(|t| is_yes(t, "multihop")),
                passive: is_yes(r, "passive")
                    || r.get("local-role").map(String::as_str) == Some("passive"),
                next_hop_self: is_yes(r, "nexthop-choice")
                    || is_yes(r, "next-hop-self")
                    || r.get("nexthop-choice").map(String::as_str) == Some("force-self"),
                route_reflector_client: is_yes(r, "route-reflector-client")
                    || is_yes(r, "rr-client"),
                password: r
                    .get("tcp-md5-key")
                    .or_else(|| r.get("password"))
                    .cloned()
                    .unwrap_or_default(),
                use_bfd: is_yes(r, "use-bfd") || tmpl.is_some_and(|t| is_yes(t, "use-bfd")),
                redistribute_static: is_yes(r, "redistribute-static")
                    || r.get("output-redistribute")
                        .is_some_and(|v| v.contains("static")),
                redistribute_connected: is_yes(r, "redistribute-connected")
                    || r.get("output-redistribute")
                        .is_some_and(|v| v.contains("connected")),
                // [S-01] Propagate disabled/deleted BGP instance state to its connections
                disabled: is_yes(r, "disabled")
                    || inst.is_some_and(|i| is_yes(i, "disabled"))
                    || (!inst_name.is_empty() && inst.is_none()),
            });
        }
    }

    let ospf_insts = tables
        .get("routing/ospf/instance")
        .cloned()
        .unwrap_or_default();
    let ospf_tmpls = tables
        .get("routing/ospf/interface-template")
        .cloned()
        .unwrap_or_default();
    if let Some(rows) = tables.get("routing/ospf/area") {
        for r in rows {
            let area_name = r.get("name").cloned().unwrap_or_else(|| "backbone".into());
            let inst_name = r.get("instance").map(String::as_str).unwrap_or("");
            let inst = ospf_insts
                .iter()
                .find(|i| {
                    !inst_name.is_empty() && i.get("name").map(String::as_str) == Some(inst_name)
                })
                .or_else(|| ospf_insts.first());
            let mut networks = Vec::new();
            let mut interfaces = Vec::new();
            let mut passive_interfaces = Vec::new();
            for t in &ospf_tmpls {
                if is_yes(t, "disabled") {
                    continue;
                }
                if let Some(a) = t.get("area")
                    && a != &area_name
                    && !a.is_empty()
                {
                    continue;
                }
                if let Some(nets) = t.get("networks") {
                    for n in nets.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        networks.push(n.to_string());
                    }
                }
                if let Some(ifs) = t.get("interfaces") {
                    for iface in ifs.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if !interfaces.iter().any(|x| x == iface) {
                            interfaces.push(iface.to_string());
                        }
                        if is_yes(t, "passive") && !passive_interfaces.iter().any(|x| x == iface) {
                            passive_interfaces.push(iface.to_string());
                        }
                    }
                }
            }
            if let Some(nets) = r.get("networks") {
                for n in nets.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    networks.push(n.to_string());
                }
            }
            cfg.ospf.push(OspfArea {
                name: area_name,
                area_id: r
                    .get("area-id")
                    .cloned()
                    .unwrap_or_else(|| "0.0.0.0".into()),
                networks,
                interfaces,
                passive_interfaces,
                redistribute_static: inst
                    .map(|i| is_yes(i, "redistribute-static"))
                    .unwrap_or(false),
                router_id: inst
                    .and_then(|i| i.get("router-id").cloned())
                    .or_else(|| r.get("router-id").cloned())
                    .unwrap_or_default(),
                // [S-01] Propagate disabled/deleted OSPF instance state to its areas
                disabled: is_yes(r, "disabled")
                    || match inst {
                        Some(i) => is_yes(i, "disabled"),
                        None => !inst_name.is_empty() || ospf_insts.is_empty(),
                    },
            });
        }
    }

    if let Some(rows) = tables.get("routing/filter/rule") {
        for r in rows {
            let (prefix, action, local_pref, med) = parse_ros_filter_rule_fallback(r);
            cfg.filters.push(RoutingFilterRule {
                chain: r.get("chain").cloned().unwrap_or_default(),
                prefix,
                action,
                local_pref,
                med,
                as_path_prepend: r.get("as-path-prepend").and_then(|s| s.parse().ok()),
                community: r.get("community").filter(|s| !s.trim().is_empty()).cloned(),
                rule: r.get("rule").cloned().unwrap_or_default(),
                disabled: is_yes(r, "disabled"),
            });
        }
    }

    if let Some(rows) = tables.get("routing/bfd/configuration") {
        for r in rows {
            if is_yes(r, "disabled") {
                continue;
            }
            let min_tx_ms = r
                .get("min-tx")
                .and_then(|s| parse_routeros_duration_ms(s, 1))
                .map(|ms| ms as u32)
                .unwrap_or(300);
            let min_rx_ms = r
                .get("min-rx")
                .and_then(|s| parse_routeros_duration_ms(s, 1))
                .map(|ms| ms as u32)
                .unwrap_or(300);
            let multiplier = r
                .get("multiplier")
                .and_then(|s| s.parse().ok())
                .unwrap_or(3);
            let ifaces = r
                .get("interfaces")
                .cloned()
                .unwrap_or_else(|| "ether1".into());
            for iface in ifaces.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                cfg.bfd.push(BfdConfig {
                    interface: iface.to_string(),
                    min_tx_ms,
                    min_rx_ms,
                    multiplier,
                });
            }
        }
    }

    if let Some(rows) = tables.get("routing/rpki") {
        for r in rows {
            if is_yes(r, "disabled") {
                continue;
            }
            let address = r.get("address").cloned().unwrap_or_default();
            if address.trim().is_empty() {
                continue;
            }
            let port = r.get("port").and_then(|s| s.parse().ok()).unwrap_or(3323);
            let preference = r
                .get("preference")
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
            cfg.rpki.push(RpkiCache {
                address,
                port,
                preference,
            });
        }
    }

    if let Some(row) = tables.get("mpls/ldp").and_then(|v| {
        v.iter()
            .find(|r| !is_yes(r, "disabled"))
            .or_else(|| v.first())
    }) {
        let mut ifaces: Vec<String> = row
            .get("interfaces")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(ldp_ifaces) = tables.get("mpls/ldp/interface") {
            for li in ldp_ifaces {
                if is_yes(li, "disabled") {
                    continue;
                }
                if let Some(name) = li.get("interface").filter(|s| !s.is_empty() && *s != "all")
                    && !ifaces.contains(name)
                {
                    ifaces.push(name.clone());
                }
            }
        }
        cfg.mpls_ldp = Some(MplsLdpConfig {
            router_id: row
                .get("lsr-id")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "10.255.0.1".into()),
            interfaces: ifaces,
            transport_address: row.get("transport-addresses").cloned().unwrap_or_default(),
            disabled: is_yes(row, "disabled"),
        });
    }

    cfg
}

/// Enable Linux kernel MPLS label table and per-interface MPLS input sysctls when configured.
fn sync_kernel_mpls_sysctls(
    cfg: &RoutingConfig,
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) {
    let mpls_ifaces = tables.get("mpls/interface");
    let has_mpls = cfg.mpls_ldp.as_ref().is_some_and(|l| !l.disabled)
        || mpls_ifaces.is_some_and(|v| !v.is_empty());
    if !has_mpls || !Path::new("/proc/sys/net/mpls/platform_labels").exists() {
        return;
    }
    let _ = std::fs::write("/proc/sys/net/mpls/platform_labels", "1048575\n");
    let _ = std::fs::write("/proc/sys/net/mpls/conf/lo/input", "1\n");
    if let Some(ldp) = &cfg.mpls_ldp
        && !ldp.disabled
    {
        for iface in &ldp.interfaces {
            let p = format!("/proc/sys/net/mpls/conf/{iface}/input");
            if Path::new(&p).exists() {
                let _ = std::fs::write(&p, "1\n");
            }
        }
    }
    if let Some(rows) = mpls_ifaces {
        for r in rows {
            let enabled = r.get("disabled").map(String::as_str) != Some("yes")
                && r.get("input").map(String::as_str) != Some("no");
            let val = if enabled { "1\n" } else { "0\n" };
            if let Some(iface) = r.get("interface").filter(|s| !s.is_empty() && *s != "all") {
                let p = format!("/proc/sys/net/mpls/conf/{iface}/input");
                if Path::new(&p).exists() {
                    let _ = std::fs::write(&p, val);
                }
            }
        }
    }
}

fn ensure_bird_custom_file() -> Option<&'static str> {
    let p = Path::new(BIRD_CUSTOM_CONF_PATH);
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if !p.exists() {
        let _ = std::fs::write(
            p,
            "# OpenROS-Rust custom BIRD 3 configuration (preserved across reloads)\n",
        );
    }
    p.exists().then_some(BIRD_CUSTOM_CONF_PATH)
}

/// Validate a BIRD 3 configuration file using `bird -p -c <path>`.
pub fn validate_bird_config_file(path: &Path) -> Result<(), String> {
    if !Path::new(BIRD_BIN).exists() {
        return Ok(());
    }
    let out = Command::new(BIRD_BIN)
        .args(["-p", "-c"])
        .arg(path)
        .output()
        .map_err(|e| format!("failed to run bird -p: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(if !msg.is_empty() { msg } else { stdout })
    }
}

/// Apply BOTH **BIRD 3** (BGP, Routing Filters, RPKI, BFD) and **FRR** (MPLS LDP, OSPF, BFD) +
/// Linux kernel MPLS sysctls from the engine's generic tables.
pub fn apply_routing_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> Result<(String, String), String> {
    let cfg = routing_config_from_tables(tables);
    let custom_inc = ensure_bird_custom_file();
    let bird_conf = render_bird_config(&cfg, custom_inc)?;
    let frr_block = render_frr_config(&cfg)?;
    sync_kernel_mpls_sysctls(&cfg, tables);

    // 1. Write & reload BIRD 3
    let bird_path = Path::new(BIRD_CONF_PATH);
    if let Some(parent) = bird_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write("/run/openros-bird.conf", &bird_conf);
    if bird_path.parent().is_some_and(Path::exists) {
        let tmp_path = Path::new("/run/openros-bird.conf.tmp");
        let _ = std::fs::write(tmp_path, &bird_conf);
        validate_bird_config_file(tmp_path)?;
        let _ = std::fs::write(bird_path, &bird_conf);
        let _ = std::fs::remove_file(tmp_path);
        if Path::new(BIRDC_BIN).exists() && Path::new(BIRD_CTL_SOCKET).exists() {
            let _ = Command::new(BIRDC_BIN)
                .args(["-s", BIRD_CTL_SOCKET, "configure"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        } else if Path::new(BIRD_BIN).exists() {
            let _ = std::fs::create_dir_all("/run/bird");
            let _ = Command::new(BIRD_BIN)
                .args([
                    "-c",
                    BIRD_CONF_PATH,
                    "-s",
                    BIRD_CTL_SOCKET,
                    "-P",
                    "/run/bird/bird.pid",
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }

    // 2. Write & reload FRR (MPLS LDP + OSPF + BFD)
    let frr_path = Path::new("/etc/frr/frr.conf");
    if let Some(parent) = frr_path.parent()
        && parent.exists()
    {
        let existing = std::fs::read_to_string(frr_path).unwrap_or_else(|_| {
            "frr defaults traditional\nhostname OpenROS\nlog file /run/openros-frr.log informational\n"
                .into()
        });
        let merged = merge_managed_frr_block(&existing, &frr_block);
        let _ = std::fs::write(frr_path, &merged);
        // [E-15] `vtysh -b` only merges additive config and leaves deleted/disabled
        // `router ospf` / `mpls ldp` blocks running. Explicitly tear down old managed
        // OSPF/LDP sections before re-applying `/etc/frr/frr.conf`.
        let _ = Command::new("/usr/bin/vtysh")
            .args([
                "-c",
                "configure terminal",
                "-c",
                "no router ospf",
                "-c",
                "no mpls ldp",
                "-c",
                "end",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let _ = Command::new("/usr/bin/vtysh")
            .arg("-b")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    let _ = std::fs::write("/run/openros-frr.conf", &frr_block);

    Ok((bird_conf, frr_block))
}

/// Backwards-compatible alias that applies the full Hybrid routing stack (BIRD 3 + FRR + kernel MPLS).
pub fn apply_frr_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> Result<String, String> {
    let (_bird, frr) = apply_routing_from_tables(tables)?;
    Ok(frr)
}

/// Save custom BIRD 3 configuration (`/rw/etc/bird-custom.conf`), validate with `bird -p`, and
/// reload live via `birdc configure`. Rolls back automatically on syntax error.
pub fn save_and_reload_bird_custom(
    content: &str,
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> Result<String, String> {
    let p = Path::new(BIRD_CUSTOM_CONF_PATH);
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let prev = std::fs::read_to_string(p).unwrap_or_default();
    std::fs::write(p, content).map_err(|e| format!("failed to write custom config: {e}"))?;
    match apply_routing_from_tables(tables) {
        Ok(_) => Ok(format!(
            "Validated & reloaded BIRD 3 ({} bytes custom config)",
            content.len()
        )),
        Err(e) => {
            let _ = std::fs::write(p, prev);
            Err(format!("BIRD 3 syntax error (rolled back): {e}"))
        }
    }
}

/// Parse the output of `birdc show protocols all` into structured BGP session records.
pub fn parse_bird_protocols(output: &str) -> Vec<BirdBgpSession> {
    let mut sessions = Vec::new();
    let mut current: Option<BirdBgpSession> = None;

    let flush = |cur: &mut Option<BirdBgpSession>, out: &mut Vec<BirdBgpSession>| {
        if let Some(s) = cur.take() {
            out.push(s);
        }
    };

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("BIRD ")
            || trimmed.starts_with("Name ")
            || trimmed.starts_with("Name\t")
        {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
            flush(&mut current, &mut sessions);
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() >= 4 && cols[1].eq_ignore_ascii_case("BGP") {
                // `timeformat protocol iso long` prints `YYYY-MM-DD HH:MM:SS.mmm`, which is two
                // columns; the short formats are one.
                let (since, info_from) = if cols.len() > 5
                    && parse_ymd(cols[4]).is_some()
                    && parse_hms(cols[5]).is_some()
                {
                    (format!("{} {}", cols[4], cols[5]), 6)
                } else {
                    (cols.get(4).copied().unwrap_or("").to_string(), 5)
                };
                let info = if cols.len() > info_from {
                    cols[info_from..].join(" ")
                } else {
                    String::new()
                };
                current = Some(BirdBgpSession {
                    protocol: cols[0].to_string(),
                    state: cols[3].to_string(),
                    since,
                    info,
                    ..Default::default()
                });
            }
            continue;
        }

        let Some(ref mut s) = current else {
            continue;
        };
        if let Some(rest) = trimmed.strip_prefix("Description:") {
            s.description = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("BGP state:") {
            s.bgp_state = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Neighbor address:") {
            s.neighbor_address = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Neighbor AS:") {
            s.neighbor_as = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = trimmed.strip_prefix("Local AS:") {
            s.local_as = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = trimmed.strip_prefix("Neighbor ID:") {
            s.neighbor_id = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Hold timer:") {
            s.hold_timer = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Channel ") {
            s.address_family = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Input filter:") {
            s.input_filter = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Output filter:") {
            s.output_filter = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Routes:") {
            for part in rest.split(',') {
                let p = part.trim();
                let mut it = p.split_whitespace();
                let num = it.next().and_then(|n| n.parse::<u32>().ok()).unwrap_or(0);
                let kind = it.next().unwrap_or("");
                match kind {
                    "imported" => s.imported_routes = num,
                    "exported" => s.exported_routes = num,
                    "preferred" => s.preferred_routes = num,
                    _ => {}
                }
            }
        }
    }
    flush(&mut current, &mut sessions);
    sessions
}

/// A timestamp as printed by `birdc`: BIRD's own local time, with no UTC offset shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BirdStamp {
    /// `YYYY-MM-DD HH:MM:SS[.mmm]`, as local seconds since 1970.
    Full(i64),
    /// `HH:MM:SS[.mmm]`: BIRD drops the date for recent events.
    TimeOnly(i64),
    /// `YYYY-MM-DD`: BIRD drops the time for older events (local seconds at midnight).
    DateOnly(i64),
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`]: `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `HH:MM:SS[.mmm]` as seconds since midnight.
fn parse_hms(s: &str) -> Option<i64> {
    let mut it = s.split(':');
    let h: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let sec: i64 = it.next()?.split('.').next()?.parse().ok()?;
    if it.next().is_some()
        || !(0..24).contains(&h)
        || !(0..60).contains(&m)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    Some(h * 3_600 + m * 60 + sec)
}

/// `YYYY-MM-DD` as days since 1970-01-01.
fn parse_ymd(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

fn parse_bird_stamp(s: &str) -> Option<BirdStamp> {
    let normalized = s.trim().replace('T', " ");
    let mut parts = normalized.split_whitespace();
    let first = parts.next()?;
    let second = parts.next();
    if parts.next().is_some() {
        return None;
    }
    match second {
        Some(t) => Some(BirdStamp::Full(parse_ymd(first)? * 86_400 + parse_hms(t)?)),
        None if first.contains(':') => Some(BirdStamp::TimeOnly(parse_hms(first)?)),
        None => Some(BirdStamp::DateOnly(parse_ymd(first)? * 86_400)),
    }
}

/// The `Current server time is ...` line of `birdc show status`.
pub fn bird_server_time(status_output: &str) -> Option<String> {
    status_output.lines().find_map(|l| {
        l.trim()
            .strip_prefix("Current server time is ")
            .map(|t| t.trim().to_string())
    })
}

/// `(since_unix, uptime_secs)` of a session, from its BIRD `since` stamp.
///
/// BIRD prints times in its own time zone without saying which. The server time it prints in
/// `show status` is in the same zone, so the uptime is a plain difference, and comparing that
/// server time with the real clock gives the zone offset needed to make `since` absolute.
pub fn session_times(since: &str, server_time: &str, now_unix: i64) -> Option<(i64, u64)> {
    let BirdStamp::Full(server) = parse_bird_stamp(server_time)? else {
        return None;
    };
    // Zones are a multiple of 15 minutes; the rest is scheduling jitter.
    let offset = (server - now_unix + 450).div_euclid(900) * 900;
    let since_local = match parse_bird_stamp(since)? {
        BirdStamp::Full(v) | BirdStamp::DateOnly(v) => v,
        BirdStamp::TimeOnly(t) => {
            let v = server.div_euclid(86_400) * 86_400 + t;
            if v > server { v - 86_400 } else { v }
        }
    };
    Some((since_local - offset, (server - since_local).max(0) as u64))
}

/// Fill `since_unix` and `uptime_secs` of every session.
pub fn enrich_session_times(sessions: &mut [BirdBgpSession], server_time: &str, now_unix: i64) {
    for s in sessions {
        if let Some((since_unix, uptime)) = session_times(&s.since, server_time, now_unix) {
            s.since_unix = since_unix;
            s.uptime_secs = uptime;
        }
    }
}

/// RouterOS time span: `1w2d3h4m5s`, skipping zero units.
pub fn format_uptime(secs: u64) -> String {
    if secs == 0 {
        return "0s".into();
    }
    let mut out = String::new();
    let (w, d, h, m, s) = (
        secs / 604_800,
        secs % 604_800 / 86_400,
        secs % 86_400 / 3_600,
        secs % 3_600 / 60,
        secs % 60,
    );
    for (n, unit) in [(w, 'w'), (d, 'd'), (h, 'h'), (m, 'm'), (s, 's')] {
        if n > 0 {
            out.push_str(&format!("{n}{unit}"));
        }
    }
    out
}

/// Unix time as `YYYY-MM-DD HH:MM:SS` in the zone `tz_offset_secs` east of UTC.
pub fn format_local_time(unix: i64, tz_offset_secs: i32) -> String {
    let local = unix + i64::from(tz_offset_secs);
    let (y, m, d) = civil_from_days(local.div_euclid(86_400));
    let t = local.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        t / 3_600,
        t % 3_600 / 60,
        t % 60
    )
}

/// `true` once the BGP session is up.
pub fn session_established(s: &BirdBgpSession) -> bool {
    s.bgp_state.eq_ignore_ascii_case("established") || s.info.eq_ignore_ascii_case("established")
}

/// Show `since` in the router's time zone and give established sessions an `uptime` text.
pub fn localize_session_times(sessions: &mut [BirdBgpSession], tz_offset_secs: i32) {
    for s in sessions {
        if s.since_unix != 0 {
            s.since = format_local_time(s.since_unix, tz_offset_secs);
        }
        s.uptime = if session_established(s) && s.since_unix != 0 {
            format_uptime(s.uptime_secs)
        } else {
            String::new()
        };
    }
}

fn run_birdc(args: &[&str]) -> Result<String, String> {
    if !Path::new(BIRDC_BIN).exists() {
        return Err("birdc is not installed".into());
    }
    let mut cmd = Command::new(BIRDC_BIN);
    if Path::new(BIRD_CTL_SOCKET).exists() {
        cmd.args(["-s", BIRD_CTL_SOCKET]);
    }
    cmd.args(args);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run birdc: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() {
        Ok(text)
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if !err.is_empty() { err } else { text })
    }
}

/// Query live BIRD 3 BGP sessions via `birdc show protocols all`.
pub fn live_bird_bgp_sessions() -> Vec<BirdBgpSession> {
    if !Path::new(BIRD_CTL_SOCKET).exists() {
        return Vec::new();
    }
    let mut sessions = run_birdc(&["show", "protocols", "all"])
        .map(|out| parse_bird_protocols(&out))
        .unwrap_or_default();
    if let Ok(status) = run_birdc(&["show", "status"])
        && let Some(server_time) = bird_server_time(&status)
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        enrich_session_times(&mut sessions, &server_time, now);
    }
    sessions
}

/// Query live BIRD 3 daemon status + BGP sessions.
pub fn live_bird_status() -> BirdStatus {
    let installed = Path::new(BIRD_BIN).exists();
    let mut st = BirdStatus {
        installed,
        ..Default::default()
    };
    if !installed || !Path::new(BIRD_CTL_SOCKET).exists() {
        return st;
    }
    if let Ok(raw) = run_birdc(&["show", "status"]) {
        st.running = raw.contains("Daemon is up and running") || raw.contains("BIRD ");
        for line in raw.lines() {
            let t = line.trim();
            if t.starts_with("BIRD ") && !t.ends_with("ready.") && st.version.is_empty() {
                st.version = t.to_string();
            } else if let Some(rid) = t.strip_prefix("Router ID is ") {
                st.router_id = rid.trim().to_string();
            } else if let Some(rec) = t.strip_prefix("Last reconfiguration on ") {
                st.last_reconfiguration = rec.trim().to_string();
            }
        }
        st.raw_status = raw;
    }
    st.sessions = live_bird_bgp_sessions();
    st
}

/// Query live BIRD 3 routing table (optionally filtered by protocol name).
pub fn live_bird_routes(protocol: Option<&str>, limit: usize) -> String {
    if !Path::new(BIRD_CTL_SOCKET).exists() {
        return "BIRD 3 daemon is not running (no control socket /run/bird/bird.ctl).".into();
    }
    let out = if let Some(p) = protocol.filter(|s| {
        !s.trim().is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    }) {
        run_birdc(&["show", "route", "protocol", p])
    } else {
        run_birdc(&["show", "route"])
    };
    match out {
        Ok(txt) => txt
            .lines()
            .take(limit.max(20))
            .collect::<Vec<_>>()
            .join("\n"),
        Err(e) => format!("birdc error: {e}"),
    }
}

/// Execute a controlled BIRD 3 management action (`configure`, `reload`, `restart`, `enable`, `disable`).
pub fn bird_action(action: &str, protocol: Option<&str>) -> Result<String, String> {
    let proto_ok = protocol
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                Ok(s)
            } else {
                Err(format!("invalid protocol name '{s}'"))
            }
        })
        .transpose()?;

    match action {
        "configure" => run_birdc(&["configure"]),
        "reload" => match proto_ok {
            Some(p) => run_birdc(&["reload", p]),
            None => run_birdc(&["reload", "all"]),
        },
        // Re-evaluate what the peer sent us (RouterOS `refresh`).
        "reload-in" => run_birdc(&["reload", "in", proto_ok.unwrap_or("all")]),
        // Send our routes to the peer again (RouterOS `resend`).
        "reload-out" => run_birdc(&["reload", "out", proto_ok.unwrap_or("all")]),
        "restart" => match proto_ok {
            Some(p) => run_birdc(&["restart", p]),
            None => run_birdc(&["restart", "all"]),
        },
        "enable" => {
            let p = proto_ok.ok_or_else(|| "protocol name required for enable".to_string())?;
            run_birdc(&["enable", p])
        }
        "disable" => {
            let p = proto_ok.ok_or_else(|| "protocol name required for disable".to_string())?;
            run_birdc(&["disable", p])
        }
        "memory" => run_birdc(&["show", "memory"]),
        other => Err(format!("unsupported BIRD 3 action '{other}'")),
    }
}

fn is_process_running(name: &str) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(ent.path().join("comm"))
            && comm.trim() == name
        {
            return true;
        }
    }
    false
}

/// Query live FRR daemon status, MPLS LDP neighbors/bindings, OSPF neighbors, and kernel MPLS FIB.
pub fn live_frr_status() -> FrrStatus {
    let installed = Path::new("/usr/bin/vtysh").exists();
    let mut daemons = BTreeMap::new();
    for d in ["mgmtd", "zebra", "ospfd", "bfdd", "ldpd"] {
        daemons.insert(d.to_string(), is_process_running(d));
    }

    let mut ldp_neighbors = Vec::new();
    let mut ospf_neighbors = Vec::new();
    let mut mpls_forwarding = Vec::new();
    let mut ldp_bindings_raw = String::new();

    if installed {
        if let Ok(out) = Command::new("/usr/bin/vtysh")
            .args(["-c", "show mpls ldp neighbor json"])
            .output()
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            && let Some(arr) = val.get("neighbors").and_then(|v| v.as_array())
        {
            for item in arr {
                let mut m = BTreeMap::new();
                for (k, dst) in [
                    ("peerId", "peer-id"),
                    ("transportAddress", "transport-address"),
                    ("state", "state"),
                    ("uptime", "uptime"),
                    ("afi", "afi"),
                ] {
                    if let Some(v) = item.get(k).and_then(|v| v.as_str()) {
                        m.insert(dst.into(), v.to_string());
                    }
                }
                ldp_neighbors.push(m);
            }
        }

        if let Ok(out) = Command::new("/usr/bin/vtysh")
            .args(["-c", "show ip ospf neighbor json"])
            .output()
            && out.status.success()
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            && let Some(neighs) = val.get("neighbors").and_then(|v| v.as_object())
        {
            for (rid, arr_val) in neighs {
                if let Some(arr) = arr_val.as_array() {
                    for item in arr {
                        let mut m = BTreeMap::new();
                        m.insert("router-id".into(), rid.clone());
                        for (k, dst) in [
                            ("address", "address"),
                            ("ifaceName", "interface"),
                            ("state", "state"),
                            ("priority", "priority"),
                            ("deadTimeMsecs", "dead-time-ms"),
                        ] {
                            if let Some(v) = item.get(k) {
                                let s = v
                                    .as_str()
                                    .map(String::from)
                                    .unwrap_or_else(|| v.to_string());
                                m.insert(dst.into(), s);
                            }
                        }
                        ospf_neighbors.push(m);
                    }
                }
            }
        }

        if let Ok(out) = Command::new("/usr/bin/vtysh")
            .args(["-c", "show mpls ldp binding"])
            .output()
            && out.status.success()
        {
            ldp_bindings_raw = String::from_utf8_lossy(&out.stdout).to_string();
        }
    }

    if let Ok(out) = Command::new("/sbin/ip")
        .args(["-M", "route", "show"])
        .output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let parts: Vec<&str> = t.split_whitespace().collect();
            let mut m = BTreeMap::new();
            m.insert(
                "in-label".into(),
                parts.first().copied().unwrap_or("").into(),
            );
            let mut nh = String::new();
            let mut dev = String::new();
            let mut out_label = String::new();
            let mut i = 1;
            while i < parts.len() {
                match parts[i] {
                    "via" if i + 2 < parts.len() => {
                        nh = parts[i + 2].to_string();
                        i += 3;
                    }
                    "dev" if i + 1 < parts.len() => {
                        dev = parts[i + 1].to_string();
                        i += 2;
                    }
                    "as" if i + 1 < parts.len() => {
                        out_label = parts[i + 1].to_string();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            m.insert("nexthop".into(), nh);
            m.insert("interface".into(), dev);
            m.insert("out-label".into(), out_label);
            m.insert("raw".into(), t.to_string());
            mpls_forwarding.push(m);
        }
    }

    FrrStatus {
        installed,
        daemons,
        ldp_neighbors,
        ospf_neighbors,
        mpls_forwarding,
        ldp_bindings_raw,
    }
}

/// Execute a controlled FRR action (`reload`, `clear_ospf`, `clear_ldp`).
pub fn frr_action(action: &str) -> Result<String, String> {
    if !Path::new("/usr/bin/vtysh").exists() {
        return Err("FRR vtysh is not installed".into());
    }
    let args: &[&str] = match action {
        "reload" => &["-b"],
        "clear_ospf" => &["-c", "clear ip ospf process"],
        "clear_ldp" => &["-c", "clear mpls ldp neighbor"],
        other => return Err(format!("unsupported FRR action '{other}'")),
    };
    let out = Command::new("/usr/bin/vtysh")
        .args(args)
        .output()
        .map_err(|e| format!("failed to run vtysh: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        Ok(if !stdout.is_empty() {
            stdout
        } else {
            format!("FRR action '{action}' completed")
        })
    } else {
        Err(if !stderr.is_empty() { stderr } else { stdout })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2027-01-01 15:31:22 UTC.
    const NOW_UTC: i64 = 1_798_817_482;

    #[test]
    fn civil_dates_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(
            days_from_civil(2027, 1, 1) * 86_400 + 15 * 3_600 + 31 * 60 + 22,
            NOW_UTC
        );
        for days in [-1, 0, 59, 60, 365, 11_016, 20_454, 47_540] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "{y}-{m}-{d}");
        }
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn bird_stamps_are_parsed_in_all_three_shapes() {
        let day = days_from_civil(2027, 1, 1) * 86_400;
        assert_eq!(
            parse_bird_stamp("2027-01-01 15:05:49.857"),
            Some(BirdStamp::Full(day + 15 * 3_600 + 5 * 60 + 49))
        );
        assert_eq!(
            parse_bird_stamp("15:05:49.857"),
            Some(BirdStamp::TimeOnly(15 * 3_600 + 5 * 60 + 49))
        );
        assert_eq!(
            parse_bird_stamp("2027-01-01"),
            Some(BirdStamp::DateOnly(day))
        );
        assert_eq!(parse_bird_stamp("Established"), None);
        assert_eq!(parse_bird_stamp(""), None);
    }

    #[test]
    fn long_time_format_keeps_info_out_of_since() {
        let out = "BIRD 3.1.8 ready.\n\
Name       Proto      Table      State  Since         Info\n\
bgp_peer1  BGP        ---        up     2027-01-01 15:05:49.857  Established\n\
  Neighbor address: 192.0.2.12\n\
\n\
bgp_peer2  BGP        ---        start  15:06:10.123  Connect\n";
        let s = parse_bird_protocols(out);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].since, "2027-01-01 15:05:49.857");
        assert_eq!(s[0].info, "Established");
        assert_eq!(s[1].since, "15:06:10.123");
        assert_eq!(s[1].info, "Connect");
    }

    #[test]
    fn session_uptime_is_the_difference_to_the_server_clock() {
        // BIRD runs in UTC: the server clock equals the real clock.
        let (since_unix, up) = session_times(
            "2027-01-01 15:05:49.857",
            "2027-01-01 15:31:22.100",
            NOW_UTC,
        )
        .unwrap();
        assert_eq!(up, 25 * 60 + 33);
        assert_eq!(since_unix, NOW_UTC - 25 * 60 - 33);
        // Time-only stamps belong to the server's current day.
        let (_, up) = session_times("15:05:49.857", "2027-01-01 15:31:22.100", NOW_UTC).unwrap();
        assert_eq!(up, 25 * 60 + 33);
        // ...or to yesterday when the time has not come yet today.
        let (_, up) = session_times("23:00:00.000", "2027-01-01 01:00:00.000", NOW_UTC).unwrap();
        assert_eq!(up, 2 * 3_600);
    }

    #[test]
    fn bird_in_another_zone_still_gives_absolute_since() {
        // BIRD runs in UTC+7: its clock reads 22:31:22 while UTC is 15:31:22.
        let (since_unix, up) =
            session_times("2027-01-01 22:05:49", "2027-01-01 22:31:22", NOW_UTC).unwrap();
        assert_eq!(up, 25 * 60 + 33);
        assert_eq!(since_unix, NOW_UTC - 25 * 60 - 33);
        // Missing server time or an unreadable stamp gives nothing rather than a wrong answer.
        assert_eq!(session_times("15:05:49", "soon", NOW_UTC), None);
        assert_eq!(session_times("?", "2027-01-01 15:31:22", NOW_UTC), None);
    }

    #[test]
    fn server_time_is_read_from_show_status() {
        let out = "BIRD 3.1.8 ready.\nBIRD 3.1.8\nRouter ID is 10.255.0.1\nCurrent server time is 2027-01-01 15:31:22.123\nLast reboot on 2027-01-01 15:00:00.000\n";
        assert_eq!(
            bird_server_time(out).as_deref(),
            Some("2027-01-01 15:31:22.123")
        );
        assert_eq!(bird_server_time("BIRD 3.1.8 ready.\n"), None);
    }

    #[test]
    fn uptime_is_a_routeros_time_span() {
        assert_eq!(format_uptime(0), "0s");
        assert_eq!(format_uptime(59), "59s");
        assert_eq!(format_uptime(3_600), "1h");
        assert_eq!(format_uptime(93_784), "1d2h3m4s");
        assert_eq!(format_uptime(604_800 + 5), "1w5s");
    }

    #[test]
    fn localized_session_shows_system_clock_time_and_uptime() {
        let mut s = vec![
            BirdBgpSession {
                bgp_state: "Established".into(),
                since: "15:05:49.857".into(),
                ..Default::default()
            },
            BirdBgpSession {
                bgp_state: "Active".into(),
                since: "15:06:00.000".into(),
                ..Default::default()
            },
        ];
        enrich_session_times(&mut s, "2027-01-01 15:31:22.100", NOW_UTC);
        // System clock is UTC+7.
        localize_session_times(&mut s, 7 * 3_600);
        assert_eq!(s[0].since, "2027-01-01 22:05:49");
        assert_eq!(s[0].uptime, "25m33s");
        // A session that is not up has a `since`, but no uptime.
        assert_eq!(s[1].since, "2027-01-01 22:06:00");
        assert_eq!(s[1].uptime, "");
        // Unknown times are left alone.
        let mut unknown = vec![BirdBgpSession {
            bgp_state: "Established".into(),
            since: "15:05:49.857".into(),
            ..Default::default()
        }];
        localize_session_times(&mut unknown, 7 * 3_600);
        assert_eq!(unknown[0].since, "15:05:49.857");
        assert_eq!(unknown[0].uptime, "");
    }

    #[test]
    fn rendered_bird_config_prints_full_dates() {
        let conf = render_bird_config(&RoutingConfig::default(), None).expect("default config");
        assert!(conf.contains("timeformat protocol iso long;"));
        assert!(conf.contains("timeformat base iso long;"));
    }

    fn bgp_with_filters(input: &str) -> BgpConnection {
        BgpConnection {
            name: "peer1".into(),
            local_as: 65001,
            remote_as: 65002,
            remote_address: "198.51.100.1".into(),
            local_address: String::new(),
            router_id: "10.255.0.1".into(),
            cluster_id: String::new(),
            input_filter: input.into(),
            output_filter: String::new(),
            hold_time: None,
            multihop: false,
            passive: false,
            next_hop_self: false,
            route_reflector_client: false,
            password: String::new(),
            use_bfd: false,
            redistribute_static: false,
            redistribute_connected: false,
            disabled: false,
        }
    }

    #[test]
    fn set_blackhole_rule_renders_bird_blackhole_dest() {
        let cfg = RoutingConfig {
            bgp: vec![bgp_with_filters("RTBH-IN")],
            filters: vec![RoutingFilterRule {
                chain: "RTBH-IN".into(),
                prefix: "0.0.0.0/0".into(),
                action: "accept".into(),
                local_pref: None,
                med: None,
                as_path_prepend: None,
                community: None,
                rule: "set blackhole yes; accept;".into(),
                disabled: false,
            }],
            ..Default::default()
        };
        let bird = render_bird_config(&cfg, None).unwrap();
        assert!(bird.contains("filter oros_chain_RTBH_IN"), "{bird}");
        assert!(bird.contains("dest = RTD_BLACKHOLE;"), "{bird}");
        // Without the blackhole statement nothing changes.
        let mut plain = cfg.clone();
        plain.filters[0].rule = "accept;".into();
        assert!(
            !render_bird_config(&plain, None)
                .unwrap()
                .contains("RTD_BLACKHOLE")
        );
    }

    #[test]
    fn modify_only_filter_rule_falls_through_to_next_rule() {
        // RouterOS: a rule that only sets attributes (no accept/reject) modifies the
        // route and evaluation continues with the next rule in the chain. It must not
        // turn into an accept, or a later reject rule would never be reached.
        let row = |rule: &str| {
            BTreeMap::from([
                ("chain".to_string(), "isp-in".to_string()),
                ("rule".to_string(), rule.to_string()),
            ])
        };
        let tables = BTreeMap::from([(
            "routing/filter/rule".to_string(),
            vec![
                row("if (dst in 10.0.0.0/8) { set bgp-local-pref 200; }"),
                row("if (dst in 10.0.0.0/8) { reject; }"),
                row("if (dst in 192.168.0.0/16) { set bgp-local-pref 150; } else { reject; }"),
            ],
        )]);
        let cfg = routing_config_from_tables(&tables);
        let bird = render_bird_config(&cfg, None).unwrap();
        assert!(
            bird.contains("bgp_local_pref = 200;\n    }"),
            "modify-only rule must close without accept:\n{bird}"
        );
        assert!(
            bird.contains("bgp_local_pref = 150;\n    } else {\n        reject;\n    }"),
            "modify-only then-branch must keep the else reject:\n{bird}"
        );
        assert!(
            !bird.contains("accept;"),
            "no rule in this chain accepts, so the filter must not either:\n{bird}"
        );
    }

    #[test]
    fn blackhole_detection_only_looks_at_then_branch() {
        assert!(rule_sets_blackhole("set blackhole yes; accept;"));
        assert!(rule_sets_blackhole(
            "if (dst in 10.0.0.0/8) { set blackhole=yes; accept }"
        ));
        assert!(!rule_sets_blackhole("set blackhole no; accept;"));
        assert!(!rule_sets_blackhole("accept; else { set blackhole yes; }"));
        assert!(!rule_sets_blackhole(""));
    }

    #[test]
    fn bird_filter_names_map_back_to_configured_chains() {
        let chains = vec!["RTBH-IN".to_string(), "isp-out".to_string()];
        assert_eq!(chain_display_name("oros_chain_RTBH_IN", &chains), "RTBH-IN");
        assert_eq!(
            chain_display_name("oros_chain_isp_out_as65001", &chains),
            "isp-out"
        );
        assert_eq!(chain_display_name("REJECT", &chains), "REJECT");
        assert_eq!(chain_display_name("", &chains), "");
    }

    #[test]
    fn renders_hybrid_bird3_bgp_and_frr_mpls_and_denies_missing_filter_chain() {
        let cfg = RoutingConfig {
            bgp: vec![BgpConnection {
                name: "isp1".into(),
                local_as: 65001,
                remote_as: 65002,
                remote_address: "198.51.100.1".into(),
                local_address: String::new(),
                router_id: "10.255.0.1".into(),
                cluster_id: String::new(),
                input_filter: "isp-in".into(),
                output_filter: "missing-out".into(),
                hold_time: Some(180),
                multihop: false,
                passive: false,
                next_hop_self: true,
                route_reflector_client: false,
                password: String::new(),
                use_bfd: true,
                redistribute_static: true,
                redistribute_connected: false,
                disabled: false,
            }],
            ospf: vec![OspfArea {
                name: "backbone".into(),
                area_id: "0.0.0.0".into(),
                networks: vec!["10.0.0.0/24".into()],
                interfaces: Vec::new(),
                passive_interfaces: vec!["ether2".into()],
                redistribute_static: false,
                router_id: "10.255.0.1".into(),
                disabled: false,
            }],
            filters: vec![RoutingFilterRule {
                chain: "isp-in".into(),
                prefix: "0.0.0.0/0".into(),
                action: "accept".into(),
                local_pref: Some(200),
                med: Some(50),
                as_path_prepend: None,
                community: Some("65001:100".into()),
                rule: String::new(),
                disabled: false,
            }],
            bfd: vec![BfdConfig {
                interface: "ether1".into(),
                min_tx_ms: 300,
                min_rx_ms: 300,
                multiplier: 3,
            }],
            rpki: vec![RpkiCache {
                address: "10.0.0.53".into(),
                port: 3323,
                preference: 1,
            }],
            mpls_ldp: Some(MplsLdpConfig {
                router_id: "10.255.0.1".into(),
                interfaces: vec!["ether1".into()],
                transport_address: "10.255.0.1".into(),
                disabled: false,
            }),
        };

        let bird = render_bird_config(&cfg, None).unwrap();
        assert!(bird.contains("router id 10.255.0.1;"));
        assert!(bird.contains("protocol bgp bgp_isp1"));
        assert!(bird.contains("local as 65001;"));
        assert!(bird.contains("neighbor 198.51.100.1 as 65002;"));
        assert!(bird.contains("bfd on;"));
        assert!(bird.contains("next hop self;"));
        assert!(bird.contains("filter oros_chain_isp_in"));
        assert!(bird.contains("bgp_local_pref = 200;"));
        assert!(bird.contains("bgp_med = 50;"));
        assert!(bird.contains("bgp_community.add((65001, 100));"));
        // Referenced non-existent chain must explicitly reject all
        assert!(
            bird.contains("filter oros_chain_missing_out {\n    # Referenced chain has no rules")
        );
        assert!(bird.contains("protocol rpki rpki_1"));

        // If real BIRD 3 binary is installed on the test host, validate syntax with `bird -p`!
        if Path::new(BIRD_BIN).exists() {
            let tmp = std::env::temp_dir().join("openros-test-bird3.conf");
            std::fs::write(&tmp, &bird).unwrap();
            let check = validate_bird_config_file(&tmp);
            let _ = std::fs::remove_file(&tmp);
            assert!(
                check.is_ok(),
                "bird -p rejected generated config: {check:?}\n{bird}"
            );
        }

        // FRR owns OSPF + BFD + MPLS LDP (no router bgp collision!)
        let frr = render_frr_config(&cfg).unwrap();
        assert!(!frr.contains("router bgp"));
        assert!(frr.contains("router ospf"));
        assert!(frr.contains("mpls ldp"));
        assert!(frr.contains("profile oros_ether1"));

        let existing = "hostname custom-rtr\n! manual note\n";
        let merged = merge_managed_frr_block(existing, &frr);
        assert!(merged.starts_with("hostname custom-rtr\n! manual note\n"));
        let replaced = merge_managed_frr_block(
            &merged,
            "! BEGIN OpenROS managed routing\n! END OpenROS managed routing\n",
        );
        assert!(replaced.contains("hostname custom-rtr"));
        assert!(!replaced.contains("mpls ldp"));
    }

    #[test]
    fn parses_bird3_show_protocols_all() {
        let sample = "\
BIRD 3.1.8 ready.
Name       Proto      Table      State  Since         Info
device1    Device     ---        up     03:39:19.118  
  Created:            03:39:19.118

bgp_isp1   BGP        ---        up     03:39:19.118  Established
  Description:        isp1
  BGP state:          Established
    Neighbor address: 198.51.100.1
    Neighbor AS:      65002
    Local AS:         65001
    Neighbor ID:      10.255.0.2
    Hold timer:       150.1/180
  Channel ipv4
    State:          UP
    Routes:         142 imported, 3 exported, 140 preferred
    Input filter:   oros_chain_isp_in
    Output filter:  REJECT
";
        let parsed = parse_bird_protocols(sample);
        assert_eq!(parsed.len(), 1);
        let s = &parsed[0];
        assert_eq!(s.protocol, "bgp_isp1");
        assert_eq!(s.description, "isp1");
        assert_eq!(s.bgp_state, "Established");
        assert_eq!(s.neighbor_address, "198.51.100.1");
        assert_eq!(s.neighbor_as, 65002);
        assert_eq!(s.local_as, 65001);
        assert_eq!(s.neighbor_id, "10.255.0.2");
        assert_eq!(s.imported_routes, 142);
        assert_eq!(s.exported_routes, 3);
        assert_eq!(s.preferred_routes, 140);
        assert_eq!(s.input_filter, "oros_chain_isp_in");
    }

    #[test]
    fn frr_config_rejects_injection_via_unvalidated_network_interface_fields() {
        // FRR's `frr.conf` is Cisco-style, line-based -- unlike `swanctl.conf`/BIRD (brace-
        // delimited), a bare newline is enough to end the current statement and start a
        // completely new, top-level one. `o.networks`/`o.interfaces`/`o.passive_interfaces`,
        // `bfd.interface`, and MPLS LDP's `interfaces`/`transport-address` used to go into
        // `format!()` with zero validation.
        let base = RoutingConfig {
            bgp: Vec::new(),
            ospf: vec![OspfArea {
                name: "backbone".into(),
                area_id: "0.0.0.0".into(),
                networks: vec!["10.0.0.0/24".into()],
                interfaces: Vec::new(),
                passive_interfaces: Vec::new(),
                redistribute_static: false,
                router_id: String::new(),
                disabled: false,
            }],
            filters: Vec::new(),
            bfd: Vec::new(),
            rpki: Vec::new(),
            mpls_ldp: None,
        };

        let injected_network =
            "10.0.0.0/24\nexit\nrouter bgp 65000\n neighbor 1.2.3.4 remote-as 1".to_string();
        let mut evil_network = base.clone();
        evil_network.ospf[0].networks = vec![injected_network];
        assert!(
            render_frr_config(&evil_network).is_err(),
            "an OSPF network containing a newline must not reach a brand new top-level statement"
        );

        let mut evil_iface = base.clone();
        evil_iface.ospf[0].interfaces = vec!["ether1\nrouter bgp 65000".into()];
        assert!(render_frr_config(&evil_iface).is_err());

        let mut evil_passive = base.clone();
        evil_passive.ospf[0].passive_interfaces = vec!["ether1\nrouter bgp 65000".into()];
        assert!(render_frr_config(&evil_passive).is_err());

        let mut evil_bfd = base.clone();
        evil_bfd.bfd = vec![BfdConfig {
            interface: "ether1\nexit\nrouter bgp 65000".into(),
            min_tx_ms: 300,
            min_rx_ms: 300,
            multiplier: 3,
        }];
        assert!(render_frr_config(&evil_bfd).is_err());

        let mut evil_ldp = base.clone();
        evil_ldp.mpls_ldp = Some(MplsLdpConfig {
            router_id: "10.255.0.1".into(),
            interfaces: vec!["ether1\nrouter bgp 65000".into()],
            transport_address: String::new(),
            disabled: false,
        });
        assert!(render_frr_config(&evil_ldp).is_err());

        let mut evil_ldp_transport = base.clone();
        evil_ldp_transport.mpls_ldp = Some(MplsLdpConfig {
            router_id: "10.255.0.1".into(),
            interfaces: Vec::new(),
            transport_address: "10.255.0.1\nrouter bgp 65000".into(),
            disabled: false,
        });
        assert!(render_frr_config(&evil_ldp_transport).is_err());

        // Legitimate, normal-looking values still render fine.
        assert!(render_frr_config(&base).is_ok());
    }

    #[test]
    fn canonical_routeros_durations_reach_bgp_and_bfd() {
        let row = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>()
        };
        for (raw, secs) in [
            ("180", 180),
            ("180s", 180),
            ("3m", 180),
            ("00:03:00", 180),
            ("1m30s", 90),
        ] {
            let tables = BTreeMap::from([(
                "routing/bgp/connection".to_string(),
                vec![row(&[("name", "peer1"), ("hold-time", raw)])],
            )]);
            let cfg = routing_config_from_tables(&tables);
            assert_eq!(cfg.bgp[0].hold_time, Some(secs), "hold-time={raw}");
        }
        for (raw, ms) in [
            ("300", 300),
            ("300ms", 300),
            ("1s", 1_000),
            ("00:00:01", 1_000),
            ("1s500ms", 1_500),
        ] {
            let tables = BTreeMap::from([(
                "routing/bfd/configuration".to_string(),
                vec![row(&[
                    ("interfaces", "ether1"),
                    ("min-tx", raw),
                    ("min-rx", raw),
                ])],
            )]);
            let cfg = routing_config_from_tables(&tables);
            assert_eq!(cfg.bfd[0].min_tx_ms, ms, "min-tx={raw}");
            assert_eq!(cfg.bfd[0].min_rx_ms, ms, "min-rx={raw}");
        }
    }
}
