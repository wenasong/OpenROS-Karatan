//! Linux next-20261229 (`linux-next`) native helpers, parsers, `dnsmasq` renderer, and `LinuxBackend` (`rtnetlink`).
//!
//! Pure parsers (`parse_proc_meminfo`, `parse_proc_uptime`, `deterministic_port_names`,
//! `render_dnsmasq_config`) are compiled on all platforms so they are tested on macOS and Linux.
//! The Netlink [`LinuxBackend`] is compiled on `#[cfg(target_os = "linux")]`.

use std::collections::BTreeMap;

use crate::StateSnapshot;

/// Parse `/proc/meminfo` returning `(free_or_available_kib, total_kib)`.
pub fn parse_proc_meminfo(raw: &str) -> (u64, u64) {
    let mut total = 0u64;
    let mut available = None;
    let mut free = 0u64;

    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total = val,
            "MemAvailable:" => available = Some(val),
            "MemFree:" => free = val,
            _ => {}
        }
    }
    (available.unwrap_or(free), total)
}

/// Parse `/proc/uptime` returning integer uptime seconds.
pub fn parse_proc_uptime(raw: &str) -> u64 {
    raw.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .map(|v| v.max(0.0) as u64)
        .unwrap_or(0)
}

/// Deterministically map physical NICs `(os_name, pci_or_bus_path, ifindex)` to `ether1`, `ether2`, …
///
/// Mirrors OpenROS's deterministic port naming: physical Ethernet ports are sorted by their
/// hardware bus path (e.g. PCI slot `0000:00:03.0`) with `ifindex` as tie-breaker so names stay
/// stable across boots and when adding extra NICs.
pub fn deterministic_port_names(raw_ports: &[(String, String, u32)]) -> Vec<(String, String)> {
    let mut sorted: Vec<&(String, String, u32)> = raw_ports.iter().collect();
    sorted.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    sorted
        .into_iter()
        .enumerate()
        .map(|(i, (os_name, _, _))| (os_name.clone(), format!("ether{}", i + 1)))
        .collect()
}

/// Expand a pool range string like `"192.168.88.100-192.168.88.199"`, `"10.10.0.0/24"`, or `"10.10.0.5"` into `(start, end)`.
pub fn parse_pool_range(range: &str) -> Result<(std::net::Ipv4Addr, std::net::Ipv4Addr), String> {
    let trimmed = range.trim();
    if let Some((start_s, end_s)) = trimmed.split_once('-') {
        let start: std::net::Ipv4Addr = start_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid pool start IP '{start_s}'"))?;
        let end: std::net::Ipv4Addr = end_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid pool end IP '{end_s}'"))?;
        if u32::from(end) < u32::from(start) {
            return Err(format!("pool range '{trimmed}' ends before it starts"));
        }
        Ok((start, end))
    } else if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
        let ip: std::net::Ipv4Addr = ip_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid pool CIDR IP '{ip_s}'"))?;
        let pfx: u32 = pfx_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid pool CIDR prefix '{pfx_s}'"))?;
        if pfx > 32 {
            return Err(format!("pool CIDR prefix '{pfx}' out of range"));
        }
        let mask = if pfx == 0 { 0u32 } else { !0u32 << (32 - pfx) };
        let net = u32::from(ip) & mask;
        let bcast = net | !mask;
        if pfx >= 31 {
            Ok((
                std::net::Ipv4Addr::from(net),
                std::net::Ipv4Addr::from(bcast),
            ))
        } else {
            Ok((
                std::net::Ipv4Addr::from(net + 1),
                std::net::Ipv4Addr::from(bcast - 1),
            ))
        }
    } else {
        let ip: std::net::Ipv4Addr = trimmed
            .parse()
            .map_err(|_| format!("invalid pool IP '{trimmed}'"))?;
        Ok((ip, ip))
    }
}

/// Split a RouterOS gateway into its address part and optional `%interface`
/// scope, e.g. `fe80::1%ether1` -> `("fe80::1", Some("ether1"))`.
fn split_gateway_scope(gateway: &str) -> Result<(&str, Option<&str>), String> {
    let gateway = gateway.trim();
    match gateway.split_once('%') {
        Some((address, interface)) => {
            let interface = interface.trim();
            if address.trim().is_empty() || interface.is_empty() || interface.contains('%') {
                return Err(format!("invalid gateway '{gateway}'"));
            }
            Ok((address.trim(), Some(interface)))
        }
        None => Ok((gateway, None)),
    }
}

/// Parse an IPv4 route gateway: an address, `address%interface`, or a bare
/// interface name. Returns `(address, interface)`.
pub fn parse_ipv4_gateway(
    gateway: &str,
) -> Result<(Option<std::net::Ipv4Addr>, Option<&str>), String> {
    let (address, interface) = split_gateway_scope(gateway)?;
    match address.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => Ok((Some(ip), interface)),
        Err(_) if interface.is_none() && !address.is_empty() => Ok((None, Some(address))),
        Err(_) => Err(format!("invalid IPv4 gateway '{gateway}'")),
    }
}

/// Parse an IPv6 route gateway: an address, `address%interface`, or a bare
/// interface name. A link-local address requires its `%interface` scope.
pub fn parse_ipv6_gateway(
    gateway: &str,
) -> Result<(Option<std::net::Ipv6Addr>, Option<&str>), String> {
    let (address, interface) = split_gateway_scope(gateway)?;
    match address.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => {
            if ip.is_unicast_link_local() && interface.is_none() {
                return Err(format!(
                    "link-local IPv6 gateway '{gateway}' needs an interface, e.g. '{gateway}%ether1'"
                ));
            }
            Ok((Some(ip), interface))
        }
        Err(_) if interface.is_none() && !address.is_empty() => Ok((None, Some(address))),
        Err(_) => Err(format!("invalid IPv6 gateway '{gateway}'")),
    }
}

/// Render a `dnsmasq.conf` file from the router's DHCP server, pool, network, lease, and DNS state.
pub fn render_dnsmasq_config(state: &StateSnapshot) -> String {
    let mut lines = vec![
        "# Generated by OpenROS-Rust".to_string(),
        "no-resolv".to_string(),
        "bind-dynamic".to_string(),
        "dhcp-leasefile=/run/dnsmasq.leases".to_string(),
    ];

    if state.dns.allow_remote_requests {
        lines.push("# allow-remote-requests=yes (listening on all interfaces)".to_string());
    } else {
        lines.push("listen-address=127.0.0.1".to_string());
    }

    for srv in &state.dns.servers {
        lines.push(format!("server={srv}"));
    }

    for rec in &state.dns_static {
        if !rec.disabled {
            lines.push(format!("host-record={},{}", rec.name, rec.address));
        }
    }

    let pools: BTreeMap<&str, &str> = state
        .pools
        .iter()
        .map(|p| (p.name.as_str(), p.ranges.as_str()))
        .collect();

    for srv in &state.dhcp_servers {
        if srv.disabled {
            continue;
        }
        let tag = format!("srv_{}", srv.name);
        lines.push(format!("interface={}", srv.interface));
        if let Some(ranges) = pools.get(srv.address_pool.as_str()) {
            for part in ranges.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok((start, end)) = parse_pool_range(part) {
                    lines.push(format!(
                        "dhcp-range=set:{tag},{start},{end},{}",
                        srv.lease_time
                    ));
                }
            }
        }
    }

    for net in &state.dhcp_networks {
        if !net.gateway.is_empty() {
            lines.push(format!("dhcp-option=option:router,{}", net.gateway));
        }
        if !net.dns_server.is_empty() {
            lines.push(format!("dhcp-option=option:dns-server,{}", net.dns_server));
        }
        if !net.domain.is_empty() {
            lines.push(format!("domain={}", net.domain));
        }
    }

    for lease in &state.dhcp_leases {
        if !lease.disabled {
            lines.push(format!("dhcp-host={},{}", lease.mac_address, lease.address));
        }
    }

    lines.push(String::new());
    lines.join("\n")
}

/// Classify a netlink route protocol number (`rtm_protocol`) as `(label, dynamic)`.
///
/// Routes that OpenROS installs itself use `boot` (and `static`); everything a daemon or the
/// kernel installs (BIRD/BGP, DHCP, connected, OSPF, ...) is dynamic, like in RouterOS.
/// BIRD (protocol 12) is only configured for BGP, so it is reported as `bgp`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn classify_route_protocol(proto: u8) -> (&'static str, bool) {
    match proto {
        0 | 3 | 4 => ("static", false), // unspec, boot, static
        1 => ("redirect", true),
        2 => ("connect", true), // kernel
        9 => ("ra", true),
        12 | 186 => ("bgp", true), // bird, bgp
        16 => ("dhcp", true),
        42 => ("babel", true),
        187 => ("isis", true),
        188 => ("ospf", true),
        189 => ("rip", true),
        192 => ("eigrp", true),
        _ => ("dynamic", true),
    }
}

/// `true` if some *other* active (non-disabled) route already claims the exact
/// `(dst_address, distance, gateway)` triple. Same dst+distance with a
/// *different* gateway is ECMP (RouterOS installs both legs and hashes new
/// connections over them), so it must not collide; an exact duplicate would
/// be a useless second copy of one leg. `exclude_id` is the route being
/// edited via `set`, so it never collides with itself.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn route_collides(
    routes: &[crate::RouteRecord],
    exclude_id: Option<&str>,
    dst: &str,
    distance: u8,
    gateway: &str,
) -> bool {
    routes.iter().any(|r| {
        Some(r.id.as_str()) != exclude_id
            && !r.disabled
            && r.dst_address == dst
            && r.distance == distance
            && r.gateway == gateway
    })
}

/// One kernel next hop after recursive gateway resolution.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedHop {
    pub gateway: Option<std::net::Ipv4Addr>,
    pub interface: String,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn ipv4_in_cidr(ip: std::net::Ipv4Addr, cidr: &str) -> Option<u8> {
    let (std::net::IpAddr::V4(net), prefix) = openros_model::Value::parse_cidr(cidr)? else {
        return None;
    };
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask == u32::from(net) & mask).then_some(prefix)
}

/// Resolve a route's gateway to an on-link next hop, RouterOS style: a
/// gateway on a connected subnet resolves directly; any other gateway is
/// resolved through the best covering route whose scope is at most this
/// route's target-scope (longest prefix, then lowest distance/scope),
/// recursively. Returns None when nothing resolves it -- the route is then
/// inactive, never a raw netlink error.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn resolve_route_gateway(
    routes: &[crate::RouteRecord],
    addresses: &[crate::IpAddressRecord],
    route: &crate::RouteRecord,
) -> Option<ResolvedHop> {
    fn inner(
        routes: &[crate::RouteRecord],
        addresses: &[crate::IpAddressRecord],
        route: &crate::RouteRecord,
        visited: &mut Vec<String>,
    ) -> Option<ResolvedHop> {
        if visited.len() > 8 || visited.contains(&route.id) {
            return None;
        }
        visited.push(route.id.clone());
        let (gw_ip, gw_iface) = parse_ipv4_gateway(&route.gateway).ok()?;
        let Some(gw_ip) = gw_ip else {
            // Bare interface gateway: on-link by definition.
            return gw_iface.map(|iface| ResolvedHop {
                gateway: None,
                interface: iface.to_string(),
            });
        };
        if let Some(iface) = gw_iface {
            return Some(ResolvedHop {
                gateway: Some(gw_ip),
                interface: iface.to_string(),
            });
        }
        for a in addresses.iter().filter(|a| !a.disabled) {
            if ipv4_in_cidr(gw_ip, &a.address).is_some() {
                return Some(ResolvedHop {
                    gateway: Some(gw_ip),
                    interface: a.interface.clone(),
                });
            }
        }
        let mut candidates: Vec<(u8, u8, u8, &crate::RouteRecord)> = routes
            .iter()
            .filter(|r| {
                !r.disabled
                    && r.active
                    && !r.blackhole
                    && r.id != route.id
                    && r.scope <= route.target_scope
            })
            .filter_map(|r| {
                ipv4_in_cidr(gw_ip, &r.dst_address).map(|prefix| (prefix, r.distance, r.scope, r))
            })
            .collect();
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(a.1.cmp(&b.1))
                .then(a.2.cmp(&b.2))
                .then(a.3.id.cmp(&b.3.id))
        });
        let (_, _, _, via) = candidates.first()?;
        inner(routes, addresses, via, visited)
    }
    inner(routes, addresses, route, &mut Vec::new())
}

/// A kernel route to install: one (dst, distance) group with every resolved
/// ECMP leg. Legs that are disabled, check-gateway-down or unresolved are
/// omitted; a group with no legs installs nothing.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedRoute {
    pub dst_address: String,
    pub distance: u8,
    pub blackhole: bool,
    pub hops: Vec<ResolvedHop>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn plan_kernel_routes(
    routes: &[crate::RouteRecord],
    addresses: &[crate::IpAddressRecord],
) -> Vec<PlannedRoute> {
    let mut groups: std::collections::BTreeMap<(String, u8), PlannedRoute> =
        std::collections::BTreeMap::new();
    for r in routes.iter().filter(|r| !r.disabled && !r.dynamic) {
        let entry = groups
            .entry((r.dst_address.clone(), r.distance))
            .or_insert_with(|| PlannedRoute {
                dst_address: r.dst_address.clone(),
                distance: r.distance,
                blackhole: r.blackhole,
                hops: Vec::new(),
            });
        if r.blackhole || !r.active {
            continue;
        }
        if let Some(hop) = resolve_route_gateway(routes, addresses, r)
            && !entry.hops.contains(&hop)
        {
            entry.hops.push(hop);
        }
    }
    groups
        .into_values()
        .filter(|g| g.blackhole || !g.hops.is_empty())
        .collect()
}

/// How long a kernel route table that took `cost` to read may be reused.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn route_cache_ttl(cost: std::time::Duration) -> Option<std::time::Duration> {
    use std::time::Duration;
    (cost >= Duration::from_millis(20)).then(|| (cost * 10).min(Duration::from_secs(5)))
}

/// Merge configured routes with the routes currently present in the kernel.
///
/// Configured routes come first and keep their id. Kernel routes get an id derived from their
/// destination and gateway, never from their position: with positional ids a single BGP change
/// renumbers every following route, so clients reload the whole table and an id read a moment
/// ago may point to another route.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn merge_ipv4_routes(
    mut routes: Vec<crate::RouteRecord>,
    kernel_routes: Vec<crate::RouteRecord>,
) -> Vec<crate::RouteRecord> {
    use std::collections::HashSet;
    use std::hash::{DefaultHasher, Hash, Hasher};

    // Above every hashed WinBox id (31 bits) and below the reserved `*FFFFFFxx` ids.
    const ID_BASE: u32 = 0x8000_0000;
    const ID_SPAN: u32 = 0x7000_0000;

    let configured: HashSet<(String, String)> = routes
        .iter()
        .map(|r| (r.dst_address.clone(), r.gateway.clone()))
        .collect();
    // The kernel legs of a configured group carry the *resolved* gateway, which differs from a
    // configured recursive gateway; the configured rows already represent the group.
    let configured_groups: HashSet<(String, u8)> = routes
        .iter()
        .filter(|r| !r.disabled)
        .map(|r| (r.dst_address.clone(), r.distance))
        .collect();
    let mut used_ids: HashSet<u32> = HashSet::with_capacity(kernel_routes.len());
    let mut seen: HashSet<(String, String)> = HashSet::with_capacity(kernel_routes.len());
    for mut k in kernel_routes {
        let key = (k.dst_address.clone(), k.gateway.clone());
        if configured.contains(&key)
            || configured_groups.contains(&(k.dst_address.clone(), k.distance))
        {
            continue;
        }
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        if !seen.insert(key) {
            continue;
        }
        let mut slot = (hasher.finish() % u64::from(ID_SPAN)) as u32;
        while !used_ids.insert(slot) {
            slot = (slot + 1) % ID_SPAN;
        }
        k.id = format!("*{:X}", ID_BASE + slot);
        routes.push(k);
    }
    routes
}

/// Merge saved IPv4 address records with the addresses currently present in the kernel.
///
/// `kernel_addrs` holds `(interface, cidr, peer)` tuples. Saved records keep their order and
/// are listed when present in the kernel or disabled; kernel-only addresses are appended as
/// dynamic. Every returned record has a unique `id`: WinBox keys rows by id, so two records
/// sharing one id would show up as a single row.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn merge_ipv4_records(
    shadow_addrs: &[crate::IpAddressRecord],
    kernel_addrs: Vec<(String, String, Option<String>)>,
) -> Vec<crate::IpAddressRecord> {
    use std::collections::BTreeSet;

    let mut out: Vec<crate::IpAddressRecord> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut used_ids: BTreeSet<String> = BTreeSet::new();
    let mut dyn_idx = 1u64;

    // Next free `*D<n>` id that is not used by any record listed so far.
    let mut next_dyn_id = |used: &mut BTreeSet<String>| -> String {
        loop {
            let cand = format!("*D{dyn_idx:X}");
            dyn_idx += 1;
            if used.insert(cand.clone()) {
                return cand;
            }
        }
    };

    // Keep saved/configured addresses in their stable order first
    for s in shadow_addrs {
        let present = kernel_addrs
            .iter()
            .any(|(iface, cidr, _)| iface == &s.interface && cidr == &s.address);
        if present || s.disabled {
            seen.insert((s.interface.clone(), s.address.clone()));
            let mut rec = s.clone();
            if rec.network.is_empty() {
                rec.network = crate::compute_ipv4_network(&rec.address);
            }
            if rec.id.is_empty() || !used_ids.insert(rec.id.clone()) {
                rec.id = next_dyn_id(&mut used_ids);
            }
            out.push(rec);
        }
    }

    // Append any kernel addresses not in shadow (e.g. DHCP or pre-existing)
    for (iface, cidr, peer) in kernel_addrs {
        if seen.insert((iface.clone(), cidr.clone())) {
            let net = peer.unwrap_or_else(|| crate::compute_ipv4_network(&cidr));
            out.push(crate::IpAddressRecord {
                id: next_dyn_id(&mut used_ids),
                address: cidr,
                network: net,
                interface: iface,
                dynamic: true,
                disabled: false,
                comment: String::new(),
            });
        }
    }
    out
}

/// DHCP clients a restore has to stop and to start. A running client whose settings do not
/// change is left alone, because restarting it releases its lease.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn dhcp_restore_plan<'a>(
    old: &'a [crate::DhcpClientRecord],
    new: &'a [crate::DhcpClientRecord],
    running: impl Fn(&str) -> bool,
) -> (Vec<&'a str>, Vec<&'a crate::DhcpClientRecord>) {
    let same = |a: &crate::DhcpClientRecord, b: &crate::DhcpClientRecord| {
        !a.disabled
            && !b.disabled
            && a.interface == b.interface
            && a.add_default_route == b.add_default_route
            && a.use_peer_dns == b.use_peer_dns
    };
    let stop = old
        .iter()
        .filter(|o| !o.disabled && !new.iter().any(|n| same(o, n)))
        .map(|o| o.interface.as_str())
        .collect();
    let start = new
        .iter()
        .filter(|n| !n.disabled && !(running(&n.interface) && old.iter().any(|o| same(o, n))))
        .collect();
    (stop, start)
}

/// Names of the interfaces the configuration keeps disabled, whatever their kind.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn disabled_interfaces(snap: &crate::StateSnapshot) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    out.extend(
        snap.interfaces
            .iter()
            .filter(|i| i.disabled)
            .map(|i| i.name.clone()),
    );
    out.extend(
        snap.bridges
            .iter()
            .filter(|b| b.disabled)
            .map(|b| b.name.clone()),
    );
    out.extend(
        snap.vlans
            .iter()
            .filter(|v| v.disabled)
            .map(|v| v.name.clone()),
    );
    for tbl in [
        "interface/wireguard",
        "interface/vxlan",
        "interface/bonding",
        "interface/macvlan",
        "interface/veth",
        "interface/vrrp",
        "interface/gre",
        "interface/ipip",
        "interface/6to4",
    ] {
        for r in snap.generic_tables.get(tbl).into_iter().flatten() {
            if r.get("disabled").map(String::as_str) == Some("yes")
                && let Some(name) = r.get("name").filter(|n| !n.is_empty())
            {
                out.insert(name.clone());
            }
        }
    }
    out
}

/// DHCP clients as a restore has to run them: none on a disabled interface, because the
/// client's hook brings the link up again.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn dhcp_clients_for_restore(snap: &crate::StateSnapshot) -> Vec<crate::DhcpClientRecord> {
    let down = disabled_interfaces(snap);
    let mut clients = snap.dhcp_clients.clone();
    for c in &mut clients {
        c.disabled |= down.contains(&c.interface);
    }
    clients
}

#[cfg(target_os = "linux")]
pub mod native {
    use super::{parse_ipv6_gateway, route_collides};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;
    use std::str::FromStr;
    use std::sync::Mutex;
    use std::time::Instant;

    use futures::TryStreamExt;
    use netlink_packet_route::address::AddressAttribute;
    use netlink_packet_route::link::{
        InfoData, InfoKind, InfoVrf, LinkAttribute, LinkFlag, LinkInfo,
    };
    use netlink_packet_route::neighbour::{NeighbourAttribute, NeighbourState};
    use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteNextHop, RouteProtocol};
    use rtnetlink::{Handle, IpVersion, new_connection};
    use tokio::runtime::Runtime;

    use crate::{
        AddressListRecord, ArpRecord, BridgePortRecord, BridgePortUpdate, BridgeRecord,
        BridgeUpdate, DhcpClientRecord, DhcpLeaseRecord, DhcpNetworkRecord, DhcpServerRecord,
        DnsSettings, DnsStaticRecord, FirewallRuleRecord, InterfaceListMemberRecord,
        InterfaceListRecord, InterfaceRecord, IpAddressRecord, IpPoolRecord, Ipv6AddressRecord,
        Ipv6RouteRecord, MockBackend, ResourceSnapshot, RouteRecord, StateSnapshot, SystemBackend,
        VlanRecord, VlanUpdate, VrfRecord, check_vrf_add, expand_vlan_ids,
    };

    use super::{deterministic_port_names, parse_proc_meminfo, parse_proc_uptime};

    fn is_kernel_ether_name(name: &str) -> bool {
        if let Some(rest) = name.strip_prefix("eth") {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
        } else {
            name.starts_with("eno")
                || name.starts_with("ens")
                || name.starts_with("enp")
                || name.starts_with("enx")
        }
    }

    fn parse_mac_bytes(mac: &str) -> Option<Vec<u8>> {
        let parts: Vec<&str> = mac.split(':').collect();
        if parts.len() != 6 {
            return None;
        }
        parts
            .into_iter()
            .map(|p| u8::from_str_radix(p, 16).ok())
            .collect()
    }

    /// Perform early boot router initialization matching original OpenROS `rc.boot` & `openros_ports.py`:
    /// - Enable router kernel sysctls (`promote_secondaries`, `keep_addr_on_down`) with IPv4/IPv6 forwarding off
    /// - Deterministically rename physical Ethernet ports (`eth0`/`ens3` -> `ether1`, `ether2`, ...)
    /// - Bring physical Ethernet ports and loopback UP so interfaces are immediately usable.
    pub fn boot_init() -> Result<Vec<(String, String)>, String> {
        let sysctls = [
            ("/proc/sys/net/ipv4/conf/all/promote_secondaries", "1\n"),
            ("/proc/sys/net/ipv4/conf/all/rp_filter", "0\n"),
            ("/proc/sys/net/ipv4/conf/default/rp_filter", "0\n"),
            ("/proc/sys/net/ipv6/conf/all/keep_addr_on_down", "1\n"),
            // Off until a firewall ruleset is loaded, see `openros_engine::apply_forwarding`.
            ("/proc/sys/net/ipv4/ip_forward", "0\n"),
            ("/proc/sys/net/ipv6/conf/all/forwarding", "0\n"),
            ("/proc/sys/net/bridge/bridge-nf-call-iptables", "0\n"),
            ("/proc/sys/net/bridge/bridge-nf-call-ip6tables", "0\n"),
            ("/proc/sys/net/bridge/bridge-nf-filter-vlan-tagged", "0\n"),
            // ECMP: hash on L4 ports too, like RouterOS per-connection ECMP,
            // so new connections to one destination spread over the legs.
            ("/proc/sys/net/ipv4/fib_multipath_hash_policy", "1\n"),
        ];
        for (path, val) in sysctls {
            if Path::new(path).exists() {
                let _ = fs::write(path, val);
            }
        }

        let mut raw_ports: Vec<(String, String, u32)> = Vec::new();
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "lo" || !path.join("device").exists() {
                    continue;
                }
                if path.join("phy80211").exists() || path.join("wireless").exists() {
                    continue;
                }
                let link_type = fs::read_to_string(path.join("type")).unwrap_or_default();
                if link_type.trim() != "1" {
                    continue;
                }
                let bus_path = fs::canonicalize(path.join("device"))
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| name.clone());
                let dev_port = fs::read_to_string(path.join("dev_port"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "0".to_string());
                let ifindex: u32 = fs::read_to_string(path.join("ifindex"))
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);
                raw_ports.push((name, format!("{bus_path}#{dev_port}"), ifindex));
            }
        }

        let mapping = deterministic_port_names(&raw_ports);
        let rt = Runtime::new().map_err(|e| format!("failed to start tokio runtime: {e}"))?;
        let handle = rt.block_on(async {
            let (conn, handle, _) =
                new_connection().map_err(|e| format!("rtnetlink connection failed: {e}"))?;
            tokio::spawn(conn);
            Ok::<Handle, String>(handle)
        })?;

        let mut renamed = Vec::new();
        rt.block_on(async {
            // Bring loopback up
            if let Ok(Some(lo)) = handle
                .link()
                .get()
                .match_name("lo".to_string())
                .execute()
                .try_next()
                .await
            {
                let _ = handle.link().set(lo.header.index).up().execute().await;
            }

            // Two-phase rename to avoid collisions when renaming eth0 -> ether1, etc.
            let mut pending: Vec<(u32, String, String)> = Vec::new();
            for (old_name, new_name) in &mapping {
                if old_name == new_name || !is_kernel_ether_name(old_name) {
                    // Already named (e.g. ether1) or custom name: just ensure it is UP.
                    if let Ok(Some(msg)) = handle
                        .link()
                        .get()
                        .match_name(old_name.clone())
                        .execute()
                        .try_next()
                        .await
                    {
                        let _ = handle.link().set(msg.header.index).up().execute().await;
                    }
                    continue;
                }
                if let Ok(Some(msg)) = handle
                    .link()
                    .get()
                    .match_name(old_name.clone())
                    .execute()
                    .try_next()
                    .await
                {
                    let idx = msg.header.index;
                    let tmp_name = format!("_orport{idx}");
                    let _ = handle.link().set(idx).down().execute().await;
                    if handle
                        .link()
                        .set(idx)
                        .name(tmp_name.clone())
                        .execute()
                        .await
                        .is_ok()
                    {
                        pending.push((idx, old_name.clone(), new_name.clone()));
                    }
                }
            }

            for (idx, old_name, new_name) in pending {
                if handle
                    .link()
                    .set(idx)
                    .name(new_name.clone())
                    .execute()
                    .await
                    .is_ok()
                {
                    let _ = handle.link().set(idx).up().execute().await;
                    renamed.push((old_name, new_name));
                }
            }
        });

        Ok(renamed)
    }

    /// Native Linux next-20261229 (`linux-next`) backend using `rtnetlink`, `/proc`, and `/sys`.
    pub struct LinuxBackend {
        rt: Runtime,
        handle: Handle,
        /// Desired/bookkeeping state mirrored alongside kernel Netlink operations.
        shadow: MockBackend,
        /// Last read of a large kernel route table, and until when it may be reused.
        route_cache: Mutex<Option<(Instant, Vec<RouteRecord>)>>,
    }

    impl LinuxBackend {
        pub fn new() -> Result<Self, String> {
            let rt = Runtime::new().map_err(|e| format!("failed to start tokio runtime: {e}"))?;
            let handle = rt.block_on(async {
                let (conn, handle, _) =
                    new_connection().map_err(|e| format!("rtnetlink connection failed: {e}"))?;
                tokio::spawn(conn);
                Ok::<Handle, String>(handle)
            })?;

            let mut shadow = MockBackend::new();
            if let Ok(hostname) = fs::read_to_string("/proc/sys/kernel/hostname") {
                let trimmed = hostname.trim();
                if !trimmed.is_empty() && trimmed != "(none)" {
                    let _ = shadow.set_identity(trimmed.to_string());
                }
            }
            let backend = Self {
                rt,
                handle,
                shadow,
                route_cache: Mutex::new(None),
            };
            Ok(backend)
        }

        /// Safely run a Netlink future whether called from sync CLI or inside an outer Tokio server
        /// (such as WinBox, ROSAPI, or REST).
        fn run_nl<F>(&self, fut: F) -> F::Output
        where
            F: std::future::Future + Send,
            F::Output: Send,
        {
            if tokio::runtime::Handle::try_current().is_ok() {
                std::thread::scope(|s| s.spawn(|| self.rt.block_on(fut)).join().unwrap())
            } else {
                self.rt.block_on(fut)
            }
        }

        fn ifindex_map(&self) -> BTreeMap<u32, String> {
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut links = handle.link().get().execute();
                let mut map = BTreeMap::new();
                while let Ok(Some(msg)) = links.try_next().await {
                    for attr in msg.attributes {
                        if let LinkAttribute::IfName(n) = attr {
                            map.insert(msg.header.index, n);
                        }
                    }
                }
                map
            })
        }

        fn find_ifindex(&self, name: &str) -> Result<u32, String> {
            // Allow selecting interface by numeric list index too (e.g. "0" -> ether1)
            let resolved_name = if let Ok(idx) = name.parse::<usize>() {
                let ifaces = self.list_interfaces();
                ifaces
                    .get(idx)
                    .map(|i| i.name.clone())
                    .ok_or_else(|| format!("interface index {idx} out of range"))?
            } else {
                name.to_string()
            };

            let handle = self.handle.clone();
            let target = resolved_name.clone();
            self.run_nl(async move {
                let mut links = handle.link().get().match_name(target.clone()).execute();
                if let Some(msg) = links
                    .try_next()
                    .await
                    .map_err(|e| format!("netlink link lookup failed: {e}"))?
                {
                    Ok(msg.header.index)
                } else {
                    Err(format!("no such kernel interface '{target}'"))
                }
            })
        }

        fn resolve_interface_name(&self, name_or_idx: &str) -> Result<String, String> {
            if let Ok(idx) = name_or_idx.parse::<usize>() {
                let ifaces = self.list_interfaces();
                ifaces
                    .get(idx)
                    .map(|i| i.name.clone())
                    .ok_or_else(|| format!("interface index {idx} out of range"))
            } else {
                Ok(name_or_idx.to_string())
            }
        }

        fn kernel_interfaces(&self) -> Result<Vec<InterfaceRecord>, String> {
            // Collect names explicitly configured in OpenROS so we only hide unconfigured Linux default stubs
            let configured: BTreeSet<String> = {
                let mut set = BTreeSet::new();
                for tbl in [
                    "interface/gre",
                    "interface/ipip",
                    "interface/6to4",
                    "interface/bonding",
                    "interface/vxlan",
                    "interface/wireguard",
                    "interface/macvlan",
                    "interface/veth",
                    "interface/vrrp",
                    "interface/eoip",
                ] {
                    for r in self.shadow.list_generic(tbl) {
                        if let Some(n) = r.get("name") {
                            set.insert(n.clone());
                        }
                    }
                }
                set
            };
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut links = handle.link().get().execute();
                let mut out = Vec::new();
                while let Some(msg) = links
                    .try_next()
                    .await
                    .map_err(|e| format!("netlink link list failed: {e}"))?
                {
                    let mut name = String::new();
                    let mut mtu = 1500u32;
                    let mut mac = String::from("00:00:00:00:00:00");
                    let mut kind = String::from("ether");
                    for attr in &msg.attributes {
                        match attr {
                            LinkAttribute::IfName(n) => name = n.clone(),
                            LinkAttribute::Mtu(m) => mtu = *m,
                            LinkAttribute::Address(bytes) if bytes.len() == 6 => {
                                mac = format!(
                                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
                                );
                            }
                            LinkAttribute::LinkInfo(infos) => {
                                for info in infos {
                                    if let LinkInfo::Kind(k) = info {
                                        kind = match k {
                                            InfoKind::Bridge => "bridge".into(),
                                            InfoKind::Vlan => "vlan".into(),
                                            InfoKind::Vrf => "vrf".into(),
                                            InfoKind::Wireguard => "wireguard".into(),
                                            InfoKind::Vxlan => "vxlan".into(),
                                            InfoKind::Bond => "bonding".into(),
                                            InfoKind::MacVlan => "macvlan".into(),
                                            InfoKind::Dummy => "dummy".into(),
                                            InfoKind::Veth => "veth".into(),
                                            InfoKind::Tun => "tun".into(),
                                            other => {
                                                let d = format!("{other:?}").to_ascii_lowercase();
                                                if d.contains("gre") {
                                                    "gre".into()
                                                } else if d.contains("ipip") {
                                                    "ipip".into()
                                                } else if d.contains("sit") {
                                                    "6to4".into()
                                                } else {
                                                    "ether".into()
                                                }
                                            }
                                        };
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if name.is_empty() || name == "lo" {
                        continue;
                    }
                    // Identify dynamic PPP / VPN server interfaces (l2tp-<user>, pptp-<user>, sstp-<user>, ovpn-<user>, pppoe-<user>, pppN)
                    if let Ok(env_raw) =
                        fs::read_to_string(format!("/run/openros-ppp-sessions/{name}.env"))
                    {
                        for line in env_raw.lines() {
                            if let Some(svc) = line.strip_prefix("SERVICE=") {
                                kind = match svc.trim() {
                                    "l2tp" => "l2tp-in".into(),
                                    "pptp" => "pptp-in".into(),
                                    "sstp" => "sstp-in".into(),
                                    "ovpn" => "ovpn-in".into(),
                                    "pppoe" => "pppoe-in".into(),
                                    _ => "ppp-in".into(),
                                };
                                break;
                            }
                        }
                    } else if kind == "ether" || kind == "tun" {
                        if name.starts_with("l2tp-") {
                            kind = "l2tp-in".into();
                        } else if name.starts_with("pptp-") {
                            kind = "pptp-in".into();
                        } else if name.starts_with("sstp-") {
                            kind = "sstp-in".into();
                        } else if name.starts_with("ovpn-") {
                            kind = "ovpn-in".into();
                        } else if name.starts_with("pppoe-") {
                            kind = "pppoe-in".into();
                        } else if name.starts_with("ppp")
                            && name[3..].chars().all(|c| c.is_ascii_digit())
                        {
                            kind = "ppp-in".into();
                        }
                    }
                    let up = msg.header.flags.contains(&LinkFlag::Up);
                    let running = msg.header.flags.contains(&LinkFlag::Running);
                    // Hide unconfigured kernel auto-created fallback tunnel/ifb/bond0 stubs
                    let is_kernel_stub = matches!(
                        name.as_str(),
                        "gre0"
                            | "gretap0"
                            | "erspan0"
                            | "ip6gre0"
                            | "ip6tnl0"
                            | "sit0"
                            | "tunl0"
                            | "ifb0"
                            | "ifb1"
                            | "bond0"
                    );
                    if is_kernel_stub && !up && !configured.contains(&name) {
                        continue;
                    }
                    out.push(InterfaceRecord {
                        name,
                        kind,
                        mtu,
                        mac,
                        running,
                        disabled: !up,
                    });
                }
                Ok(out)
            })
        }

        fn kernel_ipv4_addresses(&self) -> Result<Vec<(String, String, Option<String>)>, String> {
            let ifaces = self.ifindex_map();
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut addrs = handle.address().get().execute();
                let mut out = Vec::new();
                while let Some(msg) = addrs
                    .try_next()
                    .await
                    .map_err(|e| format!("netlink address list failed: {e}"))?
                {
                    let Some(iface) = ifaces.get(&msg.header.index) else {
                        continue;
                    };
                    if iface == "lo" {
                        continue;
                    }
                    let mut local_v4: Option<Ipv4Addr> = None;
                    let mut peer_v4: Option<Ipv4Addr> = None;
                    for attr in &msg.attributes {
                        match attr {
                            AddressAttribute::Local(IpAddr::V4(ip)) => local_v4 = Some(*ip),
                            AddressAttribute::Address(IpAddr::V4(ip)) => peer_v4 = Some(*ip),
                            _ => {}
                        }
                    }
                    let Some(ip) = local_v4.or(peer_v4) else {
                        continue;
                    };
                    if ip.is_loopback() {
                        continue;
                    }
                    let cidr = format!("{ip}/{}", msg.header.prefix_len);
                    let peer = match (local_v4, peer_v4) {
                        (Some(l), Some(p)) if msg.header.prefix_len == 32 && l != p => {
                            Some(p.to_string())
                        }
                        _ => None,
                    };
                    out.push((iface.clone(), cidr, peer));
                }
                Ok(out)
            })
        }

        fn kernel_ipv6_addresses(&self) -> Result<Vec<(String, String)>, String> {
            let ifaces = self.ifindex_map();
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut addrs = handle.address().get().execute();
                let mut out = Vec::new();
                while let Some(msg) = addrs
                    .try_next()
                    .await
                    .map_err(|e| format!("netlink IPv6 address list failed: {e}"))?
                {
                    let Some(iface) = ifaces.get(&msg.header.index) else {
                        continue;
                    };
                    if iface == "lo" {
                        continue;
                    }
                    for attr in &msg.attributes {
                        if let AddressAttribute::Address(IpAddr::V6(ip6)) = attr {
                            if ip6.is_loopback() {
                                continue;
                            }
                            out.push((iface.clone(), format!("{ip6}/{}", msg.header.prefix_len)));
                            break;
                        }
                    }
                }
                Ok(out)
            })
        }

        /// The kernel route table, read again only when the last read is too old.
        ///
        /// WinBox reads the table several times to open one window and WebFig once per page,
        /// which takes seconds with a full BGP table. Small tables are always read.
        fn recent_kernel_ipv4_routes(&self) -> Result<Vec<RouteRecord>, String> {
            let mut cache = self.route_cache.lock().expect("route cache poisoned");
            if let Some((until, routes)) = cache.as_ref()
                && Instant::now() < *until
            {
                return Ok(routes.clone());
            }
            *cache = None;
            let started = Instant::now();
            let routes = self.kernel_ipv4_routes()?;
            if let Some(ttl) = super::route_cache_ttl(started.elapsed()) {
                *cache = Some((Instant::now() + ttl, routes.clone()));
            }
            Ok(routes)
        }

        /// Forget the cached table: this router is about to change, or just changed, a route.
        fn forget_kernel_routes(&self) {
            *self.route_cache.lock().expect("route cache poisoned") = None;
        }

        fn kernel_ipv4_routes(&self) -> Result<Vec<RouteRecord>, String> {
            let ifaces = self.ifindex_map();
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut routes = handle.route().get(IpVersion::V4).execute();
                let mut out = Vec::new();
                while let Some(msg) = routes
                    .try_next()
                    .await
                    .map_err(|e| format!("netlink route list failed: {e}"))?
                {
                    // Main routing table only (254)
                    if msg.header.table != 254 {
                        continue;
                    }
                    let mut dst_ip = Ipv4Addr::UNSPECIFIED;
                    let mut gateway = String::new();
                    let mut oif_name = String::new();
                    let mut priority: u32 = 1;
                    let mut legs: Vec<(String, String)> = Vec::new();
                    for attr in &msg.attributes {
                        match attr {
                            RouteAttribute::Destination(RouteAddress::Inet(ip)) => dst_ip = *ip,
                            RouteAttribute::Gateway(RouteAddress::Inet(gw)) => {
                                gateway = gw.to_string()
                            }
                            RouteAttribute::Oif(idx) => {
                                if let Some(n) = ifaces.get(idx) {
                                    oif_name = n.clone();
                                }
                            }
                            RouteAttribute::Priority(p) => priority = *p,
                            RouteAttribute::MultiPath(hops) => {
                                for hop in hops {
                                    let mut gw = String::new();
                                    for ha in &hop.attributes {
                                        if let RouteAttribute::Gateway(RouteAddress::Inet(g)) = ha {
                                            gw = g.to_string();
                                        }
                                    }
                                    let iface = ifaces
                                        .get(&hop.interface_index)
                                        .cloned()
                                        .unwrap_or_default();
                                    legs.push((gw, iface));
                                }
                            }
                            _ => {}
                        }
                    }
                    if oif_name == "lo" {
                        continue;
                    }
                    let dst = format!("{dst_ip}/{}", msg.header.destination_prefix_length);
                    let (protocol, dynamic) =
                        super::classify_route_protocol(u8::from(msg.header.protocol));
                    // Blackhole routes (e.g. RTBH installed by BIRD) have no gateway or interface.
                    let blackhole =
                        msg.header.kind == netlink_packet_route::route::RouteType::BlackHole;
                    if legs.is_empty() {
                        legs.push((gateway, oif_name));
                    }
                    for (gateway, oif_name) in legs {
                        let gateway = if blackhole {
                            "blackhole".to_string()
                        } else if gateway.is_empty() {
                            oif_name.clone()
                        } else {
                            gateway
                        };
                        out.push(RouteRecord {
                            id: String::new(), // assigned by `merge_ipv4_routes`
                            dst_address: dst.clone(),
                            gateway,
                            interface: oif_name,
                            distance: priority.min(255) as u8,
                            blackhole,
                            dynamic,
                            protocol: protocol.to_string(),
                            disabled: false,
                            comment: String::new(),
                            scope: crate::default_route_scope(),
                            target_scope: crate::default_route_target_scope(),
                            check_gateway: String::new(),
                            active: true,
                        });
                    }
                }
                Ok(out)
            })
        }

        fn add_kernel_ipv4(
            &self,
            interface: &str,
            cidr: &str,
            peer: Option<&str>,
        ) -> Result<(), String> {
            let (IpAddr::V4(ip), prefix) = openros_model::Value::parse_cidr(cidr)
                .ok_or_else(|| format!("invalid IPv4 CIDR address '{cidr}'"))?
            else {
                return Err(format!("expected IPv4 CIDR address, got '{cidr}'"));
            };
            let index = self.find_ifindex(interface)?;
            let peer_ip = if prefix == 32 {
                peer.and_then(|p| Ipv4Addr::from_str(p).ok())
            } else {
                None
            };
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut req = handle
                    .address()
                    .add(index, IpAddr::V4(ip), prefix)
                    .replace();
                if let Some(p) = peer_ip
                    && p != ip
                {
                    req.message_mut().attributes.retain(|a| {
                        !matches!(a, AddressAttribute::Address(_) | AddressAttribute::Local(_))
                    });
                    req.message_mut()
                        .attributes
                        .push(AddressAttribute::Local(IpAddr::V4(ip)));
                    req.message_mut()
                        .attributes
                        .push(AddressAttribute::Address(IpAddr::V4(p)));
                }
                req.execute()
                    .await
                    .map_err(|e| format!("netlink address add failed: {e}"))?;
                // Ensure the interface is up so the address is active (RouterOS behavior)
                let _ = handle.link().set(index).up().execute().await;
                Ok::<(), String>(())
            })
        }

        fn del_kernel_ip(&self, interface: &str, cidr: &str) -> Result<(), String> {
            let Some((ip, prefix)) = openros_model::Value::parse_cidr(cidr) else {
                return Ok(());
            };
            let Ok(ifindex) = self.find_ifindex(interface) else {
                return Ok(());
            };
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut addrs = handle
                    .address()
                    .get()
                    .set_link_index_filter(ifindex)
                    .execute();
                while let Ok(Some(msg)) = addrs.try_next().await {
                    let matches = msg.header.prefix_len == prefix
                        && msg.attributes.iter().any(|a| {
                            matches!(a, AddressAttribute::Local(a) | AddressAttribute::Address(a) if *a == ip)
                        });
                    if matches {
                        let _ = handle.address().del(msg).execute().await;
                        break;
                    }
                }
                Ok(())
            })
        }

        /// Re-render one (dst, distance) group into the kernel: delete the
        /// static/boot kernel route for the group, then install the planned
        /// route -- a single next hop, an RTA_MULTIPATH ECMP route when
        /// several legs resolve, or nothing when no leg is active/resolved
        /// (RouterOS inactive route). DHCP/BGP/connected routes (other
        /// protocols) are never touched.
        fn render_route_group(&self, dst: &str, distance: u8) -> Result<(), String> {
            self.forget_kernel_routes();
            let routes = self.shadow.list_routes();
            let addresses = self.shadow.list_addresses();
            let planned = super::plan_kernel_routes(&routes, &addresses)
                .into_iter()
                .find(|g| g.dst_address == dst && g.distance == distance);
            let (IpAddr::V4(dst_ip), prefix) = openros_model::Value::parse_cidr(dst)
                .ok_or_else(|| format!("invalid IPv4 dst-address '{dst}'"))?
            else {
                return Err(format!("expected IPv4 dst-address, got '{dst}'"));
            };
            // Resolve hop interface names to ifindexes before going async.
            let mut hops: Vec<(Option<Ipv4Addr>, u32)> = Vec::new();
            if let Some(plan) = &planned {
                for hop in &plan.hops {
                    let oif = self.find_ifindex(&hop.interface).map_err(|_| {
                        format!("gateway interface '{}' does not exist", hop.interface)
                    })?;
                    hops.push((hop.gateway, oif));
                }
            }
            let blackhole = planned.as_ref().is_some_and(|g| g.blackhole);
            let handle = self.handle.clone();
            self.run_nl(async move {
                // Delete the previous static/boot route for this group.
                let mut existing = handle.route().get(IpVersion::V4).execute();
                let mut stale = Vec::new();
                while let Ok(Some(msg)) = existing.try_next().await {
                    if msg.header.table != 254
                        || msg.header.destination_prefix_length != prefix
                        || !matches!(
                            msg.header.protocol,
                            RouteProtocol::Static | RouteProtocol::Boot | RouteProtocol::Unspec
                        )
                    {
                        continue;
                    }
                    let dst_match = prefix == 0
                        || msg.attributes.iter().any(|a| {
                            matches!(a, RouteAttribute::Destination(RouteAddress::Inet(ip)) if *ip == dst_ip)
                        });
                    let prio = msg
                        .attributes
                        .iter()
                        .find_map(|a| match a {
                            RouteAttribute::Priority(p) => Some(*p),
                            _ => None,
                        })
                        .unwrap_or(0);
                    if dst_match && prio == u32::from(distance) {
                        stale.push(msg);
                    }
                }
                for msg in stale {
                    let _ = handle.route().del(msg).execute().await;
                }
                if planned.is_none() {
                    return Ok::<(), String>(());
                }
                let mut req = handle
                    .route()
                    .add()
                    .v4()
                    .destination_prefix(dst_ip, prefix)
                    .replace();
                if blackhole {
                    req.message_mut().header.kind =
                        netlink_packet_route::route::RouteType::BlackHole;
                } else if hops.len() == 1 {
                    let (gw, oif) = hops[0];
                    if let Some(gw) = gw {
                        req = req.gateway(gw);
                    }
                    req = req.output_interface(oif);
                } else {
                    let next_hops = hops
                        .iter()
                        .map(|(gw, oif)| {
                            let mut hop = RouteNextHop::default();
                            hop.interface_index = *oif;
                            if let Some(gw) = gw {
                                hop.attributes
                                    .push(RouteAttribute::Gateway(RouteAddress::Inet(*gw)));
                            }
                            hop
                        })
                        .collect();
                    req.message_mut()
                        .attributes
                        .push(RouteAttribute::MultiPath(next_hops));
                }
                if distance > 0 {
                    req.message_mut()
                        .attributes
                        .push(RouteAttribute::Priority(u32::from(distance)));
                }
                req.execute()
                    .await
                    .map_err(|e| format!("netlink route add failed: {e}"))
            })
        }

        /// Re-render every configured route group (boot/restore/replay and
        /// after address changes that may resolve recursive gateways).
        fn render_all_route_groups(&self) {
            let mut groups: std::collections::BTreeSet<(String, u8)> =
                std::collections::BTreeSet::new();
            for r in self.shadow.list_routes() {
                if !r.dynamic {
                    groups.insert((r.dst_address, r.distance));
                }
            }
            for (dst, distance) in groups {
                let _ = self.render_route_group(&dst, distance);
            }
        }

        fn kernel_arp(&self) -> Result<Vec<ArpRecord>, String> {
            let ifaces = self.ifindex_map();
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut neighs = handle
                    .neighbours()
                    .get()
                    .set_family(IpVersion::V4)
                    .execute();
                let mut out = Vec::new();
                let mut idx = 1u64;
                while let Some(msg) = neighs
                    .try_next()
                    .await
                    .map_err(|e| format!("netlink neighbour list failed: {e}"))?
                {
                    let mut address = String::new();
                    let mut mac = String::new();
                    for attr in &msg.attributes {
                        match attr {
                            NeighbourAttribute::Destination(addr) => {
                                address = match addr {
                                    netlink_packet_route::neighbour::NeighbourAddress::Inet(ip) => {
                                        ip.to_string()
                                    }
                                    netlink_packet_route::neighbour::NeighbourAddress::Inet6(
                                        ip,
                                    ) => ip.to_string(),
                                    other => format!("{other:?}"),
                                };
                            }
                            NeighbourAttribute::LinkLocalAddress(bytes) if bytes.len() == 6 => {
                                mac = format!(
                                    "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
                                );
                            }
                            _ => {}
                        }
                    }
                    if address.is_empty() {
                        continue;
                    }
                    let iface = ifaces
                        .get(&msg.header.ifindex)
                        .cloned()
                        .unwrap_or_else(|| format!("if{}", msg.header.ifindex));
                    let dynamic = msg.header.state != NeighbourState::Permanent;
                    let status = match msg.header.state {
                        NeighbourState::Reachable => "reachable",
                        NeighbourState::Stale => "stale",
                        NeighbourState::Delay => "delay",
                        NeighbourState::Probe => "probe",
                        NeighbourState::Permanent => "permanent",
                        NeighbourState::Failed => "failed",
                        NeighbourState::Incomplete => "incomplete",
                        NeighbourState::Noarp => "noarp",
                        _ => {
                            if mac.is_empty() {
                                "incomplete"
                            } else {
                                "reachable"
                            }
                        }
                    }
                    .to_string();
                    out.push(ArpRecord {
                        id: format!("*{idx:X}"),
                        address,
                        mac_address: mac,
                        interface: iface,
                        vrf: "main".into(),
                        status,
                        dynamic,
                        disabled: false,
                        comment: String::new(),
                    });
                    idx += 1;
                }
                Ok(out)
            })
        }
    }

    impl SystemBackend for LinuxBackend {
        fn backend_name(&self) -> &'static str {
            "linux-netlink"
        }

        fn identity(&self) -> String {
            fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s != "(none)")
                .unwrap_or_else(|| self.shadow.identity())
        }

        fn set_identity(&mut self, name: String) -> Result<(), String> {
            self.shadow.set_identity(name.clone())?;
            if Path::new("/proc/sys/kernel/hostname").exists() {
                let _ = fs::write("/proc/sys/kernel/hostname", format!("{name}\n"));
            }
            Ok(())
        }

        fn resources(&self) -> ResourceSnapshot {
            let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
            let (free_memory_kib, total_memory_kib) = parse_proc_meminfo(&meminfo);
            let uptime_raw = fs::read_to_string("/proc/uptime").unwrap_or_default();
            let uptime_secs = parse_proc_uptime(&uptime_raw);
            let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|s| format!("Linux {}", s.trim()))
                .unwrap_or_else(|_| "Linux next-20261229".into());
            ResourceSnapshot {
                version: format!("OpenROS-Rust {}", env!("CARGO_PKG_VERSION")),
                kernel,
                architecture: std::env::consts::ARCH.into(),
                uptime_secs,
                free_memory_kib,
                total_memory_kib,
                cpu_count: std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
            }
        }

        fn list_interfaces(&self) -> Vec<InterfaceRecord> {
            self.kernel_interfaces()
                .unwrap_or_else(|_| self.shadow.list_interfaces())
        }

        fn set_interface_disabled(&mut self, name: &str, disabled: bool) -> Result<(), String> {
            let down_before = super::disabled_interfaces(&self.shadow.snapshot());
            if disabled {
                // Stop the client while the link is still up: its hook brings the link up.
                stop_udhcpc(&self.resolve_interface_name(name)?);
            }
            self.set_link_state(name, disabled)?;
            if !disabled {
                self.replay_static_l3();
            }
            self.sync_dhcp_clients(&down_before);
            Ok(())
        }

        fn set_interface_mtu(&mut self, name: &str, mtu: u32) -> Result<(), String> {
            if !(68..=65535).contains(&mtu) {
                return Err(format!("invalid MTU {mtu}"));
            }
            let resolved = self.resolve_interface_name(name)?;
            let index = self.find_ifindex(&resolved)?;
            let handle = self.handle.clone();
            self.run_nl(async move {
                handle
                    .link()
                    .set(index)
                    .mtu(mtu)
                    .execute()
                    .await
                    .map_err(|e| format!("netlink mtu update failed: {e}"))
            })?;
            let _ = self.shadow.set_interface_mtu(&resolved, mtu);
            Ok(())
        }

        fn rename_interface(&mut self, old_name: &str, new_name: &str) -> Result<(), String> {
            if new_name.trim().is_empty() || new_name.len() > 15 {
                return Err(format!("invalid interface name '{new_name}'"));
            }
            let resolved = self.resolve_interface_name(old_name)?;
            let index = self.find_ifindex(&resolved)?;
            let was_up = self
                .list_interfaces()
                .iter()
                .find(|i| i.name == resolved)
                .is_some_and(|i| !i.disabled);
            let handle = self.handle.clone();
            let target_new = new_name.to_string();
            self.run_nl(async move {
                if was_up {
                    let _ = handle.link().set(index).down().execute().await;
                }
                let res = handle
                    .link()
                    .set(index)
                    .name(target_new)
                    .execute()
                    .await
                    .map_err(|e| format!("netlink rename failed: {e}"));
                if was_up {
                    let _ = handle.link().set(index).up().execute().await;
                }
                res
            })?;
            let _ = self.shadow.rename_interface(&resolved, new_name);
            if was_up {
                self.replay_static_l3();
            }
            Ok(())
        }

        fn read_sfp_diagnostics(
            &self,
            ifname: &str,
        ) -> Result<Option<crate::ethtool_sfp::SfpDiagnostics>, String> {
            let resolved = self.resolve_interface_name(ifname)?;
            let pages = self.run_nl(crate::ethtool_sfp::live::read_sfp_pages(&resolved))?;
            let Some(pages) = pages else {
                return Ok(None);
            };
            Ok(crate::ethtool_sfp::decode_module(&pages))
        }

        fn list_bridges(&self) -> Vec<BridgeRecord> {
            let mut out = self.shadow.list_bridges();
            let known: BTreeSet<String> = out.iter().map(|b| b.name.clone()).collect();
            for iface in self.list_interfaces() {
                if iface.kind == "bridge" && !known.contains(&iface.name) {
                    let vf = fs::read_to_string(format!(
                        "/sys/class/net/{}/bridge/vlan_filtering",
                        iface.name
                    ))
                    .ok()
                    .map(|s| s.trim() == "1")
                    .unwrap_or(false);
                    out.push(BridgeRecord {
                        id: format!("*B{}", out.len() + 1),
                        name: iface.name,
                        mtu: iface.mtu,
                        vlan_filtering: vf,
                        pvid: 1,
                        frame_types: "admit-all".into(),
                        ingress_filtering: true,
                        protocol_mode: "none".into(),
                        igmp_snooping: false,
                        disabled: iface.disabled,
                        comment: String::new(),
                    });
                }
            }
            out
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
            let handle = self.handle.clone();
            let br_name = name.clone();
            self.run_nl(async move {
                handle
                    .link()
                    .add()
                    .bridge(br_name)
                    .execute()
                    .await
                    .map_err(|e| format!("netlink bridge add failed: {e}"))
            })?;
            if let Ok(idx) = self.find_ifindex(&name) {
                let handle = self.handle.clone();
                let _ = self.run_nl(async move {
                    let mut req = handle.link().set(idx).mtu(mtu);
                    req = if disabled { req.down() } else { req.up() };
                    req.execute().await
                });
            }
            let id = self.shadow.add_bridge_unchecked(
                name.clone(),
                mtu,
                vlan_filtering,
                disabled,
                comment,
            )?;
            self.reconcile_bridge_vlans(&name);
            Ok(id)
        }

        fn remove_bridge(&mut self, id_or_name: &str) -> Result<(), String> {
            let bridges = self.list_bridges();
            let idx = MockBackend::resolve_index_or_name_pub(
                &bridges,
                id_or_name,
                |b| &b.id,
                |b| &b.name,
            )?;
            let name = bridges[idx].name.clone();
            if let Ok(ifidx) = self.find_ifindex(&name) {
                let handle = self.handle.clone();
                self.run_nl(async move {
                    handle
                        .link()
                        .del(ifidx)
                        .execute()
                        .await
                        .map_err(|e| format!("netlink bridge del failed: {e}"))
                })?;
            }
            let _ = self.shadow.remove_bridge(&name);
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
            let down_before = super::disabled_interfaces(&self.shadow.snapshot());
            let bridges = self.list_bridges();
            let idx = MockBackend::resolve_index_or_name_pub(
                &bridges,
                id_or_name,
                |b| &b.id,
                |b| &b.name,
            )?;
            let old_name = bridges[idx].name.clone();
            let mut cur_name = old_name.clone();

            if let Some(ref new_name) = update.name
                && new_name != &old_name
            {
                self.rename_interface(&old_name, new_name)?;
                cur_name = new_name.clone();
            }
            if let Some(mtu) = update.mtu {
                self.set_interface_mtu(&cur_name, mtu)?;
            }
            if let Some(disabled) = update.disabled {
                self.set_interface_disabled(&cur_name, disabled)?;
            }
            // Ensure bridge exists in shadow before updating
            if !self
                .shadow
                .list_bridges()
                .iter()
                .any(|b| b.name == old_name || b.name == cur_name)
            {
                let b = &bridges[idx];
                let _ = self.shadow.add_bridge_unchecked(
                    cur_name.clone(),
                    b.mtu,
                    b.vlan_filtering,
                    b.disabled,
                    b.comment.clone(),
                );
            }
            let _ = self.shadow.update_bridge_unchecked(&old_name, &update);
            self.reconcile_bridge_vlans(&cur_name);
            self.sync_dhcp_clients(&down_before);
            Ok(())
        }

        fn list_bridge_ports(&self) -> Vec<BridgePortRecord> {
            self.shadow.list_bridge_ports()
        }

        fn add_bridge_port(
            &mut self,
            bridge: String,
            interface: String,
            pvid: u16,
            comment: String,
        ) -> Result<String, String> {
            let iface = self.resolve_interface_name(&interface)?;
            let br_idx = self.find_ifindex(&bridge)?;
            let port_idx = self.find_ifindex(&iface)?;
            let handle = self.handle.clone();
            self.run_nl(async move {
                handle
                    .link()
                    .set(port_idx)
                    .controller(br_idx)
                    .up()
                    .execute()
                    .await
                    .map_err(|e| format!("netlink bridge port add failed: {e}"))
            })?;
            let id = self
                .shadow
                .add_bridge_port_unchecked(bridge.clone(), iface, pvid, comment)?;
            self.reconcile_bridge_vlans(&bridge);
            Ok(id)
        }

        fn remove_bridge_port(&mut self, id_or_index: &str) -> Result<(), String> {
            let ports = self.shadow.list_bridge_ports();
            let idx = MockBackend::resolve_index_or_name_pub(
                &ports,
                id_or_index,
                |p| &p.id,
                |p| &p.interface,
            )?;
            let iface = ports[idx].interface.clone();
            let old_bridge = ports[idx].bridge.clone();
            if let Ok(port_idx) = self.find_ifindex(&iface) {
                let handle = self.handle.clone();
                let _ = self.run_nl(async move {
                    handle.link().set(port_idx).nocontroller().execute().await
                });
            }
            self.shadow.remove_bridge_port(id_or_index)?;
            self.reconcile_bridge_vlans(&old_bridge);
            Ok(())
        }

        fn set_bridge_port(
            &mut self,
            id_or_index: &str,
            update: BridgePortUpdate,
        ) -> Result<(), String> {
            let ports = self.shadow.list_bridge_ports();
            let idx = MockBackend::resolve_index_or_name_pub(
                &ports,
                id_or_index,
                |p| &p.id,
                |p| &p.interface,
            )?;
            let old_rec = ports[idx].clone();
            let new_bridge = update
                .bridge
                .clone()
                .unwrap_or_else(|| old_rec.bridge.clone());
            let new_iface_raw = update
                .interface
                .clone()
                .unwrap_or_else(|| old_rec.interface.clone());
            let new_iface = self.resolve_interface_name(&new_iface_raw)?;
            let new_disabled = update.disabled.unwrap_or(old_rec.disabled);

            // Detach old interface if interface changed or port is being disabled
            if (new_iface != old_rec.interface || new_disabled)
                && let Ok(old_port_idx) = self.find_ifindex(&old_rec.interface)
            {
                let handle = self.handle.clone();
                let _ = self.run_nl(async move {
                    handle
                        .link()
                        .set(old_port_idx)
                        .nocontroller()
                        .execute()
                        .await
                });
            }
            // Attach to desired bridge when enabled
            if !new_disabled {
                let br_idx = self.find_ifindex(&new_bridge)?;
                let port_idx = self.find_ifindex(&new_iface)?;
                let handle = self.handle.clone();
                self.run_nl(async move {
                    handle
                        .link()
                        .set(port_idx)
                        .controller(br_idx)
                        .up()
                        .execute()
                        .await
                        .map_err(|e| format!("netlink bridge port set failed: {e}"))
                })?;
            }

            let mut resolved_update = update;
            if resolved_update.interface.is_some() {
                resolved_update.interface = Some(new_iface);
            }
            self.shadow
                .update_bridge_port_unchecked(&old_rec.id, &resolved_update)?;
            if old_rec.bridge != new_bridge {
                self.reconcile_bridge_vlans(&old_rec.bridge);
            }
            self.reconcile_bridge_vlans(&new_bridge);
            Ok(())
        }

        fn list_vlans(&self) -> Vec<VlanRecord> {
            self.shadow.list_vlans()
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
            let parent = self.resolve_interface_name(&interface)?;
            let parent_idx = self.find_ifindex(&parent)?;
            // Ensure parent interface is UP so the VLAN interface immediately attains LOWER_UP
            if !disabled {
                let handle = self.handle.clone();
                let _ =
                    self.run_nl(async move { handle.link().set(parent_idx).up().execute().await });
            }
            let handle = self.handle.clone();
            let vname = name.clone();
            self.run_nl(async move {
                handle
                    .link()
                    .add()
                    .vlan(vname, parent_idx, vlan_id)
                    .execute()
                    .await
                    .map_err(|e| format!("netlink vlan add failed: {e}"))
            })?;
            if let Ok(idx) = self.find_ifindex(&name) {
                let handle = self.handle.clone();
                let _ = self.run_nl(async move {
                    let mut req = handle.link().set(idx).mtu(mtu);
                    req = if disabled { req.down() } else { req.up() };
                    req.execute().await
                });
            }
            let id = self.shadow.add_vlan_unchecked(
                name,
                parent.clone(),
                vlan_id,
                mtu,
                disabled,
                comment,
            )?;
            self.reconcile_bridge_vlans(&parent);
            Ok(id)
        }

        fn remove_vlan(&mut self, id_or_name: &str) -> Result<(), String> {
            let vlans = self.shadow.list_vlans();
            let idx =
                MockBackend::resolve_index_or_name_pub(&vlans, id_or_name, |v| &v.id, |v| &v.name)?;
            let name = vlans[idx].name.clone();
            let parent = vlans[idx].interface.clone();
            if let Ok(ifidx) = self.find_ifindex(&name) {
                let handle = self.handle.clone();
                self.run_nl(async move {
                    handle
                        .link()
                        .del(ifidx)
                        .execute()
                        .await
                        .map_err(|e| format!("netlink vlan del failed: {e}"))
                })?;
            }
            self.shadow.remove_vlan(id_or_name)?;
            self.reconcile_bridge_vlans(&parent);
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
            let down_before = super::disabled_interfaces(&self.shadow.snapshot());
            let vlans = self.shadow.list_vlans();
            let idx =
                MockBackend::resolve_index_or_name_pub(&vlans, id_or_name, |v| &v.id, |v| &v.name)?;
            let old = vlans[idx].clone();
            let new_name = update.name.clone().unwrap_or_else(|| old.name.clone());
            let new_parent_raw = update
                .interface
                .clone()
                .unwrap_or_else(|| old.interface.clone());
            let new_parent = self.resolve_interface_name(&new_parent_raw)?;
            let new_vid = update.vlan_id.unwrap_or(old.vlan_id);
            let new_mtu = update.mtu.unwrap_or(old.mtu);
            let new_disabled = update.disabled.unwrap_or(old.disabled);

            if new_name.trim().is_empty() || new_name.len() > 15 {
                return Err(format!("invalid vlan name '{new_name}'"));
            }
            if !(1..=4094).contains(&new_vid) {
                return Err(format!("vlan-id {new_vid} out of range (1..4094)"));
            }

            let needs_recreate = new_vid != old.vlan_id || new_parent != old.interface;
            if needs_recreate {
                let parent_idx = self.find_ifindex(&new_parent)?;
                if let Ok(old_idx) = self.find_ifindex(&old.name) {
                    let handle = self.handle.clone();
                    self.run_nl(async move {
                        handle
                            .link()
                            .del(old_idx)
                            .execute()
                            .await
                            .map_err(|e| format!("netlink vlan del failed: {e}"))
                    })?;
                }
                let handle = self.handle.clone();
                let vname = new_name.clone();
                self.run_nl(async move {
                    handle
                        .link()
                        .add()
                        .vlan(vname, parent_idx, new_vid)
                        .execute()
                        .await
                        .map_err(|e| format!("netlink vlan add failed: {e}"))
                })?;
                if let Ok(new_idx) = self.find_ifindex(&new_name) {
                    let handle = self.handle.clone();
                    let _ = self.run_nl(async move {
                        let mut req = handle.link().set(new_idx).mtu(new_mtu);
                        req = if new_disabled { req.down() } else { req.up() };
                        req.execute().await
                    });
                }
                // Re-apply IPv4 addresses bound to this VLAN interface
                let addrs = self.shadow.list_addresses();
                for a in addrs {
                    if !a.disabled && (a.interface == old.name || a.interface == new_name) {
                        let _ = self.add_kernel_ipv4(
                            &new_name,
                            &a.address,
                            if a.network.is_empty() {
                                None
                            } else {
                                Some(a.network.as_str())
                            },
                        );
                    }
                }
            } else {
                if new_name != old.name {
                    self.rename_interface(&old.name, &new_name)?;
                }
                if update.mtu.is_some() {
                    self.set_interface_mtu(&new_name, new_mtu)?;
                }
                if update.disabled.is_some() {
                    self.set_interface_disabled(&new_name, new_disabled)?;
                }
            }

            let mut resolved_update = update;
            if resolved_update.interface.is_some() {
                resolved_update.interface = Some(new_parent.clone());
            }
            self.shadow
                .update_vlan_unchecked(&old.id, &resolved_update)?;
            if needs_recreate && !new_disabled {
                self.replay_static_l3();
            }
            if old.interface != new_parent {
                self.reconcile_bridge_vlans(&old.interface);
            }
            self.reconcile_bridge_vlans(&new_parent);
            self.sync_dhcp_clients(&down_before);
            Ok(())
        }

        fn list_interface_lists(&self) -> Vec<InterfaceListRecord> {
            self.shadow.list_interface_lists()
        }
        fn add_interface_list(
            &mut self,
            name: String,
            include: String,
            exclude: String,
            comment: String,
        ) -> Result<String, String> {
            self.shadow
                .add_interface_list(name, include, exclude, comment)
        }
        fn remove_interface_list(&mut self, id_or_name: &str) -> Result<(), String> {
            self.shadow.remove_interface_list(id_or_name)
        }
        fn list_interface_list_members(&self) -> Vec<InterfaceListMemberRecord> {
            self.shadow.list_interface_list_members()
        }
        fn add_interface_list_member(
            &mut self,
            list: String,
            interface: String,
            comment: String,
        ) -> Result<String, String> {
            let iface = self.resolve_interface_name(&interface)?;
            let _ = self.find_ifindex(&iface)?;
            // Bypass MockBackend's hardcoded interface check by ensuring it exists in kernel
            let mut snap = self.shadow.snapshot();
            if !snap.interfaces.iter().any(|i| i.name == iface) {
                snap.interfaces.push(InterfaceRecord {
                    name: iface.clone(),
                    kind: "ether".into(),
                    mtu: 1500,
                    mac: "00:00:00:00:00:00".into(),
                    running: true,
                    disabled: false,
                });
                let _ = self.shadow.restore(snap);
            }
            self.shadow.add_interface_list_member(list, iface, comment)
        }
        fn remove_interface_list_member(&mut self, id_or_index: &str) -> Result<(), String> {
            self.shadow.remove_interface_list_member(id_or_index)
        }

        fn list_addresses(&self) -> Vec<IpAddressRecord> {
            let shadow_addrs = self.shadow.list_addresses();
            let Ok(kernel_addrs) = self.kernel_ipv4_addresses() else {
                return shadow_addrs;
            };

            super::merge_ipv4_records(&shadow_addrs, kernel_addrs)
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
            let iface = self.resolve_interface_name(&interface)?;
            if !matches!(
                openros_model::Value::parse_cidr(&address),
                Some((IpAddr::V4(_), _))
            ) {
                return Err(format!("invalid IPv4 CIDR address '{address}'"));
            }
            let _ = self.find_ifindex(&iface)?;
            if !disabled {
                self.add_kernel_ipv4(&iface, &address, network.as_deref())?;
            }
            self.shadow
                .add_address_unchecked(address, iface, network, disabled, comment)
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
            let live = self.list_addresses();
            let idx = MockBackend::resolve_index_or_name_pub(
                &live,
                id_or_index,
                |a| &a.id,
                |a| &a.address,
            )?;
            let old = live[idx].clone();
            let new_addr = address.clone().unwrap_or_else(|| old.address.clone());
            let new_iface = match interface {
                Some(ref i) => self.resolve_interface_name(i)?,
                None => old.interface.clone(),
            };
            let new_disabled = disabled.unwrap_or(old.disabled);
            let new_net = network.clone().or_else(|| {
                if new_addr == old.address && !old.network.is_empty() {
                    Some(old.network.clone())
                } else {
                    None
                }
            });

            let changed_key = new_addr != old.address || new_iface != old.interface;
            if changed_key {
                if !new_disabled {
                    self.add_kernel_ipv4(&new_iface, &new_addr, new_net.as_deref())?;
                }
                if !old.disabled {
                    let _ = self.del_kernel_ip(&old.interface, &old.address);
                }
            } else if new_disabled != old.disabled {
                if new_disabled {
                    let _ = self.del_kernel_ip(&old.interface, &old.address);
                } else {
                    self.add_kernel_ipv4(&new_iface, &new_addr, new_net.as_deref())?;
                }
            } else if network.is_some() && !new_disabled {
                let _ = self.del_kernel_ip(&old.interface, &old.address);
                self.add_kernel_ipv4(&new_iface, &new_addr, new_net.as_deref())?;
            }

            // Update or insert into shadow
            if self
                .shadow
                .set_address_unchecked(
                    &old.id,
                    Some(new_addr.clone()),
                    Some(new_iface.clone()),
                    new_net.clone(),
                    Some(new_disabled),
                    comment.clone(),
                )
                .is_err()
            {
                let _ = self.shadow.add_address_unchecked(
                    new_addr,
                    new_iface,
                    new_net,
                    new_disabled,
                    comment.unwrap_or(old.comment),
                );
            }
            Ok(())
        }

        fn remove_address(&mut self, id_or_index: &str) -> Result<(), String> {
            let live = self.list_addresses();
            let idx = MockBackend::resolve_index_or_name_pub(
                &live,
                id_or_index,
                |a| &a.id,
                |a| &a.address,
            )?;
            let rec = live[idx].clone();
            if !rec.disabled {
                self.del_kernel_ip(&rec.interface, &rec.address)?;
            }
            let _ = self.shadow.remove_address(&rec.id);
            let _ = self.shadow.remove_address(&rec.address);
            Ok(())
        }

        fn set_address_disabled(
            &mut self,
            id_or_index: &str,
            disabled: bool,
        ) -> Result<(), String> {
            self.set_address(id_or_index, None, None, None, Some(disabled), None)
        }

        fn list_configured_routes(&self) -> Vec<RouteRecord> {
            self.shadow.list_routes()
        }

        fn list_routes(&self) -> Vec<RouteRecord> {
            let shadow_routes = self.shadow.list_routes();
            let Ok(kernel_routes) = self.recent_kernel_ipv4_routes() else {
                return shadow_routes;
            };
            super::merge_ipv4_routes(shadow_routes, kernel_routes)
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
                crate::default_route_scope(),
                crate::default_route_target_scope(),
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
            // Exact duplicates are refused; same dst+distance with another
            // gateway is an ECMP leg and installs as multipath.
            if route_collides(&self.shadow.list_routes(), None, &dst, distance, &gateway) {
                return Err(format!(
                    "route for '{dst}' with distance {distance} and gateway '{gateway}' already exists"
                ));
            }
            let id = self.shadow.add_route_ext(
                dst.clone(),
                gateway,
                distance,
                comment,
                scope,
                target_scope,
                check_gateway,
            )?;
            if let Err(err) = self.render_route_group(&dst, distance) {
                let _ = self.shadow.remove_route(&id);
                let _ = self.render_route_group(&dst, distance);
                return Err(err);
            }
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
            self.set_route_ext(
                id_or_index,
                dst,
                gateway,
                distance,
                disabled,
                comment,
                None,
                None,
                None,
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
            self.forget_kernel_routes();
            let live = self.list_routes();
            let idx = MockBackend::resolve_index_or_name_pub(
                &live,
                id_or_index,
                |r| &r.id,
                |r| &r.dst_address,
            )?;
            let old = live[idx].clone();
            let new_dst = dst.clone().unwrap_or_else(|| old.dst_address.clone());
            let new_gw = gateway.clone().unwrap_or_else(|| old.gateway.clone());
            let new_dist = distance.unwrap_or(old.distance);
            let new_dis = disabled.unwrap_or(old.disabled);
            if !new_dis && route_collides(&live, Some(&old.id), &new_dst, new_dist, &new_gw) {
                return Err(format!(
                    "route for '{new_dst}' with distance {new_dist} and gateway '{new_gw}' already exists"
                ));
            }
            self.shadow.set_route_ext(
                &old.id,
                dst,
                gateway,
                distance,
                disabled,
                comment,
                scope,
                target_scope,
                check_gateway,
            )?;
            // Re-render both the old and new groups; a render failure rolls
            // the shadow back to the previous record.
            let render = self
                .render_route_group(&old.dst_address, old.distance)
                .and_then(|()| self.render_route_group(&new_dst, new_dist));
            if let Err(err) = render {
                let _ = self.shadow.set_route_ext(
                    &old.id,
                    Some(old.dst_address.clone()),
                    Some(old.gateway.clone()),
                    Some(old.distance),
                    Some(old.disabled),
                    Some(old.comment.clone()),
                    Some(old.scope),
                    Some(old.target_scope),
                    Some(old.check_gateway.clone()),
                );
                let _ = self.render_route_group(&old.dst_address, old.distance);
                let _ = self.render_route_group(&new_dst, new_dist);
                return Err(err);
            }
            Ok(())
        }

        fn remove_route(&mut self, id_or_index: &str) -> Result<(), String> {
            self.forget_kernel_routes();
            let live = self.list_routes();
            let idx = MockBackend::resolve_index_or_name_pub(
                &live,
                id_or_index,
                |r| &r.id,
                |r| &r.dst_address,
            )?;
            let rec = live[idx].clone();
            let _ = self.shadow.remove_route(&rec.id);
            self.render_route_group(&rec.dst_address, rec.distance)
        }

        fn set_route_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
            self.set_route(id_or_index, None, None, None, Some(disabled), None)
        }

        fn set_route_active(&mut self, id_or_index: &str, active: bool) -> Result<(), String> {
            let live = self.list_routes();
            let idx = MockBackend::resolve_index_or_name_pub(
                &live,
                id_or_index,
                |r| &r.id,
                |r| &r.dst_address,
            )?;
            let rec = live[idx].clone();
            if rec.active == active {
                return Ok(());
            }
            self.shadow.set_route_active(&rec.id, active)?;
            self.render_route_group(&rec.dst_address, rec.distance)
        }

        fn list_ipv6_addresses(&self) -> Vec<Ipv6AddressRecord> {
            let shadow = self.shadow.list_ipv6_addresses();
            let Ok(kernel) = self.kernel_ipv6_addresses() else {
                return shadow;
            };
            let mut out = Vec::new();
            let mut seen = BTreeSet::new();
            let mut dyn_idx = 1u64;
            for s in shadow {
                seen.insert((s.interface.clone(), s.address.clone()));
                out.push(s);
            }
            for (iface, cidr) in kernel {
                if seen.insert((iface.clone(), cidr.clone())) {
                    out.push(Ipv6AddressRecord {
                        id: format!("*6D{dyn_idx:X}"),
                        address: cidr,
                        interface: iface,
                        disabled: false,
                        comment: String::new(),
                    });
                    dyn_idx += 1;
                }
            }
            out
        }

        fn add_ipv6_address(
            &mut self,
            address: String,
            interface: String,
            comment: String,
        ) -> Result<String, String> {
            let (IpAddr::V6(ip6), prefix) = openros_model::Value::parse_cidr(&address)
                .ok_or_else(|| format!("invalid IPv6 CIDR '{address}'"))?
            else {
                return Err(format!("expected IPv6 CIDR, got '{address}'"));
            };
            let iface = self.resolve_interface_name(&interface)?;
            let index = self.find_ifindex(&iface)?;
            let handle = self.handle.clone();
            self.run_nl(async move {
                handle
                    .address()
                    .add(index, IpAddr::V6(ip6), prefix)
                    .replace()
                    .execute()
                    .await
                    .map_err(|e| format!("netlink IPv6 address add failed: {e}"))
            })?;
            self.shadow
                .add_ipv6_address_unchecked(address, iface, comment)
        }

        fn remove_ipv6_address(&mut self, id_or_index: &str) -> Result<(), String> {
            let live = self.list_ipv6_addresses();
            let idx = MockBackend::resolve_index_or_name_pub(
                &live,
                id_or_index,
                |a| &a.id,
                |a| &a.address,
            )?;
            let rec = live[idx].clone();
            if !rec.disabled {
                let _ = self.del_kernel_ip(&rec.interface, &rec.address);
            }
            let _ = self.shadow.remove_ipv6_address(&rec.id);
            Ok(())
        }

        fn set_ipv6_address_disabled(
            &mut self,
            id_or_index: &str,
            disabled: bool,
        ) -> Result<(), String> {
            let live = self.list_ipv6_addresses();
            let idx = MockBackend::resolve_index_or_name_pub(
                &live,
                id_or_index,
                |a| &a.id,
                |a| &a.address,
            )?;
            let rec = live[idx].clone();
            if disabled {
                let _ = self.del_kernel_ip(&rec.interface, &rec.address);
            } else if let (Ok(index), Some((IpAddr::V6(ip6), prefix))) = (
                self.find_ifindex(&rec.interface),
                openros_model::Value::parse_cidr(&rec.address),
            ) {
                let handle = self.handle.clone();
                self.run_nl(async move {
                    handle
                        .address()
                        .add(index, IpAddr::V6(ip6), prefix)
                        .replace()
                        .execute()
                        .await
                        .map_err(|e| format!("netlink IPv6 address enable failed: {e}"))
                })?;
            }
            let _ = self.shadow.set_ipv6_address_disabled(&rec.id, disabled);
            Ok(())
        }

        fn list_ipv6_routes(&self) -> Vec<Ipv6RouteRecord> {
            self.shadow.list_ipv6_routes()
        }

        fn add_ipv6_route(
            &mut self,
            dst: String,
            gateway: String,
            distance: u8,
            comment: String,
        ) -> Result<String, String> {
            let (IpAddr::V6(dst_ip), prefix) = openros_model::Value::parse_cidr(&dst)
                .ok_or_else(|| format!("invalid IPv6 dst-address '{dst}'"))?
            else {
                return Err(format!("expected IPv6 dst-address, got '{dst}'"));
            };
            // gateway=<address>, gateway=<address>%<interface> (required for
            // link-local), or a bare interface name
            let (gw_ip, gw_iface) = parse_ipv6_gateway(&gateway)?;
            let oif = match gw_iface {
                Some(name) => Some(self.find_ifindex(name)?),
                None => None,
            };
            // [E-06] Honor `distance` as IPv6 route metric/priority so failover routes coexist
            let metric = u32::from(distance.max(1));
            let handle = self.handle.clone();
            self.run_nl(async move {
                let mut req = handle
                    .route()
                    .add()
                    .v6()
                    .destination_prefix(dst_ip, prefix)
                    .priority(metric);
                if let Some(gw_ip) = gw_ip {
                    req = req.gateway(gw_ip);
                }
                if let Some(oif) = oif {
                    req = req.output_interface(oif);
                }
                req.execute()
                    .await
                    .map_err(|e| format!("netlink IPv6 route add failed: {e}"))
            })?;
            self.shadow.add_ipv6_route(dst, gateway, distance, comment)
        }

        fn remove_ipv6_route(&mut self, id_or_index: &str) -> Result<(), String> {
            let existing = self.shadow.list_ipv6_routes();
            if let Ok(idx) = MockBackend::resolve_index_pub(&existing, id_or_index, |r| &r.id) {
                let rec = &existing[idx];
                if let Some((IpAddr::V6(dst_ip), prefix)) =
                    openros_model::Value::parse_cidr(&rec.dst_address)
                {
                    let (want_gw, want_oif) = match parse_ipv6_gateway(&rec.gateway) {
                        Ok((ip, Some(name))) => {
                            let oif = self
                                .ifindex_map()
                                .into_iter()
                                .find(|(_, n)| n == name)
                                .map(|(idx, _)| idx);
                            (ip, oif)
                        }
                        Ok((ip, None)) => (ip, None),
                        Err(_) => (None, None),
                    };
                    let want_metric = u32::from(rec.distance.max(1));
                    let handle = self.handle.clone();
                    self.run_nl(async move {
                        let mut routes = handle.route().get(IpVersion::V6).execute();
                        while let Ok(Some(msg)) = routes.try_next().await {
                            let dst_ok = msg.header.destination_prefix_length == prefix
                                && (prefix == 0
                                    || msg.attributes.iter().any(|a| matches!(a, RouteAttribute::Destination(RouteAddress::Inet6(ip)) if *ip == dst_ip)));
                            let gw_ok = want_gw.is_none_or(|g| {
                                msg.attributes.iter().any(|a| matches!(a, RouteAttribute::Gateway(RouteAddress::Inet6(ip)) if *ip == g))
                            }) && want_oif.is_none_or(|oif| {
                                msg.attributes.iter().any(|a| matches!(a, RouteAttribute::Oif(i) if *i == oif))
                            });
                            let prio_ok = msg.attributes.iter().any(|a| matches!(a, RouteAttribute::Priority(p) if *p == want_metric))
                                || !msg.attributes.iter().any(|a| matches!(a, RouteAttribute::Priority(_)));
                            if dst_ok && gw_ok && prio_ok {
                                let _ = handle.route().del(msg).execute().await;
                                break;
                            }
                        }
                    });
                }
            }
            self.shadow.remove_ipv6_route(id_or_index)
        }

        fn set_ipv6_route_disabled(
            &mut self,
            id_or_index: &str,
            disabled: bool,
        ) -> Result<(), String> {
            // [E-06] Actually remove/re-install IPv6 route in kernel when toggled
            let existing = self.shadow.list_ipv6_routes();
            let idx = MockBackend::resolve_index_pub(&existing, id_or_index, |r| &r.id)?;
            let rec = existing[idx].clone();
            if let Some((IpAddr::V6(dst_ip), prefix)) =
                openros_model::Value::parse_cidr(&rec.dst_address)
                && let Ok((gw_ip, gw_iface)) = parse_ipv6_gateway(&rec.gateway)
            {
                let oif = match gw_iface {
                    Some(name) => self
                        .ifindex_map()
                        .into_iter()
                        .find(|(_, n)| n == name)
                        .map(|(idx, _)| idx),
                    None => None,
                };
                let metric = u32::from(rec.distance.max(1));
                let handle = self.handle.clone();
                if disabled {
                    self.run_nl(async move {
                        let mut routes = handle.route().get(IpVersion::V6).execute();
                        while let Ok(Some(msg)) = routes.try_next().await {
                            let dst_ok = msg.header.destination_prefix_length == prefix
                                && (prefix == 0
                                    || msg.attributes.iter().any(|a| matches!(a, RouteAttribute::Destination(RouteAddress::Inet6(ip)) if *ip == dst_ip)));
                            let gw_ok = gw_ip.is_none_or(|g| {
                                msg.attributes.iter().any(|a| matches!(a, RouteAttribute::Gateway(RouteAddress::Inet6(ip)) if *ip == g))
                            }) && oif.is_none_or(|o| {
                                msg.attributes.iter().any(|a| matches!(a, RouteAttribute::Oif(i) if *i == o))
                            });
                            if dst_ok && gw_ok {
                                let _ = handle.route().del(msg).execute().await;
                                break;
                            }
                        }
                    });
                } else {
                    self.run_nl(async move {
                        let mut req = handle
                            .route()
                            .add()
                            .v6()
                            .destination_prefix(dst_ip, prefix)
                            .priority(metric);
                        if let Some(gw_ip) = gw_ip {
                            req = req.gateway(gw_ip);
                        }
                        if let Some(oif) = oif {
                            req = req.output_interface(oif);
                        }
                        req.execute()
                            .await
                            .map_err(|e| format!("netlink IPv6 route enable failed: {e}"))
                    })?;
                }
            }
            self.shadow.set_ipv6_route_disabled(id_or_index, disabled)
        }

        fn list_arp(&self) -> Vec<ArpRecord> {
            let mut entries = self.kernel_arp().unwrap_or_default();
            let shadow_arps = self.shadow.list_arp();
            // [U-02] Preserve stable shadow ID & comment on kernel-present static ARP entries
            for e in &mut entries {
                if let Some(s) = shadow_arps
                    .iter()
                    .find(|s| s.interface == e.interface && s.address == e.address)
                {
                    e.id = s.id.clone();
                    if !s.comment.is_empty() {
                        e.comment = s.comment.clone();
                    }
                    e.dynamic = false;
                }
            }
            let seen: BTreeSet<(String, String)> = entries
                .iter()
                .map(|e| (e.interface.clone(), e.address.clone()))
                .collect();
            for s in shadow_arps {
                if !seen.contains(&(s.interface.clone(), s.address.clone())) {
                    entries.push(s);
                }
            }
            entries
        }
        fn add_arp(
            &mut self,
            address: String,
            mac_address: String,
            interface: String,
            comment: String,
        ) -> Result<String, String> {
            let ip: Ipv4Addr = address
                .parse()
                .map_err(|_| format!("invalid IPv4 ARP address '{address}'"))?;
            let mac_bytes = parse_mac_bytes(&mac_address)
                .ok_or_else(|| format!("invalid MAC address '{mac_address}'"))?;
            let iface = self.resolve_interface_name(&interface)?;
            let ifidx = self.find_ifindex(&iface)?;
            let handle = self.handle.clone();
            self.run_nl(async move {
                handle
                    .neighbours()
                    .add(ifidx, IpAddr::V4(ip))
                    .link_local_address(&mac_bytes)
                    .state(NeighbourState::Permanent)
                    .replace()
                    .execute()
                    .await
                    .map_err(|e| format!("netlink arp add failed: {e}"))
            })?;
            // Ensure shadow knows interface exists
            let mut snap = self.shadow.snapshot();
            if !snap.interfaces.iter().any(|i| i.name == iface) {
                snap.interfaces.push(InterfaceRecord {
                    name: iface.clone(),
                    kind: "ether".into(),
                    mtu: 1500,
                    mac: "00:00:00:00:00:00".into(),
                    running: true,
                    disabled: false,
                });
                let _ = self.shadow.restore(snap);
            }
            self.shadow.add_arp(address, mac_address, iface, comment)
        }
        fn set_arp_disabled(&mut self, id_or_index: &str, disabled: bool) -> Result<(), String> {
            let entries = self.shadow.list_arp();
            let idx = MockBackend::resolve_index_or_name_pub(
                &entries,
                id_or_index,
                |a| &a.id,
                |a| &a.address,
            )?;
            let rec = &entries[idx];
            if let (Ok(ifidx), Ok(ip)) = (
                self.find_ifindex(&rec.interface),
                Ipv4Addr::from_str(&rec.address),
            ) {
                if disabled {
                    let _ = std::process::Command::new("ip")
                        .args(["neigh", "del", &rec.address, "dev", &rec.interface])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                } else if let Some(mac_bytes) = parse_mac_bytes(&rec.mac_address) {
                    let handle = self.handle.clone();
                    let _ = self.run_nl(async move {
                        handle
                            .neighbours()
                            .add(ifidx, IpAddr::V4(ip))
                            .link_local_address(&mac_bytes)
                            .state(NeighbourState::Permanent)
                            .replace()
                            .execute()
                            .await
                            .map_err(|e| format!("netlink arp enable failed: {e}"))
                    });
                }
            }
            self.shadow.set_arp_disabled(&rec.id, disabled)
        }
        fn remove_arp(&mut self, id_or_index: &str) -> Result<(), String> {
            // [U-02] Resolve target once from the displayed list and delete the exact
            // matching (interface, address) from both kernel and shadow store.
            let entries = self.list_arp();
            let idx = MockBackend::resolve_index_or_name_pub(
                &entries,
                id_or_index,
                |a| &a.id,
                |a| &a.address,
            )?;
            let rec = entries[idx].clone();
            if let (Ok(ifidx), Ok(ip)) = (
                self.find_ifindex(&rec.interface),
                Ipv4Addr::from_str(&rec.address),
            ) {
                let handle = self.handle.clone();
                self.run_nl(async move {
                    let mut neighs = handle
                        .neighbours()
                        .get()
                        .set_family(IpVersion::V4)
                        .execute();
                    while let Ok(Some(msg)) = neighs.try_next().await {
                        if msg.header.ifindex != ifidx {
                            continue;
                        }
                        let matched = msg.attributes.iter().any(|a| {
                            matches!(
                                a,
                                NeighbourAttribute::Destination(
                                    netlink_packet_route::neighbour::NeighbourAddress::Inet(d)
                                ) if *d == ip
                            )
                        });
                        if matched {
                            let _ = handle.neighbours().del(msg).execute().await;
                            break;
                        }
                    }
                });
            }
            let matching_shadow_ids: Vec<String> = self
                .shadow
                .list_arp()
                .into_iter()
                .filter(|s| s.interface == rec.interface && s.address == rec.address)
                .map(|s| s.id)
                .collect();
            for sid in matching_shadow_ids {
                let _ = self.shadow.remove_arp(&sid);
            }
            Ok(())
        }

        fn list_vrfs(&self) -> Vec<VrfRecord> {
            self.shadow.list_vrfs()
        }
        fn add_vrf(
            &mut self,
            name: String,
            interfaces: Vec<String>,
            table: u32,
            comment: String,
        ) -> Result<String, String> {
            // Validate before touching the kernel so a duplicate/reserved
            // table id cannot leave a half-created VRF device behind.
            check_vrf_add(&self.shadow.list_vrfs(), &name, table)?;
            let handle = self.handle.clone();
            let vrf_name = name.clone();
            self.run_nl(async move {
                let mut req = handle.link().add();
                req.message_mut()
                    .attributes
                    .push(LinkAttribute::IfName(vrf_name));
                req.message_mut()
                    .attributes
                    .push(LinkAttribute::LinkInfo(vec![
                        LinkInfo::Kind(InfoKind::Vrf),
                        LinkInfo::Data(InfoData::Vrf(vec![InfoVrf::TableId(table)])),
                    ]));
                req.execute()
                    .await
                    .map_err(|e| format!("netlink vrf add failed: {e}"))
            })?;
            if let Ok(vrf_idx) = self.find_ifindex(&name) {
                let handle = self.handle.clone();
                let _ = self.run_nl(async move { handle.link().set(vrf_idx).up().execute().await });
                for iface in &interfaces {
                    if let Ok(port_idx) = self.find_ifindex(iface) {
                        let handle = self.handle.clone();
                        let _ = self.run_nl(async move {
                            handle
                                .link()
                                .set(port_idx)
                                .controller(vrf_idx)
                                .execute()
                                .await
                        });
                    }
                }
            }
            self.shadow.add_vrf(name, interfaces, table, comment)
        }
        fn remove_vrf(&mut self, id_or_name: &str) -> Result<(), String> {
            let existing = self.shadow.list_vrfs();
            if let Some(vrf) = existing
                .iter()
                .find(|v| v.id == id_or_name || v.name == id_or_name)
                && let Ok(idx) = self.find_ifindex(&vrf.name)
            {
                let handle = self.handle.clone();
                let _ = self.run_nl(async move { handle.link().del(idx).execute().await });
            }
            self.shadow.remove_vrf(id_or_name)
        }

        fn list_firewall_rules(&self, table: &str) -> Vec<FirewallRuleRecord> {
            self.shadow.list_firewall_rules(table)
        }
        fn add_firewall_rule(
            &mut self,
            table: &str,
            chain: String,
            action: String,
            params: BTreeMap<String, String>,
            comment: String,
        ) -> Result<String, String> {
            self.shadow
                .add_firewall_rule(table, chain, action, params, comment)
        }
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
            self.shadow.set_firewall_rule(
                table,
                id_or_index,
                chain,
                action,
                params,
                disabled,
                comment,
            )
        }
        fn move_firewall_rule(
            &mut self,
            table: &str,
            id_or_index: &str,
            destination: usize,
        ) -> Result<(), String> {
            self.shadow
                .move_firewall_rule(table, id_or_index, destination)
        }
        fn remove_firewall_rule(&mut self, table: &str, id_or_index: &str) -> Result<(), String> {
            self.shadow.remove_firewall_rule(table, id_or_index)
        }
        fn set_firewall_rule_disabled(
            &mut self,
            table: &str,
            id_or_index: &str,
            disabled: bool,
        ) -> Result<(), String> {
            self.shadow
                .set_firewall_rule_disabled(table, id_or_index, disabled)
        }

        fn list_address_lists(&self) -> Vec<AddressListRecord> {
            self.shadow.list_address_lists()
        }
        fn add_address_list(
            &mut self,
            list: String,
            address: String,
            comment: String,
        ) -> Result<String, String> {
            self.shadow.add_address_list(list, address, comment)
        }
        fn remove_address_list(&mut self, id_or_index: &str) -> Result<(), String> {
            self.shadow.remove_address_list(id_or_index)
        }
        fn set_address_list(
            &mut self,
            id_or_index: &str,
            list: Option<String>,
            address: Option<String>,
            comment: Option<String>,
        ) -> Result<(), String> {
            self.shadow
                .set_address_list(id_or_index, list, address, comment)
        }
        fn set_address_list_disabled(
            &mut self,
            id_or_index: &str,
            disabled: bool,
        ) -> Result<(), String> {
            self.shadow.set_address_list_disabled(id_or_index, disabled)
        }
        fn replace_address_lists(&mut self, entries: Vec<AddressListRecord>) -> Result<(), String> {
            self.shadow.replace_address_lists(entries)
        }

        fn list_pools(&self) -> Vec<IpPoolRecord> {
            self.shadow.list_pools()
        }
        fn add_pool(
            &mut self,
            name: String,
            ranges: String,
            next_pool: String,
            comment: String,
        ) -> Result<String, String> {
            self.shadow.add_pool(name, ranges, next_pool, comment)
        }
        fn set_pool(
            &mut self,
            id_or_name: &str,
            name: Option<String>,
            ranges: Option<String>,
            next_pool: Option<String>,
            comment: Option<String>,
        ) -> Result<(), String> {
            self.shadow
                .set_pool(id_or_name, name, ranges, next_pool, comment)
        }
        fn remove_pool(&mut self, id_or_name: &str) -> Result<(), String> {
            self.shadow.remove_pool(id_or_name)
        }

        fn list_dhcp_clients(&self) -> Vec<DhcpClientRecord> {
            let mut clients = self.shadow.list_dhcp_clients();
            for c in &mut clients {
                if c.disabled {
                    c.status = "stopped".into();
                    continue;
                }
                let state_path = format!("/run/openros-dhcp-{}.state", c.interface);
                if let Ok(raw) = fs::read_to_string(&state_path) {
                    for line in raw.lines() {
                        if let Some((k, v)) = line.split_once('=') {
                            match k.trim() {
                                "status" => c.status = v.trim().to_string(),
                                "address" => c.address = v.trim().to_string(),
                                "gateway" => c.gateway = v.trim().to_string(),
                                _ => {}
                            }
                        }
                    }
                }
            }
            clients
        }
        fn add_dhcp_client(
            &mut self,
            interface: String,
            add_default_route: bool,
            use_peer_dns: bool,
            comment: String,
        ) -> Result<String, String> {
            self.add_dhcp_client_with_disabled(
                interface,
                add_default_route,
                use_peer_dns,
                false,
                comment,
            )
        }
        fn add_dhcp_client_with_disabled(
            &mut self,
            interface: String,
            add_default_route: bool,
            use_peer_dns: bool,
            disabled: bool,
            comment: String,
        ) -> Result<String, String> {
            let iface = self.resolve_interface_name(&interface)?;
            let _ = self.find_ifindex(&iface)?;
            let mut snap = self.shadow.snapshot();
            if !snap.interfaces.iter().any(|i| i.name == iface) {
                snap.interfaces.push(InterfaceRecord {
                    name: iface.clone(),
                    kind: "ether".into(),
                    mtu: 1500,
                    mac: "00:00:00:00:00:00".into(),
                    running: true,
                    disabled: false,
                });
                let _ = self.shadow.restore(snap);
            }
            let id = self.shadow.add_dhcp_client(
                iface.clone(),
                add_default_route,
                use_peer_dns,
                comment,
            )?;
            if disabled {
                let _ = self.shadow.set_dhcp_client_disabled(&id, true);
            } else if !self.interface_disabled(&iface) {
                let _ = start_udhcpc(&iface, add_default_route, use_peer_dns);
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
        ) -> Result<(), String> {
            let clients = self.shadow.list_dhcp_clients();
            let idx = MockBackend::resolve_index_or_name_pub(
                &clients,
                id_or_index,
                |c| &c.id,
                |c| &c.interface,
            )?;
            let iface = clients[idx].interface.clone();
            self.shadow.set_dhcp_client(
                &clients[idx].id,
                add_default_route,
                use_peer_dns,
                disabled,
                comment,
            )?;
            if let Some(updated) = self
                .shadow
                .list_dhcp_clients()
                .into_iter()
                .find(|c| c.interface == iface)
            {
                stop_udhcpc(&iface);
                if !updated.disabled && !self.interface_disabled(&iface) {
                    let _ = start_udhcpc(&iface, updated.add_default_route, updated.use_peer_dns);
                }
            }
            Ok(())
        }
        fn renew_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
            let clients = self.shadow.list_dhcp_clients();
            let idx = MockBackend::resolve_index_or_name_pub(
                &clients,
                id_or_index,
                |c| &c.id,
                |c| &c.interface,
            )?;
            let rec = clients[idx].clone();
            if rec.disabled {
                return Err("dhcp-client is disabled".into());
            }
            if self.interface_disabled(&rec.interface) {
                return Err("interface is disabled".into());
            }
            if !signal_udhcpc(&rec.interface, "-USR1") {
                let _ = start_udhcpc(&rec.interface, rec.add_default_route, rec.use_peer_dns);
            }
            self.shadow.renew_dhcp_client(&rec.id)
        }
        fn release_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
            let clients = self.shadow.list_dhcp_clients();
            let idx = MockBackend::resolve_index_or_name_pub(
                &clients,
                id_or_index,
                |c| &c.id,
                |c| &c.interface,
            )?;
            let rec = clients[idx].clone();
            let _ = signal_udhcpc(&rec.interface, "-USR2");
            self.shadow.release_dhcp_client(&rec.id)
        }
        fn remove_dhcp_client(&mut self, id_or_index: &str) -> Result<(), String> {
            let clients = self.shadow.list_dhcp_clients();
            let idx = MockBackend::resolve_index_or_name_pub(
                &clients,
                id_or_index,
                |c| &c.id,
                |c| &c.interface,
            )?;
            let iface = clients[idx].interface.clone();
            stop_udhcpc(&iface);
            self.shadow.remove_dhcp_client(&clients[idx].id)
        }
        fn set_dhcp_client_disabled(
            &mut self,
            id_or_index: &str,
            disabled: bool,
        ) -> Result<(), String> {
            self.set_dhcp_client(id_or_index, None, None, Some(disabled), None)
        }

        fn list_dhcp_servers(&self) -> Vec<DhcpServerRecord> {
            self.shadow.list_dhcp_servers()
        }
        fn add_dhcp_server(
            &mut self,
            name: String,
            interface: String,
            address_pool: String,
            lease_time: String,
            comment: String,
        ) -> Result<String, String> {
            let iface = self.resolve_interface_name(&interface)?;
            let _ = self.find_ifindex(&iface)?;
            let mut snap = self.shadow.snapshot();
            if !snap.interfaces.iter().any(|i| i.name == iface) {
                snap.interfaces.push(InterfaceRecord {
                    name: iface.clone(),
                    kind: "ether".into(),
                    mtu: 1500,
                    mac: "00:00:00:00:00:00".into(),
                    running: true,
                    disabled: false,
                });
                let _ = self.shadow.restore(snap);
            }
            self.shadow
                .add_dhcp_server(name, iface, address_pool, lease_time, comment)
        }
        fn remove_dhcp_server(&mut self, id_or_name: &str) -> Result<(), String> {
            self.shadow.remove_dhcp_server(id_or_name)
        }
        fn set_dhcp_server_disabled(
            &mut self,
            id_or_name: &str,
            disabled: bool,
        ) -> Result<(), String> {
            self.shadow.set_dhcp_server_disabled(id_or_name, disabled)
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
            let resolved_iface = if let Some(iface) = interface {
                let r = self.resolve_interface_name(&iface)?;
                let _ = self.find_ifindex(&r)?;
                let mut snap = self.shadow.snapshot();
                if !snap.interfaces.iter().any(|i| i.name == r) {
                    snap.interfaces.push(InterfaceRecord {
                        name: r.clone(),
                        kind: "ether".into(),
                        mtu: 1500,
                        mac: "00:00:00:00:00:00".into(),
                        running: true,
                        disabled: false,
                    });
                    let _ = self.shadow.restore(snap);
                }
                Some(r)
            } else {
                None
            };
            self.shadow.set_dhcp_server(
                id_or_name,
                name,
                resolved_iface,
                address_pool,
                lease_time,
                disabled,
                comment,
            )
        }

        fn list_dhcp_networks(&self) -> Vec<DhcpNetworkRecord> {
            self.shadow.list_dhcp_networks()
        }
        fn add_dhcp_network(
            &mut self,
            address: String,
            gateway: String,
            dns_server: String,
            domain: String,
            comment: String,
        ) -> Result<String, String> {
            self.shadow
                .add_dhcp_network(address, gateway, dns_server, domain, comment)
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
            self.shadow
                .set_dhcp_network(id_or_index, address, gateway, dns_server, domain, comment)
        }
        fn remove_dhcp_network(&mut self, id_or_index: &str) -> Result<(), String> {
            self.shadow.remove_dhcp_network(id_or_index)
        }

        fn list_dhcp_leases(&self) -> Vec<DhcpLeaseRecord> {
            self.shadow.list_dhcp_leases()
        }
        fn add_dhcp_lease(
            &mut self,
            address: String,
            mac_address: String,
            server: String,
            comment: String,
        ) -> Result<String, String> {
            self.shadow
                .add_dhcp_lease(address, mac_address, server, comment)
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
            self.shadow
                .set_dhcp_lease(id_or_index, address, mac_address, server, disabled, comment)
        }
        fn remove_dhcp_lease(&mut self, id_or_index: &str) -> Result<(), String> {
            self.shadow.remove_dhcp_lease(id_or_index)
        }

        fn dns_settings(&self) -> DnsSettings {
            self.shadow.dns_settings()
        }
        fn set_dns_settings(&mut self, settings: DnsSettings) -> Result<(), String> {
            // Also update /etc/resolv.conf when writable
            if !settings.servers.is_empty() {
                let mut content = String::new();
                for s in &settings.servers {
                    content.push_str(&format!("nameserver {s}\n"));
                }
                let _ = fs::write("/etc/resolv.conf", content);
            }
            self.shadow.set_dns_settings(settings)
        }
        fn list_dns_static(&self) -> Vec<DnsStaticRecord> {
            self.shadow.list_dns_static()
        }
        fn add_dns_static(
            &mut self,
            name: String,
            address: String,
            record_type: String,
            comment: String,
        ) -> Result<String, String> {
            self.shadow
                .add_dns_static(name, address, record_type, comment)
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
            self.shadow.add_dns_static_ex(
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
            self.shadow.remove_dns_static(id_or_index)
        }
        fn set_dns_static(
            &mut self,
            id_or_index: &str,
            name: Option<String>,
            address: Option<String>,
            disabled: Option<bool>,
            comment: Option<String>,
        ) -> Result<(), String> {
            self.shadow
                .set_dns_static(id_or_index, name, address, disabled, comment)
        }

        fn list_generic(&self, table: &str) -> Vec<BTreeMap<String, String>> {
            self.shadow.list_generic(table)
        }
        fn add_generic(
            &mut self,
            table: &str,
            fields: BTreeMap<String, String>,
        ) -> Result<String, String> {
            let before = self.shadow.list_generic(table);
            let id = self.shadow.add_generic(table, fields)?;
            let after = self.shadow.list_generic(table);
            if let Err(e) = self.apply_tier3_linux(table, &before, &after) {
                let _ = self.shadow.remove_generic(table, &id);
                return Err(e);
            }
            Ok(id)
        }
        fn set_generic(
            &mut self,
            table: &str,
            id_or_index: &str,
            fields: BTreeMap<String, String>,
        ) -> Result<(), String> {
            let before = self.shadow.list_generic(table);
            self.shadow.set_generic(table, id_or_index, fields)?;
            let after = self.shadow.list_generic(table);
            // [M-02] Propagate kernel errors on set_generic and roll back shadow table on failure
            if let Err(e) = self.apply_tier3_linux(table, &before, &after) {
                let mut snap = self.shadow.snapshot();
                snap.generic_tables.insert(table.to_string(), before);
                let _ = self.shadow.restore(snap);
                return Err(e);
            }
            if table.starts_with("interface/") {
                self.replay_static_l3();
            }
            Ok(())
        }
        fn remove_generic(&mut self, table: &str, id_or_index: &str) -> Result<(), String> {
            let before = self.shadow.list_generic(table);
            self.shadow.remove_generic(table, id_or_index)?;
            let after = self.shadow.list_generic(table);
            let _ = self.apply_tier3_linux(table, &before, &after);
            Ok(())
        }

        fn set_default_firewall_pending(&mut self, pending: bool) {
            self.shadow.set_default_firewall_pending(pending);
        }
        fn set_management_tls_only(&mut self, on: bool) {
            self.shadow.set_management_tls_only(on);
        }

        fn snapshot(&self) -> StateSnapshot {
            let mut snap = self.shadow.snapshot();
            snap.identity = self.identity();
            snap.interfaces = self.list_interfaces();
            snap.addresses = self.list_addresses();
            snap
        }

        fn restore(&mut self, mut snapshot: StateSnapshot) -> Result<(), String> {
            // Dynamic (DHCP/PPP) addresses belong to the daemon that installed them. Re-adding
            // them from a snapshot would turn an expired lease into a permanent address.
            snapshot.addresses.retain(|a| !a.dynamic);

            // Reconcile hostname
            if !snapshot.identity.trim().is_empty()
                && Path::new("/proc/sys/kernel/hostname").exists()
            {
                let _ = fs::write(
                    "/proc/sys/kernel/hostname",
                    format!("{}\n", snapshot.identity),
                );
            }

            // [E-10] Replay persisted hardware interface renames BEFORE creating bridges/VLANs/IPs
            if let Some(renames) = snapshot.generic_tables.get("interface/rename-map") {
                for row in renames {
                    let Some(default_name) = row.get("default-name").filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let Some(target_name) = row.get("name").filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    if default_name == target_name {
                        continue;
                    }
                    if self.find_ifindex(target_name).is_err()
                        && let Ok(index) = self.find_ifindex(default_name)
                    {
                        let handle = self.handle.clone();
                        let tname = target_name.clone();
                        let _ = self.run_nl(async move {
                            let _ = handle.link().set(index).down().execute().await;
                            let res = handle.link().set(index).name(tname).execute().await;
                            let _ = handle.link().set(index).up().execute().await;
                            res
                        });
                    }
                }
            }

            // [H-07] Delete OpenROS VLANs & bridges that existed previously but are absent from the
            // restored snapshot (so Safe Mode rollback, /undo, and backup load cleanly remove them).
            let desired_vlan_names: BTreeSet<&str> =
                snapshot.vlans.iter().map(|v| v.name.as_str()).collect();
            for old_vlan in self.shadow.list_vlans() {
                if !desired_vlan_names.contains(old_vlan.name.as_str()) {
                    Self::run_cmd_best_effort(
                        Self::ip_bin(),
                        &["link", "del", "dev", &old_vlan.name],
                    );
                }
            }
            let desired_bridge_names: BTreeSet<&str> =
                snapshot.bridges.iter().map(|b| b.name.as_str()).collect();
            for old_br in self.shadow.list_bridges() {
                if !desired_bridge_names.contains(old_br.name.as_str()) {
                    Self::run_cmd_best_effort(
                        Self::ip_bin(),
                        &["link", "del", "dev", &old_br.name],
                    );
                }
            }

            // Reconcile bridges & VLANs
            for br in &snapshot.bridges {
                if self.find_ifindex(&br.name).is_err() {
                    let handle = self.handle.clone();
                    let name = br.name.clone();
                    let _ = self
                        .run_nl(async move { handle.link().add().bridge(name).execute().await });
                }
                // [O-01] Re-apply configured bridge MTU after creation/restore
                if br.mtu > 0 {
                    let mtu_s = br.mtu.to_string();
                    Self::run_cmd_best_effort(
                        Self::ip_bin(),
                        &["link", "set", "dev", &br.name, "mtu", &mtu_s],
                    );
                }
                let _ = self.set_link_state(&br.name, br.disabled);
            }
            for port in &snapshot.bridge_ports {
                if !port.disabled
                    && let (Ok(br_idx), Ok(p_idx)) = (
                        self.find_ifindex(&port.bridge),
                        self.find_ifindex(&port.interface),
                    )
                {
                    let handle = self.handle.clone();
                    let _ = self.run_nl(async move {
                        handle
                            .link()
                            .set(p_idx)
                            .controller(br_idx)
                            .up()
                            .execute()
                            .await
                    });
                }
            }
            for vlan in &snapshot.vlans {
                if self.find_ifindex(&vlan.name).is_err()
                    && let Ok(parent_idx) = self.find_ifindex(&vlan.interface)
                {
                    let handle = self.handle.clone();
                    let name = vlan.name.clone();
                    let vid = vlan.vlan_id;
                    let _ = self.run_nl(async move {
                        handle
                            .link()
                            .add()
                            .vlan(name, parent_idx, vid)
                            .execute()
                            .await
                    });
                }
                // [H-10] Re-apply configured VLAN MTU after creation/restore
                if vlan.mtu > 0 {
                    let mtu_s = vlan.mtu.to_string();
                    Self::run_cmd_best_effort(
                        Self::ip_bin(),
                        &["link", "set", "dev", &vlan.name, "mtu", &mtu_s],
                    );
                }
                let _ = self.set_link_state(&vlan.name, vlan.disabled);
            }
            let restored_bridges: Vec<String> =
                snapshot.bridges.iter().map(|b| b.name.clone()).collect();

            // Reconcile IPv4 addresses (remove addresses no longer desired, add desired enabled ones)
            let desired_addrs: BTreeSet<(String, String)> = snapshot
                .addresses
                .iter()
                .filter(|a| !a.disabled)
                .map(|a| (a.interface.clone(), a.address.clone()))
                .collect();
            // Only remove addresses this backend configured: kernel-only ones are dynamic.
            for a in self.shadow.list_addresses() {
                if !a.disabled && !desired_addrs.contains(&(a.interface.clone(), a.address.clone()))
                {
                    let _ = self.del_kernel_ip(&a.interface, &a.address);
                }
            }
            for a in &snapshot.addresses {
                if !a.disabled {
                    let _ = self.add_kernel_ipv4(
                        &a.interface,
                        &a.address,
                        if a.network.is_empty() {
                            None
                        } else {
                            Some(a.network.as_str())
                        },
                    );
                }
            }

            // Static IPv4 routes are re-rendered as (dst, distance) groups
            // after the shadow restore below; remember the old groups so
            // ones the snapshot drops are deleted from the kernel too.
            let old_route_groups: std::collections::BTreeSet<(String, u8)> = self
                .shadow
                .list_routes()
                .into_iter()
                .filter(|r| !r.dynamic)
                .map(|r| (r.dst_address, r.distance))
                .collect();

            // Reconcile DHCP clients
            let old_clients = self.shadow.list_dhcp_clients();
            let next_clients = super::dhcp_clients_for_restore(&snapshot);
            let (stop, start) =
                super::dhcp_restore_plan(&old_clients, &next_clients, dhcp_client_in_place);
            for iface in stop {
                stop_udhcpc(iface);
            }
            // Clients started on an existing link; the others are looked at again below.
            let mut started = BTreeSet::new();
            for c in start {
                let _ = start_udhcpc(&c.interface, c.add_default_route, c.use_peer_dns);
                if self.find_ifindex(&c.interface).is_ok() {
                    started.insert(c.interface.clone());
                }
            }
            let tier3_tables = [
                "interface/wireguard",
                "interface/wireguard/peers",
                "interface/vxlan",
                "interface/bonding",
                "interface/macvlan",
                "interface/veth",
                "interface/vrrp",
                "interface/gre",
                "interface/ipip",
                "interface/6to4",
                "interface/bridge/vlan",
            ];
            let prev_generics = self.shadow.snapshot().generic_tables;
            let next_generics = snapshot.generic_tables.clone();
            let res = self.shadow.restore(snapshot);
            if res.is_ok() {
                for (dst, distance) in &old_route_groups {
                    let _ = self.render_route_group(dst, *distance);
                }
                self.render_all_route_groups();
                for tbl in tier3_tables {
                    let before = prev_generics.get(tbl).cloned().unwrap_or_default();
                    let after = next_generics.get(tbl).cloned().unwrap_or_default();
                    // Applying the bonding table takes the slaves down, so leave it alone while
                    // nothing changed and every bond still exists.
                    if tbl == "interface/bonding"
                        && before == after
                        && after
                            .iter()
                            .filter_map(|r| r.get("name"))
                            .all(|n| self.find_ifindex(n).is_ok())
                    {
                        continue;
                    }
                    let _ = self.apply_tier3_linux(tbl, &before, &after);
                }
                for br in &restored_bridges {
                    self.reconcile_bridge_vlans(br);
                }
                // [C-15] Re-apply disabled (admin-down) state for all disabled interfaces
                // after bridges, VLANs, addresses, and tier-3 virtual interfaces are created.
                let snap_after = self.shadow.snapshot();
                let disabled_ifaces = super::disabled_interfaces(&snap_after);
                for name in &disabled_ifaces {
                    let _ = self.set_link_state(name, true);
                }

                // [E-08] Replay non-default interface MTUs, VRFs, IPv6 addresses, IPv6 routes,
                // and static ARP entries on boot/restore so kernel state matches persisted config.
                let ip = Self::ip_bin();
                for iface in &snap_after.interfaces {
                    if iface.mtu > 0 && iface.mtu != 1500 && iface.name != "lo" {
                        let mtu_s = iface.mtu.to_string();
                        Self::run_cmd_best_effort(
                            ip,
                            &["link", "set", "dev", &iface.name, "mtu", &mtu_s],
                        );
                    }
                }
                for (vidx, vrf) in snap_after.vrfs.iter().enumerate() {
                    if vrf.name.is_empty() || vrf.name == "main" {
                        continue;
                    }
                    let table_id = if vrf.table > 0 {
                        vrf.table.to_string()
                    } else {
                        (1000 + vidx).to_string()
                    };
                    if self.find_ifindex(&vrf.name).is_err() {
                        Self::run_cmd_best_effort(
                            ip,
                            &["link", "add", &vrf.name, "type", "vrf", "table", &table_id],
                        );
                    }
                    Self::run_cmd_best_effort(ip, &["link", "set", "dev", &vrf.name, "up"]);
                    for member in vrf
                        .interfaces
                        .iter()
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        Self::run_cmd_best_effort(
                            ip,
                            &["link", "set", "dev", member, "master", &vrf.name],
                        );
                    }
                }
                self.replay_static_l3();

                // A link created or recreated above has no leased address yet. Disabled
                // interfaces are skipped because the client's hook brings its link up.
                for c in next_clients.iter().filter(|c| !c.disabled) {
                    if !disabled_ifaces.contains(&c.interface)
                        && !started.contains(&c.interface)
                        && !dhcp_client_in_place(&c.interface)
                    {
                        let _ = start_udhcpc(&c.interface, c.add_default_route, c.use_peer_dns);
                    }
                }
            }
            res
        }
    }

    impl LinuxBackend {
        fn interface_disabled(&self, name: &str) -> bool {
            super::disabled_interfaces(&self.shadow.snapshot()).contains(name)
        }

        /// Stop or start the DHCP clients of interfaces that were just disabled or enabled.
        fn sync_dhcp_clients(&mut self, down_before: &BTreeSet<String>) {
            let down = super::disabled_interfaces(&self.shadow.snapshot());
            for c in self.shadow.list_dhcp_clients() {
                let was = down_before.contains(&c.interface);
                let is = down.contains(&c.interface);
                if !was && is {
                    stop_udhcpc(&c.interface);
                    let _ = self.set_link_state(&c.interface, true);
                } else if was && !is && !c.disabled {
                    let _ = start_udhcpc(&c.interface, c.add_default_route, c.use_peer_dns);
                }
            }
        }

        fn set_link_state(&mut self, name: &str, disabled: bool) -> Result<(), String> {
            let resolved = self.resolve_interface_name(name)?;
            let index = self.find_ifindex(&resolved)?;
            let handle = self.handle.clone();
            self.run_nl(async move {
                let req = handle.link().set(index);
                let req = if disabled { req.down() } else { req.up() };
                req.execute()
                    .await
                    .map_err(|e| format!("netlink link state failed: {e}"))
            })?;
            let _ = self.shadow.set_interface_disabled(&resolved, disabled);
            Ok(())
        }

        /// Put configured addresses, static routes, and static ARP entries that are missing back
        /// into the kernel. Linux drops most of them whenever a link goes down and does not bring
        /// them back, and on boot they cannot be installed before tunnels such as WireGuard exist.
        fn replay_static_l3(&self) {
            let ip = Self::ip_bin();
            let live_addrs: BTreeSet<(String, String)> = self
                .kernel_ipv4_addresses()
                .unwrap_or_default()
                .into_iter()
                .map(|(iface, cidr, _)| (iface, cidr))
                .collect();
            for a in self.shadow.list_addresses() {
                if !a.disabled && !live_addrs.contains(&(a.interface.clone(), a.address.clone())) {
                    let peer = (!a.network.is_empty()).then_some(a.network.as_str());
                    let _ = self.add_kernel_ipv4(&a.interface, &a.address, peer);
                }
            }
            // Re-render every configured group: recursive gateways resolve
            // against the addresses just replayed, ECMP legs install as
            // one multipath route, unresolved/check-down legs stay out.
            self.render_all_route_groups();
            for a6 in self.shadow.list_ipv6_addresses() {
                if !a6.disabled && !a6.address.is_empty() && !a6.interface.is_empty() {
                    Self::run_cmd_best_effort(
                        ip,
                        &["-6", "addr", "replace", &a6.address, "dev", &a6.interface],
                    );
                }
            }
            for r6 in self.shadow.list_ipv6_routes() {
                if !r6.disabled && !r6.dst_address.is_empty() && !r6.gateway.is_empty() {
                    let metric = r6.distance.max(1).to_string();
                    let dst = if r6.dst_address == "::/0" {
                        "default"
                    } else {
                        r6.dst_address.as_str()
                    };
                    if let Ok((Some(gw), iface)) = parse_ipv6_gateway(&r6.gateway) {
                        let gw = gw.to_string();
                        let mut args = vec!["-6", "route", "replace", dst, "via", &gw];
                        if let Some(iface) = iface {
                            args.push("dev");
                            args.push(iface);
                        }
                        args.push("metric");
                        args.push(&metric);
                        Self::run_cmd_best_effort(ip, &args);
                    } else {
                        Self::run_cmd_best_effort(
                            ip,
                            &[
                                "-6",
                                "route",
                                "replace",
                                dst,
                                "dev",
                                &r6.gateway,
                                "metric",
                                &metric,
                            ],
                        );
                    }
                }
            }
            for arp in self.shadow.list_arp() {
                if !arp.disabled
                    && !arp.dynamic
                    && !arp.address.is_empty()
                    && !arp.mac_address.is_empty()
                    && !arp.interface.is_empty()
                {
                    Self::run_cmd_best_effort(
                        ip,
                        &[
                            "neigh",
                            "replace",
                            &arp.address,
                            "lladdr",
                            &arp.mac_address,
                            "dev",
                            &arp.interface,
                            "nud",
                            "permanent",
                        ],
                    );
                }
            }
        }

        fn parse_bridge_vlan_show(raw: &str, dev: &str) -> BTreeMap<u16, (bool, bool)> {
            let mut map = BTreeMap::new();
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with("port") {
                    continue;
                }
                let toks: Vec<&str> = trimmed.split_whitespace().collect();
                if toks.is_empty() {
                    continue;
                }
                let vid_tok = if toks[0] == dev {
                    match toks.get(1) {
                        Some(v) => *v,
                        None => continue,
                    }
                } else {
                    toks[0]
                };
                let is_pvid = trimmed.contains("PVID");
                let is_untagged = trimmed.contains("Untagged");
                for vid in expand_vlan_ids(vid_tok) {
                    map.insert(vid, (is_pvid, is_untagged));
                }
            }
            map
        }

        fn reconcile_bridge_vlans(&self, bridge_name: &str) {
            if !Path::new(&format!("/sys/class/net/{bridge_name}/bridge")).exists() {
                return;
            }
            let Some(br) = self
                .list_bridges()
                .into_iter()
                .find(|b| b.name == bridge_name)
            else {
                return;
            };

            let ip = Self::ip_bin();
            let vf = if br.vlan_filtering { "1" } else { "0" };
            let mcast = if br.igmp_snooping { "1" } else { "0" };
            // Only enable legacy Linux kernel 802.1D STP (15s+15s forwarding delay) when explicitly
            // set to "stp"; for "none", "rstp", and "mstp", keep kernel stp_state=0 so ports enter
            // FORWARDING immediately (matching OpenROS / userspace rstpd behavior).
            let stp = if br.protocol_mode.eq_ignore_ascii_case("stp") {
                "1"
            } else {
                "0"
            };
            Self::run_cmd_best_effort(
                ip,
                &[
                    "link",
                    "set",
                    "dev",
                    bridge_name,
                    "type",
                    "bridge",
                    "vlan_filtering",
                    vf,
                    "vlan_default_pvid",
                    "0",
                    "mcast_snooping",
                    mcast,
                    "stp_state",
                    stp,
                ],
            );
            if !br.disabled {
                Self::run_cmd_best_effort(ip, &["link", "set", "dev", bridge_name, "up"]);
            }

            let br_bin = Self::bridge_bin();
            if !Path::new(br_bin).exists() {
                return;
            }

            let ports: Vec<BridgePortRecord> = self
                .shadow
                .list_bridge_ports()
                .into_iter()
                .filter(|p| p.bridge == bridge_name && !p.disabled)
                .collect();
            let br_vlans = self.shadow.list_generic("interface/bridge/vlan");
            let sub_vlans = self.shadow.list_vlans();

            // desired[dev][vid] = (is_pvid, is_untagged)
            let mut desired: BTreeMap<String, BTreeMap<u16, (bool, bool)>> = BTreeMap::new();
            desired.entry(bridge_name.to_string()).or_default();
            for p in &ports {
                desired.entry(p.interface.clone()).or_default();
            }

            // 1. Explicit /interface bridge vlan entries
            for r in &br_vlans {
                if r.get("disabled").map(String::as_str) == Some("yes") {
                    continue;
                }
                if r.get("bridge").map(String::as_str) != Some(bridge_name) {
                    continue;
                }
                let vids = r
                    .get("vlan-ids")
                    .map(|s| expand_vlan_ids(s))
                    .unwrap_or_default();
                if vids.is_empty() {
                    continue;
                }
                if let Some(tagged) = r.get("tagged") {
                    for dev in tagged.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let entry = desired.entry(dev.to_string()).or_default();
                        for &vid in &vids {
                            entry.insert(vid, (false, false));
                        }
                    }
                }
                if let Some(untagged) = r.get("untagged") {
                    for dev in untagged.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let entry = desired.entry(dev.to_string()).or_default();
                        for &vid in &vids {
                            entry.insert(vid, (false, true));
                        }
                    }
                }
            }

            // 2. Dynamic tagged bridge CPU membership for enabled /interface vlan stacked on this bridge
            //    (RouterOS 7.16+ behavior so VLAN SVIs on a VLAN-filtering bridge always pass traffic)
            for v in &sub_vlans {
                if !v.disabled && v.interface == bridge_name && (1..=4094).contains(&v.vlan_id) {
                    let entry = desired.entry(bridge_name.to_string()).or_default();
                    entry.entry(v.vlan_id).or_insert((false, false));
                }
            }

            // 3. Bridge self PVID (unless admit-only-vlan-tagged)
            if br.frame_types != "admit-only-vlan-tagged" && (1..=4094).contains(&br.pvid) {
                let entry = desired.entry(bridge_name.to_string()).or_default();
                if let Some(flags) = entry.get_mut(&br.pvid) {
                    flags.0 = true;
                } else {
                    entry.insert(br.pvid, (true, true));
                }
            }

            // 4. Member port PVIDs (unless admit-only-vlan-tagged)
            for p in &ports {
                if p.frame_types != "admit-only-vlan-tagged" && (1..=4094).contains(&p.pvid) {
                    let entry = desired.entry(p.interface.clone()).or_default();
                    if let Some(flags) = entry.get_mut(&p.pvid) {
                        flags.0 = true;
                    } else {
                        entry.insert(p.pvid, (true, true));
                    }
                }
            }

            // 5. Diff and apply to kernel per device
            for (dev, want) in desired {
                if !Path::new(&format!("/sys/class/net/{dev}")).exists() {
                    continue;
                }
                let is_self = dev == bridge_name;
                let cur_out = std::process::Command::new(br_bin)
                    .args(["vlan", "show", "dev", &dev])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default();
                let current = Self::parse_bridge_vlan_show(&cur_out, &dev);

                for (&vid, &cur_flags) in &current {
                    if want.get(&vid) != Some(&cur_flags) {
                        let vid_s = vid.to_string();
                        if is_self {
                            Self::run_cmd_best_effort(
                                br_bin,
                                &["vlan", "del", "vid", &vid_s, "dev", &dev, "self"],
                            );
                        } else {
                            Self::run_cmd_best_effort(
                                br_bin,
                                &["vlan", "del", "vid", &vid_s, "dev", &dev],
                            );
                        }
                    }
                }
                for (&vid, &(is_pvid, is_untagged)) in &want {
                    if current.get(&vid) != Some(&(is_pvid, is_untagged)) {
                        let vid_s = vid.to_string();
                        let mut args: Vec<&str> = vec!["vlan", "add", "vid", &vid_s, "dev", &dev];
                        if is_pvid {
                            args.push("pvid");
                        }
                        if is_untagged {
                            args.push("untagged");
                        }
                        if is_self {
                            args.push("self");
                        }
                        Self::run_cmd_best_effort(br_bin, &args);
                    }
                }
            }
        }
        fn run_cmd_checked(bin: &str, args: &[&str]) -> Result<(), String> {
            match std::process::Command::new(bin).args(args).output() {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    Err(format!(
                        "{bin} {} failed: {}",
                        args.join(" "),
                        if err.is_empty() {
                            format!("exit {:?}", out.status.code())
                        } else {
                            err
                        }
                    ))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("failed running {bin}: {e}")),
            }
        }

        fn run_cmd_best_effort(bin: &str, args: &[&str]) {
            let _ = std::process::Command::new(bin)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }

        fn ip_bin() -> &'static str {
            if Path::new("/sbin/ip").exists() {
                "/sbin/ip"
            } else if Path::new("/usr/sbin/ip").exists() {
                "/usr/sbin/ip"
            } else {
                "ip"
            }
        }

        fn wg_bin() -> &'static str {
            if Path::new("/usr/bin/wg").exists() {
                "/usr/bin/wg"
            } else if Path::new("/bin/wg").exists() {
                "/bin/wg"
            } else {
                "wg"
            }
        }

        fn apply_wg_peer(wg: &str, r: &BTreeMap<String, String>) -> Result<(), String> {
            let (Some(iface), Some(pk)) = (r.get("interface"), r.get("public-key")) else {
                return Ok(());
            };
            let mut args: Vec<String> =
                vec!["set".into(), iface.clone(), "peer".into(), pk.clone()];
            let psk_path = if let Some(psk) = r.get("preshared-key").filter(|s| !s.is_empty()) {
                let p = format!("/run/openros-wg-psk-{}.key", std::process::id());
                let _ = fs::create_dir_all("/run");
                let _ = fs::write(&p, format!("{psk}\n"));
                args.push("preshared-key".into());
                args.push(p.clone());
                Some(p)
            } else {
                args.push("preshared-key".into());
                args.push("/dev/null".into());
                None
            };
            let allowed = r.get("allowed-address").map(String::as_str).unwrap_or("");
            args.push("allowed-ips".into());
            args.push(allowed.to_string());
            if let Some(ep) = r.get("endpoint-address").filter(|s| !s.is_empty()) {
                let port = r
                    .get("endpoint-port")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty() && *s != "0")
                    .unwrap_or("13231");
                let ep_fmt = if ep.contains(':') && !ep.starts_with('[') {
                    format!("[{ep}]:{port}")
                } else {
                    format!("{ep}:{port}")
                };
                args.push("endpoint".into());
                args.push(ep_fmt);
            }
            // [M-02] Parse RouterOS durations like "1m10s", "25s", "1h2m3s", or plain seconds
            let ka_secs: String = match r.get("persistent-keepalive").map(|s| s.trim()) {
                None | Some("") | Some("0") | Some("0s") | Some("off") => "0".to_string(),
                Some(raw) => {
                    if let Ok(n) = raw.parse::<u32>() {
                        n.to_string()
                    } else {
                        let mut total = 0u32;
                        let mut cur = 0u32;
                        let mut had_digit = false;
                        for ch in raw.chars() {
                            if let Some(d) = ch.to_digit(10) {
                                cur = cur.saturating_mul(10).saturating_add(d);
                                had_digit = true;
                            } else if had_digit {
                                let mult = match ch {
                                    'd' | 'D' => 86400,
                                    'h' | 'H' => 3600,
                                    'm' | 'M' => 60,
                                    's' | 'S' => 1,
                                    _ => {
                                        return Err(format!(
                                            "invalid persistent-keepalive duration '{raw}'"
                                        ));
                                    }
                                };
                                total = total.saturating_add(cur.saturating_mul(mult));
                                cur = 0;
                                had_digit = false;
                            } else {
                                return Err(format!(
                                    "invalid persistent-keepalive duration '{raw}'"
                                ));
                            }
                        }
                        if had_digit {
                            total = total.saturating_add(cur);
                        }
                        total.to_string()
                    }
                }
            };
            args.push("persistent-keepalive".into());
            args.push(ka_secs);

            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let res = Self::run_cmd_checked(wg, &refs);
            if let Some(p) = psk_path {
                let _ = fs::remove_file(p);
            }
            res
        }

        fn bridge_bin() -> &'static str {
            if Path::new("/sbin/bridge").exists() {
                "/sbin/bridge"
            } else if Path::new("/usr/sbin/bridge").exists() {
                "/usr/sbin/bridge"
            } else {
                "bridge"
            }
        }

        fn apply_tier3_linux(
            &self,
            table: &str,
            before: &[BTreeMap<String, String>],
            after: &[BTreeMap<String, String>],
        ) -> Result<(), String> {
            let ip = Self::ip_bin();
            let wg = Self::wg_bin();
            match table {
                "interface/wireguard" => {
                    let after_names: BTreeSet<&str> = after
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in before {
                        if let Some(name) = r.get("name")
                            && !after_names.contains(name.as_str())
                        {
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                    }
                    for r in after {
                        let Some(name) = r.get("name") else {
                            continue;
                        };
                        let created = if self.find_ifindex(name).is_err() {
                            Self::run_cmd_checked(
                                ip,
                                &["link", "add", "dev", name, "type", "wireguard"],
                            )?;
                            true
                        } else {
                            false
                        };
                        if let Some(priv_k) = r.get("private-key").filter(|s| !s.is_empty()) {
                            let key_path = format!("/run/openros-wg-{name}.key");
                            let _ = fs::create_dir_all("/run");
                            let _ = fs::write(&key_path, format!("{priv_k}\n"));
                            let port = r
                                .get("listen-port")
                                .map(String::as_str)
                                .filter(|s| !s.is_empty() && *s != "0")
                                .unwrap_or("13231");
                            let wg_res = Self::run_cmd_checked(
                                wg,
                                &["set", name, "listen-port", port, "private-key", &key_path],
                            );
                            let _ = fs::remove_file(&key_path);
                            wg_res?;
                        }
                        if let Some(mtu) = r.get("mtu").filter(|s| !s.is_empty()) {
                            Self::run_cmd_best_effort(
                                ip,
                                &["link", "set", "dev", name, "mtu", mtu],
                            );
                        }
                        let state = if r.get("disabled").map(String::as_str) == Some("yes") {
                            "down"
                        } else {
                            "up"
                        };
                        // [F-07] Check `ip link set up` so UDP port conflicts fail loudly instead of marking interface running
                        if let Err(e) =
                            Self::run_cmd_checked(ip, &["link", "set", "dev", name, state])
                        {
                            if created {
                                Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                            }
                            return Err(e);
                        }
                        // If newly created, re-apply any stored peers targeting this interface
                        if created {
                            let peers = self.list_generic("interface/wireguard/peers");
                            for p in &peers {
                                if p.get("interface").map(String::as_str) == Some(name.as_str())
                                    && p.get("disabled").map(String::as_str) != Some("yes")
                                {
                                    let _ = Self::apply_wg_peer(wg, p);
                                }
                            }
                        }
                    }
                }
                "interface/wireguard/peers" => {
                    let after_keys: BTreeSet<(&str, &str)> = after
                        .iter()
                        .filter_map(|r| {
                            Some((r.get("interface")?.as_str(), r.get("public-key")?.as_str()))
                        })
                        .collect();
                    for r in before {
                        if let (Some(iface), Some(pk)) = (r.get("interface"), r.get("public-key"))
                            && !after_keys.contains(&(iface.as_str(), pk.as_str()))
                        {
                            Self::run_cmd_best_effort(wg, &["set", iface, "peer", pk, "remove"]);
                        }
                    }
                    for r in after {
                        let (Some(iface), Some(pk)) = (r.get("interface"), r.get("public-key"))
                        else {
                            continue;
                        };
                        if r.get("disabled").map(String::as_str) == Some("yes") {
                            Self::run_cmd_best_effort(wg, &["set", iface, "peer", pk, "remove"]);
                            continue;
                        }
                        Self::apply_wg_peer(wg, r)?;
                    }
                }
                "interface/vxlan" => {
                    let after_names: BTreeSet<&str> = after
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in before {
                        if let Some(name) = r.get("name")
                            && !after_names.contains(name.as_str())
                        {
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                    }
                    let before_names: BTreeSet<&str> = before
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in after {
                        let Some(name) = r.get("name") else {
                            continue;
                        };
                        // [E-19] Reject newly added VXLAN whose name collides with an existing link
                        if !before_names.contains(name.as_str()) && self.find_ifindex(name).is_ok()
                        {
                            return Err(format!("interface '{name}' already exists"));
                        }
                        // [E-11] Recreate existing VXLAN if immutable link attributes changed
                        if let Some(prev) = before.iter().find(|p| p.get("name") == Some(name))
                            && [
                                "vni",
                                "port",
                                "local-address",
                                "remote-address",
                                "interface",
                            ]
                            .iter()
                            .any(|k| prev.get(*k) != r.get(*k))
                        {
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                        if self.find_ifindex(name).is_err() {
                            let vni = r.get("vni").map(String::as_str).unwrap_or("1");
                            let port = r.get("port").map(String::as_str).unwrap_or("8472");
                            let mut args: Vec<String> = vec![
                                "link".into(),
                                "add".into(),
                                name.clone(),
                                "type".into(),
                                "vxlan".into(),
                                "id".into(),
                                vni.into(),
                                "dstport".into(),
                                port.into(),
                            ];
                            if let Some(local) = r.get("local-address").filter(|s| !s.is_empty()) {
                                args.push("local".into());
                                args.push(local.clone());
                            }
                            if let Some(remote) = r.get("remote-address").filter(|s| !s.is_empty())
                            {
                                args.push("remote".into());
                                args.push(remote.clone());
                            }
                            if let Some(dev) = r.get("interface").filter(|s| !s.is_empty()) {
                                args.push("dev".into());
                                args.push(dev.clone());
                            }
                            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                            Self::run_cmd_checked(ip, &refs)?;
                        }
                        if let Some(mtu) = r.get("mtu").filter(|s| !s.is_empty()) {
                            Self::run_cmd_best_effort(
                                ip,
                                &["link", "set", "dev", name, "mtu", mtu],
                            );
                        }
                        let state = if r.get("disabled").map(String::as_str) == Some("yes") {
                            "down"
                        } else {
                            "up"
                        };
                        Self::run_cmd_best_effort(ip, &["link", "set", "dev", name, state]);
                    }
                }
                "interface/bonding" => {
                    let after_names: BTreeSet<&str> = after
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in before {
                        if let Some(name) = r.get("name")
                            && !after_names.contains(name.as_str())
                        {
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                            // [E-12] Bring former slave ports back UP after removing the bond
                            if let Some(slaves) = r.get("slaves") {
                                for sl in slaves.split(',').map(str::trim).filter(|s| !s.is_empty())
                                {
                                    Self::run_cmd_best_effort(
                                        ip,
                                        &["link", "set", "dev", sl, "up"],
                                    );
                                }
                            }
                        }
                    }
                    for r in after {
                        let Some(name) = r.get("name") else {
                            continue;
                        };
                        let mode = r.get("mode").map(String::as_str).unwrap_or("802.3ad");
                        // [E-12] Enable MII link monitoring (miimon 100ms, RouterOS default) so failover works
                        let miimon = r
                            .get("mii-interval")
                            .map(|s| s.trim_end_matches("ms").trim())
                            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
                            .unwrap_or("100");
                        // [E-11] Recreate existing bond if mode or mii-interval changed
                        let prev_row = before.iter().find(|p| p.get("name") == Some(name));
                        if let Some(prev) = prev_row
                            && (prev.get("mode") != r.get("mode")
                                || prev.get("mii-interval") != r.get("mii-interval"))
                        {
                            if let Some(old_slaves) = prev.get("slaves") {
                                for sl in old_slaves
                                    .split(',')
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    Self::run_cmd_best_effort(
                                        ip,
                                        &["link", "set", "dev", sl, "nomaster"],
                                    );
                                    Self::run_cmd_best_effort(
                                        ip,
                                        &["link", "set", "dev", sl, "up"],
                                    );
                                }
                            }
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                        if self.find_ifindex(name).is_err() {
                            Self::run_cmd_checked(
                                ip,
                                &[
                                    "link", "add", name, "type", "bond", "mode", mode, "miimon",
                                    miimon,
                                ],
                            )?;
                        }
                        // [E-11] Detach removed slaves from bond
                        if let Some(prev) = prev_row
                            && let Some(old_slaves) = prev.get("slaves")
                        {
                            let new_set: BTreeSet<&str> = r
                                .get("slaves")
                                .map(|s| {
                                    s.split(',')
                                        .map(str::trim)
                                        .filter(|x| !x.is_empty())
                                        .collect()
                                })
                                .unwrap_or_default();
                            for sl in old_slaves
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty() && !new_set.contains(*s))
                            {
                                Self::run_cmd_best_effort(
                                    ip,
                                    &["link", "set", "dev", sl, "nomaster"],
                                );
                                Self::run_cmd_best_effort(ip, &["link", "set", "dev", sl, "up"]);
                            }
                        }
                        if let Some(slaves) = r.get("slaves").filter(|s| !s.is_empty()) {
                            for slave in slaves.split(',').map(str::trim).filter(|s| !s.is_empty())
                            {
                                Self::run_cmd_best_effort(
                                    ip,
                                    &["link", "set", "dev", slave, "down"],
                                );
                                Self::run_cmd_best_effort(
                                    ip,
                                    &["link", "set", "dev", slave, "master", name],
                                );
                                Self::run_cmd_best_effort(ip, &["link", "set", "dev", slave, "up"]);
                            }
                        }
                        if let Some(mtu) = r.get("mtu").filter(|s| !s.is_empty()) {
                            Self::run_cmd_best_effort(
                                ip,
                                &["link", "set", "dev", name, "mtu", mtu],
                            );
                        }
                        let state = if r.get("disabled").map(String::as_str) == Some("yes") {
                            "down"
                        } else {
                            "up"
                        };
                        Self::run_cmd_best_effort(ip, &["link", "set", "dev", name, state]);
                    }
                }
                "interface/macvlan" => {
                    let after_names: BTreeSet<&str> = after
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in before {
                        if let Some(name) = r.get("name")
                            && !after_names.contains(name.as_str())
                        {
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                    }
                    for r in after {
                        let (Some(name), Some(parent)) = (r.get("name"), r.get("interface")) else {
                            continue;
                        };
                        let mode = r.get("mode").map(String::as_str).unwrap_or("private");
                        // [E-11] Recreate existing macvlan if parent, mode, or mac-address changed
                        if let Some(prev) = before.iter().find(|p| p.get("name") == Some(name))
                            && ["interface", "mode", "mac-address"]
                                .iter()
                                .any(|k| prev.get(*k) != r.get(*k))
                        {
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                        if self.find_ifindex(name).is_err() {
                            let mut args: Vec<&str> = vec!["link", "add", name, "link", parent];
                            if let Some(mac) = r
                                .get("mac-address")
                                .filter(|s| !s.is_empty() && *s != "00:00:00:00:00:00")
                            {
                                args.push("address");
                                args.push(mac);
                            }
                            args.extend_from_slice(&["type", "macvlan", "mode", mode]);
                            Self::run_cmd_checked(ip, &args)?;
                        }
                        if let Some(mtu) = r.get("mtu").filter(|s| !s.is_empty() && *s != "auto") {
                            Self::run_cmd_best_effort(
                                ip,
                                &["link", "set", "dev", name, "mtu", mtu],
                            );
                        }
                        let state = if r.get("disabled").map(String::as_str) == Some("yes") {
                            "down"
                        } else {
                            "up"
                        };
                        Self::run_cmd_best_effort(ip, &["link", "set", "dev", name, state]);
                    }
                }
                "interface/veth" => {
                    let after_names: BTreeSet<&str> = after
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in before {
                        if let Some(name) = r.get("name")
                            && !after_names.contains(name.as_str())
                        {
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                    }
                    let before_names: BTreeSet<&str> = before
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in after {
                        let Some(name) = r.get("name") else {
                            continue;
                        };
                        // [E-19] Reject newly added veth whose name collides with an existing link
                        if !before_names.contains(name.as_str()) && self.find_ifindex(name).is_ok()
                        {
                            return Err(format!("interface '{name}' already exists"));
                        }
                        if self.find_ifindex(name).is_err() {
                            let peer = format!("{name}-peer");
                            Self::run_cmd_checked(
                                ip,
                                &["link", "add", name, "type", "veth", "peer", "name", &peer],
                            )?;
                        }
                        let state = if r.get("disabled").map(String::as_str) == Some("yes") {
                            "down"
                        } else {
                            "up"
                        };
                        Self::run_cmd_best_effort(ip, &["link", "set", "dev", name, state]);
                    }
                }
                "interface/vrrp" => {
                    let after_names: BTreeSet<&str> = after
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in before {
                        if let Some(name) = r.get("name")
                            && !after_names.contains(name.as_str())
                        {
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                    }
                    for r in after {
                        let (Some(name), Some(parent)) = (r.get("name"), r.get("interface")) else {
                            continue;
                        };
                        let vrid: u8 = r.get("vrid").and_then(|v| v.parse().ok()).unwrap_or(1);
                        let mac = format!("00:00:5e:00:01:{vrid:02x}");
                        if self.find_ifindex(name).is_err() {
                            Self::run_cmd_checked(
                                ip,
                                &[
                                    "link", "add", name, "link", parent, "address", &mac, "type",
                                    "macvlan", "mode", "bridge",
                                ],
                            )?;
                        }
                        let state = if r.get("disabled").map(String::as_str) == Some("yes") {
                            "down"
                        } else {
                            "up"
                        };
                        Self::run_cmd_best_effort(ip, &["link", "set", "dev", name, state]);
                    }
                }
                "interface/gre" | "interface/ipip" | "interface/6to4" => {
                    let mode = match table {
                        "interface/gre" => "gre",
                        "interface/ipip" => "ipip",
                        _ => "sit",
                    };
                    let after_names: BTreeSet<&str> = after
                        .iter()
                        .filter_map(|r| r.get("name").map(String::as_str))
                        .collect();
                    for r in before {
                        if let Some(name) = r.get("name")
                            && !after_names.contains(name.as_str())
                        {
                            Self::run_cmd_best_effort(ip, &["tunnel", "del", name]);
                            Self::run_cmd_best_effort(ip, &["link", "del", "dev", name]);
                        }
                    }
                    for r in after {
                        let Some(name) = r.get("name") else {
                            continue;
                        };
                        let local = r
                            .get("local-address")
                            .filter(|s| !s.is_empty() && *s != "0.0.0.0")
                            .cloned();
                        let remote = r
                            .get("remote-address")
                            .filter(|s| !s.is_empty() && *s != "0.0.0.0")
                            .cloned();
                        if mode != "sit" && local.is_none() && remote.is_none() {
                            return Err(format!(
                                "{table} '{name}' requires a non-zero remote-address"
                            ));
                        }
                        let op = if self.find_ifindex(name).is_err() {
                            "add"
                        } else {
                            "change"
                        };
                        let mut args: Vec<String> = vec![
                            "tunnel".into(),
                            op.into(),
                            name.clone(),
                            "mode".into(),
                            mode.into(),
                        ];
                        if let Some(ref l) = local {
                            args.push("local".into());
                            args.push(l.clone());
                        }
                        if let Some(ref rm) = remote {
                            args.push("remote".into());
                            args.push(rm.clone());
                        }
                        args.push("ttl".into());
                        args.push("255".into());
                        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                        if op == "add" {
                            Self::run_cmd_checked(ip, &refs)?;
                        } else {
                            Self::run_cmd_best_effort(ip, &refs);
                        }
                        if let Some(mtu) = r.get("mtu").filter(|s| !s.is_empty() && *s != "auto") {
                            Self::run_cmd_best_effort(
                                ip,
                                &["link", "set", "dev", name, "mtu", mtu],
                            );
                        }
                        let state = if r.get("disabled").map(String::as_str) == Some("yes") {
                            "down"
                        } else {
                            "up"
                        };
                        Self::run_cmd_best_effort(ip, &["link", "set", "dev", name, state]);
                    }
                }
                "interface/bridge/vlan" => {
                    let mut affected: BTreeSet<String> = BTreeSet::new();
                    for r in before.iter().chain(after.iter()) {
                        if let Some(br) = r.get("bridge").filter(|s| !s.is_empty()) {
                            affected.insert(br.clone());
                        }
                    }
                    for br in affected {
                        self.reconcile_bridge_vlans(&br);
                    }
                }
                // [D-06] QoS (`queue/simple`, `queue/tree`, `queue/type`) is applied exclusively by
                // `openros_engine::apply_qos_from_snapshot` (which uses per-target u32/fwmark filters)
                // so restore/rollback never overwrites WAN with a filterless root HTB class.
                "queue/simple" | "queue/tree" | "queue/type" => {}
                _ => {}
            }
            Ok(())
        }
    }

    fn dhcp_pid_path(iface: &str) -> String {
        format!("/run/openros-dhcp-{iface}.pid")
    }

    fn dhcp_cfg_path(iface: &str) -> String {
        format!("/run/openros-dhcp-{iface}.cfg")
    }

    fn dhcp_state_path(iface: &str) -> String {
        format!("/run/openros-dhcp-{iface}.state")
    }

    /// Whether the client still runs and the address it leased is still on its interface. The
    /// address is gone when the link was recreated underneath a running client.
    fn dhcp_client_in_place(iface: &str) -> bool {
        let leased = fs::read_to_string(dhcp_state_path(iface))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("address="))
                    .map(String::from)
            })
            .unwrap_or_default();
        signal_udhcpc(iface, "-0")
            && (leased.is_empty() || current_ipv4_addrs_on_iface(iface).contains(&leased))
    }

    fn ensure_dhcp_hook_script() -> String {
        let primary = "/sbin/openros-dhcp-hook";
        if Path::new(primary).exists() {
            return primary.to_string();
        }
        let fallback = "/run/openros-dhcp-hook.sh";
        let script = r#"#!/bin/sh
IP_BIN="/sbin/ip"
[ -x "$IP_BIN" ] || IP_BIN="ip"
CFG="/run/openros-dhcp-${interface}.cfg"
STATE="/run/openros-dhcp-${interface}.state"
ADD_DEFAULT_ROUTE=yes
USE_PEER_DNS=yes
STATIC_ADDRS=""
[ -f "$CFG" ] && . "$CFG"

OLD_ADDR=""
OLD_GW=""
if [ -f "$STATE" ]; then
  OLD_ADDR="$(sed -n 's/^address=//p' "$STATE" | head -n 1)"
  OLD_GW="$(sed -n 's/^gateway=//p' "$STATE" | head -n 1)"
fi

is_static_addr() {
  case " $STATIC_ADDRS " in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
  esac
}

case "$1" in
  deconfig)
    if [ -n "$OLD_ADDR" ] && ! is_static_addr "$OLD_ADDR"; then
      "$IP_BIN" addr del "$OLD_ADDR" dev "$interface" 2>/dev/null || true
    fi
    if [ -n "$OLD_GW" ]; then
      "$IP_BIN" route del default via "$OLD_GW" dev "$interface" proto 16 2>/dev/null || \
      "$IP_BIN" route del default via "$OLD_GW" dev "$interface" metric 1 2>/dev/null || true
    fi
    "$IP_BIN" link set "$interface" up 2>/dev/null || true
    printf 'status=searching\naddress=\ngateway=\n' > "$STATE"
    ;;
  bound|renew)
    MASK="${mask:-${subnet:-24}}"
    NEW_ADDR="${ip}/${MASK}"
    "$IP_BIN" link set "$interface" up 2>/dev/null || true
    if [ -n "$OLD_ADDR" ] && [ "$OLD_ADDR" != "$NEW_ADDR" ] && ! is_static_addr "$OLD_ADDR"; then
      "$IP_BIN" addr del "$OLD_ADDR" dev "$interface" 2>/dev/null || true
    fi
    "$IP_BIN" addr replace "$NEW_ADDR" dev "$interface" 2>/dev/null || true
    GW=""
    if [ -n "$router" ]; then
      GW="$(echo "$router" | awk '{print $1}')"
      if [ "$ADD_DEFAULT_ROUTE" = "yes" ]; then
        if [ -n "$OLD_GW" ] && [ "$OLD_GW" != "$GW" ]; then
          "$IP_BIN" route del default via "$OLD_GW" dev "$interface" proto 16 2>/dev/null || true
        fi
        "$IP_BIN" route replace default via "$GW" dev "$interface" proto 16 metric 1 2>/dev/null || \
        "$IP_BIN" route replace default via "$GW" dev "$interface" proto 16 metric 1 onlink 2>/dev/null || true
      fi
    fi
    if [ "$USE_PEER_DNS" = "yes" ] && [ -n "$dns" ]; then
      : > /etc/resolv.conf
      for d in $dns; do
        echo "nameserver $d" >> /etc/resolv.conf
      done
    fi
    printf 'status=bound\naddress=%s\ngateway=%s\n' "$NEW_ADDR" "$GW" > "$STATE"
    ;;
esac
exit 0
"#;
        let _ = fs::write(fallback, script);
        let _ = std::process::Command::new("chmod")
            .args(["+x", fallback])
            .status();
        fallback.to_string()
    }

    fn current_ipv4_addrs_on_iface(iface: &str) -> Vec<String> {
        let Ok(out) = std::process::Command::new("ip")
            .args(["-4", "-o", "addr", "show", "dev", iface])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let mut it = line.split_whitespace();
                while let Some(tok) = it.next() {
                    if tok == "inet" {
                        return it.next().map(String::from);
                    }
                }
                None
            })
            .collect()
    }

    fn start_udhcpc(
        iface: &str,
        add_default_route: bool,
        use_peer_dns: bool,
    ) -> Result<(), String> {
        stop_udhcpc(iface);
        let _ = fs::create_dir_all("/run");
        // Record any static IPv4 addresses already present on this interface so the DHCP hook never removes them
        let static_addrs = current_ipv4_addrs_on_iface(iface).join(" ");
        let cfg = format!(
            "ADD_DEFAULT_ROUTE={}\nUSE_PEER_DNS={}\nSTATIC_ADDRS=\"{}\"\n",
            if add_default_route { "yes" } else { "no" },
            if use_peer_dns { "yes" } else { "no" },
            static_addrs
        );
        let _ = fs::write(dhcp_cfg_path(iface), cfg);
        let _ = fs::write(
            dhcp_state_path(iface),
            "status=searching\naddress=\ngateway=\n",
        );
        let hook = ensure_dhcp_hook_script();
        let pid_file = dhcp_pid_path(iface);
        match std::process::Command::new("udhcpc")
            .args([
                "-b", "-R", "-i", iface, "-p", &pid_file, "-s", &hook, "-T", "2", "-t", "3",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("failed to start udhcpc on '{iface}': {e}")),
        }
    }

    fn signal_udhcpc(iface: &str, sig: &str) -> bool {
        let Ok(pid_raw) = fs::read_to_string(dhcp_pid_path(iface)) else {
            return false;
        };
        let pid = pid_raw.trim();
        if pid.is_empty() {
            return false;
        }
        std::process::Command::new("kill")
            .args([sig, pid])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn stop_udhcpc(iface: &str) {
        if signal_udhcpc(iface, "-TERM") {
            // Wait briefly for udhcpc -R to finish its deconfig hook before cleanup/restart
            if let Ok(pid_raw) = fs::read_to_string(dhcp_pid_path(iface)) {
                let pid = pid_raw.trim();
                if !pid.is_empty() {
                    let proc_path = format!("/proc/{pid}");
                    for _ in 0..10 {
                        if !Path::new(&proc_path).exists() {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                }
            }
        }
        // Clean up only the DHCP-acquired address & DHCP route (preserving all static IPs)
        let static_addrs: Vec<String> = fs::read_to_string(dhcp_cfg_path(iface))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("STATIC_ADDRS="))
                    .map(|v| {
                        v.trim()
                            .trim_matches('"')
                            .split_whitespace()
                            .map(String::from)
                            .collect()
                    })
            })
            .unwrap_or_default();
        if let Ok(state_txt) = fs::read_to_string(dhcp_state_path(iface)) {
            let mut old_addr = String::new();
            let mut old_gw = String::new();
            for line in state_txt.lines() {
                if let Some(a) = line.strip_prefix("address=") {
                    old_addr = a.trim().to_string();
                } else if let Some(g) = line.strip_prefix("gateway=") {
                    old_gw = g.trim().to_string();
                }
            }
            if !old_addr.is_empty() && !static_addrs.iter().any(|s| s == &old_addr) {
                let _ = std::process::Command::new("ip")
                    .args(["addr", "del", &old_addr, "dev", iface])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            if !old_gw.is_empty() {
                let _ = std::process::Command::new("ip")
                    .args([
                        "route", "del", "default", "via", &old_gw, "dev", iface, "proto", "16",
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
        let _ = fs::remove_file(dhcp_pid_path(iface));
        let _ = fs::remove_file(dhcp_state_path(iface));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MockBackend, RouteRecord, SystemBackend};

    fn addr_rec(id: &str, address: &str, dynamic: bool) -> crate::IpAddressRecord {
        crate::IpAddressRecord {
            id: id.into(),
            address: address.into(),
            network: String::new(),
            interface: "ether1".into(),
            dynamic,
            disabled: false,
            comment: String::new(),
        }
    }

    #[test]
    fn restore_runs_no_dhcp_client_on_a_disabled_interface() {
        let mut snap = crate::SystemBackend::snapshot(&crate::MockBackend::new());
        snap.interfaces.clear();
        snap.dhcp_clients.clear();
        for (name, disabled) in [("ether1", false), ("ether2", true)] {
            snap.interfaces.push(crate::InterfaceRecord {
                name: name.into(),
                kind: "ether".into(),
                mtu: 1500,
                mac: String::new(),
                running: !disabled,
                disabled,
            });
            snap.dhcp_clients.push(crate::DhcpClientRecord {
                id: name.into(),
                interface: name.into(),
                add_default_route: true,
                use_peer_dns: true,
                disabled: false,
                status: String::new(),
                address: String::new(),
                gateway: String::new(),
                comment: String::new(),
            });
        }
        let wanted = dhcp_clients_for_restore(&snap);
        let (_, start) = dhcp_restore_plan(&[], &wanted, |_| false);
        let started: Vec<&str> = start.iter().map(|c| c.interface.as_str()).collect();
        assert_eq!(started, ["ether1"]);
    }

    #[test]
    fn restore_keeps_running_dhcp_clients_that_do_not_change() {
        let client = |iface: &str, add_default_route| crate::DhcpClientRecord {
            id: iface.into(),
            interface: iface.into(),
            add_default_route,
            use_peer_dns: true,
            disabled: false,
            status: String::new(),
            address: String::new(),
            gateway: String::new(),
            comment: String::new(),
        };
        let old = [client("ether1", true), client("ether2", true)];
        let (stop, start) = dhcp_restore_plan(&old, &old, |_| true);
        assert!(stop.is_empty() && start.is_empty(), "lease released");

        // A changed, removed, or no longer running client is still handled.
        let new = [client("ether1", false)];
        let (stop, start) = dhcp_restore_plan(&old, &new, |_| true);
        assert_eq!(stop, ["ether1", "ether2"]);
        assert_eq!(start, [&new[0]]);
        let (stop, start) = dhcp_restore_plan(&old, &old, |iface| iface != "ether2");
        assert!(stop.is_empty());
        assert_eq!(start, [&old[1]]);
    }

    #[test]
    fn merged_ipv4_records_have_unique_ids() {
        // A saved record that kept a `*D1` id (persisted dynamic address) and a new
        // kernel-only address must not both end up as `*D1`.
        let shadow = vec![
            addr_rec("*D1", "198.51.100.10/32", true),
            addr_rec("*D1", "203.0.113.0/24", false),
        ];
        let kernel = vec![
            ("ether1".to_string(), "198.51.100.10/32".to_string(), None),
            ("ether1".to_string(), "203.0.113.0/24".to_string(), None),
            ("ether1".to_string(), "192.0.2.1/32".to_string(), None),
        ];
        let merged = merge_ipv4_records(&shadow, kernel);
        assert_eq!(merged.len(), 3);
        let ids: std::collections::BTreeSet<_> = merged.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), 3, "ids must be unique: {merged:?}");
        assert_eq!(merged[0].id, "*D1", "first saved id is preserved");
    }

    fn route_rec(id: &str, dst: &str, distance: u8, disabled: bool) -> RouteRecord {
        RouteRecord {
            id: id.into(),
            dst_address: dst.into(),
            gateway: "1.1.1.1".into(),
            interface: String::new(),
            distance,
            blackhole: false,
            dynamic: false,
            protocol: String::new(),
            disabled,
            comment: String::new(),
            scope: crate::default_route_scope(),
            target_scope: crate::default_route_target_scope(),
            check_gateway: String::new(),
            active: true,
        }
    }

    #[test]
    fn only_large_route_tables_are_reused_and_briefly() {
        use std::time::Duration;
        assert_eq!(route_cache_ttl(Duration::from_millis(3)), None);
        assert_eq!(
            route_cache_ttl(Duration::from_millis(100)),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            route_cache_ttl(Duration::from_secs(4)),
            Some(Duration::from_secs(5))
        );
    }

    #[test]
    fn kernel_route_ids_survive_changes_of_other_routes() {
        let kernel: Vec<_> = (0..200)
            .map(|i| route_rec("", &format!("203.0.113.{i}/32"), 32, false))
            .collect();
        let saved = vec![route_rec("*1", "203.0.113.5/32", 1, false)];
        let before = merge_ipv4_routes(saved.clone(), kernel.clone());
        // The configured route wins over its kernel copy and keeps its id.
        assert_eq!(before.len(), 200);
        assert_eq!(before[0].id, "*1");
        let ids: std::collections::BTreeSet<_> = before.iter().map(|r| r.id.clone()).collect();
        assert_eq!(ids.len(), before.len());

        // Withdrawing the first kernel route leaves the id of every other route alone.
        let after = merge_ipv4_routes(saved, kernel[1..].to_vec());
        assert_eq!(after.len(), 199);
        for r in &after {
            let old = before.iter().find(|b| b.dst_address == r.dst_address);
            assert_eq!(old.map(|b| &b.id), Some(&r.id));
        }
    }

    #[test]
    fn route_collision_guard_covers_add_and_set_the_same_way() {
        // Exact (dst, distance, gateway) duplicates collide; the same
        // dst+distance with a different gateway is an ECMP leg.
        let routes = vec![
            route_rec("*1", "10.0.0.0/24", 1, false),
            route_rec("*2", "10.0.0.0/24", 2, false),
            route_rec("*3", "10.0.0.0/24", 3, true), // disabled: never collides
        ];
        assert!(route_collides(&routes, None, "10.0.0.0/24", 1, "1.1.1.1"));
        assert!(!route_collides(&routes, None, "10.0.0.0/24", 1, "2.2.2.2")); // ECMP leg
        assert!(!route_collides(&routes, None, "10.0.0.0/24", 4, "1.1.1.1"));
        assert!(route_collides(
            &routes,
            Some("*2"),
            "10.0.0.0/24",
            1,
            "1.1.1.1"
        ));
        assert!(!route_collides(
            &routes,
            Some("*1"),
            "10.0.0.0/24",
            1,
            "1.1.1.1"
        ));
        assert!(!route_collides(&routes, None, "10.0.0.0/24", 3, "1.1.1.1"));
    }

    #[test]
    fn recursive_ecmp_plan_resolves_through_check_routes() {
        // Field pattern: /32 check routes scope=10, two recursive defaults
        // scope=30 target-scope=11 check-gateway=ping.
        let mut check1 = route_rec("*1", "8.8.8.8/32", 1, false);
        check1.gateway = "10.0.0.1".into();
        check1.scope = 10;
        check1.target_scope = 10;
        let mut check2 = route_rec("*2", "1.1.1.1/32", 1, false);
        check2.gateway = "10.0.1.1".into();
        check2.scope = 10;
        check2.target_scope = 10;
        let mut def1 = route_rec("*3", "0.0.0.0/0", 1, false);
        def1.gateway = "8.8.8.8".into();
        def1.scope = 30;
        def1.target_scope = 11;
        def1.check_gateway = "ping".into();
        let mut def2 = route_rec("*4", "0.0.0.0/0", 1, false);
        def2.gateway = "1.1.1.1".into();
        def2.scope = 30;
        def2.target_scope = 11;
        def2.check_gateway = "ping".into();
        let mut a1 = addr_rec("*A1", "10.0.0.2/24", false);
        a1.interface = "ether1".into();
        let mut a2 = addr_rec("*A2", "10.0.1.2/24", false);
        a2.interface = "ether3".into();
        let addresses = vec![a1, a2];
        let routes = vec![check1, check2, def1.clone(), def2.clone()];

        let plan = plan_kernel_routes(&routes, &addresses);
        let default = plan
            .iter()
            .find(|g| g.dst_address == "0.0.0.0/0")
            .expect("default group planned");
        assert_eq!(default.hops.len(), 2, "both ECMP legs resolve: {plan:?}");
        assert!(default.hops.iter().any(|h| h.interface == "ether1"));
        assert!(default.hops.iter().any(|h| h.interface == "ether3"));

        // check-gateway down on one leg: only the healthy leg installs.
        let mut down = routes.clone();
        down[2].active = false;
        let plan = plan_kernel_routes(&down, &addresses);
        let default = plan.iter().find(|g| g.dst_address == "0.0.0.0/0").unwrap();
        assert_eq!(default.hops.len(), 1);
        assert_eq!(default.hops[0].interface, "ether3");

        // target-scope too small to use the scope-10 check routes: the
        // recursive gateway does not resolve and no default installs.
        let mut narrow = routes;
        narrow[2].target_scope = 9;
        narrow[3].target_scope = 9;
        let plan = plan_kernel_routes(&narrow, &addresses);
        assert!(
            plan.iter().all(|g| g.dst_address != "0.0.0.0/0"),
            "unresolved recursive default must stay inactive: {plan:?}"
        );
    }

    #[test]
    fn route_protocols_are_classified_like_routeros() {
        // Routes installed by OpenROS (boot/static) are static; daemon/kernel routes are dynamic.
        assert_eq!(classify_route_protocol(3), ("static", false));
        assert_eq!(classify_route_protocol(4), ("static", false));
        assert_eq!(classify_route_protocol(2), ("connect", true));
        assert_eq!(classify_route_protocol(16), ("dhcp", true));
        // BIRD (12) only runs BGP in OpenROS, and 186 is the registered BGP protocol number.
        assert_eq!(classify_route_protocol(12), ("bgp", true));
        assert_eq!(classify_route_protocol(186), ("bgp", true));
        assert_eq!(classify_route_protocol(188), ("ospf", true));
        assert_eq!(classify_route_protocol(200), ("dynamic", true));
    }

    #[test]
    fn merged_ipv4_records_keep_p2p_32_with_peer() {
        let shadow = vec![];
        let kernel = vec![(
            "ether1".to_string(),
            "198.51.100.10/32".to_string(),
            Some("198.51.100.1".to_string()),
        )];
        let merged = merge_ipv4_records(&shadow, kernel);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].network, "198.51.100.1");
        assert!(merged[0].dynamic);
    }

    #[test]
    fn merged_ipv4_records_fill_empty_ids_and_skip_absent_enabled() {
        let mut gone = addr_rec("*5", "10.0.0.1/24", false);
        gone.network = String::new();
        let shadow = vec![addr_rec("", "10.1.0.1/24", false), gone];
        let kernel = vec![("ether1".to_string(), "10.1.0.1/24".to_string(), None)];
        let merged = merge_ipv4_records(&shadow, kernel);
        assert_eq!(
            merged.len(),
            1,
            "enabled record missing from kernel is hidden"
        );
        assert!(!merged[0].id.is_empty());
        assert_eq!(merged[0].network, "10.1.0.0");
    }

    #[test]
    fn parses_proc_meminfo_and_uptime() {
        let meminfo =
            "MemTotal:        131072 kB\nMemFree:          40000 kB\nMemAvailable:     98304 kB\n";
        assert_eq!(parse_proc_meminfo(meminfo), (98304, 131072));
        assert_eq!(parse_proc_uptime("1234.56 2400.12\n"), 1234);
    }

    #[test]
    fn deterministic_port_naming_sorts_by_bus_path() {
        let raw = vec![
            ("ens4".into(), "0000:00:04.0".into(), 3),
            ("ens3".into(), "0000:00:03.0".into(), 2),
        ];
        let mapped = deterministic_port_names(&raw);
        assert_eq!(
            mapped,
            vec![
                ("ens3".into(), "ether1".into()),
                ("ens4".into(), "ether2".into()),
            ]
        );
    }

    #[test]
    fn renders_dnsmasq_config_from_state() {
        let mut backend = MockBackend::new();
        backend
            .add_pool(
                "lan-pool".into(),
                "192.168.88.100-192.168.88.199".into(),
                String::new(),
                String::new(),
            )
            .unwrap();
        backend
            .add_dhcp_network(
                "192.168.88.0/24".into(),
                "192.168.88.1".into(),
                "192.168.88.1".into(),
                "lan.local".into(),
                String::new(),
            )
            .unwrap();
        backend
            .add_dhcp_server(
                "lan".into(),
                "ether2".into(),
                "lan-pool".into(),
                "10m".into(),
                String::new(),
            )
            .unwrap();
        backend
            .add_dhcp_lease(
                "192.168.88.55".into(),
                "02:00:00:00:00:55".into(),
                "lan".into(),
                String::new(),
            )
            .unwrap();
        backend
            .set_dns_settings(crate::DnsSettings {
                servers: vec!["1.1.1.1".into()],
                allow_remote_requests: true,
            })
            .unwrap();
        backend
            .add_dns_static(
                "router.lan".into(),
                "192.168.88.1".into(),
                "A".into(),
                String::new(),
            )
            .unwrap();

        let conf = render_dnsmasq_config(&backend.snapshot());
        assert!(conf.contains("server=1.1.1.1"));
        assert!(conf.contains("host-record=router.lan,192.168.88.1"));
        assert!(conf.contains("interface=ether2"));
        assert!(conf.contains("dhcp-range=set:srv_lan,192.168.88.100,192.168.88.199,10m"));
        assert!(conf.contains("dhcp-option=option:router,192.168.88.1"));
        assert!(conf.contains("dhcp-option=option:dns-server,192.168.88.1"));
        assert!(conf.contains("dhcp-host=02:00:00:00:00:55,192.168.88.55"));
    }

    #[test]
    fn gateway_interface_scope_is_parsed_for_ipv4_and_ipv6() {
        // RouterOS scope syntax: gateway=<address>%<interface>, plus a bare
        // interface name as gateway.
        assert_eq!(
            parse_ipv6_gateway("fe80::1%ether1").unwrap(),
            (Some("fe80::1".parse().unwrap()), Some("ether1"))
        );
        assert_eq!(
            parse_ipv6_gateway("2001:db8::1").unwrap(),
            (Some("2001:db8::1".parse().unwrap()), None)
        );
        assert_eq!(
            parse_ipv6_gateway("ether1").unwrap(),
            (None, Some("ether1"))
        );
        // A link-local gateway is ambiguous without its interface.
        assert!(parse_ipv6_gateway("fe80::1").is_err());
        assert!(parse_ipv6_gateway("fe80::1%").is_err());
        assert!(parse_ipv6_gateway("fe80::1%ether1%ether2").is_err());
        assert!(parse_ipv6_gateway("not-an-address%ether1").is_err());

        assert_eq!(
            parse_ipv4_gateway("192.0.2.1%ether1").unwrap(),
            (Some("192.0.2.1".parse().unwrap()), Some("ether1"))
        );
        assert_eq!(
            parse_ipv4_gateway("192.0.2.1").unwrap(),
            (Some("192.0.2.1".parse().unwrap()), None)
        );
        assert_eq!(
            parse_ipv4_gateway("ether1").unwrap(),
            (None, Some("ether1"))
        );
        assert!(parse_ipv4_gateway("192.0.2.1%").is_err());
        assert!(parse_ipv4_gateway("999.0.2.1%ether1").is_err());
    }
}
