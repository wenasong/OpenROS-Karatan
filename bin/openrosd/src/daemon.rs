//! Unified OpenROS-Rust runtime daemon (`openrosd serve`) and Unix-socket CLI IPC client.
//!
//! Runs a single shared `Engine`, `AuthStore`, `WinboxCredentials`, `DnsResolver`, and
//! `DhcpServerState` across:
//! - Local CLI sessions via Unix socket IPC (`/run/openrosd.sock`)
//! - WinBox 3/4 (TCP 8291)
//! - WebFig & REST API (TCP 80)
//! - RouterOS Binary API (TCP 8728)
//! - MNDP neighbor discovery (UDP 5678)
//! - DNS caching forwarder (UDP 53)
//! - Native DHCPv4 server (UDP 67)

use std::collections::BTreeMap;
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openros_auth::AuthStore;
use openros_cli::CliSession;
use openros_daemons::dhcp_server::{
    DhcpRelayConfig, DhcpServerConfig, DhcpServerState, parse_lease_time_secs, parse_mac,
    prefix_to_mask,
};
use openros_daemons::dhcpv6::{Dhcpv6Pool, Dhcpv6ServerState};
use openros_daemons::dns_proxy::DnsResolver;
use openros_daemons::mndp::MndpAnnouncement;
use openros_engine::Engine;
use openros_proto_winbox::WinboxCredentials;
use openros_script::{ScriptVm, execute_cli_line};
use openros_sys::SystemBackend;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpListener;

#[cfg(unix)]
use std::os::unix::net::UnixStream as StdUnixStream;
#[cfg(unix)]
use tokio::net::UnixListener;

pub const DEFAULT_IPC_SOCKET: &str = "/run/openrosd.sock";

pub fn ipc_socket_path() -> PathBuf {
    env::var("OPENROS_IPC_SOCKET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_IPC_SOCKET))
}

#[derive(Debug, Serialize, Deserialize)]
struct IpcRequest {
    op: String,
    actor: String,
    #[serde(default)]
    line: String,
    #[serde(default)]
    peer_ip: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct IpcResponse {
    ok: bool,
    #[serde(default)]
    text: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    prompt: String,
    #[serde(default)]
    backend: String,
    #[serde(default)]
    safe_mode: bool,
    #[serde(default)]
    context: Vec<String>,
    #[serde(default)]
    interfaces: Vec<String>,
}

struct SharedRuntime {
    engine: Arc<Mutex<Engine<Box<dyn SystemBackend>>>>,
    auth: Arc<Mutex<AuthStore>>,
    winbox_creds: Arc<Mutex<WinboxCredentials>>,
    dns_resolver: Arc<Mutex<DnsResolver>>,
    dhcp_state: Arc<Mutex<DhcpServerState>>,
    dhcpv6_state: Arc<Mutex<Dhcpv6ServerState>>,
    snmp_state: Arc<Mutex<openros_daemons::snmp::SnmpState>>,
    traffic_flow_config: Arc<Mutex<openros_daemons::traffic_flow::TrafficFlowConfig>>,
    capsman_state: Arc<Mutex<openros_daemons::capsman::CapsmanState>>,
    romon_state: Arc<Mutex<openros_daemons::romon::RomonState>>,
    ntp_server_enabled: Arc<std::sync::atomic::AtomicBool>,
}

fn build_dhcp_relay_configs(snap: &openros_sys::StateSnapshot) -> Vec<DhcpRelayConfig> {
    let Some(rows) = snap.generic_tables.get("ip/dhcp-relay") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in rows {
        if r.get("disabled").map(String::as_str) == Some("yes") {
            continue;
        }
        let name = r.get("name").cloned().unwrap_or_else(|| "relay1".into());
        let interface = r.get("interface").cloned().unwrap_or_default();
        let dhcp_servers: Vec<Ipv4Addr> = r
            .get("dhcp-server")
            .map(|s| {
                s.split(',')
                    .filter_map(|p| p.trim().parse::<Ipv4Addr>().ok())
                    .filter(|ip| !ip.is_unspecified())
                    .collect()
            })
            .unwrap_or_default();
        if interface.is_empty() || dhcp_servers.is_empty() {
            continue;
        }
        // Resolve local-address from explicit setting or primary IPv4 address on the relay interface
        let mut local_address = r
            .get("local-address")
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
            .filter(|ip| !ip.is_unspecified())
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        if local_address.is_unspecified() {
            for a in &snap.addresses {
                if !a.disabled
                    && a.interface == interface
                    && let Some((IpAddr::V4(ip), _)) = openros_model::Value::parse_cidr(&a.address)
                {
                    local_address = ip;
                    break;
                }
            }
        }
        let remote_id = r
            .get("relay-info-remote-id")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                snap.interfaces
                    .iter()
                    .find(|i| i.name == interface)
                    .map(|i| i.mac.clone())
                    .unwrap_or_default()
            });
        let delay_threshold_secs = r
            .get("delay-threshold")
            .map(|s| parse_lease_time_secs_allow_zero(s))
            .unwrap_or(0);
        out.push(DhcpRelayConfig {
            name,
            interface,
            dhcp_servers,
            local_address,
            local_address_as_src: r.get("local-address-as-src-ip").map(String::as_str)
                == Some("yes"),
            delay_threshold_secs,
            add_relay_info: r.get("add-relay-info").map(String::as_str) == Some("yes"),
            relay_info_remote_id: remote_id,
            vrf: r
                .get("dhcp-server-vrf")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "main".into()),
        });
    }
    out
}

fn parse_lease_time_secs_allow_zero(raw: &str) -> u16 {
    let s = raw.trim();
    if s.is_empty() || s == "none" || s == "0" || s == "0s" || s == "00:00:00" {
        return 0;
    }
    if let Ok(n) = s.parse::<u16>() {
        return n;
    }
    if let Some(sec) = s.strip_suffix('s').and_then(|v| v.parse::<u16>().ok()) {
        return sec;
    }
    if let Some(m) = s.strip_suffix('m').and_then(|v| v.parse::<u16>().ok()) {
        return m.saturating_mul(60);
    }
    parse_lease_time_secs(s).min(u32::from(u16::MAX)) as u16
}

fn build_dhcp_configs(snap: &openros_sys::StateSnapshot) -> Vec<DhcpServerConfig> {
    let pools: BTreeMap<&str, &str> = snap
        .pools
        .iter()
        .map(|p| (p.name.as_str(), p.ranges.as_str()))
        .collect();

    let mut out = Vec::new();
    for srv in &snap.dhcp_servers {
        if srv.disabled {
            continue;
        }
        let mut ranges = Vec::new();
        if let Some(raw_ranges) = pools.get(srv.address_pool.as_str()) {
            for part in raw_ranges
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok((s, e)) = openros_sys::linux::parse_pool_range(part) {
                    ranges.push((s, e));
                }
            }
        }
        if ranges.is_empty() && srv.address_pool != "static-only" {
            continue;
        }

        // Determine interface IPv4 address & subnet mask
        let mut server_id: Option<Ipv4Addr> = None;
        let mut subnet_mask = Ipv4Addr::new(255, 255, 255, 0);
        for a in &snap.addresses {
            if !a.disabled
                && a.interface == srv.interface
                && let Some((IpAddr::V4(ip), pfx)) = openros_model::Value::parse_cidr(&a.address)
            {
                server_id = Some(ip);
                subnet_mask = prefix_to_mask(pfx);
                break;
            }
        }

        // Match DHCP network entry covering the pool's start IP
        let sample_ip = ranges[0].0;
        let mut router = server_id;
        let mut dns_servers: Vec<Ipv4Addr> = Vec::new();
        let mut domain = None;
        for net in &snap.dhcp_networks {
            if let Some((IpAddr::V4(net_ip), pfx)) = openros_model::Value::parse_cidr(&net.address)
            {
                let mask_u32 = u32::from(prefix_to_mask(pfx));
                if (u32::from(sample_ip) & mask_u32) == (u32::from(net_ip) & mask_u32) {
                    subnet_mask = prefix_to_mask(pfx);
                    if let Ok(gw) = net.gateway.parse::<Ipv4Addr>() {
                        router = Some(gw);
                        if server_id.is_none() {
                            server_id = Some(gw);
                        }
                    }
                    for d in net
                        .dns_server
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if let Ok(ip) = d.parse::<Ipv4Addr>() {
                            dns_servers.push(ip);
                        }
                    }
                    if !net.domain.is_empty() {
                        domain = Some(net.domain.clone());
                    }
                    break;
                }
            }
        }

        let sid = server_id.or(router).unwrap_or(ranges[0].0);
        if dns_servers.is_empty() {
            if snap.dns.allow_remote_requests {
                dns_servers.push(sid);
            } else {
                for s in &snap.dns.servers {
                    if let Ok(ip) = s.parse::<Ipv4Addr>() {
                        dns_servers.push(ip);
                    }
                }
            }
        }

        let mut static_leases = BTreeMap::new();
        for l in &snap.dhcp_leases {
            if !l.disabled
                && (l.server.is_empty() || l.server == srv.name)
                && let (Some(mac), Ok(ip)) = (parse_mac(&l.mac_address), l.address.parse())
            {
                static_leases.insert(mac, ip);
            }
        }

        // [G-06] Resolve custom DHCP options bound to this server (via option name or option set)
        let mut custom_options: Vec<(u8, Vec<u8>)> = Vec::new();
        let opt_binds = snap
            .generic_tables
            .get("ip/dhcp-server/option-bind")
            .cloned()
            .unwrap_or_default();
        let opt_defs = snap
            .generic_tables
            .get("ip/dhcp-server/option")
            .cloned()
            .unwrap_or_default();
        let opt_sets = snap
            .generic_tables
            .get("ip/dhcp-server/option/sets")
            .cloned()
            .unwrap_or_default();
        if let Some(bound) = opt_binds
            .iter()
            .find(|b| b.get("server").map(String::as_str) == Some(srv.name.as_str()))
            .and_then(|b| b.get("option"))
        {
            for tok in bound.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let mut names: Vec<&str> = vec![tok];
                if let Some(set_row) = opt_sets
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(tok))
                    && let Some(members) = set_row.get("options")
                {
                    names = members
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                for oname in names {
                    if let Some(def) = opt_defs
                        .iter()
                        .find(|r| r.get("name").map(String::as_str) == Some(oname))
                        && let Some(code) = def.get("code").and_then(|c| c.parse::<u8>().ok())
                        && let Some(raw_val) = def.get("value")
                        && let Some(bytes) =
                            openros_daemons::dhcp_server::parse_dhcp_option_value(raw_val)
                    {
                        custom_options.push((code, bytes));
                    }
                }
            }
        }

        out.push(DhcpServerConfig {
            name: srv.name.clone(),
            interface: srv.interface.clone(),
            server_id: sid,
            subnet_mask,
            router,
            dns_servers,
            domain,
            lease_secs: parse_lease_time_secs(&srv.lease_time),
            ranges,
            static_leases,
            custom_options,
        });
    }
    out
}

fn build_snmp_ifaces_and_ips(
    interfaces: &[openros_sys::InterfaceRecord],
    addresses: &[openros_sys::IpAddressRecord],
    aliases: &BTreeMap<String, String>,
) -> (
    Vec<openros_daemons::snmp::SnmpIfaceEntry>,
    Vec<openros_daemons::snmp::SnmpIpAddrEntry>,
) {
    let mut ifaces = Vec::with_capacity(interfaces.len());
    let mut name_to_idx: BTreeMap<String, u32> = BTreeMap::new();
    let mut used_indices: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for (i, iface) in interfaces.iter().enumerate() {
        let mut entry = openros_daemons::snmp::SnmpIfaceEntry {
            index: (i + 1) as u32,
            name: iface.name.clone(),
            alias: aliases.get(&iface.name).cloned().unwrap_or_default(),
            kind: iface.kind.clone(),
            mtu: iface.mtu,
            mac: openros_daemons::snmp::parse_mac_bytes(&iface.mac),
            admin_up: !iface.disabled,
            oper_up: iface.running && !iface.disabled,
            speed_mbps: 1000,
            ..Default::default()
        };
        openros_daemons::snmp::refresh_iface_from_sysfs(&mut entry);
        while !used_indices.insert(entry.index) {
            entry.index = entry.index.saturating_add(1);
        }
        name_to_idx.insert(entry.name.clone(), entry.index);
        ifaces.push(entry);
    }
    ifaces.sort_by_key(|e| e.index);

    let mut ip_addrs = Vec::new();
    let mut seen_ips: std::collections::BTreeSet<Ipv4Addr> = std::collections::BTreeSet::new();
    for a in addresses {
        if a.disabled {
            continue;
        }
        if let Some((IpAddr::V4(ip), pfx)) = openros_model::Value::parse_cidr(&a.address)
            && seen_ips.insert(ip)
        {
            let if_index = name_to_idx.get(&a.interface).copied().unwrap_or(1);
            ip_addrs.push(openros_daemons::snmp::SnmpIpAddrEntry {
                addr: ip,
                if_index,
                netmask: prefix_to_mask(pfx),
            });
        }
    }
    (ifaces, ip_addrs)
}

fn collect_iface_aliases(snap: &openros_sys::StateSnapshot) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    for br in &snap.bridges {
        if !br.comment.is_empty() {
            aliases.insert(br.name.clone(), br.comment.clone());
        }
    }
    for vl in &snap.vlans {
        if !vl.comment.is_empty() {
            aliases.insert(vl.name.clone(), vl.comment.clone());
        }
    }
    for tbl in [
        "interface/ethernet",
        "interface/wireguard",
        "interface/vxlan",
        "interface/bonding",
        "interface/gre",
        "interface/ipip",
        "interface/eoip",
        "interface/vrrp",
    ] {
        if let Some(rows) = snap.generic_tables.get(tbl) {
            for r in rows {
                if let (Some(n), Some(c)) = (r.get("name"), r.get("comment"))
                    && !c.is_empty()
                {
                    aliases.insert(n.clone(), c.clone());
                }
            }
        }
    }
    aliases
}

fn sync_runtime_services(rt: &SharedRuntime) {
    let (snap, users, groups, is_live) = {
        let eng = rt.engine.lock().expect("engine mutex poisoned");
        (
            eng.backend().snapshot(),
            eng.backend().list_generic("user"),
            eng.backend().list_generic("user/group"),
            eng.backend().backend_name() != "mock",
        )
    };

    // Switches forwarding on once a rejected ruleset has been repaired.
    if is_live {
        openros_engine::apply_forwarding(&snap);
    }

    // 1. Sync RBAC AuthStore (REST, ROSAPI, CLI)
    {
        let mut auth = rt.auth.lock().expect("auth mutex poisoned");
        auth.sync_from_tables(&groups, &users);
    }

    // 2. Sync WinBox EC-SRP5 credentials
    {
        let mut creds = rt.winbox_creds.lock().expect("creds mutex poisoned");
        creds.sync_from_users(&users);
    }

    // 2b. Sync SSH (/etc/passwd + per-user authorized_keys) for Dropbear on minimal OpenROS rootfs
    let ssh_key_rows = snap
        .generic_tables
        .get("user/ssh-keys")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    // The same rights that a download through WinBox asks for.
    let backup_readers: Vec<&str> = {
        let auth = rt.auth.lock().expect("auth mutex poisoned");
        users
            .iter()
            .filter_map(|u| u.get("name").map(String::as_str))
            .filter(|name| {
                auth.has_policy(name, openros_auth::Policy::Ftp)
                    && auth.has_policy(name, openros_auth::Policy::Sensitive)
            })
            .collect()
    };
    sync_ssh_passwd(&backup_readers, &users, ssh_key_rows);

    // 3. Sync live DNS caching proxy
    {
        let mut upstreams: Vec<SocketAddr> = snap
            .dns
            .servers
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .filter(|ip| !ip.is_loopback())
            .map(|ip| SocketAddr::new(ip, 53))
            .collect();
        // Also pick up any DHCP-supplied nameservers from /etc/resolv.conf when /ip/dns servers are empty
        if let Ok(rc) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in rc.lines() {
                if let Some(rest) = line.trim().strip_prefix("nameserver")
                    && let Ok(ip) = rest.trim().parse::<IpAddr>()
                    && !ip.is_loopback()
                {
                    let sa = SocketAddr::new(ip, 53);
                    if !upstreams.contains(&sa) {
                        upstreams.push(sa);
                    }
                }
            }
        }
        // Route local router DNS queries through our caching proxy (127.0.0.1:53) so /ip/dns/cache populates live
        if !upstreams.is_empty() {
            let mut resolv = String::from("nameserver 127.0.0.1\n");
            for u in &upstreams {
                resolv.push_str(&format!("nameserver {}\n", u.ip()));
            }
            let _ = std::fs::write("/etc/resolv.conf", resolv);
        }
        let static_records: Vec<(String, IpAddr)> = snap
            .dns_static
            .iter()
            .filter(|r| !r.disabled)
            .filter_map(|r| {
                r.address
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| (r.name.clone(), ip))
            })
            .collect();
        let mut dns = rt.dns_resolver.lock().expect("dns mutex poisoned");
        dns.reconfigure(snap.dns.allow_remote_requests, upstreams, static_records);
        // RouterOS DNS parity: FWD forward zones (/ip dns forwarders) and regexp= static entries.
        let forwarder_map: std::collections::BTreeMap<String, Vec<SocketAddr>> = snap
            .generic_tables
            .get("ip/dns/forwarders")
            .map(|rows| {
                rows.iter()
                    .filter_map(|r| {
                        let name = r.get("name")?.trim().to_ascii_lowercase();
                        let servers: Vec<SocketAddr> = r
                            .get("dns-servers")
                            .map(|s| {
                                s.split(',')
                                    .filter_map(|x| {
                                        x.trim()
                                            .parse::<IpAddr>()
                                            .ok()
                                            .map(|ip| SocketAddr::new(ip, 53))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        if name.is_empty() || servers.is_empty() {
                            None
                        } else {
                            Some((name, servers))
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut forward_zones = Vec::new();
        let mut regex_static = Vec::new();
        for r in snap.dns_static.iter().filter(|r| !r.disabled) {
            if r.record_type.eq_ignore_ascii_case("FWD") {
                if let Some(servers) = forwarder_map.get(&r.forward_to.trim().to_ascii_lowercase())
                {
                    forward_zones.push((r.name.clone(), r.match_subdomain, servers.clone()));
                }
            } else if !r.regexp.is_empty()
                && let Ok(ip) = r.address.parse::<std::net::Ipv4Addr>()
            {
                regex_static.push((r.regexp.clone(), ip));
            }
        }
        dns.set_forward_zones(forward_zones);
        dns.set_regex_static(regex_static);
        if Path::new("/run/openros-dns-flush").exists() {
            let _ = std::fs::remove_file("/run/openros-dns-flush");
            dns.flush_cache();
        }
        // Sync adlists from /ip/dns/adlist
        if let Some(ad_rows) = snap.generic_tables.get("ip/dns/adlist") {
            let mut entries = Vec::new();
            for r in ad_rows {
                if r.get("disabled").map(String::as_str) == Some("yes") {
                    continue;
                }
                let id = r.get(".id").cloned().unwrap_or_default();
                let source = r
                    .get("file")
                    .filter(|s| !s.is_empty())
                    .or_else(|| r.get("url").filter(|s| !s.is_empty()))
                    .cloned()
                    .unwrap_or_default();
                let mut domains = std::collections::BTreeSet::new();
                if let Some(fname) = r.get("file").filter(|s| !s.is_empty())
                    && let Ok(p) =
                        openros_engine::resolve_confined_file_path(Path::new("/rw/files"), fname)
                    && let Ok(text) = std::fs::read_to_string(&p)
                {
                    domains.extend(openros_daemons::dns_proxy::parse_adlist_text(&text));
                }
                // Check cached downloaded adlist file by sanitized ID
                let cache_path = format!("/run/openros-adlist-{}.txt", id.trim_start_matches('*'));
                if let Ok(text) = std::fs::read_to_string(&cache_path) {
                    domains.extend(openros_daemons::dns_proxy::parse_adlist_text(&text));
                }
                entries.push(openros_daemons::dns_proxy::AdlistEntry {
                    id,
                    source,
                    domains,
                    match_count: 0,
                });
            }
            dns.set_adlist_entries(entries);
        }
        dns.write_cache_tsv(Path::new("/run/openros-dns-cache.tsv"));
    }

    // 3a. Sync live RoMON L2 (EtherType 0x88BF) state
    {
        let romon_row = snap
            .generic_tables
            .get("tool/romon")
            .and_then(|v| v.first());
        let enabled = romon_row.and_then(|r| r.get("enabled")).map(String::as_str) == Some("yes");
        let configured_id = romon_row
            .and_then(|r| r.get("id"))
            .and_then(|s| openros_daemons::romon::parse_mac(s))
            .filter(|m| *m != [0u8; 6]);
        let secrets: Vec<String> = romon_row
            .and_then(|r| r.get("secrets"))
            .map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let ports: Vec<openros_daemons::romon::RomonPortConfig> = snap
            .generic_tables
            .get("tool/romon/port")
            .map(|rows| {
                rows.iter()
                    .map(|r| openros_daemons::romon::RomonPortConfig {
                        interface: r.get("interface").cloned().unwrap_or_else(|| "all".into()),
                        forbid: r.get("forbid").map(String::as_str) == Some("yes"),
                        cost: r
                            .get("cost")
                            .and_then(|c| c.parse::<u32>().ok())
                            .unwrap_or(100),
                        secrets: r
                            .get("secrets")
                            .map(|s| {
                                s.split(',')
                                    .map(|p| p.trim().to_string())
                                    .filter(|p| !p.is_empty())
                                    .collect()
                            })
                            .unwrap_or_default(),
                        disabled: r.get("disabled").map(String::as_str) == Some("yes"),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut rs = rt.romon_state.lock().expect("romon_state mutex poisoned");
        rs.enabled = enabled;
        rs.configured_id = configured_id;
        if rs.current_id == [0u8; 6] {
            rs.current_id = openros_daemons::romon::detect_default_romon_id();
        }
        rs.identity = snap.identity.clone();
        rs.secrets = secrets;
        rs.ports = ports;
    }

    // 3b. Sync live SNMPv2c Agent state
    {
        let snmp_row = snap.generic_tables.get("snmp").and_then(|v| v.first());
        let enabled = snmp_row.and_then(|r| r.get("enabled")).map(String::as_str) == Some("yes");
        let contact = snmp_row
            .and_then(|r| r.get("contact"))
            .cloned()
            .unwrap_or_default();
        let location = snmp_row
            .and_then(|r| r.get("location"))
            .cloned()
            .unwrap_or_default();
        let sys_note = snap
            .generic_tables
            .get("system/note")
            .and_then(|v| v.first())
            .and_then(|r| r.get("note"))
            .cloned()
            .unwrap_or_default();
        let comm_rows = snap.generic_tables.get("snmp/community");
        let mut communities: Vec<String> = Vec::new();
        let mut community_addresses: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(rows) = comm_rows
            && !rows.is_empty()
        {
            for r in rows {
                if r.get("disabled").map(String::as_str) == Some("yes") {
                    continue;
                }
                if let Some(name) = r.get("name").filter(|s| !s.is_empty()) {
                    communities.push(name.clone());
                    let cidrs: Vec<String> = r
                        .get("addresses")
                        .map(|s| {
                            s.split(',')
                                .map(str::trim)
                                .filter(|c| !c.is_empty() && *c != "0.0.0.0/0" && *c != "::/0")
                                .map(String::from)
                                .collect()
                        })
                        .unwrap_or_default();
                    if !cidrs.is_empty() {
                        community_addresses.insert(name.clone(), cidrs);
                    }
                }
            }
        } else {
            // [G-18] Only fall back to "public" when no communities are configured at all;
            // disabling all configured communities must leave `communities` empty.
            communities.push("public".into());
        }
        let aliases = collect_iface_aliases(&snap);
        let (ifaces, ip_addrs) =
            build_snmp_ifaces_and_ips(&snap.interfaces, &snap.addresses, &aliases);
        let (disk_total_kib, disk_used_kib) = openros_sys::df_kib("/rw")
            .filter(|(t, _, _)| *t > 0)
            .or_else(|| openros_sys::df_kib("/").filter(|(t, _, _)| *t > 0))
            .map(|(t, a, _)| (t, t.saturating_sub(a)))
            .unwrap_or((128 * 1024, 32 * 1024));

        let mut st = rt.snmp_state.lock().expect("snmp mutex poisoned");
        st.enabled = enabled;
        st.live_linux_metrics = true;
        st.communities = communities;
        st.community_addresses = community_addresses;
        st.sys_name = snap.identity.clone();
        st.sys_contact = contact;
        st.sys_location = location;
        st.sys_note = sys_note;
        st.disk_total_kib = disk_total_kib;
        st.disk_used_kib = disk_used_kib;
        st.ifaces = ifaces;
        st.ip_addrs = ip_addrs;
        let mut boot_cpu = openros_daemons::snmp::CpuSampleTracker::default();
        openros_daemons::snmp::refresh_linux_fast_metrics(&mut st, &mut boot_cpu);
    }

    // 3c. Sync live NTP Server flag
    {
        let ntp_srv_on = snap
            .generic_tables
            .get("system/ntp/server")
            .and_then(|v| v.first())
            .and_then(|r| r.get("enabled"))
            .map(String::as_str)
            == Some("yes");
        rt.ntp_server_enabled
            .store(ntp_srv_on, std::sync::atomic::Ordering::Relaxed);
    }

    // 3c2. Sync live Traffic Flow (NetFlow v5 / v9 / IPFIX) exporter config & targets
    {
        let tf_row = snap
            .generic_tables
            .get("ip/traffic-flow")
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default();
        let enabled = tf_row.get("enabled").map(String::as_str) == Some("yes");
        let interfaces: Vec<String> = tf_row
            .get("interfaces")
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["all".into()]);
        let cache_entries = tf_row
            .get("cache-entries")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(65536);
        let active_timeout_secs = tf_row
            .get("active-flow-timeout")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(1800);
        let inactive_timeout_secs = tf_row
            .get("inactive-flow-timeout")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(15);

        let targets: Vec<openros_daemons::traffic_flow::TrafficFlowTarget> = snap
            .generic_tables
            .get("ip/traffic-flow/target")
            .map(|rows| {
                rows.iter()
                    .filter_map(|r| {
                        let dst: IpAddr = r.get("dst-address")?.parse().ok()?;
                        let src = r.get("src-address").and_then(|s| s.parse::<IpAddr>().ok());
                        let port = r
                            .get("port")
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(2055);
                        // [G-21] Map `version=ipfix` to NetFlow v10 and skip unrecognized versions
                        let version = match r.get("version").map(|s| s.trim().to_ascii_lowercase())
                        {
                            None => 9,
                            Some(v) if v == "ipfix" || v == "10" || v == "v10" => 10,
                            Some(v) if v == "9" || v == "v9" => 9,
                            Some(v) if v == "5" || v == "v5" => 5,
                            Some(_) => return None,
                        };
                        let template_refresh = r
                            .get("v9-template-refresh")
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(20);
                        let template_timeout = r
                            .get("v9-template-timeout")
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(1800);
                        let disabled = r.get("disabled").map(String::as_str) == Some("yes");
                        Some(openros_daemons::traffic_flow::TrafficFlowTarget {
                            src_address: src,
                            dst_address: dst,
                            port,
                            version,
                            template_refresh,
                            template_timeout,
                            disabled,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut iface_subnets = Vec::new();
        for addr in &snap.addresses {
            if addr.disabled {
                continue;
            }
            if let Some((IpAddr::V4(ip), pfx)) = openros_model::Value::parse_cidr(&addr.address)
                && let Some(pos) = snap
                    .interfaces
                    .iter()
                    .position(|i| i.name == addr.interface)
            {
                let mask_u32 = u32::from(prefix_to_mask(pfx));
                iface_subnets.push((u32::from(ip) & mask_u32, mask_u32, (pos + 1) as u16));
            }
        }

        let mut cfg = rt
            .traffic_flow_config
            .lock()
            .expect("traffic_flow mutex poisoned");
        *cfg = openros_daemons::traffic_flow::TrafficFlowConfig {
            enabled,
            interfaces,
            cache_entries,
            active_timeout_secs,
            inactive_timeout_secs,
            targets,
            iface_subnets,
        };
    }

    // 3d. Sync /user/ssh-keys -> /root/.ssh/authorized_keys
    if let Some(keys) = snap.generic_tables.get("user/ssh-keys")
        && !keys.is_empty()
    {
        let lines: Vec<String> = keys
            .iter()
            .filter_map(|r| r.get("key").cloned())
            .filter(|k| !k.trim().is_empty())
            .collect();
        if !lines.is_empty() {
            let _ = std::fs::create_dir_all("/root/.ssh");
            let _ = std::fs::write(
                "/root/.ssh/authorized_keys",
                format!("{}\n", lines.join("\n")),
            );
        }
    }

    // 4. Sync live native DHCPv4 server & DHCPv4 relay
    {
        let configs = build_dhcp_configs(&snap);
        let relays = build_dhcp_relay_configs(&snap);
        let mut dhcp = rt.dhcp_state.lock().expect("dhcp mutex poisoned");
        dhcp.reconfigure(configs);
        dhcp.reconfigure_relays(relays);
        if Path::new("/run/openros-dhcp-relay-reset").exists() {
            let _ = std::fs::remove_file("/run/openros-dhcp-relay-reset");
            dhcp.reset_relay_counters(None);
        }
        if Path::new("/run").is_dir() {
            dhcp.write_relay_counters_tsv(Path::new("/run/openros-dhcp-relay-counters.tsv"));
        }
    }

    // 4b. Sync live CAPsMAN Controller (UDP 5246/5247)
    {
        let mgr_row = snap
            .generic_tables
            .get("caps-man/manager")
            .and_then(|v| v.first());
        let wave2_row = snap
            .generic_tables
            .get("interface/wifi/capsman")
            .and_then(|v| v.first());
        let enabled = mgr_row.and_then(|r| r.get("enabled")).map(String::as_str) == Some("yes")
            || wave2_row.and_then(|r| r.get("enabled")).map(String::as_str) == Some("yes");
        let control_ip = snap
            .addresses
            .iter()
            .filter(|a| !a.disabled)
            .find_map(|a| match openros_model::Value::parse_cidr(&a.address) {
                Some((IpAddr::V4(ip), _)) if !ip.is_loopback() => Some(ip.to_string()),
                _ => None,
            })
            .unwrap_or_else(|| "0.0.0.0".into());
        let mut allowed_ifaces = Vec::new();
        let mut forbidden_ifaces = Vec::new();
        if let Some(rows) = snap.generic_tables.get("caps-man/manager/interface") {
            for r in rows {
                if r.get("disabled").map(String::as_str) == Some("yes") {
                    continue;
                }
                let iface = r.get("interface").cloned().unwrap_or_else(|| "all".into());
                if r.get("forbid").map(String::as_str) == Some("yes") {
                    forbidden_ifaces.push(iface);
                } else {
                    allowed_ifaces.push(iface);
                }
            }
        }
        let mut allowed_subnets = Vec::new();
        let mut forbidden_subnets = Vec::new();
        for a in snap.addresses.iter().filter(|a| !a.disabled) {
            if let Some((IpAddr::V4(ip), pfx)) = openros_model::Value::parse_cidr(&a.address) {
                if allowed_ifaces.iter().any(|i| i == &a.interface) {
                    allowed_subnets.push((ip, pfx));
                }
                if forbidden_ifaces.iter().any(|i| i == &a.interface) {
                    forbidden_subnets.push((ip, pfx));
                }
            }
        }
        let mut cs = rt.capsman_state.lock().expect("capsman mutex poisoned");
        cs.config = openros_daemons::capsman::CapsmanManagerConfig {
            enabled,
            identity: snap.identity.clone(),
            control_ip,
            require_peer_certificate: mgr_row
                .and_then(|r| r.get("require-peer-certificate"))
                .map(String::as_str)
                == Some("yes"),
            package_path: mgr_row
                .and_then(|r| r.get("package-path"))
                .cloned()
                .unwrap_or_default(),
            upgrade_policy: mgr_row
                .and_then(|r| r.get("upgrade-policy"))
                .cloned()
                .unwrap_or_else(|| "none".into()),
            allowed_interfaces: allowed_ifaces,
            forbidden_interfaces: forbidden_ifaces,
            allowed_subnets,
            forbidden_subnets,
        };
        if Path::new("/run").is_dir() {
            cs.write_state_json(Path::new(openros_daemons::capsman::CAPSMAN_STATE_PATH));
        }
    }

    // 5. Sync live native DHCPv6 server (RFC 8415, UDP 547)
    {
        let v6_pools = snap
            .generic_tables
            .get("ipv6/pool")
            .cloned()
            .unwrap_or_default();
        let v6_srvs = snap
            .generic_tables
            .get("ipv6/dhcp-server")
            .cloned()
            .unwrap_or_default();
        let mut v6_cfgs = Vec::new();
        for s in &v6_srvs {
            if s.get("disabled").map(String::as_str) == Some("yes") {
                continue;
            }
            let pool_name = s.get("address-pool").map(String::as_str).unwrap_or("");
            let pool = v6_pools
                .iter()
                .find(|p| p.get("name").map(String::as_str) == Some(pool_name));
            let Some(p) = pool else { continue };
            let Some(pfx_raw) = p.get("prefix") else {
                continue;
            };
            let Some((IpAddr::V6(net_ip), pfx_len)) = openros_model::Value::parse_cidr(pfx_raw)
            else {
                continue;
            };
            let del_len: u8 = p
                .get("prefix-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(64);
            let dns_v6: Vec<std::net::Ipv6Addr> = snap
                .dns
                .servers
                .iter()
                .filter_map(|d| d.parse::<std::net::Ipv6Addr>().ok())
                .collect();
            v6_cfgs.push(Dhcpv6Pool {
                name: s.get("name").cloned().unwrap_or_else(|| "dhcpv6".into()),
                prefix: net_ip,
                prefix_len: pfx_len,
                delegate_len: del_len,
                dns_servers: dns_v6,
            });
        }
        let mut dhcpv6 = rt.dhcpv6_state.lock().expect("dhcpv6 mutex poisoned");
        dhcpv6.enabled = !v6_cfgs.is_empty();
        dhcpv6.pools = v6_cfgs;
    }

    // 6. Reconcile Bridge STP/RSTP kernel sysfs & IPv6 ND sysctl settings
    for br in &snap.bridges {
        let stp_path = format!("/sys/class/net/{}/bridge/stp_state", br.name);
        if Path::new(&stp_path).exists() {
            let _ = std::fs::write(&stp_path, if br.disabled { "0\n" } else { "1\n" });
        }
    }
    if let Some(nd_rows) = snap.generic_tables.get("ipv6/nd") {
        for r in nd_rows {
            if r.get("disabled").map(String::as_str) == Some("yes") {
                continue;
            }
            if let Some(iface) = r.get("interface").filter(|s| !s.is_empty() && *s != "all") {
                let ra_path = format!("/proc/sys/net/ipv6/conf/{iface}/accept_ra");
                if Path::new(&ra_path).exists() {
                    let _ = std::fs::write(&ra_path, "2\n");
                }
            }
        }
    }
}

fn ssh_passwd_hash_for_user(u: &BTreeMap<String, String>) -> String {
    if let Some(sh) = u.get("ssh-hash") {
        if sh.is_empty() {
            return String::new();
        }
        if openros_auth::is_crypt_hash(sh) {
            return sh.clone();
        }
    }
    let pw = u.get("password").map(String::as_str).unwrap_or("");
    if pw.is_empty() || openros_auth::is_locked_password(pw) {
        // OR-01 / OR-15: Disable SSH password login while permitting SSH public-key auth.
        return "*".to_string();
    }
    if openros_auth::is_crypt_hash(pw) {
        return pw.to_string();
    }
    if openros_auth::is_stored_password_hash(pw) {
        // Never double-hash a PBKDF2/other non-crypt hash string into /etc/passwd;
        // lock SSH until `ssh-hash` is populated by WebFig login or `/user set`.
        return "!".to_string();
    }
    openros_auth::hash_linux_sha512_crypt(pw)
}

/// Bits per second for one traffic monitor over the 2s sampling tick,
/// measuring only the configured direction (`traffic=received` uses rx,
/// anything else tx, matching the RouterOS default of transmitted).
/// The baseline is keyed by monitor name and reset when the interface or
/// direction changes, so counters from different sources are never
/// compared against each other.
fn traffic_monitor_bps(
    prev_bytes: &mut BTreeMap<String, (String, String, u64)>,
    name: &str,
    iface: &str,
    traffic: Option<&str>,
    rx: u64,
    tx: u64,
) -> u64 {
    let direction = if traffic == Some("received") {
        "received"
    } else {
        "transmitted"
    };
    let total = if direction == "received" { rx } else { tx };
    let prev = match prev_bytes.insert(
        name.to_string(),
        (iface.to_string(), direction.to_string(), total),
    ) {
        Some((prev_iface, prev_direction, prev_total))
            if prev_iface == iface && prev_direction == direction =>
        {
            prev_total
        }
        _ => total,
    };
    total.saturating_sub(prev).saturating_mul(4) // bytes/2s -> bits/s
}

fn script_touches_user_mgmt(script: &str) -> bool {
    for raw_stmt in script.split([';', '\n']) {
        let normalized = raw_stmt.trim().trim_start_matches('/').replace('/', " ");
        let toks: Vec<String> = normalized
            .split_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] == "user" {
            let verb_idx = if toks.get(1).map(String::as_str) == Some("group") {
                2
            } else {
                1
            };
            if let Some(verb) = toks.get(verb_idx)
                && matches!(
                    verb.as_str(),
                    "add" | "set" | "remove" | "enable" | "disable" | "comment" | "unset"
                )
            {
                return true;
            }
        }
    }
    false
}

/// Highest SSH uid handed out since boot (cleared on reboot).
const SSH_UID_MARK: &str = "/run/openros-ssh.next-uid";

/// A stored user name becomes a home directory and a field of `/etc/passwd`.
fn ssh_account_name_ok(name: &str) -> bool {
    openros_engine::is_plain_name(name) && !name.contains(|c: char| c == ':' || c.is_control())
}

/// SSH uids for `names`. The IPC socket identifies a session by its uid, so an
/// account keeps the uid it already has in `passwd`, and a uid is never handed to
/// another account while sessions of its former owner may still be running.
fn assign_ssh_uids(passwd: &str, mark: u32, names: &[&str]) -> (BTreeMap<String, u32>, u32) {
    let current: BTreeMap<&str, u32> = passwd
        .lines()
        .filter(|line| line.ends_with(":/bin/openrosd-ssh-shell"))
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let uid = fields.nth(1)?.parse().ok()?;
            Some((name, uid))
        })
        .collect();
    let mut last = current.values().copied().fold(mark.max(1000), u32::max);
    let uids = names
        .iter()
        .map(|&name| {
            let uid = if name == "admin" {
                1000
            } else if let Some(&uid) = current.get(name).filter(|&&uid| uid > 1000) {
                uid
            } else {
                last = last.saturating_add(1);
                last
            };
            (name.to_string(), uid)
        })
        .collect();
    (uids, last)
}

/// Public keys an account accepts: its `/user ssh-keys` rows, cloud-init ones included.
fn ssh_user_keys(name: &str, rows: &[BTreeMap<String, String>]) -> Vec<String> {
    let field = |r: &BTreeMap<String, String>, f: &str| r.get(f).map(|s| s.trim().to_string());
    let mut keys: Vec<String> = Vec::new();
    for r in rows {
        let owner = field(r, "user").unwrap_or_default();
        if (owner.is_empty() || owner == name || (owner == "root" && name == "admin"))
            && let Some(k) = field(r, "key").filter(|k| !k.is_empty())
            && !keys.contains(&k)
        {
            keys.push(k);
        }
    }
    keys
}

/// Make `path` a directory that only `owner` can write, without following a link. Anything else
/// found there is replaced. The parent must not be writable by other accounts.
#[cfg(unix)]
fn take_ssh_dir(path: &Path, owner: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        let _ = std::fs::remove_file(path);
        std::fs::create_dir(path)?;
    }
    std::os::unix::fs::lchown(path, Some(owner), Some(owner))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
}

/// Write an account's `authorized_keys`, or remove the file when it has no key left. The file is
/// always a new one moved into place, so nothing that was there before is written through.
fn write_authorized_keys(path: &Path, keys: &[String]) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        let _ = std::fs::remove_dir_all(path);
    }
    if keys.is_empty() {
        let _ = std::fs::remove_file(path);
        return;
    }
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    let Ok(mut file) = options.open(&new) else {
        return;
    };
    let content = format!("{}\n", keys.join("\n"));
    if std::io::Write::write_all(&mut file, content.as_bytes()).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o644));
    }
    let _ = std::fs::rename(&new, path);
}

/// `group` file content with the accounts that may read backup files.
fn with_backup_group(group: &str, members: &[&str]) -> String {
    let mut lines: Vec<String> = group
        .lines()
        .filter(|line| !line.starts_with("openros-backup:"))
        .map(str::to_string)
        .collect();
    let gid = openros_backup::BACKUP_GID;
    lines.push(format!("openros-backup:x:{gid}:{}", members.join(",")));
    lines.push(String::new());
    lines.join("\n")
}

/// Put the backup group into the `group` file at `path` without losing other
/// groups: a file that cannot be read is left alone, and the new content replaces
/// the old one in a single rename.
fn update_group_file(path: &Path, members: &[&str]) -> std::io::Result<()> {
    // Command sessions and the watcher thread both get here.
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let group = std::fs::read_to_string(path)?;
    let next = with_backup_group(&group, members);
    if next == group {
        return Ok(());
    }
    let temporary = path.with_extension(format!("openros-{}", std::process::id()));
    let written = std::fs::write(&temporary, next).and_then(|()| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644))?;
        }
        std::fs::rename(&temporary, path)
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

fn sync_ssh_passwd(
    backup_readers: &[&str],
    user_rows: &[BTreeMap<String, String>],
    ssh_key_rows: &[BTreeMap<String, String>],
) {
    // Only rewrite /etc/passwd inside the OpenROS appliance rootfs (marker /bin/openrosd-ssh-shell)
    if !Path::new("/bin/openrosd-ssh-shell").exists() {
        return;
    }

    let admin_pw = user_rows
        .iter()
        .find(|u| u.get("name").map(String::as_str) == Some("admin"))
        .and_then(|u| u.get("password"))
        .map(String::as_str)
        .unwrap_or("");
    if let Err(e) = update_group_file(Path::new("/etc/group"), backup_readers) {
        eprintln!("warning: cannot update /etc/group: {e}");
    }

    // Hardened production posture: root is always locked & cannot log in via SSH
    let mut lines = vec!["root:x:0:0:root:/root:/sbin/nologin".to_string()];
    let mut shadow_lines = vec!["root:!:19700:0:99999:7:::".to_string()];

    // Once admin sets a non-empty password, disable Dropbear blank-password (-B) automatically
    let marker = Path::new("/rw/etc/openros/.admin-password-set");
    if !admin_pw.is_empty() && !marker.exists() && Path::new("/rw/etc/openros").is_dir() {
        let _ = std::fs::write(marker, "1\n");
        let _ = std::process::Command::new("killall")
            .arg("dropbear")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    let _ = std::fs::create_dir_all("/run/openros-ssh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ =
            std::fs::set_permissions("/run/openros-ssh", std::fs::Permissions::from_mode(0o755));
    }

    let names: Vec<&str> = user_rows
        .iter()
        .filter(|u| u.get("disabled").map(String::as_str) != Some("yes"))
        .filter_map(|u| u.get("name").map(String::as_str))
        .filter(|name| *name != "root" && !name.trim().is_empty() && ssh_account_name_ok(name))
        .collect();
    let mark = std::fs::read_to_string(SSH_UID_MARK)
        .ok()
        .and_then(|raw| raw.trim().parse().ok())
        .unwrap_or(1000);
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let (uids, last_uid) = assign_ssh_uids(&passwd, mark, &names);
    let _ = std::fs::write(SSH_UID_MARK, format!("{last_uid}\n"));
    let mut added_any = false;
    for u in user_rows {
        if u.get("disabled").map(String::as_str) == Some("yes") {
            continue;
        }
        let Some(name) = u.get("name") else {
            continue;
        };
        if name == "root" || name.trim().is_empty() || !ssh_account_name_ok(name) {
            continue;
        }
        added_any = true;
        // Assign non-zero UIDs (admin=1000, others=1001+) so Dropbear `-w` blocks root (UID 0)
        // while allowing all RouterOS users to log in via SSH (password or public key).
        let uid = uids[name.as_str()];

        let user_keys = ssh_user_keys(name, ssh_key_rows);

        let home_dir = format!("/run/openros-ssh/{name}");
        let ssh_dir = format!("{home_dir}/.ssh");
        // Root owns what it writes here, so the account cannot redirect those writes.
        #[cfg(unix)]
        if take_ssh_dir(Path::new(&home_dir), 0).is_ok()
            && take_ssh_dir(Path::new(&ssh_dir), 0).is_ok()
        {
            write_authorized_keys(Path::new(&format!("{ssh_dir}/authorized_keys")), &user_keys);
        }
        let h = ssh_passwd_hash_for_user(u);
        // OR-38: Store password hashes in /etc/shadow (0600), never in world-readable /etc/passwd.
        lines.push(format!(
            "{name}:x:{uid}:1000:OpenROS User:{home_dir}:/bin/openrosd-ssh-shell"
        ));
        shadow_lines.push(format!("{name}:{h}:19700:0:99999:7:::"));
    }

    if !added_any {
        lines.push(
            "admin:x:1000:1000:OpenROS Administrator:/run/openros-ssh/admin:/bin/openrosd-ssh-shell"
                .to_string(),
        );
        shadow_lines.push("admin:*:19700:0:99999:7:::".to_string());
    }
    lines.push(String::new());
    shadow_lines.push(String::new());
    let _ = std::fs::write("/etc/passwd", lines.join("\n"));
    #[cfg(unix)]
    {
        let _ = write_shadow_file(Path::new("/etc/shadow"), &shadow_lines.join("\n"));
    }
}

/// Write the shadow file holding every account's password hash so only its
/// owner can read it. `mode(0o600)` only applies when the file is created,
/// so an existing file left world-readable by an older version or an image
/// build is tightened through the open handle before it is truncated and
/// rewritten: the new hashes never sit in a file every local account (SSH
/// users have their own non-root UIDs, containers share the host) can read.
/// If tightening fails, nothing is written.
#[cfg(unix)]
fn write_shadow_file(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        // Truncation happens below, after the mode is tightened.
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.set_len(0)?;
    file.write_all(contents.as_bytes())
}

fn load_webfig_tls() -> Option<Arc<openros_proto_rosapi::ServerConfig>> {
    for (cert, key) in [
        ("/rw/etc/openros/webfig.crt", "/rw/etc/openros/webfig.key"),
        ("/etc/openros/webfig.crt", "/etc/openros/webfig.key"),
    ] {
        let cp = Path::new(cert);
        let kp = Path::new(key);
        if cp.exists() && kp.exists() {
            match openros_proto_rosapi::load_tls_config(cp, kp) {
                Ok(cfg) => return Some(cfg),
                Err(e) => eprintln!("warning: failed loading WebFig TLS {cert}: {e}"),
            }
        }
    }
    None
}

/// Returns `(enabled, port)` for a named `/ip service` entry.
fn service_config(
    engine: &Arc<Mutex<Engine<Box<dyn SystemBackend>>>>,
    name: &str,
    default_port: u16,
    default_enabled: bool,
) -> (bool, u16) {
    let guard = engine.lock().expect("engine mutex poisoned");
    match guard
        .backend()
        .list_generic("ip/service")
        .into_iter()
        .find(|r| r.get("name").map(String::as_str) == Some(name))
    {
        Some(r) => {
            let enabled = r.get("disabled").map(String::as_str) != Some("yes");
            let port = r
                .get("port")
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(default_port);
            (enabled, port)
        }
        None => (default_enabled, default_port),
    }
}

/// Reconcile Dropbear SSH daemon with `/ip service` (`ssh` `disabled` and `port`).
fn reconcile_ssh_daemon(engine: &Arc<Mutex<Engine<Box<dyn SystemBackend>>>>) {
    use std::sync::OnceLock;
    static LAST_SSH: OnceLock<Mutex<Option<(bool, u16)>>> = OnceLock::new();
    if !Path::new("/sbin/dropbear").exists() {
        return;
    }
    let desired = service_config(engine, "ssh", 22, true);
    let cell = LAST_SSH.get_or_init(|| Mutex::new(None));
    let mut prev = cell.lock().expect("ssh state mutex poisoned");
    if *prev == Some(desired) {
        return;
    }
    // Only manage Dropbear if we've already seen a prior state (change) or if ssh is disabled/non-22 at boot
    let is_initial_default = prev.is_none() && desired == (true, 22);
    *prev = Some(desired);
    if is_initial_default {
        return;
    }
    let _ = std::process::Command::new("killall")
        .arg("dropbear")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if desired.0 {
        let port_arg = desired.1.to_string();
        let _ = std::process::Command::new("/sbin/dropbear")
            .args([
                "-R",
                "-w",
                "-p",
                &port_arg,
                "-r",
                "/rw/etc/dropbear/dropbear_ed25519_host_key",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

struct ManagedListener {
    active_port: Option<u16>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl ManagedListener {
    fn new() -> Self {
        Self {
            active_port: None,
            handle: None,
        }
    }

    fn stop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
        self.active_port = None;
    }
}

fn reconcile_tcp_listeners(
    shared: &Arc<SharedRuntime>,
    webfig_tls: &Option<Arc<openros_proto_rosapi::ServerConfig>>,
    winbox: &mut ManagedListener,
    www: &mut ManagedListener,
    www_ssl: &mut ManagedListener,
    api: &mut ManagedListener,
    api_ssl: &mut ManagedListener,
) {
    // WinBox
    let (en, port) = service_config(&shared.engine, "winbox", 8291, true);
    if !en {
        winbox.stop();
    } else if winbox.active_port != Some(port) {
        winbox.stop();
        let eng = Arc::clone(&shared.engine);
        let auth = Arc::clone(&shared.auth);
        let creds = Arc::clone(&shared.winbox_creds);
        let addr = format!("0.0.0.0:{port}");
        winbox.handle = Some(tokio::spawn(async move {
            match TcpListener::bind(&addr).await {
                Ok(listener) => {
                    if let Err(e) =
                        openros_proto_winbox::serve_listener(listener, eng, auth, creds).await
                    {
                        eprintln!("openros-winbox stopped: {e}");
                    }
                }
                Err(e) => eprintln!("warning: failed to bind winbox on {addr}: {e}"),
            }
        }));
        winbox.active_port = Some(port);
    }

    // WebFig / REST HTTP
    let (en, port) = service_config(&shared.engine, "www", 80, true);
    if !en {
        www.stop();
    } else if www.active_port != Some(port) {
        www.stop();
        let eng = Arc::clone(&shared.engine);
        let auth = Arc::clone(&shared.auth);
        let addr = format!("0.0.0.0:{port}");
        www.handle = Some(tokio::spawn(async move {
            if let Err(e) = openros_proto_rest::serve_async(&addr, eng, auth, None).await {
                eprintln!("warning: failed to bind rest/webfig on {addr}: {e}");
            }
        }));
        www.active_port = Some(port);
    }

    // WebFig / REST HTTPS
    let (en, port) = service_config(&shared.engine, "www-ssl", 443, true);
    if !en || webfig_tls.is_none() {
        www_ssl.stop();
    } else if www_ssl.active_port != Some(port) {
        www_ssl.stop();
        if let Some(tls_cfg) = webfig_tls.clone() {
            let eng = Arc::clone(&shared.engine);
            let auth = Arc::clone(&shared.auth);
            let addr = format!("0.0.0.0:{port}");
            www_ssl.handle = Some(tokio::spawn(async move {
                if let Err(e) =
                    openros_proto_rest::serve_async(&addr, eng, auth, Some(tls_cfg)).await
                {
                    eprintln!("warning: failed to bind https/webfig on {addr}: {e}");
                }
            }));
            www_ssl.active_port = Some(port);
        }
    }

    // RouterOS Binary API (plain)
    let (en, port) = service_config(&shared.engine, "api", 8728, true);
    if !en {
        api.stop();
    } else if api.active_port != Some(port) {
        api.stop();
        let eng = Arc::clone(&shared.engine);
        let auth = Arc::clone(&shared.auth);
        let addr = format!("0.0.0.0:{port}");
        api.handle = Some(tokio::spawn(async move {
            if let Err(e) = openros_proto_rosapi::serve_async(&addr, eng, auth, None).await {
                eprintln!("warning: failed to bind rosapi on {addr}: {e}");
            }
        }));
        api.active_port = Some(port);
    }

    // RouterOS Binary API over TLS (api-ssl, port 8729)
    let (en, port) = service_config(&shared.engine, "api-ssl", 8729, false);
    if !en || webfig_tls.is_none() {
        api_ssl.stop();
    } else if api_ssl.active_port != Some(port) {
        api_ssl.stop();
        if let Some(tls_cfg) = webfig_tls.clone() {
            let eng = Arc::clone(&shared.engine);
            let auth = Arc::clone(&shared.auth);
            let addr = format!("0.0.0.0:{port}");
            api_ssl.handle = Some(tokio::spawn(async move {
                if let Err(e) =
                    openros_proto_rosapi::serve_async(&addr, eng, auth, Some(tls_cfg)).await
                {
                    eprintln!("warning: failed to bind rosapi-ssl on {addr}: {e}");
                }
            }));
            api_ssl.active_port = Some(port);
        }
    }

    reconcile_ssh_daemon(&shared.engine);
}

/// Run the unified OpenROS-Rust daemon hosting IPC, WinBox, WebFig/REST, ROSAPI, MNDP, DNS, DHCP.
pub fn run_unified_daemon(
    mut engine: Engine<Box<dyn SystemBackend>>,
    socket_path: &Path,
) -> Result<(), String> {
    // Protect the control-plane daemon from being killed first under memory pressure
    #[cfg(target_os = "linux")]
    let _ = std::fs::write("/proc/self/oom_score_adj", "-500\n");

    // Migrate any legacy plaintext passwords in `/user` to PBKDF2 + WinBox EC-SRP5 verifiers
    let migrated_users = engine.migrate_plaintext_user_passwords();
    if migrated_users > 0 {
        engine.record_log(
            "system,info",
            format!("migrated {migrated_users} legacy plaintext user password(s) to PBKDF2 + EC-SRP5 verifier"),
        );
    }

    // Before the VPN servers that use it are configured.
    engine.ensure_tls_certificate();

    engine.warn_unsafe_names();

    if let Some(notice) = openros_engine::cloud_init::take_cloud_key_notice() {
        engine.record_log("system,warning", notice);
    }

    // Apply firewall rules, IP/IPv6 sysctl settings, QoS, IPsec, and VPN/PPP services on daemon startup
    {
        let boot_snap = engine.backend().snapshot();
        match openros_firewall::apply_nftables_resilient(&boot_snap) {
            Ok((_, warnings)) => {
                for w in warnings {
                    eprintln!("warning: firewall: {w}");
                    engine.record_log("firewall,warning", w);
                }
            }
            Err(fw_err) => {
                eprintln!("error: firewall apply failed at boot: {fw_err}");
                engine.record_log(
                    "firewall,error",
                    format!("failed to apply firewall ruleset at boot: {fw_err}"),
                );
            }
        }
        if engine.backend().backend_name() != "mock" {
            openros_engine::apply_forwarding(&boot_snap);
        }
        if let Some(why) = openros_firewall::failure_status() {
            engine.record_log("firewall,error", why);
        }
        // [J-03] Re-apply saved /ip/settings and /ipv6/settings sysctls on boot
        openros_engine::apply_ip_and_ipv6_settings_from_snapshot(&boot_snap);
        // [D-06] Re-apply Simple Queue / Queue Tree via unified QoS compiler at boot
        let _ = openros_engine::apply_qos_from_snapshot(&boot_snap);
        for problem in openros_engine::vpn_render_problems(&boot_snap) {
            eprintln!("warning: {problem}");
            engine.record_log("ppp,warning", problem);
        }
        let _ = openros_engine::apply_vpn_and_ppp_from_snapshot(&boot_snap);
        // [F-03] Apply IPsec swanctl.conf on boot (retry briefly if charon VICI socket is still coming up)
        if boot_snap
            .generic_tables
            .get("ip/ipsec/peer")
            .is_some_and(|v| !v.is_empty())
        {
            for _ in 0..10 {
                if std::path::Path::new("/var/run/charon.vici").exists()
                    || std::path::Path::new("/run/charon.vici").exists()
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
            let _ = openros_engine::apply_swanctl_from_snapshot(&boot_snap);
        }
        let _ = openros_engine::apply_policy_routing_from_tables(&boot_snap.generic_tables);
        openros_engine::sync_radvd_from_snapshot(&boot_snap);
    }

    // [M-04] Clear stale Hotspot active sessions on daemon boot so reboots require fresh login
    {
        let stale_ids: Vec<String> = engine
            .backend()
            .list_generic(openros_engine::hotspot::HS_ACTIVE)
            .into_iter()
            .filter_map(|r| r.get(".id").cloned())
            .collect();
        for sid in stale_ids {
            let _ = engine
                .backend_mut()
                .remove_generic(openros_engine::hotspot::HS_ACTIVE, &sid);
        }
    }

    let shared = Arc::new(SharedRuntime {
        engine: Arc::new(Mutex::new(engine)),
        auth: Arc::new(Mutex::new(AuthStore::with_admin_password(""))),
        winbox_creds: Arc::new(Mutex::new(WinboxCredentials::with_admin_password(""))),
        dns_resolver: Arc::new(Mutex::new(DnsResolver::default())),
        dhcp_state: Arc::new(Mutex::new({
            let mut st = DhcpServerState::default();
            // [G-03] Reload persisted DHCPv4 leases across daemon restarts
            st.load_leases(
                Path::new("/rw/etc/openros/dhcp-leases.tsv"),
                std::time::Instant::now(),
            );
            st
        })),
        dhcpv6_state: Arc::new(Mutex::new(Dhcpv6ServerState::with_default_duid())),
        snmp_state: Arc::new(Mutex::new(openros_daemons::snmp::SnmpState::default())),
        traffic_flow_config: Arc::new(Mutex::new(
            openros_daemons::traffic_flow::TrafficFlowConfig::default(),
        )),
        capsman_state: Arc::new(Mutex::new(openros_daemons::capsman::CapsmanState::default())),
        romon_state: Arc::new(Mutex::new(openros_daemons::romon::RomonState {
            current_id: openros_daemons::romon::detect_default_romon_id(),
            ..Default::default()
        })),
        ntp_server_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    });

    sync_runtime_services(&shared);

    // Backups left by an earlier release, then files that arrive by upload.
    let files_dir = shared
        .engine
        .lock()
        .expect("engine mutex poisoned")
        .files_dir()
        .to_path_buf();
    openros_backup::protect_backups(&files_dir);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(5));
            openros_backup::protect_backups(&files_dir);
        }
    });
    openros_daemons::romon::spawn_romon_listener(Arc::clone(&shared.romon_state));

    shared
        .engine
        .lock()
        .expect("engine mutex poisoned")
        .warn_open_plaintext_management();
    let webfig_tls = load_webfig_tls();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    rt.block_on(async move {
        // Once a minute, install what firewall host names resolve to by now. A task of its own:
        // a slow DNS server must not hold up the reconciler.
        {
            let shared_names = Arc::clone(&shared);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    let Ok(found) =
                        tokio::task::spawn_blocking(openros_firewall::names::retry).await
                    else {
                        continue;
                    };
                    if found.is_empty() {
                        continue;
                    }
                    let mut g = shared_names.engine.lock().expect("engine mutex poisoned");
                    let snap = g.backend().snapshot();
                    match openros_firewall::apply_nftables_resilient(&snap) {
                        Ok((_, warnings)) => {
                            for w in warnings {
                                g.record_log("firewall,warning", w);
                            }
                            g.record_log(
                                "firewall,info",
                                format!("firewall reloaded, now resolves: {}", found.join(", ")),
                            );
                        }
                        Err(e) => g.record_log(
                            "firewall,error",
                            format!("failed to reload firewall after a name resolved: {e}"),
                        ),
                    }
                }
            });
        }

        // 1. Background state & /ip service listener reconciler (WinBox, www, www-ssl, api, api-ssl, ssh)
        {
            let shared_rec = Arc::clone(&shared);
            let tls_rec = webfig_tls.clone();
            tokio::spawn(async move {
                let mut winbox_slot = ManagedListener::new();
                let mut www_slot = ManagedListener::new();
                let mut www_ssl_slot = ManagedListener::new();
                let mut api_slot = ManagedListener::new();
                let mut api_ssl_slot = ManagedListener::new();

                reconcile_tcp_listeners(
                    &shared_rec,
                    &tls_rec,
                    &mut winbox_slot,
                    &mut www_slot,
                    &mut www_ssl_slot,
                    &mut api_slot,
                    &mut api_ssl_slot,
                );

                let mut last_rev = {
                    let g = shared_rec.engine.lock().expect("engine mutex poisoned");
                    g.revision()
                };
                let mut last_resolv =
                    std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
                let mut tick = 0u32;
                let mut last_low_mem_warn_tick: Option<u32> = None;
                loop {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    tick = tick.wrapping_add(1);
                    // Warn early (once per ~5 minutes) when MemAvailable drops below max(16 MiB, 10% RAM)
                    if tick.is_multiple_of(240)
                        && let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo")
                    {
                        let mut total_kb = 0u64;
                        let mut avail_kb = 0u64;
                        for line in meminfo.lines() {
                            if let Some(rest) = line.strip_prefix("MemTotal:") {
                                total_kb = rest
                                    .split_whitespace()
                                    .next()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0);
                            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                                avail_kb = rest
                                    .split_whitespace()
                                    .next()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(0);
                            }
                        }
                        if total_kb > 0 {
                            let threshold_kb = (total_kb / 10).max(16 * 1024);
                            if avail_kb < threshold_kb {
                                let should_warn = last_low_mem_warn_tick
                                    .is_none_or(|prev| tick.wrapping_sub(prev) >= 1200);
                                if should_warn {
                                    last_low_mem_warn_tick = Some(tick);
                                    let msg = format!(
                                        "low memory: {} MiB available of {} MiB total",
                                        avail_kb / 1024,
                                        total_kb / 1024
                                    );
                                    eprintln!("warning: {msg}");
                                    let mut g =
                                        shared_rec.engine.lock().expect("engine mutex poisoned");
                                    g.record_log("system,warning", msg);
                                }
                            } else {
                                last_low_mem_warn_tick = None;
                            }
                        }
                    }
                    let cur_rev = {
                        let g = shared_rec.engine.lock().expect("engine mutex poisoned");
                        g.revision()
                    };
                    // [F-22] Periodically expire Hotspot sessions exceeding session-timeout / limit-uptime
                    if tick.is_multiple_of(8) {
                        let expired_snap = {
                            let mut g = shared_rec.engine.lock().expect("engine mutex poisoned");
                            if openros_engine::hotspot::expire_sessions(&mut g) {
                                Some(g.backend().snapshot())
                            } else {
                                None
                            }
                        };
                        if let Some(snap) = expired_snap {
                            match openros_firewall::apply_nftables_resilient(&snap) {
                                Ok((_, warnings)) => {
                                    if !warnings.is_empty() {
                                        let mut g = shared_rec
                                            .engine
                                            .lock()
                                            .expect("engine mutex poisoned");
                                        for w in warnings {
                                            eprintln!("warning: firewall: {w}");
                                            g.record_log("firewall,warning", w);
                                        }
                                    }
                                }
                                Err(fw_err) => {
                                    eprintln!(
                                        "error: firewall apply failed after hotspot expiry: {fw_err}"
                                    );
                                    let mut g =
                                        shared_rec.engine.lock().expect("engine mutex poisoned");
                                    g.record_log(
                                        "firewall,error",
                                        format!(
                                            "failed to apply firewall ruleset after hotspot expiry: {fw_err}"
                                        ),
                                    );
                                }
                            }
                            let _ = openros_engine::apply_qos_from_snapshot(&snap);
                        }
                    }
                    // [G-08] Detect DHCP client `use-peer-dns` updates to /etc/resolv.conf
                    let resolv_changed = if tick.is_multiple_of(8) {
                        let cur_resolv =
                            std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
                        if cur_resolv != last_resolv {
                            last_resolv = cur_resolv;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if cur_rev != last_rev || resolv_changed {
                        sync_runtime_services(&shared_rec);
                        if cur_rev != last_rev {
                            reconcile_tcp_listeners(
                                &shared_rec,
                                &tls_rec,
                                &mut winbox_slot,
                                &mut www_slot,
                                &mut www_ssl_slot,
                                &mut api_slot,
                                &mut api_ssl_slot,
                            );
                            last_rev = cur_rev;
                        }
                        last_resolv =
                            std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
                    }
                }
            });
        }

        // 4b. Traffic Flow (NetFlow v5 / v9 / IPFIX) exporter daemon
        {
            let tf_cfg = Arc::clone(&shared.traffic_flow_config);
            tokio::spawn(async move {
                openros_daemons::traffic_flow::run_traffic_flow_loop(tf_cfg).await;
            });
        }

        // 4b2. MRTG / Graphing live time-series collector daemon
        tokio::spawn(async move {
            openros_daemons::graphing::run_graphing_loop().await;
        });

        // 4b3. Replay saved CGNAT PBA (Port Block Allocation) nftables ruleset on boot
        {
            let (profiles, pools, local_ips) = {
                let g = shared.engine.lock().expect("engine mutex poisoned");
                let profs: Vec<openros_firewall::cgnat::CgnatPbaProfile> = g
                    .backend()
                    .list_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE)
                    .iter()
                    .map(openros_firewall::cgnat::CgnatPbaProfile::from_row)
                    .collect();
                // Read named `/ip/pool` from typed pool storage (same as REST)
                let pools: BTreeMap<String, String> = g
                    .backend()
                    .list_pools()
                    .into_iter()
                    .map(|p| (p.name, p.ranges))
                    .collect();
                let local_ips: Vec<std::net::Ipv4Addr> = g
                    .backend()
                    .list_addresses()
                    .into_iter()
                    .filter(|a| !a.disabled)
                    .filter_map(|a| {
                        a.address
                            .split('/')
                            .next()
                            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                    })
                    .collect();
                (profs, pools, local_ips)
            };
            if profiles.iter().any(|p| !p.disabled) {
                match openros_firewall::cgnat::validate_no_overlap_with_exclusions(
                    &profiles, &pools, &local_ips,
                )
                .and_then(|()| {
                    openros_firewall::cgnat::apply_cgnat_pba_with_exclusions(
                        &profiles, &pools, &local_ips, true,
                    )
                }) {
                    Ok(_) => {
                        let mut g = shared.engine.lock().expect("engine mutex poisoned");
                        g.record_log(
                            "system,info",
                            format!(
                                "CGNAT PBA boot replay applied ({} active profile(s))",
                                profiles.iter().filter(|p| !p.disabled).count()
                            ),
                        );
                    }
                    Err(e) => {
                        eprintln!("warning: CGNAT PBA boot replay failed: {e}");
                        let mut g = shared.engine.lock().expect("engine mutex poisoned");
                        g.record_log(
                            "system,error",
                            format!("CGNAT PBA boot replay failed: {e}"),
                        );
                    }
                }
            }
        }

        // 4c. Live CAPsMAN / CAPWAP Controller Daemon (UDP 5246 Control / UDP 5247 Data)
        {
            let cs = Arc::clone(&shared.capsman_state);
            tokio::spawn(async move {
                let ctrl: SocketAddr = "0.0.0.0:5246".parse().unwrap();
                let data: SocketAddr = "0.0.0.0:5247".parse().unwrap();
                if let Err(e) = openros_daemons::capsman::serve_udp(ctrl, data, cs).await {
                    eprintln!("warning: failed to bind capsman on 5246/5247: {e}");
                }
            });
        }

        // 5. MNDP Neighbor Discovery TX + RX (UDP 5678 -> /run/openros-neighbors.tsv)
        {
            let (identity, uptime_secs) = {
                let g = shared.engine.lock().expect("engine mutex poisoned");
                (g.identity(), g.backend().resources().uptime_secs as u32)
            };
            let msg = MndpAnnouncement {
                seq: 0,
                mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                identity,
                version: format!("7.3 (OpenROS-Rust {})", env!("CARGO_PKG_VERSION")),
                platform: "OpenROS-Rust".into(),
                uptime_secs,
                software_id: "OROS-RUST".into(),
                board: env::consts::ARCH.into(),
                interface_name: "ether1".into(),
                ipv4: None,
            };
            // [G-23] Respect /ip neighbor discovery-settings and announce per allowed interface
            // with each interface's real hardware MAC and IPv4 address (never hardcoded ether1).
            let mndp_snap = shared
                .engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .snapshot();
            let disc_row = mndp_snap
                .generic_tables
                .get("ip/neighbor/discovery-settings")
                .and_then(|v| v.first());
            let disc_list = disc_row
                .and_then(|r| r.get("discover-interface-list"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "all".into());
            let mut iface_targets: Vec<(String, [u8; 6], Option<Ipv4Addr>)> = Vec::new();
            if disc_list != "none" {
                let allowed_members: Option<std::collections::BTreeSet<String>> =
                    if disc_list == "all" || disc_list.is_empty() {
                        None
                    } else {
                        Some(
                            mndp_snap
                                .interface_list_members
                                .iter()
                                .filter(|m| m.list.eq_ignore_ascii_case(&disc_list))
                                .map(|m| m.interface.clone())
                                .collect(),
                        )
                    };
                for iface in &mndp_snap.interfaces {
                    if iface.disabled || iface.name == "lo" {
                        continue;
                    }
                    if let Some(ref set) = allowed_members
                        && !set.contains(&iface.name)
                    {
                        continue;
                    }
                    let mac = openros_daemons::mndp::read_iface_mac(&iface.name)
                        .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
                    let ipv4 = mndp_snap
                        .addresses
                        .iter()
                        .filter(|a| !a.disabled && a.interface == iface.name)
                        .find_map(|a| match openros_model::Value::parse_cidr(&a.address) {
                            Some((IpAddr::V4(ip), _)) => Some(ip),
                            _ => None,
                        });
                    iface_targets.push((iface.name.clone(), mac, ipv4));
                }
            }
            tokio::spawn(async move {
                let bind: SocketAddr = "0.0.0.0:5678".parse().unwrap();
                let target: SocketAddr = "255.255.255.255:5678".parse().unwrap();
                let _ = openros_daemons::mndp::run_advertiser_and_receiver_per_iface(
                    bind,
                    target,
                    msg,
                    iface_targets,
                    Duration::from_secs(30),
                    PathBuf::from("/run/openros-neighbors.tsv"),
                    None,
                )
                .await;
            });
        }

        // 5b. Live Native DHCPv6 Server (UDP [::]:547)
        {
            let dhcpv6 = Arc::clone(&shared.dhcpv6_state);
            tokio::spawn(async move {
                let bind: SocketAddr = "[::]:547".parse().unwrap();
                if let Err(e) = openros_daemons::dhcpv6::serve_udp(bind, dhcpv6, None).await {
                    eprintln!("warning: dhcpv6-server on {bind} unavailable: {e}");
                }
            });
        }

        // 6. Live DNS Caching Forwarder (UDP 53 + TCP 53 [G-09])
        {
            let dns = Arc::clone(&shared.dns_resolver);
            tokio::spawn(async move {
                let bind: SocketAddr = "0.0.0.0:53".parse().unwrap();
                if let Err(e) = openros_daemons::dns_proxy::serve_udp(bind, dns, None).await {
                    eprintln!("warning: dns-proxy udp on {bind} unavailable: {e}");
                }
            });
            let dns_tcp = Arc::clone(&shared.dns_resolver);
            tokio::spawn(async move {
                let bind: SocketAddr = "0.0.0.0:53".parse().unwrap();
                if let Err(e) = openros_daemons::dns_proxy::serve_tcp(bind, dns_tcp, None).await {
                    eprintln!("warning: dns-proxy tcp on {bind} unavailable: {e}");
                }
            });
        }

        // 7. Live Native DHCPv4 Server & Relay (per-interface SO_BINDTODEVICE on UDP 67)
        {
            let dhcp = Arc::clone(&shared.dhcp_state);
            tokio::spawn(async move {
                openros_daemons::dhcp_server::serve_udp_per_interface(dhcp).await;
            });
        }

        // 7a-1. Live Native SNMPv2c Agent (UDP 161) + Periodic Dynamic Telemetry Sync
        {
            let snmp = Arc::clone(&shared.snmp_state);
            tokio::spawn(async move {
                let bind: SocketAddr = "0.0.0.0:161".parse().unwrap();
                if let Err(e) = openros_daemons::snmp::serve_udp(bind, snmp, None).await {
                    eprintln!("warning: snmp-agent on {bind} unavailable: {e}");
                }
            });
        }
        {
            let eng = Arc::clone(&shared.engine);
            let snmp = Arc::clone(&shared.snmp_state);
            tokio::spawn(async move {
                let mut cpu_tracker = openros_daemons::snmp::CpuSampleTracker::default();
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let is_enabled = {
                        let st = snmp.lock().expect("snmp mutex poisoned");
                        st.enabled
                    };
                    if !is_enabled {
                        continue;
                    }
                    let (interfaces, addresses, aliases) = {
                        let g = eng.lock().expect("engine mutex poisoned");
                        let snap = g.backend().snapshot();
                        let aliases = collect_iface_aliases(&snap);
                        (snap.interfaces, snap.addresses, aliases)
                    };
                    let (ifaces, ip_addrs) =
                        build_snmp_ifaces_and_ips(&interfaces, &addresses, &aliases);
                    let (disk_total_kib, disk_used_kib) = openros_sys::df_kib("/rw")
                        .filter(|(t, _, _)| *t > 0)
                        .or_else(|| openros_sys::df_kib("/").filter(|(t, _, _)| *t > 0))
                        .map(|(t, a, _)| (t, t.saturating_sub(a)))
                        .unwrap_or((128 * 1024, 32 * 1024));
                    let mut st = snmp.lock().expect("snmp mutex poisoned");
                    st.ifaces = ifaces;
                    st.ip_addrs = ip_addrs;
                    st.disk_total_kib = disk_total_kib;
                    st.disk_used_kib = disk_used_kib;
                    openros_daemons::snmp::refresh_linux_fast_metrics(&mut st, &mut cpu_tracker);
                }
            });
        }

        // 7a-2. Live Native RFC 4330 NTP Server (UDP 123)
        {
            let ntp_on = Arc::clone(&shared.ntp_server_enabled);
            tokio::spawn(async move {
                let bind: SocketAddr = "0.0.0.0:123".parse().unwrap();
                if let Err(e) = openros_daemons::sntp::serve_ntp_udp(bind, ntp_on, None).await {
                    eprintln!("warning: ntp-server on {bind} unavailable: {e}");
                }
            });
        }

        // 7a-2b. Dedicated SSTP Server TLS listener when configured on a port != www-ssl
        {
            let eng = Arc::clone(&shared.engine);
            let auth = Arc::clone(&shared.auth);
            tokio::spawn(async move {
                let mut active_port: Option<u16> = None;
                let mut active_handle: Option<tokio::task::JoinHandle<()>> = None;
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let (enabled, port, cert_name) = {
                        let g = eng.lock().expect("engine mutex poisoned");
                        let row = g
                            .backend()
                            .list_generic("interface/sstp-server/server")
                            .into_iter()
                            .next()
                            .unwrap_or_default();
                        (
                            row.get("enabled").map(String::as_str) == Some("yes"),
                            row.get("port")
                                .and_then(|s| s.parse::<u16>().ok())
                                .unwrap_or(443),
                            row.get("certificate")
                                .cloned()
                                .unwrap_or_else(|| "none".into()),
                        )
                    };
                    let (www_ssl_en, www_ssl_p) = service_config(&eng, "www-ssl", 443, true);
                    let desired = if enabled && (!www_ssl_en || port != www_ssl_p) {
                        Some(port)
                    } else {
                        None
                    };
                    if desired != active_port {
                        if let Some(h) = active_handle.take() {
                            h.abort();
                        }
                        active_port = desired;
                        if let Some(p) = desired {
                            let (cpath, kpath) = openros_engine::resolve_vpn_cert_paths(&cert_name);
                            if let Ok(tls_cfg) = openros_proto_rosapi::load_tls_config(
                                Path::new(&cpath),
                                Path::new(&kpath),
                            ) {
                                let e2 = Arc::clone(&eng);
                                let a2 = Arc::clone(&auth);
                                let addr = format!("0.0.0.0:{p}");
                                active_handle = Some(tokio::spawn(async move {
                                    let _ = openros_proto_rest::serve_async(
                                        &addr,
                                        e2,
                                        a2,
                                        Some(tls_cfg),
                                    )
                                    .await;
                                }));
                            }
                        }
                    }
                }
            });
        }

        // 7a-3. Live `/tool/netwatch` asynchronous probe worker
        {
            let eng = Arc::clone(&shared.engine);
            tokio::spawn(async move {
                let mut last_probe: BTreeMap<String, std::time::Instant> = BTreeMap::new();
                let mut vm = openros_script::ScriptVm::new();
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let rows = {
                        let g = eng.lock().expect("engine mutex poisoned");
                        g.backend().list_generic("tool/netwatch")
                    };
                    let now = std::time::Instant::now();
                    for row in rows {
                        if row.get("disabled").map(String::as_str) == Some("yes") {
                            continue;
                        }
                        let Some(id) = row.get(".id").cloned() else {
                            continue;
                        };
                        let Some(host) = row.get("host").filter(|s| !s.is_empty()).cloned() else {
                            continue;
                        };
                        let interval_s = row
                            .get("interval")
                            .and_then(|s| openros_daemons::scheduler::parse_interval_secs(s).ok())
                            .filter(|&s| s > 0)
                            .unwrap_or(10);
                        let due = match last_probe.get(&id) {
                            None => true,
                            Some(prev) => {
                                now.duration_since(*prev) >= Duration::from_secs(interval_s)
                            }
                        };
                        if !due {
                            continue;
                        }
                        last_probe.insert(id.clone(), now);
                        let kind = row
                            .get("type")
                            .map(String::as_str)
                            .unwrap_or("icmp")
                            .to_string();
                        let port = row.get("port").and_then(|p| p.parse::<u16>().ok());
                        let timeout_ms = row
                            .get("timeout")
                            .and_then(|s| openros_daemons::scheduler::parse_interval_secs(s).ok())
                            .map(|s| s.clamp(1, 30) * 1000)
                            .unwrap_or(2000);
                        let res = openros_daemons::netwatch::run_netwatch_probe(
                            &kind,
                            &host,
                            port,
                            Duration::from_millis(timeout_ms),
                        )
                        .await;
                        let new_status = if res.up { "up" } else { "down" };
                        let old_status = row.get("status").map(String::as_str).unwrap_or("unknown");
                        let done_tests = row
                            .get("done-tests")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0)
                            + 1;
                        let failed_tests = row
                            .get("failed-tests")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0)
                            + if res.up { 0 } else { 1 };
                        let now_epoch = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let mut upd = BTreeMap::new();
                        upd.insert("status".into(), new_status.into());
                        upd.insert("done-tests".into(), done_tests.to_string());
                        upd.insert("failed-tests".into(), failed_tests.to_string());
                        upd.insert("rtt-avg".into(), format!("{}ms", res.rtt_ms));
                        if old_status != new_status {
                            upd.insert("since".into(), now_epoch.to_string());
                        }
                        let mut g = eng.lock().expect("engine mutex poisoned");
                        let _ = g.backend_mut().set_generic("tool/netwatch", &id, upd);
                        if old_status != new_status {
                            g.record_log(
                                "netwatch,info",
                                format!(
                                    "netwatch host {host} ({kind}) changed state to {new_status}"
                                ),
                            );
                            let script_key = if res.up { "up-script" } else { "down-script" };
                            let owner = row
                                .get("owner")
                                .map(String::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            if let (Some(script), Some(owner)) = (
                                row.get(script_key).filter(|s| !s.is_empty()),
                                owner,
                            ) {
                                if script_touches_user_mgmt(script) {
                                    g.record_log(
                                        "system,warning",
                                        format!(
                                            "netwatch script blocked for '{owner}': user management is not allowed in event scripts"
                                        ),
                                    );
                                } else {
                                    let mut ctx = Vec::new();
                                    let _ = g.with_event_script_guard(|eng| {
                                        openros_script::execute_cli_line(
                                            &mut vm, eng, &mut ctx, script, owner,
                                        )
                                    });
                                }
                            }
                        }
                    }
                }
            });
        }

        // 7a-3b. Route check-gateway worker: ping/arp each checked route's
        // gateway every 2s; two consecutive failures make the route
        // inactive (its ECMP leg leaves the kernel multipath route), one
        // success brings it back. Mirrors RouterOS check-gateway failover.
        {
            let eng = Arc::clone(&shared.engine);
            tokio::spawn(async move {
                let mut failures: BTreeMap<String, u32> = BTreeMap::new();
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let routes = {
                        let g = eng.lock().expect("engine mutex poisoned");
                        // Every 2s: never read a full BGP table for this.
                        g.backend().list_configured_routes()
                    };
                    for route in routes.iter().filter(|r| {
                        !r.disabled && !r.dynamic && !r.check_gateway.is_empty()
                    }) {
                        // Gateway may be ip, ip%iface or a bare interface;
                        // only an address can be probed.
                        let host = route
                            .gateway
                            .split('%')
                            .next()
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        if host.parse::<std::net::Ipv4Addr>().is_err() {
                            continue;
                        }
                        let res = openros_daemons::netwatch::run_netwatch_probe(
                            "icmp",
                            &host,
                            None,
                            Duration::from_secs(1),
                        )
                        .await;
                        let mut up = res.up;
                        if up && route.check_gateway == "arp" {
                            // ARP check: the echo above forces resolution;
                            // require a complete neighbour entry for the
                            // (on-link) gateway.
                            let g = eng.lock().expect("engine mutex poisoned");
                            up = g.backend().list_arp().iter().any(|a| a.address == host);
                        }
                        let count = failures.entry(route.id.clone()).or_insert(0);
                        if up {
                            *count = 0;
                        } else {
                            *count += 1;
                        }
                        let want_active = *count < 2;
                        if want_active != route.active {
                            let mut g = eng.lock().expect("engine mutex poisoned");
                            if g.backend_mut()
                                .set_route_active(&route.id, want_active)
                                .is_ok()
                            {
                                g.record_log(
                                    "route,info",
                                    format!(
                                        "route {} via {} check-gateway={} -> {}",
                                        route.dst_address,
                                        route.gateway,
                                        route.check_gateway,
                                        if want_active { "active" } else { "inactive" }
                                    ),
                                );
                            }
                        }
                    }
                }
            });
        }

        // 7a-4. Live `/system/watchdog` ping monitor
        {
            let eng = Arc::clone(&shared.engine);
            tokio::spawn(async move {
                let mut consecutive_failures = 0u32;
                loop {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    let cfg = {
                        let g = eng.lock().expect("engine mutex poisoned");
                        g.backend()
                            .list_generic("system/watchdog")
                            .into_iter()
                            .next()
                    };
                    let Some(row) = cfg else {
                        consecutive_failures = 0;
                        continue;
                    };
                    if row.get("watchdog-timer").map(String::as_str) != Some("yes") {
                        consecutive_failures = 0;
                        continue;
                    }
                    let Some(addr) = row
                        .get("watch-address")
                        .filter(|s| !s.is_empty() && *s != "0.0.0.0" && *s != "none")
                        .cloned()
                    else {
                        consecutive_failures = 0;
                        continue;
                    };
                    let res = openros_daemons::netwatch::run_netwatch_probe(
                        "icmp",
                        &addr,
                        None,
                        Duration::from_secs(3),
                    )
                    .await;
                    if res.up {
                        consecutive_failures = 0;
                    } else {
                        consecutive_failures += 1;
                        if consecutive_failures >= 6 {
                            let mut g = eng.lock().expect("engine mutex poisoned");
                            g.record_log(
                                "watchdog,error",
                                format!("watchdog ping to {addr} failed 6 times; rebooting"),
                            );
                            // OR-57: Execute reboot as internal `"system"` actor (reserved against
                            // external user creation by OR-33) so watchdog actually triggers reboot.
                            let _ = g.execute("/system reboot", "system");
                        }
                    }
                }
            });
        }

        // 7b. Live `/system/scheduler` interval & startup runner ([G-24], [G-25], [G-26])
        {
            let eng = Arc::clone(&shared.engine);
            tokio::spawn(async move {
                let mut last_run: BTreeMap<String, std::time::Instant> = BTreeMap::new();
                let mut startup_ran: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                let mut vm = openros_script::ScriptVm::new();
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let (jobs, scripts) = {
                        let g = eng.lock().expect("engine mutex poisoned");
                        (
                            g.backend().list_generic("system/scheduler"),
                            g.backend().list_generic("system/script"),
                        )
                    };
                    let now = std::time::Instant::now();
                    for job in jobs {
                        if job.get("disabled").map(String::as_str) == Some("yes") {
                            continue;
                        }
                        let Some(name) = job.get("name").cloned() else {
                            continue;
                        };
                        let Some(on_event) = job.get("on-event").cloned() else {
                            continue;
                        };
                        let start_time = job
                            .get("start-time")
                            .map(|s| s.trim().to_ascii_lowercase())
                            .unwrap_or_default();
                        let interval_str = job.get("interval").map(String::as_str).unwrap_or("0s");
                        let secs = openros_daemons::scheduler::parse_interval_secs(interval_str)
                            .unwrap_or(0);

                        // [G-26] Run `start-time=startup` once immediately even when interval is 0s
                        let is_startup_due =
                            start_time == "startup" && !startup_ran.contains(&name);
                        let is_interval_due = if secs > 0 {
                            match last_run.get(&name) {
                                None => {
                                    last_run.insert(name.clone(), now);
                                    false
                                }
                                Some(prev) => {
                                    now.duration_since(*prev) >= Duration::from_secs(secs)
                                }
                            }
                        } else {
                            false
                        };
                        if !is_startup_due && !is_interval_due {
                            continue;
                        }
                        if is_startup_due {
                            startup_ran.insert(name.clone());
                        }
                        last_run.insert(name.clone(), now);

                        // [G-24] If on-event matches a `/system script` name, run that script's source
                        let trimmed_event = on_event.trim();
                        let matched_script = scripts
                            .iter()
                            .find(|s| s.get("name").map(String::as_str) == Some(trimmed_event));
                        let script_source = matched_script
                            .and_then(|s| s.get("source"))
                            .cloned()
                            .unwrap_or_else(|| on_event.clone());
                        let script_owner = matched_script
                            .and_then(|s| s.get("owner"))
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());

                        // [G-25] & OR-03: Execute as the least-privileged actor between the
                        // scheduler job owner and the referenced script's last editor (`owner`),
                        // so a `write` user editing a script referenced by an `admin` scheduler
                        // cannot escalate to `admin` privileges.
                        let job_owner = job
                            .get("owner")
                            .cloned()
                            .unwrap_or_else(|| "admin".to_string());
                        let mut g = eng.lock().expect("engine mutex poisoned");
                        let owner = match script_owner.as_deref() {
                            Some(so) if so != job_owner.as_str() => {
                                let job_pol = g.actor_has_policy(&job_owner, openros_auth::Policy::Policy);
                                let scr_pol = g.actor_has_policy(so, openros_auth::Policy::Policy);
                                let scr_write = g.actor_has_policy(so, openros_auth::Policy::Write);
                                if !scr_write || (job_pol && !scr_pol) {
                                    so.to_string()
                                } else {
                                    job_owner.clone()
                                }
                            }
                            _ => job_owner.clone(),
                        };
                        let run_res = if script_touches_user_mgmt(&script_source) {
                            g.record_log(
                                "system,warning",
                                format!(
                                    "scheduler '{name}' blocked for '{owner}': user management is not allowed in on-event scripts"
                                ),
                            );
                            Err("user management is not allowed in on-event scripts".into())
                        } else {
                            g.with_event_script_guard(|eng| vm.eval(&script_source, eng, &owner))
                        };
                        let new_count = job
                            .get("run-count")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0)
                            + 1;
                        if let Some(id) = job.get(".id") {
                            let mut upd = BTreeMap::new();
                            upd.insert("run-count".into(), new_count.to_string());
                            let _ = g.backend_mut().set_generic("system/scheduler", id, upd);
                        }
                        match run_res {
                            Ok(_) => g.record_log(
                                "script,info",
                                format!("scheduler '{name}' executed (run #{new_count})"),
                            ),
                            Err(e) => g.record_log(
                                "script,error",
                                format!("scheduler '{name}' failed (run #{new_count}): {e}"),
                            ),
                        }
                    }
                }
            });
        }

        // 7c. Live `/system/ntp/client` SNTPv4 synchronization loop (fast 3s retry while waiting, 60s steady)
        {
            let eng = Arc::clone(&shared.engine);
            tokio::spawn(async move {
                let mut synced_once = false;
                loop {
                    let sleep_secs = if synced_once { 60 } else { 3 };
                    tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
                    let (cfg, extra_servers) = {
                        let g = eng.lock().expect("engine mutex poisoned");
                        let c = g
                            .backend()
                            .list_generic("system/ntp/client")
                            .into_iter()
                            .next();
                        // [C-14] Also read RouterOS 7 `/system/ntp/client/servers` entries
                        let ex: Vec<String> = g
                            .backend()
                            .list_generic("system/ntp/client/servers")
                            .into_iter()
                            .filter(|r| r.get("disabled").map(String::as_str) != Some("yes"))
                            .filter_map(|r| {
                                r.get("address")
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                            })
                            .collect();
                        (c, ex)
                    };
                    let Some(row) = cfg else {
                        synced_once = false;
                        continue;
                    };
                    if row.get("enabled").map(String::as_str) != Some("yes") {
                        synced_once = false;
                        continue;
                    }
                    let mut servers: Vec<String> = row
                        .get("servers")
                        .map(|s| {
                            s.split([',', ' '])
                                .map(str::trim)
                                .filter(|v| !v.is_empty())
                                .map(String::from)
                                .collect()
                        })
                        .unwrap_or_default();
                    for srv in extra_servers {
                        if !servers.iter().any(|s| s == &srv) {
                            servers.push(srv);
                        }
                    }
                    if servers.is_empty() {
                        synced_once = false;
                        continue;
                    }
                    let sync_res = tokio::task::spawn_blocking(move || {
                        for srv in servers {
                            if let Ok(rep) =
                                openros_daemons::sntp::query_sntp(&srv, Duration::from_secs(3))
                            {
                                let stepped = rep.offset_ms.abs() > 150;
                                if stepped {
                                    let _ = openros_daemons::sntp::apply_system_time(rep.unix_secs);
                                }
                                return Ok((rep, stepped));
                            }
                        }
                        Err("unreachable".to_string())
                    })
                    .await
                    .ok();

                    if let Some(Ok((rep, stepped))) = sync_res {
                        let first_sync = !synced_once;
                        synced_once = true;
                        let mut g = eng.lock().expect("engine mutex poisoned");
                        let prev_srv = row.get("synced-server").cloned().unwrap_or_default();
                        if let Some(id) = row.get(".id") {
                            let mut upd = BTreeMap::new();
                            upd.insert("status".into(), "synchronized".into());
                            upd.insert("synced-server".into(), rep.server.clone());
                            upd.insert("synced-stratum".into(), rep.stratum.to_string());
                            upd.insert("system-offset".into(), format!("{}ms", rep.offset_ms));
                            let _ = g.backend_mut().set_generic("system/ntp/client", id, upd);
                        }
                        if first_sync || stepped || prev_srv != rep.server {
                            g.record_log(
                                "ntp,info",
                                format!(
                                    "NTP synchronized with {} (stratum {}, offset {}ms)",
                                    rep.server, rep.stratum, rep.offset_ms
                                ),
                            );
                        }
                    } else {
                        synced_once = false;
                    }
                }
            });
        }

        // 7d. Live `/tool/traffic-monitor` background threshold watcher (`openros_ebpf::TrafficMonitor`)
        {
            let eng = Arc::clone(&shared.engine);
            tokio::spawn(async move {
                // [idpanyoet #46] Keyed by monitor *name*, not interface: two monitors watching
                // the same interface within one tick must each track their own previous-total
                // baseline. Keying by interface meant the second monitor processed in a tick
                // would `.insert()` over the first monitor's fresh reading from moments earlier
                // (not 2 seconds ago), so its own `prev` came back as essentially "now", always
                // computing a near-zero bps and never firing.
                let mut prev_bytes: BTreeMap<String, (String, String, u64)> = BTreeMap::new();
                let mut monitors: BTreeMap<String, openros_ebpf::TrafficMonitor> = BTreeMap::new();
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let rows = {
                        let g = eng.lock().expect("engine mutex poisoned");
                        g.backend().list_generic("tool/traffic-monitor")
                    };
                    let active: Vec<String> = rows
                        .iter()
                        .filter(|r| r.get("disabled").map(String::as_str) != Some("yes"))
                        .filter_map(|r| r.get("name").cloned())
                        .collect();
                    prev_bytes.retain(|name, _| active.contains(name));
                    monitors.retain(|name, _| active.contains(name));
                    if rows.is_empty() {
                        continue;
                    }
                    for r in rows {
                        if r.get("disabled").map(String::as_str) == Some("yes") {
                            continue;
                        }
                        let (Some(name), Some(iface)) = (r.get("name"), r.get("interface")) else {
                            continue;
                        };
                        // [D-20] Parse RouterOS unit suffixes (e.g., 10M, 500k, 1G) on threshold
                        let thr: u64 = r
                            .get("threshold")
                            .map(|s| {
                                let t = s.trim();
                                if let Ok(v) = t.parse::<u64>() {
                                    return v;
                                }
                                let (num_s, mult) = if let Some(p) = t.strip_suffix(['G', 'g']) {
                                    (p, 1_000_000_000u64)
                                } else if let Some(p) = t.strip_suffix(['M', 'm']) {
                                    (p, 1_000_000u64)
                                } else if let Some(p) = t.strip_suffix(['K', 'k']) {
                                    (p, 1_000u64)
                                } else {
                                    (t, 1u64)
                                };
                                num_s
                                    .trim()
                                    .parse::<u64>()
                                    .map(|n| n.saturating_mul(mult))
                                    .unwrap_or(1_000_000)
                            })
                            .filter(|&v| v > 0)
                            .unwrap_or(1_000_000);
                        let trig = if r.get("trigger").map(String::as_str) == Some("below") {
                            openros_ebpf::TriggerMode::Below
                        } else {
                            openros_ebpf::TriggerMode::Above
                        };
                        let rx: u64 = std::fs::read_to_string(format!(
                            "/sys/class/net/{iface}/statistics/rx_bytes"
                        ))
                        .ok()
                        .and_then(|s| s.trim().parse().ok())
                        .unwrap_or(0);
                        let tx: u64 = std::fs::read_to_string(format!(
                            "/sys/class/net/{iface}/statistics/tx_bytes"
                        ))
                        .ok()
                        .and_then(|s| s.trim().parse().ok())
                        .unwrap_or(0);
                        let bps = traffic_monitor_bps(
                            &mut prev_bytes,
                            name,
                            iface,
                            r.get("traffic").map(String::as_str),
                            rx,
                            tx,
                        );
                        let mon = monitors.entry(name.clone()).or_insert_with(|| {
                            openros_ebpf::TrafficMonitor::new(
                                name.clone(),
                                iface.clone(),
                                thr,
                                trig,
                            )
                        });
                        // [idpanyoet #46] Apply the freshly re-read config on every tick instead
                        // of only at creation -- `/tool traffic-monitor set` editing
                        // threshold/trigger/interface previously had no effect until a daemon
                        // restart, since `or_insert_with` never re-runs its closure for a name
                        // already present in `monitors`.
                        mon.update_config(iface.clone(), thr, trig);
                        if mon.observe(bps) {
                            let on_event = r.get("on-event").cloned().unwrap_or_default();
                            let mut g = eng.lock().expect("engine mutex poisoned");
                            g.record_log(
                                "info",
                                format!(
                                    "traffic-monitor '{name}' triggered on {iface} ({bps} bps)"
                                ),
                            );
                            // [D-20] Execute configured `on-event` script/command strictly as the
                            // entry's real `owner` (never hardcoded `"admin"`). Fail closed if no
                            // owner is recorded so unprivileged users cannot escalate privileges.
                            let owner = r
                                .get("owner")
                                .map(String::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            if !on_event.trim().is_empty()
                                && let Some(owner) = owner
                            {
                                if script_touches_user_mgmt(&on_event) {
                                    g.record_log(
                                        "system,warning",
                                        format!(
                                            "traffic-monitor '{name}' blocked for '{owner}': user management is not allowed in on-event scripts"
                                        ),
                                    );
                                } else {
                                    let mut vm = openros_script::ScriptVm::default();
                                    let mut ctx = Vec::new();
                                    g.with_event_script_guard(|eng| {
                                        for stmt in on_event
                                            .split([';', '\n'])
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                        {
                                            let _ = openros_script::execute_cli_line(
                                                &mut vm, eng, &mut ctx, stmt, owner,
                                            );
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
            });
        }

        // 8. Local Unix-domain IPC server for CLI sessions (`openrosd cli`, `openrosd exec`)
        #[cfg(unix)]
        {
            if let Some(parent) = socket_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::remove_file(socket_path);
            let listener = UnixListener::bind(socket_path).map_err(|e| {
                format!("failed to bind IPC socket '{}': {e}", socket_path.display())
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // OR-02: Restrict IPC socket to 0660 (root:openros) instead of world-writable 0666.
                let _ =
                    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660));
                let _ = std::process::Command::new("chown")
                    .args(["0:1000", &socket_path.to_string_lossy()])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            eprintln!(
                "openrosd unified daemon listening on {}",
                socket_path.display()
            );

            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let shared_cli = Arc::clone(&shared);
                        tokio::spawn(async move {
                            handle_ipc_client(stream, shared_cli).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("ipc accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            let _ = socket_path;
            Err("unified IPC daemon requires Unix domain sockets".to_string())
        }
    })
}

#[cfg(unix)]
/// Conservative read-only check for CLI commands executed by non-write (e.g. `read`) actors.
fn is_read_only_cli_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed == ".."
        || trimmed == "/"
        || trimmed == "?"
        || trimmed == "help"
    {
        return true;
    }
    if trimmed.contains(';') || trimmed.starts_with(':') || trimmed.starts_with('!') {
        return false;
    }
    // Check last non-argument verb token (or slash-separated suffix)
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let has_mutating = tokens.iter().any(|t| {
        let base = t.rsplit('/').next().unwrap_or(t);
        matches!(
            base,
            "add"
                | "set"
                | "remove"
                | "enable"
                | "disable"
                | "move"
                | "comment"
                | "reset"
                | "reboot"
                | "shutdown"
                | "upgrade"
                | "downgrade"
                | "install"
                | "uninstall"
                | "sign"
                | "import"
                | "run"
                | "start"
                | "stop"
                | "flush"
                | "unset"
                | "kick"
                | "setup"
                | "apply"
                | "load"
                | "save"
                | "undo"
                | "redo"
                | "edit"
                | "password"
        )
    });
    !has_mutating
}

/// [H-15] Execute `/ping` or `/tool traceroute` outside the engine mutex so concurrent
/// management sessions and DNS queries are never blocked.
fn run_nonblocking_ping_or_trace(line: &str) -> Result<String, String> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.is_empty() {
        return Err("empty command".into());
    }
    let (is_trace, rest) = match toks.first().copied() {
        Some("/ping" | "ping" | "/tool/ping") => (false, &toks[1..]),
        Some("/tool/traceroute") => (true, &toks[1..]),
        Some("/tool") if toks.get(1) == Some(&"ping") => (false, &toks[2..]),
        Some("/tool") if toks.get(1) == Some(&"traceroute") => (true, &toks[2..]),
        _ => return Err("not a ping/traceroute command".into()),
    };
    let mut host: Option<String> = None;
    let mut count: u32 = 4;
    let mut size: Option<u32> = None;
    let mut iface: Option<String> = None;
    let mut max_hops: u32 = 15;
    for &t in rest {
        if let Some((k, v)) = t.split_once('=') {
            let v = v.trim_matches('"');
            match k {
                "address" => host = Some(v.to_string()),
                "count" => {
                    if let Ok(n) = v.parse::<u32>() {
                        count = n.clamp(1, 20);
                    }
                }
                "size" => size = v.parse::<u32>().ok(),
                "interface" | "src-address" => iface = Some(v.to_string()),
                "max-hops" => {
                    if let Ok(n) = v.parse::<u32>() {
                        max_hops = n.clamp(1, 30);
                    }
                }
                _ => {}
            }
        } else if host.is_none() {
            host = Some(t.trim_matches('"').to_string());
        }
    }
    let host = host.ok_or_else(|| {
        if is_trace {
            "usage: /tool traceroute <address> [max-hops=15]".to_string()
        } else {
            "usage: /ping <address> [count=4]".to_string()
        }
    })?;
    let output = if is_trace {
        let mut cmd = std::process::Command::new("traceroute");
        cmd.args(["-n", "-w", "2", "-q", "1", "-m", &max_hops.to_string()]);
        if let Some(ref i) = iface {
            cmd.args(["-i", i]);
        }
        cmd.arg(&host)
            .output()
            .map_err(|e| format!("failed to run traceroute: {e}"))?
    } else {
        let deadline = (count * 2 + 2).min(30);
        let mut cmd = std::process::Command::new("ping");
        cmd.args([
            "-c",
            &count.to_string(),
            "-W",
            "2",
            "-w",
            &deadline.to_string(),
        ]);
        if let Some(sz) = size {
            cmd.args(["-s", &sz.clamp(16, 1472).to_string()]);
        }
        if let Some(ref i) = iface {
            cmd.args(["-I", i]);
        }
        cmd.arg(&host)
            .output()
            .map_err(|e| format!("failed to run ping: {e}"))?
    };
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    if !output.stderr.is_empty() {
        text.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    if text.is_empty() {
        text = format!(
            "{} {host}: no response\n",
            if is_trace { "traceroute" } else { "ping" }
        );
    }
    Ok(text)
}

/// OR-02: Resolve a non-root peer UID from `SO_PEERCRED` to its real username in `/etc/passwd`.
#[cfg(unix)]
fn username_for_uid(uid: u32) -> Option<String> {
    let raw = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in raw.lines() {
        let mut parts = line.split(':');
        let name = parts.next()?.trim();
        let _pw = parts.next()?;
        let uid_str = parts.next()?.trim();
        if uid_str.parse::<u32>().ok() == Some(uid) && !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

async fn handle_ipc_client(stream: tokio::net::UnixStream, shared: Arc<SharedRuntime>) {
    // OR-02: Authenticate IPC callers via OS kernel `SO_PEERCRED` rather than trusting
    // client-supplied `req.actor`. Non-root callers are strictly bound to their OS UID's username.
    #[cfg(unix)]
    let peer_uid: Option<u32> = stream.peer_cred().ok().map(|c| c.uid());
    #[cfg(not(unix))]
    let peer_uid: Option<u32> = Some(0);

    serve_ipc_client(stream, shared, peer_uid).await;
}

/// One IPC session of a caller whose uid the kernel reported as `peer_uid`.
async fn serve_ipc_client(
    stream: tokio::net::UnixStream,
    shared: Arc<SharedRuntime>,
    peer_uid: Option<u32>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = TokioBufReader::new(read_half);
    let mut line_buf = String::new();
    let mut session_ctx: Vec<String> = Vec::new();
    let mut vm = ScriptVm::new();
    let mut session_owns_safe_mode = false;
    let mut last_actor = String::from("admin");

    use tokio::io::AsyncReadExt;
    const MAX_IPC_LINE_BYTES: u64 = 1024 * 1024;
    loop {
        line_buf.clear();
        // OR-49: Cap IPC request line length to 1 MiB so local clients cannot trigger OOM.
        let Ok(n) = (&mut reader)
            .take(MAX_IPC_LINE_BYTES + 1)
            .read_line(&mut line_buf)
            .await
        else {
            break;
        };
        if n == 0 || (n as u64) > MAX_IPC_LINE_BYTES {
            break;
        }
        let Ok(mut req) = serde_json::from_str::<IpcRequest>(line_buf.trim()) else {
            let resp = IpcResponse {
                ok: false,
                text: String::new(),
                error: "malformed IPC request".into(),
                prompt: String::new(),
                backend: String::new(),
                safe_mode: false,
                context: Vec::new(),
                interfaces: Vec::new(),
            };
            if let Ok(encoded) = serde_json::to_string(&resp) {
                let _ = write_half.write_all(encoded.as_bytes()).await;
                let _ = write_half.write_all(b"\n").await;
            }
            continue;
        };

        // OR-02: Override `req.actor` with kernel-verified peer identity for non-root UIDs.
        if let Some(uid) = peer_uid
            && uid != 0
            && req.op != "auth"
        {
            match username_for_uid(uid) {
                Some(real_user) => {
                    req.actor = real_user;
                }
                None => {
                    let resp = IpcResponse {
                        ok: false,
                        text: String::new(),
                        error: "IPC caller UID is not a registered OpenROS user".into(),
                        prompt: String::new(),
                        backend: String::new(),
                        safe_mode: false,
                        context: Vec::new(),
                        interfaces: Vec::new(),
                    };
                    if let Ok(encoded) = serde_json::to_string(&resp) {
                        let _ = write_half.write_all(encoded.as_bytes()).await;
                        let _ = write_half.write_all(b"\n").await;
                    }
                    continue;
                }
            }
        }

        // [A-07] Enforce /ip service 'ssh' disabled & address= CIDR restriction when invoked over SSH
        if let Ok(peer_ip) = req.peer_ip.trim().parse::<std::net::IpAddr>() {
            let allowed = {
                let eng = shared.engine.lock().expect("engine mutex poisoned");
                let svcs = eng.backend().list_generic("ip/service");
                openros_engine::service_allows_peer(&svcs, "ssh", peer_ip)
            };
            if !allowed {
                let resp = IpcResponse {
                    ok: false,
                    text: String::new(),
                    error: "SSH access denied by /ip service address restriction".into(),
                    prompt: String::new(),
                    backend: String::new(),
                    safe_mode: false,
                    context: Vec::new(),
                    interfaces: Vec::new(),
                };
                if let Ok(encoded) = serde_json::to_string(&resp) {
                    let _ = write_half.write_all(encoded.as_bytes()).await;
                    let _ = write_half.write_all(b"\n").await;
                }
                break;
            }
        }

        let mut should_sync = false;
        let resp = match req.op.as_str() {
            "auth" => {
                // Dedicated virtual key so console brute-force lockout never blocks
                // unrelated REST/API requests coming from 127.0.0.1.
                let console_key = "local-console";
                let auth_res = {
                    let mut guard = shared.auth.lock().expect("auth mutex poisoned");
                    if let Some(secs) = guard.is_ip_locked(console_key) {
                        Err(format!("too many failed login attempts (retry in {secs}s)"))
                    } else {
                        match guard.authenticate(&req.actor, &req.line, openros_auth::Policy::Local)
                        {
                            Ok(canonical) => {
                                guard.record_login_success(console_key);
                                Ok(canonical)
                            }
                            Err(_) => {
                                guard.record_login_failure(console_key);
                                Err("invalid user name or password".to_string())
                            }
                        }
                    }
                };
                match auth_res {
                    Ok(canonical) => IpcResponse {
                        ok: true,
                        text: canonical,
                        error: String::new(),
                        prompt: String::new(),
                        backend: String::new(),
                        safe_mode: false,
                        context: Vec::new(),
                        interfaces: Vec::new(),
                    },
                    Err(msg) => IpcResponse {
                        ok: false,
                        text: String::new(),
                        error: msg,
                        prompt: String::new(),
                        backend: String::new(),
                        safe_mode: false,
                        context: Vec::new(),
                        interfaces: Vec::new(),
                    },
                }
            }
            "info" => {
                let eng = shared.engine.lock().expect("engine mutex poisoned");
                let ifaces = eng
                    .backend()
                    .list_interfaces()
                    .into_iter()
                    .map(|i| i.name)
                    .collect();
                IpcResponse {
                    ok: true,
                    text: String::new(),
                    error: String::new(),
                    prompt: eng.prompt_for_context(&req.actor, &session_ctx),
                    backend: format!("{} (unified daemon)", eng.backend().backend_name()),
                    safe_mode: eng.safe_mode_active(),
                    context: session_ctx.clone(),
                    interfaces: ifaces,
                }
            }
            "exec" => {
                // [A-01] & OR-31: Verify user still exists, is enabled, and holds Read/Write policy on EVERY command.
                let (can_read, can_write) = {
                    let guard = shared.auth.lock().expect("auth mutex poisoned");
                    (
                        guard.has_policy(&req.actor, openros_auth::Policy::Read),
                        guard.has_policy(&req.actor, openros_auth::Policy::Write),
                    )
                };
                if !can_read {
                    let resp = IpcResponse {
                        ok: false,
                        text: String::new(),
                        error: "session revoked: user disabled or lacks read permission".into(),
                        prompt: String::new(),
                        backend: String::new(),
                        safe_mode: false,
                        context: session_ctx.clone(),
                        interfaces: Vec::new(),
                    };
                    if let Ok(encoded) = serde_json::to_string(&resp) {
                        let _ = write_half.write_all(encoded.as_bytes()).await;
                        let _ = write_half.write_all(b"\n").await;
                    }
                    continue;
                }
                if !can_write && !is_read_only_cli_line(&req.line) {
                    let eng = shared.engine.lock().expect("engine mutex poisoned");
                    IpcResponse {
                        ok: false,
                        text: String::new(),
                        error: "not enough permissions".into(),
                        prompt: eng.prompt_for_context(&req.actor, &session_ctx),
                        backend: format!("{} (unified daemon)", eng.backend().backend_name()),
                        safe_mode: eng.safe_mode_active(),
                        context: session_ctx.clone(),
                        interfaces: eng
                            .backend()
                            .list_interfaces()
                            .into_iter()
                            .map(|i| i.name)
                            .collect(),
                    }
                } else {
                    // [H-15] Run blocking external ping/traceroute outside the engine mutex so
                    // concurrent CLI, REST, WinBox, and DNS queries never freeze.
                    let trimmed_cmd = req.line.trim();
                    let is_ping_or_trace = trimmed_cmd.starts_with("/ping ")
                        || trimmed_cmd.starts_with("ping ")
                        || trimmed_cmd.starts_with("/tool/ping ")
                        || trimmed_cmd.starts_with("/tool ping ")
                        || trimmed_cmd.starts_with("/tool/traceroute ")
                        || trimmed_cmd.starts_with("/tool traceroute ");
                    if is_ping_or_trace {
                        let cmd_owned = trimmed_cmd.to_string();
                        let res = tokio::task::spawn_blocking(move || {
                            run_nonblocking_ping_or_trace(&cmd_owned)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("task failed: {e}")));
                        let eng = shared.engine.lock().expect("engine mutex poisoned");
                        let prompt = eng.prompt_for_context(&req.actor, &session_ctx);
                        let safe_mode = eng.safe_mode_active();
                        let backend = format!("{} (unified daemon)", eng.backend().backend_name());
                        let ifaces = eng
                            .backend()
                            .list_interfaces()
                            .into_iter()
                            .map(|i| i.name)
                            .collect();
                        match res {
                            Ok(text) => IpcResponse {
                                ok: true,
                                text,
                                error: String::new(),
                                prompt,
                                backend,
                                safe_mode,
                                context: session_ctx.clone(),
                                interfaces: ifaces,
                            },
                            Err(e) => IpcResponse {
                                ok: false,
                                text: String::new(),
                                error: e,
                                prompt,
                                backend,
                                safe_mode,
                                context: session_ctx.clone(),
                                interfaces: ifaces,
                            },
                        }
                    } else {
                        let mut eng = shared.engine.lock().expect("engine mutex poisoned");
                        last_actor = req.actor.clone();
                        let was_safe = eng.safe_mode_active();
                        let prev_rev = eng.revision();
                        let res = execute_cli_line(
                            &mut vm,
                            &mut eng,
                            &mut session_ctx,
                            &req.line,
                            &req.actor,
                        );
                        let now_safe = eng.safe_mode_active();
                        if !was_safe && now_safe {
                            session_owns_safe_mode = true;
                        } else if was_safe && !now_safe {
                            session_owns_safe_mode = false;
                        }
                        if eng.revision() != prev_rev {
                            should_sync = true;
                        }
                        let prompt = eng.prompt_for_context(&req.actor, &session_ctx);
                        let safe_mode = eng.safe_mode_active();
                        let backend = format!("{} (unified daemon)", eng.backend().backend_name());
                        let ifaces = eng
                            .backend()
                            .list_interfaces()
                            .into_iter()
                            .map(|i| i.name)
                            .collect();
                        match res {
                            Ok(out) => IpcResponse {
                                ok: true,
                                text: out.text,
                                error: String::new(),
                                prompt,
                                backend,
                                safe_mode,
                                context: session_ctx.clone(),
                                interfaces: ifaces,
                            },
                            Err(err) => IpcResponse {
                                ok: false,
                                text: String::new(),
                                error: err,
                                prompt,
                                backend,
                                safe_mode,
                                context: session_ctx.clone(),
                                interfaces: ifaces,
                            },
                        }
                    }
                }
            }
            // Asked by the SSH login shell before it starts the SFTP server.
            "may-write" => IpcResponse {
                ok: shared
                    .auth
                    .lock()
                    .expect("auth mutex poisoned")
                    .has_policy(&req.actor, openros_auth::Policy::Write),
                text: String::new(),
                error: String::new(),
                prompt: String::new(),
                backend: String::new(),
                safe_mode: false,
                context: Vec::new(),
                interfaces: Vec::new(),
            },
            _ => IpcResponse {
                ok: false,
                text: String::new(),
                error: format!("unknown IPC op '{}'", req.op),
                prompt: String::new(),
                backend: String::new(),
                safe_mode: false,
                context: Vec::new(),
                interfaces: Vec::new(),
            },
        };

        if should_sync {
            sync_runtime_services(&shared);
        }

        if let Ok(encoded) = serde_json::to_string(&resp)
            && (write_half.write_all(encoded.as_bytes()).await.is_err()
                || write_half.write_all(b"\n").await.is_err())
        {
            break;
        }
    }

    // [H-08] Automatically roll back Safe Mode if the owning CLI/SSH session disconnects
    if session_owns_safe_mode {
        let rolled = {
            let mut eng = shared.engine.lock().expect("engine mutex poisoned");
            if eng.safe_mode_active() {
                eng.execute("safe-mode rollback", &last_actor).is_ok()
            } else {
                false
            }
        };
        if rolled {
            sync_runtime_services(&shared);
        }
    }
}

#[cfg(unix)]
pub fn authenticate_over_ipc(
    socket_path: &Path,
    username: &str,
    password: &str,
) -> Result<String, String> {
    let stream = StdUnixStream::connect(socket_path)
        .map_err(|e| format!("cannot connect to '{}': {e}", socket_path.display()))?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("failed to clone IPC stream: {e}"))?;
    let mut reader = BufReader::new(stream);
    let req = IpcRequest {
        op: "auth".into(),
        actor: username.to_string(),
        line: password.to_string(),
        peer_ip: String::new(),
    };
    let encoded = serde_json::to_string(&req).map_err(|e| format!("encode error: {e}"))?;
    writer
        .write_all(encoded.as_bytes())
        .and_then(|_| writer.write_all(b"\n"))
        .and_then(|_| writer.flush())
        .map_err(|e| format!("IPC write error: {e}"))?;
    let mut resp_line = String::new();
    let n = reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("IPC read error: {e}"))?;
    if n == 0 {
        return Err("daemon closed connection".into());
    }
    let resp: IpcResponse =
        serde_json::from_str(resp_line.trim()).map_err(|e| format!("IPC decode error: {e}"))?;
    if resp.ok {
        Ok(resp.text)
    } else {
        Err(resp.error)
    }
}

/// Synchronous CLI session connected to the unified `openrosd serve` daemon via Unix socket.
#[cfg(unix)]
pub struct IpcCliSession {
    reader: BufReader<StdUnixStream>,
    writer: StdUnixStream,
    actor: String,
    prompt: String,
    backend: String,
    safe_mode: bool,
    context: Vec<String>,
    interfaces: Vec<String>,
}

#[cfg(unix)]
impl IpcCliSession {
    /// Whether the daemon grants this caller the `write` policy.
    pub fn may_write(&mut self) -> bool {
        let req = IpcRequest {
            op: "may-write".into(),
            actor: self.actor.clone(),
            line: String::new(),
            peer_ip: String::new(),
        };
        self.roundtrip(&req).is_ok_and(|resp| resp.ok)
    }

    pub fn connect(socket_path: &Path, actor: &str) -> Result<Self, String> {
        let stream = StdUnixStream::connect(socket_path)
            .map_err(|e| format!("cannot connect to '{}': {e}", socket_path.display()))?;
        let writer = stream
            .try_clone()
            .map_err(|e| format!("failed to clone IPC stream: {e}"))?;
        let mut sess = Self {
            reader: BufReader::new(stream),
            writer,
            actor: actor.to_string(),
            prompt: format!("[{actor}@OpenROS] > "),
            backend: "linux-netlink (unified daemon)".into(),
            safe_mode: false,
            context: Vec::new(),
            interfaces: Vec::new(),
        };
        let ssh_peer_ip = std::env::var("SSH_CONNECTION")
            .or_else(|_| std::env::var("SSH_CLIENT"))
            .ok()
            .and_then(|v| v.split_whitespace().next().map(String::from))
            .unwrap_or_default();
        let resp = sess.roundtrip(&IpcRequest {
            op: "info".into(),
            actor: actor.to_string(),
            line: String::new(),
            peer_ip: ssh_peer_ip,
        })?;
        if !resp.ok {
            return Err(if resp.error.is_empty() {
                "IPC session denied".into()
            } else {
                resp.error
            });
        }
        sess.prompt = resp.prompt;
        if !resp.backend.is_empty() {
            sess.backend = resp.backend;
        }
        sess.safe_mode = resp.safe_mode;
        sess.context = resp.context;
        sess.interfaces = resp.interfaces;
        Ok(sess)
    }

    fn roundtrip(&mut self, req: &IpcRequest) -> Result<IpcResponse, String> {
        let encoded = serde_json::to_string(req).map_err(|e| format!("IPC encode error: {e}"))?;
        self.writer
            .write_all(encoded.as_bytes())
            .and_then(|_| self.writer.write_all(b"\n"))
            .and_then(|_| self.writer.flush())
            .map_err(|e| format!("IPC write error: {e}"))?;
        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .map_err(|e| format!("IPC read error: {e}"))?;
        if n == 0 {
            return Err("connection to openrosd daemon closed".into());
        }
        serde_json::from_str(line.trim()).map_err(|e| format!("IPC decode error: {e}"))
    }
}

#[cfg(unix)]
impl CliSession for IpcCliSession {
    fn backend_label(&self) -> String {
        self.backend.clone()
    }

    fn prompt(&self) -> String {
        self.prompt.clone()
    }

    fn safe_mode_active(&self) -> bool {
        self.safe_mode
    }

    fn current_context(&self) -> Vec<String> {
        self.context.clone()
    }

    fn interface_names(&self) -> Vec<String> {
        self.interfaces.clone()
    }

    fn execute_line(&mut self, line: &str) -> Result<String, String> {
        let ssh_peer_ip = std::env::var("SSH_CONNECTION")
            .or_else(|_| std::env::var("SSH_CLIENT"))
            .ok()
            .and_then(|v| v.split_whitespace().next().map(String::from))
            .unwrap_or_default();
        let resp = self.roundtrip(&IpcRequest {
            op: "exec".into(),
            actor: self.actor.clone(),
            line: line.to_string(),
            peer_ip: ssh_peer_ip,
        })?;
        if !resp.prompt.is_empty() {
            self.prompt = resp.prompt;
        }
        self.safe_mode = resp.safe_mode;
        self.context = resp.context;
        if !resp.interfaces.is_empty() {
            self.interfaces = resp.interfaces;
        }
        if resp.ok {
            Ok(resp.text)
        } else {
            Err(resp.error)
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn existing_world_readable_shadow_file_is_tightened_to_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("openros-shadow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("shadow");

        // A shadow file left world-readable by an older version or an image
        // build: rewriting it must not leave the new hashes readable by
        // every local account (SSH users have their own non-root UIDs).
        std::fs::write(&path, "admin:old-hash:19700:0:99999:7:::\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::write_shadow_file(&path, "admin:new-hash:19700:0:99999:7:::\n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "an existing loose shadow file must be tightened when rewritten"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "admin:new-hash:19700:0:99999:7:::\n"
        );

        // A freshly created shadow file is owner-only from the start.
        std::fs::remove_file(&path).unwrap();
        super::write_shadow_file(&path, "admin:new-hash:19700:0:99999:7:::\n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn updating_the_backup_group_keeps_the_other_groups() {
        let dir = std::env::temp_dir().join(format!("openros-group-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("group");

        // Nothing to read: nothing is written.
        assert!(super::update_group_file(&path, &["admin"]).is_err());
        assert!(!path.exists());

        let others = "root:x:0:\nfrr:x:101:\nfrrvty:x:102:frr\nopenros:x:103:\n";
        std::fs::write(&path, others).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for turn in 0..50 {
                        let members: &[&str] = if turn % 2 == 0 { &["admin"] } else { &[] };
                        super::update_group_file(&path, members).unwrap();
                    }
                });
            }
        });
        super::update_group_file(&path, &["admin"]).unwrap();
        let gid = openros_backup::BACKUP_GID;
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{others}openros-backup:x:{gid}:admin\n")
        );

        // An unchanged file is not replaced, and no temporary file stays behind.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let inode = std::fs::metadata(&path).unwrap().ino();
            super::update_group_file(&path, &["admin"]).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    use super::*;

    /// A router with one account, `nobody`, which is uid 65534 in `/etc/passwd`.
    #[cfg(unix)]
    fn router_with_nobody_in(group: &str) -> Arc<SharedRuntime> {
        let backend: Box<dyn SystemBackend> = Box::new(openros_sys::MockBackend::new());
        let mut engine = Engine::new(backend);
        for line in [
            format!("/user add name=nobody group={group} password=Nobody-pass-1"),
            "/ppp secret add name=dialup password=Ppp-secret-77".to_string(),
        ] {
            engine.execute(&line, "admin").unwrap();
        }
        let mut auth = AuthStore::default();
        auth.sync_from_tables(
            &engine.backend().list_generic("user/group"),
            &engine.backend().list_generic("user"),
        );
        Arc::new(SharedRuntime {
            engine: Arc::new(Mutex::new(engine)),
            auth: Arc::new(Mutex::new(auth)),
            winbox_creds: Arc::new(Mutex::new(WinboxCredentials::with_admin_password(""))),
            dns_resolver: Arc::default(),
            dhcp_state: Arc::default(),
            dhcpv6_state: Arc::new(Mutex::new(Dhcpv6ServerState::with_default_duid())),
            snmp_state: Arc::default(),
            traffic_flow_config: Arc::default(),
            capsman_state: Arc::default(),
            romon_state: Arc::default(),
            ntp_server_enabled: Arc::default(),
        })
    }

    /// Send one command claiming to be `admin`, as a process with uid `uid` could.
    #[cfg(unix)]
    async fn ask_as_admin(shared: Arc<SharedRuntime>, uid: u32, line: &str) -> IpcResponse {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        tokio::spawn(serve_ipc_client(server, shared, Some(uid)));
        let (read_half, mut write_half) = client.into_split();
        let request = IpcRequest {
            op: "exec".into(),
            actor: "admin".into(),
            line: line.into(),
            peer_ip: String::new(),
        };
        let mut encoded = serde_json::to_string(&request).unwrap();
        encoded.push('\n');
        write_half.write_all(encoded.as_bytes()).await.unwrap();
        let mut answer = String::new();
        TokioBufReader::new(read_half)
            .read_line(&mut answer)
            .await
            .unwrap();
        serde_json::from_str(&answer).unwrap()
    }

    // Only commands that read: a change would make the daemon rewrite system files.
    #[cfg(unix)]
    #[test]
    fn ipc_callers_act_as_their_uid_whatever_actor_they_claim() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            for (group, sees_secret) in [("read", false), ("write", false), ("full", true)] {
                let shared = router_with_nobody_in(group);
                let reply = ask_as_admin(shared, 65534, "/ppp secret print detail").await;
                assert!(reply.ok, "{group}: {}", reply.error);
                assert!(
                    reply.prompt.starts_with("[nobody@"),
                    "{group}: {}",
                    reply.prompt
                );
                assert_eq!(reply.text.contains("Ppp-secret-77"), sees_secret, "{group}");
            }
            let shared = router_with_nobody_in("full");
            let reply = ask_as_admin(shared, 3_999_999_999, "/user print").await;
            assert!(
                !reply.ok && reply.text.is_empty(),
                "unknown uid: {}",
                reply.text
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn ssh_key_files_are_not_written_through_links() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let dir = std::env::temp_dir().join(format!("openros-sshdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let other = dir.join("other");
        let home = dir.join("home");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(other.join("authorized_keys"), "theirs\n").unwrap();
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let ssh = home.join(".ssh");
        let ak = ssh.join("authorized_keys");
        let write = |keys: &[String]| {
            take_ssh_dir(&home, uid).unwrap();
            take_ssh_dir(&ssh, uid).unwrap();
            write_authorized_keys(&ak, keys);
        };
        let keys = ["mine".to_string()];
        let untouched = || {
            let text = std::fs::read_to_string(other.join("authorized_keys")).unwrap();
            assert_eq!(text, "theirs\n");
        };

        // `.ssh` is a link to another account's folder.
        symlink(&other, &ssh).unwrap();
        write(&keys);
        untouched();
        assert!(std::fs::symlink_metadata(&ssh).unwrap().is_dir());
        // The key file is a link, and then the account has no key left.
        for keys in [&keys[..], &[]] {
            let _ = std::fs::remove_file(&ak);
            symlink(other.join("authorized_keys"), &ak).unwrap();
            write(keys);
            untouched();
            assert_eq!(ak.exists(), !keys.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn removed_ssh_keys_stop_being_accepted() {
        let row = |user: &str, key: &str, comment: &str| {
            BTreeMap::from([
                ("user".to_string(), user.to_string()),
                ("key".to_string(), key.to_string()),
                ("comment".to_string(), comment.to_string()),
            ])
        };
        let dir = std::env::temp_dir().join(format!("openros-ak-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ak = dir.join("authorized_keys");
        let rows = [
            row("alice", "ssh-ed25519 A", ""),
            row("bob", "ssh-ed25519 B", ""),
            row("admin", "ssh-ed25519 CI", "cloud-init"),
        ];
        write_authorized_keys(&ak, &ssh_user_keys("alice", &rows));
        assert_eq!(std::fs::read_to_string(&ak).unwrap(), "ssh-ed25519 A\n");
        // A cloud-init key belongs to its row's account only.
        assert_eq!(ssh_user_keys("bob", &rows), ["ssh-ed25519 B"]);
        assert_eq!(ssh_user_keys("admin", &rows), ["ssh-ed25519 CI"]);
        // alice's last key is removed.
        write_authorized_keys(&ak, &ssh_user_keys("alice", &rows[1..2]));
        assert!(!ak.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_uids_are_stable_and_never_reused() {
        let line =
            |name: &str, uid: u32| format!("{name}:x:{uid}:1000:u:/h:/bin/openrosd-ssh-shell\n");
        let passwd = line("admin", 1000)
            + &line("a", 1001)
            + &line("b", 1002)
            + "nobody:x:65534:65534::/:/usr/sbin/nologin\n";
        // "a" removed, "c" added: "b" keeps its uid and "c" does not get 1001.
        let (uids, mark) = assign_ssh_uids(&passwd, 1002, &["admin", "b", "c"]);
        assert_eq!((uids["admin"], uids["b"], uids["c"]), (1000, 1002, 1003));
        // The highest account was removed: its uid stays retired.
        let (uids, _) = assign_ssh_uids(&line("admin", 1000), mark, &["admin", "d"]);
        assert_eq!(uids["d"], 1004);
    }

    #[test]
    fn ssh_passwd_hash_never_double_hashes_pbkdf2() {
        let mut pbkdf2_only = BTreeMap::new();
        pbkdf2_only.insert(
            "password".into(),
            openros_auth::hash_password("SecretPass!1"),
        );
        assert_eq!(
            ssh_passwd_hash_for_user(&pbkdf2_only),
            "!",
            "PBKDF2 password without ssh-hash must lock SSH instead of double-hashing"
        );

        let crypt = openros_auth::hash_linux_sha512_crypt("SecretPass!1");
        let mut with_ssh_hash = pbkdf2_only.clone();
        with_ssh_hash.insert("ssh-hash".into(), crypt.clone());
        assert_eq!(ssh_passwd_hash_for_user(&with_ssh_hash), crypt);

        let mut empty = BTreeMap::new();
        empty.insert("password".into(), String::new());
        assert_eq!(
            ssh_passwd_hash_for_user(&empty),
            "*",
            "OR-01: blank password must lock SSH password login while permitting pubkey auth"
        );

        let mut locked = BTreeMap::new();
        locked.insert("password".into(), "!".into());
        assert_eq!(ssh_passwd_hash_for_user(&locked), "*");
    }

    #[test]
    fn event_scripts_block_user_management() {
        assert!(script_touches_user_mgmt(
            "/user add name=tes-lagi group=full password=x"
        ));
        assert!(script_touches_user_mgmt("user set admin group=read"));
        assert!(script_touches_user_mgmt(
            "/system identity print; /user/group set full policy=read"
        ));
        assert!(script_touches_user_mgmt("/user remove *1"));
        assert!(!script_touches_user_mgmt("/system identity print"));
        assert!(!script_touches_user_mgmt(
            "/log info message=\"user login\""
        ));
    }

    #[test]
    fn traffic_monitor_measures_configured_direction_only() {
        let mut prev: BTreeMap<String, (String, String, u64)> = BTreeMap::new();
        // First sample only sets the baseline.
        assert_eq!(
            traffic_monitor_bps(
                &mut prev,
                "rx-mon",
                "ether1",
                Some("received"),
                1_000,
                5_000
            ),
            0
        );
        assert_eq!(
            traffic_monitor_bps(
                &mut prev,
                "tx-mon",
                "ether1",
                Some("transmitted"),
                1_000,
                5_000
            ),
            0
        );
        assert_eq!(
            traffic_monitor_bps(&mut prev, "def-mon", "ether1", None, 1_000, 5_000),
            0
        );
        // rx grows by 500, tx by 250 over the 2s tick: bps = delta * 4.
        assert_eq!(
            traffic_monitor_bps(
                &mut prev,
                "rx-mon",
                "ether1",
                Some("received"),
                1_500,
                5_250
            ),
            2_000
        );
        assert_eq!(
            traffic_monitor_bps(
                &mut prev,
                "tx-mon",
                "ether1",
                Some("transmitted"),
                1_500,
                5_250
            ),
            1_000
        );
        // Absent traffic= defaults to transmitted, as on RouterOS.
        assert_eq!(
            traffic_monitor_bps(&mut prev, "def-mon", "ether1", None, 1_500, 5_250),
            1_000
        );
        // Switching direction or interface resets the baseline instead of
        // comparing counters from different sources.
        assert_eq!(
            traffic_monitor_bps(
                &mut prev,
                "rx-mon",
                "ether1",
                Some("transmitted"),
                9_999,
                5_250
            ),
            0
        );
        assert_eq!(
            traffic_monitor_bps(
                &mut prev,
                "tx-mon",
                "ether2",
                Some("transmitted"),
                0,
                99_999
            ),
            0
        );
    }
}
