//! Complete WinBox 4 backend handlers for **IP → Hotspot** (`hotspot.jg.gz`):
//!
//! - `[63]`     Hotspot Setup interactive wizard (`STD_SETUP`)
//! - `[63, 11]` Servers (`ip/hotspot`, + `cmd=1` Reset HTML)
//! - `[63, 14]` Server Profiles (`ip/hotspot/profile`, + built-in `default`)
//! - `[63, 1]`  Users (`ip/hotspot/user`, + `cmd=1` Reset Counters)
//! - `[63, 3]`  User Profiles (`ip/hotspot/user/profile`, + built-in `default`)
//! - `[63, 13]` Active (`ip/hotspot/active` + live kick/remove)
//! - `[63, 8]`  Hosts (`ip/hotspot/host` live ARP + active + bypassed)
//! - `[63, 10]` IP Bindings (`ip/hotspot/ip-binding`: regular / bypassed / blocked)
//! - `[63, 9]`  Service Ports (`ip/hotspot/service-port`, built-in `ftp` 21)
//! - `[96, 4]`  Walled Garden (`ip/hotspot/walled-garden`)
//! - `[63, 12]` Walled Garden IP List (`ip/hotspot/walled-garden/ip`)
//! - `[63, 5]`  Cookies (`ip/hotspot/cookie`)

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_engine::hotspot::{
    HS_ACTIVE, HS_COOKIES, HS_IP_BINDINGS, HS_PROFILES, HS_SERVERS, HS_SERVICE_PORTS,
    HS_USER_PROFILES, HS_USERS, HS_WALLED_GARDEN, HS_WALLED_GARDEN_IP, list_live_hosts, now_epoch,
    reset_hotspot_html,
};
use openros_sys::SystemBackend;

use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, M2Message, STD_ADD, STD_COMMENT, STD_CURSOR, STD_DEFAULT,
    STD_DISABLED, STD_DYNAMIC, STD_GET, STD_ID, STD_LIST, STD_NAME, STD_NEXT, STD_REMOVE, STD_SET,
    STD_SETUP, STD_SETUP_PAGE, STD_SETUP_STATE,
};
use crate::{
    SessionState, base_reply, error_reply, ipv4_to_le_u32, le_u32_to_ipv4, list_reply,
    prefix_to_mask_le, stable_obj_id,
};

const DEFAULT_PROF_ID: u32 = 0xFFFF_FFFD;
const DEFAULT_UPROF_ID: u32 = 0xFFFF_FFFC;

fn sync_hotspot_fw_if_live<B: SystemBackend>(engine: &Engine<B>) {
    if engine.files_dir() != Path::new("/rw/files") {
        return;
    }
    let snap = engine.backend().snapshot();
    let _ = openros_firewall::apply_nftables(&snap);
}

fn row_obj_id(row: &BTreeMap<String, String>, idx: usize) -> u32 {
    row.get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32)
}

fn find_row_by_obj_id(
    rows: &[BTreeMap<String, String>],
    id: u32,
) -> Option<&BTreeMap<String, String>> {
    rows.iter()
        .enumerate()
        .find_map(|(i, r)| (row_obj_id(r, i) == id).then_some(r))
}

fn parse_yes(row: &BTreeMap<String, String>, key: &str, default: bool) -> bool {
    match row.get(key).map(String::as_str) {
        Some("yes" | "true" | "1") => true,
        Some("no" | "false" | "0") => false,
        _ => default,
    }
}

fn parse_u32(row: &BTreeMap<String, String>, key: &str, default: u32) -> u32 {
    row.get(key)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(default)
}

/// [C-07] Parse RouterOS duration strings (`1h`, `2h`, `10m`, `5s`, `00:10:00`) into seconds.
fn parse_dur_u32(row: &BTreeMap<String, String>, key: &str, default: u32) -> u32 {
    match row.get(key).map(String::as_str).map(str::trim) {
        Some(s) if !s.is_empty() => openros_engine::hotspot::parse_duration_secs(s) as u32,
        _ => default,
    }
}

fn parse_u64(row: &BTreeMap<String, String>, key: &str, default: u64) -> u64 {
    row.get(key)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(default)
}

fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let parts: Vec<u8> = mac
        .trim()
        .split(':')
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    if parts.len() == 6 {
        Some([parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]])
    } else {
        None
    }
}

fn format_mac_bytes(b: &[u8]) -> String {
    if b.len() == 6 {
        format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    } else {
        String::new()
    }
}

fn iface_id_from_name(name: &str, ifaces: &[openros_sys::InterfaceRecord]) -> u32 {
    ifaces
        .iter()
        .find(|i| i.name == name)
        .map(|i| crate::stable_iface_id(&i.name))
        .unwrap_or(0)
}

fn iface_name_from_id(id: u32, ifaces: &[openros_sys::InterfaceRecord]) -> String {
    if id == 0 {
        return String::new();
    }
    crate::find_iface_by_id(ifaces, id)
        .map(|i| i.name.clone())
        .unwrap_or_default()
}

fn pool_id_from_name(name: &str, pools: &[openros_sys::IpPoolRecord]) -> u32 {
    if name.is_empty() || name == "none" {
        return 0;
    }
    pools
        .iter()
        .find(|p| p.name == name)
        .map(|p| stable_obj_id(&p.id))
        .unwrap_or(0)
}

fn pool_name_from_id(id: u32, pools: &[openros_sys::IpPoolRecord]) -> String {
    if id == 0 || id == u32::MAX {
        return "none".into();
    }
    pools
        .iter()
        .find(|p| stable_obj_id(&p.id) == id)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "none".into())
}

fn srv_profile_id_from_name(name: &str, profs: &[BTreeMap<String, String>]) -> u32 {
    if name.is_empty() || name == "default" {
        return DEFAULT_PROF_ID;
    }
    profs
        .iter()
        .enumerate()
        .find_map(|(i, p)| {
            (p.get("name").map(String::as_str) == Some(name)).then(|| row_obj_id(p, i))
        })
        .unwrap_or(DEFAULT_PROF_ID)
}

fn srv_profile_name_from_id(id: u32, profs: &[BTreeMap<String, String>]) -> String {
    if id == 0 || id == DEFAULT_PROF_ID || id == u32::MAX {
        return "default".into();
    }
    find_row_by_obj_id(profs, id)
        .and_then(|p| p.get("name").cloned())
        .unwrap_or_else(|| "default".into())
}

fn user_profile_id_from_name(name: &str, profs: &[BTreeMap<String, String>]) -> u32 {
    if name.is_empty() || name == "default" {
        return DEFAULT_UPROF_ID;
    }
    profs
        .iter()
        .enumerate()
        .find_map(|(i, p)| {
            (p.get("name").map(String::as_str) == Some(name)).then(|| row_obj_id(p, i))
        })
        .unwrap_or(DEFAULT_UPROF_ID)
}

fn user_profile_name_from_id(id: u32, profs: &[BTreeMap<String, String>]) -> String {
    if id == 0 || id == DEFAULT_UPROF_ID || id == u32::MAX {
        return "default".into();
    }
    find_row_by_obj_id(profs, id)
        .and_then(|p| p.get("name").cloned())
        .unwrap_or_else(|| "default".into())
}

fn server_id_from_name(name: &str, servers: &[BTreeMap<String, String>]) -> u32 {
    if name.is_empty() || name == "all" {
        return 0;
    }
    servers
        .iter()
        .enumerate()
        .find_map(|(i, s)| {
            (s.get("name").map(String::as_str) == Some(name)).then(|| row_obj_id(s, i))
        })
        .unwrap_or(0)
}

fn server_name_from_id(id: u32, servers: &[BTreeMap<String, String>]) -> String {
    if id == 0 || id == u32::MAX {
        return "all".into();
    }
    find_row_by_obj_id(servers, id)
        .and_then(|s| s.get("name").cloned())
        .unwrap_or_else(|| "all".into())
}

fn encode_login_by_mask(csv: &str) -> u32 {
    let mut mask = 0u32;
    for tok in csv.split(',').map(|s| s.trim().to_ascii_lowercase()) {
        match tok.as_str() {
            "mac" => mask |= 1 << 0,
            "cookie" => mask |= 1 << 1,
            "http-chap" | "http chap" => mask |= 1 << 2,
            "https" => mask |= 1 << 3,
            "http-pap" | "http pap" => mask |= 1 << 4,
            "trial" => mask |= 1 << 5,
            "mac-cookie" | "mac cookie" => mask |= 1 << 6,
            _ => {}
        }
    }
    if mask == 0 {
        (1 << 1) | (1 << 2) | (1 << 4) // Cookie + HTTP CHAP + HTTP PAP
    } else {
        mask
    }
}

fn decode_login_by_mask(mask: u32) -> String {
    let mut out = Vec::new();
    for (bit, name) in [
        (0, "mac"),
        (1, "cookie"),
        (2, "http-chap"),
        (3, "https"),
        (4, "http-pap"),
        (5, "trial"),
        (6, "mac-cookie"),
    ] {
        if (mask & (1 << bit)) != 0 {
            out.push(name);
        }
    }
    if out.is_empty() {
        "cookie,http-chap,http-pap".into()
    } else {
        out.join(",")
    }
}

// ============================================================================
// 1. Hotspot Setup Wizard ([63], STD_SETUP)
// ============================================================================

pub(crate) fn handle_hotspot_root<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_SETUP {
        return base_reply(msg);
    }

    let page = msg.get_u32(STD_SETUP_PAGE).unwrap_or(1);
    let state_in = msg.get_msg(STD_SETUP_STATE).cloned().unwrap_or_default();

    let (ifaces, addrs, pools, dns_settings, existing_servers) = {
        let g = engine.lock().expect("engine mutex poisoned");
        let b = g.backend();
        (
            b.list_interfaces(),
            b.list_addresses(),
            b.list_pools(),
            b.dns_settings(),
            b.list_generic(HS_SERVERS),
        )
    };

    // Page 1: HotSpot Interface (u1 = 0x01)
    let Some(iface_id) = state_in.get_u32(0x01).filter(|&id| id > 0) else {
        return error_reply(msg, ERR_FAILED, "Select a HotSpot interface");
    };
    let Some(iface) = ifaces.get(iface_id.saturating_sub(1) as usize) else {
        return error_reply(msg, ERR_NO_ITEM, "Selected interface not found");
    };

    let build_step = |next_page: u32, next_state: M2Message, note: Option<&str>| -> M2Message {
        let mut rep = base_reply(msg);
        rep.add_u32(STD_SETUP_PAGE, next_page);
        rep.add_msg(STD_SETUP_STATE, next_state);
        if let Some(n) = note
            && !n.is_empty()
        {
            rep.add_string(STD_COMMENT, n);
        }
        rep
    };

    let mut st = state_in.clone();
    let set_u32 = |m: &mut M2Message, k: u32, v: u32| {
        let t = k & 0x00FF_FFFF;
        m.fields.retain(|(f, _)| *f != t);
        m.add_u32(t, v);
    };
    let set_bool = |m: &mut M2Message, k: u32, v: bool| {
        let t = k & 0x00FF_FFFF;
        m.fields.retain(|(f, _)| *f != t);
        m.add_bool(t, v);
    };
    let set_str = |m: &mut M2Message, k: u32, v: &str| {
        let t = k & 0x00FF_FFFF;
        m.fields.retain(|(f, _)| *f != t);
        m.add_string(t, v);
    };
    let set_u32_arr = |m: &mut M2Message, k: u32, v: Vec<u32>| {
        let t = k & 0x00FF_FFFF;
        m.fields.retain(|(f, _)| *f != t);
        m.add_u32_array(t, v);
    };

    // Resolve existing IPv4 on selected interface
    let local_v4: Option<(Ipv4Addr, u8)> = addrs
        .iter()
        .filter(|a| !a.disabled && a.interface == iface.name)
        .find_map(|a| match openros_model::Value::parse_cidr(&a.address) {
            Some((std::net::IpAddr::V4(ip), pfx)) => Some((ip, pfx)),
            _ => None,
        });

    if page == 1 {
        let (ip, pfx) = local_v4.unwrap_or((Ipv4Addr::new(10, 5, 50, 1), 24));
        if st.get_u32(0x0B).unwrap_or(0) == 0 {
            set_u32(&mut st, 0x0B, ipv4_to_le_u32(ip));
            set_u32(&mut st, 0x0C, prefix_to_mask_le(pfx));
        }
        if st.get_bool(0x0D).is_none() {
            set_bool(&mut st, 0x0D, true);
        }
        return build_step(2, st, None);
    }

    // Page 2: Local Address of Network (ub=0x0B, uc=0x0C) + Masquerade Network (bd=0x0D)
    let raw_ip = st.get_u32(0x0B).unwrap_or(0);
    let raw_mask = st.get_u32(0x0C).unwrap_or(0);
    if raw_ip == 0 || raw_mask == 0 {
        return error_reply(
            msg,
            ERR_FAILED,
            "Enter a valid Local Address of Network (e.g. 10.5.50.1/24)",
        );
    }
    let local_ip = le_u32_to_ipv4(raw_ip);
    let mask_be = u32::from(le_u32_to_ipv4(raw_mask));
    let prefix = mask_be.leading_ones() as u8;
    if prefix == 0 || prefix > 30 {
        return error_reply(msg, ERR_FAILED, "Network prefix must be between /1 and /30");
    }
    let net_u32 = u32::from(local_ip) & mask_be;
    let bcast_u32 = net_u32 | !mask_be;
    let masquerade = st.get_bool(0x0D).unwrap_or(true);

    if page == 2 {
        // Pre-populate Page 3 Address Pool of Network (Ue = 0x0E multinetwork range: [start_le, end_le])
        if st.get_u32_array(0x0E).is_none_or(|a| a.len() < 2) {
            let start = if u32::from(local_ip) == net_u32 + 1 {
                net_u32 + 2
            } else {
                net_u32 + 1
            };
            let end = bcast_u32.saturating_sub(1);
            set_u32_arr(
                &mut st,
                0x0E,
                vec![
                    ipv4_to_le_u32(Ipv4Addr::from(start)),
                    ipv4_to_le_u32(Ipv4Addr::from(end)),
                ],
            );
        }
        return build_step(3, st, None);
    }

    // Page 3: Address Pool of Network -> Page 4: Select Certificate (u49 = 0x49)
    if page == 3 {
        if st.get_u32(0x49).is_none() {
            set_u32(&mut st, 0x49, u32::MAX); // none
        }
        return build_step(4, st, None);
    }

    // Page 4: Select Certificate -> skip Page 5 (Passphrase) unless cert == 0 (import)
    if page == 4 {
        let cert_sel = st.get_u32(0x49).unwrap_or(u32::MAX);
        if cert_sel == 0 {
            return build_step(5, st, None);
        }
        if st.get_u32(0x23).is_none() {
            set_u32(&mut st, 0x23, 0);
        }
        return build_step(6, st, None);
    }

    if page == 5 {
        if st.get_u32(0x23).is_none() {
            set_u32(&mut st, 0x23, 0);
        }
        return build_step(6, st, None);
    }

    // Page 6: SMTP Server -> Page 7: DNS Servers (U1f = 0x1F)
    if page == 6 {
        if st.get_u32_array(0x1F).is_none_or(|a| a.is_empty()) {
            let mut dns_ips: Vec<u32> = dns_settings
                .servers
                .iter()
                .filter_map(|s| Ipv4Addr::from_str(s.trim()).ok())
                .map(ipv4_to_le_u32)
                .collect();
            if dns_ips.is_empty() {
                dns_ips.push(ipv4_to_le_u32(Ipv4Addr::new(1, 1, 1, 1)));
                dns_ips.push(ipv4_to_le_u32(Ipv4Addr::new(8, 8, 8, 8)));
            }
            set_u32_arr(&mut st, 0x1F, dns_ips);
        }
        return build_step(7, st, None);
    }

    // Page 7: DNS Servers -> Page 8: DNS Name (s51 = 0x51)
    if page == 7 {
        if st.get_text(0x51).is_none() {
            set_str(&mut st, 0x51, "hotspot.local");
        }
        return build_step(8, st, None);
    }

    // Page 8: DNS Name -> Page 9: Local HotSpot User (s29 = 0x29, s2a = 0x2A)
    if page == 8 {
        if st.get_text(0x29).is_none_or(|s| s.is_empty()) {
            set_str(&mut st, 0x29, "admin");
        }
        return build_step(9, st, None);
    }

    // Page 9+: Commit complete Hotspot configuration!
    let hs_user = st
        .get_text(0x29)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "admin".into());
    let hs_pass = st.get_text(0x2A).unwrap_or_default();
    let dns_name = st.get_text(0x51).unwrap_or_default();
    let smtp_ip = st
        .get_u32(0x23)
        .filter(|&v| v != 0)
        .map(|v| le_u32_to_ipv4(v).to_string())
        .unwrap_or_default();

    let pool_ranges = if let Some(arr) = st.get_u32_array(0x0E)
        && arr.len() >= 2
    {
        format!("{}-{}", le_u32_to_ipv4(arr[0]), le_u32_to_ipv4(arr[1]))
    } else {
        format!(
            "{}-{}",
            Ipv4Addr::from(net_u32 + 2),
            Ipv4Addr::from(bcast_u32.saturating_sub(1))
        )
    };

    let idx = existing_servers.len() + 1;
    let srv_name = format!("hotspot{idx}");
    let prof_name = format!("hsprof{idx}");
    let mut pool_name = format!("hs-pool-{idx}");
    if pools.iter().any(|p| p.name == pool_name) {
        pool_name = format!("hs-pool-{}", pools.len() + 1);
    }

    let mut g = engine.lock().expect("engine mutex poisoned");

    // 1. Ensure IP address exists on interface
    let local_cidr = format!("{local_ip}/{prefix}");
    if !addrs
        .iter()
        .any(|a| a.interface == iface.name && a.address == local_cidr)
    {
        let _ = g.execute(
            &format!(
                "/ip address add address={local_cidr} interface={} comment=\"Hotspot gateway\"",
                iface.name
            ),
            &session.username,
        );
    }

    // 2. Create IP Pool
    let _ = g.execute(
        &format!("/ip pool add name={pool_name} ranges={pool_ranges}"),
        &session.username,
    );

    // 3. Create Masquerade NAT rule if requested
    if masquerade {
        let net_cidr = format!("{}/{prefix}", Ipv4Addr::from(net_u32));
        let _ = g.execute(
            &format!(
                "/ip firewall nat add chain=srcnat src-address={net_cidr} action=masquerade comment=\"masquerade hotspot network\""
            ),
            &session.username,
        );
    }

    // 4. Apply DNS servers if specified
    if let Some(dns_arr) = st.get_u32_array(0x1F)
        && !dns_arr.is_empty()
    {
        let csv: Vec<String> = dns_arr
            .iter()
            .filter(|&&v| v != 0)
            .map(|&v| le_u32_to_ipv4(v).to_string())
            .collect();
        if !csv.is_empty() {
            let _ = g.execute(
                &format!(
                    "/ip dns set servers={} allow-remote-requests=yes",
                    csv.join(",")
                ),
                &session.username,
            );
        }
    }

    // 5. Create Server Profile
    let mut prof_row = BTreeMap::new();
    prof_row.insert("name".into(), prof_name.clone());
    prof_row.insert("hotspot-address".into(), local_ip.to_string());
    prof_row.insert("dns-name".into(), dns_name);
    prof_row.insert("html-directory".into(), "hotspot".into());
    prof_row.insert("login-by".into(), "cookie,http-chap,http-pap".into());
    if !smtp_ip.is_empty() {
        prof_row.insert("smtp-server".into(), smtp_ip);
    }
    let _ = g.add_generic_entry(HS_PROFILES, prof_row);

    // 6. Create Hotspot Server
    let mut srv_row = BTreeMap::new();
    srv_row.insert("name".into(), srv_name.clone());
    srv_row.insert("interface".into(), iface.name.clone());
    srv_row.insert("address-pool".into(), pool_name);
    srv_row.insert("profile".into(), prof_name);
    srv_row.insert("addresses-per-mac".into(), "2".into());
    srv_row.insert("idle-timeout".into(), "300".into());
    srv_row.insert("keepalive-timeout".into(), "none".into());
    srv_row.insert("disabled".into(), "no".into());
    let _ = g.add_generic_entry(HS_SERVERS, srv_row);

    // 7. Create first Hotspot User
    let mut u_row = BTreeMap::new();
    u_row.insert("name".into(), hs_user);
    u_row.insert("password".into(), hs_pass);
    u_row.insert("server".into(), srv_name);
    u_row.insert("profile".into(), "default".into());
    u_row.insert("disabled".into(), "no".into());
    let _ = g.add_generic_entry(HS_USERS, u_row);

    // 8. Initialize default HTML files & apply nftables captive portal rules
    let _ = reset_hotspot_html(g.files_dir());
    sync_hotspot_fw_if_live(&g);

    build_step(0, st, Some("Setup has completed successfully"))
}

// ============================================================================
// 2. Hotspot Servers ([63, 11])
// ============================================================================

pub(crate) fn handle_hotspot_servers<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>,
                  idx: usize,
                  ifaces: &[openros_sys::InterfaceRecord],
                  pools: &[openros_sys::IpPoolRecord],
                  profs: &[BTreeMap<String, String>]| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("hotspot1"),
        );
        o.add_u32(
            0x01,
            iface_id_from_name(r.get("interface").map(String::as_str).unwrap_or(""), ifaces),
        );
        o.add_u32(
            0x02,
            pool_id_from_name(
                r.get("address-pool").map(String::as_str).unwrap_or(""),
                pools,
            ),
        );
        o.add_u32(
            0x08,
            srv_profile_id_from_name(
                r.get("profile").map(String::as_str).unwrap_or("default"),
                profs,
            ),
        );
        o.add_u32(0x06, parse_u32(r, "addresses-per-mac", 2));
        o.add_u32(0x0C, parse_dur_u32(r, "idle-timeout", 300));
        o.add_u32(0x0B, parse_dur_u32(r, "keepalive-timeout", 0));
        o.add_u32(0x0E, parse_dur_u32(r, "login-timeout", 0));
        o.add_bool(0x09, parse_yes(r, "https", false));
        o.add_string(0x0D, "running");
        o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
        if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
        o
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let g = engine.lock().expect("engine mutex poisoned");
            let b = g.backend();
            let rows = b.list_generic(HS_SERVERS);
            let ifaces = b.list_interfaces();
            let pools = b.list_pools();
            let profs = b.list_generic(HS_PROFILES);
            list_reply(
                msg,
                rows.iter()
                    .enumerate()
                    .map(|(i, r)| encode(r, i, &ifaces, &pools, &profs))
                    .collect(),
            )
        }
        STD_GET => {
            let id = msg.get_target_ids().into_iter().next().unwrap_or(0);
            let g = engine.lock().expect("engine mutex poisoned");
            let b = g.backend();
            let rows = b.list_generic(HS_SERVERS);
            let ifaces = b.list_interfaces();
            let pools = b.list_pools();
            let profs = b.list_generic(HS_PROFILES);
            if let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            {
                let mut rep = base_reply(msg);
                rep.fields
                    .extend(encode(r, i, &ifaces, &pools, &profs).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Hotspot server not found")
            }
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let pools = g.backend().list_pools();
            let profs = g.backend().list_generic(HS_PROFILES);
            let existing = g.backend().list_generic(HS_SERVERS);
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("hotspot{}", existing.len() + 1)),
            );
            row.insert(
                "interface".into(),
                iface_name_from_id(msg.get_u32(0x01).unwrap_or(1), &ifaces),
            );
            row.insert(
                "address-pool".into(),
                pool_name_from_id(msg.get_u32(0x02).unwrap_or(0), &pools),
            );
            row.insert(
                "profile".into(),
                srv_profile_name_from_id(msg.get_u32(0x08).unwrap_or(DEFAULT_PROF_ID), &profs),
            );
            row.insert(
                "addresses-per-mac".into(),
                msg.get_u32(0x06).unwrap_or(2).to_string(),
            );
            row.insert(
                "idle-timeout".into(),
                msg.get_u32(0x0C).unwrap_or(300).to_string(),
            );
            row.insert(
                "keepalive-timeout".into(),
                msg.get_u32(0x0B).unwrap_or(0).to_string(),
            );
            row.insert(
                "disabled".into(),
                if msg.get_bool(STD_DISABLED).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(HS_SERVERS, row) {
                Ok(id) => {
                    sync_hotspot_fw_if_live(&g);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_SERVERS);
            let ifaces = g.backend().list_interfaces();
            let pools = g.backend().list_pools();
            let profs = g.backend().list_generic(HS_PROFILES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x01) {
                        p.insert("interface".into(), iface_name_from_id(v, &ifaces));
                    }
                    if let Some(v) = msg.get_u32(0x02) {
                        p.insert("address-pool".into(), pool_name_from_id(v, &pools));
                    }
                    if let Some(v) = msg.get_u32(0x08) {
                        p.insert("profile".into(), srv_profile_name_from_id(v, &profs));
                    }
                    if let Some(v) = msg.get_u32(0x06) {
                        p.insert("addresses-per-mac".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x0C) {
                        p.insert("idle-timeout".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x0B) {
                        p.insert("keepalive-timeout".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(HS_SERVERS, &raw_id, p);
                    }
                }
            }
            sync_hotspot_fw_if_live(&g);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_SERVERS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_SERVERS, &raw_id);
                }
            }
            sync_hotspot_fw_if_live(&g);
            base_reply(msg)
        }
        1 => {
            // Reset HTML
            let g = engine.lock().expect("engine mutex poisoned");
            match reset_hotspot_html(g.files_dir()) {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 3. Server Profiles ([63, 14])
// ============================================================================

pub(crate) fn handle_hotspot_server_profiles<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, id: u32, is_default: bool| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, id);
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("default"),
        );
        if let Some(ip_s) = r.get("hotspot-address")
            && let Ok(ip) = Ipv4Addr::from_str(ip_s.trim())
        {
            o.add_u32(0x68, ipv4_to_le_u32(ip));
        }
        o.add_string(0x79, r.get("dns-name").map(String::as_str).unwrap_or(""));
        o.add_string(
            0x86,
            r.get("html-directory")
                .map(String::as_str)
                .unwrap_or("hotspot"),
        );
        o.add_string(0x88, r.get("rate-limit").map(String::as_str).unwrap_or(""));
        o.add_u32(
            0x7A,
            encode_login_by_mask(r.get("login-by").map(String::as_str).unwrap_or("")),
        );
        o.add_u32(0x72, parse_u32(r, "http-cookie-lifetime", 259_200));
        o.add_bool(0x8D, parse_yes(r, "use-radius", false));
        o.add_bool(0x8E, parse_yes(r, "radius-accounting", true));
        o.add_bool(0xA1, parse_yes(r, "install-hotspot-queue", false));
        o.add_bool(STD_DEFAULT, is_default);
        if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
        o
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(HS_PROFILES);
            let mut objs = Vec::new();
            if !rows
                .iter()
                .any(|r| r.get("name").map(String::as_str) == Some("default"))
            {
                let mut def = BTreeMap::new();
                def.insert("name".into(), "default".into());
                def.insert("html-directory".into(), "hotspot".into());
                def.insert("login-by".into(), "cookie,http-chap,http-pap".into());
                objs.push(encode(&def, DEFAULT_PROF_ID, true));
            }
            for (i, r) in rows.iter().enumerate() {
                let is_def = r.get("name").map(String::as_str) == Some("default");
                objs.push(encode(
                    r,
                    if is_def {
                        DEFAULT_PROF_ID
                    } else {
                        row_obj_id(r, i)
                    },
                    is_def,
                ));
            }
            list_reply(msg, objs)
        }
        STD_GET => {
            let id = msg.get_target_ids().into_iter().next().unwrap_or(0);
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(HS_PROFILES);
            if id == DEFAULT_PROF_ID
                && !rows
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some("default"))
            {
                let mut def = BTreeMap::new();
                def.insert("name".into(), "default".into());
                def.insert("html-directory".into(), "hotspot".into());
                let mut rep = base_reply(msg);
                rep.fields
                    .extend(encode(&def, DEFAULT_PROF_ID, true).fields);
                return rep;
            }
            if let Some((_i, r)) = rows.iter().enumerate().find(|(i, r)| {
                let is_def = r.get("name").map(String::as_str) == Some("default");
                (if is_def {
                    DEFAULT_PROF_ID
                } else {
                    row_obj_id(r, *i)
                }) == id
            }) {
                let is_def = r.get("name").map(String::as_str) == Some("default");
                let mut rep = base_reply(msg);
                rep.fields.extend(encode(r, id, is_def).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Server profile not found")
            }
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let existing = g.backend().list_generic(HS_PROFILES);
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("hsprof{}", existing.len() + 1)),
            );
            if let Some(ip) = msg.get_u32(0x68).filter(|&v| v != 0) {
                row.insert("hotspot-address".into(), le_u32_to_ipv4(ip).to_string());
            }
            if let Some(v) = msg.get_text(0x79) {
                row.insert("dns-name".into(), v);
            }
            row.insert(
                "html-directory".into(),
                msg.get_text(0x86)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "hotspot".into()),
            );
            if let Some(v) = msg.get_text(0x88) {
                row.insert("rate-limit".into(), v);
            }
            if let Some(m) = msg.get_u32(0x7A) {
                row.insert("login-by".into(), decode_login_by_mask(m));
            }
            row.insert(
                "use-radius".into(),
                if msg.get_bool(0x8D).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(HS_PROFILES, row) {
                Ok(id) => {
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_PROFILES);
            for id in &ids {
                if let Some(ex) = rows.iter().enumerate().find_map(|(i, r)| {
                    let is_def = r.get("name").map(String::as_str) == Some("default");
                    let oid = if is_def {
                        DEFAULT_PROF_ID
                    } else {
                        row_obj_id(r, i)
                    };
                    (oid == *id).then_some(r)
                }) && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(ip) = msg.get_u32(0x68) {
                        p.insert("hotspot-address".into(), le_u32_to_ipv4(ip).to_string());
                    }
                    if let Some(v) = msg.get_text(0x79) {
                        p.insert("dns-name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x86) {
                        p.insert("html-directory".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x88) {
                        p.insert("rate-limit".into(), v);
                    }
                    if let Some(m) = msg.get_u32(0x7A) {
                        p.insert("login-by".into(), decode_login_by_mask(m));
                    }
                    if let Some(v) = msg.get_bool(0x8D) {
                        p.insert("use-radius".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(HS_PROFILES, &raw_id, p);
                    }
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_PROFILES);
            for id in &ids {
                if *id == DEFAULT_PROF_ID {
                    continue;
                }
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_PROFILES, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 4. Hotspot Users ([63, 1])
// ============================================================================

pub(crate) fn handle_hotspot_users<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>,
                  idx: usize,
                  servers: &[BTreeMap<String, String>],
                  uprofs: &[BTreeMap<String, String>]| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_u32(
            0x0C,
            server_id_from_name(
                r.get("server").map(String::as_str).unwrap_or("all"),
                servers,
            ),
        );
        o.add_string(0x01, r.get("name").map(String::as_str).unwrap_or(""));
        o.add_string(0x02, r.get("password").map(String::as_str).unwrap_or(""));
        if let Some(ip_s) = r.get("address")
            && let Ok(ip) = Ipv4Addr::from_str(ip_s.trim())
        {
            o.add_u32(0x03, ipv4_to_le_u32(ip));
        }
        if let Some(mac_s) = r.get("mac-address")
            && let Some(b) = parse_mac_bytes(mac_s)
        {
            o.add_raw(0x0B, b.to_vec());
        }
        o.add_u32(
            0x05,
            user_profile_id_from_name(
                r.get("profile").map(String::as_str).unwrap_or("default"),
                uprofs,
            ),
        );
        if let Some(e) = r.get("email").filter(|s| !s.is_empty()) {
            o.add_string(0x0D, e);
        }
        o.add_u32(0x1E, parse_dur_u32(r, "limit-uptime", 0));
        o.add_u64(0x1F, parse_u64(r, "limit-bytes-in", 0));
        o.add_u64(0x20, parse_u64(r, "limit-bytes-out", 0));
        o.add_u64(0x21, parse_u64(r, "limit-bytes-total", 0));
        o.add_u32(0x14, parse_u32(r, "uptime", 0));
        o.add_u64(0x15, parse_u64(r, "bytes-in", 0));
        o.add_u64(0x16, parse_u64(r, "packets-in", 0));
        o.add_u64(0x17, parse_u64(r, "bytes-out", 0));
        o.add_u64(0x18, parse_u64(r, "packets-out", 0));
        o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
        if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
        o
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let g = engine.lock().expect("engine mutex poisoned");
            let b = g.backend();
            let rows = b.list_generic(HS_USERS);
            let servers = b.list_generic(HS_SERVERS);
            let uprofs = b.list_generic(HS_USER_PROFILES);
            list_reply(
                msg,
                rows.iter()
                    .enumerate()
                    .map(|(i, r)| encode(r, i, &servers, &uprofs))
                    .collect(),
            )
        }
        STD_GET => {
            let id = msg.get_target_ids().into_iter().next().unwrap_or(0);
            let g = engine.lock().expect("engine mutex poisoned");
            let b = g.backend();
            let rows = b.list_generic(HS_USERS);
            let servers = b.list_generic(HS_SERVERS);
            let uprofs = b.list_generic(HS_USER_PROFILES);
            if let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            {
                let mut rep = base_reply(msg);
                rep.fields.extend(encode(r, i, &servers, &uprofs).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Hotspot user not found")
            }
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let servers = g.backend().list_generic(HS_SERVERS);
            let uprofs = g.backend().list_generic(HS_USER_PROFILES);
            let existing = g.backend().list_generic(HS_USERS);
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(0x01)
                    .or_else(|| msg.get_text(STD_NAME))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("user{}", existing.len() + 1)),
            );
            row.insert("password".into(), msg.get_text(0x02).unwrap_or_default());
            row.insert(
                "server".into(),
                server_name_from_id(msg.get_u32(0x0C).unwrap_or(0), &servers),
            );
            row.insert(
                "profile".into(),
                user_profile_name_from_id(msg.get_u32(0x05).unwrap_or(DEFAULT_UPROF_ID), &uprofs),
            );
            if let Some(ip) = msg.get_u32(0x03).filter(|&v| v != 0) {
                row.insert("address".into(), le_u32_to_ipv4(ip).to_string());
            }
            if let Some(mac) = msg.get_raw(0x0B) {
                let ms = format_mac_bytes(mac);
                if !ms.is_empty() {
                    row.insert("mac-address".into(), ms);
                }
            }
            if let Some(v) = msg.get_text(0x0D) {
                row.insert("email".into(), v);
            }
            if let Some(v) = msg.get_u32(0x1E) {
                row.insert("limit-uptime".into(), v.to_string());
            }
            if let Some(v) = msg.get_u64(0x21) {
                row.insert("limit-bytes-total".into(), v.to_string());
            }
            row.insert(
                "disabled".into(),
                if msg.get_bool(STD_DISABLED).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(HS_USERS, row) {
                Ok(id) => {
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_USERS);
            let servers = g.backend().list_generic(HS_SERVERS);
            let uprofs = g.backend().list_generic(HS_USER_PROFILES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x02) {
                        p.insert("password".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x0C) {
                        p.insert("server".into(), server_name_from_id(v, &servers));
                    }
                    if let Some(v) = msg.get_u32(0x05) {
                        p.insert("profile".into(), user_profile_name_from_id(v, &uprofs));
                    }
                    if let Some(ip) = msg.get_u32(0x03) {
                        p.insert("address".into(), le_u32_to_ipv4(ip).to_string());
                    }
                    if let Some(mac) = msg.get_raw(0x0B) {
                        p.insert("mac-address".into(), format_mac_bytes(mac));
                    }
                    if let Some(v) = msg.get_text(0x0D) {
                        p.insert("email".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x1E) {
                        p.insert("limit-uptime".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u64(0x21) {
                        p.insert("limit-bytes-total".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(HS_USERS, &raw_id, p);
                    }
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_USERS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_USERS, &raw_id);
                }
            }
            base_reply(msg)
        }
        1 => {
            // Reset Counters
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_USERS);
            for (i, r) in rows.iter().enumerate() {
                let oid = row_obj_id(r, i);
                if (ids.is_empty() || ids.contains(&oid))
                    && let Some(raw_id) = r.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    p.insert("uptime".into(), "0".into());
                    p.insert("bytes-in".into(), "0".into());
                    p.insert("bytes-out".into(), "0".into());
                    p.insert("packets-in".into(), "0".into());
                    p.insert("packets-out".into(), "0".into());
                    let _ = g.set_generic_entry(HS_USERS, &raw_id, p);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 5. Hotspot User Profiles ([63, 3])
// ============================================================================

pub(crate) fn handle_hotspot_user_profiles<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>,
                  id: u32,
                  is_default: bool,
                  pools: &[openros_sys::IpPoolRecord]| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, id);
        o.add_string(0x01, r.get("name").map(String::as_str).unwrap_or("default"));
        o.add_u32(
            0x13,
            pool_id_from_name(
                r.get("address-pool").map(String::as_str).unwrap_or(""),
                pools,
            ),
        );
        o.add_u32(0x02, parse_dur_u32(r, "session-timeout", 0));
        o.add_u32(0x03, parse_dur_u32(r, "idle-timeout", 0));
        o.add_u32(0x0E, parse_dur_u32(r, "keepalive-timeout", 120));
        o.add_u32(0x14, parse_u32(r, "status-autorefresh", 60));
        o.add_u32(0x0F, parse_u32(r, "shared-users", 1));
        o.add_string(0x10, r.get("rate-limit").map(String::as_str).unwrap_or(""));
        o.add_bool(0x1F, parse_yes(r, "add-mac-cookie", true));
        o.add_u32(0x20, parse_dur_u32(r, "mac-cookie-timeout", 259_200));
        o.add_bool(STD_DEFAULT, is_default);
        if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
        o
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_USER_PROFILES);
            let pools = g.backend().list_pools();
            let mut objs = Vec::new();
            if !rows
                .iter()
                .any(|r| r.get("name").map(String::as_str) == Some("default"))
            {
                let mut def = BTreeMap::new();
                def.insert("name".into(), "default".into());
                def.insert("shared-users".into(), "1".into());
                objs.push(encode(&def, DEFAULT_UPROF_ID, true, &pools));
            }
            for (i, r) in rows.iter().enumerate() {
                let is_def = r.get("name").map(String::as_str) == Some("default");
                objs.push(encode(
                    r,
                    if is_def {
                        DEFAULT_UPROF_ID
                    } else {
                        row_obj_id(r, i)
                    },
                    is_def,
                    &pools,
                ));
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let pools = g.backend().list_pools();
            let existing = g.backend().list_generic(HS_USER_PROFILES);
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(0x01)
                    .or_else(|| msg.get_text(STD_NAME))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("uprof{}", existing.len() + 1)),
            );
            row.insert(
                "address-pool".into(),
                pool_name_from_id(msg.get_u32(0x13).unwrap_or(0), &pools),
            );
            row.insert(
                "session-timeout".into(),
                msg.get_u32(0x02).unwrap_or(0).to_string(),
            );
            if let Some(v) = msg.get_u32(0x03) {
                row.insert("idle-timeout".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x0E) {
                row.insert("keepalive-timeout".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x20) {
                row.insert("mac-cookie-timeout".into(), v.to_string());
            }
            row.insert(
                "shared-users".into(),
                msg.get_u32(0x0F).unwrap_or(1).to_string(),
            );
            if let Some(rl) = msg.get_text(0x10) {
                row.insert("rate-limit".into(), rl);
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(HS_USER_PROFILES, row) {
                Ok(id) => {
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_USER_PROFILES);
            let pools = g.backend().list_pools();
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(0x01) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x13) {
                        p.insert("address-pool".into(), pool_name_from_id(v, &pools));
                    }
                    if let Some(v) = msg.get_u32(0x02) {
                        p.insert("session-timeout".into(), v.to_string());
                    }
                    // [C-13] Persist idle-timeout, keepalive-timeout, mac-cookie-timeout on STD_SET
                    if let Some(v) = msg.get_u32(0x03) {
                        p.insert("idle-timeout".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x0E) {
                        p.insert("keepalive-timeout".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x20) {
                        p.insert("mac-cookie-timeout".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x0F) {
                        p.insert("shared-users".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_text(0x10) {
                        p.insert("rate-limit".into(), v);
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(HS_USER_PROFILES, &raw_id, p);
                    }
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_USER_PROFILES);
            for id in &ids {
                if *id == DEFAULT_UPROF_ID {
                    continue;
                }
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_USER_PROFILES, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 6. Active Sessions ([63, 13]) & Hosts ([63, 8]) & Cookies ([63, 5])
// ============================================================================

pub(crate) fn handle_hotspot_active<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_ACTIVE);
            let servers = g.backend().list_generic(HS_SERVERS);
            let now = now_epoch();
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_obj_id(r, i));
                    o.add_u32(
                        0x12,
                        server_id_from_name(
                            r.get("server").map(String::as_str).unwrap_or(""),
                            &servers,
                        ),
                    );
                    o.add_string(0x01, r.get("user").map(String::as_str).unwrap_or(""));
                    if let Some(ip_s) = r.get("address")
                        && let Ok(ip) = Ipv4Addr::from_str(ip_s.trim())
                    {
                        o.add_u32(0x02, ipv4_to_le_u32(ip));
                    }
                    if let Some(mac) = r.get("mac-address").and_then(|s| parse_mac_bytes(s)) {
                        o.add_raw(0x0B, mac.to_vec());
                    }
                    o.add_string(
                        0x13,
                        r.get("login-by").map(String::as_str).unwrap_or("http-pap"),
                    );
                    let started = parse_u64(r, "started-epoch", now);
                    o.add_u32(0x03, now.saturating_sub(started) as u32);
                    o.add_bool(0x06, parse_yes(r, "radius", false));
                    o.add_bool(STD_DYNAMIC, true);
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_ACTIVE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_ACTIVE, &raw_id);
                }
            }
            sync_hotspot_fw_if_live(&g);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_hotspot_hosts<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let g = engine.lock().expect("engine mutex poisoned");
            let snap = g.backend().snapshot();
            let servers = g.backend().list_generic(HS_SERVERS);
            let hosts = list_live_hosts(&snap.generic_tables);
            let objs: Vec<M2Message> = hosts
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_obj_id(r, i));
                    if let Some(mac) = r.get("mac-address").and_then(|s| parse_mac_bytes(s)) {
                        o.add_raw(0x01, mac.to_vec());
                    }
                    if let Some(ip_s) = r.get("address")
                        && let Ok(ip) = Ipv4Addr::from_str(ip_s.trim())
                    {
                        let le = ipv4_to_le_u32(ip);
                        o.add_u32(0x02, le);
                        o.add_u32(0x03, le);
                    }
                    o.add_u32(
                        0x07,
                        server_id_from_name(
                            r.get("server").map(String::as_str).unwrap_or(""),
                            &servers,
                        ),
                    );
                    o.add_bool(0x06, parse_yes(r, "authorized", false));
                    o.add_bool(0x08, parse_yes(r, "bypassed", false));
                    o.add_bool(STD_DYNAMIC, true);
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_hotspot_cookies<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(HS_COOKIES);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_obj_id(r, i));
                    o.add_string(0x03, r.get("user").map(String::as_str).unwrap_or(""));
                    if let Some(mac) = r.get("mac-address").and_then(|s| parse_mac_bytes(s)) {
                        o.add_raw(0x02, mac.to_vec());
                    }
                    o.add_u32(0x06, parse_u32(r, "expires-in", 86_400));
                    o.add_bool(0x08, parse_yes(r, "mac-cookie", false));
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_COOKIES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_COOKIES, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 7. IP Bindings ([63, 10]) & Service Ports ([63, 9])
// ============================================================================

pub(crate) fn handle_hotspot_ip_bindings<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let type_to_code = |t: &str| match t {
        "bypassed" => 1u32,
        "blocked" => 2u32,
        _ => 0u32,
    };
    let code_to_type = |c: u32| match c {
        1 => "bypassed",
        2 => "blocked",
        _ => "regular",
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_IP_BINDINGS);
            let servers = g.backend().list_generic(HS_SERVERS);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_obj_id(r, i));
                    if let Some(mac) = r.get("mac-address").and_then(|s| parse_mac_bytes(s)) {
                        o.add_raw(0x01, mac.to_vec());
                    }
                    if let Some(ip_s) = r.get("address")
                        && let Ok(ip) =
                            Ipv4Addr::from_str(ip_s.split('/').next().unwrap_or("").trim())
                    {
                        o.add_u32(0x07, ipv4_to_le_u32(ip));
                    }
                    if let Some(ip_s) = r.get("to-address")
                        && let Ok(ip) = Ipv4Addr::from_str(ip_s.trim())
                    {
                        o.add_u32(0x03, ipv4_to_le_u32(ip));
                    }
                    o.add_u32(
                        0x05,
                        server_id_from_name(
                            r.get("server").map(String::as_str).unwrap_or("all"),
                            &servers,
                        ),
                    );
                    o.add_u32(
                        0x06,
                        type_to_code(r.get("type").map(String::as_str).unwrap_or("regular")),
                    );
                    o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let servers = g.backend().list_generic(HS_SERVERS);
            let mut row = BTreeMap::new();
            if let Some(mac) = msg.get_raw(0x01) {
                let ms = format_mac_bytes(mac);
                if !ms.is_empty() {
                    row.insert("mac-address".into(), ms);
                }
            }
            if let Some(ip) = msg.get_u32(0x07).filter(|&v| v != 0) {
                row.insert("address".into(), le_u32_to_ipv4(ip).to_string());
            }
            if let Some(ip) = msg.get_u32(0x03).filter(|&v| v != 0) {
                row.insert("to-address".into(), le_u32_to_ipv4(ip).to_string());
            }
            row.insert(
                "server".into(),
                server_name_from_id(msg.get_u32(0x05).unwrap_or(0), &servers),
            );
            row.insert(
                "type".into(),
                code_to_type(msg.get_u32(0x06).unwrap_or(0)).into(),
            );
            row.insert(
                "disabled".into(),
                if msg.get_bool(STD_DISABLED).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(HS_IP_BINDINGS, row) {
                Ok(id) => {
                    sync_hotspot_fw_if_live(&g);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_IP_BINDINGS);
            let servers = g.backend().list_generic(HS_SERVERS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(mac) = msg.get_raw(0x01) {
                        p.insert("mac-address".into(), format_mac_bytes(mac));
                    }
                    if let Some(ip) = msg.get_u32(0x07) {
                        p.insert("address".into(), le_u32_to_ipv4(ip).to_string());
                    }
                    if let Some(ip) = msg.get_u32(0x03) {
                        p.insert("to-address".into(), le_u32_to_ipv4(ip).to_string());
                    }
                    if let Some(v) = msg.get_u32(0x05) {
                        p.insert("server".into(), server_name_from_id(v, &servers));
                    }
                    if let Some(v) = msg.get_u32(0x06) {
                        p.insert("type".into(), code_to_type(v).into());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(HS_IP_BINDINGS, &raw_id, p);
                    }
                }
            }
            sync_hotspot_fw_if_live(&g);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_IP_BINDINGS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_IP_BINDINGS, &raw_id);
                }
            }
            sync_hotspot_fw_if_live(&g);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_hotspot_service_ports<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(HS_SERVICE_PORTS);
            let mut objs = Vec::new();
            if rows.is_empty() {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, 1);
                o.add_string(STD_NAME, "ftp");
                o.add_u32_array(0x02, vec![21]);
                o.add_bool(STD_DISABLED, false);
                objs.push(o);
            } else {
                for (i, r) in rows.iter().enumerate() {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_obj_id(r, i));
                    o.add_string(STD_NAME, r.get("name").map(String::as_str).unwrap_or("ftp"));
                    let ports: Vec<u32> = r
                        .get("ports")
                        .map(|s| s.split(',').filter_map(|p| p.trim().parse().ok()).collect())
                        .unwrap_or_else(|| vec![21]);
                    o.add_u32_array(0x02, ports);
                    o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
                    objs.push(o);
                }
            }
            list_reply(msg, objs)
        }
        STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert("name".into(), "ftp".into());
            if let Some(ports) = msg.get_u32_array(0x02) {
                let csv: Vec<String> = ports.iter().map(ToString::to_string).collect();
                row.insert("ports".into(), csv.join(","));
            }
            if let Some(v) = msg.get_bool(STD_DISABLED) {
                row.insert("disabled".into(), if v { "yes" } else { "no" }.into());
            }
            let _ = g.set_generic_singleton(HS_SERVICE_PORTS, row);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 8. Walled Garden ([96, 4]) & Walled Garden IP List ([63, 12])
// ============================================================================

pub(crate) fn handle_hotspot_walled_garden<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_WALLED_GARDEN);
            let servers = g.backend().list_generic(HS_SERVERS);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_obj_id(r, i));
                    let act = if r.get("action").map(String::as_str) == Some("deny") {
                        1u32
                    } else {
                        0u32
                    };
                    o.add_u32(0xBC6, act);
                    if let Some(srv) = r.get("server").filter(|s| !s.is_empty() && *s != "all") {
                        o.add_u32(0xBC3, server_id_from_name(srv, &servers));
                    }
                    if let Some(h) = r.get("dst-host").filter(|s| !s.is_empty()) {
                        o.add_string(0xBBF, h);
                    }
                    if let Some(p) = r.get("path").filter(|s| !s.is_empty()) {
                        o.add_string(0xBC0, p);
                    }
                    if let Some(m) = r.get("method").filter(|s| !s.is_empty()) {
                        o.add_string(0xBC1, m);
                    }
                    o.add_u32(0x63, parse_u32(r, "hits", 0));
                    o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let servers = g.backend().list_generic(HS_SERVERS);
            let mut row = BTreeMap::new();
            row.insert(
                "action".into(),
                if msg.get_u32(0xBC6).unwrap_or(0) == 1 {
                    "deny"
                } else {
                    "allow"
                }
                .into(),
            );
            if let Some(sid) = msg.get_u32(0xBC3) {
                row.insert("server".into(), server_name_from_id(sid, &servers));
            }
            if let Some(v) = msg.get_text(0xBBF) {
                row.insert("dst-host".into(), v);
            }
            if let Some(v) = msg.get_text(0xBC0) {
                row.insert("path".into(), v);
            }
            if let Some(v) = msg.get_text(0xBC1) {
                row.insert("method".into(), v);
            }
            row.insert(
                "disabled".into(),
                if msg.get_bool(STD_DISABLED).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(HS_WALLED_GARDEN, row) {
                Ok(id) => {
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_WALLED_GARDEN);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_u32(0xBC6) {
                        p.insert(
                            "action".into(),
                            if v == 1 { "deny" } else { "allow" }.into(),
                        );
                    }
                    if let Some(v) = msg.get_text(0xBBF) {
                        p.insert("dst-host".into(), v);
                    }
                    if let Some(v) = msg.get_text(0xBC0) {
                        p.insert("path".into(), v);
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(HS_WALLED_GARDEN, &raw_id, p);
                    }
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_WALLED_GARDEN);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_WALLED_GARDEN, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_hotspot_walled_garden_ip<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let act_to_code = |a: &str| match a {
        "drop" => 10u32,
        "reject" => 11u32,
        _ => 0u32,
    };
    let code_to_act = |c: u32| match c {
        10 => "drop",
        11 => "reject",
        _ => "accept",
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_WALLED_GARDEN_IP);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_obj_id(r, i));
                    o.add_u32(
                        0x28,
                        act_to_code(r.get("action").map(String::as_str).unwrap_or("accept")),
                    );
                    if let Some(src) = r.get("src-address")
                        && let Ok(ip) =
                            Ipv4Addr::from_str(src.split('/').next().unwrap_or("").trim())
                    {
                        o.add_u32(0x32, ipv4_to_le_u32(ip));
                    }
                    if let Some(dst) = r.get("dst-address")
                        && let Ok(ip) =
                            Ipv4Addr::from_str(dst.split('/').next().unwrap_or("").trim())
                    {
                        o.add_u32(0x34, ipv4_to_le_u32(ip));
                    }
                    if let Some(h) = r.get("dst-host").filter(|s| !s.is_empty()) {
                        o.add_string(0x7D2, h);
                    }
                    o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "action".into(),
                code_to_act(msg.get_u32(0x28).unwrap_or(0)).into(),
            );
            if let Some(ip) = msg.get_u32(0x32).filter(|&v| v != 0) {
                row.insert("src-address".into(), le_u32_to_ipv4(ip).to_string());
            }
            if let Some(ip) = msg.get_u32(0x34).filter(|&v| v != 0) {
                row.insert("dst-address".into(), le_u32_to_ipv4(ip).to_string());
            }
            if let Some(h) = msg.get_text(0x7D2) {
                row.insert("dst-host".into(), h);
            }
            // [C-10] Forward protocol and dst-port/src-port from WinBox Walled Garden IP
            if let Some(p) = msg.get_u32(0x0B) {
                let pname = match p {
                    6 => "tcp".to_string(),
                    17 => "udp".to_string(),
                    1 => "icmp".to_string(),
                    other => other.to_string(),
                };
                row.insert("protocol".into(), pname);
            } else if let Some(ps) = msg.get_text(0x0B).filter(|s| !s.is_empty()) {
                row.insert("protocol".into(), ps);
            }
            if let Some(dp) = msg
                .get_text(0x63)
                .or_else(|| msg.get_text(0x7D4))
                .filter(|s| !s.is_empty())
            {
                row.insert("dst-port".into(), dp);
            } else if let Some(arr) = msg.get_u32_array(0x63)
                && !arr.is_empty()
            {
                let ports: Vec<String> = arr
                    .chunks(2)
                    .map(|c| {
                        if c.len() == 2 && c[1] > c[0] {
                            format!("{}-{}", c[0], c[1])
                        } else {
                            c[0].to_string()
                        }
                    })
                    .collect();
                row.insert("dst-port".into(), ports.join(","));
            }
            if let Some(sp) = msg
                .get_text(0x62)
                .or_else(|| msg.get_text(0x7D3))
                .filter(|s| !s.is_empty())
            {
                row.insert("src-port".into(), sp);
            }
            row.insert(
                "disabled".into(),
                if msg.get_bool(STD_DISABLED).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(HS_WALLED_GARDEN_IP, row) {
                Ok(id) => {
                    sync_hotspot_fw_if_live(&g);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_WALLED_GARDEN_IP);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_u32(0x28) {
                        p.insert("action".into(), code_to_act(v).into());
                    }
                    if let Some(ip) = msg.get_u32(0x32) {
                        p.insert("src-address".into(), le_u32_to_ipv4(ip).to_string());
                    }
                    if let Some(ip) = msg.get_u32(0x34) {
                        p.insert("dst-address".into(), le_u32_to_ipv4(ip).to_string());
                    }
                    if let Some(h) = msg.get_text(0x7D2) {
                        p.insert("dst-host".into(), h);
                    }
                    if let Some(proto_n) = msg.get_u32(0x0B) {
                        let pname = match proto_n {
                            6 => "tcp".to_string(),
                            17 => "udp".to_string(),
                            1 => "icmp".to_string(),
                            other => other.to_string(),
                        };
                        p.insert("protocol".into(), pname);
                    } else if let Some(ps) = msg.get_text(0x0B) {
                        p.insert("protocol".into(), ps);
                    }
                    if let Some(dp) = msg.get_text(0x63).or_else(|| msg.get_text(0x7D4)) {
                        p.insert("dst-port".into(), dp);
                    }
                    if let Some(sp) = msg.get_text(0x62).or_else(|| msg.get_text(0x7D3)) {
                        p.insert("src-port".into(), sp);
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(HS_WALLED_GARDEN_IP, &raw_id, p);
                    }
                }
            }
            sync_hotspot_fw_if_live(&g);
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(HS_WALLED_GARDEN_IP);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(HS_WALLED_GARDEN_IP, &raw_id);
                }
            }
            sync_hotspot_fw_if_live(&g);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}
