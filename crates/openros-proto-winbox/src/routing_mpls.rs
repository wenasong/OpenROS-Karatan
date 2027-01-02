//! Complete WinBox 4 backend handlers for **BGP (BIRD 3)**, **MPLS / LDP (FRR)**, and **Routing Filters (BIRD 3)**,
//! wired directly to **BIRD 3** (`bird`, `birdc`), **FRR** (`ldpd`, `ospfd`, `zebra`, `vtysh`), and Linux kernel MPLS forwarding.
//!
//! - **BGP (BIRD 3)**:
//!   - `[44, 48]` Instances (`routing/bgp/instance`)
//!   - `[44, 32]` Templates (`routing/bgp/template`)
//!   - `[44, 34]` Connections (`routing/bgp/connection`)
//!   - `[44, 33]` Sessions (live `birdc show protocols all`)
//!   - `[44, 44]` VPN (`routing/bgp/vpn`)
//! - **Routing Filters (BIRD 3)**:
//!   - `[44, 81]` Filter Rules (`routing/filter/rule`)
//! - **MPLS / LDP (FRR)**:
//!   - `[44, 144]` LDP Instance (`mpls/ldp`)
//!   - `[44, 145]` LDP Interface (`mpls/ldp/interface`)
//!   - `[44, 146]` LDP Neighbor (`mpls/ldp/neighbor` + live `vtysh`)
//!   - `[44, 149]` Accept Filter (`mpls/ldp/accept-filter`)
//!   - `[44, 150]` Advertise Filter (`mpls/ldp/advertise-filter`)
//!   - `[44, 151]` MPLS Interface (`mpls/interface`)
//!   - `[44, 152]` Remote Mapping (`mpls/ldp/remote-mapping` + live `vtysh`)
//!   - `[44, 153]` Local Mapping (`mpls/ldp/local-mapping` + live `vtysh`)
//!   - `[44, 162]` Forwarding Table (live `ip -M route show` / `vtysh`)
//!   - `[20, 127]` MPLS Mangle (`mpls/mangle`)

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_sys::SystemBackend;

use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, M2Message, STD_ADD, STD_COMMENT, STD_CURSOR, STD_DEFAULT,
    STD_DISABLED, STD_DYNAMIC, STD_GET, STD_ID, STD_LIST, STD_NAME, STD_NEXT, STD_REMOVE, STD_SET,
};
use crate::{base_reply, error_reply, ipv4_to_le_u32, le_u32_to_ipv4, list_reply, stable_obj_id};

const BGP_INSTANCES: &str = "routing/bgp/instance";
const BGP_TEMPLATES: &str = "routing/bgp/template";
const BGP_CONNECTIONS: &str = "routing/bgp/connection";
const BGP_VPN: &str = "routing/bgp/vpn";
const FILTER_RULES: &str = "routing/filter/rule";

const MPLS_LDP: &str = "mpls/ldp";
const MPLS_LDP_IFACE: &str = "mpls/ldp/interface";
const MPLS_LDP_NEIGH: &str = "mpls/ldp/neighbor";
const MPLS_ACCEPT_FILTER: &str = "mpls/ldp/accept-filter";
const MPLS_ADVERTISE_FILTER: &str = "mpls/ldp/advertise-filter";
const MPLS_IFACE: &str = "mpls/interface";
const MPLS_LOCAL_MAP: &str = "mpls/ldp/local-mapping";
const MPLS_REMOTE_MAP: &str = "mpls/ldp/remote-mapping";
const MPLS_MANGLE: &str = "mpls/mangle";

fn is_live_router<B: SystemBackend>(engine: &Engine<B>) -> bool {
    engine.files_dir() == Path::new("/rw/files")
}

fn sync_frr_if_live<B: SystemBackend>(engine: &Engine<B>) {
    if !is_live_router(engine) {
        return;
    }
    let snap = engine.backend().snapshot();
    let _ = openros_routing::apply_routing_from_tables(&snap.generic_tables);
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

fn encode_addr_submsg(addr: &str) -> M2Message {
    let mut m = M2Message::new();
    let trimmed = addr.trim();
    let (ip_part, prefix_opt) = match trimmed.split_once('/') {
        Some((a, p)) => (a.trim(), p.trim().parse::<u8>().ok()),
        None => (trimmed, None),
    };
    if let Ok(ip4) = Ipv4Addr::from_str(ip_part) {
        m.add_u32(0xFEFF1F, 1);
        m.add_u32(0xFEFF20, ipv4_to_le_u32(ip4));
        if let Some(p) = prefix_opt {
            m.add_u32(0xFEFF22, u32::from(p));
        }
    } else if let Ok(ip6) = Ipv6Addr::from_str(ip_part) {
        m.add_u32(0xFEFF1F, 2);
        m.add_ip6(0xFEFF21, ip6.octets());
        if let Some(p) = prefix_opt {
            m.add_u32(0xFEFF22, u32::from(p));
        }
    } else if !trimmed.is_empty() {
        m.add_u32(0xFEFF1F, 0);
        m.add_string(0xFEFF26, trimmed);
    }
    m
}

fn decode_addr_submsg(sub: &M2Message) -> Option<String> {
    let prefix = sub.get_u32(0xFEFF22);
    if let Some(ip4) = sub.get_u32(0xFEFF20) {
        let base = le_u32_to_ipv4(ip4).to_string();
        return Some(match prefix {
            Some(p) if p <= 32 => format!("{base}/{p}"),
            _ => base,
        });
    }
    if let Some(ip6) = sub.get_ip6(0xFEFF21) {
        let base = Ipv6Addr::from(ip6).to_string();
        return Some(match prefix {
            Some(p) if p <= 128 => format!("{base}/{p}"),
            _ => base,
        });
    }
    if let Some(host) = sub.get_text(0xFEFF26).filter(|s| !s.is_empty()) {
        return Some(host);
    }
    None
}

fn decode_multi_addrs(msg: &M2Message, field_id: u32) -> Option<String> {
    let arr = msg.get_msg_array(field_id)?;
    let list: Vec<String> = arr.iter().filter_map(decode_addr_submsg).collect();
    Some(list.join(","))
}

fn encode_multi_addrs(csv: &str) -> Vec<M2Message> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(encode_addr_submsg)
        .collect()
}

fn iface_id_from_name(name: &str, ifaces: &[openros_sys::InterfaceRecord]) -> u32 {
    if name.is_empty() || name == "all" {
        return 0;
    }
    ifaces
        .iter()
        .find(|i| i.name == name)
        .map(|i| crate::stable_iface_id(&i.name))
        .unwrap_or(0)
}

fn iface_name_from_id(id: u32, ifaces: &[openros_sys::InterfaceRecord]) -> String {
    if id == 0 {
        return "all".into();
    }
    crate::find_iface_by_id(ifaces, id)
        .map(|i| i.name.clone())
        .unwrap_or_else(|| "all".into())
}

// ============================================================================
// 1. BGP Instances ([44, 48])
// ============================================================================

pub(crate) fn handle_bgp_instances<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("bgp-instance1"),
        );
        o.add_u32(0x2C3002, parse_u32(r, "routing-table-id", 1)); // main
        o.add_u32(0x2C3001, parse_u32(r, "vrf-id", 1)); // main
        if let Some(rid) = r.get("router-id").and_then(|s| Ipv4Addr::from_str(s).ok()) {
            o.add_u32(0x2C3004, ipv4_to_le_u32(rid));
        }
        let asn = parse_u32(r, "as", 65530);
        if asn > 0 {
            o.add_u32(0x2C3005, asn);
        }
        if let Some(cid) = r.get("cluster-id").and_then(|s| Ipv4Addr::from_str(s).ok()) {
            o.add_u32(0x2C3007, ipv4_to_le_u32(cid));
        }
        o.add_bool(0x2C3008, parse_yes(r, "ignore-as-path-len", false));
        let mp = parse_u32(r, "multipath", 0);
        if mp > 0 {
            o.add_u32(0x2C3009, mp);
        }
        o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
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
                .list_generic(BGP_INSTANCES);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(BGP_INSTANCES);
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "BGP instance not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i).fields);
            rep
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let count = g.backend().list_generic(BGP_INSTANCES).len();
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("bgp-instance{}", count + 1)),
            );
            row.insert(
                "routing-table-id".into(),
                msg.get_u32(0x2C3002).unwrap_or(1).to_string(),
            );
            row.insert(
                "vrf-id".into(),
                msg.get_u32(0x2C3001).unwrap_or(1).to_string(),
            );
            if let Some(rid) = msg.get_u32(0x2C3004) {
                row.insert("router-id".into(), le_u32_to_ipv4(rid).to_string());
            }
            if let Some(asn) = msg.get_u32(0x2C3005).or_else(|| msg.get_u32(0x2C3006)) {
                row.insert("as".into(), asn.to_string());
            }
            if let Some(cid) = msg.get_u32(0x2C3007) {
                row.insert("cluster-id".into(), le_u32_to_ipv4(cid).to_string());
            }
            row.insert(
                "ignore-as-path-len".into(),
                if msg.get_bool(0x2C3008).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(mp) = msg.get_u32(0x2C3009) {
                row.insert("multipath".into(), mp.to_string());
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
            match g.add_generic_entry(BGP_INSTANCES, row) {
                Ok(id) => {
                    sync_frr_if_live(&g);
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
            let rows = g.backend().list_generic(BGP_INSTANCES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x2C3002) {
                        p.insert("routing-table-id".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C3001) {
                        p.insert("vrf-id".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C3004) {
                        p.insert("router-id".into(), le_u32_to_ipv4(v).to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C3005).or_else(|| msg.get_u32(0x2C3006)) {
                        p.insert("as".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C3007) {
                        p.insert("cluster-id".into(), le_u32_to_ipv4(v).to_string());
                    }
                    if let Some(v) = msg.get_bool(0x2C3008) {
                        p.insert(
                            "ignore-as-path-len".into(),
                            if v { "yes" } else { "no" }.into(),
                        );
                    }
                    if let Some(v) = msg.get_u32(0x2C3009) {
                        p.insert("multipath".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(BGP_INSTANCES, &raw_id, p);
                    }
                }
            }
            sync_frr_if_live(&g);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(BGP_INSTANCES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(BGP_INSTANCES, &raw_id);
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

// ============================================================================
// 2. BGP Templates ([44, 32])
// ============================================================================

pub(crate) fn handle_bgp_templates<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode_all = |rows: &[BTreeMap<String, String>]| {
        let mut objs = Vec::new();
        if !rows
            .iter()
            .any(|r| r.get("name").map(String::as_str) == Some("default"))
        {
            let mut def = M2Message::new();
            def.add_u32(STD_ID, 1);
            def.add_string(STD_NAME, "default");
            def.add_u32(0x2C3005, 65530);
            def.add_u32(0x2C200E, 1); // ipv4
            def.add_u32(0x2C2006, 1); // main
            def.add_u32(0x2C3001, 1); // main
            def.add_bool(STD_DEFAULT, true);
            objs.push(def);
        }
        for (i, r) in rows.iter().enumerate() {
            let mut o = M2Message::new();
            let raw = row_obj_id(r, i);
            let name = r.get("name").map(String::as_str).unwrap_or("template1");
            o.add_u32(
                STD_ID,
                if name == "default" {
                    1
                } else if raw == 1 {
                    2
                } else {
                    raw
                },
            );
            o.add_string(STD_NAME, name);
            o.add_u32(0x2C3005, parse_u32(r, "as", 65530));
            o.add_u32(0x2C200E, parse_u32(r, "afi", 1));
            o.add_bool(0x2C201E, parse_yes(r, "multihop", false));
            o.add_bool(0x2C201F, parse_yes(r, "use-bfd", false));
            o.add_u32(0x2C2016, parse_u32(r, "hold-time", 180));
            o.add_u32(0x2C2015, parse_u32(r, "keepalive-time", 60));
            o.add_u32(0x2C2006, parse_u32(r, "routing-table-id", 1));
            o.add_u32(0x2C3001, parse_u32(r, "vrf-id", 1));
            if let Some(f) = r.get("input-filter").filter(|s| !s.is_empty()) {
                o.add_string(0x2C202A, f);
            }
            if let Some(f) = r.get("output-filter").filter(|s| !s.is_empty()) {
                o.add_string(0x2C2019, f);
            }
            o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
            if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                o.add_string(STD_COMMENT, c);
            }
            objs.push(o);
        }
        objs
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(BGP_TEMPLATES);
            list_reply(msg, encode_all(&rows))
        }
        STD_GET => {
            let Some(want) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(BGP_TEMPLATES);
            if let Some(found) = encode_all(&rows)
                .into_iter()
                .find(|o| o.get_u32(STD_ID) == Some(want))
            {
                let mut rep = base_reply(msg);
                rep.fields.extend(found.fields);
                return rep;
            }
            error_reply(msg, ERR_NO_ITEM, "BGP template not found")
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let count = g.backend().list_generic(BGP_TEMPLATES).len();
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("template{}", count + 1)),
            );
            row.insert(
                "as".into(),
                msg.get_u32(0x2C3005)
                    .or_else(|| msg.get_u32(0x2C3006))
                    .unwrap_or(65530)
                    .to_string(),
            );
            row.insert("afi".into(), msg.get_u32(0x2C200E).unwrap_or(1).to_string());
            row.insert(
                "multihop".into(),
                if msg.get_bool(0x2C201E).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "use-bfd".into(),
                if msg.get_bool(0x2C201F).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "hold-time".into(),
                msg.get_u32(0x2C2016).unwrap_or(180).to_string(),
            );
            row.insert(
                "keepalive-time".into(),
                msg.get_u32(0x2C2015).unwrap_or(60).to_string(),
            );
            if let Some(v) = msg.get_text(0x2C202A) {
                row.insert("input-filter".into(), v);
            }
            if let Some(v) = msg.get_text(0x2C2019) {
                row.insert("output-filter".into(), v);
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
            match g.add_generic_entry(BGP_TEMPLATES, row) {
                Ok(id) => {
                    sync_frr_if_live(&g);
                    let oid = stable_obj_id(&id);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, if oid == 1 { 2 } else { oid });
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(BGP_TEMPLATES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x2C3005).or_else(|| msg.get_u32(0x2C3006)) {
                        p.insert("as".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x2C201E) {
                        p.insert("multihop".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(0x2C201F) {
                        p.insert("use-bfd".into(), if v { "yes" } else { "no" }.into());
                    }
                    // [C-13] Persist all BGP connection fields displayed in LIST
                    if let Some(v) = msg.get_u32(0x2C2209) {
                        p.insert("remote-port".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C2206) {
                        p.insert("local-role".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x2C201E) {
                        p.insert("multihop".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(0x2C2204) {
                        p.insert("connect".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(0x2C2205) {
                        p.insert("listen".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_u32(0x2C2016) {
                        p.insert("hold-time".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C2015) {
                        p.insert("keepalive-time".into(), v.to_string());
                    }
                    if let Some(la) = msg.get_msg(0x2C2201).and_then(decode_addr_submsg) {
                        p.insert("local-address".into(), la);
                    }
                    if let Some(v) = msg.get_text(0x2C202A) {
                        p.insert("input-filter".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x2C2019) {
                        p.insert("output-filter".into(), v);
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(BGP_TEMPLATES, &raw_id, p);
                    }
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(BGP_TEMPLATES);
            for id in &ids {
                if *id == 1 {
                    continue;
                }
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(BGP_TEMPLATES, &raw_id);
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

// ============================================================================
// 3. BGP Connections ([44, 34]) — Full CRUD + FRR bgpd Sync
// ============================================================================

pub(crate) fn handle_bgp_connections<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode =
        |r: &BTreeMap<String, String>, idx: usize, instances: &[BTreeMap<String, String>]| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, row_obj_id(r, idx));
            o.add_string(
                STD_NAME,
                r.get("name").map(String::as_str).unwrap_or("bgp1"),
            );
            if let Some(iname) = r.get("instance").filter(|s| !s.is_empty())
                && let Some((ii, ir)) = instances
                    .iter()
                    .enumerate()
                    .find(|(_, x)| x.get("name").map(String::as_str) == Some(iname.as_str()))
            {
                o.add_u32(0x2C220A, row_obj_id(ir, ii));
            }
            let local_as = parse_u32(r, "local-as", parse_u32(r, "as", 0));
            if local_as > 0 {
                o.add_u32(0x2C3005, local_as);
            }
            let remote_as = parse_u32(r, "remote-as", parse_u32(r, "remote.as", 0));
            if remote_as > 0 {
                o.add_u32(0x2C2011, remote_as);
            }
            o.add_u32(0x2C200E, parse_u32(r, "afi", 1)); // ipv4
            if let Some(rid) = r.get("router-id").and_then(|s| Ipv4Addr::from_str(s).ok()) {
                o.add_u32(0x2C3004, ipv4_to_le_u32(rid));
            }
            if let Some(ra) = r
                .get("remote-address")
                .or_else(|| r.get("remote.address"))
                .filter(|s| !s.is_empty())
            {
                o.add_msg(0x2C2202, encode_addr_submsg(ra));
            }
            o.add_u32(0x2C2209, parse_u32(r, "remote-port", 179));
            if let Some(la) = r.get("local-address").filter(|s| !s.is_empty()) {
                o.add_msg(0x2C2201, encode_addr_submsg(la));
            }
            o.add_u32(0x2C2206, parse_u32(r, "local-role", 0));
            o.add_bool(0x2C201E, parse_yes(r, "multihop", false));
            o.add_bool(0x2C2204, parse_yes(r, "connect", true));
            o.add_bool(0x2C2205, parse_yes(r, "listen", true));
            o.add_bool(0x2C201F, parse_yes(r, "use-bfd", false));
            o.add_u32(
                0x2C2016,
                r.get("hold-time")
                    .map(|s| openros_engine::hotspot::parse_duration_secs(s) as u32)
                    .filter(|&v| v > 0)
                    .unwrap_or(180),
            );
            o.add_u32(
                0x2C2015,
                r.get("keepalive-time")
                    .map(|s| openros_engine::hotspot::parse_duration_secs(s) as u32)
                    .filter(|&v| v > 0)
                    .unwrap_or(60),
            );
            o.add_u32(0x2C2006, parse_u32(r, "routing-table-id", 1));
            o.add_u32(0x2C3001, parse_u32(r, "vrf-id", 1));
            if let Some(f) = r.get("input-filter").filter(|s| !s.is_empty()) {
                o.add_string(0x2C202A, f);
            }
            if let Some(f) = r.get("output-filter").filter(|s| !s.is_empty()) {
                o.add_string(0x2C2019, f);
            }
            o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
            if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                o.add_string(STD_COMMENT, c);
            }
            o
        };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let (rows, insts) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(BGP_CONNECTIONS),
                    g.backend().list_generic(BGP_INSTANCES),
                )
            };
            list_reply(
                msg,
                rows.iter()
                    .enumerate()
                    .map(|(i, r)| encode(r, i, &insts))
                    .collect(),
            )
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let (rows, insts) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(BGP_CONNECTIONS),
                    g.backend().list_generic(BGP_INSTANCES),
                )
            };
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "BGP connection not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i, &insts).fields);
            rep
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let count = g.backend().list_generic(BGP_CONNECTIONS).len();
            let insts = g.backend().list_generic(BGP_INSTANCES);
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("bgp{}", count + 1)),
            );
            if let Some(iid) = msg.get_u32(0x2C220A)
                && let Some(ir) = find_row_by_obj_id(&insts, iid)
                && let Some(iname) = ir.get("name")
            {
                row.insert("instance".into(), iname.clone());
            }
            if let Some(asn) = msg.get_u32(0x2C3005).or_else(|| msg.get_u32(0x2C3006)) {
                row.insert("local-as".into(), asn.to_string());
                row.insert("as".into(), asn.to_string());
            }
            if let Some(ras) = msg.get_u32(0x2C2011).or_else(|| msg.get_u32(0x2C2012)) {
                row.insert("remote-as".into(), ras.to_string());
                row.insert("remote.as".into(), ras.to_string());
            }
            if let Some(ra) = msg.get_msg(0x2C2202).and_then(decode_addr_submsg) {
                row.insert("remote-address".into(), ra.clone());
                row.insert("remote.address".into(), ra);
            }
            if let Some(la) = msg.get_msg(0x2C2201).and_then(decode_addr_submsg) {
                row.insert("local-address".into(), la);
            }
            if let Some(rid) = msg.get_u32(0x2C3004) {
                row.insert("router-id".into(), le_u32_to_ipv4(rid).to_string());
            }
            row.insert(
                "remote-port".into(),
                msg.get_u32(0x2C2209).unwrap_or(179).to_string(),
            );
            row.insert("afi".into(), msg.get_u32(0x2C200E).unwrap_or(1).to_string());
            row.insert(
                "local-role".into(),
                msg.get_u32(0x2C2206).unwrap_or(0).to_string(),
            );
            row.insert(
                "multihop".into(),
                if msg.get_bool(0x2C201E).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "connect".into(),
                if msg.get_bool(0x2C2204).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "listen".into(),
                if msg.get_bool(0x2C2205).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "use-bfd".into(),
                if msg.get_bool(0x2C201F).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(v) = msg.get_text(0x2C202A) {
                row.insert("input-filter".into(), v);
            }
            if let Some(v) = msg.get_text(0x2C2019) {
                row.insert("output-filter".into(), v);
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
            match g.add_generic_entry(BGP_CONNECTIONS, row) {
                Ok(id) => {
                    sync_frr_if_live(&g);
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
            let rows = g.backend().list_generic(BGP_CONNECTIONS);
            let insts = g.backend().list_generic(BGP_INSTANCES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(iid) = msg.get_u32(0x2C220A)
                        && let Some(ir) = find_row_by_obj_id(&insts, iid)
                        && let Some(iname) = ir.get("name")
                    {
                        p.insert("instance".into(), iname.clone());
                    }
                    if let Some(v) = msg.get_u32(0x2C3005).or_else(|| msg.get_u32(0x2C3006)) {
                        p.insert("local-as".into(), v.to_string());
                        p.insert("as".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C2011).or_else(|| msg.get_u32(0x2C2012)) {
                        p.insert("remote-as".into(), v.to_string());
                        p.insert("remote.as".into(), v.to_string());
                    }
                    if let Some(ra) = msg.get_msg(0x2C2202).and_then(decode_addr_submsg) {
                        p.insert("remote-address".into(), ra.clone());
                        p.insert("remote.address".into(), ra);
                    }
                    if let Some(rid) = msg.get_u32(0x2C3004) {
                        p.insert("router-id".into(), le_u32_to_ipv4(rid).to_string());
                    }
                    if let Some(v) = msg.get_bool(0x2C201F) {
                        p.insert("use-bfd".into(), if v { "yes" } else { "no" }.into());
                    }
                    // [C-13] Persist all BGP connection fields displayed in LIST
                    if let Some(v) = msg.get_u32(0x2C2209) {
                        p.insert("remote-port".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C2206) {
                        p.insert("local-role".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x2C201E) {
                        p.insert("multihop".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(0x2C2204) {
                        p.insert("connect".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(0x2C2205) {
                        p.insert("listen".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_u32(0x2C2016) {
                        p.insert("hold-time".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C2015) {
                        p.insert("keepalive-time".into(), v.to_string());
                    }
                    if let Some(la) = msg.get_msg(0x2C2201).and_then(decode_addr_submsg) {
                        p.insert("local-address".into(), la);
                    }
                    if let Some(v) = msg.get_text(0x2C202A) {
                        p.insert("input-filter".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x2C2019) {
                        p.insert("output-filter".into(), v);
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(BGP_CONNECTIONS, &raw_id, p);
                    }
                }
            }
            sync_frr_if_live(&g);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(BGP_CONNECTIONS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(BGP_CONNECTIONS, &raw_id);
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

// ============================================================================
// 4. BGP Sessions ([44, 33]) — Live BIRD 3 `birdc show protocols all`
// ============================================================================

pub(crate) fn handle_bgp_sessions<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let live = is_live_router(&engine.lock().expect("engine mutex poisoned"));
    match cmd {
        STD_LIST => {
            let mut objs = Vec::new();
            if live {
                let (cfg, tz_offset) = {
                    let g = engine.lock().expect("engine mutex poisoned");
                    (
                        openros_routing::routing_config_from_tables(
                            &g.backend().snapshot().generic_tables,
                        ),
                        g.system_tz_offset_secs(),
                    )
                };
                let chains = openros_routing::configured_chain_names(&cfg);
                let mut sessions = openros_routing::live_bird_bgp_sessions();
                openros_routing::humanize_session_filters(&mut sessions, &cfg);
                openros_routing::localize_session_times(&mut sessions, tz_offset);
                for (idx, sess) in sessions.into_iter().enumerate() {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, (idx + 1) as u32);
                    // Only real chains are shown; BIRD's own `REJECT`/`ACCEPT` defaults are not.
                    if chains.contains(&sess.input_filter) {
                        o.add_string(0x2C202A, &sess.input_filter);
                    }
                    if chains.contains(&sess.output_filter) {
                        o.add_string(0x2C2019, &sess.output_filter);
                    }
                    let display_name = if !sess.description.is_empty() {
                        sess.description.clone()
                    } else {
                        sess.protocol.clone()
                    };
                    o.add_string(STD_NAME, &display_name);
                    if !sess.neighbor_address.is_empty() {
                        o.add_msg(0x2C2202, encode_addr_submsg(&sess.neighbor_address));
                    }
                    o.add_u32(0x2C2011, sess.neighbor_as);
                    o.add_u32(0x2C3005, sess.local_as);
                    o.add_u32(0x2C210A, sess.imported_routes);
                    if let Ok(rid) = Ipv4Addr::from_str(&sess.neighbor_id) {
                        o.add_u32(0x2C3004, ipv4_to_le_u32(rid));
                    }
                    // Established flag
                    let established = sess.bgp_state.eq_ignore_ascii_case("established")
                        || sess.info.eq_ignore_ascii_case("established");
                    o.add_u32(0x2C200E, if established { 1 } else { 0 });
                    let status_note = format!(
                        "BIRD3 {} | in={} out={} pref={}",
                        if !sess.bgp_state.is_empty() {
                            &sess.bgp_state
                        } else {
                            &sess.state
                        },
                        sess.imported_routes,
                        sess.exported_routes,
                        sess.preferred_routes
                    );
                    o.add_string(STD_COMMENT, &status_note);
                    objs.push(o);
                }
            }
            list_reply(msg, objs)
        }
        1..=5 => {
            // Resend / Refresh / Clear session in BIRD 3
            if live {
                let _ = openros_routing::bird_action("reload", None);
            }
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

// ============================================================================
// 5. BGP VPN ([44, 44])
// ============================================================================

pub(crate) fn handle_bgp_vpn<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_u32(0x2C2C12, parse_u32(r, "instance-id", 0));
        o.add_string(
            0x2C2C04,
            r.get("route-distinguisher")
                .map(String::as_str)
                .unwrap_or(""),
        );
        o.add_u32(0x2C2C03, parse_u32(r, "vrf-id", 1));
        o.add_u32(0x2C2C07, parse_u32(r, "label-allocation-policy", 0));
        o.add_u32(0x2C2C08, parse_u32(r, "redistribute", 0));
        o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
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
                .list_generic(BGP_VPN);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "instance-id".into(),
                msg.get_u32(0x2C2C12).unwrap_or(0).to_string(),
            );
            row.insert(
                "route-distinguisher".into(),
                msg.get_text(0x2C2C04).unwrap_or_default(),
            );
            row.insert(
                "vrf-id".into(),
                msg.get_u32(0x2C2C03).unwrap_or(1).to_string(),
            );
            row.insert(
                "label-allocation-policy".into(),
                msg.get_u32(0x2C2C07).unwrap_or(0).to_string(),
            );
            row.insert(
                "redistribute".into(),
                msg.get_u32(0x2C2C08).unwrap_or(0).to_string(),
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
            match g.add_generic_entry(BGP_VPN, row) {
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
            let rows = g.backend().list_generic(BGP_VPN);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(0x2C2C04) {
                        p.insert("route-distinguisher".into(), v);
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(BGP_VPN, &raw_id, p);
                    }
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(BGP_VPN);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(BGP_VPN, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

// ============================================================================
// 6. Routing Filter Rules ([44, 81]) — Full CRUD + FRR Sync
// ============================================================================

/// Routing Filter chain names (`[44, 80]`): feeds the Input/Output Filter dropdowns of BGP
/// connections and templates. Chains come from filter rules and from BGP references.
pub(crate) fn handle_routing_filter_chains<B: SystemBackend>(
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let cfg = {
        let g = engine.lock().expect("engine mutex poisoned");
        openros_routing::routing_config_from_tables(&g.backend().snapshot().generic_tables)
    };
    let objs = openros_routing::configured_chain_names(&cfg)
        .into_iter()
        .map(|name| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, stable_obj_id(&name));
            o.add_string(STD_NAME, &name);
            o
        })
        .collect();
    list_reply(msg, objs)
}

pub(crate) fn handle_routing_filter_rules<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(0x2C5101, r.get("chain").map(String::as_str).unwrap_or(""));
        let rule_txt = r
            .get("rule")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| {
                let pfx = r.get("prefix").map(String::as_str).unwrap_or("0.0.0.0/0");
                let act = r.get("action").map(String::as_str).unwrap_or("accept");
                format!("if (dst in {pfx}) {{ {act}; }}")
            });
        o.add_string(0x2C5102, rule_txt);
        o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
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
                .list_generic(FILTER_RULES);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(FILTER_RULES);
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "Routing filter rule not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i).fields);
            rep
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "chain".into(),
                msg.get_text(0x2C5101).unwrap_or_else(|| "default".into()),
            );
            let rule = msg.get_text(0x2C5102).unwrap_or_else(|| "accept;".into());
            // OR-43: Store the RouterOS `rule` verbatim without forcing `prefix=0.0.0.0/0`
            // or naive `contains("reject")` so BIRD filter parsing respects the real rule.
            row.insert("rule".into(), rule);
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
            match g.add_generic_entry(FILTER_RULES, row) {
                Ok(id) => {
                    sync_frr_if_live(&g);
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
            let rows = g.backend().list_generic(FILTER_RULES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(0x2C5101) {
                        p.insert("chain".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x2C5102) {
                        // OR-43: Update `rule` verbatim without overwriting with naive action/prefix.
                        p.insert("rule".into(), v);
                        p.insert("prefix".into(), String::new());
                        p.insert("action".into(), String::new());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(FILTER_RULES, &raw_id, p);
                    }
                }
            }
            sync_frr_if_live(&g);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(FILTER_RULES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(FILTER_RULES, &raw_id);
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

// ============================================================================
// 7. MPLS LDP Instance ([44, 144])
// ============================================================================

pub(crate) fn handle_mpls_ldp_instances<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        if let Some(lsr) = r.get("lsr-id").and_then(|s| Ipv4Addr::from_str(s).ok()) {
            o.add_u32(0x2C9001, ipv4_to_le_u32(lsr));
        }
        o.add_u32(0x2C9007, parse_u32(r, "path-vector-limit", 255));
        o.add_u32(0x2C9008, parse_u32(r, "hop-limit", 255));
        o.add_bool(0x2C9006, parse_yes(r, "loop-detect", false));
        o.add_bool(0x2C9009, parse_yes(r, "use-explicit-null", false));
        o.add_bool(0x2C900A, parse_yes(r, "distribute-for-default", false));
        if let Some(ta) = r.get("transport-addresses").filter(|s| !s.is_empty()) {
            let msgs = encode_multi_addrs(ta);
            if !msgs.is_empty() {
                o.add_msg_array(0x2C9002, msgs);
            }
        }
        o.add_u32(0x2C900B, parse_u32(r, "vrf-id", 1)); // main
        o.add_u32(0x2C900C, parse_u32(r, "afi", 1)); // ipv4
        o.add_u32(0x2C900F, parse_u32(r, "preferred-afi", 0)); // ipv4
        o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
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
                .list_generic(MPLS_LDP);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(MPLS_LDP);
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "LDP instance not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i).fields);
            rep
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            let lsr = msg
                .get_u32(0x2C9001)
                .map(|v| le_u32_to_ipv4(v).to_string())
                .unwrap_or_else(|| "10.255.0.1".into());
            row.insert("lsr-id".into(), lsr);
            row.insert(
                "path-vector-limit".into(),
                msg.get_u32(0x2C9007).unwrap_or(255).to_string(),
            );
            row.insert(
                "hop-limit".into(),
                msg.get_u32(0x2C9008).unwrap_or(255).to_string(),
            );
            row.insert(
                "loop-detect".into(),
                if msg.get_bool(0x2C9006).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "use-explicit-null".into(),
                if msg.get_bool(0x2C9009).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "distribute-for-default".into(),
                if msg.get_bool(0x2C900A).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(ta) = decode_multi_addrs(msg, 0x2C9002) {
                row.insert("transport-addresses".into(), ta);
            }
            row.insert(
                "vrf-id".into(),
                msg.get_u32(0x2C900B).unwrap_or(1).to_string(),
            );
            row.insert("afi".into(), msg.get_u32(0x2C900C).unwrap_or(1).to_string());
            row.insert(
                "preferred-afi".into(),
                msg.get_u32(0x2C900F).unwrap_or(0).to_string(),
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
            match g.add_generic_entry(MPLS_LDP, row) {
                Ok(id) => {
                    sync_frr_if_live(&g);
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
            let rows = g.backend().list_generic(MPLS_LDP);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_u32(0x2C9001) {
                        p.insert("lsr-id".into(), le_u32_to_ipv4(v).to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C9007) {
                        p.insert("path-vector-limit".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C9008) {
                        p.insert("hop-limit".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x2C9006) {
                        p.insert("loop-detect".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(0x2C9009) {
                        p.insert(
                            "use-explicit-null".into(),
                            if v { "yes" } else { "no" }.into(),
                        );
                    }
                    if let Some(v) = msg.get_bool(0x2C900A) {
                        p.insert(
                            "distribute-for-default".into(),
                            if v { "yes" } else { "no" }.into(),
                        );
                    }
                    if let Some(ta) = decode_multi_addrs(msg, 0x2C9002) {
                        p.insert("transport-addresses".into(), ta);
                    }
                    if let Some(v) = msg.get_u32(0x2C900B) {
                        p.insert("vrf-id".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C900C) {
                        p.insert("afi".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(MPLS_LDP, &raw_id, p);
                    }
                }
            }
            sync_frr_if_live(&g);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(MPLS_LDP);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(MPLS_LDP, &raw_id);
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

// ============================================================================
// 8. MPLS LDP Interface ([44, 145])
// ============================================================================

pub(crate) fn handle_mpls_ldp_interfaces<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode =
        |r: &BTreeMap<String, String>, idx: usize, ifaces: &[openros_sys::InterfaceRecord]| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, row_obj_id(r, idx));
            let ifname = r.get("interface").map(String::as_str).unwrap_or("ether1");
            o.add_u32(0x2C9101, iface_id_from_name(ifname, ifaces));
            o.add_u32(0x2C9102, parse_u32(r, "hello-interval", 5));
            o.add_u32(0x2C9103, parse_u32(r, "hold-time", 15));
            if let Some(ta) = r.get("transport-addresses").filter(|s| !s.is_empty()) {
                let msgs = encode_multi_addrs(ta);
                if !msgs.is_empty() {
                    o.add_msg_array(0x2C9104, msgs);
                }
            }
            o.add_bool(0x2C9105, parse_yes(r, "accept-dynamic-neighbors", true));
            o.add_u32(0x2C9106, parse_u32(r, "afi", 1));
            o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
            if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                o.add_string(STD_COMMENT, c);
            }
            o
        };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(MPLS_LDP_IFACE),
                    g.backend().list_interfaces(),
                )
            };
            list_reply(
                msg,
                rows.iter()
                    .enumerate()
                    .map(|(i, r)| encode(r, i, &ifaces))
                    .collect(),
            )
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(MPLS_LDP_IFACE),
                    g.backend().list_interfaces(),
                )
            };
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "LDP interface not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i, &ifaces).fields);
            rep
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let mut row = BTreeMap::new();
            row.insert(
                "interface".into(),
                iface_name_from_id(msg.get_u32(0x2C9101).unwrap_or(1), &ifaces),
            );
            row.insert(
                "hello-interval".into(),
                msg.get_u32(0x2C9102).unwrap_or(5).to_string(),
            );
            row.insert(
                "hold-time".into(),
                msg.get_u32(0x2C9103).unwrap_or(15).to_string(),
            );
            if let Some(ta) = decode_multi_addrs(msg, 0x2C9104) {
                row.insert("transport-addresses".into(), ta);
            }
            row.insert(
                "accept-dynamic-neighbors".into(),
                if msg.get_bool(0x2C9105).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert("afi".into(), msg.get_u32(0x2C9106).unwrap_or(1).to_string());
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
            match g.add_generic_entry(MPLS_LDP_IFACE, row) {
                Ok(id) => {
                    sync_frr_if_live(&g);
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
            let ifaces = g.backend().list_interfaces();
            let rows = g.backend().list_generic(MPLS_LDP_IFACE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_u32(0x2C9101) {
                        p.insert("interface".into(), iface_name_from_id(v, &ifaces));
                    }
                    if let Some(v) = msg.get_u32(0x2C9102) {
                        p.insert("hello-interval".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x2C9103) {
                        p.insert("hold-time".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(MPLS_LDP_IFACE, &raw_id, p);
                    }
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(MPLS_LDP_IFACE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(MPLS_LDP_IFACE, &raw_id);
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

// ============================================================================
// 9. MPLS LDP Neighbors ([44, 146]), Filters ([44, 149/150]), MPLS Interface ([44, 151]),
//    Mappings ([44, 152/153]), Forwarding Table ([44, 162]), MPLS Mangle ([20, 127])
// ============================================================================

pub(crate) fn handle_mpls_ldp_neighbors<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let (rows, live) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (g.backend().list_generic(MPLS_LDP_NEIGH), is_live_router(&g))
            };
            let mut objs = Vec::new();
            for (i, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, row_obj_id(r, i));
                if let Some(t) = r.get("transport").filter(|s| !s.is_empty()) {
                    o.add_msg(0x2C9201, encode_addr_submsg(t));
                }
                o.add_bool(0x2C9202, parse_yes(r, "send-targeted", false));
                o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
                if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            if live
                && Path::new("/usr/bin/vtysh").exists()
                && let Ok(out) = Command::new("/usr/bin/vtysh")
                    .args(["-c", "show mpls ldp neighbor json"])
                    .output()
                && out.status.success()
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                && let Some(arr) = val.get("neighbors").and_then(|v| v.as_array())
            {
                for (i, n) in arr.iter().enumerate() {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, 0x10000 + (i as u32) + 1);
                    if let Some(ip) = n.get("peerId").and_then(|v| v.as_str()) {
                        o.add_msg(0x2C9201, encode_addr_submsg(ip));
                    }
                    if let Some(st) = n.get("state").and_then(|v| v.as_str())
                        && st.eq_ignore_ascii_case("OPERATIONAL")
                    {
                        o.add_u32(0x2C9221, 1);
                    }
                    o.add_bool(STD_DYNAMIC, true);
                    objs.push(o);
                }
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            if let Some(t) = msg.get_msg(0x2C9201).and_then(decode_addr_submsg) {
                row.insert("transport".into(), t);
            }
            row.insert(
                "send-targeted".into(),
                if msg.get_bool(0x2C9202).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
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
            match g.add_generic_entry(MPLS_LDP_NEIGH, row) {
                Ok(id) => {
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(MPLS_LDP_NEIGH);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(MPLS_LDP_NEIGH, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_mpls_ldp_filters<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
    advertise: bool,
) -> M2Message {
    let table = if advertise {
        MPLS_ADVERTISE_FILTER
    } else {
        MPLS_ACCEPT_FILTER
    };
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_u32(0x2C9501, parse_u32(r, "vrf-id", 1));
        if let Some(p) = r.get("prefix").filter(|s| !s.is_empty()) {
            o.add_msg(0x2C9502, encode_addr_submsg(p));
        }
        if let Some(n) = r.get("neighbor").filter(|s| !s.is_empty()) {
            o.add_msg(0x2C9503, encode_addr_submsg(n));
        }
        o.add_bool(0x2C9504, parse_yes(r, "allow", true));
        o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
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
                .list_generic(table);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "vrf-id".into(),
                msg.get_u32(0x2C9501).unwrap_or(1).to_string(),
            );
            if let Some(p) = msg.get_msg(0x2C9502).and_then(decode_addr_submsg) {
                row.insert("prefix".into(), p);
            }
            if let Some(n) = msg.get_msg(0x2C9503).and_then(decode_addr_submsg) {
                row.insert("neighbor".into(), n);
            }
            row.insert(
                "allow".into(),
                if msg.get_bool(0x2C9504).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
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
            match g.add_generic_entry(table, row) {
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
            let rows = g.backend().list_generic(table);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_msg(0x2C9502).and_then(decode_addr_submsg) {
                        p.insert("prefix".into(), v);
                    }
                    if let Some(v) = msg.get_bool(0x2C9504) {
                        p.insert("allow".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(table, &raw_id, p);
                    }
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(table);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(table, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_mpls_interfaces<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode_all = |rows: &[BTreeMap<String, String>],
                      ifaces: &[openros_sys::InterfaceRecord]| {
        let mut objs = Vec::new();
        if !rows
            .iter()
            .any(|r| r.get("interface").map(String::as_str) == Some("all"))
        {
            let mut def = M2Message::new();
            def.add_u32(STD_ID, 1);
            def.add_u32(0x2C9701, 0); // all
            def.add_u32(0x2C9702, 1508);
            def.add_bool(0x2C9703, true);
            def.add_bool(STD_DYNAMIC, true);
            objs.push(def);
        }
        for (i, r) in rows.iter().enumerate() {
            let mut o = M2Message::new();
            let raw = row_obj_id(r, i);
            o.add_u32(STD_ID, if raw == 1 { 2 } else { raw });
            let ifname = r.get("interface").map(String::as_str).unwrap_or("all");
            o.add_u32(0x2C9701, iface_id_from_name(ifname, ifaces));
            o.add_u32(0x2C9702, parse_u32(r, "mpls-mtu", 1508));
            o.add_bool(0x2C9703, parse_yes(r, "input", true));
            o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
            if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                o.add_string(STD_COMMENT, c);
            }
            objs.push(o);
        }
        objs
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(MPLS_IFACE),
                    g.backend().list_interfaces(),
                )
            };
            list_reply(msg, encode_all(&rows, &ifaces))
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let mut row = BTreeMap::new();
            row.insert(
                "interface".into(),
                iface_name_from_id(msg.get_u32(0x2C9701).unwrap_or(0), &ifaces),
            );
            row.insert(
                "mpls-mtu".into(),
                msg.get_u32(0x2C9702).unwrap_or(1508).to_string(),
            );
            row.insert(
                "input".into(),
                if msg.get_bool(0x2C9703).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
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
            match g.add_generic_entry(MPLS_IFACE, row) {
                Ok(id) => {
                    sync_frr_if_live(&g);
                    let oid = stable_obj_id(&id);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, if oid == 1 { 2 } else { oid });
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(MPLS_IFACE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_u32(0x2C9702) {
                        p.insert("mpls-mtu".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x2C9703) {
                        p.insert("input".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(MPLS_IFACE, &raw_id, p);
                    }
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(MPLS_IFACE);
            for id in &ids {
                if *id == 1 {
                    continue;
                }
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(MPLS_IFACE, &raw_id);
                }
            }
            sync_frr_if_live(&g);
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_mpls_mappings<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
    remote: bool,
) -> M2Message {
    let table = if remote {
        MPLS_REMOTE_MAP
    } else {
        MPLS_LOCAL_MAP
    };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(table);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_obj_id(r, i));
                    if remote {
                        o.add_u32(0x2C9301, parse_u32(r, "vrf-id", 1));
                        if let Some(d) = r.get("dst-address") {
                            o.add_msg(0x2C9302, encode_addr_submsg(d));
                        }
                        if let Some(n) = r.get("nexthop") {
                            o.add_msg(0x2C9303, encode_addr_submsg(n));
                        }
                        o.add_u32(0x2C9304, parse_u32(r, "label", 16));
                    } else {
                        o.add_u32(0x2C9401, parse_u32(r, "vrf-id", 1));
                        if let Some(d) = r.get("dst-address") {
                            o.add_msg(0x2C9402, encode_addr_submsg(d));
                        }
                        o.add_u32(0x2C9403, parse_u32(r, "label", 16));
                        o.add_bool(0x2C9424, true);
                    }
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            if remote {
                row.insert(
                    "vrf-id".into(),
                    msg.get_u32(0x2C9301).unwrap_or(1).to_string(),
                );
                if let Some(d) = msg.get_msg(0x2C9302).and_then(decode_addr_submsg) {
                    row.insert("dst-address".into(), d);
                }
                if let Some(n) = msg.get_msg(0x2C9303).and_then(decode_addr_submsg) {
                    row.insert("nexthop".into(), n);
                }
                row.insert(
                    "label".into(),
                    msg.get_u32(0x2C9304).unwrap_or(16).to_string(),
                );
            } else {
                row.insert(
                    "vrf-id".into(),
                    msg.get_u32(0x2C9401).unwrap_or(1).to_string(),
                );
                if let Some(d) = msg.get_msg(0x2C9402).and_then(decode_addr_submsg) {
                    row.insert("dst-address".into(), d);
                }
                row.insert(
                    "label".into(),
                    msg.get_u32(0x2C9403).unwrap_or(16).to_string(),
                );
            }
            match g.add_generic_entry(table, row) {
                Ok(id) => {
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(table);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(table, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_mpls_forwarding_table<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let live = is_live_router(&engine.lock().expect("engine mutex poisoned"));
    let mut objs = Vec::new();
    if live
        && let Ok(out) = Command::new("ip").args(["-M", "route", "show"]).output()
        && out.status.success()
    {
        for (idx, line) in String::from_utf8_lossy(&out.stdout).lines().enumerate() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let Some(lbl) = parts.first().and_then(|s| s.parse::<u32>().ok()) {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, (idx + 1) as u32);
                o.add_u32(0x2CA201, lbl);
                o.add_u32(0x2CA202, 1); // LDP
                o.add_u32(0x2CA207, 1); // main
                objs.push(o);
            }
        }
    }
    list_reply(msg, objs)
}

pub(crate) fn handle_mpls_mangle<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_u32(0x01, parse_u32(r, "chain", 0));
        o.add_u32(0x02, parse_u32(r, "exp", 0));
        o.add_u32(0x03, parse_u32(r, "set-exp", 0));
        if let Some(m) = r.get("set-mark").filter(|s| !s.is_empty()) {
            o.add_string(0x04, m);
        }
        o.add_u64(0x64, 0);
        o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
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
                .list_generic(MPLS_MANGLE);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert("chain".into(), msg.get_u32(0x01).unwrap_or(0).to_string());
            row.insert("exp".into(), msg.get_u32(0x02).unwrap_or(0).to_string());
            row.insert("set-exp".into(), msg.get_u32(0x03).unwrap_or(0).to_string());
            if let Some(m) = msg.get_text(0x04) {
                row.insert("set-mark".into(), m);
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
            match g.add_generic_entry(MPLS_MANGLE, row) {
                Ok(id) => {
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(MPLS_MANGLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(MPLS_MANGLE, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => crate::windows::fallback_reply(msg, cmd),
    }
}
