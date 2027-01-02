//! MikroTik WinBox 4 **CAPsMAN** backend (`wlan6.jg.gz` `[88, *]` + CAP Interface `[20, 0]` type `61`
//! + WiFi Wave2 CAPsMAN `[138, 16..=19]`).
//!
//! Backed by persistent generic tables (`caps-man/*`) and live CAPWAP UDP 5246/5247 state
//! (`/run/openros-capsman-state.json`).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use openros_daemons::capsman::{CAPSMAN_STATE_PATH, read_live_snapshot};
use openros_engine::Engine;
use openros_sys::SystemBackend;

use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, M2Message, STD_ADD, STD_CANCEL, STD_COMMENT, STD_CURSOR, STD_DEFAULT,
    STD_DISABLED, STD_DYNAMIC, STD_FINISHED, STD_GET, STD_ID, STD_ITEM_GET, STD_ITEM_SET, STD_LIST,
    STD_MOVE, STD_NAME, STD_NEXT, STD_POLL, STD_REMOVE, STD_SET, STD_START,
};
use crate::{base_reply, error_reply, ipv4_to_le_u32, list_reply, stable_obj_id};

pub const CAP_IFACE_TYPE_CODE: u32 = 61;
pub const CAP_IFACE_ID_BASE: u32 = 0x0001_0000;

pub const CM_INTERFACE: &str = "caps-man/interface";
pub const CM_MANAGER: &str = "caps-man/manager";
pub const CM_MANAGER_IFACE: &str = "caps-man/manager/interface";
pub const CM_AAA: &str = "caps-man/aaa";
pub const CM_PROVISIONING: &str = "caps-man/provisioning";
pub const CM_CONFIGURATION: &str = "caps-man/configuration";
pub const CM_CHANNEL: &str = "caps-man/channel";
pub const CM_DATAPATH: &str = "caps-man/datapath";
pub const CM_SECURITY: &str = "caps-man/security";
pub const CM_ACCESS_LIST: &str = "caps-man/access-list";
pub const CM_RATES: &str = "caps-man/rates";
pub const CM_REMOTE_CAP: &str = "caps-man/remote-cap";
pub const CM_RADIO: &str = "caps-man/radio";
pub const CM_REGISTRATION: &str = "caps-man/registration-table";
pub const CM_LB_GROUP: &str = "caps-man/load-balancing-group";

pub const WIFI_CAPSMAN: &str = "interface/wifi/capsman";
pub const WIFI_PROVISIONING: &str = "interface/wifi/provisioning";
pub const WIFI_DATAPATH: &str = "interface/wifi/datapath";

const COUNTRIES: &[(u32, &str)] = &[
    (0, "no_country_set"),
    (1, "indonesia"),
    (2, "united states"),
    (3, "etsi"),
    (4, "singapore"),
    (5, "malaysia"),
    (6, "japan"),
    (7, "australia"),
    (8, "germany"),
    (9, "united kingdom"),
    (10, "france"),
    (11, "canada"),
    (12, "brazil"),
    (13, "india"),
    (14, "china"),
    (15, "korea republic"),
];

fn row_id(r: &BTreeMap<String, String>, idx: usize) -> u32 {
    r.get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32)
}

fn find_row(rows: &[BTreeMap<String, String>], id: u32) -> Option<&BTreeMap<String, String>> {
    rows.iter()
        .enumerate()
        .find(|(i, r)| row_id(r, *i) == id)
        .map(|(_, r)| r)
}

fn parse_yes(r: &BTreeMap<String, String>, k: &str, default: bool) -> bool {
    match r.get(k).map(String::as_str) {
        Some("yes" | "true" | "1") => true,
        Some("no" | "false" | "0") => false,
        _ => default,
    }
}

fn parse_u32(r: &BTreeMap<String, String>, k: &str, default: u32) -> u32 {
    r.get(k)
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(default)
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

fn format_mac(b: &[u8]) -> String {
    if b.len() != 6 {
        return String::new();
    }
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn lookup_name_by_id(rows: &[BTreeMap<String, String>], id: u32) -> String {
    if id == 0 || id == u32::MAX {
        return String::new();
    }
    find_row(rows, id)
        .and_then(|r| r.get("name"))
        .cloned()
        .unwrap_or_default()
}

fn lookup_id_by_name(rows: &[BTreeMap<String, String>], name: &str) -> Option<u32> {
    if name.is_empty() || name == "none" {
        return None;
    }
    rows.iter()
        .enumerate()
        .find(|(_, r)| r.get("name").map(String::as_str) == Some(name))
        .map(|(i, r)| row_id(r, i))
}

fn parse_csv_u32(s: &str) -> Vec<u32> {
    s.split(',')
        .filter_map(|p| p.trim().parse::<u32>().ok())
        .collect()
}

fn format_csv_u32(arr: &[u32]) -> String {
    arr.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}

fn band_to_code(s: &str) -> u32 {
    match s {
        "2ghz-b" => 0,
        "2ghz-onlyg" => 1,
        "2ghz-b/g" => 2,
        "5ghz-a" => 3,
        "5ghz-onlyn" => 4,
        "5ghz-a/n" => 5,
        "2ghz-onlyn" => 6,
        "2ghz-b/g/n" => 7,
        "5ghz-a/n/ac" => 8,
        "5ghz-onlyac" => 9,
        "2ghz-g/n" => 10,
        "5ghz-n/ac" => 11,
        _ => 7,
    }
}

fn code_to_band(c: u32) -> &'static str {
    match c {
        0 => "2ghz-b",
        1 => "2ghz-onlyg",
        2 => "2ghz-b/g",
        3 => "5ghz-a",
        4 => "5ghz-onlyn",
        5 => "5ghz-a/n",
        6 => "2ghz-onlyn",
        7 => "2ghz-b/g/n",
        8 => "5ghz-a/n/ac",
        9 => "5ghz-onlyac",
        10 => "2ghz-g/n",
        11 => "5ghz-n/ac",
        _ => "2ghz-b/g/n",
    }
}

fn ext_ch_to_code(s: &str) -> u32 {
    match s {
        "disabled" => 0,
        "Ce" => 1,
        "eC" => 2,
        "Ceee" => 3,
        "eCee" => 4,
        "eeCe" => 5,
        "eeeC" => 6,
        "XX" => 7,
        "XXXX" => 8,
        _ => 0,
    }
}

fn code_to_ext_ch(c: u32) -> &'static str {
    match c {
        0 => "disabled",
        1 => "Ce",
        2 => "eC",
        3 => "Ceee",
        4 => "eCee",
        5 => "eeCe",
        6 => "eeeC",
        7 => "XX",
        8 => "XXXX",
        _ => "disabled",
    }
}

fn country_name_to_id(name: &str) -> u32 {
    COUNTRIES
        .iter()
        .find(|(_, n)| n.eq_ignore_ascii_case(name.trim()))
        .map(|(id, _)| *id)
        .unwrap_or(0)
}

fn country_id_to_name(id: u32) -> &'static str {
    COUNTRIES
        .iter()
        .find(|(cid, _)| *cid == id)
        .map(|(_, n)| *n)
        .unwrap_or("no_country_set")
}

// ============================================================================
// 1. CAP Interfaces (type = 61 inside [20, 0] / caps-man/interface)
// ============================================================================

pub(crate) fn cap_iface_obj_id(r: &BTreeMap<String, String>, idx: usize) -> u32 {
    CAP_IFACE_ID_BASE + row_id(r, idx)
}

pub(crate) fn encode_cap_interface<B: SystemBackend>(
    r: &BTreeMap<String, String>,
    idx: usize,
    engine: &Engine<B>,
) -> M2Message {
    let b = engine.backend();
    let cfgs = b.list_generic(CM_CONFIGURATION);
    let chs = b.list_generic(CM_CHANNEL);
    let dps = b.list_generic(CM_DATAPATH);
    let secs = b.list_generic(CM_SECURITY);
    let rates = b.list_generic(CM_RATES);
    let cap_ifs = b.list_generic(CM_INTERFACE);
    let os_ifaces = b.list_interfaces();

    let id = cap_iface_obj_id(r, idx);
    let name = r.get("name").map(String::as_str).unwrap_or("cap1");
    let disabled = parse_yes(r, "disabled", false);

    let mut o = M2Message::new();
    o.add_u32(STD_ID, id);
    o.add_string(STD_NAME, name);
    o.add_string(0x10006, name);
    o.add_string(0x10031, name);
    o.add_u32(0x10001, CAP_IFACE_TYPE_CODE);
    o.add_u32(0x10002, 0x0000_0001);
    o.add_u32(0x10004, id);
    let mtu = parse_u32(r, "mtu", 1500);
    let l2mtu = parse_u32(r, "l2mtu", 1600);
    o.add_u32(0x10064, mtu);
    o.add_u32(0x10069, mtu);
    o.add_u32(0x10065, l2mtu);
    o.add_u32(0x10066, 1); // VRF = main
    o.add_u32(0x03EA, 1); // ARP = enabled
    o.add_bool(0x1000E, !disabled); // running
    o.add_bool(STD_DISABLED, disabled);
    if parse_yes(r, "dynamic", false) {
        o.add_bool(STD_DYNAMIC, true);
    }
    if let Some(mac) = r.get("mac-address").and_then(|s| parse_mac(s)) {
        o.add_raw(0x03E9, mac.to_vec());
    } else {
        o.add_raw(
            0x03E9,
            vec![0x02, 0xCA, 0x95, 0x00, 0x00, (idx as u8).wrapping_add(1)],
        );
    }
    if let Some(rmac) = r.get("radio-mac").and_then(|s| parse_mac(s)) {
        o.add_raw(0x4005, rmac.to_vec());
    }
    if let Some(rn) = r.get("radio-name").filter(|s| !s.is_empty()) {
        o.add_string(0x4006, rn);
    }
    let master = r
        .get("master-interface")
        .map(String::as_str)
        .unwrap_or("none");
    if master == "none" || master.is_empty() {
        o.add_u32(0x4004, u32::MAX);
    } else if let Some((mi, mr)) = cap_ifs
        .iter()
        .enumerate()
        .find(|(_, x)| x.get("name").map(String::as_str) == Some(master))
    {
        o.add_u32(0x4004, cap_iface_obj_id(mr, mi));
    } else {
        o.add_u32(0x4004, u32::MAX);
    }

    // Wireless tab
    if let Some(cfg_name) = r.get("configuration")
        && let Some(cid) = lookup_id_by_name(&cfgs, cfg_name)
    {
        o.add_u32(0x4001, cid);
    }
    o.add_u32(0x1003, 0); // mode = ap
    if let Some(ssid) = r.get("configuration.ssid").or_else(|| r.get("ssid"))
        && !ssid.is_empty()
    {
        o.add_string(0x1004, ssid);
    }
    if r.contains_key("configuration.hide-ssid") {
        o.add_bool(0x1005, parse_yes(r, "configuration.hide-ssid", false));
    }
    if let Some(c) = r.get("configuration.country") {
        o.add_u32(0x1012, country_name_to_id(c));
    }
    if let Some(ms) = r
        .get("configuration.max-station-count")
        .and_then(|s| s.parse().ok())
    {
        o.add_u32(0x1006, ms);
    }

    // Channel tab
    if let Some(ch_name) = r.get("channel")
        && let Some(cid) = lookup_id_by_name(&chs, ch_name)
    {
        o.add_u32(0x4007, cid);
    }
    if let Some(freqs) = r.get("channel.frequency").filter(|s| !s.is_empty()) {
        let v = parse_csv_u32(freqs);
        if !v.is_empty() {
            o.add_u32_array(0x6008, v);
        }
    }
    if let Some(band) = r.get("channel.band").filter(|s| !s.is_empty()) {
        o.add_u32(0x6002, band_to_code(band));
    }
    if let Some(w) = r.get("channel.width").and_then(|s| s.parse::<u32>().ok()) {
        o.add_u32(0x6001, w);
    }

    // Rates tab
    if let Some(rt_name) = r.get("rates")
        && let Some(rid) = lookup_id_by_name(&rates, rt_name)
    {
        o.add_u32(0x4009, rid);
    }

    // Datapath tab
    if let Some(dp_name) = r.get("datapath")
        && let Some(did) = lookup_id_by_name(&dps, dp_name)
    {
        o.add_u32(0x4008, did);
    }
    if let Some(br_name) = r.get("datapath.bridge").filter(|s| !s.is_empty())
        && let Some(pos) = os_ifaces.iter().position(|i| i.name == *br_name)
    {
        o.add_u32(0x8000, crate::stable_iface_id(&os_ifaces[pos].name));
    }
    if r.contains_key("datapath.local-forwarding") {
        o.add_bool(0x8005, parse_yes(r, "datapath.local-forwarding", false));
    }
    if r.contains_key("datapath.client-to-client-forwarding") {
        o.add_bool(
            0x8004,
            parse_yes(r, "datapath.client-to-client-forwarding", true),
        );
    }
    if let Some(vid) = r
        .get("datapath.vlan-id")
        .and_then(|s| s.parse::<u32>().ok())
    {
        o.add_u32(0x8007, vid);
    }

    // Security tab
    if let Some(sec_name) = r.get("security")
        && let Some(sid) = lookup_id_by_name(&secs, sec_name)
    {
        o.add_u32(0x4002, sid);
    }
    if let Some(pp) = r.get("security.passphrase").filter(|s| !s.is_empty()) {
        o.add_string(0x2004, pp);
    }

    // Status tab
    let state_str = if disabled {
        "disabled"
    } else if r
        .get("radio-mac")
        .is_some_and(|s| !s.is_empty() && s != "00:00:00:00:00:00")
    {
        "running-ap"
    } else {
        "waiting-for-cap"
    };
    o.add_string(0x7006, state_str);
    if let Some(f) = r.get("channel.frequency").filter(|s| !s.is_empty()) {
        o.add_string(0x7003, format!("{f}/20-Ce/gn"));
    }
    o.add_u32(0x7009, 0);
    o.add_u32(0x700A, 0);

    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    o
}

fn extract_cap_interface_fields<B: SystemBackend>(
    msg: &M2Message,
    engine: &Engine<B>,
    out: &mut BTreeMap<String, String>,
) {
    let b = engine.backend();
    let cfgs = b.list_generic(CM_CONFIGURATION);
    let chs = b.list_generic(CM_CHANNEL);
    let dps = b.list_generic(CM_DATAPATH);
    let secs = b.list_generic(CM_SECURITY);
    let rates = b.list_generic(CM_RATES);
    let cap_ifs = b.list_generic(CM_INTERFACE);
    let os_ifaces = b.list_interfaces();

    if let Some(n) = msg.get_text(0x10006).or_else(|| msg.get_text(STD_NAME))
        && !n.trim().is_empty()
    {
        out.insert("name".into(), n);
    }
    if let Some(mac) = msg.get_raw(0x03E9) {
        let s = format_mac(mac);
        if !s.is_empty() {
            out.insert("mac-address".into(), s);
        }
    }
    if let Some(rmac) = msg.get_raw(0x4005) {
        let s = format_mac(rmac);
        if !s.is_empty() {
            out.insert("radio-mac".into(), s);
        }
    }
    if let Some(rn) = msg.get_text(0x4006) {
        out.insert("radio-name".into(), rn);
    }
    if let Some(mid) = msg.get_u32(0x4004) {
        if mid == u32::MAX || mid == 0 {
            out.insert("master-interface".into(), "none".into());
        } else if let Some((_, mr)) = cap_ifs
            .iter()
            .enumerate()
            .find(|(i, x)| cap_iface_obj_id(x, *i) == mid)
            && let Some(mn) = mr.get("name")
        {
            out.insert("master-interface".into(), mn.clone());
        }
    }
    if let Some(cid) = msg.get_u32(0x4001) {
        out.insert("configuration".into(), lookup_name_by_id(&cfgs, cid));
    }
    if let Some(ssid) = msg.get_text(0x1004) {
        out.insert("configuration.ssid".into(), ssid);
    }
    if let Some(h) = msg.get_bool(0x1005) {
        out.insert(
            "configuration.hide-ssid".into(),
            if h { "yes" } else { "no" }.into(),
        );
    }
    if let Some(c) = msg.get_u32(0x1012) {
        out.insert("configuration.country".into(), country_id_to_name(c).into());
    }
    if let Some(ms) = msg.get_u32(0x1006) {
        out.insert("configuration.max-station-count".into(), ms.to_string());
    }
    if let Some(cid) = msg.get_u32(0x4007) {
        out.insert("channel".into(), lookup_name_by_id(&chs, cid));
    }
    if let Some(freqs) = msg.get_u32_array(0x6008) {
        out.insert("channel.frequency".into(), format_csv_u32(freqs));
    }
    if let Some(band) = msg.get_u32(0x6002) {
        out.insert("channel.band".into(), code_to_band(band).into());
    }
    if let Some(w) = msg.get_u32(0x6001) {
        out.insert("channel.width".into(), w.to_string());
    }
    if let Some(rid) = msg.get_u32(0x4009) {
        out.insert("rates".into(), lookup_name_by_id(&rates, rid));
    }
    if let Some(did) = msg.get_u32(0x4008) {
        out.insert("datapath".into(), lookup_name_by_id(&dps, did));
    }
    if let Some(br_id) = msg.get_u32(0x8000)
        && let Some(br) = crate::find_iface_by_id(&os_ifaces, br_id)
    {
        out.insert("datapath.bridge".into(), br.name.clone());
    }
    if let Some(v) = msg.get_bool(0x8005) {
        out.insert(
            "datapath.local-forwarding".into(),
            if v { "yes" } else { "no" }.into(),
        );
    }
    if let Some(v) = msg.get_bool(0x8004) {
        out.insert(
            "datapath.client-to-client-forwarding".into(),
            if v { "yes" } else { "no" }.into(),
        );
    }
    if let Some(vid) = msg.get_u32(0x8007) {
        out.insert("datapath.vlan-id".into(), vid.to_string());
    }
    if let Some(sid) = msg.get_u32(0x4002) {
        out.insert("security".into(), lookup_name_by_id(&secs, sid));
    }
    if let Some(pp) = msg.get_text(0x2004) {
        out.insert("security.passphrase".into(), pp);
    }
    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
        out.insert("mtu".into(), mtu.to_string());
    }
    if let Some(l2mtu) = msg.get_u32(0x10065).filter(|&m| m >= 64) {
        out.insert("l2mtu".into(), l2mtu.to_string());
    }
    if let Some(dis) = msg.get_bool(STD_DISABLED) {
        out.insert("disabled".into(), if dis { "yes" } else { "no" }.into());
    }
    if let Some(c) = msg.get_text(STD_COMMENT) {
        out.insert("comment".into(), c);
    }
}

pub(crate) fn add_cap_interface<B: SystemBackend>(
    msg: &M2Message,
    engine: &mut Engine<B>,
) -> M2Message {
    let existing = engine.backend().list_generic(CM_INTERFACE);
    let mut row = BTreeMap::new();
    let default_name = format!("cap{}", existing.len() + 1);
    row.insert("name".into(), default_name);
    row.insert("master-interface".into(), "none".into());
    row.insert("disabled".into(), "no".into());
    extract_cap_interface_fields(msg, engine, &mut row);
    match engine.add_generic_entry(CM_INTERFACE, row) {
        Ok(id) => {
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, CAP_IFACE_ID_BASE + stable_obj_id(&id));
            rep
        }
        Err(e) => error_reply(msg, ERR_FAILED, &e),
    }
}

pub(crate) fn set_cap_interface<B: SystemBackend>(
    id: u32,
    msg: &M2Message,
    engine: &mut Engine<B>,
) {
    let rows = engine.backend().list_generic(CM_INTERFACE);
    if let Some((_, ex)) = rows
        .iter()
        .enumerate()
        .find(|(i, r)| cap_iface_obj_id(r, *i) == id)
        && let Some(rid) = ex.get(".id").cloned()
    {
        let mut patch = BTreeMap::new();
        extract_cap_interface_fields(msg, engine, &mut patch);
        if !patch.is_empty() {
            let _ = engine.set_generic_entry(CM_INTERFACE, &rid, patch);
        }
    }
}

pub(crate) fn remove_cap_interface<B: SystemBackend>(id: u32, engine: &mut Engine<B>) {
    let rows = engine.backend().list_generic(CM_INTERFACE);
    if let Some((_, ex)) = rows
        .iter()
        .enumerate()
        .find(|(i, r)| cap_iface_obj_id(r, *i) == id)
        && let Some(rid) = ex.get(".id").cloned()
    {
        let _ = engine.remove_generic_entry(CM_INTERFACE, &rid);
    }
}

// ============================================================================
// 2. Regulatory Countries ([88, 35])
// ============================================================================

pub(crate) fn handle_countries(msg: &M2Message, cmd: u32) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let objs: Vec<M2Message> = COUNTRIES
                .iter()
                .map(|(id, name)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, *id);
                    o.add_string(STD_NAME, *name);
                    o.add_string(0x01, *name);
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 3. Manager ([88, 155]), Manager Interfaces ([88, 165]), AAA ([88, 162])
// ============================================================================

pub(crate) fn handle_manager<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let upg_to_code = |s: &str| match s {
        "suggest-same-version" => 1,
        "require-same-version" => 2,
        _ => 0,
    };
    let code_to_upg = |c: u32| match c {
        1 => "suggest-same-version",
        2 => "require-same-version",
        _ => "none",
    };

    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_MANAGER)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_bool(0x01, parse_yes(&row, "enabled", false));
            rep.add_u32(0x02, 0); // auto cert
            rep.add_u32(0x04, u32::MAX); // none CA cert
            rep.add_bool(0x03, parse_yes(&row, "require-peer-certificate", false));
            rep.add_string(
                0x07,
                row.get("package-path").map(String::as_str).unwrap_or(""),
            );
            rep.add_u32(
                0x08,
                upg_to_code(
                    row.get("upgrade-policy")
                        .map(String::as_str)
                        .unwrap_or("none"),
                ),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = g
                .backend()
                .list_generic(CM_MANAGER)
                .into_iter()
                .next()
                .unwrap_or_default();
            row.remove(".id");
            if let Some(v) = msg.get_bool(0x01) {
                row.insert("enabled".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_bool(0x03) {
                row.insert(
                    "require-peer-certificate".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(s) = msg.get_text(0x07) {
                row.insert("package-path".into(), s);
            }
            if let Some(c) = msg.get_u32(0x08) {
                row.insert("upgrade-policy".into(), code_to_upg(c).into());
            }
            let _ = g.set_generic_singleton(CM_MANAGER, row);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_manager_interfaces<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(CM_MANAGER_IFACE),
                    g.backend().list_interfaces(),
                )
            };
            let mut objs: Vec<M2Message> = Vec::new();
            if rows.is_empty() {
                let mut def = M2Message::new();
                def.add_u32(STD_ID, 1);
                def.add_u32(0x01, u32::MAX); // all
                def.add_bool(0x02, false);
                def.add_bool(STD_DEFAULT, true);
                def.add_bool(STD_DISABLED, false);
                objs.push(def);
            } else {
                for (i, r) in rows.iter().enumerate() {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    let ifn = r.get("interface").map(String::as_str).unwrap_or("all");
                    let if_id = if ifn == "all" || ifn.is_empty() {
                        u32::MAX
                    } else {
                        ifaces
                            .iter()
                            .position(|x| x.name == ifn)
                            .map(|p| (p + 1) as u32)
                            .unwrap_or(u32::MAX)
                    };
                    o.add_u32(0x01, if_id);
                    o.add_bool(0x02, parse_yes(r, "forbid", false));
                    o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    objs.push(o);
                }
            }
            if cmd == STD_GET {
                if let Some(id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Manager interface not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let if_id = msg.get_u32(0x01).unwrap_or(u32::MAX);
            let if_name = if if_id == u32::MAX || if_id == 0 {
                "all".to_string()
            } else {
                ifaces
                    .get(if_id.saturating_sub(1) as usize)
                    .map(|i| i.name.clone())
                    .unwrap_or_else(|| "all".into())
            };
            let mut row = BTreeMap::new();
            row.insert("interface".into(), if_name);
            row.insert(
                "forbid".into(),
                if msg.get_bool(0x02).unwrap_or(false) {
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
            match g.add_generic_entry(CM_MANAGER_IFACE, row) {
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
            let ifaces = g.backend().list_interfaces();
            let rows = g.backend().list_generic(CM_MANAGER_IFACE);
            for id in &ids {
                if let Some(ex) = find_row(&rows, *id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(if_id) = msg.get_u32(0x01) {
                        let nm = if if_id == u32::MAX || if_id == 0 {
                            "all".to_string()
                        } else {
                            ifaces
                                .get(if_id.saturating_sub(1) as usize)
                                .map(|i| i.name.clone())
                                .unwrap_or_else(|| "all".into())
                        };
                        p.insert("interface".into(), nm);
                    }
                    if let Some(v) = msg.get_bool(0x02) {
                        p.insert("forbid".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), c);
                    }
                    if !p.is_empty() {
                        let _ = g.set_generic_entry(CM_MANAGER_IFACE, &rid, p);
                    }
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(CM_MANAGER_IFACE);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(CM_MANAGER_IFACE, &rid);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_aaa<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_AAA)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_string(
                0x03,
                row.get("mac-format")
                    .map(String::as_str)
                    .unwrap_or("XX:XX:XX:XX:XX:XX"),
            );
            rep.add_u32(
                0x04,
                if row.get("mac-mode").map(String::as_str) == Some("as-username-and-password") {
                    1
                } else {
                    0
                },
            );
            rep.add_u32(0x01, parse_u32(&row, "mac-caching", 0));
            rep.add_u32(0x02, parse_u32(&row, "interim-update", 0));
            let called = match row.get("called-format").map(String::as_str) {
                Some("mac") => 1,
                Some("ssid") => 2,
                _ => 0,
            };
            rep.add_u32(0x05, called);
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = g
                .backend()
                .list_generic(CM_AAA)
                .into_iter()
                .next()
                .unwrap_or_default();
            row.remove(".id");
            if let Some(s) = msg.get_text(0x03) {
                row.insert("mac-format".into(), s);
            }
            if let Some(v) = msg.get_u32(0x04) {
                row.insert(
                    "mac-mode".into(),
                    if v == 1 {
                        "as-username-and-password"
                    } else {
                        "as-username"
                    }
                    .into(),
                );
            }
            if let Some(v) = msg.get_u32(0x01) {
                row.insert("mac-caching".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x02) {
                row.insert("interim-update".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x05) {
                let s = match v {
                    1 => "mac",
                    2 => "ssid",
                    _ => "mac:ssid",
                };
                row.insert("called-format".into(), s.into());
            }
            let _ = g.set_generic_singleton(CM_AAA, row);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 4. Provisioning ([88, 154])
// ============================================================================

pub(crate) fn handle_provisioning<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let act_to_code = |s: &str| match s {
        "create-enabled" => 1,
        "create-disabled" => 2,
        "create-dynamic-enabled" => 3,
        _ => 0,
    };
    let code_to_act = |c: u32| match c {
        1 => "create-enabled",
        2 => "create-disabled",
        3 => "create-dynamic-enabled",
        _ => "none",
    };
    let nf_to_code = |s: &str| match s {
        "prefix" => 1,
        "identity" => 2,
        "prefix-identity" => 3,
        _ => 0,
    };
    let code_to_nf = |c: u32| match c {
        1 => "prefix",
        2 => "identity",
        3 => "prefix-identity",
        _ => "cap",
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let (rows, cfgs) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(CM_PROVISIONING),
                    g.backend().list_generic(CM_CONFIGURATION),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    if let Some(mac) = r.get("radio-mac").and_then(|s| parse_mac(s)) {
                        o.add_raw(0x5000, mac.to_vec());
                    }
                    if let Some(hw) = r.get("hw-supported-modes").filter(|s| !s.is_empty()) {
                        let arr = parse_csv_u32(hw);
                        if !arr.is_empty() {
                            o.add_u32_array(0x500E, arr);
                        }
                    }
                    if let Some(s) = r.get("identity-regexp").filter(|s| !s.is_empty()) {
                        o.add_string(0x5010, s);
                    }
                    if let Some(s) = r.get("common-name-regexp").filter(|s| !s.is_empty()) {
                        o.add_string(0x5011, s);
                    }
                    o.add_u32(
                        0x500A,
                        act_to_code(
                            r.get("action")
                                .map(String::as_str)
                                .unwrap_or("create-dynamic-enabled"),
                        ),
                    );
                    if let Some(mc) = r.get("master-configuration")
                        && let Some(cid) = lookup_id_by_name(&cfgs, mc)
                    {
                        o.add_u32(0x500B, cid);
                    }
                    if let Some(sc) = r.get("slave-configurations").filter(|s| !s.is_empty()) {
                        let ids: Vec<u32> = sc
                            .split(',')
                            .filter_map(|n| lookup_id_by_name(&cfgs, n.trim()))
                            .collect();
                        if !ids.is_empty() {
                            o.add_u32_array(0x500C, ids);
                        }
                    }
                    o.add_u32(
                        0x500F,
                        nf_to_code(r.get("name-format").map(String::as_str).unwrap_or("cap")),
                    );
                    if let Some(p) = r.get("name-prefix").filter(|s| !s.is_empty()) {
                        o.add_string(0x500D, p);
                    }
                    o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            if cmd == STD_GET {
                if let Some(id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Provisioning rule not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let cfgs = g.backend().list_generic(CM_CONFIGURATION);
            let mut row = BTreeMap::new();
            if let Some(mac) = msg.get_raw(0x5000) {
                row.insert("radio-mac".into(), format_mac(mac));
            }
            if let Some(hw) = msg.get_u32_array(0x500E) {
                row.insert("hw-supported-modes".into(), format_csv_u32(hw));
            }
            if let Some(s) = msg.get_text(0x5010) {
                row.insert("identity-regexp".into(), s);
            }
            if let Some(s) = msg.get_text(0x5011) {
                row.insert("common-name-regexp".into(), s);
            }
            if let Some(c) = msg.get_u32(0x500A) {
                row.insert("action".into(), code_to_act(c).into());
            } else if cmd == STD_ADD {
                row.insert("action".into(), "create-dynamic-enabled".into());
            }
            if let Some(cid) = msg.get_u32(0x500B) {
                row.insert("master-configuration".into(), lookup_name_by_id(&cfgs, cid));
            }
            if let Some(sids) = msg.get_u32_array(0x500C) {
                let names: Vec<String> = sids
                    .iter()
                    .map(|&cid| lookup_name_by_id(&cfgs, cid))
                    .filter(|s| !s.is_empty())
                    .collect();
                row.insert("slave-configurations".into(), names.join(","));
            }
            if let Some(c) = msg.get_u32(0x500F) {
                row.insert("name-format".into(), code_to_nf(c).into());
            }
            if let Some(s) = msg.get_text(0x500D) {
                row.insert("name-prefix".into(), s);
            }
            if let Some(v) = msg.get_bool(STD_DISABLED) {
                row.insert("disabled".into(), if v { "yes" } else { "no" }.into());
            } else if cmd == STD_ADD {
                row.insert("disabled".into(), "no".into());
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(CM_PROVISIONING, row) {
                    Ok(id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                let existing = g.backend().list_generic(CM_PROVISIONING);
                for id in &ids {
                    if let Some(ex) = find_row(&existing, *id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let _ = g.set_generic_entry(CM_PROVISIONING, &rid, row.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(CM_PROVISIONING);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(CM_PROVISIONING, &rid);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 5. Configurations ([88, 152])
// ============================================================================

pub(crate) fn handle_configurations<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let (rows, chs, dps, secs, rates, os_ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                let b = g.backend();
                (
                    b.list_generic(CM_CONFIGURATION),
                    b.list_generic(CM_CHANNEL),
                    b.list_generic(CM_DATAPATH),
                    b.list_generic(CM_SECURITY),
                    b.list_generic(CM_RATES),
                    b.list_interfaces(),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    o.add_string(
                        STD_NAME,
                        r.get("name").map(String::as_str).unwrap_or("cfg1"),
                    );
                    o.add_u32(0x1003, 0); // mode=ap
                    if let Some(s) = r.get("ssid").filter(|s| !s.is_empty()) {
                        o.add_string(0x1004, s);
                    }
                    if r.contains_key("hide-ssid") {
                        o.add_bool(0x1005, parse_yes(r, "hide-ssid", false));
                    }
                    if let Some(c) = r.get("country").filter(|s| !s.is_empty()) {
                        o.add_u32(0x1012, country_name_to_id(c));
                    }
                    if let Some(ms) = r.get("max-station-count").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x1006, ms);
                    }
                    if let Some(ch) = r.get("channel")
                        && let Some(id) = lookup_id_by_name(&chs, ch)
                    {
                        o.add_u32(0x100D, id);
                    }
                    if let Some(rt) = r.get("rates")
                        && let Some(id) = lookup_id_by_name(&rates, rt)
                    {
                        o.add_u32(0x1019, id);
                    }
                    if let Some(dp) = r.get("datapath")
                        && let Some(id) = lookup_id_by_name(&dps, dp)
                    {
                        o.add_u32(0x1010, id);
                    }
                    if let Some(sec) = r.get("security")
                        && let Some(id) = lookup_id_by_name(&secs, sec)
                    {
                        o.add_u32(0x1001, id);
                    }
                    if let Some(br) = r.get("datapath.bridge").filter(|s| !s.is_empty())
                        && let Some(pos) = os_ifaces.iter().position(|x| x.name == *br)
                    {
                        o.add_u32(0x8000, crate::stable_iface_id(&os_ifaces[pos].name));
                    }
                    if let Some(pp) = r.get("security.passphrase").filter(|s| !s.is_empty()) {
                        o.add_string(0x2004, pp);
                    }
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            if cmd == STD_GET {
                if let Some(id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Configuration not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let chs = g.backend().list_generic(CM_CHANNEL);
            let dps = g.backend().list_generic(CM_DATAPATH);
            let secs = g.backend().list_generic(CM_SECURITY);
            let rates = g.backend().list_generic(CM_RATES);
            let os_ifaces = g.backend().list_interfaces();
            let existing = g.backend().list_generic(CM_CONFIGURATION);
            let mut row = BTreeMap::new();
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.trim().is_empty()) {
                row.insert("name".into(), n);
            } else if cmd == STD_ADD {
                row.insert("name".into(), format!("cfg{}", existing.len() + 1));
            }
            if let Some(s) = msg.get_text(0x1004) {
                row.insert("ssid".into(), s);
            }
            if let Some(v) = msg.get_bool(0x1005) {
                row.insert("hide-ssid".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(c) = msg.get_u32(0x1012) {
                row.insert("country".into(), country_id_to_name(c).into());
            }
            if let Some(v) = msg.get_u32(0x1006) {
                row.insert("max-station-count".into(), v.to_string());
            }
            if let Some(id) = msg.get_u32(0x100D) {
                row.insert("channel".into(), lookup_name_by_id(&chs, id));
            }
            if let Some(id) = msg.get_u32(0x1019) {
                row.insert("rates".into(), lookup_name_by_id(&rates, id));
            }
            if let Some(id) = msg.get_u32(0x1010) {
                row.insert("datapath".into(), lookup_name_by_id(&dps, id));
            }
            if let Some(id) = msg.get_u32(0x1001) {
                row.insert("security".into(), lookup_name_by_id(&secs, id));
            }
            if let Some(br_id) = msg.get_u32(0x8000)
                && let Some(br) = crate::find_iface_by_id(&os_ifaces, br_id)
            {
                row.insert("datapath.bridge".into(), br.name.clone());
            }
            if let Some(pp) = msg.get_text(0x2004) {
                row.insert("security.passphrase".into(), pp);
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(CM_CONFIGURATION, row) {
                    Ok(id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                for id in &ids {
                    if let Some(ex) = find_row(&existing, *id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let _ = g.set_generic_entry(CM_CONFIGURATION, &rid, row.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(CM_CONFIGURATION);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(CM_CONFIGURATION, &rid);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 6. Channels ([88, 157]), Datapaths ([88, 160]), Security ([88, 150]), Rates ([88, 164])
// ============================================================================

pub(crate) fn handle_channels<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_CHANNEL);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    o.add_string(
                        STD_NAME,
                        r.get("name").map(String::as_str).unwrap_or("channel1"),
                    );
                    if let Some(f) = r.get("frequency").filter(|s| !s.is_empty()) {
                        let v = parse_csv_u32(f);
                        if !v.is_empty() {
                            o.add_u32_array(0x6008, v);
                        }
                    }
                    if let Some(w) = r.get("control-channel-width").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x6001, w);
                    }
                    if let Some(b) = r.get("band").filter(|s| !s.is_empty()) {
                        o.add_u32(0x6002, band_to_code(b));
                    }
                    if let Some(e) = r.get("extension-channel").filter(|s| !s.is_empty()) {
                        o.add_u32(0x6003, ext_ch_to_code(e));
                    }
                    if let Some(p) = r.get("tx-power").and_then(|s| s.parse::<i32>().ok()) {
                        o.add_u32(0x6004, p as u32);
                    }
                    if r.contains_key("save-selected") {
                        o.add_bool(0x6005, parse_yes(r, "save-selected", false));
                    }
                    if let Some(ri) = r.get("reselect-interval").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x6006, ri);
                    }
                    if r.contains_key("skip-dfs-channels") {
                        o.add_bool(0x6007, parse_yes(r, "skip-dfs-channels", false));
                    }
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            if cmd == STD_GET {
                if let Some(id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Channel not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let existing = g.backend().list_generic(CM_CHANNEL);
            let mut row = BTreeMap::new();
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.trim().is_empty()) {
                row.insert("name".into(), n);
            } else if cmd == STD_ADD {
                row.insert("name".into(), format!("channel{}", existing.len() + 1));
            }
            if let Some(v) = msg.get_u32_array(0x6008) {
                row.insert("frequency".into(), format_csv_u32(v));
            }
            if let Some(v) = msg.get_u32(0x6001) {
                row.insert("control-channel-width".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x6002) {
                row.insert("band".into(), code_to_band(v).into());
            }
            if let Some(v) = msg.get_u32(0x6003) {
                row.insert("extension-channel".into(), code_to_ext_ch(v).into());
            }
            if let Some(v) = msg.get_u32(0x6004) {
                row.insert("tx-power".into(), (v as i32).to_string());
            }
            if let Some(v) = msg.get_bool(0x6005) {
                row.insert("save-selected".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_u32(0x6006) {
                row.insert("reselect-interval".into(), v.to_string());
            }
            if let Some(v) = msg.get_bool(0x6007) {
                row.insert(
                    "skip-dfs-channels".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(CM_CHANNEL, row) {
                    Ok(id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                for id in &ids {
                    if let Some(ex) = find_row(&existing, *id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let _ = g.set_generic_entry(CM_CHANNEL, &rid, row.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(CM_CHANNEL);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(CM_CHANNEL, &rid);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_datapaths<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
    table: &str,
) -> M2Message {
    let vlan_mode_to_code = |s: &str| match s {
        "use-tag" => 1,
        "use-service-tag" => 2,
        _ => 0,
    };
    let code_to_vlan_mode = |c: u32| match c {
        1 => "use-tag",
        2 => "use-service-tag",
        _ => "no-tag",
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(table),
                    g.backend().list_interfaces(),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    o.add_string(
                        STD_NAME,
                        r.get("name").map(String::as_str).unwrap_or("datapath1"),
                    );
                    if let Some(m) = r.get("mtu").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x10064, m);
                    }
                    if let Some(m) = r.get("l2mtu").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x10065, m);
                    }
                    if let Some(br) = r.get("bridge").filter(|s| !s.is_empty())
                        && let Some(pos) = ifaces.iter().position(|x| x.name == *br)
                    {
                        o.add_u32(0x8000, crate::stable_iface_id(&ifaces[pos].name));
                    }
                    if let Some(bc) = r.get("bridge-cost").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x8001, bc);
                    }
                    if let Some(bh) = r.get("bridge-horizon").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x8002, bh);
                    }
                    if r.contains_key("local-forwarding") {
                        o.add_bool(0x8005, parse_yes(r, "local-forwarding", false));
                    }
                    if r.contains_key("client-to-client-forwarding") {
                        o.add_bool(0x8004, parse_yes(r, "client-to-client-forwarding", true));
                    }
                    if let Some(vm) = r.get("vlan-mode").filter(|s| !s.is_empty()) {
                        o.add_u32(0x8006, vlan_mode_to_code(vm));
                    }
                    if let Some(vid) = r.get("vlan-id").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x8007, vid);
                    }
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            if cmd == STD_GET {
                if let Some(id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Datapath not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let existing = g.backend().list_generic(table);
            let mut row = BTreeMap::new();
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.trim().is_empty()) {
                row.insert("name".into(), n);
            } else if cmd == STD_ADD {
                row.insert("name".into(), format!("datapath{}", existing.len() + 1));
            }
            if let Some(v) = msg.get_u32(0x10064) {
                row.insert("mtu".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x10065) {
                row.insert("l2mtu".into(), v.to_string());
            }
            if let Some(br_id) = msg.get_u32(0x8000)
                && let Some(br) = crate::find_iface_by_id(&ifaces, br_id)
            {
                row.insert("bridge".into(), br.name.clone());
            }
            if let Some(v) = msg.get_u32(0x8001) {
                row.insert("bridge-cost".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x8002) {
                row.insert("bridge-horizon".into(), v.to_string());
            }
            if let Some(v) = msg.get_bool(0x8005) {
                row.insert(
                    "local-forwarding".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(v) = msg.get_bool(0x8004) {
                row.insert(
                    "client-to-client-forwarding".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(v) = msg.get_u32(0x8006) {
                row.insert("vlan-mode".into(), code_to_vlan_mode(v).into());
            }
            if let Some(v) = msg.get_u32(0x8007) {
                row.insert("vlan-id".into(), v.to_string());
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(table, row) {
                    Ok(id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                for id in &ids {
                    if let Some(ex) = find_row(&existing, *id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let _ = g.set_generic_entry(table, &rid, row.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(table);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(table, &rid);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_security<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_SECURITY);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    o.add_string(
                        STD_NAME,
                        r.get("name").map(String::as_str).unwrap_or("security1"),
                    );
                    if let Some(v) = r
                        .get("authentication-types-mask")
                        .and_then(|s| s.parse().ok())
                    {
                        o.add_u32(0x2001, v);
                    }
                    if let Some(v) = r.get("encryption-mask").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x2002, v);
                    }
                    if let Some(v) = r.get("group-encryption").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x2003, v);
                    }
                    if let Some(v) = r.get("group-key-update").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x2009, v);
                    }
                    if let Some(pp) = r.get("passphrase").filter(|s| !s.is_empty()) {
                        o.add_string(0x2004, pp);
                    }
                    if r.contains_key("disable-pmkid") {
                        o.add_bool(0x200A, parse_yes(r, "disable-pmkid", false));
                    }
                    if r.contains_key("eap-accounting") {
                        o.add_bool(0x2008, parse_yes(r, "eap-accounting", false));
                    }
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            if cmd == STD_GET {
                if let Some(id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Security profile not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let existing = g.backend().list_generic(CM_SECURITY);
            let mut row = BTreeMap::new();
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.trim().is_empty()) {
                row.insert("name".into(), n);
            } else if cmd == STD_ADD {
                row.insert("name".into(), format!("security{}", existing.len() + 1));
            }
            if let Some(v) = msg.get_u32(0x2001) {
                row.insert("authentication-types-mask".into(), v.to_string());
                let mut labels = Vec::new();
                if (v & 1) != 0 {
                    labels.push("wpa-psk");
                }
                if (v & 2) != 0 {
                    labels.push("wpa2-psk");
                }
                if (v & 4) != 0 {
                    labels.push("wpa-eap");
                }
                if (v & 8) != 0 {
                    labels.push("wpa2-eap");
                }
                row.insert("authentication-types".into(), labels.join(","));
            }
            if let Some(v) = msg.get_u32(0x2002) {
                row.insert("encryption-mask".into(), v.to_string());
                let mut labels = Vec::new();
                if (v & 1) != 0 {
                    labels.push("aes-ccm");
                }
                if (v & 2) != 0 {
                    labels.push("tkip");
                }
                row.insert("encryption".into(), labels.join(","));
            }
            if let Some(v) = msg.get_u32(0x2003) {
                row.insert("group-encryption".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x2009) {
                row.insert("group-key-update".into(), v.to_string());
            }
            if let Some(s) = msg.get_text(0x2004) {
                row.insert("passphrase".into(), s);
            }
            if let Some(v) = msg.get_bool(0x200A) {
                row.insert("disable-pmkid".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_bool(0x2008) {
                row.insert("eap-accounting".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(CM_SECURITY, row) {
                    Ok(id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                for id in &ids {
                    if let Some(ex) = find_row(&existing, *id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let _ = g.set_generic_entry(CM_SECURITY, &rid, row.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(CM_SECURITY);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(CM_SECURITY, &rid);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_access_list<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let act_to_code = |s: &str| match s {
        "reject" => 1,
        "query-radius" => 2,
        _ => 0,
    };
    let code_to_act = |c: u32| match c {
        1 => "reject",
        2 => "query-radius",
        _ => "accept",
    };

    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_ACCESS_LIST);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    if let Some(mac) = r.get("mac-address").and_then(|s| parse_mac(s)) {
                        o.add_raw(0x9000, mac.to_vec());
                    }
                    if let Some(mask) = r.get("mac-address-mask").and_then(|s| parse_mac(s)) {
                        o.add_raw(0x9001, mask.to_vec());
                    }
                    o.add_u32(0x9002, 0); // any
                    if let Some(s) = r.get("ssid-regexp").filter(|s| !s.is_empty()) {
                        o.add_string(0x9008, s);
                    }
                    o.add_u32(
                        0x900A,
                        act_to_code(r.get("action").map(String::as_str).unwrap_or("accept")),
                    );
                    if let Some(pp) = r.get("private-passphrase").filter(|s| !s.is_empty()) {
                        o.add_string(0x900D, pp);
                    }
                    if let Some(vid) = r.get("vlan-id").and_then(|s| s.parse().ok()) {
                        o.add_u32(0x900F, vid);
                    }
                    o.add_bool(STD_DISABLED, parse_yes(r, "disabled", false));
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            if cmd == STD_GET {
                if let Some(id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Access rule not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let existing = g.backend().list_generic(CM_ACCESS_LIST);
            let mut row = BTreeMap::new();
            if let Some(mac) = msg.get_raw(0x9000) {
                row.insert("mac-address".into(), format_mac(mac));
            }
            if let Some(mask) = msg.get_raw(0x9001) {
                row.insert("mac-address-mask".into(), format_mac(mask));
            }
            if let Some(s) = msg.get_text(0x9008) {
                row.insert("ssid-regexp".into(), s);
            }
            if let Some(c) = msg.get_u32(0x900A) {
                row.insert("action".into(), code_to_act(c).into());
            } else if cmd == STD_ADD {
                row.insert("action".into(), "accept".into());
            }
            if let Some(pp) = msg.get_text(0x900D) {
                row.insert("private-passphrase".into(), pp);
            }
            if let Some(vid) = msg.get_u32(0x900F) {
                row.insert("vlan-id".into(), vid.to_string());
            }
            if let Some(v) = msg.get_bool(STD_DISABLED) {
                row.insert("disabled".into(), if v { "yes" } else { "no" }.into());
            } else if cmd == STD_ADD {
                row.insert("disabled".into(), "no".into());
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(CM_ACCESS_LIST, row) {
                    Ok(id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                for id in &ids {
                    if let Some(ex) = find_row(&existing, *id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let _ = g.set_generic_entry(CM_ACCESS_LIST, &rid, row.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(CM_ACCESS_LIST);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(CM_ACCESS_LIST, &rid);
                }
            }
            base_reply(msg)
        }
        STD_MOVE => base_reply(msg),
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_rates<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_RATES);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    o.add_string(
                        STD_NAME,
                        r.get("name").map(String::as_str).unwrap_or("rate1"),
                    );
                    if let Some(v) = r.get("basic-mask").and_then(|s| s.parse().ok()) {
                        o.add_u32(0xA000, v);
                    }
                    if let Some(v) = r.get("supported-mask").and_then(|s| s.parse().ok()) {
                        o.add_u32(0xA001, v);
                    }
                    if let Some(v) = r.get("ht-basic-mcs-mask").and_then(|s| s.parse().ok()) {
                        o.add_u32(0xA002, v);
                    }
                    if let Some(v) = r.get("ht-supported-mcs-mask").and_then(|s| s.parse().ok()) {
                        o.add_u32(0xA003, v);
                    }
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            if cmd == STD_GET {
                if let Some(id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Rate profile not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let existing = g.backend().list_generic(CM_RATES);
            let mut row = BTreeMap::new();
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.trim().is_empty()) {
                row.insert("name".into(), n);
            } else if cmd == STD_ADD {
                row.insert("name".into(), format!("rate{}", existing.len() + 1));
            }
            if let Some(v) = msg.get_u32(0xA000) {
                row.insert("basic-mask".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0xA001) {
                row.insert("supported-mask".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0xA002) {
                row.insert("ht-basic-mcs-mask".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0xA003) {
                row.insert("ht-supported-mcs-mask".into(), v.to_string());
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(CM_RATES, row) {
                    Ok(id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                for id in &ids {
                    if let Some(ex) = find_row(&existing, *id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let _ = g.set_generic_entry(CM_RATES, &rid, row.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(CM_RATES);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(CM_RATES, &rid);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 7. Remote CAP ([88, 158]), Radio ([88, 159]), Registration Table ([88, 156]),
//    Load Balancing Group ([88, 163]), CAPs Scanner ([88, 153])
// ============================================================================

fn provision_radio_into_cap_ifaces<B: SystemBackend>(
    engine: &mut Engine<B>,
    radio_mac: &str,
    identity: &str,
) -> usize {
    let rules = engine.backend().list_generic(CM_PROVISIONING);
    let existing = engine.backend().list_generic(CM_INTERFACE);
    let matched = rules.iter().find(|r| {
        if parse_yes(r, "disabled", false) {
            return false;
        }
        let rm = r.get("radio-mac").map(String::as_str).unwrap_or("");
        let mac_ok =
            rm.is_empty() || rm == "00:00:00:00:00:00" || rm.eq_ignore_ascii_case(radio_mac);
        let id_re = r.get("identity-regexp").map(String::as_str).unwrap_or("");
        let id_ok = id_re.is_empty() || identity.contains(id_re);
        mac_ok && id_ok
    });
    let Some(rule) = matched.cloned() else {
        return 0;
    };
    let action = rule
        .get("action")
        .map(String::as_str)
        .unwrap_or("create-dynamic-enabled");
    if action == "none" {
        return 0;
    }
    let master_cfg = rule
        .get("master-configuration")
        .cloned()
        .unwrap_or_default();
    let prefix = rule
        .get("name-prefix")
        .cloned()
        .unwrap_or_else(|| "cap".into());
    let idx = existing.len() + 1;
    let if_name = match rule.get("name-format").map(String::as_str) {
        Some("identity") if !identity.is_empty() => format!("{identity}-{idx}"),
        Some("prefix-identity") if !identity.is_empty() => format!("{prefix}-{identity}-{idx}"),
        Some("prefix") => format!("{prefix}-{idx}"),
        _ => format!("cap{idx}"),
    };
    let mut row = BTreeMap::new();
    row.insert("name".into(), if_name.clone());
    row.insert("radio-mac".into(), radio_mac.to_string());
    row.insert("radio-name".into(), identity.to_string());
    row.insert("master-interface".into(), "none".into());
    if !master_cfg.is_empty() {
        row.insert("configuration".into(), master_cfg);
    }
    row.insert(
        "disabled".into(),
        if action == "create-disabled" {
            "yes"
        } else {
            "no"
        }
        .into(),
    );
    row.insert(
        "dynamic".into(),
        if action == "create-dynamic-enabled" {
            "yes"
        } else {
            "no"
        }
        .into(),
    );
    let mut created = 0usize;
    if engine.add_generic_entry(CM_INTERFACE, row).is_ok() {
        created += 1;
    }
    if let Some(slaves) = rule.get("slave-configurations").filter(|s| !s.is_empty()) {
        for (si, sc) in slaves
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .enumerate()
        {
            let mut srow = BTreeMap::new();
            srow.insert("name".into(), format!("{if_name}-{}", si + 1));
            srow.insert("master-interface".into(), if_name.clone());
            srow.insert("configuration".into(), sc.to_string());
            srow.insert(
                "disabled".into(),
                if action == "create-disabled" {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            srow.insert(
                "dynamic".into(),
                if action == "create-dynamic-enabled" {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if engine.add_generic_entry(CM_INTERFACE, srow).is_ok() {
                created += 1;
            }
        }
    }
    created
}

pub(crate) fn handle_remote_cap<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let live = read_live_snapshot(Path::new(CAPSMAN_STATE_PATH));
            let stored = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_REMOTE_CAP);
            let mut objs = Vec::new();
            for (i, c) in live.remote_caps.iter().enumerate() {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, (i + 1) as u32);
                if let Ok(ip) = Ipv4Addr::from_str(&c.address) {
                    o.add_raw(0x04, ip.to_ipv6_mapped().octets().to_vec());
                }
                if let Some(mac) = parse_mac(&c.base_mac) {
                    o.add_raw(0x05, mac.to_vec());
                }
                o.add_u32(0x06, u32::from(c.port));
                o.add_string(0x02, &c.name);
                o.add_string(0x07, &c.board);
                o.add_string(0x08, &c.serial);
                o.add_string(0x0A, &c.version);
                o.add_string(0x0B, &c.identity);
                o.add_string(0x09, &c.base_mac);
                o.add_string(0x01, &c.state);
                o.add_u32(0x03, c.radios);
                objs.push(o);
            }
            for (i, r) in stored.iter().enumerate() {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, 1000 + row_id(r, i));
                if let Some(ip) = r.get("address").and_then(|s| Ipv4Addr::from_str(s).ok()) {
                    o.add_raw(0x04, ip.to_ipv6_mapped().octets().to_vec());
                }
                o.add_u32(0x06, parse_u32(r, "port", 5246));
                o.add_string(0x02, r.get("name").map(String::as_str).unwrap_or("cap1"));
                o.add_string(0x07, r.get("board").map(String::as_str).unwrap_or(""));
                o.add_string(0x08, r.get("serial").map(String::as_str).unwrap_or(""));
                o.add_string(0x0A, r.get("version").map(String::as_str).unwrap_or(""));
                o.add_string(0x0B, r.get("identity").map(String::as_str).unwrap_or(""));
                o.add_string(0x09, r.get("base-mac").map(String::as_str).unwrap_or(""));
                o.add_string(0x01, r.get("state").map(String::as_str).unwrap_or("Run"));
                o.add_u32(0x03, parse_u32(r, "radios", 1));
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        1 => {
            // Provision selected Remote CAPs
            let live = read_live_snapshot(Path::new(CAPSMAN_STATE_PATH));
            let mut g = engine.lock().expect("engine mutex poisoned");
            for cap in &live.remote_caps {
                let _ = provision_radio_into_cap_ifaces(&mut g, &cap.base_mac, &cap.identity);
            }
            base_reply(msg)
        }
        2 | 3 | STD_REMOVE => base_reply(msg),
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_radio<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST | STD_GET => {
            let live = read_live_snapshot(Path::new(CAPSMAN_STATE_PATH));
            let cap_ifs = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_INTERFACE);
            let objs: Vec<M2Message> = live
                .radios
                .iter()
                .enumerate()
                .map(|(i, rad)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, (i + 1) as u32);
                    if let Some(mac) = parse_mac(&rad.radio_mac) {
                        o.add_raw(0x03, mac.to_vec());
                    }
                    o.add_string(0x04, &rad.remote_cap_name);
                    o.add_string(0x06, &rad.remote_cap_identity);
                    if let Some((ci, cr)) = cap_ifs.iter().enumerate().find(|(_, x)| {
                        x.get("radio-mac")
                            .map(|m| m.eq_ignore_ascii_case(&rad.radio_mac))
                            .unwrap_or(false)
                    }) {
                        o.add_u32(0x05, cap_iface_obj_id(cr, ci));
                    }
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        1 => {
            // Provision Radio
            let live = read_live_snapshot(Path::new(CAPSMAN_STATE_PATH));
            let mut g = engine.lock().expect("engine mutex poisoned");
            for rad in &live.radios {
                let _ = provision_radio_into_cap_ifaces(
                    &mut g,
                    &rad.radio_mac,
                    &rad.remote_cap_identity,
                );
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_registration_table<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let live = read_live_snapshot(Path::new(CAPSMAN_STATE_PATH));
            let cap_ifs = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CM_INTERFACE);
            let objs: Vec<M2Message> = live
                .registrations
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, (i + 1) as u32);
                    if let Some((ci, cr)) = cap_ifs.iter().enumerate().find(|(_, x)| {
                        x.get("name").map(String::as_str) == Some(r.interface.as_str())
                    }) {
                        o.add_u32(0x02, cap_iface_obj_id(cr, ci));
                    }
                    o.add_string(0x0D, &r.ssid);
                    if let Some(mac) = parse_mac(&r.mac_address) {
                        o.add_raw(0x01, mac.to_vec());
                    }
                    o.add_string(0x0F, &r.eap_identity);
                    o.add_string(0x04, &r.tx_rate);
                    o.add_string(0x03, &r.rx_rate);
                    o.add_u32(0x07, r.uptime_secs);
                    if let Ok(ip) = Ipv4Addr::from_str(&r.last_ip) {
                        o.add_u32(0x12, ipv4_to_le_u32(ip));
                    }
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_lb_group<B: SystemBackend>(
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
                .list_generic(CM_LB_GROUP);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, row_id(r, i));
                    o.add_string(STD_NAME, r.get("name").map(String::as_str).unwrap_or("lb1"));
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
                "name".into(),
                msg.get_text(STD_NAME).unwrap_or_else(|| "lb1".into()),
            );
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(CM_LB_GROUP, row) {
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
            let rows = g.backend().list_generic(CM_LB_GROUP);
            for id in ids {
                if let Some(ex) = find_row(&rows, id)
                    && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(CM_LB_GROUP, &rid);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_scanner(msg: &M2Message, cmd: u32) -> M2Message {
    match cmd {
        STD_START | STD_POLL => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_CANCEL => base_reply(msg),
        _ => base_reply(msg),
    }
}

// ============================================================================
// 8. WiFi Wave2 CAPsMAN ([138, 16..=19])
// ============================================================================

pub(crate) fn handle_wifi_capsman_manager<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(WIFI_CAPSMAN)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_bool(0x01, parse_yes(&row, "enabled", false));
            rep.add_bool(0x03, parse_yes(&row, "require-peer-certificate", false));
            rep.add_string(
                0x07,
                row.get("package-path").map(String::as_str).unwrap_or(""),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut row = g
                .backend()
                .list_generic(WIFI_CAPSMAN)
                .into_iter()
                .next()
                .unwrap_or_default();
            row.remove(".id");
            if let Some(v) = msg.get_bool(0x01) {
                row.insert("enabled".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_bool(0x03) {
                row.insert(
                    "require-peer-certificate".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(s) = msg.get_text(0x07) {
                row.insert("package-path".into(), s);
            }
            let _ = g.set_generic_singleton(WIFI_CAPSMAN, row);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}
