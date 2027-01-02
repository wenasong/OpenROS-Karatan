//! WinBox 4 backend handlers & live daemon/config synchronizers for the 6 modular
//! OpenROS-Rust extra packages whose official GUI modules (`.jg.gz`) exist in WinBox:
//!
//! - **`gps`** (`gps.jg.gz`): `[58, 1]` System -> GPS (+ `[52, 1]` System -> Ports) -> `/rw/etc/gps.conf` + `gpsd`/`gpspipe`
//! - **`ups`** (`ups.jg.gz`): `[54, 1]` System -> UPS & `[54, 2]` HID Ports -> `/rw/etc/nut/ups.conf` + `upsdrvctl`/`upsd`/`upsc`
//! - **`container`** (`container.jg.gz`): `[146, 1]` Containers, `[146]` Start/Stop, `[146, 5]` Config, `[146, 4]` Mounts, `[146, 3]` Envs, `[146, 6]` Log -> `/rw/containers/` + `crun`/`openros-container`
//! - **`user-manager`** (`userman5.jg.gz`): `[100, 1..=13]` Settings, Advanced, Routers, Users, Groups, Profiles, User Profiles, Limitations, Profile Limitations, Sessions, Database -> `/rw/etc/freeradius/{clients.conf,users}` + `freeradius`
//! - **`iot`** (`iot.jg.gz`): `[143, 2]` MQTT Brokers, `[143, 1]` Publish/Connect/Disconnect, `[143, 3]` Subscriptions -> `/rw/etc/mosquitto/mosquitto.conf` + `mosquitto_pub`
//! - **`ipv6-ra`** (`ipv6.jg.gz`): `[31, 1]` IPv6 ND Interfaces, `[31, 2]` ND Prefixes, `[31, 4]` ND Settings -> `/rw/etc/radvd.conf` + `radvd`

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_sys::SystemBackend;

use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, M2Message, STD_ADD, STD_COMMENT, STD_CURSOR, STD_DEFAULT,
    STD_DISABLED, STD_GET, STD_ID, STD_ITEM_GET, STD_ITEM_SET, STD_LIST, STD_NAME, STD_NEXT,
    STD_POLL, STD_REMOVE, STD_SET,
};
use crate::{
    SessionState, base_reply, error_reply, ipv4_to_le_u32, le_u32_to_ipv4, list_reply,
    stable_obj_id,
};

fn is_live_router<B: SystemBackend>(engine: &Engine<B>) -> bool {
    engine.files_dir() == Path::new("/rw/files")
}

fn find_row_by_obj_id(
    rows: &[BTreeMap<String, String>],
    id: u32,
) -> Option<&BTreeMap<String, String>> {
    rows.iter().enumerate().find_map(|(i, r)| {
        let oid = r
            .get(".id")
            .map(|s| stable_obj_id(s))
            .unwrap_or((i + 1) as u32);
        (oid == id).then_some(r)
    })
}

fn row_obj_id(row: &BTreeMap<String, String>, idx: usize) -> u32 {
    row.get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32)
}

fn parse_bool_yes(row: &BTreeMap<String, String>, key: &str, default: bool) -> bool {
    match row.get(key).map(String::as_str) {
        Some("yes" | "true" | "1") => true,
        Some("no" | "false" | "0") => false,
        _ => default,
    }
}

fn parse_u32_field(row: &BTreeMap<String, String>, key: &str, default: u32) -> u32 {
    row.get(key)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(default)
}

fn parse_u64_field(row: &BTreeMap<String, String>, key: &str, default: u64) -> u64 {
    row.get(key)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(default)
}

fn encode_addr_submsg(addr: &str) -> M2Message {
    let mut m = M2Message::new();
    let trimmed = addr.trim();
    if let Ok(ip4) = Ipv4Addr::from_str(trimmed) {
        m.add_u32(0xFEFF1F, 1); // IPV4
        m.add_u32(0xFEFF20, ipv4_to_le_u32(ip4));
    } else if let Ok(ip6) = Ipv6Addr::from_str(trimmed) {
        m.add_u32(0xFEFF1F, 2); // IPV6
        m.add_ip6(0xFEFF21, ip6.octets());
    } else if !trimmed.is_empty() {
        m.add_u32(0xFEFF1F, 0); // HOST/ANY
        m.add_string(0xFEFF26, trimmed);
    }
    m
}

fn decode_addr_submsg(sub: &M2Message) -> Option<String> {
    if let Some(ip4) = sub.get_u32(0xFEFF20) {
        return Some(le_u32_to_ipv4(ip4).to_string());
    }
    if let Some(ip6) = sub.get_ip6(0xFEFF21) {
        return Some(Ipv6Addr::from(ip6).to_string());
    }
    if let Some(host) = sub.get_text(0xFEFF26).filter(|s| !s.is_empty()) {
        return Some(host);
    }
    None
}

/// [L-12] Stop a background package daemon using BusyBox `killall` (falling back to `pkill -x`
/// if `killall` is absent).
fn pkill_exact(proc_name: &str) {
    let ka = Command::new("killall").arg(proc_name).status();
    if !matches!(ka, Ok(s) if s.success()) {
        let _ = Command::new("pkill").args(["-x", proc_name]).status();
    }
}

fn spawn_detached(bin: &str, args: &[&str]) {
    let _ = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

// ============================================================================
// 0. System -> Ports ([52, 1]) — Shared dropdown for GPS (`u2`) & UPS (`u1a`)
// ============================================================================

const STANDARD_PORTS: &[(u32, &str, &str)] = &[
    (1, "serial0", "/dev/ttyS0"),
    (2, "serial1", "/dev/ttyS1"),
    (3, "usb0", "/dev/ttyUSB0"),
    (4, "usb1", "/dev/ttyACM0"),
];

fn port_id_to_dev(id: u32) -> Option<&'static str> {
    STANDARD_PORTS
        .iter()
        .find(|(pid, _, _)| *pid == id)
        .map(|(_, _, dev)| *dev)
}

fn port_id_to_name(id: u32) -> &'static str {
    STANDARD_PORTS
        .iter()
        .find(|(pid, _, _)| *pid == id)
        .map(|(_, name, _)| *name)
        .unwrap_or("auto")
}

pub(crate) fn handle_system_ports(msg: &M2Message, cmd: u32) -> M2Message {
    let make_objs = || {
        STANDARD_PORTS
            .iter()
            .map(|(id, name, dev)| {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, *id);
                o.add_string(STD_NAME, *name);
                o.add_string(0x01, *name);
                o.add_u32(0x02, 9600); // baud-rate
                o.add_string(STD_COMMENT, *dev);
                o.add_bool(STD_DISABLED, false);
                o
            })
            .collect::<Vec<_>>()
    };
    match cmd {
        STD_LIST => list_reply(msg, make_objs()),
        STD_GET => {
            if let Some(want) = msg.get_u32(STD_ID)
                && let Some(found) = make_objs()
                    .into_iter()
                    .find(|o| o.get_u32(STD_ID) == Some(want))
            {
                let mut rep = base_reply(msg);
                rep.fields.extend(found.fields);
                return rep;
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 1. GPS ([58, 1]) — backed by `gps` extra package (`/rw/etc/gps.conf` + `gpsd`)
// ============================================================================

const GPS_TABLE: &str = "system/gps";

pub fn render_gps_conf(row: &BTreeMap<String, String>) -> String {
    let enabled = parse_bool_yes(row, "enabled", false);
    let port_id = parse_u32_field(row, "port-id", u32::MAX);
    let dev = if enabled {
        port_id_to_dev(port_id).unwrap_or("")
    } else {
        ""
    };
    format!(
        "# Generated by OpenROS-Rust WinBox GPS handler\nGPS_ENABLED={}\nGPS_DEV=\"{}\"\n",
        if enabled { "yes" } else { "no" },
        dev
    )
}

fn sync_gps_live(row: &BTreeMap<String, String>) {
    let conf = render_gps_conf(row);
    let _ = fs::create_dir_all("/rw/etc");
    let _ = fs::write("/rw/etc/gps.conf", conf);
    if !Path::new("/usr/sbin/gpsd").exists() {
        return;
    }
    pkill_exact("gpsd");
    let enabled = parse_bool_yes(row, "enabled", false);
    let port_id = parse_u32_field(row, "port-id", u32::MAX);
    if enabled
        && let Some(dev) = port_id_to_dev(port_id)
        && Path::new(dev).exists()
    {
        spawn_detached("/usr/sbin/gpsd", &["-n", "-G", dev]);
    }
}

struct GpsFix {
    valid: bool,
    lat: String,
    lon: String,
    alt: String,
    speed: String,
    bearing: String,
    sats: u32,
    fix_quality: u32,
    epoch: u32,
}

impl Default for GpsFix {
    fn default() -> Self {
        Self {
            valid: false,
            lat: "none".into(),
            lon: "none".into(),
            alt: "none".into(),
            speed: "0.0 km/h".into(),
            bearing: "none".into(),
            sats: 0,
            fix_quality: 0,
            epoch: 0,
        }
    }
}

fn extract_json_num(line: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\":");
    let pos = line.find(&needle)? + needle.len();
    let rest = line[pos..].trim_start();
    let end = rest
        .find(|c: char| !matches!(c, '0'..='9' | '.' | '-' | '+' | 'e' | 'E'))
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

fn read_live_gps_fix() -> GpsFix {
    let mut fix = GpsFix::default();
    if !Path::new("/usr/bin/gpspipe").exists() {
        return fix;
    }
    let Ok(out) = Command::new("/usr/bin/gpspipe")
        .args(["-w", "-n", "3"])
        .output()
    else {
        return fix;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains("\"class\":\"TPV\"") {
            let mode = extract_json_num(line, "mode").unwrap_or(0.0) as u32;
            fix.fix_quality = mode;
            if mode >= 2 {
                fix.valid = true;
                if let Some(lat) = extract_json_num(line, "lat") {
                    fix.lat = format!("{lat:.6}");
                }
                if let Some(lon) = extract_json_num(line, "lon") {
                    fix.lon = format!("{lon:.6}");
                }
                if let Some(alt) = extract_json_num(line, "alt") {
                    fix.alt = format!("{alt:.1}m");
                }
                if let Some(spd) = extract_json_num(line, "speed") {
                    fix.speed = format!("{:.1} km/h", spd * 3.6);
                }
                if let Some(track) = extract_json_num(line, "track") {
                    fix.bearing = format!("{track:.1} deg");
                }
                fix.epoch = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
            }
        } else if line.contains("\"class\":\"SKY\"")
            && let Some(u) = extract_json_num(line, "uSat")
        {
            fix.sats = u as u32;
        }
    }
    fix
}

pub(crate) fn handle_gps<B: SystemBackend>(
    _session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET | 1 | STD_POLL => {
            let (row, live) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let r = guard
                    .backend()
                    .list_generic(GPS_TABLE)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                (r, is_live_router(&guard))
            };
            let enabled = parse_bool_yes(&row, "enabled", false);
            let mut rep = base_reply(msg);
            rep.add_bool(0x01, enabled);
            rep.add_u32(0x02, parse_u32_field(&row, "port-id", u32::MAX));
            rep.add_bool(0x03, parse_bool_yes(&row, "set-system-time", false));
            rep.add_u32(0x04, parse_u32_field(&row, "channel", 0));
            rep.add_u32(0x05, parse_u32_field(&row, "init-channel", 0));
            rep.add_string(
                0x07,
                row.get("init-string").map(String::as_str).unwrap_or(""),
            );
            rep.add_u32(0x14, parse_u32_field(&row, "antenna", 0));
            rep.add_u32(0x17, parse_u32_field(&row, "coordinate-format", 1));

            let fix = if live && enabled {
                read_live_gps_fix()
            } else {
                GpsFix::default()
            };
            rep.add_u32(0x0A, fix.epoch);
            rep.add_string(0x0C, fix.lat);
            rep.add_string(0x0B, fix.lon);
            rep.add_string(0x0D, fix.alt);
            rep.add_string(0x0E, fix.speed);
            rep.add_string(0x11, "none");
            rep.add_string(0x12, fix.bearing);
            rep.add_string(0x13, "none");
            rep.add_bool(0x0F, fix.valid);
            rep.add_u32(0x10, fix.sats);
            rep.add_u32(0x15, fix.fix_quality);
            rep.add_u32(0x16, 0);
            rep.add_u32(0x1A, if fix.valid { 1 } else { 0 });
            rep
        }
        STD_ITEM_SET => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = guard
                .backend()
                .list_generic(GPS_TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            row.remove(".id");
            if let Some(v) = msg.get_bool(0x01) {
                row.insert("enabled".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_u32(0x02) {
                row.insert("port-id".into(), v.to_string());
                row.insert("port".into(), port_id_to_name(v).into());
            }
            if let Some(v) = msg.get_bool(0x03) {
                row.insert(
                    "set-system-time".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(v) = msg.get_u32(0x04) {
                row.insert("channel".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x05) {
                row.insert("init-channel".into(), v.to_string());
            }
            if let Some(v) = msg.get_text(0x07) {
                row.insert("init-string".into(), v);
            }
            if let Some(v) = msg.get_u32(0x14) {
                row.insert("antenna".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x17) {
                row.insert("coordinate-format".into(), v.to_string());
            }
            let live = is_live_router(&guard);
            if let Err(e) = guard.set_generic_singleton(GPS_TABLE, row.clone()) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            if live {
                sync_gps_live(&row);
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 2. UPS ([54, 1] & [54, 2]) — backed by `ups` extra package (NUT `upsd`/`upsc`)
// ============================================================================

const UPS_TABLE: &str = "system/ups";

pub fn render_nut_ups_conf(rows: &[BTreeMap<String, String>]) -> String {
    let mut out = String::from("# Generated by OpenROS-Rust WinBox UPS handler\n");
    for r in rows {
        if parse_bool_yes(r, "disabled", false) {
            continue;
        }
        let name = r
            .get("name")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("ups1");
        // A section name: anything else could close it or start another line.
        let name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let port_id = parse_u32_field(r, "port-id", 100);
        let (driver, port) = if let Some(dev) = port_id_to_dev(port_id) {
            ("apcsmart", dev)
        } else {
            ("usbhid-ups", "auto")
        };
        out.push_str(&format!("[{name}]\n"));
        out.push_str(&format!("  driver = {driver}\n"));
        out.push_str(&format!("  port = {port}\n"));
        if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
            // Comments may span lines; `desc` is one quoted line, and `\\` escapes in NUT.
            // An unescaped `#` is a parse error even inside quotes.
            let desc: String = c
                .chars()
                .map(|ch| if ch.is_control() { ' ' } else { ch })
                .filter(|ch| !matches!(ch, '"' | '\\'))
                .collect::<String>()
                .replace('#', "\\#");
            out.push_str(&format!("  desc = \"{desc}\"\n"));
        }
        out.push('\n');
    }
    out
}

fn sync_nut_live(rows: &[BTreeMap<String, String>]) {
    let conf = render_nut_ups_conf(rows);
    let _ = fs::create_dir_all("/rw/etc/nut");
    let _ = fs::write("/rw/etc/nut/ups.conf", &conf);
    if Path::new("/etc/nut").exists() {
        let _ = fs::write("/etc/nut/ups.conf", &conf);
    }
    if !Path::new("/usr/sbin/upsd").exists() {
        return;
    }
    let _ = Command::new("upsdrvctl")
        .args(["-u", "root", "stop"])
        .status();
    pkill_exact("upsd");
    if conf.contains('[') {
        let _ = Command::new("upsdrvctl")
            .args(["-u", "root", "start"])
            .status();
        spawn_detached("/usr/sbin/upsd", &["-u", "root"]);
    }
}

fn read_live_upsc(name: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if !Path::new("/usr/bin/upsc").exists() {
        return map;
    }
    let target = format!("{name}@localhost");
    if let Ok(out) = Command::new("/usr/bin/upsc").arg(&target).output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some((k, v)) = line.split_once(':') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn encode_ups_obj(row: &BTreeMap<String, String>, idx: usize, live: bool) -> M2Message {
    let mut o = M2Message::new();
    let name = row.get("name").map(String::as_str).unwrap_or("ups1");
    let disabled = parse_bool_yes(row, "disabled", false);
    o.add_u32(STD_ID, row_obj_id(row, idx));
    o.add_string(STD_NAME, name);
    o.add_string(0x02, name);
    o.add_u32(0x1A, parse_u32_field(row, "port-id", 100));
    o.add_u32(0x13, parse_u32_field(row, "offline-time", 300));
    o.add_u32(0x21, parse_u32_field(row, "min-runtime", 300));
    o.add_u32(0x18, parse_u32_field(row, "alarm-setting", 0));
    o.add_bool(STD_DISABLED, disabled);
    if let Some(c) = row.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }

    if live && !disabled {
        let kv = read_live_upsc(name);
        if let Some(v) = kv.get("ups.model") {
            o.add_string(0x08, v);
        }
        if let Some(v) = kv.get("ups.firmware") {
            o.add_string(0x09, v);
        }
        if let Some(v) = kv.get("ups.serial") {
            o.add_string(0x0A, v);
        }
        if let Some(v) = kv.get("ups.mfr.date") {
            o.add_string(0x0B, v);
        }
        if let Some(v) = kv.get("battery.charge").and_then(|s| s.parse::<f64>().ok()) {
            o.add_u32(0x0C, v.round() as u32);
        }
        if let Some(v) = kv
            .get("battery.voltage")
            .and_then(|s| s.parse::<f64>().ok())
        {
            o.add_u32(0x0D, (v * 100.0).round() as u32);
        }
        if let Some(v) = kv.get("input.voltage").and_then(|s| s.parse::<f64>().ok()) {
            o.add_u32(0x0E, (v * 100.0).round() as u32);
        }
        if let Some(v) = kv.get("output.voltage").and_then(|s| s.parse::<f64>().ok()) {
            o.add_u32(0x0F, (v * 100.0).round() as u32);
        }
        if let Some(v) = kv.get("ups.load").and_then(|s| s.parse::<f64>().ok()) {
            o.add_u32(0x10, v.round() as u32);
        }
        if let Some(v) = kv
            .get("input.frequency")
            .and_then(|s| s.parse::<f64>().ok())
        {
            o.add_u32(0x11, v.round() as u32);
        }
        if let Some(v) = kv
            .get("battery.voltage.nominal")
            .and_then(|s| s.parse::<f64>().ok())
        {
            o.add_u32(0x12, v.round() as u32);
        }
        if let Some(v) = kv
            .get("ups.temperature")
            .and_then(|s| s.parse::<f64>().ok())
        {
            o.add_u32(0x15, (v * 100.0).round() as u32);
        }
        if let Some(v) = kv
            .get("battery.runtime")
            .and_then(|s| s.parse::<f64>().ok())
        {
            o.add_u32(0x17, v.round() as u32);
        }
        if let Some(st) = kv.get("ups.status") {
            o.add_bool(0x04, st.contains("OL"));
            o.add_bool(0x03, st.contains("OB"));
            o.add_bool(0x1B, st.contains("RB"));
        }
    }
    o
}

pub(crate) fn handle_ups_ports(msg: &M2Message, cmd: u32) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, 100);
    o.add_string(STD_NAME, "usbhid1");
    o.add_string(0x01, "usbhid1");
    o.add_string(STD_COMMENT, "USB HID Auto");
    match cmd {
        STD_LIST => list_reply(msg, vec![o]),
        STD_GET => {
            let mut rep = base_reply(msg);
            rep.fields.extend(o.fields);
            rep
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_ups<B: SystemBackend>(
    _session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let (rows, live) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(UPS_TABLE),
                    is_live_router(&guard),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_ups_obj(r, i, live))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let (rows, live) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(UPS_TABLE),
                    is_live_router(&guard),
                )
            };
            let Some((idx, row)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "UPS entry not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode_ups_obj(row, idx, live).fields);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let count = guard.backend().list_generic(UPS_TABLE).len();
            let name = msg
                .get_text(0x02)
                .or_else(|| msg.get_text(STD_NAME))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("ups{}", count + 1));
            let mut row = BTreeMap::new();
            row.insert("name".into(), name);
            row.insert(
                "port-id".into(),
                msg.get_u32(0x1A).unwrap_or(100).to_string(),
            );
            row.insert(
                "offline-time".into(),
                msg.get_u32(0x13).unwrap_or(300).to_string(),
            );
            row.insert(
                "min-runtime".into(),
                msg.get_u32(0x21).unwrap_or(300).to_string(),
            );
            row.insert(
                "alarm-setting".into(),
                msg.get_u32(0x18).unwrap_or(0).to_string(),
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
            let live = is_live_router(&guard);
            match guard.add_generic_entry(UPS_TABLE, row) {
                Ok(raw_id) => {
                    if live {
                        let all = guard.backend().list_generic(UPS_TABLE);
                        sync_nut_live(&all);
                    }
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&raw_id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UPS_TABLE);
            for id in &ids {
                if let Some(existing) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = existing.get(".id").cloned()
                {
                    let mut patch = BTreeMap::new();
                    if let Some(v) = msg.get_text(0x02).or_else(|| msg.get_text(STD_NAME)) {
                        patch.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x1A) {
                        patch.insert("port-id".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x13) {
                        patch.insert("offline-time".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x21) {
                        patch.insert("min-runtime".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x18) {
                        patch.insert("alarm-setting".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        patch.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        patch.insert("comment".into(), v);
                    }
                    if !patch.is_empty() {
                        let _ = guard.set_generic_entry(UPS_TABLE, &raw_id, patch);
                    }
                }
            }
            if is_live_router(&guard) {
                let all = guard.backend().list_generic(UPS_TABLE);
                sync_nut_live(&all);
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UPS_TABLE);
            for id in &ids {
                if let Some(existing) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = existing.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(UPS_TABLE, &raw_id);
                }
            }
            if is_live_router(&guard) {
                let all = guard.backend().list_generic(UPS_TABLE);
                sync_nut_live(&all);
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 3. Container ([146, *]) — backed by `container` extra package (`crun`)
// ============================================================================

const CONTAINER_TABLE: &str = "container/list";
const CONTAINER_CONFIG_TABLE: &str = "container/config";
const CONTAINER_MOUNTS_TABLE: &str = "container/mounts";
const CONTAINER_ENVS_TABLE: &str = "container/envs";

fn container_status_to_u5(status: &str) -> u32 {
    match status {
        "starting" => 1,
        "running" => 2,
        "stopping" => 3,
        "extracting" => 4,
        "deleting" => 5,
        "failed" => 6,
        _ => 0, // stopped (S)
    }
}

fn build_container_spec_from_engine<B: SystemBackend>(
    guard: &Engine<B>,
    row: &BTreeMap<String, String>,
) -> openros_engine::container::ContainerSpec {
    let name = row
        .get("name")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "container1".into());
    let root_dir = openros_engine::container::resolve_root_dir(
        &name,
        row.get("root-dir").map(String::as_str).unwrap_or(""),
    );
    let cfg_row = guard
        .backend()
        .list_generic(CONTAINER_CONFIG_TABLE)
        .into_iter()
        .next()
        .unwrap_or_default();
    // [I-12] Scope envlist and mounts strictly per container when specified on the container row
    let wanted_envlist: std::collections::BTreeSet<String> = row
        .get("envlist")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let wanted_mounts: std::collections::BTreeSet<String> = row
        .get("mounts")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let envs = guard
        .backend()
        .list_generic(CONTAINER_ENVS_TABLE)
        .into_iter()
        .filter(|e| !parse_bool_yes(e, "disabled", false))
        .filter(|e| {
            if wanted_envlist.is_empty() {
                return false;
            }
            e.get("list")
                .is_some_and(|l| wanted_envlist.contains(l.trim()))
        })
        .filter_map(|e| {
            let k = e.get("key")?.clone();
            let v = e.get("value").cloned().unwrap_or_default();
            (!k.is_empty()).then_some((k, v))
        })
        .collect();
    let mounts = guard
        .backend()
        .list_generic(CONTAINER_MOUNTS_TABLE)
        .into_iter()
        .filter(|m| !parse_bool_yes(m, "disabled", false))
        .filter(|m| {
            if wanted_mounts.is_empty() {
                return false;
            }
            m.get("name")
                .is_some_and(|n| wanted_mounts.contains(n.trim()))
        })
        .filter_map(|m| {
            let src = m.get("src")?.clone();
            let dst = m.get("dst")?.clone();
            let ro = parse_u32_field(&m, "mode", 0) % 2 == 1;
            (!src.is_empty() && !dst.is_empty()).then_some((src, dst, ro))
        })
        .collect();
    openros_engine::container::ContainerSpec {
        name: name.clone(),
        remote_image: row.get("remote-image").cloned().unwrap_or_default(),
        file: row.get("file").cloned().unwrap_or_default(),
        root_dir,
        entrypoint: row.get("entrypoint").cloned().unwrap_or_default(),
        cmd: row.get("cmd").cloned().unwrap_or_default(),
        hostname: row.get("hostname").cloned().unwrap_or(name),
        start_on_boot: parse_bool_yes(row, "start-on-boot", false),
        envs,
        mounts,
        registry_user: cfg_row.get("username").cloned().unwrap_or_default(),
        registry_pass: cfg_row.get("password").cloned().unwrap_or_default(),
    }
}

fn encode_container_obj(
    row: &BTreeMap<String, String>,
    idx: usize,
    crun_states: &BTreeMap<String, (String, u32)>,
    live: bool,
) -> M2Message {
    let mut o = M2Message::new();
    let name = row.get("name").map(String::as_str).unwrap_or("container1");
    let cname = openros_engine::container::safe_container_name(name);
    let root_dir = openros_engine::container::resolve_root_dir(
        name,
        row.get("root-dir").map(String::as_str).unwrap_or(""),
    );

    let (status_str, pid) = if let Some((st, p)) = crun_states.get(&cname) {
        (st.as_str(), *p)
    } else if let Some(rt) = openros_engine::container::get_runtime_state(name) {
        (
            match rt.status.as_str() {
                "extracting" => "extracting",
                "starting" => "starting",
                "stopping" => "stopping",
                "failed" => "failed",
                "running" if !live => "running",
                _ => "stopped",
            },
            0,
        )
    } else if !live {
        (
            row.get("status").map(String::as_str).unwrap_or("stopped"),
            0,
        )
    } else {
        ("stopped", 0)
    };

    o.add_u32(STD_ID, row_obj_id(row, idx));
    o.add_string(STD_NAME, name);
    o.add_u32(0x05, container_status_to_u5(status_str));
    let remote = row.get("remote-image").map(String::as_str).unwrap_or("");
    o.add_string(0x13, remote);
    if !remote.is_empty() {
        o.add_string(0x03, remote); // Tag column
    }
    o.add_string(0x06, "linux"); // OS
    o.add_string(
        0x07,
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
    ); // Arch
    o.add_bool(0x27, parse_bool_yes(row, "check-certificate", false));
    o.add_string(0x11, root_dir.display().to_string());
    o.add_string(
        0x0D,
        row.get("hostname")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(name),
    );
    o.add_bool(0x15, parse_bool_yes(row, "start-on-boot", false));
    o.add_bool(0x12, true); // Logging enabled
    if let Some(ep) = row.get("entrypoint").filter(|s| !s.is_empty()) {
        o.add_string(0x3F, ep);
    }
    if let Some(cmd) = row.get("cmd").filter(|s| !s.is_empty()) {
        o.add_string(0x41, cmd);
    }
    if let Some(c) = row.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    if live {
        if let Ok(cfg_txt) = fs::read_to_string(root_dir.join("config.json")) {
            o.add_string(0x1E, cfg_txt); // Config JSON tab
        }
        if pid > 0 {
            o.add_u64(0x19, openros_engine::container::process_rss_bytes(pid)); // Memory Current
        }
    }
    o
}

pub(crate) fn handle_containers<B: SystemBackend>(
    _session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let (rows, live) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(CONTAINER_TABLE),
                    is_live_router(&guard),
                )
            };
            let crun_states = if live {
                openros_engine::container::live_crun_states()
            } else {
                BTreeMap::new()
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_container_obj(r, i, &crun_states, live))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let (rows, live) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(CONTAINER_TABLE),
                    is_live_router(&guard),
                )
            };
            let crun_states = if live {
                openros_engine::container::live_crun_states()
            } else {
                BTreeMap::new()
            };
            let Some((idx, row)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "Container not found");
            };
            let mut rep = base_reply(msg);
            rep.fields
                .extend(encode_container_obj(row, idx, &crun_states, live).fields);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let count = guard.backend().list_generic(CONTAINER_TABLE).len();
            let name = msg
                .get_text(STD_NAME)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("container{}", count + 1));
            let root_dir = msg
                .get_text(0x11)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("/rw/containers/{name}"));
            let mut row = BTreeMap::new();
            row.insert("name".into(), name.clone());
            row.insert("status".into(), "stopped".into());
            row.insert(
                "remote-image".into(),
                msg.get_text(0x13).unwrap_or_default(),
            );
            if let Some(f) = msg.get_text(0x01).filter(|s| !s.is_empty()) {
                row.insert("file".into(), f);
            }
            row.insert(
                "check-certificate".into(),
                if msg.get_bool(0x27).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert("root-dir".into(), root_dir);
            if let Some(h) = msg.get_text(0x0D).filter(|s| !s.is_empty()) {
                row.insert("hostname".into(), h);
            }
            if let Some(b) = msg.get_bool(0x15) {
                row.insert("start-on-boot".into(), if b { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_text(0x3F) {
                row.insert("entrypoint".into(), v);
            }
            if let Some(v) = msg.get_text(0x41) {
                row.insert("cmd".into(), v);
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            let live = is_live_router(&guard);
            let spec = build_container_spec_from_engine(&guard, &row);
            match guard.add_generic_entry(CONTAINER_TABLE, row) {
                Ok(raw_id) => {
                    if live {
                        if !spec.remote_image.trim().is_empty() {
                            let cname = spec.name.clone();
                            openros_engine::container::set_runtime_state(&cname, "extracting", "");
                            std::thread::spawn(move || {
                                match openros_engine::container::prepare_bundle(&spec, false) {
                                    Ok(()) => openros_engine::container::set_runtime_state(
                                        &spec.name, "stopped", "",
                                    ),
                                    Err(e) => {
                                        openros_engine::container::append_container_log(
                                            &spec.root_dir,
                                            &format!("PULL ERROR: {e}"),
                                        );
                                        openros_engine::container::set_runtime_state(
                                            &spec.name, "failed", &e,
                                        );
                                    }
                                }
                            });
                        } else {
                            let _ = openros_engine::container::prepare_bundle(&spec, false);
                        }
                    }
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&raw_id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(CONTAINER_TABLE);
            for id in &ids {
                if let Some(existing) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = existing.get(".id").cloned()
                {
                    let mut patch = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        patch.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x13) {
                        patch.insert("remote-image".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x11) {
                        patch.insert("root-dir".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x0D) {
                        patch.insert("hostname".into(), v);
                    }
                    if let Some(v) = msg.get_bool(0x15) {
                        patch.insert("start-on-boot".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(0x3F) {
                        patch.insert("entrypoint".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x41) {
                        patch.insert("cmd".into(), v);
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        patch.insert("comment".into(), v);
                    }
                    if !patch.is_empty() {
                        let _ = guard.set_generic_entry(CONTAINER_TABLE, &raw_id, patch);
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
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let live = is_live_router(&guard);
            let rows = guard.backend().list_generic(CONTAINER_TABLE);
            for id in &ids {
                if let Some(existing) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = existing.get(".id").cloned()
                {
                    if live && let Some(name) = existing.get("name") {
                        let root_dir = openros_engine::container::resolve_root_dir(
                            name,
                            existing.get("root-dir").map(String::as_str).unwrap_or(""),
                        );
                        openros_engine::container::stop_container(name, &root_dir);
                        // [I-05] Remove container bundle (autostart, config.json, rootfs) on delete
                        let _ = std::fs::remove_dir_all(&root_dir);
                    }
                    let _ = guard.remove_generic_entry(CONTAINER_TABLE, &raw_id);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_container_actions<B: SystemBackend>(
    _session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let ids = msg.get_target_ids();
    let mut guard = engine.lock().expect("engine mutex poisoned");
    let live = is_live_router(&guard);
    let rows = guard.backend().list_generic(CONTAINER_TABLE);

    for id in &ids {
        let Some(existing) = find_row_by_obj_id(&rows, *id) else {
            continue;
        };
        let Some(raw_id) = existing.get(".id").cloned() else {
            continue;
        };
        let spec = build_container_spec_from_engine(&guard, existing);
        let name = spec.name.clone();
        match cmd {
            2 => {
                // Start
                let next_status = if live {
                    match openros_engine::container::start_container(spec) {
                        Ok(st) => st,
                        Err(e) => return error_reply(msg, ERR_FAILED, &e),
                    }
                } else {
                    "running".into()
                };
                let mut patch = BTreeMap::new();
                patch.insert("status".into(), next_status.clone());
                let _ = guard.set_generic_entry(CONTAINER_TABLE, &raw_id, patch);
                guard.record_log(
                    "container,info",
                    format!("container '{name}' -> {next_status}"),
                );
            }
            3 => {
                // Stop
                if live {
                    openros_engine::container::stop_container(&name, &spec.root_dir);
                }
                let mut patch = BTreeMap::new();
                patch.insert("status".into(), "stopped".into());
                let _ = guard.set_generic_entry(CONTAINER_TABLE, &raw_id, patch);
                guard.record_log("container,info", format!("stopped container '{name}'"));
            }
            4 => {
                // Repull
                if live && let Err(e) = openros_engine::container::repull_container(spec) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
                guard.record_log(
                    "container,info",
                    format!("repulling image for container '{name}'"),
                );
            }
            8 => {
                // Restart
                let next_status = if live {
                    openros_engine::container::stop_container(&name, &spec.root_dir);
                    match openros_engine::container::start_container(spec) {
                        Ok(st) => st,
                        Err(e) => return error_reply(msg, ERR_FAILED, &e),
                    }
                } else {
                    "running".into()
                };
                let mut patch = BTreeMap::new();
                patch.insert("status".into(), next_status.clone());
                let _ = guard.set_generic_entry(CONTAINER_TABLE, &raw_id, patch);
                guard.record_log(
                    "container,info",
                    format!("restarted container '{name}' -> {next_status}"),
                );
            }
            _ => {}
        }
    }
    base_reply(msg)
}

pub(crate) fn handle_container_logs<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let (rows, live) = {
        let guard = engine.lock().expect("engine mutex poisoned");
        (
            guard.backend().list_generic(CONTAINER_TABLE),
            is_live_router(&guard),
        )
    };
    let mut objs = Vec::new();
    let mut seq = 1u32;
    if live {
        for (i, r) in rows.iter().enumerate() {
            let cid = row_obj_id(r, i);
            let name = r.get("name").map(String::as_str).unwrap_or("container1");
            let root_dir = openros_engine::container::resolve_root_dir(
                name,
                r.get("root-dir").map(String::as_str).unwrap_or(""),
            );
            for (ts, line) in openros_engine::container::read_container_log_lines(&root_dir, 80) {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, seq);
                o.add_u32(0x190, ts);
                o.add_u32(0x191, cid);
                o.add_string(0x192, line);
                objs.push(o);
                seq = seq.saturating_add(1);
            }
        }
    }
    list_reply(msg, objs)
}

pub(crate) fn handle_container_layers(msg: &M2Message, cmd: u32) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let mut objs = Vec::new();
    if let Ok(rd) = fs::read_dir(openros_engine::container::LAYERS_DIR) {
        for (idx, ent) in rd.flatten().enumerate() {
            let fname = ent.file_name().to_string_lossy().to_string();
            let size = ent.metadata().map(|m| m.len()).unwrap_or(0);
            let mut o = M2Message::new();
            o.add_u32(STD_ID, (idx + 1) as u32);
            o.add_string(STD_NAME, fname);
            o.add_string(0x1F6, openros_engine::container::LAYERS_DIR);
            o.add_u64(0x1F7, size);
            o.add_u32(0x1F9, 0); // Layer
            objs.push(o);
        }
    }
    list_reply(msg, objs)
}

pub(crate) fn handle_container_config<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard
                    .backend()
                    .list_generic(CONTAINER_CONFIG_TABLE)
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0x133, parse_bool_yes(&row, "registry-opt", false));
            rep.add_string(0x130, row.get("username").map(String::as_str).unwrap_or(""));
            rep.add_string(0x131, row.get("password").map(String::as_str).unwrap_or(""));
            rep.add_string(
                0x132,
                row.get("layer-dir")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/rw/containers/layers"),
            );
            rep.add_string(
                0x12F,
                row.get("tmp-dir")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/rw/containers/tmp"),
            );
            rep.add_u64(0x12D, parse_u64_field(&row, "memory-high", 0));
            rep.add_u64(0x136, parse_u64_field(&row, "memory-max", 0));
            rep.add_u64(0x135, 0);
            rep.add_u64(0x137, parse_u64_field(&row, "swap-max", 0));
            rep.add_u64(0x138, 0);
            rep
        }
        STD_ITEM_SET => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = guard
                .backend()
                .list_generic(CONTAINER_CONFIG_TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            row.remove(".id");
            if let Some(v) = msg.get_bool(0x133) {
                row.insert("registry-opt".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_text(0x130) {
                row.insert("username".into(), v);
            }
            if let Some(v) = msg.get_text(0x131) {
                row.insert("password".into(), v);
            }
            if let Some(v) = msg.get_text(0x132) {
                row.insert("layer-dir".into(), v);
            }
            if let Some(v) = msg.get_text(0x12F) {
                row.insert("tmp-dir".into(), v);
            }
            if let Some(v) = msg.get_u64(0x12D) {
                row.insert("memory-high".into(), v.to_string());
            }
            if let Some(v) = msg.get_u64(0x136) {
                row.insert("memory-max".into(), v.to_string());
            }
            if let Some(v) = msg.get_u64(0x137) {
                row.insert("swap-max".into(), v.to_string());
            }
            if let Err(e) = guard.set_generic_singleton(CONTAINER_CONFIG_TABLE, row) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_container_mounts<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("mnt1"),
        );
        o.add_string(0xCA, r.get("src").map(String::as_str).unwrap_or(""));
        o.add_string(0xCB, r.get("dst").map(String::as_str).unwrap_or(""));
        o.add_u32(0xCD, parse_u32_field(r, "mode", 0));
        o
    };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CONTAINER_MOUNTS_TABLE);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME).unwrap_or_else(|| "mnt1".into()),
            );
            row.insert("src".into(), msg.get_text(0xCA).unwrap_or_default());
            row.insert("dst".into(), msg.get_text(0xCB).unwrap_or_default());
            row.insert("mode".into(), msg.get_u32(0xCD).unwrap_or(0).to_string());
            match guard.add_generic_entry(CONTAINER_MOUNTS_TABLE, row) {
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
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(CONTAINER_MOUNTS_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0xCA) {
                        p.insert("src".into(), v);
                    }
                    if let Some(v) = msg.get_text(0xCB) {
                        p.insert("dst".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0xCD) {
                        p.insert("mode".into(), v.to_string());
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(CONTAINER_MOUNTS_TABLE, &raw_id, p);
                    }
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(CONTAINER_MOUNTS_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(CONTAINER_MOUNTS_TABLE, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_container_envs<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("env1"),
        );
        o.add_string(0x66, r.get("key").map(String::as_str).unwrap_or(""));
        o.add_string(0x67, r.get("value").map(String::as_str).unwrap_or(""));
        o
    };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(CONTAINER_ENVS_TABLE);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME).unwrap_or_else(|| "env1".into()),
            );
            row.insert("key".into(), msg.get_text(0x66).unwrap_or_default());
            row.insert("value".into(), msg.get_text(0x67).unwrap_or_default());
            match guard.add_generic_entry(CONTAINER_ENVS_TABLE, row) {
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
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(CONTAINER_ENVS_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x66) {
                        p.insert("key".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x67) {
                        p.insert("value".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(CONTAINER_ENVS_TABLE, &raw_id, p);
                    }
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(CONTAINER_ENVS_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(CONTAINER_ENVS_TABLE, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 4. User Manager ([100, *]) — backed by `user-manager` extra package (FreeRADIUS)
// ============================================================================

const UM_SETTINGS: &str = "user-manager/settings";
const UM_ADVANCED: &str = "user-manager/advanced";
const UM_ROUTERS: &str = "user-manager/router";
const UM_USERS: &str = "user-manager/user";
const UM_GROUPS: &str = "user-manager/group";
const UM_PROFILES: &str = "user-manager/profile";
const UM_USER_PROFILES: &str = "user-manager/user-profile";
const UM_LIMITATIONS: &str = "user-manager/limitation";
const UM_PROFILE_LIMITS: &str = "user-manager/profile-limitation";

pub fn render_freeradius_clients(routers: &[BTreeMap<String, String>]) -> String {
    openros_engine::user_manager::render_freeradius_clients(routers)
}

pub fn render_freeradius_users(
    users: &[BTreeMap<String, String>],
    user_profiles: &[BTreeMap<String, String>],
    profile_limits: &[BTreeMap<String, String>],
    limitations: &[BTreeMap<String, String>],
) -> String {
    openros_engine::user_manager::render_freeradius_users(
        users,
        user_profiles,
        profile_limits,
        limitations,
        &[],
    )
}

fn sync_freeradius_live<B: SystemBackend>(engine: &Engine<B>) {
    if !is_live_router(engine) {
        return;
    }
    let snap = engine.backend().snapshot();
    let _ = openros_engine::user_manager::sync_freeradius_from_tables(&snap.generic_tables);
}

pub(crate) fn handle_userman_settings<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let (row, active) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let r = guard
                    .backend()
                    .list_generic(UM_SETTINGS)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let act = guard.backend().list_generic("ppp/active").len() as u32;
                (r, act)
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0x01, parse_bool_yes(&row, "enabled", true));
            rep.add_u32(0x02, parse_u32_field(&row, "auth-port", 1812));
            rep.add_u32(0x03, parse_u32_field(&row, "acct-port", 1813));
            rep.add_u32(0x04, parse_u32_field(&row, "certificate", 0));
            rep.add_bool(0x05, parse_bool_yes(&row, "use-profiles", true));
            rep.add_u32(0x06, parse_u32_field(&row, "require-message-auth", 0));
            rep.add_u32(0x07, parse_u32_field(&row, "radsec-cert", 0));
            rep.add_u32(0x64, active);
            rep
        }
        STD_ITEM_SET => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = guard
                .backend()
                .list_generic(UM_SETTINGS)
                .into_iter()
                .next()
                .unwrap_or_default();
            row.remove(".id");
            if let Some(v) = msg.get_bool(0x01) {
                row.insert("enabled".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_u32(0x02) {
                row.insert("auth-port".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x03) {
                row.insert("acct-port".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x04) {
                row.insert("certificate".into(), v.to_string());
            }
            if let Some(v) = msg.get_bool(0x05) {
                row.insert("use-profiles".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_u32(0x06) {
                row.insert("require-message-auth".into(), v.to_string());
            }
            if let Err(e) = guard.set_generic_singleton(UM_SETTINGS, row) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            sync_freeradius_live(&guard);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_advanced<B: SystemBackend>(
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
                .list_generic(UM_ADVANCED)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_string(
                0x01,
                row.get("private-username")
                    .map(String::as_str)
                    .unwrap_or(""),
            );
            rep.add_string(
                0x02,
                row.get("private-password")
                    .map(String::as_str)
                    .unwrap_or(""),
            );
            rep
        }
        STD_ITEM_SET => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = guard
                .backend()
                .list_generic(UM_ADVANCED)
                .into_iter()
                .next()
                .unwrap_or_default();
            row.remove(".id");
            if let Some(v) = msg.get_text(0x01) {
                row.insert("private-username".into(), v);
            }
            if let Some(v) = msg.get_text(0x02) {
                row.insert("private-password".into(), v);
            }
            let _ = guard.set_generic_singleton(UM_ADVANCED, row);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_database<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let live = is_live_router(&engine.lock().expect("engine mutex poisoned"));
            let mut db_size = 0u64;
            if live && let Ok(rd) = fs::read_dir("/rw/etc/freeradius") {
                for ent in rd.flatten() {
                    if let Ok(m) = ent.metadata() {
                        db_size += m.len();
                    }
                }
            }
            let mut rep = base_reply(msg);
            rep.add_string(0x01, "/rw/etc/freeradius");
            rep.add_u64(0x02, db_size);
            rep.add_u64(0x03, 512 * 1024 * 1024);
            rep
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_routers<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("router1"),
        );
        o.add_msg(
            0x05,
            encode_addr_submsg(r.get("address").map(String::as_str).unwrap_or("127.0.0.1")),
        );
        o.add_u32(0x06, parse_u32_field(r, "protocol", 0));
        o.add_string(
            0x01,
            r.get("shared-secret").map(String::as_str).unwrap_or(""),
        );
        o.add_u32(0x04, parse_u32_field(r, "coa-port", 3799));
        o.add_bool(STD_DISABLED, parse_bool_yes(r, "disabled", false));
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
                .list_generic(UM_ROUTERS);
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
                .list_generic(UM_ROUTERS);
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "Router not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i).fields);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let count = guard.backend().list_generic(UM_ROUTERS).len();
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("router{}", count + 1)),
            );
            let addr = msg
                .get_msg(0x05)
                .and_then(decode_addr_submsg)
                .or_else(|| msg.get_text(0x05))
                .unwrap_or_else(|| "127.0.0.1".into());
            row.insert("address".into(), addr);
            row.insert(
                "protocol".into(),
                msg.get_u32(0x06).unwrap_or(0).to_string(),
            );
            row.insert(
                "shared-secret".into(),
                msg.get_text(0x01).unwrap_or_default(),
            );
            row.insert(
                "coa-port".into(),
                msg.get_u32(0x04).unwrap_or(3799).to_string(),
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
            match guard.add_generic_entry(UM_ROUTERS, row) {
                Ok(id) => {
                    sync_freeradius_live(&guard);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_ROUTERS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(addr) = msg
                        .get_msg(0x05)
                        .and_then(decode_addr_submsg)
                        .or_else(|| msg.get_text(0x05))
                    {
                        p.insert("address".into(), addr);
                    }
                    if let Some(v) = msg.get_u32(0x06) {
                        p.insert("protocol".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_text(0x01) {
                        p.insert("shared-secret".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x04) {
                        p.insert("coa-port".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(UM_ROUTERS, &raw_id, p);
                    }
                }
            }
            sync_freeradius_live(&guard);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_ROUTERS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(UM_ROUTERS, &raw_id);
                }
            }
            sync_freeradius_live(&guard);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_users<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("user1"),
        );
        o.add_string(0x01, r.get("password").map(String::as_str).unwrap_or(""));
        o.add_u32(0x02, parse_u32_field(r, "shared-users", 1));
        if let Some(cid) = r.get("caller-id").filter(|s| !s.is_empty()) {
            o.add_string(0x03, cid);
        }
        o.add_u32(0x05, parse_u32_field(r, "group-id", 1));
        if let Some(otp) = r.get("otp-secret").filter(|s| !s.is_empty()) {
            o.add_string(0x08, otp);
        }
        o.add_bool(STD_DISABLED, parse_bool_yes(r, "disabled", false));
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
                .list_generic(UM_USERS);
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
                .list_generic(UM_USERS);
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "User not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i).fields);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let count = guard.backend().list_generic(UM_USERS).len();
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("user{}", count + 1)),
            );
            row.insert("password".into(), msg.get_text(0x01).unwrap_or_default());
            row.insert(
                "shared-users".into(),
                msg.get_u32(0x02).unwrap_or(1).to_string(),
            );
            if let Some(v) = msg.get_text(0x03) {
                row.insert("caller-id".into(), v);
            }
            row.insert(
                "group-id".into(),
                msg.get_u32(0x05).unwrap_or(1).to_string(),
            );
            if let Some(v) = msg.get_text(0x08) {
                row.insert("otp-secret".into(), v);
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
            match guard.add_generic_entry(UM_USERS, row) {
                Ok(id) => {
                    sync_freeradius_live(&guard);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        1 => {
            // [F-36] Add Batch Users: generate cryptographically random credentials of requested length
            // and attach selected profile if provided.
            let count = msg.get_u32(0x7D2).unwrap_or(1).clamp(1, 200);
            let prefix = msg
                .get_text(0x7D5)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "user".into());
            let pw_len = msg.get_u32(0x7D1).unwrap_or(8).clamp(4, 32) as usize;
            let user_rand_len = msg.get_u32(0x7D3).unwrap_or(6).clamp(4, 16) as usize;
            let prof_id = msg.get_u32(0x06).or_else(|| msg.get_u32(0x7D6));

            let gen_rand = |len: usize, seed: u64| -> String {
                const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
                let mut buf = vec![0u8; len];
                let mut filled = false;
                if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                    use std::io::Read;
                    if f.read_exact(&mut buf).is_ok() {
                        filled = true;
                    }
                }
                if !filled {
                    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
                    for b in &mut buf {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        *b = (x & 0xFF) as u8;
                    }
                }
                buf.into_iter()
                    .map(|b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
                    .collect()
            };

            let mut guard = engine.lock().expect("engine mutex poisoned");
            let now_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1);
            let prof_name = prof_id.and_then(|pid| {
                guard
                    .backend()
                    .list_generic(UM_PROFILES)
                    .into_iter()
                    .enumerate()
                    .find(|(idx, r)| row_obj_id(r, *idx) == pid)
                    .and_then(|(_, r)| r.get("name").cloned())
            });
            for i in 1..=count {
                let uname = format!(
                    "{prefix}{}",
                    gen_rand(user_rand_len, now_ns.wrapping_add(i as u64 * 31))
                );
                let passwd = gen_rand(pw_len, now_ns.wrapping_add(i as u64 * 997));
                let mut row = BTreeMap::new();
                row.insert("name".into(), uname.clone());
                row.insert("password".into(), passwd);
                row.insert("shared-users".into(), "1".into());
                row.insert("group-id".into(), "1".into());
                row.insert("disabled".into(), "no".into());
                if guard.add_generic_entry(UM_USERS, row).is_ok()
                    && let Some(ref pname) = prof_name
                {
                    let mut up = BTreeMap::new();
                    up.insert("user".into(), uname);
                    up.insert("profile".into(), pname.clone());
                    up.insert("state".into(), "running-active".into());
                    let _ = guard.add_generic_entry(UM_USER_PROFILES, up);
                }
            }
            sync_freeradius_live(&guard);
            base_reply(msg)
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_USERS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x01) {
                        p.insert("password".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x02) {
                        p.insert("shared-users".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_text(0x03) {
                        p.insert("caller-id".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x05) {
                        p.insert("group-id".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_text(0x08) {
                        p.insert("otp-secret".into(), v);
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(UM_USERS, &raw_id, p);
                    }
                }
            }
            sync_freeradius_live(&guard);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_USERS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(UM_USERS, &raw_id);
                }
            }
            sync_freeradius_live(&guard);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_groups<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let build_all = |rows: &[BTreeMap<String, String>]| {
        let mut objs = Vec::new();
        let mut def = M2Message::new();
        def.add_u32(STD_ID, 1);
        def.add_string(STD_NAME, "default");
        def.add_bool(STD_DEFAULT, true);
        def.add_u32(0x02, 0x1F); // PAP/CHAP/MSCHAP
        def.add_u32(0x03, 0x1F);
        objs.push(def);
        for (i, r) in rows.iter().enumerate() {
            let mut o = M2Message::new();
            let raw = row_obj_id(r, i);
            o.add_u32(STD_ID, if raw == 1 { 2 } else { raw });
            o.add_string(
                STD_NAME,
                r.get("name").map(String::as_str).unwrap_or("group"),
            );
            o.add_u32(0x02, parse_u32_field(r, "outer-auths", 0x1F));
            o.add_u32(0x03, parse_u32_field(r, "inner-auths", 0x1F));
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
                .list_generic(UM_GROUPS);
            list_reply(msg, build_all(&rows))
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME).unwrap_or_else(|| "group1".into()),
            );
            row.insert(
                "outer-auths".into(),
                msg.get_u32(0x02).unwrap_or(0x1F).to_string(),
            );
            row.insert(
                "inner-auths".into(),
                msg.get_u32(0x03).unwrap_or(0x1F).to_string(),
            );
            match guard.add_generic_entry(UM_GROUPS, row) {
                Ok(id) => {
                    let mut rep = base_reply(msg);
                    let oid = stable_obj_id(&id);
                    rep.add_u32(STD_ID, if oid == 1 { 2 } else { oid });
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_GROUPS);
            for id in &ids {
                if *id == 1 {
                    continue;
                }
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(UM_GROUPS, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_profiles<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("profile1"),
        );
        o.add_u32(0x01, parse_u32_field(r, "validity", 0));
        o.add_u32(0x02, parse_u32_field(r, "starts-when", 0));
        o.add_u32(0x03, parse_u32_field(r, "price", 0));
        o.add_string(
            0x04,
            r.get("name-for-users").map(String::as_str).unwrap_or(""),
        );
        o.add_u32(0x05, parse_u32_field(r, "override-shared-users", 0));
        o
    };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(UM_PROFILES);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME).unwrap_or_else(|| "profile1".into()),
            );
            row.insert(
                "validity".into(),
                msg.get_u32(0x01).unwrap_or(0).to_string(),
            );
            row.insert(
                "starts-when".into(),
                msg.get_u32(0x02).unwrap_or(0).to_string(),
            );
            row.insert("price".into(), msg.get_u32(0x03).unwrap_or(0).to_string());
            row.insert(
                "name-for-users".into(),
                msg.get_text(0x04).unwrap_or_default(),
            );
            row.insert(
                "override-shared-users".into(),
                msg.get_u32(0x05).unwrap_or(0).to_string(),
            );
            match guard.add_generic_entry(UM_PROFILES, row) {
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
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_PROFILES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x01) {
                        p.insert("validity".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x02) {
                        p.insert("starts-when".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x03) {
                        p.insert("price".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_text(0x04) {
                        p.insert("name-for-users".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(UM_PROFILES, &raw_id, p);
                    }
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_PROFILES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(UM_PROFILES, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_user_profiles<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_u32(0x01, parse_u32_field(r, "user-id", 0));
        o.add_u32(0x02, parse_u32_field(r, "profile-id", 0));
        o.add_u32(0x03, parse_u32_field(r, "state", 1));
        o.add_u32(0x04, parse_u32_field(r, "end-time", 0));
        o
    };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(UM_USER_PROFILES);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert("user-id".into(), msg.get_u32(0x01).unwrap_or(0).to_string());
            row.insert(
                "profile-id".into(),
                msg.get_u32(0x02).unwrap_or(0).to_string(),
            );
            row.insert("state".into(), "1".into());
            match guard.add_generic_entry(UM_USER_PROFILES, row) {
                Ok(id) => {
                    sync_freeradius_live(&guard);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_USER_PROFILES);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(UM_USER_PROFILES, &raw_id);
                }
            }
            sync_freeradius_live(&guard);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_limitations<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("lim1"),
        );
        // [F-33] Map official WinBox User Manager Limitations IDs: q1=download, q2=upload, u50=rx, u51=tx
        o.add_u64(0x01, parse_u64_field(r, "download-limit", 0));
        o.add_u64(0x02, parse_u64_field(r, "upload-limit", 0));
        o.add_u64(0x03, parse_u64_field(r, "transfer-limit", 0));
        o.add_u32(0x05, parse_u32_field(r, "session-limit", 0));
        let rx = parse_u64_field(r, "rate-limit-rx", 0);
        let tx = parse_u64_field(r, "rate-limit-tx", 0);
        o.add_u32(0x50, rx.min(u32::MAX as u64) as u32);
        o.add_u32(0x51, tx.min(u32::MAX as u64) as u32);
        o.add_u64(0x54, rx);
        o.add_u64(0x55, tx);
        o.add_u32(0x5A, parse_u32_field(r, "rate-limit-priority", 8));
        o
    };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(UM_LIMITATIONS);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME).unwrap_or_else(|| "lim1".into()),
            );
            row.insert(
                "download-limit".into(),
                msg.get_u64(0x01).unwrap_or(0).to_string(),
            );
            row.insert(
                "upload-limit".into(),
                msg.get_u64(0x02).unwrap_or(0).to_string(),
            );
            row.insert(
                "transfer-limit".into(),
                msg.get_u64(0x03).unwrap_or(0).to_string(),
            );
            row.insert(
                "session-limit".into(),
                msg.get_u32(0x05).unwrap_or(0).to_string(),
            );
            let rx = msg
                .get_u32(0x50)
                .map(u64::from)
                .or_else(|| msg.get_u64(0x50))
                .or_else(|| msg.get_u64(0x54))
                .unwrap_or(0);
            let tx = msg
                .get_u32(0x51)
                .map(u64::from)
                .or_else(|| msg.get_u64(0x51))
                .or_else(|| msg.get_u64(0x55))
                .unwrap_or(0);
            row.insert("rate-limit-rx".into(), rx.to_string());
            row.insert("rate-limit-tx".into(), tx.to_string());
            row.insert(
                "rate-limit-priority".into(),
                msg.get_u32(0x5A).unwrap_or(8).to_string(),
            );
            match guard.add_generic_entry(UM_LIMITATIONS, row) {
                Ok(id) => {
                    sync_freeradius_live(&guard);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_LIMITATIONS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_u64(0x01) {
                        p.insert("download-limit".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u64(0x02) {
                        p.insert("upload-limit".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u64(0x03) {
                        p.insert("transfer-limit".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x05) {
                        p.insert("session-limit".into(), v.to_string());
                    }
                    if let Some(v) = msg
                        .get_u32(0x50)
                        .map(u64::from)
                        .or_else(|| msg.get_u64(0x50))
                        .or_else(|| msg.get_u64(0x54))
                    {
                        p.insert("rate-limit-rx".into(), v.to_string());
                    }
                    if let Some(v) = msg
                        .get_u32(0x51)
                        .map(u64::from)
                        .or_else(|| msg.get_u64(0x51))
                        .or_else(|| msg.get_u64(0x55))
                    {
                        p.insert("rate-limit-tx".into(), v.to_string());
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(UM_LIMITATIONS, &raw_id, p);
                    }
                }
            }
            sync_freeradius_live(&guard);
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_LIMITATIONS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(UM_LIMITATIONS, &raw_id);
                }
            }
            sync_freeradius_live(&guard);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_profile_limits<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_u32(0x01, parse_u32_field(r, "profile-id", 0));
        o.add_u32(0x02, parse_u32_field(r, "limitation-id", 0));
        o
    };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(UM_PROFILE_LIMITS);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "profile-id".into(),
                msg.get_u32(0x01).unwrap_or(0).to_string(),
            );
            row.insert(
                "limitation-id".into(),
                msg.get_u32(0x02).unwrap_or(0).to_string(),
            );
            match guard.add_generic_entry(UM_PROFILE_LIMITS, row) {
                Ok(id) => {
                    sync_freeradius_live(&guard);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(UM_PROFILE_LIMITS);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(UM_PROFILE_LIMITS, &raw_id);
                }
            }
            sync_freeradius_live(&guard);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_userman_sessions<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let active = engine
        .lock()
        .expect("engine mutex poisoned")
        .backend()
        .list_generic("ppp/active");
    let objs: Vec<M2Message> = active
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, row_obj_id(r, i));
            o.add_string(0x01, r.get("name").map(String::as_str).unwrap_or(""));
            o.add_string(0x02, r.get("address").map(String::as_str).unwrap_or(""));
            o.add_string(0x03, r.get("caller-id").map(String::as_str).unwrap_or(""));
            o.add_bool(0x04, true); // active
            o
        })
        .collect();
    list_reply(msg, objs)
}

// ============================================================================
// 5. IoT / MQTT ([143, *]) — backed by `iot` extra package (Mosquitto)
// ============================================================================

const MQTT_BROKERS_TABLE: &str = "iot/mqtt/brokers";
const MQTT_SUBS_TABLE: &str = "iot/mqtt/subscriptions";

fn sync_mosquitto_live(brokers: &[BTreeMap<String, String>]) {
    if !Path::new("/usr/sbin/mosquitto").exists() {
        return;
    }
    let local_port = brokers
        .iter()
        .find(|b| {
            !parse_bool_yes(b, "disabled", false)
                && matches!(
                    b.get("address").map(String::as_str),
                    Some("127.0.0.1" | "localhost" | "0.0.0.0")
                )
        })
        .map(|b| parse_u32_field(b, "port", 1883))
        .unwrap_or(1883);
    // OR-42: Bind local Mosquitto listener to loopback and disable anonymous access by default.
    let conf = format!(
        "listener {local_port} 127.0.0.1\nallow_anonymous false\npersistence true\npersistence_location /rw/var/lib/mosquitto/\nlog_dest file /run/openros-iot-mosquitto.log\n"
    );
    let _ = fs::create_dir_all("/rw/etc/mosquitto");
    let _ = fs::create_dir_all("/rw/var/lib/mosquitto");
    let _ = fs::write("/rw/etc/mosquitto/mosquitto.conf", conf);
    pkill_exact("mosquitto");
}

pub(crate) fn handle_iot_mqtt_brokers<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_string(
            STD_NAME,
            r.get("name").map(String::as_str).unwrap_or("broker1"),
        );
        o.add_string(
            0x01,
            r.get("address").map(String::as_str).unwrap_or("127.0.0.1"),
        );
        o.add_u32(0x02, parse_u32_field(r, "port", 1883));
        o.add_bool(0x03, parse_bool_yes(r, "ssl", false));
        o.add_string(0x04, r.get("client-id").map(String::as_str).unwrap_or(""));
        o.add_string(0x05, r.get("username").map(String::as_str).unwrap_or(""));
        o.add_string(0x06, r.get("password").map(String::as_str).unwrap_or(""));
        o.add_bool(0x09, parse_bool_yes(r, "auto-connect", true));
        o.add_u32(0x0A, parse_u32_field(r, "keep-alive", 60));
        if let Some(v) = r.get("will-topic").filter(|s| !s.is_empty()) {
            o.add_string(0x10, v);
        }
        if let Some(v) = r.get("will-message").filter(|s| !s.is_empty()) {
            o.add_string(0x11, v);
        }
        o.add_u32(0x12, parse_u32_field(r, "will-qos", 0));
        o.add_bool(STD_DISABLED, parse_bool_yes(r, "disabled", false));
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
                .list_generic(MQTT_BROKERS_TABLE);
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
                .list_generic(MQTT_BROKERS_TABLE);
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "MQTT broker not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i).fields);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let count = guard.backend().list_generic(MQTT_BROKERS_TABLE).len();
            let mut row = BTreeMap::new();
            row.insert(
                "name".into(),
                msg.get_text(STD_NAME)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("broker{}", count + 1)),
            );
            row.insert(
                "address".into(),
                msg.get_text(0x01).unwrap_or_else(|| "127.0.0.1".into()),
            );
            row.insert("port".into(), msg.get_u32(0x02).unwrap_or(1883).to_string());
            row.insert(
                "ssl".into(),
                if msg.get_bool(0x03).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert("client-id".into(), msg.get_text(0x04).unwrap_or_default());
            row.insert("username".into(), msg.get_text(0x05).unwrap_or_default());
            row.insert("password".into(), msg.get_text(0x06).unwrap_or_default());
            row.insert(
                "auto-connect".into(),
                if msg.get_bool(0x09).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "keep-alive".into(),
                msg.get_u32(0x0A).unwrap_or(60).to_string(),
            );
            if let Some(v) = msg.get_text(0x10) {
                row.insert("will-topic".into(), v);
            }
            if let Some(v) = msg.get_text(0x11) {
                row.insert("will-message".into(), v);
            }
            row.insert(
                "will-qos".into(),
                msg.get_u32(0x12).unwrap_or(0).to_string(),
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
            let live = is_live_router(&guard);
            match guard.add_generic_entry(MQTT_BROKERS_TABLE, row) {
                Ok(id) => {
                    if live {
                        let all = guard.backend().list_generic(MQTT_BROKERS_TABLE);
                        sync_mosquitto_live(&all);
                    }
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(MQTT_BROKERS_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        p.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x01) {
                        p.insert("address".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x02) {
                        p.insert("port".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x03) {
                        p.insert("ssl".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(0x05) {
                        p.insert("username".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x06) {
                        p.insert("password".into(), v);
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(MQTT_BROKERS_TABLE, &raw_id, p);
                    }
                }
            }
            if is_live_router(&guard) {
                let all = guard.backend().list_generic(MQTT_BROKERS_TABLE);
                sync_mosquitto_live(&all);
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(MQTT_BROKERS_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(MQTT_BROKERS_TABLE, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_iot_mqtt_actions<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd == 1 {
        // MQTT Publish (STD_ID/u1 = broker, s2 = topic, s3 = message, u5 = qos, b6 = retain)
        let topic = msg.get_text(0x02).unwrap_or_default();
        let payload = msg.get_text(0x03).unwrap_or_default();
        if topic.is_empty() {
            return error_reply(msg, ERR_FAILED, "MQTT publish requires a topic");
        }
        let qos = msg.get_u32(0x05).unwrap_or(0).min(2);
        let retain = msg.get_bool(0x06).unwrap_or(false);
        let broker_id = msg
            .get_u32(STD_ID)
            .or_else(|| msg.get_u32(0x01))
            .unwrap_or(0);

        let (host, port, user, pass, live) = {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(MQTT_BROKERS_TABLE);
            let broker = find_row_by_obj_id(&rows, broker_id).or_else(|| rows.first());
            let host = broker
                .and_then(|b| b.get("address"))
                .cloned()
                .unwrap_or_else(|| "127.0.0.1".into());
            let port = broker
                .map(|b| parse_u32_field(b, "port", 1883))
                .unwrap_or(1883);
            let user = broker
                .and_then(|b| b.get("username"))
                .cloned()
                .unwrap_or_default();
            let pass = broker
                .and_then(|b| b.get("password"))
                .cloned()
                .unwrap_or_default();
            let live = is_live_router(&guard);
            guard.record_log(
                "iot,info",
                format!(
                    "MQTT publish to {host}:{port} topic='{topic}' ({} bytes)",
                    payload.len()
                ),
            );
            (host, port, user, pass, live)
        };

        if live && Path::new("/usr/bin/mosquitto_pub").exists() {
            let mut c = Command::new("/usr/bin/mosquitto_pub");
            c.args([
                "-h",
                &host,
                "-p",
                &port.to_string(),
                "-t",
                &topic,
                "-m",
                &payload,
                "-q",
                &qos.to_string(),
            ]);
            if retain {
                c.arg("-r");
            }
            if !user.is_empty() {
                c.args(["-u", &user]);
                if !pass.is_empty() {
                    c.args(["-P", &pass]);
                }
            }
            if let Ok(out) = c.output()
                && !out.status.success()
            {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return error_reply(
                    msg,
                    ERR_FAILED,
                    if err.is_empty() {
                        "mosquitto_pub failed"
                    } else {
                        &err
                    },
                );
            }
        }
    }
    base_reply(msg)
}

pub(crate) fn handle_iot_mqtt_subscriptions<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode = |r: &BTreeMap<String, String>, idx: usize| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row_obj_id(r, idx));
        o.add_u32(0x0B, parse_u32_field(r, "broker-id", 0));
        o.add_string(0x0C, r.get("topic").map(String::as_str).unwrap_or("#"));
        o.add_u32(0x0D, parse_u32_field(r, "qos", 0));
        if let Some(s) = r.get("on-message").filter(|s| !s.is_empty()) {
            o.add_string(0x0B, s);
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
                .list_generic(MQTT_SUBS_TABLE);
            list_reply(
                msg,
                rows.iter().enumerate().map(|(i, r)| encode(r, i)).collect(),
            )
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = BTreeMap::new();
            row.insert(
                "broker-id".into(),
                msg.get_u32(0x0B).unwrap_or(0).to_string(),
            );
            row.insert(
                "topic".into(),
                msg.get_text(0x0C).unwrap_or_else(|| "#".into()),
            );
            row.insert("qos".into(), msg.get_u32(0x0D).unwrap_or(0).to_string());
            if let Some(s) = msg.get_text(0x0B) {
                row.insert("on-message".into(), s);
            }
            match guard.add_generic_entry(MQTT_SUBS_TABLE, row) {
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
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(MQTT_SUBS_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(MQTT_SUBS_TABLE, &raw_id);
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

// ============================================================================
// 6. IPv6 -> ND ([31, 1], [31, 2], [31, 4]) — backed by `ipv6-ra` (`radvd`)
// ============================================================================

const ND_IFACES_TABLE: &str = "ipv6/nd";
const ND_PREFIXES_TABLE: &str = "ipv6/nd/prefix";
const ND_SETTINGS_TABLE: &str = "ipv6/nd/settings";

pub fn render_radvd_conf(
    nd_ifaces: &[BTreeMap<String, String>],
    nd_prefixes: &[BTreeMap<String, String>],
    system_ifaces: &[String],
) -> String {
    let mut out = String::from("# Generated by OpenROS-Rust WinBox IPv6 ND handler\n");
    for nd in nd_ifaces {
        if parse_bool_yes(nd, "disabled", false) {
            continue;
        }
        let iface_name = nd.get("interface").map(String::as_str).unwrap_or("all");
        let targets: Vec<&str> = if iface_name == "all" {
            system_ifaces
                .iter()
                .map(String::as_str)
                .filter(|n| *n != "lo")
                .collect()
        } else {
            vec![iface_name]
        };

        let ra_min = parse_u32_field(nd, "ra-interval-min", 200).max(3);
        let ra_max = parse_u32_field(nd, "ra-interval-max", 600).max(ra_min.max(4));
        let ra_lifetime = parse_u32_field(nd, "ra-lifetime", 1800);
        let hop_limit = parse_u32_field(nd, "hop-limit", 64);
        let mtu = parse_u32_field(nd, "mtu", 0);
        let managed = parse_bool_yes(nd, "managed-address-configuration", false);
        let other = parse_bool_yes(nd, "other-configuration", false);
        let pref = match parse_u32_field(nd, "ra-preference", 0) {
            1 => "high",
            3 => "low",
            _ => "medium",
        };

        for t_if in targets {
            out.push_str(&format!("interface {t_if} {{\n"));
            out.push_str("    AdvSendAdvert on;\n");
            out.push_str(&format!("    MinRtrAdvInterval {ra_min};\n"));
            out.push_str(&format!("    MaxRtrAdvInterval {ra_max};\n"));
            out.push_str(&format!("    AdvDefaultLifetime {ra_lifetime};\n"));
            out.push_str(&format!("    AdvCurHopLimit {hop_limit};\n"));
            out.push_str(&format!("    AdvDefaultPreference {pref};\n"));
            out.push_str(&format!(
                "    AdvManagedFlag {};\n",
                if managed { "on" } else { "off" }
            ));
            out.push_str(&format!(
                "    AdvOtherConfigFlag {};\n",
                if other { "on" } else { "off" }
            ));
            if mtu >= 1280 {
                out.push_str(&format!("    AdvLinkMTU {mtu};\n"));
            }

            let matching_prefixes: Vec<&BTreeMap<String, String>> = nd_prefixes
                .iter()
                .filter(|p| {
                    !parse_bool_yes(p, "disabled", false)
                        && matches!(p.get("interface").map(String::as_str), Some(n) if n == t_if || n == "all")
                })
                .collect();

            if matching_prefixes.is_empty() {
                out.push_str(
                    "    prefix ::/64 {\n        AdvOnLink on;\n        AdvAutonomous on;\n    };\n",
                );
            } else {
                for p in matching_prefixes {
                    let pfx = p.get("prefix").map(String::as_str).unwrap_or("::/64");
                    let on_link = parse_bool_yes(p, "on-link", true);
                    let auto = parse_bool_yes(p, "autonomous", true);
                    let valid = parse_u32_field(p, "valid-lifetime", 2_592_000);
                    let preferred = parse_u32_field(p, "preferred-lifetime", 604_800);
                    out.push_str(&format!("    prefix {pfx} {{\n"));
                    out.push_str(&format!(
                        "        AdvOnLink {};\n",
                        if on_link { "on" } else { "off" }
                    ));
                    out.push_str(&format!(
                        "        AdvAutonomous {};\n",
                        if auto { "on" } else { "off" }
                    ));
                    out.push_str(&format!("        AdvValidLifetime {valid};\n"));
                    out.push_str(&format!("        AdvPreferredLifetime {preferred};\n"));
                    out.push_str("    };\n");
                }
            }
            out.push_str("};\n\n");
        }
    }
    out
}

fn sync_radvd_live<B: SystemBackend>(engine: &Engine<B>) {
    if !is_live_router(engine) {
        return;
    }
    let nd_ifaces = engine.backend().list_generic(ND_IFACES_TABLE);
    let nd_prefixes = engine.backend().list_generic(ND_PREFIXES_TABLE);
    let sys_ifaces: Vec<String> = engine
        .backend()
        .list_interfaces()
        .into_iter()
        .map(|i| i.name)
        .collect();
    let conf = render_radvd_conf(&nd_ifaces, &nd_prefixes, &sys_ifaces);
    let _ = fs::create_dir_all("/rw/etc");
    let _ = fs::write("/rw/etc/radvd.conf", &conf);
    if !Path::new("/usr/sbin/radvd").exists() {
        return;
    }
    pkill_exact("radvd");
    if conf.contains("interface ") {
        spawn_detached(
            "/usr/sbin/radvd",
            &["-u", "root", "-C", "/rw/etc/radvd.conf"],
        );
    }
}

fn iface_id_from_name(name: &str, ifaces: &[openros_sys::InterfaceRecord]) -> u32 {
    if name == "all" || name.is_empty() {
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

pub(crate) fn handle_ipv6_nd_interfaces<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode =
        |r: &BTreeMap<String, String>, idx: usize, ifaces: &[openros_sys::InterfaceRecord]| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, row_obj_id(r, idx));
            let iface = r.get("interface").map(String::as_str).unwrap_or("all");
            o.add_u32(0x01, iface_id_from_name(iface, ifaces));
            o.add_u32(0x03, parse_u32_field(r, "ra-interval-min", 200));
            o.add_u32(0x04, parse_u32_field(r, "ra-interval-max", 600));
            o.add_u32(0x05, parse_u32_field(r, "ra-delay", 3));
            o.add_u32(0x06, parse_u32_field(r, "mtu", 0));
            o.add_u32(0x07, parse_u32_field(r, "reachable-time", 0));
            o.add_u32(0x08, parse_u32_field(r, "retransmit-interval", 0));
            o.add_u32(0x09, parse_u32_field(r, "hop-limit", 64));
            o.add_u32(0x0A, parse_u32_field(r, "ra-lifetime", 1800));
            o.add_bool(0x0B, parse_bool_yes(r, "advertise-mac-address", true));
            o.add_bool(
                0x0D,
                parse_bool_yes(r, "managed-address-configuration", false),
            );
            o.add_bool(0x0E, parse_bool_yes(r, "other-configuration", false));
            o.add_u32(0x10, parse_u32_field(r, "ra-preference", 0));
            o.add_u32(0x12, parse_u32_field(r, "advertise-dns", 1));
            o.add_bool(STD_DISABLED, parse_bool_yes(r, "disabled", false));
            if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                o.add_string(STD_COMMENT, c);
            }
            o
        };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let (rows, ifaces) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(ND_IFACES_TABLE),
                    guard.backend().list_interfaces(),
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
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(ND_IFACES_TABLE),
                    guard.backend().list_interfaces(),
                )
            };
            let Some((i, r)) = rows
                .iter()
                .enumerate()
                .find(|(i, r)| row_obj_id(r, *i) == id)
            else {
                return error_reply(msg, ERR_NO_ITEM, "IPv6 ND entry not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode(r, i, &ifaces).fields);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let mut row = BTreeMap::new();
            let if_id = msg.get_u32(0x01).unwrap_or(0);
            row.insert("interface".into(), iface_name_from_id(if_id, &ifaces));
            row.insert(
                "ra-interval-min".into(),
                msg.get_u32(0x03).unwrap_or(200).to_string(),
            );
            row.insert(
                "ra-interval-max".into(),
                msg.get_u32(0x04).unwrap_or(600).to_string(),
            );
            row.insert(
                "ra-delay".into(),
                msg.get_u32(0x05).unwrap_or(3).to_string(),
            );
            row.insert("mtu".into(), msg.get_u32(0x06).unwrap_or(0).to_string());
            row.insert(
                "hop-limit".into(),
                msg.get_u32(0x09).unwrap_or(64).to_string(),
            );
            row.insert(
                "ra-lifetime".into(),
                msg.get_u32(0x0A).unwrap_or(1800).to_string(),
            );
            row.insert(
                "advertise-mac-address".into(),
                if msg.get_bool(0x0B).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "managed-address-configuration".into(),
                if msg.get_bool(0x0D).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "other-configuration".into(),
                if msg.get_bool(0x0E).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "ra-preference".into(),
                msg.get_u32(0x10).unwrap_or(0).to_string(),
            );
            row.insert(
                "advertise-dns".into(),
                msg.get_u32(0x12).unwrap_or(1).to_string(),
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
            match guard.add_generic_entry(ND_IFACES_TABLE, row) {
                Ok(id) => {
                    sync_radvd_live(&guard);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let rows = guard.backend().list_generic(ND_IFACES_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(v) = msg.get_u32(0x01) {
                        p.insert("interface".into(), iface_name_from_id(v, &ifaces));
                    }
                    if let Some(v) = msg.get_u32(0x03) {
                        p.insert("ra-interval-min".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x04) {
                        p.insert("ra-interval-max".into(), v.to_string());
                    }
                    // [C-13] Persist ra-delay, reachable-time, retransmit-interval, advertise-mac-address,
                    // ra-preference, advertise-dns on STD_SET
                    if let Some(v) = msg.get_u32(0x05) {
                        p.insert("ra-delay".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x06) {
                        p.insert("mtu".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x07) {
                        p.insert("reachable-time".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x08) {
                        p.insert("retransmit-interval".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x09) {
                        p.insert("hop-limit".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x0A) {
                        p.insert("ra-lifetime".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x0B) {
                        p.insert(
                            "advertise-mac-address".into(),
                            if v { "yes" } else { "no" }.into(),
                        );
                    }
                    if let Some(v) = msg.get_u32(0x10) {
                        p.insert("ra-preference".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x12) {
                        p.insert("advertise-dns".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x0D) {
                        p.insert(
                            "managed-address-configuration".into(),
                            if v { "yes" } else { "no" }.into(),
                        );
                    }
                    if let Some(v) = msg.get_bool(0x0E) {
                        p.insert(
                            "other-configuration".into(),
                            if v { "yes" } else { "no" }.into(),
                        );
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_text(STD_COMMENT) {
                        p.insert("comment".into(), v);
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(ND_IFACES_TABLE, &raw_id, p);
                    }
                }
            }
            sync_radvd_live(&guard);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(ND_IFACES_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(ND_IFACES_TABLE, &raw_id);
                }
            }
            sync_radvd_live(&guard);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_ipv6_nd_prefixes<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode =
        |r: &BTreeMap<String, String>, idx: usize, ifaces: &[openros_sys::InterfaceRecord]| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, row_obj_id(r, idx));
            let pfx = r.get("prefix").map(String::as_str).unwrap_or("::/64");
            let (addr_str, len) = pfx.split_once('/').unwrap_or((pfx, "64"));
            let ip6 = Ipv6Addr::from_str(addr_str).unwrap_or(Ipv6Addr::UNSPECIFIED);
            o.add_ip6(0x01, ip6.octets());
            o.add_u32(0x02, len.parse::<u32>().unwrap_or(64));
            let iface = r.get("interface").map(String::as_str).unwrap_or("all");
            o.add_u32(0x03, iface_id_from_name(iface, ifaces));
            o.add_u32(0x04, parse_u32_field(r, "valid-lifetime", 2_592_000));
            o.add_u32(0x05, parse_u32_field(r, "preferred-lifetime", 604_800));
            o.add_bool(0x06, parse_bool_yes(r, "on-link", true));
            o.add_bool(0x07, parse_bool_yes(r, "autonomous", true));
            o.add_bool(STD_DISABLED, parse_bool_yes(r, "disabled", false));
            if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                o.add_string(STD_COMMENT, c);
            }
            o
        };
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let (rows, ifaces) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(ND_PREFIXES_TABLE),
                    guard.backend().list_interfaces(),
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
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let ip6 = msg
                .get_ip6(0x01)
                .map(Ipv6Addr::from)
                .unwrap_or(Ipv6Addr::UNSPECIFIED);
            let plen = msg.get_u32(0x02).unwrap_or(64).min(128);
            let mut row = BTreeMap::new();
            row.insert("prefix".into(), format!("{ip6}/{plen}"));
            row.insert(
                "interface".into(),
                iface_name_from_id(msg.get_u32(0x03).unwrap_or(0), &ifaces),
            );
            row.insert(
                "valid-lifetime".into(),
                msg.get_u32(0x04).unwrap_or(2_592_000).to_string(),
            );
            row.insert(
                "preferred-lifetime".into(),
                msg.get_u32(0x05).unwrap_or(604_800).to_string(),
            );
            row.insert(
                "on-link".into(),
                if msg.get_bool(0x06).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "autonomous".into(),
                if msg.get_bool(0x07).unwrap_or(true) {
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
            match guard.add_generic_entry(ND_PREFIXES_TABLE, row) {
                Ok(id) => {
                    sync_radvd_live(&guard);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let rows = guard.backend().list_generic(ND_PREFIXES_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let mut p = BTreeMap::new();
                    if let Some(ip6_bytes) = msg.get_ip6(0x01) {
                        let plen = msg.get_u32(0x02).unwrap_or(64).min(128);
                        p.insert(
                            "prefix".into(),
                            format!("{}/{plen}", Ipv6Addr::from(ip6_bytes)),
                        );
                    }
                    if let Some(v) = msg.get_u32(0x03) {
                        p.insert("interface".into(), iface_name_from_id(v, &ifaces));
                    }
                    if let Some(v) = msg.get_u32(0x04) {
                        p.insert("valid-lifetime".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x05) {
                        p.insert("preferred-lifetime".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x06) {
                        p.insert("on-link".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(0x07) {
                        p.insert("autonomous".into(), if v { "yes" } else { "no" }.into());
                    }
                    if let Some(v) = msg.get_bool(STD_DISABLED) {
                        p.insert("disabled".into(), if v { "yes" } else { "no" }.into());
                    }
                    if !p.is_empty() {
                        let _ = guard.set_generic_entry(ND_PREFIXES_TABLE, &raw_id, p);
                    }
                }
            }
            sync_radvd_live(&guard);
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic(ND_PREFIXES_TABLE);
            for id in &ids {
                if let Some(ex) = find_row_by_obj_id(&rows, *id)
                    && let Some(raw_id) = ex.get(".id").cloned()
                {
                    let _ = guard.remove_generic_entry(ND_PREFIXES_TABLE, &raw_id);
                }
            }
            sync_radvd_live(&guard);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn handle_ipv6_nd_settings<B: SystemBackend>(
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
                .list_generic(ND_SETTINGS_TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_u32(0x01, parse_u32_field(&row, "ra-route-distance", 1));
            rep.add_u32(0x02, parse_u32_field(&row, "ra-ignored-options", 0));
            rep
        }
        STD_ITEM_SET => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut row = guard
                .backend()
                .list_generic(ND_SETTINGS_TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            row.remove(".id");
            if let Some(v) = msg.get_u32(0x01) {
                row.insert("ra-route-distance".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x02) {
                row.insert("ra-ignored-options".into(), v.to_string());
            }
            let _ = guard.set_generic_singleton(ND_SETTINGS_TABLE, row);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

#[cfg(test)]
mod nut_conf_tests {
    use super::*;

    #[test]
    fn values_cannot_add_lines_to_ups_conf() {
        let row: BTreeMap<String, String> = [
            ("name", "u1]\n[u2"),
            ("comment", "rack \"A\" #1\\\n[evil]\n  driver = x\\"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let out = render_nut_ups_conf(&[row]);
        assert_eq!(
            out.lines().filter(|l| l.starts_with('[')).count(),
            1,
            "{out}"
        );
        assert!(out.contains("[u1---u2]\n"), "{out}");
        assert!(
            out.contains("  desc = \"rack A \\#1 [evil]   driver = x\"\n"),
            "{out}"
        );
    }
}
