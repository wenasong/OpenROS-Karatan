//! Tier 2 WinBox 4 live window handlers (Bridge, VLAN, Firewall, Address-List, DHCP,
//! IP Pools, DNS Settings & Static, Scripts, Scheduler, Log, Files, Users).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use openros_engine::Engine;
use openros_script::{ScriptVm, execute_cli_line};
use openros_sys::SystemBackend;

use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, ERR_UNSUPPORTED, M2Message, STD_ADD, STD_CANCEL, STD_COMMENT,
    STD_CURSOR, STD_DEFAULT, STD_DISABLED, STD_DYNAMIC, STD_FINISHED, STD_GET, STD_ID,
    STD_ITEM_GET, STD_ITEM_SET, STD_LIST, STD_MOVE, STD_NAME, STD_NEXT, STD_OBJECTS, STD_POLL,
    STD_REMOVE, STD_SET, STD_SETUP, STD_SETUP_PAGE, STD_SETUP_STATE, STD_START, STD_SUBSCRIBE,
    STD_UNSUBSCRIBE,
};
use crate::{
    SessionState, base_reply, error_reply, ipv4_to_le_u32, le_u32_to_ipv4, list_reply,
    prefix_to_mask_le, stable_obj_id,
};

fn escape_q(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// [C-06] Never silently return "ok" for unhandled mutating WinBox commands.
pub(crate) fn fallback_reply(msg: &M2Message, cmd: u32) -> M2Message {
    if matches!(
        cmd,
        STD_ADD | STD_SET | STD_REMOVE | STD_MOVE | STD_ITEM_SET
    ) {
        error_reply(
            msg,
            ERR_UNSUPPORTED,
            "operation not supported by this window",
        )
    } else {
        base_reply(msg)
    }
}

fn reject_with_to_code(s: &str) -> Option<u32> {
    match s {
        "icmp-network-unreachable" => Some(0),
        "icmp-host-unreachable" => Some(1),
        "icmp-protocol-unreachable" => Some(2),
        "icmp-port-unreachable" => Some(3),
        "icmp-net-prohibited" => Some(4),
        "icmp-host-prohibited" => Some(5),
        "tcp-reset" => Some(6),
        "icmp-admin-prohibited" => Some(7),
        _ => None,
    }
}

fn code_to_reject_with(c: u32) -> &'static str {
    match c {
        0 => "icmp-network-unreachable",
        1 => "icmp-host-unreachable",
        2 => "icmp-protocol-unreachable",
        3 => "icmp-port-unreachable",
        4 => "icmp-net-prohibited",
        5 => "icmp-host-prohibited",
        6 => "tcp-reset",
        7 => "icmp-admin-prohibited",
        _ => "icmp-port-unreachable",
    }
}

fn action_to_code(action: &str) -> Option<u32> {
    match action {
        "accept" => Some(0),
        "jump" => Some(1),
        "return" => Some(2),
        "log" => Some(3),
        "passthrough" => Some(4),
        "add-src-to-address-list" => Some(5),
        "add-dst-to-address-list" => Some(6),
        "sniff-tzsp" => Some(7),
        "sniff-pc" => Some(8),
        "drop" => Some(10),
        "reject" => Some(11),
        "tarpit" => Some(12),
        "src-nat" => Some(20),
        "masquerade" => Some(21),
        "dst-nat" => Some(22),
        "redirect" => Some(23),
        "same" => Some(24),
        "netmap" => Some(25),
        "endpoint-independent-nat" => Some(26),
        "socksify" => Some(27),
        "mark-packet" => Some(30),
        "mark-connection" => Some(31),
        "change-mss" => Some(32),
        "change-dscp" => Some(33),
        "strip-ipv4-options" => Some(34),
        "change-ttl" => Some(35),
        "mark-routing" => Some(36),
        "set-priority" => Some(37),
        "clear-df" => Some(39),
        "fasttrack-connection" => Some(40),
        "route" => Some(41),
        "notrack" => Some(42),
        _ => None,
    }
}

fn code_to_action(code: u32) -> Option<&'static str> {
    match code {
        0 => Some("accept"),
        1 => Some("jump"),
        2 => Some("return"),
        3 => Some("log"),
        4 => Some("passthrough"),
        5 => Some("add-src-to-address-list"),
        6 => Some("add-dst-to-address-list"),
        7 => Some("sniff-tzsp"),
        8 => Some("sniff-pc"),
        10 => Some("drop"),
        11 => Some("reject"),
        12 => Some("tarpit"),
        20 => Some("src-nat"),
        21 => Some("masquerade"),
        22 => Some("dst-nat"),
        23 => Some("redirect"),
        24 => Some("same"),
        25 => Some("netmap"),
        26 => Some("endpoint-independent-nat"),
        27 => Some("socksify"),
        30 => Some("mark-packet"),
        31 => Some("mark-connection"),
        32 => Some("change-mss"),
        33 => Some("change-dscp"),
        34 => Some("strip-ipv4-options"),
        35 => Some("change-ttl"),
        36 => Some("mark-routing"),
        37 => Some("set-priority"),
        39 => Some("clear-df"),
        40 => Some("fasttrack-connection"),
        41 => Some("route"),
        42 => Some("notrack"),
        _ => None,
    }
}

fn proto_to_num(p: &str) -> Option<u32> {
    match p.trim_start_matches('!').to_ascii_lowercase().as_str() {
        "icmp" | "1" => Some(1),
        "tcp" | "6" => Some(6),
        "udp" | "17" => Some(17),
        "gre" | "47" => Some(47),
        "ospf" | "89" => Some(89),
        "vrrp" | "112" => Some(112),
        other => other.parse().ok(),
    }
}

fn num_to_proto(n: u32) -> String {
    match n {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        47 => "gre".into(),
        89 => "ospf".into(),
        112 => "vrrp".into(),
        other => other.to_string(),
    }
}

// ---- Bridge Ports ([16, 2]) & Bridge Settings ([20, 17]) ----

fn encode_bridge_port_obj(
    p: &openros_sys::BridgePortRecord,
    ifaces: &[openros_sys::InterfaceRecord],
) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, stable_obj_id(&p.id));
    if let Some(pos) = ifaces.iter().position(|i| i.name == p.interface) {
        o.add_u32(0x03, crate::stable_iface_id(&ifaces[pos].name));
    }
    if let Some(pos) = ifaces.iter().position(|i| i.name == p.bridge) {
        o.add_u32(0x04, crate::stable_iface_id(&ifaces[pos].name));
        o.add_u32(0x05, crate::stable_iface_id(&ifaces[pos].name));
    }
    o.add_u32(0x13, u32::from(p.pvid));
    let ft_code = match p.frame_types.as_str() {
        "admit-only-vlan-tagged" => 1,
        "admit-only-untagged-and-priority-tagged" => 2,
        _ => 0,
    };
    o.add_u32(0x14, ft_code);
    o.add_bool(0x15, p.ingress_filtering);
    o.add_u32(0xD0, if p.disabled { 4 } else { 2 });
    o.add_bool(0xCC, !p.disabled);
    o.add_bool(0xCD, !p.disabled);
    o.add_bool(0xD7, false);
    o.add_bool(STD_DISABLED, p.disabled);
    if !p.comment.is_empty() {
        o.add_string(STD_COMMENT, &p.comment);
    }
    o
}

pub(crate) fn handle_bridge_ports<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let ports = guard.backend().list_bridge_ports();
            let objs: Vec<M2Message> = ports
                .iter()
                .map(|p| encode_bridge_port_obj(p, &ifaces))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let ports = guard.backend().list_bridge_ports();
            let Some(p) = ports.iter().find(|p| stable_obj_id(&p.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Bridge port not found");
            };
            let mut rep = base_reply(msg);
            for (k, v) in encode_bridge_port_obj(p, &ifaces).fields {
                rep.fields.push((k, v));
            }
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x03).unwrap_or(0);
            let br_id = msg.get_u32(0x04).unwrap_or(0);
            let Some(iface) = crate::find_iface_by_id(&ifaces, iface_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let Some(br) = crate::find_iface_by_id(&ifaces, br_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Bridge not found");
            };
            let pvid = msg
                .get_u32(0x13)
                .filter(|&v| (1..=4094).contains(&v))
                .unwrap_or(1);
            let mut parts = vec![
                format!("bridge={}", br.name),
                format!("interface={}", iface.name),
                format!("pvid={pvid}"),
            ];
            if let Some(ft) = msg.get_u32(0x14) {
                let ft_s = match ft {
                    1 => "admit-only-vlan-tagged",
                    2 => "admit-only-untagged-and-priority-tagged",
                    _ => "admit-all",
                };
                parts.push(format!("frame-types={ft_s}"));
            }
            if let Some(ing) = msg.get_bool(0x15) {
                parts.push(format!(
                    "ingress-filtering={}",
                    if ing { "yes" } else { "no" }
                ));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
            }
            let cmd_str = format!("/interface bridge port add {}", parts.join(" "));
            match guard.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing bridge port id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let ports = guard.backend().list_bridge_ports();
            for &id in &ids {
                let Some(rec) = ports.iter().find(|p| stable_obj_id(&p.id) == id) else {
                    continue;
                };
                let mut parts = Vec::new();
                if let Some(br_id) = msg.get_u32(0x04)
                    && let Some(br) = crate::find_iface_by_id(&ifaces, br_id)
                {
                    parts.push(format!("bridge={}", br.name));
                }
                if let Some(if_id) = msg.get_u32(0x03)
                    && let Some(iface) = crate::find_iface_by_id(&ifaces, if_id)
                {
                    parts.push(format!("interface={}", iface.name));
                }
                if let Some(pvid) = msg.get_u32(0x13).filter(|&v| (1..=4094).contains(&v)) {
                    parts.push(format!("pvid={pvid}"));
                }
                if let Some(ft) = msg.get_u32(0x14) {
                    let ft_s = match ft {
                        1 => "admit-only-vlan-tagged",
                        2 => "admit-only-untagged-and-priority-tagged",
                        _ => "admit-all",
                    };
                    parts.push(format!("frame-types={ft_s}"));
                }
                if let Some(ing) = msg.get_bool(0x15) {
                    parts.push(format!(
                        "ingress-filtering={}",
                        if ing { "yes" } else { "no" }
                    ));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                }
                if !parts.is_empty() {
                    let cmd_str =
                        format!("/interface bridge port set {} {}", rec.id, parts.join(" "));
                    if let Err(e) = guard.execute(&cmd_str, &session.username) {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing bridge port id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ports = guard.backend().list_bridge_ports();
            for &id in &ids {
                let Some(rec) = ports.iter().find(|p| stable_obj_id(&p.id) == id) else {
                    continue;
                };
                if let Err(e) = guard.execute(
                    &format!("/interface bridge port remove {}", rec.id),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported bridge port command"),
    }
}

pub(crate) fn handle_firewall_layer7<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd == STD_NEXT && msg.get_u32(STD_CURSOR).is_some() {
        return base_reply(msg);
    }
    match cmd {
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic("ip/firewall/layer7-protocol");
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut o = M2Message::new();
                    let id = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((i + 1) as u32);
                    o.add_u32(STD_ID, id);
                    o.add_string(STD_NAME, r.get("name").map(String::as_str).unwrap_or(""));
                    o.add_string(0x01, r.get("regexp").map(String::as_str).unwrap_or(""));
                    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                        o.add_string(STD_COMMENT, c);
                    }
                    o
                })
                .collect();
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Layer7 protocol not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg
                .get_text(STD_NAME)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "l7-1".into());
            let regexp = msg.get_text(0x01).unwrap_or_default();
            let mut parts = vec![
                format!(
                    "name=\"{}\"",
                    name.replace('\\', "\\\\").replace('"', "\\\"")
                ),
                format!(
                    "regexp=\"{}\"",
                    regexp.replace('\\', "\\\\").replace('"', "\\\"")
                ),
            ];
            if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                parts.push(format!(
                    "comment=\"{}\"",
                    c.replace('\\', "\\\\").replace('"', "\\\"")
                ));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/ip firewall layer7-protocol add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET | STD_COMMENT => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing layer7 protocol id");
            };
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/firewall/layer7-protocol");
            let Some(rid) = rows
                .iter()
                .find(|r| {
                    r.get(".id")
                        .map(|s| stable_obj_id(s) == id)
                        .unwrap_or(false)
                })
                .and_then(|r| r.get(".id").cloned())
            else {
                return error_reply(msg, ERR_NO_ITEM, "Layer7 protocol not found");
            };
            let mut parts = Vec::new();
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.is_empty()) {
                parts.push(format!(
                    "name=\"{}\"",
                    n.replace('\\', "\\\\").replace('"', "\\\"")
                ));
            }
            if let Some(rx) = msg.get_text(0x01) {
                parts.push(format!(
                    "regexp=\"{}\"",
                    rx.replace('\\', "\\\\").replace('"', "\\\"")
                ));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!(
                    "comment=\"{}\"",
                    c.replace('\\', "\\\\").replace('"', "\\\"")
                ));
            }
            if parts.is_empty() {
                return base_reply(msg);
            }
            match g.execute(
                &format!("/ip firewall layer7-protocol set {rid} {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/firewall/layer7-protocol");
            for &id in &ids {
                if let Some(rid) = rows
                    .iter()
                    .find(|r| {
                        r.get(".id")
                            .map(|s| stable_obj_id(s) == id)
                            .unwrap_or(false)
                    })
                    .and_then(|r| r.get(".id").cloned())
                {
                    let _ = g.execute(
                        &format!("/ip firewall layer7-protocol remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_bridge_settings<B: SystemBackend>(
    _session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode_ct = |rep: &mut M2Message, ct: &openros_firewall::conntrack::ConntrackSettings| {
        let en_code = match ct.enabled.as_str() {
            "yes" => 1,
            "no" => 2,
            _ => 0, // auto
        };
        rep.add_u32(0x11, en_code);
        rep.add_bool(0x5C, ct.loose_tcp_tracking);
        rep.add_bool(0x190, ct.liberal_tcp_tracking);
        // WinBox interval fields on [20, 17] use scale: 100 (10ms ticks)
        rep.add_u32(0x02, ct.tcp_syn_sent_timeout.saturating_mul(100));
        rep.add_u32(0x03, ct.tcp_syn_received_timeout.saturating_mul(100));
        rep.add_u32(0x04, ct.tcp_established_timeout.saturating_mul(100));
        rep.add_u32(0x05, ct.tcp_fin_wait_timeout.saturating_mul(100));
        rep.add_u32(0x06, ct.tcp_close_wait_timeout.saturating_mul(100));
        rep.add_u32(0x07, ct.tcp_last_ack_timeout.saturating_mul(100));
        rep.add_u32(0x08, ct.tcp_time_wait_timeout.saturating_mul(100));
        rep.add_u32(0x09, ct.tcp_close_timeout.saturating_mul(100));
        rep.add_u32(0x5A, ct.tcp_max_retrans_timeout.saturating_mul(100));
        rep.add_u32(0x5B, ct.tcp_unacked_timeout.saturating_mul(100));
        rep.add_u32(0x0A, ct.udp_timeout.saturating_mul(100));
        rep.add_u32(0x0B, ct.udp_stream_timeout.saturating_mul(100));
        rep.add_u32(0x0C, ct.icmp_timeout.saturating_mul(100));
        rep.add_u32(0x0D, ct.generic_timeout.saturating_mul(100));
        rep.add_u32(0x0E, ct.max_entries);
        rep.add_u32(0x0F, ct.total_entries);
        rep.add_u32(0xCE, ct.total_ipv4_entries);
        rep.add_u32(0xCF, ct.total_ipv6_entries);
    };

    match cmd {
        STD_ITEM_GET | STD_GET | STD_LIST => {
            let read_flag = |path: &str| {
                std::fs::read_to_string(path)
                    .ok()
                    .map(|s| s.trim() == "1")
                    .unwrap_or(false)
            };
            let (live, tables) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.files_dir() == std::path::Path::new("/rw/files"),
                    g.backend().snapshot().generic_tables,
                )
            };
            let ct = openros_firewall::conntrack::read_live_conntrack(&tables, live);
            let mut rep = base_reply(msg);
            // Bridge Settings fields (0x3D..0x45)
            rep.add_bool(
                0x3D,
                read_flag("/proc/sys/net/bridge/bridge-nf-call-iptables"),
            );
            rep.add_bool(
                0x3E,
                read_flag("/proc/sys/net/bridge/bridge-nf-filter-vlan-tagged"),
            );
            rep.add_bool(
                0x3F,
                read_flag("/proc/sys/net/bridge/bridge-nf-filter-pppoe-tagged"),
            );
            rep.add_bool(0x40, true); // allow-fast-path
            rep.add_bool(0x41, false);
            rep.add_u64(0x42, 0);
            rep.add_u64(0x43, 0);
            rep.add_u64(0x44, 0);
            rep.add_u64(0x45, 0);
            // Connection Tracking fields (0x02..0x11, 0x5A..0x5C, 0xCE..0xCF, 0x190)
            encode_ct(&mut rep, &ct);
            // Neighbor Discovery Settings fields on shared [20, 17] (b34, u35, u31, u37, u38, b50, b39, b3a, b3c, b54, b4e)
            let disc = tables
                .get("ip/neighbor/discovery-settings")
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default();
            let iface_list_name = disc
                .get("discover-interface-list")
                .map(String::as_str)
                .unwrap_or("all");
            let (negated, clean_list) = if let Some(rest) = iface_list_name.strip_prefix('!') {
                (true, rest.trim())
            } else {
                (false, iface_list_name.trim())
            };
            let list_id = if clean_list.eq_ignore_ascii_case("none") {
                0x00FF_0002
            } else if clean_list.is_empty() || clean_list.eq_ignore_ascii_case("all") {
                0x00FF_0001
            } else {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_interface_lists()
                    .iter()
                    .find(|l| l.name.eq_ignore_ascii_case(clean_list))
                    .map(|l| stable_obj_id(&l.id))
                    .unwrap_or(0x00FF_0001)
            };
            rep.add_bool(0x34, negated);
            rep.add_u32(0x35, list_id);
            let disc_interval: u32 = disc
                .get("discover-interval")
                .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
                .unwrap_or(60)
                .clamp(5, 32767);
            rep.add_u32(0x31, disc_interval);
            rep.add_bool(0x50, disc.contains_key("lldp-med-net-policy-vlan"));
            rep.add_bool(
                0x39,
                disc.get("lldp-mac-phy-config").map(String::as_str) == Some("yes"),
            );
            rep.add_bool(
                0x3A,
                disc.get("lldp-max-frame-size").map(String::as_str) == Some("yes"),
            );
            rep.add_bool(
                0x3C,
                disc.get("lldp-vlan-info").map(String::as_str) == Some("yes"),
            );
            let proto_str = disc
                .get("protocol")
                .map(String::as_str)
                .unwrap_or("cdp,lldp,mndp");
            let mut proto_mask = 0u32;
            for p in proto_str.split(',').map(|x| x.trim().to_ascii_lowercase()) {
                match p.as_str() {
                    "cdp" => proto_mask |= 1 << 0,
                    "lldp" => proto_mask |= 1 << 1,
                    "mndp" => proto_mask |= 1 << 2,
                    _ => {}
                }
            }
            if proto_mask == 0 {
                proto_mask = 0b111;
            }
            rep.add_u32(0x37, proto_mask);
            let mode_code = match disc.get("mode").map(String::as_str).unwrap_or("tx-and-rx") {
                "tx-only" => 1,
                "rx-only" => 2,
                _ => 0,
            };
            rep.add_u32(0x38, mode_code);
            rep.add_bool(
                0x54,
                disc.get("dying-gasp").map(String::as_str) != Some("no"),
            );
            rep.add_bool(
                0x4E,
                disc.get("add-dns-entries").map(String::as_str) == Some("yes"),
            );
            rep
        }
        STD_SET | STD_ITEM_SET => {
            // Persist Neighbor Discovery Settings fields when present on [20, 17]
            if msg.get_u32(0x35).is_some()
                || msg.get_u32(0x31).is_some()
                || msg.get_u32(0x37).is_some()
                || msg.get_u32(0x38).is_some()
                || msg.get_bool(0x54).is_some()
                || msg.get_bool(0x4E).is_some()
            {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let mut fields = g
                    .backend()
                    .list_generic("ip/neighbor/discovery-settings")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                if let Some(lid) = msg.get_u32(0x35) {
                    let lname = if lid == 0x00FF_0002 {
                        "none".to_string()
                    } else if lid == 0x00FF_0001 || lid == 0 {
                        "all".to_string()
                    } else {
                        g.backend()
                            .list_interface_lists()
                            .iter()
                            .find(|l| stable_obj_id(&l.id) == lid)
                            .map(|l| l.name.clone())
                            .unwrap_or_else(|| "all".into())
                    };
                    let prefix = if msg.get_bool(0x34).unwrap_or(false) {
                        "!"
                    } else {
                        ""
                    };
                    fields.insert("discover-interface-list".into(), format!("{prefix}{lname}"));
                }
                if let Some(iv) = msg.get_u32(0x31) {
                    fields.insert(
                        "discover-interval".into(),
                        format!("{}s", iv.clamp(5, 32767)),
                    );
                }
                if let Some(pm) = msg.get_u32(0x37) {
                    let mut ps = Vec::new();
                    if pm & 1 != 0 {
                        ps.push("cdp");
                    }
                    if pm & 2 != 0 {
                        ps.push("lldp");
                    }
                    if pm & 4 != 0 {
                        ps.push("mndp");
                    }
                    fields.insert("protocol".into(), ps.join(","));
                }
                if let Some(mc) = msg.get_u32(0x38) {
                    let m = match mc {
                        1 => "tx-only",
                        2 => "rx-only",
                        _ => "tx-and-rx",
                    };
                    fields.insert("mode".into(), m.into());
                }
                if let Some(b) = msg.get_bool(0x39) {
                    fields.insert(
                        "lldp-mac-phy-config".into(),
                        if b { "yes" } else { "no" }.into(),
                    );
                }
                if let Some(b) = msg.get_bool(0x3A) {
                    fields.insert(
                        "lldp-max-frame-size".into(),
                        if b { "yes" } else { "no" }.into(),
                    );
                }
                if let Some(b) = msg.get_bool(0x3C) {
                    fields.insert("lldp-vlan-info".into(), if b { "yes" } else { "no" }.into());
                }
                if let Some(b) = msg.get_bool(0x54) {
                    fields.insert("dying-gasp".into(), if b { "yes" } else { "no" }.into());
                }
                if let Some(b) = msg.get_bool(0x4E) {
                    fields.insert(
                        "add-dns-entries".into(),
                        if b { "yes" } else { "no" }.into(),
                    );
                }
                let _ = g.set_generic_singleton("ip/neighbor/discovery-settings", fields);
            }
            let write_flag = |path: &str, v: bool| {
                if std::path::Path::new(path).exists() {
                    let _ = std::fs::write(path, if v { "1\n" } else { "0\n" });
                }
            };
            if let Some(v) = msg.get_bool(0x3D) {
                write_flag("/proc/sys/net/bridge/bridge-nf-call-iptables", v);
                write_flag("/proc/sys/net/bridge/bridge-nf-call-ip6tables", v);
            }
            if let Some(v) = msg.get_bool(0x3E) {
                write_flag("/proc/sys/net/bridge/bridge-nf-filter-vlan-tagged", v);
            }
            if let Some(v) = msg.get_bool(0x3F) {
                write_flag("/proc/sys/net/bridge/bridge-nf-filter-pppoe-tagged", v);
            }

            let mut g = engine.lock().expect("engine mutex poisoned");
            let live = g.files_dir() == std::path::Path::new("/rw/files");
            let tables = g.backend().snapshot().generic_tables;
            let mut ct = openros_firewall::conntrack::read_live_conntrack(&tables, live);
            let mut ct_changed = false;

            if let Some(en) = msg.get_u32(0x11) {
                ct.enabled = match en {
                    1 => "yes",
                    2 => "no",
                    _ => "auto",
                }
                .into();
                ct_changed = true;
            }
            if let Some(v) = msg.get_bool(0x5C) {
                ct.loose_tcp_tracking = v;
                ct_changed = true;
            }
            if let Some(v) = msg.get_bool(0x190) {
                ct.liberal_tcp_tracking = v;
                ct_changed = true;
            }
            let mut set_iv = |fid: u32, dst: &mut u32| {
                if let Some(ticks) = msg.get_u32(fid) {
                    *dst = (ticks / 100).max(1);
                    ct_changed = true;
                }
            };
            set_iv(0x02, &mut ct.tcp_syn_sent_timeout);
            set_iv(0x03, &mut ct.tcp_syn_received_timeout);
            set_iv(0x04, &mut ct.tcp_established_timeout);
            set_iv(0x05, &mut ct.tcp_fin_wait_timeout);
            set_iv(0x06, &mut ct.tcp_close_wait_timeout);
            set_iv(0x07, &mut ct.tcp_last_ack_timeout);
            set_iv(0x08, &mut ct.tcp_time_wait_timeout);
            set_iv(0x09, &mut ct.tcp_close_timeout);
            set_iv(0x5A, &mut ct.tcp_max_retrans_timeout);
            set_iv(0x5B, &mut ct.tcp_unacked_timeout);
            set_iv(0x0A, &mut ct.udp_timeout);
            set_iv(0x0B, &mut ct.udp_stream_timeout);
            set_iv(0x0C, &mut ct.icmp_timeout);
            set_iv(0x0D, &mut ct.generic_timeout);
            if let Some(max_e) = msg.get_u32(0x0E)
                && max_e >= 4_096
            {
                ct.configured_max_entries = max_e.min(16_777_216);
                ct.max_entries = ct.configured_max_entries;
                ct_changed = true;
            }

            if ct_changed {
                let _ = g.set_generic_singleton(
                    openros_firewall::conntrack::CONNTRACK_TABLE,
                    ct.to_row(),
                );
                if live {
                    openros_firewall::conntrack::apply_conntrack_settings(&ct);
                }
            }
            let mut rep = base_reply(msg);
            encode_ct(&mut rep, &ct);
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Firewall Tables ([20,3] filter, [20,5] nat, [20,7] mangle, [20,87] raw) ----

fn parse_port_range_list(s: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in s.trim_start_matches('!').split(',').map(str::trim) {
        if let Some((a, b)) = part.split_once('-')
            && let (Ok(lo), Ok(hi)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>())
        {
            out.push(lo);
            out.push(hi);
        } else if let Ok(p) = part.parse::<u32>() {
            out.push(p);
            out.push(p);
        }
    }
    out
}

fn format_port_range_list(arr: &[u32]) -> String {
    let mut parts = Vec::new();
    for chunk in arr.chunks(2) {
        if chunk.len() == 2 {
            if chunk[0] == chunk[1] {
                parts.push(chunk[0].to_string());
            } else {
                parts.push(format!("{}-{}", chunk[0], chunk[1]));
            }
        }
    }
    parts.join(",")
}

fn conn_state_to_mask(s: &str) -> u32 {
    let mut mask = 0u32;
    for part in s.trim_start_matches('!').split(',').map(str::trim) {
        match part {
            "invalid" => mask |= 1 << 0,
            "established" => mask |= 1 << 1,
            "related" => mask |= 1 << 2,
            "new" => mask |= 1 << 3,
            "untracked" => mask |= 1 << 8,
            _ => {}
        }
    }
    mask
}

fn mask_to_conn_state(mask: u32) -> String {
    let mut out = Vec::new();
    for (bit, name) in [
        (0, "invalid"),
        (1, "established"),
        (2, "related"),
        (3, "new"),
        (8, "untracked"),
    ] {
        if (mask & (1 << bit)) != 0 {
            out.push(name);
        }
    }
    out.join(",")
}

pub(crate) fn handle_firewall_chains<B: SystemBackend>(
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
    table: &str,
    ipv6: bool,
) -> M2Message {
    let mut names: Vec<String> = match table {
        "filter" => vec!["input".into(), "forward".into(), "output".into()],
        "nat" => vec!["srcnat".into(), "dstnat".into()],
        "mangle" => vec![
            "prerouting".into(),
            "input".into(),
            "forward".into(),
            "output".into(),
            "postrouting".into(),
        ],
        _ => vec!["prerouting".into(), "output".into()],
    };
    {
        let guard = engine.lock().expect("engine mutex poisoned");
        if ipv6 {
            for r in guard
                .backend()
                .list_generic(&format!("ipv6/firewall/{table}"))
            {
                if let Some(ch) = r.get("chain")
                    && !ch.is_empty()
                    && !names.contains(ch)
                {
                    names.push(ch.clone());
                }
            }
        } else {
            for r in guard.backend().list_firewall_rules(table) {
                if !r.chain.is_empty() && !names.contains(&r.chain) {
                    names.push(r.chain);
                }
            }
        }
    }
    let objs: Vec<M2Message> = names
        .into_iter()
        .map(|n| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, stable_obj_id(&n));
            o.add_string(STD_NAME, n);
            o
        })
        .collect();
    list_reply(msg, objs)
}

pub(crate) fn handle_firewall<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
    table: &str,
) -> M2Message {
    let counters = openros_firewall::read_nft_rule_counters();
    let encode_rule =
        |r: &openros_sys::FirewallRuleRecord,
         next_id: u32,
         ifaces: &[openros_sys::InterfaceRecord],
         iface_lists: &[openros_sys::InterfaceListRecord],
         offsets: &std::collections::BTreeMap<String, (u64, u64)>| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, stable_obj_id(&r.id));
            o.add_u32(STD_NEXT, next_id);
            o.add_string(0x27, &r.chain);
            if let Some(code) = action_to_code(&r.action) {
                o.add_u32(0x28, code);
            }
            let (raw_pkts, raw_bytes) = counters.get(&r.id).copied().unwrap_or((0, 0));
            let (off_pkts, off_bytes) = offsets.get(&r.id).copied().unwrap_or((0, 0));
            // Official RouterOS 7.24.8 WinBox 4 counter wire IDs: q2710 = Bytes, q2711 = Packets
            o.add_u64(0x2710, raw_bytes.saturating_sub(off_bytes));
            o.add_u64(0x2711, raw_pkts.saturating_sub(off_pkts));

            if let Some(p) = r.params.get("protocol")
                && let Some(num) = proto_to_num(p)
            {
                o.add_bool(0x194, true);
                o.add_bool(0x16, p.starts_with('!'));
                o.add_u32(0x0B, num);
            }
            if let Some(in_if) = r.params.get("in-interface")
                && let Some(pos) = ifaces
                    .iter()
                    .position(|i| i.name == in_if.trim_start_matches('!'))
            {
                o.add_bool(0x190, true);
                o.add_bool(0x19, in_if.starts_with('!'));
                o.add_u32(0x01, (pos + 1) as u32);
            }
            if let Some(out_if) = r.params.get("out-interface")
                && let Some(pos) = ifaces
                    .iter()
                    .position(|i| i.name == out_if.trim_start_matches('!'))
            {
                o.add_bool(0x191, true);
                o.add_bool(0x1A, out_if.starts_with('!'));
                o.add_u32(0x02, (pos + 1) as u32);
            }
            if let Some(in_l) = r.params.get("in-interface-list")
                && let Some(l) = iface_lists
                    .iter()
                    .find(|l| l.name == in_l.trim_start_matches('!'))
            {
                o.add_bool(0xBBA, true);
                o.add_bool(0x7D2, in_l.starts_with('!'));
                o.add_u32(0x44E, stable_obj_id(&l.id));
            }
            if let Some(out_l) = r.params.get("out-interface-list")
                && let Some(l) = iface_lists
                    .iter()
                    .find(|l| l.name == out_l.trim_start_matches('!'))
            {
                o.add_bool(0xBBB, true);
                o.add_bool(0x7D3, out_l.starts_with('!'));
                o.add_u32(0x44F, stable_obj_id(&l.id));
            }
            let parse_v4_or_cidr = |raw: &str| -> Option<(Ipv4Addr, u8)> {
                let s = raw.trim_start_matches('!').trim();
                if let Some((std::net::IpAddr::V4(ip), pfx)) = openros_model::Value::parse_cidr(s) {
                    Some((ip, pfx))
                } else if let Ok(ip) = Ipv4Addr::from_str(s) {
                    Some((ip, 32))
                } else {
                    None
                }
            };
            if let Some(src) = r.params.get("src-address")
                && let Some((ip, pfx)) = parse_v4_or_cidr(src)
            {
                o.add_bool(0x1A2, true);
                o.add_bool(0xC8, src.starts_with('!'));
                o.add_u32(0x32, ipv4_to_le_u32(ip));
                o.add_u32(0x33, prefix_to_mask_le(pfx));
            }
            if let Some(dst) = r.params.get("dst-address")
                && let Some((ip, pfx)) = parse_v4_or_cidr(dst)
            {
                o.add_bool(0x1A3, true);
                o.add_bool(0xCA, dst.starts_with('!'));
                o.add_u32(0x34, ipv4_to_le_u32(ip));
                o.add_u32(0x35, prefix_to_mask_le(pfx));
            }
            if let Some(sal) = r.params.get("src-address-list") {
                o.add_bool(0x1B3, true);
                o.add_bool(0xD5, sal.starts_with('!'));
                o.add_string(0x59, sal.trim_start_matches('!'));
            }
            if let Some(dal) = r.params.get("dst-address-list") {
                o.add_bool(0x1B4, true);
                o.add_bool(0xD6, dal.starts_with('!'));
                o.add_string(0x5A, dal.trim_start_matches('!'));
            }
            if let Some(sp) = r.params.get("src-port") {
                let arr = parse_port_range_list(sp);
                if !arr.is_empty() {
                    o.add_bool(0x1B7, true);
                    o.add_bool(0xD7, sp.starts_with('!'));
                    o.add_u32_array(0x62, arr);
                }
            }
            if let Some(dp) = r.params.get("dst-port") {
                let arr = parse_port_range_list(dp);
                if !arr.is_empty() {
                    o.add_bool(0x1B8, true);
                    o.add_bool(0xD8, dp.starts_with('!'));
                    o.add_u32_array(0x63, arr);
                }
            }
            if let Some(cs) = r.params.get("connection-state") {
                let mask = conn_state_to_mask(cs);
                if mask != 0 {
                    o.add_bool(0x1A1, true);
                    o.add_bool(0xE2, cs.starts_with('!'));
                    o.add_u32(0x81, mask);
                }
            }
            if let Some(jt) = r.params.get("jump-target") {
                o.add_string(0x29, jt);
            }
            if let Some(to_a) = r.params.get("to-addresses") {
                let (lo_s, hi_s) = to_a
                    .split_once('-')
                    .unwrap_or((to_a.as_str(), to_a.as_str()));
                if let Ok(lo_ip) = Ipv4Addr::from_str(lo_s.split('/').next().unwrap_or(lo_s).trim())
                {
                    let hi_ip = Ipv4Addr::from_str(hi_s.split('/').next().unwrap_or(hi_s).trim())
                        .unwrap_or(lo_ip);
                    o.add_bool(0x3EE, true);
                    o.add_u32(0x3E8, ipv4_to_le_u32(lo_ip));
                    o.add_u32(0x3E9, ipv4_to_le_u32(hi_ip));
                }
            }
            if let Some(to_p) = r.params.get("to-ports")
                && let Ok(p) = to_p.split('-').next().unwrap_or(to_p).parse::<u32>()
            {
                o.add_bool(0x3EF, true);
                o.add_u32(0x3EA, p);
                o.add_u32(0x3EB, p);
            }
            if r.params.get("log").map(String::as_str) == Some("yes") {
                o.add_bool(0x80, true);
            }
            if let Some(lp) = r.params.get("log-prefix") {
                o.add_string(0x2D, lp);
            }
            if let Some(rw) = r.params.get("reject-with")
                && let Some(code) = reject_with_to_code(rw)
            {
                o.add_u32(0x53, code);
            }
            o.add_bool(STD_DISABLED, r.disabled);
            if !r.comment.is_empty() {
                o.add_string(STD_COMMENT, &r.comment);
            }
            o
        };

    let append_matchers = |parts: &mut Vec<String>,
                           ifaces: &[openros_sys::InterfaceRecord],
                           iface_lists: &[openros_sys::InterfaceListRecord]|
     -> Result<(), String> {
        // [N-02] Reject unsupported WinBox firewall matchers (e.g. Layer7 protocol, content,
        // tls-host, time, limit) instead of silently dropping them and widening the rule.
        for (raw_k, val) in &msg.fields {
            let k = *raw_k & 0x00FF_FFFF;
            if k >= 0x00FE_0000 {
                continue;
            }
            let supported = matches!(
                k,
                0x01
                    | 0x02
                    | 0x0B
                    | 0x16
                    | 0x19
                    | 0x1A
                    | 0x27
                    | 0x28
                    | 0x29
                    | 0x2D
                    | 0x32..=0x35
                    | 0x53
                    | 0x59
                    | 0x5A
                    | 0x62
                    | 0x63
                    | 0x80
                    | 0x81
                    | 0xC8
                    | 0xCA
                    | 0xD5..=0xD8
                    | 0xE2
                    | 0x190
                    | 0x191
                    | 0x194
                    | 0x1A1..=0x1A3
                    | 0x1B3
                    | 0x1B4
                    | 0x1B7
                    | 0x1B8
                    | 0x3E8..=0x3EF
                    | 0x44E
                    | 0x44F
                    | 0x7D2
                    | 0x7D3
                    | 0xBBA
                    | 0xBBB
            );
            if !supported {
                let is_active = match val {
                    crate::m2::M2Value::Bool(b) => *b,
                    crate::m2::M2Value::Str(s) => !s.is_empty(),
                    crate::m2::M2Value::U32(n) => *n != 0,
                    crate::m2::M2Value::U32Array(a) => !a.is_empty(),
                    _ => true,
                };
                if is_active {
                    return Err(format!(
                        "unsupported firewall matcher field 0x{k:x} (not supported by nftables backend)"
                    ));
                }
            }
        }
        if msg.get_bool(0x194) == Some(true)
            && let Some(p) = msg.get_u32(0x0B)
        {
            let neg = if msg.get_bool(0x16) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("protocol={neg}{}", num_to_proto(p)));
        } else if msg.get_bool(0x194) == Some(false) {
            parts.push("protocol=".into());
        }
        if msg.get_bool(0x190) == Some(true)
            && let Some(id) = msg.get_u32(0x01)
            && let Some(iface) = crate::find_iface_by_id(ifaces, id)
        {
            let neg = if msg.get_bool(0x19) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("in-interface={neg}{}", iface.name));
        } else if msg.get_bool(0x190) == Some(false) {
            parts.push("in-interface=".into());
        }
        if msg.get_bool(0x191) == Some(true)
            && let Some(id) = msg.get_u32(0x02)
            && let Some(iface) = crate::find_iface_by_id(ifaces, id)
        {
            let neg = if msg.get_bool(0x1A) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("out-interface={neg}{}", iface.name));
        } else if msg.get_bool(0x191) == Some(false) {
            parts.push("out-interface=".into());
        }
        if msg.get_bool(0xBBA) == Some(true)
            && let Some(id) = msg.get_u32(0x44E)
            && let Some(l) = iface_lists.iter().find(|l| stable_obj_id(&l.id) == id)
        {
            let neg = if msg.get_bool(0x7D2) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("in-interface-list={neg}{}", l.name));
        } else if msg.get_bool(0xBBA) == Some(false) {
            parts.push("in-interface-list=".into());
        }
        if msg.get_bool(0xBBB) == Some(true)
            && let Some(id) = msg.get_u32(0x44F)
            && let Some(l) = iface_lists.iter().find(|l| stable_obj_id(&l.id) == id)
        {
            let neg = if msg.get_bool(0x7D3) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("out-interface-list={neg}{}", l.name));
        } else if msg.get_bool(0xBBB) == Some(false) {
            parts.push("out-interface-list=".into());
        }
        if msg.get_bool(0x1A2) == Some(true)
            && let Some(ip_u32) = msg.get_u32(0x32)
        {
            let mask_u32 = msg.get_u32(0x33).unwrap_or(0xFFFF_FFFF);
            let pfx = u32::from(le_u32_to_ipv4(mask_u32)).leading_ones();
            let neg = if msg.get_bool(0xC8) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("src-address={neg}{}/{pfx}", le_u32_to_ipv4(ip_u32)));
        } else if msg.get_bool(0x1A2) == Some(false) {
            parts.push("src-address=".into());
        }
        if msg.get_bool(0x1A3) == Some(true)
            && let Some(ip_u32) = msg.get_u32(0x34)
        {
            let mask_u32 = msg.get_u32(0x35).unwrap_or(0xFFFF_FFFF);
            let pfx = u32::from(le_u32_to_ipv4(mask_u32)).leading_ones();
            let neg = if msg.get_bool(0xCA) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("dst-address={neg}{}/{pfx}", le_u32_to_ipv4(ip_u32)));
        } else if msg.get_bool(0x1A3) == Some(false) {
            parts.push("dst-address=".into());
        }
        if msg.get_bool(0x1B3) == Some(true)
            && let Some(sal) = msg.get_text(0x59)
        {
            let neg = if msg.get_bool(0xD5) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("src-address-list={neg}{sal}"));
        } else if msg.get_bool(0x1B3) == Some(false) {
            parts.push("src-address-list=".into());
        }
        if msg.get_bool(0x1B4) == Some(true)
            && let Some(dal) = msg.get_text(0x5A)
        {
            let neg = if msg.get_bool(0xD6) == Some(true) {
                "!"
            } else {
                ""
            };
            parts.push(format!("dst-address-list={neg}{dal}"));
        } else if msg.get_bool(0x1B4) == Some(false) {
            parts.push("dst-address-list=".into());
        }
        if msg.get_bool(0x1B7) == Some(true)
            && let Some(arr) = msg.get_u32_array(0x62)
        {
            let p = format_port_range_list(arr);
            if !p.is_empty() {
                let neg = if msg.get_bool(0xD7) == Some(true) {
                    "!"
                } else {
                    ""
                };
                parts.push(format!("src-port={neg}{p}"));
            }
        } else if msg.get_bool(0x1B7) == Some(false) {
            parts.push("src-port=".into());
        }
        if msg.get_bool(0x1B8) == Some(true)
            && let Some(arr) = msg.get_u32_array(0x63)
        {
            let p = format_port_range_list(arr);
            if !p.is_empty() {
                let neg = if msg.get_bool(0xD8) == Some(true) {
                    "!"
                } else {
                    ""
                };
                parts.push(format!("dst-port={neg}{p}"));
            }
        } else if msg.get_bool(0x1B8) == Some(false) {
            parts.push("dst-port=".into());
        }
        if msg.get_bool(0x1A1) == Some(true)
            && let Some(mask) = msg.get_u32(0x81)
        {
            let cs = mask_to_conn_state(mask);
            if !cs.is_empty() {
                let neg = if msg.get_bool(0xE2) == Some(true) {
                    "!"
                } else {
                    ""
                };
                parts.push(format!("connection-state={neg}{cs}"));
            }
        } else if msg.get_bool(0x1A1) == Some(false) {
            parts.push("connection-state=".into());
        }
        if let Some(jt) = msg.get_text(0x29).filter(|s| !s.is_empty()) {
            parts.push(format!("jump-target={jt}"));
        }
        if msg.get_bool(0x3EE) == Some(true)
            && let Some(ip_u32) = msg.get_u32(0x3E8)
        {
            let lo = le_u32_to_ipv4(ip_u32);
            let hi = msg.get_u32(0x3E9).map(le_u32_to_ipv4).unwrap_or(lo);
            if hi != lo {
                parts.push(format!("to-addresses={lo}-{hi}"));
            } else {
                parts.push(format!("to-addresses={lo}"));
            }
        } else if msg.get_bool(0x3EE) == Some(false) {
            parts.push("to-addresses=".into());
        }
        if msg.get_bool(0x3EF) == Some(true)
            && let Some(p_lo) = msg.get_u32(0x3EA)
        {
            let p_hi = msg.get_u32(0x3EB).unwrap_or(p_lo);
            if p_hi > p_lo {
                parts.push(format!("to-ports={p_lo}-{p_hi}"));
            } else {
                parts.push(format!("to-ports={p_lo}"));
            }
        } else if msg.get_bool(0x3EF) == Some(false) {
            parts.push("to-ports=".into());
        }
        if let Some(log_b) = msg.get_bool(0x80) {
            parts.push(format!("log={}", if log_b { "yes" } else { "no" }));
        }
        if let Some(rw_code) = msg.get_u32(0x53) {
            parts.push(format!("reject-with={}", code_to_reject_with(rw_code)));
        }
        if let Some(lp) = msg.get_text(0x2D) {
            if lp.is_empty() {
                parts.push("log-prefix=".into());
            } else {
                parts.push(format!("log-prefix=\"{}\"", escape_q(&lp)));
            }
        }
        Ok(())
    };

    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_lists = guard.backend().list_interface_lists();
            let rules = guard.backend().list_firewall_rules(table);
            let objs: Vec<M2Message> = rules
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let next_id = rules
                        .get(i + 1)
                        .map(|n| stable_obj_id(&n.id))
                        .unwrap_or(0xFFFF_FFFF);
                    encode_rule(
                        r,
                        next_id,
                        &ifaces,
                        &iface_lists,
                        &session.fw_counter_offsets,
                    )
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_lists = guard.backend().list_interface_lists();
            let rules = guard.backend().list_firewall_rules(table);
            let Some(pos) = rules.iter().position(|r| stable_obj_id(&r.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Firewall rule not found");
            };
            let next_id = rules
                .get(pos + 1)
                .map(|n| stable_obj_id(&n.id))
                .unwrap_or(0xFFFF_FFFF);
            let mut rep = base_reply(msg);
            rep.fields.extend(
                encode_rule(
                    &rules[pos],
                    next_id,
                    &ifaces,
                    &iface_lists,
                    &session.fw_counter_offsets,
                )
                .fields,
            );
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_lists = guard.backend().list_interface_lists();
            let chain = msg.get_text(0x27).unwrap_or_else(|| {
                if table == "nat" {
                    "srcnat".into()
                } else {
                    "forward".into()
                }
            });
            let action = match msg.get_u32(0x28) {
                Some(code) => match code_to_action(code) {
                    Some(act) => act,
                    None => {
                        return error_reply(
                            msg,
                            ERR_FAILED,
                            &format!("Unsupported firewall action code {code}"),
                        );
                    }
                },
                None => "accept",
            };
            let mut parts = vec![format!(
                "/ip firewall {table} add chain={chain} action={action}"
            )];
            if let Err(e) = append_matchers(&mut parts, &ifaces, &iface_lists) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT)
                && !c.is_empty()
            {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match guard.execute(&parts.join(" "), &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing rule id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_lists = guard.backend().list_interface_lists();
            for &id in &ids {
                let rules = guard.backend().list_firewall_rules(table);
                let Some(rec) = rules.iter().find(|r| stable_obj_id(&r.id) == id).cloned() else {
                    continue;
                };
                let mut parts = vec![format!("/ip firewall {table} set {}", rec.id)];
                if let Some(c) = msg.get_text(0x27) {
                    parts.push(format!("chain={c}"));
                }
                if let Some(a) = msg.get_u32(0x28) {
                    let Some(act) = code_to_action(a) else {
                        return error_reply(
                            msg,
                            ERR_FAILED,
                            &format!("Unsupported firewall action code {a}"),
                        );
                    };
                    parts.push(format!("action={act}"));
                }
                if let Err(e) = append_matchers(&mut parts, &ifaces, &iface_lists) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if parts.len() > 1
                    && let Err(e) = guard.execute(&parts.join(" "), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing rule id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for &id in &ids {
                let rules = guard.backend().list_firewall_rules(table);
                let Some(rec) = rules.iter().find(|r| stable_obj_id(&r.id) == id).cloned() else {
                    continue;
                };
                session.fw_counter_offsets.remove(&rec.id);
                if let Err(e) = guard.execute(
                    &format!("/ip firewall {table} remove {}", rec.id),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_MOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing rule id");
            };
            let before = msg.get_u32(STD_NEXT).unwrap_or(0xFFFF_FFFF);
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rules = guard.backend().list_firewall_rules(table);
            let Some(src_rec) = rules.iter().find(|r| stable_obj_id(&r.id) == id).cloned() else {
                return error_reply(msg, ERR_NO_ITEM, "Firewall rule not found");
            };
            let dest_idx = if before == 0xFFFF_FFFF {
                rules.len().saturating_sub(1)
            } else {
                rules
                    .iter()
                    .position(|r| stable_obj_id(&r.id) == before)
                    .unwrap_or(rules.len().saturating_sub(1))
            };
            if let Err(e) = guard.execute(
                &format!(
                    "/ip firewall {table} move {} destination={dest_idx}",
                    src_rec.id
                ),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, id);
            rep
        }
        1 => {
            // Reset All Counters in this firewall table
            let rules = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_firewall_rules(table)
            };
            for r in rules {
                if let Some(&(pkts, bytes)) = counters.get(&r.id) {
                    session.fw_counter_offsets.insert(r.id, (pkts, bytes));
                }
            }
            base_reply(msg)
        }
        2 => {
            // Reset Counters for selected rule(s)
            let ids = msg.get_target_ids();
            let rules = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_firewall_rules(table)
            };
            for &id in &ids {
                if let Some(r) = rules.iter().find(|r| stable_obj_id(&r.id) == id)
                    && let Some(&(pkts, bytes)) = counters.get(&r.id)
                {
                    session
                        .fw_counter_offsets
                        .insert(r.id.clone(), (pkts, bytes));
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported firewall command"),
    }
}

// ---- Firewall Address Lists ([20, 35] entries, [20, 34] list names) ----

pub(crate) fn handle_address_lists<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
    names_only: bool,
) -> M2Message {
    if names_only {
        if cmd != STD_LIST {
            return base_reply(msg);
        }
        let entries = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.backend().list_address_lists()
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut objs = Vec::new();
        for e in entries {
            if seen.insert(e.list.clone()) {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&e.list));
                o.add_string(STD_NAME, &e.list);
                objs.push(o);
            }
        }
        return list_reply(msg, objs);
    }

    match cmd {
        STD_LIST => {
            let entries = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_address_lists()
            };
            let mut objs = Vec::new();
            for e in &entries {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&e.id));
                o.add_string(STD_NAME, &e.list);
                // WinBox schema [20,35] Address is a union: network fields (u3 address +
                // maskid u4) or string s8. The network pair rendered CIDR entries as ranges in
                // WinBox 4, so send the stored address string (WinBox displays it verbatim;
                // decoder also accepts both binary fields and s8).
                o.add_string(0x08, &e.address);
                // Schema [20,35] "Creation Time" dateandtime id ua (0x0A).
                o.add_u32(0x0A, e.created_at);
                o.add_bool(STD_DISABLED, e.disabled);
                if !e.comment.is_empty() {
                    o.add_string(STD_COMMENT, &e.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(list) = msg.get_text(STD_NAME) else {
                return error_reply(msg, ERR_FAILED, "Missing list name");
            };
            let address = if let Some(ip_u32) = msg.get_u32(0x03) {
                let mask_u32 = msg.get_u32(0x04).unwrap_or(0xFFFF_FFFF);
                let pfx = u32::from(le_u32_to_ipv4(mask_u32)).leading_ones();
                if pfx == 32 {
                    le_u32_to_ipv4(ip_u32).to_string()
                } else {
                    format!("{}/{pfx}", le_u32_to_ipv4(ip_u32))
                }
            } else if let Some(s) = msg.get_text(0x08) {
                s
            } else {
                return error_reply(msg, ERR_FAILED, "Missing address");
            };
            let mut cmd_str = format!(
                "/ip firewall address-list add list=\"{}\" address=\"{}\"",
                escape_q(&list),
                escape_q(&address)
            );
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                cmd_str.push_str(if dis { " disabled=yes" } else { " disabled=no" });
            }
            if let Some(c) = msg.get_text(STD_COMMENT)
                && !c.is_empty()
            {
                cmd_str.push_str(&format!(" comment=\"{}\"", escape_q(&c)));
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing address-list id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let entries = guard.backend().list_address_lists();
            let new_list = msg.get_text(STD_NAME);
            let new_address = if let Some(ip_u32) = msg.get_u32(0x03) {
                let mask_u32 = msg.get_u32(0x04).unwrap_or(0xFFFF_FFFF);
                let pfx = u32::from(le_u32_to_ipv4(mask_u32)).leading_ones();
                Some(if pfx == 32 {
                    le_u32_to_ipv4(ip_u32).to_string()
                } else {
                    format!("{}/{pfx}", le_u32_to_ipv4(ip_u32))
                })
            } else {
                msg.get_text(0x08)
            };
            let new_comment = msg.get_text(STD_COMMENT);
            let new_disabled = msg.get_bool(STD_DISABLED);
            let mut matched = false;
            for &id in &ids {
                let Some(rec) = entries.iter().find(|e| stable_obj_id(&e.id) == id) else {
                    continue;
                };
                matched = true;
                // OR-55: Forward list, address, comment, and disabled edits to the engine
                // instead of silently ignoring non-disabled fields.
                let mut set_parts = Vec::new();
                if let Some(ref l) = new_list {
                    set_parts.push(format!("list=\"{}\"", escape_q(l)));
                }
                if let Some(ref a) = new_address {
                    set_parts.push(format!("address=\"{}\"", escape_q(a)));
                }
                if let Some(ref c) = new_comment {
                    set_parts.push(format!("comment=\"{}\"", escape_q(c)));
                }
                if let Some(dis) = new_disabled {
                    set_parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !set_parts.is_empty()
                    && let Err(e) = guard.execute(
                        &format!(
                            "/ip firewall address-list set {} {}",
                            rec.id,
                            set_parts.join(" ")
                        ),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            if !matched {
                return error_reply(msg, ERR_NO_ITEM, "Address-list entry not found");
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing address-list id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let entries = guard.backend().list_address_lists();
            let Some(rec) = entries.iter().find(|e| stable_obj_id(&e.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Entry not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip firewall address-list remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported address-list command"),
    }
}

// ---- DHCP Client ([43, 1]), Server ([23, 0]), Networks ([23, 2]), Leases ([23, 1]) ----

pub(crate) fn handle_dhcp_clients<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let clients = guard.backend().list_dhcp_clients();
            let mut objs = Vec::new();
            for c in &clients {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&c.id));
                if let Some(pos) = ifaces.iter().position(|i| i.name == c.interface) {
                    o.add_u32(0x02, crate::stable_iface_id(&ifaces[pos].name));
                }
                o.add_bool(0x04, c.use_peer_dns);
                o.add_bool(STD_DISABLED, c.disabled);
                if !c.status.is_empty() {
                    o.add_string(0x11, &c.status);
                }
                if !c.address.is_empty() {
                    o.add_string(0x12, &c.address);
                }
                if !c.comment.is_empty() {
                    o.add_string(STD_COMMENT, &c.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x02).unwrap_or(1);
            let Some(iface) = crate::find_iface_by_id(&ifaces, iface_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let mut parts = vec![format!("/ip dhcp-client add interface={}", iface.name)];
            if let Some(upd) = msg.get_bool(0x04) {
                parts.push(format!("use-peer-dns={}", if upd { "yes" } else { "no" }));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT)
                && !c.is_empty()
            {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match guard.execute(&parts.join(" "), &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp-client id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let clients = guard.backend().list_dhcp_clients();
            let Some(rec) = clients.iter().find(|c| stable_obj_id(&c.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DHCP client not found");
            };
            let mut parts = vec![format!("/ip dhcp-client set {}", rec.id)];
            if let Some(upd) = msg.get_bool(0x04) {
                parts.push(format!("use-peer-dns={}", if upd { "yes" } else { "no" }));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp-client id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let clients = guard.backend().list_dhcp_clients();
            let Some(rec) = clients.iter().find(|c| stable_obj_id(&c.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DHCP client not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip dhcp-client remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp-client command"),
    }
}

fn format_lease_time_secs(secs: u32) -> String {
    let s = secs.max(60);
    if s.is_multiple_of(86_400) {
        format!("{}d", s / 86_400)
    } else if s.is_multiple_of(3600) {
        format!("{}h", s / 3600)
    } else if s.is_multiple_of(60) {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

fn encode_dhcp_server_obj(
    s: &openros_sys::DhcpServerRecord,
    ifaces: &[openros_sys::InterfaceRecord],
    pools: &[openros_sys::IpPoolRecord],
) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, stable_obj_id(&s.id));
    o.add_string(STD_NAME, &s.name);
    o.add_string(0x09, &s.name);
    if let Some(pos) = ifaces.iter().position(|i| i.name == s.interface) {
        o.add_u32(0x07, crate::stable_iface_id(&ifaces[pos].name));
    }
    let pool_id = if s.address_pool == "static-only" {
        0
    } else {
        pools
            .iter()
            .find(|p| p.name == s.address_pool)
            .map(|p| stable_obj_id(&p.id))
            .unwrap_or(0)
    };
    o.add_u32(0x08, pool_id);
    o.add_u32(
        0x05,
        openros_daemons::dhcp_server::parse_lease_time_secs(&s.lease_time),
    );
    o.add_u32(0x12, 0); // Authoritative = yes
    o.add_u32(0x0E, 1); // Bootp Support = static
    o.add_bool(0x16, true); // Conflict Detection = yes
    o.add_bool(STD_DISABLED, s.disabled);
    if !s.comment.is_empty() {
        o.add_string(STD_COMMENT, &s.comment);
    }
    o
}

fn compute_dhcp_pool_gaps(
    net_u32: u32,
    prefix: u8,
    excluded: &[Ipv4Addr],
) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let host_bits = 32u32.saturating_sub(u32::from(prefix));
    let size = if host_bits >= 32 {
        u32::MAX
    } else {
        1u32 << host_bits
    };
    let (first, last) = if prefix > 30 {
        (net_u32, net_u32.saturating_add(size.saturating_sub(1)))
    } else {
        (
            net_u32.saturating_add(1),
            net_u32.saturating_add(size.saturating_sub(2)),
        )
    };
    let mut skips: Vec<u32> = excluded
        .iter()
        .map(|ip| u32::from(*ip))
        .filter(|&v| v >= first && v <= last)
        .collect();
    skips.sort_unstable();
    skips.dedup();
    let mut ranges = Vec::new();
    let mut start = first;
    for skip in skips {
        if start < skip {
            ranges.push((Ipv4Addr::from(start), Ipv4Addr::from(skip - 1)));
        }
        start = skip.saturating_add(1);
    }
    if start <= last {
        ranges.push((Ipv4Addr::from(start), Ipv4Addr::from(last)));
    }
    ranges
}

fn decode_u32_range_pairs(arr: &[u32]) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let mut out = Vec::new();
    for chunk in arr.chunks(2) {
        if chunk.len() == 2 {
            let a = le_u32_to_ipv4(chunk[0]);
            let b = le_u32_to_ipv4(chunk[1]);
            if !a.is_unspecified() && !b.is_unspecified() && u32::from(a) <= u32::from(b) {
                out.push((a, b));
            }
        }
    }
    out
}

fn encode_u32_range_pairs(ranges: &[(Ipv4Addr, Ipv4Addr)]) -> Vec<u32> {
    let mut out = Vec::with_capacity(ranges.len() * 2);
    for (a, b) in ranges {
        out.push(ipv4_to_le_u32(*a));
        out.push(ipv4_to_le_u32(*b));
    }
    out
}

fn handle_dhcp_setup_wizard<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let page = msg.get_u32(STD_SETUP_PAGE).unwrap_or(1);
    let state_in = msg.get_msg(STD_SETUP_STATE).cloned().unwrap_or_default();

    let (ifaces, addrs, servers, pools, dns_settings) = {
        let guard = engine.lock().expect("engine mutex poisoned");
        let b = guard.backend();
        (
            b.list_interfaces(),
            b.list_addresses(),
            b.list_dhcp_servers(),
            b.list_pools(),
            b.dns_settings(),
        )
    };

    // Page 1: DHCP Server Interface (ub = 0x0B)
    let Some(iface_id) = state_in.get_u32(0x0B).filter(|&id| id > 0) else {
        return error_reply(msg, ERR_FAILED, "Select a DHCP Server interface");
    };
    let Some(iface) = crate::find_iface_by_id(&ifaces, iface_id) else {
        return error_reply(msg, ERR_NO_ITEM, "Selected interface not found");
    };
    if servers.iter().any(|s| s.interface == iface.name) {
        return error_reply(
            msg,
            ERR_FAILED,
            &format!("Interface '{}' already has a DHCP server", iface.name),
        );
    }

    // Collect local IPv4 addresses on this interface
    let local_v4: Vec<(Ipv4Addr, u8, u32)> = addrs
        .iter()
        .filter(|a| !a.disabled && a.interface == iface.name)
        .filter_map(|a| match openros_model::Value::parse_cidr(&a.address) {
            Some((std::net::IpAddr::V4(ip), pfx)) => {
                let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                Some((ip, pfx, u32::from(ip) & mask))
            }
            _ => None,
        })
        .collect();

    // Helper to build a response advancing to `next_page`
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

    // Preserve accumulated state fields across steps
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
    let set_u32_arr = |m: &mut M2Message, k: u32, v: Vec<u32>| {
        let t = k & 0x00FF_FFFF;
        m.fields.retain(|(f, _)| *f != t);
        m.add_u32_array(t, v);
    };

    if page == 1 {
        if st.get_u32(0x15).unwrap_or(0) == 0
            && let Some(&(_, pfx, net_u32)) = local_v4.first()
        {
            set_u32(&mut st, 0x15, ipv4_to_le_u32(Ipv4Addr::from(net_u32)));
            set_u32(&mut st, 0x16, prefix_to_mask_le(pfx));
        }
        return build_step(2, st, None);
    }

    // Page 2+: DHCP Address Space (u15 = network IP, u16 = subnet mask)
    let raw_net = st.get_u32(0x15).unwrap_or(0);
    let raw_mask = st.get_u32(0x16).unwrap_or(0);
    if raw_net == 0 || raw_mask == 0 {
        return error_reply(
            msg,
            ERR_FAILED,
            "Enter a valid DHCP Address Space (e.g. 192.168.88.0/24)",
        );
    }
    let mask_be = u32::from(le_u32_to_ipv4(raw_mask));
    let prefix = mask_be.leading_ones() as u8;
    if prefix == 0 || prefix > 30 || (!mask_be).wrapping_add(1).count_ones() > 1 {
        return error_reply(msg, ERR_FAILED, "Network prefix must be between /1 and /30");
    }
    let net_u32 = u32::from(le_u32_to_ipv4(raw_net)) & mask_be;
    let net_ip = Ipv4Addr::from(net_u32);
    set_u32(&mut st, 0x15, ipv4_to_le_u32(net_ip));
    set_u32(&mut st, 0x16, prefix_to_mask_le(prefix));

    let here: Vec<Ipv4Addr> = local_v4
        .iter()
        .filter(|&&(_, p, n)| p == prefix && n == net_u32)
        .map(|&(ip, _, _)| ip)
        .collect();

    if page == 2 {
        let default_gw = here
            .first()
            .copied()
            .unwrap_or_else(|| Ipv4Addr::from(net_u32.saturating_add(1)));
        set_u32(&mut st, 0x1F, ipv4_to_le_u32(default_gw));
        return build_step(3, st, None);
    }

    // Page 3+: Gateway (u1f = 0x1F)
    let gw_ip = st.get_u32(0x1F).filter(|&v| v != 0).map(le_u32_to_ipv4);
    if let Some(gw) = gw_ip
        && (u32::from(gw) & mask_be) != net_u32
    {
        return error_reply(msg, ERR_FAILED, "Gateway must be inside the DHCP network");
    }

    if page == 3 && here.is_empty() {
        let default_relay = gw_ip.unwrap_or_else(|| Ipv4Addr::from(net_u32.saturating_add(1)));
        set_u32(&mut st, 0x29, ipv4_to_le_u32(default_relay));
        return build_step(
            4,
            st,
            Some("This network is not assigned to the interface; configure a DHCP Relay address."),
        );
    }

    // Page 4: DHCP Relay (u29 = 0x29)
    let relay_ip = st.get_u32(0x29).filter(|&v| v != 0).map(le_u32_to_ipv4);
    if page == 4 && relay_ip.is_none() {
        return error_reply(msg, ERR_FAILED, "Enter the DHCP Relay IPv4 address");
    }

    if page == 3 || page == 4 {
        let mut excluded = here.clone();
        if let Some(gw) = gw_ip {
            excluded.push(gw);
        }
        if let Some(r) = relay_ip {
            excluded.push(r);
        }
        let gaps = compute_dhcp_pool_gaps(net_u32, prefix, &excluded);
        set_u32_arr(&mut st, 0x33, encode_u32_range_pairs(&gaps));
        return build_step(5, st, None);
    }

    // Page 5+: Addresses to Give Out (U33 = 0x33)
    let ranges = st
        .get_u32_array(0x33)
        .map(decode_u32_range_pairs)
        .unwrap_or_default();
    if page == 5 {
        if ranges.is_empty() {
            return error_reply(
                msg,
                ERR_FAILED,
                "Enter at least one address range to give out",
            );
        }
        if st.get_bool(0x3E).is_none() {
            set_bool(&mut st, 0x3E, true);
        }
        return build_step(6, st, None);
    }

    // Page 6: Send DNS (b3e = 0x3E)
    let send_dns = st.get_bool(0x3E).unwrap_or(true);
    if page == 6 && send_dns {
        if st.get_u32_array(0x3D).map(|a| a.is_empty()).unwrap_or(true) {
            let mut default_dns: Vec<u32> = dns_settings
                .servers
                .iter()
                .filter_map(|s| Ipv4Addr::from_str(s.trim()).ok().map(ipv4_to_le_u32))
                .collect();
            if default_dns.is_empty()
                && let Some(gw) = gw_ip
            {
                default_dns.push(ipv4_to_le_u32(gw));
            }
            if !default_dns.is_empty() {
                set_u32_arr(&mut st, 0x3D, default_dns);
            }
        }
        return build_step(7, st, None);
    }

    if page == 6 || page == 7 {
        if st.get_u32(0x47).unwrap_or(0) == 0 {
            set_u32(&mut st, 0x47, 1800); // 30m default
        }
        return build_step(8, st, None);
    }

    // Page 8 (Final): create IP Pool, DHCP Network, and DHCP Server
    let lease_secs = st.get_u32(0x47).filter(|&s| s > 0).unwrap_or(1800);
    let lease_str = format_lease_time_secs(lease_secs);
    let range_str = ranges
        .iter()
        .map(|(a, b)| format!("{a}-{b}"))
        .collect::<Vec<_>>()
        .join(",");
    if range_str.is_empty() {
        return error_reply(msg, ERR_FAILED, "Address range cannot be empty");
    }

    let pool_name = (1..10_000u32)
        .map(|n| format!("dhcp_pool{n}"))
        .find(|cand| !pools.iter().any(|p| p.name == *cand))
        .unwrap_or_else(|| "dhcp_pool1".into());
    let server_name = (1..10_000u32)
        .map(|n| format!("dhcp{n}"))
        .find(|cand| !servers.iter().any(|s| s.name == *cand))
        .unwrap_or_else(|| "dhcp1".into());

    let dns_csv = if send_dns {
        st.get_u32_array(0x3D)
            .map(|arr| {
                arr.iter()
                    .copied()
                    .filter(|&v| v != 0)
                    .map(|v| le_u32_to_ipv4(v).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    } else {
        String::new()
    };

    let mut guard = engine.lock().expect("engine mutex poisoned");
    if let Err(e) = guard.execute(
        &format!(
            "/ip pool add name=\"{}\" ranges=\"{}\"",
            escape_q(&pool_name),
            escape_q(&range_str)
        ),
        &session.username,
    ) {
        return error_reply(msg, ERR_FAILED, &e);
    }

    let mut net_cmd = format!("/ip dhcp-server network add address={net_ip}/{prefix}");
    if let Some(gw) = gw_ip {
        net_cmd.push_str(&format!(" gateway={gw}"));
    }
    if !dns_csv.is_empty() {
        net_cmd.push_str(&format!(" dns-server={dns_csv}"));
    }
    if let Err(e) = guard.execute(&net_cmd, &session.username) {
        return error_reply(msg, ERR_FAILED, &e);
    }

    if let Err(e) = guard.execute(
        &format!(
            "/ip dhcp-server add name=\"{}\" interface={} address-pool=\"{}\" lease-time={}",
            escape_q(&server_name),
            iface.name,
            escape_q(&pool_name),
            lease_str
        ),
        &session.username,
    ) {
        return error_reply(msg, ERR_FAILED, &e);
    }

    let mut rep = base_reply(msg);
    rep.add_bool(STD_FINISHED, true);
    rep
}

pub(crate) fn handle_dhcp_servers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let pools = guard.backend().list_pools();
            let servers = guard.backend().list_dhcp_servers();
            let objs: Vec<M2Message> = servers
                .iter()
                .map(|s| encode_dhcp_server_obj(s, &ifaces, &pools))
                .collect();
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "DHCP server not found");
            }
            list_reply(msg, objs)
        }
        STD_SETUP => handle_dhcp_setup_wizard(session, msg, engine),
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let pools = guard.backend().list_pools();
            let name = msg
                .get_text(0x09)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "dhcp1".into());
            let iface_id = msg.get_u32(0x07).unwrap_or(1);
            let pool_id = msg.get_u32(0x08).unwrap_or(0);
            let Some(iface) = crate::find_iface_by_id(&ifaces, iface_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let pool_name = if pool_id == 0 {
                "static-only".to_string()
            } else if let Some(pool) = pools.iter().find(|p| stable_obj_id(&p.id) == pool_id) {
                pool.name.clone()
            } else {
                return error_reply(msg, ERR_NO_ITEM, "Pool not found");
            };
            let mut parts = vec![
                format!("name=\"{}\"", escape_q(&name)),
                format!("interface={}", iface.name),
                format!("address-pool=\"{}\"", escape_q(&pool_name)),
            ];
            if let Some(lt) = msg.get_u32(0x05).filter(|&s| s > 0) {
                parts.push(format!("lease-time={}", format_lease_time_secs(lt)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match guard.execute(
                &format!("/ip dhcp-server add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp-server id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let pools = guard.backend().list_pools();
            let servers = guard.backend().list_dhcp_servers();
            for id in ids {
                let Some(rec) = servers.iter().find(|s| stable_obj_id(&s.id) == id) else {
                    return error_reply(msg, ERR_NO_ITEM, "DHCP server not found");
                };
                let mut parts = Vec::new();
                if let Some(n) = msg.get_text(0x09).or_else(|| msg.get_text(STD_NAME)) {
                    parts.push(format!("name=\"{}\"", escape_q(&n)));
                }
                if let Some(if_id) = msg.get_u32(0x07) {
                    let Some(iface) = crate::find_iface_by_id(&ifaces, if_id) else {
                        return error_reply(msg, ERR_NO_ITEM, "Interface not found");
                    };
                    parts.push(format!("interface={}", iface.name));
                }
                if let Some(pool_id) = msg.get_u32(0x08) {
                    let pool_name = if pool_id == 0 {
                        "static-only".to_string()
                    } else if let Some(p) = pools.iter().find(|p| stable_obj_id(&p.id) == pool_id) {
                        p.name.clone()
                    } else {
                        return error_reply(msg, ERR_NO_ITEM, "Pool not found");
                    };
                    parts.push(format!("address-pool=\"{}\"", escape_q(&pool_name)));
                }
                if let Some(lt) = msg.get_u32(0x05).filter(|&s| s > 0) {
                    parts.push(format!("lease-time={}", format_lease_time_secs(lt)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if !parts.is_empty()
                    && let Err(e) = guard.execute(
                        &format!("/ip dhcp-server set {} {}", rec.id, parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp-server id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let servers = guard.backend().list_dhcp_servers();
            for id in ids {
                let Some(rec) = servers.iter().find(|s| stable_obj_id(&s.id) == id) else {
                    return error_reply(msg, ERR_NO_ITEM, "DHCP server not found");
                };
                if let Err(e) = guard.execute(
                    &format!("/ip dhcp-server remove {}", rec.id),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp-server command"),
    }
}

fn encode_dhcp_network_obj(n: &openros_sys::DhcpNetworkRecord) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, stable_obj_id(&n.id));
    if let Some((std::net::IpAddr::V4(ip), pfx)) = openros_model::Value::parse_cidr(&n.address) {
        o.add_u32(0x01, ipv4_to_le_u32(ip));
        o.add_u32(0x02, prefix_to_mask_le(pfx));
        o.add_u32(0x09, u32::from(pfx));
    }
    if let Ok(gw) = Ipv4Addr::from_str(&n.gateway) {
        o.add_u32_array(0x03, vec![ipv4_to_le_u32(gw)]);
    }
    let dns_ips: Vec<u32> = n
        .dns_server
        .split(',')
        .filter_map(|s| Ipv4Addr::from_str(s.trim()).ok().map(ipv4_to_le_u32))
        .collect();
    if !dns_ips.is_empty() {
        o.add_u32_array(0x04, dns_ips);
    }
    if !n.domain.is_empty() {
        o.add_string(0x06, &n.domain);
    }
    if !n.comment.is_empty() {
        o.add_string(STD_COMMENT, &n.comment);
    }
    o
}

fn decode_dhcp_network_cidr(msg: &M2Message) -> Option<String> {
    let ip_le = msg.get_u32(0x01)?;
    let mask_le = msg.get_u32(0x02).unwrap_or(0x00FF_FFFF);
    let ip = le_u32_to_ipv4(ip_le);
    let pfx = u32::from(le_u32_to_ipv4(mask_le)).leading_ones() as u8;
    Some(format!("{ip}/{pfx}"))
}

pub(crate) fn handle_dhcp_networks<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let nets = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_dhcp_networks()
            };
            let objs: Vec<M2Message> = nets.iter().map(encode_dhcp_network_obj).collect();
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "DHCP network not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD => {
            let Some(cidr) = decode_dhcp_network_cidr(msg) else {
                return error_reply(msg, ERR_FAILED, "Missing DHCP network address");
            };
            let mut parts = vec![format!("address={cidr}")];
            if let Some(gws) = msg.get_u32_array(0x03)
                && let Some(&first_gw) = gws.first().filter(|&&v| v != 0)
            {
                parts.push(format!("gateway={}", le_u32_to_ipv4(first_gw)));
            }
            if msg.get_bool(0x0E) != Some(true)
                && let Some(dns) = msg.get_u32_array(0x04)
            {
                let csv: Vec<String> = dns
                    .iter()
                    .copied()
                    .filter(|&v| v != 0)
                    .map(|v| le_u32_to_ipv4(v).to_string())
                    .collect();
                if !csv.is_empty() {
                    parts.push(format!("dns-server={}", csv.join(",")));
                }
            }
            if let Some(dom) = msg.get_text(0x06) {
                parts.push(format!("domain=\"{}\"", escape_q(&dom)));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!("/ip dhcp-server network add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp network id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let nets = guard.backend().list_dhcp_networks();
            for id in ids {
                let Some(rec) = nets.iter().find(|n| stable_obj_id(&n.id) == id) else {
                    return error_reply(msg, ERR_NO_ITEM, "DHCP network not found");
                };
                let mut parts = Vec::new();
                if let Some(cidr) = decode_dhcp_network_cidr(msg) {
                    parts.push(format!("address={cidr}"));
                }
                if let Some(gws) = msg.get_u32_array(0x03) {
                    let gw_str = gws
                        .first()
                        .copied()
                        .filter(|&v| v != 0)
                        .map(|v| le_u32_to_ipv4(v).to_string())
                        .unwrap_or_default();
                    parts.push(format!("gateway=\"{gw_str}\""));
                }
                if msg.get_bool(0x0E) == Some(true) {
                    parts.push("dns-server=\"\"".to_string());
                } else if let Some(dns) = msg.get_u32_array(0x04) {
                    let csv: Vec<String> = dns
                        .iter()
                        .copied()
                        .filter(|&v| v != 0)
                        .map(|v| le_u32_to_ipv4(v).to_string())
                        .collect();
                    parts.push(format!("dns-server=\"{}\"", csv.join(",")));
                }
                if let Some(dom) = msg.get_text(0x06) {
                    parts.push(format!("domain=\"{}\"", escape_q(&dom)));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if !parts.is_empty()
                    && let Err(e) = guard.execute(
                        &format!("/ip dhcp-server network set {} {}", rec.id, parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp network id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let nets = guard.backend().list_dhcp_networks();
            for id in ids {
                let Some(rec) = nets.iter().find(|n| stable_obj_id(&n.id) == id) else {
                    return error_reply(msg, ERR_NO_ITEM, "DHCP network not found");
                };
                if let Err(e) = guard.execute(
                    &format!("/ip dhcp-server network remove {}", rec.id),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp network command"),
    }
}

struct LiveDynamicLease {
    ip: String,
    mac: String,
    server: String,
    hostname: String,
    expires_secs: u32,
}

fn read_live_dhcp_leases() -> Vec<LiveDynamicLease> {
    let mut out = Vec::new();
    if let Ok(tsv) = std::fs::read_to_string("/run/openros-dhcp-leases.tsv") {
        for line in tsv.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() >= 5 {
                out.push(LiveDynamicLease {
                    ip: cols[0].to_string(),
                    mac: cols[1].to_ascii_lowercase(),
                    server: cols[2].to_string(),
                    hostname: cols[3].to_string(),
                    expires_secs: cols[4].parse::<u32>().unwrap_or(0),
                });
            }
        }
    }
    out
}

fn format_mac_raw(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn build_dhcp_lease_objs(
    servers: &[openros_sys::DhcpServerRecord],
    static_leases: &[openros_sys::DhcpLeaseRecord],
    live_leases: &[LiveDynamicLease],
) -> Vec<M2Message> {
    let mut objs = Vec::new();
    let mut seen_macs = std::collections::BTreeSet::new();

    for l in static_leases {
        let mac_lc = l.mac_address.to_ascii_lowercase();
        seen_macs.insert(mac_lc.clone());
        let live = live_leases.iter().find(|d| d.mac == mac_lc);

        let mut o = M2Message::new();
        o.add_u32(STD_ID, stable_obj_id(&l.id));
        if let Ok(ip) = Ipv4Addr::from_str(&l.address) {
            o.add_u32(0x65, ipv4_to_le_u32(ip));
        }
        let mac_bytes: Vec<u8> = l
            .mac_address
            .split(':')
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        if mac_bytes.len() == 6 {
            o.add_raw(0x64, mac_bytes.clone());
        }
        let srv_id = servers
            .iter()
            .find(|s| s.name == l.server)
            .map(|s| stable_obj_id(&s.id))
            .unwrap_or(0);
        o.add_u32(0x79, srv_id);
        if let Some(act) = live {
            if let Ok(aip) = Ipv4Addr::from_str(&act.ip) {
                o.add_u32(0x6F, ipv4_to_le_u32(aip));
            }
            if mac_bytes.len() == 6 {
                o.add_raw(0x70, mac_bytes);
            }
            if !act.hostname.is_empty() {
                o.add_string(0x73, &act.hostname);
            }
            if let Some(asrv) = servers.iter().find(|s| s.name == act.server) {
                o.add_u32(0x66, stable_obj_id(&asrv.id));
            }
            o.add_u32(0x67, act.expires_secs);
            o.add_u32(0x68, 4); // bound
        } else {
            o.add_u32(0x68, 0); // waiting
        }
        o.add_bool(STD_DISABLED, l.disabled);
        o.add_bool(STD_DYNAMIC, false);
        if !l.comment.is_empty() {
            o.add_string(STD_COMMENT, &l.comment);
        }
        objs.push(o);
    }

    for act in live_leases {
        if seen_macs.contains(&act.mac) {
            continue;
        }
        let mut o = M2Message::new();
        o.add_u32(STD_ID, stable_obj_id(&format!("dyn-lease-{}", act.mac)));
        if let Ok(ip) = Ipv4Addr::from_str(&act.ip) {
            let le = ipv4_to_le_u32(ip);
            o.add_u32(0x65, le);
            o.add_u32(0x6F, le);
        }
        let mac_bytes: Vec<u8> = act
            .mac
            .split(':')
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        if mac_bytes.len() == 6 {
            o.add_raw(0x64, mac_bytes.clone());
            o.add_raw(0x70, mac_bytes);
        }
        let srv_id = servers
            .iter()
            .find(|s| s.name == act.server)
            .map(|s| stable_obj_id(&s.id))
            .unwrap_or(0);
        o.add_u32(0x79, srv_id);
        if srv_id != 0 {
            o.add_u32(0x66, srv_id);
        }
        if !act.hostname.is_empty() {
            o.add_string(0x73, &act.hostname);
        }
        o.add_u32(0x67, act.expires_secs);
        o.add_u32(0x68, 4); // bound
        o.add_bool(STD_DISABLED, false);
        o.add_bool(STD_DYNAMIC, true);
        objs.push(o);
    }
    objs
}

pub(crate) fn handle_dhcp_leases<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (servers, leases) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_dhcp_servers(),
                    guard.backend().list_dhcp_leases(),
                )
            };
            let live = read_live_dhcp_leases();
            let objs = build_dhcp_lease_objs(&servers, &leases, &live);
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "DHCP lease not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD => {
            let Some(ip_le) = msg.get_u32(0x65).filter(|&v| v != 0) else {
                return error_reply(msg, ERR_FAILED, "Missing lease IPv4 address");
            };
            let Some(mac_str) = msg.get_raw(0x64).and_then(format_mac_raw) else {
                return error_reply(msg, ERR_FAILED, "Missing lease MAC address");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let servers = guard.backend().list_dhcp_servers();
            let srv_name = msg
                .get_u32(0x79)
                .filter(|&id| id != 0)
                .and_then(|id| servers.iter().find(|s| stable_obj_id(&s.id) == id))
                .map(|s| s.name.clone())
                .unwrap_or_default();
            let mut parts = vec![
                format!("address={}", le_u32_to_ipv4(ip_le)),
                format!("mac-address={mac_str}"),
            ];
            if !srv_name.is_empty() {
                parts.push(format!("server=\"{}\"", escape_q(&srv_name)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match guard.execute(
                &format!("/ip dhcp-server lease add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp lease id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let servers = guard.backend().list_dhcp_servers();
            let leases = guard.backend().list_dhcp_leases();
            for id in ids {
                let Some(rec) = leases.iter().find(|l| stable_obj_id(&l.id) == id) else {
                    return error_reply(msg, ERR_NO_ITEM, "Static DHCP lease not found");
                };
                let mut parts = Vec::new();
                if let Some(ip_le) = msg.get_u32(0x65).filter(|&v| v != 0) {
                    parts.push(format!("address={}", le_u32_to_ipv4(ip_le)));
                }
                if let Some(mac_str) = msg.get_raw(0x64).and_then(format_mac_raw) {
                    parts.push(format!("mac-address={mac_str}"));
                }
                if let Some(srv_id) = msg.get_u32(0x79) {
                    let srv_name = if srv_id == 0 {
                        String::new()
                    } else {
                        servers
                            .iter()
                            .find(|s| stable_obj_id(&s.id) == srv_id)
                            .map(|s| s.name.clone())
                            .unwrap_or_default()
                    };
                    parts.push(format!("server=\"{}\"", escape_q(&srv_name)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if !parts.is_empty()
                    && let Err(e) = guard.execute(
                        &format!("/ip dhcp-server lease set {} {}", rec.id, parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        3 => {
            // Make Static (convert a dynamic lease into a static lease reservation)
            let ids = msg.get_target_ids();
            let live = read_live_dhcp_leases();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for id in ids {
                if let Some(act) = live
                    .iter()
                    .find(|d| stable_obj_id(&format!("dyn-lease-{}", d.mac)) == id)
                {
                    let mut cmd_str = format!(
                        "/ip dhcp-server lease add address={} mac-address={}",
                        act.ip, act.mac
                    );
                    if !act.server.is_empty() {
                        cmd_str.push_str(&format!(" server=\"{}\"", escape_q(&act.server)));
                    }
                    if let Err(e) = guard.execute(&cmd_str, &session.username) {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
            }
            base_reply(msg)
        }
        2 => base_reply(msg), // Check Status
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing dhcp lease id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let leases = guard.backend().list_dhcp_leases();
            for id in ids {
                if let Some(rec) = leases.iter().find(|l| stable_obj_id(&l.id) == id)
                    && let Err(e) = guard.execute(
                        &format!("/ip dhcp-server lease remove {}", rec.id),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp lease command"),
    }
}

pub(crate) fn handle_dhcp_config<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("ip/dhcp-server/config")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let store_secs = row
                .get("store-leases-disk")
                .map(|s| {
                    if s == "immediately" {
                        0
                    } else if s == "never" {
                        u32::MAX
                    } else {
                        openros_daemons::dhcp_server::parse_lease_time_secs(s)
                    }
                })
                .unwrap_or(300);
            let mut rep = base_reply(msg);
            rep.add_u32(0x01, store_secs);
            rep.add_bool(
                0x03,
                row.get("accounting").map(String::as_str) == Some("yes"),
            );
            rep.add_u32(
                0x02,
                row.get("interim-update")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut parts = Vec::new();
            if let Some(v) = msg.get_u32(0x01) {
                let s = if v == 0 {
                    "immediately".to_string()
                } else if v == u32::MAX {
                    "never".to_string()
                } else {
                    format_lease_time_secs(v)
                };
                parts.push(format!("store-leases-disk={s}"));
            }
            if let Some(acc) = msg.get_bool(0x03) {
                parts.push(format!("accounting={}", if acc { "yes" } else { "no" }));
            }
            if let Some(iu) = msg.get_u32(0x02) {
                parts.push(format!("interim-update={iu}"));
            }
            if !parts.is_empty() {
                let mut g = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = g.execute(
                    &format!("/ip dhcp-server config set {}", parts.join(" ")),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        // DHCP Config is a single-row window, but handle_capabilities advertises LIST for every
        // path, so answer it with an empty table instead of an error.
        STD_LIST => list_reply(msg, Vec::new()),
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp config command"),
    }
}

pub(crate) fn handle_dhcp_options<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("ip/dhcp-server/option")
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .map(|r| {
                    let mut o = M2Message::new();
                    let rid = r.get(".id").map(String::as_str).unwrap_or("");
                    o.add_u32(STD_ID, stable_obj_id(rid));
                    if let Some(n) = r.get("name") {
                        o.add_string(STD_NAME, n);
                    }
                    if let Some(c) = r.get("code").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x01, c);
                    }
                    if let Some(v) = r.get("value") {
                        o.add_string(0x02, v);
                    }
                    o.add_bool(0x04, r.get("force").map(String::as_str) == Some("yes"));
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
                return error_reply(msg, ERR_NO_ITEM, "DHCP option not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "opt1".into());
            let code = msg.get_u32(0x01).unwrap_or(1);
            let val = msg.get_text(0x02).unwrap_or_default();
            let mut parts = vec![
                format!("name=\"{}\"", escape_q(&name)),
                format!("code={code}"),
                format!("value=\"{}\"", escape_q(&val)),
            ];
            if let Some(f) = msg.get_bool(0x04) {
                parts.push(format!("force={}", if f { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/ip dhcp-server option add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dhcp-server/option");
            for id in ids {
                let Some(rid) = rows
                    .iter()
                    .filter_map(|r| r.get(".id"))
                    .find(|rid| stable_obj_id(rid) == id)
                else {
                    continue;
                };
                let mut parts = Vec::new();
                if let Some(n) = msg.get_text(STD_NAME) {
                    parts.push(format!("name=\"{}\"", escape_q(&n)));
                }
                if let Some(c) = msg.get_u32(0x01) {
                    parts.push(format!("code={c}"));
                }
                if let Some(v) = msg.get_text(0x02) {
                    parts.push(format!("value=\"{}\"", escape_q(&v)));
                }
                if let Some(f) = msg.get_bool(0x04) {
                    parts.push(format!("force={}", if f { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/ip dhcp-server option set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dhcp-server/option");
            for id in ids {
                if let Some(rid) = rows
                    .iter()
                    .filter_map(|r| r.get(".id"))
                    .find(|rid| stable_obj_id(rid) == id)
                {
                    let _ = g.execute(
                        &format!("/ip dhcp-server option remove {rid}"),
                        &session.username,
                    );
                }
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp option command"),
    }
}

pub(crate) fn handle_dhcp_option_sets<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (rows, opts) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("ip/dhcp-server/option/sets"),
                    g.backend().list_generic("ip/dhcp-server/option"),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .map(|r| {
                    let mut o = M2Message::new();
                    let rid = r.get(".id").map(String::as_str).unwrap_or("");
                    o.add_u32(STD_ID, stable_obj_id(rid));
                    if let Some(n) = r.get("name") {
                        o.add_string(STD_NAME, n);
                    }
                    if let Some(opt_csv) = r.get("options") {
                        let oids: Vec<u32> = opt_csv
                            .split(',')
                            .map(str::trim)
                            .filter_map(|name| {
                                opts.iter()
                                    .find(|opt| opt.get("name").map(String::as_str) == Some(name))
                                    .and_then(|opt| opt.get(".id"))
                                    .map(|id| stable_obj_id(id))
                            })
                            .collect();
                        if !oids.is_empty() {
                            o.add_u32_array(0x01, oids);
                        }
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
                return error_reply(msg, ERR_NO_ITEM, "DHCP option set not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "set1".into());
            let mut g = engine.lock().expect("engine mutex poisoned");
            let opts = g.backend().list_generic("ip/dhcp-server/option");
            let opt_names: Vec<String> = msg
                .get_u32_array(0x01)
                .unwrap_or(&[])
                .iter()
                .filter_map(|&oid| {
                    opts.iter()
                        .find(|r| r.get(".id").map(|id| stable_obj_id(id)) == Some(oid))
                        .and_then(|r| r.get("name").cloned())
                })
                .collect();
            let mut parts = vec![format!("name=\"{}\"", escape_q(&name))];
            if !opt_names.is_empty() {
                parts.push(format!("options=\"{}\"", escape_q(&opt_names.join(","))));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match g.execute(
                &format!("/ip dhcp-server option sets add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dhcp-server/option/sets");
            let opts = g.backend().list_generic("ip/dhcp-server/option");
            for id in ids {
                let Some(rid) = rows
                    .iter()
                    .filter_map(|r| r.get(".id"))
                    .find(|rid| stable_obj_id(rid) == id)
                else {
                    continue;
                };
                let mut parts = Vec::new();
                if let Some(n) = msg.get_text(STD_NAME) {
                    parts.push(format!("name=\"{}\"", escape_q(&n)));
                }
                if let Some(arr) = msg.get_u32_array(0x01) {
                    let opt_names: Vec<String> = arr
                        .iter()
                        .filter_map(|&oid| {
                            opts.iter()
                                .find(|r| r.get(".id").map(|id| stable_obj_id(id)) == Some(oid))
                                .and_then(|r| r.get("name").cloned())
                        })
                        .collect();
                    parts.push(format!("options=\"{}\"", escape_q(&opt_names.join(","))));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/ip dhcp-server option sets set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dhcp-server/option/sets");
            for id in ids {
                if let Some(rid) = rows
                    .iter()
                    .filter_map(|r| r.get(".id"))
                    .find(|rid| stable_obj_id(rid) == id)
                {
                    let _ = g.execute(
                        &format!("/ip dhcp-server option sets remove {rid}"),
                        &session.username,
                    );
                }
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp option set command"),
    }
}

pub(crate) fn handle_dhcp_option_matcher<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (rows, servers, pools) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("ip/dhcp-server/matcher"),
                    g.backend().list_dhcp_servers(),
                    g.backend().list_pools(),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .map(|r| {
                    let mut o = M2Message::new();
                    let rid = r.get(".id").map(String::as_str).unwrap_or("");
                    o.add_u32(STD_ID, stable_obj_id(rid));
                    if let Some(n) = r.get("name") {
                        o.add_string(STD_NAME, n);
                    }
                    let srv_id = r
                        .get("server")
                        .and_then(|sn| servers.iter().find(|s| s.name == *sn))
                        .map(|s| stable_obj_id(&s.id))
                        .unwrap_or(u32::MAX);
                    o.add_u32(0x03, srv_id);
                    let pool_id = r
                        .get("address-pool")
                        .and_then(|pn| pools.iter().find(|p| p.name == *pn))
                        .map(|p| stable_obj_id(&p.id))
                        .unwrap_or(0);
                    o.add_u32(0x02, pool_id);
                    if let Some(c) = r.get("code").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x06, c);
                    }
                    if let Some(v) = r.get("value") {
                        o.add_string(0x64, v);
                    }
                    o.add_u32(
                        0x07,
                        if r.get("matching-type").map(String::as_str) == Some("substring") {
                            1
                        } else {
                            0
                        },
                    );
                    o.add_bool(
                        STD_DISABLED,
                        r.get("disabled").map(String::as_str) == Some("yes"),
                    );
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
                return error_reply(msg, ERR_NO_ITEM, "DHCP option matcher not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "match1".into());
            let code = msg.get_u32(0x06).unwrap_or(60);
            let val = msg.get_text(0x64).unwrap_or_default();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let servers = g.backend().list_dhcp_servers();
            let pools = g.backend().list_pools();
            let mut parts = vec![
                format!("name=\"{}\"", escape_q(&name)),
                format!("code={code}"),
                format!("value=\"{}\"", escape_q(&val)),
            ];
            if let Some(sid) = msg.get_u32(0x03).filter(|&v| v != u32::MAX)
                && let Some(s) = servers.iter().find(|s| stable_obj_id(&s.id) == sid)
            {
                parts.push(format!("server=\"{}\"", escape_q(&s.name)));
            }
            if let Some(pid) = msg.get_u32(0x02).filter(|&v| v != 0)
                && let Some(p) = pools.iter().find(|p| stable_obj_id(&p.id) == pid)
            {
                parts.push(format!("address-pool=\"{}\"", escape_q(&p.name)));
            }
            if let Some(mt) = msg.get_u32(0x07) {
                parts.push(format!(
                    "matching-type={}",
                    if mt == 1 { "substring" } else { "exact" }
                ));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match g.execute(
                &format!("/ip dhcp-server matcher add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET | STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dhcp-server/matcher");
            for id in ids {
                let Some(rid) = rows
                    .iter()
                    .filter_map(|r| r.get(".id"))
                    .find(|rid| stable_obj_id(rid) == id)
                else {
                    continue;
                };
                if cmd == STD_REMOVE {
                    let _ = g.execute(
                        &format!("/ip dhcp-server matcher remove {rid}"),
                        &session.username,
                    );
                } else {
                    let mut parts = Vec::new();
                    if let Some(n) = msg.get_text(STD_NAME) {
                        parts.push(format!("name=\"{}\"", escape_q(&n)));
                    }
                    if let Some(c) = msg.get_u32(0x06) {
                        parts.push(format!("code={c}"));
                    }
                    if let Some(v) = msg.get_text(0x64) {
                        parts.push(format!("value=\"{}\"", escape_q(&v)));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        parts.push(format!("comment=\"{}\"", escape_q(&c)));
                    }
                    if !parts.is_empty() {
                        let _ = g.execute(
                            &format!("/ip dhcp-server matcher set {rid} {}", parts.join(" ")),
                            &session.username,
                        );
                    }
                }
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(
            msg,
            ERR_UNSUPPORTED,
            "Unsupported dhcp option matcher command",
        ),
    }
}

pub(crate) fn handle_dhcp_alerts<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("ip/dhcp-server/alert"),
                    g.backend().list_interfaces(),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .map(|r| {
                    let mut o = M2Message::new();
                    let rid = r.get(".id").map(String::as_str).unwrap_or("");
                    o.add_u32(STD_ID, stable_obj_id(rid));
                    if let Some(ifn) = r.get("interface")
                        && let Some(pos) = ifaces.iter().position(|i| i.name == *ifn)
                    {
                        o.add_u32(0x01, crate::stable_iface_id(&ifaces[pos].name));
                    }
                    if let Some(t) = r.get("alert-timeout") {
                        o.add_u32(0x04, openros_daemons::dhcp_server::parse_lease_time_secs(t));
                    }
                    if let Some(sc) = r.get("on-alert") {
                        o.add_string(0x03, sc);
                    }
                    o.add_bool(
                        STD_DISABLED,
                        r.get("disabled").map(String::as_str) == Some("yes"),
                    );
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
                return error_reply(msg, ERR_NO_ITEM, "DHCP alert not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let iface_id = msg.get_u32(0x01).unwrap_or(1);
            let Some(iface) = crate::find_iface_by_id(&ifaces, iface_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let mut parts = vec![format!("interface={}", iface.name)];
            if let Some(t) = msg.get_u32(0x04).filter(|&v| v > 0) {
                parts.push(format!("alert-timeout={}", format_lease_time_secs(t)));
            }
            if let Some(sc) = msg.get_text(0x03) {
                parts.push(format!("on-alert=\"{}\"", escape_q(&sc)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match g.execute(
                &format!("/ip dhcp-server alert add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET | STD_REMOVE | 1 => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dhcp-server/alert");
            for id in ids {
                let Some(rid) = rows
                    .iter()
                    .filter_map(|r| r.get(".id"))
                    .find(|rid| stable_obj_id(rid) == id)
                else {
                    continue;
                };
                if cmd == STD_REMOVE {
                    let _ = g.execute(
                        &format!("/ip dhcp-server alert remove {rid}"),
                        &session.username,
                    );
                } else if cmd == STD_SET {
                    let mut parts = Vec::new();
                    if let Some(t) = msg.get_u32(0x04).filter(|&v| v > 0) {
                        parts.push(format!("alert-timeout={}", format_lease_time_secs(t)));
                    }
                    if let Some(sc) = msg.get_text(0x03) {
                        parts.push(format!("on-alert=\"{}\"", escape_q(&sc)));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        parts.push(format!("comment=\"{}\"", escape_q(&c)));
                    }
                    if !parts.is_empty() {
                        let _ = g.execute(
                            &format!("/ip dhcp-server alert set {rid} {}", parts.join(" ")),
                            &session.username,
                        );
                    }
                }
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp alert command"),
    }
}

pub(crate) fn handle_dhcp_relays<B: SystemBackend>(
    _session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let parse_delay_secs = |raw: &str| -> Option<u32> {
        let s = raw.trim();
        if s.is_empty() || s == "none" || s == "0" || s == "0s" || s == "00:00:00" {
            return None;
        }
        if let Ok(n) = s.parse::<u32>() {
            return (n > 0).then_some(n);
        }
        if let Some(sec) = s.strip_suffix('s').and_then(|v| v.parse::<u32>().ok()) {
            return (sec > 0).then_some(sec);
        }
        let secs = openros_daemons::dhcp_server::parse_lease_time_secs(s);
        (secs > 0).then_some(secs)
    };

    let vrf_id_to_name = |vrf_id: u32, vrfs: &[openros_sys::VrfRecord]| -> String {
        if vrf_id <= 1 {
            return "main".into();
        }
        vrfs.iter()
            .find(|v| stable_obj_id(&v.id) == vrf_id)
            .map(|v| v.name.clone())
            .unwrap_or_else(|| "main".into())
    };
    let vrf_name_to_id = |name: &str, vrfs: &[openros_sys::VrfRecord]| -> u32 {
        if name.is_empty() || name == "main" {
            return 1;
        }
        vrfs.iter()
            .find(|v| v.name == name)
            .map(|v| {
                let raw = stable_obj_id(&v.id);
                if raw <= 1 { 2 } else { raw }
            })
            .unwrap_or(1)
    };

    let extract_servers = |m: &M2Message| -> Option<String> {
        if let Some(arr) = m.get_u32_array(0x03) {
            let ips: Vec<String> = arr
                .iter()
                .filter(|&&v| v != 0)
                .map(|&v| le_u32_to_ipv4(v).to_string())
                .collect();
            return Some(ips.join(","));
        }
        if let Some(v) = m.get_u32(0x03) {
            if v == 0 {
                return Some(String::new());
            }
            return Some(le_u32_to_ipv4(v).to_string());
        }
        None
    };

    match cmd {
        STD_LIST | STD_GET => {
            let (rows, ifaces, vrfs) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("ip/dhcp-relay"),
                    g.backend().list_interfaces(),
                    g.backend().list_vrfs(),
                )
            };
            let live_counters = openros_daemons::dhcp_server::read_relay_counters_tsv(
                std::path::Path::new("/run/openros-dhcp-relay-counters.tsv"),
            );
            let objs: Vec<M2Message> = rows
                .iter()
                .map(|r| {
                    let mut o = M2Message::new();
                    let rid = r.get(".id").map(String::as_str).unwrap_or("");
                    let name = r.get("name").map(String::as_str).unwrap_or("relay1");
                    o.add_u32(STD_ID, stable_obj_id(rid));
                    o.add_string(0x02, name);
                    o.add_string(STD_NAME, name);
                    let iface_name = r.get("interface").map(String::as_str).unwrap_or("");
                    let iface_found = ifaces.iter().position(|i| i.name == iface_name);
                    if let Some(pos) = iface_found {
                        o.add_u32(0x01, crate::stable_iface_id(&ifaces[pos].name));
                    }
                    let vrf_name = r
                        .get("dhcp-server-vrf")
                        .map(String::as_str)
                        .unwrap_or("main");
                    o.add_u32(0x08, vrf_name_to_id(vrf_name, &vrfs));
                    let srv_ips: Vec<u32> = r
                        .get("dhcp-server")
                        .map(|s| {
                            s.split(',')
                                .filter_map(|p| p.trim().parse::<Ipv4Addr>().ok())
                                .filter(|ip| !ip.is_unspecified())
                                .map(ipv4_to_le_u32)
                                .collect()
                        })
                        .unwrap_or_default();
                    if !srv_ips.is_empty() {
                        o.add_u32_array(0x03, srv_ips.clone());
                    }
                    if let Some(d) = r.get("delay-threshold").and_then(|s| parse_delay_secs(s)) {
                        o.add_u32(0x05, d);
                    }
                    if let Some(la) = r
                        .get("local-address")
                        .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
                        .filter(|ip| !ip.is_unspecified())
                    {
                        o.add_u32(0x04, ipv4_to_le_u32(la));
                    }
                    o.add_bool(
                        0x09,
                        r.get("local-address-as-src-ip").map(String::as_str) == Some("yes"),
                    );
                    o.add_bool(
                        0x06,
                        r.get("add-relay-info").map(String::as_str) == Some("yes"),
                    );
                    if let Some(rid_s) = r.get("relay-info-remote-id").filter(|s| !s.is_empty()) {
                        o.add_string(0x07, rid_s);
                    }
                    let (reqs, reps) = live_counters.get(name).copied().unwrap_or((0, 0));
                    o.add_u32(0x65, reqs.min(u64::from(u32::MAX)) as u32);
                    o.add_u32(0x66, reps.min(u64::from(u32::MAX)) as u32);
                    o.add_bool(
                        STD_DISABLED,
                        r.get("disabled").map(String::as_str) == Some("yes"),
                    );
                    o.add_bool(
                        crate::m2::STD_INVALID,
                        iface_found.is_none() || srv_ips.is_empty(),
                    );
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
                return error_reply(msg, ERR_NO_ITEM, "DHCP relay not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let vrfs = g.backend().list_vrfs();
            let iface_id = msg.get_u32(0x01).unwrap_or(1);
            let Some(iface) = crate::find_iface_by_id(&ifaces, iface_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let servers = extract_servers(msg).unwrap_or_default();
            if servers.is_empty() {
                return error_reply(msg, ERR_FAILED, "DHCP Server IP address is required");
            }
            let existing = g.backend().list_generic("ip/dhcp-relay");
            let name = msg
                .get_text(0x02)
                .or_else(|| msg.get_text(STD_NAME))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("relay{}", existing.len() + 1));
            let mut row = std::collections::BTreeMap::new();
            row.insert("name".into(), name);
            row.insert("interface".into(), iface.name.clone());
            row.insert(
                "dhcp-server-vrf".into(),
                vrf_id_to_name(msg.get_u32(0x08).unwrap_or(1), &vrfs),
            );
            row.insert("dhcp-server".into(), servers);
            if let Some(d) = msg.get_u32(0x05).filter(|&v| v > 0) {
                row.insert("delay-threshold".into(), format!("{d}s"));
            }
            if let Some(la) = msg.get_u32(0x04).filter(|&v| v != 0) {
                row.insert("local-address".into(), le_u32_to_ipv4(la).to_string());
            }
            row.insert(
                "local-address-as-src-ip".into(),
                if msg.get_bool(0x09).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.insert(
                "add-relay-info".into(),
                if msg.get_bool(0x06).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            if let Some(rid_s) = msg.get_text(0x07).filter(|s| !s.is_empty()) {
                row.insert("relay-info-remote-id".into(), rid_s);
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
            match g.add_generic_entry("ip/dhcp-relay", row) {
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
            let vrfs = g.backend().list_vrfs();
            let rows = g.backend().list_generic("ip/dhcp-relay");
            for id in &ids {
                let Some(ex) = rows.iter().find(|r| {
                    r.get(".id")
                        .map(|s| stable_obj_id(s) == *id)
                        .unwrap_or(false)
                }) else {
                    continue;
                };
                let Some(rid) = ex.get(".id").cloned() else {
                    continue;
                };
                let mut patch = std::collections::BTreeMap::new();
                if let Some(n) = msg.get_text(0x02).or_else(|| msg.get_text(STD_NAME))
                    && !n.trim().is_empty()
                {
                    patch.insert("name".into(), n);
                }
                if let Some(if_id) = msg.get_u32(0x01)
                    && let Some(iface) = crate::find_iface_by_id(&ifaces, if_id)
                {
                    patch.insert("interface".into(), iface.name.clone());
                }
                if let Some(vrf_id) = msg.get_u32(0x08) {
                    patch.insert("dhcp-server-vrf".into(), vrf_id_to_name(vrf_id, &vrfs));
                }
                if let Some(srvs) = extract_servers(msg) {
                    patch.insert("dhcp-server".into(), srvs);
                }
                if let Some(d) = msg.get_u32(0x05) {
                    patch.insert(
                        "delay-threshold".into(),
                        if d == 0 {
                            String::new()
                        } else {
                            format!("{d}s")
                        },
                    );
                }
                if let Some(la) = msg.get_u32(0x04) {
                    patch.insert(
                        "local-address".into(),
                        if la == 0 {
                            String::new()
                        } else {
                            le_u32_to_ipv4(la).to_string()
                        },
                    );
                }
                if let Some(b) = msg.get_bool(0x09) {
                    patch.insert(
                        "local-address-as-src-ip".into(),
                        if b { "yes" } else { "no" }.into(),
                    );
                }
                if let Some(b) = msg.get_bool(0x06) {
                    patch.insert("add-relay-info".into(), if b { "yes" } else { "no" }.into());
                }
                if let Some(s) = msg.get_text(0x07) {
                    patch.insert("relay-info-remote-id".into(), s);
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    patch.insert("disabled".into(), if dis { "yes" } else { "no" }.into());
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    patch.insert("comment".into(), c);
                }
                if !patch.is_empty() {
                    let _ = g.set_generic_entry("ip/dhcp-relay", &rid, patch);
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
            let rows = g.backend().list_generic("ip/dhcp-relay");
            for id in ids {
                if let Some(rid) = rows
                    .iter()
                    .filter_map(|r| r.get(".id"))
                    .find(|rid| stable_obj_id(rid) == id)
                {
                    let _ = g.remove_generic_entry("ip/dhcp-relay", rid);
                }
            }
            base_reply(msg)
        }
        1 => {
            // Reset Counters
            if std::path::Path::new("/run").is_dir() {
                let _ = std::fs::write("/run/openros-dhcp-relay-reset", "1\n");
                let _ = std::fs::write("/run/openros-dhcp-relay-counters.tsv", "");
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported dhcp relay command"),
    }
}

/// MACsec MKA Profiles ([130, 6]) — built-in `default` profile + full CRUD (`interface/macsec/profile`).
pub(crate) fn handle_macsec_profiles<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TBL: &str = "interface/macsec/profile";
    match cmd {
        STD_LIST | STD_GET => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TBL);
            let mut objs = Vec::new();
            if !rows
                .iter()
                .any(|r| r.get("name").map(String::as_str) == Some("default"))
            {
                let mut def = M2Message::new();
                def.add_u32(STD_ID, 1);
                def.add_string(STD_NAME, "default");
                def.add_u32(0x02, 255); // Server Priority
                def.add_bool(crate::m2::STD_DEFAULT, true);
                objs.push(def);
            }
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 2) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("profile1");
                let prio = r
                    .get("server-priority")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(255)
                    .min(255);
                o.add_u32(STD_ID, if id <= 1 { id + 100 } else { id });
                o.add_string(STD_NAME, name);
                o.add_u32(0x02, prio);
                if name == "default" {
                    o.add_bool(crate::m2::STD_DEFAULT, true);
                }
                if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "MKA profile not found");
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let existing = g.backend().list_generic(TBL);
            let name = msg
                .get_text(STD_NAME)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("mka-profile{}", existing.len() + 1));
            let prio = msg.get_u32(0x02).unwrap_or(255).min(255);
            let mut row = std::collections::BTreeMap::new();
            row.insert("name".into(), name);
            row.insert("server-priority".into(), prio.to_string());
            if let Some(c) = msg.get_text(STD_COMMENT) {
                row.insert("comment".into(), c);
            }
            match g.add_generic_entry(TBL, row) {
                Ok(id) => {
                    let obj_id = stable_obj_id(&id);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, if obj_id <= 1 { obj_id + 100 } else { obj_id });
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(TBL);
            for id in &ids {
                if let Some(ex) = rows.iter().find(|r| {
                    let oid = r.get(".id").map(|s| stable_obj_id(s)).unwrap_or(0);
                    let mapped = if oid <= 1 { oid + 100 } else { oid };
                    mapped == *id
                }) && let Some(rid) = ex.get(".id").cloned()
                {
                    let mut patch = std::collections::BTreeMap::new();
                    if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.trim().is_empty()) {
                        patch.insert("name".into(), n);
                    }
                    if let Some(p) = msg.get_u32(0x02) {
                        patch.insert("server-priority".into(), p.min(255).to_string());
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        patch.insert("comment".into(), c);
                    }
                    if !patch.is_empty() {
                        let _ = g.set_generic_entry(TBL, &rid, patch);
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
            let rows = g.backend().list_generic(TBL);
            for id in ids {
                if let Some(ex) = rows.iter().find(|r| {
                    let oid = r.get(".id").map(|s| stable_obj_id(s)).unwrap_or(0);
                    let mapped = if oid <= 1 { oid + 100 } else { oid };
                    mapped == id
                }) && let Some(rid) = ex.get(".id").cloned()
                {
                    let _ = g.remove_generic_entry(TBL, &rid);
                }
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported MKA profile command"),
    }
}

// ---- DNS Settings ([14, 2] RouterOS 7 / [14, 1] legacy) & DNS Static ([14, 3]) ----

pub(crate) fn handle_dns_settings<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let dns = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().dns_settings()
            };
            let mut rep = base_reply(msg);
            // RouterOS 7.24.8 DNS Settings fields ([14, 2]):
            // Ma (0x0A) = Servers (array of addr M2 submsgs), b3 (0x03) = Allow Remote Requests, u16 (0x16) = VRF (1 = main)
            let mut server_msgs = Vec::new();
            let mut legacy_ips = Vec::new();
            for s in &dns.servers {
                if let Ok(ip4) = Ipv4Addr::from_str(s) {
                    let le = ipv4_to_le_u32(ip4);
                    legacy_ips.push(le);
                    let mut m = M2Message::new();
                    m.add_u32(0xFEFF1F, 1); // FAMILY = IPV4
                    m.add_u32(0xFEFF20, le);
                    server_msgs.push(m);
                } else if let Ok(ip6) = std::net::Ipv6Addr::from_str(s) {
                    let mut m = M2Message::new();
                    m.add_u32(0xFEFF1F, 2); // FAMILY = IPV6
                    m.add_ip6(0xFEFF21, ip6.octets());
                    server_msgs.push(m);
                }
            }
            if !server_msgs.is_empty() {
                rep.add_msg_array(0x0A, server_msgs);
            }
            if !legacy_ips.is_empty() {
                rep.add_u32_array(0x01, legacy_ips);
            }
            rep.add_bool(0x03, dns.allow_remote_requests);
            rep.add_bool(0x02, dns.allow_remote_requests); // legacy
            rep.add_u32(0x16, 1); // VRF = main (built-in id 1)
            rep.add_u32(0x09, 4096); // Max UDP Packet Size
            rep.add_u32(0x0C, 2000); // Query Server Timeout (2.000s)
            rep.add_u32(0x0D, 10000); // Query Total Timeout (10.000s)
            rep.add_u32(0x0E, 100); // Max Concurrent Queries
            rep.add_u32(0x0F, 20); // Max Concurrent TCP Sessions
            rep.add_u32(0x04, 2048); // Cache Size (KiB)
            rep.add_u32(0x06, 604_800); // Cache Max TTL (7d)
            rep.add_u32(0x05, 0); // Cache Used (KiB)
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut parts = vec!["/ip dns set".to_string()];
            // Parse RouterOS 7 Ma (0x0A) array of addr submsgs OR legacy U1 (0x01)
            let mut servers_out: Option<Vec<String>> = None;
            for (k, v) in &msg.fields {
                if *k == 0x0A
                    && let crate::m2::M2Value::MsgArray(arr) = v
                {
                    let mut list = Vec::new();
                    for sub in arr {
                        if let Some(ip_u32) = sub.get_u32(0xFEFF20) {
                            list.push(le_u32_to_ipv4(ip_u32).to_string());
                        } else if let Some(ip6) = sub.get_ip6(0xFEFF21) {
                            list.push(std::net::Ipv6Addr::from(ip6).to_string());
                        } else if let Some(host) = sub.get_text(0xFEFF26).filter(|s| !s.is_empty())
                        {
                            list.push(host);
                        }
                    }
                    servers_out = Some(list);
                }
            }
            if servers_out.is_none()
                && let Some(ips) = msg.get_u32_array(0x01)
            {
                servers_out = Some(ips.iter().map(|&v| le_u32_to_ipv4(v).to_string()).collect());
            }
            if let Some(list) = servers_out {
                parts.push(format!("servers={}", list.join(",")));
            }
            if let Some(allow) = msg.get_bool(0x03).or_else(|| msg.get_bool(0x02)) {
                parts.push(format!(
                    "allow-remote-requests={}",
                    if allow { "yes" } else { "no" }
                ));
            }
            if parts.len() > 1 {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_LIST => list_reply(msg, Vec::new()),
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_dns_static<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let recs = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_dns_static()
            };
            let mut objs = Vec::new();
            for r in &recs {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&r.id));
                o.add_string(0x01, &r.name);
                o.add_string(STD_NAME, &r.name);
                o.add_u32(0x17, if r.record_type == "AAAA" { 28 } else { 1 });
                if let Ok(ip) = Ipv4Addr::from_str(&r.address) {
                    o.add_u32(0x05, ipv4_to_le_u32(ip));
                }
                o.add_bool(STD_DISABLED, r.disabled);
                if !r.comment.is_empty() {
                    o.add_string(STD_COMMENT, &r.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(name) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) else {
                return error_reply(msg, ERR_FAILED, "Missing DNS name");
            };
            let Some(ip_u32) = msg.get_u32(0x05) else {
                return error_reply(msg, ERR_FAILED, "Missing DNS IPv4 address");
            };
            let ip = le_u32_to_ipv4(ip_u32);
            let mut cmd_str = format!(
                "/ip dns static add name=\"{}\" address={ip}",
                escape_q(&name)
            );
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                cmd_str.push_str(if dis { " disabled=yes" } else { " disabled=no" });
            }
            if let Some(c) = msg.get_text(STD_COMMENT)
                && !c.is_empty()
            {
                cmd_str.push_str(&format!(" comment=\"{}\"", escape_q(&c)));
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing DNS static id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let recs = guard.backend().list_dns_static();
            for &id in &ids {
                let Some(rec) = recs.iter().find(|r| stable_obj_id(&r.id) == id) else {
                    continue;
                };
                let mut parts = vec![format!("/ip dns static set {}", rec.id)];
                if let Some(n) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) {
                    parts.push(format!("name=\"{}\"", escape_q(&n)));
                }
                if let Some(ip_u32) = msg.get_u32(0x05) {
                    parts.push(format!("address={}", le_u32_to_ipv4(ip_u32)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if parts.len() > 1
                    && let Err(e) = guard.execute(&parts.join(" "), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing DNS static id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let recs = guard.backend().list_dns_static();
            let Some(rec) = recs.iter().find(|r| stable_obj_id(&r.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "DNS static entry not found");
            };
            if let Err(e) = guard.execute(
                &format!("/ip dns static remove {}", rec.id),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported DNS static command"),
    }
}

// ---- Scripts ([48, 101]) & Scheduler ([48, 3]) ----

pub(crate) fn handle_scripts<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("system/script")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let src = r.get("source").map(String::as_str).unwrap_or("");
                let runs: u32 = r.get("run-count").and_then(|v| v.parse().ok()).unwrap_or(0);
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, name);
                o.add_string(0x66, name);
                o.add_string(0x67, "admin");
                o.add_string(0x65, src);
                o.add_u32(0x6D, runs);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg
                .get_text(0x66)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "script1".into());
            let source = msg.get_text(0x65).unwrap_or_default();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!(
                    "/system script add name=\"{}\" source=\"{}\"",
                    escape_q(&name),
                    escape_q(&source)
                ),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing script id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/script");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Script not found");
            };
            let rid = row.get(".id").cloned().unwrap_or_default();
            let mut parts = vec![format!("/system script set {rid}")];
            if let Some(n) = msg.get_text(0x66) {
                parts.push(format!("name=\"{}\"", escape_q(&n)));
            }
            if let Some(s) = msg.get_text(0x65) {
                parts.push(format!("source=\"{}\"", escape_q(&s)));
            }
            if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing script id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/script");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Script not found");
            };
            let rid = row.get(".id").cloned().unwrap_or_default();
            if let Err(e) =
                guard.execute(&format!("/system script remove {rid}"), &session.username)
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        1 => {
            // Run Script button
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing script id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/script");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Script not found");
            };
            let name = row.get("name").cloned().unwrap_or_default();
            let mut vm = ScriptVm::new();
            let mut ctx = Vec::new();
            if let Err(e) = execute_cli_line(
                &mut vm,
                &mut guard,
                &mut ctx,
                &format!("/system script run \"{name}\""),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported script command"),
    }
}

pub(crate) fn handle_scheduler<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("system/scheduler")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let on_ev = r.get("on-event").map(String::as_str).unwrap_or("");
                let dis = r.get("disabled").map(String::as_str) == Some("yes");
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, name);
                o.add_string(0x66, name);
                o.add_string(0x67, "admin");
                o.add_string(0x12D, on_ev);
                o.add_bool(STD_DISABLED, dis);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg
                .get_text(STD_NAME)
                .or_else(|| msg.get_text(0x66))
                .unwrap_or_else(|| "schedule1".into());
            let mut parts = vec![format!("name=\"{}\"", escape_q(&name))];
            if let Some(ev) = msg.get_text(0x12D).filter(|s| !s.is_empty()) {
                parts.push(format!("on-event=\"{}\"", escape_q(&ev)));
            }
            if let Some(iv) = msg.get_u32(0x12E).filter(|&v| v > 0) {
                parts.push(format!("interval={iv}s"));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!("/system scheduler add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing scheduler id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/scheduler");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Schedule not found");
                };
                let mut parts = Vec::new();
                if let Some(name) = msg.get_text(STD_NAME).or_else(|| msg.get_text(0x66)) {
                    parts.push(format!("name=\"{}\"", escape_q(&name)));
                }
                if let Some(ev) = msg.get_text(0x12D) {
                    parts.push(format!("on-event=\"{}\"", escape_q(&ev)));
                }
                if let Some(iv) = msg.get_u32(0x12E) {
                    parts.push(format!("interval={iv}s"));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty()
                    && let Err(e) = guard.execute(
                        &format!("/system scheduler set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing scheduler id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("system/scheduler");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Schedule not found");
                };
                if let Err(e) = guard.execute(
                    &format!("/system scheduler remove {rid}"),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Log ([3, 4], [3, 3] topics, [3, 5] buffers) & Logging Actions ([3, 1]) / Rules ([3, 2]) ----

const ROUTEROS_LOG_TOPICS: &[(u32, &str)] = &[
    (1, "info"),
    (2, "warning"),
    (3, "error"),
    (4, "critical"),
    (5, "debug"),
    (7, "account"),
    (8, "firewall"),
    (9, "script"),
    (10, "system"),
    (11, "ppp"),
    (13, "pppoe"),
    (16, "dhcp"),
    (19, "ipsec"),
    (20, "snmp"),
    (24, "ospf"),
    (26, "bgp"),
    (33, "ssh"),
    (37, "route"),
    (38, "watchdog"),
    (49, "ntp"),
    (60, "bfd"),
    (61, "interface"),
    (62, "vrrp"),
    (65, "dns"),
    (73, "bridge"),
    (81, "wireguard"),
    (84, "netwatch"),
    (92, "disk"),
    (1000, "kernel"),
];

fn topic_name_to_id(name: &str) -> Option<u32> {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "winbox" || lower == "daemon" {
        return Some(10); // system
    }
    ROUTEROS_LOG_TOPICS
        .iter()
        .find(|(_, n)| *n == lower)
        .map(|(id, _)| *id)
}

pub(crate) fn handle_log<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    to: &[u32],
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    if cmd != STD_LIST && cmd != STD_GET {
        return vec![base_reply(msg)];
    }
    if to == [3, 3] {
        // RouterOS 7.24.8 Log Topics — strictly non-zero IDs matching OpenROS TOPICS
        let objs: Vec<M2Message> = ROUTEROS_LOG_TOPICS
            .iter()
            .map(|(id, name)| {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, *id);
                o.add_string(STD_NAME, *name);
                o.add_string(0x01, *name);
                o
            })
            .collect();
        if cmd == STD_GET {
            if let Some(want) = msg.get_u32(STD_ID)
                && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
            {
                let mut rep = base_reply(msg);
                rep.fields.extend(found.fields);
                return vec![rep];
            }
            return vec![base_reply(msg)];
        }
        return vec![list_reply(msg, objs)];
    }
    if to == [3, 5] {
        // Log Buffers — include BOTH STD_NAME (sfe0010) and 0x01 (s1) for filter dropdown compatibility
        let mut objs = Vec::new();
        let mut o = M2Message::new();
        o.add_u32(STD_ID, 1);
        o.add_string(STD_NAME, "memory");
        o.add_string(0x01, "memory");
        objs.push(o);
        if cmd == STD_GET {
            if let Some(want) = msg.get_u32(STD_ID)
                && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
            {
                let mut rep = base_reply(msg);
                rep.fields.extend(found.fields);
                return vec![rep];
            }
            return vec![base_reply(msg)];
        }
        return vec![list_reply(msg, objs)];
    }
    let (entries, tz_offset_secs) = {
        let guard = engine.lock().expect("engine mutex poisoned");
        let off = clock_offset_secs(&guard);
        let all = guard.log_entries_structured();
        let skip = all.len().saturating_sub(1000);
        (all.into_iter().skip(skip).collect::<Vec<_>>(), off)
    };
    let total = entries.len();
    let mut objs = Vec::with_capacity(total);
    for (idx, (id, epoch, topic_str, raw_msg)) in entries.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, (*id).max(1));
        // Log table [3, 4] has ordered=1 in WinBox 4; maintain valid STD_NEXT chain
        let next_id = if idx + 1 < total {
            entries[idx + 1].0.max(1)
        } else {
            u32::MAX
        };
        o.add_u32(STD_NEXT, next_id);
        let local_epoch =
            (i64::from(*epoch) + i64::from(tz_offset_secs)).clamp(0, i64::from(u32::MAX)) as u32;
        o.add_u32(0x01, local_epoch);
        o.add_string(0x02, "memory");
        let mut topic_ids: Vec<u32> = Vec::new();
        for tok in topic_str
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(tid) = topic_name_to_id(tok)
                && !topic_ids.contains(&tid)
            {
                topic_ids.push(tid);
            }
        }
        if topic_ids.is_empty() {
            topic_ids.push(10);
            topic_ids.push(1);
        }
        o.add_u32_array(0x04, topic_ids);
        let clean_msg: String = raw_msg
            .chars()
            .take(512)
            .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
            .collect();
        o.add_string(0x03, clean_msg);
        objs.push(o);
    }
    if cmd == STD_GET {
        if let Some(want) = msg.get_u32(STD_ID)
            && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
        {
            let mut rep = base_reply(msg);
            rep.fields.extend(found.fields);
            return vec![rep];
        }
        return vec![base_reply(msg)];
    }
    vec![list_reply(msg, objs)]
}

pub(crate) fn handle_logging_actions<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("system/logging/action")
            };
            let mut objs = Vec::new();
            // Built-in default 'memory' action (id=1)
            let mut def = M2Message::new();
            def.add_u32(STD_ID, 1);
            def.add_string(0x01, "memory");
            def.add_u32(0x02, 0); // memory
            def.add_u32(0x03, 1000);
            def.add_bool(0x04, false);
            def.add_bool(0xFE000D, true); // default preset
            objs.push(def);
            for r in &rows {
                if r.get("default").map(String::as_str) == Some("yes")
                    || r.get("name").map(String::as_str) == Some("memory")
                {
                    continue;
                }
                let mut o = M2Message::new();
                let rid = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .map(|v| if v == 1 { 2 } else { v })
                    .unwrap_or((objs.len() + 1) as u32);
                o.add_u32(STD_ID, rid);
                o.add_string(0x01, r.get("name").map(String::as_str).unwrap_or("remote"));
                let tcode = match r.get("target").map(String::as_str).unwrap_or("memory") {
                    "disk" => 1,
                    "echo" => 2,
                    "remote" => 3,
                    "email" => 4,
                    "script" => 5,
                    _ => 0,
                };
                o.add_u32(0x02, tcode);
                if let Some(ip_s) = r.get("remote")
                    && let Ok(ip) = std::net::Ipv4Addr::from_str(ip_s)
                {
                    o.add_u32(0x07, ipv4_to_le_u32(ip));
                }
                let port = r
                    .get("remote-port")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(514);
                o.add_u32(0x08, port);
                o.add_u32(0x21, 1); // VRF main
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(0x01).unwrap_or_else(|| "action1".into());
            let target = match msg.get_u32(0x02).unwrap_or(0) {
                1 => "disk",
                2 => "echo",
                3 => "remote",
                4 => "email",
                5 => "script",
                _ => "memory",
            };
            let mut parts = vec![format!("name=\"{name}\""), format!("target={target}")];
            if let Some(ip) = msg.get_u32(0x07) {
                parts.push(format!("remote={}", le_u32_to_ipv4(ip)));
            }
            if let Some(port) = msg.get_u32(0x08) {
                parts.push(format!("remote-port={port}"));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/system logging action add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .map(|v| if v == 1 { 2 } else { v })
                        .unwrap_or(2);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("system/logging/action");
            for &id in &ids {
                if id == 1 {
                    continue;
                }
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    let v = stable_obj_id(s);
                    let adj = if v == 1 { 2 } else { v };
                    (adj == id).then(|| s.clone())
                }) {
                    let _ = g.execute(
                        &format!("/system logging action remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_logging_rules<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let action_id_for =
        |name: &str, actions: &[std::collections::BTreeMap<String, String>]| -> u32 {
            if name.is_empty() || name == "memory" {
                return 1;
            }
            actions
                .iter()
                .find_map(|a| {
                    (a.get("name").map(String::as_str) == Some(name)).then(|| {
                        let v = a.get(".id").map(|s| stable_obj_id(s)).unwrap_or(2);
                        if v == 1 { 2 } else { v }
                    })
                })
                .unwrap_or(1)
        };
    let action_name_for =
        |id: u32, actions: &[std::collections::BTreeMap<String, String>]| -> String {
            if id <= 1 {
                return "memory".into();
            }
            actions
                .iter()
                .find_map(|a| {
                    let v = a.get(".id").map(|s| stable_obj_id(s)).unwrap_or(2);
                    let adj = if v == 1 { 2 } else { v };
                    (adj == id).then(|| a.get("name").cloned().unwrap_or_else(|| "memory".into()))
                })
                .unwrap_or_else(|| "memory".into())
        };
    match cmd {
        STD_LIST => {
            let (rows, actions) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("system/logging"),
                    g.backend().list_generic("system/logging/action"),
                )
            };
            let mut objs = Vec::new();
            // [N-13] Only emit built-in fallback presets when `system/logging` is empty;
            // otherwise reflect the actual configured rows (including disabled/removed defaults).
            if rows.is_empty() {
                for (idx, (tids, preset)) in [
                    (vec![1u32], true),
                    (vec![3u32], true),
                    (vec![2u32], true),
                    (vec![4u32], true),
                ]
                .into_iter()
                .enumerate()
                {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, (idx + 1) as u32);
                    o.add_u32_array(0x01, tids);
                    o.add_u32(0x04, 1); // memory
                    o.add_bool(0xFE000D, preset);
                    objs.push(o);
                }
            }
            for r in &rows {
                let mut o = M2Message::new();
                let rid = r
                    .get(".id")
                    .map(|s| stable_obj_id(s).saturating_add(10))
                    .unwrap_or((objs.len() + 10) as u32);
                o.add_u32(STD_ID, rid);
                let mut tids = Vec::new();
                if let Some(t) = r.get("topics") {
                    for tok in t.split(',').map(str::trim) {
                        if let Some(tid) = topic_name_to_id(tok) {
                            tids.push(tid);
                        }
                    }
                }
                if !tids.is_empty() {
                    o.add_u32_array(0x01, tids);
                }
                if let Some(pfx) = r.get("prefix").filter(|s| !s.is_empty()) {
                    o.add_string(0x03, pfx);
                }
                // [N-12] Map stored action name to matching WinBox logging action ID
                let act_name = r.get("action").map(String::as_str).unwrap_or("memory");
                o.add_u32(0x04, action_id_for(act_name, &actions));
                o.add_bool(
                    0xFE000D,
                    r.get("default").map(String::as_str) == Some("yes"),
                );
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let topics = msg
                .get_u32_array(0x01)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|id| {
                            if *id == 0 {
                                Some("all")
                            } else {
                                ROUTEROS_LOG_TOPICS
                                    .iter()
                                    .find(|(tid, _)| tid == id)
                                    .map(|(_, n)| *n)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "info".into());
            let mut g = engine.lock().expect("engine mutex poisoned");
            // [N-12] Honor selected logging action ID (0x04) instead of hardcoding `memory`
            let actions = g.backend().list_generic("system/logging/action");
            let act_name = msg
                .get_u32(0x04)
                .map(|aid| action_name_for(aid, &actions))
                .unwrap_or_else(|| "memory".into());
            let mut parts = vec![
                format!("topics={topics}"),
                format!("action=\"{}\"", escape_q(&act_name)),
            ];
            if let Some(pfx) = msg.get_text(0x03).filter(|s| !s.is_empty()) {
                parts.push(format!("prefix=\"{}\"", pfx.replace('"', "\\\"")));
            }
            match g.execute(
                &format!("/system logging add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s).saturating_add(10))
                        .unwrap_or(11);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("system/logging");
            let actions = g.backend().list_generic("system/logging/action");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s).saturating_add(10) == id || stable_obj_id(s) == id)
                        .then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Logging rule not found");
                };
                let mut parts = Vec::new();
                if let Some(arr) = msg.get_u32_array(0x01) {
                    let topics = arr
                        .iter()
                        .filter_map(|tid| {
                            if *tid == 0 {
                                Some("all")
                            } else {
                                ROUTEROS_LOG_TOPICS
                                    .iter()
                                    .find(|(k, _)| k == tid)
                                    .map(|(_, n)| *n)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(",");
                    if !topics.is_empty() {
                        parts.push(format!("topics={topics}"));
                    }
                }
                if let Some(aid) = msg.get_u32(0x04) {
                    let act_name = action_name_for(aid, &actions);
                    parts.push(format!("action=\"{}\"", escape_q(&act_name)));
                }
                if let Some(pfx) = msg.get_text(0x03) {
                    parts.push(format!("prefix=\"{}\"", escape_q(&pfx)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/system logging set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("system/logging");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s).saturating_add(10) == id || stable_obj_id(s) == id)
                        .then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Logging rule not found");
                };
                if let Err(e) =
                    g.execute(&format!("/system logging remove {rid}"), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- DNS Cache ([14, 1]), Adlist ([14, 5]), Forwarders ([14, 6]) ----

pub(crate) fn handle_dns_cache<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let mut g = engine.lock().expect("engine mutex poisoned");
                g.execute("/ip dns cache print", &session.username)
                    .map(|o| o.rows)
                    .unwrap_or_default()
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, (idx + 1) as u32);
                o.add_string(0x01, r.get("name").map(String::as_str).unwrap_or(""));
                let rtype = r.get("type").map(String::as_str).unwrap_or("A");
                let tcode: u32 = match rtype {
                    "A" => 1,
                    "NS" => 2,
                    "CNAME" => 5,
                    "SOA" => 6,
                    "PTR" => 12,
                    "MX" => 15,
                    "TXT" => 16,
                    "AAAA" => 28,
                    "SRV" => 33,
                    _ => 1,
                };
                o.add_u32(0x02, tcode);
                let data = r.get("data").map(String::as_str).unwrap_or("");
                if tcode == 1
                    && let Ok(v4) = std::net::Ipv4Addr::from_str(data)
                {
                    o.add_u32(0x05, ipv4_to_le_u32(v4));
                } else if tcode == 28
                    && let Ok(v6) = std::net::Ipv6Addr::from_str(data)
                {
                    o.add_ip6(0x13, v6.octets());
                } else if !data.is_empty() {
                    o.add_string(0x06, data);
                }
                let ttl = r
                    .get("ttl")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(60);
                o.add_u32(0x04, ttl);
                o.add_bool(0x03, r.get("static").map(String::as_str) == Some("yes"));
                o.add_bool(0x14, r.get("negative").map(String::as_str) == Some("yes"));
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        1 => {
            // Flush Cache
            let mut g = engine.lock().expect("engine mutex poisoned");
            let _ = g.execute("/ip dns cache flush", &session.username);
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_dns_adlist<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = {
                let mut g = engine.lock().expect("engine mutex poisoned");
                g.execute("/ip dns adlist print", &session.username)
                    .map(|o| o.rows)
                    .unwrap_or_default()
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                o.add_u32(STD_ID, id);
                if let Some(f) = r.get("file").filter(|s| !s.is_empty()) {
                    o.add_string(0x01, f);
                }
                if let Some(u) = r.get("url").filter(|s| !s.is_empty()) {
                    o.add_string(0x02, u);
                }
                o.add_bool(0x06, r.get("ssl-verify").map(String::as_str) != Some("no"));
                let mc = r
                    .get("match-count")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let nc = r
                    .get("name-count")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                o.add_u32(0x04, mc);
                o.add_u32(0x05, nc);
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    for (k, v) in found.fields {
                        rep.fields.push((k, v));
                    }
                    return rep;
                }
                return base_reply(msg);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut parts = Vec::new();
            if let Some(f) = msg.get_text(0x01).filter(|s| !s.is_empty()) {
                parts.push(format!("file=\"{}\"", f.replace('"', "\\\"")));
            }
            if let Some(u) = msg.get_text(0x02).filter(|s| !s.is_empty()) {
                parts.push(format!("url=\"{}\"", u.replace('"', "\\\"")));
            }
            if parts.is_empty() {
                return error_reply(msg, ERR_FAILED, "Specify adlist url or file");
            }
            if let Some(sv) = msg.get_bool(0x06) {
                parts.push(format!("ssl-verify={}", if sv { "yes" } else { "no" }));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/ip dns adlist add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let _ = g.execute("/ip dns adlist reload", &session.username);
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dns/adlist");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    continue;
                };
                let mut parts = Vec::new();
                if let Some(f) = msg.get_text(0x01) {
                    parts.push(format!("file=\"{}\"", f.replace('"', "\\\"")));
                }
                if let Some(u) = msg.get_text(0x02) {
                    parts.push(format!("url=\"{}\"", u.replace('"', "\\\"")));
                }
                if let Some(sv) = msg.get_bool(0x06) {
                    parts.push(format!("ssl-verify={}", if sv { "yes" } else { "no" }));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty() {
                    let _ = g.execute(
                        &format!("/ip dns adlist set {rid} {}", parts.join(" ")),
                        &session.username,
                    );
                }
            }
            let _ = g.execute("/ip dns adlist reload", &session.username);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dns/adlist");
            for &id in &ids {
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(&format!("/ip dns adlist remove {rid}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        1 => base_reply(msg), // Pause
        2 => {
            // Reload
            let mut g = engine.lock().expect("engine mutex poisoned");
            let _ = g.execute("/ip dns adlist reload", &session.username);
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_dns_forwarders<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("ip/dns/forwarders")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, r.get("name").map(String::as_str).unwrap_or("fwd"));
                if let Some(srvs) = r.get("dns-servers").filter(|s| !s.is_empty()) {
                    let arr: Vec<M2Message> = srvs
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| {
                            let mut sub = M2Message::new();
                            if let Ok(ip) = std::net::Ipv4Addr::from_str(s) {
                                sub.add_u32(0xFEFF1F, 1);
                                sub.add_u32(0xFEFF20, ipv4_to_le_u32(ip));
                            } else {
                                sub.add_u32(0xFEFF1F, 0);
                                sub.add_string(0xFEFF26, s);
                            }
                            sub
                        })
                        .collect();
                    o.add_msg_array(0x03, arr);
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "fwd1".into());
            let mut srvs = Vec::new();
            for (k, v) in &msg.fields {
                if *k == 0x03
                    && let crate::m2::M2Value::MsgArray(arr) = v
                {
                    for item in arr {
                        if let Some(u) = item.get_u32(0xFEFF20) {
                            srvs.push(le_u32_to_ipv4(u).to_string());
                        } else if let Some(s) = item.get_text(0xFEFF26) {
                            srvs.push(s);
                        }
                    }
                }
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!(
                    "/ip dns forwarders add name=\"{name}\" dns-servers=\"{}\"",
                    srvs.join(",")
                ),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dns/forwarders");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "DNS forwarder not found");
                };
                let mut parts = Vec::new();
                if let Some(name) = msg.get_text(STD_NAME) {
                    parts.push(format!("name=\"{}\"", escape_q(&name)));
                }
                let mut srvs = Vec::new();
                for (k, v) in &msg.fields {
                    if *k == 0x03
                        && let crate::m2::M2Value::MsgArray(arr) = v
                    {
                        for item in arr {
                            if let Some(u) = item.get_u32(0xFEFF20) {
                                srvs.push(le_u32_to_ipv4(u).to_string());
                            } else if let Some(s) = item.get_text(0xFEFF26) {
                                srvs.push(s);
                            }
                        }
                    }
                }
                if !srvs.is_empty() {
                    parts.push(format!("dns-servers=\"{}\"", srvs.join(",")));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/ip dns forwarders set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ip/dns/forwarders");
            for &id in &ids {
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(
                        &format!("/ip dns forwarders remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Files ([72] and [72, 5]) ----

pub(crate) fn handle_files<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    to: &[u32],
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                guard
                    .execute("/file print", &session.username)
                    .map(|o| o.rows)
                    .unwrap_or_default()
            };
            let mut objs = Vec::new();
            for r in &rows {
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let ftype = r.get("type").map(String::as_str).unwrap_or("file");
                let size: u64 = r.get("size").and_then(|s| s.parse().ok()).unwrap_or(0);
                let mtime: u32 = r.get("mtime").and_then(|s| s.parse().ok()).unwrap_or(0);
                let type_code: u32 = match ftype {
                    "directory" => 5,
                    "backup" => 2,
                    _ => 0,
                };
                let family_code: u32 = if ftype == "script"
                    || name.ends_with(".crt")
                    || name.ends_with(".pem")
                    || name.ends_with(".key")
                {
                    1
                } else {
                    0
                };
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(name));
                if to == [72, 5] {
                    let mut fid = M2Message::new();
                    fid.add_string(STD_NAME, name);
                    o.add_msg(0x00FE_0026, fid);
                } else {
                    o.add_u32(0x05, u32::MAX); // top-level container
                }
                o.add_string(0x01, name); // File Name
                o.add_string(STD_NAME, name);
                o.add_string(0x06, name); // basename
                o.add_string(0x07, ftype); // Type string
                o.add_u32(0x03, type_code); // numeric type
                o.add_u32(0x0F, family_code); // family
                o.add_u64(0x0E, size); // Size (bigbytes)
                if mtime > 0 {
                    o.add_u32(0x04, mtime); // Last Modified
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            let mut targets: Vec<String> = Vec::new();
            if let Some(m) = msg.get_msg(0x00FE_0026)
                && let Some(n) = m.get_text(STD_NAME).or_else(|| m.get_text(0x01))
            {
                targets.push(n);
            }
            if let Some(arr) = msg.get_msg_array(0x00FE_0026) {
                for m in arr {
                    if let Some(n) = m.get_text(STD_NAME).or_else(|| m.get_text(0x01)) {
                        targets.push(n);
                    }
                }
            }
            if let Some(n) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) {
                targets.push(n);
            }
            let target_ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            if targets.is_empty()
                && !target_ids.is_empty()
                && let Ok(out) = guard.execute("/file print", &session.username)
            {
                for r in &out.rows {
                    if let Some(name) = r.get("name")
                        && target_ids.contains(&stable_obj_id(name))
                    {
                        targets.push(name.clone());
                    }
                }
            }
            for name in targets {
                if let Err(e) = guard.execute(
                    &format!("/file remove \"{}\"", escape_q(&name)),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_GET | STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

// ---- WireGuard Peers ([20, 110]) ----

fn encode_wg_addr(raw: &str) -> Option<M2Message> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (addr_part, pfx_opt) = match trimmed.split_once('/') {
        Some((a, p)) => (a.trim(), p.trim().parse::<u32>().ok()),
        None => (trimmed, None),
    };
    let mut sub = M2Message::new();
    if let Ok(v4) = addr_part.parse::<Ipv4Addr>() {
        sub.add_u32(0xFEFF1F, 1);
        sub.add_u32(0xFEFF20, ipv4_to_le_u32(v4));
        if let Some(pfx) = pfx_opt {
            sub.add_u32(0xFEFF25, pfx.min(32));
        }
        return Some(sub);
    }
    if let Ok(v6) = addr_part.parse::<std::net::Ipv6Addr>() {
        sub.add_u32(0xFEFF1F, 2);
        sub.add_ip6(0xFEFF21, v6.octets());
        if let Some(pfx) = pfx_opt {
            sub.add_u32(0xFEFF25, pfx.min(128));
        }
        return Some(sub);
    }
    sub.add_string(0xFEFF26, addr_part);
    Some(sub)
}

fn decode_wg_addr(sub: &M2Message) -> Option<String> {
    // WinBox 4 standard `addr` submessage (0xFEFF1F/0xFEFF20/0xFEFF21/0xFEFF25/0xFEFF26)
    if let Some(host) = sub.get_text(0xFEFF26)
        && !host.trim().is_empty()
    {
        return Some(host.trim().to_string());
    }
    let fam = sub.get_u32(0xFEFF1F);
    if (fam == Some(2) || (fam.is_none() && sub.get_ip6(0xFEFF21).is_some()))
        && let Some(raw6) = sub.get_ip6(0xFEFF21)
    {
        let ip = std::net::Ipv6Addr::from(raw6);
        return Some(match sub.get_u32(0xFEFF25) {
            Some(pfx) => format!("{ip}/{}", pfx.min(128)),
            None => ip.to_string(),
        });
    }
    if let Some(ip_u32) = sub.get_u32(0xFEFF20) {
        let ip = le_u32_to_ipv4(ip_u32);
        return Some(match sub.get_u32(0xFEFF25) {
            Some(pfx) => format!("{ip}/{}", pfx.min(32)),
            None => ip.to_string(),
        });
    }
    // Legacy fallback (u1/u2)
    if let Some(ip_u32) = sub.get_u32(0x01) {
        let mask = sub.get_u32(0x02).unwrap_or(0xFFFF_FFFF);
        let pfx = u32::from(le_u32_to_ipv4(mask)).leading_ones();
        return Some(format!("{}/{pfx}", le_u32_to_ipv4(ip_u32)));
    }
    None
}

fn encode_wg_addr_list(csv: &str) -> Vec<M2Message> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(encode_wg_addr)
        .collect()
}

fn decode_wg_addr_list(msg: &M2Message, field_id: u32) -> Option<String> {
    let target = field_id & 0x00FF_FFFF;
    let mut found = false;
    let mut parts = Vec::new();
    for (k, v) in &msg.fields {
        if *k == target
            && let crate::m2::M2Value::MsgArray(arr) = v
        {
            found = true;
            for sub in arr {
                if let Some(s) = decode_wg_addr(sub) {
                    parts.push(s);
                }
            }
        }
    }
    if found { Some(parts.join(",")) } else { None }
}

#[allow(clippy::type_complexity)]
fn read_live_wg_peer_stats()
-> std::collections::BTreeMap<(String, String), (String, u32, u64, u64, u32)> {
    let mut map = std::collections::BTreeMap::new();
    let wg = if std::path::Path::new("/usr/bin/wg").exists() {
        "/usr/bin/wg"
    } else if std::path::Path::new("/bin/wg").exists() {
        "/bin/wg"
    } else {
        "wg"
    };
    let Ok(out) = std::process::Command::new(wg)
        .args(["show", "all", "dump"])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        // Peer dump row has 9 columns: iface, pubkey, psk, endpoint, allowed-ips, latest-hs, rx, tx, keepalive
        if cols.len() >= 8 {
            let iface = cols[0].to_string();
            let pubk = cols[1].to_string();
            let (ep_host, ep_port) = if cols[3] == "(none)" || cols[3].is_empty() {
                (String::new(), 0u32)
            } else if let Some(rest) = cols[3].strip_prefix('[') {
                rest.split_once("]:")
                    .map(|(h, p)| (h.to_string(), p.parse::<u32>().unwrap_or(0)))
                    .unwrap_or((cols[3].to_string(), 0))
            } else if let Some((h, p)) = cols[3].rsplit_once(':') {
                (h.to_string(), p.parse::<u32>().unwrap_or(0))
            } else {
                (cols[3].to_string(), 0)
            };
            let hs_ts = cols[5].parse::<u64>().unwrap_or(0);
            let hs_age = if hs_ts == 0 {
                0u32
            } else {
                now_s.saturating_sub(hs_ts).min(u32::MAX as u64) as u32
            };
            let rx = cols[6].parse::<u64>().unwrap_or(0);
            let tx = cols[7].parse::<u64>().unwrap_or(0);
            map.insert((iface, pubk), (ep_host, ep_port, rx, tx, hs_age));
        }
    }
    map
}

fn render_wg_client_config(
    peer: &std::collections::BTreeMap<String, String>,
    wg_ifaces: &[std::collections::BTreeMap<String, String>],
) -> Option<String> {
    let priv_k = peer.get("private-key").filter(|s| !s.is_empty())?;
    let iface_name = peer.get("interface").map(String::as_str).unwrap_or("");
    let wg_iface = wg_ifaces
        .iter()
        .find(|w| w.get("name").map(String::as_str) == Some(iface_name));
    let server_pub = wg_iface
        .and_then(|w| w.get("public-key"))
        .map(String::as_str)
        .unwrap_or("");
    let server_port = wg_iface
        .and_then(|w| w.get("listen-port"))
        .map(String::as_str)
        .unwrap_or("13231");

    let mut lines = vec![
        "[Interface]".to_string(),
        format!(
            "ListenPort = {}",
            peer.get("client-listen-port")
                .filter(|s| !s.is_empty() && *s != "0")
                .map(String::as_str)
                .unwrap_or("51820")
        ),
        format!("PrivateKey = {priv_k}"),
    ];
    if let Some(ca) = peer.get("client-address").filter(|s| !s.is_empty()) {
        lines.push(format!("Address = {ca}"));
    }
    if let Some(dns) = peer.get("client-dns").filter(|s| !s.is_empty()) {
        lines.push(format!("DNS = {dns}"));
    }
    lines.push(String::new());
    lines.push("[Peer]".to_string());
    lines.push(format!("PublicKey = {server_pub}"));
    let client_allowed = peer
        .get("client-allowed-address")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or("0.0.0.0/0, ::/0");
    lines.push(format!(
        "AllowedIPs = {}",
        client_allowed.replace(',', ", ")
    ));
    if let Some(ep) = peer.get("client-endpoint").filter(|s| !s.is_empty()) {
        let host = if ep.contains(':') && !ep.starts_with('[') {
            format!("[{ep}]")
        } else {
            ep.clone()
        };
        lines.push(format!("Endpoint = {host}:{server_port}"));
    }
    if let Some(psk) = peer.get("preshared-key").filter(|s| !s.is_empty()) {
        lines.push(format!("PresharedKey = {psk}"));
    }
    if let Some(ka) = peer
        .get("client-keepalive")
        .map(|s| s.trim_end_matches('s'))
        .filter(|s| !s.is_empty() && *s != "0")
    {
        lines.push(format!("PersistentKeepalive = {ka}"));
    }
    Some(format!("{}\n", lines.join("\n")))
}

#[allow(clippy::type_complexity)]
fn encode_wg_peer_obj(
    r: &std::collections::BTreeMap<String, String>,
    idx: usize,
    ifaces: &[openros_sys::InterfaceRecord],
    wg_ifaces: &[std::collections::BTreeMap<String, String>],
    live: &std::collections::BTreeMap<(String, String), (String, u32, u64, u64, u32)>,
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    if let Some(name) = r.get("name")
        && !name.is_empty()
    {
        o.add_string(STD_NAME, name);
    }
    let iface_name = r.get("interface").map(String::as_str).unwrap_or("");
    if let Some(pos) = ifaces.iter().position(|i| i.name == iface_name) {
        o.add_u32(0x3EF, crate::stable_iface_id(&ifaces[pos].name));
    }
    let pubk = r.get("public-key").map(String::as_str).unwrap_or("");
    if !pubk.is_empty() {
        o.add_string(0x3ED, pubk);
    }
    if let Some(privk) = r.get("private-key").filter(|s| !s.is_empty()) {
        o.add_string(0x400, privk);
    }
    if let Some(ep) = r.get("endpoint-address").filter(|s| !s.is_empty())
        && let Some(sub) = encode_wg_addr(ep)
    {
        o.add_msg(0x3EE, sub);
    }
    if let Some(ep_port) = r
        .get("endpoint-port")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&p| p > 0)
    {
        o.add_u32(0x3F6, ep_port);
    }
    if let Some(allowed) = r.get("allowed-address") {
        let cidrs = encode_wg_addr_list(allowed);
        if !cidrs.is_empty() {
            o.add_msg_array(0x3F0, cidrs);
        }
    }
    if let Some(psk) = r.get("preshared-key").filter(|s| !s.is_empty()) {
        o.add_string(0x3F1, psk);
    }
    if let Some(ka) = r
        .get("persistent-keepalive")
        .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
        .filter(|&k| k > 0)
    {
        o.add_u32(0x3F2, ka);
    }
    if r.get("responder").map(String::as_str) == Some("yes") {
        o.add_bool(0x406, true);
    }

    // Live kernel stats from `wg show all dump`
    let (cur_ep, cur_port, rx, tx, hs_age) = live
        .get(&(iface_name.to_string(), pubk.to_string()))
        .cloned()
        .unwrap_or_else(|| (String::new(), 0, 0, 0, 0));
    if !cur_ep.is_empty()
        && let Some(sub) = encode_wg_addr(&cur_ep)
    {
        o.add_msg(0x3F7, sub);
    }
    o.add_u32(0x3F8, cur_port);
    o.add_u64(0x3F3, rx);
    o.add_u64(0x3F4, tx);
    o.add_u32(0x3F5, hs_age);

    // Client config generator fields
    if let Some(ca) = r.get("client-address").filter(|s| !s.is_empty()) {
        let arr = encode_wg_addr_list(ca);
        if !arr.is_empty() {
            o.add_msg_array(0x3FB, arr);
        }
    }
    if let Some(cdns) = r.get("client-dns").filter(|s| !s.is_empty()) {
        let arr = encode_wg_addr_list(cdns);
        if !arr.is_empty() {
            o.add_msg_array(0x3FC, arr);
        }
    }
    if let Some(cep) = r.get("client-endpoint").filter(|s| !s.is_empty())
        && let Some(sub) = encode_wg_addr(cep)
    {
        o.add_msg(0x3FD, sub);
    }
    if let Some(cka) = r
        .get("client-keepalive")
        .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
        .filter(|&k| k > 0)
    {
        o.add_u32(0x404, cka);
    }
    if let Some(clp) = r
        .get("client-listen-port")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&p| p > 0)
    {
        o.add_u32(0x405, clp);
    }
    if let Some(cal) = r.get("client-allowed-address").filter(|s| !s.is_empty()) {
        let arr = encode_wg_addr_list(cal);
        if !arr.is_empty() {
            o.add_msg_array(0x408, arr);
        }
    }
    if let Some(cfg) = render_wg_client_config(r, wg_ifaces) {
        o.add_string(0x403, cfg);
    }

    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    if let Some(c) = r.get("comment")
        && !c.is_empty()
    {
        o.add_string(STD_COMMENT, c);
    }
    o
}

fn collect_wg_peer_cli_args(
    msg: &M2Message,
    ifaces: &[openros_sys::InterfaceRecord],
    is_set: bool,
) -> Vec<String> {
    let mut parts = Vec::new();
    let cleared: Vec<u32> = msg
        .get_u32_array(0x00FF_0014)
        .map(|a| a.iter().map(|v| v & 0x00FF_FFFF).collect())
        .unwrap_or_default();

    if let Some(name) = msg.get_text(STD_NAME) {
        parts.push(format!("name=\"{}\"", escape_q(&name)));
    } else if is_set && cleared.contains(&(STD_NAME & 0x00FF_FFFF)) {
        parts.push("name=\"\"".to_string());
    }
    if let Some(iface_id) = msg.get_u32(0x3EF)
        && let Some(iface) = crate::find_iface_by_id(ifaces, iface_id)
    {
        parts.push(format!("interface={}", iface.name));
    }
    if let Some(pubkey) = msg.get_text(0x3ED)
        && !pubkey.trim().is_empty()
    {
        parts.push(format!("public-key=\"{}\"", escape_q(pubkey.trim())));
    }
    if let Some(privk) = msg.get_text(0x400) {
        parts.push(format!("private-key=\"{}\"", escape_q(privk.trim())));
    } else if let Some(mode) = msg.get_u32(0x401) {
        if mode == 1 {
            parts.push("private-key=auto".to_string());
        } else if mode == 0 && is_set {
            parts.push("private-key=\"\"".to_string());
        }
    } else if is_set && (cleared.contains(&0x400) || cleared.contains(&0x401)) {
        parts.push("private-key=\"\"".to_string());
    }
    if let Some(ep_msg) = msg.get_msg(0x3EE)
        && let Some(ep) = decode_wg_addr(ep_msg)
    {
        parts.push(format!("endpoint-address=\"{}\"", escape_q(&ep)));
    } else if is_set && cleared.contains(&0x3EE) {
        parts.push("endpoint-address=\"\"".to_string());
    }
    if let Some(port) = msg.get_u32(0x3F6)
        && (is_set || port > 0)
    {
        parts.push(format!("endpoint-port={port}"));
    } else if is_set && cleared.contains(&0x3F6) {
        parts.push("endpoint-port=0".to_string());
    }
    if let Some(allowed) = decode_wg_addr_list(msg, 0x3F0) {
        parts.push(format!("allowed-address=\"{}\"", escape_q(&allowed)));
    } else if is_set && cleared.contains(&0x3F0) {
        parts.push("allowed-address=\"\"".to_string());
    }
    if let Some(psk) = msg.get_text(0x3F1) {
        parts.push(format!("preshared-key=\"{}\"", escape_q(psk.trim())));
    } else if let Some(mode) = msg.get_u32(0x402) {
        if mode == 1 {
            parts.push("preshared-key=auto".to_string());
        } else if mode == 0 && is_set {
            parts.push("preshared-key=\"\"".to_string());
        }
    } else if is_set && (cleared.contains(&0x3F1) || cleared.contains(&0x402)) {
        parts.push("preshared-key=\"\"".to_string());
    }
    if let Some(ka) = msg.get_u32(0x3F2)
        && (is_set || ka > 0)
    {
        parts.push(format!("persistent-keepalive={ka}s"));
    } else if is_set && cleared.contains(&0x3F2) {
        parts.push("persistent-keepalive=0s".to_string());
    }
    if let Some(resp) = msg.get_bool(0x406)
        && (is_set || resp)
    {
        parts.push(format!("responder={}", if resp { "yes" } else { "no" }));
    }
    if let Some(ca) = decode_wg_addr_list(msg, 0x3FB) {
        parts.push(format!("client-address=\"{}\"", escape_q(&ca)));
    } else if is_set && cleared.contains(&0x3FB) {
        parts.push("client-address=\"\"".to_string());
    }
    if let Some(cdns) = decode_wg_addr_list(msg, 0x3FC) {
        parts.push(format!("client-dns=\"{}\"", escape_q(&cdns)));
    } else if is_set && cleared.contains(&0x3FC) {
        parts.push("client-dns=\"\"".to_string());
    }
    if let Some(cep_msg) = msg.get_msg(0x3FD)
        && let Some(cep) = decode_wg_addr(cep_msg)
    {
        parts.push(format!("client-endpoint=\"{}\"", escape_q(&cep)));
    } else if is_set && cleared.contains(&0x3FD) {
        parts.push("client-endpoint=\"\"".to_string());
    }
    if let Some(cka) = msg.get_u32(0x404)
        && (is_set || cka > 0)
    {
        parts.push(format!("client-keepalive={cka}s"));
    } else if is_set && cleared.contains(&0x404) {
        parts.push("client-keepalive=0s".to_string());
    }
    if let Some(clp) = msg.get_u32(0x405)
        && (is_set || clp > 0)
    {
        parts.push(format!("client-listen-port={clp}"));
    } else if is_set && cleared.contains(&0x405) {
        parts.push("client-listen-port=0".to_string());
    }
    if let Some(cal) = decode_wg_addr_list(msg, 0x408) {
        parts.push(format!("client-allowed-address=\"{}\"", escape_q(&cal)));
    } else if is_set && cleared.contains(&0x408) {
        parts.push("client-allowed-address=\"\"".to_string());
    }
    if let Some(dis) = msg.get_bool(STD_DISABLED) {
        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
    }
    if let Some(c) = msg.get_text(STD_COMMENT) {
        parts.push(format!("comment=\"{}\"", escape_q(&c)));
    } else if is_set && cleared.contains(&(STD_COMMENT & 0x00FF_FFFF)) {
        parts.push("comment=\"\"".to_string());
    }
    parts
}

pub(crate) fn handle_wireguard_peers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (ifaces, wg_ifaces, rows) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_interfaces(),
                    b.list_generic("interface/wireguard"),
                    b.list_generic("interface/wireguard/peers"),
                )
            };
            let live = read_live_wg_peer_stats();
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(idx, r)| encode_wg_peer_obj(r, idx, &ifaces, &wg_ifaces, &live))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let (ifaces, wg_ifaces, rows) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_interfaces(),
                    b.list_generic("interface/wireguard"),
                    b.list_generic("interface/wireguard/peers"),
                )
            };
            let Some((idx, row)) = rows.iter().enumerate().find(|(idx, r)| {
                r.get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32)
                    == id
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Peer not found");
            };
            let live = read_live_wg_peer_stats();
            let obj = encode_wg_peer_obj(row, idx, &ifaces, &wg_ifaces, &live);
            let mut rep = base_reply(msg);
            rep.fields.extend(obj.fields);
            rep
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let mut parts = collect_wg_peer_cli_args(msg, &ifaces, false);
            if !parts.iter().any(|p| p.starts_with("interface=")) {
                let default_wg = ifaces
                    .iter()
                    .find(|i| i.kind == "wireguard")
                    .or_else(|| ifaces.first())
                    .map(|i| i.name.clone())
                    .unwrap_or_else(|| "wg1".into());
                parts.insert(0, format!("interface={default_wg}"));
            }
            let cmd_str = format!("/interface wireguard peers add {}", parts.join(" "));
            match guard.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing peer id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let rows = guard.backend().list_generic("interface/wireguard/peers");
            let parts = collect_wg_peer_cli_args(msg, &ifaces, true);
            if parts.is_empty() {
                return base_reply(msg);
            }
            for &id in &ids {
                let Some(row) = rows.iter().enumerate().find_map(|(idx, r)| {
                    let rid = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((idx + 1) as u32);
                    (rid == id).then_some(r)
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Peer not found");
                };
                let raw_id = row.get(".id").cloned().unwrap_or_default();
                let cmd_str = format!(
                    "/interface wireguard peers set {raw_id} {}",
                    parts.join(" ")
                );
                if let Err(e) = guard.execute(&cmd_str, &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing peer id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("interface/wireguard/peers");
            for &id in &ids {
                let Some(row) = rows.iter().enumerate().find_map(|(idx, r)| {
                    let rid = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((idx + 1) as u32);
                    (rid == id).then_some(r)
                }) else {
                    continue;
                };
                let raw_id = row.get(".id").cloned().unwrap_or_default();
                if let Err(e) = guard.execute(
                    &format!("/interface wireguard peers remove {raw_id}"),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Simple Queues ([20, 9]), Queue Types ([20, 10]), & Queue Tree ([20, 12]) ----

const DEFAULT_SMALL_QT_ID: u32 = 0xFFFF_FFFE;
const QUEUE_TREE_GLOBAL_PARENT: u32 = 16_777_204; // 0x00FF_FFF4

fn decode_ipv4_net_mask(mask_raw: u32) -> u32 {
    if mask_raw == 0 {
        0
    } else if mask_raw <= 32 {
        mask_raw
    } else {
        u32::from(le_u32_to_ipv4(mask_raw)).leading_ones()
    }
}

fn queue_type_kind_to_code(k: &str) -> u32 {
    match k.trim().to_ascii_lowercase().as_str() {
        "bfifo" => 1,
        "pfifo" => 2,
        "red" => 3,
        "sfq" => 4,
        "pcq" => 5,
        "mq-pfifo" | "mq pfifo" => 6,
        "none" => 7,
        "codel" => 8,
        "fq-codel" | "fq codel" | "fq_codel" => 9,
        "cake" => 10,
        _ => 2,
    }
}

fn code_to_queue_type_kind(c: u32) -> &'static str {
    match c {
        1 => "bfifo",
        2 => "pfifo",
        3 => "red",
        4 => "sfq",
        5 => "pcq",
        6 => "mq-pfifo",
        7 => "none",
        8 => "codel",
        9 => "fq-codel",
        10 => "cake",
        _ => "pfifo",
    }
}

fn resolve_qtype_id(
    qtype_name: &str,
    qt_rows: &[std::collections::BTreeMap<String, String>],
) -> u32 {
    let trimmed = qtype_name.trim();
    if trimmed.is_empty() {
        return DEFAULT_SMALL_QT_ID;
    }
    qt_rows
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(trimmed))
        .and_then(|r| r.get(".id"))
        .map(|id| stable_obj_id(id))
        .unwrap_or(DEFAULT_SMALL_QT_ID)
}

fn resolve_qtype_name(id: u32, qt_rows: &[std::collections::BTreeMap<String, String>]) -> String {
    qt_rows
        .iter()
        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(id))
        .and_then(|r| r.get("name"))
        .cloned()
        .unwrap_or_else(|| "default-small".into())
}

fn encode_simple_target_item(
    raw: &str,
    ifaces: &[openros_sys::InterfaceRecord],
) -> Option<M2Message> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let mut sub = M2Message::new();
    if let Some((ip_s, pfx_s)) = t.split_once('/') {
        if let (Ok(v4), Ok(pfx)) = (ip_s.parse::<Ipv4Addr>(), pfx_s.parse::<u8>()) {
            sub.add_u32(0x01, ipv4_to_le_u32(v4));
            sub.add_u32(0x02, prefix_to_mask_le(pfx.min(32)));
            return Some(sub);
        }
        if let (Ok(v6), Ok(pfx)) = (ip_s.parse::<std::net::Ipv6Addr>(), pfx_s.parse::<u8>()) {
            sub.add_ip6(0x03, v6.octets());
            sub.add_u32(0x04, u32::from(pfx.min(128)));
            return Some(sub);
        }
    }
    if let Ok(v4) = t.parse::<Ipv4Addr>() {
        sub.add_u32(0x01, ipv4_to_le_u32(v4));
        sub.add_u32(0x02, prefix_to_mask_le(32));
        return Some(sub);
    }
    if let Ok(v6) = t.parse::<std::net::Ipv6Addr>() {
        sub.add_ip6(0x03, v6.octets());
        sub.add_u32(0x04, 128);
        return Some(sub);
    }
    if let Some(pos) = ifaces.iter().position(|i| i.name == t) {
        sub.add_u32(0x05, crate::stable_iface_id(&ifaces[pos].name));
        return Some(sub);
    }
    None
}

fn decode_simple_target_item(
    sub: &M2Message,
    ifaces: &[openros_sys::InterfaceRecord],
) -> Option<String> {
    if let Some(if_id) = sub.get_u32(0x05)
        && if_id > 0
        && let Some(iface) = ifaces.get((if_id - 1) as usize)
    {
        return Some(iface.name.clone());
    }
    if let Some(ip6) = sub.get_ip6(0x03) {
        let pfx = sub.get_u32(0x04).unwrap_or(128).min(128);
        return Some(format!("{}/{pfx}", std::net::Ipv6Addr::from(ip6)));
    }
    if let Some(ip_u32) = sub.get_u32(0x01) {
        let pfx = sub
            .get_u32(0x02)
            .map(decode_ipv4_net_mask)
            .unwrap_or(32)
            .min(32);
        return Some(format!("{}/{pfx}", le_u32_to_ipv4(ip_u32)));
    }
    None
}

fn parse_pair_str<'a>(raw: &'a str, def: &'a str) -> (&'a str, &'a str) {
    if raw.trim().is_empty() {
        (def, def)
    } else if let Some((a, b)) = raw.split_once('/') {
        (a.trim(), b.trim())
    } else {
        let t = raw.trim();
        (t, t)
    }
}

fn encode_simple_queue_obj(
    idx: usize,
    r: &std::collections::BTreeMap<String, String>,
    all_rows: &[std::collections::BTreeMap<String, String>],
    ifaces: &[openros_sys::InterfaceRecord],
    qt_rows: &[std::collections::BTreeMap<String, String>],
    tc_stats: &std::collections::BTreeMap<u16, openros_qos::TcClassStats>,
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    let name = r.get("name").map(String::as_str).unwrap_or("");
    o.add_u32(STD_ID, id);
    o.add_string(0x02, name);
    o.add_string(STD_NAME, name);

    // Target (M72 + b75)
    let tgt_raw = r.get("target").map(String::as_str).unwrap_or("0.0.0.0/0");
    let tgt_msgs: Vec<M2Message> = tgt_raw
        .split(',')
        .filter_map(|s| encode_simple_target_item(s, ifaces))
        .collect();
    if !tgt_msgs.is_empty() {
        o.add_bool(0x75, true);
        o.add_msg_array(0x72, tgt_msgs);
    }

    // Dst. (b73 + u65/u67 / a70/u71 / u74)
    if let Some(dst) = r.get("dst").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if let Some((ip_s, pfx_s)) = dst.split_once('/') {
            if let (Ok(v4), Ok(pfx)) = (ip_s.parse::<Ipv4Addr>(), pfx_s.parse::<u8>()) {
                o.add_bool(0x73, true);
                o.add_u32(0x65, ipv4_to_le_u32(v4));
                o.add_u32(0x67, prefix_to_mask_le(pfx.min(32)));
            } else if let (Ok(v6), Ok(pfx)) =
                (ip_s.parse::<std::net::Ipv6Addr>(), pfx_s.parse::<u8>())
            {
                o.add_bool(0x73, true);
                o.add_ip6(0x70, v6.octets());
                o.add_u32(0x71, u32::from(pfx.min(128)));
            }
        } else if let Some(pos) = ifaces.iter().position(|i| i.name == dst) {
            o.add_bool(0x73, true);
            o.add_u32(0x74, crate::stable_iface_id(&ifaces[pos].name));
        }
    }

    // Max Limit (qd8 upload / q13c download)
    let (up_max, down_max) = r
        .get("max-limit")
        .and_then(|s| openros_qos::parse_up_down_bps(s).ok())
        .unwrap_or((0, 0));
    o.add_u64(0xD8, up_max);
    o.add_u64(0x13C, down_max);

    // Limit At (qd7 / q13b)
    if let Some(la) = r.get("limit-at")
        && let Ok((u, d)) = openros_qos::parse_up_down_bps(la)
    {
        o.add_u64(0xD7, u);
        o.add_u64(0x13B, d);
    }
    // Burst Limit / Threshold / Time
    if let Some(bl) = r.get("burst-limit")
        && let Ok((u, d)) = openros_qos::parse_up_down_bps(bl)
    {
        o.add_u64(0xD9, u);
        o.add_u64(0x13D, d);
    }
    if let Some(bt) = r.get("burst-threshold")
        && let Ok((u, d)) = openros_qos::parse_up_down_bps(bt)
    {
        o.add_u64(0xDA, u);
        o.add_u64(0x13E, d);
    }
    if let Some(btm) = r.get("burst-time") {
        let (u, d) = parse_pair_str(btm, "0");
        if let Ok(us) = u.trim_end_matches('s').parse::<u32>() {
            o.add_u32(0x43, us);
        }
        if let Ok(ds) = d.trim_end_matches('s').parse::<u32>() {
            o.add_u32(0x4A, ds);
        }
    }

    // Priority (u36 / u4c)
    let (p_up, p_down) =
        parse_pair_str(r.get("priority").map(String::as_str).unwrap_or("8/8"), "8");
    o.add_u32(0x36, p_up.parse::<u32>().unwrap_or(8).clamp(1, 8));
    o.add_u32(0x4C, p_down.parse::<u32>().unwrap_or(8).clamp(1, 8));

    // Bucket Size (u37 / u4d, scale 1000)
    let (bs_up, bs_down) = parse_pair_str(
        r.get("bucket-size")
            .map(String::as_str)
            .unwrap_or("0.1/0.1"),
        "0.1",
    );
    let parse_bucket = |s: &str| -> u32 {
        s.parse::<f64>()
            .map(|f| (f * 1000.0).round().clamp(0.0, 10000.0) as u32)
            .unwrap_or(100)
    };
    o.add_u32(0x37, parse_bucket(bs_up));
    o.add_u32(0x4D, parse_bucket(bs_down));

    // Queue Type (ua / u4b)
    let (qt_up, qt_down) = parse_pair_str(
        r.get("queue")
            .map(String::as_str)
            .unwrap_or("default-small/default-small"),
        "default-small",
    );
    o.add_u32(0x0A, resolve_qtype_id(qt_up, qt_rows));
    o.add_u32(0x4B, resolve_qtype_id(qt_down, qt_rows));

    // Parent (u1: 0 = none or parent Simple Queue STD_ID)
    let parent_name = r.get("parent").map(String::as_str).unwrap_or("none");
    let parent_id = if parent_name.is_empty() || parent_name == "none" {
        0
    } else {
        all_rows
            .iter()
            .find(|p| p.get("name").map(String::as_str) == Some(parent_name))
            .and_then(|p| p.get(".id"))
            .map(|s| stable_obj_id(s))
            .unwrap_or(0)
    };
    o.add_u32(0x01, parent_id);

    // Packet Marks (Sc)
    if let Some(pm) = r.get("packet-marks") {
        let marks: Vec<String> = pm
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !marks.is_empty() {
            o.add_string_array(0x0C, marks);
        }
    }

    // Live tc statistics
    let (cid_down, cid_up) = openros_qos::simple_queue_class_ids(idx);
    let st_down = tc_stats.get(&cid_down).cloned().unwrap_or_default();
    let st_up = tc_stats.get(&cid_up).cloned().unwrap_or_default();
    o.add_u64(0xC8, st_up.bytes);
    o.add_u64(0x12C, st_down.bytes);
    o.add_u32(0xC9, st_up.packets.min(u32::MAX as u64) as u32);
    o.add_u32(0x12D, st_down.packets.min(u32::MAX as u64) as u32);
    o.add_u32(0xCA, st_up.dropped.min(u32::MAX as u64) as u32);
    o.add_u32(0x12E, st_down.dropped.min(u32::MAX as u64) as u32);
    o.add_u32(0xCC, st_up.rate_bps.min(u32::MAX as u64) as u32);
    o.add_u32(0x130, st_down.rate_bps.min(u32::MAX as u64) as u32);
    let load = if (down_max > 0 && st_down.rate_bps * 10 >= down_max * 8)
        || (up_max > 0 && st_up.rate_bps * 10 >= up_max * 8)
    {
        2
    } else if st_down.rate_bps > 0 || st_up.rate_bps > 0 {
        1
    } else {
        0
    };
    o.add_u32(0xBE, load);

    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    if let Some(c) = r.get("comment")
        && !c.is_empty()
    {
        o.add_string(STD_COMMENT, c);
    }
    o
}

pub(crate) fn handle_simple_queues<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (rows, ifaces, qt_rows, is_mock) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_generic("queue/simple"),
                    b.list_interfaces(),
                    b.list_generic("queue/type"),
                    b.backend_name() == "mock",
                )
            };
            let tc_stats = if is_mock || rows.is_empty() {
                std::collections::BTreeMap::new()
            } else {
                let names: Vec<String> = ifaces.iter().map(|i| i.name.clone()).collect();
                openros_qos::read_tc_class_stats(&names)
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(idx, r)| {
                    encode_simple_queue_obj(idx, r, &rows, &ifaces, &qt_rows, &tc_stats)
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let (rows, ifaces, qt_rows, is_mock) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_generic("queue/simple"),
                    b.list_interfaces(),
                    b.list_generic("queue/type"),
                    b.backend_name() == "mock",
                )
            };
            let tc_stats = if is_mock || rows.is_empty() {
                std::collections::BTreeMap::new()
            } else {
                let names: Vec<String> = ifaces.iter().map(|i| i.name.clone()).collect();
                openros_qos::read_tc_class_stats(&names)
            };
            if let Some((idx, r)) = rows.iter().enumerate().find(|(i, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*i + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields.extend(
                    encode_simple_queue_obj(idx, r, &rows, &ifaces, &qt_rows, &tc_stats).fields,
                );
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Simple queue not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD | STD_SET => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let qt_rows = guard.backend().list_generic("queue/type");
            let existing_rows = guard.backend().list_generic("queue/simple");

            let ids = msg.get_target_ids();
            let cur_row = if cmd == STD_SET {
                existing_rows.iter().find(|r| {
                    r.get(".id")
                        .map(|s| ids.contains(&stable_obj_id(s)))
                        .unwrap_or(false)
                })
            } else {
                None
            };

            let mut parts: Vec<String> = Vec::new();
            if let Some(n) = msg.get_text(0x02).or_else(|| msg.get_text(STD_NAME)) {
                parts.push(format!("name=\"{}\"", escape_q(&n)));
            } else if cmd == STD_ADD {
                parts.push(format!("name=\"queue{}\"", existing_rows.len() + 1));
            }

            if let Some(arr) = msg.get_msg_array(0x72) {
                let tgts: Vec<String> = arr
                    .iter()
                    .filter_map(|sub| decode_simple_target_item(sub, &ifaces))
                    .collect();
                if !tgts.is_empty() {
                    parts.push(format!("target=\"{}\"", escape_q(&tgts.join(","))));
                }
            } else if cmd == STD_ADD {
                parts.push("target=\"0.0.0.0/0\"".into());
            }

            // Dst.
            if msg.get_bool(0x73) == Some(false) {
                parts.push("dst=\"\"".into());
            } else if let Some(if_id) = msg.get_u32(0x74)
                && if_id > 0
                && let Some(iface) = ifaces.get((if_id - 1) as usize)
            {
                parts.push(format!("dst=\"{}\"", escape_q(&iface.name)));
            } else if let Some(ip6) = msg.get_ip6(0x70) {
                let pfx = msg.get_u32(0x71).unwrap_or(128).min(128);
                parts.push(format!("dst=\"{}/{pfx}\"", std::net::Ipv6Addr::from(ip6)));
            } else if let Some(ip4) = msg.get_u32(0x65) {
                let pfx = msg
                    .get_u32(0x67)
                    .map(decode_ipv4_net_mask)
                    .unwrap_or(32)
                    .min(32);
                parts.push(format!("dst=\"{}/{pfx}\"", le_u32_to_ipv4(ip4)));
            }

            // Max Limit (qd8 upload / q13c download)
            if msg.get_u64(0xD8).is_some() || msg.get_u64(0x13C).is_some() {
                let (cur_u, cur_d) = cur_row
                    .and_then(|r| r.get("max-limit"))
                    .and_then(|s| openros_qos::parse_up_down_bps(s).ok())
                    .unwrap_or((0, 0));
                let u = msg.get_u64(0xD8).unwrap_or(cur_u);
                let d = msg.get_u64(0x13C).unwrap_or(cur_d);
                parts.push(format!(
                    "max-limit=\"{}/{}\"",
                    openros_qos::format_rate_bps(u),
                    openros_qos::format_rate_bps(d)
                ));
            } else if cmd == STD_ADD {
                parts.push("max-limit=\"0/0\"".into());
            }

            // Limit At (qd7 / q13b)
            if msg.get_u64(0xD7).is_some() || msg.get_u64(0x13B).is_some() {
                let (cur_u, cur_d) = cur_row
                    .and_then(|r| r.get("limit-at"))
                    .and_then(|s| openros_qos::parse_up_down_bps(s).ok())
                    .unwrap_or((0, 0));
                let u = msg.get_u64(0xD7).unwrap_or(cur_u);
                let d = msg.get_u64(0x13B).unwrap_or(cur_d);
                parts.push(format!(
                    "limit-at=\"{}/{}\"",
                    openros_qos::format_rate_bps(u),
                    openros_qos::format_rate_bps(d)
                ));
            }

            // Burst Limit / Threshold / Time
            if msg.get_u64(0xD9).is_some() || msg.get_u64(0x13D).is_some() {
                let u = msg.get_u64(0xD9).unwrap_or(0);
                let d = msg.get_u64(0x13D).unwrap_or(0);
                parts.push(format!(
                    "burst-limit=\"{}/{}\"",
                    openros_qos::format_rate_bps(u),
                    openros_qos::format_rate_bps(d)
                ));
            }
            if msg.get_u64(0xDA).is_some() || msg.get_u64(0x13E).is_some() {
                let u = msg.get_u64(0xDA).unwrap_or(0);
                let d = msg.get_u64(0x13E).unwrap_or(0);
                parts.push(format!(
                    "burst-threshold=\"{}/{}\"",
                    openros_qos::format_rate_bps(u),
                    openros_qos::format_rate_bps(d)
                ));
            }
            if msg.get_u32(0x43).is_some() || msg.get_u32(0x4A).is_some() {
                let u = msg.get_u32(0x43).unwrap_or(0);
                let d = msg.get_u32(0x4A).unwrap_or(0);
                parts.push(format!("burst-time=\"{u}s/{d}s\""));
            }

            // Priority (u36 / u4c)
            if msg.get_u32(0x36).is_some() || msg.get_u32(0x4C).is_some() {
                let (cu, cd) = parse_pair_str(
                    cur_row
                        .and_then(|r| r.get("priority"))
                        .map(String::as_str)
                        .unwrap_or("8/8"),
                    "8",
                );
                let u = msg
                    .get_u32(0x36)
                    .unwrap_or_else(|| cu.parse().unwrap_or(8))
                    .clamp(1, 8);
                let d = msg
                    .get_u32(0x4C)
                    .unwrap_or_else(|| cd.parse().unwrap_or(8))
                    .clamp(1, 8);
                parts.push(format!("priority=\"{u}/{d}\""));
            }

            // Bucket Size (u37 / u4d)
            if msg.get_u32(0x37).is_some() || msg.get_u32(0x4D).is_some() {
                let u = msg.get_u32(0x37).unwrap_or(100) as f64 / 1000.0;
                let d = msg.get_u32(0x4D).unwrap_or(100) as f64 / 1000.0;
                parts.push(format!("bucket-size=\"{u:.3}/{d:.3}\""));
            }

            // Queue Type (ua / u4b)
            if msg.get_u32(0x0A).is_some() || msg.get_u32(0x4B).is_some() {
                let (cu, cd) = parse_pair_str(
                    cur_row
                        .and_then(|r| r.get("queue"))
                        .map(String::as_str)
                        .unwrap_or("default-small/default-small"),
                    "default-small",
                );
                let u = msg
                    .get_u32(0x0A)
                    .map(|id| resolve_qtype_name(id, &qt_rows))
                    .unwrap_or_else(|| cu.to_string());
                let d = msg
                    .get_u32(0x4B)
                    .map(|id| resolve_qtype_name(id, &qt_rows))
                    .unwrap_or_else(|| cd.to_string());
                parts.push(format!("queue=\"{}/{}\"", escape_q(&u), escape_q(&d)));
            }

            // Parent (u1)
            if let Some(pid) = msg.get_u32(0x01) {
                let pname = if pid == 0 {
                    "none".to_string()
                } else {
                    existing_rows
                        .iter()
                        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(pid))
                        .and_then(|r| r.get("name"))
                        .cloned()
                        .unwrap_or_else(|| "none".into())
                };
                parts.push(format!("parent=\"{}\"", escape_q(&pname)));
            }

            // Packet Marks (Sc)
            if let Some(marks) = msg.get_str_array(0x0C) {
                parts.push(format!("packet-marks=\"{}\"", escape_q(&marks.join(","))));
            }

            if let Some(v) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if v { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }

            if cmd == STD_ADD {
                match guard.execute(
                    &format!("/queue simple add {}", parts.join(" ")),
                    &session.username,
                ) {
                    Ok(out) => {
                        let id = out
                            .rows
                            .first()
                            .and_then(|r| r.get("ret"))
                            .map(|s| stable_obj_id(s))
                            .unwrap_or(1);
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, id);
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                for id in &ids {
                    if let Some(row) = existing_rows
                        .iter()
                        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                        && let Some(sel) = row.get(".id")
                        && !parts.is_empty()
                        && let Err(e) = guard.execute(
                            &format!("/queue simple set {sel} {}", parts.join(" ")),
                            &session.username,
                        )
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                let mut rep = base_reply(msg);
                if let Some(&first) = ids.first() {
                    rep.add_u32(STD_ID, first);
                }
                rep
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/simple");
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(raw_id) = row.get(".id")
                    && let Err(e) =
                        guard.execute(&format!("/queue simple remove {raw_id}"), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        1 | 2 => base_reply(msg), // Reset Counters / Reset All Counters
        3 => {
            // Statusbar: queued bytes / packets
            let mut rep = base_reply(msg);
            rep.add_u32(0x01, 0);
            rep.add_u32(0x02, 0);
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

fn encode_queue_type_obj(idx: usize, r: &std::collections::BTreeMap<String, String>) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    let name = r.get("name").map(String::as_str).unwrap_or("");
    let kind = r.get("kind").map(String::as_str).unwrap_or("pfifo");
    let kind_code = queue_type_kind_to_code(kind);
    o.add_u32(STD_ID, id);
    o.add_string(0x16, name);
    o.add_string(STD_NAME, name);
    o.add_u32(0x15, kind_code);
    o.add_bool(
        STD_DEFAULT,
        r.get("default").map(String::as_str) == Some("yes"),
    );

    match kind_code {
        1 => {
            let sz = r
                .get("bfifo-limit")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(15000);
            o.add_u32(0x65, sz);
        }
        2 => {
            let sz = r
                .get("pfifo-limit")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(10);
            o.add_u32(0xC9, sz);
        }
        3 => {
            o.add_u32(
                0x12D,
                r.get("red-limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(60),
            );
            o.add_u32(
                0x12F,
                r.get("red-min-threshold")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10),
            );
            o.add_u32(
                0x12E,
                r.get("red-max-threshold")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(50),
            );
            o.add_u32(
                0x130,
                r.get("red-burst")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(20),
            );
            o.add_u32(
                0x131,
                r.get("red-avg-packet")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1000),
            );
        }
        4 => {
            o.add_u32(
                0x191,
                r.get("sfq-perturb")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(5),
            );
            o.add_u32(
                0x192,
                r.get("sfq-allot")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1514),
            );
        }
        5 => {
            let rate = r
                .get("pcq-rate")
                .and_then(|s| openros_qos::parse_rate_bps(s).ok())
                .unwrap_or(0)
                .min(u32::MAX as u64) as u32;
            o.add_u32(0x1F5, rate);
            o.add_u32(
                0x1F6,
                r.get("pcq-limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(50),
            );
            o.add_u32(
                0x1F8,
                r.get("pcq-total-limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(2000),
            );
            let cls = r.get("pcq-classifier").map(String::as_str).unwrap_or("");
            let mut mask = 0u32;
            if cls.contains("src-address") {
                mask |= 1;
            }
            if cls.contains("dst-address") {
                mask |= 2;
            }
            if cls.contains("src-port") {
                mask |= 4;
            }
            if cls.contains("dst-port") {
                mask |= 8;
            }
            if mask == 0 {
                mask = 2;
            }
            o.add_u32(0x1F7, mask);
        }
        6 => {
            o.add_u32(
                0x259,
                r.get("mq-pfifo-limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(50),
            );
        }
        9 => {
            o.add_u32(
                0x321,
                r.get("fq-codel-limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10240),
            );
            o.add_u32(0x322, 100_000);
            o.add_u32(0x323, 5_000);
            o.add_bool(
                0x324,
                r.get("fq-codel-ecn").map(String::as_str) != Some("no"),
            );
        }
        _ => {}
    }
    o
}

pub(crate) fn handle_queue_types<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("queue/type")
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(idx, r)| encode_queue_type_obj(idx, r))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("queue/type")
            };
            if let Some((idx, r)) = rows.iter().enumerate().find(|(i, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*i + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields.extend(encode_queue_type_obj(idx, r).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Queue type not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD | STD_SET => {
            let mut parts: Vec<String> = Vec::new();
            if let Some(name) = msg.get_text(0x16).or_else(|| msg.get_text(STD_NAME)) {
                parts.push(format!("name=\"{}\"", escape_q(&name)));
            } else if cmd == STD_ADD {
                return error_reply(msg, ERR_FAILED, "Missing queue type name");
            }
            if let Some(kind_code) = msg.get_u32(0x15) {
                parts.push(format!("kind={}", code_to_queue_type_kind(kind_code)));
            } else if cmd == STD_ADD {
                parts.push("kind=pfifo".into());
            }
            if let Some(v) = msg.get_u32(0x65) {
                parts.push(format!("bfifo-limit={v}"));
            }
            if let Some(v) = msg.get_u32(0xC9) {
                parts.push(format!("pfifo-limit={v}"));
            }
            if let Some(v) = msg.get_u32(0x259) {
                parts.push(format!("mq-pfifo-limit={v}"));
            }
            if let Some(v) = msg.get_u32(0x191) {
                parts.push(format!("sfq-perturb={v}"));
            }
            if let Some(v) = msg.get_u32(0x192) {
                parts.push(format!("sfq-allot={v}"));
            }
            if let Some(v) = msg.get_u32(0x1F5) {
                parts.push(format!(
                    "pcq-rate={}",
                    openros_qos::format_rate_bps(u64::from(v))
                ));
            }
            if let Some(v) = msg.get_u32(0x1F6) {
                parts.push(format!("pcq-limit={v}"));
            }
            if let Some(v) = msg.get_u32(0x1F8) {
                parts.push(format!("pcq-total-limit={v}"));
            }
            if let Some(mask) = msg.get_u32(0x1F7) {
                let mut cls = Vec::new();
                if mask & 1 != 0 {
                    cls.push("src-address");
                }
                if mask & 2 != 0 {
                    cls.push("dst-address");
                }
                if mask & 4 != 0 {
                    cls.push("src-port");
                }
                if mask & 8 != 0 {
                    cls.push("dst-port");
                }
                parts.push(format!("pcq-classifier=\"{}\"", cls.join(",")));
            }
            if let Some(v) = msg.get_u32(0x321) {
                parts.push(format!("fq-codel-limit={v}"));
            }
            if let Some(v) = msg.get_bool(0x324) {
                parts.push(format!("fq-codel-ecn={}", if v { "yes" } else { "no" }));
            }

            let mut guard = engine.lock().expect("engine mutex poisoned");
            if cmd == STD_ADD {
                match guard.execute(
                    &format!("/queue type add {}", parts.join(" ")),
                    &session.username,
                ) {
                    Ok(out) => {
                        let id = out
                            .rows
                            .first()
                            .and_then(|r| r.get("ret"))
                            .map(|s| stable_obj_id(s))
                            .unwrap_or(1);
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, id);
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                let rows = guard.backend().list_generic("queue/type");
                for id in &ids {
                    if let Some(row) = rows
                        .iter()
                        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                        && let Some(sel) = row.get(".id")
                        && !parts.is_empty()
                        && let Err(e) = guard.execute(
                            &format!("/queue type set {sel} {}", parts.join(" ")),
                            &session.username,
                        )
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                let mut rep = base_reply(msg);
                if let Some(&first) = ids.first() {
                    rep.add_u32(STD_ID, first);
                }
                rep
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/type");
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(raw_id) = row.get(".id")
                    && let Err(e) =
                        guard.execute(&format!("/queue type remove {raw_id}"), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

fn encode_queue_tree_obj(
    idx: usize,
    r: &std::collections::BTreeMap<String, String>,
    all_rows: &[std::collections::BTreeMap<String, String>],
    ifaces: &[openros_sys::InterfaceRecord],
    qt_rows: &[std::collections::BTreeMap<String, String>],
    tc_stats: &std::collections::BTreeMap<u16, openros_qos::TcClassStats>,
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    let name = r.get("name").map(String::as_str).unwrap_or("");
    o.add_u32(STD_ID, id);
    o.add_string(0x02, name);
    o.add_string(STD_NAME, name);

    let parent_str = r.get("parent").map(String::as_str).unwrap_or("global");
    let parent_id = if parent_str == "global" || parent_str.is_empty() {
        QUEUE_TREE_GLOBAL_PARENT
    } else if let Some(pos) = ifaces.iter().position(|i| i.name == parent_str) {
        crate::stable_iface_id(&ifaces[pos].name)
    } else if let Some(p) = all_rows
        .iter()
        .find(|p| p.get("name").map(String::as_str) == Some(parent_str))
        && let Some(pid) = p.get(".id")
    {
        stable_obj_id(pid)
    } else {
        QUEUE_TREE_GLOBAL_PARENT
    };
    o.add_u32(0x01, parent_id);

    if let Some(pm) = r.get("packet-mark").or_else(|| r.get("packet-marks")) {
        let marks: Vec<String> = pm
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !marks.is_empty() {
            o.add_string_array(0x0C, marks);
        }
    }

    let qt_name = r
        .get("queue")
        .map(String::as_str)
        .unwrap_or("default-small");
    o.add_u32(0x0A, resolve_qtype_id(qt_name, qt_rows));
    o.add_u32(
        0x36,
        r.get("priority")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(8)
            .clamp(1, 8),
    );
    let bs = r
        .get("bucket-size")
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| (f * 1000.0).round().clamp(0.0, 10000.0) as u32)
        .unwrap_or(100);
    o.add_u32(0x37, bs);

    let max_bps = r
        .get("max-limit")
        .and_then(|s| openros_qos::parse_rate_bps(s).ok())
        .unwrap_or(0);
    if max_bps > 0 {
        o.add_u64(0xD8, max_bps);
    }
    if let Some(la) = r.get("limit-at")
        && let Ok(bps) = openros_qos::parse_rate_bps(la)
        && bps > 0
    {
        o.add_u64(0xD7, bps);
    }
    if let Some(bl) = r.get("burst-limit")
        && let Ok(bps) = openros_qos::parse_rate_bps(bl)
        && bps > 0
    {
        o.add_u64(0xD9, bps);
    }
    if let Some(bt) = r.get("burst-threshold")
        && let Ok(bps) = openros_qos::parse_rate_bps(bt)
        && bps > 0
    {
        o.add_u64(0xDA, bps);
    }
    if let Some(btm) = r
        .get("burst-time")
        .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
        && btm > 0
    {
        o.add_u32(0x43, btm);
    }

    let cid = openros_qos::tree_queue_class_id(idx);
    let st = tc_stats.get(&cid).cloned().unwrap_or_default();
    o.add_u64(0xC8, st.bytes);
    o.add_u32(0xC9, st.packets.min(u32::MAX as u64) as u32);
    o.add_u32(0xCA, st.dropped.min(u32::MAX as u64) as u32);
    o.add_u32(0xCC, st.rate_bps.min(u32::MAX as u64) as u32);
    o.add_u32(
        0xBE,
        if max_bps > 0 && st.rate_bps * 10 >= max_bps * 8 {
            2
        } else if st.rate_bps > 0 {
            1
        } else {
            0
        },
    );

    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    if let Some(c) = r.get("comment")
        && !c.is_empty()
    {
        o.add_string(STD_COMMENT, c);
    }
    o
}

pub(crate) fn handle_queue_tree<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (rows, ifaces, qt_rows, is_mock) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_generic("queue/tree"),
                    b.list_interfaces(),
                    b.list_generic("queue/type"),
                    b.backend_name() == "mock",
                )
            };
            let tc_stats = if is_mock || rows.is_empty() {
                std::collections::BTreeMap::new()
            } else {
                let names: Vec<String> = ifaces.iter().map(|i| i.name.clone()).collect();
                openros_qos::read_tc_class_stats(&names)
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(idx, r)| encode_queue_tree_obj(idx, r, &rows, &ifaces, &qt_rows, &tc_stats))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let (rows, ifaces, qt_rows, is_mock) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_generic("queue/tree"),
                    b.list_interfaces(),
                    b.list_generic("queue/type"),
                    b.backend_name() == "mock",
                )
            };
            let tc_stats = if is_mock || rows.is_empty() {
                std::collections::BTreeMap::new()
            } else {
                let names: Vec<String> = ifaces.iter().map(|i| i.name.clone()).collect();
                openros_qos::read_tc_class_stats(&names)
            };
            if let Some((idx, r)) = rows.iter().enumerate().find(|(i, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*i + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields.extend(
                    encode_queue_tree_obj(idx, r, &rows, &ifaces, &qt_rows, &tc_stats).fields,
                );
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Queue tree entry not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD | STD_SET => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let qt_rows = guard.backend().list_generic("queue/type");
            let existing_rows = guard.backend().list_generic("queue/tree");

            let mut parts: Vec<String> = Vec::new();
            if let Some(n) = msg.get_text(0x02).or_else(|| msg.get_text(STD_NAME)) {
                parts.push(format!("name=\"{}\"", escape_q(&n)));
            } else if cmd == STD_ADD {
                parts.push(format!("name=\"queue{}\"", existing_rows.len() + 1));
            }
            if let Some(pid) = msg.get_u32(0x01) {
                let pname = if pid == QUEUE_TREE_GLOBAL_PARENT || pid == 0 {
                    "global".to_string()
                } else if let Some(iface) = ifaces.get((pid - 1) as usize) {
                    iface.name.clone()
                } else if let Some(p) = existing_rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(pid))
                    && let Some(n) = p.get("name")
                {
                    n.clone()
                } else {
                    "global".to_string()
                };
                parts.push(format!("parent=\"{}\"", escape_q(&pname)));
            } else if cmd == STD_ADD {
                parts.push("parent=global".into());
            }
            if let Some(marks) = msg.get_str_array(0x0C) {
                parts.push(format!("packet-mark=\"{}\"", escape_q(&marks.join(","))));
            }
            if let Some(qtid) = msg.get_u32(0x0A) {
                let qname = resolve_qtype_name(qtid, &qt_rows);
                parts.push(format!("queue=\"{}\"", escape_q(&qname)));
            }
            if let Some(p) = msg.get_u32(0x36) {
                parts.push(format!("priority={}", p.clamp(1, 8)));
            }
            if let Some(bs) = msg.get_u32(0x37) {
                parts.push(format!("bucket-size={:.3}", bs as f64 / 1000.0));
            }
            if let Some(v) = msg.get_u64(0xD7) {
                parts.push(format!("limit-at={}", openros_qos::format_rate_bps(v)));
            }
            if let Some(v) = msg.get_u64(0xD8) {
                parts.push(format!("max-limit={}", openros_qos::format_rate_bps(v)));
            }
            if let Some(v) = msg.get_u64(0xD9) {
                parts.push(format!("burst-limit={}", openros_qos::format_rate_bps(v)));
            }
            if let Some(v) = msg.get_u64(0xDA) {
                parts.push(format!(
                    "burst-threshold={}",
                    openros_qos::format_rate_bps(v)
                ));
            }
            if let Some(v) = msg.get_u32(0x43) {
                parts.push(format!("burst-time={v}s"));
            }
            if let Some(v) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if v { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }

            if cmd == STD_ADD {
                match guard.execute(
                    &format!("/queue tree add {}", parts.join(" ")),
                    &session.username,
                ) {
                    Ok(out) => {
                        let id = out
                            .rows
                            .first()
                            .and_then(|r| r.get("ret"))
                            .map(|s| stable_obj_id(s))
                            .unwrap_or(1);
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, id);
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                for id in &ids {
                    if let Some(row) = existing_rows
                        .iter()
                        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                        && let Some(sel) = row.get(".id")
                        && !parts.is_empty()
                        && let Err(e) = guard.execute(
                            &format!("/queue tree set {sel} {}", parts.join(" ")),
                            &session.username,
                        )
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                let mut rep = base_reply(msg);
                if let Some(&first) = ids.first() {
                    rep.add_u32(STD_ID, first);
                }
                rep
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("queue/tree");
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(raw_id) = row.get(".id")
                    && let Err(e) =
                        guard.execute(&format!("/queue tree remove {raw_id}"), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        1 | 2 => base_reply(msg),
        3 => {
            let mut rep = base_reply(msg);
            rep.add_u32(0x01, 0);
            rep.add_u32(0x02, 0);
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- NTP Client ([47, 1]) ----

fn make_ntp_addr_msg(host: &str) -> M2Message {
    let mut m = M2Message::new();
    if let Ok(ip4) = Ipv4Addr::from_str(host) {
        m.add_u32(0xFEFF1F, 1);
        m.add_u32(0xFEFF20, ipv4_to_le_u32(ip4));
    } else if let Ok(ip6) = std::net::Ipv6Addr::from_str(host) {
        m.add_u32(0xFEFF1F, 2);
        m.add_ip6(0xFEFF21, ip6.octets());
    } else {
        m.add_u32(0xFEFF1F, 0);
        m.add_string(0xFEFF26, host);
    }
    m
}

fn extract_addr_submsg(sub: &M2Message) -> Option<String> {
    if let Some(ip4) = sub.get_u32(0xFEFF20) {
        return Some(le_u32_to_ipv4(ip4).to_string());
    }
    if let Some(ip6) = sub.get_ip6(0xFEFF21) {
        return Some(std::net::Ipv6Addr::from(ip6).to_string());
    }
    sub.get_text(0xFEFF26)
        .or_else(|| sub.get_text(0xFEFF27))
        .filter(|s| !s.is_empty())
}

pub(crate) fn handle_ntp_client<B: SystemBackend>(
    session: &SessionState,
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
                    .list_generic("system/ntp/client")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let enabled = row.get("enabled").map(String::as_str) == Some("yes");
            let status_code = match row.get("status").map(String::as_str).unwrap_or("stopped") {
                "synchronized" => 2,
                "waiting" => 1,
                _ => {
                    if enabled {
                        1
                    } else {
                        0
                    }
                }
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0x04, enabled);
            rep.add_u32(0x01, 0); // unicast
            rep.add_u32(0x14, 1); // VRF = main (legacy id)
            rep.add_u32(0x15, 1); // VRF = main (roteros.jg u15)
            rep.add_u32(0x03, status_code);
            rep.add_u32(0x0E, 0); // Freq. Drift (0.000 PPM)
            let servers_raw = row.get("servers").map(String::as_str).unwrap_or("");
            let srv_msgs: Vec<M2Message> = servers_raw
                .split([',', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(make_ntp_addr_msg)
                .collect();
            if !srv_msgs.is_empty() {
                rep.add_msg_array(0x0D, srv_msgs);
            }
            if status_code == 2 {
                if let Some(synced) = row.get("synced-server").filter(|s| !s.is_empty()) {
                    rep.add_msg(0x64, make_ntp_addr_msg(synced));
                }
                let stratum: u32 = row
                    .get("synced-stratum")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(2);
                rep.add_u32(0x65, stratum);
                let off_ms: i64 = row
                    .get("system-offset")
                    .and_then(|s| s.trim_end_matches("ms").parse().ok())
                    .unwrap_or(0);
                rep.add_u32(0x67, off_ms as i32 as u32);
            }
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut parts = vec!["/system ntp client set".to_string()];
            if let Some(en) = msg.get_bool(0x04) {
                parts.push(format!("enabled={}", if en { "yes" } else { "no" }));
            }
            // Extract Md (0x0D) NTP Servers MsgArray
            for (k, v) in &msg.fields {
                if *k == 0x0D
                    && let crate::m2::M2Value::MsgArray(arr) = v
                {
                    let srvs: Vec<String> = arr.iter().filter_map(extract_addr_submsg).collect();
                    parts.push(format!("servers=\"{}\"", escape_q(&srvs.join(","))));
                }
            }
            if parts.len() > 1 {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        crate::m2::STD_POLL => {
            // NTP Peers query ([47, 1] POLL)
            let row = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard
                    .backend()
                    .list_generic("system/ntp/client")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let mut objs = Vec::new();
            if let Some(synced) = row.get("synced-server").filter(|s| !s.is_empty()) {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, 1);
                o.add_string(0x1F5, "unicast");
                o.add_msg(0x1F4, make_ntp_addr_msg(synced));
                o.add_string(0x1FB, "SNTP");
                let stratum: u32 = row
                    .get("synced-stratum")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(2);
                o.add_u32(0x1F6, stratum);
                o.add_u32(0x1F7, 6);
                o.add_u32(0x1F8, 6);
                objs.push(o);
            }
            let mut rep = base_reply(msg);
            rep.add_msg_array(STD_OBJECTS, objs);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        1 => base_reply(msg), // Reset Drift
        STD_LIST => list_reply(msg, Vec::new()),
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_ntp_servers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let get_servers = |g: &Engine<B>| -> Vec<String> {
        let mut out: Vec<String> = g
            .backend()
            .list_generic("system/ntp/client")
            .into_iter()
            .next()
            .and_then(|r| r.get("servers").cloned())
            .map(|s| {
                s.split([',', ' '])
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        // [C-14] Also include RouterOS 7 `/system/ntp/client/servers` entries
        for row in g.backend().list_generic("system/ntp/client/servers") {
            if row.get("disabled").map(String::as_str) == Some("yes") {
                continue;
            }
            if let Some(addr) = row
                .get("address")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                && !out.iter().any(|s| s == addr)
            {
                out.push(addr.to_string());
            }
        }
        out
    };
    match cmd {
        STD_LIST => {
            let srvs = {
                let g = engine.lock().expect("engine mutex poisoned");
                get_servers(&g)
            };
            let objs: Vec<M2Message> = srvs
                .iter()
                .map(|s| {
                    let mut o = M2Message::new();
                    o.add_u32(STD_ID, stable_obj_id(s));
                    o.add_msg(0x01, make_ntp_addr_msg(s));
                    o.add_u32(0x02, 6);
                    o.add_u32(0x03, 10);
                    o.add_bool(0x04, true);
                    o.add_bool(STD_DISABLED, false);
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(addr) = msg.get_msg(0x01).and_then(extract_addr_submsg) else {
                return error_reply(msg, ERR_FAILED, "Missing NTP server address");
            };
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut srvs = get_servers(&g);
            if !srvs.contains(&addr) {
                srvs.push(addr.clone());
            }
            if let Err(e) = g.execute(
                &format!(
                    "/system ntp client set servers=\"{}\"",
                    escape_q(&srvs.join(","))
                ),
                &session.username,
            ) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, stable_obj_id(&addr));
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let srvs: Vec<String> = get_servers(&g)
                .into_iter()
                .filter(|s| !ids.contains(&stable_obj_id(s)))
                .collect();
            let _ = g.execute(
                &format!(
                    "/system ntp client set servers=\"{}\"",
                    escape_q(&srvs.join(","))
                ),
                &session.username,
            );
            // [C-14] Also remove matching rows from `/system/ntp/client/servers`
            let rows = g.backend().list_generic("system/ntp/client/servers");
            for row in rows {
                if let Some(addr) = row.get("address").map(|s| s.trim())
                    && ids.contains(&stable_obj_id(addr))
                    && let Some(rid) = row.get(".id")
                {
                    let _ = g.execute(
                        &format!("/system ntp client servers remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- System Resources Sub-Windows: Hardware ([6, 2]), CPU ([24, 2] LIST), IRQ ([20, 57]), RPS ([20, 58]) ----

pub(crate) fn handle_disks<B: SystemBackend>(
    _session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let is_mock = {
        let g = engine.lock().expect("engine mutex poisoned");
        g.backend().backend_name() == "mock"
    };
    let encode_disk = |idx: usize, d: &openros_sys::BlockDiskInfo| -> M2Message {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, (idx + 1) as u32);
        o.add_u32(0x19, u32::MAX); // Parent ID = none
        o.add_string(0x16, &d.slot);
        o.add_string(0x18, &d.slot);
        o.add_u32(0x1D, 6); // hardware disk
        o.add_string(
            0x65,
            if !d.mount_point.is_empty() {
                "mounted"
            } else {
                "ready"
            },
        );
        o.add_string(0x02, &d.model);
        if !d.serial.is_empty() {
            o.add_string(0x08, &d.serial);
        }
        o.add_string(0x14, &d.interface);
        if !d.label.is_empty() {
            o.add_string(0x01, &d.label);
        }
        if !d.uuid.is_empty() {
            o.add_string(0x09, &d.uuid);
        }
        let fs_code: u32 = match d.fs.to_ascii_lowercase().as_str() {
            "vfat" | "fat32" | "fat" => 0,
            "ext4" | "ext3" | "ext2" => 1,
            "btrfs" => 2,
            "tmpfs" => 6,
            "exfat" => 7,
            "ntfs" => 8,
            "squashfs" => 11,
            "iso9660" | "iso" => 12,
            "xfs" => 15,
            _ => u32::MAX,
        };
        o.add_u32(0x03, fs_code);
        o.add_u64(0x1A, d.size_bytes);
        if let Some(free) = d.free_bytes {
            o.add_u64(0x05, free);
        }
        if let Some(pct) = d.use_pct {
            o.add_u32(0x06, pct);
        }
        if !d.mount_point.is_empty() {
            o.add_string(0x98, &d.mount_point);
        }
        o.add_u64(0x03E8, d.read_ops);
        o.add_u64(0x03EA, d.read_bytes);
        o.add_u64(0x03E9, d.write_ops);
        o.add_u64(0x03EB, d.write_bytes);
        o
    };

    match cmd {
        STD_LIST => {
            let disks = if is_mock {
                Vec::new()
            } else {
                openros_sys::discover_block_disks()
            };
            let objs: Vec<M2Message> = disks
                .iter()
                .enumerate()
                .map(|(i, d)| encode_disk(i, d))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let disks = if is_mock {
                Vec::new()
            } else {
                openros_sys::discover_block_disks()
            };
            let Some(d) = disks.get(id.saturating_sub(1) as usize) else {
                return error_reply(msg, ERR_NO_ITEM, "Disk not found");
            };
            let mut rep = base_reply(msg);
            for (k, v) in encode_disk(id.saturating_sub(1) as usize, d).fields {
                rep.fields.push((k, v));
            }
            rep
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_resources_hardware(msg: &M2Message) -> M2Message {
    let mut objs = Vec::new();
    let mut next_id = 1u32;

    // 1. Enumerate PCI devices from /sys/bus/pci/devices
    if let Ok(rd) = std::fs::read_dir("/sys/bus/pci/devices") {
        let mut slots: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        slots.sort();
        for slot in slots {
            let base = format!("/sys/bus/pci/devices/{slot}");
            let read_trim = |f: &str| -> String {
                std::fs::read_to_string(format!("{base}/{f}"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            let vendor_id = read_trim("vendor");
            let device_id = read_trim("device");
            let class_hex = read_trim("class");
            let irq: u32 = read_trim("irq").parse().unwrap_or(0);
            let uevent = read_trim("uevent");
            let driver = uevent
                .lines()
                .find_map(|l| l.strip_prefix("DRIVER="))
                .unwrap_or("")
                .to_string();
            let vendor_name = match vendor_id.as_str() {
                "0x1af4" => "Red Hat, Inc. (Virtio)",
                "0x8086" => "Intel Corporation",
                "0x1425" => "Chelsio Communications",
                "0x1022" => "AMD",
                "0x1234" => "QEMU",
                "0x1b36" => "Red Hat, Inc.",
                "0x10ec" => "Realtek",
                "0x15b3" => "Mellanox / NVIDIA",
                "0x14e4" => "Broadcom",
                "0x1924" => "Solarflare / AMD",
                "0x1077" => "QLogic",
                "0x19a2" => "Emulex",
                "0x1d6a" => "Aquantia / Marvell",
                "0x11ab" => "Marvell",
                "0x14c1" => "Myricom",
                "0x15ad" => "VMware",
                _ => vendor_id.as_str(),
            };
            let category = match class_hex.get(0..6).unwrap_or("") {
                "0x0200" => "Ethernet controller",
                "0x0100" | "0x0106" | "0x0108" => "Mass storage controller",
                "0x0300" => "Display controller",
                "0x0600" | "0x0601" | "0x0604" => "Bridge",
                "0x0c03" => "USB controller",
                _ => "PCI device",
            };
            let dev_name = if !driver.is_empty() {
                format!("{category} ({driver})")
            } else {
                format!("{category} [{vendor_id}:{device_id}]")
            };
            let mut o = M2Message::new();
            o.add_u32(STD_ID, next_id);
            o.add_string(0x01, &slot); // Location
            o.add_string(STD_COMMENT, &dev_name); // std_descr
            o.add_u32(0x0D, 1); // Type = PCI
            o.add_string(0x02, vendor_name);
            o.add_string(0x03, &dev_name);
            o.add_string(0x0E, category);
            o.add_string(0x08, &vendor_id);
            o.add_string(0x09, &device_id);
            if irq > 0 {
                o.add_u32(0x0F, irq);
            }
            if !driver.is_empty() {
                o.add_string(0x0C, &driver);
            }
            o.add_u32(0x0B, 0xFFFF_FFFF); // Parent = none
            objs.push(o);
            next_id += 1;
        }
    }

    // 2. Enumerate USB devices from /sys/bus/usb/devices
    if let Ok(rd) = std::fs::read_dir("/sys/bus/usb/devices") {
        let mut devs: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| !n.contains(':'))
            .collect();
        devs.sort();
        for dev in devs {
            let base = format!("/sys/bus/usb/devices/{dev}");
            let read_trim = |f: &str| -> String {
                std::fs::read_to_string(format!("{base}/{f}"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            let vid = read_trim("idVendor");
            if vid.is_empty() {
                continue;
            }
            let pid = read_trim("idProduct");
            let mfr = read_trim("manufacturer");
            let prod = read_trim("product");
            let speed = read_trim("speed");
            let ver = read_trim("version");
            let mut o = M2Message::new();
            o.add_u32(STD_ID, next_id);
            o.add_string(0x01, &dev);
            o.add_string(STD_COMMENT, if prod.is_empty() { &dev } else { &prod });
            o.add_u32(0x0D, 0); // Type = USB
            o.add_string(0x02, if mfr.is_empty() { &vid } else { &mfr });
            o.add_string(0x03, if prod.is_empty() { &pid } else { &prod });
            o.add_string(0x08, format!("0x{vid}"));
            o.add_string(0x09, format!("0x{pid}"));
            if !speed.is_empty() {
                o.add_string(0x05, format!("{speed} Mbps"));
            }
            if !ver.is_empty() {
                o.add_string(0x07, &ver);
            }
            o.add_u32(0x0B, 0xFFFF_FFFF);
            objs.push(o);
            next_id += 1;
        }
    }

    list_reply(msg, objs)
}

pub(crate) fn handle_resources_cpu<B: SystemBackend>(
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let mut objs = Vec::new();
    if let Ok(stat) = std::fs::read_to_string("/proc/stat") {
        for line in stat.lines() {
            if !line.starts_with("cpu") || line.starts_with("cpu ") {
                continue;
            }
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() < 8 {
                continue;
            }
            let name = toks[0];
            let idx: u32 = name.trim_start_matches("cpu").parse().unwrap_or(0);
            let nums: Vec<u64> = toks[1..].iter().filter_map(|s| s.parse().ok()).collect();
            let user = nums.first().copied().unwrap_or(0);
            let nice = nums.get(1).copied().unwrap_or(0);
            let sys = nums.get(2).copied().unwrap_or(0);
            let idle = nums.get(3).copied().unwrap_or(0);
            let iowait = nums.get(4).copied().unwrap_or(0);
            let irq = nums.get(5).copied().unwrap_or(0);
            let softirq = nums.get(6).copied().unwrap_or(0);
            let total = (user + nice + sys + idle + iowait + irq + softirq).max(1);
            let busy = user + nice + sys + irq + softirq;
            let load_pct = ((busy * 100) / total).min(100) as u32;
            let irq_pct = (((irq + softirq) * 100) / total).min(100) as u32;
            let disk_pct = ((iowait * 100) / total).min(100) as u32;

            let mut o = M2Message::new();
            o.add_u32(STD_ID, idx + 1);
            o.add_string(STD_NAME, name);
            o.add_u32(0x09, load_pct);
            o.add_u32(0x1F, irq_pct);
            o.add_u32(0x20, disk_pct);
            objs.push(o);
        }
    }
    if objs.is_empty() {
        let count = {
            let g = engine.lock().expect("engine mutex poisoned");
            g.backend().resources().cpu_count.max(1)
        };
        for i in 0..count {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, (i + 1) as u32);
            o.add_string(STD_NAME, format!("cpu{i}"));
            o.add_u32(0x09, 1);
            o.add_u32(0x1F, 0);
            o.add_u32(0x20, 0);
            objs.push(o);
        }
    }
    list_reply(msg, objs)
}

pub(crate) fn handle_resources_irq<B: SystemBackend>(
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let ifaces = {
        let g = engine.lock().expect("engine mutex poisoned");
        g.backend().list_interfaces()
    };
    let mut objs = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/interrupts") {
        let mut lines = raw.lines();
        let cpu_cols = lines
            .next()
            .map(|h| {
                h.split_whitespace()
                    .filter(|t| t.starts_with("CPU"))
                    .count()
            })
            .unwrap_or(1)
            .max(1);
        for line in lines {
            let trimmed = line.trim();
            let Some((irq_str, rest)) = trimmed.split_once(':') else {
                continue;
            };
            let Ok(irq_num) = irq_str.trim().parse::<u32>() else {
                continue;
            };
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() < cpu_cols {
                continue;
            }
            let mut total = 0u64;
            let mut best_cpu = 0u32;
            let mut best_cnt = 0u64;
            for (c, tok) in toks.iter().enumerate().take(cpu_cols) {
                let v: u64 = tok.parse().unwrap_or(0);
                total = total.saturating_add(v);
                if v > best_cnt {
                    best_cnt = v;
                    best_cpu = c as u32;
                }
            }
            let desc = toks[cpu_cols..].join(" ");
            let mut user_msgs = Vec::new();
            for (idx, iface) in ifaces.iter().enumerate() {
                if desc.contains(&iface.name) {
                    let mut u = M2Message::new();
                    u.add_u32(0x01, (idx + 1) as u32);
                    user_msgs.push(u);
                }
            }
            if user_msgs.is_empty() && !desc.is_empty() {
                let mut u = M2Message::new();
                u.add_string(0x02, &desc);
                user_msgs.push(u);
            }
            let mut o = M2Message::new();
            o.add_u32(STD_ID, irq_num + 1);
            o.add_u32(0x0D, irq_num);
            if !user_msgs.is_empty() {
                o.add_msg_array(0x0F, user_msgs);
            }
            o.add_u32(0x12, 0xFFFF_FFFF); // CPU = auto
            o.add_u32(0x11, best_cpu); // Active CPU
            o.add_u32(0x10, total.min(u32::MAX as u64) as u32); // Count
            o.add_bool(0x14, true); // read-only flag
            objs.push(o);
        }
    }
    list_reply(msg, objs)
}

pub(crate) fn handle_resources_rps<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let ifaces = {
        let g = engine.lock().expect("engine mutex poisoned");
        g.backend().list_interfaces()
    };
    match cmd {
        STD_LIST => {
            let mut objs = Vec::new();
            for (idx, iface) in ifaces.iter().enumerate() {
                let rps_path = format!("/sys/class/net/{}/queues/rx-0/rps_cpus", iface.name);
                let enabled = std::fs::read_to_string(&rps_path)
                    .ok()
                    .map(|s| s.trim().chars().any(|c| c != '0' && c != ','))
                    .unwrap_or(false);
                let mut o = M2Message::new();
                o.add_u32(STD_ID, (idx + 1) as u32);
                o.add_bool(STD_DISABLED, !enabled);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if let Some(disabled) = msg.get_bool(STD_DISABLED) {
                let mask = if disabled { "0\n" } else { "f\n" };
                for &id in &ids {
                    if let Some(iface) = crate::find_iface_by_id(&ifaces, id) {
                        let qdir = format!("/sys/class/net/{}/queues", iface.name);
                        if let Ok(rd) = std::fs::read_dir(&qdir) {
                            for ent in rd.flatten() {
                                let qn = ent.file_name().to_string_lossy().to_string();
                                if qn.starts_with("rx-") {
                                    let _ = std::fs::write(ent.path().join("rps_cpus"), mask);
                                }
                            }
                        }
                    }
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tier 4: BGP ([44, 34]), Routing Filters ([44, 81]), Routing Tables ([44, 20]), IPsec Peers ([85, 4]), Torch ([45, 5]) ----

#[allow(dead_code)]
pub(crate) fn handle_bgp_connections<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("routing/bgp/connection")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, name);
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            if let Some(id) = msg.get_u32(STD_ID) {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let rows = g.backend().list_generic("routing/bgp/connection");
                if let Some(row) = rows.iter().find(|r| {
                    r.get(".id")
                        .map(|s| stable_obj_id(s) == id)
                        .unwrap_or(false)
                }) && let Some(rid) = row.get(".id").cloned()
                {
                    let _ = g.execute(
                        &format!("/routing bgp connection remove {rid}"),
                        &session.username,
                    );
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

#[allow(dead_code)]
pub(crate) fn handle_routing_filters<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("routing/filter/rule")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let chain = r.get("chain").map(String::as_str).unwrap_or("");
                let prefix = r.get("prefix").map(String::as_str).unwrap_or("0.0.0.0/0");
                let action = r.get("action").map(String::as_str).unwrap_or("accept");
                o.add_u32(STD_ID, id);
                o.add_string(0x2C5101, chain);
                o.add_string(0x2C5102, format!("if (dst in {prefix}) {{ {action}; }}"));
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_REMOVE => {
            if let Some(id) = msg.get_u32(STD_ID) {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let rows = g.backend().list_generic("routing/filter/rule");
                if let Some(row) = rows.iter().find(|r| {
                    r.get(".id")
                        .map(|s| stable_obj_id(s) == id)
                        .unwrap_or(false)
                }) && let Some(rid) = row.get(".id").cloned()
                {
                    let _ = g.execute(
                        &format!("/routing filter rule remove {rid}"),
                        &session.username,
                    );
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_routing_tables<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("routing/table")
            };
            let mut objs = Vec::new();
            let mut main_row = M2Message::new();
            main_row.add_u32(STD_ID, 1);
            main_row.add_string(STD_NAME, "main");
            main_row.add_bool(0x02, true);
            main_row.add_u32(0x04, 1); // usage: fib
            objs.push(main_row);
            for (idx, r) in rows.iter().enumerate() {
                let name = r.get("name").map(String::as_str).unwrap_or("");
                if name == "main" {
                    continue;
                }
                let mut o = M2Message::new();
                let raw_id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 2) as u32);
                let id = if raw_id <= 1 {
                    (idx + 2) as u32
                } else {
                    raw_id
                };
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, name);
                o.add_bool(0x02, r.get("fib").map(String::as_str) != Some("no"));
                o.add_u32(0x04, 1);
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(want) = msg.get_u32(STD_ID)
                    && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return base_reply(msg);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(name) = msg.get_text(STD_NAME) else {
                return error_reply(msg, ERR_FAILED, "Missing routing table name");
            };
            let fib = if msg.get_bool(0x02).unwrap_or(true) {
                "yes"
            } else {
                "no"
            };
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/routing table add name=\"{}\" fib={fib}", escape_q(&name)),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(2);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("routing/table");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Routing table not found");
                };
                let mut parts = Vec::new();
                if let Some(name) = msg.get_text(STD_NAME) {
                    parts.push(format!("name=\"{}\"", escape_q(&name)));
                }
                if let Some(fib) = msg.get_bool(0x02) {
                    parts.push(format!("fib={}", if fib { "yes" } else { "no" }));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/routing table set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("routing/table");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Routing table not found");
                };
                if let Err(e) =
                    g.execute(&format!("/routing table remove {rid}"), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn encode_torch_snapshot(
    snap: &openros_daemons::torch::TorchSnapshot,
) -> Vec<M2Message> {
    let mut objs = Vec::with_capacity(snap.rows.len());
    for row in &snap.rows {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, row.id);
        if let Some(ep) = row.eth_proto {
            o.add_u32(0x08, u32::from(ep));
        }
        if let Some(ip_proto) = row.ip_proto {
            o.add_u32(0x09, u32::from(ip_proto));
        }
        match row.src_ip {
            Some(std::net::IpAddr::V4(v4)) => {
                o.add_u32(0x02, ipv4_to_le_u32(v4));
            }
            Some(std::net::IpAddr::V6(v6)) => {
                o.add_ip6(0x12, v6.octets());
            }
            None => {}
        }
        if let Some(sp) = row.src_port {
            o.add_u32(0x0A, u32::from(sp));
        }
        match row.dst_ip {
            Some(std::net::IpAddr::V4(v4)) => {
                o.add_u32(0x05, ipv4_to_le_u32(v4));
            }
            Some(std::net::IpAddr::V6(v6)) => {
                o.add_ip6(0x14, v6.octets());
            }
            None => {}
        }
        if let Some(dp) = row.dst_port {
            o.add_u32(0x0B, u32::from(dp));
        }
        if let Some(vlan) = row.vlan_id {
            o.add_u32(0x0C, u32::from(vlan));
        }
        if let Some(dscp) = row.dscp {
            o.add_u32(0x16, u32::from(dscp));
        }
        o.add_u32(0x0E, row.tx_bps.min(u32::MAX as u64) as u32);
        o.add_u32(0x0F, row.rx_bps.min(u32::MAX as u64) as u32);
        o.add_u32(0x10, row.tx_pps);
        o.add_u32(0x11, row.rx_pps);
        objs.push(o);
    }
    // WinBox 4 Torch statusbar reads Total Tx/Rx bps & packet rates from the last row object
    if let Some(last) = objs.last_mut() {
        last.add_u32(0x18, snap.total_tx_bps.min(u32::MAX as u64) as u32);
        last.add_u32(0x19, snap.total_rx_bps.min(u32::MAX as u64) as u32);
        last.add_u32(0x1A, snap.total_tx_pps);
        last.add_u32(0x1B, snap.total_rx_pps);
    }
    objs
}

fn parse_torch_filter(msg: &M2Message) -> openros_daemons::torch::TorchFilter {
    let show_src_ip = msg.get_bool(0x64).unwrap_or(true);
    let src_ipv4 = if show_src_ip {
        let net = msg
            .get_u32(0x02)
            .map(le_u32_to_ipv4)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mask = msg
            .get_u32(0x03)
            .map(|raw| u32::from(le_u32_to_ipv4(raw)))
            .unwrap_or(0);
        let invert = msg.get_bool(0xC8).unwrap_or(false);
        if mask != 0 || invert {
            Some((net, mask, invert))
        } else {
            None
        }
    } else {
        None
    };

    let show_dst_ip = msg.get_bool(0x65).unwrap_or(true);
    let dst_ipv4 = if show_dst_ip {
        let net = msg
            .get_u32(0x05)
            .map(le_u32_to_ipv4)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mask = msg
            .get_u32(0x06)
            .map(|raw| u32::from(le_u32_to_ipv4(raw)))
            .unwrap_or(0);
        let invert = msg.get_bool(0xC9).unwrap_or(false);
        if mask != 0 || invert {
            Some((net, mask, invert))
        } else {
            None
        }
    } else {
        None
    };

    let show_src_ip6 = msg.get_bool(0x69).unwrap_or(true);
    let src_ipv6 = if show_src_ip6 {
        let net = msg
            .get_ip6(0x12)
            .map(std::net::Ipv6Addr::from)
            .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
        let pfx = msg.get_u32(0x13).unwrap_or(0).min(128) as u8;
        let invert = msg.get_bool(0xCA).unwrap_or(false);
        if pfx != 0 || invert {
            Some((net, pfx, invert))
        } else {
            None
        }
    } else {
        None
    };

    let show_dst_ip6 = msg.get_bool(0x6A).unwrap_or(true);
    let dst_ipv6 = if show_dst_ip6 {
        let net = msg
            .get_ip6(0x14)
            .map(std::net::Ipv6Addr::from)
            .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
        let pfx = msg.get_u32(0x15).unwrap_or(0).min(128) as u8;
        let invert = msg.get_bool(0xCB).unwrap_or(false);
        if pfx != 0 || invert {
            Some((net, pfx, invert))
        } else {
            None
        }
    } else {
        None
    };

    let show_mac_proto = msg.get_bool(0x6B).unwrap_or(true);
    let mac_proto = if show_mac_proto {
        msg.get_u32(0x08)
            .filter(|&v| v != 3 && v <= 0xFFFF)
            .map(|v| v as u16)
    } else {
        None
    };

    let show_ip_proto = msg.get_bool(0x66).unwrap_or(true);
    let ip_proto = if show_ip_proto {
        msg.get_u32(0x09)
            .filter(|&v| v != 256 && v <= 255)
            .map(|v| v as u8)
    } else {
        None
    };

    let show_port = msg.get_bool(0x67).unwrap_or(true);
    let port = if show_port {
        msg.get_u32(0x0A)
            .filter(|&v| v != 0 && v <= 65535)
            .map(|v| v as u16)
    } else {
        None
    };

    let show_vlan = msg.get_bool(0x68).unwrap_or(true);
    let vlan = if show_vlan {
        msg.get_u32(0x0C)
            .filter(|&v| v != 65535 && v <= 4095)
            .map(|v| v as u16)
    } else {
        None
    };

    let show_dscp = msg.get_bool(0x6C).unwrap_or(true);
    let dscp = if show_dscp {
        msg.get_u32(0x16)
            .filter(|&v| v != 255 && v <= 63)
            .map(|v| v as u8)
    } else {
        None
    };

    openros_daemons::torch::TorchFilter {
        show_src_ip,
        src_ipv4,
        show_dst_ip,
        dst_ipv4,
        show_src_ip6,
        src_ipv6,
        show_dst_ip6,
        dst_ipv6,
        show_mac_proto,
        mac_proto,
        show_ip_proto,
        ip_proto,
        show_port,
        port,
        show_vlan,
        vlan,
        show_dscp,
        dscp,
    }
}

pub(crate) fn handle_torch<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        1 | STD_START => {
            let iface_id = msg.get_u32(0x01).unwrap_or(1);
            let iface_name = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let ifaces = guard.backend().list_interfaces();
                ifaces
                    .get(iface_id.saturating_sub(1) as usize)
                    .or_else(|| ifaces.first())
                    .map(|i| i.name.clone())
                    .unwrap_or_else(|| "ether1".to_string())
            };
            let timeout_ms = msg
                .get_u32(0x00FE_0011)
                .unwrap_or(3000)
                .clamp(1000, 3_600_000);
            let filter = parse_torch_filter(msg);
            // Cap concurrent Torch captures per WinBox session
            while session.torch_tasks.len() >= 4 {
                if let Some((&oldest_id, _)) = session.torch_tasks.iter().next() {
                    if let Some(old) = session.torch_tasks.remove(&oldest_id) {
                        old.stop();
                    }
                } else {
                    break;
                }
            }
            match openros_daemons::torch::LiveTorchHandle::start(
                iface_name,
                filter,
                std::time::Duration::from_millis(u64::from(timeout_ms)),
            ) {
                Ok(handle) => {
                    let task_id = session.next_task;
                    session.next_task = session.next_task.wrapping_add(1).max(1);
                    session.torch_tasks.insert(task_id, handle);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, task_id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_LIST => {
            let Some(task_id) = msg.get_u32(STD_ID) else {
                let mut rep = base_reply(msg);
                rep.add_msg_array(STD_OBJECTS, Vec::new());
                return rep;
            };
            let poll_res = match session.torch_tasks.get(&task_id) {
                Some(handle) => handle.poll(),
                None => return error_reply(msg, ERR_NO_ITEM, "The command is not running"),
            };
            match poll_res {
                Ok(snap) => {
                    let objs = encode_torch_snapshot(&snap);
                    let mut rep = base_reply(msg);
                    rep.add_msg_array(STD_OBJECTS, objs);
                    rep
                }
                Err(e) => {
                    if let Some(h) = session.torch_tasks.remove(&task_id) {
                        h.stop();
                    }
                    error_reply(msg, ERR_FAILED, &e)
                }
            }
        }
        2 | STD_CANCEL => {
            if let Some(task_id) = msg.get_u32(STD_ID) {
                if let Some(h) = session.torch_tasks.remove(&task_id) {
                    h.stop();
                }
            } else {
                for (_, h) in std::mem::take(&mut session.torch_tasks) {
                    h.stop();
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tier 5: Firewall Connections ([20, 32] / [20, 59]), Routing Rules ([44, 18]), IPsec Active Peers ([85, 9]) ----

#[derive(Clone, Copy)]
struct ConnSample {
    at: Instant,
    orig_bytes: u64,
    repl_bytes: u64,
    orig_bps: u64,
    repl_bps: u64,
}

type ConnRateCache = HashMap<String, ConnSample>;

fn connection_key(r: &BTreeMap<String, String>) -> String {
    format!(
        "{}|{}|{}|{}",
        r.get("protocol").map(String::as_str).unwrap_or(""),
        r.get("src-address").map(String::as_str).unwrap_or(""),
        r.get("dst-address").map(String::as_str).unwrap_or(""),
        r.get("icmp-id").map(String::as_str).unwrap_or("")
    )
}

fn connection_sample_rates(
    prev: Option<&ConnSample>,
    now: Instant,
    orig_bytes: u64,
    repl_bytes: u64,
) -> (u64, u64) {
    let Some(p) = prev else {
        return (0, 0);
    };
    let dt = now.saturating_duration_since(p.at).as_secs_f64();
    if dt <= 0.05 {
        return (p.orig_bps, p.repl_bps);
    }
    let orig_bps = (orig_bytes.saturating_sub(p.orig_bytes) as f64 * 8.0 / dt) as u64;
    let repl_bps = (repl_bytes.saturating_sub(p.repl_bytes) as f64 * 8.0 / dt) as u64;
    (orig_bps, repl_bps)
}

fn encode_connection_obj(
    idx: usize,
    r: &BTreeMap<String, String>,
    now: Instant,
    prev: Option<&ConnSample>,
) -> (M2Message, ConnSample) {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, (idx + 1) as u32);
    let proto_num = match r.get("protocol").map(String::as_str) {
        Some("tcp") => 6,
        Some("udp") => 17,
        Some("icmp") => 1,
        _ => 0,
    };
    o.add_u32(0x01, proto_num);
    if let Some(src) = r.get("src-address") {
        let (ip_s, port_s) = src.rsplit_once(':').unwrap_or((src, ""));
        if let Ok(ip) = Ipv4Addr::from_str(ip_s) {
            o.add_u32(0x07, ipv4_to_le_u32(ip));
        }
        if let Ok(p) = port_s.parse::<u32>() {
            o.add_u32(0x09, p);
        }
    }
    if let Some(dst) = r.get("dst-address") {
        let (ip_s, port_s) = dst.rsplit_once(':').unwrap_or((dst, ""));
        if let Ok(ip) = Ipv4Addr::from_str(ip_s) {
            o.add_u32(0x08, ipv4_to_le_u32(ip));
        }
        if let Ok(p) = port_s.parse::<u32>() {
            o.add_u32(0x0A, p);
        }
    }
    let reply_src = r.get("reply-src-address").or_else(|| r.get("dst-address"));
    if let Some(src) = reply_src {
        let (ip_s, port_s) = src.rsplit_once(':').unwrap_or((src, ""));
        if let Ok(ip) = Ipv4Addr::from_str(ip_s) {
            o.add_u32(0x0B, ipv4_to_le_u32(ip));
        }
        if let Ok(p) = port_s.parse::<u32>() {
            o.add_u32(0x0D, p);
        }
    }
    let reply_dst = r.get("reply-dst-address").or_else(|| r.get("src-address"));
    if let Some(dst) = reply_dst {
        let (ip_s, port_s) = dst.rsplit_once(':').unwrap_or((dst, ""));
        if let Ok(ip) = Ipv4Addr::from_str(ip_s) {
            o.add_u32(0x0C, ipv4_to_le_u32(ip));
        }
        if let Ok(p) = port_s.parse::<u32>() {
            o.add_u32(0x0E, p);
        }
    }
    if let Some(st) = r.get("state") {
        o.add_string(0x16, st);
        let tcp_code = match st.to_ascii_lowercase().as_str() {
            "syn_sent" => 1,
            "syn_recv" => 2,
            "established" => 3,
            "fin_wait" => 4,
            "close_wait" => 5,
            "last_ack" => 6,
            "time_wait" => 7,
            "close" => 8,
            "listen" => 9,
            _ => 0,
        };
        if tcp_code > 0 {
            o.add_u32(0x0F, tcp_code);
        }
    }
    if let Some(t) = r
        .get("timeout")
        .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
    {
        o.add_u32(0x17, t);
    }
    let num = |key: &str| r.get(key).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let orig_bytes = num("orig-bytes");
    let repl_bytes = num("repl-bytes");
    let orig_packets = num("orig-packets");
    let repl_packets = num("repl-packets");
    let (orig_bps, repl_bps) = connection_sample_rates(prev, now, orig_bytes, repl_bytes);
    o.add_u64(0x20, orig_bytes);
    o.add_u64(0x24, repl_bytes);
    o.add_u64(0x1F, orig_packets);
    o.add_u64(0x23, repl_packets);
    o.add_u64(0x29, orig_bps);
    o.add_u64(0x2A, repl_bps);
    o.add_bool(0x03, true); // seen-reply
    o.add_bool(0x04, true); // assured
    o.add_bool(0x05, true); // confirmed
    (
        o,
        ConnSample {
            at: now,
            orig_bytes,
            repl_bytes,
            orig_bps,
            repl_bps,
        },
    )
}

pub(crate) fn handle_firewall_connections<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let rows = {
        let mut g = engine.lock().expect("engine mutex poisoned");
        g.execute("/ip firewall connection print", &session.username)
            .map(|o| o.rows)
            .unwrap_or_default()
    };
    static CONN_RATES: OnceLock<Mutex<ConnRateCache>> = OnceLock::new();
    let now = Instant::now();
    let cache = CONN_RATES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache_guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    let mut seen = HashSet::with_capacity(rows.len());
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let key = connection_key(r);
        let (o, sample) = encode_connection_obj(idx, r, now, cache_guard.get(&key));
        cache_guard.insert(key.clone(), sample);
        seen.insert(key);
        objs.push(o);
    }
    cache_guard.retain(|k, _| seen.contains(k));
    list_reply(msg, objs)
}

pub(crate) fn handle_routing_rules<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("routing/rule")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                o.add_u32(STD_ID, id);
                let act_code = match r.get("action").map(String::as_str) {
                    Some("drop") => 1,
                    Some("unreachable") => 2,
                    _ => 0,
                };
                o.add_u32(0x07, act_code);
                if let Some(tbl) = r.get("table") {
                    o.add_string(STD_NAME, tbl);
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut parts = Vec::new();
            let act = match msg.get_u32(0x07).unwrap_or(0) {
                1 => "drop",
                2 => "unreachable",
                3 => "lookup-only-in-table",
                _ => "lookup",
            };
            parts.push(format!("action={act}"));
            if let Some(tbl) = msg.get_text(STD_NAME).filter(|s| !s.is_empty()) {
                parts.push(format!("table=\"{}\"", escape_q(&tbl)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/routing rule add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("routing/rule");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Routing rule not found");
                };
                let mut parts = Vec::new();
                if let Some(act_code) = msg.get_u32(0x07) {
                    let act = match act_code {
                        1 => "drop",
                        2 => "unreachable",
                        3 => "lookup-only-in-table",
                        _ => "lookup",
                    };
                    parts.push(format!("action={act}"));
                }
                if let Some(tbl) = msg.get_text(STD_NAME) {
                    parts.push(format!("table=\"{}\"", escape_q(&tbl)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/routing rule set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("routing/rule");
            for &id in &ids {
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(&format!("/routing rule remove {rid}"), &session.username);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tier 6: Neighbors ([10,1]), Bridge VLANs ([16,13]), Bridge Hosts ([16,3]), IPv6 Neighbors ([20,38]), IPv6 Firewall ([20,42]/[20,48]) ----

pub(crate) fn handle_neighbors<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let (rows, ifaces, addrs, arps) = {
        let mut g = engine.lock().expect("engine mutex poisoned");
        let rows = g
            .execute("/ip neighbor print", &session.username)
            .map(|o| o.rows)
            .unwrap_or_default();
        let b = g.backend();
        (rows, b.list_interfaces(), b.list_addresses(), b.list_arp())
    };
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, (idx + 1) as u32);
        let remote_if = r.get("interface").map(String::as_str).unwrap_or("");
        let peer_ip = r.get("address").and_then(|s| Ipv4Addr::from_str(s).ok());
        let peer_mac = r.get("mac-address").map(|s| s.to_ascii_lowercase());

        // Resolve LOCAL receiving interface (u4): exact local name -> ARP match -> subnet match -> ether1
        let local_pos = ifaces
            .iter()
            .position(|i| i.name == remote_if)
            .or_else(|| {
                peer_mac.as_deref().and_then(|pm| {
                    arps.iter()
                        .find(|a| a.mac_address.to_ascii_lowercase() == pm)
                        .and_then(|a| ifaces.iter().position(|i| i.name == a.interface))
                })
            })
            .or_else(|| {
                peer_ip.and_then(|ip| {
                    addrs.iter().find_map(|a| {
                        if let Some((std::net::IpAddr::V4(lip), pfx)) =
                            openros_model::Value::parse_cidr(&a.address)
                        {
                            let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                            if (u32::from(ip) & mask) == (u32::from(lip) & mask) {
                                return ifaces.iter().position(|i| i.name == a.interface);
                            }
                        }
                        None
                    })
                })
            })
            .or(if !ifaces.is_empty() { Some(0) } else { None });
        if let Some(pos) = local_pos {
            o.add_u32(0x04, (pos + 1) as u32);
        }
        if !remote_if.is_empty() {
            o.add_string(0x0F, remote_if); // Remote Interface Name (sf)
        }
        if let Some(ip) = peer_ip {
            o.add_u32(0x01, ipv4_to_le_u32(ip));
        }
        if let Some(mac) = r.get("mac-address") {
            let bytes: Vec<u8> = mac
                .split(':')
                .filter_map(|p| u8::from_str_radix(p, 16).ok())
                .collect();
            if bytes.len() == 6 {
                o.add_raw(0x02, bytes);
            }
        }
        if let Some(id) = r.get("identity") {
            o.add_string(0x06, id);
        }
        if let Some(ver) = r.get("version") {
            o.add_string(0x07, ver);
        }
        if let Some(plat) = r.get("platform") {
            o.add_string(0x08, plat);
        }
        if let Some(board) = r.get("board").filter(|s| !s.is_empty()) {
            o.add_string(0x0C, board);
        }
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn encode_vlan_id_ranges(raw: &str) -> Vec<u32> {
    // WinBox 4 multinumberrange (without id2) encodes interleaved [lo1, hi1, lo2, hi2, ...] pairs
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                out.push(lo.min(hi));
                out.push(lo.max(hi));
            }
        } else if let Ok(v) = part.parse::<u32>() {
            out.push(v);
            out.push(v);
        }
    }
    out
}

fn decode_vlan_id_ranges(arr: &[u32]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < arr.len() {
        let lo = arr[i];
        let hi = if i + 1 < arr.len() { arr[i + 1] } else { lo };
        if lo == hi {
            parts.push(lo.to_string());
        } else {
            parts.push(format!("{lo}-{hi}"));
        }
        i += 2;
    }
    parts.join(",")
}

fn encode_bridge_vlan_obj(
    idx: usize,
    r: &std::collections::BTreeMap<String, String>,
    ifaces: &[openros_sys::InterfaceRecord],
    ports: &[openros_sys::BridgePortRecord],
    sub_vlans: &[openros_sys::VlanRecord],
) -> M2Message {
    let iface_id = |name: &str| -> Option<u32> {
        ifaces
            .iter()
            .position(|i| i.name == name)
            .map(|p| (p + 1) as u32)
    };
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    let br_name = r.get("bridge").map(String::as_str).unwrap_or("");
    if let Some(bid) = iface_id(br_name) {
        o.add_u32(0x02, bid);
    }
    let vids_raw = r.get("vlan-ids").map(String::as_str).unwrap_or("");
    let v_pairs = encode_vlan_id_ranges(vids_raw);
    if !v_pairs.is_empty() {
        o.add_u32_array(0x01, v_pairs);
    }
    let disabled = r.get("disabled").map(String::as_str) == Some("yes");
    let mut cur_tagged: Vec<u32> = Vec::new();
    let mut cur_untagged: Vec<u32> = Vec::new();
    if let Some(tagged) = r.get("tagged") {
        let ids: Vec<u32> = tagged
            .split(',')
            .filter_map(|n| iface_id(n.trim()))
            .collect();
        if !ids.is_empty() {
            if !disabled {
                cur_tagged.extend(&ids);
            }
            o.add_u32_array(0x03, ids);
        }
    }
    if let Some(untagged) = r.get("untagged") {
        let ids: Vec<u32> = untagged
            .split(',')
            .filter_map(|n| iface_id(n.trim()))
            .collect();
        if !ids.is_empty() {
            if !disabled {
                cur_untagged.extend(&ids);
            }
            o.add_u32_array(0x04, ids);
        }
    }
    if !disabled && !br_name.is_empty() {
        let expanded = openros_sys::expand_vlan_ids(vids_raw);
        // Include dynamic bridge CPU tagged membership if an enabled /interface vlan uses this bridge+VID
        if let Some(bid) = iface_id(br_name)
            && sub_vlans
                .iter()
                .any(|v| !v.disabled && v.interface == br_name && expanded.contains(&v.vlan_id))
            && !cur_tagged.contains(&bid)
        {
            cur_tagged.push(bid);
        }
        // Include dynamic untagged membership from bridge ports whose PVID matches
        for p in ports {
            if !p.disabled
                && p.bridge == br_name
                && p.frame_types != "admit-only-vlan-tagged"
                && expanded.contains(&p.pvid)
                && let Some(pid) = iface_id(&p.interface)
                && !cur_tagged.contains(&pid)
                && !cur_untagged.contains(&pid)
            {
                cur_untagged.push(pid);
            }
        }
        if !cur_tagged.is_empty() {
            o.add_u32_array(0x05, cur_tagged);
        }
        if !cur_untagged.is_empty() {
            o.add_u32_array(0x06, cur_untagged);
        }
    }
    o.add_bool(STD_DISABLED, disabled);
    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    o
}

pub(crate) fn handle_bridge_vlans<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (rows, ifaces, ports, sub_vlans) = {
                let g = engine.lock().expect("engine mutex poisoned");
                let b = g.backend();
                (
                    b.list_generic("interface/bridge/vlan"),
                    b.list_interfaces(),
                    b.list_bridge_ports(),
                    b.list_vlans(),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(idx, r)| encode_bridge_vlan_obj(idx, r, &ifaces, &ports, &sub_vlans))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let (rows, ifaces, ports, sub_vlans) = {
                let g = engine.lock().expect("engine mutex poisoned");
                let b = g.backend();
                (
                    b.list_generic("interface/bridge/vlan"),
                    b.list_interfaces(),
                    b.list_bridge_ports(),
                    b.list_vlans(),
                )
            };
            let Some((idx, r)) = rows.iter().enumerate().find(|(i, row)| {
                row.get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*i + 1) as u32)
                    == id
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Bridge VLAN entry not found");
            };
            let mut rep = base_reply(msg);
            for (k, v) in encode_bridge_vlan_obj(idx, r, &ifaces, &ports, &sub_vlans).fields {
                rep.fields.push((k, v));
            }
            rep
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let br_id = msg.get_u32(0x02).unwrap_or(0);
            let Some(br) = crate::find_iface_by_id(&ifaces, br_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Bridge not found");
            };
            let vlan_ids = msg
                .get_u32_array(0x01)
                .map(decode_vlan_id_ranges)
                .unwrap_or_default();
            if vlan_ids.is_empty() {
                return error_reply(msg, ERR_FAILED, "Missing vlan-ids");
            }
            let resolve_list = |arr: &[u32]| -> String {
                arr.iter()
                    .filter_map(|&id| crate::find_iface_by_id(&ifaces, id))
                    .map(|i| i.name.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let mut parts = vec![
                format!("bridge={}", br.name),
                format!("vlan-ids={vlan_ids}"),
            ];
            if let Some(arr) = msg.get_u32_array(0x03) {
                parts.push(format!("tagged=\"{}\"", resolve_list(arr)));
            }
            if let Some(arr) = msg.get_u32_array(0x04) {
                parts.push(format!("untagged=\"{}\"", resolve_list(arr)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
            }
            let cmd_str = format!("/interface bridge vlan add {}", parts.join(" "));
            match g.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing bridge VLAN id");
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let rows = g.backend().list_generic("interface/bridge/vlan");
            let resolve_list = |arr: &[u32]| -> String {
                arr.iter()
                    .filter_map(|&id| crate::find_iface_by_id(&ifaces, id))
                    .map(|i| i.name.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            for &id in &ids {
                let Some(row) = rows.iter().enumerate().find_map(|(i, r)| {
                    let rid = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((i + 1) as u32);
                    (rid == id).then_some(r)
                }) else {
                    continue;
                };
                let Some(rid) = row.get(".id").cloned() else {
                    continue;
                };
                let mut parts = Vec::new();
                if let Some(br_id) = msg.get_u32(0x02)
                    && let Some(br) = crate::find_iface_by_id(&ifaces, br_id)
                {
                    parts.push(format!("bridge={}", br.name));
                }
                if let Some(arr) = msg.get_u32_array(0x01) {
                    let vids = decode_vlan_id_ranges(arr);
                    if !vids.is_empty() {
                        parts.push(format!("vlan-ids={vids}"));
                    }
                }
                if let Some(arr) = msg.get_u32_array(0x03) {
                    parts.push(format!("tagged=\"{}\"", resolve_list(arr)));
                }
                if let Some(arr) = msg.get_u32_array(0x04) {
                    parts.push(format!("untagged=\"{}\"", resolve_list(arr)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                }
                if !parts.is_empty() {
                    let cmd_str = format!("/interface bridge vlan set {rid} {}", parts.join(" "));
                    if let Err(e) = g.execute(&cmd_str, &session.username) {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing bridge VLAN id");
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("interface/bridge/vlan");
            for &id in &ids {
                if let Some(row) = rows.iter().enumerate().find_map(|(i, r)| {
                    let rid = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((i + 1) as u32);
                    (rid == id).then_some(r)
                }) && let Some(rid) = row.get(".id").cloned()
                    && let Err(e) = g.execute(
                        &format!("/interface bridge vlan remove {rid}"),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_bridge_hosts<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let (rows, ifaces) = {
        let mut g = engine.lock().expect("engine mutex poisoned");
        let rows = g
            .execute("/interface bridge host print", &session.username)
            .map(|o| o.rows)
            .unwrap_or_default();
        (rows, g.backend().list_interfaces())
    };
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, (idx + 1) as u32);
        if let Some(mac) = r.get("mac-address") {
            let bytes: Vec<u8> = mac
                .split(':')
                .filter_map(|p| u8::from_str_radix(p, 16).ok())
                .collect();
            if bytes.len() == 6 {
                o.add_raw(0x02, bytes);
            }
        }
        if let Some(iface) = r.get("on-interface")
            && let Some(pos) = ifaces.iter().position(|i| i.name == *iface)
        {
            o.add_u32(0x01, crate::stable_iface_id(&ifaces[pos].name));
        }
        if let Some(br) = r.get("bridge")
            && let Some(pos) = ifaces.iter().position(|i| i.name == *br)
        {
            o.add_u32(0x04, crate::stable_iface_id(&ifaces[pos].name));
        }
        o.add_bool(STD_DYNAMIC, true);
        objs.push(o);
    }
    list_reply(msg, objs)
}

pub(crate) fn handle_ipv6_neighbors<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let (rows, ifaces) = {
        let mut g = engine.lock().expect("engine mutex poisoned");
        let rows = g
            .execute("/ipv6 neighbor print", &session.username)
            .map(|o| o.rows)
            .unwrap_or_default();
        (rows, g.backend().list_interfaces())
    };
    let mut objs = Vec::new();
    for (idx, r) in rows.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, (idx + 1) as u32);
        if let Some(addr) = r.get("address") {
            o.add_string(0x01, addr);
        }
        if let Some(iface) = r.get("interface")
            && let Some(pos) = ifaces.iter().position(|i| i.name == *iface)
        {
            o.add_u32(0x02, crate::stable_iface_id(&ifaces[pos].name));
        }
        if let Some(mac) = r.get("mac-address") {
            let bytes: Vec<u8> = mac
                .split(':')
                .filter_map(|p| u8::from_str_radix(p, 16).ok())
                .collect();
            if bytes.len() == 6 {
                o.add_raw(0x03, bytes);
            }
        }
        if let Some(st) = r.get("status") {
            o.add_string(0x05, st);
        }
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn decode_port_ranges(arr: &[u32]) -> String {
    arr.iter()
        .map(|&v| {
            let lo = v & 0xFFFF;
            let hi = (v >> 16) & 0xFFFF;
            if hi == 0 || hi == lo {
                lo.to_string()
            } else {
                format!("{lo}-{hi}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn append_ipv6_fw_matchers(
    msg: &M2Message,
    ifaces: &[openros_sys::InterfaceRecord],
    parts: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(p) = msg.get_u32(0x03) {
        let pname = match p {
            1 => "icmp".to_string(),
            6 => "tcp".to_string(),
            17 => "udp".to_string(),
            47 => "gre".to_string(),
            58 => "icmpv6".to_string(),
            89 => "ospf".to_string(),
            112 => "vrrp".to_string(),
            other => other.to_string(),
        };
        parts.push(format!("protocol={pname}"));
    }
    if let Some(in_id) = msg.get_u32(0x04)
        && let Some(ifc) = crate::find_iface_by_id(ifaces, in_id)
    {
        parts.push(format!("in-interface={}", ifc.name));
    }
    if let Some(out_id) = msg.get_u32(0x05)
        && let Some(ifc) = crate::find_iface_by_id(ifaces, out_id)
    {
        parts.push(format!("out-interface={}", ifc.name));
    }
    if let Some(sp) = msg.get_text(0x06).filter(|s| !s.is_empty()) {
        parts.push(format!("src-port={sp}"));
    } else if let Some(arr) = msg.get_u32_array(0x06)
        && !arr.is_empty()
    {
        parts.push(format!("src-port={}", decode_port_ranges(arr)));
    }
    if let Some(dp) = msg.get_text(0x07).filter(|s| !s.is_empty()) {
        parts.push(format!("dst-port={dp}"));
    } else if let Some(arr) = msg.get_u32_array(0x07)
        && !arr.is_empty()
    {
        parts.push(format!("dst-port={}", decode_port_ranges(arr)));
    }
    if let Some(dp) = msg.get_text(0x08).filter(|s| !s.is_empty()) {
        parts.push(format!("dst-port={dp}"));
    } else if let Some(arr) = msg.get_u32_array(0x08)
        && !arr.is_empty()
    {
        parts.push(format!("dst-port={}", decode_port_ranges(arr)));
    }
    if let Some(sal) = msg.get_text(0x11).filter(|s| !s.is_empty()) {
        parts.push(format!("src-address-list=\"{}\"", escape_q(&sal)));
    }
    if let Some(dal) = msg.get_text(0x12).filter(|s| !s.is_empty()) {
        parts.push(format!("dst-address-list=\"{}\"", escape_q(&dal)));
    }
    // Reject any unsupported matcher field in 0x01..=0x26 so a rule is never silently widened
    for (fid, _) in &msg.fields {
        if (0x01..=0x26).contains(fid)
            && !matches!(fid, 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x11 | 0x12)
        {
            return Err(format!(
                "unsupported IPv6 firewall matcher field 0x{fid:02x} (refusing to widen rule)"
            ));
        }
    }
    Ok(())
}

pub(crate) fn handle_ipv6_firewall_table<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
    table: &str,
) -> M2Message {
    let menu = format!("ipv6/firewall/{table}");
    let counters = openros_firewall::read_nft_rule_counters();
    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic(&menu)
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let rid = r.get(".id").cloned().unwrap_or_default();
                let id = if rid.is_empty() {
                    (idx + 1) as u32
                } else {
                    stable_obj_id(&rid)
                };
                let next_id = rows
                    .get(idx + 1)
                    .and_then(|nr| nr.get(".id"))
                    .map(|s| stable_obj_id(s))
                    .unwrap_or(0xFFFF_FFFF);
                o.add_u32(STD_ID, id);
                o.add_u32(STD_NEXT, next_id);
                o.add_string(0x27, r.get("chain").map(String::as_str).unwrap_or("input"));
                if let Some(code) =
                    action_to_code(r.get("action").map(String::as_str).unwrap_or("accept"))
                {
                    o.add_u32(0x28, code);
                }
                if let Some(p) = r.get("protocol").and_then(|s| proto_to_num(s)) {
                    o.add_u32(0x03, p);
                }
                if let Some(sp) = r.get("src-port").filter(|s| !s.is_empty()) {
                    o.add_string(0x06, sp);
                }
                if let Some(dp) = r.get("dst-port").filter(|s| !s.is_empty()) {
                    o.add_string(0x07, dp);
                }
                if let Some(sal) = r.get("src-address-list").filter(|s| !s.is_empty()) {
                    o.add_string(0x11, sal);
                }
                if let Some(dal) = r.get("dst-address-list").filter(|s| !s.is_empty()) {
                    o.add_string(0x12, dal);
                }
                let (raw_pkts, raw_bytes) = counters.get(&rid).copied().unwrap_or((0, 0));
                let (off_pkts, off_bytes) = session
                    .fw_counter_offsets
                    .get(&rid)
                    .copied()
                    .unwrap_or((0, 0));
                o.add_u64(0x2710, raw_bytes.saturating_sub(off_bytes));
                o.add_u64(0x2711, raw_pkts.saturating_sub(off_pkts));
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let chain = msg.get_text(0x27).unwrap_or_else(|| {
                if table == "nat" {
                    "srcnat".into()
                } else {
                    "input".into()
                }
            });
            let action = match msg.get_u32(0x28) {
                Some(code) => match code_to_action(code) {
                    Some(act) => act,
                    None => {
                        return error_reply(
                            msg,
                            ERR_FAILED,
                            &format!("Unsupported IPv6 firewall action code {code}"),
                        );
                    }
                },
                None => "accept",
            };
            let ifaces = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_interfaces()
            };
            let mut parts = vec![format!(
                "/ipv6 firewall {table} add chain={chain} action={action}"
            )];
            if let Err(e) = append_ipv6_fw_matchers(msg, &ifaces, &mut parts) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT)
                && !c.is_empty()
            {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(&parts.join(" "), &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            for &id in &ids {
                let rows = g.backend().list_generic(&menu);
                if let Some(row) = rows.iter().find(|r| {
                    r.get(".id")
                        .map(|s| stable_obj_id(s) == id)
                        .unwrap_or(false)
                }) && let Some(rid) = row.get(".id").cloned()
                {
                    let mut parts = vec![format!("/ipv6 firewall {table} set {rid}")];
                    if let Some(c) = msg.get_text(0x27) {
                        parts.push(format!("chain={c}"));
                    }
                    if let Some(a) = msg.get_u32(0x28) {
                        let Some(act) = code_to_action(a) else {
                            return error_reply(
                                msg,
                                ERR_FAILED,
                                &format!("Unsupported IPv6 firewall action code {a}"),
                            );
                        };
                        parts.push(format!("action={act}"));
                    }
                    if let Err(e) = append_ipv6_fw_matchers(msg, &ifaces, &mut parts) {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        parts.push(format!("comment=\"{}\"", escape_q(&c)));
                    }
                    if parts.len() > 1
                        && let Err(e) = g.execute(&parts.join(" "), &session.username)
                    {
                        return error_reply(msg, ERR_FAILED, &e);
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
            for &id in &ids {
                let rows = g.backend().list_generic(&menu);
                if let Some(row) = rows.iter().find(|r| {
                    r.get(".id")
                        .map(|s| stable_obj_id(s) == id)
                        .unwrap_or(false)
                }) && let Some(rid) = row.get(".id").cloned()
                {
                    session.fw_counter_offsets.remove(&rid);
                    let _ = g.execute(
                        &format!("/ipv6 firewall {table} remove {rid}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        1 | 2 => {
            let ids = msg.get_target_ids();
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic(&menu)
            };
            for r in rows {
                if let Some(rid) = r.get(".id")
                    && (cmd == 1 || ids.contains(&stable_obj_id(rid)))
                    && let Some(&(pkts, bytes)) = counters.get(rid)
                {
                    session
                        .fw_counter_offsets
                        .insert(rid.clone(), (pkts, bytes));
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- System Clock ([24, 0]) & TimeZone dropdown ([24, 7]) ----

pub(crate) fn handle_system_timezones(msg: &M2Message, cmd: u32) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let objs: Vec<M2Message> = openros_sys::IANA_TIMEZONES
        .iter()
        .enumerate()
        .map(|(i, (name, _))| {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, (i + 1) as u32);
            o.add_string(STD_NAME, *name);
            o
        })
        .collect();
    list_reply(msg, objs)
}

fn clock_offset_secs<B: SystemBackend>(engine: &Engine<B>) -> i32 {
    let saved = engine
        .backend()
        .list_generic("system/clock")
        .into_iter()
        .next()
        .unwrap_or_default();
    let tz_name = saved
        .get("time-zone-name")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or("UTC");
    if tz_name.eq_ignore_ascii_case("manual") {
        saved
            .get("gmt-offset")
            .and_then(|s| openros_sys::parse_utc_offset(s))
            .unwrap_or(0)
    } else {
        openros_sys::timezone_offset_secs(tz_name).unwrap_or(0)
    }
}

pub(crate) fn handle_system_clock<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let saved = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("system/clock")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let tz_name = saved
                .get("time-zone-name")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "UTC".into());
            let offset_secs = if tz_name.eq_ignore_ascii_case("manual") {
                saved
                    .get("gmt-offset")
                    .and_then(|s| openros_sys::parse_utc_offset(s))
                    .unwrap_or(0)
            } else {
                openros_sys::timezone_offset_secs(&tz_name).unwrap_or(0)
            };
            let now_utc = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let local = (now_utc + i64::from(offset_secs)).max(0) as u64;
            let secs_of_day = (local % 86_400) as u32;
            let day_epoch = (local - (local % 86_400)).min(u32::MAX as u64) as u32;
            let mut rep = base_reply(msg);
            rep.add_u32(0x1E, secs_of_day); // Time (local seconds of day)
            rep.add_u32(0x1F, day_epoch); // Date (local midnight epoch)
            rep.add_bool(0x11, false); // Time Zone Autodetect
            rep.add_string(0x1A, &tz_name); // Time Zone Name
            rep.add_u32(0x1B, offset_secs as u32); // GMT Offset (signed seconds)
            rep.add_bool(0x16, false); // DST Active
            rep.add_u32(0x12, offset_secs as u32); // Manual Time Zone offset
            rep.add_u32(0x17, 0); // DST Delta
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut parts = Vec::new();
            if let Some(tz) = msg.get_text(0x1A).filter(|s| !s.is_empty()) {
                parts.push(format!("time-zone-name=\"{}\"", tz.replace('"', "\\\"")));
            }
            if let Some(raw_off) = msg.get_u32(0x12) {
                let off_i32 = raw_off as i32;
                parts.push(format!(
                    "gmt-offset={}",
                    openros_sys::format_utc_offset(off_i32)
                ));
            }
            let manual_time = msg.get_u32(0x1E);
            let manual_date = msg.get_u32(0x1F);
            if manual_time.is_some() || manual_date.is_some() {
                let saved = {
                    let g = engine.lock().expect("engine mutex poisoned");
                    g.backend()
                        .list_generic("system/clock")
                        .into_iter()
                        .next()
                        .unwrap_or_default()
                };
                let tz_name = msg
                    .get_text(0x1A)
                    .or_else(|| saved.get("time-zone-name").cloned())
                    .unwrap_or_else(|| "UTC".into());
                let off = openros_sys::timezone_offset_secs(&tz_name).unwrap_or(0);
                let now_utc = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let cur_local = (now_utc + i64::from(off)).max(0) as u64;
                let day = manual_date
                    .map(u64::from)
                    .unwrap_or(cur_local - (cur_local % 86_400));
                let sod = manual_time
                    .map(|v| u64::from(v) % 86_400)
                    .unwrap_or(cur_local % 86_400);
                let target_utc = ((day + sod) as i64 - i64::from(off)).max(0) as u64;
                let (d_str, t_str) = openros_sys::format_epoch_civil(target_utc as i64, off);
                parts.push(format!("date={d_str}"));
                parts.push(format!("time={t_str}"));
            }
            if !parts.is_empty() {
                let mut g = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = g.execute(
                    &format!("/system clock set {}", parts.join(" ")),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tier 7 WinBox 4 Windows: Note ([24,33]), Health ([24,29]/[24,14]), Watchdog ([129,1]), Supout ([24,25]), SNMP ([34]/[34,1]/[34,2]), Certificates ([19,1]), Netwatch ([51,1]) ----

pub(crate) fn handle_system_note<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let saved = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("system/note")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let mut rep = base_reply(msg);
            rep.add_bool(
                0x01,
                saved.get("show-at-login").map(String::as_str) != Some("no"),
            );
            rep.add_bool(
                0x03,
                saved.get("show-at-cli-login").map(String::as_str) != Some("no"),
            );
            rep.add_string(
                0x02,
                saved
                    .get("note")
                    .map(String::as_str)
                    .unwrap_or("OpenROS-Rust https://www.dionipe.id"),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut parts = Vec::new();
            if let Some(v) = msg.get_bool(0x01) {
                parts.push(format!("show-at-login={}", if v { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_bool(0x03) {
                parts.push(format!(
                    "show-at-cli-login={}",
                    if v { "yes" } else { "no" }
                ));
            }
            if let Some(n) = msg.get_text(0x02) {
                parts.push(format!("note=\"{}\"", n.replace('"', "\\\"")));
            }
            if !parts.is_empty() {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let _ = g.execute(
                    &format!("/system note set {}", parts.join(" ")),
                    &session.username,
                );
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_system_health(msg: &M2Message, cmd: u32, to: &[u32]) -> M2Message {
    if to == [24, 14] {
        let mut rep = base_reply(msg);
        rep.add_u32(0x0F, 0);
        return rep;
    }
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let mut objs = Vec::new();
    let mut id = 1u32;
    if let Ok(rd) = std::fs::read_dir("/sys/class/thermal") {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if fname.starts_with("thermal_zone")
                && let Ok(raw) = std::fs::read_to_string(ent.path().join("temp"))
                && let Ok(milli) = raw.trim().parse::<i64>()
            {
                let label = std::fs::read_to_string(ent.path().join("type"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(fname);
                let mut o = M2Message::new();
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, format!("{label}-temperature"));
                o.add_u32(0x01, (milli / 1000).max(0) as u32);
                o.add_u32(0x14, 1); // C
                objs.push(o);
                id += 1;
            }
        }
    }
    list_reply(msg, objs)
}

pub(crate) fn handle_system_watchdog<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let saved = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("system/watchdog")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let mut rep = base_reply(msg);
            rep.add_bool(
                0x01,
                saved.get("watchdog-timer").map(String::as_str) == Some("yes"),
            );
            let wa = saved
                .get("watch-address")
                .and_then(|s| std::net::Ipv4Addr::from_str(s).ok())
                .map(ipv4_to_le_u32)
                .unwrap_or(0);
            rep.add_u32(0x02, wa);
            rep.add_u32(0x04, 30_000); // 5m in 10ms units
            rep.add_u32(0x0C, 60); // 60s
            rep.add_bool(
                0x05,
                saved.get("automatic-supout").map(String::as_str) != Some("no"),
            );
            rep.add_bool(0x06, false);
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut parts = Vec::new();
            if let Some(v) = msg.get_bool(0x01) {
                parts.push(format!("watchdog-timer={}", if v { "yes" } else { "no" }));
            }
            if let Some(ip_u32) = msg.get_u32(0x02) {
                let ip = le_u32_to_ipv4(ip_u32);
                parts.push(format!(
                    "watch-address={}",
                    if ip.is_unspecified() {
                        String::new()
                    } else {
                        ip.to_string()
                    }
                ));
            }
            if let Some(v) = msg.get_bool(0x05) {
                parts.push(format!("automatic-supout={}", if v { "yes" } else { "no" }));
            }
            if !parts.is_empty() {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let _ = g.execute(
                    &format!("/system watchdog set {}", parts.join(" ")),
                    &session.username,
                );
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_supout<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd == STD_START || cmd == 1 {
        let name = msg
            .get_text(0x01)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "supout.rif".into());
        let mut g = engine.lock().expect("engine mutex poisoned");
        let _ = g.execute(
            &format!("/system sup-output name=\"{name}\""),
            &session.username,
        );
        let mut rep = base_reply(msg);
        rep.add_u32(0x01, 100);
        return rep;
    }
    let mut rep = base_reply(msg);
    rep.add_u32(0x01, 100);
    rep
}

pub(crate) fn handle_snmp_settings<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let saved = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("snmp")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let mut rep = base_reply(msg);
            rep.add_bool(
                0x01,
                saved.get("enabled").map(String::as_str) == Some("yes"),
            );
            rep.add_string(0x02, saved.get("contact").map(String::as_str).unwrap_or(""));
            rep.add_string(
                0x03,
                saved.get("location").map(String::as_str).unwrap_or(""),
            );
            rep.add_string(0x1E, "80003a8c044f524f53");
            rep.add_u32(0x11, 1); // trap-community public
            rep.add_u32(0x12, 1); // v2c
            rep.add_u32(0x1D, 1); // VRF main
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut parts = Vec::new();
            if let Some(en) = msg.get_bool(0x01) {
                parts.push(format!("enabled={}", if en { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(0x02) {
                parts.push(format!("contact=\"{}\"", c.replace('"', "\\\"")));
            }
            if let Some(l) = msg.get_text(0x03) {
                parts.push(format!("location=\"{}\"", l.replace('"', "\\\"")));
            }
            if !parts.is_empty() {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let _ = g.execute(&format!("/snmp set {}", parts.join(" ")), &session.username);
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_snmp_communities<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("snmp/community")
            };
            let mut objs = Vec::new();
            if rows.is_empty() {
                let mut def = M2Message::new();
                def.add_u32(STD_ID, 1);
                def.add_string(0x05, "public");
                def.add_u32(0x0F, 0); // none
                def.add_bool(0x06, true);
                def.add_bool(0x07, false);
                objs.push(def);
            } else {
                for (idx, r) in rows.iter().enumerate() {
                    let mut o = M2Message::new();
                    let id = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((idx + 1) as u32);
                    o.add_u32(STD_ID, id);
                    o.add_string(0x05, r.get("name").map(String::as_str).unwrap_or("public"));
                    o.add_u32(0x0F, 0);
                    o.add_bool(0x06, true);
                    o.add_bool(0x07, false);
                    o.add_bool(
                        STD_DISABLED,
                        r.get("disabled").map(String::as_str) == Some("yes"),
                    );
                    objs.push(o);
                }
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let name = msg.get_text(0x05).unwrap_or_else(|| "public".into());
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/snmp community add name=\"{}\"", name.replace('"', "\\\"")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("snmp/community");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "SNMP community not found");
                };
                let mut parts = Vec::new();
                if let Some(name) = msg.get_text(0x05) {
                    parts.push(format!("name=\"{}\"", escape_q(&name)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/snmp community set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("snmp/community");
            for &id in &ids {
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(&format!("/snmp community remove {rid}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_snmp_traps(msg: &M2Message, cmd: u32) -> M2Message {
    if cmd != STD_LIST {
        return base_reply(msg);
    }
    let mut o = M2Message::new();
    o.add_u32(STD_ID, 1);
    o.add_string(STD_NAME, "start-trap");
    list_reply(msg, vec![o])
}

const BUILTIN_TLS_CERT_ID: u32 = 0x7FFF_0001;
const BUILTIN_TLS_CERT_NAME: &str = "openros-tls";

fn encode_cert_obj(idx: usize, r: &std::collections::BTreeMap<String, String>) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    let name = r.get("name").map(String::as_str).unwrap_or("cert");
    let cn = r.get("common-name").map(String::as_str).unwrap_or(name);
    let has_cert = r.get("fingerprint").map(|s| !s.is_empty()).unwrap_or(false)
        || r.get("status").map(String::as_str) == Some("signed");
    let trusted = r.get("trusted").map(String::as_str) == Some("yes") || has_cert;

    o.add_u32(STD_ID, id);
    o.add_string(STD_NAME, name);
    // u5b (slot "type"): 1 = signed certificate with private key (required by OVPN/SSTP/IPsec dropdowns!), 0 = template
    o.add_u32(0x5B, if has_cert { 1 } else { 0 });
    o.add_u32(0x25, if has_cert { 8 } else { 16 });
    o.add_string(0x71, cn); // Common Name
    if let Some(v) = r.get("country").filter(|s| !s.is_empty()) {
        o.add_string(0x6C, v);
    }
    if let Some(v) = r.get("state").filter(|s| !s.is_empty()) {
        o.add_string(0x6D, v);
    }
    if let Some(v) = r.get("locality").filter(|s| !s.is_empty()) {
        o.add_string(0x6E, v);
    }
    if let Some(v) = r.get("organization").filter(|s| !s.is_empty()) {
        o.add_string(0x6F, v);
    }
    if let Some(v) = r.get("unit").filter(|s| !s.is_empty()) {
        o.add_string(0x70, v);
    }
    let ks = r
        .get("key-size")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(2048);
    o.add_u32(0x67, ks);
    let dv = r
        .get("days-valid")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(365);
    o.add_u32(0x75, dv);
    if let Some(fp) = r.get("fingerprint").filter(|s| !s.is_empty()) {
        o.add_string(0x74, fp);
    }
    // RouterOS 7 Certificate flags (K=b5c, A=bfb, I=b5f, T=bc) & Issuer (S8e)
    o.add_bool(0x5C, has_cert); // K (private key)
    o.add_bool(0xFB, has_cert); // A (authority)
    o.add_bool(0x5F, has_cert); // I (issued)
    o.add_bool(0x0C, trusted); // T (trusted)
    if has_cert {
        let issuer = r
            .get("issuer")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("CN={cn}"));
        o.add_string_array(0x8E, vec![issuer]);
    }
    o
}

fn builtin_tls_cert_obj() -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, BUILTIN_TLS_CERT_ID);
    o.add_string(STD_NAME, BUILTIN_TLS_CERT_NAME);
    o.add_u32(0x5B, 1); // signed cert with private key -> selectable in OVPN/SSTP/IPsec!
    o.add_u32(0x25, 8);
    o.add_string(0x71, "OpenROS-Rust");
    o.add_string(0x6F, "OpenROS-Rust");
    o.add_u32(0x67, 2048);
    o.add_u32(0x75, 3650);
    o.add_bool(0x5C, true); // K
    o.add_bool(0xFB, true); // A
    o.add_bool(0x5F, true); // I
    o.add_bool(0x0C, true); // T
    o.add_string_array(0x8E, vec!["CN=OpenROS-Rust".into()]);
    o
}

pub(crate) fn handle_certificates<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("certificate")
            };
            let mut objs = Vec::new();
            // Always expose built-in self-signed router certificate so OVPN/SSTP have a valid cert immediately
            if !rows
                .iter()
                .any(|r| r.get("name").map(String::as_str) == Some(BUILTIN_TLS_CERT_NAME))
            {
                objs.push(builtin_tls_cert_obj());
            }
            for (idx, r) in rows.iter().enumerate() {
                objs.push(encode_cert_obj(idx, r));
            }
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(want) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            if want == BUILTIN_TLS_CERT_ID {
                let mut rep = base_reply(msg);
                rep.fields.extend(builtin_tls_cert_obj().fields);
                return rep;
            }
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("certificate")
            };
            let Some((idx, row)) = rows.iter().enumerate().find(|(i, r)| {
                r.get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*i + 1) as u32)
                    == want
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Certificate not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode_cert_obj(idx, row).fields);
            rep
        }
        STD_ADD => {
            let name = msg.get_text(STD_NAME).unwrap_or_else(|| "cert1".into());
            let cn = msg
                .get_text(0x71)
                .or_else(|| msg.get_text(0x65))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| name.clone());
            let ks = msg.get_u32(0x67).unwrap_or(2048);
            let dv = msg.get_u32(0x75).unwrap_or(365);
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!(
                    "/certificate add name=\"{}\" common-name=\"{}\" key-size={ks} days-valid={dv}",
                    escape_q(&name),
                    escape_q(&cn)
                ),
                &session.username,
            ) {
                Ok(out) => {
                    let raw_id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .cloned()
                        .unwrap_or_else(|| "*1".into());
                    let mut extra = std::collections::BTreeMap::new();
                    if let Some(v) = msg.get_text(0x6C) {
                        extra.insert("country".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x6D) {
                        extra.insert("state".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x6E) {
                        extra.insert("locality".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x6F) {
                        extra.insert("organization".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x70) {
                        extra.insert("unit".into(), v);
                    }
                    if let Some(t) = msg.get_bool(0x0C) {
                        extra.insert("trusted".into(), if t { "yes" } else { "no" }.into());
                    }
                    if !extra.is_empty() {
                        let _ = g.set_generic_entry("certificate", &raw_id, extra);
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
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("certificate");
            for &id in &ids {
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let mut patch = std::collections::BTreeMap::new();
                    if let Some(v) = msg.get_text(STD_NAME) {
                        patch.insert("name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x71).or_else(|| msg.get_text(0x65)) {
                        patch.insert("common-name".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x6C) {
                        patch.insert("country".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x6D) {
                        patch.insert("state".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x6E) {
                        patch.insert("locality".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x6F) {
                        patch.insert("organization".into(), v);
                    }
                    if let Some(v) = msg.get_text(0x70) {
                        patch.insert("unit".into(), v);
                    }
                    if let Some(v) = msg.get_u32(0x67) {
                        patch.insert("key-size".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_u32(0x75) {
                        patch.insert("days-valid".into(), v.to_string());
                    }
                    if let Some(v) = msg.get_bool(0x0C) {
                        patch.insert("trusted".into(), if v { "yes" } else { "no" }.into());
                    }
                    if !patch.is_empty() {
                        let _ = g.set_generic_entry("certificate", &rid, patch);
                    }
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        // Sign action: WinBox 4 sends startcmd=9, pollcmd=11, cancelcmd=10 (and legacy cmd=1)
        9 | 1 => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("certificate");
            for &id in &ids {
                if id == BUILTIN_TLS_CERT_ID {
                    continue;
                }
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) && let Err(e) =
                    g.execute(&format!("/certificate sign {rid}"), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_string(0x25, "done");
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        10 | 11 => {
            let mut rep = base_reply(msg);
            rep.add_string(0x25, "done");
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        // Export certificate (cmd=5)
        5 => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("certificate");
            for &id in &ids {
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(
                        &format!("/certificate export-certificate {rid}"),
                        &session.username,
                    );
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("certificate");
            for &id in &ids {
                if id == BUILTIN_TLS_CERT_ID {
                    continue;
                }
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(&format!("/certificate remove {rid}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_netwatch<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode_nw = |idx: usize, r: &std::collections::BTreeMap<String, String>| -> M2Message {
        let mut o = M2Message::new();
        let id = r
            .get(".id")
            .map(|s| stable_obj_id(s))
            .unwrap_or((idx + 1) as u32);
        o.add_u32(STD_ID, id);
        if let Some(n) = r.get("name").filter(|s| !s.is_empty()) {
            o.add_string(STD_NAME, n);
        }
        if let Some(host) = r.get("host").filter(|s| !s.is_empty()) {
            let mut sub = M2Message::new();
            if let Ok(ip) = std::net::Ipv4Addr::from_str(host) {
                sub.add_u32(0xFEFF1F, 1);
                sub.add_u32(0xFEFF20, ipv4_to_le_u32(ip));
            } else {
                sub.add_u32(0xFEFF1F, 0);
                sub.add_string(0xFEFF26, host);
            }
            o.add_msg(0x0A, sub);
        }
        let tcode = match r.get("type").map(String::as_str).unwrap_or("icmp") {
            "simple" => 0,
            "tcp-conn" => 2,
            "http-get" => 3,
            "https-get" => 4,
            "dns" => 5,
            _ => 1, // icmp
        };
        o.add_u32(0x0F, tcode);
        if let Some(port) = r.get("port").and_then(|p| p.parse::<u32>().ok()) {
            o.add_u32(0x32, port);
        }
        let st_code = match r.get("status").map(String::as_str).unwrap_or("unknown") {
            "down" => 1,
            "up" => 2,
            _ => 0,
        };
        o.add_u32(0x65, st_code);
        if let Some(since) = r.get("since").and_then(|s| s.parse::<u32>().ok()) {
            o.add_u32(0x69, since);
        }
        let done = r
            .get("done-tests")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let failed = r
            .get("failed-tests")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        o.add_u32(0x67, done);
        o.add_u32(0x68, failed);
        if let Some(up) = r.get("up-script").filter(|s| !s.is_empty()) {
            o.add_string(0x19, up);
        }
        if let Some(dn) = r.get("down-script").filter(|s| !s.is_empty()) {
            o.add_string(0x1A, dn);
        }
        o.add_bool(
            STD_DISABLED,
            r.get("disabled").map(String::as_str) == Some("yes"),
        );
        if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
        o
    };

    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("tool/netwatch")
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_nw(i, r))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("tool/netwatch")
            };
            let Some((i, r)) = rows.iter().enumerate().find(|(idx, r)| {
                r.get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32)
                    == id
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Netwatch entry not found");
            };
            let mut rep = base_reply(msg);
            for (k, v) in encode_nw(i, r).fields {
                rep.fields.push((k, v));
            }
            rep
        }
        STD_ADD => {
            let Some(host) = extract_tool_target(msg, 0x0A) else {
                return error_reply(msg, ERR_FAILED, "Missing netwatch host");
            };
            let kind = match msg.get_u32(0x0F).unwrap_or(1) {
                0 => "simple",
                2 => "tcp-conn",
                3 => "http-get",
                4 => "https-get",
                5 => "dns",
                _ => "icmp",
            };
            let mut parts = vec![format!("host={host}"), format!("type={kind}")];
            if let Some(n) = msg.get_text(STD_NAME).filter(|s| !s.is_empty()) {
                parts.push(format!("name=\"{}\"", n.replace('"', "\\\"")));
            }
            if let Some(p) = msg.get_u32(0x32).filter(|&p| p > 0) {
                parts.push(format!("port={p}"));
            }
            if let Some(up) = msg.get_text(0x19).filter(|s| !s.is_empty()) {
                parts.push(format!("up-script=\"{}\"", up.replace('"', "\\\"")));
            }
            if let Some(dn) = msg.get_text(0x1A).filter(|s| !s.is_empty()) {
                parts.push(format!("down-script=\"{}\"", dn.replace('"', "\\\"")));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!("/tool netwatch add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("tool/netwatch");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "Netwatch entry not found");
                };
                let mut parts = Vec::new();
                if let Some(host) = extract_tool_target(msg, 0x0A) {
                    parts.push(format!("host={host}"));
                }
                if let Some(n) = msg.get_text(STD_NAME) {
                    parts.push(format!("name=\"{}\"", escape_q(&n)));
                }
                if let Some(p) = msg.get_u32(0x32).filter(|&p| p > 0) {
                    parts.push(format!("port={p}"));
                }
                if let Some(up) = msg.get_text(0x19) {
                    parts.push(format!("up-script=\"{}\"", escape_q(&up)));
                }
                if let Some(dn) = msg.get_text(0x1A) {
                    parts.push(format!("down-script=\"{}\"", escape_q(&dn)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/tool netwatch set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("tool/netwatch");
            for &id in &ids {
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(&format!("/tool netwatch remove {rid}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Live Background Tools: Ping ([22]) & Traceroute ([26]) ----

#[derive(Default)]
struct LiveTaskInner {
    rows: Vec<M2Message>,
    summary: String,
    loss_pct: u32,
    min_us: Option<u32>,
    avg_us: Option<u32>,
    max_us: Option<u32>,
    done: bool,
    error: Option<String>,
}

pub(crate) struct LiveTask {
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    inner: Arc<Mutex<LiveTaskInner>>,
}

impl LiveTask {
    pub(crate) fn stop(&self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

fn extract_tool_target(msg: &M2Message, field_id: u32) -> Option<String> {
    if let Some(sub) = msg.get_msg(field_id) {
        if let Some(ip_u32) = sub.get_u32(0xFEFF20) {
            return Some(le_u32_to_ipv4(ip_u32).to_string());
        }
        if let Some(ip6) = sub.get_ip6(0xFEFF21) {
            return Some(std::net::Ipv6Addr::from(ip6).to_string());
        }
        if let Some(host) = sub.get_text(0xFEFF26).filter(|s| !s.is_empty()) {
            return Some(host);
        }
        if let Some(host) = sub.get_text(0xFEFF27).filter(|s| !s.is_empty()) {
            return Some(host);
        }
    }
    msg.get_text(field_id).filter(|s| !s.is_empty())
}

fn parse_ping_reply_line(line: &str) -> Option<(Option<Ipv4Addr>, u32, u32, u32)> {
    // Matches BusyBox / iputils ping: "64 bytes from 192.168.1.1: seq=0 ttl=64 time=0.456 ms"
    if !line.contains("bytes from") {
        return None;
    }
    let size: u32 = line
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let host_ip = line
        .split("from ")
        .nth(1)
        .and_then(|rest| {
            rest.split([':', ' ', '(', ')'])
                .find(|t| Ipv4Addr::from_str(t).is_ok())
        })
        .and_then(|s| Ipv4Addr::from_str(s).ok());
    let ttl = line
        .split("ttl=")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(64);
    let rtt_us = line
        .split("time=")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<f64>().ok())
        .map(|ms| (ms * 1000.0).round() as u32)
        .unwrap_or(100);
    Some((host_ip, size, ttl, rtt_us))
}

pub(crate) fn handle_ping_tool(session: &mut SessionState, msg: &M2Message, cmd: u32) -> M2Message {
    match cmd {
        STD_START => {
            let Some(target) = extract_tool_target(msg, 0x16) else {
                return error_reply(msg, ERR_FAILED, "Enter a Ping To address");
            };
            // Strict target sanitization (no shell injection possible; passed directly as argv)
            if target.len() > 253
                || !target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
            {
                return error_reply(msg, ERR_FAILED, "Invalid Ping To target");
            }
            let count = msg.get_u32(0x11).filter(|&c| c > 0 && c < 0xFFFF_FFFF);
            let interval_ms = msg.get_u32(0x02).unwrap_or(1000).clamp(200, 5000);
            let size = msg.get_u32(0x03).unwrap_or(56).clamp(28, 65500);
            let ttl = msg.get_u32(0x05).filter(|&t| (1..=255).contains(&t));

            let task_id = session.next_task;
            session.next_task = session.next_task.wrapping_add(1).max(1);
            let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let inner = Arc::new(Mutex::new(LiveTaskInner::default()));
            let stop_bg = Arc::clone(&stop_flag);
            let inner_bg = Arc::clone(&inner);

            std::thread::spawn(move || {
                let mut sent = 0u32;
                let mut received = 0u32;
                let mut rtts: Vec<u32> = Vec::new();
                let limit = count.unwrap_or(1000);
                while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) && sent < limit {
                    let seq = sent;
                    sent += 1;
                    let mut args = vec![
                        "-n".to_string(),
                        "-c".to_string(),
                        "1".to_string(),
                        "-W".to_string(),
                        "1".to_string(),
                        "-s".to_string(),
                        size.to_string(),
                    ];
                    if let Some(t) = ttl {
                        args.push("-t".into());
                        args.push(t.to_string());
                    }
                    args.push(target.clone());
                    let out = std::process::Command::new("ping").args(&args).output();
                    let mut row = M2Message::new();
                    row.add_u32(STD_ID, seq);
                    row.add_u32(0x0F, seq);
                    match out {
                        Ok(o) => {
                            let stdout = String::from_utf8_lossy(&o.stdout);
                            if let Some((hip, rsize, rttl, rtt_us)) =
                                stdout.lines().find_map(parse_ping_reply_line)
                            {
                                received += 1;
                                rtts.push(rtt_us);
                                if let Some(ip) = hip.or_else(|| Ipv4Addr::from_str(&target).ok()) {
                                    row.add_u32(0x01, ipv4_to_le_u32(ip));
                                }
                                row.add_u32(0x07, rtt_us);
                                row.add_u32(0x03, rsize);
                                row.add_u32(0x05, rttl);
                                row.add_string(0x0E, "");
                            } else {
                                if let Ok(ip) = Ipv4Addr::from_str(&target) {
                                    row.add_u32(0x01, ipv4_to_le_u32(ip));
                                }
                                row.add_u32(0x07, 0xFFFF_FFFF); // timeout
                                row.add_string(0x0E, "timeout");
                            }
                        }
                        Err(e) => {
                            let mut st = inner_bg.lock().expect("task mutex poisoned");
                            st.error = Some(format!("ping failed: {e}"));
                            st.done = true;
                            return;
                        }
                    }
                    {
                        let mut st = inner_bg.lock().expect("task mutex poisoned");
                        st.rows.push(row);
                        if st.rows.len() > 1000 {
                            st.rows.remove(0);
                        }
                        let lost = sent.saturating_sub(received);
                        st.loss_pct = (lost * 100) / sent.max(1);
                        st.summary = format!("{received} of {sent} packets received");
                        if !rtts.is_empty() {
                            st.min_us = rtts.iter().copied().min();
                            st.max_us = rtts.iter().copied().max();
                            st.avg_us = Some(
                                (rtts.iter().map(|&v| u64::from(v)).sum::<u64>()
                                    / rtts.len() as u64) as u32,
                            );
                        }
                    }
                    if sent < limit {
                        let steps = (interval_ms / 100).max(1);
                        for _ in 0..steps {
                            if stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                    }
                }
                let mut st = inner_bg.lock().expect("task mutex poisoned");
                st.done = true;
            });

            session
                .live_tasks
                .insert(task_id, LiveTask { stop_flag, inner });
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, task_id);
            rep
        }
        STD_LIST => {
            let Some(task_id) = msg.get_u32(STD_ID) else {
                return list_reply(msg, Vec::new());
            };
            let after = msg.get_u32(STD_CURSOR).unwrap_or(0);
            let Some(task) = session.live_tasks.get(&task_id) else {
                let mut rep = base_reply(msg);
                rep.add_msg_array(STD_OBJECTS, Vec::new());
                rep.add_bool(STD_FINISHED, true);
                return rep;
            };
            let (mut found, done, err, summary, loss, min_us, avg_us, max_us) = {
                let st = task.inner.lock().expect("task mutex poisoned");
                let rows: Vec<M2Message> = st
                    .rows
                    .iter()
                    .filter(|r| r.get_u32(STD_ID).unwrap_or(0) >= after)
                    .cloned()
                    .collect();
                (
                    rows,
                    st.done,
                    st.error.clone(),
                    st.summary.clone(),
                    st.loss_pct,
                    st.min_us,
                    st.avg_us,
                    st.max_us,
                )
            };
            if done {
                session.live_tasks.remove(&task_id);
                if let Some(e) = err {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            if let Some(last) = found.last_mut() {
                last.add_string(0x68, summary);
                last.add_u32(0x67, loss);
                if let Some(v) = min_us {
                    last.add_u32(0x64, v);
                }
                if let Some(v) = avg_us {
                    last.add_u32(0x65, v);
                }
                if let Some(v) = max_us {
                    last.add_u32(0x66, v);
                }
            }
            let next_cursor = found
                .iter()
                .filter_map(|r| r.get_u32(STD_ID).map(|id| id + 1))
                .max()
                .unwrap_or(after);
            let mut rep = base_reply(msg);
            rep.add_msg_array(STD_OBJECTS, found);
            if done {
                rep.add_bool(STD_FINISHED, true);
            } else {
                rep.add_u32(STD_CURSOR, next_cursor);
            }
            rep
        }
        STD_CANCEL => {
            if let Some(task_id) = msg.get_u32(STD_ID)
                && let Some(t) = session.live_tasks.remove(&task_id)
            {
                t.stop();
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

fn parse_traceroute_hop_line(line: &str) -> Option<M2Message> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    let hop = toks.first()?.parse::<u32>().ok()?;
    let mut host = String::new();
    let mut rtts: Vec<f64> = Vec::new();
    let mut timeouts: u32 = 0;

    let mut i = 1usize;
    while i < toks.len() {
        let tok = toks[i];
        if tok == "*" {
            timeouts += 1;
            i += 1;
            continue;
        }
        if tok.eq_ignore_ascii_case("ms") {
            i += 1;
            continue;
        }
        // Check if next token is "ms" -> this token is an RTT in milliseconds
        if i + 1 < toks.len()
            && toks[i + 1].eq_ignore_ascii_case("ms")
            && let Ok(val) = tok.parse::<f64>()
        {
            rtts.push(val);
            i += 2;
            continue;
        }
        // Otherwise treat first non-RTT/non-flag token as Host (strip parentheses around IP)
        if host.is_empty() && !tok.starts_with('!') {
            host = tok.trim_matches(['(', ')']).to_string();
        }
        i += 1;
    }

    let sent = (rtts.len() as u32 + timeouts).max(1);
    let lost = sent.saturating_sub(rtts.len() as u32);
    // WinBox Loss is fixedpoint scale 10 (e.g. 1000 = 100.0%, 333 = 33.3%)
    let loss_x10 = ((u64::from(lost) * 1000) / u64::from(sent)) as u32;

    let mut row = M2Message::new();
    row.add_u32(STD_ID, hop);
    if !host.is_empty() {
        let mut h = M2Message::new();
        if let Ok(ip4) = Ipv4Addr::from_str(&host) {
            h.add_ip6(0x01, ip4.to_ipv6_mapped().octets());
        } else if let Ok(ip6) = std::net::Ipv6Addr::from_str(&host) {
            h.add_ip6(0x01, ip6.octets());
        } else {
            h.add_string(0x02, &host);
        }
        row.add_msg_array(0x01, vec![h]);
    }
    row.add_u32(0x0E, loss_x10); // Loss (scale 10)
    row.add_u32(0x0F, sent); // Sent
    if let Some(&last) = rtts.last() {
        let to_x10 = |v: f64| -> u32 { (v * 10.0).round().clamp(0.0, u32::MAX as f64) as u32 };
        let sum: f64 = rtts.iter().sum();
        let avg = sum / rtts.len() as f64;
        let best = rtts.iter().copied().fold(f64::INFINITY, f64::min);
        let worst = rtts.iter().copied().fold(0.0_f64, f64::max);
        let var: f64 = rtts.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / rtts.len() as f64;
        let stddev = var.sqrt();
        row.add_u32(0x03, to_x10(last)); // Last (scale 10 ms)
        row.add_bool(0x14, true); // enable Avg/Best/Worst/StdDev optional columns
        row.add_u32(0x10, to_x10(avg));
        row.add_u32(0x11, to_x10(best));
        row.add_u32(0x12, to_x10(worst));
        row.add_u32(0x13, to_x10(stddev));
    } else {
        row.add_u32(0x03, u32::MAX); // 4294967295 = "timeout"
    }
    Some(row)
}

pub(crate) fn handle_traceroute_tool(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
) -> M2Message {
    match cmd {
        STD_START => {
            let Some(target) = extract_tool_target(msg, 0x13) else {
                return error_reply(msg, ERR_FAILED, "Enter a Traceroute To address");
            };
            if target.len() > 253
                || !target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
            {
                return error_reply(msg, ERR_FAILED, "Invalid Traceroute target");
            }
            let max_hops = msg
                .get_u32(0x10)
                .filter(|&h| (1..=64).contains(&h))
                .unwrap_or(20);
            let proto_udp = msg.get_u32(0x07) == Some(1);
            let port = msg
                .get_u32(0x04)
                .filter(|&p| (1..=65535).contains(&p))
                .unwrap_or(33434);
            let use_dns = msg.get_bool(0x0E) == Some(true);
            let timeout_s = msg
                .get_u32(0x03)
                .map(|ms| (ms / 1000).clamp(1, 3))
                .unwrap_or(1);

            let task_id = session.next_task;
            session.next_task = session.next_task.wrapping_add(1).max(1);
            let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop_flag);
            let inner = Arc::new(Mutex::new(LiveTaskInner::default()));
            let inner_bg = Arc::clone(&inner);

            std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                use std::process::{Command, Stdio};

                let bin = if std::path::Path::new("/usr/bin/traceroute").exists() {
                    "/usr/bin/traceroute"
                } else {
                    "traceroute"
                };
                let mut args: Vec<String> = Vec::new();
                if !use_dns {
                    args.push("-n".into());
                }
                if !proto_udp && bin == "/usr/bin/traceroute" {
                    args.push("-I".into());
                } else if proto_udp {
                    args.push("-p".into());
                    args.push(port.to_string());
                }
                args.push("-w".into());
                args.push(timeout_s.to_string());
                args.push("-q".into());
                args.push("3".into());
                args.push("-m".into());
                args.push(max_hops.to_string());
                args.push(target.clone());

                let spawn_cmd = |a: &[String]| {
                    Command::new(bin)
                        .args(a)
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                };
                let child_res = spawn_cmd(&args).or_else(|_| {
                    // Fallback without -I (e.g. BusyBox traceroute)
                    let fb: Vec<String> = args.into_iter().filter(|a| a != "-I").collect();
                    Command::new("traceroute")
                        .args(&fb)
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                });

                if let Ok(mut child) = child_res {
                    if let Some(stdout) = child.stdout.take() {
                        let reader = BufReader::new(stdout);
                        for line in reader.lines().map_while(Result::ok) {
                            if stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                                let _ = child.kill();
                                break;
                            }
                            if let Some(row) = parse_traceroute_hop_line(&line) {
                                let mut st = inner_bg.lock().expect("task mutex poisoned");
                                st.rows.push(row);
                            }
                        }
                    }
                    let _ = child.wait();
                }
                let mut st = inner_bg.lock().expect("task mutex poisoned");
                st.done = true;
            });

            session
                .live_tasks
                .insert(task_id, LiveTask { stop_flag, inner });
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, task_id);
            rep
        }
        STD_LIST => {
            let Some(task_id) = msg.get_u32(STD_ID) else {
                return list_reply(msg, Vec::new());
            };
            let Some(task) = session.live_tasks.get(&task_id) else {
                let mut rep = base_reply(msg);
                rep.add_msg_array(STD_OBJECTS, Vec::new());
                rep.add_string(0x17, "done");
                rep.add_bool(STD_FINISHED, true);
                return rep;
            };
            let (rows, done) = {
                let st = task.inner.lock().expect("task mutex poisoned");
                (st.rows.clone(), st.done)
            };
            if done {
                session.live_tasks.remove(&task_id);
            }
            let mut rep = base_reply(msg);
            rep.add_msg_array(STD_OBJECTS, rows);
            rep.add_string(0x17, if done { "done" } else { "tracing..." });
            if done {
                rep.add_bool(STD_FINISHED, true);
            }
            rep
        }
        STD_CANCEL => {
            if let Some(task_id) = msg.get_u32(STD_ID)
                && let Some(t) = session.live_tasks.remove(&task_id)
            {
                t.stop();
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_ipv6_address_lists<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic("ipv6/firewall/address-list")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                o.add_u32(STD_ID, id);
                if let Some(l) = r.get("list") {
                    o.add_string(0x00FE_0010, l);
                }
                if let Some(a) = r.get("address") {
                    o.add_string(0x01, a);
                }
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(list) = msg.get_text(0x00FE_0010).filter(|s| !s.is_empty()) else {
                return error_reply(msg, ERR_FAILED, "Missing list name");
            };
            let Some(addr) = msg.get_text(0x01).filter(|s| !s.is_empty()) else {
                return error_reply(msg, ERR_FAILED, "Missing IPv6 address");
            };
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(
                &format!(
                    "/ipv6 firewall address-list add list=\"{}\" address={addr}",
                    escape_q(&list)
                ),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ipv6/firewall/address-list");
            for &id in &ids {
                let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) else {
                    return error_reply(msg, ERR_NO_ITEM, "IPv6 address-list entry not found");
                };
                let mut parts = Vec::new();
                if let Some(list) = msg.get_text(0x00FE_0010) {
                    parts.push(format!("list=\"{}\"", escape_q(&list)));
                }
                if let Some(addr) = msg.get_text(0x01) {
                    parts.push(format!("address={addr}"));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/ipv6 firewall address-list set {rid} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ipv6/firewall/address-list");
            for &id in &ids {
                if let Some(rid) = rows.iter().find_map(|r| {
                    let s = r.get(".id")?;
                    (stable_obj_id(s) == id).then(|| s.clone())
                }) {
                    let _ = g.execute(
                        &format!("/ipv6 firewall address-list remove {rid}"),
                        &session.username,
                    );
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- IP Pools ([84, 2]) & IP Pool Used Addresses ([84, 1]) ----

fn encode_ip_pool_obj(
    p: &openros_sys::IpPoolRecord,
    all_pools: &[openros_sys::IpPoolRecord],
    used_all: &[openros_sys::PoolUsedRecord],
) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, stable_obj_id(&p.id));
    o.add_string(STD_NAME, &p.name);
    o.add_string(0x0A, &p.name);
    let mut range_u32s = Vec::new();
    for part in p.ranges.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok((sip, eip)) = openros_sys::linux::parse_pool_range(part) {
            range_u32s.push(ipv4_to_le_u32(sip));
            range_u32s.push(ipv4_to_le_u32(eip));
        }
    }
    if !range_u32s.is_empty() {
        o.add_u32_array(0x0B, range_u32s);
    }
    let next_id = if !p.next_pool.is_empty() && p.next_pool != "none" {
        all_pools
            .iter()
            .find(|x| x.name == p.next_pool)
            .map(|x| stable_obj_id(&x.id))
            .unwrap_or(0)
    } else {
        0
    };
    o.add_u32(0x0C, next_id);
    let st = openros_sys::compute_pool_stats(p, used_all);
    o.add_u32(0x0D, st.total);
    o.add_u32(0x0E, st.used);
    o.add_u32(0x0F, st.available);
    if !p.comment.is_empty() {
        o.add_string(STD_COMMENT, &p.comment);
    }
    o
}

fn decode_pool_ranges_from_msg(msg: &M2Message) -> Option<String> {
    if let Some(arr) = msg.get_u32_array(0x0B) {
        let mut parts = Vec::new();
        for chunk in arr.chunks(2) {
            if chunk.len() == 2 {
                parts.push(format!(
                    "{}-{}",
                    le_u32_to_ipv4(chunk[0]),
                    le_u32_to_ipv4(chunk[1])
                ));
            }
        }
        if !parts.is_empty() {
            return Some(parts.join(","));
        }
    }
    msg.get_text(0x0B).filter(|s| !s.trim().is_empty())
}

pub(crate) fn handle_ip_pools<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (pools, leases) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_pools(),
                    guard.backend().list_dhcp_leases(),
                )
            };
            let used_all = openros_sys::list_all_pool_used(&pools, &leases);
            let objs: Vec<M2Message> = pools
                .iter()
                .map(|p| encode_ip_pool_obj(p, &pools, &used_all))
                .collect();
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "IP pool not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD => {
            let name = msg
                .get_text(0x0A)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "pool1".into());
            let ranges = decode_pool_ranges_from_msg(msg)
                .unwrap_or_else(|| "192.168.88.10-192.168.88.254".into());
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let pools = guard.backend().list_pools();
            let mut cmd_str = format!(
                "/ip pool add name=\"{}\" ranges=\"{}\"",
                escape_q(&name),
                escape_q(&ranges)
            );
            if let Some(np_id) = msg.get_u32(0x0C)
                && np_id != 0
                && let Some(np) = pools.iter().find(|p| stable_obj_id(&p.id) == np_id)
            {
                cmd_str.push_str(&format!(" next-pool=\"{}\"", escape_q(&np.name)));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                cmd_str.push_str(&format!(" comment=\"{}\"", escape_q(&c)));
            }
            match guard.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let pools = guard.backend().list_pools();
            for id in &ids {
                let Some(rec) = pools.iter().find(|p| stable_obj_id(&p.id) == *id) else {
                    continue;
                };
                let mut parts = Vec::new();
                if let Some(n) = msg.get_text(0x0A).or_else(|| msg.get_text(STD_NAME)) {
                    parts.push(format!("name=\"{}\"", escape_q(&n)));
                }
                if let Some(r) = decode_pool_ranges_from_msg(msg) {
                    parts.push(format!("ranges=\"{}\"", escape_q(&r)));
                }
                if let Some(np_id) = msg.get_u32(0x0C) {
                    if np_id == 0 {
                        parts.push("next-pool=none".into());
                    } else if let Some(np) = pools.iter().find(|p| stable_obj_id(&p.id) == np_id) {
                        parts.push(format!("next-pool=\"{}\"", escape_q(&np.name)));
                    }
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if !parts.is_empty()
                    && let Err(e) = guard.execute(
                        &format!("/ip pool set {} {}", rec.id, parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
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
            for id in &ids {
                let pools = guard.backend().list_pools();
                if let Some(rec) = pools.iter().find(|p| stable_obj_id(&p.id) == *id)
                    && let Err(e) =
                        guard.execute(&format!("/ip pool remove {}", rec.id), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_ip_pool_used<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (pools, leases) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_pools(),
                    guard.backend().list_dhcp_leases(),
                )
            };
            let used = openros_sys::list_all_pool_used(&pools, &leases);
            let mut objs = Vec::new();
            for (i, u) in used.iter().enumerate() {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, (i + 1) as u32);
                let pid = pools
                    .iter()
                    .find(|p| p.name == u.pool)
                    .map(|p| stable_obj_id(&p.id))
                    .unwrap_or(0);
                o.add_u32(0x01, pid);
                if let Ok(ip) = Ipv4Addr::from_str(&u.address) {
                    o.add_u32(0x02, ipv4_to_le_u32(ip));
                }
                o.add_string(0x03, &u.owner);
                o.add_string(0x04, &u.info);
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Pool used entry not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- PPP Profiles ([27, 102]), Secrets ([27, 101]), Active ([27, 103]), AAA ([27, 104]) ----
// ---- VPN Servers: PPTP ([27, 21]), L2TP ([27, 31], [27, 33]), SSTP ([27, 61]), OVPN ([27, 54]), PPPoE ([27, 12]) ----

const PPP_UNSET: u32 = 0xFFFF_FFFF;
const PPP_DEFAULT_ENC_ID: u32 = 0xFFFF_FFFE;

fn ppp_profile_wire_id(row: &std::collections::BTreeMap<String, String>) -> u32 {
    match row.get("name").map(String::as_str) {
        Some("default") => 0,
        Some("default-encryption") => PPP_DEFAULT_ENC_ID,
        _ => row.get(".id").map(|s| stable_obj_id(s)).unwrap_or(1),
    }
}

fn ppp_profile_id_by_name(
    profiles: &[std::collections::BTreeMap<String, String>],
    name: &str,
) -> u32 {
    let target = if name.is_empty() { "default" } else { name };
    profiles
        .iter()
        .find(|p| p.get("name").map(String::as_str) == Some(target))
        .map(ppp_profile_wire_id)
        .unwrap_or(0)
}

fn ppp_profile_name_by_id(
    profiles: &[std::collections::BTreeMap<String, String>],
    wire_id: u32,
) -> Option<String> {
    profiles
        .iter()
        .find(|p| ppp_profile_wire_id(p) == wire_id)
        .and_then(|p| p.get("name").cloned())
}

fn encode_ppp_tristate(v: &str) -> u32 {
    match v {
        "no" | "false" => 0,
        "yes" | "true" => 1,
        "required" => 2,
        _ => PPP_UNSET,
    }
}

fn decode_ppp_tristate(code: u32) -> &'static str {
    match code {
        0 => "no",
        1 => "yes",
        2 => "required",
        _ => "default",
    }
}

fn encode_ppp_methods_mask(raw: &str) -> u32 {
    let mut mask = 0u32;
    for part in raw.split(',').map(str::trim) {
        match part {
            "mschap2" => mask |= 1 << 1,
            "mschap1" => mask |= 1 << 2,
            "chap" => mask |= 1 << 3,
            "pap" => mask |= 1 << 4,
            _ => {}
        }
    }
    if mask == 0 { 30 } else { mask }
}

fn decode_ppp_methods_mask(mask: u32) -> String {
    let mut out = Vec::new();
    if (mask & (1 << 4)) != 0 {
        out.push("pap");
    }
    if (mask & (1 << 3)) != 0 {
        out.push("chap");
    }
    if (mask & (1 << 2)) != 0 {
        out.push("mschap1");
    }
    if (mask & (1 << 1)) != 0 {
        out.push("mschap2");
    }
    if out.is_empty() {
        "mschap2".into()
    } else {
        out.join(",")
    }
}

fn encode_ppp_service(s: &str) -> u32 {
    match s {
        "async" | "ppp" => 1,
        "pptp" => 2,
        "pppoe" => 3,
        "l2tp" => 5,
        "ovpn" => 6,
        "sstp" => 7,
        _ => 0,
    }
}

fn decode_ppp_service(code: u32) -> &'static str {
    match code {
        1 => "async",
        2 => "pptp",
        3 => "pppoe",
        5 => "l2tp",
        6 => "ovpn",
        7 => "sstp",
        _ => "any",
    }
}

fn cert_wire_id_by_name(certs: &[std::collections::BTreeMap<String, String>], name: &str) -> u32 {
    if name.is_empty() || name == "none" {
        return BUILTIN_TLS_CERT_ID;
    }
    if name == BUILTIN_TLS_CERT_NAME {
        return BUILTIN_TLS_CERT_ID;
    }
    certs
        .iter()
        .enumerate()
        .find(|(_, c)| c.get("name").map(String::as_str) == Some(name))
        .map(|(i, c)| {
            c.get(".id")
                .map(|s| stable_obj_id(s))
                .unwrap_or((i + 1) as u32)
        })
        .unwrap_or(BUILTIN_TLS_CERT_ID)
}

fn cert_name_by_wire_id(
    certs: &[std::collections::BTreeMap<String, String>],
    wire_id: u32,
) -> String {
    if wire_id == 0 {
        return "none".into();
    }
    if wire_id == BUILTIN_TLS_CERT_ID {
        return BUILTIN_TLS_CERT_NAME.into();
    }
    certs
        .iter()
        .enumerate()
        .find(|(i, c)| {
            c.get(".id")
                .map(|s| stable_obj_id(s))
                .unwrap_or((*i + 1) as u32)
                == wire_id
        })
        .and_then(|(_, c)| c.get("name").cloned())
        .unwrap_or_else(|| "none".into())
}

fn encode_ppp_profile_obj(
    r: &std::collections::BTreeMap<String, String>,
    pools: &[openros_sys::IpPoolRecord],
) -> M2Message {
    let mut o = M2Message::new();
    let name = r.get("name").map(String::as_str).unwrap_or("default");
    let is_default = r.get("default").map(String::as_str) == Some("yes")
        || matches!(name, "default" | "default-encryption");
    o.add_u32(STD_ID, ppp_profile_wire_id(r));
    o.add_string(STD_NAME, name);
    o.add_string(0x01, name);
    o.add_bool(STD_DEFAULT, is_default);

    // Local Address: opt b6b, union (u7 ipaddr | u8 pool enm)
    let local = r
        .get("local-address")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if !local.is_empty() && local != "none" {
        if let Some(pool) = pools.iter().find(|p| p.name == local) {
            o.add_bool(0x6B, true);
            o.add_u32(0x08, stable_obj_id(&pool.id));
        } else if let Ok(ip) = Ipv4Addr::from_str(local) {
            o.add_bool(0x6B, true);
            o.add_u32(0x07, ipv4_to_le_u32(ip));
        } else {
            o.add_bool(0x6B, false);
        }
    } else {
        o.add_bool(0x6B, false);
    }

    // Remote Address: opt b6e, union (ua ipaddr | u9 pool enm)
    let remote = r
        .get("remote-address")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if !remote.is_empty() && remote != "none" {
        if let Some(pool) = pools.iter().find(|p| p.name == remote) {
            o.add_bool(0x6E, true);
            o.add_u32(0x09, stable_obj_id(&pool.id));
        } else if let Ok(ip) = Ipv4Addr::from_str(remote) {
            o.add_bool(0x6E, true);
            o.add_u32(0x0A, ipv4_to_le_u32(ip));
        } else {
            o.add_bool(0x6E, false);
        }
    } else {
        o.add_bool(0x6E, false);
    }

    // DNS Server (U15 multiipaddr)
    let dns_ips: Vec<u32> = r
        .get("dns-server")
        .map(String::as_str)
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter_map(|s| Ipv4Addr::from_str(s).ok())
        .map(ipv4_to_le_u32)
        .collect();
    if !dns_ips.is_empty() {
        o.add_u32_array(0x15, dns_ips);
    }
    let wins_ips: Vec<u32> = r
        .get("wins-server")
        .map(String::as_str)
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter_map(|s| Ipv4Addr::from_str(s).ok())
        .map(ipv4_to_le_u32)
        .collect();
    if !wins_ips.is_empty() {
        o.add_u32_array(0x13, wins_ips);
    }

    o.add_u32(
        0x1B,
        encode_ppp_tristate(
            r.get("change-tcp-mss")
                .map(String::as_str)
                .unwrap_or(if is_default { "yes" } else { "default" }),
        ),
    );
    o.add_u32(0x32, PPP_UNSET); // Use UPnP
    o.add_u32(
        0x1E,
        encode_ppp_tristate(r.get("use-ipv6").map(String::as_str).unwrap_or("yes")),
    );
    o.add_u32(0x1F, PPP_UNSET); // Use MPLS
    o.add_u32(
        0x17,
        encode_ppp_tristate(
            r.get("use-compression")
                .map(String::as_str)
                .unwrap_or("default"),
        ),
    );
    o.add_u32(
        0x18,
        encode_ppp_tristate(
            r.get("use-encryption")
                .map(String::as_str)
                .unwrap_or("default"),
        ),
    );
    o.add_u32(
        0x19,
        encode_ppp_tristate(r.get("only-one").map(String::as_str).unwrap_or("default")),
    );
    let rl = r.get("rate-limit").map(String::as_str).unwrap_or("").trim();
    if !rl.is_empty() {
        o.add_bool(0x7A, true);
        o.add_string(0x16, rl);
    } else {
        o.add_bool(0x7A, false);
    }
    let st: u32 = r
        .get("session-timeout")
        .and_then(|s| s.trim_end_matches('s').parse().ok())
        .unwrap_or(0);
    if st > 0 {
        o.add_bool(0x66, true);
        o.add_u32(0x02, st);
    } else {
        o.add_bool(0x66, false);
    }
    let it: u32 = r
        .get("idle-timeout")
        .and_then(|s| s.trim_end_matches('s').parse().ok())
        .unwrap_or(0);
    if it > 0 {
        o.add_bool(0x67, true);
        o.add_u32(0x03, it);
    } else {
        o.add_bool(0x67, false);
    }
    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    o
}

fn extract_profile_updates(
    msg: &M2Message,
    pools: &[openros_sys::IpPoolRecord],
    is_add: bool,
) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(n) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME))
        && (is_add || !n.is_empty())
    {
        parts.push(format!("name=\"{}\"", escape_q(&n)));
    }
    // Local Address (b6b opt, u8 pool ID, u7 ipaddr)
    if let Some(pool_id) = msg.get_u32(0x08) {
        if let Some(p) = pools.iter().find(|p| stable_obj_id(&p.id) == pool_id) {
            parts.push(format!("local-address=\"{}\"", escape_q(&p.name)));
        }
    } else if let Some(ip_u32) = msg.get_u32(0x07) {
        if ip_u32 == 0 {
            parts.push("local-address=none".into());
        } else {
            parts.push(format!("local-address={}", le_u32_to_ipv4(ip_u32)));
        }
    } else if msg.get_bool(0x6B) == Some(false) {
        parts.push("local-address=none".into());
    }

    // Remote Address (b6e opt, u9 pool ID, ua ipaddr)
    if let Some(pool_id) = msg.get_u32(0x09) {
        if let Some(p) = pools.iter().find(|p| stable_obj_id(&p.id) == pool_id) {
            parts.push(format!("remote-address=\"{}\"", escape_q(&p.name)));
        }
    } else if let Some(ip_u32) = msg.get_u32(0x0A) {
        if ip_u32 == 0 {
            parts.push("remote-address=none".into());
        } else {
            parts.push(format!("remote-address={}", le_u32_to_ipv4(ip_u32)));
        }
    } else if msg.get_bool(0x6E) == Some(false) {
        parts.push("remote-address=none".into());
    }

    if let Some(dns) = msg.get_u32_array(0x15) {
        let s: Vec<String> = dns.iter().map(|&u| le_u32_to_ipv4(u).to_string()).collect();
        parts.push(format!("dns-server=\"{}\"", s.join(",")));
    }
    if let Some(wins) = msg.get_u32_array(0x13) {
        let s: Vec<String> = wins
            .iter()
            .map(|&u| le_u32_to_ipv4(u).to_string())
            .collect();
        parts.push(format!("wins-server=\"{}\"", s.join(",")));
    }
    if let Some(v) = msg.get_u32(0x1B) {
        parts.push(format!("change-tcp-mss={}", decode_ppp_tristate(v)));
    }
    if let Some(v) = msg.get_u32(0x17) {
        parts.push(format!("use-compression={}", decode_ppp_tristate(v)));
    }
    if let Some(v) = msg.get_u32(0x18) {
        parts.push(format!("use-encryption={}", decode_ppp_tristate(v)));
    }
    if let Some(v) = msg.get_u32(0x19) {
        parts.push(format!("only-one={}", decode_ppp_tristate(v)));
    }
    if let Some(v) = msg.get_u32(0x1E) {
        parts.push(format!("use-ipv6={}", decode_ppp_tristate(v)));
    }
    if msg.get_bool(0x7A) == Some(false) {
        parts.push("rate-limit=\"\"".into());
    } else if let Some(rl) = msg.get_text(0x16) {
        parts.push(format!("rate-limit=\"{}\"", escape_q(&rl)));
    }
    if msg.get_bool(0x66) == Some(false) {
        parts.push("session-timeout=0".into());
    } else if let Some(st) = msg.get_u32(0x02) {
        parts.push(format!("session-timeout={st}"));
    }
    if msg.get_bool(0x67) == Some(false) {
        parts.push("idle-timeout=0".into());
    } else if let Some(it) = msg.get_u32(0x03) {
        parts.push(format!("idle-timeout={it}"));
    }
    if let Some(c) = msg.get_text(STD_COMMENT) {
        parts.push(format!("comment=\"{}\"", escape_q(&c)));
    }
    parts
}

pub(crate) fn handle_ppp_profiles<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (rows, pools) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("ppp/profile"),
                    g.backend().list_pools(),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .map(|r| encode_ppp_profile_obj(r, &pools))
                .collect();
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "PPP profile not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let pools = g.backend().list_pools();
            let mut parts = extract_profile_updates(msg, &pools, true);
            if !parts.iter().any(|p| p.starts_with("name=")) {
                let n = g.backend().list_generic("ppp/profile").len() + 1;
                parts.insert(0, format!("name=\"profile{n}\""));
            }
            match g.execute(
                &format!("/ppp profile add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ppp/profile");
            let pools = g.backend().list_pools();
            for id in &ids {
                let Some(row) = rows.iter().find(|r| ppp_profile_wire_id(r) == *id) else {
                    continue;
                };
                let sel = row
                    .get(".id")
                    .or_else(|| row.get("name"))
                    .cloned()
                    .unwrap_or_default();
                let mut parts = extract_profile_updates(msg, &pools, false);
                if row.get("default").map(String::as_str) == Some("yes") {
                    parts.retain(|p| !p.starts_with("name="));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/ppp profile set {sel} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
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
            let rows = g.backend().list_generic("ppp/profile");
            for id in &ids {
                if let Some(row) = rows.iter().find(|r| ppp_profile_wire_id(r) == *id)
                    && let Some(sel) = row.get(".id").or_else(|| row.get("name"))
                    && let Err(e) =
                        g.execute(&format!("/ppp profile remove {sel}"), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

fn encode_ppp_secret_obj(
    r: &std::collections::BTreeMap<String, String>,
    profiles: &[std::collections::BTreeMap<String, String>],
) -> M2Message {
    let mut o = M2Message::new();
    let id = r.get(".id").map(|s| stable_obj_id(s)).unwrap_or(1);
    let name = r.get("name").map(String::as_str).unwrap_or("");
    o.add_u32(STD_ID, id);
    o.add_string(STD_NAME, name);
    o.add_string(0x01, name);
    o.add_string(0x02, r.get("password").map(String::as_str).unwrap_or(""));
    o.add_u32(
        0x03,
        encode_ppp_service(r.get("service").map(String::as_str).unwrap_or("any")),
    );
    if let Some(cid) = r.get("caller-id").filter(|s| !s.is_empty()) {
        o.add_string(0x04, cid);
    }
    let prof_name = r.get("profile").map(String::as_str).unwrap_or("default");
    o.add_u32(0x05, ppp_profile_id_by_name(profiles, prof_name));
    if let Some(la) = r.get("local-address").filter(|s| !s.is_empty())
        && let Ok(ip) = Ipv4Addr::from_str(la)
    {
        o.add_bool(0x6A, true);
        o.add_u32(0x06, ipv4_to_le_u32(ip));
    } else {
        o.add_bool(0x6A, false);
    }
    if let Some(ra) = r.get("remote-address").filter(|s| !s.is_empty())
        && let Ok(ip) = Ipv4Addr::from_str(ra)
    {
        o.add_bool(0x6B, true);
        o.add_u32(0x07, ipv4_to_le_u32(ip));
    } else {
        o.add_bool(0x6B, false);
    }
    if let Some(rt) = r.get("routes").filter(|s| !s.is_empty()) {
        o.add_string(0x08, rt);
    }
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    o
}

pub(crate) fn handle_ppp_secrets<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (rows, profiles) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("ppp/secret"),
                    g.backend().list_generic("ppp/profile"),
                )
            };
            let objs: Vec<M2Message> = rows
                .iter()
                .map(|r| encode_ppp_secret_obj(r, &profiles))
                .collect();
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "PPP secret not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let profiles = g.backend().list_generic("ppp/profile");
            let name = msg
                .get_text(0x01)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_else(|| "ppp1".into());
            let mut parts = vec![format!("name=\"{}\"", escape_q(&name))];
            if let Some(pw) = msg.get_text(0x02) {
                parts.push(format!("password=\"{}\"", escape_q(&pw)));
            }
            if let Some(svc) = msg.get_u32(0x03) {
                parts.push(format!("service={}", decode_ppp_service(svc)));
            }
            if let Some(cid) = msg.get_text(0x04) {
                parts.push(format!("caller-id=\"{}\"", escape_q(&cid)));
            }
            if let Some(pid) = msg.get_u32(0x05)
                && let Some(pname) = ppp_profile_name_by_id(&profiles, pid)
            {
                parts.push(format!("profile=\"{}\"", escape_q(&pname)));
            }
            if let Some(ip_u32) = msg.get_u32(0x06)
                && ip_u32 != 0
            {
                parts.push(format!("local-address={}", le_u32_to_ipv4(ip_u32)));
            }
            if let Some(ip_u32) = msg.get_u32(0x07)
                && ip_u32 != 0
            {
                parts.push(format!("remote-address={}", le_u32_to_ipv4(ip_u32)));
            }
            if let Some(rt) = msg.get_text(0x08) {
                parts.push(format!("routes=\"{}\"", escape_q(&rt)));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            match g.execute(
                &format!("/ppp secret add {}", parts.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("ppp/secret");
            let profiles = g.backend().list_generic("ppp/profile");
            for id in &ids {
                let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                else {
                    continue;
                };
                let Some(sel) = row.get(".id") else {
                    continue;
                };
                let mut parts = Vec::new();
                if let Some(n) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) {
                    parts.push(format!("name=\"{}\"", escape_q(&n)));
                }
                if let Some(pw) = msg.get_text(0x02) {
                    parts.push(format!("password=\"{}\"", escape_q(&pw)));
                }
                if let Some(svc) = msg.get_u32(0x03) {
                    parts.push(format!("service={}", decode_ppp_service(svc)));
                }
                if let Some(cid) = msg.get_text(0x04) {
                    parts.push(format!("caller-id=\"{}\"", escape_q(&cid)));
                }
                if let Some(pid) = msg.get_u32(0x05)
                    && let Some(pname) = ppp_profile_name_by_id(&profiles, pid)
                {
                    parts.push(format!("profile=\"{}\"", escape_q(&pname)));
                }
                if msg.get_bool(0x6A) == Some(false) {
                    parts.push("local-address=none".into());
                } else if let Some(ip_u32) = msg.get_u32(0x06) {
                    parts.push(if ip_u32 == 0 {
                        "local-address=none".into()
                    } else {
                        format!("local-address={}", le_u32_to_ipv4(ip_u32))
                    });
                }
                if msg.get_bool(0x6B) == Some(false) {
                    parts.push("remote-address=none".into());
                } else if let Some(ip_u32) = msg.get_u32(0x07) {
                    parts.push(if ip_u32 == 0 {
                        "remote-address=none".into()
                    } else {
                        format!("remote-address={}", le_u32_to_ipv4(ip_u32))
                    });
                }
                if let Some(rt) = msg.get_text(0x08) {
                    parts.push(format!("routes=\"{}\"", escape_q(&rt)));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", escape_q(&c)));
                }
                if !parts.is_empty()
                    && let Err(e) = g.execute(
                        &format!("/ppp secret set {sel} {}", parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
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
            let rows = g.backend().list_generic("ppp/secret");
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(sel) = row.get(".id")
                {
                    let _ = g.execute(&format!("/ppp secret remove {sel}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_ppp_active<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = openros_engine::read_active_ppp_sessions();
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, name);
                o.add_string(0x01, name);
                o.add_u32(
                    0x02,
                    encode_ppp_service(r.get("service").map(String::as_str).unwrap_or("pppoe")),
                );
                o.add_string(0x03, r.get("caller-id").map(String::as_str).unwrap_or(""));
                o.add_string(0x05, r.get("encoding").map(String::as_str).unwrap_or(""));
                if let Some(addr) = r.get("address")
                    && let Ok(ip) = Ipv4Addr::from_str(addr)
                {
                    o.add_u32(0x07, ipv4_to_le_u32(ip));
                }
                let up: u32 = r
                    .get("uptime-secs")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                o.add_u32(0x06, up);
                let sid: u32 = r
                    .get("session-id")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(id);
                o.add_u32(0x0B, sid);
                o.add_bool(0x08, r.get("radius").map(String::as_str) == Some("yes"));
                if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "Active PPP session not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let rows = openros_engine::read_active_ppp_sessions();
            let mut g = engine.lock().expect("engine mutex poisoned");
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .enumerate()
                    .find(|(idx, r)| {
                        r.get(".id")
                            .map(|s| stable_obj_id(s))
                            .unwrap_or((*idx + 1) as u32)
                            == *id
                    })
                    .map(|(_, r)| r)
                    && let Some(sel) = row.get(".id").or_else(|| row.get("name"))
                {
                    let _ = g.execute(&format!("/ppp active remove {sel}"), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_ppp_aaa<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET | STD_LIST => {
            let row = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("ppp/aaa")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            let mut rep = base_reply(msg);
            rep.add_bool(
                0x01,
                row.get("use-radius").map(String::as_str) == Some("yes"),
            );
            rep.add_bool(
                0x02,
                row.get("accounting").map(String::as_str) != Some("no"),
            );
            rep.add_bool(0x04, false);
            rep.add_bool(0x05, false);
            let iu: u32 = row
                .get("interim-update")
                .map(|s| openros_engine::hotspot::parse_duration_secs(s) as u32)
                .unwrap_or(0);
            rep.add_u32(0x03, iu);
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut parts = Vec::new();
            if let Some(v) = msg.get_bool(0x01) {
                parts.push(format!("use-radius={}", if v { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_bool(0x02) {
                parts.push(format!("accounting={}", if v { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_u32(0x03) {
                parts.push(format!("interim-update={v}s"));
            }
            if !parts.is_empty() {
                let mut g = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = g.execute(
                    &format!("/ppp aaa set {}", parts.join(" ")),
                    &session.username,
                ) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_pptp_server<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET | STD_LIST => {
            let (row, profiles) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend()
                        .list_generic("interface/pptp-server/server")
                        .into_iter()
                        .next()
                        .unwrap_or_default(),
                    g.backend().list_generic("ppp/profile"),
                )
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0xC8, row.get("enabled").map(String::as_str) == Some("yes"));
            rep.add_u32(
                0xCA,
                row.get("max-mtu")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1450),
            );
            rep.add_u32(
                0xCB,
                row.get("max-mru")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1450),
            );
            rep.add_u32(
                0xCF,
                row.get("mrru").and_then(|s| s.parse().ok()).unwrap_or(0),
            );
            rep.add_u32(
                0xCE,
                row.get("keepalive-timeout")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(30),
            );
            let dp = row
                .get("default-profile")
                .map(String::as_str)
                .unwrap_or("default-encryption");
            rep.add_u32(0xCC, ppp_profile_id_by_name(&profiles, dp));
            rep.add_u32(
                0xCD,
                encode_ppp_methods_mask(
                    row.get("authentication")
                        .map(String::as_str)
                        .unwrap_or("mschap1,mschap2"),
                ),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let profiles = g.backend().list_generic("ppp/profile");
            let mut parts = Vec::new();
            if let Some(v) = msg.get_bool(0xC8) {
                parts.push(format!("enabled={}", if v { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_u32(0xCA) {
                parts.push(format!("max-mtu={v}"));
            }
            if let Some(v) = msg.get_u32(0xCB) {
                parts.push(format!("max-mru={v}"));
            }
            if let Some(v) = msg.get_u32(0xCF) {
                parts.push(if v == 0 {
                    "mrru=disabled".into()
                } else {
                    format!("mrru={v}")
                });
            }
            if let Some(v) = msg.get_u32(0xCE) {
                parts.push(format!("keepalive-timeout={v}"));
            }
            if let Some(pid) = msg.get_u32(0xCC)
                && let Some(pname) = ppp_profile_name_by_id(&profiles, pid)
            {
                parts.push(format!("default-profile=\"{}\"", escape_q(&pname)));
            }
            if let Some(mask) = msg.get_u32(0xCD) {
                parts.push(format!("authentication={}", decode_ppp_methods_mask(mask)));
            }
            if !parts.is_empty()
                && let Err(e) = g.execute(
                    &format!("/interface pptp-server server set {}", parts.join(" ")),
                    &session.username,
                )
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_l2tp_server<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET | STD_LIST => {
            let (row, profiles) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend()
                        .list_generic("interface/l2tp-server/server")
                        .into_iter()
                        .next()
                        .unwrap_or_default(),
                    g.backend().list_generic("ppp/profile"),
                )
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0xC8, row.get("enabled").map(String::as_str) == Some("yes"));
            let proto = match row.get("protocol").map(String::as_str).unwrap_or("l2tpv2") {
                "all" => 0,
                "l2tpv3" => 3,
                _ => 2,
            };
            rep.add_u32(0xDF, proto);
            rep.add_u32(
                0xCA,
                row.get("max-mtu")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1450),
            );
            rep.add_u32(
                0xCB,
                row.get("max-mru")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1450),
            );
            rep.add_u32(
                0xCE,
                row.get("mrru").and_then(|s| s.parse().ok()).unwrap_or(0),
            );
            rep.add_u32(
                0xCF,
                row.get("keepalive-timeout")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(30),
            );
            let dp = row
                .get("default-profile")
                .map(String::as_str)
                .unwrap_or("default-encryption");
            rep.add_u32(0xCC, ppp_profile_id_by_name(&profiles, dp));
            rep.add_u32(
                0xD2,
                row.get("max-sessions")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            );
            rep.add_u32(
                0xCD,
                encode_ppp_methods_mask(
                    row.get("authentication")
                        .map(String::as_str)
                        .unwrap_or("pap,chap,mschap1,mschap2"),
                ),
            );
            let ipsec_code = match row.get("use-ipsec").map(String::as_str).unwrap_or("no") {
                "yes" => 1,
                "required" => 2,
                _ => 0,
            };
            rep.add_u32(0xD0, ipsec_code);
            rep.add_string(
                0xD1,
                row.get("ipsec-secret").map(String::as_str).unwrap_or(""),
            );
            rep.add_u32(0xD4, 0); // caller-id-type = ip-address
            rep.add_bool(
                0xD5,
                row.get("one-session-per-host").map(String::as_str) == Some("yes"),
            );
            rep.add_bool(0xD3, false); // allow-fast-path
            rep.add_u32(0xDB, 0); // l2tpv3-cookie-length
            rep.add_u32(0xD8, 0); // l2tpv3-digest-hash = md5
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let profiles = g.backend().list_generic("ppp/profile");
            let mut parts = Vec::new();
            if let Some(v) = msg.get_bool(0xC8) {
                parts.push(format!("enabled={}", if v { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_u32(0xDF) {
                let p = match v {
                    0 => "all",
                    3 => "l2tpv3",
                    _ => "l2tpv2",
                };
                parts.push(format!("protocol={p}"));
            }
            if let Some(v) = msg.get_u32(0xCA) {
                parts.push(format!("max-mtu={v}"));
            }
            if let Some(v) = msg.get_u32(0xCB) {
                parts.push(format!("max-mru={v}"));
            }
            if let Some(v) = msg.get_u32(0xCE) {
                parts.push(if v == 0 {
                    "mrru=disabled".into()
                } else {
                    format!("mrru={v}")
                });
            }
            if let Some(v) = msg.get_u32(0xCF) {
                parts.push(format!("keepalive-timeout={v}"));
            }
            if let Some(pid) = msg.get_u32(0xCC)
                && let Some(pname) = ppp_profile_name_by_id(&profiles, pid)
            {
                parts.push(format!("default-profile=\"{}\"", escape_q(&pname)));
            }
            if let Some(mask) = msg.get_u32(0xCD) {
                parts.push(format!("authentication={}", decode_ppp_methods_mask(mask)));
            }
            if let Some(v) = msg.get_u32(0xD0) {
                let u = match v {
                    1 => "yes",
                    2 => "required",
                    _ => "no",
                };
                parts.push(format!("use-ipsec={u}"));
            }
            if let Some(s) = msg.get_text(0xD1) {
                parts.push(format!("ipsec-secret=\"{}\"", escape_q(&s)));
            }
            if let Some(v) = msg.get_bool(0xD5) {
                parts.push(format!(
                    "one-session-per-host={}",
                    if v { "yes" } else { "no" }
                ));
            }
            if !parts.is_empty()
                && let Err(e) = g.execute(
                    &format!("/interface l2tp-server server set {}", parts.join(" ")),
                    &session.username,
                )
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_l2tp_secrets<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let rows = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("interface/l2tp-server/l2tp-secret")
            };
            let mut objs = Vec::new();
            for r in &rows {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, r.get(".id").map(|s| stable_obj_id(s)).unwrap_or(1));
                let addr = r.get("address").map(String::as_str).unwrap_or("0.0.0.0/0");
                o.add_string(STD_NAME, addr);
                if let Some((std::net::IpAddr::V4(ip), pfx)) =
                    openros_model::Value::parse_cidr(addr)
                {
                    o.add_u32(0x01, ipv4_to_le_u32(ip));
                    o.add_u32(0x02, prefix_to_mask_le(pfx));
                } else if let Ok(ip) = Ipv4Addr::from_str(addr) {
                    o.add_u32(0x01, ipv4_to_le_u32(ip));
                    o.add_u32(0x02, prefix_to_mask_le(32));
                }
                o.add_string(0x03, r.get("secret").map(String::as_str).unwrap_or(""));
                if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "L2TP secret not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD => {
            let addr = if let Some(ip_u32) = msg.get_u32(0x01) {
                let ip = le_u32_to_ipv4(ip_u32);
                let pfx = msg.get_u32(0x02).map(|m| m.count_ones()).unwrap_or(32);
                format!("{ip}/{pfx}")
            } else {
                "0.0.0.0/0".into()
            };
            let secret = msg.get_text(0x03).unwrap_or_default();
            let mut cmd_str = format!(
                "/interface l2tp-server l2tp-secret add address={addr} secret=\"{}\"",
                escape_q(&secret)
            );
            if let Some(c) = msg.get_text(STD_COMMENT) {
                cmd_str.push_str(&format!(" comment=\"{}\"", escape_q(&c)));
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g
                .backend()
                .list_generic("interface/l2tp-server/l2tp-secret");
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(sel) = row.get(".id")
                {
                    let _ = g.execute(
                        &format!("/interface l2tp-server l2tp-secret remove {sel}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_sstp_server<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET | STD_LIST => {
            let (row, profiles, certs) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend()
                        .list_generic("interface/sstp-server/server")
                        .into_iter()
                        .next()
                        .unwrap_or_default(),
                    g.backend().list_generic("ppp/profile"),
                    g.backend().list_generic("certificate"),
                )
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0x03, row.get("enabled").map(String::as_str) == Some("yes"));
            rep.add_u32(
                0x01,
                row.get("port").and_then(|s| s.parse().ok()).unwrap_or(443),
            );
            rep.add_u32(
                0x02,
                row.get("max-mtu")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1500),
            );
            rep.add_u32(
                0x05,
                row.get("max-mru")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1500),
            );
            rep.add_u32(
                0x0A,
                row.get("mrru").and_then(|s| s.parse().ok()).unwrap_or(0),
            );
            rep.add_u32(
                0x09,
                row.get("keepalive-timeout")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(60),
            );
            let dp = row
                .get("default-profile")
                .map(String::as_str)
                .unwrap_or("default");
            rep.add_u32(0x04, ppp_profile_id_by_name(&profiles, dp));
            rep.add_u32(
                0x06,
                encode_ppp_methods_mask(
                    row.get("authentication")
                        .map(String::as_str)
                        .unwrap_or("pap,chap,mschap1,mschap2"),
                ),
            );
            let cert_name = row.get("certificate").map(String::as_str).unwrap_or("none");
            rep.add_u32(0x07, cert_wire_id_by_name(&certs, cert_name));
            let tls_ver = if row.get("tls-version").map(String::as_str) == Some("only-1.2") {
                2
            } else {
                0
            };
            rep.add_u32(0x0D, tls_ver);
            rep.add_bool(
                0x08,
                row.get("verify-client-certificate").map(String::as_str) == Some("yes"),
            );
            let pfs = match row.get("pfs").map(String::as_str).unwrap_or("no") {
                "yes" => 1,
                "required" => 2,
                _ => 0,
            };
            rep.add_u32(0x0F, pfs);
            let cstr = row
                .get("ciphers")
                .map(String::as_str)
                .unwrap_or("aes256-sha,aes256-gcm");
            let mut cmask = 0u32;
            if cstr.contains("aes256-sha") {
                cmask |= 1;
            }
            if cstr.contains("aes256-gcm") {
                cmask |= 2;
            }
            rep.add_u32(0x0E, if cmask == 0 { 3 } else { cmask });
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let profiles = g.backend().list_generic("ppp/profile");
            let certs = g.backend().list_generic("certificate");
            let mut parts = Vec::new();
            if let Some(v) = msg.get_bool(0x03) {
                parts.push(format!("enabled={}", if v { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_u32(0x01) {
                parts.push(format!("port={v}"));
            }
            if let Some(v) = msg.get_u32(0x02) {
                parts.push(format!("max-mtu={v}"));
            }
            if let Some(v) = msg.get_u32(0x05) {
                parts.push(format!("max-mru={v}"));
            }
            if let Some(v) = msg.get_u32(0x0A) {
                parts.push(if v == 0 {
                    "mrru=disabled".into()
                } else {
                    format!("mrru={v}")
                });
            }
            if let Some(v) = msg.get_u32(0x09) {
                parts.push(format!("keepalive-timeout={v}"));
            }
            if let Some(pid) = msg.get_u32(0x04)
                && let Some(pname) = ppp_profile_name_by_id(&profiles, pid)
            {
                parts.push(format!("default-profile=\"{}\"", escape_q(&pname)));
            }
            if let Some(mask) = msg.get_u32(0x06) {
                parts.push(format!("authentication={}", decode_ppp_methods_mask(mask)));
            }
            if let Some(cid) = msg.get_u32(0x07) {
                let cname = cert_name_by_wire_id(&certs, cid);
                parts.push(format!("certificate=\"{}\"", escape_q(&cname)));
            }
            if let Some(tv) = msg.get_u32(0x0D) {
                parts.push(format!(
                    "tls-version={}",
                    if tv == 2 { "only-1.2" } else { "any" }
                ));
            }
            if let Some(v) = msg.get_bool(0x08) {
                parts.push(format!(
                    "verify-client-certificate={}",
                    if v { "yes" } else { "no" }
                ));
            }
            if let Some(v) = msg.get_u32(0x0F) {
                let pfs = match v {
                    1 => "yes",
                    2 => "required",
                    _ => "no",
                };
                parts.push(format!("pfs={pfs}"));
            }
            if let Some(cm) = msg.get_u32(0x0E) {
                let mut cs = Vec::new();
                if (cm & 1) != 0 {
                    cs.push("aes256-sha");
                }
                if (cm & 2) != 0 {
                    cs.push("aes256-gcm");
                }
                if !cs.is_empty() {
                    parts.push(format!("ciphers={}", cs.join(",")));
                }
            }
            if !parts.is_empty()
                && let Err(e) = g.execute(
                    &format!("/interface sstp-server server set {}", parts.join(" ")),
                    &session.username,
                )
            {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_ovpn_servers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (rows, profiles, certs) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("interface/ovpn-server/server"),
                    g.backend().list_generic("ppp/profile"),
                    g.backend().list_generic("certificate"),
                )
            };
            let mut objs = Vec::new();
            for r in &rows {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, r.get(".id").map(|s| stable_obj_id(s)).unwrap_or(1));
                let name = r.get("name").map(String::as_str).unwrap_or("ovpn-server1");
                o.add_string(STD_NAME, name);
                o.add_u32(
                    0xC9,
                    r.get("port").and_then(|s| s.parse().ok()).unwrap_or(1194),
                );
                o.add_u32(
                    0xCD,
                    if r.get("mode").map(String::as_str) == Some("ethernet") {
                        1
                    } else {
                        0
                    },
                );
                o.add_u32(
                    0xD5,
                    if r.get("protocol").map(String::as_str) == Some("udp") {
                        1
                    } else {
                        0
                    },
                );
                o.add_u32(
                    0xCE,
                    r.get("netmask").and_then(|s| s.parse().ok()).unwrap_or(24),
                );
                o.add_u32(
                    0xCA,
                    r.get("max-mtu")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1500),
                );
                o.add_u32(
                    0xD0,
                    r.get("keepalive-timeout")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(60),
                );
                let dp = r
                    .get("default-profile")
                    .map(String::as_str)
                    .unwrap_or("default");
                o.add_u32(0xCC, ppp_profile_id_by_name(&profiles, dp));
                let cname = r.get("certificate").map(String::as_str).unwrap_or("none");
                o.add_u32(0xD1, cert_wire_id_by_name(&certs, cname));
                o.add_bool(
                    0xD2,
                    r.get("require-client-certificate").map(String::as_str) == Some("yes"),
                );
                o.add_u32(
                    0xD6,
                    if r.get("tls-version").map(String::as_str) == Some("only-1.2") {
                        2
                    } else {
                        0
                    },
                );
                o.add_u32(0xD3, 8); // sha256
                o.add_u32(0xD4, 64); // aes256-gcm
                o.add_u32(0xEE, 3600);
                o.add_u32(0xEC, 1); // disabled
                o.add_u32(0xF0, 1); // VRF main
                o.add_u32(0xF2, 16); // pap
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "OVPN server not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let profiles = g.backend().list_generic("ppp/profile");
            let certs = g.backend().list_generic("certificate");
            let mut parts = Vec::new();
            if let Some(n) = msg.get_text(STD_NAME) {
                parts.push(format!("name=\"{}\"", escape_q(&n)));
            }
            if let Some(v) = msg.get_u32(0xC9) {
                parts.push(format!("port={v}"));
            }
            if let Some(v) = msg.get_u32(0xCD) {
                parts.push(format!("mode={}", if v == 1 { "ethernet" } else { "ip" }));
            }
            if let Some(v) = msg.get_u32(0xD5) {
                parts.push(format!("protocol={}", if v == 1 { "udp" } else { "tcp" }));
            }
            if let Some(v) = msg.get_u32(0xCE) {
                parts.push(format!("netmask={v}"));
            }
            if let Some(v) = msg.get_u32(0xCA) {
                parts.push(format!("max-mtu={v}"));
            }
            if let Some(v) = msg.get_u32(0xD0) {
                parts.push(format!("keepalive-timeout={v}"));
            }
            if let Some(pid) = msg.get_u32(0xCC)
                && let Some(pname) = ppp_profile_name_by_id(&profiles, pid)
            {
                parts.push(format!("default-profile=\"{}\"", escape_q(&pname)));
            }
            if let Some(cid) = msg.get_u32(0xD1) {
                let cname = cert_name_by_wire_id(&certs, cid);
                parts.push(format!("certificate=\"{}\"", escape_q(&cname)));
            }
            if let Some(v) = msg.get_bool(0xD2) {
                parts.push(format!(
                    "require-client-certificate={}",
                    if v { "yes" } else { "no" }
                ));
            }
            if let Some(v) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if v { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            if cmd == STD_ADD {
                match g.execute(
                    &format!("/interface ovpn-server server add {}", parts.join(" ")),
                    &session.username,
                ) {
                    Ok(out) => {
                        let id = out
                            .rows
                            .first()
                            .and_then(|r| r.get("ret"))
                            .map(|s| stable_obj_id(s))
                            .unwrap_or(1);
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, id);
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                let rows = g.backend().list_generic("interface/ovpn-server/server");
                for id in &ids {
                    if let Some(row) = rows
                        .iter()
                        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                        && let Some(sel) = row.get(".id")
                        && !parts.is_empty()
                        && let Err(e) = g.execute(
                            &format!(
                                "/interface ovpn-server server set {sel} {}",
                                parts.join(" ")
                            ),
                            &session.username,
                        )
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                let mut rep = base_reply(msg);
                if let Some(&first) = ids.first() {
                    rep.add_u32(STD_ID, first);
                }
                rep
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("interface/ovpn-server/server");
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(sel) = row.get(".id")
                {
                    let _ = g.execute(
                        &format!("/interface ovpn-server server remove {sel}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

/// OpenVPN Export `.ovpn` (`start=421, cancel=422, poll=423`) and Import `.ovpn` (`401..=403`) on `[27, 53]`.
pub(crate) fn handle_ovpn_export_import<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        421 => {
            let srv_id = msg.get_u32(0x1AC).unwrap_or(0);
            let pub_addr = msg
                .get_text(0x1A8)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "127.0.0.1".into());
            let mut g = engine.lock().expect("engine mutex poisoned");
            let servers = g.backend().list_generic("interface/ovpn-server/server");
            let srv = servers
                .iter()
                .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(srv_id))
                .or_else(|| servers.first())
                .cloned()
                .unwrap_or_default();
            let sname = srv
                .get("name")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("ovpn-server1");
            let port = srv.get("port").map(String::as_str).unwrap_or("1194");
            let proto = srv.get("protocol").map(String::as_str).unwrap_or("tcp");
            let dev = if srv.get("mode").map(String::as_str) == Some("ethernet") {
                "tap"
            } else {
                "tun"
            };
            let cert_name = srv
                .get("certificate")
                .map(String::as_str)
                .unwrap_or(BUILTIN_TLS_CERT_NAME);

            let mut ovpn = format!(
                "# Generated by OpenROS-Rust OVPN Server Export\n\
client\n\
dev {dev}\n\
proto {proto}\n\
remote {pub_addr} {port}\n\
resolv-retry infinite\n\
nobind\n\
persist-key\n\
persist-tun\n\
auth-user-pass\n\
cipher AES-256-GCM\n\
auth SHA256\n\
remote-cert-tls server\n\
verb 3\n"
            );
            if !openros_engine::is_plain_name(sname) || !openros_engine::is_plain_name(cert_name) {
                return error_reply(
                    msg,
                    ERR_FAILED,
                    "server or certificate name contains a path",
                );
            }
            let crt_candidates = [
                g.files_dir().join("certs").join(format!("{cert_name}.crt")),
                std::path::PathBuf::from(openros_engine::resolve_vpn_cert_paths("none").0),
            ];
            if let Some(pem) = crt_candidates
                .iter()
                .find_map(|p| std::fs::read_to_string(p).ok())
            {
                ovpn.push_str("\n<ca>\n");
                ovpn.push_str(pem.trim());
                ovpn.push_str("\n</ca>\n");
            }
            let fname = format!("{sname}.ovpn");
            let dir = g.files_dir().to_path_buf();
            let _ = std::fs::create_dir_all(&dir);
            if let Err(e) = std::fs::write(dir.join(&fname), ovpn) {
                return error_reply(msg, ERR_FAILED, &format!("failed to export {fname}: {e}"));
            }
            g.record_log("ovpn,info", format!("exported OpenVPN profile '{fname}'"));
            let mut rep = base_reply(msg);
            rep.add_string(0x194, format!("done ({fname})"));
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        422 | 423 | 401 | 402 | 403 => {
            let mut rep = base_reply(msg);
            rep.add_string(0x194, "done");
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

/// PPPoE Scan / Access Concentrator discovery (`[27, 15]`, `start=STD_START`, `cancel=STD_CANCEL`).
pub(crate) fn handle_pppoe_scan<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    _engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_START | STD_POLL => {
            // [R-05] Refuse instead of falsely echoing local PPPoE server config as live PADI scan results
            error_reply(
                msg,
                ERR_UNSUPPORTED,
                "Active L2 PPPoE PADI scanning is not yet implemented",
            )
        }
        STD_CANCEL => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_pppoe_servers<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST | STD_GET => {
            let (rows, profiles, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic("interface/pppoe-server/server"),
                    g.backend().list_generic("ppp/profile"),
                    g.backend().list_interfaces(),
                )
            };
            let mut objs = Vec::new();
            for r in &rows {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, r.get(".id").map(|s| stable_obj_id(s)).unwrap_or(1));
                let svc = r
                    .get("service-name")
                    .or_else(|| r.get("name"))
                    .map(String::as_str)
                    .unwrap_or("service1");
                o.add_string(STD_NAME, svc);
                o.add_string(0x01, svc);
                let iface_name = r.get("interface").map(String::as_str).unwrap_or("ether1");
                let if_id = ifaces
                    .iter()
                    .position(|i| i.name == iface_name)
                    .map(|p| (p + 1) as u32)
                    .unwrap_or(1);
                o.add_u32(0x02, if_id);
                o.add_u32(
                    0x0A,
                    r.get("max-mtu")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1480),
                );
                o.add_u32(
                    0x0B,
                    r.get("max-mru")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1480),
                );
                o.add_u32(
                    0x11,
                    r.get("mrru").and_then(|s| s.parse().ok()).unwrap_or(0),
                );
                o.add_u32(
                    0x0E,
                    r.get("keepalive-timeout")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(10),
                );
                let dp = r
                    .get("default-profile")
                    .map(String::as_str)
                    .unwrap_or("default");
                o.add_u32(0x0D, ppp_profile_id_by_name(&profiles, dp));
                o.add_bool(
                    0x18,
                    r.get("accept-empty-service").map(String::as_str) == Some("yes"),
                );
                o.add_bool(
                    0x0F,
                    r.get("one-session-per-host").map(String::as_str) == Some("yes"),
                );
                o.add_u32(
                    0x10,
                    r.get("max-sessions")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0),
                );
                o.add_u32(
                    0x0C,
                    encode_ppp_methods_mask(
                        r.get("authentication")
                            .map(String::as_str)
                            .unwrap_or("pap,chap,mschap1,mschap2"),
                    ),
                );
                o.add_bool(
                    0x1D,
                    r.get("accept-untagged").map(String::as_str) != Some("no"),
                );
                o.add_bool(
                    STD_DISABLED,
                    r.get("disabled").map(String::as_str) == Some("yes"),
                );
                if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            if cmd == STD_GET {
                if let Some(target_id) = msg.get_u32(STD_ID)
                    && let Some(found) = objs
                        .into_iter()
                        .find(|o| o.get_u32(STD_ID) == Some(target_id))
                {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(found.fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "PPPoE server not found");
            }
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => {
            let mut rep = base_reply(msg);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let profiles = g.backend().list_generic("ppp/profile");
            let ifaces = g.backend().list_interfaces();
            let mut parts = Vec::new();
            if let Some(s) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) {
                parts.push(format!("service-name=\"{}\"", escape_q(&s)));
            }
            if let Some(if_id) = msg.get_u32(0x02)
                && if_id > 0
                && let Some(iface) = ifaces.get((if_id - 1) as usize)
            {
                parts.push(format!("interface=\"{}\"", escape_q(&iface.name)));
            }
            if let Some(v) = msg.get_u32(0x0A) {
                parts.push(format!("max-mtu={v}"));
            }
            if let Some(v) = msg.get_u32(0x0B) {
                parts.push(format!("max-mru={v}"));
            }
            if let Some(v) = msg.get_u32(0x11) {
                parts.push(if v == 0 {
                    "mrru=disabled".into()
                } else {
                    format!("mrru={v}")
                });
            }
            if let Some(v) = msg.get_u32(0x0E) {
                parts.push(format!("keepalive-timeout={v}"));
            }
            if let Some(pid) = msg.get_u32(0x0D)
                && let Some(pname) = ppp_profile_name_by_id(&profiles, pid)
            {
                parts.push(format!("default-profile=\"{}\"", escape_q(&pname)));
            }
            if let Some(v) = msg.get_bool(0x18) {
                parts.push(format!(
                    "accept-empty-service={}",
                    if v { "yes" } else { "no" }
                ));
            }
            if let Some(v) = msg.get_bool(0x0F) {
                parts.push(format!(
                    "one-session-per-host={}",
                    if v { "yes" } else { "no" }
                ));
            }
            if let Some(v) = msg.get_u32(0x10) {
                parts.push(format!("max-sessions={v}"));
            }
            if let Some(mask) = msg.get_u32(0x0C) {
                parts.push(format!("authentication={}", decode_ppp_methods_mask(mask)));
            }
            if let Some(v) = msg.get_bool(0x1D) {
                parts.push(format!("accept-untagged={}", if v { "yes" } else { "no" }));
            }
            if let Some(v) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if v { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                parts.push(format!("comment=\"{}\"", escape_q(&c)));
            }
            if cmd == STD_ADD {
                if !parts.iter().any(|p| p.starts_with("interface=")) {
                    let first_if = ifaces.first().map(|i| i.name.as_str()).unwrap_or("ether1");
                    parts.push(format!("interface=\"{first_if}\""));
                }
                match g.execute(
                    &format!("/interface pppoe-server server add {}", parts.join(" ")),
                    &session.username,
                ) {
                    Ok(out) => {
                        let id = out
                            .rows
                            .first()
                            .and_then(|r| r.get("ret"))
                            .map(|s| stable_obj_id(s))
                            .unwrap_or(1);
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, id);
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                let rows = g.backend().list_generic("interface/pppoe-server/server");
                for id in &ids {
                    if let Some(row) = rows
                        .iter()
                        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                        && let Some(sel) = row.get(".id")
                        && !parts.is_empty()
                        && let Err(e) = g.execute(
                            &format!(
                                "/interface pppoe-server server set {sel} {}",
                                parts.join(" ")
                            ),
                            &session.username,
                        )
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                let mut rep = base_reply(msg);
                if let Some(&first) = ids.first() {
                    rep.add_u32(STD_ID, first);
                }
                rep
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("interface/pppoe-server/server");
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(sel) = row.get(".id")
                {
                    let _ = g.execute(
                        &format!("/interface pppoe-server server remove {sel}"),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- System -> Packages ([24, 23]) & Check For Updates ([24, 24]) ----

fn pkg_obj_id(p: &openros_engine::packages::PackageEntry) -> u32 {
    let kind = if p.installed { "inst" } else { "staged" };
    stable_obj_id(&format!("pkg:{}:{}:{}", p.name, kind, p.version))
}

fn encode_package_obj(
    p: &openros_engine::packages::PackageEntry,
    bundle_ids: &std::collections::BTreeMap<String, u32>,
) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, pkg_obj_id(p));
    o.add_string(0x01, &p.name);
    o.add_string(0x02, &p.version);
    o.add_u32(0x03, p.build_time);
    if let Some(ref b) = p.bundle
        && let Some(&bid) = bundle_ids.get(b)
    {
        o.add_u32(0x06, bid);
    }
    o.add_u32(0x07, p.scheduled_code());
    o.add_u32(0x0A, p.size_bytes.min(u32::MAX as u64) as u32);
    o.add_bool(0x0B, p.installed);
    o.add_bool(STD_DISABLED, p.disabled);
    o
}

pub(crate) fn handle_system_packages<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let paths = engine
                .lock()
                .expect("engine mutex poisoned")
                .package_paths();
            let pkgs = openros_engine::packages::list_system_packages(&paths);
            let mut bundle_ids = std::collections::BTreeMap::new();
            for p in &pkgs {
                if p.installed && p.bundle.is_none() {
                    bundle_ids.insert(p.name.clone(), pkg_obj_id(p));
                }
            }
            let objs: Vec<M2Message> = pkgs
                .iter()
                .map(|p| encode_package_obj(p, &bundle_ids))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let paths = engine
                .lock()
                .expect("engine mutex poisoned")
                .package_paths();
            let pkgs = openros_engine::packages::list_system_packages(&paths);
            let mut bundle_ids = std::collections::BTreeMap::new();
            for p in &pkgs {
                if p.installed && p.bundle.is_none() {
                    bundle_ids.insert(p.name.clone(), pkg_obj_id(p));
                }
            }
            if let Some(p) = pkgs.iter().find(|p| ids.contains(&pkg_obj_id(p))) {
                let mut rep = base_reply(msg);
                rep.fields.extend(encode_package_obj(p, &bundle_ids).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Package not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        1..=4 => {
            let action = match cmd {
                1 => "unschedule",
                2 => "uninstall",
                3 => "disable",
                4 => "enable",
                _ => "unschedule",
            };
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let paths = g.package_paths();
            let pkgs = openros_engine::packages::list_system_packages(&paths);
            for id in &ids {
                if let Some(p) = pkgs.iter().find(|p| pkg_obj_id(p) == *id) {
                    match openros_engine::packages::schedule_package_action(&paths, &p.name, action)
                    {
                        Ok(note) => {
                            g.record_log("system,info", format!("{}: {note}", session.username));
                        }
                        Err(e) => return error_reply(msg, ERR_FAILED, &e),
                    }
                }
            }
            base_reply(msg)
        }
        STD_START | STD_POLL => {
            let paths = engine
                .lock()
                .expect("engine mutex poisoned")
                .package_paths();
            let status = openros_engine::packages::check_installation(&paths);
            let mut rep = base_reply(msg);
            rep.add_string(0x01, status);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        STD_CANCEL => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

fn channel_to_code(ch: &str) -> u32 {
    match ch {
        "long-term" => 0,
        "stable" => 1,
        "testing" => 2,
        "development" => 3,
        _ => 1,
    }
}

fn code_to_channel(code: u32) -> &'static str {
    match code {
        0 => "long-term",
        1 => "stable",
        2 => "testing",
        3 => "development",
        _ => "stable",
    }
}

pub(crate) fn encode_package_update_fields(
    rep: &mut M2Message,
    st: &openros_engine::packages::PackageUpdateState,
) {
    rep.add_u32(0x0A, channel_to_code(&st.channel));
    rep.add_u32(0x0C, if st.mode == "http" { 1 } else { 0 });
    rep.add_u32(
        0x0D,
        match st.check_certificate.as_str() {
            "no" => 0,
            "yes-without-crl" => 2,
            _ => 1,
        },
    );
    rep.add_u32(
        0x0E,
        match st.ip_version.as_str() {
            "ipv4" => 1,
            "ipv6" => 2,
            _ => 0,
        },
    );
    rep.add_string(0x01, &st.installed_version);
    rep.add_string(0x02, &st.latest_version);
    rep.add_string(0x03, &st.status);
    rep.add_string(0x04, &st.changelog);
    rep.add_u32(0x05, st.state);
}

fn encode_package_update_reply(
    msg: &M2Message,
    st: &openros_engine::packages::PackageUpdateState,
) -> M2Message {
    let mut rep = base_reply(msg);
    encode_package_update_fields(&mut rep, st);
    rep
}

fn apply_update_fields_from_msg(
    msg: &M2Message,
    st: &mut openros_engine::packages::PackageUpdateState,
) {
    if let Some(c) = msg.get_u32(0x0A) {
        st.channel = code_to_channel(c).into();
    }
    if let Some(m) = msg.get_u32(0x0C) {
        st.mode = if m == 1 { "http" } else { "https" }.into();
    }
    if let Some(cc) = msg.get_u32(0x0D) {
        st.check_certificate = match cc {
            0 => "no",
            2 => "yes-without-crl",
            _ => "yes",
        }
        .into();
    }
    if let Some(iv) = msg.get_u32(0x0E) {
        st.ip_version = match iv {
            1 => "ipv4",
            2 => "ipv6",
            _ => "auto",
        }
        .into();
    }
}

pub(crate) fn handle_system_package_update<B: SystemBackend + 'static>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let st = engine
                .lock()
                .expect("engine mutex poisoned")
                .package_update_state();
            encode_package_update_reply(msg, &st)
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut st = g.package_update_state();
            apply_update_fields_from_msg(msg, &mut st);
            if let Err(e) = g.save_package_update_state(&st) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            encode_package_update_reply(msg, &st)
        }
        4 => {
            // Check For Updates (non-blocking background thread; live pushes via [24, 24] subscription)
            let (mut st, username) = {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let mut st = g.package_update_state();
                // The request may carry a new channel; only the policy right moves it.
                if g.actor_has_policy(&session.username, openros_auth::Policy::Policy) {
                    apply_update_fields_from_msg(msg, &mut st);
                    let _ = g.save_package_update_state(&st);
                }
                (st, session.username.clone())
            };
            let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
            if openros_engine::packages::begin_update_job(Arc::clone(&cancel)) {
                st.status = "finding out latest version...".into();
                {
                    let mut g = engine.lock().expect("engine mutex poisoned");
                    let _ = g.save_package_update_state(&st);
                }
                let eng = Arc::clone(engine);
                let mut job_st = st.clone();
                std::thread::spawn(move || {
                    let _guard = openros_engine::packages::UpdateJobGuard;
                    let mut on_progress = |s: &openros_engine::packages::PackageUpdateState| {
                        let mut g = eng.lock().expect("engine mutex poisoned");
                        let _ = g.save_package_update_state(s);
                    };
                    if let Err(e) = openros_engine::packages::check_for_updates_with_progress(
                        &mut job_st,
                        &mut on_progress,
                    ) {
                        job_st.state = 0;
                        job_st.status = if e.starts_with("ERROR:") {
                            e
                        } else {
                            format!("ERROR: {e}")
                        };
                    }
                    let mut g = eng.lock().expect("engine mutex poisoned");
                    let _ = g.save_package_update_state(&job_st);
                    g.record_log("system,info", format!("{username}: {}", job_st.status));
                });
            }
            encode_package_update_reply(msg, &st)
        }
        1 | 3 => {
            // Download (1) or Download & Install (3) — non-blocking with live progress pushes
            let auto_install = cmd == 3;
            let (paths, mut st, username) = {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let mut st = g.package_update_state();
                apply_update_fields_from_msg(msg, &mut st);
                let _ = g.save_package_update_state(&st);
                (g.package_paths(), st, session.username.clone())
            };
            let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
            if openros_engine::packages::begin_update_job(Arc::clone(&cancel)) {
                st.state = 2;
                st.status = "starting download...".into();
                {
                    let mut g = engine.lock().expect("engine mutex poisoned");
                    let _ = g.save_package_update_state(&st);
                }
                let eng = Arc::clone(engine);
                let mut job_st = st.clone();
                std::thread::spawn(move || {
                    let _guard = openros_engine::packages::UpdateJobGuard;
                    let mut last_save =
                        std::time::Instant::now() - std::time::Duration::from_secs(1);
                    let mut last_state = job_st.state;
                    let mut on_progress = |s: &openros_engine::packages::PackageUpdateState| {
                        let phase_changed =
                            s.state != last_state || !s.status.starts_with("downloading:");
                        if phase_changed
                            || last_save.elapsed() >= std::time::Duration::from_millis(500)
                        {
                            last_save = std::time::Instant::now();
                            last_state = s.state;
                            let mut g = eng.lock().expect("engine mutex poisoned");
                            let _ = g.save_package_update_state(s);
                        }
                    };
                    let res = openros_engine::packages::download_update_with_progress(
                        &paths,
                        &mut job_st,
                        Some(&cancel),
                        &mut on_progress,
                    );
                    let mut g = eng.lock().expect("engine mutex poisoned");
                    let _ = g.save_package_update_state(&job_st);
                    match res {
                        Ok(_) if auto_install => {
                            if let Err(e) = g.execute("/system package update install", &username) {
                                job_st.state = 0;
                                job_st.status = format!("ERROR: {e}");
                                let _ = g.save_package_update_state(&job_st);
                            }
                        }
                        Ok(_) => {
                            g.record_log("system,info", format!("{username}: {}", job_st.status));
                        }
                        Err(e) => {
                            if e != "Cancelled" {
                                job_st.status = if e.starts_with("ERROR:") {
                                    e
                                } else {
                                    format!("ERROR: {e}")
                                };
                                let _ = g.save_package_update_state(&job_st);
                            }
                            g.record_log(
                                "system,warning",
                                format!("{username}: {}", job_st.status),
                            );
                        }
                    }
                });
            }
            encode_package_update_reply(msg, &st)
        }
        2 => {
            // Cancel active background update/download job
            let _ = openros_engine::packages::cancel_active_update_job();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut st = g.package_update_state();
            st.state = 0;
            st.status = "Cancelled".into();
            let _ = g.save_package_update_state(&st);
            encode_package_update_reply(msg, &st)
        }
        5 => {
            // Apply Changes (reboot to apply staged .orospkg and scheduled enable/disable/uninstall)
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute("/system package apply-changes", &session.username) {
                Ok(_) => base_reply(msg),
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tools -> Speed Test ([29, 2]) & BTest Server ([29, 1]) ----

#[derive(Debug, Default, Clone)]
pub(crate) struct SpeedTestInner {
    pub remaining_s: u32,
    pub ping_summary: String,
    pub jitter_summary: String,
    pub loss_summary: String,
    pub tcp_down: String,
    pub tcp_up: String,
    pub udp_down: String,
    pub udp_up: String,
    pub status: String,
    pub done: bool,
}

pub(crate) struct SpeedTestTask {
    pub stop_flag: Arc<std::sync::atomic::AtomicBool>,
    pub inner: Arc<Mutex<SpeedTestInner>>,
}

impl SpeedTestTask {
    pub fn stop(&self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

pub(crate) fn handle_speed_test(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
) -> M2Message {
    match cmd {
        2 => {
            // Start (startcmd=2)
            let Some(target) = extract_tool_target(msg, 0x31) else {
                return error_reply(msg, ERR_FAILED, "Enter a Speed Test target address");
            };
            if target.len() > 253
                || !target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_'))
            {
                return error_reply(msg, ERR_FAILED, "Invalid Speed Test address");
            }
            let duration_s = msg.get_u32(0x26).unwrap_or(10).clamp(3, 60);
            let task_id = session.next_task;
            session.next_task = session.next_task.wrapping_add(1).max(1);
            let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop_flag);
            let inner = Arc::new(Mutex::new(SpeedTestInner {
                remaining_s: duration_s,
                status: format!("pinging {target}..."),
                ..Default::default()
            }));
            let inner_bg = Arc::clone(&inner);

            std::thread::spawn(move || {
                use std::io::Write;
                use std::net::{TcpStream, UdpSocket};
                use std::time::{Duration, Instant};

                // Phase 1: ICMP latency, jitter & packet loss (5 probes)
                let mut rtts: Vec<f64> = Vec::new();
                let sent = 5u32;
                if let Ok(out) = std::process::Command::new("ping")
                    .args(["-c", "5", "-W", "1", "-i", "0.2", &target])
                    .output()
                {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        if let Some(after) = line.split("time=").nth(1)
                            && let Some(num) = after.split_whitespace().next()
                            && let Ok(ms) = num.parse::<f64>()
                        {
                            rtts.push(ms);
                        }
                    }
                }
                {
                    let mut st = inner_bg.lock().expect("speed test mutex poisoned");
                    let recv = rtts.len() as u32;
                    let loss_pct = ((sent.saturating_sub(recv)) as f64 / sent as f64) * 100.0;
                    st.loss_summary =
                        format!("{loss_pct:.1}% ({}/{sent})", sent.saturating_sub(recv));
                    if !rtts.is_empty() {
                        let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
                        let max = rtts.iter().copied().fold(0.0_f64, f64::max);
                        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
                        st.ping_summary = format!("{min:.2} ms / {avg:.2} ms / {max:.2} ms");
                        let diffs: Vec<f64> =
                            rtts.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
                        if !diffs.is_empty() {
                            let jmin = diffs.iter().copied().fold(f64::INFINITY, f64::min);
                            let jmax = diffs.iter().copied().fold(0.0_f64, f64::max);
                            let javg = diffs.iter().sum::<f64>() / diffs.len() as f64;
                            st.jitter_summary =
                                format!("{jmin:.2} ms / {javg:.2} ms / {jmax:.2} ms");
                        } else {
                            st.jitter_summary = "0.00 ms / 0.00 ms / 0.00 ms".into();
                        }
                    } else {
                        st.ping_summary = "timeout".into();
                        st.jitter_summary = "n/a".into();
                    }
                    st.status = format!("measuring throughput to {target}...");
                }

                // Phase 2: TCP throughput probe (tries btest 2000, iperf3 5201, HTTP 80, HTTPS 443)
                let probe_dur = Duration::from_secs((duration_s / 2).max(2) as u64);
                let tcp_start = Instant::now();
                let mut tcp_bytes = 0u64;
                let mut connected_tcp = false;
                for port in [2000u16, 5201, 80, 443, 8291] {
                    if stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(addr) = format!("{target}:{port}").parse()
                        && let Ok(mut stream) =
                            TcpStream::connect_timeout(&addr, Duration::from_millis(800))
                    {
                        connected_tcp = true;
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        let buf = vec![0xA5u8; 32 * 1024];
                        while tcp_start.elapsed() < probe_dur
                            && !stop_bg.load(std::sync::atomic::Ordering::Relaxed)
                        {
                            match stream.write(&buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    tcp_bytes = tcp_bytes.saturating_add(n as u64);
                                    let el = tcp_start.elapsed().as_secs_f64().max(0.01);
                                    let mbps = (tcp_bytes as f64 * 8.0) / (el * 1_000_000.0);
                                    let rem = duration_s.saturating_sub(el as u32);
                                    let mut st =
                                        inner_bg.lock().expect("speed test mutex poisoned");
                                    st.remaining_s = rem;
                                    st.tcp_up = format!("{mbps:.2} Mbps");
                                    // [R-04] Do not mirror upload throughput into download
                                    st.tcp_down = "n/a (rx not measured)".into();
                                }
                            }
                        }
                        break;
                    }
                }
                if !connected_tcp {
                    let mut st = inner_bg.lock().expect("speed test mutex poisoned");
                    st.tcp_up = "no btest/TCP port reachable".into();
                    st.tcp_down = "no btest/TCP port reachable".into();
                }

                // Phase 3: UDP send rate measurement
                let udp_start = Instant::now();
                let mut udp_bytes = 0u64;
                if !stop_bg.load(std::sync::atomic::Ordering::Relaxed)
                    && let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
                    && sock.connect(format!("{target}:2000")).is_ok()
                {
                    let pkt = [0x5Au8; 1400];
                    while udp_start.elapsed() < Duration::from_secs(2)
                        && !stop_bg.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        if let Ok(n) = sock.send(&pkt) {
                            udp_bytes = udp_bytes.saturating_add(n as u64);
                        } else {
                            break;
                        }
                    }
                }
                let udp_el = udp_start.elapsed().as_secs_f64().max(0.01);
                let udp_mbps = (udp_bytes as f64 * 8.0) / (udp_el * 1_000_000.0);

                let mut st = inner_bg.lock().expect("speed test mutex poisoned");
                st.remaining_s = 0;
                st.udp_up = format!("{udp_mbps:.2} Mbps");
                // [R-04] Never mirror TCP upload speed into UDP download
                st.udp_down = "n/a (remote btest server required)".into();
                st.status = "done".into();
                st.done = true;
            });

            session
                .speed_tests
                .insert(task_id, SpeedTestTask { stop_flag, inner });
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, task_id);
            rep
        }
        1 => {
            // Poll (pollcmd=1)
            let Some(task_id) = msg.get_u32(STD_ID) else {
                let mut rep = base_reply(msg);
                rep.add_bool(STD_FINISHED, true);
                return rep;
            };
            let Some(task) = session.speed_tests.get(&task_id) else {
                let mut rep = base_reply(msg);
                rep.add_string(0x46, "done");
                rep.add_bool(STD_FINISHED, true);
                return rep;
            };
            let snap = task
                .inner
                .lock()
                .expect("speed test mutex poisoned")
                .clone();
            if snap.done {
                session.speed_tests.remove(&task_id);
            }
            let mut rep = base_reply(msg);
            rep.add_u32(0x4E, snap.remaining_s);
            rep.add_string(0x47, &snap.ping_summary);
            rep.add_string(0x48, &snap.jitter_summary);
            rep.add_string(0x49, &snap.loss_summary);
            rep.add_string(0x4A, &snap.tcp_down);
            rep.add_string(0x4B, &snap.tcp_up);
            rep.add_string(0x4C, &snap.udp_down);
            rep.add_string(0x4D, &snap.udp_up);
            rep.add_string(0x46, &snap.status);
            if snap.done {
                rep.add_bool(STD_FINISHED, true);
            }
            rep
        }
        3 => {
            // Cancel (cancelcmd=3)
            if let Some(task_id) = msg.get_u32(STD_ID)
                && let Some(t) = session.speed_tests.remove(&task_id)
            {
                t.stop();
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_btest_server<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/bandwidth-server";
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            // [R-06] No TCP/UDP:2000 BTest listener is implemented yet; always report disabled
            rep.add_bool(0x01, false);
            rep.add_bool(
                0x02,
                row.get("authenticate").map(String::as_str) != Some("no"),
            );
            rep.add_u32(
                0x03,
                row.get("allocate-udp-ports-from")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(2000),
            );
            rep.add_u32(
                0x05,
                row.get("max-sessions")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(100),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut fields = g
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            if let Some(v) = msg.get_bool(0x01) {
                // [R-06] Refuse enabling BTest Server since no port 2000 listener exists
                if v {
                    return error_reply(
                        msg,
                        ERR_UNSUPPORTED,
                        "Bandwidth Test server (port 2000) is not yet implemented",
                    );
                }
                fields.insert("enabled".into(), "no".into());
            }
            if let Some(v) = msg.get_bool(0x02) {
                fields.insert("authenticate".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_u32(0x03) {
                fields.insert("allocate-udp-ports-from".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x05) {
                fields.insert("max-sessions".into(), v.to_string());
            }
            if let Err(e) = g.set_generic_singleton(TABLE, fields) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_LIST => list_reply(msg, Vec::new()),
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tools -> Traffic Monitor ([20, 49]) ----

fn encode_traffic_monitor_obj(
    idx: usize,
    r: &std::collections::BTreeMap<String, String>,
    ifaces: &[openros_sys::InterfaceRecord],
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    if let Some(n) = r.get("name") {
        o.add_string(STD_NAME, n);
    }
    if let Some(iname) = r.get("interface")
        && let Some(pos) = ifaces.iter().position(|i| &i.name == iname)
    {
        o.add_u32(0x07, crate::stable_iface_id(&ifaces[pos].name));
    }
    let traffic_code = match r.get("traffic").map(String::as_str) {
        Some("received") => 2,
        _ => 1, // transmitted
    };
    o.add_u32(0x0C, traffic_code);
    let trigger_code = match r.get("trigger").map(String::as_str) {
        Some("below") => 2,
        Some("always") => 3,
        _ => 1, // above
    };
    o.add_u32(0x0B, trigger_code);
    let threshold = r
        .get("threshold")
        .and_then(|s| openros_qos::parse_rate_bps(s).ok())
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    o.add_u32(0x0A, threshold);
    if let Some(ev) = r.get("on-event")
        && !ev.is_empty()
    {
        o.add_string(0x09, ev);
    }
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    if let Some(c) = r.get("comment")
        && !c.is_empty()
    {
        o.add_string(STD_COMMENT, c);
    }
    o
}

pub(crate) fn handle_traffic_monitor<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/traffic-monitor";
    match cmd {
        STD_LIST => {
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(TABLE),
                    g.backend().list_interfaces(),
                )
            };
            let objs = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_traffic_monitor_obj(i, r, &ifaces))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(TABLE),
                    g.backend().list_interfaces(),
                )
            };
            if let Some((i, r)) = rows.iter().enumerate().find(|(idx, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields
                    .extend(encode_traffic_monitor_obj(i, r, &ifaces).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Traffic monitor not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let rows = g.backend().list_generic(TABLE);

            let mut fields = std::collections::BTreeMap::new();
            // [CRIT-01] Always stamp the authenticated WinBox session user as `owner` so a
            // `write`-only actor can never hijack an `admin`-owned traffic-monitor via STD_SET.
            fields.insert("owner".into(), session.username.clone());
            if let Some(n) = msg.get_text(STD_NAME) {
                fields.insert("name".into(), n);
            } else if cmd == STD_ADD {
                fields.insert("name".into(), format!("tmon{}", rows.len() + 1));
            }
            if let Some(if_id) = msg.get_u32(0x07)
                && if_id > 0
                && let Some(iface) = ifaces.get((if_id - 1) as usize)
            {
                fields.insert("interface".into(), iface.name.clone());
            } else if cmd == STD_ADD {
                let def_if = ifaces
                    .first()
                    .map(|i| i.name.clone())
                    .unwrap_or_else(|| "ether1".into());
                fields.insert("interface".into(), def_if);
            }
            if let Some(tc) = msg.get_u32(0x0C) {
                fields.insert(
                    "traffic".into(),
                    if tc == 2 { "received" } else { "transmitted" }.into(),
                );
            } else if cmd == STD_ADD {
                fields.insert("traffic".into(), "transmitted".into());
            }
            if let Some(tr) = msg.get_u32(0x0B) {
                fields.insert(
                    "trigger".into(),
                    match tr {
                        2 => "below",
                        3 => "always",
                        _ => "above",
                    }
                    .into(),
                );
            } else if cmd == STD_ADD {
                fields.insert("trigger".into(), "above".into());
            }
            if let Some(th) = msg.get_u64(0x0A) {
                fields.insert("threshold".into(), openros_qos::format_rate_bps(th));
            } else if cmd == STD_ADD {
                fields.insert("threshold".into(), "0".into());
            }
            if let Some(ev) = msg.get_text(0x09) {
                fields.insert("on-event".into(), ev);
            }
            if let Some(d) = msg.get_bool(STD_DISABLED) {
                fields.insert("disabled".into(), if d { "yes" } else { "no" }.into());
            } else if cmd == STD_ADD {
                fields.insert("disabled".into(), "no".into());
            }
            if let Some(c) = msg.get_text(STD_COMMENT) {
                fields.insert("comment".into(), c);
            }
            // Stamp/re-stamp `owner` to the authenticated WinBox session user on both add & edit
            // so WinBox-created rules execute in the daemon and a `write` user editing an
            // `admin`-created rule never inherits `admin` privileges.
            fields.insert("owner".into(), session.username.clone());

            if cmd == STD_ADD {
                match g.add_generic_entry(TABLE, fields) {
                    Ok(raw_id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&raw_id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                for id in &ids {
                    if let Some(row) = rows
                        .iter()
                        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                        && let Some(raw_id) = row.get(".id")
                        && let Err(e) = g.set_generic_entry(TABLE, raw_id, fields.clone())
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                let mut rep = base_reply(msg);
                if let Some(&first) = ids.first() {
                    rep.add_u32(STD_ID, first);
                }
                rep
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(TABLE);
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(raw_id) = row.get(".id")
                    && let Err(e) = g.remove_generic_entry(TABLE, raw_id)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tools -> Traffic Generator ([119, 1]) ----

pub(crate) fn handle_traffic_generator<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/traffic-generator";
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_u32(
                0x05,
                row.get("test-id").and_then(|s| s.parse().ok()).unwrap_or(0),
            );
            rep.add_u32(
                0x08,
                row.get("latency-distribution-max")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(100_000),
            );
            rep.add_u32(
                0x07,
                row.get("stats-samples-to-keep")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1000),
            );
            rep.add_u32(0x03, 0); // Latency Distribution Samples
            rep.add_string(0x04, "1s"); // Measure Interval
            rep.add_bool(0x01, session.traffic_gen_running); // Running statusbar
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut fields = g
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            if let Some(v) = msg.get_u32(0x05) {
                fields.insert("test-id".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x08) {
                fields.insert("latency-distribution-max".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x07) {
                fields.insert("stats-samples-to-keep".into(), v.to_string());
            }
            if let Err(e) = g.set_generic_singleton(TABLE, fields) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        1 => {
            // Start / Quick Start
            session.traffic_gen_running = true;
            if let Ok(mut g) = engine.lock() {
                g.record_log(
                    "system,info",
                    format!("{} started traffic generator", session.username),
                );
            }
            let mut rep = base_reply(msg);
            rep.add_bool(0x01, true);
            rep
        }
        2 => {
            // Stop
            session.traffic_gen_running = false;
            let mut rep = base_reply(msg);
            rep.add_bool(0x01, false);
            rep
        }
        6 | 8 => {
            let mut rep = base_reply(msg);
            rep.add_u32(0x64, 0);
            rep.add_u32(0x66, 0);
            rep.add_u32(0x67, 0);
            rep.add_bool(STD_FINISHED, true);
            rep
        }
        7 => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tools -> Email ([40]: Settings + cmd=123 Send Email) ----

fn extract_email_server(msg: &M2Message) -> Option<String> {
    if let Some(host) = msg.get_text(0x0E)
        && !host.trim().is_empty()
    {
        return Some(host.trim().to_string());
    }
    if let Some(ip4) = msg.get_u32(0x01) {
        let addr = le_u32_to_ipv4(ip4);
        if !addr.is_unspecified() {
            return Some(addr.to_string());
        }
    }
    if let Some(ip6) = msg.get_ip6(0x0C) {
        return Some(std::net::Ipv6Addr::from(ip6).to_string());
    }
    None
}

pub(crate) fn handle_email<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/e-mail";
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            let srv = row.get("server").map(String::as_str).unwrap_or("");
            if let Ok(ip4) = srv.parse::<Ipv4Addr>() {
                rep.add_u32(0x01, ipv4_to_le_u32(ip4));
            } else if let Ok(ip6) = srv.parse::<std::net::Ipv6Addr>() {
                rep.add_ip6(0x0C, ip6.octets());
            } else if !srv.is_empty() {
                rep.add_string(0x0E, srv);
            }
            if let Some(port) = row.get("port").and_then(|s| s.parse::<u32>().ok()) {
                rep.add_u32(0x07, port);
            }
            let tls_code = match row.get("tls").map(String::as_str) {
                Some("yes") => 1,
                Some("start-tls" | "starttls") => 2,
                _ => 0,
            };
            rep.add_u32(0x0D, tls_code);
            rep.add_u32(0x12, 1); // VRF = main
            rep.add_string(0x03, row.get("from").map(String::as_str).unwrap_or(""));
            if let Some(u) = row.get("user")
                && !u.is_empty()
            {
                rep.add_string(0x08, u);
            }
            if let Some(p) = row.get("password")
                && !p.is_empty()
            {
                rep.add_string(0x09, p);
            }
            let cert_code = match row.get("cert-verify").map(String::as_str) {
                Some("yes") => 1,
                Some("yes-without-crl") => 2,
                _ => 0,
            };
            rep.add_u32(0x13, cert_code);
            let last_st = row
                .get("last-status")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            rep.add_u32(0x14, last_st);
            let last_ip = row
                .get("last-address")
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            rep.add_u32(0x0F, ipv4_to_le_u32(last_ip));
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut fields = g
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            if let Some(srv) = extract_email_server(msg) {
                fields.insert("server".into(), srv);
            }
            if let Some(p) = msg.get_u32(0x07) {
                fields.insert("port".into(), p.to_string());
            }
            if let Some(tls) = msg.get_u32(0x0D) {
                fields.insert(
                    "tls".into(),
                    match tls {
                        1 => "yes",
                        2 => "start-tls",
                        _ => "no",
                    }
                    .into(),
                );
            }
            if let Some(from) = msg.get_text(0x03) {
                fields.insert("from".into(), from);
            }
            if let Some(u) = msg.get_text(0x08) {
                fields.insert("user".into(), u);
            }
            if let Some(p) = msg.get_text(0x09) {
                fields.insert("password".into(), p);
            }
            if let Some(cv) = msg.get_u32(0x13) {
                fields.insert(
                    "cert-verify".into(),
                    match cv {
                        1 => "yes",
                        2 => "yes-without-crl",
                        _ => "no",
                    }
                    .into(),
                );
            }
            if let Err(e) = g.set_generic_singleton(TABLE, fields) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        123 => {
            // Send Email via bundled curl SMTP/SMTPS/STARTTLS
            let saved = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            let server = extract_email_server(msg)
                .or_else(|| saved.get("server").cloned())
                .unwrap_or_default();
            if server.is_empty() {
                return error_reply(msg, ERR_FAILED, "Email server is not configured");
            }
            let tls = msg
                .get_u32(0x0D)
                .map(|c| match c {
                    1 => "yes",
                    2 => "start-tls",
                    _ => "no",
                })
                .unwrap_or_else(|| saved.get("tls").map(String::as_str).unwrap_or("no"));
            let port = msg
                .get_u32(0x07)
                .or_else(|| saved.get("port").and_then(|s| s.parse().ok()))
                .unwrap_or(match tls {
                    "yes" => 465,
                    "start-tls" | "starttls" => 587,
                    _ => 25,
                });
            let from = msg
                .get_text(0x03)
                .filter(|s| !s.is_empty())
                .or_else(|| saved.get("from").cloned())
                .unwrap_or_else(|| "openros@localhost".into());
            let user = msg
                .get_text(0x08)
                .filter(|s| !s.is_empty())
                .or_else(|| saved.get("user").cloned())
                .unwrap_or_default();
            let pass = msg
                .get_text(0x09)
                .filter(|s| !s.is_empty())
                .or_else(|| saved.get("password").cloned())
                .unwrap_or_default();
            let cert_verify = msg
                .get_u32(0x13)
                .map(|c| c != 0)
                .unwrap_or_else(|| saved.get("cert-verify").map(String::as_str) == Some("yes"));
            let to_list: Vec<String> = msg
                .get_str_array(0x11)
                .map(|s| s.to_vec())
                .or_else(|| msg.get_text(0x11).map(|s| vec![s]))
                .unwrap_or_default();
            if to_list.is_empty() {
                return error_reply(msg, ERR_FAILED, "Recipient (To) address is required");
            }
            let cc_list: Vec<String> = msg
                .get_str_array(0x0B)
                .map(|s| s.to_vec())
                .unwrap_or_default();
            let subject = msg.get_text(0x04).unwrap_or_default();
            let body = msg.get_text(0x05).unwrap_or_default();

            let mut rfc5322 = format!("From: {from}\r\nTo: {}\r\n", to_list.join(", "));
            if !cc_list.is_empty() {
                rfc5322.push_str(&format!("Cc: {}\r\n", cc_list.join(", ")));
            }
            rfc5322.push_str(&format!("Subject: {subject}\r\n\r\n{body}\r\n"));

            let recipients: Vec<&str> = to_list
                .iter()
                .chain(cc_list.iter())
                .map(|r| r.trim())
                .filter(|r| !r.is_empty())
                .collect();
            let port_text = port.to_string();
            let send_res = openros_engine::send_mail(&openros_engine::Mail {
                server: &server,
                port: &port_text,
                implicit_tls: tls == "yes",
                starttls: matches!(tls, "start-tls" | "starttls"),
                verify_certificate: cert_verify,
                from: &from,
                recipients: &recipients,
                user: &user,
                password: &pass,
                message: rfc5322.as_bytes(),
            });

            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut updated = saved;
            match send_res {
                Ok(()) => {
                    updated.insert("last-status".into(), "4".into()); // Succeeded
                    if let Ok(ip) = server.parse::<Ipv4Addr>() {
                        updated.insert("last-address".into(), ip.to_string());
                    }
                    let _ = g.set_generic_singleton(TABLE, updated);
                    g.record_log(
                        "e-mail,info",
                        format!(
                            "{} sent email to {} via {}:{}",
                            session.username,
                            to_list.join(","),
                            server,
                            port
                        ),
                    );
                    base_reply(msg)
                }
                Err(err) => {
                    updated.insert("last-status".into(), "3".into()); // Failed
                    let _ = g.set_generic_singleton(TABLE, updated);
                    error_reply(msg, ERR_FAILED, &format!("SMTP send failed: {err}"))
                }
            }
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- IP -> Traffic Flow Settings ([97, 1]) & Targets ([97, 2]) ----

pub(crate) fn handle_traffic_flow_settings<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "ip/traffic-flow";
    match cmd {
        1 | STD_GET | STD_POLL => {
            // Live Status tab ([97, 1] type:"status"): Finished Flows, Active Flows, Unmanaged Pkts/Bytes
            let st = openros_daemons::traffic_flow::TrafficFlowStats::read_status_file();
            let mut rep = base_reply(msg);
            rep.add_u32(0x01, st.finished_flows.min(u32::MAX as u64) as u32);
            rep.add_u32(0x02, st.active_flows.min(u32::MAX as u64) as u32);
            rep.add_u32(0x03, st.unmanaged_packets.min(u32::MAX as u64) as u32);
            rep.add_u32(0x04, st.unmanaged_bytes.min(u32::MAX as u64) as u32);
            rep
        }
        STD_LIST => {
            let st = openros_daemons::traffic_flow::TrafficFlowStats::read_status_file();
            let mut obj = M2Message::new();
            obj.add_u32(STD_ID, 1);
            obj.add_u32(0x01, st.finished_flows.min(u32::MAX as u64) as u32);
            obj.add_u32(0x02, st.active_flows.min(u32::MAX as u64) as u32);
            obj.add_u32(0x03, st.unmanaged_packets.min(u32::MAX as u64) as u32);
            obj.add_u32(0x04, st.unmanaged_bytes.min(u32::MAX as u64) as u32);
            list_reply(msg, vec![obj])
        }
        STD_ITEM_GET => {
            let (row, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend()
                        .list_generic(TABLE)
                        .into_iter()
                        .next()
                        .unwrap_or_default(),
                    g.backend().list_interfaces(),
                )
            };
            let mut rep = base_reply(msg);
            rep.add_bool(0x01, row.get("enabled").map(String::as_str) == Some("yes"));
            let if_ids: Vec<u32> = row
                .get("interfaces")
                .map(|s| {
                    s.split(',')
                        .filter_map(|tok| {
                            let t = tok.trim();
                            if t == "all" {
                                Some(u32::MAX)
                            } else if t == "local" {
                                Some(0)
                            } else {
                                ifaces
                                    .iter()
                                    .position(|i| i.name == t)
                                    .map(|p| (p + 1) as u32)
                            }
                        })
                        .collect()
                })
                .filter(|v: &Vec<u32>| !v.is_empty())
                .unwrap_or_else(|| vec![u32::MAX]);
            rep.add_u32_array(0x02, if_ids);
            rep.add_u32(
                0x04,
                row.get("cache-entries")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(65536),
            );
            rep.add_u32(
                0x06,
                row.get("active-flow-timeout")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1800),
            );
            rep.add_u32(
                0x07,
                row.get("inactive-flow-timeout")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(15),
            );
            rep.add_bool(
                0x09,
                row.get("packet-sampling").map(String::as_str) == Some("yes"),
            );
            rep.add_u32(
                0x0A,
                row.get("sampling-interval")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(100),
            );
            rep.add_u32(
                0x0B,
                row.get("sampling-space")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(100),
            );
            // IPFIX default flags
            for k in 0x03E9u32..=0x0400 {
                let key = format!("ipfix-{k:x}");
                rep.add_bool(k, row.get(&key).map(String::as_str) != Some("no"));
            }
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let mut fields = g
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            if let Some(v) = msg.get_bool(0x01) {
                fields.insert("enabled".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(ids) = msg.get_u32_array(0x02) {
                let names: Vec<String> = ids
                    .iter()
                    .filter_map(|&id| {
                        if id == u32::MAX {
                            Some("all".into())
                        } else if id == 0 {
                            Some("local".into())
                        } else {
                            ifaces.get((id - 1) as usize).map(|i| i.name.clone())
                        }
                    })
                    .collect();
                if !names.is_empty() {
                    fields.insert("interfaces".into(), names.join(","));
                }
            }
            if let Some(v) = msg.get_u32(0x04) {
                fields.insert("cache-entries".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x06) {
                fields.insert("active-flow-timeout".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x07) {
                fields.insert("inactive-flow-timeout".into(), v.to_string());
            }
            if let Some(v) = msg.get_bool(0x09) {
                fields.insert(
                    "packet-sampling".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(v) = msg.get_u32(0x0A) {
                fields.insert("sampling-interval".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x0B) {
                fields.insert("sampling-space".into(), v.to_string());
            }
            for k in 0x03E9u32..=0x0400 {
                if let Some(v) = msg.get_bool(k) {
                    fields.insert(format!("ipfix-{k:x}"), if v { "yes" } else { "no" }.into());
                }
            }
            if let Err(e) = g.set_generic_singleton(TABLE, fields) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

fn encode_traffic_flow_target_obj(
    idx: usize,
    r: &std::collections::BTreeMap<String, String>,
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    if let Some(src) = r.get("src-address") {
        if let Ok(ip4) = src.parse::<Ipv4Addr>() {
            o.add_u32(0x09, ipv4_to_le_u32(ip4));
        } else if let Ok(ip6) = src.parse::<std::net::Ipv6Addr>() {
            o.add_ip6(0x0A, ip6.octets());
        }
    }
    if let Some(dst) = r.get("dst-address") {
        if let Ok(ip4) = dst.parse::<Ipv4Addr>() {
            o.add_u32(0x01, ipv4_to_le_u32(ip4));
        } else if let Ok(ip6) = dst.parse::<std::net::Ipv6Addr>() {
            o.add_ip6(0x08, ip6.octets());
        }
    }
    o.add_u32(
        0x02,
        r.get("port").and_then(|s| s.parse().ok()).unwrap_or(2055),
    );
    o.add_u32(
        0x03,
        r.get("version").and_then(|s| s.parse().ok()).unwrap_or(9),
    );
    o.add_u32(
        0x04,
        r.get("v9-template-refresh")
            .and_then(|s| s.parse().ok())
            .unwrap_or(20),
    );
    o.add_u32(
        0x05,
        r.get("v9-template-timeout")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1800),
    );
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    o
}

pub(crate) fn handle_traffic_flow_targets<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "ip/traffic-flow/target";
    match cmd {
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE);
            let objs = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_traffic_flow_target_obj(i, r))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE);
            if let Some((i, r)) = rows.iter().enumerate().find(|(idx, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields
                    .extend(encode_traffic_flow_target_obj(i, r).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Traffic Flow target not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD | STD_SET => {
            let mut fields = std::collections::BTreeMap::new();
            if let Some(ip4) = msg.get_u32(0x09) {
                fields.insert("src-address".into(), le_u32_to_ipv4(ip4).to_string());
            } else if let Some(ip6) = msg.get_ip6(0x0A) {
                fields.insert(
                    "src-address".into(),
                    std::net::Ipv6Addr::from(ip6).to_string(),
                );
            }
            if let Some(ip4) = msg.get_u32(0x01) {
                fields.insert("dst-address".into(), le_u32_to_ipv4(ip4).to_string());
            } else if let Some(ip6) = msg.get_ip6(0x08) {
                fields.insert(
                    "dst-address".into(),
                    std::net::Ipv6Addr::from(ip6).to_string(),
                );
            } else if cmd == STD_ADD {
                fields.insert("dst-address".into(), "0.0.0.0".into());
            }
            if let Some(p) = msg.get_u32(0x02) {
                fields.insert("port".into(), p.to_string());
            } else if cmd == STD_ADD {
                fields.insert("port".into(), "2055".into());
            }
            if let Some(v) = msg.get_u32(0x03) {
                fields.insert("version".into(), v.to_string());
            } else if cmd == STD_ADD {
                fields.insert("version".into(), "9".into());
            }
            if let Some(v) = msg.get_u32(0x04) {
                fields.insert("v9-template-refresh".into(), v.to_string());
            }
            if let Some(v) = msg.get_u32(0x05) {
                fields.insert("v9-template-timeout".into(), v.to_string());
            }
            if let Some(d) = msg.get_bool(STD_DISABLED) {
                fields.insert("disabled".into(), if d { "yes" } else { "no" }.into());
            } else if cmd == STD_ADD {
                fields.insert("disabled".into(), "no".into());
            }
            let mut g = engine.lock().expect("engine mutex poisoned");
            if cmd == STD_ADD {
                match g.add_generic_entry(TABLE, fields) {
                    Ok(raw_id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&raw_id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                let rows = g.backend().list_generic(TABLE);
                for id in &ids {
                    if let Some(row) = rows
                        .iter()
                        .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                        && let Some(raw_id) = row.get(".id")
                        && let Err(e) = g.set_generic_entry(TABLE, raw_id, fields.clone())
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                let mut rep = base_reply(msg);
                if let Some(&first) = ids.first() {
                    rep.add_u32(STD_ID, first);
                }
                rep
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(TABLE);
            for id in &ids {
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get(".id").map(|s| stable_obj_id(s)) == Some(*id))
                    && let Some(raw_id) = row.get(".id")
                    && let Err(e) = g.remove_generic_entry(TABLE, raw_id)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => fallback_reply(msg, cmd),
    }
}

// ---- Tools -> Packet Sniffer Settings ([45, 1]) & IP -> UPnP Settings ([28, 0]) ----

pub(crate) fn handle_packet_sniffer_settings<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/sniffer";
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_u32(
                0x03,
                row.get("memory-limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(100),
            );
            rep.add_bool(
                0x05,
                row.get("only-headers").map(String::as_str) == Some("yes"),
            );
            rep.add_bool(
                0x14,
                row.get("memory-scroll").map(String::as_str) != Some("no"),
            );
            if let Some(f) = row.get("file-name")
                && !f.is_empty()
            {
                rep.add_string(0x02, f);
            }
            rep.add_u32(
                0x04,
                row.get("file-limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1000),
            );
            rep.add_bool(
                0x07,
                row.get("streaming-enabled").map(String::as_str) == Some("yes"),
            );
            let srv = row
                .get("streaming-server")
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            rep.add_u32(0x08, ipv4_to_le_u32(srv));
            rep.add_u32(
                0x09,
                row.get("streaming-port")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(37008),
            );
            rep.add_bool(
                0x13,
                row.get("filter-stream").map(String::as_str) == Some("yes"),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut fields = g
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            if let Some(v) = msg.get_u32(0x03) {
                fields.insert("memory-limit".into(), v.to_string());
            }
            if let Some(v) = msg.get_bool(0x05) {
                fields.insert("only-headers".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_bool(0x14) {
                fields.insert("memory-scroll".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_text(0x02) {
                fields.insert("file-name".into(), v);
            }
            if let Some(v) = msg.get_u32(0x04) {
                fields.insert("file-limit".into(), v.to_string());
            }
            if let Some(v) = msg.get_bool(0x07) {
                fields.insert(
                    "streaming-enabled".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(v) = msg.get_u32(0x08) {
                fields.insert("streaming-server".into(), le_u32_to_ipv4(v).to_string());
            }
            if let Some(v) = msg.get_u32(0x09) {
                fields.insert("streaming-port".into(), v.to_string());
            }
            if let Some(v) = msg.get_bool(0x13) {
                fields.insert("filter-stream".into(), if v { "yes" } else { "no" }.into());
            }
            if let Err(e) = g.set_generic_singleton(TABLE, fields) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

pub(crate) fn handle_upnp_settings<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "ip/upnp";
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            rep.add_bool(0x01, row.get("enabled").map(String::as_str) == Some("yes"));
            rep.add_bool(
                0x02,
                row.get("allow-disable-external-interface")
                    .map(String::as_str)
                    == Some("yes"),
            );
            rep.add_bool(
                0x03,
                row.get("show-dummy-rule").map(String::as_str) != Some("no"),
            );
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut fields = g
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            if let Some(v) = msg.get_bool(0x01) {
                fields.insert("enabled".into(), if v { "yes" } else { "no" }.into());
            }
            if let Some(v) = msg.get_bool(0x02) {
                fields.insert(
                    "allow-disable-external-interface".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Some(v) = msg.get_bool(0x03) {
                fields.insert(
                    "show-dummy-rule".into(),
                    if v { "yes" } else { "no" }.into(),
                );
            }
            if let Err(e) = g.set_generic_singleton(TABLE, fields) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_LIST => list_reply(msg, Vec::new()),
        _ => fallback_reply(msg, cmd),
    }
}

// ======================== Tools -> Graphing ([25, *]) ========================

fn encode_graphing_allow_addr(o: &mut M2Message, addr: &str) {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed == "0.0.0.0/0" {
        o.add_u32(0x01, 0);
        o.add_u32(0x02, 0);
        return;
    }
    if let Some((ip_str, pfx_str)) = trimmed.split_once('/') {
        if let Ok(ip4) = ip_str.parse::<Ipv4Addr>() {
            let pfx = pfx_str.parse::<u32>().unwrap_or(32).min(32);
            o.add_u32(0x01, ipv4_to_le_u32(ip4));
            o.add_u32(0x02, pfx);
            return;
        }
        if let Ok(ip6) = ip_str.parse::<std::net::Ipv6Addr>() {
            let pfx = pfx_str.parse::<u32>().unwrap_or(128).min(128);
            o.add_ip6(0x05, ip6.octets());
            o.add_u32(0x06, pfx);
            return;
        }
    } else if let Ok(ip4) = trimmed.parse::<Ipv4Addr>() {
        o.add_u32(0x01, ipv4_to_le_u32(ip4));
        o.add_u32(0x02, 32);
        return;
    }
    o.add_u32(0x01, 0);
    o.add_u32(0x02, 0);
}

fn decode_graphing_allow_addr(msg: &M2Message) -> Option<String> {
    if let Some(ip4_raw) = msg.get_u32(0x01) {
        let pfx = msg.get_u32(0x02).unwrap_or(0).min(32);
        return Some(format!("{}/{pfx}", le_u32_to_ipv4(ip4_raw)));
    }
    if let Some(ip6_raw) = msg.get_ip6(0x05) {
        let pfx = msg.get_u32(0x06).unwrap_or(0).min(128);
        return Some(format!("{}/{pfx}", std::net::Ipv6Addr::from(ip6_raw)));
    }
    None
}

fn encode_graphing_iface_rule(
    idx: usize,
    r: &std::collections::BTreeMap<String, String>,
    ifaces: &[openros_sys::InterfaceRecord],
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    let iface_name = r.get("interface").map(String::as_str).unwrap_or("all");
    let iface_id = if iface_name.eq_ignore_ascii_case("all") || iface_name.is_empty() {
        0
    } else {
        ifaces
            .iter()
            .position(|i| i.name == iface_name)
            .map(|p| (p + 1) as u32)
            .unwrap_or(0)
    };
    o.add_u32(0x04, iface_id);
    encode_graphing_allow_addr(
        &mut o,
        r.get("allow-address")
            .map(String::as_str)
            .unwrap_or("0.0.0.0/0"),
    );
    o.add_bool(
        0x03,
        r.get("store-on-disk").map(String::as_str) != Some("no"),
    );
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    o
}

/// Tools -> Graphing -> Interface Rules (`[25, 3]`)
pub(crate) fn handle_graphing_interface_rules<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/graphing/interface";
    match cmd {
        STD_LIST => {
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(TABLE),
                    g.backend().list_interfaces(),
                )
            };
            let objs = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_graphing_iface_rule(i, r, &ifaces))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let (rows, ifaces) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(TABLE),
                    g.backend().list_interfaces(),
                )
            };
            if let Some((i, r)) = rows.iter().enumerate().find(|(idx, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields
                    .extend(encode_graphing_iface_rule(i, r, &ifaces).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Interface graphing rule not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let mut fields = std::collections::BTreeMap::new();
            if let Some(ifc_id) = msg.get_u32(0x04) {
                let name = if ifc_id == 0 {
                    "all".to_string()
                } else {
                    ifaces
                        .get((ifc_id - 1) as usize)
                        .map(|i| i.name.clone())
                        .unwrap_or_else(|| "all".to_string())
                };
                fields.insert("interface".into(), name);
            } else if cmd == STD_ADD {
                fields.insert("interface".into(), "all".into());
            }
            if let Some(addr) = decode_graphing_allow_addr(msg) {
                fields.insert("allow-address".into(), addr);
            } else if cmd == STD_ADD {
                fields.insert("allow-address".into(), "0.0.0.0/0".into());
            }
            if let Some(v) = msg.get_bool(0x03) {
                fields.insert("store-on-disk".into(), if v { "yes" } else { "no" }.into());
            } else if cmd == STD_ADD {
                fields.insert("store-on-disk".into(), "yes".into());
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                fields.insert("disabled".into(), if dis { "yes" } else { "no" }.into());
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(TABLE, fields) {
                    Ok(row_id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&row_id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                let rows = g.backend().list_generic(TABLE);
                for (idx, r) in rows.iter().enumerate() {
                    let id = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((idx + 1) as u32);
                    if ids.contains(&id)
                        && let Some(raw_id) = r.get(".id")
                    {
                        let _ = g.set_generic_entry(TABLE, raw_id, fields.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(TABLE);
            for (idx, r) in rows.iter().enumerate() {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                if ids.contains(&id)
                    && let Some(raw_id) = r.get(".id")
                {
                    let _ = g.remove_generic_entry(TABLE, raw_id);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

fn encode_graphing_queue_rule(
    idx: usize,
    r: &std::collections::BTreeMap<String, String>,
    queues: &[std::collections::BTreeMap<String, String>],
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    let q_name = r.get("simple-queue").map(String::as_str).unwrap_or("all");
    let q_id = if q_name.eq_ignore_ascii_case("all") || q_name.is_empty() {
        0
    } else {
        queues
            .iter()
            .enumerate()
            .find(|(_, q)| q.get("name").map(String::as_str) == Some(q_name))
            .map(|(qi, q)| {
                q.get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((qi + 1) as u32)
            })
            .unwrap_or(0)
    };
    o.add_u32(0x04, q_id);
    encode_graphing_allow_addr(
        &mut o,
        r.get("allow-address")
            .map(String::as_str)
            .unwrap_or("0.0.0.0/0"),
    );
    o.add_bool(
        0x03,
        r.get("store-on-disk").map(String::as_str) != Some("no"),
    );
    o.add_bool(
        0x0A,
        r.get("allow-target").map(String::as_str) != Some("no"),
    );
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    o
}

/// Tools -> Graphing -> Queue Rules (`[25, 2]`)
pub(crate) fn handle_graphing_queue_rules<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/graphing/queue";
    match cmd {
        STD_LIST => {
            let (rows, queues) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(TABLE),
                    g.backend().list_generic("queue/simple"),
                )
            };
            let objs = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_graphing_queue_rule(i, r, &queues))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let (rows, queues) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().list_generic(TABLE),
                    g.backend().list_generic("queue/simple"),
                )
            };
            if let Some((i, r)) = rows.iter().enumerate().find(|(idx, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields
                    .extend(encode_graphing_queue_rule(i, r, &queues).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Queue graphing rule not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let queues = g.backend().list_generic("queue/simple");
            let mut fields = std::collections::BTreeMap::new();
            if let Some(qid) = msg.get_u32(0x04) {
                let name = if qid == 0 {
                    "all".to_string()
                } else {
                    queues
                        .iter()
                        .enumerate()
                        .find(|(qi, q)| {
                            q.get(".id")
                                .map(|s| stable_obj_id(s))
                                .unwrap_or((*qi + 1) as u32)
                                == qid
                        })
                        .and_then(|(_, q)| q.get("name").cloned())
                        .unwrap_or_else(|| "all".to_string())
                };
                fields.insert("simple-queue".into(), name);
            } else if cmd == STD_ADD {
                fields.insert("simple-queue".into(), "all".into());
            }
            if let Some(addr) = decode_graphing_allow_addr(msg) {
                fields.insert("allow-address".into(), addr);
            } else if cmd == STD_ADD {
                fields.insert("allow-address".into(), "0.0.0.0/0".into());
            }
            if let Some(v) = msg.get_bool(0x03) {
                fields.insert("store-on-disk".into(), if v { "yes" } else { "no" }.into());
            } else if cmd == STD_ADD {
                fields.insert("store-on-disk".into(), "yes".into());
            }
            if let Some(v) = msg.get_bool(0x0A) {
                fields.insert("allow-target".into(), if v { "yes" } else { "no" }.into());
            } else if cmd == STD_ADD {
                fields.insert("allow-target".into(), "yes".into());
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                fields.insert("disabled".into(), if dis { "yes" } else { "no" }.into());
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(TABLE, fields) {
                    Ok(row_id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&row_id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                let rows = g.backend().list_generic(TABLE);
                for (idx, r) in rows.iter().enumerate() {
                    let id = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((idx + 1) as u32);
                    if ids.contains(&id)
                        && let Some(raw_id) = r.get(".id")
                    {
                        let _ = g.set_generic_entry(TABLE, raw_id, fields.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(TABLE);
            for (idx, r) in rows.iter().enumerate() {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                if ids.contains(&id)
                    && let Some(raw_id) = r.get(".id")
                {
                    let _ = g.remove_generic_entry(TABLE, raw_id);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

fn encode_graphing_resource_rule(
    idx: usize,
    r: &std::collections::BTreeMap<String, String>,
) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    o.add_u32(STD_ID, id);
    encode_graphing_allow_addr(
        &mut o,
        r.get("allow-address")
            .map(String::as_str)
            .unwrap_or("0.0.0.0/0"),
    );
    o.add_bool(
        0x03,
        r.get("store-on-disk").map(String::as_str) != Some("no"),
    );
    o.add_bool(
        STD_DISABLED,
        r.get("disabled").map(String::as_str) == Some("yes"),
    );
    o
}

/// Tools -> Graphing -> Resource Rules (`[25, 5]`)
pub(crate) fn handle_graphing_resource_rules<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/graphing/resource";
    match cmd {
        STD_LIST => {
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE);
            let objs = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_graphing_resource_rule(i, r))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let rows = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE);
            if let Some((i, r)) = rows.iter().enumerate().find(|(idx, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields
                    .extend(encode_graphing_resource_rule(i, r).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Resource graphing rule not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut fields = std::collections::BTreeMap::new();
            if let Some(addr) = decode_graphing_allow_addr(msg) {
                fields.insert("allow-address".into(), addr);
            } else if cmd == STD_ADD {
                fields.insert("allow-address".into(), "0.0.0.0/0".into());
            }
            if let Some(v) = msg.get_bool(0x03) {
                fields.insert("store-on-disk".into(), if v { "yes" } else { "no" }.into());
            } else if cmd == STD_ADD {
                fields.insert("store-on-disk".into(), "yes".into());
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                fields.insert("disabled".into(), if dis { "yes" } else { "no" }.into());
            }
            if cmd == STD_ADD {
                match g.add_generic_entry(TABLE, fields) {
                    Ok(row_id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, stable_obj_id(&row_id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                }
            } else {
                let ids = msg.get_target_ids();
                let rows = g.backend().list_generic(TABLE);
                for (idx, r) in rows.iter().enumerate() {
                    let id = r
                        .get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((idx + 1) as u32);
                    if ids.contains(&id)
                        && let Some(raw_id) = r.get(".id")
                    {
                        let _ = g.set_generic_entry(TABLE, raw_id, fields.clone());
                    }
                }
                base_reply(msg)
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic(TABLE);
            for (idx, r) in rows.iter().enumerate() {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                if ids.contains(&id)
                    && let Some(raw_id) = r.get(".id")
                {
                    let _ = g.remove_generic_entry(TABLE, raw_id);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

/// Tools -> Graphing -> Graphing Settings (`[25, 10]`)
pub(crate) fn handle_graphing_settings<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    const TABLE: &str = "tool/graphing";
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let row = engine
                .lock()
                .expect("engine mutex poisoned")
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut rep = base_reply(msg);
            let store_every = match row.get("store-every").map(String::as_str) {
                Some("hour") => 2,
                Some("24hours") | Some("24 hours") => 3,
                _ => 1, // 5 min
            };
            rep.add_u32(0x01, store_every);
            let refresh = row
                .get("page-refresh")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(300);
            rep.add_u32(0x04, refresh);
            rep
        }
        STD_ITEM_SET | STD_SET => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut fields = g
                .backend()
                .list_generic(TABLE)
                .into_iter()
                .next()
                .unwrap_or_default();
            if let Some(v) = msg.get_u32(0x01) {
                let s = match v {
                    2 => "hour",
                    3 => "24hours",
                    _ => "5min",
                };
                fields.insert("store-every".into(), s.into());
            }
            if let Some(v) = msg.get_u32(0x04) {
                fields.insert("page-refresh".into(), v.to_string());
            }
            if let Err(e) = g.set_generic_singleton(TABLE, fields) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_LIST => list_reply(msg, Vec::new()),
        _ => fallback_reply(msg, cmd),
    }
}

fn unix_now_u32() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// Tools -> Graphing -> Interface Graphs (`[25, 4]`, read-only live graphs)
pub(crate) fn handle_graphing_interface_graphs<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let (rules, ifaces) = {
        let g = engine.lock().expect("engine mutex poisoned");
        (
            g.backend().list_generic("tool/graphing/interface"),
            g.backend().list_interfaces(),
        )
    };
    let active_rules: Vec<&str> = rules
        .iter()
        .filter(|r| r.get("disabled").map(String::as_str) != Some("yes"))
        .map(|r| r.get("interface").map(String::as_str).unwrap_or("all"))
        .collect();

    let store = openros_daemons::graphing::GraphingStore::load_live();
    let now_ts = unix_now_u32();
    let mut objs = Vec::new();
    for (idx, ifc) in ifaces.iter().enumerate() {
        let matched = active_rules
            .iter()
            .any(|rule| rule.eq_ignore_ascii_case("all") || *rule == ifc.name);
        if !matched {
            continue;
        }
        let id = (idx + 1) as u32;
        let (rx_bps, tx_bps) = session
            .iface_prev_stats
            .get(&ifc.name)
            .map(|s| {
                (
                    s.rx_bps.min(u32::MAX as u64) as u32,
                    s.tx_bps.min(u32::MAX as u64) as u32,
                )
            })
            .unwrap_or((0, 0));

        let mut o = M2Message::new();
        o.add_u32(STD_ID, id);
        if let Some(tf) = store.interfaces.get(&ifc.name)
            && !tf.daily.rx.is_empty()
        {
            o.add_u32_array(0x5B, tf.daily.to_winbox_planar());
            o.add_u32_array(0x5C, tf.weekly.to_winbox_planar());
            o.add_u32_array(0x5D, tf.monthly.to_winbox_planar());
            o.add_u32_array(0x5E, tf.yearly.to_winbox_planar());
        } else {
            // Fixed-384 planar 2-curve fallback: [0..0, rx, 0..0, tx] (768 u32s)
            let mut ds = openros_daemons::graphing::DualSeries::default();
            ds.push(rx_bps, tx_bps);
            let series = ds.to_winbox_planar();
            o.add_u32_array(0x5B, series.clone());
            o.add_u32_array(0x5C, series.clone());
            o.add_u32_array(0x5D, series.clone());
            o.add_u32_array(0x5E, series);
        }
        o.add_u32(0x65, now_ts);
        o.add_u32(0x66, 0);
        objs.push(o);
    }

    match cmd {
        STD_LIST => list_reply(msg, objs),
        STD_GET => {
            let ids = msg.get_target_ids();
            if let Some(o) = objs
                .into_iter()
                .find(|o| o.get_u32(STD_ID).is_some_and(|id| ids.contains(&id)))
            {
                let mut rep = base_reply(msg);
                rep.fields.extend(o.fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Interface graph not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

/// Tools -> Graphing -> Queue Graphs (`[25, 1]`, read-only live graphs)
pub(crate) fn handle_graphing_queue_graphs<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let (rules, queues) = {
        let g = engine.lock().expect("engine mutex poisoned");
        (
            g.backend().list_generic("tool/graphing/queue"),
            g.backend().list_generic("queue/simple"),
        )
    };
    let active_rules: Vec<&str> = rules
        .iter()
        .filter(|r| r.get("disabled").map(String::as_str) != Some("yes"))
        .map(|r| r.get("simple-queue").map(String::as_str).unwrap_or("all"))
        .collect();

    let now_ts = unix_now_u32();
    let mut objs = Vec::new();
    for (idx, q) in queues.iter().enumerate() {
        let qname = q.get("name").map(String::as_str).unwrap_or("");
        let matched = active_rules
            .iter()
            .any(|rule| rule.eq_ignore_ascii_case("all") || *rule == qname);
        if !matched {
            continue;
        }
        let id = q
            .get(".id")
            .map(|s| stable_obj_id(s))
            .unwrap_or((idx + 1) as u32);
        let mut o = M2Message::new();
        o.add_u32(STD_ID, id);
        let series = vec![0u32; openros_daemons::graphing::MAX_POINTS * 2];
        o.add_u32_array(0x5B, series.clone());
        o.add_u32_array(0x5C, series.clone());
        o.add_u32_array(0x5D, series.clone());
        o.add_u32_array(0x5E, series);
        o.add_u32(0x65, now_ts);
        o.add_u32(0x66, 0);
        objs.push(o);
    }

    match cmd {
        STD_LIST => list_reply(msg, objs),
        STD_GET => {
            let ids = msg.get_target_ids();
            if let Some(o) = objs
                .into_iter()
                .find(|o| o.get_u32(STD_ID).is_some_and(|id| ids.contains(&id)))
            {
                let mut rep = base_reply(msg);
                rep.fields.extend(o.fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Queue graph not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

/// Tools -> Graphing -> Resource Graphs (`[25, 6]`, read-only live CPU/Memory/HDD graphs)
pub(crate) fn handle_graphing_resource_graphs<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let (has_active_rule, res) = {
        let g = engine.lock().expect("engine mutex poisoned");
        let rules = g.backend().list_generic("tool/graphing/resource");
        let active = rules
            .iter()
            .any(|r| r.get("disabled").map(String::as_str) != Some("yes"));
        (active, g.backend().resources())
    };

    let store = openros_daemons::graphing::GraphingStore::load_live();
    let now_ts = unix_now_u32();
    let mut objs = Vec::new();
    if has_active_rule {
        let mem_total_kib = if store.memory.total > 0 {
            store.memory.total
        } else {
            res.total_memory_kib.min(u32::MAX as u64) as u32
        };
        let mem_used_kib = res
            .total_memory_kib
            .saturating_sub(res.free_memory_kib)
            .min(u32::MAX as u64) as u32;
        let cpu_pct = store.cpu.daily.last().copied().unwrap_or(1);
        let hdd_total_kib = if store.hdd.total > 0 {
            store.hdd.total
        } else {
            1024 * 1024
        };
        let hdd_used_kib = store.hdd.daily.last().copied().unwrap_or(64 * 1024);

        for (id, total, tf, fallback) in [
            (1u32, 100u32, &store.cpu, cpu_pct),
            (2u32, mem_total_kib, &store.memory, mem_used_kib),
            (3u32, hdd_total_kib, &store.hdd, hdd_used_kib),
        ] {
            let mut o = M2Message::new();
            o.add_u32(STD_ID, id);
            o.add_u32(0x0C94, total);
            let fb = [fallback];
            let d = openros_daemons::graphing::pad_single_winbox(if tf.daily.is_empty() {
                &fb
            } else {
                &tf.daily
            });
            let w = openros_daemons::graphing::pad_single_winbox(if tf.weekly.is_empty() {
                &fb
            } else {
                &tf.weekly
            });
            let m = openros_daemons::graphing::pad_single_winbox(if tf.monthly.is_empty() {
                &fb
            } else {
                &tf.monthly
            });
            let y = openros_daemons::graphing::pad_single_winbox(if tf.yearly.is_empty() {
                &fb
            } else {
                &tf.yearly
            });
            o.add_u32_array(0x5B, d);
            o.add_u32_array(0x5C, w);
            o.add_u32_array(0x5D, m);
            o.add_u32_array(0x5E, y);
            o.add_u32(0x65, now_ts);
            o.add_u32(0x66, 0);
            objs.push(o);
        }
    }

    match cmd {
        STD_LIST => list_reply(msg, objs),
        STD_GET => {
            let ids = msg.get_target_ids();
            if let Some(o) = objs
                .into_iter()
                .find(|o| o.get_u32(STD_ID).is_some_and(|id| ids.contains(&id)))
            {
                let mut rep = base_reply(msg);
                rep.fields.extend(o.fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Resource graph not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        _ => fallback_reply(msg, cmd),
    }
}

/// Tools -> RoMON Settings & RoMON Ping (`[127, 2]`).
///
/// Schema (`roteros.jg.gz`):
/// - Settings (`STD_GET` / `STD_ITEM_GET` / `STD_SET` / `STD_RESET`):
///   `b1` (Enabled), `r2` (ID, 6-byte MAC), `S3` (Secrets), `r65` (Current ID, 6-byte MAC, ro)
/// - Ping (`cmd == 7` start, `cmd == 8` cancel):
///   request `r1` (ID MAC), `u2` (size), `u4` (interval ms), `u3` (count)
///   reply `u6d` (seq), `r1` (host), `u64` (time scaled x1000), `u2` (size), `s65` (status),
///   status bar `u6b` (% loss), `u66` (min ms), `u68` (avg ms), `u67` (max ms)
pub(crate) fn handle_romon_settings_and_ping<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    // RoMON Ping start (7): allocate task_id & return STD_ID so WinBox polls STD_LIST every 1s
    if cmd == 7 {
        let target_raw = msg.get_raw(0x01).unwrap_or(&[]);
        let target_mac: [u8; 6] = if target_raw.len() == 6 {
            let mut m = [0u8; 6];
            m.copy_from_slice(target_raw);
            m
        } else {
            [0u8; 6]
        };
        let pkt_size = msg.get_u32(0x02).unwrap_or(32).clamp(4, 1400);
        let max_count = msg.get_u32(0x03).filter(|c| *c > 0);
        let task_id = session.next_task;
        session.next_task = session.next_task.wrapping_add(1).max(1);
        let session_id = (0x4000u16).wrapping_add(task_id as u16);
        session.romon_ping_tasks.insert(
            task_id,
            crate::RomonPingTask {
                target_mac,
                pkt_size,
                max_count,
                session_id,
                seq: 0,
                rows: Vec::new(),
                received: 0,
                min_ms: u32::MAX,
                max_ms: 0,
                sum_ms: 0,
            },
        );
        let mut rep = base_reply(msg);
        rep.add_u32(STD_ID, task_id);
        return rep;
    }
    if cmd == 8 {
        if let Some(tid) = msg.get_u32(STD_ID) {
            session.romon_ping_tasks.remove(&tid);
        } else {
            session.romon_ping_tasks.clear();
        }
        return base_reply(msg);
    }
    // RoMON Ping live poll (STD_LIST with task_id)
    if cmd == STD_LIST
        && let Some(tid) = msg.get_u32(STD_ID)
    {
        let Some(task) = session.romon_ping_tasks.get_mut(&tid) else {
            return error_reply(msg, ERR_NO_ITEM, "The command is not running");
        };
        let done = task.max_count.is_some_and(|mc| task.seq >= mc);
        if !done {
            task.seq += 1;
            let seq = task.seq;
            let target_str = openros_daemons::romon::format_mac(&task.target_mac);
            let own_id = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("tool/romon")
                    .into_iter()
                    .next()
                    .and_then(|r| {
                        r.get("id")
                            .and_then(|s| openros_daemons::romon::parse_mac(s))
                    })
                    .filter(|m| *m != [0u8; 6])
                    .unwrap_or_else(openros_daemons::romon::detect_default_romon_id)
            };
            let peers = openros_daemons::romon::read_romon_peers();
            let peer_opt = peers
                .iter()
                .find(|p| p.address.eq_ignore_ascii_case(&target_str));
            let mut rtt_us: Option<u32> = None;
            if task.target_mac == own_id {
                rtt_us = Some(100);
            } else if let Some(peer) = peer_opt
                && let Some(dst_eth) = openros_daemons::romon::parse_mac(&peer.next_hop_mac)
                && !peer.ifname.is_empty()
                && let Some(src_eth) =
                    std::fs::read_to_string(format!("/sys/class/net/{}/address", peer.ifname))
                        .ok()
                        .and_then(|s| openros_daemons::romon::parse_mac(&s))
            {
                let sent_us = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_micros() as u64)
                    .unwrap_or(0);
                let frame = openros_daemons::romon::encode_ping_frame(
                    dst_eth,
                    src_eth,
                    own_id,
                    task.target_mac,
                    1,
                    task.session_id,
                    1, // Echo Request
                    seq,
                    task.pkt_size as usize,
                );
                if openros_daemons::romon::transmit_raw_frame(&peer.ifname, &frame) {
                    for _ in 0..25 {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        if let Some(rx_us) =
                            openros_daemons::romon::take_ping_reply_us(task.session_id, seq)
                        {
                            let delta = rx_us.saturating_sub(sent_us).max(100) as u32;
                            rtt_us = Some(delta);
                            break;
                        }
                    }
                }
            }

            let mut row = M2Message::new();
            row.add_u32(STD_ID, seq);
            row.add_u32(0x6D, seq);
            row.add_raw(0x01, task.target_mac.to_vec());
            row.add_u32(0x02, task.pkt_size);
            if let Some(us) = rtt_us {
                let ms = (us / 1000).max(1);
                task.received += 1;
                task.min_ms = task.min_ms.min(ms);
                task.max_ms = task.max_ms.max(ms);
                task.sum_ms += ms as u64;
                row.add_u32(0x64, us);
                row.add_string(0x65, "");
            } else {
                row.add_u32(0x64, 0);
                row.add_string(0x65, "timeout");
            }
            let loss = ((task.seq - task.received) * 100)
                .checked_div(task.seq)
                .unwrap_or(0);
            row.add_u32(0x6B, loss);
            if task.received > 0 {
                row.add_u32(0x66, task.min_ms);
                row.add_u32(0x68, (task.sum_ms / task.received as u64) as u32);
                row.add_u32(0x67, task.max_ms);
            }
            task.rows.push(row);
            if task.rows.len() > 200 {
                task.rows.remove(0);
            }
        }
        let mut rep = base_reply(msg);
        rep.add_msg_array(STD_OBJECTS, task.rows.clone());
        if task.max_count.is_some_and(|mc| task.seq >= mc) {
            rep.add_bool(STD_FINISHED, true);
        }
        return rep;
    }

    // RoMON Settings
    let read_settings = |g: &Engine<B>| -> M2Message {
        let row = g
            .backend()
            .list_generic("tool/romon")
            .into_iter()
            .next()
            .unwrap_or_default();
        let enabled = row.get("enabled").map(String::as_str) == Some("yes");
        let cfg_id = row
            .get("id")
            .and_then(|s| openros_daemons::romon::parse_mac(s))
            .unwrap_or([0u8; 6]);
        let current_id = if cfg_id != [0u8; 6] {
            cfg_id
        } else {
            openros_daemons::romon::detect_default_romon_id()
        };
        let secrets: Vec<String> = row
            .get("secrets")
            .map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut rep = base_reply(msg);
        rep.add_bool(0x01, enabled);
        if cfg_id != [0u8; 6] {
            rep.add_raw(0x02, cfg_id.to_vec());
        }
        if !secrets.is_empty() {
            rep.add_string_array(0x03, secrets);
        }
        rep.add_raw(0x65, current_id.to_vec());
        rep
    };

    match cmd {
        STD_ITEM_GET | STD_GET | STD_LIST | STD_SUBSCRIBE => {
            let g = engine.lock().expect("engine mutex poisoned");
            read_settings(&g)
        }
        STD_ITEM_SET | STD_SET => {
            let mut fields = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend()
                    .list_generic("tool/romon")
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            };
            if let Some(en) = msg.get_bool(0x01) {
                fields.insert("enabled".into(), if en { "yes" } else { "no" }.into());
            }
            if let Some(raw) = msg.get_raw(0x02) {
                if raw.len() == 6 {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(raw);
                    fields.insert("id".into(), openros_daemons::romon::format_mac(&m));
                } else {
                    fields.insert("id".into(), "00:00:00:00:00:00".into());
                }
            }
            if let Some(sec_arr) = msg.get_str_array(0x03) {
                fields.insert("secrets".into(), sec_arr.join(","));
            }
            let _ = session;
            let mut g = engine.lock().expect("engine mutex poisoned");
            if let Err(e) = g.set_generic_singleton("tool/romon", fields) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            read_settings(&g)
        }
        0x00FE_0010 => {
            let mut fields = std::collections::BTreeMap::new();
            fields.insert("enabled".into(), "no".into());
            fields.insert("id".into(), "00:00:00:00:00:00".into());
            fields.insert("secrets".into(), String::new());
            let mut g = engine.lock().expect("engine mutex poisoned");
            let _ = g.set_generic_singleton("tool/romon", fields);
            read_settings(&g)
        }
        _ => fallback_reply(msg, cmd),
    }
}

/// Tools -> RoMON Ports (`[127, 1]`).
pub(crate) fn handle_romon_ports<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    let encode_row = |r: &std::collections::BTreeMap<String, String>,
                      ifaces: &[openros_sys::InterfaceRecord],
                      lists: &[openros_sys::InterfaceListRecord]|
     -> M2Message {
        let mut o = M2Message::new();
        let id = r.get(".id").map(String::as_str).unwrap_or("*0");
        o.add_u32(STD_ID, stable_obj_id(id));
        let iface_name = r.get("interface").map(String::as_str).unwrap_or("all");
        let iface_id = if iface_name.eq_ignore_ascii_case("all") {
            0xFFFF_FFFF
        } else if let Some(ifc) = ifaces.iter().find(|i| i.name == iface_name) {
            stable_obj_id(&ifc.name)
        } else if let Some(lst) = lists.iter().find(|l| l.name == iface_name) {
            stable_obj_id(&lst.id)
        } else {
            0xFFFF_FFFF
        };
        o.add_u32(0x01, iface_id);
        o.add_bool(0x02, r.get("forbid").map(String::as_str) == Some("yes"));
        o.add_u32(
            0x03,
            r.get("cost")
                .and_then(|c| c.parse::<u32>().ok())
                .unwrap_or(100),
        );
        let secrets: Vec<String> = r
            .get("secrets")
            .map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if !secrets.is_empty() {
            o.add_string_array(0x04, secrets);
        }
        if r.get("disabled").map(String::as_str) == Some("yes") {
            o.add_bool(STD_DISABLED, true);
        }
        if r.get("default").map(String::as_str) == Some("yes") {
            o.add_bool(STD_DEFAULT, true);
        }
        if let Some(c) = r.get("comment")
            && !c.is_empty()
        {
            o.add_string(STD_COMMENT, c);
        }
        o
    };

    let resolve_iface_id = |uid: u32, g: &Engine<B>| -> String {
        if uid == 0xFFFF_FFFF || uid == 0x00FF_0001 {
            return "all".into();
        }
        if uid == 0x00FF_0002 {
            return "none".into();
        }
        if let Some(ifc) = g
            .backend()
            .list_interfaces()
            .into_iter()
            .find(|i| stable_obj_id(&i.name) == uid)
        {
            return ifc.name;
        }
        if let Some(lst) = g
            .backend()
            .list_interface_lists()
            .into_iter()
            .find(|l| stable_obj_id(&l.id) == uid)
        {
            return lst.name;
        }
        "all".into()
    };

    match cmd {
        STD_LIST | STD_GET => {
            let g = engine.lock().expect("engine mutex poisoned");
            let ifaces = g.backend().list_interfaces();
            let lists = g.backend().list_interface_lists();
            let rows = g.backend().list_generic("tool/romon/port");
            if cmd == STD_GET {
                let ids = msg.get_target_ids();
                if let Some(r) = rows.iter().find(|r| {
                    ids.contains(&stable_obj_id(
                        r.get(".id").map(String::as_str).unwrap_or(""),
                    ))
                }) {
                    let mut rep = base_reply(msg);
                    rep.fields.extend(encode_row(r, &ifaces, &lists).fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "RoMON port not found");
            }
            let objs: Vec<M2Message> = rows
                .iter()
                .map(|r| encode_row(r, &ifaces, &lists))
                .collect();
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let iface = msg
                .get_u32(0x01)
                .map(|u| resolve_iface_id(u, &g))
                .unwrap_or_else(|| "all".into());
            let mut props = vec![format!("interface={}", q(&iface))];
            if let Some(forbid) = msg.get_bool(0x02) {
                props.push(format!("forbid={}", if forbid { "yes" } else { "no" }));
            }
            if let Some(cost) = msg.get_u32(0x03) {
                props.push(format!("cost={cost}"));
            }
            if let Some(sec) = msg.get_str_array(0x04) {
                props.push(format!("secrets={}", q(&sec.join(","))));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                props.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_str(STD_COMMENT) {
                props.push(format!("comment={}", q(c)));
            }
            let cli = format!("/tool romon port add {}", props.join(" "));
            if let Err(e) = g.execute(&cli, &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let rows = g.backend().list_generic("tool/romon/port");
            let mut rep = base_reply(msg);
            if let Some(last) = rows.last()
                && let Some(id) = last.get(".id")
            {
                rep.add_u32(STD_ID, stable_obj_id(id));
            }
            rep
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("tool/romon/port");
            let target_ids: Vec<String> = rows
                .iter()
                .filter_map(|r| r.get(".id"))
                .filter(|id| ids.contains(&stable_obj_id(id)))
                .cloned()
                .collect();
            let mut props = Vec::new();
            if let Some(u) = msg.get_u32(0x01) {
                let iface = resolve_iface_id(u, &g);
                props.push(format!("interface={}", q(&iface)));
            }
            if let Some(forbid) = msg.get_bool(0x02) {
                props.push(format!("forbid={}", if forbid { "yes" } else { "no" }));
            }
            if let Some(cost) = msg.get_u32(0x03) {
                props.push(format!("cost={cost}"));
            }
            if let Some(sec) = msg.get_str_array(0x04) {
                props.push(format!("secrets={}", q(&sec.join(","))));
            }
            if let Some(dis) = msg.get_bool(STD_DISABLED) {
                props.push(format!("disabled={}", if dis { "yes" } else { "no" }));
            }
            if let Some(c) = msg.get_str(STD_COMMENT) {
                props.push(format!("comment={}", q(c)));
            }
            if !props.is_empty() {
                for tid in target_ids {
                    let cli = format!("/tool romon port set {} {}", tid, props.join(" "));
                    if let Err(e) = g.execute(&cli, &session.username) {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
            }
            base_reply(msg)
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let rows = g.backend().list_generic("tool/romon/port");
            let target_ids: Vec<String> = rows
                .iter()
                .filter_map(|r| r.get(".id"))
                .filter(|id| ids.contains(&stable_obj_id(id)))
                .cloned()
                .collect();
            for tid in target_ids {
                let cli = format!("/tool romon port remove {tid}");
                if let Err(e) = g.execute(&cli, &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            base_reply(msg)
        }
        _ => fallback_reply(msg, cmd),
    }
}

/// Tools -> RoMON Discovery (`[127, 4]`).
///
/// Follows the WinBox 4 streaming `type: "query"` lifecycle (identical to Torch `[45, 5]`):
/// - `STD_START` (`16646159`): allocate `task_id`, return `STD_ID = task_id` (flips Start -> Stop)
/// - `STD_LIST` (polled every `autorefresh: 1000` ms with `STD_ID = task_id`): return live peers
/// - `STD_CANCEL` (`16646161`): stop task and return `base_reply(msg)` (flips Stop -> Start)
pub(crate) fn handle_romon_discovery<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    if cmd == 16_646_159 {
        let task_id = session.next_task;
        session.next_task = session.next_task.wrapping_add(1).max(1);
        session.romon_discovery_tasks.insert(task_id);
        let mut rep = base_reply(msg);
        rep.add_u32(STD_ID, task_id);
        return rep;
    }
    if cmd == 16_646_161 {
        if let Some(tid) = msg.get_u32(STD_ID) {
            session.romon_discovery_tasks.remove(&tid);
        } else {
            session.romon_discovery_tasks.clear();
        }
        return base_reply(msg);
    }

    let peers = openros_daemons::romon::read_romon_peers();
    let neighbors = {
        let g = engine.lock().expect("engine mutex poisoned");
        g.backend().list_generic("ip/neighbor")
    };

    let mut objs = Vec::new();
    for (idx, p) in peers.iter().enumerate() {
        let mac = openros_daemons::romon::parse_mac(&p.address).unwrap_or([0u8; 6]);
        let neigh = neighbors.iter().find(|n| {
            n.get("mac-address")
                .is_some_and(|m| m.eq_ignore_ascii_case(&p.address))
        });
        let identity = if !p.identity.is_empty() {
            p.identity.clone()
        } else {
            neigh
                .and_then(|n| n.get("identity"))
                .cloned()
                .unwrap_or_default()
        };
        let version = if let Some(v) = neigh
            .and_then(|n| n.get("version"))
            .filter(|v| !v.is_empty())
        {
            v.clone()
        } else {
            p.version.clone()
        };
        let board = if !p.board.is_empty() {
            p.board.clone()
        } else {
            neigh
                .and_then(|n| n.get("board"))
                .cloned()
                .unwrap_or_default()
        };
        let path_raw: Vec<Vec<u8>> = p
            .path
            .iter()
            .filter_map(|s| openros_daemons::romon::parse_mac(s).map(|m| m.to_vec()))
            .collect();

        let mut o = M2Message::new();
        o.add_u32(STD_ID, (idx as u32) + 1);
        o.add_raw(0x01, mac.to_vec());
        o.add_u32(0x02, p.cost);
        o.add_u32(0x03, p.hops);
        if !path_raw.is_empty() {
            o.add_raw_array(0x05, path_raw);
        }
        o.add_u32(0x04, p.l2mtu);
        o.add_string(0x06, identity);
        o.add_string(0x07, version);
        o.add_string(0x09, board);
        o.add_u32(0x0A, p.uptime_secs);
        o.add_bool(0x08, p.active);
        objs.push(o);
    }

    if let Some(tid) = msg.get_u32(STD_ID) {
        if !session.romon_discovery_tasks.contains(&tid) {
            return error_reply(msg, ERR_NO_ITEM, "The command is not running");
        }
        let mut rep = base_reply(msg);
        rep.add_msg_array(STD_OBJECTS, objs);
        return rep;
    }

    list_reply(msg, objs)
}

#[cfg(test)]
mod firewall_connection_tests {
    use super::{connection_key, encode_connection_obj};
    use crate::ipv4_to_le_u32;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    fn sample_row() -> BTreeMap<String, String> {
        [
            ("protocol", "udp"),
            ("src-address", "172.18.0.3:36798"),
            ("dst-address", "8.8.8.8:53"),
            ("reply-src-address", "8.8.8.8:53"),
            ("reply-dst-address", "172.18.0.3:36798"),
            ("state", "ESTABLISHED"),
            ("timeout", "29s"),
            ("orig-bytes", "1000"),
            ("repl-bytes", "500"),
            ("orig-packets", "10"),
            ("repl-packets", "5"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn encodes_counters_and_computes_rate_from_delta() {
        let mut row = sample_row();
        let t0 = Instant::now();
        let (m0, s0) = encode_connection_obj(0, &row, t0, None);
        assert_eq!(
            m0.get_u32(0x07),
            Some(ipv4_to_le_u32(Ipv4Addr::new(172, 18, 0, 3)))
        );
        assert_eq!(m0.get_u32(0x09), Some(36798));
        assert_eq!(
            m0.get_u32(0x08),
            Some(ipv4_to_le_u32(Ipv4Addr::new(8, 8, 8, 8)))
        );
        assert_eq!(m0.get_u32(0x0A), Some(53));
        assert_eq!(
            m0.get_u32(0x0B),
            Some(ipv4_to_le_u32(Ipv4Addr::new(8, 8, 8, 8)))
        );
        assert_eq!(m0.get_u32(0x0D), Some(53));
        assert_eq!(
            m0.get_u32(0x0C),
            Some(ipv4_to_le_u32(Ipv4Addr::new(172, 18, 0, 3)))
        );
        assert_eq!(m0.get_u32(0x0E), Some(36798));
        assert_eq!(m0.get_u64(0x20), Some(1000));
        assert_eq!(m0.get_u64(0x24), Some(500));
        assert_eq!(m0.get_u64(0x1F), Some(10));
        assert_eq!(m0.get_u64(0x23), Some(5));
        assert_eq!(m0.get_u64(0x29), Some(0));
        assert_eq!(m0.get_u64(0x2A), Some(0));

        row.insert("orig-bytes".into(), "2000".into());
        row.insert("repl-bytes".into(), "1500".into());
        let (m1, _) = encode_connection_obj(0, &row, t0 + Duration::from_secs(1), Some(&s0));
        assert_eq!(m1.get_u64(0x20), Some(2000));
        assert_eq!(m1.get_u64(0x24), Some(1500));
        assert_eq!(m1.get_u64(0x29), Some(8000));
        assert_eq!(m1.get_u64(0x2A), Some(8000));
    }

    #[test]
    fn icmp_key_includes_echo_id() {
        let mut a = BTreeMap::new();
        a.insert("protocol".into(), "icmp".into());
        a.insert("src-address".into(), "192.168.44.2".into());
        a.insert("dst-address".into(), "192.168.44.1".into());
        a.insert("icmp-id".into(), "1".into());
        let mut b = a.clone();
        b.insert("icmp-id".into(), "2".into());
        assert_ne!(connection_key(&a), connection_key(&b));
    }
}
