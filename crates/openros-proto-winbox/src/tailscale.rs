//! Native WinBox 4 GUI backend for **Tailscale Connector** (`gui/tailscale.jg.gz`, `[148, *]`).
//!
//! - `[148, 1]`: Connector singleton (`STD_ITEM_GET`, `STD_ITEM_SET`, `cmd=1` Connect,
//!   `cmd=2` Disconnect, `cmd=3` Logout) with live status fields (`s20..b27`).
//!   The `auth-key` (`s5`) is strictly write-only and NEVER echoed back in GET responses.
//! - `[148, 2]`: Funnel / Serve rules (`STD_LIST`, `STD_GET`, `STD_ADD`, `STD_SET`,
//!   `STD_REMOVE`, plus enable/disable via `STD_SET` + `STD_DISABLED`) with strict port & target validation.
//! - `[148, 3]`: Live Tailscale Peers (`STD_LIST`, read-only).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_engine::tailscale::{
    FunnelProtocol, TailscaleConfig, TailscaleFunnelRule, TailscaleMode, TailscalePeer,
    TailscaleStatus, apply_funnel_rules, apply_tailscale_down, apply_tailscale_logout,
    apply_tailscale_up, effective_advertise_exit_node, effective_funnel_enabled,
    public_url_for_rule, query_tailscale_status, validate_funnel_rule, validate_tailscale_config,
};
use openros_sys::SystemBackend;

use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, M2Message, STD_ADD, STD_COMMENT, STD_CURSOR, STD_DISABLED, STD_GET,
    STD_ID, STD_ITEM_GET, STD_ITEM_SET, STD_LIST, STD_NAME, STD_NEXT, STD_REMOVE, STD_SET,
};
use crate::{SessionState, base_reply, error_reply, list_reply, stable_obj_id};

pub const TAILSCALE_TABLE: &str = "interface/tailscale";
pub const TAILSCALE_FUNNEL_TABLE: &str = "interface/tailscale/funnel";

fn parse_bool_yes(row: &BTreeMap<String, String>, key: &str, default: bool) -> bool {
    match row.get(key).map(String::as_str) {
        Some("yes" | "true" | "1" | "on") => true,
        Some("no" | "false" | "0" | "off") => false,
        _ => default,
    }
}

fn config_from_row(row: &BTreeMap<String, String>) -> TailscaleConfig {
    let mut cfg = TailscaleConfig::default();
    if row.is_empty() {
        return cfg;
    }
    cfg.enabled = parse_bool_yes(row, "enabled", false);
    if let Some(m) = row.get("mode").and_then(|s| TailscaleMode::parse(s).ok()) {
        cfg.mode = m;
    }
    if let Some(h) = row.get("hostname") {
        cfg.hostname = h.clone();
    }
    if let Some(ls) = row.get("login-server") {
        cfg.login_server = ls.clone();
    }
    if let Some(ak) = row.get("auth-key") {
        cfg.auth_key = ak.clone();
    }
    cfg.advertise_exit_node = parse_bool_yes(row, "advertise-exit-node", false);
    if let Some(ue) = row.get("use-exit-node") {
        cfg.use_exit_node = ue.clone();
    }
    cfg.exit_node_allow_lan = parse_bool_yes(row, "exit-node-allow-lan", false);
    if let Some(ar) = row.get("advertise-routes") {
        cfg.advertise_routes = ar.clone();
    }
    cfg.accept_routes = parse_bool_yes(row, "accept-routes", false);
    cfg.accept_dns = parse_bool_yes(row, "accept-dns", true);
    cfg.snat_subnet_routes = parse_bool_yes(row, "snat-subnet-routes", true);
    cfg.ssh = parse_bool_yes(row, "ssh", false);
    cfg.shields_up = parse_bool_yes(row, "shields-up", false);
    if let Some(sd) = row.get("state-dir").filter(|s| !s.trim().is_empty()) {
        cfg.state_dir = sd.clone();
    }
    if let Some(sp) = row.get("socket-path").filter(|s| !s.trim().is_empty()) {
        cfg.socket_path = sp.clone();
    }
    cfg
}

fn config_to_row(cfg: &TailscaleConfig) -> BTreeMap<String, String> {
    let mut r = BTreeMap::new();
    r.insert(
        "enabled".into(),
        if cfg.enabled { "yes" } else { "no" }.into(),
    );
    r.insert("mode".into(), cfg.mode.as_str().into());
    r.insert("hostname".into(), cfg.hostname.clone());
    r.insert("login-server".into(), cfg.login_server.clone());
    r.insert("auth-key".into(), cfg.auth_key.clone());
    r.insert(
        "advertise-exit-node".into(),
        if cfg.advertise_exit_node { "yes" } else { "no" }.into(),
    );
    r.insert("use-exit-node".into(), cfg.use_exit_node.clone());
    r.insert(
        "exit-node-allow-lan".into(),
        if cfg.exit_node_allow_lan { "yes" } else { "no" }.into(),
    );
    r.insert("advertise-routes".into(), cfg.advertise_routes.clone());
    r.insert(
        "accept-routes".into(),
        if cfg.accept_routes { "yes" } else { "no" }.into(),
    );
    r.insert(
        "accept-dns".into(),
        if cfg.accept_dns { "yes" } else { "no" }.into(),
    );
    r.insert(
        "snat-subnet-routes".into(),
        if cfg.snat_subnet_routes { "yes" } else { "no" }.into(),
    );
    r.insert("ssh".into(), if cfg.ssh { "yes" } else { "no" }.into());
    r.insert(
        "shields-up".into(),
        if cfg.shields_up { "yes" } else { "no" }.into(),
    );
    r.insert("state-dir".into(), cfg.state_dir.clone());
    r.insert("socket-path".into(), cfg.socket_path.clone());
    r
}

fn funnel_rule_from_row(row: &BTreeMap<String, String>) -> TailscaleFunnelRule {
    let mut rule = TailscaleFunnelRule::default();
    if let Some(n) = row.get("name") {
        rule.name = n.clone();
    }
    rule.disabled = parse_bool_yes(row, "disabled", false);
    rule.funnel = parse_bool_yes(row, "funnel", true);
    if let Some(p) = row
        .get("protocol")
        .and_then(|s| FunnelProtocol::parse(s).ok())
    {
        rule.protocol = p;
    }
    if let Some(port) = row.get("port").and_then(|s| s.parse::<u16>().ok()) {
        rule.port = port;
    }
    if let Some(path) = row.get("path") {
        rule.path = path.clone();
    }
    if let Some(target) = row.get("target") {
        rule.target = target.clone();
    }
    if let Some(comment) = row.get("comment") {
        rule.comment = comment.clone();
    }
    rule
}

fn funnel_rule_to_row(rule: &TailscaleFunnelRule) -> BTreeMap<String, String> {
    let mut r = BTreeMap::new();
    r.insert("name".into(), rule.name.clone());
    r.insert(
        "disabled".into(),
        if rule.disabled { "yes" } else { "no" }.into(),
    );
    r.insert(
        "funnel".into(),
        if rule.funnel { "yes" } else { "no" }.into(),
    );
    r.insert("protocol".into(), rule.protocol.as_str().into());
    r.insert("port".into(), rule.port.to_string());
    r.insert("path".into(), rule.path.clone());
    r.insert("target".into(), rule.target.clone());
    r.insert("comment".into(), rule.comment.clone());
    r
}

fn load_config_and_rules<B: SystemBackend>(
    engine: &Engine<B>,
) -> (TailscaleConfig, Vec<TailscaleFunnelRule>, bool) {
    let row = engine
        .backend()
        .list_generic(TAILSCALE_TABLE)
        .into_iter()
        .next()
        .unwrap_or_default();
    let cfg = config_from_row(&row);
    let rules = engine
        .backend()
        .list_generic(TAILSCALE_FUNNEL_TABLE)
        .iter()
        .map(funnel_rule_from_row)
        .collect();
    let is_mock = engine.backend().backend_name() == "mock";
    (cfg, rules, is_mock)
}

fn status_for_env(
    cfg: &TailscaleConfig,
    rules: &[TailscaleFunnelRule],
    is_mock: bool,
) -> TailscaleStatus {
    if is_mock {
        let active_funnel =
            effective_funnel_enabled(cfg) || rules.iter().any(|r| !r.disabled && r.funnel);
        return TailscaleStatus {
            backend_state: if cfg.enabled {
                "Running".into()
            } else {
                "Stopped".into()
            },
            running: cfg.enabled,
            tailscale_ipv4: cfg.enabled.then(|| "100.64.0.10".into()),
            tailscale_ipv6: cfg.enabled.then(|| "fd7a:115c:a1e0::10".into()),
            dns_name: cfg.enabled.then(|| {
                let host = if cfg.hostname.is_empty() {
                    "openros"
                } else {
                    cfg.hostname.as_str()
                };
                format!("{host}.tailnet.ts.net")
            }),
            derp_region: cfg.enabled.then(|| "sin".into()),
            auth_url: None,
            exit_node_active: cfg.enabled && effective_advertise_exit_node(cfg),
            funnel_active: cfg.enabled && active_funnel,
            peers: Vec::new(),
            version: Some("mock".into()),
            detail: "mock backend".into(),
        };
    }
    query_tailscale_status(cfg)
}

fn encode_connector_reply(
    msg: &M2Message,
    cfg: &TailscaleConfig,
    st: &TailscaleStatus,
) -> M2Message {
    let mut rep = base_reply(msg);
    rep.add_bool(0x01, cfg.enabled);
    rep.add_u32(0x02, cfg.mode.to_u32());
    rep.add_string(0x03, &cfg.hostname);
    rep.add_string(0x04, &cfg.login_server);
    // [security] Auth Key (`s5`) is strictly write-only and NEVER echoed back in GET responses.
    rep.add_bool(0x06, cfg.advertise_exit_node);
    rep.add_string(0x07, &cfg.use_exit_node);
    rep.add_bool(0x08, cfg.exit_node_allow_lan);
    rep.add_string(0x09, &cfg.advertise_routes);
    rep.add_bool(0x10, cfg.accept_routes);
    rep.add_bool(0x11, cfg.accept_dns);
    rep.add_bool(0x12, cfg.snat_subnet_routes);
    rep.add_bool(0x13, cfg.ssh);
    rep.add_bool(0x14, cfg.shields_up);

    // Read-only live status fields (`s20..b27`)
    rep.add_string(0x20, &st.backend_state);
    rep.add_string(0x21, st.tailscale_ipv4.as_deref().unwrap_or(""));
    rep.add_string(0x22, st.tailscale_ipv6.as_deref().unwrap_or(""));
    rep.add_string(0x23, st.dns_name.as_deref().unwrap_or(""));
    rep.add_string(0x24, st.derp_region.as_deref().unwrap_or(""));
    rep.add_string(0x25, st.auth_url.as_deref().unwrap_or(""));
    rep.add_bool(0x26, st.exit_node_active);
    rep.add_bool(0x27, st.funnel_active);
    rep
}

/// Handle WinBox 4 `Tailscale -> Connector` (`[148, 1]`).
pub(crate) fn handle_tailscale_connector<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_ITEM_GET | STD_GET => {
            let (cfg, rules, is_mock) = {
                let g = engine.lock().expect("engine mutex poisoned");
                load_config_and_rules(&g)
            };
            let st = status_for_env(&cfg, &rules, is_mock);
            encode_connector_reply(msg, &cfg, &st)
        }
        STD_ITEM_SET | STD_SET => {
            let (mut cfg, rules, is_mock) = {
                let g = engine.lock().expect("engine mutex poisoned");
                load_config_and_rules(&g)
            };
            if let Some(v) = msg.get_bool(0x01) {
                cfg.enabled = v;
            }
            if let Some(v) = msg.get_u32(0x02) {
                match TailscaleMode::from_u32(v) {
                    Ok(m) => cfg.mode = m,
                    Err(e) => return error_reply(msg, ERR_FAILED, &e),
                }
            }
            if let Some(v) = msg.get_text(0x03) {
                cfg.hostname = v;
            }
            if let Some(v) = msg.get_text(0x04) {
                cfg.login_server = v;
            }
            if let Some(v) = msg.get_text(0x05)
                && !v.trim().is_empty()
            {
                cfg.auth_key = v;
            }
            if let Some(v) = msg.get_bool(0x06) {
                cfg.advertise_exit_node = v;
            }
            if let Some(v) = msg.get_text(0x07) {
                cfg.use_exit_node = v;
            }
            if let Some(v) = msg.get_bool(0x08) {
                cfg.exit_node_allow_lan = v;
            }
            if let Some(v) = msg.get_text(0x09) {
                cfg.advertise_routes = v;
            }
            if let Some(v) = msg.get_bool(0x10) {
                cfg.accept_routes = v;
            }
            if let Some(v) = msg.get_bool(0x11) {
                cfg.accept_dns = v;
            }
            if let Some(v) = msg.get_bool(0x12) {
                cfg.snat_subnet_routes = v;
            }
            if let Some(v) = msg.get_bool(0x13) {
                cfg.ssh = v;
            }
            if let Some(v) = msg.get_bool(0x14) {
                cfg.shields_up = v;
            }
            if let Err(e) = validate_tailscale_config(&cfg) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            {
                let mut g = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = g.set_generic_singleton(TAILSCALE_TABLE, config_to_row(&cfg)) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
                g.record_log(
                    "system,info",
                    format!(
                        "{}: tailscale connector updated (enabled={}, mode={})",
                        session.username,
                        if cfg.enabled { "yes" } else { "no" },
                        cfg.mode.as_str()
                    ),
                );
            }
            if !is_mock {
                if cfg.enabled {
                    if let Err(e) = apply_tailscale_up(&cfg, &rules) {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                } else {
                    let _ = apply_tailscale_down(&cfg);
                }
            }
            let st = status_for_env(&cfg, &rules, is_mock);
            encode_connector_reply(msg, &cfg, &st)
        }
        // Connect (`doit` cmd=1)
        1 => {
            let (mut cfg, rules, is_mock) = {
                let g = engine.lock().expect("engine mutex poisoned");
                load_config_and_rules(&g)
            };
            cfg.enabled = true;
            if let Err(e) = validate_tailscale_config(&cfg) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            {
                let mut g = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = g.set_generic_singleton(TAILSCALE_TABLE, config_to_row(&cfg)) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
                g.record_log(
                    "system,info",
                    format!(
                        "{}: tailscale connect triggered via WinBox",
                        session.username
                    ),
                );
            }
            let st = if is_mock {
                status_for_env(&cfg, &rules, true)
            } else {
                match apply_tailscale_up(&cfg, &rules) {
                    Ok(s) => s,
                    Err(e) => return error_reply(msg, ERR_FAILED, &e),
                }
            };
            encode_connector_reply(msg, &cfg, &st)
        }
        // Disconnect (`doit` cmd=2)
        2 => {
            let (mut cfg, rules, is_mock) = {
                let g = engine.lock().expect("engine mutex poisoned");
                load_config_and_rules(&g)
            };
            cfg.enabled = false;
            {
                let mut g = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = g.set_generic_singleton(TAILSCALE_TABLE, config_to_row(&cfg)) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
                g.record_log(
                    "system,info",
                    format!(
                        "{}: tailscale disconnect triggered via WinBox",
                        session.username
                    ),
                );
            }
            if !is_mock && let Err(e) = apply_tailscale_down(&cfg) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let st = status_for_env(&cfg, &rules, is_mock);
            encode_connector_reply(msg, &cfg, &st)
        }
        // Logout (`doit` cmd=3)
        3 => {
            let (mut cfg, rules, is_mock) = {
                let g = engine.lock().expect("engine mutex poisoned");
                load_config_and_rules(&g)
            };
            cfg.enabled = false;
            cfg.auth_key.clear();
            {
                let mut g = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = g.set_generic_singleton(TAILSCALE_TABLE, config_to_row(&cfg)) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
                g.record_log(
                    "system,info",
                    format!(
                        "{}: tailscale logout triggered via WinBox",
                        session.username
                    ),
                );
            }
            if !is_mock && let Err(e) = apply_tailscale_logout(&cfg) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let st = status_for_env(&cfg, &rules, is_mock);
            encode_connector_reply(msg, &cfg, &st)
        }
        _ => base_reply(msg),
    }
}

fn encode_funnel_obj(
    idx: usize,
    row: &BTreeMap<String, String>,
    dns_name: Option<&str>,
) -> M2Message {
    let rule = funnel_rule_from_row(row);
    let id = row
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    let mut o = M2Message::new();
    o.add_u32(STD_ID, id);
    o.add_string(STD_NAME, &rule.name);
    o.add_bool(0x02, rule.funnel);
    o.add_u32(0x03, rule.protocol.to_u32());
    o.add_u32(0x04, u32::from(rule.port));
    o.add_string(0x05, &rule.path);
    o.add_string(0x06, &rule.target);
    o.add_string(0x07, public_url_for_rule(dns_name, &rule));
    o.add_bool(STD_DISABLED, rule.disabled);
    if !rule.comment.is_empty() {
        o.add_string(STD_COMMENT, &rule.comment);
    }
    o
}

fn sync_funnel_live_if_enabled<B: SystemBackend>(engine: &Arc<Mutex<Engine<B>>>) {
    let (cfg, rules, is_mock) = {
        let g = engine.lock().expect("engine mutex poisoned");
        load_config_and_rules(&g)
    };
    if !is_mock && cfg.enabled {
        let _ = apply_funnel_rules(&cfg, &rules);
    }
}

/// Handle WinBox 4 `Tailscale -> Funnel / Serve` (`[148, 2]`).
pub(crate) fn handle_tailscale_funnel<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (rows, cfg, rules, is_mock) = {
                let g = engine.lock().expect("engine mutex poisoned");
                let (cfg, rules, is_mock) = load_config_and_rules(&g);
                (
                    g.backend().list_generic(TAILSCALE_FUNNEL_TABLE),
                    cfg,
                    rules,
                    is_mock,
                )
            };
            let st = status_for_env(&cfg, &rules, is_mock);
            let objs: Vec<M2Message> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| encode_funnel_obj(i, r, st.dns_name.as_deref()))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let ids = msg.get_target_ids();
            let (rows, cfg, rules, is_mock) = {
                let g = engine.lock().expect("engine mutex poisoned");
                let (cfg, rules, is_mock) = load_config_and_rules(&g);
                (
                    g.backend().list_generic(TAILSCALE_FUNNEL_TABLE),
                    cfg,
                    rules,
                    is_mock,
                )
            };
            let st = status_for_env(&cfg, &rules, is_mock);
            if let Some((i, r)) = rows.iter().enumerate().find(|(idx, r)| {
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32);
                ids.contains(&id)
            }) {
                let mut rep = base_reply(msg);
                rep.fields
                    .extend(encode_funnel_obj(i, r, st.dns_name.as_deref()).fields);
                rep
            } else {
                error_reply(msg, ERR_NO_ITEM, "Tailscale Funnel rule not found")
            }
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        STD_ADD => {
            let existing_len = {
                let g = engine.lock().expect("engine mutex poisoned");
                g.backend().list_generic(TAILSCALE_FUNNEL_TABLE).len()
            };
            let port_u32 = msg.get_u32(0x04).unwrap_or(443);
            let Ok(port) = u16::try_from(port_u32) else {
                return error_reply(msg, ERR_FAILED, "invalid port (expected 1..=65535)");
            };
            let protocol = match FunnelProtocol::from_u32(msg.get_u32(0x03).unwrap_or(0)) {
                Ok(p) => p,
                Err(e) => return error_reply(msg, ERR_FAILED, &e),
            };
            let rule = TailscaleFunnelRule {
                name: msg
                    .get_text(STD_NAME)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("ts-funnel{}", existing_len + 1)),
                disabled: msg.get_bool(STD_DISABLED).unwrap_or(false),
                funnel: msg.get_bool(0x02).unwrap_or(true),
                protocol,
                port,
                path: msg
                    .get_text(0x05)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/".into()),
                target: msg.get_text(0x06).unwrap_or_default(),
                comment: msg.get_text(STD_COMMENT).unwrap_or_default(),
            };
            if let Err(e) = validate_funnel_rule(&rule) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let res = {
                let mut g = engine.lock().expect("engine mutex poisoned");
                g.add_generic_entry(TAILSCALE_FUNNEL_TABLE, funnel_rule_to_row(&rule))
            };
            match res {
                Ok(raw_id) => {
                    sync_funnel_live_if_enabled(engine);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&raw_id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing Tailscale Funnel rule id");
            }
            {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let rows = g.backend().list_generic(TAILSCALE_FUNNEL_TABLE);
                for &id in &ids {
                    let Some(row) = rows.iter().enumerate().find_map(|(i, r)| {
                        let rid = r
                            .get(".id")
                            .map(|s| stable_obj_id(s))
                            .unwrap_or((i + 1) as u32);
                        (rid == id).then_some(r)
                    }) else {
                        return error_reply(msg, ERR_NO_ITEM, "Tailscale Funnel rule not found");
                    };
                    let Some(raw_id) = row.get(".id").cloned() else {
                        continue;
                    };
                    let mut rule = funnel_rule_from_row(row);
                    if let Some(n) = msg.get_text(STD_NAME) {
                        rule.name = n;
                    }
                    if let Some(f) = msg.get_bool(0x02) {
                        rule.funnel = f;
                    }
                    if let Some(p) = msg.get_u32(0x03) {
                        match FunnelProtocol::from_u32(p) {
                            Ok(proto) => rule.protocol = proto,
                            Err(e) => return error_reply(msg, ERR_FAILED, &e),
                        }
                    }
                    if let Some(port_u32) = msg.get_u32(0x04) {
                        let Ok(port) = u16::try_from(port_u32) else {
                            return error_reply(
                                msg,
                                ERR_FAILED,
                                "invalid port (expected 1..=65535)",
                            );
                        };
                        rule.port = port;
                    }
                    if let Some(path) = msg.get_text(0x05) {
                        rule.path = path;
                    }
                    if let Some(target) = msg.get_text(0x06) {
                        rule.target = target;
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        rule.disabled = dis;
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        rule.comment = c;
                    }
                    if let Err(e) = validate_funnel_rule(&rule) {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                    if let Err(e) = g.set_generic_entry(
                        TAILSCALE_FUNNEL_TABLE,
                        &raw_id,
                        funnel_rule_to_row(&rule),
                    ) {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
            }
            sync_funnel_live_if_enabled(engine);
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let rows = g.backend().list_generic(TAILSCALE_FUNNEL_TABLE);
                for &id in &ids {
                    if let Some(raw_id) = rows.iter().enumerate().find_map(|(i, r)| {
                        let rid = r
                            .get(".id")
                            .map(|s| stable_obj_id(s))
                            .unwrap_or((i + 1) as u32);
                        (rid == id).then(|| r.get(".id").cloned()).flatten()
                    }) && let Err(e) = g.remove_generic_entry(TAILSCALE_FUNNEL_TABLE, &raw_id)
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
            }
            sync_funnel_live_if_enabled(engine);
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

pub(crate) fn encode_peer_obj(idx: usize, peer: &TailscalePeer) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, (idx + 1) as u32);
    o.add_string(0x01, &peer.host_name);
    o.add_string(0x02, &peer.dns_name);
    o.add_string(0x03, &peer.tailscale_ip);
    o.add_string(0x04, &peer.os);
    o.add_bool(0x05, peer.online);
    o.add_bool(0x06, peer.exit_node);
    o.add_string(0x07, &peer.relay);
    o.add_u64(0x08, peer.rx_bytes);
    o.add_u64(0x09, peer.tx_bytes);
    o
}

/// Handle WinBox 4 `Tailscale -> Peers` (`[148, 3]`, read-only).
pub(crate) fn handle_tailscale_peers<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (cfg, rules, is_mock) = {
                let g = engine.lock().expect("engine mutex poisoned");
                load_config_and_rules(&g)
            };
            let st = status_for_env(&cfg, &rules, is_mock);
            let objs: Vec<M2Message> = st
                .peers
                .iter()
                .enumerate()
                .map(|(i, p)| encode_peer_obj(i, p))
                .collect();
            list_reply(msg, objs)
        }
        STD_NEXT if msg.get_u32(STD_CURSOR).is_some() => base_reply(msg),
        _ => base_reply(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m2::{SYS_CMD, SYS_ERRNO, SYS_TO};
    use crate::{SessionState, dispatch_message};

    #[test]
    fn tailscale_gui_manifest_is_valid_gzipped_json_with_all_three_paths() {
        let gz = include_bytes!("gui/tailscale.jg.gz");
        assert_eq!(
            &gz[..2],
            &[0x1f, 0x8b],
            "tailscale.jg.gz must have gzip magic"
        );

        let mut child = std::process::Command::new("gzip")
            .args(["-dc"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("gzip must be available to decompress tailscale.jg.gz in test");
        {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(gz).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "gzip -dc failed on tailscale.jg.gz");
        let val: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("tailscale.jg must be valid JSON");
        let arr = val.as_array().expect("root must be a JSON array");
        assert_eq!(arr[0]["name"], "Tailscale");
        let tabs = arr[0]["c"].as_array().expect("tabs array");
        assert_eq!(tabs.len(), 3);
        assert_eq!(tabs[0]["path"], serde_json::json!([148, 1]));
        assert_eq!(tabs[1]["path"], serde_json::json!([148, 2]));
        assert_eq!(tabs[2]["path"], serde_json::json!([148, 3]));
    }

    #[test]
    fn winbox_tailscale_connector_funnel_peers_and_rbac() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        {
            let mut g = engine.lock().unwrap();
            g.execute("/user add name=viewer group=read password=pw", "admin")
                .unwrap();
        }
        let mut admin_sess = SessionState::new("admin".into());
        let mut read_sess = SessionState::new("viewer".into());

        // 1. Read-only user can GET [148, 1] and LIST [148, 2]/[148, 3], but cannot SET/ADD
        let mut get_req = M2Message::new();
        get_req.add_u32_array(SYS_TO, vec![148, 1]);
        get_req.add_u32(SYS_CMD, STD_ITEM_GET);
        let r_get = dispatch_message(&mut read_sess, &get_req, &engine);
        assert!(r_get[0].get_u32(SYS_ERRNO).is_none());

        let mut bad_set = M2Message::new();
        bad_set.add_u32_array(SYS_TO, vec![148, 1]);
        bad_set.add_u32(SYS_CMD, STD_ITEM_SET);
        bad_set.add_bool(0x01, true);
        let r_denied = dispatch_message(&mut read_sess, &bad_set, &engine);
        assert!(
            r_denied[0].get_u32(SYS_ERRNO).is_some(),
            "read-only user must be denied Tailscale SET"
        );

        // 2. Admin SET on [148, 1] persists settings & hides auth-key on subsequent GET
        let mut set_req = M2Message::new();
        set_req.add_u32_array(SYS_TO, vec![148, 1]);
        set_req.add_u32(SYS_CMD, STD_ITEM_SET);
        set_req.add_bool(0x01, true);
        set_req.add_u32(0x02, TailscaleMode::ExitNodeFunnel.to_u32());
        set_req.add_string(0x03, "edge-router");
        set_req.add_string(0x04, "https://headscale.example.com");
        set_req.add_string(0x05, "tskey-auth-SUPERSECRET-999");
        set_req.add_string(0x09, "192.168.88.0/24");
        let r_set = dispatch_message(&mut admin_sess, &set_req, &engine);
        assert!(r_set[0].get_u32(SYS_ERRNO).is_none());
        assert_eq!(r_set[0].get_bool(0x01), Some(true));
        assert_eq!(
            r_set[0].get_u32(0x02),
            Some(TailscaleMode::ExitNodeFunnel.to_u32())
        );
        assert_eq!(r_set[0].get_text(0x03).as_deref(), Some("edge-router"));
        assert_eq!(
            r_set[0].get_text(0x05),
            None,
            "auth-key (`s5`) must NEVER be echoed in WinBox replies"
        );
        assert_eq!(r_set[0].get_bool(0x26), Some(true)); // Exit Node Active
        assert_eq!(r_set[0].get_bool(0x27), Some(true)); // Funnel Active

        let r_get2 = dispatch_message(&mut admin_sess, &get_req, &engine);
        assert_eq!(r_get2[0].get_text(0x05), None);
        assert_eq!(
            r_get2[0].get_text(0x23).as_deref(),
            Some("edge-router.tailnet.ts.net")
        );

        // 3. Funnel CRUD on [148, 2]: rejects invalid public Funnel port (80), accepts 443
        let mut bad_port = M2Message::new();
        bad_port.add_u32_array(SYS_TO, vec![148, 2]);
        bad_port.add_u32(SYS_CMD, STD_ADD);
        bad_port.add_string(STD_NAME, "bad-web");
        bad_port.add_bool(0x02, true); // public funnel
        bad_port.add_u32(0x03, FunnelProtocol::Https.to_u32());
        bad_port.add_u32(0x04, 80); // invalid for public Funnel (only 443/8443/10000)
        bad_port.add_string(0x06, "http://127.0.0.1:80");
        let r_bad = dispatch_message(&mut admin_sess, &bad_port, &engine);
        assert!(r_bad[0].get_u32(SYS_ERRNO).is_some());

        let mut add_rule = M2Message::new();
        add_rule.add_u32_array(SYS_TO, vec![148, 2]);
        add_rule.add_u32(SYS_CMD, STD_ADD);
        add_rule.add_string(STD_NAME, "webfig-pub");
        add_rule.add_bool(0x02, true);
        add_rule.add_u32(0x03, FunnelProtocol::Https.to_u32());
        add_rule.add_u32(0x04, 443);
        add_rule.add_string(0x05, "/");
        add_rule.add_string(0x06, "http://127.0.0.1:80");
        let r_add = dispatch_message(&mut admin_sess, &add_rule, &engine);
        assert!(r_add[0].get_u32(SYS_ERRNO).is_none());
        let rule_id = r_add[0].get_u32(STD_ID).expect("rule id");

        let mut list_rules = M2Message::new();
        list_rules.add_u32_array(SYS_TO, vec![148, 2]);
        list_rules.add_u32(SYS_CMD, STD_LIST);
        let r_list = dispatch_message(&mut read_sess, &list_rules, &engine);
        assert!(r_list[0].get_u32(SYS_ERRNO).is_none());

        // Disable via STD_SET + STD_DISABLED=true, then remove rule
        let mut dis_rule = M2Message::new();
        dis_rule.add_u32_array(SYS_TO, vec![148, 2]);
        dis_rule.add_u32(SYS_CMD, STD_SET);
        dis_rule.add_u32(STD_ID, rule_id);
        dis_rule.add_bool(STD_DISABLED, true);
        let _ = dispatch_message(&mut admin_sess, &dis_rule, &engine);
        assert_eq!(
            engine
                .lock()
                .unwrap()
                .backend()
                .list_generic(TAILSCALE_FUNNEL_TABLE)[0]
                .get("disabled")
                .map(String::as_str),
            Some("yes")
        );

        let mut del_rule = M2Message::new();
        del_rule.add_u32_array(SYS_TO, vec![148, 2]);
        del_rule.add_u32(SYS_CMD, STD_REMOVE);
        del_rule.add_u32(STD_ID, rule_id);
        let _ = dispatch_message(&mut admin_sess, &del_rule, &engine);
        assert!(
            engine
                .lock()
                .unwrap()
                .backend()
                .list_generic(TAILSCALE_FUNNEL_TABLE)
                .is_empty()
        );

        // 4. Peers encoding on [148, 3]
        let peer_obj = encode_peer_obj(
            0,
            &TailscalePeer {
                host_name: "laptop".into(),
                dns_name: "laptop.tailnet.ts.net".into(),
                tailscale_ip: "100.64.0.22".into(),
                os: "linux".into(),
                online: true,
                exit_node: false,
                exit_node_option: true,
                relay: "sin".into(),
                rx_bytes: 12345,
                tx_bytes: 67890,
            },
        );
        assert_eq!(peer_obj.get_text(0x01).as_deref(), Some("laptop"));
        assert_eq!(peer_obj.get_text(0x03).as_deref(), Some("100.64.0.22"));
        assert_eq!(peer_obj.get_bool(0x05), Some(true));
        assert_eq!(peer_obj.get_u64(0x08), Some(12345));
        assert_eq!(peer_obj.get_u64(0x09), Some(67890));
    }
}
