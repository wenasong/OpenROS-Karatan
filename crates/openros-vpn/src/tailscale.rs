//! Pure-Rust Tailscale Connector Controller (Exit Node + Funnel/Serve + Subnet Router + Headscale).
//!
//! Security guarantees:
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]` workspace-wide).
//! - Strict input validation against CLI/flag injection, path traversal, invalid CIDRs, and
//!   disallowed public Funnel ports (only `443`, `8443`, `10000` permitted for public Funnel).
//! - `auth_key` is NEVER placed in process `argv` (passed solely via `TS_AUTHKEY` environment
//!   variable to `tailscale up`) and is scrubbed from any error or status output.
//! - State directory (`/rw/etc/openros/tailscale`) is created with mode `0700`.
//! - All external `tailscale` commands run with a strict 15-second wall-clock timeout.

use std::fmt;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Default persistent Tailscale state directory on OpenROS (`/rw` overlay, `0700`).
pub const DEFAULT_TAILSCALE_STATE_DIR: &str = "/rw/etc/openros/tailscale";
/// Default `tailscaled` Unix domain control socket path.
pub const DEFAULT_TAILSCALE_SOCKET: &str = "/run/tailscale/tailscaled.sock";
/// Strict wall-clock timeout for external `tailscale` CLI invocations.
pub const TAILSCALE_CMD_TIMEOUT_SECS: u64 = 15;
/// Public ports allowed by Tailscale Funnel (`443`, `8443`, `10000`).
pub const ALLOWED_FUNNEL_PORTS: &[u16] = &[443, 8443, 10000];

/// Operating mode of the Tailscale Connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TailscaleMode {
    #[default]
    Connector,
    ExitNode,
    Funnel,
    ExitNodeFunnel,
}

impl TailscaleMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "connector" | "0" => Ok(Self::Connector),
            "exit-node" | "exit_node" | "exitnode" | "1" => Ok(Self::ExitNode),
            "funnel" | "2" => Ok(Self::Funnel),
            "exit-node+funnel" | "exit_node+funnel" | "both" | "3" => Ok(Self::ExitNodeFunnel),
            other => Err(format!(
                "invalid tailscale mode '{other}' (expected connector, exit-node, funnel, or exit-node+funnel)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connector => "connector",
            Self::ExitNode => "exit-node",
            Self::Funnel => "funnel",
            Self::ExitNodeFunnel => "exit-node+funnel",
        }
    }

    pub fn from_u32(v: u32) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Connector),
            1 => Ok(Self::ExitNode),
            2 => Ok(Self::Funnel),
            3 => Ok(Self::ExitNodeFunnel),
            other => Err(format!(
                "invalid tailscale mode index {other} (expected 0..=3)"
            )),
        }
    }

    pub fn to_u32(self) -> u32 {
        match self {
            Self::Connector => 0,
            Self::ExitNode => 1,
            Self::Funnel => 2,
            Self::ExitNodeFunnel => 3,
        }
    }
}

impl fmt::Display for TailscaleMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Protocol exposed by a Tailscale Funnel (public) or Serve (tailnet-only) rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FunnelProtocol {
    #[default]
    Https,
    Http,
    Tcp,
    TlsTerminatedTcp,
}

impl FunnelProtocol {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "https" | "0" => Ok(Self::Https),
            "http" | "1" => Ok(Self::Http),
            "tcp" | "2" => Ok(Self::Tcp),
            "tls-terminated-tcp" | "tls_terminated_tcp" | "tls-tcp" | "3" => {
                Ok(Self::TlsTerminatedTcp)
            }
            other => Err(format!(
                "invalid funnel protocol '{other}' (expected https, http, tcp, or tls-terminated-tcp)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::TlsTerminatedTcp => "tls-terminated-tcp",
        }
    }

    pub fn from_u32(v: u32) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Https),
            1 => Ok(Self::Http),
            2 => Ok(Self::Tcp),
            3 => Ok(Self::TlsTerminatedTcp),
            other => Err(format!(
                "invalid funnel protocol index {other} (expected 0..=3)"
            )),
        }
    }

    pub fn to_u32(self) -> u32 {
        match self {
            Self::Https => 0,
            Self::Http => 1,
            Self::Tcp => 2,
            Self::TlsTerminatedTcp => 3,
        }
    }
}

impl fmt::Display for FunnelProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persistent configuration for the OpenROS Tailscale Connector (`/interface tailscale`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleConfig {
    pub enabled: bool,
    pub mode: TailscaleMode,
    pub hostname: String,
    pub login_server: String,
    pub auth_key: String,
    pub advertise_exit_node: bool,
    pub use_exit_node: String,
    pub exit_node_allow_lan: bool,
    pub advertise_routes: String,
    pub accept_routes: bool,
    pub accept_dns: bool,
    pub snat_subnet_routes: bool,
    pub ssh: bool,
    pub shields_up: bool,
    pub state_dir: String,
    pub socket_path: String,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: TailscaleMode::Connector,
            hostname: String::new(),
            login_server: String::new(),
            auth_key: String::new(),
            advertise_exit_node: false,
            use_exit_node: String::new(),
            exit_node_allow_lan: false,
            advertise_routes: String::new(),
            accept_routes: false,
            accept_dns: true,
            snat_subnet_routes: true,
            ssh: false,
            shields_up: false,
            state_dir: DEFAULT_TAILSCALE_STATE_DIR.into(),
            socket_path: DEFAULT_TAILSCALE_SOCKET.into(),
        }
    }
}

/// Single Tailscale Funnel (public internet) or Serve (tailnet-only) ingress rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleFunnelRule {
    pub name: String,
    pub disabled: bool,
    pub funnel: bool,
    pub protocol: FunnelProtocol,
    pub port: u16,
    pub path: String,
    pub target: String,
    pub comment: String,
}

impl Default for TailscaleFunnelRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            disabled: false,
            funnel: true,
            protocol: FunnelProtocol::Https,
            port: 443,
            path: "/".into(),
            target: String::new(),
            comment: String::new(),
        }
    }
}

/// Live peer entry parsed from `tailscale status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TailscalePeer {
    pub host_name: String,
    pub dns_name: String,
    pub tailscale_ip: String,
    pub os: String,
    pub online: bool,
    pub exit_node: bool,
    pub exit_node_option: bool,
    pub relay: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Live Tailscale node & connector status parsed from `tailscale status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TailscaleStatus {
    pub backend_state: String,
    pub running: bool,
    pub tailscale_ipv4: Option<String>,
    pub tailscale_ipv6: Option<String>,
    pub dns_name: Option<String>,
    pub derp_region: Option<String>,
    pub auth_url: Option<String>,
    pub exit_node_active: bool,
    pub funnel_active: bool,
    pub peers: Vec<TailscalePeer>,
    pub version: Option<String>,
    pub detail: String,
}

fn has_unsafe_cli_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '`' | '$'))
}

fn validate_cidr_token(cidr: &str) -> Result<(), String> {
    let Some((ip_s, pfx_s)) = cidr.split_once('/') else {
        return Err(format!("invalid route CIDR '{cidr}' (missing /prefix)"));
    };
    let ip: IpAddr = ip_s
        .parse()
        .map_err(|_| format!("invalid IP address in route CIDR '{cidr}'"))?;
    let pfx: u8 = pfx_s
        .parse()
        .map_err(|_| format!("invalid prefix length in route CIDR '{cidr}'"))?;
    let max_pfx = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if pfx > max_pfx {
        return Err(format!(
            "prefix length /{pfx} out of range for route CIDR '{cidr}'"
        ));
    }
    Ok(())
}

fn validate_safe_path(label: &str, path: &str) -> Result<(), String> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains("..")
        || path.starts_with('-')
        || has_unsafe_cli_chars(path)
    {
        return Err(format!("invalid tailscale {label} '{path}'"));
    }
    Ok(())
}

/// Returns `true` when Exit Node advertisement is enabled explicitly or via `TailscaleMode`.
pub fn effective_advertise_exit_node(cfg: &TailscaleConfig) -> bool {
    cfg.advertise_exit_node
        || matches!(
            cfg.mode,
            TailscaleMode::ExitNode | TailscaleMode::ExitNodeFunnel
        )
}

/// Returns `true` when public Funnel mode is active via `TailscaleMode`.
pub fn effective_funnel_enabled(cfg: &TailscaleConfig) -> bool {
    matches!(
        cfg.mode,
        TailscaleMode::Funnel | TailscaleMode::ExitNodeFunnel
    )
}

/// Validate all fields of [`TailscaleConfig`] against injection, path traversal, and invalid syntax.
pub fn validate_tailscale_config(cfg: &TailscaleConfig) -> Result<(), String> {
    if !cfg.hostname.is_empty() {
        let h = cfg.hostname.as_str();
        if h.len() > 63
            || h.starts_with('-')
            || h.ends_with('-')
            || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "invalid tailscale hostname '{h}' (expected 1..=63 ASCII alnum/'-', no leading/trailing '-')"
            ));
        }
    }

    if !cfg.login_server.is_empty() {
        let ls = cfg.login_server.as_str();
        if !ls.starts_with("https://") || ls.len() <= 8 || has_unsafe_cli_chars(ls) {
            return Err(format!(
                "invalid tailscale login-server '{ls}' (must be an https:// URL with no whitespace or quotes)"
            ));
        }
    }

    if !cfg.auth_key.is_empty() {
        let ak = cfg.auth_key.as_str();
        if ak.starts_with('-') || ak.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(
                "invalid tailscale auth-key (cannot start with '-' or contain whitespace/control characters)"
                    .into(),
            );
        }
    }

    if !cfg.use_exit_node.is_empty() {
        let ex = cfg.use_exit_node.as_str();
        let is_ip = ex.parse::<IpAddr>().is_ok();
        let is_safe_host = ex.len() <= 253
            && !ex.starts_with('-')
            && !ex.contains("..")
            && ex
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
        if !is_ip && !is_safe_host {
            return Err(format!(
                "invalid tailscale use-exit-node '{ex}' (expected IP address or safe hostname)"
            ));
        }
    }

    if !cfg.advertise_routes.trim().is_empty() {
        for raw in cfg.advertise_routes.split(',') {
            let tok = raw.trim();
            if tok.is_empty() {
                return Err(format!(
                    "invalid tailscale advertise-routes '{}' (empty CIDR entry)",
                    cfg.advertise_routes
                ));
            }
            validate_cidr_token(tok)?;
        }
    }

    validate_safe_path("state-dir", &cfg.state_dir)?;
    validate_safe_path("socket-path", &cfg.socket_path)?;

    Ok(())
}

/// Validate a [`TailscaleFunnelRule`] (public Funnel ports restricted strictly to `443`, `8443`, `10000`).
pub fn validate_funnel_rule(rule: &TailscaleFunnelRule) -> Result<(), String> {
    if rule.name.is_empty()
        || rule.name.len() > 63
        || rule.name.starts_with('-')
        || !rule
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid funnel rule name '{}' (expected 1..=63 ASCII alnum/._-, no leading '-')",
            rule.name
        ));
    }

    if rule.port == 0 {
        return Err("funnel/serve port must be in range 1..=65535".into());
    }
    if rule.funnel && !ALLOWED_FUNNEL_PORTS.contains(&rule.port) {
        return Err(format!(
            "public Tailscale Funnel only allows ports 443, 8443, or 10000 (got {}); set funnel=no for tailnet-only Serve on arbitrary ports",
            rule.port
        ));
    }

    if !rule.path.is_empty()
        && (!rule.path.starts_with('/')
            || rule.path.contains("..")
            || has_unsafe_cli_chars(&rule.path))
    {
        return Err(format!(
            "invalid funnel/serve path '{}' (must start with '/' and contain no '..' or whitespace)",
            rule.path
        ));
    }

    let t = rule.target.trim();
    if t.is_empty() || t.starts_with('-') || has_unsafe_cli_chars(t) {
        return Err(format!(
            "invalid funnel/serve target '{}' (expected http(s)://..., tcp://..., or host:port)",
            rule.target
        ));
    }
    let valid_target = t.starts_with("http://")
        || t.starts_with("https://")
        || t.starts_with("tcp://")
        || t.contains(':');
    if !valid_target {
        return Err(format!(
            "invalid funnel/serve target '{t}' (must specify scheme or host:port, e.g. http://127.0.0.1:80)"
        ));
    }

    Ok(())
}

/// Compute the displayed public/tailnet URL for a Funnel/Serve rule given the node's MagicDNS name.
pub fn public_url_for_rule(dns_name: Option<&str>, rule: &TailscaleFunnelRule) -> String {
    let host = dns_name
        .map(|s| s.trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .unwrap_or("<tailnet-host>");
    let scheme = match rule.protocol {
        FunnelProtocol::Https => "https",
        FunnelProtocol::Http => "http",
        FunnelProtocol::Tcp => "tcp",
        FunnelProtocol::TlsTerminatedTcp => "tls",
    };
    let port_suffix = match (rule.protocol, rule.port) {
        (FunnelProtocol::Https, 443) | (FunnelProtocol::Http, 80) => String::new(),
        _ => format!(":{}", rule.port),
    };
    let path = match rule.protocol {
        FunnelProtocol::Https | FunnelProtocol::Http => {
            if rule.path.is_empty() {
                "/"
            } else {
                rule.path.as_str()
            }
        }
        FunnelProtocol::Tcp | FunnelProtocol::TlsTerminatedTcp => "",
    };
    format!("{scheme}://{host}{port_suffix}{path}")
}

/// Build safe `tailscale up` CLI arguments.
///
/// Never embeds `cfg.auth_key` in `argv` — callers supply `TS_AUTHKEY` via process environment so
/// credentials are never visible in `/proc/<pid>/cmdline`.
pub fn build_tailscale_up_args(cfg: &TailscaleConfig) -> Result<Vec<String>, String> {
    validate_tailscale_config(cfg)?;
    let mut args = vec![
        format!("--socket={}", cfg.socket_path),
        "up".into(),
        "--reset".into(),
        "--timeout=10s".into(),
    ];

    if !cfg.hostname.is_empty() {
        args.push(format!("--hostname={}", cfg.hostname));
    }
    if !cfg.login_server.is_empty() {
        args.push(format!("--login-server={}", cfg.login_server));
    }
    if effective_advertise_exit_node(cfg) {
        args.push("--advertise-exit-node".into());
    }
    if !cfg.use_exit_node.is_empty() {
        args.push(format!("--exit-node={}", cfg.use_exit_node));
        if cfg.exit_node_allow_lan {
            args.push("--exit-node-allow-lan-access".into());
        }
    }
    if !cfg.advertise_routes.trim().is_empty() {
        let normalized: Vec<&str> = cfg
            .advertise_routes
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        args.push(format!("--advertise-routes={}", normalized.join(",")));
    }
    if cfg.accept_routes {
        args.push("--accept-routes".into());
    }
    args.push(format!(
        "--accept-dns={}",
        if cfg.accept_dns { "true" } else { "false" }
    ));
    args.push(format!(
        "--snat-subnet-routes={}",
        if cfg.snat_subnet_routes {
            "true"
        } else {
            "false"
        }
    ));
    if cfg.ssh {
        args.push("--ssh".into());
    }
    if cfg.shields_up {
        args.push("--shields-up".into());
    }
    Ok(args)
}

/// Build safe `tailscale funnel` (public) or `tailscale serve` (tailnet-only) CLI arguments.
pub fn build_funnel_serve_args(
    socket_path: &str,
    rule: &TailscaleFunnelRule,
) -> Result<Vec<String>, String> {
    validate_safe_path("socket-path", socket_path)?;
    validate_funnel_rule(rule)?;

    let mut args = vec![
        format!("--socket={socket_path}"),
        if rule.funnel { "funnel" } else { "serve" }.into(),
        "--bg".into(),
    ];

    match rule.protocol {
        FunnelProtocol::Https => args.push(format!("--https={}", rule.port)),
        FunnelProtocol::Http => args.push(format!("--http={}", rule.port)),
        FunnelProtocol::Tcp => args.push(format!("--tcp={}", rule.port)),
        FunnelProtocol::TlsTerminatedTcp => {
            args.push(format!("--tls-terminated-tcp={}", rule.port))
        }
    }

    if matches!(rule.protocol, FunnelProtocol::Https | FunnelProtocol::Http)
        && !rule.path.is_empty()
        && rule.path != "/"
    {
        args.push(format!("--set-path={}", rule.path));
    }

    args.push("--".into());
    args.push(rule.target.trim().to_string());
    Ok(args)
}

/// Parse real `tailscale status --json` output into [`TailscaleStatus`].
pub fn parse_tailscale_status_json(json_str: &str) -> Result<TailscaleStatus, String> {
    let root: JsonValue = serde_json::from_str(json_str)
        .map_err(|e| format!("failed to parse tailscale status JSON: {e}"))?;

    let backend_state = root
        .get("BackendState")
        .and_then(JsonValue::as_str)
        .unwrap_or("Unknown")
        .to_string();
    let running = backend_state.eq_ignore_ascii_case("Running");
    let version = root
        .get("Version")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let auth_url = root
        .get("AuthURL")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut tailscale_ipv4 = None;
    let mut tailscale_ipv6 = None;
    let mut dns_name = None;
    let mut derp_region = None;
    let mut exit_node_active = false;

    if let Some(self_obj) = root.get("Self") {
        if let Some(ips) = self_obj.get("TailscaleIPs").and_then(JsonValue::as_array) {
            for ip in ips.iter().filter_map(JsonValue::as_str) {
                if ip.contains(':') {
                    if tailscale_ipv6.is_none() {
                        tailscale_ipv6 = Some(ip.to_string());
                    }
                } else if tailscale_ipv4.is_none() {
                    tailscale_ipv4 = Some(ip.to_string());
                }
            }
        }
        dns_name = self_obj
            .get("DNSName")
            .and_then(JsonValue::as_str)
            .map(|s| s.trim_end_matches('.'))
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        derp_region = self_obj
            .get("Relay")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        exit_node_active = self_obj
            .get("ExitNodeOption")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
            || self_obj
                .get("ExitNode")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
    }

    let mut peers = Vec::new();
    if let Some(peer_map) = root.get("Peer").and_then(JsonValue::as_object) {
        for (_key, p) in peer_map {
            let host_name = p
                .get("HostName")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let peer_dns = p
                .get("DNSName")
                .and_then(JsonValue::as_str)
                .map(|s| s.trim_end_matches('.'))
                .unwrap_or("")
                .to_string();
            let tailscale_ip = p
                .get("TailscaleIPs")
                .and_then(JsonValue::as_array)
                .and_then(|arr| arr.first())
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let os = p
                .get("OS")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let online = p
                .get("Online")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let exit_node = p
                .get("ExitNode")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let exit_node_option = p
                .get("ExitNodeOption")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let relay = p
                .get("Relay")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let rx_bytes = p.get("RxBytes").and_then(JsonValue::as_u64).unwrap_or(0);
            let tx_bytes = p.get("TxBytes").and_then(JsonValue::as_u64).unwrap_or(0);
            peers.push(TailscalePeer {
                host_name,
                dns_name: peer_dns,
                tailscale_ip,
                os,
                online,
                exit_node,
                exit_node_option,
                relay,
                rx_bytes,
                tx_bytes,
            });
        }
    }
    peers.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| a.host_name.cmp(&b.host_name))
            .then_with(|| a.tailscale_ip.cmp(&b.tailscale_ip))
    });

    Ok(TailscaleStatus {
        backend_state,
        running,
        tailscale_ipv4,
        tailscale_ipv6,
        dns_name,
        derp_region,
        auth_url,
        exit_node_active,
        funnel_active: false,
        peers,
        version,
        detail: String::new(),
    })
}

fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "********")
    }
}

fn find_bin(candidates: &[&str]) -> Option<String> {
    for c in candidates {
        if Path::new(c).exists() {
            return Some((*c).to_string());
        }
    }
    candidates.last().map(|s| (*s).to_string())
}

fn run_cmd_timeout(
    prog: &str,
    args: &[String],
    env_pairs: &[(&str, &str)],
    timeout: Duration,
) -> Result<Output, std::io::Error> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn()?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.read_to_end(&mut b);
        }
        b
    });
    let err_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(ref mut r) = err_pipe {
            let _ = r.read_to_end(&mut b);
        }
        b
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_t.join();
                    let _ = err_t.join();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("command '{prog}' timed out after {}s", timeout.as_secs()),
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    };
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Ensure `tailscaled` is running with a `0700` persistent state directory and IP forwarding enabled
/// whenever exit-node or subnet routing is configured.
pub fn ensure_tailscaled_running(cfg: &TailscaleConfig) -> Result<String, String> {
    validate_tailscale_config(cfg)?;
    let state_dir = Path::new(&cfg.state_dir);
    fs::create_dir_all(state_dir).map_err(|e| {
        format!(
            "failed to create tailscale state-dir '{}': {e}",
            cfg.state_dir
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
    }

    if let Some(sock_parent) = Path::new(&cfg.socket_path).parent() {
        let _ = fs::create_dir_all(sock_parent);
    }

    if effective_advertise_exit_node(cfg) || !cfg.advertise_routes.trim().is_empty() {
        let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n");
        let _ = fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1\n");
    }

    if Path::new(&cfg.socket_path).exists() {
        return Ok(format!("tailscaled socket active at {}", cfg.socket_path));
    }

    let daemon_bin = find_bin(&["/usr/sbin/tailscaled", "/usr/bin/tailscaled", "tailscaled"])
        .ok_or_else(|| "tailscaled binary not found".to_string())?;
    let state_file = state_dir.join("tailscaled.state");
    Command::new(&daemon_bin)
        .args([
            format!("--state={}", state_file.display()),
            format!("--socket={}", cfg.socket_path),
            "--tun=tailscale0".into(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "tailscaled binary not installed on this image".to_string()
            } else {
                format!("failed to start tailscaled: {e}")
            }
        })?;

    for _ in 0..40 {
        if Path::new(&cfg.socket_path).exists() {
            return Ok(format!("started tailscaled at {}", cfg.socket_path));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "tailscaled did not create control socket '{}' within 2s",
        cfg.socket_path
    ))
}

/// Apply all active Funnel (public) and Serve (tailnet-only) rules to the running `tailscaled`.
pub fn apply_funnel_rules(
    cfg: &TailscaleConfig,
    rules: &[TailscaleFunnelRule],
) -> Result<String, String> {
    validate_tailscale_config(cfg)?;
    let ts_bin = find_bin(&["/usr/sbin/tailscale", "/usr/bin/tailscale", "tailscale"])
        .ok_or_else(|| "tailscale binary not found".to_string())?;
    let timeout = Duration::from_secs(TAILSCALE_CMD_TIMEOUT_SECS);

    // Reset existing funnel/serve state first so disabled/removed rules take effect cleanly.
    let _ = run_cmd_timeout(
        &ts_bin,
        &[
            format!("--socket={}", cfg.socket_path),
            "serve".into(),
            "reset".into(),
        ],
        &[],
        timeout,
    );
    let _ = run_cmd_timeout(
        &ts_bin,
        &[
            format!("--socket={}", cfg.socket_path),
            "funnel".into(),
            "reset".into(),
        ],
        &[],
        timeout,
    );

    let mut applied = 0usize;
    for rule in rules {
        if rule.disabled {
            continue;
        }
        if rule.funnel && !effective_funnel_enabled(cfg) {
            continue;
        }
        let args = build_funnel_serve_args(&cfg.socket_path, rule)?;
        let out = run_cmd_timeout(&ts_bin, &args, &[], timeout).map_err(|e| {
            format!(
                "failed invoking tailscale funnel/serve for '{}': {e}",
                rule.name
            )
        })?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "tailscale {} failed for rule '{}': {err}",
                if rule.funnel { "funnel" } else { "serve" },
                rule.name
            ));
        }
        applied += 1;
    }

    Ok(format!("applied {applied} Tailscale Funnel/Serve rule(s)"))
}

/// Bring Tailscale Connector up (Exit Node, Subnet Router, Headscale, Funnel/Serve rules).
pub fn apply_tailscale_up(
    cfg: &TailscaleConfig,
    rules: &[TailscaleFunnelRule],
) -> Result<TailscaleStatus, String> {
    validate_tailscale_config(cfg)?;
    ensure_tailscaled_running(cfg)?;
    let args = build_tailscale_up_args(cfg)?;
    let ts_bin = find_bin(&["/usr/sbin/tailscale", "/usr/bin/tailscale", "tailscale"])
        .ok_or_else(|| "tailscale binary not found".to_string())?;
    let timeout = Duration::from_secs(TAILSCALE_CMD_TIMEOUT_SECS);

    let mut env_pairs: Vec<(&str, &str)> = Vec::new();
    if !cfg.auth_key.is_empty() {
        env_pairs.push(("TS_AUTHKEY", cfg.auth_key.as_str()));
    }

    let out = run_cmd_timeout(&ts_bin, &args, &env_pairs, timeout).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "tailscale CLI not installed on this image".to_string()
        } else {
            scrub_secret(&format!("failed invoking tailscale up: {e}"), &cfg.auth_key)
        }
    })?;

    if !out.status.success() {
        let stderr = scrub_secret(String::from_utf8_lossy(&out.stderr).trim(), &cfg.auth_key);
        let stdout = scrub_secret(String::from_utf8_lossy(&out.stdout).trim(), &cfg.auth_key);
        // When interactive login is required (no auth-key), tailscale prints an auth URL;
        // surface live status with AuthURL instead of losing it.
        let mut st = query_tailscale_status(cfg);
        if st.auth_url.is_some() {
            st.detail = format!(
                "authentication required: {}",
                st.auth_url.as_deref().unwrap_or("")
            );
            return Ok(st);
        }
        return Err(format!(
            "tailscale up failed: {}",
            if !stderr.is_empty() { stderr } else { stdout }
        ));
    }

    if !rules.is_empty() {
        let _ = apply_funnel_rules(cfg, rules)?;
    }

    let mut st = query_tailscale_status(cfg);
    st.funnel_active =
        effective_funnel_enabled(cfg) && rules.iter().any(|r| !r.disabled && r.funnel);
    Ok(st)
}

/// Disconnect Tailscale Connector (`tailscale down`).
pub fn apply_tailscale_down(cfg: &TailscaleConfig) -> Result<String, String> {
    validate_tailscale_config(cfg)?;
    let ts_bin = find_bin(&["/usr/sbin/tailscale", "/usr/bin/tailscale", "tailscale"])
        .ok_or_else(|| "tailscale binary not found".to_string())?;
    let timeout = Duration::from_secs(TAILSCALE_CMD_TIMEOUT_SECS);
    let out = run_cmd_timeout(
        &ts_bin,
        &[format!("--socket={}", cfg.socket_path), "down".into()],
        &[],
        timeout,
    )
    .map_err(|e| format!("failed invoking tailscale down: {e}"))?;
    if out.status.success() {
        Ok("tailscale disconnected".into())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("tailscale down failed: {err}"))
    }
}

/// Log out the node from the tailnet (`tailscale logout`).
pub fn apply_tailscale_logout(cfg: &TailscaleConfig) -> Result<String, String> {
    validate_tailscale_config(cfg)?;
    let ts_bin = find_bin(&["/usr/sbin/tailscale", "/usr/bin/tailscale", "tailscale"])
        .ok_or_else(|| "tailscale binary not found".to_string())?;
    let timeout = Duration::from_secs(TAILSCALE_CMD_TIMEOUT_SECS);
    let out = run_cmd_timeout(
        &ts_bin,
        &[format!("--socket={}", cfg.socket_path), "logout".into()],
        &[],
        timeout,
    )
    .map_err(|e| format!("failed invoking tailscale logout: {e}"))?;
    if out.status.success() {
        Ok("tailscale logged out".into())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("tailscale logout failed: {err}"))
    }
}

/// Query live Tailscale Connector status (gracefully degrades when `tailscale` or `tailscaled` is absent).
pub fn query_tailscale_status(cfg: &TailscaleConfig) -> TailscaleStatus {
    if validate_tailscale_config(cfg).is_err() {
        return TailscaleStatus {
            backend_state: "InvalidConfig".into(),
            detail: "invalid tailscale configuration".into(),
            ..Default::default()
        };
    }
    let Some(ts_bin) = find_bin(&["/usr/sbin/tailscale", "/usr/bin/tailscale", "tailscale"]) else {
        return TailscaleStatus {
            backend_state: "NotInstalled".into(),
            detail: "tailscale binary not found".into(),
            ..Default::default()
        };
    };
    let timeout = Duration::from_secs(TAILSCALE_CMD_TIMEOUT_SECS);
    let args = vec![
        format!("--socket={}", cfg.socket_path),
        "status".into(),
        "--json".into(),
    ];
    match run_cmd_timeout(&ts_bin, &args, &[], timeout) {
        Ok(out) if out.status.success() => {
            let txt = String::from_utf8_lossy(&out.stdout);
            match parse_tailscale_status_json(&txt) {
                Ok(mut st) => {
                    // Check live funnel status best-effort
                    if let Ok(fout) = run_cmd_timeout(
                        &ts_bin,
                        &[
                            format!("--socket={}", cfg.socket_path),
                            "funnel".into(),
                            "status".into(),
                        ],
                        &[],
                        Duration::from_secs(5),
                    ) && fout.status.success()
                    {
                        let ftxt = String::from_utf8_lossy(&fout.stdout);
                        st.funnel_active =
                            ftxt.contains("(Funnel on)") || ftxt.contains("https://");
                    }
                    st
                }
                Err(e) => TailscaleStatus {
                    backend_state: "Error".into(),
                    detail: e,
                    ..Default::default()
                },
            }
        }
        Ok(out) => TailscaleStatus {
            backend_state: "Stopped".into(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ..Default::default()
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => TailscaleStatus {
            backend_state: "NotInstalled".into(),
            detail: "tailscale CLI not installed".into(),
            ..Default::default()
        },
        Err(e) => TailscaleStatus {
            backend_state: "Stopped".into(),
            detail: format!("tailscale status unavailable: {e}"),
            ..Default::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tailscale_config_and_rejects_injection_or_bad_routes() {
        let cfg = TailscaleConfig {
            hostname: "openros-edge-1".into(),
            login_server: "https://headscale.example.com".into(),
            auth_key: "tskey-auth-k123456CNTRL".into(),
            advertise_routes: "192.168.88.0/24, 10.10.0.0/16, fd00:1::/64".into(),
            use_exit_node: "100.64.0.1".into(),
            ..Default::default()
        };
        assert!(validate_tailscale_config(&cfg).is_ok());

        // Reject leading '-' flag injection
        let mut bad_host = cfg.clone();
        bad_host.hostname = "--evil".into();
        assert!(validate_tailscale_config(&bad_host).is_err());

        // Reject non-HTTPS login-server
        let mut bad_ls = cfg.clone();
        bad_ls.login_server = "http://headscale.local".into();
        assert!(validate_tailscale_config(&bad_ls).is_err());

        // Reject auth-key with newline / leading '-'
        let mut bad_ak = cfg.clone();
        bad_ak.auth_key = "-flag".into();
        assert!(validate_tailscale_config(&bad_ak).is_err());
        bad_ak.auth_key = "tskey\n--evil".into();
        assert!(validate_tailscale_config(&bad_ak).is_err());

        // Reject bad CIDR
        let mut bad_cidr = cfg.clone();
        bad_cidr.advertise_routes = "192.168.88.0/33".into();
        assert!(validate_tailscale_config(&bad_cidr).is_err());

        // Reject path traversal in state_dir / socket_path
        let mut bad_dir = cfg.clone();
        bad_dir.state_dir = "/rw/../etc".into();
        assert!(validate_tailscale_config(&bad_dir).is_err());
    }

    #[test]
    fn validates_funnel_ports_and_builds_serve_or_funnel_args() {
        for &port in &[443u16, 8443, 10000] {
            let rule = TailscaleFunnelRule {
                name: "webfig".into(),
                disabled: false,
                funnel: true,
                protocol: FunnelProtocol::Https,
                port,
                path: "/app".into(),
                target: "http://127.0.0.1:8080".into(),
                comment: String::new(),
            };
            assert!(validate_funnel_rule(&rule).is_ok());
            let args = build_funnel_serve_args(DEFAULT_TAILSCALE_SOCKET, &rule).unwrap();
            assert!(args.contains(&"funnel".to_string()));
            assert!(args.contains(&format!("--https={port}")));
            assert!(args.contains(&"--set-path=/app".to_string()));
            assert!(args.contains(&"--".to_string()));
        }

        // Public Funnel MUST reject non-allowlisted ports (e.g. 8080)
        let bad_funnel = TailscaleFunnelRule {
            name: "bad".into(),
            funnel: true,
            port: 8080,
            target: "http://127.0.0.1:8080".into(),
            ..Default::default()
        };
        assert!(validate_funnel_rule(&bad_funnel).is_err());

        // Tailnet-only Serve allows arbitrary ports (e.g. 8080)
        let ok_serve = TailscaleFunnelRule {
            name: "internal".into(),
            funnel: false,
            protocol: FunnelProtocol::Tcp,
            port: 8080,
            path: String::new(),
            target: "tcp://127.0.0.1:8080".into(),
            ..Default::default()
        };
        assert!(validate_funnel_rule(&ok_serve).is_ok());
        let args = build_funnel_serve_args(DEFAULT_TAILSCALE_SOCKET, &ok_serve).unwrap();
        assert!(args.contains(&"serve".to_string()));
        assert!(args.contains(&"--tcp=8080".to_string()));

        // Reject target starting with '-' or path traversal
        let bad_target = TailscaleFunnelRule {
            name: "inj".into(),
            funnel: true,
            port: 443,
            path: "/../etc".into(),
            target: "http://127.0.0.1:80".into(),
            ..Default::default()
        };
        assert!(validate_funnel_rule(&bad_target).is_err());
    }

    #[test]
    fn builds_tailscale_up_args_without_exposing_auth_key_in_argv() {
        let cfg = TailscaleConfig {
            enabled: true,
            mode: TailscaleMode::ExitNodeFunnel,
            hostname: "openros-gw".into(),
            login_server: "https://hs.example.org".into(),
            auth_key: "tskey-auth-SUPERSECRET-999".into(),
            advertise_exit_node: false,
            use_exit_node: String::new(),
            exit_node_allow_lan: false,
            advertise_routes: "192.168.88.0/24, 10.20.0.0/16".into(),
            accept_routes: true,
            accept_dns: false,
            snat_subnet_routes: true,
            ssh: true,
            shields_up: false,
            ..Default::default()
        };
        assert!(effective_advertise_exit_node(&cfg));
        assert!(effective_funnel_enabled(&cfg));

        let args = build_tailscale_up_args(&cfg).unwrap();
        assert!(args.contains(&"--advertise-exit-node".to_string()));
        assert!(args.contains(&"--hostname=openros-gw".to_string()));
        assert!(args.contains(&"--login-server=https://hs.example.org".to_string()));
        assert!(args.contains(&"--advertise-routes=192.168.88.0/24,10.20.0.0/16".to_string()));
        assert!(args.contains(&"--accept-routes".to_string()));
        assert!(args.contains(&"--accept-dns=false".to_string()));
        assert!(args.contains(&"--ssh".to_string()));
        // auth_key must NEVER appear anywhere in argv (passed via TS_AUTHKEY env)
        assert!(args.iter().all(|a| !a.contains("SUPERSECRET")
            && !a.contains("--auth-key")
            && !a.contains("--authkey")));
    }

    #[test]
    fn parses_real_tailscale_status_json_payload() {
        let sample = r#"{
            "Version": "1.82.0-t1234",
            "BackendState": "Running",
            "AuthURL": "",
            "Self": {
                "HostName": "openros-gw",
                "DNSName": "openros-gw.tail1234.ts.net.",
                "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::10"],
                "Relay": "sin",
                "ExitNode": false,
                "ExitNodeOption": true
            },
            "Peer": {
                "nodekey:aaa": {
                    "HostName": "laptop",
                    "DNSName": "laptop.tail1234.ts.net.",
                    "TailscaleIPs": ["100.64.0.20"],
                    "OS": "linux",
                    "Online": true,
                    "ExitNode": false,
                    "ExitNodeOption": false,
                    "Relay": "sin",
                    "RxBytes": 123456,
                    "TxBytes": 654321
                },
                "nodekey:bbb": {
                    "HostName": "phone",
                    "DNSName": "phone.tail1234.ts.net.",
                    "TailscaleIPs": ["100.64.0.30"],
                    "OS": "ios",
                    "Online": false,
                    "ExitNode": false,
                    "ExitNodeOption": false,
                    "Relay": "jkt",
                    "RxBytes": 100,
                    "TxBytes": 200
                }
            }
        }"#;

        let st = parse_tailscale_status_json(sample).unwrap();
        assert!(st.running);
        assert_eq!(st.backend_state, "Running");
        assert_eq!(st.tailscale_ipv4.as_deref(), Some("100.64.0.10"));
        assert_eq!(st.tailscale_ipv6.as_deref(), Some("fd7a:115c:a1e0::10"));
        assert_eq!(st.dns_name.as_deref(), Some("openros-gw.tail1234.ts.net"));
        assert_eq!(st.derp_region.as_deref(), Some("sin"));
        assert!(st.exit_node_active);
        assert_eq!(st.version.as_deref(), Some("1.82.0-t1234"));
        assert_eq!(st.peers.len(), 2);
        assert_eq!(st.peers[0].host_name, "laptop");
        assert!(st.peers[0].online);
        assert_eq!(st.peers[0].rx_bytes, 123456);
        assert_eq!(st.peers[1].host_name, "phone");
        assert!(!st.peers[1].online);
    }
}
