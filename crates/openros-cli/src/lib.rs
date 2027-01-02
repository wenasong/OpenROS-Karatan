//! Interactive RouterOS-style console for OpenROS-Rust.
//!
//! Uses `rustyline` on interactive TTYs for:
//! - Context-aware **Tab** auto-completion (menus, submenus, verbs, `key=` parameters, and values)
//! - RouterOS-style **ANSI syntax highlighting** (menus cyan, verbs magenta, params green, errors red)
//! - **F1** / **`?`** context-aware inline help
//! - **Ctrl+X** Safe Mode toggle (`safe-mode take` / `safe-mode release`)
//! - Persistent command history & search (`Ctrl+R`)

pub mod pager;

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_model::{MENUS, MenuSpec, resolve_prefix};
use openros_script::{ScriptVm, execute_cli_line};
use openros_sys::SystemBackend;
use rustyline::completion::{Completer, Pair};
use rustyline::config::{CompletionType, Config, EditMode};
use rustyline::error::ReadlineError;
use rustyline::highlight::{CmdKind, Highlighter};
use rustyline::hint::Hinter;
use rustyline::validate::Validator;
use rustyline::{
    Cmd, ConditionalEventHandler, Context, Editor, Event, EventContext, EventHandler, Helper,
    KeyEvent, RepeatCount,
};

// ANSI colors matching RouterOS 7 / OpenROS console palette
const RESET: &str = "\x1b[0m";
const CYAN_BOLD: &str = "\x1b[1;36m";
const MAGENTA_BOLD: &str = "\x1b[1;35m";
const YELLOW_BOLD: &str = "\x1b[1;33m";
const GREEN: &str = "\x1b[32m";
const BRIGHT_WHITE: &str = "\x1b[97m";
const RED_BOLD: &str = "\x1b[1;31m";
const DIM: &str = "\x1b[2m";

/// Classic RouterOS-style ASCII MOTD banner with project URL.
pub fn motd_banner(color: bool) -> String {
    let ver = env!("CARGO_PKG_VERSION");
    if color {
        format!(
            "\n\
{CYAN_BOLD}   ___                   ____   ___  ____        ____            _{RESET}\n\
{CYAN_BOLD}  / _ \\ _ __   ___ _ __ |  _ \\ / _ \\/ ___|      |  _ \\ _   _ ___| |_{RESET}\n\
{CYAN_BOLD} | | | | '_ \\ / _ \\ '_ \\| |_) | | | \\___ \\ _____| |_) | | | / __| __|{RESET}\n\
{CYAN_BOLD} | |_| | |_) |  __/ | | |  _ <| |_| |___) |_____|  _ <| |_| \\__ \\ |_{RESET}\n\
{CYAN_BOLD}  \\___/| .__/ \\___|_| |_|_| \\_\\\\___/|____/      |_| \\_\\\\__,_|___/\\__|{RESET}\n\
{CYAN_BOLD}       |_|{RESET}\n\n\
  {BRIGHT_WHITE}OpenROS-Rust {ver}{RESET} {DIM}(Linux 7.3 LTS){RESET}\n\
  {YELLOW_BOLD}https://www.dionipe.id{RESET}\n\n"
        )
    } else {
        format!(
            "\n\
   ___                   ____   ___  ____        ____            _\n\
  / _ \\ _ __   ___ _ __ |  _ \\ / _ \\/ ___|      |  _ \\ _   _ ___| |_\n\
 | | | | '_ \\ / _ \\ '_ \\| |_) | | | \\___ \\ _____| |_) | | | / __| __|\n\
 | |_| | |_) |  __/ | | |  _ <| |_| |___) |_____|  _ <| |_| \\__ \\ |_\n\
  \\___/| .__/ \\___|_| |_|_| \\_\\\\___/|____/      |_| \\_\\\\__,_|___/\\__|\n\
       |_|\n\n\
  OpenROS-Rust {ver} (Linux 7.3 LTS)\n\
  https://www.dionipe.id\n\n"
        )
    }
}

/// Format a RouterOS prompt (`[admin@OpenROS] /ip > `) with ANSI colors.
pub fn format_colored_prompt(prompt: &str) -> String {
    if let Some((head, tail)) = prompt.split_once("] ") {
        let colored_tail = if tail.contains("<SAFE>") {
            tail.replace("<SAFE>", &format!("{RED_BOLD}<SAFE>{RESET}"))
        } else {
            tail.to_string()
        };
        format!("{BRIGHT_WHITE}{head}]{RESET} {CYAN_BOLD}{colored_tail}{RESET}")
    } else {
        prompt.to_string()
    }
}

/// Colorize a single completion candidate (matching RouterOS CLI palette).
pub fn format_colored_candidate(candidate: &str) -> String {
    if candidate.ends_with('=') {
        format!("{GREEN}{candidate}{RESET}")
    } else if candidate.starts_with(':')
        || candidate.starts_with("/export")
        || candidate.starts_with("/import")
        || candidate.starts_with("/ping")
        || candidate.starts_with("/traceroute")
    {
        format!("{YELLOW_BOLD}{candidate}{RESET}")
    } else if matches!(
        candidate,
        "print"
            | "add"
            | "set"
            | "remove"
            | "enable"
            | "disable"
            | "find"
            | "export"
            | "comment"
            | "move"
            | "run"
            | "renew"
            | "release"
            | "save"
            | "load"
            | "verify"
            | "scan"
            | "get"
            | "dump"
            | "m2-power"
            | "monitor"
            | "fcc-unlock"
            | "m2-power-on"
            | "up"
            | "down"
            | "logout"
    ) {
        format!("{MAGENTA_BOLD}{candidate}{RESET}")
    } else {
        format!("{CYAN_BOLD}{candidate}{RESET}")
    }
}

/// Format Tab completion candidates in neat multi-column ANSI rows (for WinBox Terminal).
pub fn format_completion_columns(candidates: &[String]) -> String {
    if candidates.is_empty() {
        return String::new();
    }
    let col_width = candidates
        .iter()
        .map(|s| s.len())
        .max()
        .unwrap_or(8)
        .max(10)
        + 2;
    let cols = (78 / col_width).max(1);
    let mut out = String::new();
    for (idx, cand) in candidates.iter().enumerate() {
        out.push_str(&format_colored_candidate(cand));
        if (idx + 1) % cols == 0 || idx + 1 == candidates.len() {
            out.push_str("\r\n");
        } else {
            let pad = col_width.saturating_sub(cand.len());
            for _ in 0..pad {
                out.push(' ');
            }
        }
    }
    out
}

/// Compute the longest common prefix of a non-empty list of candidate strings.
pub fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix = first.as_str();
    for item in &items[1..] {
        let common = prefix
            .bytes()
            .zip(item.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        prefix = &prefix[..common];
        if prefix.is_empty() {
            break;
        }
    }
    prefix.to_string()
}

/// Whether raw Linux shell escape (`!<cmd>`) is explicitly enabled.
///
/// **Disabled by default** for production/public-IP hardening (matching MikroTik RouterOS).
/// Opt-in only via `/rw/etc/openros/allow-shell-escape` or `OPENROS_ALLOW_SHELL_ESCAPE=1`.
pub fn shell_escape_allowed() -> bool {
    std::env::var("OPENROS_ALLOW_SHELL_ESCAPE").as_deref() == Ok("1")
        || std::path::Path::new("/rw/etc/openros/allow-shell-escape").exists()
}

fn is_safe_host_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

/// Parse a RouterOS CLI line into an external OS command that should be streamed
/// live (stdout/stderr in real time, interruptible with Ctrl+C) instead of buffered.
///
/// Supports:
/// - `/ping`, `ping`, `/tool ping`, `/tool/ping` -> `ping ...` (continuous unless `count=` is set)
/// - `/traceroute`, `traceroute`, `/tool traceroute`, `/tool/traceroute` -> `traceroute ...`
/// - `/tool iperf3`, `/tool/iperf3` -> native validated `iperf3` client/server (zero `sh -c`)
/// - `!<shell command>` -> `sh -c <cmd>` (ONLY when [`shell_escape_allowed`] is enabled)
pub fn parse_streaming_command(line: &str, ctx: &[String]) -> Option<(String, Vec<String>)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(shell_cmd) = trimmed.strip_prefix('!') {
        if !shell_escape_allowed() {
            return None;
        }
        let sc = shell_cmd.trim();
        if sc.is_empty() {
            return None;
        }
        return Some(("sh".to_string(), vec!["-c".to_string(), sc.to_string()]));
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let first = tokens.first().copied()?;
    let (kind, arg_start) = match first {
        "/ping" | "ping" | "/tool/ping" | "tool/ping" => ("ping", 1),
        "/traceroute" | "traceroute" | "/tool/traceroute" | "tool/traceroute" => ("traceroute", 1),
        "/tool/iperf3" | "tool/iperf3" | "/iperf3" | "iperf3" => ("iperf3", 1),
        "/tool" | "tool" => match tokens.get(1).copied() {
            Some("ping") => ("ping", 2),
            Some("traceroute") => ("traceroute", 2),
            Some("iperf3") => ("iperf3", 2),
            _ => return None,
        },
        _ if ctx.len() == 1 && ctx[0] == "tool" && first == "ping" => ("ping", 1),
        _ if ctx.len() == 1 && ctx[0] == "tool" && first == "traceroute" => ("traceroute", 1),
        _ if ctx.len() == 1 && ctx[0] == "tool" && first == "iperf3" => ("iperf3", 1),
        _ => return None,
    };

    if kind == "iperf3" {
        let mut server_mode = false;
        let mut host: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut secs: u32 = 10;
        let mut udp = false;
        let mut reverse = false;
        let mut parallel: Option<u32> = None;
        let mut bandwidth: Option<String> = None;
        for tok in &tokens[arg_start..] {
            if *tok == "server" || *tok == "-s" {
                server_mode = true;
            } else if let Some((k, v)) = tok.split_once('=') {
                let v = v.trim_matches('"');
                match k {
                    "server" | "address" | "host" => {
                        if is_safe_host_token(v) {
                            host = Some(v.to_string());
                        }
                    }
                    "port" => port = v.parse::<u16>().ok(),
                    "time" | "duration" => {
                        if let Ok(n) = v.parse::<u32>() {
                            secs = n.clamp(1, 300);
                        }
                    }
                    "udp" => udp = v.eq_ignore_ascii_case("yes") || v == "true",
                    "reverse" => reverse = v.eq_ignore_ascii_case("yes") || v == "true",
                    "parallel" => parallel = v.parse::<u32>().ok().map(|n| n.clamp(1, 16)),
                    "bandwidth"
                        if !v.is_empty()
                            && v.len() <= 16
                            && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.') =>
                    {
                        bandwidth = Some(v.to_string());
                    }
                    _ => {}
                }
            } else if host.is_none() && is_safe_host_token(tok) {
                host = Some((*tok).to_string());
            }
        }
        let mut args = Vec::new();
        if server_mode && host.is_none() {
            args.push("-s".to_string());
        } else {
            let h = host?;
            args.push("-c".to_string());
            args.push(h);
            args.push("-t".to_string());
            args.push(secs.to_string());
            if udp {
                args.push("-u".to_string());
            }
            if reverse {
                args.push("-R".to_string());
            }
            if let Some(p) = parallel {
                args.push("-P".to_string());
                args.push(p.to_string());
            }
            if let Some(bw) = bandwidth {
                args.push("-b".to_string());
                args.push(bw);
            }
        }
        if let Some(p) = port {
            args.push("-p".to_string());
            args.push(p.to_string());
        }
        return Some(("iperf3".to_string(), args));
    }

    let mut host: Option<String> = None;
    let mut count: Option<u32> = None;
    let mut size: Option<u32> = None;
    let mut iface: Option<String> = None;
    let mut max_hops: u32 = 15;
    let mut proto_udp = false;
    let mut do_not_fragment = false;

    for tok in &tokens[arg_start..] {
        if *tok == "do-not-fragment" {
            do_not_fragment = true;
        } else if let Some((k, v)) = tok.split_once('=') {
            let v = v.trim_matches('"');
            match k {
                "address" => host = Some(v.to_string()),
                "count" => {
                    // count=0 is RouterOS for unbounded; an unparsable count
                    // must not silently become unbounded too.
                    let parsed = v.parse::<u32>().ok()?;
                    count = (parsed > 0).then_some(parsed);
                }
                "size" => size = Some(v.parse::<u32>().ok()?),
                "do-not-fragment" => {
                    do_not_fragment = match v.to_ascii_lowercase().as_str() {
                        "yes" | "true" => true,
                        "no" | "false" => false,
                        _ => return None,
                    };
                }
                "interface" | "src-address" => iface = Some(v.to_string()),
                "max-hops" => {
                    if let Ok(n) = v.parse::<u32>() {
                        max_hops = n.clamp(1, 30);
                    }
                }
                "protocol" => {
                    proto_udp = v.eq_ignore_ascii_case("udp");
                }
                _ => {}
            }
        } else if host.is_none() && !tok.starts_with('-') {
            host = Some((*tok).to_string());
        }
    }

    let host = host.filter(|h| is_safe_host_token(h))?;
    if kind == "ping" {
        let mut args = Vec::new();
        if let Some(c) = count {
            args.push("-c".to_string());
            args.push(c.clamp(1, 1000).to_string());
        }
        args.push("-W".to_string());
        args.push("2".to_string());
        // RouterOS size= counts the whole IP packet (default 56); Linux
        // ping -s counts only the ICMP payload, so subtract the IP+ICMP
        // headers (28 bytes for IPv4, 48 for IPv6).
        let overhead: u32 = if host.contains(':') { 48 } else { 28 };
        let packet_size = size.unwrap_or(56);
        if !(overhead..=65535).contains(&packet_size) {
            return None;
        }
        args.push("-s".to_string());
        args.push((packet_size - overhead).to_string());
        if do_not_fragment {
            args.push("-M".to_string());
            args.push("do".to_string());
        }
        if let Some(ifc) = iface {
            args.push("-I".to_string());
            args.push(ifc);
        }
        args.push(host);
        Some(("ping".to_string(), args))
    } else {
        let bin = if std::path::Path::new("/usr/bin/traceroute").exists() {
            "/usr/bin/traceroute".to_string()
        } else {
            "traceroute".to_string()
        };
        let mut args = Vec::new();
        if !proto_udp && bin == "/usr/bin/traceroute" {
            args.push("-I".to_string());
        }
        args.extend([
            "-n".to_string(),
            "-w".to_string(),
            "2".to_string(),
            "-q".to_string(),
            "1".to_string(),
            "-m".to_string(),
            max_hops.to_string(),
        ]);
        if let Some(ifc) = iface {
            args.push("-i".to_string());
            args.push(ifc);
        }
        args.push(host);
        Some((bin, args))
    }
}

/// Wrap an external command with `util-linux`'s `/usr/bin/script -qef -c ... /dev/null`
/// when available so the child runs inside a real PTY (`isatty(1) == 1`) and libc
/// programs like `iperf3`, `tcpdump`, `curl`, `awk`, and `python` flush output
/// line-by-line immediately instead of block-buffering 4 KiB until process exit.
pub fn wrap_with_pty(program: &str, args: &[String]) -> (String, Vec<String>) {
    if !std::path::Path::new("/usr/bin/script").exists() {
        return (program.to_string(), args.to_vec());
    }
    let cmd_str = if program == "sh" && args.len() == 2 && args[0] == "-c" {
        args[1].clone()
    } else {
        let mut parts = Vec::with_capacity(args.len() + 1);
        parts.push(shell_quote(program));
        for a in args {
            parts.push(shell_quote(a));
        }
        parts.join(" ")
    };
    (
        "/usr/bin/script".to_string(),
        vec![
            "-qef".to_string(),
            "-c".to_string(),
            cmd_str,
            "/dev/null".to_string(),
        ],
    )
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':' | b'=' | b',')
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Abstract session interface implemented by both local [`Engine`] and unified daemon IPC clients.
pub trait CliSession {
    fn backend_label(&self) -> String;
    fn prompt(&self) -> String;
    fn safe_mode_active(&self) -> bool;
    fn current_context(&self) -> Vec<String> {
        Vec::new()
    }
    fn interface_names(&self) -> Vec<String> {
        Vec::new()
    }
    fn execute_line(&mut self, line: &str) -> Result<String, String>;
    /// Optional hook for streaming live progress during `/system package update ...`.
    fn execute_package_update_stream(
        &mut self,
        _action: &str,
        _stdout: &mut io::Stdout,
    ) -> Option<io::Result<()>> {
        None
    }
}

struct LocalSession<'a, B: SystemBackend> {
    engine: &'a mut Engine<B>,
    user: String,
    ctx: Vec<String>,
    vm: ScriptVm,
}

impl<B: SystemBackend> CliSession for LocalSession<'_, B> {
    fn backend_label(&self) -> String {
        self.engine.backend().backend_name().to_string()
    }

    fn prompt(&self) -> String {
        self.engine.prompt_for_context(&self.user, &self.ctx)
    }

    fn safe_mode_active(&self) -> bool {
        self.engine.safe_mode_active()
    }

    fn current_context(&self) -> Vec<String> {
        self.ctx.clone()
    }

    fn interface_names(&self) -> Vec<String> {
        self.engine
            .backend()
            .list_interfaces()
            .into_iter()
            .map(|i| i.name)
            .collect()
    }

    fn execute_line(&mut self, line: &str) -> Result<String, String> {
        let out = execute_cli_line(&mut self.vm, self.engine, &mut self.ctx, line, &self.user)?;
        Ok(out.text)
    }

    fn execute_package_update_stream(
        &mut self,
        action: &str,
        stdout: &mut io::Stdout,
    ) -> Option<io::Result<()>> {
        Some(run_local_update_with_progress(
            self.engine,
            &self.user,
            action,
            stdout,
        ))
    }
}

/// Child menu segment names directly below `path_parts` across core `MENUS` and all 519 RouterOS 7.24.8 schema menus.
fn child_segments(path_parts: &[String]) -> Vec<String> {
    let mut out: BTreeSet<String> = openros_model::schema::RouterOsSchema::embedded_7248()
        .child_segments(path_parts)
        .into_iter()
        .collect();
    for m in MENUS {
        let segs: Vec<&str> = m.path.split('/').collect();
        if segs.len() > path_parts.len()
            && segs[..path_parts.len()]
                .iter()
                .zip(path_parts.iter())
                .all(|(a, b)| *a == b.as_str())
        {
            out.insert(segs[path_parts.len()].to_string());
        }
    }
    if path_parts.len() == 1 && path_parts[0] == "tool" {
        out.insert("iperf3".to_string());
    }
    out.into_iter().collect()
}

/// Verbs to offer on `path`: core `MENUS` first, then schema-only menus OpenROS implements,
/// then any menu present in the embedded RouterOS 7.24.8 schema.
fn menu_verbs(path: &str) -> Option<Vec<&'static str>> {
    if let Some(m) = openros_model::find_menu(path) {
        return Some(m.verbs.to_vec());
    }
    if let Some(v) = openros_model::schema::schema_menu_verbs(path) {
        return Some(v.to_vec());
    }
    let schema = openros_model::schema::RouterOsSchema::embedded_7248();
    if schema.has_menu(path) {
        return Some(schema.verbs_for(path));
    }
    None
}

/// Suggest menu- and verb-specific `key=` parameter names.
fn parameters_for(menu: &MenuSpec, verb: &str) -> Vec<&'static str> {
    let mut keys: Vec<&'static str> = match (menu.path, verb) {
        ("ip/address", "add" | "set") => {
            vec!["address", "interface", "network", "disabled", "comment"]
        }
        ("ip/route", "add" | "set") => {
            vec!["dst-address", "gateway", "distance", "disabled", "comment"]
        }
        ("ip/arp", "add") => vec!["address", "mac-address", "interface", "comment"],
        ("ip/vrf", "add") => vec!["name", "interfaces", "table", "comment"],
        ("ipv6/address", "add") => vec!["address", "interface", "comment"],
        ("ipv6/route", "add") => vec!["dst-address", "gateway", "distance", "comment"],
        ("ip/settings", "set") => vec![
            "ip-forward",
            "rp-filter",
            "tcp-syncookies",
            "send-redirects",
            "accept-redirects",
        ],
        ("ipv6/settings", "set") => vec!["forward", "accept-router-advertisements", "disable-ipv6"],
        ("ipv6/firewall/filter" | "ipv6/firewall/mangle" | "ipv6/firewall/raw", "add" | "set") => {
            vec![
                "chain",
                "action",
                "protocol",
                "src-address",
                "dst-address",
                "src-port",
                "dst-port",
                "in-interface",
                "out-interface",
                "src-address-list",
                "dst-address-list",
                "connection-state",
                "disabled",
                "comment",
            ]
        }
        ("ipv6/firewall/nat", "add" | "set") => vec![
            "chain",
            "action",
            "protocol",
            "src-address",
            "dst-address",
            "out-interface",
            "to-addresses",
            "to-ports",
            "disabled",
            "comment",
        ],
        ("ipv6/firewall/address-list", "add") => vec!["list", "address", "comment"],
        ("ipv6/pool", "add") => vec!["name", "prefix", "prefix-length", "comment"],
        ("ipv6/dhcp-server", "add") => vec![
            "name",
            "interface",
            "address-pool",
            "lease-time",
            "disabled",
            "comment",
        ],
        ("ipv6/nd", "add" | "set") => vec![
            "interface",
            "ra-interval",
            "mtu",
            "managed-address-configuration",
            "other-configuration",
            "advertise-dns",
            "disabled",
        ],
        ("ipv6/nd/prefix", "add") => vec![
            "prefix",
            "interface",
            "valid-lifetime",
            "preferred-lifetime",
        ],
        ("interface/gre" | "interface/ipip" | "interface/6to4", "add" | "set") => vec![
            "name",
            "local-address",
            "remote-address",
            "mtu",
            "disabled",
            "comment",
        ],
        ("interface/bridge/vlan", "add" | "set") => {
            vec![
                "bridge", "vlan-ids", "tagged", "untagged", "disabled", "comment",
            ]
        }
        ("interface/bridge/filter" | "interface/bridge/nat", "add" | "set") => vec![
            "chain",
            "action",
            "in-interface",
            "out-interface",
            "mac-protocol",
            "disabled",
            "comment",
        ],
        ("ip/dns", "set") => vec!["servers", "allow-remote-requests"],
        ("ip/dns/static", "add") => vec!["name", "address", "type", "comment"],
        ("ip/pool", "add" | "set") => vec!["name", "ranges", "next-pool", "comment"],
        ("ip/dhcp-client", "add" | "set") => vec![
            "interface",
            "add-default-route",
            "use-peer-dns",
            "disabled",
            "comment",
        ],
        ("ip/dhcp-server", "add") => {
            vec!["name", "interface", "address-pool", "lease-time", "comment"]
        }
        ("ip/dhcp-server/network", "add") => {
            vec!["address", "gateway", "dns-server", "domain", "comment"]
        }
        ("ip/dhcp-server/lease", "add") => vec!["address", "mac-address", "server", "comment"],
        ("ip/firewall/filter" | "ip/firewall/mangle" | "ip/firewall/raw", "add" | "set") => vec![
            "chain",
            "action",
            "protocol",
            "src-address",
            "dst-address",
            "src-port",
            "dst-port",
            "in-interface",
            "out-interface",
            "in-interface-list",
            "out-interface-list",
            "src-address-list",
            "dst-address-list",
            "connection-state",
            "disabled",
            "comment",
        ],
        ("ip/firewall/nat", "add" | "set") => vec![
            "chain",
            "action",
            "protocol",
            "src-address",
            "dst-address",
            "src-port",
            "dst-port",
            "in-interface",
            "out-interface",
            "in-interface-list",
            "out-interface-list",
            "to-addresses",
            "to-ports",
            "disabled",
            "comment",
        ],
        (
            "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
            "move",
        ) => {
            vec!["destination", "numbers"]
        }
        ("ip/firewall/address-list", "add" | "set") => {
            vec!["list", "address", "disabled", "comment"]
        }
        ("system/clock", "set") => vec!["time-zone-name", "time", "date", "gmt-offset"],
        ("system/ntp/server", "set") => {
            vec!["enabled", "broadcast", "multicast", "manycast", "vrf"]
        }
        ("system/note", "set") => vec!["note", "show-at-login", "show-at-cli-login"],
        ("system/watchdog", "set") => vec![
            "watchdog-timer",
            "watch-address",
            "ping-start-after-boot",
            "ping-timeout",
            "automatic-supout",
        ],
        ("system/logging", "add" | "set") => {
            vec!["topics", "prefix", "action", "disabled", "comment"]
        }
        ("system/logging/action", "add" | "set") => vec![
            "name",
            "target",
            "memory-lines",
            "remote",
            "remote-port",
            "comment",
        ],
        ("snmp", "set") => vec![
            "enabled",
            "contact",
            "location",
            "trap-target",
            "trap-community",
            "trap-version",
        ],
        ("snmp/community", "add" | "set") => vec![
            "name",
            "addresses",
            "security",
            "read-access",
            "write-access",
            "disabled",
            "comment",
        ],
        ("ip/dns/adlist", "add" | "set") => {
            vec!["url", "file", "ssl-verify", "disabled", "comment"]
        }
        ("ip/dns/forwarders", "add" | "set") => vec![
            "name",
            "dns-servers",
            "doh-servers",
            "verify-doh-certificate",
            "disabled",
            "comment",
        ],
        ("certificate", "add") => vec!["name", "common-name", "key-size", "days-valid"],
        ("certificate", "sign") => vec!["ca"],
        ("user/ssh-keys", "add") => vec!["user", "key", "key-owner"],
        ("tool/netwatch", "add" | "set") => vec![
            "name",
            "host",
            "type",
            "port",
            "interval",
            "timeout",
            "up-script",
            "down-script",
            "disabled",
            "comment",
        ],
        ("tool/sniffer", "set" | "start") => {
            vec!["interface", "file-name", "filter-ip-address", "filter-port"]
        }
        ("tool/fetch", "run") => vec!["url", "dst-path", "check-certificate"],
        ("tool/wol", "run") => vec!["mac", "interface"],
        ("tool/ip-scan", "run") => vec!["address-range", "interface"],
        ("tool/e-mail", "set") => vec!["server", "port", "from", "user", "tls"],
        ("tool/e-mail", "send") => vec!["to", "subject", "body", "server"],
        ("tool/bandwidth-test", "run") => vec!["address", "port", "duration"],
        ("ip/service", "set") => vec!["port", "address", "disabled"],
        ("interface" | "interface/ethernet", "set") => vec!["name", "mtu", "disabled"],
        ("interface/bridge", "add" | "set") => vec![
            "name",
            "mtu",
            "protocol-mode",
            "vlan-filtering",
            "pvid",
            "frame-types",
            "ingress-filtering",
            "igmp-snooping",
            "disabled",
            "comment",
        ],
        ("interface/bridge/port", "add" | "set") => vec![
            "bridge",
            "interface",
            "pvid",
            "frame-types",
            "ingress-filtering",
            "disabled",
            "comment",
        ],
        ("interface/vlan", "add" | "set") => {
            vec!["name", "interface", "vlan-id", "mtu", "disabled", "comment"]
        }
        ("interface/vxlan", "add" | "set") => vec![
            "name",
            "vni",
            "port",
            "local-address",
            "remote-address",
            "interface",
            "mtu",
            "disabled",
            "comment",
        ],
        ("interface/bonding", "add" | "set") => {
            vec!["name", "slaves", "mode", "mtu", "disabled", "comment"]
        }
        ("interface/vrrp", "add" | "set") => vec![
            "name",
            "interface",
            "vrid",
            "priority",
            "interval",
            "preemption-mode",
            "disabled",
            "comment",
        ],
        ("interface/macvlan", "add" | "set") => {
            vec!["name", "interface", "mode", "mtu", "disabled", "comment"]
        }
        ("interface/veth", "add" | "set") => {
            vec!["name", "address", "gateway", "disabled", "comment"]
        }
        ("interface/list", "add") => vec!["name", "include", "exclude", "comment"],
        ("interface/list/member", "add") => vec!["list", "interface", "comment"],
        ("interface/wireguard", "add" | "set") => {
            vec![
                "name",
                "listen-port",
                "private-key",
                "mtu",
                "disabled",
                "comment",
            ]
        }
        ("interface/wireguard/peers", "add" | "set") => vec![
            "name",
            "interface",
            "public-key",
            "allowed-address",
            "endpoint-address",
            "endpoint-port",
            "persistent-keepalive",
            "disabled",
            "comment",
        ],
        ("interface/eoip", "add" | "set") => vec![
            "name",
            "local-address",
            "remote-address",
            "tunnel-id",
            "keepalive",
            "mtu",
            "disabled",
            "comment",
        ],
        ("queue/simple", "add" | "set") => {
            vec![
                "name",
                "target",
                "max-limit",
                "limit-at",
                "priority",
                "queue",
                "disabled",
                "comment",
            ]
        }
        ("queue/tree", "add" | "set") => vec![
            "name",
            "parent",
            "packet-mark",
            "max-limit",
            "priority",
            "queue",
            "disabled",
            "comment",
        ],
        ("queue/type", "add" | "set") => vec!["name", "kind", "cake-diffserv", "cake-flowmode"],
        ("system/ntp/client", "set") => vec!["enabled", "mode", "servers"],
        ("routing/bgp/connection", "add" | "set") => vec![
            "name",
            "local-as",
            "remote-as",
            "remote-address",
            "router-id",
            "input-filter",
            "output-filter",
            "use-bfd",
            "redistribute-static",
            "redistribute-connected",
            "disabled",
        ],
        ("routing/ospf/instance", "add" | "set") => {
            vec!["name", "router-id", "redistribute-static", "disabled"]
        }
        ("routing/ospf/area", "add" | "set") => vec!["name", "area-id", "instance", "disabled"],
        ("routing/ospf/interface-template", "add" | "set") => {
            vec!["area", "networks", "interfaces", "passive", "disabled"]
        }
        ("routing/filter/rule", "add" | "set") => {
            vec!["chain", "prefix", "action", "local-pref", "disabled"]
        }
        ("routing/bfd/configuration", "add" | "set") => {
            vec!["interfaces", "min-tx", "min-rx", "multiplier", "disabled"]
        }
        ("routing/table", "add" | "set") => vec!["name", "fib", "disabled", "comment"],
        ("routing/rule", "add" | "set") => vec![
            "src-address",
            "dst-address",
            "interface",
            "action",
            "table",
            "disabled",
            "comment",
        ],
        ("system/install", _) => vec!["disk"],
        ("mpls/ldp", "add" | "set") => {
            vec!["lsr-id", "transport-addresses", "interfaces", "disabled"]
        }
        ("ip/ipsec/peer", "add" | "set") => vec![
            "name",
            "address",
            "local-address",
            "profile",
            "exchange-mode",
            "disabled",
        ],
        ("ip/ipsec/identity", "add" | "set") => vec!["peer", "auth-method", "secret", "disabled"],
        ("ip/ipsec/policy", "add" | "set") => {
            vec!["peer", "src-address", "dst-address", "proposal", "disabled"]
        }
        ("ip/ipsec/profile", "add" | "set") => {
            vec!["name", "enc-algorithm", "hash-algorithm", "dh-group"]
        }
        ("ip/ipsec/proposal", "add" | "set") => {
            vec!["name", "enc-algorithms", "auth-algorithms", "pfs-group"]
        }
        ("interface/pppoe-client", "add" | "set") => vec![
            "name",
            "interface",
            "user",
            "password",
            "profile",
            "add-default-route",
            "use-peer-dns",
            "disabled",
            "comment",
        ],
        ("interface/pppoe-server/server", "add" | "set") => vec![
            "service-name",
            "interface",
            "max-mtu",
            "max-mru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
            "one-session-per-host",
            "max-sessions",
            "disabled",
            "comment",
        ],
        ("interface/pptp-server/server", "set") => vec![
            "enabled",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
        ],
        ("interface/l2tp-server/server", "set") => vec![
            "enabled",
            "protocol",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
            "use-ipsec",
            "ipsec-secret",
            "one-session-per-host",
            "max-sessions",
        ],
        ("interface/l2tp-server/l2tp-secret", "add" | "set") => {
            vec!["address", "secret", "comment"]
        }
        ("interface/sstp-server/server", "set") => vec![
            "enabled",
            "port",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
            "certificate",
            "tls-version",
            "verify-client-certificate",
            "pfs",
            "ciphers",
        ],
        ("interface/ovpn-server/server", "add" | "set") => vec![
            "name",
            "port",
            "mode",
            "protocol",
            "netmask",
            "max-mtu",
            "keepalive-timeout",
            "default-profile",
            "certificate",
            "require-client-certificate",
            "tls-version",
            "auth",
            "cipher",
            "redirect-gateway",
            "push-routes",
            "disabled",
            "comment",
        ],
        (
            "interface/pptp-client"
            | "interface/l2tp-client"
            | "interface/sstp-client"
            | "interface/ovpn-client",
            "add" | "set",
        ) => vec![
            "name",
            "connect-to",
            "port",
            "user",
            "password",
            "profile",
            "use-ipsec",
            "ipsec-secret",
            "add-default-route",
            "disabled",
            "comment",
        ],
        ("ppp/aaa", "set") => vec!["use-radius", "accounting", "interim-update"],
        ("ppp/secret", "add" | "set") => vec![
            "name",
            "password",
            "service",
            "profile",
            "caller-id",
            "local-address",
            "remote-address",
            "routes",
            "disabled",
            "comment",
        ],
        ("ppp/profile", "add" | "set") => vec![
            "name",
            "local-address",
            "remote-address",
            "dns-server",
            "wins-server",
            "change-tcp-mss",
            "use-compression",
            "use-encryption",
            "only-one",
            "rate-limit",
            "session-timeout",
            "idle-timeout",
            "comment",
        ],
        ("system/identity", "set") => vec!["name"],
        ("system/script", "add" | "set") => vec!["name", "source", "comment"],
        ("system/scheduler", "add" | "set") => {
            vec!["name", "interval", "on-event", "disabled", "comment"]
        }
        ("system/backup", "save" | "load" | "verify") => vec!["name", "password"],
        ("system/i2c", "m2-power") => vec![
            "action",
            "profile",
            "bus",
            "address",
            "mask",
            "active-low",
            "config-reg",
            "output-reg",
            "value",
            "reset-pulse-ms",
            "settle-ms",
            "pci-rescan",
            "enabled",
            "persist",
        ],
        ("system/i2c", _) => vec![
            "bus", "address", "register", "value", "mode", "first", "last", "start", "end",
        ],
        ("interface/lte", "set" | "enable" | "disable" | "monitor" | "fcc-unlock") => vec![
            "numbers",
            "name",
            "apn-profile",
            "disabled",
            "auto-fcc-unlock",
        ],
        ("interface/lte", "m2-power-on") => vec![
            "profile",
            "bus",
            "address",
            "mask",
            "active-low",
            "reset-pulse-ms",
            "settle-ms",
            "pci-rescan",
        ],
        ("interface/lte/apn", "add" | "set") => vec![
            "name",
            "apn",
            "ip-type",
            "authentication",
            "user",
            "password",
            "use-peer-dns",
            "add-default-route",
        ],
        ("interface/tailscale", "set" | "up") => vec![
            "enabled",
            "mode",
            "hostname",
            "login-server",
            "auth-key",
            "advertise-exit-node",
            "use-exit-node",
            "exit-node-allow-lan",
            "advertise-routes",
            "accept-routes",
            "accept-dns",
            "snat-subnet-routes",
            "ssh",
            "shields-up",
            "state-dir",
            "socket-path",
        ],
        ("interface/tailscale/funnel", "add" | "set") => vec![
            "name", "funnel", "protocol", "port", "path", "target", "disabled", "comment",
        ],
        ("user", "add" | "set") => vec!["name", "group", "password", "disabled", "comment"],
        ("user/group", "add" | "set") => vec!["name", "policy", "comment"],
        ("tool/ping", _) => vec![
            "address",
            "count",
            "size",
            "interface",
            "src-address",
            "do-not-fragment",
        ],
        ("tool/traceroute", _) => vec!["address", "max-hops", "interface"],
        ("tool/iperf3", _) => vec![
            "server",
            "address",
            "port",
            "time",
            "duration",
            "udp",
            "reverse",
            "parallel",
            "bandwidth",
        ],
        (_, "comment") => vec!["comment", "numbers"],
        (_, "remove" | "enable" | "disable" | "renew" | "release") => vec!["numbers"],
        _ => menu.columns.to_vec(),
    };
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// Bare flag tokens (no trailing `=`) valid for `print` and `export`.
const PRINT_FLAGS: &[&str] = &[
    "brief",
    "count-only",
    "detail",
    "follow",
    "show-ids",
    "terse",
    "where",
    "without-paging",
];
const PRINT_KV_PARAMS: &[&str] = &["file", "interval", "proplist"];

const EXPORT_FLAGS: &[&str] = &[
    "compact",
    "hide-sensitive",
    "show-sensitive",
    "terse",
    "verbose",
];
const EXPORT_KV_PARAMS: &[&str] = &["file"];

/// Suggest `key=` parameter names for either a core [`MenuSpec`] or any schema-only menu.
fn parameters_for_path(
    menu: Option<&MenuSpec>,
    menu_path: &str,
    verb: &str,
) -> Vec<&'static str> {
    if let Some(m) = menu {
        let mut keys = parameters_for(m, verb);
        if keys.is_empty() {
            let schema = openros_model::schema::RouterOsSchema::embedded_7248();
            keys = schema.properties_for(menu_path);
            keys.sort_unstable();
            keys.dedup();
        }
        return keys;
    }
    let schema = openros_model::schema::RouterOsSchema::embedded_7248();
    let mut keys = match (menu_path, verb) {
        ("tool/iperf3", _) => vec![
            "server",
            "address",
            "port",
            "time",
            "duration",
            "udp",
            "reverse",
            "parallel",
            "bandwidth",
        ],
        (_, "comment") => vec!["comment", "numbers"],
        (_, "remove" | "enable" | "disable" | "renew" | "release") => vec!["numbers"],
        _ if schema.has_menu(menu_path) => {
            let props = schema.properties_for(menu_path);
            if !props.is_empty() {
                props
            } else if verb == "set" {
                vec!["numbers", "name", "disabled", "comment"]
            } else {
                vec!["name", "disabled", "comment"]
            }
        }
        _ => Vec::new(),
    };
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// Suggest parameter values after `key=`.
fn values_for(menu_path: &str, key: &str, interfaces: &[String]) -> Vec<String> {
    match key {
        "interface" | "in-interface" | "out-interface" => interfaces.to_vec(),
        "disabled"
        | "enabled"
        | "allow-remote-requests"
        | "add-default-route"
        | "use-peer-dns"
        | "vlan-filtering"
        | "preemption-mode"
        | "active-low"
        | "pci-rescan"
        | "persist"
        | "auto-fcc-unlock"
        | "verbose"
        | "udp"
        | "reverse"
        | "fib"
        | "passthrough"
        | "log"
        | "do-not-fragment" => {
            vec!["yes".into(), "no".into()]
        }
        "protocol-mode" if menu_path == "interface/bridge" => {
            vec!["mstp".into(), "none".into(), "rstp".into(), "stp".into()]
        }
        "mode" if menu_path == "interface/bonding" => vec![
            "802.3ad".into(),
            "active-backup".into(),
            "balance-alb".into(),
            "balance-rr".into(),
            "balance-tlb".into(),
            "balance-xor".into(),
            "broadcast".into(),
        ],
        "mode" if menu_path == "interface/macvlan" => {
            vec![
                "bridge".into(),
                "passthru".into(),
                "private".into(),
                "vepa".into(),
            ]
        }
        "mode" if menu_path == "system/ntp/client" => vec!["unicast".into()],
        "mode" if menu_path == "system/i2c" => vec!["b".into(), "c".into(), "w".into()],
        "action" if menu_path == "system/i2c" => vec![
            "discover".into(),
            "off".into(),
            "on".into(),
            "save".into(),
            "status".into(),
        ],
        "profile" if menu_path == "system/i2c" || menu_path == "interface/lte" => vec![
            "custom".into(),
            "pca9534".into(),
            "pca9535".into(),
            "pcf8574".into(),
            "tca9534".into(),
            "tca9535".into(),
        ],
        "ip-type" if menu_path == "interface/lte/apn" => {
            vec!["ipv4".into(), "ipv4v6".into(), "ipv6".into()]
        }
        "authentication" if menu_path == "interface/lte/apn" => {
            vec!["chap".into(), "none".into(), "pap".into()]
        }
        "mode" if menu_path == "interface/tailscale" => vec![
            "connector".into(),
            "exit-node".into(),
            "exit-node+funnel".into(),
            "funnel".into(),
        ],
        "protocol" if menu_path == "interface/tailscale/funnel" => vec![
            "http".into(),
            "https".into(),
            "tcp".into(),
            "tls-terminated-tcp".into(),
        ],
        "port" if menu_path == "interface/tailscale/funnel" => {
            vec!["10000".into(), "443".into(), "8443".into()]
        }
        "funnel"
        | "advertise-exit-node"
        | "exit-node-allow-lan"
        | "accept-routes"
        | "accept-dns"
        | "snat-subnet-routes"
        | "ssh"
        | "shields-up"
            if menu_path.starts_with("interface/tailscale") =>
        {
            vec!["yes".into(), "no".into()]
        }
        "kind" if menu_path == "queue/type" => vec![
            "bfifo".into(),
            "cake".into(),
            "fq-codel".into(),
            "pcq".into(),
            "pfifo".into(),
            "sfq".into(),
        ],
        "chain" if menu_path == "ip/firewall/nat" => {
            vec![
                "dstnat".into(),
                "input".into(),
                "output".into(),
                "srcnat".into(),
            ]
        }
        "chain" if menu_path == "ip/firewall/raw" => vec!["output".into(), "prerouting".into()],
        "chain" if menu_path == "ip/firewall/mangle" => vec![
            "forward".into(),
            "input".into(),
            "output".into(),
            "postrouting".into(),
            "prerouting".into(),
        ],
        "chain" => vec!["forward".into(), "input".into(), "output".into()],
        "action" if menu_path == "ip/firewall/nat" => vec![
            "accept".into(),
            "dst-nat".into(),
            "log".into(),
            "masquerade".into(),
            "redirect".into(),
            "return".into(),
            "src-nat".into(),
        ],
        "action" if menu_path == "ip/firewall/raw" => {
            vec![
                "accept".into(),
                "drop".into(),
                "log".into(),
                "notrack".into(),
            ]
        }
        "action" => vec![
            "accept".into(),
            "drop".into(),
            "fasttrack-connection".into(),
            "log".into(),
            "reject".into(),
            "return".into(),
        ],
        "protocol" => vec![
            "gre".into(),
            "icmp".into(),
            "ospf".into(),
            "tcp".into(),
            "udp".into(),
            "vrrp".into(),
        ],
        "connection-state" => vec![
            "established,related".into(),
            "established,related,untracked".into(),
            "invalid".into(),
            "new".into(),
        ],
        "group" => vec!["full".into(), "read".into(), "write".into()],
        "type" if menu_path == "ip/dns/static" => vec!["A".into(), "AAAA".into()],
        _ => Vec::new(),
    }
}

const GLOBAL_CMDS: &[&str] = &[
    "/export",
    "/import",
    "/ping",
    "/traceroute",
    "/undo",
    "/redo",
    ":put",
    ":local",
    ":global",
    ":set",
    ":if",
    ":for",
    ":foreach",
    ":while",
    ":log",
    "safe-mode",
    "help",
    "quit",
];

fn resolve_slash_chain(base: &[String], raw: &str) -> Vec<String> {
    let mut path_parts = base.to_vec();
    for raw_seg in raw.split('/').filter(|s| !s.is_empty()) {
        let kids = child_segments(&path_parts);
        let kid_refs: Vec<&str> = kids.iter().map(String::as_str).collect();
        if let Ok(resolved) = resolve_prefix(raw_seg, &kid_refs) {
            path_parts.push(resolved.to_string());
        } else {
            path_parts.push(raw_seg.to_string());
        }
    }
    path_parts
}

/// Compute context-aware RouterOS completion candidates for `line`.
pub fn complete_line_with_context(
    line: &str,
    context: &[String],
    interfaces: &[String],
) -> (usize, Vec<String>) {
    let token_start = line.rfind(char::is_whitespace).map(|i| i + 1).unwrap_or(0);
    let prefix = &line[token_start..];
    let before_str = line[..token_start].trim();
    let before_tokens: Vec<&str> = before_str.split_whitespace().collect();

    // Handle slash-delimited paths at token 0 (both absolute `/ip/fi` and relative `ip/fi` or `firewall/n`)
    if before_tokens.is_empty() && (prefix.starts_with('/') || prefix.contains('/')) {
        let is_abs = prefix.starts_with('/');
        let base: Vec<String> = if is_abs { Vec::new() } else { context.to_vec() };
        let body = if is_abs { &prefix[1..] } else { prefix };

        if let Some(last_slash) = body.rfind('/') {
            let parent_str = &body[..last_slash];
            let seg_prefix = &body[last_slash + 1..];
            let path_parts = resolve_slash_chain(&base, parent_str);
            let replace_start = token_start + usize::from(is_abs) + last_slash + 1;
            let mut cands = Vec::new();
            for kid in child_segments(&path_parts) {
                if kid.starts_with(seg_prefix) {
                    cands.push(kid);
                }
            }
            // If no submenus match and parent is a valid menu, also suggest verbs (separated by space if user typed trailing slash)
            if cands.is_empty()
                && let Some(verbs) = menu_verbs(&path_parts.join("/"))
            {
                for v in verbs {
                    if v.starts_with(seg_prefix) {
                        cands.push(v.to_string());
                    }
                }
            }
            cands.sort();
            cands.dedup();
            return (replace_start, cands);
        } else {
            // Completing top-level "/<seg>"
            let mut cands = Vec::new();
            for kid in child_segments(&[]) {
                let full = format!("/{kid}");
                if full.starts_with(prefix) {
                    cands.push(full);
                }
            }
            for &g in GLOBAL_CMDS {
                if g.starts_with(prefix) && !cands.iter().any(|c| c == g) {
                    cands.push(g.to_string());
                }
            }
            cands.sort();
            cands.dedup();
            return (token_start, cands);
        }
    }

    // Walk `before_tokens` to determine the resolved menu path and whether a verb has been entered
    let mut path_parts: Vec<String> = Vec::new();
    let mut verb: Option<&'static str> = None;
    let mut used_keys: BTreeSet<String> = BTreeSet::new();
    let mut used_flags: BTreeSet<String> = BTreeSet::new();
    let mut after_where = false;

    if let Some(&first) = before_tokens.first() {
        if !first.starts_with('/') {
            path_parts.extend(context.iter().cloned());
        }
        let mut stream: Vec<&str> = Vec::new();
        for (i, &tok) in before_tokens.iter().enumerate() {
            if tok.contains('/') && !tok.contains('=') {
                if i == 0 && tok.starts_with('/') {
                    path_parts.clear();
                }
                for seg in tok
                    .trim_start_matches('/')
                    .split('/')
                    .filter(|s| !s.is_empty())
                {
                    stream.push(seg);
                }
            } else {
                stream.push(tok);
            }
        }
        if matches!(stream.first().copied(), Some("ping")) && (first == "/ping" || first == "ping")
        {
            path_parts = vec!["tool".into(), "ping".into()];
            verb = Some("run");
            for &tok in stream.iter().skip(1) {
                if let Some((k, _)) = tok.split_once('=') {
                    used_keys.insert(k.to_string());
                } else {
                    used_flags.insert(tok.to_string());
                }
            }
        } else if matches!(stream.first().copied(), Some("traceroute"))
            && (first == "/traceroute" || first == "traceroute")
        {
            path_parts = vec!["tool".into(), "traceroute".into()];
            verb = Some("run");
            for &tok in stream.iter().skip(1) {
                if let Some((k, _)) = tok.split_once('=') {
                    used_keys.insert(k.to_string());
                } else {
                    used_flags.insert(tok.to_string());
                }
            }
        } else if matches!(stream.first().copied(), Some("iperf3"))
            && (first == "/iperf3" || first == "iperf3")
        {
            path_parts = vec!["tool".into(), "iperf3".into()];
            verb = Some("run");
            for &tok in stream.iter().skip(1) {
                if let Some((k, _)) = tok.split_once('=') {
                    used_keys.insert(k.to_string());
                } else {
                    used_flags.insert(tok.to_string());
                }
            }
        } else if matches!(stream.first().copied(), Some("export"))
            && (first == "/export" || first == "export")
        {
            verb = Some("export");
            for &tok in stream.iter().skip(1) {
                if let Some((k, _)) = tok.split_once('=') {
                    used_keys.insert(k.to_string());
                } else {
                    used_flags.insert(tok.to_string());
                }
            }
        } else if matches!(stream.first().copied(), Some("import"))
            && (first == "/import" || first == "import")
        {
            verb = Some("import");
            for &tok in stream.iter().skip(1) {
                if let Some((k, _)) = tok.split_once('=') {
                    used_keys.insert(k.to_string());
                } else {
                    used_flags.insert(tok.to_string());
                }
            }
        } else {
            for &tok in &stream {
                if let Some((k, _)) = tok.split_once('=') {
                    used_keys.insert(k.to_string());
                    continue;
                }
                if verb.is_some() {
                    if tok == "where" {
                        after_where = true;
                    }
                    used_flags.insert(tok.to_string());
                    continue;
                }
                if tok == "export" {
                    verb = Some("export");
                    continue;
                }
                let cur_path = path_parts.join("/");
                let kids = child_segments(&path_parts);
                let kid_refs: Vec<&str> = kids.iter().map(String::as_str).collect();
                if let Some(verbs) = menu_verbs(&cur_path)
                    && let Ok(v) = resolve_prefix(tok, &verbs)
                    && !kid_refs.contains(&tok)
                {
                    verb = Some(v);
                    continue;
                }
                if let Ok(seg) = resolve_prefix(tok, &kid_refs) {
                    path_parts.push(seg.to_string());
                    if matches!(
                        path_parts.join("/").as_str(),
                        "tool/ping" | "tool/traceroute" | "tool/iperf3"
                    ) {
                        verb = Some("run");
                    }
                }
            }
        }
    } else {
        path_parts.extend(context.iter().cloned());
    }

    // Handle slash-delimited `prefix` at any token position before a verb (e.g. `/ip firewall/na`)
    if verb.is_none() && prefix.contains('/') && !prefix.contains('=') {
        let is_abs = prefix.starts_with('/');
        let base: Vec<String> = if is_abs { Vec::new() } else { path_parts.clone() };
        let body = if is_abs { &prefix[1..] } else { prefix };
        if let Some(last_slash) = body.rfind('/') {
            let parent_str = &body[..last_slash];
            let seg_prefix = &body[last_slash + 1..];
            let sub_parts = resolve_slash_chain(&base, parent_str);
            let replace_start = token_start + usize::from(is_abs) + last_slash + 1;
            let mut cands = Vec::new();
            for kid in child_segments(&sub_parts) {
                if kid.starts_with(seg_prefix) {
                    cands.push(kid);
                }
            }
            if cands.is_empty()
                && let Some(verbs) = menu_verbs(&sub_parts.join("/"))
            {
                for v in verbs {
                    if v.starts_with(seg_prefix) {
                        cands.push(v.to_string());
                    }
                }
            }
            cands.sort();
            cands.dedup();
            return (replace_start, cands);
        }
    }

    let resolved_path = path_parts.join("/");
    let resolved_menu = openros_model::find_menu(&resolved_path);

    // Case 1: Completing parameter value (`key=<val>`)
    if let Some((key, val_prefix)) = prefix.split_once('=') {
        let eq_pos = token_start + key.len() + 1;
        let vals = values_for(&resolved_path, key, interfaces);
        let cands: Vec<String> = vals
            .into_iter()
            .filter(|v| v.starts_with(val_prefix))
            .collect();
        return (eq_pos, cands);
    }

    // Case 2: A verb is already present -> complete flags and/or parameter names (`key=`)
    if let Some(v) = verb {
        let mut cands: Vec<String> = Vec::new();
        match v {
            "export" => {
                for &f in EXPORT_FLAGS {
                    if !used_flags.contains(f) && f.starts_with(prefix) {
                        cands.push(f.to_string());
                    }
                }
                for &k in EXPORT_KV_PARAMS {
                    if !used_keys.contains(k) && k.starts_with(prefix) {
                        cands.push(format!("{k}="));
                    }
                }
                cands.sort();
                cands.dedup();
                return (token_start, cands);
            }
            "import" => {
                for k in ["file-name", "verbose"] {
                    if !used_keys.contains(k) && k.starts_with(prefix) {
                        cands.push(format!("{k}="));
                    }
                }
                cands.sort();
                return (token_start, cands);
            }
            "print" if !after_where => {
                for &f in PRINT_FLAGS {
                    if !used_flags.contains(f) && f.starts_with(prefix) {
                        cands.push(f.to_string());
                    }
                }
                for &k in PRINT_KV_PARAMS {
                    if !used_keys.contains(k) && k.starts_with(prefix) {
                        cands.push(format!("{k}="));
                    }
                }
                cands.sort();
                cands.dedup();
                return (token_start, cands);
            }
            _ => {
                let effective_verb = if after_where { "add" } else { v };
                for k in parameters_for_path(resolved_menu, &resolved_path, effective_verb) {
                    if !used_keys.contains(k) && k.starts_with(prefix) {
                        cands.push(format!("{k}="));
                    }
                }
                if !after_where && matches!(v, "remove" | "enable" | "disable" | "set") {
                    if !used_flags.contains("where") && "where".starts_with(prefix) {
                        cands.push("where".to_string());
                    }
                }
                cands.sort();
                cands.dedup();
                return (token_start, cands);
            }
        }
    }

    // Case 3: Completing relative child submenus AND/OR verbs of current menu
    let mut cands = Vec::new();
    for kid in child_segments(&path_parts) {
        if kid.starts_with(prefix) {
            cands.push(kid);
        }
    }
    if let Some(verbs) = menu_verbs(&resolved_path) {
        for v in verbs {
            if v.starts_with(prefix) && !cands.iter().any(|c| c == v) {
                cands.push(v.to_string());
            }
        }
    }
    if !resolved_path.is_empty()
        && openros_model::schema::schema_menu_verbs(&resolved_path).is_none()
        && "export".starts_with(prefix)
        && !cands.iter().any(|c| c == "export")
    {
        cands.push("export".to_string());
    }
    if before_tokens.is_empty() && context.is_empty() {
        for &g in GLOBAL_CMDS {
            if g.starts_with(prefix) && !cands.iter().any(|c| c == g) {
                cands.push(g.to_string());
            }
        }
    } else if before_tokens.is_empty() && !context.is_empty() {
        for nav in ["..", "/"] {
            if nav.starts_with(prefix) && !cands.iter().any(|c| c == nav) {
                cands.push(nav.to_string());
            }
        }
    }
    cands.sort();
    cands.dedup();
    (token_start, cands)
}

/// Convenience wrapper for root-context completion.
pub fn complete_line(line: &str) -> (usize, Vec<String>) {
    complete_line_with_context(line, &[], &[])
}

/// Syntax-highlight a RouterOS command line with ANSI colors (menus cyan, verbs magenta,
/// parameter keys green, globals yellow, invalid tokens red).
pub fn highlight_routeros_line(line: &str, context: &[String]) -> String {
    if line.is_empty() {
        return String::new();
    }
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return format!("{DIM}{line}{RESET}");
    }
    if trimmed.starts_with('!') || trimmed.starts_with("sh ") {
        return format!("{YELLOW_BOLD}{line}{RESET}");
    }

    let mut out = String::with_capacity(line.len() + 32);
    let mut path_parts: Vec<String> = Vec::new();
    let mut verb: Option<&'static str> = None;
    let mut first_tok = true;
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        // Preserve whitespace verbatim
        if bytes[i].is_ascii_whitespace() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push_str(&line[start..i]);
            continue;
        }
        // Scan one token (keeping quoted strings intact)
        let start = i;
        let mut in_quotes = false;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                in_quotes = !in_quotes;
                i += 1;
            } else if !in_quotes && bytes[i].is_ascii_whitespace() {
                break;
            } else {
                i += 1;
            }
        }
        let tok = &line[start..i];

        if first_tok {
            first_tok = false;
            if tok.starts_with(':')
                || matches!(
                    tok,
                    "/export"
                        | "export"
                        | "/import"
                        | "import"
                        | "/ping"
                        | "ping"
                        | "/traceroute"
                        | "traceroute"
                        | "/undo"
                        | "undo"
                        | "/redo"
                        | "redo"
                        | "help"
                        | "?"
                        | "quit"
                        | "exit"
                )
            {
                out.push_str(&format!("{YELLOW_BOLD}{tok}{RESET}"));
                verb = Some("run");
                continue;
            }
            if tok == "/" || tok == ".." {
                out.push_str(&format!("{CYAN_BOLD}{tok}{RESET}"));
                continue;
            }
            if !tok.starts_with('/') {
                path_parts.extend(context.iter().cloned());
            }
            if tok.contains('/') {
                // Highlight each slash segment individually
                for (seg_i, piece) in tok.split('/').enumerate() {
                    if seg_i > 0 {
                        out.push('/');
                    }
                    if piece.is_empty() {
                        continue;
                    }
                    let kids = child_segments(&path_parts);
                    let kid_refs: Vec<&str> = kids.iter().map(String::as_str).collect();
                    if let Ok(resolved) = resolve_prefix(piece, &kid_refs) {
                        path_parts.push(resolved.to_string());
                        out.push_str(&format!("{CYAN_BOLD}{piece}{RESET}"));
                    } else if kids.iter().any(|k| k.starts_with(piece)) {
                        out.push_str(&format!("{CYAN_BOLD}{piece}{RESET}"));
                    } else {
                        out.push_str(&format!("{RED_BOLD}{piece}{RESET}"));
                    }
                }
                continue;
            }
        }

        // Key=value parameter
        if let Some((k, v)) = tok.split_once('=') {
            out.push_str(&format!("{GREEN}{k}{RESET}={BRIGHT_WHITE}{v}{RESET}"));
            continue;
        }

        // If verb already chosen, highlight positional args normally
        if verb.is_some() {
            if tok.starts_with('"') || tok.starts_with('[') {
                out.push_str(&format!("{YELLOW_BOLD}{tok}{RESET}"));
            } else {
                out.push_str(&format!("{BRIGHT_WHITE}{tok}{RESET}"));
            }
            continue;
        }

        // Check verb or submenu segment
        let cur_path = path_parts.join("/");
        let kids = child_segments(&path_parts);
        let kid_refs: Vec<&str> = kids.iter().map(String::as_str).collect();
        if let Some(menu) = openros_model::find_menu(&cur_path)
            && let Ok(v) = resolve_prefix(tok, menu.verbs)
            && !kid_refs.contains(&tok)
        {
            verb = Some(v);
            out.push_str(&format!("{MAGENTA_BOLD}{tok}{RESET}"));
        } else if let Ok(seg) = resolve_prefix(tok, &kid_refs) {
            path_parts.push(seg.to_string());
            out.push_str(&format!("{CYAN_BOLD}{tok}{RESET}"));
        } else if kids.iter().any(|k| k.starts_with(tok)) {
            out.push_str(&format!("{CYAN_BOLD}{tok}{RESET}"));
        } else if let Some(menu) = openros_model::find_menu(&cur_path)
            && menu.verbs.iter().any(|v| v.starts_with(tok))
        {
            out.push_str(&format!("{MAGENTA_BOLD}{tok}{RESET}"));
        } else {
            out.push_str(&format!("{RED_BOLD}{tok}{RESET}"));
        }
    }
    out
}

#[derive(Default)]
struct CompletionState {
    context: Vec<String>,
    interfaces: Vec<String>,
}

struct RosHelper {
    state: Arc<Mutex<CompletionState>>,
}

impl Completer for RosHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let (ctx, ifaces) = {
            let g = self.state.lock().expect("completion state mutex poisoned");
            (g.context.clone(), g.interfaces.clone())
        };
        let (start, items) = complete_line_with_context(&line[..pos], &ctx, &ifaces);
        let pairs = items
            .into_iter()
            .map(|s| Pair {
                display: s.clone(),
                replacement: s,
            })
            .collect();
        Ok((start, pairs))
    }
}

impl Hinter for RosHelper {
    type Hint = String;
}

impl Highlighter for RosHelper {
    fn highlight<'l>(&self, line: &'l str, _pos: usize) -> Cow<'l, str> {
        let ctx = {
            let g = self.state.lock().expect("completion state mutex poisoned");
            g.context.clone()
        };
        Cow::Owned(highlight_routeros_line(line, &ctx))
    }

    fn highlight_prompt<'b, 's: 'b, 'p: 'b>(
        &'s self,
        prompt: &'p str,
        _default: bool,
    ) -> Cow<'b, str> {
        if let Some((head, tail)) = prompt.split_once("] ") {
            let colored_tail = if tail.contains("<SAFE>") {
                tail.replace("<SAFE>", &format!("{RED_BOLD}<SAFE>{RESET}"))
            } else {
                tail.to_string()
            };
            Cow::Owned(format!(
                "{BRIGHT_WHITE}{head}]{RESET} {CYAN_BOLD}{colored_tail}{RESET}"
            ))
        } else {
            Cow::Borrowed(prompt)
        }
    }

    fn highlight_candidate<'c>(
        &self,
        candidate: &'c str,
        _completion: CompletionType,
    ) -> Cow<'c, str> {
        if candidate.ends_with('=') {
            Cow::Owned(format!("{GREEN}{candidate}{RESET}"))
        } else if candidate.starts_with(':')
            || candidate.starts_with("/export")
            || candidate.starts_with("/import")
            || candidate.starts_with("/ping")
            || candidate.starts_with("/traceroute")
        {
            Cow::Owned(format!("{YELLOW_BOLD}{candidate}{RESET}"))
        } else if matches!(
            candidate,
            "print"
                | "add"
                | "set"
                | "remove"
                | "enable"
                | "disable"
                | "comment"
                | "move"
                | "find"
                | "export"
                | "run"
                | "save"
                | "load"
                | "verify"
                | "renew"
                | "release"
        ) {
            Cow::Owned(format!("{MAGENTA_BOLD}{candidate}{RESET}"))
        } else {
            Cow::Owned(format!("{CYAN_BOLD}{candidate}{RESET}"))
        }
    }

    fn highlight_char(&self, _line: &str, _pos: usize, _kind: CmdKind) -> bool {
        true
    }
}

impl Validator for RosHelper {}
impl Helper for RosHelper {}

struct SafeModeToggleHandler;
impl ConditionalEventHandler for SafeModeToggleHandler {
    fn handle(
        &self,
        _evt: &Event,
        _n: RepeatCount,
        _positive: bool,
        _ctx: &EventContext,
    ) -> Option<Cmd> {
        Some(Cmd::Replace(
            rustyline::Movement::WholeBuffer,
            Some("__TOGGLE_SAFE_MODE__".into()),
        ))
    }
}

struct InlineHelpHandler;
impl ConditionalEventHandler for InlineHelpHandler {
    fn handle(
        &self,
        _evt: &Event,
        _n: RepeatCount,
        _positive: bool,
        _ctx: &EventContext,
    ) -> Option<Cmd> {
        Some(Cmd::Replace(
            rustyline::Movement::WholeBuffer,
            Some("?".into()),
        ))
    }
}

pub fn run_interactive<B: SystemBackend>(engine: &mut Engine<B>, user: &str) -> io::Result<()> {
    let ctx = engine.context().to_vec();
    let mut session = LocalSession {
        engine,
        user: user.to_string(),
        ctx,
        vm: ScriptVm::new(),
    };
    run_interactive_session(&mut session)
}

/// Execute `/system package update check-for-updates|download|install` directly against a
/// local `Engine` while printing live progress updates to `stdout` (using `\r` on TTY).
fn run_local_update_with_progress<B: SystemBackend>(
    engine: &mut Engine<B>,
    user: &str,
    action: &str,
    stdout: &mut io::Stdout,
) -> io::Result<()> {
    let is_tty = stdout.is_terminal();
    let paths = engine.package_paths();
    let mut st = engine.package_update_state();
    let mut last_line = String::new();
    let mut on_progress = |s: &openros_engine::packages::PackageUpdateState| {
        if s.status != last_line {
            last_line = s.status.clone();
            if is_tty && s.status.starts_with("downloading:") {
                let _ = write!(stdout, "\r  status: {}\x1b[K", s.status);
            } else {
                if is_tty && s.state == 0 {
                    let _ = writeln!(stdout);
                }
                let _ = writeln!(stdout, "  status: {}", s.status);
            }
            let _ = stdout.flush();
        }
    };
    if action == "check" {
        match openros_engine::packages::check_for_updates_with_progress(&mut st, &mut on_progress) {
            Ok(_) => {
                let _ = engine.save_package_update_state(&st);
                writeln!(
                    stdout,
                    "  installed-version: {}\n     latest-version: {}",
                    st.installed_version, st.latest_version
                )?;
            }
            Err(e) => {
                let _ = engine.save_package_update_state(&st);
                writeln!(stdout, "{RED_BOLD}error:{RESET} {e}")?;
            }
        }
    } else {
        let auto_install = action == "install";
        let res = openros_engine::packages::download_update_with_progress(
            &paths,
            &mut st,
            None,
            &mut on_progress,
        );
        let _ = engine.save_package_update_state(&st);
        if is_tty {
            writeln!(stdout)?;
        }
        match res {
            Ok(p) if auto_install => {
                writeln!(stdout, "staged: {}", p.display())?;
                match engine.execute("/system package update install", user) {
                    Ok(out) => write!(stdout, "{}", out.text)?,
                    Err(e) => writeln!(stdout, "{RED_BOLD}error:{RESET} {e}")?,
                }
            }
            Ok(p) => {
                writeln!(stdout, "staged: {}", p.display())?;
            }
            Err(e) => {
                writeln!(stdout, "{RED_BOLD}error:{RESET} {e}")?;
            }
        }
    }
    Ok(())
}

/// Split the RouterOS `without-paging` flag off a command line.
/// Returns the line to execute and whether long output may be paged.
pub fn split_without_paging(line: &str) -> (String, bool) {
    if !line.split_whitespace().any(|t| t == "without-paging") {
        return (line.to_string(), true);
    }
    let stripped: Vec<&str> = line
        .split_whitespace()
        .filter(|t| *t != "without-paging")
        .collect();
    (stripped.join(" "), false)
}

/// Write command output to an interactive terminal, paging it RouterOS-style when it is
/// longer than one screen. `dims` is the terminal `(columns, rows)`.
fn write_paged(
    stdout: &mut io::Stdout,
    text: &str,
    dims: Option<(usize, usize)>,
    paging: bool,
) -> io::Result<()> {
    #[cfg(unix)]
    if paging
        && let Some((cols, rows)) = dims
        && let Some(mut keys) = pager::RawKeys::enter()
    {
        let (rows, cols) = pager::effective_size(rows, cols, || keys.query_size(&mut *stdout));
        return pager::page_output(stdout, text, rows, cols, &mut || keys.read_key());
    }
    let _ = (dims, paging);
    write!(stdout, "{text}")
}

pub fn run_interactive_session<S: CliSession>(session: &mut S) -> io::Result<()> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return run_interactive_session_io(session, stdin.lock(), io::stdout());
    }

    let mut stdout = io::stdout();
    write!(stdout, "{}", motd_banner(true))?;
    writeln!(
        stdout,
        "{DIM}Backend: {} | Tab: complete, F1/?: help, Ctrl+X: Safe Mode, '!cmd': shell, 'quit': exit.{RESET}\n",
        session.backend_label()
    )?;

    let config = Config::builder()
        .completion_type(CompletionType::List)
        .edit_mode(EditMode::Emacs)
        .build();
    let mut rl = Editor::with_config(config).map_err(io::Error::other)?;
    let comp_state = Arc::new(Mutex::new(CompletionState {
        context: session.current_context(),
        interfaces: session.interface_names(),
    }));
    rl.set_helper(Some(RosHelper {
        state: Arc::clone(&comp_state),
    }));
    rl.bind_sequence(
        KeyEvent::ctrl('x'),
        EventHandler::Conditional(Box::new(SafeModeToggleHandler)),
    );
    rl.bind_sequence(
        KeyEvent(rustyline::KeyCode::F(1), rustyline::Modifiers::NONE),
        EventHandler::Conditional(Box::new(InlineHelpHandler)),
    );

    loop {
        {
            let mut g = comp_state.lock().expect("completion state mutex poisoned");
            g.context = session.current_context();
            g.interfaces = session.interface_names();
        }
        let prompt = session.prompt();
        match rl.readline(&prompt) {
            Ok(line) => {
                let trimmed = line.trim();
                if trimmed == "quit" || trimmed == "exit" {
                    break;
                }
                if trimmed == "__TOGGLE_SAFE_MODE__" {
                    let cmd = if session.safe_mode_active() {
                        "safe-mode release"
                    } else {
                        "safe-mode take"
                    };
                    match session.execute_line(cmd) {
                        Ok(text) => write!(stdout, "{text}")?,
                        Err(err) => writeln!(stdout, "{RED_BOLD}error:{RESET} {err}")?,
                    }
                    continue;
                }
                if !trimmed.is_empty() {
                    let _ = rl.add_history_entry(trimmed);
                }
                if session.backend_label() != "mock"
                    && let Some(action) = openros_engine::packages::parse_update_stream_action(
                        trimmed,
                        &session.current_context(),
                    )
                    && let Some(res) = session.execute_package_update_stream(action, &mut stdout)
                {
                    res?;
                    continue;
                }
                if session.backend_label() != "mock"
                    && let Some((program, args)) =
                        parse_streaming_command(trimmed, &session.current_context())
                {
                    let _ = stdout.flush();
                    match std::process::Command::new(&program)
                        .args(&args)
                        .stdin(std::process::Stdio::inherit())
                        .stdout(std::process::Stdio::inherit())
                        .stderr(std::process::Stdio::inherit())
                        .status()
                    {
                        Ok(_) => {}
                        Err(err) => writeln!(
                            stdout,
                            "{RED_BOLD}error:{RESET} failed to run {program}: {err}"
                        )?,
                    }
                    continue;
                }
                let (cmd, paging) = split_without_paging(trimmed);
                match session.execute_line(&cmd) {
                    Ok(text) => {
                        if !text.is_empty() {
                            write_paged(&mut stdout, &text, rl.dimensions(), paging)?;
                        }
                    }
                    Err(err) => writeln!(stdout, "{RED_BOLD}error:{RESET} {err}")?,
                }
            }
            Err(ReadlineError::Interrupted) => {
                writeln!(stdout, "^C")?;
            }
            Err(ReadlineError::Eof) => {
                writeln!(stdout)?;
                break;
            }
            Err(err) => return Err(io::Error::other(err)),
        }
    }
    Ok(())
}

pub fn run_interactive_io<B: SystemBackend, R: BufRead, W: Write>(
    engine: &mut Engine<B>,
    user: &str,
    reader: R,
    writer: W,
) -> io::Result<()> {
    let ctx = engine.context().to_vec();
    let mut session = LocalSession {
        engine,
        user: user.to_string(),
        ctx,
        vm: ScriptVm::new(),
    };
    run_interactive_session_io(&mut session, reader, writer)
}

pub fn run_interactive_session_io<S: CliSession, R: BufRead, W: Write>(
    session: &mut S,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    write!(writer, "{}", motd_banner(false))?;
    writeln!(
        writer,
        "Backend: {} | Type '?' for help, 'quit' to exit.\n",
        session.backend_label()
    )?;

    let mut line = String::new();
    loop {
        write!(writer, "{}", session.prompt())?;
        writer.flush()?;

        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            writeln!(writer)?;
            break;
        }
        let trimmed = line.trim();
        if trimmed == "quit" || trimmed == "exit" {
            break;
        }
        match session.execute_line(trimmed) {
            Ok(text) => {
                if !text.is_empty() {
                    write!(writer, "{text}")?;
                }
            }
            Err(err) => {
                writeln!(writer, "error: {err}")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::MockBackend;
    use std::io::Cursor;

    #[test]
    fn without_paging_flag_is_removed_from_the_command() {
        assert_eq!(
            split_without_paging("/ip route print without-paging"),
            ("/ip route print".to_string(), false)
        );
        assert_eq!(
            split_without_paging("/ip route print where dst-address~\"10.\""),
            (
                "/ip route print where dst-address~\"10.\"".to_string(),
                true
            )
        );
    }

    #[test]
    fn ping_size_count_and_do_not_fragment_follow_routeros() {
        // RouterOS size= is the whole IP packet; Linux ping -s is payload only.
        let (_, args) =
            parse_streaming_command("/ping 192.0.2.1 count=3 size=1500 do-not-fragment", &[])
                .unwrap();
        assert_eq!(
            args,
            ["-c", "3", "-W", "2", "-s", "1472", "-M", "do", "192.0.2.1"]
        );
        // Default RouterOS size is a 56-byte packet (28 bytes of IPv4 payload).
        let (_, args) = parse_streaming_command("/ping 192.0.2.1 count=1", &[]).unwrap();
        assert_eq!(args, ["-c", "1", "-W", "2", "-s", "28", "192.0.2.1"]);
        // IPv6 header is 40 bytes, so size=1500 leaves 1452 payload bytes.
        let (_, args) =
            parse_streaming_command("/ping 2001:db8::1 count=1 size=1500", &[]).unwrap();
        assert_eq!(args, ["-c", "1", "-W", "2", "-s", "1452", "2001:db8::1"]);
        // An invalid count must not silently become an unbounded ping.
        assert!(parse_streaming_command("/ping 192.0.2.1 count=abc", &[]).is_none());
        assert!(parse_streaming_command("/ping 192.0.2.1 size=27", &[]).is_none());
        assert!(parse_streaming_command("/ping 192.0.2.1 size=banana", &[]).is_none());
    }

    #[test]
    fn interactive_session_runs_commands_and_exits() {
        let mut engine = Engine::new(MockBackend::new());
        let script = "/sys id set name=edge1\n/sys id pr\nbadcmd\nquit\n";
        let mut out = Vec::new();
        run_interactive_io(&mut engine, "admin", Cursor::new(script), &mut out).unwrap();

        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("OpenROS-Rust"));
        assert!(rendered.contains("[admin@edge1] > "));
        assert!(rendered.contains("name: edge1"));
        assert!(rendered.contains("error: bad command name 'badcmd'"));
    }

    #[test]
    fn bgp_session_menu_completes_the_verbs_that_work() {
        let all: Vec<String> = ["clear", "find", "print", "refresh", "resend"]
            .iter()
            .map(ToString::to_string)
            .collect();
        // Absolute path, then a space: every implemented verb.
        let (start, verbs) = complete_line("/routing/bgp/session ");
        assert_eq!(start, 21);
        assert_eq!(verbs, all);
        // A prefix narrows the list.
        let (_, verbs) = complete_line("/routing/bgp/session re");
        assert_eq!(verbs, vec!["refresh".to_string(), "resend".to_string()]);
        // Inside the menu, as after `/routing/bgp/session` on its own.
        let ctx: Vec<String> = ["routing", "bgp", "session"].map(String::from).into();
        let (_, verbs) = complete_line_with_context("", &ctx, &[]);
        assert!(
            verbs
                .iter()
                .all(|v| all.contains(v) || v == ".." || v == "/")
        );
        assert!(verbs.contains(&"print".to_string()));
        // RouterOS verbs that have no BIRD 3 equivalent are not offered.
        let (_, verbs) = complete_line("/routing/bgp/session s");
        assert!(verbs.is_empty(), "{verbs:?}");
        // Core menus are unaffected.
        let (_, verbs) = complete_line("/ip/address a");
        assert_eq!(verbs, vec!["add".to_string()]);
    }

    #[test]
    fn tab_completion_supports_paths_context_verbs_params_values_and_colors() {
        let ifaces = vec!["ether1".into(), "ether2".into()];

        // Slash path segment completion (absolute & relative)
        let (start, menus) = complete_line("/ip/fi");
        assert_eq!(start, 4);
        assert_eq!(menus, vec!["firewall".to_string()]);

        let (rel_start, rel_menus) = complete_line("ip/ad");
        assert_eq!(rel_start, 3);
        assert_eq!(rel_menus, vec!["address".to_string()]);

        let (start2, sub) = complete_line("/ip/firewall/");
        assert_eq!(start2, 13);
        assert!(sub.contains(&"filter".to_string()));
        assert!(sub.contains(&"nat".to_string()));

        // Verb completion after menu
        let (vstart, verbs) = complete_line("/ip/address a");
        assert_eq!(vstart, 12);
        assert_eq!(verbs, vec!["add".to_string()]);

        // Context-aware verb completion inside /ip/address
        let ctx = vec!["ip".into(), "address".into()];
        let (cstart, cverbs) = complete_line_with_context("pr", &ctx, &ifaces);
        assert_eq!(cstart, 0);
        assert_eq!(cverbs, vec!["print".to_string()]);

        // Parameter name completion & deduplication
        let (pstart, params) = complete_line_with_context("add address=1.1.1.1/24 ", &ctx, &ifaces);
        assert_eq!(pstart, 23);
        assert!(params.contains(&"interface=".to_string()));
        assert!(!params.contains(&"address=".to_string()));

        // Live interface value completion
        let (istart, vals) = complete_line_with_context("add interface=et", &ctx, &ifaces);
        assert_eq!(istart, 14);
        assert_eq!(vals, vec!["ether1".to_string(), "ether2".to_string()]);

        // Firewall NAT chain/action value completion
        let (_, chains) = complete_line_with_context("/ip/firewall/nat add chain=s", &[], &ifaces);
        assert_eq!(chains, vec!["srcnat".to_string()]);
        let (_, actions) =
            complete_line_with_context("/ip/firewall/nat add action=m", &[], &ifaces);
        assert_eq!(actions, vec!["masquerade".to_string()]);

        // System I2C/SMBus completion (verbs, parameters, and mode/m2-power values)
        let (_, i2c_params) = complete_line_with_context("/system/i2c get ", &[], &ifaces);
        assert!(i2c_params.contains(&"bus=".to_string()));
        assert!(i2c_params.contains(&"address=".to_string()));
        assert!(i2c_params.contains(&"register=".to_string()));
        assert!(i2c_params.contains(&"mode=".to_string()));
        let (_, i2c_modes) = complete_line_with_context("/system/i2c get mode=", &[], &ifaces);
        assert_eq!(
            i2c_modes,
            vec!["b".to_string(), "c".to_string(), "w".to_string()]
        );
        let (_, m2_actions) =
            complete_line_with_context("/system/i2c m2-power action=", &[], &ifaces);
        assert!(m2_actions.contains(&"discover".to_string()));
        assert!(m2_actions.contains(&"on".to_string()));
        let (_, m2_profiles) =
            complete_line_with_context("/system/i2c m2-power profile=p", &[], &ifaces);
        assert!(m2_profiles.contains(&"pca9534".to_string()));
        assert!(m2_profiles.contains(&"pcf8574".to_string()));

        // 4G/5G LTE & APN tab completion
        let (_, lte_verbs) = complete_line_with_context("/interface/lte f", &[], &ifaces);
        assert_eq!(lte_verbs, vec!["fcc-unlock".to_string()]);
        let (_, apn_params) = complete_line_with_context("/interface/lte/apn add ", &[], &ifaces);
        assert!(apn_params.contains(&"apn=".to_string()));
        assert!(apn_params.contains(&"ip-type=".to_string()));
        let (_, apn_ips) =
            complete_line_with_context("/interface/lte/apn add ip-type=", &[], &ifaces);
        assert_eq!(
            apn_ips,
            vec!["ipv4".to_string(), "ipv4v6".to_string(), "ipv6".to_string()]
        );

        // Tailscale Connector & Funnel tab completion
        let (_, ts_modes) =
            complete_line_with_context("/interface/tailscale set mode=", &[], &ifaces);
        assert_eq!(
            ts_modes,
            vec![
                "connector".to_string(),
                "exit-node".to_string(),
                "exit-node+funnel".to_string(),
                "funnel".to_string(),
            ]
        );
        let (_, ts_protos) =
            complete_line_with_context("/interface/tailscale/funnel add protocol=", &[], &ifaces);
        assert!(ts_protos.contains(&"https".to_string()));
        assert!(ts_protos.contains(&"tls-terminated-tcp".to_string()));

        // Syntax highlighting applies ANSI colors to menus, verbs, params, and invalid tokens
        let hi = highlight_routeros_line("/ip/address add interface=ether1", &[]);
        assert!(hi.contains(CYAN_BOLD));
        assert!(hi.contains(MAGENTA_BOLD));
        assert!(hi.contains(GREEN));
        let bad = highlight_routeros_line("/nonexistent", &[]);
        assert!(bad.contains(RED_BOLD));
    }

    #[test]
    fn tab_completion_covers_schema_menus_midline_paths_globals_print_and_where() {
        let ifaces = vec!["ether1".to_string(), "bridge0".to_string()];

        // 1. Schema-only menu verbs & parameter completion (e.g. /routing/bgp/template)
        let (_, bgp_verbs) = complete_line("/routing/bgp/template ");
        assert!(bgp_verbs.contains(&"add".to_string()));
        assert!(bgp_verbs.contains(&"print".to_string()));
        let (_, bgp_params) = complete_line("/routing/bgp/template add ");
        assert!(!bgp_params.is_empty());
        assert!(bgp_params.iter().all(|p| p.ends_with('=')));

        // 2. Mid-line slash path completion (`/ip firewall/na`)
        let (mid_start, mid_cands) = complete_line("/ip firewall/na");
        assert_eq!(mid_start, "/ip firewall/".len());
        assert_eq!(mid_cands, vec!["nat".to_string()]);

        // 3. Global commands: /export, /import, /tool/iperf3, /tool ping
        let (_, exp_cands) = complete_line("/export ");
        assert!(exp_cands.contains(&"file=".to_string()));
        assert!(exp_cands.contains(&"show-sensitive".to_string()));
        assert!(exp_cands.contains(&"compact".to_string()));
        let (_, imp_cands) = complete_line("/import ");
        assert!(imp_cands.contains(&"file-name=".to_string()));
        assert!(imp_cands.contains(&"verbose=".to_string()));
        let (_, iperf_cands) = complete_line("/tool/iperf3 ");
        assert!(iperf_cands.contains(&"server=".to_string()));
        assert!(iperf_cands.contains(&"udp=".to_string()));
        let (_, ping_cands) = complete_line_with_context("/tool ping 8.8.8.8 ", &[], &ifaces);
        assert!(ping_cands.contains(&"count=".to_string()));
        assert!(ping_cands.contains(&"interface=".to_string()));

        // 4. `print` flags and `print where` field completion
        let (_, pr_flags) = complete_line("/ip/address print ");
        assert!(pr_flags.contains(&"detail".to_string()));
        assert!(pr_flags.contains(&"where".to_string()));
        assert!(pr_flags.contains(&"terse".to_string()));
        let (_, where_fields) = complete_line("/ip/address print where ");
        assert!(where_fields.contains(&"address=".to_string()));
        assert!(where_fields.contains(&"interface=".to_string()));

        // 5. Menu-level `export` completion
        let (_, menu_exp) = complete_line("/ip/firewall export ");
        assert!(menu_exp.contains(&"file=".to_string()));
        assert!(menu_exp.contains(&"compact".to_string()));
    }
}
