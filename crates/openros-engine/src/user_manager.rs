//! Shared **User Manager (FreeRADIUS 3.x)** backend for OpenROS-Rust.
//!
//! Used by **WebFig / REST API**, **WinBox 4**, and **`openrosd boot-init`** so any change made in
//! any interface automatically renders `/rw/etc/freeradius/clients.conf` and
//! `/rw/etc/freeradius/users` and reloads the `freeradius` supervisor cleanly.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

pub const UM_SETTINGS: &str = "user-manager/settings";
pub const UM_ADVANCED: &str = "user-manager/advanced";
pub const UM_ROUTERS: &str = "user-manager/router";
pub const UM_USERS: &str = "user-manager/user";
pub const UM_GROUPS: &str = "user-manager/group";
pub const UM_PROFILES: &str = "user-manager/profile";
pub const UM_USER_PROFILES: &str = "user-manager/user-profile";
pub const UM_LIMITATIONS: &str = "user-manager/limitation";
pub const UM_PROFILE_LIMITS: &str = "user-manager/profile-limitation";

pub const FREERADIUS_DIR: &str = "/rw/etc/freeradius";
pub const FREERADIUS_CLIENTS_PATH: &str = "/rw/etc/freeradius/clients.conf";
pub const FREERADIUS_USERS_PATH: &str = "/rw/etc/freeradius/users";
pub const FREERADIUS_LOG_PATH: &str = "/run/openros-user-manager.log";
pub const FREERADIUS_BIN: &str = "/usr/sbin/freeradius";
pub const RADTEST_BIN: &str = "/usr/bin/radtest";
pub const RADWHO_BIN: &str = "/usr/bin/radwho";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RadiusSession {
    pub login: String,
    pub name: String,
    pub nas_port: String,
    pub protocol: String,
    pub when: String,
    pub nas_address: String,
    pub framed_ip: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserManagerStatus {
    pub installed: bool,
    pub running: bool,
    pub enabled: bool,
    pub auth_port: u16,
    pub acct_port: u16,
    pub use_profiles: bool,
    pub users_count: usize,
    pub routers_count: usize,
    pub profiles_count: usize,
    pub limitations_count: usize,
    pub sessions: Vec<RadiusSession>,
    pub clients_conf: String,
    pub users_conf: String,
    pub log_tail: String,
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

fn row_numeric_id(row: &BTreeMap<String, String>, idx: usize) -> u32 {
    if let Some(raw) = row.get(".id")
        && let Some(hex) = raw.strip_prefix('*')
        && let Ok(n) = u32::from_str_radix(hex, 16)
        && n > 0
    {
        return n;
    }
    (idx + 1) as u32
}

/// Where this device keeps the secret shared between its own RADIUS clients and FreeRADIUS.
fn local_secret_path() -> std::path::PathBuf {
    // `cfg!(test)` covers only this crate; the others enable `test-paths` for their tests.
    if cfg!(any(test, feature = "test-paths")) {
        std::env::temp_dir().join(format!("openros-radius-test-{}", std::process::id()))
    } else {
        "/rw/etc/openros/radius-local.secret".into()
    }
}

fn load_or_create_secret(path: &Path) -> Option<String> {
    use std::io::{Read, Write};
    let stored = || {
        fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    if let Some(secret) = stored() {
        return Some(secret);
    }
    let mut random = [0u8; 24];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .ok()?;
    let secret: String = random.iter().map(|b| format!("{b:02x}")).collect();
    fs::create_dir_all(path.parent()?).ok()?;
    // Written in full under a temporary name, then linked: readers never see a partial secret,
    // and whoever links first decides it.
    let temporary = path.with_extension(&secret[..16]);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&temporary).and_then(|mut f| {
        f.write_all(secret.as_bytes())?;
        f.sync_all()
    });
    let linked = written.and_then(|()| fs::hard_link(&temporary, path));
    let result = match linked {
        Ok(()) => Some(secret),
        // An existing file without a secret (a write cut short by power loss) is replaced.
        Err(_) => stored().or_else(|| {
            fs::rename(&temporary, path).ok()?;
            stored()
        }),
    };
    let _ = fs::remove_file(&temporary);
    result
}

/// The secret an operator set on the `/user-manager router` entry for this device, if any.
pub fn localhost_router_secret(routers: &[BTreeMap<String, String>]) -> Option<String> {
    routers
        .iter()
        .filter(|r| !parse_bool_yes(r, "disabled", false))
        .find(|r| {
            r.get("name").map(String::as_str) == Some("localhost")
                || r.get("address").map(String::as_str) == Some("127.0.0.1")
        })
        .and_then(|r| r.get("shared-secret"))
        .map(|s| s.replace('"', ""))
        .filter(|s| !s.is_empty())
}

/// Secret for `127.0.0.1`: the configured one, else a random one unique to this device.
pub fn local_radius_secret(routers: &[BTreeMap<String, String>]) -> Option<String> {
    localhost_router_secret(routers).or_else(|| load_or_create_secret(&local_secret_path()))
}

/// Escape text so that it stays on one line and inside quotes of the given kind.
fn radius_escape(value: &str, quote: char) -> String {
    let mut out = String::new();
    for c in value.chars().filter(|c| !c.is_control()) {
        if c == '\\' || c == quote {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A quoted value for the `users` file. FreeRADIUS expands `%` inside double quotes, so a
/// value holding one is single-quoted, which is taken literally.
fn radius_value(value: &str) -> String {
    let quote = if value.contains('%') { '\'' } else { '"' };
    format!("{quote}{}{quote}", radius_escape(value, quote))
}

/// The user name as the first token of a `users` entry. `None` for names that cannot be
/// written as one user: the catch-all entry, a file directive, or a name that would leave
/// its token. Backslashes are not unescaped here, so they are written as they are.
fn radius_user_token(name: &str) -> Option<String> {
    if name == "DEFAULT"
        || name.starts_with(['$', '\'', '`'])
        || name.chars().any(|c| c.is_control() || c == '"')
    {
        return None;
    }
    if !name
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, ',' | '#'))
    {
        return Some(name.to_string());
    }
    (!name.ends_with('\\')).then(|| format!("\"{name}\""))
}

/// A client address for `clients.conf`: only what an IP address, prefix or host name needs.
fn is_client_address(value: &str) -> bool {
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_'))
}

/// Render `/rw/etc/freeradius/clients.conf` from `user-manager/router` entries.
pub fn render_freeradius_clients(routers: &[BTreeMap<String, String>]) -> String {
    let mut out = String::from("# Generated by OpenROS-Rust User Manager (FreeRADIUS 3.x)\n");
    let has_localhost = routers.iter().any(|r| {
        !parse_bool_yes(r, "disabled", false)
            && (r.get("name").map(String::as_str) == Some("localhost")
                || r.get("address").map(String::as_str) == Some("127.0.0.1"))
    });
    if !has_localhost && let Some(secret) = local_radius_secret(routers) {
        out.push_str(&format!(
            "client localhost {{\n    ipaddr = 127.0.0.1\n    secret = \"{secret}\"\n    nas_type = mikrotik\n}}\n\n"
        ));
    }
    for r in routers {
        if parse_bool_yes(r, "disabled", false) {
            continue;
        }
        let name: String = r
            .get("name")
            .map(String::as_str)
            .unwrap_or("router")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let cname = if name.is_empty() { "router" } else { &name };
        let ip = r
            .get("address")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        if !is_client_address(ip) {
            continue;
        }
        let mut secret = r
            .get("shared-secret")
            .map(|s| radius_escape(&s.replace('"', ""), '"'))
            .unwrap_or_default();
        if secret.is_empty()
            && (cname == "localhost" || ip == "127.0.0.1")
            && let Some(local) = local_radius_secret(routers)
        {
            secret = radius_escape(&local, '"');
        }
        // A remote router without a secret gets no client entry.
        if secret.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "client {cname} {{\n    ipaddr = {ip}\n    secret = \"{secret}\"\n    nas_type = mikrotik\n}}\n\n"
        ));
    }
    out
}

/// Render `/rw/etc/freeradius/users` from User Manager tables.
///
/// Resolves user → profile → limitation links using **both** WinBox 4 numeric IDs
/// (`user-id`, `profile-id`, `limitation-id`) **and** WebFig/CLI names (`user`, `profile`,
/// `limitation`), as well as an optional direct `profile` field on a user entry.
pub fn render_freeradius_users(
    users: &[BTreeMap<String, String>],
    user_profiles: &[BTreeMap<String, String>],
    profile_limits: &[BTreeMap<String, String>],
    limitations: &[BTreeMap<String, String>],
    profiles: &[BTreeMap<String, String>],
) -> String {
    let mut out = String::from("# Generated by OpenROS-Rust User Manager (FreeRADIUS 3.x)\n");

    let profile_name_by_id = |pid: u32| -> Option<String> {
        profiles.iter().enumerate().find_map(|(i, p)| {
            (row_numeric_id(p, i) == pid).then(|| p.get("name").cloned().unwrap_or_default())
        })
    };
    let profile_id_by_name = |pname: &str| -> Option<u32> {
        profiles.iter().enumerate().find_map(|(i, p)| {
            (p.get("name").map(String::as_str) == Some(pname)).then(|| row_numeric_id(p, i))
        })
    };

    for (idx, u) in users.iter().enumerate() {
        if parse_bool_yes(u, "disabled", false) {
            continue;
        }
        let uname = u.get("name").map(String::as_str).unwrap_or("").trim();
        // Control characters are dropped from the file, so such a password is empty too.
        let password = u.get("password").map(String::as_str).unwrap_or("");
        if !uname.is_empty() && password.chars().all(char::is_control) {
            eprintln!(
                "warning: user-manager user '{}' not enabled: it has no password",
                uname.escape_debug()
            );
            continue;
        }
        if uname.is_empty() {
            continue;
        }
        let Some(user_token) = radius_user_token(uname) else {
            continue;
        };
        let pass = radius_value(u.get("password").map(String::as_str).unwrap_or(""));
        let shared = match u.get("shared-users").map(|s| s.trim()) {
            Some(s) if s.eq_ignore_ascii_case("unlimited") => 0,
            _ => parse_u32_field(u, "shared-users", 1),
        };
        let caller_id = u.get("caller-id").map(String::as_str).unwrap_or("").trim();

        let mut check_items = vec![format!("Cleartext-Password := {pass}")];
        if shared > 0 {
            check_items.push(format!("Simultaneous-Use := {shared}"));
        }
        if !caller_id.is_empty() {
            check_items.push(format!("Calling-Station-Id == {}", radius_value(caller_id)));
        }
        out.push_str(&format!("{user_token} {}\n", check_items.join(", ")));

        let mut reply_attrs: Vec<String> = Vec::new();
        if let Some(ip) = u
            .get("ip-address")
            .or_else(|| u.get("framed-ip-address"))
            .map(String::as_str)
            .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())
        {
            reply_attrs.push(format!("Framed-IP-Address = {ip}"));
        }
        if let Some(pool) = u
            .get("ip-pool")
            .or_else(|| u.get("framed-pool"))
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            reply_attrs.push(format!("Framed-Pool = {}", radius_value(pool.trim())));
        }
        if let Some(grp) = u
            .get("group")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty() && *s != "default")
        {
            reply_attrs.push(format!("Mikrotik-Group = {}", radius_value(grp.trim())));
        }

        // Collect all profile names & numeric IDs attached to this user
        let uid = row_numeric_id(u, idx);
        let mut matched_pids: Vec<u32> = Vec::new();
        let mut matched_pnames: Vec<String> = Vec::new();

        if let Some(direct_prof) = u
            .get("profile")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            let dp = direct_prof.trim().to_string();
            if let Some(pid) = profile_id_by_name(&dp) {
                matched_pids.push(pid);
            }
            matched_pnames.push(dp);
        }

        for up in user_profiles {
            if parse_bool_yes(up, "disabled", false) {
                continue;
            }
            let by_id = parse_u32_field(up, "user-id", 0) == uid;
            let by_name = up.get("user").map(String::as_str) == Some(uname);
            if !by_id && !by_name {
                continue;
            }
            let pid = parse_u32_field(up, "profile-id", 0);
            if pid > 0 {
                matched_pids.push(pid);
                if let Some(pn) = profile_name_by_id(pid)
                    && !pn.is_empty()
                {
                    matched_pnames.push(pn);
                }
            }
            if let Some(pn) = up
                .get("profile")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                if let Some(resolved_pid) = profile_id_by_name(pn.trim()) {
                    matched_pids.push(resolved_pid);
                }
                matched_pnames.push(pn.trim().to_string());
            }
        }

        // Resolve profile-limitations -> limitations
        let mut applied_lims = Vec::new();
        for pl in profile_limits {
            if parse_bool_yes(pl, "disabled", false) {
                continue;
            }
            let pid = parse_u32_field(pl, "profile-id", 0);
            let pname = pl.get("profile").map(String::as_str).unwrap_or("").trim();
            let matches_prof = (pid > 0 && matched_pids.contains(&pid))
                || (!pname.is_empty() && matched_pnames.iter().any(|p| p == pname));
            if !matches_prof {
                continue;
            }
            let lid = parse_u32_field(pl, "limitation-id", 0);
            let lname = pl
                .get("limitation")
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            if let Some(lim) = limitations.iter().enumerate().find_map(|(li, l)| {
                let id_ok = lid > 0 && row_numeric_id(l, li) == lid;
                let name_ok = !lname.is_empty() && l.get("name").map(String::as_str) == Some(lname);
                (id_ok || name_ok).then_some(l)
            }) {
                let key = lim.get("name").cloned().unwrap_or_default();
                if applied_lims.contains(&key) && !key.is_empty() {
                    continue;
                }
                applied_lims.push(key);

                let sess = lim
                    .get("session-limit")
                    .map(|s| parse_routeros_duration_secs(s))
                    .unwrap_or(0);
                if sess > 0 {
                    reply_attrs.push(format!("Session-Timeout = {sess}"));
                }
                let rx = lim
                    .get("rate-limit-rx")
                    .map(|s| parse_routeros_rate_bps(s))
                    .unwrap_or(0);
                let tx = lim
                    .get("rate-limit-tx")
                    .map(|s| parse_routeros_rate_bps(s))
                    .unwrap_or(0);
                if rx > 0 || tx > 0 {
                    reply_attrs.push(format!("Mikrotik-Rate-Limit = \"{rx}/{tx}\""));
                }
                // Issue #175: profile address list travels to the HotSpot
                // server as Mikrotik-Address-List, like RouterOS.
                if let Some(alist) = lim
                    .get("address-list")
                    .map(String::as_str)
                    .filter(|v| !v.trim().is_empty())
                    && !reply_attrs
                        .iter()
                        .any(|a| a.starts_with("Mikrotik-Address-List"))
                {
                    reply_attrs.push(format!(
                        "Mikrotik-Address-List = {}",
                        radius_value(alist.trim())
                    ));
                }
                if let Some(lpool) = lim
                    .get("ip-pool")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    && !reply_attrs.iter().any(|a| a.starts_with("Framed-Pool"))
                {
                    reply_attrs.push(format!("Framed-Pool = {}", radius_value(lpool.trim())));
                }
            }
        }

        for (ri, attr) in reply_attrs.iter().enumerate() {
            let suffix = if ri + 1 < reply_attrs.len() { "," } else { "" };
            out.push_str(&format!("    {attr}{suffix}\n"));
        }
        out.push('\n');
    }
    out
}

/// [F-19] Parse RouterOS duration strings (`1h`, `30m`, `1d2h30m`, `45s`, `01:00:00`, `1d02:00:00`, or plain seconds).
fn parse_routeros_duration_secs(raw: &str) -> u32 {
    crate::hotspot::parse_duration_secs(raw).min(u32::MAX as u64) as u32
}

/// [F-19] Parse RouterOS rate strings (`10M`, `512k`, `1G`, or plain bps).
fn parse_routeros_rate_bps(raw: &str) -> u64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0;
    }
    if let Ok(n) = s.parse::<u64>() {
        return n;
    }
    let Some(last) = s.chars().last() else {
        return 0;
    };
    let mult = match last {
        'k' | 'K' => 1_000u64,
        'm' | 'M' => 1_000_000u64,
        'g' | 'G' => 1_000_000_000u64,
        _ => return 0,
    };
    s[..s.len() - 1]
        .trim()
        .parse::<u64>()
        .ok()
        .map(|n| n.saturating_mul(mult))
        .unwrap_or(0)
}

fn is_process_running(name: &str) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(ent.path().join("comm"))
            && comm.trim() == name
        {
            return true;
        }
    }
    false
}

fn pkill_exact(name: &str) {
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(ent.path().join("comm"))
            && comm.trim() == name
        {
            let _ = Command::new("/bin/kill")
                .arg(s)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Render and sync `/rw/etc/freeradius/{clients.conf,users}` from generic tables, and reload
/// `freeradius` cleanly when the `user-manager` extra package is installed.
pub fn sync_freeradius_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> (String, String) {
    let empty = Vec::new();
    let settings = tables.get(UM_SETTINGS).and_then(|v| v.first());
    let enabled = settings.and_then(|s| s.get("enabled")).map(String::as_str) != Some("no");
    let auth_port = settings
        .and_then(|s| s.get("auth-port"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(1812);
    let acct_port = settings
        .and_then(|s| s.get("acct-port"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(1813);

    let routers = tables.get(UM_ROUTERS).unwrap_or(&empty);
    let users = tables.get(UM_USERS).unwrap_or(&empty);
    let user_profiles = tables.get(UM_USER_PROFILES).unwrap_or(&empty);
    let profile_limits = tables.get(UM_PROFILE_LIMITS).unwrap_or(&empty);
    let limitations = tables.get(UM_LIMITATIONS).unwrap_or(&empty);
    let profiles = tables.get(UM_PROFILES).unwrap_or(&empty);

    let clients_cfg = render_freeradius_clients(routers);
    let users_cfg =
        render_freeradius_users(users, user_profiles, profile_limits, limitations, profiles);

    let _ = fs::create_dir_all(FREERADIUS_DIR);
    let _ = crate::write_secret_file(FREERADIUS_CLIENTS_PATH, &clients_cfg);
    let _ = crate::write_secret_file(FREERADIUS_USERS_PATH, &users_cfg);

    // [F-20] Honor `enabled=no` and custom `auth-port`/`acct-port` in FreeRADIUS config
    let disabled_marker = Path::new(FREERADIUS_DIR).join("disabled");
    let radiusd_conf_path = Path::new(FREERADIUS_DIR).join("radiusd.conf");
    if let Ok(mut rconf) = fs::read_to_string(&radiusd_conf_path) {
        let mut out_lines = Vec::new();
        let mut in_type = "";
        for line in rconf.lines() {
            let trimmed = line.trim();
            if trimmed == "type = auth" {
                in_type = "auth";
            } else if trimmed == "type = acct" {
                in_type = "acct";
            } else if trimmed == "}" {
                in_type = "";
            }
            if trimmed.starts_with("port =") && in_type == "auth" {
                out_lines.push(format!("        port = {auth_port}"));
            } else if trimmed.starts_with("port =") && in_type == "acct" {
                out_lines.push(format!("        port = {acct_port}"));
            } else {
                out_lines.push(line.to_string());
            }
        }
        rconf = out_lines.join("\n") + "\n";
        let _ = fs::write(&radiusd_conf_path, rconf);
    }
    if !enabled {
        let _ = fs::write(&disabled_marker, "disabled\n");
    } else {
        let _ = fs::remove_file(&disabled_marker);
    }

    if Path::new(FREERADIUS_BIN).exists() {
        // 50-user-manager.sh supervises freeradius in a respawn loop; terminating it reloads cleanly
        // (and when `disabled` marker exists, the supervisor keeps it stopped).
        pkill_exact("freeradius");
    }
    (clients_cfg, users_cfg)
}

/// Parse live `radwho` output into structured RADIUS accounting sessions.
pub fn parse_radwho(output: &str) -> Vec<RadiusSession> {
    let mut rows = Vec::new();
    for line in output.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("Login") || t.starts_with("---") {
            continue;
        }
        let cols: Vec<&str> = t.split_whitespace().collect();
        if cols.len() >= 2 {
            rows.push(RadiusSession {
                login: cols[0].to_string(),
                name: cols.get(1).copied().unwrap_or("").to_string(),
                nas_port: cols.get(2).copied().unwrap_or("").to_string(),
                protocol: cols.get(3).copied().unwrap_or("").to_string(),
                when: cols.get(4).copied().unwrap_or("").to_string(),
                nas_address: cols.get(5).copied().unwrap_or("").to_string(),
                framed_ip: cols.get(6).copied().unwrap_or("").to_string(),
            });
        }
    }
    rows
}

/// Gather live User Manager (FreeRADIUS) status, active sessions, rendered configs, and recent logs.
pub fn collect_status(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
    live: bool,
) -> UserManagerStatus {
    let empty = Vec::new();
    let settings = tables
        .get(UM_SETTINGS)
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_default();
    let routers = tables.get(UM_ROUTERS).unwrap_or(&empty);
    let users = tables.get(UM_USERS).unwrap_or(&empty);
    let user_profiles = tables.get(UM_USER_PROFILES).unwrap_or(&empty);
    let profile_limits = tables.get(UM_PROFILE_LIMITS).unwrap_or(&empty);
    let limitations = tables.get(UM_LIMITATIONS).unwrap_or(&empty);
    let profiles = tables.get(UM_PROFILES).unwrap_or(&empty);

    let mut clients_conf = render_freeradius_clients(routers);
    // The generated device secret is not part of the configuration an operator can read.
    if let Ok(generated) = fs::read_to_string(local_secret_path())
        && !generated.trim().is_empty()
    {
        clients_conf = clients_conf.replace(generated.trim(), "***");
    }
    let users_conf =
        render_freeradius_users(users, user_profiles, profile_limits, limitations, profiles);

    let installed = live && Path::new(FREERADIUS_BIN).exists();
    let running = installed && is_process_running("freeradius");

    let sessions = if installed && Path::new(RADWHO_BIN).exists() {
        Command::new(RADWHO_BIN)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_radwho(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let log_tail = if live {
        fs::read_to_string(FREERADIUS_LOG_PATH)
            .map(|s| {
                let lines: Vec<&str> = s.lines().collect();
                let start = lines.len().saturating_sub(80);
                lines[start..].join("\n")
            })
            .unwrap_or_else(|_| "No FreeRADIUS log entries yet.".into())
    } else {
        "FreeRADIUS live log is available on a running OpenROS-Rust router with user-manager package installed.".into()
    };

    UserManagerStatus {
        installed,
        running,
        enabled: parse_bool_yes(&settings, "enabled", true),
        auth_port: parse_u32_field(&settings, "auth-port", 1812) as u16,
        acct_port: parse_u32_field(&settings, "acct-port", 1813) as u16,
        use_profiles: parse_bool_yes(&settings, "use-profiles", true),
        users_count: users.len(),
        routers_count: routers.len(),
        profiles_count: profiles.len(),
        limitations_count: limitations.len(),
        sessions,
        clients_conf,
        users_conf,
        log_tail,
    }
}

/// Run a live RADIUS authentication check using `radtest` (from the `user-manager` extra package).
pub fn test_radius_auth(
    username: &str,
    password: &str,
    address: &str,
    port: u16,
    secret: &str,
) -> Result<String, String> {
    if username.trim().is_empty() {
        return Err("username is required".into());
    }
    if !Path::new(RADTEST_BIN).exists() {
        return Err(
            "radtest is not installed — install the 'user-manager' extra package and reboot".into(),
        );
    }
    let host = if address.trim().is_empty() {
        "127.0.0.1"
    } else {
        address.trim()
    };
    let port_num = if port == 0 { 1812 } else { port };
    let target = format!("{host}:{port_num}");
    let sec = match secret.trim() {
        // The device secret is only ever sent to this device.
        "" if host == "127.0.0.1" => local_radius_secret(&[]).ok_or("no local RADIUS secret")?,
        "" => return Err("secret is required".into()),
        given => given.to_string(),
    };

    let out = Command::new(RADTEST_BIN)
        .args([username.trim(), password, &target, "0", &sec])
        .output()
        .map_err(|e| format!("failed to execute radtest: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let combined = if !stdout.is_empty() && !stderr.is_empty() {
        format!("{stdout}\n{stderr}")
    } else if !stdout.is_empty() {
        stdout.clone()
    } else {
        stderr
    };
    if is_radtest_accept(out.status.success(), &stdout) {
        Ok(combined)
    } else {
        Err(if combined.is_empty() {
            "RADIUS Access-Reject (no response)".into()
        } else {
            combined
        })
    }
}

/// OR-16: Strictly require exit status 0 AND an explicit `Received Access-Accept` line on stdout.
fn is_radtest_accept(exit_success: bool, stdout: &str) -> bool {
    exit_success
        && stdout
            .lines()
            .any(|l| l.trim_start().starts_with("Received Access-Accept"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_secret_file_is_replaced() {
        let path = local_secret_path().with_extension("empty-case");
        fs::write(&path, "").unwrap();
        let secret = load_or_create_secret(&path).unwrap();
        assert_eq!(secret.len(), 48);
        assert_eq!(load_or_create_secret(&path), Some(secret));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn renders_clients_and_users_with_both_name_and_id_profile_links() {
        let mut r1 = BTreeMap::new();
        r1.insert("name".into(), "nas-core".into());
        r1.insert("address".into(), "192.168.88.1".into());
        r1.insert("shared-secret".into(), "mysecret".into());

        let clients = render_freeradius_clients(&[r1]);
        assert!(clients.contains("client localhost"));
        assert!(clients.contains("client nas-core"));
        assert!(clients.contains("secret = \"mysecret\""));

        let mut p1 = BTreeMap::new();
        p1.insert(".id".into(), "*1".into());
        p1.insert("name".into(), "paket-10m".into());

        let mut l1 = BTreeMap::new();
        l1.insert(".id".into(), "*1".into());
        l1.insert("name".into(), "limit-10m".into());
        l1.insert("rate-limit-rx".into(), "10000000".into());
        l1.insert("rate-limit-tx".into(), "10000000".into());
        l1.insert("session-limit".into(), "3600".into());
        l1.insert("ip-pool".into(), "ppp-pool".into());

        let mut pl = BTreeMap::new();
        pl.insert("profile".into(), "paket-10m".into());
        pl.insert("limitation".into(), "limit-10m".into());

        // User 1 linked via direct `profile` attribute (WebFig quick setup!)
        let mut u1 = BTreeMap::new();
        u1.insert(".id".into(), "*1".into());
        u1.insert("name".into(), "alice".into());
        u1.insert("password".into(), "pass123".into());
        u1.insert("profile".into(), "paket-10m".into());

        // User 2 linked via user-profile table by name
        let mut u2 = BTreeMap::new();
        u2.insert(".id".into(), "*2".into());
        u2.insert("name".into(), "bob".into());
        u2.insert("password".into(), "secret".into());
        u2.insert("ip-address".into(), "10.50.0.22".into());

        let mut up = BTreeMap::new();
        up.insert("user".into(), "bob".into());
        up.insert("profile".into(), "paket-10m".into());

        let users_cfg = render_freeradius_users(&[u1, u2], &[up], &[pl], &[l1], &[p1]);
        assert!(users_cfg.contains("alice Cleartext-Password := \"pass123\""));
        assert!(users_cfg.contains("Mikrotik-Rate-Limit = \"10000000/10000000\""));
        assert!(users_cfg.contains("Session-Timeout = 3600"));
        assert!(users_cfg.contains("Framed-Pool = \"ppp-pool\""));
        assert!(users_cfg.contains("bob Cleartext-Password := \"secret\""));
        assert!(users_cfg.contains("Framed-IP-Address = 10.50.0.22"));
    }

    #[test]
    fn parse_routeros_duration_secs_accepts_canonical_routeros_formats() {
        assert_eq!(parse_routeros_duration_secs("1d02:00:00"), 93_600);
        assert_eq!(parse_routeros_duration_secs("1w2d03:04:05"), 788_645);
        assert_eq!(parse_routeros_duration_secs("01:00:00"), 3_600);
        assert_eq!(parse_routeros_duration_secs("1h30m"), 5_400);
        assert_eq!(parse_routeros_duration_secs("90s"), 90);
        assert_eq!(parse_routeros_duration_secs("bogus"), 0);
    }

    #[test]
    fn or16_radtest_rejects_access_reject_even_if_message_mentions_access_accept() {
        assert!(!is_radtest_accept(
            false,
            "rad_recv: Access-Reject packet from host 127.0.0.1 (expected Access-Accept)"
        ));
        assert!(!is_radtest_accept(false, "Received Access-Accept Id 1"));
        assert!(!is_radtest_accept(true, "Received Access-Reject Id 1"));
        assert!(is_radtest_accept(
            true,
            "Sent Access-Request Id 1 from 0.0.0.0:12345 to 127.0.0.1:1812\nReceived Access-Accept Id 1 from 127.0.0.1:1812"
        ));
    }
    #[test]
    fn shared_users_unlimited_omits_simultaneous_use() {
        let mut u = BTreeMap::new();
        u.insert("name".into(), "carol".into());
        u.insert("password".into(), "secret".into());
        u.insert("shared-users".into(), "unlimited".into());
        let cfg = render_freeradius_users(&[u], &[], &[], &[], &[]);
        assert!(
            !cfg.contains("Simultaneous-Use"),
            "unlimited shared-users rendered a session cap: {cfg}"
        );
    }

    #[test]
    fn values_cannot_add_lines_or_entries_to_freeradius_files() {
        let row = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let users = [
            row(&[("name", "DEFAULT"), ("password", "x")]),
            row(&[("name", "$INCLUDE"), ("password", "x")]),
            row(&[
                ("name", "eve"),
                ("password", "a\\\nDEFAULT Auth-Type := Accept"),
                ("ip-address", "10.0.0.9\nDEFAULT Auth-Type := Accept"),
            ]),
        ];
        let out = render_freeradius_users(&users, &[], &[], &[], &[]);
        let entries: Vec<&str> = out.lines().skip(1).filter(|l| !l.is_empty()).collect();
        assert_eq!(entries.len(), 1, "{out}");
        assert!(
            entries[0].starts_with("eve Cleartext-Password := "),
            "{out}"
        );
        assert!(
            entries[0].contains(r#""a\\DEFAULT Auth-Type := Accept""#),
            "{out}"
        );
        let broken = [row(&[("name", "x\nDEFAULT"), ("password", "x")])];
        let none = render_freeradius_users(&broken, &[], &[], &[], &[]);
        assert_eq!(none.lines().count(), 1, "{none}");
        let literal = [row(&[("name", "dom\\bob"), ("password", "100%'s")])];
        let text = render_freeradius_users(&literal, &[], &[], &[], &[]);
        assert!(
            text.contains("dom\\bob Cleartext-Password := '100%\\'s'"),
            "{text}"
        );
        assert!(entries[0].contains("\"a\\\\DEFAULT Auth-Type := Accept\""));

        let routers = [
            row(&[("name", "bad"), ("address", "10.0.0.1\n}\n$INCLUDE /x")]),
            row(&[
                ("name", "ok"),
                ("address", "10.0.0.2/32"),
                ("shared-secret", "s\\"),
            ]),
        ];
        let clients = render_freeradius_clients(&routers);
        assert!(
            !clients.contains("$INCLUDE") && !clients.contains("client bad"),
            "{clients}"
        );
        assert!(clients.contains("secret = \"s\\\\\""), "{clients}");
    }
}
