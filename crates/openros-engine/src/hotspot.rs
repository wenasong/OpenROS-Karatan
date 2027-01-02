//! **IP → Hotspot** Captive Portal engine for OpenROS-Rust.
//!
//! Shared by **WinBox 4** (`[63, *]` & `[96, 4]`), **WebFig**, **CLI**, and the embedded
//! Captive Portal HTTP server (`/hotspot/login`, `/hotspot/status`, `/hotspot/logout`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const HS_SERVERS: &str = "ip/hotspot";
pub const HS_PROFILES: &str = "ip/hotspot/profile";
pub const HS_USERS: &str = "ip/hotspot/user";
pub const HS_USER_PROFILES: &str = "ip/hotspot/user/profile";
pub const HS_ACTIVE: &str = "ip/hotspot/active";
pub const HS_HOSTS: &str = "ip/hotspot/host";
pub const HS_IP_BINDINGS: &str = "ip/hotspot/ip-binding";
pub const HS_SERVICE_PORTS: &str = "ip/hotspot/service-port";
pub const HS_WALLED_GARDEN: &str = "ip/hotspot/walled-garden";
pub const HS_WALLED_GARDEN_IP: &str = "ip/hotspot/walled-garden/ip";
pub const HS_COOKIES: &str = "ip/hotspot/cookie";

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// [F-22] Parse RouterOS duration strings (`5s`, `10m`, `1h`, `1d2h30m`, `00:05:00`, `1d02:00:00`, or plain seconds).
pub fn parse_duration_secs(raw: &str) -> u64 {
    let s = raw.trim();
    if s.is_empty() || s == "none" || s == "0" {
        return 0;
    }
    if let Ok(n) = s.parse::<u64>() {
        return n;
    }
    if s.contains(':') {
        // Canonical RouterOS form prefixes whole weeks/days to the clock
        // part, e.g. `1w2d03:04:05`; the digits before the first ':' are
        // the hours (or minutes in the short `MM:SS` form).
        let mut parts = s.split(':');
        let Some(first) = parts.next() else {
            return 0;
        };
        let mut prefix = 0u64;
        let mut cur = 0u64;
        let mut had_digit = false;
        for ch in first.chars() {
            if let Some(d) = ch.to_digit(10) {
                cur = cur.saturating_mul(10).saturating_add(d as u64);
                had_digit = true;
            } else if had_digit {
                let mult = match ch {
                    'w' | 'W' => 7 * 86_400,
                    'd' | 'D' => 86_400,
                    _ => return 0,
                };
                prefix = prefix.saturating_add(cur.saturating_mul(mult));
                cur = 0;
                had_digit = false;
            } else {
                return 0;
            }
        }
        if !had_digit {
            return 0;
        }
        let rest: Option<Vec<u64>> = parts.map(|p| p.parse::<u64>().ok()).collect();
        let Some(rest) = rest else {
            return 0;
        };
        let clock = match rest.len() {
            2 => cur
                .saturating_mul(3600)
                .saturating_add(rest[0].saturating_mul(60))
                .saturating_add(rest[1]),
            1 => cur.saturating_mul(60).saturating_add(rest[0]),
            _ => return 0,
        };
        return prefix.saturating_add(clock);
    }
    let mut total = 0u64;
    let mut cur = 0u64;
    let mut had_digit = false;
    for ch in s.chars() {
        if let Some(d) = ch.to_digit(10) {
            cur = cur.saturating_mul(10).saturating_add(d as u64);
            had_digit = true;
        } else if had_digit {
            let mult = match ch {
                'w' | 'W' => 7 * 86_400,
                'd' | 'D' => 86_400,
                'h' | 'H' => 3_600,
                'm' | 'M' => 60,
                's' | 'S' => 1,
                _ => 0,
            };
            total = total.saturating_add(cur.saturating_mul(mult));
            cur = 0;
            had_digit = false;
        }
    }
    if had_digit {
        total = total.saturating_add(cur);
    }
    total
}

/// [F-22] Expire active Hotspot sessions exceeding `session-timeout` or `limit-uptime`,
/// record accumulated user uptime, and sync nftables/tc when sessions expire.
pub fn expire_sessions<B: openros_sys::SystemBackend>(engine: &mut crate::Engine<B>) -> bool {
    let now = now_epoch();
    let snap = engine.backend().snapshot();
    let empty = Vec::new();
    let active = snap.generic_tables.get(HS_ACTIVE).unwrap_or(&empty);
    if active.is_empty() {
        return false;
    }
    let users = snap.generic_tables.get(HS_USERS).unwrap_or(&empty);
    let user_profiles = snap.generic_tables.get(HS_USER_PROFILES).unwrap_or(&empty);

    let mut expired: Vec<(String, String, u64)> = Vec::new();
    for a in active {
        let Some(aid) = a.get(".id").cloned() else {
            continue;
        };
        let login_time = a
            .get("started-epoch")
            .or_else(|| a.get("login-time"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(now);
        let elapsed = now.saturating_sub(login_time);
        let uname = a.get("user").map(String::as_str).unwrap_or("");
        let user_row = users
            .iter()
            .find(|u| u.get("name").map(String::as_str) == Some(uname));
        let limit_uptime = user_row
            .and_then(|u| u.get("limit-uptime"))
            .map(|s| parse_duration_secs(s))
            .unwrap_or(0);
        let used_uptime = user_row
            .and_then(|u| u.get("uptime"))
            .map(|s| parse_duration_secs(s))
            .unwrap_or(0);
        let prof_name = user_row
            .and_then(|u| u.get("profile"))
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let session_timeout = user_profiles
            .iter()
            .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
            .and_then(|p| p.get("session-timeout"))
            .map(|s| parse_duration_secs(s))
            .unwrap_or(0);

        let hit_session = session_timeout > 0 && elapsed >= session_timeout;
        let hit_limit = limit_uptime > 0 && used_uptime.saturating_add(elapsed) >= limit_uptime;
        if hit_session || hit_limit {
            expired.push((aid, uname.to_string(), elapsed));
        }
    }

    if expired.is_empty() {
        return false;
    }

    for (aid, uname, elapsed) in expired {
        let _ = engine.backend_mut().remove_generic(HS_ACTIVE, &aid);
        if !uname.is_empty() {
            let cur_users = engine.backend().list_generic(HS_USERS);
            if let Some(mut u) = cur_users
                .into_iter()
                .find(|r| r.get("name").map(String::as_str) == Some(uname.as_str()))
                && let Some(uid) = u.remove(".id")
            {
                let prev = u.get("uptime").map(|s| parse_duration_secs(s)).unwrap_or(0);
                let new_total = prev.saturating_add(elapsed);
                u.insert("uptime".into(), format!("{new_total}s"));
                let _ = engine.backend_mut().set_generic(HS_USERS, &uid, u);
            }
        }
    }
    true
}

/// Look up the MAC address for an IPv4 client from `/proc/net/arp`.
pub fn lookup_arp_mac(ip: &str) -> String {
    let Ok(txt) = fs::read_to_string("/proc/net/arp") else {
        return String::new();
    };
    for line in txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == ip && cols[3] != "00:00:00:00:00:00" {
            return cols[3].to_ascii_uppercase();
        }
    }
    String::new()
}

/// Write/reset the customizable captive portal HTML template in `<files_dir>/hotspot/login.html`.
pub fn reset_hotspot_html(files_dir: &Path) -> Result<String, String> {
    let dir = files_dir.join("hotspot");
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create hotspot html dir: {e}"))?;
    let p = dir.join("login.html");
    let tpl = render_login_html("OpenROS Hotspot", "", false, "");
    fs::write(&p, tpl).map_err(|e| format!("failed to write login.html: {e}"))?;
    Ok(p.display().to_string())
}

/// Return live detected hosts on configured Hotspot interfaces (from `/proc/net/arp` + active sessions + bindings).
pub fn list_live_hosts(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> Vec<BTreeMap<String, String>> {
    let empty = Vec::new();
    let servers = tables.get(HS_SERVERS).unwrap_or(&empty);
    let active = tables.get(HS_ACTIVE).unwrap_or(&empty);
    let bindings = tables.get(HS_IP_BINDINGS).unwrap_or(&empty);

    let iface_to_srv: BTreeMap<String, String> = servers
        .iter()
        .filter(|s| s.get("disabled").map(String::as_str) != Some("yes"))
        .filter_map(|s| {
            let iface = s.get("interface")?.clone();
            let name = s.get("name").cloned().unwrap_or_else(|| "hotspot1".into());
            Some((iface, name))
        })
        .collect();

    let mut by_ip: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    if let Ok(txt) = fs::read_to_string("/proc/net/arp") {
        for line in txt.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 6 && cols[3] != "00:00:00:00:00:00" {
                let ip = cols[0];
                let mac = cols[3].to_ascii_uppercase();
                let dev = cols[5];
                if let Some(srv) = iface_to_srv.get(dev) {
                    let mut m = BTreeMap::new();
                    m.insert(".id".into(), format!("*H_{}", ip.replace('.', "_")));
                    m.insert("mac-address".into(), mac);
                    m.insert("address".into(), ip.to_string());
                    m.insert("to-address".into(), ip.to_string());
                    m.insert("server".into(), srv.clone());
                    m.insert("authorized".into(), "no".into());
                    m.insert("bypassed".into(), "no".into());
                    by_ip.insert(ip.to_string(), m);
                }
            }
        }
    }

    for a in active {
        if let Some(ip) = a.get("address").filter(|s| !s.is_empty()) {
            let entry = by_ip.entry(ip.clone()).or_insert_with(|| {
                let mut m = BTreeMap::new();
                m.insert(".id".into(), format!("*H_{}", ip.replace('.', "_")));
                m.insert("address".into(), ip.clone());
                m.insert("to-address".into(), ip.clone());
                m.insert(
                    "mac-address".into(),
                    a.get("mac-address").cloned().unwrap_or_default(),
                );
                m.insert(
                    "server".into(),
                    a.get("server")
                        .cloned()
                        .unwrap_or_else(|| "hotspot1".into()),
                );
                m.insert("bypassed".into(), "no".into());
                m
            });
            entry.insert("authorized".into(), "yes".into());
        }
    }

    for b in bindings {
        if b.get("disabled").map(String::as_str) == Some("yes") {
            continue;
        }
        if b.get("type").map(String::as_str) == Some("bypassed")
            && let Some(ip) = b.get("address").filter(|s| !s.is_empty())
        {
            let entry = by_ip.entry(ip.clone()).or_insert_with(|| {
                let mut m = BTreeMap::new();
                m.insert(".id".into(), format!("*H_{}", ip.replace('.', "_")));
                m.insert("address".into(), ip.clone());
                m.insert(
                    "to-address".into(),
                    b.get("to-address").cloned().unwrap_or_else(|| ip.clone()),
                );
                m.insert(
                    "mac-address".into(),
                    b.get("mac-address").cloned().unwrap_or_default(),
                );
                m.insert(
                    "server".into(),
                    b.get("server").cloned().unwrap_or_else(|| "all".into()),
                );
                m.insert("authorized".into(), "no".into());
                m
            });
            entry.insert("bypassed".into(), "yes".into());
        }
    }

    by_ip.into_values().collect()
}

/// Authenticate a captive-portal guest against local `ip/hotspot/user` (and optionally RADIUS
/// User Manager when `use-radius=yes` on the Server Profile).
pub fn authenticate_guest(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
    username: &str,
    password: &str,
    client_ip: &str,
    client_mac: &str,
    live: bool,
) -> Result<(String, String, bool), String> {
    let empty = Vec::new();
    let servers = tables.get(HS_SERVERS).unwrap_or(&empty);
    let profiles = tables.get(HS_PROFILES).unwrap_or(&empty);
    let users = tables.get(HS_USERS).unwrap_or(&empty);
    let user_profiles = tables.get(HS_USER_PROFILES).unwrap_or(&empty);
    let active = tables.get(HS_ACTIVE).unwrap_or(&empty);

    let srv = servers
        .iter()
        .find(|s| s.get("disabled").map(String::as_str) != Some("yes"));
    let server_name = srv
        .and_then(|s| s.get("name"))
        .cloned()
        .unwrap_or_else(|| "hotspot1".into());
    let prof_name = srv
        .and_then(|s| s.get("profile"))
        .map(String::as_str)
        .unwrap_or("default");
    let srv_prof = profiles
        .iter()
        .find(|p| p.get("name").map(String::as_str) == Some(prof_name));

    // Trial login support
    if username == "__trial__" {
        let trial_ok = srv_prof
            .and_then(|p| p.get("login-by"))
            .is_some_and(|v| v.to_ascii_lowercase().contains("trial"));
        if trial_ok {
            return Ok((server_name, "trial".into(), false));
        }
        return Err("Trial login is not enabled on this Hotspot profile".into());
    }

    if username.trim().is_empty() {
        return Err("Username is required".into());
    }

    // 1. Check local Hotspot users first
    if let Some(u) = users.iter().find(|u| {
        u.get("disabled").map(String::as_str) != Some("yes")
            && u.get("name").map(String::as_str) == Some(username.trim())
    }) {
        let expected_pw = u.get("password").map(String::as_str).unwrap_or("");
        if expected_pw != password {
            return Err("Invalid username or password".into());
        }
        // [F-22] Enforce cumulative `limit-uptime` on login
        let limit_uptime = u
            .get("limit-uptime")
            .map(|s| parse_duration_secs(s))
            .unwrap_or(0);
        let used_uptime = u.get("uptime").map(|s| parse_duration_secs(s)).unwrap_or(0);
        if limit_uptime > 0 && used_uptime >= limit_uptime {
            return Err("User uptime limit reached".into());
        }
        if let Some(req_ip) = u
            .get("address")
            .filter(|s| !s.is_empty() && *s != "0.0.0.0")
            && req_ip != client_ip
        {
            return Err("User is restricted to a different IP address".into());
        }
        if let Some(req_mac) = u
            .get("mac-address")
            .filter(|s| !s.is_empty() && *s != "00:00:00:00:00:00")
            && !client_mac.is_empty()
            && !req_mac.eq_ignore_ascii_case(client_mac)
        {
            return Err("User is restricted to a different MAC address".into());
        }

        // Enforce shared-users limit from user profile
        let up_name = u
            .get("profile")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let shared_limit: usize = user_profiles
            .iter()
            .find(|p| p.get("name").map(String::as_str) == Some(up_name))
            .and_then(|p| p.get("shared-users"))
            .map(|s| {
                let s = s.trim();
                if s.eq_ignore_ascii_case("unlimited") {
                    0
                } else {
                    s.parse::<usize>().unwrap_or(1)
                }
            })
            .unwrap_or(1);
        if shared_limit > 0 {
            let current_sessions = active
                .iter()
                .filter(|a| {
                    a.get("user").map(String::as_str) == Some(username.trim())
                        && a.get("address").map(String::as_str) != Some(client_ip)
                })
                .count();
            if current_sessions >= shared_limit {
                return Err(format!(
                    "No more sessions allowed for user '{}' (shared-users={shared_limit})",
                    username.trim()
                ));
            }
        }
        return Ok((server_name, "http-pap".into(), false));
    }

    // 2. Fallback to RADIUS (User Manager / FreeRADIUS) if `use-radius=yes` on Server Profile
    let use_radius = srv_prof
        .and_then(|p| p.get("use-radius"))
        .map(String::as_str)
        == Some("yes");
    if use_radius && live {
        let um_settings = tables
            .get(crate::user_manager::UM_SETTINGS)
            .and_then(|v| v.first());
        let port = um_settings
            .and_then(|s| s.get("auth-port"))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(1812);
        // [F-21] Only use a registered router's secret if it is explicitly for 127.0.0.1;
        // otherwise fall back to the built-in localhost FreeRADIUS client secret.
        let secret = crate::user_manager::local_radius_secret(
            tables
                .get(crate::user_manager::UM_ROUTERS)
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )
        .ok_or("RADIUS authentication rejected")?;
        crate::user_manager::test_radius_auth(username, password, "127.0.0.1", port, &secret)
            .map_err(|_| "RADIUS authentication rejected".to_string())?;
        return Ok((server_name, "http-pap".into(), true));
    }

    Err("Invalid username or password".into())
}

/// User profile row for a HotSpot user (`default` when unset), if present.
pub fn user_profile_row<'a>(
    tables: &'a BTreeMap<String, Vec<BTreeMap<String, String>>>,
    username: &str,
) -> Option<&'a BTreeMap<String, String>> {
    let prof_name = tables
        .get(HS_USERS)
        .and_then(|users| {
            users
                .iter()
                .find(|u| u.get("name").map(String::as_str) == Some(username.trim()))
        })
        .and_then(|u| u.get("profile"))
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("default");
    tables
        .get(HS_USER_PROFILES)?
        .iter()
        .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
}

/// Address list names named by a user profile `address-list` value.
pub fn profile_address_lists(profile: Option<&BTreeMap<String, String>>) -> Vec<String> {
    profile
        .and_then(|p| p.get("address-list"))
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a login should also store a mac-cookie for the device.
/// RouterOS default is `add-mac-cookie=yes`.
pub fn add_mac_cookie_enabled(profile: Option<&BTreeMap<String, String>>) -> bool {
    profile
        .and_then(|p| p.get("add-mac-cookie"))
        .is_none_or(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "no" | "false" | "0"))
}

/// Mac-cookie lifetime in seconds (RouterOS default 3d).
pub fn mac_cookie_timeout_secs(profile: Option<&BTreeMap<String, String>>) -> u64 {
    profile
        .and_then(|p| p.get("mac-cookie-timeout"))
        .map(|v| parse_duration_secs(v))
        .filter(|&n| n > 0)
        .unwrap_or(259_200)
}

/// User a device may sign in as via `login-by=mac-cookie`: an unexpired
/// `mac-cookie=yes` cookie row for this MAC whose user still exists and is
/// enabled. Removing the cookie row revokes the login.
pub fn mac_cookie_user(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
    client_mac: &str,
    now: u64,
) -> Option<String> {
    if client_mac.trim().is_empty() {
        return None;
    }
    let empty = Vec::new();
    let cookies = tables.get(HS_COOKIES).unwrap_or(&empty);
    let users = tables.get(HS_USERS).unwrap_or(&empty);
    cookies.iter().find_map(|r| {
        if r.get("mac-cookie").map(String::as_str) != Some("yes") {
            return None;
        }
        let mac = r.get("mac-address")?;
        if mac.is_empty() || !mac.eq_ignore_ascii_case(client_mac.trim()) {
            return None;
        }
        let expires = r
            .get("expires-epoch")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        if expires <= now {
            return None;
        }
        let user = r.get("user")?.trim();
        let enabled = users.iter().any(|u| {
            u.get("name").map(String::as_str) == Some(user)
                && u.get("disabled").map(String::as_str) != Some("yes")
        });
        enabled.then(|| user.to_string())
    })
}

fn html_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Render the sleek mobile-friendly Captive Portal Login Page.
pub fn render_login_html(title: &str, error_msg: &str, trial_enabled: bool, dst: &str) -> String {
    let err_box = if error_msg.is_empty() {
        String::new()
    } else {
        format!(
            "<div style=\"background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;padding:10px 12px;border-radius:8px;font-size:13px;margin-bottom:14px\">{}</div>",
            html_esc(error_msg)
        )
    };
    let trial_btn = if trial_enabled {
        format!(
            "<form method=\"POST\" action=\"/hotspot/login\" style=\"margin-top:10px\"><input type=\"hidden\" name=\"username\" value=\"__trial__\"><input type=\"hidden\" name=\"dst\" value=\"{}\"><button type=\"submit\" class=\"btn-alt\">Continue with Free Trial</button></form>",
            html_esc(dst)
        )
    } else {
        String::new()
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>{title} — Sign In</title>
<style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:linear-gradient(135deg,#15100e 0%,#261c17 100%);color:#f6ede6}}
.card{{width:100%;max-width:380px;background:#1f1917;border:1px solid #382d28;border-radius:16px;padding:28px;box-shadow:0 24px 60px rgba(0,0,0,.45)}}
h1{{margin:0 0 6px;font-size:22px;letter-spacing:-0.02em}}
p{{margin:0 0 20px;font-size:13.5px;color:#b6aaa1}}
label{{display:block;font-size:12px;font-weight:600;color:#b6aaa1;margin-bottom:5px}}
input[type=text],input[type=password]{{width:100%;box-sizing:border-box;padding:11px 12px;border-radius:8px;border:1px solid #463a34;background:#15100e;color:#f6ede6;font-size:14px;margin-bottom:14px}}
button{{width:100%;padding:11px;border-radius:8px;border:0;background:#f27a35;color:#15100e;font-weight:700;font-size:14px;cursor:pointer}}
button:hover{{background:#ff8c49}}
.btn-alt{{background:transparent;border:1px solid #463a34;color:#f6ede6}}
.btn-alt:hover{{background:#2a211e}}
.foot{{margin-top:18px;text-align:center;font-size:11.5px;color:#8d8178}}
</style>
</head>
<body>
<div class="card">
  <h1>{title}</h1>
  <p>Sign in to access the internet.</p>
  {err_box}
  <form method="POST" action="/hotspot/login">
    <input type="hidden" name="dst" value="{dst}"/>
    <label>Username</label>
    <input type="text" name="username" required autofocus placeholder="Enter username"/>
    <label>Password</label>
    <input type="password" name="password" placeholder="Enter password"/>
    <button type="submit">Connect</button>
  </form>
  {trial_btn}
  <div class="foot">Powered by OpenROS-Rust Hotspot</div>
</div>
</body>
</html>"#,
        title = html_esc(title),
        dst = html_esc(dst),
    )
}

/// Render the Captive Portal Connected Status Page with Logout button.
pub fn render_status_html(user: &str, ip: &str, mac: &str, uptime_secs: u64, dst: &str) -> String {
    let cont = if !dst.is_empty() && (dst.starts_with("http://") || dst.starts_with("https://")) {
        format!(
            "<a href=\"{}\" style=\"display:block;text-align:center;margin-bottom:10px;padding:10px;border-radius:8px;background:#f27a35;color:#15100e;font-weight:700;text-decoration:none\">Continue to Website</a>",
            html_esc(dst)
        )
    } else {
        String::new()
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Hotspot Status</title>
<style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:linear-gradient(135deg,#15100e 0%,#261c17 100%);color:#f6ede6}}
.card{{width:100%;max-width:380px;background:#1f1917;border:1px solid #382d28;border-radius:16px;padding:28px;box-shadow:0 24px 60px rgba(0,0,0,.45)}}
h1{{margin:0 0 14px;font-size:21px;color:#4ade80}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin-bottom:18px}}
td{{padding:7px 0;border-bottom:1px solid #302723}}
td:first-child{{color:#b6aaa1}}
td:last-child{{text-align:right;font-family:monospace}}
button{{width:100%;padding:11px;border-radius:8px;border:1px solid #7f1d1d;background:#450a0a;color:#fecaca;font-weight:700;font-size:14px;cursor:pointer}}
</style>
</head>
<body>
<div class="card">
  <h1>Connected</h1>
  <table>
    <tr><td>User</td><td>{user}</td></tr>
    <tr><td>IP Address</td><td>{ip}</td></tr>
    <tr><td>MAC Address</td><td>{mac}</td></tr>
    <tr><td>Uptime</td><td>{uptime}s</td></tr>
  </table>
  {cont}
  <form method="POST" action="/hotspot/logout">
    <button type="submit">Log Out</button>
  </form>
</div>
</body>
</html>"#,
        user = html_esc(user),
        ip = html_esc(ip),
        mac = html_esc(mac),
        uptime = uptime_secs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_secs_accepts_canonical_routeros_formats() {
        assert_eq!(parse_duration_secs("1d02:00:00"), 93_600);
        assert_eq!(parse_duration_secs("1w2d03:04:05"), 788_645);
        assert_eq!(parse_duration_secs("01:00:00"), 3_600);
        assert_eq!(parse_duration_secs("00:05:00"), 300);
        assert_eq!(parse_duration_secs("1h30m"), 5_400);
        assert_eq!(parse_duration_secs("90s"), 90);
        assert_eq!(parse_duration_secs("45"), 45);
        assert_eq!(parse_duration_secs("none"), 0);
        assert_eq!(parse_duration_secs("bogus"), 0);
        assert_eq!(parse_duration_secs("1x02:00:00"), 0);
    }
    #[test]
    fn mac_cookie_login_requires_unexpired_cookie_for_enabled_user() {
        // Issue #175: login-by=mac-cookie lets a known device sign in again
        // by MAC until mac-cookie-timeout expires; removing the cookie revokes it.
        let row = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let mut tables: BTreeMap<String, Vec<BTreeMap<String, String>>> = BTreeMap::new();
        tables.insert(
            HS_USERS.into(),
            vec![row(&[("name", "staff1"), ("profile", "staff")])],
        );
        tables.insert(
            HS_COOKIES.into(),
            vec![row(&[
                ("user", "staff1"),
                ("mac-address", "AA:BB:CC:DD:EE:FF"),
                ("mac-cookie", "yes"),
                ("expires-epoch", "2000"),
            ])],
        );
        assert_eq!(
            mac_cookie_user(&tables, "aa:bb:cc:dd:ee:ff", 1000).as_deref(),
            Some("staff1")
        );
        // Expired cookie no longer logs the device in.
        assert_eq!(mac_cookie_user(&tables, "AA:BB:CC:DD:EE:FF", 2000), None);
        // A plain HTTP cookie row is not a mac-cookie.
        tables.insert(
            HS_COOKIES.into(),
            vec![row(&[
                ("user", "staff1"),
                ("mac-address", "AA:BB:CC:DD:EE:FF"),
                ("token", "abc"),
                ("expires-epoch", "2000"),
            ])],
        );
        assert_eq!(mac_cookie_user(&tables, "AA:BB:CC:DD:EE:FF", 1000), None);
        // Disabled user is not let in by a leftover cookie.
        tables.insert(
            HS_COOKIES.into(),
            vec![row(&[
                ("user", "staff1"),
                ("mac-address", "AA:BB:CC:DD:EE:FF"),
                ("mac-cookie", "yes"),
                ("expires-epoch", "2000"),
            ])],
        );
        tables.insert(
            HS_USERS.into(),
            vec![row(&[
                ("name", "staff1"),
                ("profile", "staff"),
                ("disabled", "yes"),
            ])],
        );
        assert_eq!(mac_cookie_user(&tables, "AA:BB:CC:DD:EE:FF", 1000), None);
    }

    #[test]
    fn shared_users_unlimited_allows_more_than_one_session() {
        let row = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let mut tables: BTreeMap<String, Vec<BTreeMap<String, String>>> = BTreeMap::new();
        tables.insert(
            HS_USERS.into(),
            vec![row(&[
                ("name", "budi"),
                ("password", "rahasia"),
                ("profile", "default"),
            ])],
        );
        tables.insert(
            HS_USER_PROFILES.into(),
            vec![row(&[("name", "default"), ("shared-users", "unlimited")])],
        );
        tables.insert(
            HS_ACTIVE.into(),
            vec![
                row(&[("user", "budi"), ("address", "10.5.50.2")]),
                row(&[("user", "budi"), ("address", "10.5.50.3")]),
            ],
        );
        let result = authenticate_guest(&tables, "budi", "rahasia", "10.5.50.4", "", false);
        assert!(
            result.is_ok(),
            "unlimited shared-users rejected: {result:?}"
        );

        // A numeric limit still applies.
        tables.insert(
            HS_USER_PROFILES.into(),
            vec![row(&[("name", "default"), ("shared-users", "2")])],
        );
        assert!(authenticate_guest(&tables, "budi", "rahasia", "10.5.50.4", "", false).is_err());
    }
}
