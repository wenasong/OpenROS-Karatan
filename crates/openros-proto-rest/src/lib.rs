//! RouterOS-compatible HTTP/HTTPS REST API (`/rest/*`) and embedded RouterOS 7 WebFig UI.
//!
//! Security model mirrors OpenROS `openros-api`:
//! - HTTP Basic Auth verified against [`openros_auth::AuthStore`] (`Policy::RestApi` / `Policy::Web`,
//!   plus `Policy::Write` for `POST`/`PUT`/`PATCH`/`DELETE`).
//! - CSRF protection: browser requests carrying `Origin` or `Cookie` headers MUST include
//!   `X-OpenROS-Request: 1` for state-changing requests.
//! - Optional TLS 1.2/1.3 via `rustls` + `tokio-rustls`.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use openros_auth::{AuthStore, Policy};
use openros_engine::Engine;
use openros_engine::conn_limit::{ConnLimiter, PRE_AUTH_LIMIT, WRITE_STALL_LIMIT};
use openros_sys::SystemBackend;
use rustls::ServerConfig;
use serde_json::{Value as JsonValue, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

mod portals;

const MAX_HTTP_BYTES: usize = 256 * 1024;
const MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;

const WEBFIG_HTML: &str = include_str!("webfig.html");

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
}

impl HttpResponse {
    pub fn json(status: u16, reason: &'static str, value: &JsonValue) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json",
            body: serde_json::to_vec_pretty(value).unwrap_or_default(),
            extra_headers: Vec::new(),
        }
    }

    pub fn html(body: &str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: body.as_bytes().to_vec(),
            extra_headers: Vec::new(),
        }
    }

    pub fn redirect(location: &str) -> Self {
        let clean_loc: String = location
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
            .collect();
        let safe_href = html_esc_attr(&clean_loc);
        Self {
            status: 302,
            reason: "Found",
            content_type: "text/html; charset=utf-8",
            body: format!(
                "<html><body>Redirecting to <a href=\"{safe_href}\">Hotspot Login</a>...</body></html>"
            )
            .into_bytes(),
            extra_headers: vec![
                ("Location".into(), clean_loc),
                ("Cache-Control".into(), "no-store".into()),
            ],
        }
    }

    pub fn unauthorized() -> Self {
        let mut r = Self::json(
            401,
            "Unauthorized",
            &json!({"error": 401, "message": "Unauthorized"}),
        );
        r.extra_headers.push((
            "WWW-Authenticate".into(),
            "Basic realm=\"OpenROS-Rust\"".into(),
        ));
        r
    }

    /// 401 Unauthorized without `WWW-Authenticate: Basic` so browser XHR/fetch
    /// calls from WebFig / UserMan do not pop up a duplicate native HTTP Basic
    /// Auth dialog on top of the HTML login form.
    pub fn unauthorized_no_prompt() -> Self {
        Self::json(
            401,
            "Unauthorized",
            &json!({"error": 401, "message": "Unauthorized"}),
        )
    }

    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\nReferrer-Policy: same-origin\r\nConnection: close\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra_headers {
            let ck: String = k
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                .collect();
            let cv: String = v
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                .collect();
            head.push_str(&format!("{ck}: {cv}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn html_esc_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn percent_encode_query_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parse a raw HTTP/1.1 request buffer.
pub fn parse_http_request(raw: &[u8]) -> Option<HttpRequest> {
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head_str = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = raw[header_end + 4..].to_vec();
    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn decode_basic_auth(header: &str) -> Option<(String, String)> {
    let b64 = header.strip_prefix("Basic ")?.trim();
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

#[derive(Clone, Copy, Default)]
struct ProcNetDevCounters {
    rx_bytes: u64,
    rx_packets: u64,
    rx_errors: u64,
    rx_drops: u64,
    tx_bytes: u64,
    tx_packets: u64,
    tx_errors: u64,
    tx_drops: u64,
}

fn read_proc_net_dev() -> BTreeMap<String, ProcNetDevCounters> {
    match std::fs::read_to_string("/proc/net/dev") {
        Ok(txt) => parse_proc_net_dev(&txt),
        Err(_) => BTreeMap::new(),
    }
}

fn parse_proc_net_dev(txt: &str) -> BTreeMap<String, ProcNetDevCounters> {
    let mut map = BTreeMap::new();
    for line in txt.lines().skip(2) {
        let Some((name_part, rest)) = line.split_once(':') else {
            continue;
        };
        // Parse positionally: filtering out a non-numeric column would
        // shift every later column into the wrong counter.
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 12 {
            continue;
        }
        let parse = |idx: usize| cols[idx].parse::<u64>().ok();
        let counters = (|| {
            Some(ProcNetDevCounters {
                rx_bytes: parse(0)?,
                rx_packets: parse(1)?,
                rx_errors: parse(2)?,
                rx_drops: parse(3)?,
                tx_bytes: parse(8)?,
                tx_packets: parse(9)?,
                tx_errors: parse(10)?,
                tx_drops: parse(11)?,
            })
        })();
        if let Some(counters) = counters {
            map.insert(name_part.trim().to_string(), counters);
        }
    }
    map
}

fn parse_query_param(full_path: &str, key: &str) -> Option<String> {
    let query = full_path.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_json_map(body: &[u8]) -> Result<BTreeMap<String, String>, ()> {
    if body.is_empty() {
        return Ok(BTreeMap::new());
    }
    let val: JsonValue = serde_json::from_slice(body).map_err(|_| ())?;
    let obj = val.as_object().ok_or(())?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let s = match v {
            JsonValue::String(s) => s.clone(),
            JsonValue::Bool(b) => if *b { "yes" } else { "no" }.into(),
            JsonValue::Number(n) => n.to_string(),
            _ => continue,
        };
        map.insert(k.clone(), s);
    }
    Ok(map)
}

fn parse_form_urlencoded(body: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let s = String::from_utf8_lossy(body);
    for pair in s.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn handle_captive_portal_http<B: SystemBackend>(
    req: &HttpRequest,
    path_only: &str,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Option<HttpResponse> {
    let client_ip = req
        .headers
        .get("x-openros-peer-ip")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".into());

    let (title, trial_enabled, has_active_server, already_active, is_bypassed) = {
        let g = engine.lock().expect("engine mutex poisoned");
        let snap = g.backend().snapshot();
        let empty = Vec::new();
        let servers = snap
            .generic_tables
            .get(openros_engine::hotspot::HS_SERVERS)
            .unwrap_or(&empty);
        let profiles = snap
            .generic_tables
            .get(openros_engine::hotspot::HS_PROFILES)
            .unwrap_or(&empty);
        let active = snap
            .generic_tables
            .get(openros_engine::hotspot::HS_ACTIVE)
            .unwrap_or(&empty);
        let bindings = snap
            .generic_tables
            .get(openros_engine::hotspot::HS_IP_BINDINGS)
            .unwrap_or(&empty);
        let srv = servers
            .iter()
            .find(|s| s.get("disabled").map(String::as_str) != Some("yes"));
        let prof_name = srv
            .and_then(|s| s.get("profile"))
            .map(String::as_str)
            .unwrap_or("default");
        let prof = profiles
            .iter()
            .find(|p| p.get("name").map(String::as_str) == Some(prof_name));
        let dns_name = prof
            .and_then(|p| p.get("dns-name"))
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("{} Hotspot", g.identity()));
        let trial = prof
            .and_then(|p| p.get("login-by"))
            .is_some_and(|v| v.to_ascii_lowercase().contains("trial"));
        let act_row = active
            .iter()
            .find(|a| a.get("address").map(String::as_str) == Some(client_ip.as_str()))
            .cloned();
        let byp = bindings.iter().any(|b| {
            b.get("disabled").map(String::as_str) != Some("yes")
                && b.get("type").map(String::as_str) == Some("bypassed")
                && b.get("address").map(String::as_str) == Some(client_ip.as_str())
        });
        (dns_name, trial, srv.is_some(), act_row, byp)
    };

    match (req.method.as_str(), path_only) {
        ("GET", "/hotspot" | "/hotspot/" | "/hotspot/login") => {
            let dst = parse_query_param(&req.path, "dst").unwrap_or_default();
            if let Some(a) = already_active {
                let now = openros_engine::hotspot::now_epoch();
                let started = a
                    .get("started-epoch")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(now);
                let html = openros_engine::hotspot::render_status_html(
                    a.get("user").map(String::as_str).unwrap_or("guest"),
                    &client_ip,
                    a.get("mac-address").map(String::as_str).unwrap_or(""),
                    now.saturating_sub(started),
                    &dst,
                );
                return Some(HttpResponse::html(&html));
            }
            // [F-30] & [F-31] Auto-authorize via valid Hotspot cookie or matching MAC user when enabled
            let client_mac = openros_engine::hotspot::lookup_arp_mac(&client_ip);
            let req_cookie = req.headers.get("cookie").and_then(|hdr| {
                hdr.split(';').map(str::trim).find_map(|pair| {
                    let (k, v) = pair.split_once('=')?;
                    (k.trim() == "openros_hs").then(|| v.trim().to_string())
                })
            });
            let auto_user: Option<(String, String)> = {
                let g = engine.lock().expect("engine mutex poisoned");
                let snap = g.backend().snapshot();
                let empty_v = Vec::new();
                let srvs = snap
                    .generic_tables
                    .get(openros_engine::hotspot::HS_SERVERS)
                    .unwrap_or(&empty_v);
                let profs = snap
                    .generic_tables
                    .get(openros_engine::hotspot::HS_PROFILES)
                    .unwrap_or(&empty_v);
                let srv = srvs
                    .iter()
                    .find(|s| s.get("disabled").map(String::as_str) != Some("yes"));
                let prof_name = srv
                    .and_then(|s| s.get("profile"))
                    .map(String::as_str)
                    .unwrap_or("default");
                let lb = profs
                    .iter()
                    .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
                    .and_then(|p| p.get("login-by"))
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let methods: Vec<&str> = lb.split(',').map(str::trim).collect();
                let cookie_hit = if methods.contains(&"cookie")
                    && let Some(tok) = req_cookie.as_deref()
                {
                    snap.generic_tables
                        .get(openros_engine::hotspot::HS_COOKIES)
                        .and_then(|rows| {
                            rows.iter().find_map(|r| {
                                if r.get("token").map(String::as_str) == Some(tok)
                                    && r.get("mac-address").is_none_or(|m| {
                                        m.is_empty() || m.eq_ignore_ascii_case(&client_mac)
                                    })
                                {
                                    Some((r.get("user")?.clone(), "cookie".to_string()))
                                } else {
                                    None
                                }
                            })
                        })
                } else {
                    None
                };
                if cookie_hit.is_some() {
                    cookie_hit
                } else if methods.contains(&"mac-cookie") && !client_mac.is_empty() {
                    // Issue #175: a device that signed in once is let in
                    // again by MAC until its mac-cookie expires.
                    openros_engine::hotspot::mac_cookie_user(
                        &snap.generic_tables,
                        &client_mac,
                        openros_engine::hotspot::now_epoch(),
                    )
                    .map(|u| (u, "mac-cookie".to_string()))
                } else if methods.contains(&"mac") && !client_mac.is_empty() {
                    snap.generic_tables
                        .get(openros_engine::hotspot::HS_USERS)
                        .and_then(|rows| {
                            rows.iter().find_map(|u| {
                                let uname = u.get("name")?.trim();
                                (u.get("disabled").map(String::as_str) != Some("yes")
                                    && uname.eq_ignore_ascii_case(&client_mac))
                                .then(|| (uname.to_string(), "mac".to_string()))
                            })
                        })
                } else {
                    None
                }
            };
            if let Some((u, via)) = auto_user {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let live = g.files_dir() == std::path::Path::new("/rw/files");
                let mut rec = BTreeMap::new();
                rec.insert("user".into(), u.clone());
                rec.insert("address".into(), client_ip.clone());
                if !client_mac.is_empty() {
                    rec.insert("mac-address".into(), client_mac.clone());
                }
                rec.insert("server".into(), "hotspot1".into());
                rec.insert("login-by".into(), via);
                rec.insert(
                    "started-epoch".into(),
                    openros_engine::hotspot::now_epoch().to_string(),
                );
                let _ = g.add_generic_entry(openros_engine::hotspot::HS_ACTIVE, rec);
                let new_snap = live.then(|| g.backend().snapshot());
                drop(g);
                if let Some(new_snap) = new_snap {
                    let _ = openros_firewall::apply_nftables(&new_snap);
                    let _ = openros_engine::apply_qos_from_snapshot(&new_snap);
                }
                let html = openros_engine::hotspot::render_status_html(
                    &u,
                    &client_ip,
                    &client_mac,
                    0,
                    &dst,
                );
                return Some(HttpResponse::html(&html));
            }
            let html = openros_engine::hotspot::render_login_html(&title, "", trial_enabled, &dst);
            Some(HttpResponse::html(&html))
        }
        ("POST", "/hotspot/login") => {
            let form = parse_form_urlencoded(&req.body);
            let username = form.get("username").cloned().unwrap_or_default();
            let password = form.get("password").cloned().unwrap_or_default();
            let dst = form.get("dst").cloned().unwrap_or_default();
            let client_mac = openros_engine::hotspot::lookup_arp_mac(&client_ip);

            let (snap, live) = {
                let g = engine.lock().expect("engine mutex poisoned");
                (
                    g.backend().snapshot(),
                    g.files_dir() == std::path::Path::new("/rw/files"),
                )
            };
            // [F-32] Enforce Hotspot profile `login-by` (e.g. reject plain HTTP login when only `https` is enabled)
            let is_https =
                req.headers.get("x-openros-service").map(String::as_str) == Some("www-ssl");
            let login_by_err: Option<String> = if username != "__trial__" {
                let empty_v = Vec::new();
                let servers = snap
                    .generic_tables
                    .get(openros_engine::hotspot::HS_SERVERS)
                    .unwrap_or(&empty_v);
                let profiles = snap
                    .generic_tables
                    .get(openros_engine::hotspot::HS_PROFILES)
                    .unwrap_or(&empty_v);
                let prof_name = servers
                    .iter()
                    .find(|s| s.get("disabled").map(String::as_str) != Some("yes"))
                    .and_then(|s| s.get("profile"))
                    .map(String::as_str)
                    .unwrap_or("default");
                profiles
                    .iter()
                    .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
                    .and_then(|p| p.get("login-by"))
                    .map(|s| s.to_ascii_lowercase())
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|lb| {
                        let methods: Vec<&str> = lb.split(',').map(str::trim).collect();
                        if is_https {
                            if methods
                                .iter()
                                .any(|m| matches!(*m, "https" | "http-pap" | "http-chap"))
                            {
                                None
                            } else {
                                Some(
                                    "HTTPS password login is not enabled on this Hotspot profile"
                                        .into(),
                                )
                            }
                        } else if methods
                            .iter()
                            .any(|m| matches!(*m, "http-pap" | "http-chap"))
                        {
                            None
                        } else {
                            Some(
                                "Plain HTTP login is disabled by Hotspot profile (use HTTPS)"
                                    .into(),
                            )
                        }
                    })
            } else {
                None
            };
            if let Some(err) = login_by_err {
                let html =
                    openros_engine::hotspot::render_login_html(&title, &err, trial_enabled, &dst);
                return Some(HttpResponse::html(&html));
            }
            match openros_engine::hotspot::authenticate_guest(
                &snap.generic_tables,
                &username,
                &password,
                &client_ip,
                &client_mac,
                live,
            ) {
                Ok((server_name, login_by, via_radius)) => {
                    let shown_user = if username == "__trial__" {
                        format!("T-{client_ip}")
                    } else {
                        username.trim().to_string()
                    };
                    let mut g = engine.lock().expect("engine mutex poisoned");
                    let old_rows = g.backend().list_generic(openros_engine::hotspot::HS_ACTIVE);
                    for r in old_rows {
                        if r.get("address").map(String::as_str) == Some(client_ip.as_str())
                            && let Some(id) = r.get(".id")
                        {
                            let _ = g.remove_generic_entry(openros_engine::hotspot::HS_ACTIVE, id);
                        }
                    }
                    let mut rec = BTreeMap::new();
                    rec.insert("user".into(), shown_user.clone());
                    rec.insert("address".into(), client_ip.clone());
                    if !client_mac.is_empty() {
                        rec.insert("mac-address".into(), client_mac.clone());
                    }
                    rec.insert("server".into(), server_name.clone());
                    rec.insert("login-by".into(), login_by);
                    rec.insert(
                        "radius".into(),
                        if via_radius { "yes" } else { "no" }.into(),
                    );
                    rec.insert(
                        "started-epoch".into(),
                        openros_engine::hotspot::now_epoch().to_string(),
                    );
                    // Issue #175: remember the profile address list(s) on
                    // the session so the firewall render can place this
                    // client IP in them until logout.
                    let user_profile = openros_engine::hotspot::user_profile_row(
                        &snap.generic_tables,
                        &shown_user,
                    );
                    let profile_lists =
                        openros_engine::hotspot::profile_address_lists(user_profile);
                    if !profile_lists.is_empty() {
                        rec.insert("address-list".into(), profile_lists.join(","));
                    }
                    let _ = g.add_generic_entry(openros_engine::hotspot::HS_ACTIVE, rec);
                    // Issue #175: `add-mac-cookie=yes` stores a mac-cookie
                    // so this device can sign in again by MAC until
                    // `mac-cookie-timeout` expires.
                    if username != "__trial__"
                        && !client_mac.is_empty()
                        && openros_engine::hotspot::add_mac_cookie_enabled(user_profile)
                    {
                        let old_cookies = g
                            .backend()
                            .list_generic(openros_engine::hotspot::HS_COOKIES);
                        for r in old_cookies {
                            if r.get("mac-cookie").map(String::as_str) == Some("yes")
                                && r.get("user").map(String::as_str) == Some(shown_user.as_str())
                                && r.get("mac-address")
                                    .is_some_and(|m| m.eq_ignore_ascii_case(&client_mac))
                                && let Some(id) = r.get(".id")
                            {
                                let _ =
                                    g.remove_generic_entry(openros_engine::hotspot::HS_COOKIES, id);
                            }
                        }
                        let timeout =
                            openros_engine::hotspot::mac_cookie_timeout_secs(user_profile);
                        let mut mc = BTreeMap::new();
                        mc.insert("user".into(), shown_user.clone());
                        mc.insert("mac-address".into(), client_mac.clone());
                        mc.insert("mac-cookie".into(), "yes".into());
                        mc.insert(
                            "expires-epoch".into(),
                            openros_engine::hotspot::now_epoch()
                                .saturating_add(timeout)
                                .to_string(),
                        );
                        mc.insert("expires-in".into(), timeout.to_string());
                        let _ = g.add_generic_entry(openros_engine::hotspot::HS_COOKIES, mc);
                    }
                    // [F-30] Issue HTTP cookie & persist in `ip/hotspot/cookie` when `cookie` is in login-by
                    let mut set_cookie_hdr: Option<String> = None;
                    let empty_v = Vec::new();
                    let prof_name = snap
                        .generic_tables
                        .get(openros_engine::hotspot::HS_SERVERS)
                        .unwrap_or(&empty_v)
                        .iter()
                        .find(|s| s.get("disabled").map(String::as_str) != Some("yes"))
                        .and_then(|s| s.get("profile"))
                        .map(String::as_str)
                        .unwrap_or("default");
                    let cookie_enabled = snap
                        .generic_tables
                        .get(openros_engine::hotspot::HS_PROFILES)
                        .unwrap_or(&empty_v)
                        .iter()
                        .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
                        .and_then(|p| p.get("login-by"))
                        .is_some_and(|lb| {
                            lb.to_ascii_lowercase()
                                .split(',')
                                .any(|m| m.trim() == "cookie")
                        });
                    if cookie_enabled && username != "__trial__" {
                        let mut rng = [0u8; 16];
                        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                            use std::io::Read;
                            let _ = f.read_exact(&mut rng);
                        }
                        let tok: String = rng.iter().map(|b| format!("{b:02x}")).collect();
                        let mut ck = BTreeMap::new();
                        ck.insert("user".into(), shown_user.clone());
                        ck.insert("mac-address".into(), client_mac.clone());
                        ck.insert("token".into(), tok.clone());
                        let _ = g.add_generic_entry(openros_engine::hotspot::HS_COOKIES, ck);
                        set_cookie_hdr =
                            Some(format!("openros_hs={tok}; Path=/; HttpOnly; SameSite=Lax"));
                    }
                    g.record_log(
                        "hotspot,info",
                        format!(
                            "hotspot user '{shown_user}' logged in from {client_ip} on {server_name}"
                        ),
                    );
                    let new_snap = live.then(|| g.backend().snapshot());
                    drop(g);
                    if let Some(new_snap) = new_snap {
                        let _ = openros_firewall::apply_nftables(&new_snap);
                        let _ = openros_engine::apply_qos_from_snapshot(&new_snap);
                    }
                    let html = openros_engine::hotspot::render_status_html(
                        &shown_user,
                        &client_ip,
                        &client_mac,
                        0,
                        &dst,
                    );
                    let mut resp = HttpResponse::html(&html);
                    if let Some(sc) = set_cookie_hdr {
                        resp.extra_headers.push(("Set-Cookie".into(), sc));
                    }
                    Some(resp)
                }
                Err(err) => {
                    let html = openros_engine::hotspot::render_login_html(
                        &title,
                        &err,
                        trial_enabled,
                        &dst,
                    );
                    Some(HttpResponse::html(&html))
                }
            }
        }
        ("GET", "/hotspot/status") => {
            if let Some(a) = already_active {
                let now = openros_engine::hotspot::now_epoch();
                let started = a
                    .get("started-epoch")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(now);
                let html = openros_engine::hotspot::render_status_html(
                    a.get("user").map(String::as_str).unwrap_or("guest"),
                    &client_ip,
                    a.get("mac-address").map(String::as_str).unwrap_or(""),
                    now.saturating_sub(started),
                    "",
                );
                Some(HttpResponse::html(&html))
            } else {
                Some(HttpResponse::redirect("/hotspot/login"))
            }
        }
        ("GET" | "POST", "/hotspot/logout") => {
            let snap_to_apply = {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let live = g.files_dir() == std::path::Path::new("/rw/files");
                let rows = g.backend().list_generic(openros_engine::hotspot::HS_ACTIVE);
                let mut removed_any = false;
                for r in rows {
                    if r.get("address").map(String::as_str) == Some(client_ip.as_str())
                        && let Some(id) = r.get(".id")
                    {
                        let _ = g.remove_generic_entry(openros_engine::hotspot::HS_ACTIVE, id);
                        removed_any = true;
                    }
                }
                g.record_log(
                    "hotspot,info",
                    format!("hotspot client {client_ip} logged out"),
                );
                (live && removed_any).then(|| g.backend().snapshot())
            };
            if let Some(snap) = snap_to_apply {
                let _ = openros_firewall::apply_nftables(&snap);
            }
            Some(HttpResponse::redirect("/hotspot/login"))
        }
        // OS Captive Portal detection probes (Android/Chrome, Apple CNA, Windows NCSI, Firefox)
        // and any HTTP port-80 request intercepted from an unauthorized Hotspot guest
        // [F-23] Also redirect unauthorized Hotspot guests visiting `/` or `/index.html` to login
        // (keep `/webfig` & `/rest/` reachable for router admins).
        ("GET", p)
            if has_active_server
                && already_active.is_none()
                && !is_bypassed
                && !p.starts_with("/rest/")
                && !matches!(p, "/webfig" | "/webfig/") =>
        {
            let loc = if matches!(
                p,
                "/generate_204"
                    | "/gen_204"
                    | "/hotspot-detect.html"
                    | "/library/test/success.html"
                    | "/connecttest.txt"
                    | "/ncsi.txt"
                    | "/redirect"
                    | "/canonical.html"
            ) {
                "/hotspot/login".to_string()
            } else if let Some(host) = req.headers.get("host").filter(|h| {
                !h.is_empty()
                    && h.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')
                    })
            }) {
                let dst_url = format!("http://{host}{p}");
                format!("/hotspot/login?dst={}", percent_encode_query_val(&dst_url))
            } else {
                "/hotspot/login".to_string()
            };
            Some(HttpResponse::redirect(&loc))
        }
        _ => None,
    }
}

/// Shared security & authentication guard for all `/rest/*` endpoints (including `POST /rest/exec/stream`):
/// 1. Enforces `/ip service` (`www` / `www-ssl`) `address` CIDR whitelist
/// 2. Enforces brute-force lockout (`is_ip_locked` -> 429) and records login failures/successes
/// 3. Authenticates HTTP Basic Auth + `Policy::RestApi` (and `Policy::Write` when `is_write`)
/// 4. Upgrades one-way Cloud-Init `$6$` crypt hashes to unlock WinBox EC-SRP5
fn authorize_rest_request<B: SystemBackend>(
    req: &HttpRequest,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
    is_write: bool,
) -> Result<String, HttpResponse> {
    // Enforce /ip service 'www' / 'www-ssl' address CIDR whitelist when configured
    let peer_ip = req
        .headers
        .get("x-openros-peer-ip")
        .map(String::as_str)
        .unwrap_or("");
    let service_name = req.headers.get("x-openros-service").map(String::as_str);
    if !peer_ip.is_empty() && peer_ip != "127.0.0.1" && peer_ip != "::1" {
        let allowed_cidrs: Vec<String> = {
            let g = engine.lock().expect("engine mutex poisoned");
            g.backend()
                .list_generic("ip/service")
                .into_iter()
                .filter(|r| {
                    let name_matches = match service_name {
                        Some(svc) => r.get("name").map(String::as_str) == Some(svc),
                        None => matches!(
                            r.get("name").map(String::as_str),
                            Some("www") | Some("www-ssl")
                        ),
                    };
                    name_matches && r.get("disabled").map(String::as_str) != Some("yes")
                })
                .filter_map(|r| r.get("address").cloned())
                .map(|s| s.trim().to_string())
                .filter(|s| {
                    if service_name.is_some() {
                        !s.is_empty()
                    } else {
                        !s.is_empty() && s != "0.0.0.0/0" && s != "::/0"
                    }
                })
                .collect()
        };
        if !allowed_cidrs.is_empty()
            && !allowed_cidrs
                .iter()
                .any(|c| portals::peer_matches_allow_cidr(peer_ip, c))
        {
            return Err(HttpResponse::json(
                403,
                "Forbidden",
                &json!({"error": 403, "message": "client IP not permitted by /ip service address whitelist"}),
            ));
        }
    }

    // Brute-force lockout check (5 consecutive failures -> 300s ban)
    {
        let guard = auth.lock().expect("auth mutex poisoned");
        if let Some(rem) = guard.is_ip_locked(peer_ip) {
            return Err(HttpResponse::json(
                429,
                "Too Many Requests",
                &json!({"error": 429, "message": format!("too many failed logins; try again in {rem}s")}),
            ));
        }
    }

    // Browser XHR/fetch requests from WebFig and UserMan send `X-OpenROS-Request: 1`.
    // Suppress `WWW-Authenticate: Basic` on 401 for those requests so browsers do not
    // display a competing native Basic Auth popup over the HTML login form.
    let suppress_basic_prompt =
        req.headers.get("x-openros-request").map(String::as_str) == Some("1");
    let unauth = || {
        if suppress_basic_prompt {
            HttpResponse::unauthorized_no_prompt()
        } else {
            HttpResponse::unauthorized()
        }
    };

    // Authenticate via HTTP Basic Auth
    let Some(auth_hdr) = req.headers.get("authorization") else {
        return Err(unauth());
    };
    let Some((user, pass)) = decode_basic_auth(auth_hdr) else {
        auth.lock()
            .expect("auth mutex poisoned")
            .record_login_failure(peer_ip);
        return Err(unauth());
    };
    // OR-36: Release the global `AuthStore` lock before running CPU-intensive PBKDF2/SHA-512
    // verification so concurrent REST/WebFig/WinBox/ROSAPI requests do not serialize behind one auth.
    let cred_lookup = {
        let guard = auth.lock().expect("auth mutex poisoned");
        guard.lookup_credentials(&user, &pass, Policy::RestApi)
    };
    let verified_actor = match cred_lookup {
        Ok((canonical, stored_hash))
            if openros_auth::verify_password_repeated(&pass, &stored_hash) =>
        {
            Ok(canonical)
        }
        Ok(_) => Err(()),
        Err(_) => {
            if !pass.is_empty() {
                openros_auth::dummy_verify_password(&pass);
            }
            Err(())
        }
    };
    let actor = {
        let mut guard = auth.lock().expect("auth mutex poisoned");
        match verified_actor {
            Ok(canonical) => {
                guard.record_login_success(peer_ip);
                if is_write && !guard.has_policy(&canonical, Policy::Write) {
                    return Err(HttpResponse::json(
                        403,
                        "Forbidden",
                        &json!({"error": 403, "message": "not enough permissions"}),
                    ));
                }
                // [V-03] & OR-05: Normalize trailing slashes ONCE before RBAC policy checks so
                // `/rest/user/` or `/rest/tool/proxy-lb/raw-config/` cannot bypass `Policy::Policy`.
                let rest_sub = req
                    .path
                    .split('?')
                    .next()
                    .unwrap_or(&req.path)
                    .trim_start_matches("/rest/")
                    .trim_end_matches('/');
                if is_write
                    && (rest_sub == "user"
                        || rest_sub.starts_with("user/")
                        || rest_sub == "generic/user"
                        || rest_sub.starts_with("generic/user/")
                        || rest_sub == "routing/bird/custom-config"
                        || rest_sub == "tool/proxy-lb/raw-config"
                        || rest_sub == "container"
                        || rest_sub.starts_with("container/")
                        || rest_sub == "generic/container"
                        || rest_sub.starts_with("generic/container/")
                        || rest_sub == "system/reset-configuration"
                        || rest_sub == "system/backup/load")
                    && !guard.has_policy(&canonical, Policy::Policy)
                {
                    return Err(HttpResponse::json(
                        403,
                        "Forbidden",
                        &json!({"error": 403, "message": "not enough permissions (requires policy)"}),
                    ));
                }
                canonical
            }
            Err(()) => {
                guard.record_login_failure(peer_ip);
                return Err(unauth());
            }
        }
    };

    // Seamless WinBox EC-SRP5 & SSH crypt unlock WITHOUT downgrading `$6$` / PBKDF2 hashes to plaintext:
    // if a user's stored password is a one-way hash and `winbox-verifier` or `ssh-hash` is missing,
    // compute and persist only the irreversible verifiers/hashes. The stored `password` hash is
    // NEVER overwritten with plaintext.
    if !pass.is_empty() {
        let mut eng = engine.lock().expect("engine mutex poisoned");
        let rows = eng.backend().list_generic("user");
        let matched_hash = rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some(actor.as_str()))
            .filter(|r| {
                let needs_winbox = !r.contains_key("winbox-verifier");
                let needs_ssh = !r.contains_key("ssh-hash")
                    && r.get("password")
                        .is_some_and(|pw| !openros_auth::is_crypt_hash(pw));
                needs_winbox || needs_ssh
            })
            .and_then(|r| r.get("password"))
            .filter(|pw| openros_auth::is_stored_password_hash(pw))
            .cloned();
        if let Some(stored_hash) = matched_hash {
            let mut unlocked_users = Vec::new();
            for r in rows {
                let is_actor = r.get("name").map(String::as_str) == Some(actor.as_str());
                let same_hash = r.get("password").map(String::as_str) == Some(stored_hash.as_str());
                let missing_verifier = !r.contains_key("winbox-verifier");
                let missing_ssh_hash = !r.contains_key("ssh-hash")
                    && r.get("password")
                        .is_some_and(|pw| !openros_auth::is_crypt_hash(pw));
                if (is_actor || same_hash)
                    && (missing_verifier || missing_ssh_hash)
                    && let Some(uid) = r.get(".id")
                    && let Some(uname) = r.get("name")
                {
                    let mut patch = BTreeMap::new();
                    if missing_verifier {
                        patch.insert(
                            "winbox-verifier".into(),
                            openros_auth::winbox_srp::encode_winbox_verifier(uname, &pass),
                        );
                    }
                    if missing_ssh_hash {
                        patch.insert(
                            "ssh-hash".into(),
                            openros_auth::hash_linux_sha512_crypt(&pass),
                        );
                    }
                    if eng.set_generic_entry("user", uid, patch).is_ok() {
                        unlocked_users.push(uname.clone());
                    }
                }
            }
            if !unlocked_users.is_empty() {
                eng.record_log(
                    "system,info",
                    format!(
                        "WinBox EC-SRP5 / SSH credentials synced for {} (kept password hash intact)",
                        unlocked_users.join(", ")
                    ),
                );
            }
        }
    }
    Ok(actor)
}

fn normalize_host_header(raw: &str) -> (String, Option<&str>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':');
        return (ipv6.to_ascii_lowercase(), port);
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return (host.to_ascii_lowercase(), Some(port));
    }
    (trimmed.to_ascii_lowercase(), None)
}

/// OR-01 / W2-23: Reject DNS-rebinding `Host` headers and cross-origin `Origin` mismatches.
fn validate_host_and_origin<B: SystemBackend>(
    req: &HttpRequest,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Result<(), HttpResponse> {
    let host_raw = req.headers.get("host").map(String::as_str);
    let origin_raw = req.headers.get("origin").map(String::as_str);

    if let Some(origin) = origin_raw {
        let origin_host_port = origin
            .trim()
            .strip_prefix("http://")
            .or_else(|| origin.trim().strip_prefix("https://"))
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("");
        if origin_host_port.is_empty() {
            return Err(HttpResponse::json(
                403,
                "Forbidden",
                &json!({"error": 403, "message": "invalid Origin header"}),
            ));
        }
        if let Some(host_hdr) = host_raw {
            let (oh, op) = normalize_host_header(origin_host_port);
            let (hh, hp) = normalize_host_header(host_hdr);
            fn norm_port(p: Option<&str>) -> Option<&str> {
                match p {
                    Some("80") | Some("443") | None => None,
                    other => other,
                }
            }
            if oh != hh || norm_port(op) != norm_port(hp) {
                return Err(HttpResponse::json(
                    403,
                    "Forbidden",
                    &json!({"error": 403, "message": "Origin does not match Host"}),
                ));
            }
        }
    }

    if let Some(host_hdr) = host_raw {
        let (host_only, _) = normalize_host_header(host_hdr);
        if host_only.is_empty() {
            return Err(HttpResponse::json(
                403,
                "Forbidden",
                &json!({"error": 403, "message": "empty Host header"}),
            ));
        }
        let is_ip = host_only.parse::<std::net::IpAddr>().is_ok();
        let is_local = host_only == "localhost" || host_only.ends_with(".localhost");
        if !is_ip && !is_local {
            let allowed_name = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let ident = guard.identity().to_ascii_lowercase();
                let matches_ident = !ident.is_empty()
                    && (host_only == ident
                        || host_only == format!("{ident}.local")
                        || host_only == format!("{ident}.lan"));
                let matches_dns = guard
                    .backend()
                    .list_dns_static()
                    .into_iter()
                    .any(|d| d.name.eq_ignore_ascii_case(&host_only));
                let matches_hs = guard
                    .backend()
                    .list_generic(openros_engine::hotspot::HS_PROFILES)
                    .into_iter()
                    .any(|p| {
                        p.get("dns-name")
                            .is_some_and(|n| !n.is_empty() && n.eq_ignore_ascii_case(&host_only))
                    });
                matches_ident || matches_dns || matches_hs
            };
            if !allowed_name {
                return Err(HttpResponse::json(
                    403,
                    "Forbidden",
                    &json!({"error": 403, "message": "invalid Host header"}),
                ));
            }
        }
    }
    Ok(())
}

/// First words of anything shown with parts left out.
const HIDDEN_MARKER: &str = "# Hidden by OpenROS-Rust";

/// Blank the credentials that reach the generated routing configuration. In routing tables
/// `community` is a BGP community, not an SNMP one, so it stays.
fn hide_routing_secrets(tables: &mut BTreeMap<String, Vec<BTreeMap<String, String>>>) {
    for row in tables.values_mut().flatten() {
        for (key, value) in row.iter_mut() {
            if key != "community" && !value.is_empty() && openros_engine::is_secret_param_key(key) {
                *value = "***".into();
            }
        }
    }
}

/// Host/Origin, login, permission and CSRF checks shared by every `/rest/` request.
fn authorize_rest_access<B: SystemBackend>(
    req: &HttpRequest,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
) -> Result<String, HttpResponse> {
    validate_host_and_origin(req, engine)?;
    let is_write = !matches!(req.method.as_str(), "GET" | "HEAD");
    let actor = authorize_rest_request(req, engine, auth, is_write)?;

    // CSRF protection for browser requests carrying Origin or Cookie
    if is_write
        && (req.headers.contains_key("origin") || req.headers.contains_key("cookie"))
        && req.headers.get("x-openros-request").map(String::as_str) != Some("1")
    {
        return Err(HttpResponse::json(
            403,
            "Forbidden",
            &json!({"error": 403, "message": "missing X-OpenROS-Request: 1 CSRF header"}),
        ));
    }
    Ok(actor)
}

/// `true` for the WebFig file upload path, which is streamed to disk.
fn is_upload_path(path: &str) -> bool {
    let path_only = path.split('?').next().unwrap_or(path);
    path_only.starts_with("/rest/")
        && path_only.trim_start_matches("/rest/").trim_end_matches('/') == "files/upload"
}

/// Destination of one upload. The temporary file is removed on drop unless committed.
struct UploadTarget {
    base: String,
    tmp: std::path::PathBuf,
    dst: std::path::PathBuf,
}

impl UploadTarget {
    fn new<B: SystemBackend>(
        req: &HttpRequest,
        engine: &Arc<Mutex<Engine<B>>>,
    ) -> Result<Self, HttpResponse> {
        let Some(raw_name) = parse_query_param(&req.path, "name") else {
            return Err(HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "missing ?name= query parameter"}),
            ));
        };
        let safe_name = raw_name.trim().replace('\\', "/");
        let base = safe_name.rsplit('/').next().unwrap_or("").trim();
        if base.is_empty() || base == "." || base == ".." || base.contains('\0') {
            return Err(HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "invalid file name"}),
            ));
        }
        let dir = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.files_dir().to_path_buf()
        };
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return Err(HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"error": 500, "message": format!("mkdir failed: {e}")}),
            ));
        }
        // OR-51: Write to a temporary file first and atomically rename into place so a failed
        // or interrupted write never leaves a truncated/corrupt file at the destination path.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Ok(Self {
            tmp: dir.join(format!(".{base}.{}.{nonce}.tmp", std::process::id())),
            dst: dir.join(base),
            base: base.to_string(),
        })
    }

    fn commit<B: SystemBackend>(self, size: usize, engine: &Arc<Mutex<Engine<B>>>) -> HttpResponse {
        if let Err(e) = std::fs::rename(&self.tmp, &self.dst) {
            return HttpResponse::json(
                500,
                "Internal Server Error",
                &json!({"error": 500, "message": format!("atomic rename failed: {e}")}),
            );
        }
        let base = &self.base;
        {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            guard.record_log(
                "webfig,info",
                format!("uploaded file '{base}' ({size} bytes)"),
            );
        }
        HttpResponse::json(200, "OK", &json!({"ok": true, "name": base, "size": size}))
    }
}

impl Drop for UploadTarget {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.tmp);
    }
}

fn upload_write_failed(e: &io::Error) -> HttpResponse {
    let full = matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded | io::ErrorKind::FileTooLarge
    );
    let (status, reason) = if full {
        (507, "Insufficient Storage")
    } else {
        (500, "Internal Server Error")
    };
    HttpResponse::json(
        status,
        reason,
        &json!({"error": status, "message": format!("write failed: {e}")}),
    )
}

/// Authorize an upload from its headers, then copy the body to disk piece by piece.
async fn receive_upload<S, B>(
    stream: &mut S,
    req: &HttpRequest,
    early: &[u8],
    length: Option<usize>,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
) -> Result<HttpResponse, HttpResponse>
where
    S: AsyncRead + Unpin,
    B: SystemBackend + 'static,
{
    use std::io::Write as _;

    authorize_rest_access(req, engine, auth)?;
    let Some(length) = length else {
        return Err(HttpResponse::json(
            411,
            "Length Required",
            &json!({"error": 411, "message": "Content-Length is required"}),
        ));
    };
    if length > MAX_UPLOAD_BYTES {
        return Err(HttpResponse::json(
            413,
            "Payload Too Large",
            &json!({"error": 413, "message": format!("payload exceeds {MAX_UPLOAD_BYTES} byte limit")}),
        ));
    }
    let upload = UploadTarget::new(req, engine)?;
    let mut file = std::fs::File::create(&upload.tmp).map_err(|e| upload_write_failed(&e))?;

    let mut received = early.len().min(length);
    file.write_all(&early[..received])
        .map_err(|e| upload_write_failed(&e))?;
    let mut buf = vec![0u8; 64 * 1024];
    while received < length {
        let want = buf.len().min(length - received);
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            stream.read(&mut buf[..want]),
        )
        .await;
        let n = match read {
            Ok(Ok(n)) if n > 0 => n,
            _ => {
                return Err(HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "incomplete request body (connection closed before Content-Length bytes received)"}),
                ));
            }
        };
        file.write_all(&buf[..n])
            .map_err(|e| upload_write_failed(&e))?;
        received += n;
    }
    drop(file);
    Ok(upload.commit(received, engine))
}

/// One page of the IPv4 route table for WebFig: `?offset=&limit=&q=&sort=&desc=1`.
///
/// Filtering and sorting happen here because a full BGP table is far too large to send to,
/// and draw in, a browser.
fn webfig_routes_page(mut routes: Vec<openros_sys::RouteRecord>, path: &str) -> JsonValue {
    fn cidr_key(s: &str) -> (Option<std::net::IpAddr>, u8) {
        let (ip, prefix) = s.split_once('/').unwrap_or((s, "32"));
        (ip.parse().ok(), prefix.parse().unwrap_or(0))
    }
    let param = |k: &str| parse_query_param(path, k).unwrap_or_default();

    let q = param("q").trim().to_lowercase();
    if !q.is_empty() {
        routes.retain(|r| {
            r.dst_address.contains(&q)
                || r.gateway.to_lowercase().contains(&q)
                || r.comment.to_lowercase().contains(&q)
                || r.distance.to_string() == q
        });
    }
    match param("sort").as_str() {
        "dst-address" => routes.sort_by_cached_key(|r| cidr_key(&r.dst_address)),
        "gateway" => routes.sort_by_cached_key(|r| (cidr_key(&r.gateway).0, r.gateway.clone())),
        "distance" => routes.sort_by_key(|r| r.distance),
        "comment" => routes.sort_by(|a, b| a.comment.cmp(&b.comment)),
        _ => {}
    }
    if param("desc") == "1" {
        routes.reverse();
    }

    let total = routes.len();
    let limit = param("limit").parse().unwrap_or(200usize).clamp(1, 1000);
    // A page past the end (rows were removed meanwhile) becomes the last page.
    let last_page = total.saturating_sub(1) / limit * limit;
    let offset = param("offset").parse().unwrap_or(0usize).min(last_page);
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    let rows: Vec<JsonValue> = routes
        .iter()
        .skip(offset)
        .take(limit)
        .map(|r| {
            json!({
                ".id": r.id,
                "dst-address": r.dst_address,
                "gateway": r.gateway,
                "distance": r.distance.to_string(),
                "disabled": yes_no(r.disabled),
                "dynamic": yes_no(r.dynamic),
                "comment": r.comment,
            })
        })
        .collect();
    json!({"total": total, "offset": offset, "rows": rows})
}

/// Handle a single REST / WebFig HTTP request against `engine` and `auth`.
pub fn handle_http_request<B: SystemBackend + 'static>(
    req: &HttpRequest,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
) -> HttpResponse {
    let path_only = req.path.split('?').next().unwrap_or(&req.path);

    // Embedded Hotspot Captive Portal login / status / logout / OS CNA redirects (unauthenticated)
    if let Some(resp) = handle_captive_portal_http(req, path_only, engine) {
        return resp;
    }

    // MikroTik-compatible Web Portals: MRTG Graphing (/graphs/, /graph, /mrtg) & User Manager (/userman, /um)
    if let Some(resp) = portals::handle_web_portals(req, path_only, engine) {
        return resp;
    }

    // Embedded RouterOS 7 WebFig UI
    if matches!(path_only, "/" | "/index.html" | "/webfig" | "/webfig/") && req.method == "GET" {
        return HttpResponse::html(WEBFIG_HTML);
    }

    if !path_only.starts_with("/rest/") {
        return HttpResponse::json(
            404,
            "Not Found",
            &json!({"error": 404, "message": "not found"}),
        );
    }

    let actor = match authorize_rest_access(req, engine, auth) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let menu_path = path_only.trim_start_matches("/rest/").trim_end_matches('/');

    // WebFig live overview (identity, safe_mode, resources, and live interface rates)
    if menu_path == "webfig/overview" && req.method == "GET" {
        let counters = read_proc_net_dev();
        let (identity, safe_mode, res, ifaces) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.identity(),
                guard.safe_mode_active(),
                guard.backend().resources(),
                guard.backend().list_interfaces(),
            )
        };
        let iface_json: Vec<JsonValue> = ifaces
            .into_iter()
            .map(|i| {
                let c = counters.get(&i.name).copied().unwrap_or_default();
                json!({
                    "name": i.name,
                    "type": i.kind,
                    "mtu": i.mtu,
                    "l2mtu": 1514,
                    "mac": i.mac,
                    "running": i.running,
                    "disabled": i.disabled,
                    "rx_bytes": c.rx_bytes,
                    "rx_packets": c.rx_packets,
                    "rx_errors": c.rx_errors,
                    "rx_drops": c.rx_drops,
                    "tx_bytes": c.tx_bytes,
                    "tx_packets": c.tx_packets,
                    "tx_errors": c.tx_errors,
                    "tx_drops": c.tx_drops,
                })
            })
            .collect();
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "identity": identity,
                "version": env!("CARGO_PKG_VERSION"),
                "safe_mode": safe_mode,
                "resources": {
                    "version": res.version,
                    "kernel": res.kernel,
                    "architecture": res.architecture,
                    "uptime_secs": res.uptime_secs,
                    "free_memory_kib": res.free_memory_kib,
                    "total_memory_kib": res.total_memory_kib,
                    "cpu_count": res.cpu_count,
                },
                "interfaces": iface_json,
            }),
        );
    }

    // WebFig route list, one page at a time
    if menu_path == "webfig/routes" && req.method == "GET" {
        let routes = {
            let guard = engine.lock().expect("engine mutex poisoned");
            if !guard.actor_has_policy(&actor, Policy::Read) {
                return HttpResponse::json(
                    403,
                    "Forbidden",
                    &json!({"error": 403, "message": "not enough permissions (read policy required)"}),
                );
            }
            guard.backend().list_routes()
        };
        return HttpResponse::json(200, "OK", &webfig_routes_page(routes, &req.path));
    }

    // Direct WebFig file upload to /rw/files: POST /rest/files/upload?name=<filename>
    if menu_path == "files/upload" && req.method == "POST" {
        let upload = match UploadTarget::new(req, engine) {
            Ok(u) => u,
            Err(resp) => return resp,
        };
        if let Err(e) = std::fs::write(&upload.tmp, &req.body) {
            return upload_write_failed(&e);
        }
        return upload.commit(req.body.len(), engine);
    }

    // Container Start/Stop/Restart/Repull action endpoint for WebFig
    if menu_path == "container/action" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"action\":\"start|stop|restart|repull\",\"id\":\"...\"}"}),
            );
        };
        let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let target_id = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let mut guard = engine.lock().expect("engine mutex poisoned");
        let live = guard.files_dir() == std::path::Path::new("/rw/files");
        let rows = guard.backend().list_generic("container/list");
        let Some(row) = rows
            .iter()
            .find(|r| {
                r.get(".id").map(String::as_str) == Some(target_id)
                    || r.get("name").map(String::as_str) == Some(target_id)
            })
            .cloned()
        else {
            return HttpResponse::json(
                404,
                "Not Found",
                &json!({"error": 404, "message": "container not found"}),
            );
        };
        let raw_id = row.get(".id").cloned().unwrap_or_default();
        let name = row
            .get("name")
            .cloned()
            .unwrap_or_else(|| "container1".into());
        let root_dir = openros_engine::container::resolve_root_dir(
            &name,
            row.get("root-dir").map(String::as_str).unwrap_or(""),
        );
        let cfg_row = guard
            .backend()
            .list_generic("container/config")
            .into_iter()
            .next()
            .unwrap_or_default();
        // [I-03] Load matching container/envs and container/mounts (same as WinBox path)
        let envlist_name = row.get("envlist").map(String::as_str).unwrap_or("").trim();
        let envs: Vec<(String, String)> = if !envlist_name.is_empty() {
            guard
                .backend()
                .list_generic("container/envs")
                .into_iter()
                .filter(|e| e.get("name").map(String::as_str) == Some(envlist_name))
                .filter_map(|e| {
                    let k = e.get("key")?.trim().to_string();
                    let v = e.get("value").cloned().unwrap_or_default();
                    if k.is_empty() { None } else { Some((k, v)) }
                })
                .collect()
        } else {
            Vec::new()
        };
        let mount_names: Vec<&str> = row
            .get("mounts")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let mounts: Vec<(String, String, bool)> = if !mount_names.is_empty() {
            guard
                .backend()
                .list_generic("container/mounts")
                .into_iter()
                .filter(|m| {
                    m.get("name")
                        .map(String::as_str)
                        .is_some_and(|n| mount_names.contains(&n))
                })
                .filter_map(|m| {
                    let src = m.get("src")?.trim().to_string();
                    let dst = m.get("dst")?.trim().to_string();
                    let ro = m.get("read-only").map(String::as_str) == Some("yes");
                    if src.is_empty() || dst.is_empty() {
                        None
                    } else {
                        Some((src, dst, ro))
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        let spec = openros_engine::container::ContainerSpec {
            name: name.clone(),
            remote_image: row.get("remote-image").cloned().unwrap_or_default(),
            file: row.get("file").cloned().unwrap_or_default(),
            root_dir: root_dir.clone(),
            entrypoint: row.get("entrypoint").cloned().unwrap_or_default(),
            cmd: row.get("cmd").cloned().unwrap_or_default(),
            hostname: row.get("hostname").cloned().unwrap_or_else(|| name.clone()),
            start_on_boot: row.get("start-on-boot").map(String::as_str) == Some("yes"),
            envs,
            mounts,
            registry_user: cfg_row.get("username").cloned().unwrap_or_default(),
            registry_pass: cfg_row.get("password").cloned().unwrap_or_default(),
        };
        let res: Result<String, String> = match action {
            "start" => {
                if live {
                    openros_engine::container::start_container(spec)
                } else {
                    Ok("running".into())
                }
            }
            "stop" => {
                if live {
                    openros_engine::container::stop_container(&name, &root_dir);
                }
                Ok("stopped".into())
            }
            "restart" => {
                if live {
                    openros_engine::container::stop_container(&name, &root_dir);
                    openros_engine::container::start_container(spec)
                } else {
                    Ok("running".into())
                }
            }
            "repull" => {
                if live {
                    openros_engine::container::repull_container(spec).map(|_| "extracting".into())
                } else {
                    Ok("extracting".into())
                }
            }
            _ => Err("unsupported container action".into()),
        };
        return match res {
            Ok(st) => {
                let mut patch = BTreeMap::new();
                patch.insert("status".into(), st.clone());
                let _ = guard.set_generic_entry("container/list", &raw_id, patch);
                HttpResponse::json(200, "OK", &json!({"ok": true, "status": st}))
            }
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    // Generic table CRUD for WebFig extra-package panels: /rest/generic/<table_path>[/<id>]
    if let Some(rest_table) = menu_path.strip_prefix("generic/") {
        // What the updater knows about a release is not for a client to write.
        let table: Vec<&str> = rest_table.split('/').filter(|p| !p.is_empty()).collect();
        if req.method != "GET" && table.starts_with(&["system", "package"]) {
            return HttpResponse::json(
                403,
                "Forbidden",
                &json!({"error": 403, "message": "package state is read-only here"}),
            );
        }
        return handle_generic_rest(&req.method, rest_table, &req.body, engine, &actor);
    }

    // Firewall Connection Tracking live sysctl status & tuning endpoint for WebFig
    if menu_path == "ip/firewall/connection/tracking" {
        if req.method == "GET" {
            let (live, tables) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.files_dir() == std::path::Path::new("/rw/files"),
                    guard.backend().snapshot().generic_tables,
                )
            };
            let st = openros_firewall::conntrack::read_live_conntrack(&tables, live);
            return HttpResponse::json(200, "OK", &json!(st));
        }
        if req.method == "POST" {
            let Ok(fields) = parse_json_map(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let live = guard.files_dir() == std::path::Path::new("/rw/files");
            let existing = guard
                .backend()
                .list_generic(openros_firewall::conntrack::CONNTRACK_TABLE);
            let mut merged = existing.first().cloned().unwrap_or_default();
            merged.remove(".id");
            for (k, v) in fields {
                merged.insert(k, v);
            }
            let parsed = openros_firewall::conntrack::ConntrackSettings::from_row(Some(&merged));
            if let Err(e) = guard.set_generic_singleton(
                openros_firewall::conntrack::CONNTRACK_TABLE,
                parsed.to_row(),
            ) {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": e}),
                );
            }
            if live {
                openros_firewall::conntrack::apply_conntrack_settings(&parsed);
            }
            let refreshed = openros_firewall::conntrack::read_live_conntrack(
                &guard.backend().snapshot().generic_tables,
                live,
            );
            return HttpResponse::json(200, "OK", &json!({"ok": true, "tracking": refreshed}));
        }
    }

    // User Manager (FreeRADIUS 3.x) live telemetry, reload & radtest endpoints for WebFig
    if menu_path == "user-manager/status" && req.method == "GET" {
        let (live, mut tables, sensitive) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
                guard.actor_has_policy(&actor, Policy::Sensitive),
            )
        };
        // The rendered clients.conf and users files carry secrets and passwords.
        if !sensitive {
            openros_engine::mask_secret_values(&mut tables);
        }
        let st = openros_engine::user_manager::collect_status(&tables, live);
        return HttpResponse::json(200, "OK", &json!(st));
    }

    if menu_path == "user-manager/reload" && req.method == "POST" {
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "message": "Rendered & reloaded FreeRADIUS (mock)"}),
            );
        }
        let _ = openros_engine::user_manager::sync_freeradius_from_tables(&tables);
        return HttpResponse::json(
            200,
            "OK",
            &json!({"ok": true, "message": "Synced /rw/etc/freeradius/{clients.conf,users} and reloaded FreeRADIUS."}),
        );
    }

    if menu_path == "user-manager/test-auth" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"username\":\"...\",\"password\":\"...\"}"}),
            );
        };
        let username = val.get("username").and_then(|v| v.as_str()).unwrap_or("");
        let password = val.get("password").and_then(|v| v.as_str()).unwrap_or("");
        let address = val
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or("127.0.0.1");
        let port = val.get("port").and_then(|v| v.as_u64()).unwrap_or(1812) as u16;
        let mut secret = val
            .get("secret")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        // Testing this device: use the secret its User Manager router entry sets, if any.
        if secret.is_empty() && address == "127.0.0.1" {
            let guard = engine.lock().expect("engine mutex poisoned");
            let tables = guard.backend().snapshot().generic_tables;
            secret = tables
                .get(openros_engine::user_manager::UM_ROUTERS)
                .and_then(|v| openros_engine::user_manager::localhost_router_secret(v))
                .unwrap_or_default();
        }
        let live = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.files_dir() == std::path::Path::new("/rw/files")
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "output": format!("Simulated Access-Accept for {username}@{address}:{port}")}),
            );
        }
        return match openros_engine::user_manager::test_radius_auth(
            username, password, address, port, &secret,
        ) {
            Ok(out) => HttpResponse::json(200, "OK", &json!({"ok": true, "output": out})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    // Saving a view that had parts hidden would overwrite the real file with it.
    if req.method == "POST"
        && matches!(
            menu_path,
            "routing/bird/custom-config" | "tool/proxy-lb/raw-config"
        )
        && serde_json::from_slice::<JsonValue>(&req.body).is_ok_and(|v| {
            v["content"]
                .as_str()
                .is_some_and(|c| c.contains(HIDDEN_MARKER))
        })
    {
        return HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": 400, "message": "content is a view with parts hidden; saving it needs the sensitive policy"}),
        );
    }

    // Hybrid Routing (BIRD 3 BGP + FRR MPLS/OSPF) live telemetry & control endpoints for WebFig
    if menu_path == "routing/bird/status" && req.method == "GET" {
        let (live, mut tables, tz_offset, sensitive) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
                guard.system_tz_offset_secs(),
                guard.actor_has_policy(&actor, Policy::Sensitive),
            )
        };
        if !sensitive {
            hide_routing_secrets(&mut tables);
        }
        let cfg = openros_routing::routing_config_from_tables(&tables);
        let rendered =
            openros_routing::render_bird_config(&cfg, Some(openros_routing::BIRD_CUSTOM_CONF_PATH))
                .unwrap_or_else(|e| format!("# render error: {e}\n"));
        // The files on disk carry the TCP MD5 passwords and whatever was typed by hand.
        let active_conf = if live && sensitive {
            std::fs::read_to_string(openros_routing::BIRD_CONF_PATH).unwrap_or(rendered)
        } else {
            rendered
        };
        let custom_conf = if !sensitive {
            format!("{HIDDEN_MARKER}: the custom configuration needs the sensitive policy\n")
        } else if live {
            std::fs::read_to_string(openros_routing::BIRD_CUSTOM_CONF_PATH).unwrap_or_else(|_| {
                "# OpenROS-Rust custom BIRD 3 configuration (preserved across reloads)\n".into()
            })
        } else {
            "# OpenROS-Rust custom BIRD 3 configuration (preserved across reloads)\n".into()
        };
        let mut st = if live {
            openros_routing::live_bird_status()
        } else {
            openros_routing::BirdStatus::default()
        };
        openros_routing::humanize_session_filters(&mut st.sessions, &cfg);
        openros_routing::localize_session_times(&mut st.sessions, tz_offset);
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "installed": st.installed,
                "running": st.running,
                "version": st.version,
                "router_id": st.router_id,
                "last_reconfiguration": st.last_reconfiguration,
                "raw_status": st.raw_status,
                "sessions": st.sessions,
                "rendered_config": active_conf,
                "custom_config": custom_conf,
                "config_path": openros_routing::BIRD_CONF_PATH,
                "custom_path": openros_routing::BIRD_CUSTOM_CONF_PATH,
            }),
        );
    }

    if menu_path == "routing/bird/routes" && req.method == "GET" {
        let proto = parse_query_param(&req.path, "protocol");
        let live = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.files_dir() == std::path::Path::new("/rw/files")
        };
        let output = if live {
            openros_routing::live_bird_routes(proto.as_deref(), 400)
        } else {
            "BIRD 3 live routing table is available on a running OpenROS-Rust router.".into()
        };
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "protocol": proto.unwrap_or_default(),
                "output": output,
            }),
        );
    }

    if menu_path == "routing/bird/action" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"action\":\"configure|reload|restart|enable|disable|memory\"}"}),
            );
        };
        let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let proto = val.get("protocol").and_then(|v| v.as_str());
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "message": format!("Simulated BIRD 3 action '{action}'")}),
            );
        }
        let res = if action == "configure" {
            openros_routing::apply_routing_from_tables(&tables)
                .map(|_| "BIRD 3 & FRR configuration rendered, validated, and reloaded.".into())
        } else {
            openros_routing::bird_action(action, proto)
        };
        return match res {
            Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    if menu_path == "routing/bird/custom-config" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"content\": \"...\"}"}),
            );
        };
        let Some(content) = val.get("content").and_then(|v| v.as_str()) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "missing 'content' string"}),
            );
        };
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        let res = if live {
            openros_routing::save_and_reload_bird_custom(content, &tables)
        } else {
            Ok(format!(
                "Validated {} bytes custom BIRD 3 config (mock)",
                content.len()
            ))
        };
        return match res {
            Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    if menu_path == "routing/frr/status" && req.method == "GET" {
        let (live, tables, sensitive) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
                guard.actor_has_policy(&actor, Policy::Sensitive),
            )
        };
        let cfg = openros_routing::routing_config_from_tables(&tables);
        let rendered = openros_routing::render_frr_config(&cfg)
            .unwrap_or_else(|e| format!("! render error: {e}\n"));
        // Lines added to the file by hand are kept on reload and may hold passwords.
        let active_conf = if live && sensitive {
            std::fs::read_to_string("/etc/frr/frr.conf").unwrap_or(rendered)
        } else {
            rendered
        };
        let st = if live {
            openros_routing::live_frr_status()
        } else {
            openros_routing::FrrStatus::default()
        };
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "installed": st.installed,
                "daemons": st.daemons,
                "ldp_neighbors": st.ldp_neighbors,
                "ospf_neighbors": st.ospf_neighbors,
                "mpls_forwarding": st.mpls_forwarding,
                "ldp_bindings_raw": st.ldp_bindings_raw,
                "rendered_config": active_conf,
            }),
        );
    }

    if menu_path == "routing/frr/action" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"action\":\"reload|clear_ospf|clear_ldp\"}"}),
            );
        };
        let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let (live, tables) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.files_dir() == std::path::Path::new("/rw/files"),
                guard.backend().snapshot().generic_tables,
            )
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "message": format!("Simulated FRR action '{action}'")}),
            );
        }
        let res = if action == "reload" {
            openros_routing::apply_routing_from_tables(&tables)
                .map(|_| "FRR (MPLS LDP / OSPF / BFD) configuration reloaded.".into())
        } else {
            openros_routing::frr_action(action)
        };
        return match res {
            Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    // CGNAT Deterministic PBA (Port Block Allocation based on IP Pools) REST API
    if menu_path == "ip/cgnat/status" && req.method == "GET" {
        let (profiles, pools, ifaces, local_ips) = {
            let g = engine.lock().expect("engine mutex poisoned");
            let profs: Vec<openros_firewall::cgnat::CgnatPbaProfile> = g
                .backend()
                .list_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE)
                .iter()
                .map(openros_firewall::cgnat::CgnatPbaProfile::from_row)
                .collect();
            let pools: BTreeMap<String, String> = g
                .backend()
                .list_pools()
                .into_iter()
                .map(|p| (p.name, p.ranges))
                .collect();
            let ifaces: Vec<String> = g
                .backend()
                .list_interfaces()
                .into_iter()
                .map(|i| i.name)
                .collect();
            let local_ips: Vec<std::net::Ipv4Addr> = g
                .backend()
                .list_addresses()
                .into_iter()
                .filter(|a| !a.disabled)
                .filter_map(|a| {
                    a.address
                        .split('/')
                        .next()
                        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                })
                .collect();
            (profs, pools, ifaces, local_ips)
        };
        let summaries: Vec<_> = profiles
            .iter()
            .map(|p| {
                openros_firewall::cgnat::compute_profile_pba_with_exclusions(p, &pools, &local_ips)
                    .0
            })
            .collect();
        let nft_preview = openros_firewall::cgnat::render_nft_ruleset_with_exclusions(
            &profiles, &pools, &local_ips,
        );
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "profiles": summaries,
                "ip_pools": pools,
                "interfaces": ifaces,
                "excluded_local_ips": local_ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                "nft_preview": nft_preview,
            }),
        );
    }

    if menu_path == "ip/cgnat/apply" && req.method == "POST" {
        let (live, profiles, pools, local_ips) = {
            let g = engine.lock().expect("engine mutex poisoned");
            let profs: Vec<openros_firewall::cgnat::CgnatPbaProfile> = g
                .backend()
                .list_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE)
                .iter()
                .map(openros_firewall::cgnat::CgnatPbaProfile::from_row)
                .collect();
            let pools: BTreeMap<String, String> = g
                .backend()
                .list_pools()
                .into_iter()
                .map(|p| (p.name, p.ranges))
                .collect();
            let local_ips: Vec<std::net::Ipv4Addr> = g
                .backend()
                .list_addresses()
                .into_iter()
                .filter(|a| !a.disabled)
                .filter_map(|a| {
                    a.address
                        .split('/')
                        .next()
                        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                })
                .collect();
            (
                g.files_dir() == std::path::Path::new("/rw/files"),
                profs,
                pools,
                local_ips,
            )
        };
        if let Err(e) = openros_firewall::cgnat::validate_no_overlap_with_exclusions(
            &profiles, &pools, &local_ips,
        ) {
            return HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}));
        }
        let overflow_total: usize = profiles
            .iter()
            .filter(|p| !p.disabled)
            .map(|p| {
                openros_firewall::cgnat::compute_profile_pba_with_exclusions(p, &pools, &local_ips)
                    .0
                    .overflow_count
            })
            .sum();
        return match openros_firewall::cgnat::apply_cgnat_pba_with_exclusions(
            &profiles, &pools, &local_ips, live,
        ) {
            Ok(nft) => {
                let mode = if live { "applied" } else { "preview" };
                let msg = if live {
                    if overflow_total > 0 {
                        format!(
                            "CGNAT PBA nftables ruleset applied (WARNING: {overflow_total} overflow subscriber(s) explicitly dropped)."
                        )
                    } else {
                        "CGNAT PBA nftables ruleset applied.".to_string()
                    }
                } else {
                    "CGNAT PBA ruleset rendered in preview mode (non-live backend; kernel nftables not modified).".to_string()
                };
                engine.lock().expect("engine mutex poisoned").record_log(
                    "system,info",
                    format!(
                        "CGNAT PBA {mode} by {actor} ({} active profile(s), overflow={overflow_total})",
                        profiles.iter().filter(|p| !p.disabled).count()
                    ),
                );
                HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "applied": live,
                        "mode": mode,
                        "overflow_total": overflow_total,
                        "message": msg,
                        "nft": nft
                    }),
                )
            }
            Err(e) => {
                engine.lock().expect("engine mutex poisoned").record_log(
                    "system,error",
                    format!("CGNAT PBA apply failed by {actor}: {e}"),
                );
                HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
            }
        };
    }

    if menu_path == "ip/cgnat/drain" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "invalid JSON body"}),
            );
        };
        let profile_name = val
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let drain_ips = val
            .get("drain_public_ips")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if profile_name.is_empty() {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "profile is required"}),
            );
        }
        let mut g = engine.lock().expect("engine mutex poisoned");
        let rows = g
            .backend()
            .list_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE);
        let Some(target) = rows.iter().find(|r| {
            r.get("name").map(String::as_str) == Some(profile_name.as_str())
                || r.get(".id").map(String::as_str) == Some(profile_name.as_str())
        }) else {
            return HttpResponse::json(
                404,
                "Not Found",
                &json!({"error": 404, "message": format!("CGNAT PBA profile '{profile_name}' not found")}),
            );
        };
        let row_id = target.get(".id").cloned().unwrap_or_default();
        let before = g.backend().snapshot();
        let mut props = BTreeMap::new();
        props.insert("drain-public-ips".into(), drain_ips.clone());
        if let Err(e) =
            g.backend_mut()
                .set_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE, &row_id, props)
        {
            return HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}));
        }
        let profs: Vec<openros_firewall::cgnat::CgnatPbaProfile> = g
            .backend()
            .list_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE)
            .iter()
            .map(openros_firewall::cgnat::CgnatPbaProfile::from_row)
            .collect();
        let pools: BTreeMap<String, String> = g
            .backend()
            .list_pools()
            .into_iter()
            .map(|p| (p.name, p.ranges))
            .collect();
        let local_ips: Vec<std::net::Ipv4Addr> = g
            .backend()
            .list_addresses()
            .into_iter()
            .filter(|a| !a.disabled)
            .filter_map(|a| {
                a.address
                    .split('/')
                    .next()
                    .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            })
            .collect();
        let live = g.files_dir() == std::path::Path::new("/rw/files");
        let res = openros_firewall::cgnat::validate_no_overlap_with_exclusions(
            &profs, &pools, &local_ips,
        )
        .and_then(|()| {
            openros_firewall::cgnat::apply_cgnat_pba_with_exclusions(
                &profs, &pools, &local_ips, live,
            )
        });
        return match res {
            Ok(_) => {
                let mode = if live { "applied" } else { "preview" };
                g.record_log(
                    "system,info",
                    format!(
                        "CGNAT PBA drain updated on '{profile_name}' by {actor} (drain-public-ips='{}', mode={mode})",
                        if drain_ips.is_empty() { "none" } else { &drain_ips }
                    ),
                );
                HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "profile": profile_name,
                        "drain_public_ips": drain_ips,
                        "applied": live,
                        "mode": mode,
                    }),
                )
            }
            Err(e) => {
                let _ = g.backend_mut().restore(before);
                g.record_log(
                    "system,error",
                    format!("CGNAT PBA drain rejected on '{profile_name}' by {actor}: {e}"),
                );
                HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
            }
        };
    }

    if menu_path == "ip/cgnat/lookup" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"public_ip\":\"...\",\"port\":1234}"}),
            );
        };
        let pub_s = val
            .get("public_ip")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let port = val
            .get("port")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(0) as u16;
        let Ok(pub_ip) = pub_s.parse::<std::net::Ipv4Addr>() else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": format!("invalid public IPv4 '{pub_s}'")}),
            );
        };
        let (profiles, pools, local_ips) = {
            let g = engine.lock().expect("engine mutex poisoned");
            let profs: Vec<openros_firewall::cgnat::CgnatPbaProfile> = g
                .backend()
                .list_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE)
                .iter()
                .map(openros_firewall::cgnat::CgnatPbaProfile::from_row)
                .collect();
            let pools: BTreeMap<String, String> = g
                .backend()
                .list_pools()
                .into_iter()
                .map(|p| (p.name, p.ranges))
                .collect();
            let local_ips: Vec<std::net::Ipv4Addr> = g
                .backend()
                .list_addresses()
                .into_iter()
                .filter(|a| !a.disabled)
                .filter_map(|a| {
                    a.address
                        .split('/')
                        .next()
                        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                })
                .collect();
            (profs, pools, local_ips)
        };
        let hit = openros_firewall::cgnat::reverse_lookup_with_exclusions(
            &profiles, &pools, &local_ips, pub_ip, port,
        );
        return HttpResponse::json(
            200,
            "OK",
            &json!({ "found": hit.is_some(), "allocation": hit }),
        );
    }

    if menu_path == "ip/cgnat/allocations" && req.method == "GET" {
        let q_part = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut filter_prof = String::new();
        let mut limit = 250usize;
        for kv in q_part.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "profile" => filter_prof = v.to_string(),
                    "limit" => {
                        if let Ok(n) = v.parse::<usize>() {
                            limit = n.clamp(1, 2000);
                        }
                    }
                    _ => {}
                }
            }
        }
        let (profiles, pools, local_ips) = {
            let g = engine.lock().expect("engine mutex poisoned");
            let profs: Vec<openros_firewall::cgnat::CgnatPbaProfile> = g
                .backend()
                .list_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE)
                .iter()
                .map(openros_firewall::cgnat::CgnatPbaProfile::from_row)
                .collect();
            let pools: BTreeMap<String, String> = g
                .backend()
                .list_pools()
                .into_iter()
                .map(|p| (p.name, p.ranges))
                .collect();
            let local_ips: Vec<std::net::Ipv4Addr> = g
                .backend()
                .list_addresses()
                .into_iter()
                .filter(|a| !a.disabled)
                .filter_map(|a| {
                    a.address
                        .split('/')
                        .next()
                        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                })
                .collect();
            (profs, pools, local_ips)
        };
        let mut allocs = Vec::new();
        for p in profiles.iter().filter(|p| !p.disabled) {
            if !filter_prof.is_empty() && p.name != filter_prof {
                continue;
            }
            let (_, mut list, _) =
                openros_firewall::cgnat::compute_profile_pba_with_exclusions(p, &pools, &local_ips);
            allocs.append(&mut list);
            if allocs.len() >= limit {
                allocs.truncate(limit);
                break;
            }
        }
        return HttpResponse::json(200, "OK", &json!({ "allocations": allocs }));
    }

    if menu_path == "ip/cgnat/export.csv" && req.method == "GET" {
        let (profiles, pools, local_ips) = {
            let g = engine.lock().expect("engine mutex poisoned");
            let profs: Vec<openros_firewall::cgnat::CgnatPbaProfile> = g
                .backend()
                .list_generic(openros_firewall::cgnat::CGNAT_PBA_TABLE)
                .iter()
                .map(openros_firewall::cgnat::CgnatPbaProfile::from_row)
                .collect();
            let pools: BTreeMap<String, String> = g
                .backend()
                .list_pools()
                .into_iter()
                .map(|p| (p.name, p.ranges))
                .collect();
            let local_ips: Vec<std::net::Ipv4Addr> = g
                .backend()
                .list_addresses()
                .into_iter()
                .filter(|a| !a.disabled)
                .filter_map(|a| {
                    a.address
                        .split('/')
                        .next()
                        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                })
                .collect();
            (profs, pools, local_ips)
        };
        let csv =
            openros_firewall::cgnat::export_csv_with_exclusions(&profiles, &pools, &local_ips);
        return HttpResponse {
            status: 200,
            reason: "OK",
            content_type: "text/csv; charset=utf-8",
            body: csv.into_bytes(),
            extra_headers: vec![(
                "Content-Disposition".into(),
                "attachment; filename=\"openros-cgnat-pba.csv\"".into(),
            )],
        };
    }

    // System -> Packages -> Check For Updates / Download / Install / Cancel (non-blocking with live progress)
    if menu_path == "system/package/update/status" && req.method == "GET" {
        let st = engine
            .lock()
            .expect("engine mutex poisoned")
            .package_update_state();
        let busy = openros_engine::packages::is_update_job_running();
        let pct = openros_engine::packages::parse_status_percent(&st.status);
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "channel": st.channel,
                "mode": st.mode,
                "check_certificate": st.check_certificate,
                "ip_version": st.ip_version,
                "installed_version": st.installed_version,
                "latest_version": st.latest_version,
                "status": st.status,
                "changelog": st.changelog,
                "state": st.state,
                "busy": busy,
                "progress_pct": pct,
                "download_available": !st.download_url.is_empty(),
            }),
        );
    }

    if menu_path == "system/package/update/action" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"action\":\"check|download|install|cancel\"}"}),
            );
        };
        let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let req_channel = val
            .get("channel")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| matches!(*s, "long-term" | "stable" | "testing" | "development"));

        // Checking is open; anything that changes software, or the channel it comes
        // from, needs the policy right.
        {
            let g = engine.lock().expect("engine mutex poisoned");
            let moves_channel = req_channel.is_some_and(|c| c != g.package_update_state().channel);
            if (action != "check" || moves_channel)
                && !g.actor_has_policy(&actor, openros_auth::Policy::Policy)
            {
                return HttpResponse::json(
                    403,
                    "Forbidden",
                    &json!({"error": 403, "message": "not enough permissions (requires policy)"}),
                );
            }
        }

        if action == "cancel" {
            let _ = openros_engine::packages::cancel_active_update_job();
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut st = g.package_update_state();
            st.state = 0;
            st.status = "Cancelled".into();
            let _ = g.save_package_update_state(&st);
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "status": st.status, "state": st.state, "busy": false}),
            );
        }

        if !matches!(action, "check" | "download" | "install") {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "unsupported action (use check, download, install, or cancel)"}),
            );
        }

        let (paths, mut st, is_mock) = {
            let mut g = engine.lock().expect("engine mutex poisoned");
            let mut st = g.package_update_state();
            if let Some(ch) = req_channel {
                st.channel = ch.to_string();
                let _ = g.save_package_update_state(&st);
            }
            (g.package_paths(), st, g.backend().backend_name() == "mock")
        };

        if is_mock {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "status": st.status, "state": st.state, "busy": false}),
            );
        }

        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if openros_engine::packages::begin_update_job(Arc::clone(&cancel)) {
            if action == "check" {
                st.status = "finding out latest version...".into();
            } else {
                st.state = 2;
                st.status = "starting download...".into();
            }
            {
                let mut g = engine.lock().expect("engine mutex poisoned");
                let _ = g.save_package_update_state(&st);
            }
            let eng = Arc::clone(engine);
            let act = action.to_string();
            let user = actor.clone();
            let mut job_st = st.clone();
            std::thread::spawn(move || {
                let _guard = openros_engine::packages::UpdateJobGuard;
                let mut last_save = std::time::Instant::now() - std::time::Duration::from_secs(1);
                let mut last_state = job_st.state;
                let mut on_progress = |s: &openros_engine::packages::PackageUpdateState| {
                    let phase_changed =
                        s.state != last_state || !s.status.starts_with("downloading:");
                    if phase_changed || last_save.elapsed() >= std::time::Duration::from_millis(400)
                    {
                        last_save = std::time::Instant::now();
                        last_state = s.state;
                        let mut g = eng.lock().expect("engine mutex poisoned");
                        let _ = g.save_package_update_state(s);
                    }
                };
                if act == "check" {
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
                    g.record_log("system,info", format!("{user}: {}", job_st.status));
                } else {
                    let auto_install = act == "install";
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
                            if let Err(e) = g.execute("/system package update install", &user) {
                                job_st.state = 0;
                                job_st.status = format!("ERROR: {e}");
                                let _ = g.save_package_update_state(&job_st);
                            }
                        }
                        Ok(_) => {
                            g.record_log("system,info", format!("{user}: {}", job_st.status));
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
                            g.record_log("system,warning", format!("{user}: {}", job_st.status));
                        }
                    }
                }
            });
        }
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "ok": true,
                "status": st.status,
                "state": st.state,
                "busy": true,
            }),
        );
    }

    // System -> Security & CVE/KEV (Embedded SBOM + Live OSV.dev & CISA KEV Correlator)
    if menu_path == "system/security/sbom" && req.method == "GET" {
        let sbom = read_embedded_sbom();
        return HttpResponse::json(200, "OK", &sbom);
    }

    if menu_path == "system/security/cve-kev" && req.method == "GET" {
        let report = read_cached_cve_kev_report();
        return HttpResponse::json(200, "OK", &report);
    }

    if menu_path == "system/security/cve-kev/scan" && req.method == "POST" {
        let report = run_live_cve_kev_scan();
        return HttpResponse::json(200, "OK", &report);
    }

    // Accel-PPP (BRAS PPPoE Server) live status & actions
    if menu_path == "ppp/accel/status" && req.method == "GET" {
        let (snap, sensitive) = {
            let guard = engine.lock().expect("engine mutex poisoned");
            (
                guard.backend().snapshot(),
                guard.actor_has_policy(&actor, Policy::Sensitive),
            )
        };
        let mut st = openros_engine::accel_ppp::collect_status(&snap);
        if !sensitive {
            st.config_text = openros_engine::accel_ppp::config_without_secrets(snap);
        }
        let sessions = openros_engine::accel_ppp::list_accel_sessions();
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "installed": st.installed,
                "running": st.running,
                "active_servers": st.active_servers,
                "active_sessions": st.active_sessions,
                "stats_text": st.stats_text,
                "config_text": st.config_text,
                "log_tail": st.log_tail,
                "sessions": sessions,
            }),
        );
    }

    if menu_path == "ppp/accel/action" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"action\":\"reload|terminate\"}"}),
            );
        };
        let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let target = val.get("target").and_then(|v| v.as_str()).unwrap_or("");
        let (live, snap) = {
            let g = engine.lock().expect("engine mutex poisoned");
            (
                g.files_dir() == std::path::Path::new("/rw/files"),
                g.backend().snapshot(),
            )
        };
        if !live {
            return HttpResponse::json(
                200,
                "OK",
                &json!({"ok": true, "message": format!("Simulated Accel-PPP action '{action}'")}),
            );
        }
        let res = match action {
            "reload" => openros_engine::accel_ppp::apply_accel_ppp(&snap)
                .map(|_| "Accel-PPP configuration applied & reloaded.".to_string()),
            "terminate" if !target.is_empty() => {
                openros_engine::accel_ppp::terminate_accel_session(target)
                    .map(|_| format!("Session '{target}' terminated."))
            }
            _ => Err("unsupported action (use reload or terminate)".into()),
        };
        return match res {
            Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    // CAPsMAN live status (UDP 5246/5247 daemon + Remote CAPs + Radios + Registrations)
    if menu_path == "caps-man/status" && req.method == "GET" {
        let live = openros_daemons::capsman::read_live_snapshot(std::path::Path::new(
            openros_daemons::capsman::CAPSMAN_STATE_PATH,
        ));
        let (mgr, cap_if_cnt, cfg_cnt, prov_cnt) = {
            let g = engine.lock().expect("engine mutex poisoned");
            let b = g.backend();
            (
                b.list_generic("caps-man/manager")
                    .into_iter()
                    .next()
                    .unwrap_or_default(),
                b.list_generic("caps-man/interface").len(),
                b.list_generic("caps-man/configuration").len(),
                b.list_generic("caps-man/provisioning").len(),
            )
        };
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "enabled": mgr.get("enabled").map(String::as_str) == Some("yes"),
                "ctrl_port": openros_daemons::capsman::CAPSMAN_CTRL_PORT,
                "data_port": openros_daemons::capsman::CAPSMAN_DATA_PORT,
                "cap_interfaces": cap_if_cnt,
                "configurations": cfg_cnt,
                "provisioning_rules": prov_cnt,
                "live": live,
            }),
        );
    }

    if menu_path == "caps-man/remote-cap" && req.method == "GET" {
        let live = openros_daemons::capsman::read_live_snapshot(std::path::Path::new(
            openros_daemons::capsman::CAPSMAN_STATE_PATH,
        ));
        return HttpResponse::json(200, "OK", &json!(live.remote_caps));
    }

    if menu_path == "caps-man/radio" && req.method == "GET" {
        let live = openros_daemons::capsman::read_live_snapshot(std::path::Path::new(
            openros_daemons::capsman::CAPSMAN_STATE_PATH,
        ));
        return HttpResponse::json(200, "OK", &json!(live.radios));
    }

    if menu_path == "caps-man/registration-table" && req.method == "GET" {
        let live = openros_daemons::capsman::read_live_snapshot(std::path::Path::new(
            openros_daemons::capsman::CAPSMAN_STATE_PATH,
        ));
        return HttpResponse::json(200, "OK", &json!(live.registrations));
    }

    if menu_path == "ip/dhcp-relay/reset-counters" && req.method == "POST" {
        if std::path::Path::new("/run").is_dir() {
            let _ = std::fs::write("/run/openros-dhcp-relay-reset", "1\n");
            let _ = std::fs::write("/run/openros-dhcp-relay-counters.tsv", "");
        }
        return HttpResponse::json(200, "OK", &json!({"ok": true}));
    }

    // IP -> Hotspot live hosts, Reset HTML, & 1-step WebFig Hotspot Setup
    if menu_path == "ip/hotspot/hosts" && req.method == "GET" {
        let snap = engine
            .lock()
            .expect("engine mutex poisoned")
            .backend()
            .snapshot();
        let hosts = openros_engine::hotspot::list_live_hosts(&snap.generic_tables);
        return HttpResponse::json(200, "OK", &json!(hosts));
    }

    if menu_path == "ip/hotspot/reset-html" && req.method == "POST" {
        let files_dir = engine
            .lock()
            .expect("engine mutex poisoned")
            .files_dir()
            .to_path_buf();
        return match openros_engine::hotspot::reset_hotspot_html(&files_dir) {
            Ok(p) => HttpResponse::json(200, "OK", &json!({"ok": true, "path": p})),
            Err(e) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e})),
        };
    }

    if menu_path == "ip/hotspot/setup" && req.method == "POST" {
        let Ok(fields) = parse_json_map(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON object body"}),
            );
        };
        let iface = fields
            .get("interface")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ether1".into());
        let local_cidr = fields
            .get("local_address")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "10.5.50.1/24".into());
        let local_ip = local_cidr
            .split('/')
            .next()
            .unwrap_or("10.5.50.1")
            .to_string();
        let pool_ranges = fields
            .get("address_pool")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "10.5.50.2-10.5.50.254".into());
        let dns_name = fields.get("dns_name").cloned().unwrap_or_default();
        let dns_servers = fields
            .get("dns_servers")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "1.1.1.1,8.8.8.8".into());
        let hs_user = fields
            .get("admin_user")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "admin".into());
        let hs_pass = fields.get("admin_password").cloned().unwrap_or_default();
        if hs_pass.trim().is_empty() {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "admin_password is required for hotspot setup and cannot be blank"}),
            );
        }
        let masquerade = fields.get("masquerade").map(String::as_str) != Some("no");

        let mut g = engine.lock().expect("engine mutex poisoned");
        let existing_addrs = g.backend().list_addresses();
        if !existing_addrs
            .iter()
            .any(|a| a.interface == iface && a.address.starts_with(&local_ip))
        {
            let _ = g.execute(
                &format!("/ip address add address={local_cidr} interface={iface}"),
                &actor,
            );
        }
        let pool_name = "hs-pool-1";
        if !g
            .backend()
            .list_generic("ip/pool")
            .iter()
            .any(|p| p.get("name").map(String::as_str) == Some(pool_name))
        {
            let mut m = BTreeMap::new();
            m.insert("name".into(), pool_name.into());
            m.insert("ranges".into(), pool_ranges);
            let _ = g.add_generic_entry("ip/pool", m);
        }
        if masquerade {
            let _ = g.execute(
                &format!(
                    "/ip firewall nat add chain=srcnat src-address={local_cidr} action=masquerade comment=\"masquerade hotspot network\""
                ),
                &actor,
            );
        }
        let _ = g.execute(
            &format!("/ip dns set servers={dns_servers} allow-remote-requests=yes"),
            &actor,
        );

        let prof_name = "hsprof1";
        if !g
            .backend()
            .list_generic(openros_engine::hotspot::HS_PROFILES)
            .iter()
            .any(|p| p.get("name").map(String::as_str) == Some(prof_name))
        {
            let mut m = BTreeMap::new();
            m.insert("name".into(), prof_name.into());
            m.insert("hotspot-address".into(), local_ip.clone());
            m.insert("dns-name".into(), dns_name);
            m.insert("html-directory".into(), "hotspot".into());
            m.insert("login-by".into(), "cookie,http-chap,http-pap".into());
            m.insert("http-cookie-lifetime".into(), "3d".into());
            let _ = g.add_generic_entry(openros_engine::hotspot::HS_PROFILES, m);
        }

        let srv_name = "hotspot1";
        let mut srv = BTreeMap::new();
        srv.insert("name".into(), srv_name.into());
        srv.insert("interface".into(), iface.clone());
        srv.insert("address-pool".into(), pool_name.into());
        srv.insert("profile".into(), prof_name.into());
        srv.insert("addresses-per-mac".into(), "2".into());
        srv.insert("idle-timeout".into(), "5m".into());
        srv.insert("keepalive-timeout".into(), "2m".into());
        srv.insert("disabled".into(), "no".into());
        let _ = g.add_generic_entry(openros_engine::hotspot::HS_SERVERS, srv);

        let mut u = BTreeMap::new();
        u.insert("name".into(), hs_user.clone());
        u.insert("password".into(), hs_pass);
        u.insert("server".into(), "all".into());
        u.insert("profile".into(), "default".into());
        u.insert("disabled".into(), "no".into());
        let _ = g.add_generic_entry(openros_engine::hotspot::HS_USERS, u);

        let files_dir = g.files_dir().to_path_buf();
        g.record_log(
            "hotspot,info",
            format!("Hotspot '{srv_name}' configured on {iface} ({local_cidr})"),
        );
        let snap = (files_dir == std::path::Path::new("/rw/files")).then(|| g.backend().snapshot());
        drop(g);
        let _ = openros_engine::hotspot::reset_hotspot_html(&files_dir);
        if let Some(snap) = snap {
            let _ = openros_firewall::apply_nftables(&snap);
        }
        return HttpResponse::json(
            200,
            "OK",
            &json!({
                "ok": true,
                "server": srv_name,
                "interface": iface,
                "portal_url": format!("http://{local_ip}/hotspot/login"),
                "user": hs_user,
            }),
        );
    }

    // Live RoMON L2 Discovery peers endpoint (EtherType 0x88BF)
    if menu_path == "tool/romon/discover" && req.method == "GET" {
        let peers = openros_daemons::romon::read_romon_peers();
        let neighbors = {
            let guard = engine.lock().expect("engine mutex poisoned");
            guard.backend().list_generic("ip/neighbor")
        };
        let rows: Vec<JsonValue> = peers
            .into_iter()
            .map(|p| {
                let neigh = neighbors.iter().find(|n| {
                    n.get("mac-address")
                        .is_some_and(|m| m.eq_ignore_ascii_case(&p.address))
                });
                let identity = if !p.identity.is_empty() {
                    p.identity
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
                    p.version
                };
                let board = if !p.board.is_empty() {
                    p.board
                } else {
                    neigh
                        .and_then(|n| n.get("board"))
                        .cloned()
                        .unwrap_or_default()
                };
                json!({
                    "address": p.address,
                    "cost": p.cost,
                    "hops": p.hops,
                    "path": p.path.join(","),
                    "l2mtu": p.l2mtu,
                    "identity": identity,
                    "version": version,
                    "board": board,
                    "uptime": format!("{}s", p.uptime_secs),
                    "active": if p.active { "yes" } else { "no" },
                })
            })
            .collect();
        return HttpResponse::json(200, "OK", &JsonValue::Array(rows));
    }

    // Proxy-LB raw haproxy.cfg GET/POST endpoint for WebFig editor
    if menu_path == "tool/proxy-lb/raw-config" {
        if req.method == "GET" {
            let (cfg_path, rendered, sensitive) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let path = openros_engine::proxy_lb::config_path_for(guard.files_dir());
                let s = guard
                    .backend()
                    .list_generic("tool/proxy-lb")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let fe = guard.backend().list_generic("tool/proxy-lb/frontend");
                let be = guard.backend().list_generic("tool/proxy-lb/backend");
                (
                    path,
                    openros_engine::proxy_lb::render_haproxy_cfg(&s, &fe, &be),
                    guard.actor_has_policy(&actor, Policy::Sensitive),
                )
            };
            // A hand-edited file may hold passwords; the generated one does not.
            let content = if sensitive {
                std::fs::read_to_string(&cfg_path).unwrap_or(rendered)
            } else {
                format!("{HIDDEN_MARKER}: manual edits need the sensitive policy\n{rendered}")
            };
            return HttpResponse::json(
                200,
                "OK",
                &json!({"path": cfg_path.display().to_string(), "content": content}),
            );
        }
        if req.method == "POST" {
            let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON {\"content\": \"...\"}"}),
                );
            };
            let Some(content) = val.get("content").and_then(|v| v.as_str()) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "missing 'content' string"}),
                );
            };
            let (cfg_path, enabled, is_mock) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let path = openros_engine::proxy_lb::config_path_for(guard.files_dir());
                let en = guard
                    .backend()
                    .list_generic("tool/proxy-lb")
                    .first()
                    .and_then(|r| r.get("enabled"))
                    .map(String::as_str)
                    == Some("yes");
                (path, en, guard.backend().backend_name() == "mock")
            };
            let res = if is_mock {
                Ok(format!("Validated {} bytes (mock)", content.len()))
            } else {
                openros_engine::proxy_lb::write_and_reload(&cfg_path, content, enabled)
            };
            return match res {
                Ok(msg) => HttpResponse::json(200, "OK", &json!({"ok": true, "message": msg})),
                Err(err) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": err}))
                }
            };
        }
    }

    // Direct command execution endpoint for WebFig Terminal: POST /rest/exec {"command":"..."}
    if menu_path == "exec" && req.method == "POST" {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "expected JSON {\"command\": \"...\"}"}),
            );
        };
        let Some(cmd_line) = val.get("command").and_then(|v| v.as_str()) else {
            return HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": 400, "message": "missing 'command' string"}),
            );
        };
        let res = {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            // [P-07] Use an isolated stateless context for /rest/exec so menu navigation
            // never leaks across WebFig actions or between different users.
            let mut stateless_ctx = Vec::new();
            guard.execute_in_context(&mut stateless_ctx, cmd_line, &actor)
        };
        return match res {
            Ok(out) => HttpResponse::json(200, "OK", &json!({"text": out.text, "rows": out.rows})),
            Err(err) => {
                HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": err}))
            }
        };
    }

    // [A-08] Support GET single item (`/rest/ip/address/*1`), GET query filters (`?k=v`),
    // and `.proplist` (both in GET query string and POST `.../print` JSON body).
    let mut query_filters: Vec<(String, String)> = Vec::new();
    let mut proplist: Option<std::collections::BTreeSet<String>> = None;
    if let Some((_, qs)) = req.path.split_once('?') {
        for pair in qs.split('&').filter(|s| !s.is_empty()) {
            if let Some((rk, rv)) = pair.split_once('=') {
                let k = percent_decode(rk);
                let v = percent_decode(rv);
                if k == ".proplist" {
                    proplist = Some(
                        v.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect(),
                    );
                } else if !k.is_empty() {
                    query_filters.push((k, v));
                }
            }
        }
    }
    let mut single_item_id: Option<String> = None;

    let (cmd, extra_args) = match req.method.as_str() {
        "GET" => {
            let decoded_path = percent_decode(menu_path);
            let is_mutating_segment = decoded_path.split('/').any(|seg| {
                seg.contains('=')
                    || matches!(
                        seg.to_ascii_lowercase().as_str(),
                        "add"
                            | "set"
                            | "unset"
                            | "remove"
                            | "delete"
                            | "enable"
                            | "disable"
                            | "move"
                            | "comment"
                            | "reset"
                            | "reset-counters"
                            | "reset-configuration"
                            | "reboot"
                            | "shutdown"
                            | "upgrade"
                            | "install"
                            | "uninstall"
                            | "upload"
                            | "import"
                            | "restore"
                            | "load"
                            | "save"
                            | "run"
                            | "start"
                            | "stop"
                            | "restart"
                            | "reload"
                            | "kill"
                            | "kick"
                            | "flush"
                            | "clear"
                            | "make-static"
                            | "copy"
                            | "rename"
                            | "renew"
                            | "release"
                            | "force-update"
                            | "send"
                            | "fcc-unlock"
                            | "m2-power-on"
                            | "up"
                            | "down"
                            | "logout"
                    )
            });
            if is_mutating_segment {
                return HttpResponse::json(
                    405,
                    "Method Not Allowed",
                    &json!({
                        "error": 405,
                        "message": "HTTP GET is read-only; use PUT/POST/PATCH/DELETE for mutations"
                    }),
                );
            }
            if let Some((parent, raw_id)) = menu_path.rsplit_once('/')
                && (raw_id.starts_with('*')
                    || raw_id.starts_with("%2A")
                    || raw_id.starts_with("%2a"))
            {
                single_item_id = Some(percent_decode(raw_id));
                (format!("/{parent} print"), Vec::new())
            } else {
                (format!("/{menu_path} print"), Vec::new())
            }
        }
        "PUT" => {
            let Ok(attrs) = parse_json_attrs(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            (format!("/{menu_path} add"), attrs)
        }
        "PATCH" => {
            // RouterOS 7 standard partial update: PATCH /rest/ip/address/*1 -> /ip/address set *1 k=v...
            let Some((parent, raw_id)) = menu_path.rsplit_once('/') else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "PATCH requires item id"}),
                );
            };
            let Ok(mut attrs) = parse_json_attrs(&req.body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            // [P-01] Never wipe a user's password when PATCH /rest/user/<id> sends password:""
            if parent == "user" {
                attrs.retain(|a| a != "password=\"\"" && a != "password=");
            }
            let item_id = percent_decode(raw_id);
            (format!("/{parent} set {item_id}"), attrs)
        }
        "POST" => {
            // Extract `.proplist` from JSON body if present on POST `.../print`
            if menu_path.ends_with("/print")
                && let Ok(JsonValue::Object(obj)) = serde_json::from_slice::<JsonValue>(&req.body)
            {
                if let Some(pl_val) = obj.get(".proplist") {
                    let mut set = std::collections::BTreeSet::new();
                    match pl_val {
                        JsonValue::Array(arr) => {
                            for v in arr {
                                if let Some(s) = v.as_str() {
                                    set.insert(s.trim().to_string());
                                }
                            }
                        }
                        JsonValue::String(s) => {
                            for tok in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                                set.insert(tok.to_string());
                            }
                        }
                        _ => {}
                    }
                    if !set.is_empty() {
                        proplist = Some(set);
                    }
                }
                let mut filtered_attrs = Vec::new();
                for (k, v) in obj {
                    if k == ".proplist" || k == ".query" {
                        continue;
                    }
                    let vs = match v {
                        JsonValue::String(s) => s,
                        JsonValue::Bool(b) => {
                            if b {
                                "yes".into()
                            } else {
                                "no".into()
                            }
                        }
                        other => other.to_string(),
                    };
                    if vs.contains(' ') {
                        filtered_attrs.push(format!("{k}=\"{}\"", vs.replace('"', "\\\"")));
                    } else {
                        filtered_attrs.push(format!("{k}={vs}"));
                    }
                }
                (format!("/{menu_path}"), filtered_attrs)
            } else {
                let Ok(attrs) = parse_json_attrs(&req.body) else {
                    return HttpResponse::json(
                        400,
                        "Bad Request",
                        &json!({"error": 400, "message": "expected JSON object body"}),
                    );
                };
                if menu_path.ends_with("/print")
                    || menu_path.ends_with("/add")
                    || menu_path.ends_with("/set")
                    || menu_path.ends_with("/remove")
                    || menu_path.ends_with("/enable")
                    || menu_path.ends_with("/disable")
                {
                    (format!("/{menu_path}"), attrs)
                } else {
                    (format!("/{menu_path} set"), attrs)
                }
            }
        }
        "DELETE" => {
            if let Some((parent, raw_id)) = menu_path.rsplit_once('/') {
                let item_id = percent_decode(raw_id);
                (format!("/{parent} remove {item_id}"), Vec::new())
            } else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "DELETE requires item id"}),
                );
            }
        }
        _ => {
            return HttpResponse::json(
                405,
                "Method Not Allowed",
                &json!({"error": 405, "message": "method not allowed"}),
            );
        }
    };

    let full_cmd = if extra_args.is_empty() {
        cmd
    } else {
        format!("{cmd} {}", extra_args.join(" "))
    };

    let exec_res = {
        let mut guard = engine.lock().expect("engine mutex poisoned");
        guard.execute(&full_cmd, &actor)
    };

    match exec_res {
        Ok(out) => {
            let project_row = |r: &BTreeMap<String, String>| -> BTreeMap<String, String> {
                // GHSA-2v52-v4c2-932j: Same rule as `handle_generic_rest` and ROSAPI —
                // credentials are write-only and never returned in REST GET responses.
                r.iter()
                    .filter(|(k, _)| {
                        !openros_engine::is_secret_param_key(k)
                            && k.as_str() != "winbox-verifier"
                            && k.as_str() != "ssh-hash"
                    })
                    .filter(|(k, _)| proplist.as_ref().is_none_or(|pl| pl.contains(*k)))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            };
            if let Some(want_id) = single_item_id {
                if let Some(found) = out
                    .rows
                    .iter()
                    .find(|r| r.get(".id").is_some_and(|id| id == &want_id))
                {
                    return HttpResponse::json(200, "OK", &json!(project_row(found)));
                }
                return HttpResponse::json(
                    404,
                    "Not Found",
                    &json!({"error": 404, "message": format!("no such item '{want_id}'")}),
                );
            }
            let payload = if out.rows.len() == 1 && out.rows[0].contains_key("ret") {
                json!(out.rows[0])
            } else {
                let rows: Vec<BTreeMap<String, String>> = out
                    .rows
                    .iter()
                    .filter(|r| {
                        query_filters.iter().all(|(k, v)| {
                            !openros_engine::is_secret_param_key(k)
                                && r.get(k).is_some_and(|rv| rv == v)
                        })
                    })
                    .map(project_row)
                    .collect();
                json!(rows)
            };
            let status = if req.method == "PUT" { 201 } else { 200 };
            let reason = if req.method == "PUT" { "Created" } else { "OK" };
            HttpResponse::json(status, reason, &payload)
        }
        Err(err) => HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": err})),
    }
}

fn sync_routing_if_generic<B: SystemBackend>(engine: &Engine<B>, table: &str) {
    if engine.files_dir() != std::path::Path::new("/rw/files") {
        return;
    }
    if table.starts_with("routing/") || table.starts_with("mpls/") {
        let snap = engine.backend().snapshot();
        let _ = openros_routing::apply_routing_from_tables(&snap.generic_tables);
    } else if table.starts_with("user-manager/") {
        let snap = engine.backend().snapshot();
        let _ = openros_engine::user_manager::sync_freeradius_from_tables(&snap.generic_tables);
    } else if table.starts_with("ip/hotspot") {
        let snap = engine.backend().snapshot();
        let _ = openros_firewall::apply_nftables(&snap);
    }
}

fn validate_generic_rest_fields(
    table: &str,
    fields: &BTreeMap<String, String>,
    require_name: bool,
) -> Result<(), String> {
    let named_um_table = matches!(
        table,
        "user-manager/user"
            | "user-manager/profile"
            | "user-manager/limitation"
            | "user-manager/router"
            | "user-manager/group"
    );
    if named_um_table {
        if let Some(raw_name) = fields.get("name") {
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                return Err(format!("field 'name' is required for '{table}'"));
            }
            if trimmed
                .chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '\''))
            {
                return Err(format!(
                    "field 'name' in '{table}' contains invalid HTML/control characters"
                ));
            }
        } else if require_name {
            return Err(format!("field 'name' is required for '{table}'"));
        }
    }
    Ok(())
}

/// Tables reachable through `/rest/generic/<table>` CRUD. The generic surface exists for
/// WebFig extra-package panels, so it is limited to known RouterOS menus (the embedded
/// 7.24.8 schema plus the core menu registry) and the few WebFig-only tables that have
/// no RouterOS menu of their own. Anything else -- internal bookkeeping tables such as
/// `interface/rename-map`, or invented names -- is refused instead of being created as
/// a new persistent table by any caller holding only the `write` policy.
fn generic_rest_table_allowed(table: &str) -> bool {
    const WEBFIG_ONLY_TABLES: &[&str] = &[
        "container/list",
        "ip/firewall/cgnat-pba",
        "user-manager/group",
        "user-manager/settings",
    ];
    WEBFIG_ONLY_TABLES.contains(&table)
        || openros_model::MENUS.iter().any(|m| m.path == table)
        || openros_model::schema::RouterOsSchema::embedded_7248()
            .menus
            .contains(table)
}

fn handle_generic_rest<B: SystemBackend>(
    method: &str,
    rest_table: &str,
    body: &[u8],
    engine: &Arc<Mutex<Engine<B>>>,
    actor: &str,
) -> HttpResponse {
    // PATCH/DELETE address one row as `<table>/<id>`; every other method addresses
    // the table itself.
    let table = if matches!(method, "PATCH" | "DELETE") {
        rest_table
            .rsplit_once('/')
            .map_or(rest_table, |(table, _id)| table)
    } else {
        rest_table
    };
    if !generic_rest_table_allowed(table) {
        return HttpResponse::json(
            404,
            "Not Found",
            &json!({"error": 404, "message": format!("no such table '{table}'")}),
        );
    }
    match method {
        "GET" => {
            let (mut rows, live, hide_env_values) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic(rest_table),
                    guard.files_dir() == std::path::Path::new("/rw/files"),
                    rest_table == "container/envs"
                        && !guard.actor_has_policy(actor, Policy::Sensitive),
                )
            };
            // Never echo credential-shaped fields back over REST on ANY table -- this project's
            // security model treats passwords, pre-shared keys, private keys, API tokens, etc.
            // as write-only everywhere (matching real RouterOS, which hides `/ppp secret`,
            // WireGuard `private-key`, and similar on read too). Checked by field name alone
            // (`openros_engine::is_secret_param_key`, the same denylist `/log` entries are
            // already redacted against), not per-table, so a new table with a secret-shaped
            // field is covered automatically instead of needing its own special case.
            for r in &mut rows {
                if hide_env_values {
                    r.remove("value");
                }
                let secret_keys: Vec<String> = r
                    .keys()
                    .filter(|k| openros_engine::is_secret_param_key(k))
                    .cloned()
                    .collect();
                for k in secret_keys {
                    r.remove(&k);
                }
            }
            if rest_table == "user" {
                // [A-02] `winbox-verifier` and `ssh-hash` are irreversible auth credentials and
                // aren't secret-key-shaped by name -- keep hiding them explicitly.
                for r in &mut rows {
                    r.remove("winbox-verifier");
                    r.remove("ssh-hash");
                }
            }
            if rest_table == "ip/dhcp-relay" {
                let live_cnt = openros_daemons::dhcp_server::read_relay_counters_tsv(
                    std::path::Path::new("/run/openros-dhcp-relay-counters.tsv"),
                );
                for r in &mut rows {
                    let name = r.get("name").cloned().unwrap_or_default();
                    let (reqs, reps) = live_cnt.get(&name).copied().unwrap_or((0, 0));
                    r.insert("requests".into(), reqs.to_string());
                    r.insert("responses".into(), reps.to_string());
                }
            }
            if rest_table == "container/list" && live {
                let crun_states = openros_engine::container::live_crun_states();
                for r in &mut rows {
                    if let Some(name) = r.get("name").cloned() {
                        let cname = openros_engine::container::safe_container_name(&name);
                        if let Some((st, _)) = crun_states.get(&cname) {
                            r.insert("status".into(), st.clone());
                        } else if let Some(rt) = openros_engine::container::get_runtime_state(&name)
                        {
                            r.insert("status".into(), rt.status);
                        }
                    }
                }
            }
            HttpResponse::json(200, "OK", &json!(rows))
        }
        "PUT" => {
            let Ok(mut fields) = parse_json_map(body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            if let Err(msg) = validate_generic_rest_fields(rest_table, &fields, true) {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": msg}),
                );
            }
            if matches!(
                rest_table,
                "system/scheduler" | "system/script" | "tool/traffic-monitor" | "tool/netwatch"
            ) {
                fields.insert("owner".into(), actor.to_string());
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.add_generic_entry(rest_table, fields) {
                Ok(id) => {
                    sync_routing_if_generic(&guard, rest_table);
                    HttpResponse::json(201, "Created", &json!({"ret": id}))
                }
                Err(e) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
                }
            }
        }
        "POST" => {
            // Singleton update on generic table
            let Ok(mut fields) = parse_json_map(body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            if let Err(msg) = validate_generic_rest_fields(rest_table, &fields, true) {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": msg}),
                );
            }
            if matches!(
                rest_table,
                "system/scheduler" | "system/script" | "tool/traffic-monitor" | "tool/netwatch"
            ) {
                fields.insert("owner".into(), actor.to_string());
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let mut merged = guard
                .backend()
                .list_generic(rest_table)
                .into_iter()
                .next()
                .unwrap_or_default();
            merged.remove(".id");
            for (k, v) in fields {
                merged.insert(k, v);
            }
            match guard.set_generic_singleton(rest_table, merged) {
                Ok(()) => {
                    sync_routing_if_generic(&guard, rest_table);
                    HttpResponse::json(200, "OK", &json!({"ok": true}))
                }
                Err(e) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
                }
            }
        }
        "PATCH" => {
            let Some((table, raw_id)) = rest_table.rsplit_once('/') else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "PATCH requires item id"}),
                );
            };
            let Ok(mut fields) = parse_json_map(body) else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "expected JSON object body"}),
                );
            };
            if let Err(msg) = validate_generic_rest_fields(table, &fields, false) {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": msg}),
                );
            }
            if matches!(
                table,
                "system/scheduler" | "system/script" | "tool/traffic-monitor" | "tool/netwatch"
            ) {
                fields.insert("owner".into(), actor.to_string());
            }
            let id = percent_decode(raw_id);
            let mut guard = engine.lock().expect("engine mutex poisoned");
            if table == "user"
                && let Some(new_group) = fields.get("group")
            {
                let target_row = guard.backend().list_generic("user").into_iter().find(|r| {
                    r.get(".id").map(String::as_str) == Some(id.as_str())
                        || r.get("name").map(String::as_str) == Some(id.as_str())
                });
                if let Some(row) = target_row
                    && row.get("name").map(String::as_str) == Some(actor)
                    && row.get("group").map(String::as_str) != Some(new_group.as_str())
                {
                    return HttpResponse::json(
                        403,
                        "Forbidden",
                        &json!({
                            "error": 403,
                            "message": "cannot change group of currently logged-in user"
                        }),
                    );
                }
            }
            match guard.set_generic_entry(table, &id, fields) {
                Ok(()) => {
                    sync_routing_if_generic(&guard, table);
                    HttpResponse::json(200, "OK", &json!({"ok": true}))
                }
                Err(e) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
                }
            }
        }
        "DELETE" => {
            let Some((table, raw_id)) = rest_table.rsplit_once('/') else {
                return HttpResponse::json(
                    400,
                    "Bad Request",
                    &json!({"error": 400, "message": "DELETE requires item id"}),
                );
            };
            let id = percent_decode(raw_id);
            let mut guard = engine.lock().expect("engine mutex poisoned");
            // [I-05] Stop running container and remove its bundle directory before deleting row
            if table == "container/list"
                && let Some(existing) = guard.backend().list_generic(table).into_iter().find(|r| {
                    r.get(".id").map(String::as_str) == Some(id.as_str())
                        || r.get("name").map(String::as_str) == Some(id.as_str())
                })
                && let Some(name) = existing.get("name")
            {
                let root_dir = openros_engine::container::resolve_root_dir(
                    name,
                    existing.get("root-dir").map(String::as_str).unwrap_or(""),
                );
                if guard.backend().backend_name() != "mock" {
                    openros_engine::container::stop_container(name, &root_dir);
                    let _ = std::fs::remove_dir_all(&root_dir);
                }
            }
            match guard.remove_generic_entry(table, &id) {
                Ok(()) => {
                    sync_routing_if_generic(&guard, table);
                    HttpResponse::json(200, "OK", &json!({"ok": true}))
                }
                Err(e) => {
                    HttpResponse::json(400, "Bad Request", &json!({"error": 400, "message": e}))
                }
            }
        }
        _ => HttpResponse::json(
            405,
            "Method Not Allowed",
            &json!({"error": 405, "message": "method not allowed"}),
        ),
    }
}

fn parse_json_attrs(body: &[u8]) -> Result<Vec<String>, ()> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let val: JsonValue = serde_json::from_slice(body).map_err(|_| ())?;
    let obj = val.as_object().ok_or(())?;
    let mut args = Vec::new();
    for (k, v) in obj {
        let s = match v {
            JsonValue::String(s) => s.clone(),
            JsonValue::Bool(b) => if *b { "yes" } else { "no" }.into(),
            JsonValue::Number(n) => n.to_string(),
            _ => continue,
        };
        let quoted = if !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c == '"') {
            s
        } else {
            format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
        };
        args.push(format!("{k}={quoted}"));
    }
    Ok(args)
}

/// Whether one `/ppp/secret` row accepts an SSTP login attempt.
fn sstp_secret_accepts(secret: &BTreeMap<String, String>, user: &str, pass: &str) -> bool {
    // An account without a password is left out of the PPP login files
    // because the servers would not treat it as disabled; SSTP checks the
    // table directly, so it has to refuse that account itself instead of
    // matching an empty PAP password against the missing field.
    let stored = secret.get("password").map(String::as_str).unwrap_or("");
    secret.get("disabled").map(String::as_str) != Some("yes")
        && secret.get("name").map(String::as_str) == Some(user)
        && !stored.is_empty()
        && stored == pass
        && matches!(
            secret.get("service").map(String::as_str).unwrap_or("any"),
            "any" | "" | "sstp"
        )
}

/// Lockout key for SSTP callers, kept apart from the management-login key
/// for the same address: an internet-facing SSTP guessing run behind a
/// shared NAT must not also lock that address out of WinBox/REST, and the
/// other way round. Loopback is exempt, as it is for management logins.
fn sstp_lockout_key(caller: &str) -> Option<String> {
    if caller.is_empty() || caller == "127.0.0.1" || caller == "::1" {
        None
    } else {
        Some(format!("sstp:{caller}"))
    }
}

fn sstp_caller_locked(auth: &Mutex<AuthStore>, caller: &str) -> bool {
    sstp_lockout_key(caller).is_some_and(|key| {
        auth.lock()
            .expect("auth mutex poisoned")
            .is_ip_locked(&key)
            .is_some()
    })
}

fn sstp_record_auth_result(auth: &Mutex<AuthStore>, caller: &str, valid: bool) {
    if let Some(key) = sstp_lockout_key(caller) {
        let mut guard = auth.lock().expect("auth mutex poisoned");
        if valid {
            guard.record_login_success(&key);
        } else {
            guard.record_login_failure(&key);
        }
    }
}

/// Authenticate an SSTP user against `/ppp/secret` + allocate an IP from `/ip/pool`
/// and handle the MS-SSTP duplex tunnel over an already TLS-terminated stream.
pub async fn handle_sstp_connection<S, B>(
    mut stream: S,
    initial_trailing: &[u8],
    peer_addr: String,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: SystemBackend + 'static,
{
    let (enabled, default_profile, mtu) = {
        let g = engine.lock().expect("engine mutex poisoned");
        let row = g
            .backend()
            .list_generic("interface/sstp-server/server")
            .into_iter()
            .next()
            .unwrap_or_default();
        (
            row.get("enabled").map(String::as_str) == Some("yes"),
            row.get("default-profile")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "default".into()),
            row.get("max-mtu")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(1500),
        )
    };
    if !enabled {
        send(
            &mut stream,
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
        )
        .await?;
        return Ok(());
    }

    let eng_auth = Arc::clone(&engine);
    let eng_clean = Arc::clone(&engine);
    openros_daemons::sstp::serve_sstp_session(
        stream,
        initial_trailing,
        peer_addr,
        mtu,
        move |user, pass, caller| {
            let snap = {
                let g = eng_auth.lock().expect("engine mutex poisoned");
                g.backend().snapshot()
            };
            let secrets = snap
                .generic_tables
                .get("ppp/secret")
                .cloned()
                .unwrap_or_default();
            // Same brute-force lockout as the management logins (5 failures
            // lock the caller for 5 minutes): SSTP faces the internet, so
            // PAP password guesses must not be unlimited. A locked caller
            // is refused before the password is even compared.
            if sstp_caller_locked(&auth, caller) {
                return Err("authentication failed".into());
            }
            let valid = secrets.iter().any(|s| sstp_secret_accepts(s, user, pass));
            sstp_record_auth_result(&auth, caller, valid);
            if !valid {
                return Err("authentication failed".into());
            }
            let (local_ip, remote_ip, pool_name, dns_servers) =
                openros_engine::allocate_ppp_session_ips(&snap, user, "sstp", &default_profile)?;
            let now_epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let sid = format!("*SSTP_{user}_{now_epoch}");
            openros_engine::register_active_ppp_session(openros_engine::PppActiveSession {
                id: sid.clone(),
                name: user.to_string(),
                service: "sstp".into(),
                caller_id: caller.to_string(),
                encoding: "TLS1.2-AES256-GCM".into(),
                address: remote_ip.to_string(),
                local_address: local_ip.to_string(),
                interface: format!("sstp-{user}"),
                pool: pool_name.unwrap_or_default(),
                started_epoch: now_epoch,
                session_id: (now_epoch & 0xFFFF_FFFF) as u32,
                pid: 0,
                radius: false,
                comment: String::new(),
            });
            if let Ok(mut g) = eng_auth.lock() {
                g.record_log(
                    "ppp,info",
                    format!("sstp user '{user}' logged in from {caller}, assigned {remote_ip}"),
                );
            }
            Ok(openros_daemons::sstp::SstpAuthLease {
                username: user.to_string(),
                local_ip,
                remote_ip,
                dns_servers,
                session_id: sid,
            })
        },
        move |lease| {
            let _ = openros_engine::disconnect_active_ppp_session(&lease.session_id);
            if let Ok(mut g) = eng_clean.lock() {
                g.record_log(
                    "ppp,info",
                    format!(
                        "sstp user '{}' logged out, released {}",
                        lease.username, lease.remote_ip
                    ),
                );
            }
        },
    )
    .await
}

/// A plaintext client from the network on a router that wants HTTPS: the hotspot pages and the
/// captive portal redirects work, everything else is told where to go. No login is read.
async fn handle_hotspot_only<S, B>(
    mut stream: S,
    peer_addr: String,
    engine: Arc<Mutex<Engine<B>>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: SystemBackend + 'static,
{
    const MAX_FORM: usize = 8 * 1024;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    // The whole request has one limit: a client sending a byte at a time cannot keep the slot.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let request = loop {
        let wait = std::time::Duration::from_secs(10)
            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if wait.is_zero() {
            return Ok(());
        }
        let n = match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return Ok(()),
        };
        raw.extend_from_slice(&chunk[..n]);
        if raw.len() > MAX_FORM {
            return Ok(());
        }
        if let Some(req) = parse_http_request(&raw) {
            let expected = req
                .headers
                .get("content-length")
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if req.body.len() >= expected {
                break req;
            }
        }
    };
    let mut request = request;
    request
        .headers
        .insert("x-openros-peer-ip".into(), peer_addr);
    request
        .headers
        .insert("x-openros-service".into(), "www".into());
    let path_only = request.path.split('?').next().unwrap_or(&request.path);
    let reply = handle_captive_portal_http(&request, path_only, &engine).unwrap_or_else(|| {
        HttpResponse::json(
            403,
            "Forbidden",
            &json!({"error": 403, "message": "plain HTTP management is not accepted from the network; use https:// (www-ssl) instead"}),
        )
    });
    tokio::time::timeout_at(deadline, async {
        stream.write_all(&reply.to_wire_bytes()).await?;
        stream.flush().await
    })
    .await
    .unwrap_or(Ok(()))
}

async fn handle_conn<S, B>(
    mut stream: S,
    peer_addr: String,
    service_name: &'static str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    B: SystemBackend + 'static,
{
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut expected_total: Option<usize> = None;
    let max_bytes = MAX_HTTP_BYTES;
    const MAX_HEADER_BYTES: usize = 32 * 1024;
    const MAX_PREAUTH_BODY_BYTES: usize = 64 * 1024;

    // Cleared only for a large body whose credentials have been checked.
    let mut deadline = Some(tokio::time::Instant::now() + PRE_AUTH_LIMIT);

    while raw.len() < max_bytes {
        let mut wait = std::time::Duration::from_secs(15);
        if let Some(end) = deadline {
            wait = wait.min(end.saturating_duration_since(tokio::time::Instant::now()));
            if wait.is_zero() {
                return Ok(());
            }
        }
        // OR-17: Enforce read timeout so slowloris/stalled clients cannot hold FDs forever.
        let n = match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
            Ok(Ok(n)) => n,
            _ => return Ok(()),
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if expected_total.is_none() && raw.len() > MAX_HEADER_BYTES {
            let resp = HttpResponse::json(
                431,
                "Request Header Fields Too Large",
                &json!({"error": 431, "message": "HTTP headers exceed 32 KiB limit"}),
            );
            let _ = send(&mut stream, &resp.to_wire_bytes()).await;
            return Ok(());
        }
        if expected_total.is_none()
            && let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            if raw.starts_with(b"SSTP_DUPLEX_POST ") {
                let trailing = raw[hdr_end + 4..].to_vec();
                return handle_sstp_connection(stream, &trailing, peer_addr, engine, auth).await;
            }
            let head = String::from_utf8_lossy(&raw[..hdr_end]);
            let declared_len = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            });
            let mut request_line = head.lines().next().unwrap_or("").split_whitespace();
            if request_line.next() == Some("POST")
                && request_line.next().is_some_and(is_upload_path)
            {
                let Some(mut req) = parse_http_request(&raw[..hdr_end + 4]) else {
                    break;
                };
                req.headers
                    .insert("x-openros-peer-ip".into(), peer_addr.clone());
                req.headers
                    .insert("x-openros-service".into(), service_name.into());
                let early = &raw[hdr_end + 4..];
                let resp = receive_upload(&mut stream, &req, early, declared_len, &engine, &auth)
                    .await
                    .unwrap_or_else(|refusal| refusal);
                send(&mut stream, &resp.to_wire_bytes()).await?;
                if resp.status != 200 {
                    // Closing with unread data resets the connection before the reply arrives.
                    let _ = stream.shutdown().await;
                    let mut sink = [0u8; 8192];
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
                    })
                    .await;
                }
                return Ok(());
            }
            let clen = declared_len.unwrap_or(0);
            // OR-18: Reject large unauthenticated /rest/ bodies BEFORE allocating or reading them.
            let is_rest_req = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .is_some_and(|p| p.starts_with("/rest/"));
            if is_rest_req && clen > MAX_PREAUTH_BODY_BYTES {
                let auth_hdr = head.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_string())
                });
                let preauth_ok =
                    auth_hdr
                        .as_deref()
                        .and_then(decode_basic_auth)
                        .is_some_and(|(u, p)| {
                            // OR-36: Verify password outside `AuthStore` mutex.
                            let lookup = {
                                let guard = auth.lock().expect("auth mutex poisoned");
                                if guard.is_ip_locked(&peer_addr).is_some() {
                                    Err("locked".to_string())
                                } else {
                                    guard.lookup_credentials(&u, &p, Policy::RestApi)
                                }
                            };
                            if matches!(&lookup, Err(e) if e == "locked") {
                                return false;
                            }
                            let ok = match lookup {
                                Ok((_, hash)) => openros_auth::verify_password_repeated(&p, &hash),
                                Err(_) => {
                                    if !p.is_empty() {
                                        openros_auth::dummy_verify_password(&p);
                                    }
                                    false
                                }
                            };
                            // A guess refused here never reaches the normal login path.
                            if !ok {
                                auth.lock()
                                    .expect("auth mutex poisoned")
                                    .record_login_failure(&peer_addr);
                            }
                            ok
                        });
                if preauth_ok {
                    deadline = None;
                }
                if !preauth_ok {
                    let resp = HttpResponse::unauthorized();
                    let _ = send(&mut stream, &resp.to_wire_bytes()).await;
                    return Ok(());
                }
            }
            let total = hdr_end + 4 + clen;
            // OR-51: Reject oversized payloads upfront with 413 instead of silently truncating.
            if total > max_bytes {
                let resp = HttpResponse::json(
                    413,
                    "Payload Too Large",
                    &json!({"error": 413, "message": format!("payload exceeds {} byte limit", max_bytes)}),
                );
                let _ = send(&mut stream, &resp.to_wire_bytes()).await;
                return Ok(());
            }
            expected_total = Some(total);
        }
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            break;
        }
    }
    // OR-51: Never process a truncated request body if the client disconnected early.
    if let Some(total) = expected_total
        && raw.len() < total
    {
        let resp = HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": 400, "message": "incomplete request body (connection closed before Content-Length bytes received)"}),
        );
        let _ = send(&mut stream, &resp.to_wire_bytes()).await;
        return Ok(());
    }
    if raw.is_empty() {
        return Ok(());
    }
    let resp = match parse_http_request(&raw) {
        Some(mut req) => {
            req.headers
                .insert("x-openros-peer-ip".into(), peer_addr.clone());
            req.headers
                .insert("x-openros-service".into(), service_name.into());
            let path_only = req.path.split('?').next().unwrap_or(&req.path);
            if req.method == "POST" && path_only == "/rest/exec/stream" {
                return handle_streaming_exec(&req, &mut stream, &engine, &auth).await;
            }
            handle_http_request(&req, &engine, &auth)
        }
        None => HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": 400, "message": "malformed HTTP request"}),
        ),
    };
    send(&mut stream, &resp.to_wire_bytes()).await
}

struct ChildKillGuard(Arc<Mutex<Option<std::process::Child>>>);

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.0.lock()
            && let Some(mut c) = g.take()
        {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

async fn write_http_chunk<S: AsyncWriteExt + Unpin>(stream: &mut S, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let mut frame = format!("{:x}\r\n", data.len()).into_bytes();
    frame.extend_from_slice(data);
    frame.extend_from_slice(b"\r\n");
    send(stream, &frame).await
}

/// Write and flush, giving up on a peer that stops reading. TLS holds data back until the flush, so
/// both are under the limit; the limit applies per piece, so a slow download still completes.
async fn send<S: AsyncWriteExt + Unpin>(stream: &mut S, data: &[u8]) -> io::Result<()> {
    for piece in data.chunks(16 * 1024) {
        tokio::time::timeout(WRITE_STALL_LIMIT, async {
            stream.write_all(piece).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    }
    Ok(())
}

/// `true` when `/rest/exec/stream` will stream `cmd` live instead of returning one result.
fn exec_is_live(cmd: &str, is_mock: bool) -> bool {
    !is_mock
        && (openros_engine::packages::parse_update_stream_action(cmd, &[]).is_some()
            || openros_cli::parse_streaming_command(cmd, &[]).is_some())
}

async fn handle_streaming_exec<B: SystemBackend + 'static, S: AsyncWriteExt + Unpin>(
    req: &HttpRequest,
    stream: &mut S,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<AuthStore>>,
) -> io::Result<()> {
    // This endpoint does not go through `handle_http_request`, so it repeats its Host check.
    if let Err(resp) = validate_host_and_origin(req, engine) {
        stream.write_all(&resp.to_wire_bytes()).await?;
        return stream.flush().await;
    }
    let actor = match authorize_rest_request(req, engine, auth, true) {
        Ok(canonical) => canonical,
        Err(resp) => {
            return send(stream, &resp.to_wire_bytes()).await;
        }
    };
    if req.headers.get("x-openros-request").map(String::as_str) != Some("1") {
        let resp = HttpResponse::json(
            403,
            "Forbidden",
            &json!({"error": 403, "message": "Missing X-OpenROS-Request header"}),
        );
        return send(stream, &resp.to_wire_bytes()).await;
    }
    let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
        let resp = HttpResponse::json(
            400,
            "Bad Request",
            &json!({"error": 400, "message": "expected JSON {\"command\":\"...\"}"}),
        );
        return send(stream, &resp.to_wire_bytes()).await;
    };
    let cmd = val
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let is_mock = {
        let g = engine.lock().expect("engine mutex poisoned");
        g.backend().backend_name() == "mock"
    };
    // Downloading and installing go through the policy check of the engine: without the
    // right, the command is left to it and answered with its refusal.
    let may_change_software = engine
        .lock()
        .expect("engine mutex poisoned")
        .actor_has_policy(&actor, openros_auth::Policy::Policy);
    // Live commands (ping, torch, package downloads) keep scrolling; everything else is a
    // finished result that WebFig may show one screen at a time.
    let live_hdr = if exec_is_live(&cmd, is_mock) {
        "X-OpenROS-Live: 1\r\n"
    } else {
        ""
    };
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\n{live_hdr}Connection: close\r\n\r\n"
    );
    send(stream, hdr.as_bytes()).await?;
    if !is_mock
        && let Some(action) = openros_engine::packages::parse_update_stream_action(&cmd, &[])
        && (may_change_software || action == "check")
    {
        let is_check = action == "check";
        let is_install = action == "install";
        let (paths, mut st) = {
            let g = engine.lock().expect("engine mutex poisoned");
            (g.package_paths(), g.package_update_state())
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let eng = Arc::clone(engine);
        let user = actor.clone();
        std::thread::spawn(move || {
            let mut last_sent = String::new();
            let mut on_progress = |s: &openros_engine::packages::PackageUpdateState| {
                if s.status != last_sent {
                    last_sent = s.status.clone();
                    let _ = tx.send(format!("  status: {}\n", s.status));
                    let mut g = eng.lock().expect("engine mutex poisoned");
                    let _ = g.save_package_update_state(s);
                }
            };
            if is_check {
                match openros_engine::packages::check_for_updates_with_progress(
                    &mut st,
                    &mut on_progress,
                ) {
                    Ok(_) => {
                        let _ = tx.send(format!(
                            "  installed-version: {}\n     latest-version: {}\n",
                            st.installed_version, st.latest_version
                        ));
                    }
                    Err(e) => {
                        let _ = tx.send(format!("error: {e}\n"));
                    }
                }
            } else {
                let res = openros_engine::packages::download_update_with_progress(
                    &paths,
                    &mut st,
                    None,
                    &mut on_progress,
                );
                let mut g = eng.lock().expect("engine mutex poisoned");
                let _ = g.save_package_update_state(&st);
                match res {
                    Ok(p) if is_install => {
                        let _ = tx.send(format!("staged: {}\n", p.display()));
                        match g.execute("/system package update install", &user) {
                            Ok(out) => {
                                let _ = tx.send(out.text);
                            }
                            Err(e) => {
                                let _ = tx.send(format!("error: {e}\n"));
                            }
                        }
                    }
                    Ok(p) => {
                        let _ = tx.send(format!("staged: {}\n", p.display()));
                    }
                    Err(e) => {
                        let _ = tx.send(format!("error: {e}\n"));
                    }
                }
            }
        });
        while let Some(line) = rx.recv().await {
            if write_http_chunk(stream, line.as_bytes()).await.is_err() {
                return Ok(());
            }
        }
    } else if !is_mock
        && let Some((program, args)) = openros_cli::parse_streaming_command(&cmd, &[])
    {
        // OR-20: Enforce Policy::Write + Policy::Policy before spawning shell escape (`!cmd` / `sh`).
        let allowed_stream = {
            let guard = auth.lock().expect("auth mutex poisoned");
            if program == "sh" {
                guard.has_policy(&actor, Policy::Write) && guard.has_policy(&actor, Policy::Policy)
            } else if matches!(program.as_str(), "iperf3" | "openros-pkg") {
                guard.has_policy(&actor, Policy::Write)
            } else {
                guard.has_policy(&actor, Policy::Read)
            }
        };
        if !allowed_stream {
            let _ = write_http_chunk(stream, b"error: not enough permissions\n").await;
            let _ = send(stream, b"0\r\n\r\n").await;
            return Ok(());
        }
        use std::io::Read;
        use std::process::{Command, Stdio};

        let (run_prog, run_args) = openros_cli::wrap_with_pty(&program, &args);
        match Command::new(&run_prog)
            .args(&run_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(mut child) => {
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                let child_arc = Arc::new(Mutex::new(Some(child)));
                let _guard = ChildKillGuard(Arc::clone(&child_arc));
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

                if let Some(mut out) = stdout {
                    let tx_out = tx.clone();
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 512];
                        while let Ok(n) = out.read(&mut buf) {
                            if n == 0 || tx_out.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    });
                }
                if let Some(mut err) = stderr {
                    let tx_err = tx;
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 512];
                        while let Ok(n) = err.read(&mut buf) {
                            if n == 0 || tx_err.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    });
                } else {
                    drop(tx);
                }

                while let Some(chunk) = rx.recv().await {
                    if write_http_chunk(stream, &chunk).await.is_err() {
                        return Ok(());
                    }
                }
            }
            Err(e) => {
                let msg = format!("error: failed to run {program}: {e}\n");
                let _ = write_http_chunk(stream, msg.as_bytes()).await;
            }
        }
    } else if !cmd.is_empty() {
        let out_text = {
            let mut g = engine.lock().expect("engine mutex poisoned");
            match g.execute(&cmd, &actor) {
                Ok(out) => out.text,
                Err(e) => format!("error: {e}\n"),
            }
        };
        if !out_text.is_empty() {
            let _ = write_http_chunk(stream, out_text.as_bytes()).await;
        }
    }

    send(stream, b"0\r\n\r\n").await
}

/// Start the async HTTP/HTTPS REST + WebFig server.
pub async fn serve_async<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    tls: Option<Arc<ServerConfig>>,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let acceptor = tls.map(TlsAcceptor::from);
    // OR-17: Cap concurrent HTTP/HTTPS connections and recover on transient accept errors (EMFILE/ENFILE).
    let limiter = ConnLimiter::default();
    eprintln!(
        "openros-rest ({}) listening on {addr}",
        if acceptor.is_some() { "HTTPS" } else { "HTTP" }
    );
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("openros-rest accept error: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = limiter.try_acquire(peer.ip()) else {
            drop(stream);
            continue;
        };
        // Plaintext HTTP (www) on non-loopback is denied unless the operator opted in or
        // scoped `/ip service www address=`; HTTPS (www-ssl) keeps its per-request ACL.
        // A new router still serves the hotspot pages to those it denies.
        let mut hotspot_only = false;
        if acceptor.is_none() {
            let (listed, open, tls_only) = {
                let g = engine.lock().expect("engine mutex poisoned");
                let svcs = g.backend().list_generic("ip/service");
                let tls_only = g.management_tls_only();
                (
                    openros_engine::service_allows_peer(&svcs, "www", peer.ip()),
                    openros_engine::plaintext_lan_allowed(&svcs, "www", peer.ip(), tls_only),
                    tls_only,
                )
            };
            if !listed || (!open && !tls_only) {
                drop(stream);
                continue;
            }
            hotspot_only = !open;
        }
        let peer_ip = peer.ip().to_string();
        let engine = Arc::clone(&engine);
        let auth = Arc::clone(&auth);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(acc) = acceptor {
                if let Ok(Ok(tls_stream)) =
                    tokio::time::timeout(std::time::Duration::from_secs(10), acc.accept(stream))
                        .await
                {
                    let _ = handle_conn(tls_stream, peer_ip, "www-ssl", engine, auth).await;
                }
            } else if hotspot_only {
                let _ = handle_hotspot_only(stream, peer_ip, engine).await;
            } else {
                let _ = handle_conn(stream, peer_ip, "www", engine, auth).await;
            }
        });
    }
}

const EMBEDDED_SBOM_PATHS: &[&str] = &["/etc/openros/sbom.json", "build/sbom.cdx.json"];
const CVE_KEV_CACHE_PATHS: &[&str] = &[
    "/rw/etc/openros/cve-kev-cache.json",
    "website/assets/security-status.json",
];

fn read_embedded_sbom() -> JsonValue {
    for p in EMBEDDED_SBOM_PATHS {
        if let Ok(raw) = std::fs::read_to_string(p)
            && let Ok(v) = serde_json::from_str::<JsonValue>(&raw)
        {
            return v;
        }
    }
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "operating-system",
                "name": "OpenROS-Rust",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "summary": { "total": 0, "kernel": 1, "system": 0, "rust": 0 }
        },
        "components": []
    })
}

fn read_cached_cve_kev_report() -> JsonValue {
    for p in CVE_KEV_CACHE_PATHS {
        if let Ok(raw) = std::fs::read_to_string(p)
            && let Ok(v) = serde_json::from_str::<JsonValue>(&raw)
        {
            return v;
        }
    }
    let sbom = read_embedded_sbom();
    let sbom_summary = sbom
        .pointer("/metadata/summary")
        .cloned()
        .unwrap_or_else(|| json!({"total": 0, "kernel": 1, "system": 0, "rust": 0}));
    json!({
        "scanned_at": JsonValue::Null,
        "openros_version": env!("CARGO_PKG_VERSION"),
        "sbom_summary": sbom_summary,
        "kev_catalog": { "loaded": false, "count": 0 },
        "summary": {
            "total_findings": 0,
            "kev_count": 0,
            "critical_count": 0,
            "high_count": 0,
            "recommended_rebuild_modes": [],
            "status": "NOT_SCANNED"
        },
        "findings": []
    })
}

fn curl_json(url: &str, post_body: Option<&[u8]>) -> Result<JsonValue, String> {
    let body = openros_engine::fetch_https(url, post_body)?;
    serde_json::from_slice(&body).map_err(|e| format!("invalid JSON from {url}: {e}"))
}

fn run_live_cve_kev_scan() -> JsonValue {
    let sbom = read_embedded_sbom();
    let comps = sbom
        .get("components")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let sbom_summary = sbom
        .pointer("/metadata/summary")
        .cloned()
        .unwrap_or_else(|| json!({"total": comps.len(), "kernel": 1, "system": 0, "rust": 0}));

    // 1. Fetch official CISA KEV catalog
    let mut kev_map: BTreeMap<String, JsonValue> = BTreeMap::new();
    let kev_meta = match curl_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        None,
    ) {
        Ok(v) => {
            if let Some(arr) = v.get("vulnerabilities").and_then(|a| a.as_array()) {
                for item in arr {
                    if let Some(cve) = item.get("cveID").and_then(|s| s.as_str()) {
                        kev_map.insert(cve.to_string(), item.clone());
                    }
                }
            }
            json!({
                "loaded": true,
                "catalog_version": v.get("catalogVersion").and_then(|s| s.as_str()).unwrap_or(""),
                "date_released": v.get("dateReleased").and_then(|s| s.as_str()).unwrap_or(""),
                "count": kev_map.len()
            })
        }
        Err(e) => json!({ "loaded": false, "error": e, "count": 0 }),
    };

    // 2. Query OSV.dev batch API for all SBOM components
    let mut query_items: Vec<(JsonValue, JsonValue)> = Vec::new();
    for c in &comps {
        let eco = c.get("ecosystem").and_then(|s| s.as_str()).unwrap_or("");
        let name = c.get("name").and_then(|s| s.as_str()).unwrap_or("");
        let ver = c.get("version").and_then(|s| s.as_str()).unwrap_or("");
        if ver.is_empty() || eco.is_empty() || eco == "GIT" {
            continue;
        }
        let q = if eco == "Linux" {
            json!({"version": ver, "package": {"name": "Kernel", "ecosystem": "Linux"}})
        } else {
            json!({"version": ver, "package": {"name": name, "ecosystem": eco}})
        };
        query_items.push((c.clone(), q));
    }

    let mut raw_hits: Vec<(JsonValue, String)> = Vec::new();
    let mut osv_errors: Vec<String> = Vec::new();
    for chunk in query_items.chunks(150) {
        let payload = json!({
            "queries": chunk.iter().map(|(_, q)| q.clone()).collect::<Vec<_>>()
        });
        let body = serde_json::to_vec(&payload).unwrap_or_default();
        match curl_json("https://api.osv.dev/v1/querybatch", Some(&body)) {
            Ok(resp) => {
                if let Some(results) = resp.get("results").and_then(|r| r.as_array()) {
                    for ((comp, _), res) in chunk.iter().zip(results.iter()) {
                        if let Some(vulns) = res.get("vulns").and_then(|v| v.as_array()) {
                            for v in vulns {
                                if let Some(id) = v.get("id").and_then(|s| s.as_str()) {
                                    raw_hits.push((comp.clone(), id.to_string()));
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => osv_errors.push(e),
        }
    }

    // 3. Fetch unique OSV advisory details (capped at 60 for fast interactive WebFig response)
    let mut unique_ids: Vec<String> = raw_hits.iter().map(|(_, id)| id.clone()).collect();
    unique_ids.sort();
    unique_ids.dedup();
    unique_ids.truncate(60);

    let mut vuln_cache: BTreeMap<String, JsonValue> = BTreeMap::new();
    for id in &unique_ids {
        let url = format!("https://api.osv.dev/v1/vulns/{id}");
        if let Ok(v) = curl_json(&url, None) {
            vuln_cache.insert(id.clone(), v);
        }
    }

    let mut findings: Vec<JsonValue> = Vec::new();
    let mut seen: std::collections::BTreeSet<(String, String, String)> =
        std::collections::BTreeSet::new();
    let mut kev_count = 0usize;
    let mut crit_count = 0usize;
    let mut high_count = 0usize;
    let mut rebuild_modes: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for (comp, vid) in &raw_hits {
        let vdata = vuln_cache.get(vid);
        let aliases: Vec<String> = vdata
            .and_then(|v| v.get("aliases"))
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .filter(|s| s.starts_with("CVE-"))
                    .collect()
            })
            .unwrap_or_default();
        let primary_cve = aliases.first().cloned().unwrap_or_else(|| vid.clone());
        let cname = comp.get("name").and_then(|s| s.as_str()).unwrap_or("");
        let cver = comp.get("version").and_then(|s| s.as_str()).unwrap_or("");
        if !seen.insert((cname.to_string(), cver.to_string(), primary_cve.clone())) {
            continue;
        }
        let kev_entry = aliases
            .iter()
            .find_map(|c| kev_map.get(c))
            .or_else(|| kev_map.get(&primary_cve));
        let is_kev = kev_entry.is_some();
        if is_kev {
            kev_count += 1;
        }
        let sev = if is_kev {
            "CRITICAL".to_string()
        } else {
            vdata
                .and_then(|v| v.pointer("/database_specific/severity"))
                .and_then(|s| s.as_str())
                .unwrap_or("MEDIUM")
                .to_ascii_uppercase()
        };
        if sev == "CRITICAL" {
            crit_count += 1;
        } else if sev == "HIGH" {
            high_count += 1;
        }
        let fixed_ver = vdata
            .and_then(|v| v.get("affected"))
            .and_then(|a| a.as_array())
            .and_then(|arr| {
                arr.iter()
                    .flat_map(|aff| {
                        aff.get("ranges")
                            .and_then(|r| r.as_array())
                            .into_iter()
                            .flatten()
                    })
                    .flat_map(|rng| {
                        rng.get("events")
                            .and_then(|e| e.as_array())
                            .into_iter()
                            .flatten()
                    })
                    .filter_map(|ev| ev.get("fixed").and_then(|f| f.as_str()))
                    .next_back()
            })
            .unwrap_or("")
            .to_string();
        let url = vdata
            .and_then(|v| v.get("references"))
            .and_then(|r| r.as_array())
            .and_then(|arr| arr.first())
            .and_then(|r| r.get("url"))
            .and_then(|s| s.as_str())
            .map(String::from)
            .unwrap_or_else(|| format!("https://osv.dev/vulnerability/{vid}"));
        let summary = vdata
            .and_then(|v| v.get("summary").and_then(|s| s.as_str()))
            .unwrap_or("")
            .to_string();
        let rmode = comp
            .get("rebuild_mode")
            .and_then(|s| s.as_str())
            .unwrap_or("--rust-only")
            .to_string();
        rebuild_modes.insert(rmode.clone());

        findings.push(json!({
            "id": vid,
            "cve": primary_cve,
            "aliases": aliases,
            "is_kev": is_kev,
            "kev_due_date": kev_entry.and_then(|k| k.get("dueDate")).and_then(|s| s.as_str()).unwrap_or(""),
            "kev_ransomware": kev_entry.and_then(|k| k.get("knownRansomwareCampaignUse")).and_then(|s| s.as_str()).unwrap_or(""),
            "severity": sev,
            "component": cname,
            "version": cver,
            "layer": comp.get("layer").and_then(|s| s.as_str()).unwrap_or("unknown"),
            "ecosystem": comp.get("ecosystem").and_then(|s| s.as_str()).unwrap_or(""),
            "fixed_version": fixed_ver,
            "rebuild_mode": rmode,
            "summary": summary,
            "url": url
        }));
    }

    findings.sort_by(|a, b| {
        let ak = a.get("is_kev").and_then(|v| v.as_bool()).unwrap_or(false);
        let bk = b.get("is_kev").and_then(|v| v.as_bool()).unwrap_or(false);
        bk.cmp(&ak)
    });

    // [R-02] Never report CLEAN or overwrite cached findings when CISA KEV or OSV failed
    let kev_loaded = kev_meta
        .get("loaded")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let scan_failed = !kev_loaded || !osv_errors.is_empty();
    let status = if scan_failed {
        "SCAN_FAILED"
    } else if kev_count > 0 {
        "ACTION_REQUIRED_KEV"
    } else if !findings.is_empty() {
        "REVIEW_CVE"
    } else {
        "CLEAN"
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| format!("unix:{}", d.as_secs()))
        .unwrap_or_default();

    let report = json!({
        "scanned_at": ts,
        "openros_version": env!("CARGO_PKG_VERSION"),
        "sbom_summary": sbom_summary,
        "kev_catalog": kev_meta,
        "osv_errors": osv_errors,
        "summary": {
            "total_findings": findings.len(),
            "kev_count": kev_count,
            "critical_count": crit_count,
            "high_count": high_count,
            "recommended_rebuild_modes": rebuild_modes.into_iter().collect::<Vec<_>>(),
            "status": status
        },
        "findings": findings
    });

    if !scan_failed
        && std::path::Path::new("/rw/etc/openros").is_dir()
        && let Ok(pretty) = serde_json::to_string_pretty(&report)
    {
        let _ = std::fs::write("/rw/etc/openros/cve-kev-cache.json", pretty);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_portal_connection_has_a_total_limit() {
        use tokio::io::AsyncWriteExt as _;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
            let (mut client, server) = tokio::io::duplex(1024);
            let conn = tokio::spawn(handle_hotspot_only(server, "192.0.2.1".into(), engine));
            // A header that never ends, each byte well inside the per-read limit.
            tokio::spawn(async move {
                while client.write_all(b"x").await.is_ok() {
                    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
                }
            });
            let limit = std::time::Duration::from_secs(60);
            assert!(tokio::time::timeout(limit, conn).await.is_ok());
        });
    }

    #[test]
    fn sstp_secret_without_a_password_never_accepts_a_login() {
        let row = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        // An account left without a password is not an account with an empty
        // password: the PPP login files already leave it out for that reason,
        // and SSTP must not become the one service that lets it in.
        for secret in [
            row(&[("name", "budi"), ("service", "sstp")]),
            row(&[("name", "budi"), ("password", ""), ("service", "any")]),
        ] {
            assert!(!sstp_secret_accepts(&secret, "budi", ""));
            assert!(!sstp_secret_accepts(&secret, "budi", "tebakan"));
        }
        let secret = row(&[
            ("name", "budi"),
            ("password", "rahasia"),
            ("service", "sstp"),
        ]);
        assert!(sstp_secret_accepts(&secret, "budi", "rahasia"));
        assert!(!sstp_secret_accepts(&secret, "budi", ""));
        assert!(!sstp_secret_accepts(&secret, "budi", "salah"));
    }

    #[test]
    fn sstp_failed_logins_lock_the_caller_without_locking_management() {
        let auth = Mutex::new(AuthStore::with_admin_password("admin-pass"));
        // SSTP is reachable from the internet and PAP guesses were unlimited:
        // five failures from one caller must lock that caller out, like the
        // management logins, but under its own key so a shared NAT address
        // does not also lose WinBox/REST access.
        for _ in 0..5 {
            assert!(!sstp_caller_locked(&auth, "203.0.113.7"));
            sstp_record_auth_result(&auth, "203.0.113.7", false);
        }
        assert!(sstp_caller_locked(&auth, "203.0.113.7"));
        assert!(!sstp_caller_locked(&auth, "203.0.113.8"));
        assert!(auth.lock().unwrap().is_ip_locked("203.0.113.7").is_none());

        // A success clears the streak, and loopback is never locked.
        for _ in 0..4 {
            sstp_record_auth_result(&auth, "203.0.113.9", false);
        }
        sstp_record_auth_result(&auth, "203.0.113.9", true);
        for _ in 0..4 {
            sstp_record_auth_result(&auth, "203.0.113.9", false);
        }
        assert!(!sstp_caller_locked(&auth, "203.0.113.9"));
        for _ in 0..6 {
            sstp_record_auth_result(&auth, "127.0.0.1", false);
        }
        assert!(!sstp_caller_locked(&auth, "127.0.0.1"));
    }

    #[test]
    fn exec_stream_marks_only_live_commands() {
        assert!(exec_is_live("/ping 192.0.2.1", false));
        assert!(exec_is_live("/tool ping 192.0.2.1", false));
        assert!(!exec_is_live("/ip route print", false));
        assert!(!exec_is_live("", false));
        // The mock backend never streams.
        assert!(!exec_is_live("/ping 192.0.2.1", true));
    }
    use openros_sys::MockBackend;

    fn basic_hdr(user: &str, pass: &str) -> String {
        let enc = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        format!("Basic {enc}")
    }

    #[test]
    fn rest_auth_csrf_crud_and_webfig() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        // 1. WebFig HTML at /webfig/
        let req_ui = HttpRequest {
            method: "GET".into(),
            path: "/webfig/".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let resp_ui = handle_http_request(&req_ui, &engine, &auth);
        assert_eq!(resp_ui.status, 200);
        let ui_str = String::from_utf8_lossy(&resp_ui.body);
        assert!(ui_str.contains("OpenROS-Rust WebFig"));
        assert!(ui_str.contains("Safe Mode") && ui_str.contains("Quick Set"));

        // 2. Unauthenticated REST GET -> 401
        let req_noauth = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        assert_eq!(handle_http_request(&req_noauth, &engine, &auth).status, 401);

        // 3. Browser PUT with Origin but without X-OpenROS-Request: 1 -> 403 CSRF
        let mut csrf_hdrs = BTreeMap::new();
        csrf_hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        csrf_hdrs.insert("origin".into(), "https://evil.example".into());
        let req_csrf = HttpRequest {
            method: "PUT".into(),
            path: "/rest/ip/address".into(),
            headers: csrf_hdrs,
            body: br#"{"address":"192.168.88.1/24","interface":"ether1"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_csrf, &engine, &auth).status, 403);

        // 4. Valid PUT with X-OpenROS-Request: 1 -> 201 Created
        let mut ok_hdrs = BTreeMap::new();
        ok_hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        ok_hdrs.insert("origin".into(), "https://localhost".into());
        ok_hdrs.insert("x-openros-request".into(), "1".into());
        let req_put = HttpRequest {
            method: "PUT".into(),
            path: "/rest/ip/address".into(),
            headers: ok_hdrs.clone(),
            body: br#"{"address":"192.168.88.1/24","interface":"ether1"}"#.to_vec(),
        };
        let resp_put = handle_http_request(&req_put, &engine, &auth);
        assert_eq!(resp_put.status, 201);
        assert!(String::from_utf8_lossy(&resp_put.body).contains("*1"));

        // 5. PATCH /rest/ip/address/*1 -> 200 OK
        let req_patch = HttpRequest {
            method: "PATCH".into(),
            path: "/rest/ip/address/*1".into(),
            headers: ok_hdrs.clone(),
            body: br#"{"comment":"lan-gw"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_patch, &engine, &auth).status, 200);

        // 6. GET /rest/ip/address -> 200 with updated comment
        let req_get = HttpRequest {
            method: "GET".into(),
            path: "/rest/ip/address".into(),
            headers: ok_hdrs.clone(),
            body: Vec::new(),
        };
        let resp_get = handle_http_request(&req_get, &engine, &auth);
        assert_eq!(resp_get.status, 200);
        let body = String::from_utf8_lossy(&resp_get.body);
        assert!(body.contains("192.168.88.1/24") && body.contains("lan-gw"));

        // 7. GET /rest/webfig/overview -> returns identity, resources, interfaces
        let req_ov = HttpRequest {
            method: "GET".into(),
            path: "/rest/webfig/overview".into(),
            headers: ok_hdrs.clone(),
            body: Vec::new(),
        };
        let resp_ov = handle_http_request(&req_ov, &engine, &auth);
        assert_eq!(resp_ov.status, 200);
        let ov_body = String::from_utf8_lossy(&resp_ov.body);
        assert!(ov_body.contains("\"interfaces\"") && ov_body.contains("\"safe_mode\""));

        // 8. Generic table CRUD (/rest/generic/iot/mqtt/brokers)
        let req_g_add = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/iot/mqtt/brokers".into(),
            headers: ok_hdrs.clone(),
            body: br#"{"name":"b1","address":"127.0.0.1","port":"1883"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_g_add, &engine, &auth).status, 201);
        let req_g_get = HttpRequest {
            method: "GET".into(),
            path: "/rest/generic/iot/mqtt/brokers".into(),
            headers: ok_hdrs,
            body: Vec::new(),
        };
        let resp_g_get = handle_http_request(&req_g_get, &engine, &auth);
        assert_eq!(resp_g_get.status, 200);
        assert!(String::from_utf8_lossy(&resp_g_get.body).contains("127.0.0.1"));
    }

    #[test]
    fn webfig_ip_pool_shows_used_and_available() {
        // `/ip pool print` rows already carry total/used/available and
        // `/ip pool used print` lists pool/address/owner/info, so WebFig
        // must surface both instead of hiding them behind the terminal.
        for needle in [
            "{k:'total',l:'Total'}",
            "{k:'used',l:'Used'}",
            "{k:'available',l:'Available'}",
            "endpoint:'/rest/ip/pool/used'",
            "{k:'owner',l:'Owner'}",
        ] {
            assert!(
                WEBFIG_HTML.contains(needle),
                "WebFig IP Pool missing {needle}"
            );
        }

        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));
        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("x-openros-request".into(), "1".into());
        let req = |method: &str, path: &str, body: Vec<u8>| HttpRequest {
            method: method.into(),
            path: path.into(),
            headers: hdrs.clone(),
            body,
        };
        let add = handle_http_request(
            &req(
                "PUT",
                "/rest/ip/pool",
                br#"{"name":"pool1","ranges":"192.168.88.10-192.168.88.12","comment":"lan"}"#
                    .to_vec(),
            ),
            &engine,
            &auth,
        );
        assert_eq!(add.status, 201);
        let pools = handle_http_request(&req("GET", "/rest/ip/pool", Vec::new()), &engine, &auth);
        assert_eq!(pools.status, 200);
        let body = String::from_utf8_lossy(&pools.body);
        assert!(
            body.contains("\"total\": \"3\"")
                && body.contains("\"used\": \"0\"")
                && body.contains("\"available\": \"3\"")
                && body.contains("lan"),
            "pool rows: {body}"
        );
        let used = handle_http_request(
            &req("GET", "/rest/ip/pool/used", Vec::new()),
            &engine,
            &auth,
        );
        assert_eq!(used.status, 200);
    }

    #[test]
    fn rest_proxy_lb_structured_crud_and_raw_config() {
        let mut eng = Engine::new(MockBackend::new());
        let tmp_dir =
            std::env::temp_dir().join(format!("openros-proxylb-rest-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("origin".into(), "https://localhost".into());
        hdrs.insert("x-openros-request".into(), "1".into());

        // 1. Add HAProxy backend via REST
        let req_be = HttpRequest {
            method: "PUT".into(),
            path: "/rest/tool/proxy-lb/backend".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"web_pool","balance":"leastconn","servers":"w1=10.0.0.10:80,w2=10.0.0.11:80"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_be, &engine, &auth).status, 201);

        // 2. Add HAProxy frontend via REST
        let req_fe = HttpRequest {
            method: "PUT".into(),
            path: "/rest/tool/proxy-lb/frontend".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"http_in","bind-address":"*","bind-port":"8080","default-backend":"web_pool"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_fe, &engine, &auth).status, 201);

        // 3. GET raw-config returns rendered haproxy.cfg
        let req_raw = HttpRequest {
            method: "GET".into(),
            path: "/rest/tool/proxy-lb/raw-config".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_raw = handle_http_request(&req_raw, &engine, &auth);
        assert_eq!(resp_raw.status, 200);
        let body = String::from_utf8_lossy(&resp_raw.body);
        assert!(body.contains("frontend http_in") && body.contains("backend web_pool"));

        // 4. WebFig HTML includes Proxy-LB (HAProxy)
        let req_ui = HttpRequest {
            method: "GET".into(),
            path: "/webfig/".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let ui_html =
            String::from_utf8_lossy(&handle_http_request(&req_ui, &engine, &auth).body).to_string();
        assert!(ui_html.contains("Proxy-LB (HAProxy)"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rest_hybrid_bird3_bgp_and_frr_mpls_status() {
        let mut eng = Engine::new(MockBackend::new());
        let tmp_dir =
            std::env::temp_dir().join(format!("openros-routing-rest-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("origin".into(), "https://localhost".into());
        hdrs.insert("x-openros-request".into(), "1".into());

        // 1. Add BGP instance, connection, and MPLS LDP instance via generic REST
        let req_bi = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/routing/bgp/instance".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"core-bgp","as":"65001","router-id":"10.255.0.1"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_bi, &engine, &auth).status, 201);

        let req_bc = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/routing/bgp/connection".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"isp-up","instance":"core-bgp","remote-address":"198.51.100.1","remote-as":"65002"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_bc, &engine, &auth).status, 201);

        let req_ldp = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/mpls/ldp".into(),
            headers: hdrs.clone(),
            body: br#"{"lsr-id":"10.255.0.1","transport-addresses":"10.255.0.1"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&req_ldp, &engine, &auth).status, 201);

        // 2. GET /rest/routing/bird/status renders BIRD 3 BGP config
        let req_bird = HttpRequest {
            method: "GET".into(),
            path: "/rest/routing/bird/status".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_bird = handle_http_request(&req_bird, &engine, &auth);
        assert_eq!(resp_bird.status, 200);
        let bird_body = String::from_utf8_lossy(&resp_bird.body);
        assert!(
            bird_body.contains("protocol bgp bgp_isp_up") && bird_body.contains("local as 65001;")
        );

        // 3. GET /rest/routing/frr/status renders FRR MPLS LDP config without router bgp
        let req_frr = HttpRequest {
            method: "GET".into(),
            path: "/rest/routing/frr/status".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_frr = handle_http_request(&req_frr, &engine, &auth);
        assert_eq!(resp_frr.status, 200);
        let frr_body = String::from_utf8_lossy(&resp_frr.body);
        assert!(frr_body.contains("mpls ldp") && !frr_body.contains("router bgp"));

        // 4. WebFig HTML includes BIRD 3 & FRR panels
        let req_ui = HttpRequest {
            method: "GET".into(),
            path: "/webfig/".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let ui_html =
            String::from_utf8_lossy(&handle_http_request(&req_ui, &engine, &auth).body).to_string();
        assert!(ui_html.contains("BGP (BIRD 3)") && ui_html.contains("MPLS / LDP (FRR)"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rest_user_manager_full_flow_and_status() {
        let mut eng = Engine::new(MockBackend::new());
        let tmp_dir =
            std::env::temp_dir().join(format!("openros-userman-rest-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("origin".into(), "https://localhost".into());
        hdrs.insert("x-openros-request".into(), "1".into());

        // 1. Add NAS Router, Limitation, Profile, Profile-Limitation, and User via WebFig REST
        for (path, body) in [
            (
                "/rest/generic/user-manager/router",
                r#"{"name":"nas1","address":"192.168.88.1","shared-secret":"radsec123"}"#,
            ),
            (
                "/rest/generic/user-manager/limitation",
                r#"{"name":"lim-20m","rate-limit-rx":"20000000","rate-limit-tx":"20000000","session-limit":"7200"}"#,
            ),
            (
                "/rest/generic/user-manager/profile",
                r#"{"name":"home-20m","name-for-users":"Home 20 Mbps","validity":"2592000"}"#,
            ),
            (
                "/rest/generic/user-manager/profile-limitation",
                r#"{"profile":"home-20m","limitation":"lim-20m"}"#,
            ),
            (
                "/rest/generic/user-manager/user",
                r#"{"name":"budi","password":"rahasia","profile":"home-20m","shared-users":"1"}"#,
            ),
        ] {
            let req = HttpRequest {
                method: "PUT".into(),
                path: path.into(),
                headers: hdrs.clone(),
                body: body.as_bytes().to_vec(),
            };
            assert_eq!(handle_http_request(&req, &engine, &auth).status, 201);
        }

        // 2. GET /rest/user-manager/status returns rendered clients.conf + users with MikroTik attributes
        let req_st = HttpRequest {
            method: "GET".into(),
            path: "/rest/user-manager/status".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_st = handle_http_request(&req_st, &engine, &auth);
        assert_eq!(resp_st.status, 200);
        let body = String::from_utf8_lossy(&resp_st.body);
        assert!(body.contains("client nas1") && body.contains("radsec123"));
        assert!(
            body.contains("budi Cleartext-Password := \\\"rahasia\\\"")
                && body.contains("Mikrotik-Rate-Limit = \\\"20000000/20000000\\\"")
                && body.contains("Session-Timeout = 7200")
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rest_hotspot_setup_and_captive_portal_login_logout() {
        let mut eng = Engine::new(MockBackend::new());
        let tmp_dir =
            std::env::temp_dir().join(format!("openros-hotspot-rest-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("origin".into(), "https://localhost".into());
        hdrs.insert("x-openros-request".into(), "1".into());

        // 1. Run 1-step Hotspot Setup via POST /rest/ip/hotspot/setup
        let req_setup = HttpRequest {
            method: "POST".into(),
            path: "/rest/ip/hotspot/setup".into(),
            headers: hdrs.clone(),
            body: br#"{"interface":"ether1","local_address":"10.5.50.1/24","address_pool":"10.5.50.2-10.5.50.254","dns_name":"wifi.openros.local","admin_user":"tamu","admin_password":"kopi123"}"#.to_vec(),
        };
        let resp_setup = handle_http_request(&req_setup, &engine, &auth);
        assert_eq!(resp_setup.status, 200);
        assert!(String::from_utf8_lossy(&resp_setup.body).contains("hotspot1"));

        // 2. Unauthorized guest hits Android CNA probe (/generate_204) -> 302 redirect to /hotspot/login
        let mut guest_hdrs = BTreeMap::new();
        guest_hdrs.insert("x-openros-peer-ip".into(), "10.5.50.42".into());
        let req_probe = HttpRequest {
            method: "GET".into(),
            path: "/generate_204".into(),
            headers: guest_hdrs.clone(),
            body: Vec::new(),
        };
        let resp_probe = handle_http_request(&req_probe, &engine, &auth);
        assert_eq!(resp_probe.status, 302);
        assert!(
            resp_probe
                .extra_headers
                .iter()
                .any(|(k, v)| k == "Location" && v == "/hotspot/login")
        );

        // 3. Guest opens GET /hotspot/login -> HTML login form
        let req_login_get = HttpRequest {
            method: "GET".into(),
            path: "/hotspot/login".into(),
            headers: guest_hdrs.clone(),
            body: Vec::new(),
        };
        let resp_login_get = handle_http_request(&req_login_get, &engine, &auth);
        assert_eq!(resp_login_get.status, 200);
        assert!(String::from_utf8_lossy(&resp_login_get.body).contains("wifi.openros.local"));

        // 4. Guest submits POST /hotspot/login with valid credentials -> Connected status page + active session
        let req_login_post = HttpRequest {
            method: "POST".into(),
            path: "/hotspot/login".into(),
            headers: guest_hdrs.clone(),
            body: b"username=tamu&password=kopi123&dst=http%3A%2F%2Fexample.com".to_vec(),
        };
        let resp_login_post = handle_http_request(&req_login_post, &engine, &auth);
        assert_eq!(resp_login_post.status, 200);
        let post_html = String::from_utf8_lossy(&resp_login_post.body);
        assert!(post_html.contains("Connected") && post_html.contains("10.5.50.42"));

        // Verify nftables includes authorized IP 10.5.50.42 in @hs_authorized
        let snap = engine.lock().unwrap().backend().snapshot();
        let nft = openros_firewall::render_nftables(&snap).unwrap();
        assert!(nft.contains("table inet openros_hotspot") && nft.contains("10.5.50.42"));

        // Verify GET /rest/ip/hotspot/hosts shows authorized host
        let req_hosts = HttpRequest {
            method: "GET".into(),
            path: "/rest/ip/hotspot/hosts".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp_hosts = handle_http_request(&req_hosts, &engine, &auth);
        assert_eq!(resp_hosts.status, 200);
        assert!(String::from_utf8_lossy(&resp_hosts.body).contains("10.5.50.42"));

        // 5. Guest logs out via POST /hotspot/logout -> active session removed
        let req_logout = HttpRequest {
            method: "POST".into(),
            path: "/hotspot/logout".into(),
            headers: guest_hdrs,
            body: Vec::new(),
        };
        assert_eq!(handle_http_request(&req_logout, &engine, &auth).status, 302);
        let active_after = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic(openros_engine::hotspot::HS_ACTIVE);
        assert!(active_after.is_empty());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn streaming_exec_enforces_cidr_whitelist_and_bruteforce_lockout() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
            {
                let mut g = engine.lock().unwrap();
                g.execute("/ip service set www address=10.0.0.0/8", "admin")
                    .unwrap();
            }
            let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("secret123")));
            // Base64("admin:secret123") = "YWRtaW46c2VjcmV0MTIz"
            // Base64("admin:wrongpass") = "YWRtaW46d3JvbmdwYXNz"
            let good_auth = "Basic YWRtaW46c2VjcmV0MTIz".to_string();
            let bad_auth = "Basic YWRtaW46d3JvbmdwYXNz".to_string();

            // 1. External IP outside /ip service www address=10.0.0.0/8 must get 403 Forbidden
            let mut ext_hdrs = BTreeMap::new();
            ext_hdrs.insert("x-openros-peer-ip".into(), "203.0.113.50".into());
            ext_hdrs.insert("authorization".into(), good_auth.clone());
            ext_hdrs.insert("x-openros-request".into(), "1".into());
            let ext_req = HttpRequest {
                method: "POST".into(),
                path: "/rest/exec/stream".into(),
                headers: ext_hdrs,
                body: br#"{"command":"/system identity print"}"#.to_vec(),
            };
            let mut buf = Vec::new();
            handle_streaming_exec(&ext_req, &mut buf, &engine, &auth)
                .await
                .unwrap();
            let ext_wire = String::from_utf8_lossy(&buf);
            assert!(
                ext_wire.starts_with("HTTP/1.1 403 Forbidden"),
                "expected 403 for non-whitelisted IP, got: {ext_wire}"
            );

            // 2. 5 consecutive failed logins from allowed IP 10.1.2.3 must trigger 429 lockout
            let mut bad_hdrs = BTreeMap::new();
            bad_hdrs.insert("x-openros-peer-ip".into(), "10.1.2.3".into());
            bad_hdrs.insert("authorization".into(), bad_auth);
            bad_hdrs.insert("x-openros-request".into(), "1".into());
            let bad_req = HttpRequest {
                method: "POST".into(),
                path: "/rest/exec/stream".into(),
                headers: bad_hdrs,
                body: br#"{"command":"/system identity print"}"#.to_vec(),
            };
            for attempt in 1..=5 {
                let mut out = Vec::new();
                handle_streaming_exec(&bad_req, &mut out, &engine, &auth)
                    .await
                    .unwrap();
                let wire = String::from_utf8_lossy(&out);
                assert!(
                    wire.starts_with("HTTP/1.1 401 Unauthorized"),
                    "attempt {attempt} expected 401, got: {wire}"
                );
            }

            // 6th attempt from 10.1.2.3 (even with valid credentials!) must be locked out with 429
            let mut good_hdrs = BTreeMap::new();
            good_hdrs.insert("x-openros-peer-ip".into(), "10.1.2.3".into());
            good_hdrs.insert("authorization".into(), good_auth);
            good_hdrs.insert("x-openros-request".into(), "1".into());
            let locked_req = HttpRequest {
                method: "POST".into(),
                path: "/rest/exec/stream".into(),
                headers: good_hdrs.clone(),
                body: br#"{"command":"/system identity print"}"#.to_vec(),
            };
            let mut out6 = Vec::new();
            handle_streaming_exec(&locked_req, &mut out6, &engine, &auth)
                .await
                .unwrap();
            let wire6 = String::from_utf8_lossy(&out6);
            assert!(
                wire6.starts_with("HTTP/1.1 429 Too Many Requests"),
                "expected 429 after 5 failed attempts, got: {wire6}"
            );

            // Lockout is shared with regular /rest/* endpoints
            let rest_req = HttpRequest {
                method: "GET".into(),
                path: "/rest/system/identity".into(),
                headers: good_hdrs,
                body: Vec::new(),
            };
            assert_eq!(handle_http_request(&rest_req, &engine, &auth).status, 429);
        });
    }

    #[test]
    fn streaming_exec_rejects_foreign_host_and_origin() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
            engine
                .lock()
                .unwrap()
                .execute("/system identity set name=edge1", "admin")
                .unwrap();
            let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("secret123")));
            for (host, origin, allowed) in [
                ("192.168.88.1", Some("http://192.168.88.1"), true),
                ("[fd00::1]", Some("http://[fd00::1]"), true),
                ("[fd00::1]:8080", Some("http://[fd00::1]:8080"), true),
                ("edge1", Some("http://edge1"), true),
                ("192.168.88.1", None, true),
                ("evil.example", Some("http://evil.example"), false),
                ("evil.example", None, false),
                ("192.168.88.1", Some("http://evil.example"), false),
            ] {
                let mut headers = BTreeMap::new();
                headers.insert("host".into(), host.into());
                if let Some(origin) = origin {
                    headers.insert("origin".into(), origin.into());
                }
                // admin:secret123
                headers.insert("authorization".into(), "Basic YWRtaW46c2VjcmV0MTIz".into());
                headers.insert("x-openros-request".into(), "1".into());
                let req = HttpRequest {
                    method: "POST".into(),
                    path: "/rest/exec/stream".into(),
                    headers,
                    body: br#"{"command":"/system identity print"}"#.to_vec(),
                };
                let mut buf = Vec::new();
                handle_streaming_exec(&req, &mut buf, &engine, &auth)
                    .await
                    .unwrap();
                let wire = String::from_utf8_lossy(&buf);
                let status = if allowed {
                    "HTTP/1.1 200 "
                } else {
                    "HTTP/1.1 403 "
                };
                assert!(wire.starts_with(status), "{host} {origin:?}: {wire}");
            }
        });
    }

    #[test]
    fn webfig_hotspot_cookie_sfp_dialogs() {
        // HotSpot user profile fields from #179 must be reachable from WebFig,
        // not only CLI/REST: address-list, add-mac-cookie, mac-cookie-timeout.
        for needle in [
            "{k:'address-list',l:'Address List'}",
            "{k:'add-mac-cookie',l:'Add MAC Cookie'",
            "{k:'mac-cookie-timeout',l:'MAC Cookie Timeout'",
            "mac-cookie",
            // Cookie tab (remove = revoke) without ever showing the token.
            "endpoint:'/rest/generic/ip/hotspot/cookie'",
            "{k:'mac-cookie',l:'MAC Cookie'}",
            // SFP/DDM monitor from the interface dialog.
            "runSfpMonitor",
            "/interface ethernet monitor",
        ] {
            assert!(WEBFIG_HTML.contains(needle), "WebFig missing {needle}");
        }
        assert!(
            !WEBFIG_HTML.contains("{k:'token'"),
            "cookie token must never be a WebFig column/field"
        );

        // The endpoints behind the dialog are real: a user profile carrying
        // the #179 fields round-trips, and cookie rows come back token-free.
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));
        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("x-openros-request".into(), "1".into());
        let put = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/ip/hotspot/user/profile".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"staff","address-list":"staff-list","add-mac-cookie":"yes","mac-cookie-timeout":"3d"}"#
                .to_vec(),
        };
        assert_eq!(handle_http_request(&put, &engine, &auth).status, 201);
        let get = HttpRequest {
            method: "GET".into(),
            path: "/rest/generic/ip/hotspot/user/profile".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp = handle_http_request(&get, &engine, &auth);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("staff-list"), "{body}");
        assert!(body.contains("mac-cookie-timeout"), "{body}");

        {
            let mut g = engine.lock().unwrap();
            let mut row = BTreeMap::new();
            row.insert("user".into(), "budi".into());
            row.insert("mac-address".into(), "AA:BB:CC:DD:EE:FF".into());
            row.insert("mac-cookie".into(), "yes".into());
            row.insert("token".into(), "cookietokensecret".into());
            g.add_generic_entry("ip/hotspot/cookie", row).unwrap();
        }
        // Desk uses the non-generic menu endpoints for the same dialogs;
        // those adds must accept the fields too, not only /rest/generic.
        for (path, body) in [
            (
                "/rest/ip/hotspot/user/profile",
                br#"{"name":"guest","address-list":"guest-list","add-mac-cookie":"no","mac-cookie-timeout":"1d"}"#
                    .as_slice(),
            ),
            (
                "/rest/ip/hotspot/profile",
                br#"{"name":"hsprof1","login-by":"cookie,http-chap,mac-cookie"}"#.as_slice(),
            ),
            (
                "/rest/ip/hotspot/user",
                br#"{"name":"budi","password":"secret1","profile":"staff"}"#.as_slice(),
            ),
        ] {
            let req = HttpRequest {
                method: "PUT".into(),
                path: path.into(),
                headers: hdrs.clone(),
                body: body.to_vec(),
            };
            let resp = handle_http_request(&req, &engine, &auth);
            assert_eq!(
                resp.status,
                201,
                "{path}: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }

        let get_cookie = HttpRequest {
            method: "GET".into(),
            path: "/rest/generic/ip/hotspot/cookie".into(),
            headers: hdrs,
            body: Vec::new(),
        };
        let resp = handle_http_request(&get_cookie, &engine, &auth);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("budi"), "{body}");
        assert!(!body.contains("cookietokensecret"), "token leaked: {body}");
    }

    #[test]
    fn webfig_firewall_tabs_show_log_jump_and_address_list_fields() {
        // Filter/NAT/Mangle/Raw (IPv4 + IPv6) each declare the fields as a
        // table column and as a form field, so a jump rule shows its target
        // and log/address-list matchers can be set without the terminal.
        for key in [
            "src-address-list",
            "dst-address-list",
            "jump-target",
            "log",
            "log-prefix",
        ] {
            let needle = format!("k:'{key}'");
            assert!(
                WEBFIG_HTML.matches(&needle).count() >= 16,
                "webfig firewall tabs missing column/field {key}"
            );
        }
        // passthrough is a mangle-only property (IPv4 + IPv6 column + field).
        assert!(WEBFIG_HTML.matches("k:'passthrough'").count() >= 4);
        assert!(WEBFIG_HTML.matches("'jump'").count() >= 8);
        for endpoint in [
            "/rest/ipv6/firewall/mangle",
            "/rest/ipv6/firewall/raw",
            "/rest/ipv6/firewall/address-list",
        ] {
            assert!(WEBFIG_HTML.contains(endpoint), "missing tab {endpoint}");
        }
    }

    #[test]
    fn webfig_xhr_suppresses_basic_auth_popup_header() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::default()));

        // Direct REST API client (no X-OpenROS-Request) -> keeps WWW-Authenticate: Basic
        let api_req = HttpRequest {
            method: "GET".into(),
            path: "/rest/overview".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let api_resp = handle_http_request(&api_req, &engine, &auth);
        assert_eq!(api_resp.status, 401);
        assert!(
            api_resp
                .extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("www-authenticate")),
            "direct REST API 401 should include WWW-Authenticate"
        );

        // WebFig / browser XHR (with X-OpenROS-Request: 1) -> omits WWW-Authenticate
        let mut webfig_hdrs = BTreeMap::new();
        webfig_hdrs.insert("x-openros-request".into(), "1".into());
        let webfig_req = HttpRequest {
            method: "GET".into(),
            path: "/rest/overview".into(),
            headers: webfig_hdrs,
            body: Vec::new(),
        };
        let webfig_resp = handle_http_request(&webfig_req, &engine, &auth);
        assert_eq!(webfig_resp.status, 401);
        assert!(
            !webfig_resp
                .extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("www-authenticate")),
            "WebFig XHR 401 must NOT send WWW-Authenticate (causes duplicate browser Basic Auth popup)"
        );
    }

    #[test]
    fn xss_hardening_userman_redirect_and_headers() {
        let mut eng = Engine::new(MockBackend::new());
        let _ = eng.backend_mut().set_identity("Rtr<'\"&>".into());
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        // 1. /userman escapes identity and avoids raw innerHTML/onclick interpolation
        let portal_req = HttpRequest {
            method: "GET".into(),
            path: "/userman".into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let portal_resp = handle_http_request(&portal_req, &engine, &auth);
        assert_eq!(portal_resp.status, 200);
        let html = String::from_utf8_lossy(&portal_resp.body);
        assert!(html.contains("Rtr&lt;&#39;&quot;&amp;&gt;"));
        assert!(html.contains("function esc(s)"));
        assert!(html.contains("delUm(this.dataset.table,this.dataset.id)"));
        assert!(html.contains("/rest/user-manager/reload"));
        assert!(!html.contains("${r.name||''}"));

        // 2. Security headers & CRLF/HTML-safe redirect response
        let redir = HttpResponse::redirect("/hotspot/login?a=\"<b>\r\nInjected: 1");
        let wire_bytes = redir.to_wire_bytes();
        let wire = String::from_utf8_lossy(&wire_bytes);
        assert!(wire.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(wire.contains("X-Frame-Options: SAMEORIGIN\r\n"));
        assert!(!wire.contains("\r\nInjected: 1"));
        assert!(wire.contains("&quot;&lt;b&gt;"));

        // 3. User Manager PUT rejects empty or markup-laden `name`
        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("x-openros-request".into(), "1".into());
        for bad_body in [
            r#"{"name":"","password":"x"}"#,
            r#"{"name":"<b>u</b>","password":"x"}"#,
        ] {
            let bad_req = HttpRequest {
                method: "PUT".into(),
                path: "/rest/generic/user-manager/user".into(),
                headers: hdrs.clone(),
                body: bad_body.as_bytes().to_vec(),
            };
            assert_eq!(handle_http_request(&bad_req, &engine, &auth).status, 400);
        }
    }

    #[test]
    fn rest_login_keeps_crypt_hash_and_stores_only_winbox_verifier() {
        let hash = "$6$rounds=4096$testsalt$7T7zDYN/7i9k9DrQ5ozs5WYJ4KP0TH/jHwOYU4Yl5idWOMGsBCuHn/IYroZ0YrbiEpzDQ54Z8oPe/sdM0Hs7x0";
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::default()));
        {
            let mut g = engine.lock().unwrap();
            let mut row = BTreeMap::new();
            row.insert("name".into(), "bob".into());
            row.insert("group".into(), "full".into());
            row.insert("password".into(), hash.into());
            row.insert("disabled".into(), "no".into());
            g.add_generic_entry("user", row).unwrap();
            let groups = g.backend().list_generic("user/group");
            let users = g.backend().list_generic("user");
            auth.lock().unwrap().sync_from_tables(&groups, &users);
        }

        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "authorization".into(),
            "Basic Ym9iOmhlbGxv".into(), // base64("bob:hello")
        );
        let req = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: hdrs,
            body: Vec::new(),
        };
        let resp = handle_http_request(&req, &engine, &auth);
        assert_eq!(resp.status, 200);

        let users = engine.lock().unwrap().backend().list_generic("user");
        let bob = users
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("bob"))
            .unwrap();
        assert_eq!(
            bob.get("password").map(String::as_str),
            Some(hash),
            "REST login must NOT downgrade $6$ crypt hash to plaintext"
        );
        assert!(
            bob.get("winbox-verifier")
                .and_then(|v| openros_auth::winbox_srp::decode_winbox_verifier(v))
                .is_some(),
            "REST login should store irreversible winbox-verifier"
        );
    }

    #[test]
    fn rest_login_backfills_ssh_hash_and_winbox_verifier_for_pbkdf2_user() {
        let pbkdf2 = openros_auth::hash_password("hello");
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::default()));
        {
            let mut g = engine.lock().unwrap();
            let mut row = BTreeMap::new();
            row.insert("name".into(), "alice".into());
            row.insert("group".into(), "full".into());
            row.insert("password".into(), pbkdf2.clone());
            row.insert("disabled".into(), "no".into());
            g.add_generic_entry("user", row).unwrap();
            let groups = g.backend().list_generic("user/group");
            let users = g.backend().list_generic("user");
            auth.lock().unwrap().sync_from_tables(&groups, &users);
        }

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), "Basic YWxpY2U6aGVsbG8=".into());
        let req = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: hdrs,
            body: Vec::new(),
        };
        let resp = handle_http_request(&req, &engine, &auth);
        assert_eq!(resp.status, 200);

        let users = engine.lock().unwrap().backend().list_generic("user");
        let alice = users
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("alice"))
            .unwrap();
        assert_eq!(
            alice.get("password").map(String::as_str),
            Some(pbkdf2.as_str())
        );
        assert!(
            alice
                .get("winbox-verifier")
                .and_then(|v| openros_auth::winbox_srp::decode_winbox_verifier(v))
                .is_some()
        );
        assert!(
            alice
                .get("ssh-hash")
                .is_some_and(|h| openros_auth::is_crypt_hash(h))
        );
    }

    #[test]
    fn generic_rest_get_never_echoes_secret_shaped_fields_on_any_table() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));
        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("x-openros-request".into(), "1".into());

        // A WireGuard interface's `private-key` must never come back over GET, exactly the
        // scenario reported: create one through the real CLI path (which generates a real
        // keypair, same as `/interface wireguard add` would), then read it back over REST.
        {
            let mut g = engine.lock().unwrap();
            g.execute("/interface wireguard add name=wg1", "admin")
                .unwrap();
        }
        let real_priv_key = {
            let g = engine.lock().unwrap();
            g.backend()
                .list_generic("interface/wireguard")
                .into_iter()
                .find(|r| r.get("name").map(String::as_str) == Some("wg1"))
                .and_then(|r| r.get("private-key").cloned())
                .expect("private-key must have been generated")
        };
        assert!(!real_priv_key.is_empty());

        let get = HttpRequest {
            method: "GET".into(),
            path: "/rest/generic/interface/wireguard".into(),
            headers: hdrs.clone(),
            body: Vec::new(),
        };
        let resp = handle_http_request(&get, &engine, &auth);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(
            !body.contains(&real_priv_key),
            "private-key leaked over REST GET: {body}"
        );
        assert!(
            body.contains("wg1"),
            "non-secret fields must still round-trip: {body}"
        );

        // Same protection on a table that was never special-cased before this fix.
        let put2 = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/user-manager/router".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"nas1","address":"192.168.88.1","shared-secret":"radsec123"}"#
                .to_vec(),
        };
        assert_eq!(handle_http_request(&put2, &engine, &auth).status, 201);
        let get2 = HttpRequest {
            method: "GET".into(),
            path: "/rest/generic/user-manager/router".into(),
            headers: hdrs,
            body: Vec::new(),
        };
        let resp2 = handle_http_request(&get2, &engine, &auth);
        let body2 = String::from_utf8_lossy(&resp2.body);
        assert!(
            !body2.contains("radsec123"),
            "shared-secret leaked over REST GET on a table with no prior special case: {body2}"
        );
    }

    #[test]
    fn status_pages_hide_credentials_without_sensitive_policy() {
        let mut eng = Engine::new(MockBackend::new());
        for command in [
            "/user group add name=viewer policy=read,web,api,rest-api",
            "/user add name=looker group=viewer password=lookpw",
            "/user add name=boss group=full password=bosspw",
            "/user-manager router add name=nas1 address=192.0.2.9 shared-secret=NasSecret1",
            "/user-manager user add name=budi password=UserPass1",
            "/radius add address=203.0.113.5 secret=RadSecret1 service=ppp",
            "/ppp aaa set use-radius=yes",
        ] {
            eng.execute(command, "admin").unwrap();
        }
        let mut auth_store = AuthStore::with_admin_password("adminpw");
        auth_store.sync_from_tables(
            &eng.backend().list_generic("user/group"),
            &eng.backend().list_generic("user"),
        );
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(auth_store));

        let get = |user: &str, password: &str, path: &str| {
            let mut headers = BTreeMap::new();
            headers.insert("authorization".into(), basic_hdr(user, password));
            let req = HttpRequest {
                method: "GET".into(),
                path: path.into(),
                headers,
                body: Vec::new(),
            };
            let resp = handle_http_request(&req, &engine, &auth);
            assert_eq!(resp.status, 200, "{path}");
            String::from_utf8_lossy(&resp.body).into_owned()
        };
        for path in ["/rest/user-manager/status", "/rest/ppp/accel/status"] {
            let full = get("boss", "bosspw", path);
            let hidden = get("looker", "lookpw", path);
            assert!(hidden.contains("***"), "{hidden}");
            for secret in ["NasSecret1", "UserPass1", "RadSecret1"] {
                assert!(!hidden.contains(secret), "{path}: {hidden}");
            }
            assert!(
                full.contains("NasSecret1") || full.contains("RadSecret1"),
                "{full}"
            );
        }
    }

    #[test]
    fn rest_generic_scheduler_always_stamps_real_actor_as_owner() {
        let mut eng = Engine::new(MockBackend::new());
        eng.execute("/user add name=noc group=write password=nocpw", "admin")
            .unwrap();
        let mut auth_store = AuthStore::with_admin_password("adminpw");
        auth_store.sync_from_tables(
            &eng.backend().list_generic("user/group"),
            &eng.backend().list_generic("user"),
        );

        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(auth_store));
        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("noc", "nocpw"));
        hdrs.insert("x-openros-request".into(), "1".into());

        // Attempt to spoof owner=admin via PUT /rest/generic/system/scheduler
        let put = HttpRequest {
            method: "PUT".into(),
            path: "/rest/generic/system/scheduler".into(),
            headers: hdrs.clone(),
            body: br#"{"name":"spoof","owner":"admin","on-event":"/user add name=bad group=full password=x"}"#.to_vec(),
        };
        let resp = handle_http_request(&put, &engine, &auth);
        assert_eq!(resp.status, 201);
        let id = serde_json::from_slice::<JsonValue>(&resp.body)
            .unwrap()
            .get("ret")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();

        let owner_after_put = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic("system/scheduler")
            .into_iter()
            .find(|r| r.get(".id").map(String::as_str) == Some(id.as_str()))
            .and_then(|r| r.get("owner").cloned());
        assert_eq!(owner_after_put.as_deref(), Some("noc"));

        // Attempt to spoof owner=admin via PATCH /rest/generic/system/scheduler/<id>
        let patch = HttpRequest {
            method: "PATCH".into(),
            path: format!("/rest/generic/system/scheduler/{id}"),
            headers: hdrs,
            body: br#"{"owner":"admin"}"#.to_vec(),
        };
        assert_eq!(handle_http_request(&patch, &engine, &auth).status, 200);
        let owner_after_patch = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic("system/scheduler")
            .into_iter()
            .find(|r| r.get(".id").map(String::as_str) == Some(id.as_str()))
            .and_then(|r| r.get("owner").cloned());
        assert_eq!(owner_after_patch.as_deref(), Some("noc"));
    }

    #[test]
    fn generic_rest_writes_record_who_changed_a_script() {
        let mut eng = Engine::new(MockBackend::new());
        eng.execute(
            "/user add name=noc group=write password=Noc-pass-1",
            "admin",
        )
        .unwrap();
        eng.execute(
            "/system script add name=daily source=\"/system identity print\"",
            "admin",
        )
        .unwrap();
        let id = eng.backend().list_generic("system/script")[0][".id"].clone();
        let mut auth_store = AuthStore::default();
        auth_store.sync_from_tables(
            &eng.backend().list_generic("user/group"),
            &eng.backend().list_generic("user"),
        );
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(auth_store));
        let mut headers = BTreeMap::new();
        headers.insert("authorization".into(), basic_hdr("noc", "Noc-pass-1"));
        headers.insert("x-openros-request".into(), "1".into());
        let owner = || {
            engine
                .lock()
                .unwrap()
                .backend()
                .list_generic("system/script")[0]
                .get("owner")
                .cloned()
        };

        for selector in ["0", id.as_str(), "daily"] {
            engine
                .lock()
                .unwrap()
                .execute("/system script set daily comment=mine", "admin")
                .unwrap();
            let patch = HttpRequest {
                method: "PATCH".into(),
                path: format!("/rest/generic/system/script/{selector}"),
                headers: headers.clone(),
                body: br#"{"source":":log info changed","owner":"admin"}"#.to_vec(),
            };
            assert_eq!(handle_http_request(&patch, &engine, &auth).status, 200);
            assert_eq!(owner().as_deref(), Some("noc"), "{selector}");
        }
    }

    #[test]
    fn generic_rest_rejects_tables_outside_the_known_menu_allowlist() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));
        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), basic_hdr("admin", "pw123"));
        hdrs.insert("x-openros-request".into(), "1".into());

        // Internal bookkeeping and invented tables must not be reachable through the
        // generic REST CRUD surface, for reads or writes.
        for (method, path) in [
            ("PUT", "/rest/generic/interface/rename-map"),
            ("POST", "/rest/generic/interface/rename-map"),
            ("GET", "/rest/generic/interface/rename-map"),
            ("PUT", "/rest/generic/totally/invented-table"),
            ("PATCH", "/rest/generic/interface/rename-map/*1"),
            ("DELETE", "/rest/generic/interface/rename-map/*1"),
        ] {
            let req = HttpRequest {
                method: method.into(),
                path: path.into(),
                headers: hdrs.clone(),
                body: br#"{"name":"x","value":"y"}"#.to_vec(),
            };
            assert_eq!(
                handle_http_request(&req, &engine, &auth).status,
                404,
                "{method} {path} must be refused"
            );
        }
        assert!(
            engine
                .lock()
                .unwrap()
                .backend()
                .list_generic("interface/rename-map")
                .is_empty(),
            "refused writes must not persist rows"
        );

        // Known RouterOS menus and the WebFig-only generic tables keep working.
        for path in [
            "/rest/generic/system/scheduler",
            "/rest/generic/container/list",
            "/rest/generic/user-manager/settings",
        ] {
            let req = HttpRequest {
                method: "GET".into(),
                path: path.into(),
                headers: hdrs.clone(),
                body: Vec::new(),
            };
            assert_eq!(
                handle_http_request(&req, &engine, &auth).status,
                200,
                "{path}"
            );
        }
    }

    #[test]
    fn rest_get_rejects_cli_mutations_in_url_path() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::default()));
        {
            let mut g = engine.lock().unwrap();
            g.execute("/user add name=noc group=write password=nocpw", "admin")
                .unwrap();
            let groups = g.backend().list_generic("user/group");
            let users = g.backend().list_generic("user");
            auth.lock().unwrap().sync_from_tables(&groups, &users);
        }
        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), "Basic bm9jOm5vY3B3".into()); // noc:nocpw

        for bad_path in [
            "/rest/ip/firewall/address-list/add/list=uji-t8/address=192.0.2.10",
            "/rest/ip/firewall/address-list/set/*1/comment=hacked",
            "/rest/ip/firewall/address-list/remove/*1",
            "/rest/system/reboot",
        ] {
            let req = HttpRequest {
                method: "GET".into(),
                path: bad_path.into(),
                headers: hdrs.clone(),
                body: Vec::new(),
            };
            let resp = handle_http_request(&req, &engine, &auth);
            assert_eq!(
                resp.status, 405,
                "GET {bad_path} must be rejected with 405 Method Not Allowed"
            );
        }

        // Normal read-only GET still works.
        let ok_req = HttpRequest {
            method: "GET".into(),
            path: "/rest/ip/firewall/address-list".into(),
            headers: hdrs,
            body: Vec::new(),
        };
        let ok_resp = handle_http_request(&ok_req, &engine, &auth);
        assert_eq!(ok_resp.status, 200);
        assert_eq!(
            engine
                .lock()
                .unwrap()
                .backend()
                .list_generic("ip/firewall/address-list")
                .len(),
            0,
            "GET must never create firewall address-list entries"
        );
    }

    #[test]
    fn upload_is_checked_first_and_streamed_to_disk() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("openros-upload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut mock = Engine::new(MockBackend::new());
        mock.set_files_dir(dir.clone());
        let engine = Arc::new(Mutex::new(mock));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("Upload-pass-1")));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let send = |password: &str, declared: usize, body: Vec<u8>| {
            let head = format!(
                "POST /rest/files/upload?name=big.bin HTTP/1.1\r\nAuthorization: {}\r\nContent-Length: {declared}\r\n\r\n",
                basic_hdr("admin", password)
            );
            rt.block_on(async {
                let (mut client, server) = tokio::io::duplex(1 << 16);
                let task = tokio::spawn(handle_conn(
                    server,
                    "127.0.0.1".into(),
                    "www",
                    Arc::clone(&engine),
                    Arc::clone(&auth),
                ));
                client.write_all(head.as_bytes()).await.unwrap();
                client.write_all(&body).await.unwrap();
                client.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                let _ = task.await;
                String::from_utf8_lossy(&reply).into_owned()
            })
        };

        let body: Vec<u8> = (0..600_000u32).map(|i| i as u8).collect();
        let reply = send("Upload-pass-1", body.len(), body.clone());
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert_eq!(std::fs::read(dir.join("big.bin")).unwrap(), body);

        // Refused from the headers alone, and a cut-off upload keeps the old file.
        let reply = send("wrong", 50_000_000, Vec::new());
        assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
        let reply = send("Upload-pass-1", 1000, vec![0; 10]);
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
        assert_eq!(std::fs::read(dir.join("big.bin")).unwrap(), body);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_body_login_failures_count_toward_lockout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("Lockout-pass-1")));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Declares a large body and sends none of it.
        for guess in 0..5 {
            let reply = rt.block_on(async {
                let (mut client, server) = tokio::io::duplex(1 << 16);
                let task = tokio::spawn(handle_conn(
                    server,
                    "10.0.0.9".into(),
                    "www",
                    Arc::clone(&engine),
                    Arc::clone(&auth),
                ));
                let head = format!(
                    "POST /rest/exec HTTP/1.1\r\nAuthorization: {}\r\nContent-Length: 70000\r\n\r\n",
                    basic_hdr("admin", &format!("wrong-{guess}"))
                );
                client.write_all(head.as_bytes()).await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                let _ = task.await;
                String::from_utf8_lossy(&reply).into_owned()
            });
            assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
        }
        assert!(
            auth.lock().unwrap().is_ip_locked("10.0.0.9").is_some(),
            "five refused logins must lock the address"
        );
    }

    #[test]
    fn or01_rest_rejects_blank_password_and_dns_rebinding_host_origin() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth_blank = Arc::new(Mutex::new(AuthStore::with_admin_password("")));

        // 1. Blank admin password must be rejected over REST (401)
        let mut hdrs_blank = BTreeMap::new();
        hdrs_blank.insert("authorization".into(), "Basic YWRtaW46".into()); // admin:
        hdrs_blank.insert("host".into(), "192.168.88.1".into());
        let req_blank = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: hdrs_blank,
            body: Vec::new(),
        };
        let resp_blank = handle_http_request(&req_blank, &engine, &auth_blank);
        assert_eq!(
            resp_blank.status, 401,
            "blank admin password must be rejected over REST"
        );

        // 2. DNS rebinding: untrusted Host header must be rejected (403)
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));
        let mut hdrs_evil_host = BTreeMap::new();
        hdrs_evil_host.insert("authorization".into(), "Basic YWRtaW46cHcxMjM=".into()); // admin:pw123
        hdrs_evil_host.insert("host".into(), "evil.example".into());
        hdrs_evil_host.insert("origin".into(), "http://evil.example".into());
        let req_evil = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: hdrs_evil_host,
            body: Vec::new(),
        };
        assert_eq!(
            handle_http_request(&req_evil, &engine, &auth).status,
            403,
            "untrusted Host header (DNS rebinding) must be rejected with 403"
        );

        // 3. Cross-origin mismatch between Origin and Host must be rejected (403)
        let mut hdrs_mismatch = BTreeMap::new();
        hdrs_mismatch.insert("authorization".into(), "Basic YWRtaW46cHcxMjM=".into());
        hdrs_mismatch.insert("host".into(), "192.168.88.1".into());
        hdrs_mismatch.insert("origin".into(), "http://evil.example".into());
        let req_mismatch = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: hdrs_mismatch,
            body: Vec::new(),
        };
        assert_eq!(
            handle_http_request(&req_mismatch, &engine, &auth).status,
            403,
            "Origin not matching Host must be rejected with 403"
        );

        // 4. Legitimate IP Host + matching Origin succeeds (200)
        let mut hdrs_ok = BTreeMap::new();
        hdrs_ok.insert("authorization".into(), "Basic YWRtaW46cHcxMjM=".into());
        hdrs_ok.insert("host".into(), "192.168.88.1".into());
        hdrs_ok.insert("origin".into(), "http://192.168.88.1".into());
        let req_ok = HttpRequest {
            method: "GET".into(),
            path: "/rest/system/identity".into(),
            headers: hdrs_ok,
            body: Vec::new(),
        };
        assert_eq!(handle_http_request(&req_ok, &engine, &auth).status, 200);
    }

    #[test]
    fn or50_hotspot_setup_rejects_blank_admin_password() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), "Basic YWRtaW46cHcxMjM=".into());
        hdrs.insert("content-type".into(), "application/json".into());

        let req = HttpRequest {
            method: "POST".into(),
            path: "/rest/ip/hotspot/setup".into(),
            headers: hdrs,
            body: br#"{"interface":"ether1","local_address":"10.5.50.1/24","address_pool":"10.5.50.2-10.5.50.254"}"#.to_vec(),
        };
        let resp = handle_http_request(&req, &engine, &auth);
        assert_eq!(
            resp.status, 400,
            "hotspot setup without admin_password must return 400"
        );
        assert!(
            engine
                .lock()
                .unwrap()
                .backend()
                .list_generic(openros_engine::hotspot::HS_USERS)
                .is_empty(),
            "no blank-password hotspot user may be created"
        );
    }

    #[test]
    fn or05_trailing_slash_on_rest_policy_paths_still_requires_policy() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("adminpw")));
        {
            let mut g = engine.lock().unwrap();
            g.execute("/user add name=noc group=write password=nocpw", "admin")
                .unwrap();
            let groups = g.backend().list_generic("user/group");
            let users = g.backend().list_generic("user");
            auth.lock().unwrap().sync_from_tables(&groups, &users);
        }

        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), "Basic bm9jOm5vY3B3".into()); // noc:nocpw
        hdrs.insert("content-type".into(), "application/json".into());

        for path in [
            "/rest/user/",
            "/rest/generic/user/",
            "/rest/tool/proxy-lb/raw-config/",
            "/rest/routing/bird/custom-config/",
            "/rest/container/action/",
        ] {
            let req = HttpRequest {
                method: "POST".into(),
                path: path.into(),
                headers: hdrs.clone(),
                body: b"{}".to_vec(),
            };
            let resp = handle_http_request(&req, &engine, &auth);
            assert_eq!(
                resp.status, 403,
                "POST {path} by write user must be rejected with 403 (requires policy)"
            );
        }
    }

    #[test]
    fn proc_net_dev_parser_keeps_columns_aligned_and_reads_drops_errors() {
        let txt = "Inter-|   Receive                                                |  Transmit\n\
                     face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
                       eth0: 1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n\
                       eth1: 1000 xx 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n";
        let map = parse_proc_net_dev(txt);
        let eth0 = map.get("eth0").expect("eth0 counters");
        assert_eq!(
            (
                eth0.rx_bytes,
                eth0.rx_packets,
                eth0.rx_errors,
                eth0.rx_drops
            ),
            (1000, 10, 1, 2)
        );
        assert_eq!(
            (
                eth0.tx_bytes,
                eth0.tx_packets,
                eth0.tx_errors,
                eth0.tx_drops
            ),
            (2000, 20, 3, 4)
        );
        // A non-numeric column must not shift the remaining columns into
        // the wrong counters; the malformed line is skipped instead.
        assert!(!map.contains_key("eth1"));
    }

    #[test]
    fn webfig_interface_table_shows_drop_and_error_counters() {
        // The overview payload already carries rx/tx drops and errors
        // (see the /proc/net/dev parser test above); the live interface
        // table must surface them instead of dropping them on the floor.
        for needle in [
            "rx_drops",
            "tx_drops",
            "rx_errors",
            "tx_errors",
            "'Rx Drop'",
            "'Tx Drop'",
            "'Rx Error'",
            "'Tx Error'",
        ] {
            assert!(WEBFIG_HTML.contains(needle), "webfig.html missing {needle}");
        }
    }

    #[test]
    fn container_env_values_are_not_listed_without_sensitive() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));
        for line in [
            "/user add name=viewer group=read password=ViewPass!1",
            "/container envs add name=app key=DB_PASSWORD value=EnvSecret!42",
        ] {
            engine.lock().unwrap().execute(line, "admin").unwrap();
        }
        auth.lock()
            .unwrap()
            .add_user("viewer", "read", "ViewPass!1", "")
            .unwrap();
        for path in ["/rest/container/envs", "/rest/generic/container/envs"] {
            for (user, pass, visible) in [("viewer", "ViewPass!1", false), ("admin", "pw123", true)]
            {
                let mut headers = BTreeMap::new();
                headers.insert("authorization".into(), basic_hdr(user, pass));
                let req = HttpRequest {
                    method: "GET".into(),
                    path: path.into(),
                    headers,
                    body: Vec::new(),
                };
                let resp = handle_http_request(&req, &engine, &auth);
                assert_eq!(resp.status, 200, "{user} {path}");
                let body = String::from_utf8_lossy(&resp.body);
                assert_eq!(
                    body.contains("EnvSecret!42"),
                    visible,
                    "{user} {path}: {body}"
                );
            }
        }
    }

    #[test]
    fn webfig_routes_are_filtered_sorted_and_paged_on_the_server() {
        let routes: Vec<_> = (0..250u32)
            .map(|i| openros_sys::RouteRecord {
                id: format!("*{:X}", i + 1),
                dst_address: format!("203.0.113.{i}/32"),
                gateway: if i == 7 { "ether1" } else { "198.51.100.1" }.into(),
                interface: String::new(),
                distance: 32,
                blackhole: false,
                dynamic: true,
                protocol: "bgp".into(),
                disabled: false,
                comment: String::new(),
                scope: 30,
                target_scope: 10,
                check_gateway: String::new(),
                active: true,
            })
            .collect();
        let page =
            |q: &str| webfig_routes_page(routes.clone(), &format!("/rest/webfig/routes?{q}"));

        let p = page("offset=100&limit=100");
        assert_eq!(
            (p["total"].as_u64(), p["offset"].as_u64()),
            (Some(250), Some(100))
        );
        assert_eq!(p["rows"].as_array().unwrap().len(), 100);
        assert_eq!(p["rows"][0]["dst-address"], "203.0.113.100/32");
        assert_eq!(p["rows"][0]["dynamic"], "yes");

        // Addresses sort by value, not as text, and a page past the end is the last page.
        let p = page("sort=dst-address&desc=1&limit=100");
        assert_eq!(p["rows"][0]["dst-address"], "203.0.113.249/32");
        let p = page("offset=9000&limit=100");
        assert_eq!(p["offset"], 200);
        assert_eq!(p["rows"].as_array().unwrap().len(), 50);

        let p = page("q=ETHER1");
        assert_eq!(
            (p["total"].as_u64(), p["rows"][0][".id"].as_str()),
            (Some(1), Some("*8"))
        );
        let p = page("q=nothing");
        assert_eq!(
            (p["total"].as_u64(), p["offset"].as_u64()),
            (Some(0), Some(0))
        );
    }

    #[test]
    fn routeros_style_rest_get_never_echoes_secrets() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("pw123")));
        {
            let mut g = engine.lock().unwrap();
            g.execute(
                "/ip ipsec peer add name=cabang address=203.0.113.10/32",
                "admin",
            )
            .unwrap();
            g.execute(
                "/ip ipsec identity add peer=cabang secret=rahasia-uji-123",
                "admin",
            )
            .unwrap();
        }
        let get = |path: &str| {
            let mut headers = BTreeMap::new();
            headers.insert("authorization".into(), "Basic YWRtaW46cHcxMjM=".into()); // admin:pw123
            let req = HttpRequest {
                method: "GET".into(),
                path: path.into(),
                headers,
                body: Vec::new(),
            };
            let resp = handle_http_request(&req, &engine, &auth);
            assert_eq!(resp.status, 200);
            String::from_utf8_lossy(&resp.body).into_owned()
        };
        let body = get("/rest/ip/ipsec/identity");
        assert!(body.contains("cabang"), "{body}");
        assert!(!body.contains("rahasia-uji-123"), "{body}");
        let body = get("/rest/ip/ipsec/identity?.proplist=peer,secret");
        assert!(!body.contains("rahasia-uji-123"), "{body}");
        // A query on a secret must not confirm a guessed value.
        let body = get("/rest/ip/ipsec/identity?secret=rahasia-uji-123");
        assert!(!body.contains("cabang"), "{body}");
    }

    #[test]
    fn routing_and_proxy_views_hide_credentials_without_sensitive_policy() {
        let mut eng = Engine::new(MockBackend::new());
        for command in [
            "/user group add name=viewer policy=read,web,api,rest-api,write,policy",
            "/user add name=looker group=viewer password=lookpw",
            "/user add name=boss group=full password=bosspw",
            "/routing bgp connection add name=p1 remote.address=192.0.2.2 remote.as=65002 as=65001 tcp-md5-key=Md5Secret1",
            "/routing filter rule add chain=out rule=\"set bgp-communities 65001:100; accept\" community=65001:100",
        ] {
            eng.execute(command, "admin").unwrap();
        }
        let mut auth_store = AuthStore::with_admin_password("adminpw");
        auth_store.sync_from_tables(
            &eng.backend().list_generic("user/group"),
            &eng.backend().list_generic("user"),
        );
        let engine = Arc::new(Mutex::new(eng));
        let auth = Arc::new(Mutex::new(auth_store));

        let call = |user: &str, password: &str, method: &str, path: &str, body: &str| {
            let mut headers = BTreeMap::new();
            headers.insert("authorization".into(), basic_hdr(user, password));
            headers.insert("x-openros-request".into(), "1".into());
            let req = HttpRequest {
                method: method.into(),
                path: path.into(),
                headers,
                body: body.as_bytes().to_vec(),
            };
            let resp = handle_http_request(&req, &engine, &auth);
            (
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            )
        };
        for path in [
            "/rest/routing/bird/status",
            "/rest/generic/routing/bgp/connection",
        ] {
            let (status, hidden) = call("looker", "lookpw", "GET", path, "");
            assert_eq!(status, 200, "{path}");
            assert!(!hidden.contains("Md5Secret1"), "{path}: {hidden}");
        }
        let (_, full) = call("boss", "bosspw", "GET", "/rest/routing/bird/status", "");
        assert!(full.contains("Md5Secret1"), "{full}");
        let (_, hidden) = call("looker", "lookpw", "GET", "/rest/routing/bird/status", "");
        assert!(hidden.contains("password \\\"***\\\""), "{hidden}");
        let view: JsonValue = serde_json::from_str(&hidden).unwrap();
        let conf = view["rendered_config"].as_str().unwrap();
        assert!(conf.contains("bgp_community.add((65001, 100));"), "{conf}");
        let custom = view["custom_config"].as_str().unwrap();
        assert!(custom.contains(HIDDEN_MARKER), "{custom}");

        // What was shown with parts hidden cannot be saved back over the real file.
        for path in [
            "/rest/routing/bird/custom-config",
            "/rest/tool/proxy-lb/raw-config",
        ] {
            let body = format!("{{\"content\": \"{HIDDEN_MARKER}\"}}");
            assert_eq!(
                call("looker", "lookpw", "POST", path, &body).0,
                400,
                "{path}"
            );
        }
        let (_, proxy) = call(
            "looker",
            "lookpw",
            "GET",
            "/rest/tool/proxy-lb/raw-config",
            "",
        );
        assert!(proxy.contains(HIDDEN_MARKER), "{proxy}");
    }

    #[test]
    fn a_connection_is_not_held_by_dripping_headers_or_unread_replies() {
        use tokio::io::AsyncWriteExt as _;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
            let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("secret123")));
            let limit = std::time::Duration::from_secs(60);
            let open = |room| {
                let (client, server) = tokio::io::duplex(room);
                let conn = tokio::spawn(handle_conn(
                    server,
                    "192.0.2.1".into(),
                    "www",
                    Arc::clone(&engine),
                    Arc::clone(&auth),
                ));
                (client, conn)
            };

            // A header that never ends, each byte well inside the per-read limit.
            let (mut client, conn) = open(1024);
            tokio::spawn(async move {
                while client.write_all(b"x").await.is_ok() {
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                }
            });
            assert!(tokio::time::timeout(limit, conn).await.is_ok(), "header");

            // A peer that asks for a page and never reads it.
            let (mut client, conn) = open(64);
            client
                .write_all(b"GET /webfig/ HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            assert!(tokio::time::timeout(limit, conn).await.is_ok(), "reply");
        });
    }

    #[test]
    fn rest_get_rejects_tailscale_mutations() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::default()));
        {
            let mut g = engine.lock().unwrap();
            g.execute("/user add name=noc group=write password=nocpw", "admin")
                .unwrap();
            let groups = g.backend().list_generic("user/group");
            let users = g.backend().list_generic("user");
            auth.lock().unwrap().sync_from_tables(&groups, &users);
        }
        let mut hdrs = BTreeMap::new();
        hdrs.insert("authorization".into(), "Basic bm9jOm5vY3B3".into());
        for path in [
            "/rest/interface/tailscale/up",
            "/rest/interface/tailscale/down",
            "/rest/interface/tailscale/logout",
        ] {
            let req = HttpRequest {
                method: "GET".into(),
                path: path.into(),
                headers: hdrs.clone(),
                body: Vec::new(),
            };
            assert_eq!(
                handle_http_request(&req, &engine, &auth).status,
                405,
                "GET {path} must be rejected with 405 Method Not Allowed"
            );
        }
    }
}
