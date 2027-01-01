//! Built-in MikroTik-compatible Web Portals for OpenROS-Rust (WebFig-consistent theme,
//! 40px top bar, 205px sidebar, and synchronized Light/Dark mode via `localStorage.openros_theme`):
//! - MRTG / Graphing Web UI (`/graphs`, `/graphs/`, `/graph`, `/mrtg`, `/graphs/iface/<name>`,
//!   `/graphs/cpu`, `/graphs/ram`, `/graphs/hdd`, `/graphs/queue/<name>`)
//! - User Manager Web Portal (`/userman`, `/userman/`, `/um`, `/um/`) + customer self-service API

use std::sync::{Arc, Mutex};

use openros_daemons::graphing::{DualSeries, GraphingStore};
use openros_engine::Engine;
use openros_sys::SystemBackend;
use serde_json::{Value as JsonValue, json};

use crate::{HttpRequest, HttpResponse};

const WEBFIG_SHARED_CSS: &str = r#"
:root{
  --bg-app:#f4f6f7;--bg-sidebar:#eef2f3;--bg-topbar:#eef2f3;--bg-surface:#ffffff;--bg-subtle:#f6f8f9;
  --bg-hover:#e5ecef;--bg-active:#ffffff;--bg-pill:#dfe5e8;--border:#d6dee2;--border-light:#e6ecef;
  --text:#1e293b;--text-strong:#0f172a;--text-muted:#64748b;--icon:#15697a;--accent:#0e7490;
  --accent-hover:#0c5f76;--accent-soft:#e0f2f7;--danger:#dc2626;--success:#16a34a;
  --shadow-sm:0 1px 2px rgba(15,23,42,.06);--radius:6px;
  --font:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,Helvetica,Arial,sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
}
[data-theme="dark"]{
  --bg-app:#12171e;--bg-sidebar:#161c24;--bg-topbar:#161c24;--bg-surface:#1c232d;--bg-subtle:#181f28;
  --bg-hover:#242e3b;--bg-active:#263241;--bg-pill:#222b37;--border:#2b3645;--border-light:#242e3a;
  --text:#d5dee8;--text-strong:#f8fafc;--text-muted:#8a99ad;--icon:#38bdf8;--accent:#38bdf8;
  --accent-hover:#0ea5e9;--accent-soft:rgba(56,189,248,.14);--danger:#ef4444;--success:#22c55e;
  --shadow-sm:0 1px 2px rgba(0,0,0,.25);
}
*{box-sizing:border-box}
html,body{height:100%;margin:0;padding:0;font-family:var(--font);font-size:12.5px;color:var(--text);background:var(--bg-app)}
a{color:var(--accent);text-decoration:none}
button,input,select{font-family:inherit;font-size:12.5px;color:var(--text)}
.shell{display:flex;height:100vh;width:100vw;overflow:hidden}
.sidebar{width:205px;min-width:205px;background:var(--bg-sidebar);border-right:1px solid var(--border);display:flex;flex-direction:column;padding:8px 6px;overflow-y:auto}
.sb-title{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);padding:10px 9px 4px}
.nav-item{display:flex;align-items:center;gap:8px;width:100%;padding:6px 9px;border:0;background:transparent;border-radius:6px;cursor:pointer;text-align:left;color:var(--text);position:relative;text-decoration:none}
.nav-item:hover{background:var(--bg-hover)}
.nav-item.active{background:var(--bg-active);color:var(--text-strong);font-weight:600;box-shadow:var(--shadow-sm)}
.nav-item.active::before{content:"";position:absolute;left:0;top:5px;bottom:5px;width:3px;border-radius:0 3px 3px 0;background:var(--accent)}
.nav-sep{height:1px;background:var(--border-light);margin:6px 8px}
.main-col{flex:1;display:flex;flex-direction:column;min-width:0;height:100vh}
.topbar{height:40px;min-height:40px;background:var(--bg-topbar);border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px;padding:0 10px}
.tb-identity{flex:1;max-width:680px;margin:0 auto;height:26px;background:var(--bg-pill);border-radius:6px;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:13px;color:var(--text-strong);padding:0 14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tb-group{display:inline-flex;border:1px solid var(--border);border-radius:6px;overflow:hidden;background:var(--bg-surface)}
.tb-group a,.tb-group button{height:26px;padding:0 10px;border:0;border-right:1px solid var(--border);background:transparent;cursor:pointer;display:inline-flex;align-items:center;gap:5px;color:var(--text);font-weight:500;text-decoration:none}
.tb-group a:last-child,.tb-group button:last-child{border-right:0}
.tb-group a:hover,.tb-group button:hover{background:var(--bg-hover)}
.tb-group a.active,.tb-group button.active{background:var(--accent);color:#fff}
.tb-icon-btn{width:28px;height:26px;display:inline-flex;align-items:center;justify-content:center;border:1px solid var(--border);background:var(--bg-surface);border-radius:5px;cursor:pointer;color:var(--text)}
.tb-icon-btn:hover{background:var(--bg-hover)}
.content{flex:1;overflow-y:auto;padding:16px 20px 36px}
.card{background:var(--bg-surface);border:1px solid var(--border);border-radius:var(--radius);padding:14px 16px;margin-bottom:14px;box-shadow:var(--shadow-sm)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px;margin:8px 0 20px}
.tile{display:block;background:var(--bg-surface);border:1px solid var(--border);border-radius:var(--radius);padding:13px 15px;color:var(--text);box-shadow:var(--shadow-sm);transition:border-color .15s}
.tile:hover{border-color:var(--accent)}
.tile h3{margin:0 0 5px;font-size:13.5px;color:var(--text-strong)}
.tile .sub{font-size:12px;color:var(--text-muted)}
.gtitle{font-weight:700;font-size:13px;margin-bottom:8px;color:var(--text-strong)}
.gsvg{width:100%;height:auto;display:block}
.gstats{display:flex;flex-wrap:wrap;gap:18px;font-size:12px;color:var(--text-muted);margin-top:8px}
.dot{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:middle}
.dot.rx{background:#16a34a}.dot.tx{background:#0284c7}.dot.res{background:#0e7490}
.sec-h{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted);margin:14px 0 8px}
.btn{padding:6px 12px;border-radius:5px;border:1px solid var(--border);background:var(--bg-surface);color:var(--text);cursor:pointer;font-weight:500}
.btn:hover{background:var(--bg-hover)}
.btn.primary{background:var(--accent);color:#fff;border-color:var(--accent)}
.btn.primary:hover{background:var(--accent-hover)}
.inp{background:var(--bg-surface);border:1px solid var(--border);border-radius:5px;color:var(--text-strong);padding:6px 9px;width:100%}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;border-bottom:1px solid var(--border);padding-bottom:8px}
.tab{padding:5px 12px;border-radius:5px;border:1px solid var(--border);background:var(--bg-subtle);color:var(--text-muted);cursor:pointer}
.tab.active{background:var(--accent);color:#fff;border-color:var(--accent);font-weight:600}
table{width:100%;border-collapse:collapse}
th,td{padding:7px 10px;border-bottom:1px solid var(--border-light);text-align:left}
th{background:var(--bg-subtle);color:var(--text-muted);font-weight:600;font-size:11.5px}
code{font-family:var(--mono);background:var(--bg-subtle);border:1px solid var(--border-light);padding:1px 5px;border-radius:4px}
.hide{display:none}
.embed .sidebar,.embed .topbar{display:none!important}
.embed .shell,.embed .main-col{height:auto;min-height:100vh}
"#;

const THEME_INIT_JS: &str = r#"<script>
(function(){
  const t = localStorage.getItem('openros_theme') || 'light';
  document.documentElement.setAttribute('data-theme', t);
  if (location.search.includes('embed=1')) document.documentElement.classList.add('embed');
})();
function togglePortalTheme(){
  const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', cur);
  localStorage.setItem('openros_theme', cur);
}
</script>"#;

fn html_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn fmt_bps(bps: u32) -> String {
    let v = bps as f64;
    if v >= 1_000_000_000.0 {
        format!("{:.2} Gbps", v / 1_000_000_000.0)
    } else if v >= 1_000_000.0 {
        format!("{:.2} Mbps", v / 1_000_000.0)
    } else if v >= 1_000.0 {
        format!("{:.1} kbps", v / 1_000.0)
    } else {
        format!("{bps} bps")
    }
}

fn fmt_kib(kib: u32) -> String {
    let v = kib as f64;
    if v >= 1_048_576.0 {
        format!("{:.2} GiB", v / 1_048_576.0)
    } else if v >= 1024.0 {
        format!("{:.1} MiB", v / 1024.0)
    } else {
        format!("{kib} KiB")
    }
}

fn series_stats(vals: &[u32]) -> (u32, u32, u32) {
    if vals.is_empty() {
        return (0, 0, 0);
    }
    let max = vals.iter().copied().max().unwrap_or(0);
    let sum: u64 = vals.iter().map(|&v| v as u64).sum();
    let avg = (sum / vals.len() as u64) as u32;
    let cur = *vals.last().unwrap_or(&0);
    (max, avg, cur)
}

fn render_dual_svg(title: &str, ds: &DualSeries) -> String {
    let w = 720.0f64;
    let h = 175.0f64;
    let pad_l = 68.0f64;
    let pad_r = 14.0f64;
    let pad_t = 16.0f64;
    let pad_b = 22.0f64;
    let pw = w - pad_l - pad_r;
    let ph = h - pad_t - pad_b;

    let n = ds.rx.len().min(ds.tx.len());
    let (rx_max, rx_avg, rx_cur) = series_stats(&ds.rx[..n]);
    let (tx_max, tx_avg, tx_cur) = series_stats(&ds.tx[..n]);
    let peak = rx_max.max(tx_max).max(1000) as f64;

    let mut grid = String::new();
    for step in 0..=4 {
        let frac = step as f64 / 4.0;
        let y = pad_t + ph * (1.0 - frac);
        let label = fmt_bps((peak * frac) as u32);
        grid.push_str(&format!(
            "<line x1=\"{pad_l:.1}\" y1=\"{y:.1}\" x2=\"{:.1}\" y2=\"{y:.1}\" stroke=\"var(--border)\" stroke-dasharray=\"3,3\"/>\
             <text x=\"{:.1}\" y=\"{:.1}\" fill=\"var(--text-muted)\" font-size=\"10\" text-anchor=\"end\">{}</text>",
            w - pad_r,
            pad_l - 6.0,
            y + 3.5,
            html_esc(&label)
        ));
    }

    let mut rx_pts = String::new();
    let mut tx_pts = String::new();
    for i in 0..n {
        let x = if n == 1 {
            pad_l + pw
        } else {
            pad_l + (i as f64 / (n - 1) as f64) * pw
        };
        let yr = pad_t + ph * (1.0 - (ds.rx[i] as f64 / peak).min(1.0));
        let yt = pad_t + ph * (1.0 - (ds.tx[i] as f64 / peak).min(1.0));
        rx_pts.push_str(&format!("{x:.1},{yr:.1} "));
        tx_pts.push_str(&format!("{x:.1},{yt:.1} "));
    }
    let rx_area = if n > 0 {
        format!(
            "{pad_l:.1},{:.1} {rx_pts}{:.1},{:.1}",
            pad_t + ph,
            w - pad_r,
            pad_t + ph
        )
    } else {
        String::new()
    };

    format!(
        "<div class=\"card\">\
          <div class=\"gtitle\">{}</div>\
          <svg viewBox=\"0 0 {w:.0} {h:.0}\" class=\"gsvg\">\
            <rect x=\"{pad_l:.1}\" y=\"{pad_t:.1}\" width=\"{pw:.1}\" height=\"{ph:.1}\" fill=\"var(--bg-subtle)\" stroke=\"var(--border)\"/>\
            {grid}{}{}{}\
          </svg>\
          <div class=\"gstats\">\
            <span><i class=\"dot rx\"></i><b>In (Rx):</b> Max {} &nbsp;|&nbsp; Avg {} &nbsp;|&nbsp; Cur <b>{}</b></span>\
            <span><i class=\"dot tx\"></i><b>Out (Tx):</b> Max {} &nbsp;|&nbsp; Avg {} &nbsp;|&nbsp; Cur <b>{}</b></span>\
          </div>\
        </div>",
        html_esc(title),
        if rx_area.is_empty() {
            String::new()
        } else {
            format!("<polygon points=\"{rx_area}\" fill=\"rgba(22,163,74,0.22)\"/>")
        },
        if rx_pts.is_empty() {
            String::new()
        } else {
            format!(
                "<polyline points=\"{rx_pts}\" fill=\"none\" stroke=\"#16a34a\" stroke-width=\"1.8\"/>"
            )
        },
        if tx_pts.is_empty() {
            String::new()
        } else {
            format!(
                "<polyline points=\"{tx_pts}\" fill=\"none\" stroke=\"#0284c7\" stroke-width=\"1.8\"/>"
            )
        },
        fmt_bps(rx_max),
        fmt_bps(rx_avg),
        fmt_bps(rx_cur),
        fmt_bps(tx_max),
        fmt_bps(tx_avg),
        fmt_bps(tx_cur)
    )
}

fn render_single_svg(title: &str, vals: &[u32], max_cap: u32, is_pct: bool) -> String {
    let w = 720.0f64;
    let h = 165.0f64;
    let pad_l = 68.0f64;
    let pad_r = 14.0f64;
    let pad_t = 16.0f64;
    let pad_b = 22.0f64;
    let pw = w - pad_l - pad_r;
    let ph = h - pad_t - pad_b;

    let (vmax, vavg, vcur) = series_stats(vals);
    let peak = if is_pct {
        100.0
    } else {
        max_cap.max(vmax).max(1024) as f64
    };
    let fmt_v = |v: u32| if is_pct { format!("{v}%") } else { fmt_kib(v) };

    let mut grid = String::new();
    for step in 0..=4 {
        let frac = step as f64 / 4.0;
        let y = pad_t + ph * (1.0 - frac);
        let label = fmt_v((peak * frac) as u32);
        grid.push_str(&format!(
            "<line x1=\"{pad_l:.1}\" y1=\"{y:.1}\" x2=\"{:.1}\" y2=\"{y:.1}\" stroke=\"var(--border)\" stroke-dasharray=\"3,3\"/>\
             <text x=\"{:.1}\" y=\"{:.1}\" fill=\"var(--text-muted)\" font-size=\"10\" text-anchor=\"end\">{}</text>",
            w - pad_r, pad_l - 6.0, y + 3.5, html_esc(&label)
        ));
    }

    let n = vals.len();
    let mut pts = String::new();
    for (i, &val) in vals.iter().enumerate() {
        let x = if n <= 1 {
            pad_l + pw
        } else {
            pad_l + (i as f64 / (n - 1) as f64) * pw
        };
        let y = pad_t + ph * (1.0 - (val as f64 / peak).min(1.0));
        pts.push_str(&format!("{x:.1},{y:.1} "));
    }
    let area = if n > 0 {
        format!(
            "{pad_l:.1},{:.1} {pts}{:.1},{:.1}",
            pad_t + ph,
            w - pad_r,
            pad_t + ph
        )
    } else {
        String::new()
    };

    format!(
        "<div class=\"card\">\
          <div class=\"gtitle\">{}</div>\
          <svg viewBox=\"0 0 {w:.0} {h:.0}\" class=\"gsvg\">\
            <rect x=\"{pad_l:.1}\" y=\"{pad_t:.1}\" width=\"{pw:.1}\" height=\"{ph:.1}\" fill=\"var(--bg-subtle)\" stroke=\"var(--border)\"/>\
            {grid}{}{}\
          </svg>\
          <div class=\"gstats\">\
            <span><i class=\"dot res\"></i>Max {} &nbsp;|&nbsp; Avg {} &nbsp;|&nbsp; Cur <b>{}</b> &nbsp;|&nbsp; Total {}</span>\
          </div>\
        </div>",
        html_esc(title),
        if area.is_empty() {
            String::new()
        } else {
            format!("<polygon points=\"{area}\" fill=\"rgba(14,116,144,0.22)\"/>")
        },
        if pts.is_empty() {
            String::new()
        } else {
            format!(
                "<polyline points=\"{pts}\" fill=\"none\" stroke=\"var(--accent)\" stroke-width=\"1.8\"/>"
            )
        },
        fmt_v(vmax),
        fmt_v(vavg),
        fmt_v(vcur),
        fmt_v(peak as u32)
    )
}

fn graph_page_shell(
    title: &str,
    identity: &str,
    refresh_secs: u32,
    active_nav: &str,
    iface_names: &[String],
    body: &str,
) -> HttpResponse {
    let meta_refresh = if refresh_secs > 0 {
        format!("<meta http-equiv=\"refresh\" content=\"{refresh_secs}\">")
    } else {
        String::new()
    };
    let mut sb_ifaces = String::new();
    for name in iface_names {
        let act = if active_nav == format!("iface:{name}") {
            " active"
        } else {
            ""
        };
        sb_ifaces.push_str(&format!(
            "<a class=\"nav-item{act}\" href=\"/graphs/iface/{}/\">{}</a>",
            html_esc(name),
            html_esc(name)
        ));
    }
    let html = format!(
        "<!doctype html><html lang=\"en\" data-theme=\"light\"><head><meta charset=\"utf-8\">\
        <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">{meta_refresh}\
        <title>{} — {} Graphing</title><style>{WEBFIG_SHARED_CSS}</style>{THEME_INIT_JS}</head><body>\
        <div class=\"shell\">\
          <aside class=\"sidebar\">\
            <div class=\"sb-title\">Graphing / MRTG</div>\
            <a class=\"nav-item{}\" href=\"/graphs/\">All Graphs (Overview)</a>\
            <div class=\"nav-sep\"></div>\
            <div class=\"sb-title\">Interfaces</div>\
            {sb_ifaces}\
            <div class=\"nav-sep\"></div>\
            <div class=\"sb-title\">Resources</div>\
            <a class=\"nav-item{}\" href=\"/graphs/cpu/\">CPU Usage</a>\
            <a class=\"nav-item{}\" href=\"/graphs/ram/\">Memory Usage</a>\
            <a class=\"nav-item{}\" href=\"/graphs/hdd/\">HDD Usage</a>\
            <div class=\"nav-sep\"></div>\
            <div class=\"sb-title\">OpenROS Portals</div>\
            <a class=\"nav-item\" href=\"/webfig/\">WebFig RouterOS UI</a>\
            <a class=\"nav-item\" href=\"/webfig/#tools/graphing:iface_rules\">Graphing Rules</a>\
            <a class=\"nav-item\" href=\"/userman\">User Manager (/userman)</a>\
          </aside>\
          <div class=\"main-col\">\
            <header class=\"topbar\">\
              <div class=\"tb-identity\">{} &mdash; Graphing / MRTG</div>\
              <div class=\"tb-group\">\
                <a href=\"/webfig/\">WebFig</a>\
                <a class=\"active\" href=\"/graphs/\">Graphs</a>\
                <a href=\"/userman\">UserMan</a>\
              </div>\
              <button class=\"tb-icon-btn\" title=\"Toggle Light / Dark Theme\" onclick=\"togglePortalTheme()\">&#9680;</button>\
            </header>\
            <main class=\"content\">{body}</main>\
          </div>\
        </div></body></html>",
        html_esc(title),
        html_esc(identity),
        if active_nav == "index" { " active" } else { "" },
        if active_nav == "cpu" { " active" } else { "" },
        if active_nav == "ram" { " active" } else { "" },
        if active_nav == "hdd" { " active" } else { "" },
        html_esc(identity),
    );
    HttpResponse::html(&html)
}

/// Check whether `peer_ip` matches a comma-separated list of IPv4/IPv6 CIDR `allow-address` entries.
pub(crate) fn peer_matches_allow_cidr(peer_ip: &str, allow_list: &str) -> bool {
    let Ok(peer) = peer_ip.trim().parse::<std::net::IpAddr>() else {
        return true; // local/test calls without peer IP
    };
    if peer.is_loopback() {
        return true;
    }
    let trimmed = allow_list.trim();
    if trimmed.is_empty() || trimmed == "0.0.0.0/0" || trimmed == "::/0" {
        return true;
    }
    for entry in trimmed.split(',') {
        let e = entry.trim();
        if e.is_empty() || e == "0.0.0.0/0" || e == "::/0" {
            return true;
        }
        let (ip_str, pfx_opt) = match e.split_once('/') {
            Some((a, b)) => (a, b.parse::<u32>().ok()),
            None => (e, None),
        };
        let Ok(net) = ip_str.parse::<std::net::IpAddr>() else {
            continue;
        };
        match (peer, net) {
            (std::net::IpAddr::V4(p4), std::net::IpAddr::V4(n4)) => {
                let pfx = pfx_opt.unwrap_or(32).min(32);
                let mask = if pfx == 0 { 0u32 } else { !0u32 << (32 - pfx) };
                if (u32::from(p4) & mask) == (u32::from(n4) & mask) {
                    return true;
                }
            }
            (std::net::IpAddr::V6(p6), std::net::IpAddr::V6(n6)) => {
                let pfx = pfx_opt.unwrap_or(128).min(128);
                let mask = if pfx == 0 {
                    0u128
                } else {
                    !0u128 << (128 - pfx)
                };
                if (u128::from(p6) & mask) == (u128::from(n6) & mask) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Constant-time byte-slice equality (mitigates timing leaks on subscriber password comparison).
fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff: u8 = if ab.len() == bb.len() { 0 } else { 1 };
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Handle RouterOS-style MRTG `/graphs`, `/graph`, `/mrtg` and `/userman`, `/um` web routes.
pub(crate) fn handle_web_portals<B: SystemBackend>(
    req: &HttpRequest,
    path_only: &str,
    engine: &Arc<Mutex<Engine<B>>>,
    auth: &Arc<Mutex<openros_auth::AuthStore>>,
) -> Option<HttpResponse> {
    if req.method == "GET"
        && (matches!(
            path_only,
            "/graphs" | "/graphs/" | "/graph" | "/graph/" | "/mrtg" | "/mrtg/"
        ) || path_only.starts_with("/graphs/"))
    {
        let (identity, refresh, iface_rules, res_rules, queue_rules, ifaces, queues) = {
            let g = engine.lock().expect("engine mutex poisoned");
            let settings = g
                .backend()
                .list_generic("tool/graphing")
                .into_iter()
                .next()
                .unwrap_or_default();
            let refresh = settings
                .get("page-refresh")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(300);
            (
                g.identity(),
                refresh,
                g.backend().list_generic("tool/graphing/interface"),
                g.backend().list_generic("tool/graphing/resource"),
                g.backend().list_generic("tool/graphing/queue"),
                g.backend().list_interfaces(),
                g.backend().list_generic("queue/simple"),
            )
        };
        let peer_ip = req
            .headers
            .get("x-openros-peer-ip")
            .map(String::as_str)
            .unwrap_or("");
        let mut all_allow: Vec<&str> = Vec::new();
        for r in iface_rules
            .iter()
            .chain(res_rules.iter())
            .chain(queue_rules.iter())
        {
            if r.get("disabled").map(String::as_str) != Some("yes") {
                all_allow.push(
                    r.get("allow-address")
                        .map(String::as_str)
                        .unwrap_or("0.0.0.0/0"),
                );
            }
        }
        if !all_allow.is_empty()
            && !peer_ip.is_empty()
            && !all_allow
                .iter()
                .any(|cidr| peer_matches_allow_cidr(peer_ip, cidr))
        {
            return Some(HttpResponse::json(
                403,
                "Forbidden",
                &json!({"error": 403, "message": "client IP not allowed by Graphing allow-address rule"}),
            ));
        }
        let store = GraphingStore::load_live();
        let active_iface_rules: Vec<&str> = iface_rules
            .iter()
            .filter(|r| r.get("disabled").map(String::as_str) != Some("yes"))
            .map(|r| r.get("interface").map(String::as_str).unwrap_or("all"))
            .collect();
        let matched_iface_names: Vec<String> = ifaces
            .iter()
            .filter(|ifc| {
                active_iface_rules
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case("all") || *r == ifc.name)
            })
            .map(|i| i.name.clone())
            .collect();

        if let Some(rest) = path_only.strip_prefix("/graphs/iface/") {
            let name = rest.trim_matches('/');
            let tf = store.interfaces.get(name).cloned().unwrap_or_default();
            let body = format!(
                "<div class=\"sec-h\">Interface Traffic Graph: {}</div>{}{}{}{}",
                html_esc(name),
                render_dual_svg("Daily Graph (5-second live / 5-minute avg)", &tf.daily),
                render_dual_svg("Weekly Graph", &tf.weekly),
                render_dual_svg("Monthly Graph", &tf.monthly),
                render_dual_svg("Yearly Graph", &tf.yearly),
            );
            return Some(graph_page_shell(
                &format!("Interface {name}"),
                &identity,
                refresh,
                &format!("iface:{name}"),
                &matched_iface_names,
                &body,
            ));
        }

        if matches!(path_only, "/graphs/cpu" | "/graphs/cpu/") {
            let body = format!(
                "<div class=\"sec-h\">Resource Graph: CPU Usage (%)</div>{}{}{}{}",
                render_single_svg("CPU Daily Graph", &store.cpu.daily, 100, true),
                render_single_svg("CPU Weekly Graph", &store.cpu.weekly, 100, true),
                render_single_svg("CPU Monthly Graph", &store.cpu.monthly, 100, true),
                render_single_svg("CPU Yearly Graph", &store.cpu.yearly, 100, true),
            );
            return Some(graph_page_shell(
                "CPU",
                &identity,
                refresh,
                "cpu",
                &matched_iface_names,
                &body,
            ));
        }

        if matches!(path_only, "/graphs/ram" | "/graphs/ram/") {
            let body = format!(
                "<div class=\"sec-h\">Resource Graph: Memory Usage</div>{}{}{}{}",
                render_single_svg(
                    "Memory Daily Graph",
                    &store.memory.daily,
                    store.memory.total,
                    false
                ),
                render_single_svg(
                    "Memory Weekly Graph",
                    &store.memory.weekly,
                    store.memory.total,
                    false
                ),
                render_single_svg(
                    "Memory Monthly Graph",
                    &store.memory.monthly,
                    store.memory.total,
                    false
                ),
                render_single_svg(
                    "Memory Yearly Graph",
                    &store.memory.yearly,
                    store.memory.total,
                    false
                ),
            );
            return Some(graph_page_shell(
                "Memory",
                &identity,
                refresh,
                "ram",
                &matched_iface_names,
                &body,
            ));
        }

        if matches!(path_only, "/graphs/hdd" | "/graphs/hdd/") {
            let body = format!(
                "<div class=\"sec-h\">Resource Graph: HDD Usage</div>{}{}{}{}",
                render_single_svg("HDD Daily Graph", &store.hdd.daily, store.hdd.total, false),
                render_single_svg(
                    "HDD Weekly Graph",
                    &store.hdd.weekly,
                    store.hdd.total,
                    false
                ),
                render_single_svg(
                    "HDD Monthly Graph",
                    &store.hdd.monthly,
                    store.hdd.total,
                    false
                ),
                render_single_svg(
                    "HDD Yearly Graph",
                    &store.hdd.yearly,
                    store.hdd.total,
                    false
                ),
            );
            return Some(graph_page_shell(
                "HDD",
                &identity,
                refresh,
                "hdd",
                &matched_iface_names,
                &body,
            ));
        }

        if let Some(rest) = path_only.strip_prefix("/graphs/queue/") {
            let name = rest.trim_matches('/');
            let empty = DualSeries::default();
            let body = format!(
                "<div class=\"sec-h\">Simple Queue Graph: {}</div>{}{}",
                html_esc(name),
                render_dual_svg("Daily Queue Traffic Graph", &empty),
                render_dual_svg("Weekly Queue Traffic Graph", &empty),
            );
            return Some(graph_page_shell(
                &format!("Queue {name}"),
                &identity,
                refresh,
                "index",
                &matched_iface_names,
                &body,
            ));
        }

        let has_res_rule = res_rules
            .iter()
            .any(|r| r.get("disabled").map(String::as_str) != Some("yes"));
        let active_q_rules: Vec<&str> = queue_rules
            .iter()
            .filter(|r| r.get("disabled").map(String::as_str) != Some("yes"))
            .map(|r| r.get("simple-queue").map(String::as_str).unwrap_or("all"))
            .collect();

        let mut body = String::new();
        if !matched_iface_names.is_empty() {
            body.push_str("<div class=\"sec-h\">Interface Graphs</div><div class=\"grid\">");
            for name in &matched_iface_names {
                let (rx_cur, tx_cur) = store
                    .interfaces
                    .get(name)
                    .map(|tf| {
                        (
                            tf.daily.rx.last().copied().unwrap_or(0),
                            tf.daily.tx.last().copied().unwrap_or(0),
                        )
                    })
                    .unwrap_or((0, 0));
                body.push_str(&format!(
                    "<a class=\"tile\" href=\"/graphs/iface/{}/\"><h3>{}</h3>\
                     <div class=\"sub\">Rx: <b style=\"color:#16a34a\">{}</b> &nbsp;|&nbsp; Tx: <b style=\"color:#0284c7\">{}</b></div></a>",
                    html_esc(name), html_esc(name), fmt_bps(rx_cur), fmt_bps(tx_cur),
                ));
            }
            body.push_str("</div>");
        }

        if has_res_rule {
            let cpu_cur = store.cpu.daily.last().copied().unwrap_or(0);
            let mem_cur = store.memory.daily.last().copied().unwrap_or(0);
            let hdd_cur = store.hdd.daily.last().copied().unwrap_or(0);
            body.push_str(&format!(
                "<div class=\"sec-h\">Resource Graphs</div><div class=\"grid\">\
                  <a class=\"tile\" href=\"/graphs/cpu/\"><h3>CPU Usage</h3><div class=\"sub\">Current: <b>{cpu_cur}%</b></div></a>\
                  <a class=\"tile\" href=\"/graphs/ram/\"><h3>Memory Usage</h3><div class=\"sub\">Used: <b>{}</b> / {}</div></a>\
                  <a class=\"tile\" href=\"/graphs/hdd/\"><h3>HDD Usage</h3><div class=\"sub\">Used: <b>{}</b> / {}</div></a>\
                </div>",
                fmt_kib(mem_cur), fmt_kib(store.memory.total), fmt_kib(hdd_cur), fmt_kib(store.hdd.total),
            ));
        }

        let matched_queues: Vec<_> = queues
            .iter()
            .filter(|q| {
                let qn = q.get("name").map(String::as_str).unwrap_or("");
                !qn.is_empty()
                    && active_q_rules
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case("all") || *r == qn)
            })
            .collect();
        if !matched_queues.is_empty() {
            body.push_str("<div class=\"sec-h\">Queue Graphs</div><div class=\"grid\">");
            for q in &matched_queues {
                let qn = q.get("name").map(String::as_str).unwrap_or("");
                body.push_str(&format!(
                    "<a class=\"tile\" href=\"/graphs/queue/{}/\"><h3>{}</h3><div class=\"sub\">Target: {}</div></a>",
                    html_esc(qn), html_esc(qn), html_esc(q.get("target").map(String::as_str).unwrap_or("-")),
                ));
            }
            body.push_str("</div>");
        }

        if body.is_empty() {
            body.push_str(
                "<div class=\"card\">\
                  <b>Belum ada Graphing Rule yang aktif.</b><br><br>\
                  Tambahkan rule melalui <b>WinBox 4 &rarr; Tools &rarr; Graphing</b>, <b>WebFig &rarr; Tools &rarr; Graphing</b>,\
                  atau CLI: <code>/tool graphing interface add interface=all</code>.\
                </div>",
            );
        }

        return Some(graph_page_shell(
            "Overview",
            &identity,
            refresh,
            "index",
            &matched_iface_names,
            &body,
        ));
    }

    if req.method == "POST" && path_only == "/userman/api/customer" {
        let peer_ip = req
            .headers
            .get("x-openros-peer-ip")
            .map(String::as_str)
            .unwrap_or("");
        {
            let guard = auth.lock().expect("auth mutex poisoned");
            if let Some(rem) = guard.is_ip_locked(peer_ip) {
                return Some(HttpResponse::json(
                    429,
                    "Too Many Requests",
                    &json!({"error": format!("Terlalu banyak percobaan gagal; coba lagi dalam {rem} detik")}),
                ));
            }
        }
        let Ok(val) = serde_json::from_slice::<JsonValue>(&req.body) else {
            return Some(HttpResponse::json(
                400,
                "Bad Request",
                &json!({"error": "invalid JSON"}),
            ));
        };
        let u = val
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let p = val.get("password").and_then(|v| v.as_str()).unwrap_or("");
        let g = engine.lock().expect("engine mutex poisoned");
        let users = g.backend().list_generic("user-manager/user");
        let Some(found) = users.iter().find(|r| {
            r.get("name").map(String::as_str) == Some(u)
                && r.get("disabled").map(String::as_str) != Some("yes")
                && ct_eq_str(r.get("password").map(String::as_str).unwrap_or(""), p)
        }) else {
            auth.lock()
                .expect("auth mutex poisoned")
                .record_login_failure(peer_ip);
            return Some(HttpResponse::json(
                401,
                "Unauthorized",
                &json!({"error": "Username atau password User Manager salah / dinonaktifkan"}),
            ));
        };
        auth.lock()
            .expect("auth mutex poisoned")
            .record_login_success(peer_ip);
        let profiles = g.backend().list_generic("user-manager/user-profile");
        let active_prof = found
            .get("profile")
            .cloned()
            .or_else(|| {
                profiles
                    .iter()
                    .find(|pr| pr.get("user").map(String::as_str) == Some(u))
                    .and_then(|pr| pr.get("profile").cloned())
            })
            .unwrap_or_else(|| "default".into());
        return Some(HttpResponse::json(
            200,
            "OK",
            &json!({
                "ok": true,
                "username": u,
                "profile": active_prof,
                "shared_users": found.get("shared-users").map(String::as_str).unwrap_or("1"),
                "group": found.get("group").map(String::as_str).unwrap_or("default"),
                "comment": found.get("comment").map(String::as_str).unwrap_or(""),
            }),
        ));
    }

    if req.method == "GET" && matches!(path_only, "/cgnat" | "/cgnat/") {
        return Some(HttpResponse {
            status: 302,
            reason: "Found",
            content_type: "text/plain; charset=utf-8",
            body: b"Redirecting to /webfig/#ip/cgnat-pba".to_vec(),
            extra_headers: vec![("Location".into(), "/webfig/#ip/cgnat-pba".into())],
        });
    }

    if req.method == "GET" && matches!(path_only, "/userman" | "/userman/" | "/um" | "/um/") {
        let identity = engine.lock().expect("engine mutex poisoned").identity();
        let html = render_userman_portal_html(&identity);
        return Some(HttpResponse::html(&html));
    }

    None
}

fn render_userman_portal_html(identity: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="id" data-theme="light">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{id} — User Manager (/userman)</title>
<style>{css}</style>
{theme_js}
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <div class="sb-title">User Manager</div>
    <button class="nav-item active" id="sb-users" onclick="showTab('users')">Users</button>
    <button class="nav-item" id="sb-profiles" onclick="showTab('profiles')">Profiles</button>
    <button class="nav-item" id="sb-limitations" onclick="showTab('limitations')">Limitations</button>
    <button class="nav-item" id="sb-routers" onclick="showTab('routers')">Routers (NAS)</button>
    <button class="nav-item" id="sb-sessions" onclick="showTab('sessions')">Live Sessions</button>
    <div class="nav-sep"></div>
    <div class="sb-title">OpenROS Portals</div>
    <a class="nav-item" href="/webfig/">WebFig RouterOS UI</a>
    <a class="nav-item" href="/webfig/#user-manager">Full WebFig UserMan</a>
    <a class="nav-item" href="/graphs/">Graphs / MRTG (/graphs)</a>
  </aside>
  <div class="main-col">
    <header class="topbar">
      <div class="tb-identity">{id} &mdash; User Manager (/userman)</div>
      <div class="tb-group">
        <a href="/webfig/">WebFig</a>
        <a href="/graphs/">Graphs</a>
        <a class="active" href="/userman">UserMan</a>
      </div>
      <button class="tb-icon-btn" title="Toggle Light / Dark Theme" onclick="togglePortalTheme()">&#9680;</button>
    </header>
    <main class="content">
      <div id="login-view" class="card" style="max-width:440px;margin:28px auto">
        <div class="tabs">
          <button id="m-admin" class="tab active" onclick="setMode('admin')">Admin Management</button>
          <button id="m-cust" class="tab" onclick="setMode('customer')">Customer Self-Service</button>
        </div>
        <div style="margin-bottom:10px"><label style="font-size:11.5px;color:var(--text-muted)">Username</label><input id="u-in" class="inp" value="admin" /></div>
        <div style="margin-bottom:14px"><label style="font-size:11.5px;color:var(--text-muted)">Password</label><input id="p-in" type="password" class="inp" onkeydown="if(event.key==='Enter')doLogin()" /></div>
        <button class="btn primary" style="width:100%" onclick="doLogin()">Sign In</button>
        <div id="login-msg" style="margin-top:8px;font-size:12px"></div>
      </div>

      <div id="cust-view" class="card hide" style="max-width:520px;margin:24px auto">
        <div class="gtitle">Customer Account Status</div>
        <div id="cust-body"></div>
        <div style="margin-top:14px"><button class="btn" onclick="logout()">Sign Out</button></div>
      </div>

      <div id="admin-view" class="hide">
        <div style="display:flex;gap:8px;align-items:center;justify-content:space-between;margin-bottom:10px;flex-wrap:wrap">
          <div id="adm-msg" style="font-size:12px;font-weight:500"></div>
          <div style="display:flex;gap:8px;margin-left:auto">
            <button class="btn primary" onclick="reloadUm()">Apply &amp; Reload FreeRADIUS</button>
            <button class="btn" onclick="logout()">Logout</button>
          </div>
        </div>

        <div id="t-users" class="card">
          <div class="gtitle">Add User / Subscriber</div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin-bottom:12px">
            <input id="nu-name" class="inp" placeholder="Username" />
            <input id="nu-pass" class="inp" placeholder="Password" />
            <input id="nu-prof" class="inp" placeholder="Profile (optional)" />
            <button class="btn primary" onclick="addUm('user-manager/user',{{name:v('nu-name'),password:v('nu-pass'),profile:v('nu-prof')}},['nu-name','nu-pass','nu-prof'])">Add User</button>
          </div>
          <table><thead><tr><th>Username</th><th>Profile</th><th>Shared Users</th><th>Action</th></tr></thead><tbody id="tb-users"></tbody></table>
        </div>

        <div id="t-profiles" class="card hide">
          <div class="gtitle">Add Profile</div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin-bottom:12px">
            <input id="np-name" class="inp" placeholder="Name (e.g. paket-10m)" />
            <input id="np-price" class="inp" placeholder="Price" />
            <input id="np-val" class="inp" placeholder="Validity (e.g. 30d)" />
            <button class="btn primary" onclick="addUm('user-manager/profile',{{name:v('np-name'),price:v('np-price'),validity:v('np-val')}},['np-name','np-price','np-val'])">Add Profile</button>
          </div>
          <table><thead><tr><th>Name</th><th>Price</th><th>Validity</th><th>Action</th></tr></thead><tbody id="tb-profiles"></tbody></table>
        </div>

        <div id="t-limitations" class="card hide">
          <div class="gtitle">Add Limitation</div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin-bottom:12px">
            <input id="nl-name" class="inp" placeholder="Name (e.g. limit-10m)" />
            <input id="nl-rx" class="inp" placeholder="Rate Limit Rx (bps)" />
            <input id="nl-tx" class="inp" placeholder="Rate Limit Tx (bps)" />
            <button class="btn primary" onclick="addUm('user-manager/limitation',{{name:v('nl-name'),'rate-limit-rx':v('nl-rx'),'rate-limit-tx':v('nl-tx')}},['nl-name','nl-rx','nl-tx'])">Add Limitation</button>
          </div>
          <table><thead><tr><th>Name</th><th>Rx Limit</th><th>Tx Limit</th><th>Action</th></tr></thead><tbody id="tb-limitations"></tbody></table>
        </div>

        <div id="t-routers" class="card hide">
          <div class="gtitle">Add Router (NAS Client)</div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin-bottom:12px">
            <input id="nr-name" class="inp" placeholder="Name" />
            <input id="nr-addr" class="inp" placeholder="IP Address (127.0.0.1)" />
            <input id="nr-sec" class="inp" placeholder="Shared Secret" />
            <button class="btn primary" onclick="addUm('user-manager/router',{{name:v('nr-name'),address:v('nr-addr'),'shared-secret':v('nr-sec')}},['nr-name','nr-addr','nr-sec'])">Add Router</button>
          </div>
          <table><thead><tr><th>Name</th><th>Address</th><th>Shared Secret</th><th>Action</th></tr></thead><tbody id="tb-routers"></tbody></table>
        </div>

        <div id="t-sessions" class="card hide">
          <div class="gtitle">Live RADIUS Sessions</div>
          <pre id="sess-pre" style="background:var(--bg-subtle);border:1px solid var(--border);padding:10px;border-radius:6px;overflow:auto;font-family:var(--mono);font-size:12px"></pre>
        </div>
      </div>
    </main>
  </div>
</div>
<script>
let mode='admin', authHdr='';
const v = id => (document.getElementById(id).value||'').trim();
function esc(s){{
  return String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}
function setMsg(text,isErr){{
  const el=document.getElementById('adm-msg');
  el.style.color=isErr?'var(--danger)':'var(--success)';
  el.textContent=text||'';
}}
function setMode(m){{
  mode=m;
  document.getElementById('m-admin').classList.toggle('active',m==='admin');
  document.getElementById('m-cust').classList.toggle('active',m==='customer');
  document.getElementById('u-in').value = m==='admin' ? 'admin' : '';
}}
async function api(method,url,body){{
  const r = await fetch(url,{{method,credentials:'omit',headers:{{'Authorization':authHdr,'Content-Type':'application/json','X-OpenROS-Request':'1'}},body:body?JSON.stringify(body):undefined}});
  if(!r.ok) throw new Error((await r.text())||r.statusText);
  return r.json();
}}
async function doLogin(){{
  const u=v('u-in'), p=document.getElementById('p-in').value||'';
  const msg=document.getElementById('login-msg'); msg.textContent='';
  try{{
    if(mode==='customer'){{
      const r = await fetch('/userman/api/customer',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{username:u,password:p}})}});
      const d = await r.json();
      if(!r.ok) throw new Error(d.error||'Login failed');
      document.getElementById('login-view').classList.add('hide');
      document.getElementById('cust-view').classList.remove('hide');
      document.getElementById('cust-body').innerHTML = `<p><b>Username:</b> ${{esc(d.username)}}</p><p><b>Profile:</b> ${{esc(d.profile)}}</p><p><b>Shared Users:</b> ${{esc(d.shared_users)}}</p><p><b>Comment:</b> ${{esc(d.comment||'-')}}</p>`;
    }}else{{
      // [P-15] UTF-8 encode credentials before Base64 so non-ASCII passwords authenticate
      const utf8 = new TextEncoder().encode(u+':'+p);
      let bin = '';
      for(const b of utf8) bin += String.fromCharCode(b);
      authHdr='Basic '+btoa(bin);
      await api('GET','/rest/user-manager/status');
      document.getElementById('login-view').classList.add('hide');
      document.getElementById('admin-view').classList.remove('hide');
      await refreshAll();
    }}
  }}catch(e){{ msg.style.color='var(--danger)'; msg.textContent=e.message; }}
}}
function logout(){{ authHdr=''; location.reload(); }}
function showTab(t){{
  ['users','profiles','limitations','routers','sessions'].forEach(x=>{{
    document.getElementById('t-'+x).classList.toggle('hide',x!==t);
    document.getElementById('sb-'+x).classList.toggle('active',x===t);
  }});
}}
async function addUm(table,data,clearIds){{
  if(!data || !data.name){{ setMsg('Name / Username wajib diisi.',true); return; }}
  try{{
    await api('PUT','/rest/generic/'+table,data);
    (clearIds||[]).forEach(id=>{{ const el=document.getElementById(id); if(el) el.value=''; }});
    await refreshAll();
    setMsg('Saved & synced to FreeRADIUS.',false);
  }}catch(e){{ setMsg(e.message,true); }}
}}
async function delUm(table,id){{
  try{{ await api('DELETE','/rest/generic/'+table+'/'+encodeURIComponent(id)); await refreshAll(); setMsg('Removed entry.',false); }}
  catch(e){{ setMsg(e.message,true); }}
}}
async function reloadUm(){{
  try{{ const r=await api('POST','/rest/user-manager/reload',{{}}); setMsg(r.message||'Reloaded',false); }}
  catch(e){{ setMsg(e.message,true); }}
}}
async function refreshAll(){{
  const [users,profs,lims,rtrs,st] = await Promise.all([
    api('GET','/rest/generic/user-manager/user'),
    api('GET','/rest/generic/user-manager/profile'),
    api('GET','/rest/generic/user-manager/limitation'),
    api('GET','/rest/generic/user-manager/router'),
    api('GET','/rest/user-manager/status')
  ]);
  document.getElementById('tb-users').innerHTML = (users||[]).map(r=>`<tr><td><b>${{esc(r.name||'')}}</b></td><td>${{esc(r.profile||'-')}}</td><td>${{esc(r['shared-users']||'1')}}</td><td><button class="btn" data-table="user-manager/user" data-id="${{esc(r['.id']||'')}}" onclick="delUm(this.dataset.table,this.dataset.id)">Remove</button></td></tr>`).join('') || '<tr><td colspan="4" style="color:var(--text-muted)">No users yet.</td></tr>';
  document.getElementById('tb-profiles').innerHTML = (profs||[]).map(r=>`<tr><td><b>${{esc(r.name||'')}}</b></td><td>${{esc(r.price||'0')}}</td><td>${{esc(r.validity||'-')}}</td><td><button class="btn" data-table="user-manager/profile" data-id="${{esc(r['.id']||'')}}" onclick="delUm(this.dataset.table,this.dataset.id)">Remove</button></td></tr>`).join('') || '<tr><td colspan="4" style="color:var(--text-muted)">No profiles yet.</td></tr>';
  document.getElementById('tb-limitations').innerHTML = (lims||[]).map(r=>`<tr><td><b>${{esc(r.name||'')}}</b></td><td>${{esc(r['rate-limit-rx']||'-')}}</td><td>${{esc(r['rate-limit-tx']||'-')}}</td><td><button class="btn" data-table="user-manager/limitation" data-id="${{esc(r['.id']||'')}}" onclick="delUm(this.dataset.table,this.dataset.id)">Remove</button></td></tr>`).join('') || '<tr><td colspan="4" style="color:var(--text-muted)">No limitations yet.</td></tr>';
  document.getElementById('tb-routers').innerHTML = (rtrs||[]).map(r=>`<tr><td><b>${{esc(r.name||'')}}</b></td><td>${{esc(r.address||'')}}</td><td><code>${{esc(r['shared-secret']||'')}}</code></td><td><button class="btn" data-table="user-manager/router" data-id="${{esc(r['.id']||'')}}" onclick="delUm(this.dataset.table,this.dataset.id)">Remove</button></td></tr>`).join('') || '<tr><td colspan="4" style="color:var(--text-muted)">No routers yet.</td></tr>';
  document.getElementById('sess-pre').textContent = (st && (st.radwho_text || JSON.stringify(st,null,2))) || 'No active sessions.';
}}
</script>
</body>
</html>"#,
        id = html_esc(identity),
        css = WEBFIG_SHARED_CSS,
        theme_js = THEME_INIT_JS,
    )
}
