//! System package manager & in-place updater (`/system package` & `/system package update`).
//!
//! Supports:
//! - Base OS atomic in-place upgrades via `.orospkg` archives (staged in `/rw/upgrade/` or `/rw/files/`)
//!   or raw drop-in `/rw/files/system.sqfs`, applied on reboot by `initramfs-init` with automatic
//!   rollback to `system.sqfs.bak`.
//! - Modular optional extra packages (`/rw/packages/*.sqfs`) stacked via Linux OverlayFS
//!   multi-lowerdir, with `enable`, `disable`, `uninstall`, and `unschedule`.
//! - Online update checks and downloads from GitHub Releases (`dionipe/OpenROS-Rust`) or a
//!   custom mirror (`OPENROS_UPDATE_URL`), preserving `/rw` configuration 100%.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

fn active_update_cancel_slot() -> &'static Mutex<Option<Arc<AtomicBool>>> {
    static SLOT: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// Register a cancellation flag for the currently running update/download job.
/// Returns `false` if another update job is already active.
pub fn begin_update_job(flag: Arc<AtomicBool>) -> bool {
    let mut g = active_update_cancel_slot()
        .lock()
        .expect("update cancel slot poisoned");
    if g.is_some() {
        return false;
    }
    *g = Some(flag);
    true
}

/// Signal the active update/download job (if any) to cancel. Returns `true` if a job was signaled.
pub fn cancel_active_update_job() -> bool {
    let g = active_update_cancel_slot()
        .lock()
        .expect("update cancel slot poisoned");
    if let Some(flag) = g.as_ref() {
        flag.store(true, Ordering::Relaxed);
        true
    } else {
        false
    }
}

/// Clear the active update job slot when the job finishes.
pub fn finish_update_job() {
    let mut g = active_update_cancel_slot()
        .lock()
        .expect("update cancel slot poisoned");
    *g = None;
}

/// Returns `true` if a background update/download job is currently running.
pub fn is_update_job_running() -> bool {
    active_update_cancel_slot()
        .lock()
        .expect("update cancel slot poisoned")
        .is_some()
}

/// RAII guard to ensure `finish_update_job()` runs on early return or panic.
pub struct UpdateJobGuard;

impl Drop for UpdateJobGuard {
    fn drop(&mut self) {
        finish_update_job();
    }
}

/// Check if a CLI line (with optional navigation context) is a package update command
/// that should emit live streaming progress (`"check"`, `"download"`, or `"install"`).
pub fn parse_update_stream_action(line: &str, ctx: &[String]) -> Option<&'static str> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if !trimmed.starts_with('/') {
        parts.extend(ctx.iter().cloned());
    }
    for tok in trimmed.split_whitespace() {
        for seg in tok.trim_start_matches('/').split('/') {
            if !seg.is_empty() {
                parts.push(seg.to_ascii_lowercase());
            }
        }
    }
    if parts.len() != 4 {
        return None;
    }
    if parts[0] == "system" && parts[1] == "package" && parts[2] == "update" {
        return match parts[3].as_str() {
            "check-for-updates" => Some("check"),
            "download" => Some("download"),
            "install" => Some("install"),
            _ => None,
        };
    }
    None
}

/// Format byte counts compactly for update progress status lines.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Parse percentage (0..=100) from a status string like `"downloading: 42% (18.2 MiB / 43.1 MiB)"`.
pub fn parse_status_percent(status: &str) -> Option<u8> {
    let idx = status.find('%')?;
    let before = &status[..idx];
    let digits_rev: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits_rev.is_empty() {
        return None;
    }
    let digits: String = digits_rev.chars().rev().collect();
    let pct = digits.parse::<u16>().ok()?;
    Some(pct.min(100) as u8)
}

/// Extract the final `Content-Length` header value from a curl `-D` dump file
/// (correctly handling 301/302 redirect chains by taking the last occurrence).
fn read_last_content_length(header_path: &Path) -> Option<u64> {
    let text = fs::read_to_string(header_path).ok()?;
    let mut last: Option<u64> = None;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(n) = v.trim().parse::<u64>()
            && n > 0
        {
            last = Some(n);
        }
    }
    last
}

/// Run `curl` to download `url` to `part_path`, polling file size and response headers every
/// 250 ms to report live progress and support instant cancellation.
fn run_curl_download_with_progress(
    curl: &str,
    state: &mut PackageUpdateState,
    url: &str,
    part_path: &Path,
    label: &str,
    cancel: Option<&AtomicBool>,
    on_progress: &mut dyn FnMut(&PackageUpdateState),
) -> Result<(), String> {
    let _ = fs::remove_file(part_path);
    let header_path = crate::downloader::create_writable_temp("openros-pkg-headers")
        .map_err(|e| format!("create download header file failed: {e}"))?;

    let mut args = build_curl_common_args(state);
    args.push("--max-time".into());
    args.push("600".into());
    args.push("-D".into());
    args.push(header_path.to_string_lossy().to_string());
    if let Err(e) = push_url(&mut args, url) {
        let _ = fs::remove_file(&header_path);
        return Err(e);
    }

    state.state = 2;
    state.status = format!("connecting to download {label}...");
    on_progress(state);

    let part = fs::File::create(part_path).map_err(|e| {
        let _ = fs::remove_file(&header_path);
        format!("create {label} download failed: {e}")
    })?;
    let mut child = crate::downloader::command(curl)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(part)
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            let _ = fs::remove_file(&header_path);
            format!("failed to run curl download: {e}")
        })?;

    let started = Instant::now();
    let mut last_bytes: u64 = 0;
    let mut total_bytes: Option<u64> = None;

    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(part_path);
            let _ = fs::remove_file(&header_path);
            state.state = 0;
            state.status = "Cancelled".into();
            on_progress(state);
            return Err("Cancelled".into());
        }

        match child.try_wait() {
            Ok(Some(exit_status)) => {
                let mut stderr = String::new();
                if let Some(mut err_pipe) = child.stderr.take() {
                    let _ = err_pipe.read_to_string(&mut stderr);
                }
                let _ = fs::remove_file(&header_path);
                if !exit_status.success() {
                    let _ = fs::remove_file(part_path);
                    let err_msg = stderr.trim();
                    state.status = format!("ERROR: download failed ({err_msg})");
                    state.state = 1;
                    on_progress(state);
                    return Err(state.status.clone());
                }
                return Ok(());
            }
            Ok(None) => {
                if total_bytes.is_none() {
                    total_bytes = read_last_content_length(&header_path);
                }
                let cur_bytes = fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
                let elapsed = started.elapsed().as_secs_f64().max(0.1);
                let rate_bps = (cur_bytes as f64 / elapsed) as u64;
                if cur_bytes > 0 || cur_bytes != last_bytes {
                    last_bytes = cur_bytes;
                    state.state = 2;
                    state.status = if let Some(tot) = total_bytes.filter(|&t| t > 0) {
                        let pct = ((cur_bytes.saturating_mul(100)) / tot).min(100);
                        format!(
                            "downloading: {pct}% ({} / {}, {}/s)",
                            format_bytes(cur_bytes),
                            format_bytes(tot),
                            format_bytes(rate_bps)
                        )
                    } else {
                        format!(
                            "downloading: {} ({}/s)",
                            format_bytes(cur_bytes),
                            format_bytes(rate_bps)
                        )
                    };
                    on_progress(state);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(part_path);
                let _ = fs::remove_file(&header_path);
                state.state = 1;
                state.status = format!("ERROR: download failed ({e})");
                on_progress(state);
                return Err(state.status.clone());
            }
        }
    }
}

pub(crate) fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub const GITHUB_REPO: &str = "dionipe/OpenROS-Rust";
pub const UPDATE_TABLE: &str = "system/package/update";
const PUBKEY_PATH: &str = "/etc/openros/pkg-pubkey";

#[derive(Debug, Clone)]
pub struct PackagePaths {
    pub files_dir: PathBuf,
    pub packages_dir: PathBuf,
    pub upgrade_dir: PathBuf,
    pub boot_dir: PathBuf,
    /// Release public key that uploaded packages must be signed with.
    pub pubkey: PathBuf,
}

impl PackagePaths {
    pub fn from_files_dir(files_dir: &Path) -> Self {
        if files_dir == Path::new("/rw/files") {
            Self {
                files_dir: files_dir.to_path_buf(),
                packages_dir: PathBuf::from("/rw/packages"),
                upgrade_dir: PathBuf::from("/rw/upgrade"),
                boot_dir: PathBuf::from("/mnt/iso/boot"),
                pubkey: PathBuf::from(PUBKEY_PATH),
            }
        } else {
            Self {
                files_dir: files_dir.to_path_buf(),
                packages_dir: files_dir.join("packages"),
                upgrade_dir: files_dir.join("upgrade"),
                boot_dir: files_dir.join("_boot"),
                pubkey: PathBuf::from(PUBKEY_PATH),
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageEntry {
    pub name: String,
    pub version: String,
    pub build_time: u32,
    pub size_bytes: u64,
    pub installed: bool,
    pub disabled: bool,
    pub scheduled: String,
    pub bundle: Option<String>,
    pub is_core: bool,
    pub description: String,
    pub staged_path: Option<PathBuf>,
}

impl PackageEntry {
    pub fn scheduled_code(&self) -> u32 {
        match self.scheduled.as_str() {
            "scheduled for uninstall" => 1,
            "scheduled for disable" => 2,
            "scheduled for enable" => 3,
            "waiting for Apply Changes to install" => 4,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageUpdateState {
    pub channel: String,
    pub mode: String,
    pub check_certificate: String,
    pub ip_version: String,
    pub installed_version: String,
    pub latest_version: String,
    pub status: String,
    pub changelog: String,
    pub download_url: String,
    pub asset_name: String,
    pub sha256_url: String,
    /// Map of extra package short name -> (asset_filename, browser_download_url)
    pub extra_assets: BTreeMap<String, (String, String)>,
    /// 0 = latest/idle, 1 = new version available, 2 = downloading
    pub state: u32,
}

impl Default for PackageUpdateState {
    fn default() -> Self {
        let ver = env!("CARGO_PKG_VERSION").to_string();
        Self {
            channel: "stable".into(),
            mode: "https".into(),
            check_certificate: "yes".into(),
            ip_version: "auto".into(),
            installed_version: ver.clone(),
            latest_version: ver,
            status: "System is up to date".into(),
            changelog: String::new(),
            download_url: String::new(),
            asset_name: String::new(),
            sha256_url: String::new(),
            extra_assets: BTreeMap::new(),
            state: 0,
        }
    }
}

impl PackageUpdateState {
    pub fn from_row(row: Option<&BTreeMap<String, String>>, paths: &PackagePaths) -> Self {
        let mut s = Self::default();
        if let Some(r) = row {
            if let Some(v) = r.get("channel")
                && !v.is_empty()
            {
                s.channel = v.clone();
            }
            if let Some(v) = r.get("mode")
                && !v.is_empty()
            {
                s.mode = v.clone();
            }
            if let Some(v) = r.get("check-certificate")
                && !v.is_empty()
            {
                s.check_certificate = v.clone();
            }
            if let Some(v) = r.get("ip-version")
                && !v.is_empty()
            {
                s.ip_version = v.clone();
            }
            if let Some(v) = r.get("latest-version")
                && !v.is_empty()
            {
                s.latest_version = v.clone();
            }
            if let Some(v) = r.get("status")
                && !v.is_empty()
            {
                s.status = v.clone();
            }
            if let Some(v) = r.get("changelog") {
                s.changelog = v.clone();
            }
            if let Some(v) = r.get("download-url") {
                s.download_url = v.clone();
            }
            if let Some(v) = r.get("asset-name") {
                s.asset_name = v.clone();
            }
            if let Some(v) = r.get("sha256-url") {
                s.sha256_url = v.clone();
            }
            if let Some(v) = r.get("extra-assets") {
                for entry in v.split(';').filter(|e| !e.is_empty()) {
                    if let Some((pkg, rest)) = entry.split_once('=')
                        && let Some((fname, url)) = rest.split_once('|')
                    {
                        s.extra_assets
                            .insert(pkg.to_string(), (fname.to_string(), url.to_string()));
                    }
                }
            }
            if let Some(v) = r.get("state")
                && let Ok(n) = v.parse::<u32>()
            {
                s.state = n;
            }
        }
        // Always reflect actual running binary version and clear stale older cached release info
        s.installed_version = env!("CARGO_PKG_VERSION").to_string();
        if s.latest_version.is_empty() || is_newer_version(&s.installed_version, &s.latest_version)
        {
            s.latest_version = s.installed_version.clone();
            s.changelog.clear();
            s.download_url.clear();
            s.asset_name.clear();
            s.sha256_url.clear();
            s.state = 0;
            s.status = "System is already up to date".into();
        } else if !is_newer_version(&s.latest_version, &s.installed_version) && s.state == 1 {
            s.state = 0;
            s.status = "System is already up to date".into();
        }
        if s.status == "System is up to date"
            && let Ok(last) = fs::read_to_string(paths.upgrade_dir.join("last-status.txt"))
        {
            let trimmed = last.trim();
            if !trimmed.is_empty() {
                s.status = trimmed.to_string();
            }
        }
        s
    }

    pub fn to_row(&self) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("channel".into(), self.channel.clone());
        m.insert("mode".into(), self.mode.clone());
        m.insert("check-certificate".into(), self.check_certificate.clone());
        m.insert("ip-version".into(), self.ip_version.clone());
        m.insert("installed-version".into(), self.installed_version.clone());
        m.insert("latest-version".into(), self.latest_version.clone());
        m.insert("status".into(), self.status.clone());
        m.insert("changelog".into(), self.changelog.clone());
        m.insert("download-url".into(), self.download_url.clone());
        m.insert("asset-name".into(), self.asset_name.clone());
        m.insert("sha256-url".into(), self.sha256_url.clone());
        let extra_enc = self
            .extra_assets
            .iter()
            .map(|(k, (f, u))| format!("{k}={f}|{u}"))
            .collect::<Vec<_>>()
            .join(";");
        m.insert("extra-assets".into(), extra_enc);
        m.insert("state".into(), self.state.to_string());
        m
    }
}

/// Parse a semver string like `"v0.2.7"` or `"0.2.7-rc1"` into `((major, minor, patch), is_prerelease)`.
fn parse_semver(raw: &str) -> Option<((u64, u64, u64), bool)> {
    let s = raw.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, !p.is_empty()),
        None => (s, false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some(((major, minor, patch), pre))
}

/// Returns `true` if `candidate` is strictly newer than `installed`.
pub fn is_newer_version(candidate: &str, installed: &str) -> bool {
    match (parse_semver(candidate), parse_semver(installed)) {
        (Some((c_ver, c_pre)), Some((i_ver, i_pre))) => {
            if c_ver != i_ver {
                c_ver > i_ver
            } else {
                // Stable release (pre=false) is newer than prerelease (pre=true) of same x.y.z
                !c_pre && i_pre
            }
        }
        _ => {
            candidate.trim().trim_start_matches(['v', 'V'])
                != installed.trim().trim_start_matches(['v', 'V'])
        }
    }
}

fn file_mtime_u32(p: &Path) -> Option<u32> {
    fs::metadata(p)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
}

fn parse_env_kv(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            map.insert(k.trim().to_string(), val);
        }
    }
    map
}

/// Inspect an uncompressed POSIX tar `.orospkg` file and extract `manifest.env` plus list of entry names.
pub fn inspect_orospkg_tar(path: &Path) -> Result<(BTreeMap<String, String>, Vec<String>), String> {
    use std::io::{Read, Seek, SeekFrom};

    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut header = [0u8; 512];
    let mut manifest = BTreeMap::new();
    let mut entries = Vec::new();

    for _ in 0..256 {
        let n = f
            .read(&mut header)
            .map_err(|e| format!("read tar header: {e}"))?;
        if n < 512 || header.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end])
            .trim_start_matches("./")
            .to_string();
        let size_end = header[124..136]
            .iter()
            .position(|&b| b == 0 || b == b' ')
            .unwrap_or(12);
        let size_str = String::from_utf8_lossy(&header[124..124 + size_end])
            .trim()
            .to_string();
        let size = u64::from_str_radix(&size_str, 8).unwrap_or(0);
        if !name.is_empty() {
            entries.push(name.clone());
        }
        let padded = (size + 511) & !511;
        if name == "manifest.env" && size <= 65_536 {
            let mut buf = vec![0u8; size as usize];
            f.read_exact(&mut buf)
                .map_err(|e| format!("read manifest.env: {e}"))?;
            manifest = parse_env_kv(&String::from_utf8_lossy(&buf));
            let rem = padded - size;
            if rem > 0 {
                f.seek(SeekFrom::Current(rem as i64))
                    .map_err(|e| format!("seek tar padding: {e}"))?;
            }
        } else if padded > 0 {
            f.seek(SeekFrom::Current(padded as i64))
                .map_err(|e| format!("seek tar entry: {e}"))?;
        }
    }
    Ok((manifest, entries))
}

fn read_schedule_label(path: &Path) -> String {
    match fs::read_to_string(path).ok().map(|s| s.trim().to_string()) {
        Some(ref s) if s == "uninstall" => "scheduled for uninstall".into(),
        Some(ref s) if s == "disable" => "scheduled for disable".into(),
        Some(ref s) if s == "enable" => "scheduled for enable".into(),
        _ => String::new(),
    }
}

pub fn list_system_packages(paths: &PackagePaths) -> Vec<PackageEntry> {
    let ver = env!("CARGO_PKG_VERSION").to_string();
    let sqfs_path = paths.boot_dir.join("system.sqfs");
    let sqfs_meta = fs::metadata(&sqfs_path).ok();
    let base_size = sqfs_meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let base_time = file_mtime_u32(&sqfs_path)
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| file_mtime_u32(&p))
        })
        .unwrap_or(1_735_000_000);

    let mut out = Vec::new();
    // 1. Base OS bundle (`routeros`)
    let downgrade_flagged = paths.upgrade_dir.join("downgrade.flag").exists();
    out.push(PackageEntry {
        name: "routeros".into(),
        version: ver.clone(),
        build_time: base_time,
        size_bytes: base_size,
        installed: true,
        disabled: false,
        scheduled: if downgrade_flagged {
            "scheduled for downgrade".into()
        } else {
            String::new()
        },
        bundle: None,
        is_core: true,
        description: "OpenROS-Rust Base System".into(),
        staged_path: None,
    });

    // 2. Built-in core sub-packages inside the base `routeros` bundle
    for (sub_name, desc) in [
        ("system", "CLI, WinBox, REST API, WebFig, Backup & Logging"),
        ("routing", "BGP, OSPF, RIP, Static Routes & Policy Routing"),
        (
            "security",
            "Firewall, NAT, Mangle, Raw, IPsec, WireGuard & Certs",
        ),
        ("ppp", "PPPoE, PPTP, L2TP, SSTP & OpenVPN"),
        ("dhcp", "DHCP Server, Client, Relay & Address Pools"),
        (
            "snmp",
            "SNMPv1/v2c Monitoring Agent & MikroTik/IF/HOST MIBs",
        ),
    ] {
        out.push(PackageEntry {
            name: sub_name.into(),
            version: ver.clone(),
            build_time: base_time,
            size_bytes: 0,
            installed: true,
            disabled: false,
            scheduled: String::new(),
            bundle: Some("routeros".into()),
            is_core: true,
            description: desc.into(),
            staged_path: None,
        });
    }

    // 3. Installed modular optional extra packages (`/rw/packages/*.sqfs`)
    if let Ok(rd) = fs::read_dir(&paths.packages_dir) {
        let mut sqfs_files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sqfs"))
            .collect();
        sqfs_files.sort();
        for p in sqfs_files {
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let meta_map = fs::read_to_string(paths.packages_dir.join(format!("{stem}.meta")))
                .map(|t| parse_env_kv(&t))
                .unwrap_or_default();
            let pkg_ver = meta_map
                .get("VERSION")
                .cloned()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| ver.clone());
            let pkg_desc = meta_map
                .get("DESCRIPTION")
                .cloned()
                .unwrap_or_else(|| format!("Optional package {stem}"));
            let pkg_time = meta_map
                .get("BUILD_TIME")
                .and_then(|v| v.parse::<u32>().ok())
                .or_else(|| file_mtime_u32(&p))
                .unwrap_or(base_time);
            let pkg_size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            let disabled = paths.packages_dir.join(format!("{stem}.disabled")).exists();
            let scheduled =
                read_schedule_label(&paths.packages_dir.join(format!("{stem}.schedule")));
            out.push(PackageEntry {
                name: stem.to_string(),
                version: pkg_ver,
                build_time: pkg_time,
                size_bytes: pkg_size,
                installed: true,
                disabled,
                scheduled,
                bundle: None,
                is_core: false,
                description: pkg_desc,
                staged_path: None,
            });
        }
    }

    // 4. Staged `.orospkg` archives waiting in `/rw/upgrade/` or `/rw/files/`
    for dir in [&paths.upgrade_dir, &paths.files_dir] {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut pkgs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("orospkg"))
            .collect();
        pkgs.sort();
        for p in pkgs {
            let fname = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("package")
                .to_string();
            let (manifest, _) = inspect_orospkg_tar(&p).unwrap_or_default();
            let kind = manifest.get("KIND").map(String::as_str).unwrap_or("system");
            let name = manifest.get("NAME").cloned().unwrap_or_else(|| {
                if kind == "system" {
                    "routeros".into()
                } else {
                    fname.clone()
                }
            });
            let pkg_ver = manifest
                .get("VERSION")
                .cloned()
                .unwrap_or_else(|| fname.clone());
            let desc = manifest
                .get("DESCRIPTION")
                .cloned()
                .unwrap_or_else(|| format!("Staged {kind} package"));
            let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            let bt = file_mtime_u32(&p).unwrap_or(base_time);
            out.push(PackageEntry {
                name,
                version: pkg_ver,
                build_time: bt,
                size_bytes: sz,
                installed: false,
                disabled: false,
                scheduled: "waiting for Apply Changes to install".into(),
                bundle: None,
                is_core: false,
                description: desc,
                staged_path: Some(p),
            });
        }
    }

    out
}

pub fn schedule_package_action(
    paths: &PackagePaths,
    target_name: &str,
    action: &str,
) -> Result<String, String> {
    let pkgs = list_system_packages(paths);
    let matching: Vec<&PackageEntry> = pkgs.iter().filter(|p| p.name == target_name).collect();
    if matching.is_empty() {
        return Err(format!("package '{target_name}' not found"));
    }

    match action {
        "unschedule" => {
            let mut cleared = false;
            // Remove staged `.orospkg` / `system.sqfs` if present
            for m in &matching {
                if let Some(ref sp) = m.staged_path
                    && sp.exists()
                {
                    let _ = fs::remove_file(sp);
                    cleared = true;
                }
            }
            if target_name == "routeros" {
                let dg = paths.upgrade_dir.join("downgrade.flag");
                if dg.exists() {
                    let _ = fs::remove_file(dg);
                    cleared = true;
                }
            }
            let sched = paths.packages_dir.join(format!("{target_name}.schedule"));
            if sched.exists() {
                fs::remove_file(&sched)
                    .map_err(|e| format!("failed to unschedule '{target_name}': {e}"))?;
                cleared = true;
            }
            if cleared {
                Ok(format!("Unscheduled pending action for '{target_name}'"))
            } else {
                Ok(format!("No pending action scheduled for '{target_name}'"))
            }
        }
        "enable" | "disable" | "uninstall" => {
            let installed_pkg = matching.iter().find(|p| p.installed);
            let Some(pkg) = installed_pkg else {
                return Err(format!(
                    "package '{target_name}' is staged (not yet installed); reboot to install or run 'unschedule'"
                ));
            };
            if pkg.is_core {
                return Err(format!(
                    "core system package '{target_name}' cannot be {action}d"
                ));
            }
            fs::create_dir_all(&paths.packages_dir)
                .map_err(|e| format!("create packages dir failed: {e}"))?;
            let sched = paths.packages_dir.join(format!("{target_name}.schedule"));
            fs::write(&sched, format!("{action}\n"))
                .map_err(|e| format!("failed to write schedule for '{target_name}': {e}"))?;
            Ok(format!(
                "Package '{target_name}' scheduled for {action} (reboot or Apply Changes to complete)"
            ))
        }
        other => Err(format!("unknown package action '{other}'")),
    }
}

pub fn prepare_downgrade(paths: &PackagePaths) -> Result<(), String> {
    let bak = paths.boot_dir.join("system.sqfs.bak");
    if !bak.is_file() {
        return Err(
            "no previous system image (system.sqfs.bak) found on boot partition; downgrade requires a prior in-place upgrade"
                .into(),
        );
    }
    if is_live_iso_boot() && paths.boot_dir == Path::new("/mnt/iso/boot") {
        return Err("cannot downgrade read-only Live ISO boot medium".into());
    }
    fs::create_dir_all(&paths.upgrade_dir)
        .map_err(|e| format!("create upgrade dir failed: {e}"))?;
    fs::write(paths.upgrade_dir.join("downgrade.flag"), "downgrade\n")
        .map_err(|e| format!("write downgrade.flag failed: {e}"))?;
    Ok(())
}

pub fn is_live_iso_boot() -> bool {
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[1] == "/mnt/iso" {
                return cols[2] == "iso9660" || cols[2] == "udf";
            }
        }
    }
    false
}

pub fn check_installation(paths: &PackagePaths) -> String {
    let mut parts = Vec::new();
    let sqfs = paths.boot_dir.join("system.sqfs");
    if let Ok(m) = fs::metadata(&sqfs) {
        parts.push(format!(
            "system.sqfs OK ({:.1} MiB)",
            m.len() as f64 / (1024.0 * 1024.0)
        ));
    } else {
        parts.push("system.sqfs: not mounted (host/mock mode)".into());
    }

    if is_live_iso_boot() {
        parts.push("boot: Live ISO (read-only; install to disk for in-place upgrades)".into());
    } else if sqfs.is_file() {
        parts.push("boot: writable disk partition (in-place upgrade ready)".into());
    }

    if paths.boot_dir.join("system.sqfs.bak").is_file() {
        parts.push("rollback backup: available".into());
    }

    if let Ok(p) = fs::read_to_string("/run/openros-persistent") {
        let dev = p.trim();
        if !dev.is_empty() {
            parts.push(format!("storage: persistent ({dev})"));
        }
    }

    if let Ok(rd) = fs::read_dir(&paths.packages_dir) {
        let count = rd
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sqfs"))
            .count();
        if count > 0 {
            parts.push(format!("extra packages: {count}"));
        }
    }

    if let Ok(last) = fs::read_to_string(paths.upgrade_dir.join("last-status.txt")) {
        let t = last.trim();
        if !t.is_empty() {
            parts.push(format!("last upgrade: {t}"));
        }
    }

    parts.join("; ")
}

fn find_curl() -> Option<&'static str> {
    ["/usr/bin/curl", "/bin/curl", "curl"]
        .into_iter()
        .find(|&p| p == "curl" || Path::new(p).exists())
        .map(|v| v as _)
}

fn build_curl_common_args(state: &PackageUpdateState) -> Vec<String> {
    let mut args = vec![
        // `-q` must stay first so that no curlrc file is read.
        "-q".into(),
        "-fsSL".into(),
        "--globoff".into(),
        "--proto".into(),
        "=http,https".into(),
        "--proto-redir".into(),
        "=http,https".into(),
        "--connect-timeout".into(),
        "15".into(),
        "-H".into(),
        format!("User-Agent: OpenROS-Rust/{}", env!("CARGO_PKG_VERSION")),
        "-H".into(),
        "Accept: application/vnd.github+json".into(),
    ];
    if state.check_certificate == "no" {
        args.push("-k".into());
    }
    match state.ip_version.as_str() {
        "ipv4" => args.push("-4".into()),
        "ipv6" => args.push("-6".into()),
        _ => {}
    }
    args
}

/// Append `url` to a curl command line so that it can never be read as an option.
fn push_url(args: &mut Vec<String>, url: &str) -> Result<(), String> {
    crate::validate_http_url(url)?;
    args.push("--url".into());
    args.push(url.to_string());
    Ok(())
}

/// Where release metadata comes from: the operator's `OPENROS_UPDATE_URL`, else the official
/// GitHub releases. Management clients cannot change it.
fn release_url(include_pre: bool) -> String {
    #[cfg(test)]
    if let Some(url) = TEST_RELEASE_URL.with(|u| u.borrow().clone()) {
        return url;
    }
    if let Ok(custom) = std::env::var("OPENROS_UPDATE_URL")
        && !custom.trim().is_empty()
    {
        custom.trim().to_string()
    } else if include_pre {
        format!("https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=10")
    } else {
        format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest")
    }
}

#[cfg(test)]
thread_local! {
    static TEST_RELEASE_URL: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Check the release's file name and URLs before curl runs or a file is touched.
fn check_download_source(url: &str, asset_name: &str, sha256_url: &str) -> Result<(), String> {
    crate::validate_http_url(url)?;
    if !sha256_url.is_empty() {
        crate::validate_http_url(sha256_url)?;
    }
    if Path::new(asset_name).file_name() != Some(asset_name.as_ref()) {
        return Err("package file name must not contain a path".into());
    }
    Ok(())
}

/// Query GitHub Releases (or `OPENROS_UPDATE_URL`) and update `state` in place.
pub fn check_for_updates(state: &mut PackageUpdateState) -> Result<String, String> {
    let mut noop = |_s: &PackageUpdateState| {};
    check_for_updates_with_progress(state, &mut noop)
}

/// Query GitHub Releases (or `OPENROS_UPDATE_URL`) while emitting live status updates.
pub fn check_for_updates_with_progress(
    state: &mut PackageUpdateState,
    on_progress: &mut dyn FnMut(&PackageUpdateState),
) -> Result<String, String> {
    let curl = find_curl().ok_or("curl binary not found")?;
    let include_pre = matches!(state.channel.as_str(), "testing" | "development");
    let url = release_url(include_pre);

    state.status = "finding out latest version...".into();
    on_progress(state);

    let mut args = build_curl_common_args(state);
    args.push("--max-time".into());
    args.push("30".into());
    push_url(&mut args, &url)?;

    let out = crate::downloader::command(curl)
        .args(&args)
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        state.status = format!("ERROR: could not check for updates ({stderr})");
        state.state = 0;
        on_progress(state);
        return Err(state.status.clone());
    }

    state.status = "parsing release metadata...".into();
    on_progress(state);

    let val: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid JSON from update server: {e}"))?;
    let release = if let Some(arr) = val.as_array() {
        arr.iter()
            .find(|r| !r.get("draft").and_then(|d| d.as_bool()).unwrap_or(false))
            .ok_or("no published releases found")?
    } else {
        &val
    };

    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    if tag.is_empty() {
        return Err("release metadata missing tag_name".into());
    }
    let body = release
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let arch = std::env::consts::ARCH;
    let mut pkg_url = String::new();
    let mut pkg_name = String::new();
    let mut sha_url = String::new();
    let mut extra_assets: BTreeMap<String, (String, String)> = BTreeMap::new();
    if let Some(assets) = release.get("assets").and_then(|v| v.as_array()) {
        for a in assets {
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let dl = a
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if name.ends_with(".orospkg") {
                if name.starts_with("openros-rust-") {
                    if pkg_url.is_empty() || name.contains(arch) {
                        pkg_url = dl.to_string();
                        pkg_name = name.to_string();
                    }
                } else if let Some(short) = extract_extra_pkg_short_name(name)
                    && (!extra_assets.contains_key(&short) || name.contains(arch))
                {
                    extra_assets.insert(short, (name.to_string(), dl.to_string()));
                }
            } else if name == "SHA256SUMS" {
                sha_url = dl.to_string();
            }
        }
    }

    state.installed_version = env!("CARGO_PKG_VERSION").to_string();
    state.latest_version = tag.clone();
    state.changelog = body;
    state.download_url = pkg_url;
    state.asset_name = pkg_name;
    state.sha256_url = sha_url;
    state.extra_assets = extra_assets;

    if is_newer_version(&tag, &state.installed_version) {
        if state.download_url.is_empty() {
            state.state = 0;
            state.status = format!(
                "New version {tag} found, but no .orospkg asset is attached to that release"
            );
        } else {
            state.state = 1;
            state.status = "New version is available".into();
        }
    } else {
        state.state = 0;
        state.status = "System is already up to date".into();
    }
    on_progress(state);
    Ok(state.status.clone())
}

/// Run a download against freshly queried release metadata. The stored URLs are writable through
/// the management interfaces, so they are never used as the source, and TLS certificates are
/// always verified here.
fn with_trusted_source<T>(
    state: &mut PackageUpdateState,
    download: impl FnOnce(&mut PackageUpdateState) -> T,
) -> T {
    let wanted = std::mem::replace(&mut state.check_certificate, "yes".into());
    let out = download(state);
    state.check_certificate = wanted;
    out
}

// OR-12: Verify SHA256 against SHA256SUMS fail-closed (never silently skip on fetch error or missing entry)
fn verify_checksum(
    curl: &str,
    state: &PackageUpdateState,
    file: &Path,
    asset_name: &str,
) -> Result<(), String> {
    if state.sha256_url.is_empty() {
        return Err("release publishes no SHA256SUMS (fail-closed)".into());
    }
    if !state
        .sha256_url
        .trim()
        .to_ascii_lowercase()
        .starts_with("https://")
    {
        return Err("sha256_url must use https://".into());
    }

    let mut args = build_curl_common_args(state);
    args.extend([
        "--proto".into(),
        "=https".into(),
        "--proto-redir".into(),
        "=https".into(),
        "--max-time".into(),
        "30".into(),
        "--".into(),
        state.sha256_url.clone(),
    ]);
    let out = crate::downloader::command(curl)
        .args(&args)
        .output()
        .map_err(|e| format!("failed to download SHA256SUMS: {e}"))?;
    if !out.status.success() {
        return Err("SHA256SUMS download failed (fail-closed)".into());
    }
    let sums = String::from_utf8_lossy(&out.stdout);
    let expected = sums
        .lines()
        .find_map(|line| {
            let mut cols = line.split_whitespace();
            let hash = cols.next()?;
            let fname = cols.next()?.trim_start_matches('*');
            (fname == asset_name).then(|| hash.to_ascii_lowercase())
        })
        .ok_or_else(|| format!("asset '{asset_name}' not found in SHA256SUMS (fail-closed)"))?;
    let actual = sha256_file_hex(file)
        .map_err(|e| format!("SHA256 verification failed for {asset_name}: {e}"))?;
    if actual != expected {
        return Err(format!(
            "SHA256 mismatch for {asset_name}: expected {expected}, got {actual}"
        ));
    }
    Ok(())
}

/// Download the current release `.orospkg` into `paths.upgrade_dir`, verify its
/// SHA256 and tar manifest, and stage it for next reboot.
pub fn download_update(
    paths: &PackagePaths,
    state: &mut PackageUpdateState,
) -> Result<PathBuf, String> {
    let mut noop = |_s: &PackageUpdateState| {};
    download_update_with_progress(paths, state, None, &mut noop)
}

/// Download the `.orospkg` archive with live progress callbacks and optional cancellation.
pub fn download_update_with_progress(
    paths: &PackagePaths,
    state: &mut PackageUpdateState,
    cancel: Option<&AtomicBool>,
    on_progress: &mut dyn FnMut(&PackageUpdateState),
) -> Result<PathBuf, String> {
    with_trusted_source(state, |state| {
        fetch_update(paths, state, cancel, on_progress)
    })
}

fn fetch_update(
    paths: &PackagePaths,
    state: &mut PackageUpdateState,
    cancel: Option<&AtomicBool>,
    on_progress: &mut dyn FnMut(&PackageUpdateState),
) -> Result<PathBuf, String> {
    check_for_updates_with_progress(state, on_progress)?;
    if state.download_url.is_empty() {
        return Err("the current release has no .orospkg (upload one to /rw/files/)".into());
    }
    // A channel can lag behind what is installed; the download would be installed at boot.
    if is_newer_version(&state.installed_version, &state.latest_version) {
        return Err(format!(
            "the release '{}' is older than the installed {}",
            state.latest_version, state.installed_version
        ));
    }

    let curl = find_curl().ok_or("curl binary not found")?;
    fs::create_dir_all(&paths.upgrade_dir)
        .map_err(|e| format!("create upgrade dir failed: {e}"))?;

    let asset_name = if state.asset_name.is_empty() {
        format!("openros-rust-{}-x86_64.orospkg", state.latest_version)
    } else {
        state.asset_name.clone()
    };
    check_download_source(&state.download_url, &asset_name, &state.sha256_url)?;
    let final_path = paths.upgrade_dir.join(&asset_name);
    let part_path = paths.upgrade_dir.join(format!("{asset_name}.part"));
    let dl_url = state.download_url.clone();

    run_curl_download_with_progress(
        curl,
        state,
        &dl_url,
        &part_path,
        &asset_name,
        cancel,
        on_progress,
    )?;

    // Verify tar structure before finalizing
    state.state = 2;
    state.status = "verifying package archive...".into();
    on_progress(state);

    let (manifest, entries) = inspect_orospkg_tar(&part_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        state.state = 1;
        state.status = format!("ERROR: invalid .orospkg archive ({e})");
        on_progress(state);
        format!("downloaded file is not a valid .orospkg archive: {e}")
    })?;
    if manifest.is_empty() || !entries.iter().any(|e| e == "manifest.env") {
        let _ = fs::remove_file(&part_path);
        state.state = 1;
        state.status = "ERROR: downloaded .orospkg is missing manifest.env".into();
        on_progress(state);
        return Err("downloaded .orospkg is missing manifest.env".into());
    }

    state.state = 2;
    state.status = "verifying SHA256 checksum...".into();
    on_progress(state);
    if let Err(e) = verify_checksum(curl, state, &part_path, &asset_name) {
        let _ = fs::remove_file(&part_path);
        state.state = 1;
        state.status = format!("ERROR: {e}");
        on_progress(state);
        return Err(e);
    }

    // Clear older staged base-system `.orospkg` files in upgrade_dir (keep staged extra packages intact)
    if let Ok(rd) = fs::read_dir(&paths.upgrade_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.starts_with("openros-rust-") && fname.ends_with(".orospkg") && p != final_path
            {
                let _ = fs::remove_file(p);
            }
        }
    }

    fs::rename(&part_path, &final_path)
        .map_err(|e| format!("failed to finalize {}: {e}", final_path.display()))?;

    state.state = 0;
    state.status = if is_live_iso_boot() && paths.boot_dir == Path::new("/mnt/iso/boot") {
        "Downloaded (Live ISO is read-only; run '/system install' to a disk first)".into()
    } else {
        "Downloaded, please reboot router to upgrade it".into()
    };
    on_progress(state);
    Ok(final_path)
}

/// Extract short package name from an extra asset filename such as
/// `"user-manager-0.3.0-x86_64.orospkg"` -> `"user-manager"`.
pub fn extract_extra_pkg_short_name(filename: &str) -> Option<String> {
    let stem = filename.strip_suffix(".orospkg")?;
    let bytes = stem.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
            let short = &stem[..i];
            if !short.is_empty() {
                return Some(short.to_string());
            }
        }
    }
    Some(stem.to_string())
}

/// Download an optional extra `.orospkg` package (e.g. `extra-tools`, `iot`, `ups`, `gps`,
/// `container`, `user-manager`, `ipv6-ra`, `proxy-lb`) from the latest release into `paths.upgrade_dir`.
pub fn download_extra_package(
    paths: &PackagePaths,
    state: &mut PackageUpdateState,
    pkg_name: &str,
) -> Result<PathBuf, String> {
    let mut noop = |_s: &PackageUpdateState| {};
    download_extra_package_with_progress(paths, state, pkg_name, None, &mut noop)
}

/// Download an optional extra `.orospkg` package with live progress callbacks and cancellation.
pub fn download_extra_package_with_progress(
    paths: &PackagePaths,
    state: &mut PackageUpdateState,
    pkg_name: &str,
    cancel: Option<&AtomicBool>,
    on_progress: &mut dyn FnMut(&PackageUpdateState),
) -> Result<PathBuf, String> {
    with_trusted_source(state, |state| {
        fetch_extra_package(paths, state, pkg_name, cancel, on_progress)
    })
}

fn fetch_extra_package(
    paths: &PackagePaths,
    state: &mut PackageUpdateState,
    pkg_name: &str,
    cancel: Option<&AtomicBool>,
    on_progress: &mut dyn FnMut(&PackageUpdateState),
) -> Result<PathBuf, String> {
    check_for_updates_with_progress(state, on_progress)?;
    let Some((asset_name, dl_url)) = state.extra_assets.get(pkg_name).cloned() else {
        let avail: Vec<&str> = state.extra_assets.keys().map(String::as_str).collect();
        let hint = if avail.is_empty() {
            "no extra packages published in current release yet (upload .orospkg to /rw/files/ manually)".into()
        } else {
            format!("available extra packages: {}", avail.join(", "))
        };
        return Err(format!("extra package '{pkg_name}' not found ({hint})"));
    };

    let curl = find_curl().ok_or("curl binary not found")?;
    fs::create_dir_all(&paths.upgrade_dir)
        .map_err(|e| format!("create upgrade dir failed: {e}"))?;

    check_download_source(&dl_url, &asset_name, &state.sha256_url)?;
    let final_path = paths.upgrade_dir.join(&asset_name);
    let part_path = paths.upgrade_dir.join(format!("{asset_name}.part"));

    run_curl_download_with_progress(
        curl,
        state,
        &dl_url,
        &part_path,
        pkg_name,
        cancel,
        on_progress,
    )?;

    state.state = 2;
    state.status = format!("verifying extra package '{pkg_name}'...");
    on_progress(state);

    let (manifest, entries) = inspect_orospkg_tar(&part_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        state.state = 0;
        state.status = format!("ERROR: invalid extra package '{pkg_name}' ({e})");
        on_progress(state);
        format!("downloaded file is not a valid .orospkg archive: {e}")
    })?;
    if manifest.get("KIND").map(String::as_str) != Some("extra")
        || !entries.iter().any(|e| e == "manifest.env")
    {
        let _ = fs::remove_file(&part_path);
        state.state = 0;
        state.status = format!("ERROR: '{pkg_name}' is not a valid extra package");
        on_progress(state);
        return Err(format!(
            "downloaded archive for '{pkg_name}' is not a valid extra package"
        ));
    }

    state.state = 2;
    state.status = format!("verifying SHA256 checksum for '{pkg_name}'...");
    on_progress(state);
    if let Err(e) = verify_checksum(curl, state, &part_path, &asset_name) {
        let _ = fs::remove_file(&part_path);
        state.state = 0;
        state.status = format!("ERROR: {e}");
        on_progress(state);
        return Err(e);
    }

    // Replace only older staged versions of the same extra package
    let prefix = format!("{pkg_name}-");
    if let Ok(rd) = fs::read_dir(&paths.upgrade_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.starts_with(&prefix) && fname.ends_with(".orospkg") && p != final_path {
                let _ = fs::remove_file(p);
            }
        }
    }

    fs::rename(&part_path, &final_path)
        .map_err(|e| format!("failed to finalize {}: {e}", final_path.display()))?;
    state.state = 0;
    state.status = format!("Downloaded extra package '{pkg_name}', reboot to install");
    on_progress(state);
    Ok(final_path)
}

/// Verify the `.orospkg` files uploaded to the files directory and move them to the
/// upgrade directory, the only place the initramfs installs from. Nothing is staged
/// unless every upload passes.
pub fn stage_uploaded_packages(
    paths: &PackagePaths,
    allow_downgrade: bool,
) -> Result<Vec<String>, String> {
    let Ok(rd) = fs::read_dir(&paths.files_dir) else {
        return Ok(Vec::new());
    };
    let mut uploads: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(".orospkg") && !n.starts_with('.'))
        .collect();
    if uploads.is_empty() {
        return Ok(uploads);
    }
    uploads.sort();
    fs::create_dir_all(&paths.upgrade_dir)
        .map_err(|e| format!("create upgrade dir failed: {e}"))?;

    // Each upload is copied first and the private copy is verified, so what gets
    // installed cannot be changed after the check.
    let part = |name: &str| paths.upgrade_dir.join(format!("{name}.part"));
    let mut systems = Vec::new();
    let checked: Result<(), String> = uploads.iter().try_for_each(|name| {
        copy_regular_file(&paths.files_dir.join(name), &part(name))
            .and_then(|()| verify_signed_package(&part(name), &paths.pubkey))
            .and_then(|()| refuse_older_system(&part(name), allow_downgrade))
            .map(|()| {
                if is_system_package(&part(name)) {
                    systems.push(name.clone());
                }
            })
            .map_err(|e| format!("package {name} rejected: {e}"))
    });
    // The initramfs installs in file name order, so two system images would end on
    // whichever sorts last.
    let checked = checked.and_then(|()| match systems.len() {
        0 | 1 => Ok(()),
        _ => Err(format!(
            "package rejected: upload only one system package (found {})",
            systems.join(", ")
        )),
    });
    let result = checked.and_then(|()| {
        if !systems.is_empty() {
            remove_staged_system_packages(&paths.upgrade_dir)?;
        }
        uploads.iter().try_for_each(|name| {
            fs::rename(part(name), paths.upgrade_dir.join(name))
                .map_err(|e| format!("stage {name} failed: {e}"))
        })
    });
    for name in &uploads {
        let _ = fs::remove_file(part(name));
    }
    result?;
    for name in &uploads {
        let _ = fs::remove_file(paths.files_dir.join(name));
    }
    Ok(uploads)
}

/// A validly signed older system image still brings back whatever was fixed since, so it is
/// installed only when the administrator says so.
fn refuse_older_system(package: &Path, allow_downgrade: bool) -> Result<(), String> {
    if allow_downgrade || !is_system_package(package) {
        return Ok(());
    }
    let (manifest, _) = inspect_orospkg_tar(package)?;
    let version = manifest.get("VERSION").map(String::as_str).unwrap_or("");
    let installed = env!("CARGO_PKG_VERSION");
    if version.is_empty() || is_newer_version(installed, version) {
        return Err(format!(
            "version '{version}' is older than the installed {installed}; to install it anyway \
             use /system package apply-changes allow-downgrade=yes"
        ));
    }
    Ok(())
}

fn is_system_package(package: &Path) -> bool {
    inspect_orospkg_tar(package)
        .is_ok_and(|(manifest, _)| manifest.get("KIND").is_some_and(|k| k == "system"))
}

/// A newly uploaded system image replaces one that is still waiting to be installed.
fn remove_staged_system_packages(upgrade_dir: &Path) -> Result<(), String> {
    let rd = fs::read_dir(upgrade_dir).map_err(|e| format!("read upgrade dir failed: {e}"))?;
    for path in rd.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|x| x == "orospkg") && is_system_package(&path) {
            fs::remove_file(&path).map_err(|e| format!("remove old package failed: {e}"))?;
        }
    }
    Ok(())
}

/// Copy `source` to a new file at `dest`, refusing symlinks and special files.
fn copy_regular_file(source: &Path, dest: &Path) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;

    let io = |e: std::io::Error| format!("copy failed: {e}");
    // O_NONBLOCK keeps a FIFO from stalling the open; it has no effect on a regular file.
    let input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(source)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => "not a regular file".to_string(),
            _ => io(e),
        })?;
    let opened = input.metadata().map_err(io)?;
    if !opened.is_file() {
        return Err("not a regular file".into());
    }
    let _ = fs::remove_file(dest);
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(io)?;
    // An upload that is still growing must not keep the copy going.
    let copied = std::io::copy(&mut input.take(opened.len() + 1), &mut output).map_err(io)?;
    if copied != opened.len() {
        return Err("file changed while being read".into());
    }
    output.sync_all().map_err(io)
}

/// Require a release signature over `SHA256SUMS` and require `SHA256SUMS` to cover
/// exactly the files in the archive.
fn verify_signed_package(package: &Path, pubkey: &Path) -> Result<(), String> {
    let key = fs::read(pubkey).map_err(|e| format!("cannot read release public key: {e}"))?;
    let key = openros_pkgsig::parse_pubkey(&key)?;

    let truncated = |_| "truncated package archive".to_string();
    let mut f = fs::File::open(package).map_err(|e| format!("read package: {e}"))?;
    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    let mut sums = Vec::new();
    let mut signature = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        let mut header = [0u8; 512];
        f.read_exact(&mut header).map_err(truncated)?;
        if header.iter().all(|&b| b == 0) {
            // Some tar readers continue past one zero block, so nothing may follow it.
            loop {
                match f.read(&mut buf).map_err(|e| format!("read package: {e}"))? {
                    0 => break,
                    n if buf[..n].iter().all(|&b| b == 0) => {}
                    _ => return Err("package has data after the end of the archive".into()),
                }
            }
            break;
        }
        if digests.len() >= 64 {
            return Err("too many files in package".into());
        }
        let field = |range: std::ops::Range<usize>| {
            std::str::from_utf8(&header[range])
                .unwrap_or("")
                .trim_matches(['\0', ' '])
        };
        // Bare regular files only: no links, directories, paths or extended headers.
        let name = field(0..100);
        let name = name.strip_prefix("./").unwrap_or(name).to_string();
        if !matches!(header[156], b'0' | 0)
            || name.is_empty()
            || name.starts_with('.')
            || name.contains('/')
            || header[345] != 0
        {
            return Err("package may only contain plain files".into());
        }
        let size = u64::from_str_radix(field(124..136), 8).map_err(|_| "invalid tar header")?;
        let keep = name == "SHA256SUMS" || name == "SHA256SUMS.sig";
        if keep && size > 65536 {
            return Err(format!("{name} is too large"));
        }
        let mut hasher = Sha256::new();
        let mut left = size;
        while left > 0 {
            let chunk = &mut buf[..left.min(65536) as usize];
            f.read_exact(chunk).map_err(truncated)?;
            hasher.update(&*chunk);
            if name == "SHA256SUMS" {
                sums.extend_from_slice(chunk);
            } else if name == "SHA256SUMS.sig" {
                signature.extend_from_slice(chunk);
            }
            left -= chunk.len() as u64;
        }
        let padding = (512 - size % 512) % 512;
        f.read_exact(&mut buf[..padding as usize])
            .map_err(truncated)?;
        let digest = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if digests.insert(name, digest).is_some() {
            return Err("duplicate file in package".into());
        }
    }

    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| "package is not signed")?;
    openros_pkgsig::verify_message(&key, &signature, &sums)?;

    digests.remove("SHA256SUMS");
    digests.remove("SHA256SUMS.sig");
    let sums = std::str::from_utf8(&sums).map_err(|_| "SHA256SUMS is not text")?;
    let mut listed = BTreeMap::new();
    for line in sums.lines() {
        let (hex, name) = line
            .split_once([' ', '\t'])
            .ok_or("malformed SHA256SUMS line")?;
        let name = name.trim_start_matches([' ', '*']);
        listed.insert(name.to_string(), hex.to_string());
    }
    if listed != digests || !digests.contains_key("manifest.env") {
        return Err("package contents do not match the signed SHA256SUMS".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// RFC 8032 test 1 secret key and the packages built from it at run time.
    fn signed_package(dir: &Path, name: &str, edit: &str) {
        let run = |cmd: &str| {
            let ok = Command::new("sh")
                .args(["-ec", cmd])
                .current_dir(dir)
                .status()
                .unwrap()
                .success();
            assert!(ok, "{cmd}");
        };
        run(&format!(
            "printf 'KIND=extra\\nNAME=demo\\n' > manifest.env; echo payload > demo.sqfs; \
             sha256sum demo.sqfs manifest.env > SHA256SUMS; \
             openssl pkeyutl -sign -inkey key.pem -rawin -in SHA256SUMS -out SHA256SUMS.sig; \
             {edit}; tar -cf files/{name} manifest.env SHA256SUMS SHA256SUMS.sig demo.sqfs $(ls extra 2>/dev/null)"
        ));
    }

    #[test]
    fn only_signed_uploads_are_staged() {
        let root = std::env::temp_dir().join(format!("openros-upload-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let files = root.join("files");
        fs::create_dir_all(&files).unwrap();
        let keys = Command::new("sh")
            .args([
                "-ec",
                "openssl genpkey -algorithm ED25519 -out key.pem; \
                 openssl pkey -in key.pem -pubout -outform DER | tail -c 32 > key.pub",
            ])
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(keys.success());
        let mut paths = PackagePaths::from_files_dir(&files);
        paths.pubkey = root.join("key.pub");
        let staged = paths.upgrade_dir.join("good.orospkg");

        signed_package(&root, "good.orospkg", "true");
        let good = fs::read(files.join("good.orospkg")).unwrap();
        for (edit, reason) in [
            ("echo x >> demo.sqfs", "do not match"),
            ("echo x > extra", "do not match"),
            ("echo x >> SHA256SUMS", "signature"),
            (": > SHA256SUMS.sig", "not signed"),
        ] {
            signed_package(&root, "bad.orospkg", edit);
            let err = stage_uploaded_packages(&paths, false).unwrap_err();
            assert!(
                err.contains("bad.orospkg") && err.contains(reason),
                "{edit}: {err}"
            );
            // One bad upload keeps everything in place.
            assert_eq!(fs::read(files.join("good.orospkg")).unwrap(), good);
            assert_eq!(fs::read_dir(&paths.upgrade_dir).unwrap().count(), 0);
            let _ = fs::remove_file(root.join("extra"));
        }

        // A file hidden behind the end-of-archive block.
        signed_package(&root, "bad.orospkg", "true");
        assert!(
            Command::new("sh")
                .args(["-ec", "echo x > grub.cfg; tar -cf tail.tar grub.cfg"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        let mut bytes = fs::read(files.join("bad.orospkg")).unwrap();
        let end = (0..bytes.len() / 512)
            .find(|i| bytes[i * 512..(i + 1) * 512].iter().all(|&b| b == 0))
            .unwrap()
            * 512;
        bytes.truncate(end + 512);
        bytes.extend(fs::read(root.join("tail.tar")).unwrap());
        fs::write(files.join("bad.orospkg"), bytes).unwrap();
        let err = stage_uploaded_packages(&paths, false).unwrap_err();
        assert!(err.contains("after the end"), "{err}");

        // Two system images at once are refused.
        let system = "sed -i 's/KIND=extra/KIND=system/' manifest.env; echo VERSION=99.0.0 >> manifest.env; \
                      sha256sum demo.sqfs manifest.env > SHA256SUMS; \
                      openssl pkeyutl -sign -inkey key.pem -rawin -in SHA256SUMS -out SHA256SUMS.sig";
        signed_package(&root, "bad.orospkg", system);
        fs::copy(files.join("bad.orospkg"), files.join("bad2.orospkg")).unwrap();
        let err = stage_uploaded_packages(&paths, false).unwrap_err();
        assert!(err.contains("only one system package"), "{err}");
        fs::remove_file(files.join("bad2.orospkg")).unwrap();

        fs::remove_file(files.join("bad.orospkg")).unwrap();
        fs::rename(files.join("good.orospkg"), root.join("outside")).unwrap();
        std::os::unix::fs::symlink(root.join("outside"), files.join("good.orospkg")).unwrap();
        let err = stage_uploaded_packages(&paths, false).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");

        fs::remove_file(files.join("good.orospkg")).unwrap();
        fs::rename(root.join("outside"), files.join("good.orospkg")).unwrap();
        assert_eq!(
            stage_uploaded_packages(&paths, false).unwrap(),
            ["good.orospkg"]
        );
        assert_eq!(fs::read(&staged).unwrap(), good);
        assert!(!files.join("good.orospkg").exists());

        // An older system image is staged only on request.
        let system = "printf 'KIND=system\\nVERSION=0.0.1\\n' > manifest.env; \
                      sha256sum demo.sqfs manifest.env > SHA256SUMS; \
                      openssl pkeyutl -sign -inkey key.pem -rawin -in SHA256SUMS -out SHA256SUMS.sig";
        signed_package(&root, "old.orospkg", system);
        let err = stage_uploaded_packages(&paths, false).unwrap_err();
        assert!(err.contains("older than the installed"), "{err}");
        assert_eq!(
            stage_uploaded_packages(&paths, true).unwrap(),
            ["old.orospkg"]
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// Serve `release` as the release metadata and any other path as `package`, recording paths.
    fn release_server(
        release: impl Fn(&str) -> String,
        package: Vec<u8>,
    ) -> Arc<Mutex<Vec<String>>> {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let release = release(&base).into_bytes();
        TEST_RELEASE_URL.with(|u| *u.borrow_mut() = Some(format!("{base}/latest")));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&paths);
        std::thread::spawn(move || {
            for mut sock in listener.incoming().flatten() {
                let mut request = [0u8; 2048];
                let n = sock.read(&mut request).unwrap_or(0);
                let path = String::from_utf8_lossy(&request[..n])
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let body = if path == "/latest" {
                    &release
                } else {
                    &package
                };
                seen.lock().unwrap().push(path);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes());
                let _ = sock.write_all(body);
            }
        });
        paths
    }

    /// A one-entry `.orospkg` holding only `manifest.env`.
    fn minimal_orospkg(manifest: &str) -> Vec<u8> {
        let mut tar = vec![0u8; 1024];
        tar[..12].copy_from_slice(b"manifest.env");
        let size = format!("{:011o}", manifest.len());
        tar[124..135].copy_from_slice(size.as_bytes());
        tar[512..512 + manifest.len()].copy_from_slice(manifest.as_bytes());
        tar
    }

    fn release_without_checksums(base: &str) -> String {
        format!(
            r#"{{"tag_name":"v99.0.0","assets":[
                {{"name":"openros-rust-99.0.0-x86_64.orospkg","browser_download_url":"{base}/official/system"}},
                {{"name":"iot-99.0.0-x86_64.orospkg","browser_download_url":"{base}/official/iot"}}]}}"#
        )
    }

    fn client_written_state() -> PackageUpdateState {
        let other = "http://127.0.0.1:9/other.orospkg".to_string();
        PackageUpdateState {
            check_certificate: "no".into(),
            latest_version: "99.0.0".into(),
            download_url: other.clone(),
            asset_name: "../other.orospkg".into(),
            sha256_url: "-o/etc/x".into(),
            extra_assets: BTreeMap::from([("iot".into(), ("other.orospkg".into(), other))]),
            ..Default::default()
        }
    }

    #[test]
    fn stored_download_values_do_not_choose_the_source_and_checksums_are_required() {
        let seen = release_server(release_without_checksums, minimal_orospkg("KIND=extra\n"));
        let dir = std::env::temp_dir().join(format!("openros-pkg-src-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let paths = PackagePaths::from_files_dir(&dir.join("files"));

        let mut state = client_written_state();
        let err = download_update(&paths, &mut state).unwrap_err();
        assert!(err.contains("no SHA256SUMS"), "{err}");

        let mut state = client_written_state();
        let err = download_extra_package(&paths, &mut state, "iot").unwrap_err();
        assert!(err.contains("no SHA256SUMS"), "{err}");
        assert_eq!(state.check_certificate, "no");

        assert_eq!(
            *seen.lock().unwrap(),
            ["/latest", "/official/system", "/latest", "/official/iot"]
        );
        assert_eq!(fs::read_dir(&paths.upgrade_dir).unwrap().count(), 0);
        TEST_RELEASE_URL.with(|u| *u.borrow_mut() = None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_file_names_and_urls_are_checked() {
        let ok = "https://example.invalid/a.orospkg";
        for (url, name, sha) in [
            ("-o/etc/x", "a.orospkg", ""),
            ("file:///etc/hostname", "a.orospkg", ""),
            (ok, "a.orospkg", "-o/etc/x"),
            (ok, "../a.orospkg", ""),
            (ok, "/etc/a.orospkg", ""),
        ] {
            assert!(
                check_download_source(url, name, sha).is_err(),
                "{url} {name}"
            );
        }
        assert!(check_download_source(ok, "a.orospkg", ok).is_ok());
    }

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("v0.2.7", "0.2.6"));
        assert!(is_newer_version("0.3.0", "0.2.9"));
        assert!(is_newer_version("1.0.0", "0.9.9"));
        assert!(!is_newer_version("v0.2.6", "0.2.6"));
        assert!(!is_newer_version("0.2.5", "0.2.6"));
        assert!(is_newer_version("0.2.7", "0.2.7-rc1"));
        assert!(!is_newer_version("0.2.7-rc1", "0.2.7"));
        assert_eq!(
            extract_extra_pkg_short_name("user-manager-0.3.0-x86_64.orospkg").as_deref(),
            Some("user-manager")
        );
        assert_eq!(
            extract_extra_pkg_short_name("iot-0.3.0-x86_64.orospkg").as_deref(),
            Some("iot")
        );
        assert_eq!(
            extract_extra_pkg_short_name("ipv6-ra-0.3.0-x86_64.orospkg").as_deref(),
            Some("ipv6-ra")
        );
    }

    #[test]
    fn package_lifecycle_and_tar_manifest_inspection() {
        let root = std::env::temp_dir().join(format!("openros-pkg-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = PackagePaths::from_files_dir(&root);
        fs::create_dir_all(&paths.packages_dir).unwrap();
        fs::create_dir_all(&paths.upgrade_dir).unwrap();
        fs::create_dir_all(&paths.boot_dir).unwrap();

        // Simulate an installed extra package
        fs::write(paths.packages_dir.join("zerotier.sqfs"), b"sqfs-bytes").unwrap();
        fs::write(
            paths.packages_dir.join("zerotier.meta"),
            "NAME=zerotier\nVERSION=1.14.0\nDESCRIPTION=ZeroTier SD-WAN\n",
        )
        .unwrap();

        // Build a minimal valid POSIX tar containing manifest.env in upgrade_dir
        let manifest_bytes = b"KIND=system\nNAME=routeros\nVERSION=0.2.7\nDESCRIPTION=Upgrade\n";
        let mut tar_buf = vec![0u8; 512 + 512 + 1024];
        tar_buf[..12].copy_from_slice(b"manifest.env");
        let oct_size = format!("{:011o}\0", manifest_bytes.len());
        tar_buf[124..136].copy_from_slice(oct_size.as_bytes());
        tar_buf[512..512 + manifest_bytes.len()].copy_from_slice(manifest_bytes);
        let staged = paths.upgrade_dir.join("openros-rust-0.2.7-x86_64.orospkg");
        fs::write(&staged, &tar_buf).unwrap();

        let (m, entries) = inspect_orospkg_tar(&staged).unwrap();
        assert_eq!(m.get("VERSION").map(String::as_str), Some("0.2.7"));
        assert!(entries.iter().any(|e| e == "manifest.env"));

        let list = list_system_packages(&paths);
        assert!(list.iter().any(|p| p.name == "routeros" && p.installed));
        assert!(list.iter().any(|p| p.name == "zerotier" && p.installed));
        assert!(
            list.iter()
                .any(|p| p.name == "routeros" && !p.installed && p.version == "0.2.7")
        );

        // Core cannot be uninstalled/disabled
        assert!(schedule_package_action(&paths, "routeros", "uninstall").is_err());
        assert!(schedule_package_action(&paths, "snmp", "disable").is_err());

        // Extra package can be scheduled & unscheduled
        assert!(schedule_package_action(&paths, "zerotier", "disable").is_ok());
        assert_eq!(
            list_system_packages(&paths)
                .into_iter()
                .find(|p| p.name == "zerotier")
                .unwrap()
                .scheduled,
            "scheduled for disable"
        );
        assert!(schedule_package_action(&paths, "zerotier", "unschedule").is_ok());
        assert_eq!(
            list_system_packages(&paths)
                .into_iter()
                .find(|p| p.name == "zerotier")
                .unwrap()
                .scheduled,
            ""
        );

        // Downgrade requires system.sqfs.bak
        assert!(prepare_downgrade(&paths).is_err());
        fs::write(paths.boot_dir.join("system.sqfs.bak"), b"old-sqfs").unwrap();
        assert!(prepare_downgrade(&paths).is_ok());
        assert!(paths.upgrade_dir.join("downgrade.flag").is_file());

        // Unscheduling routeros removes both staged .orospkg and downgrade.flag
        assert!(schedule_package_action(&paths, "routeros", "unschedule").is_ok());
        assert!(!staged.exists());
        assert!(!paths.upgrade_dir.join("downgrade.flag").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
