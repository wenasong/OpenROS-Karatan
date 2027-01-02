//! OpenROS-Rust core command engine:
//! - Hierarchical RouterOS path & unambiguous prefix resolution (`/ip add pr`)
//! - Stateful context navigation
//! - Transactional Safe Mode (`take`, `release`, `rollback`) with `nftables` & Netlink rollback
//! - Bounded 100-entry `undo`/`redo` history & atomic persistence via `openros-store`
//! - RouterOS-style table rendering and `/export` generation

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

pub mod accel_ppp;
pub mod asn_fetch;
pub mod asn_list;
pub mod asn_prefix;
pub mod cloud_init;
pub mod conn_limit;
pub mod container;
mod downloader;
pub use downloader::{Mail, fetch_https, send_mail};
pub mod hotspot;
pub mod packages;
pub mod proxy_lb;
pub mod user_manager;
pub use openros_vpn::tailscale;

use openros_model::{MENUS, MenuSpec, Value, resolve_prefix};
use openros_store::{ChangeHistory, ConfigStore};
use openros_sys::{
    BridgePortUpdate, BridgeUpdate, DnsSettings, StateSnapshot, SystemBackend, VlanUpdate,
    next_free_vrf_table_id,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub id: u32,
    pub epoch: u32,
    pub time: String,
    pub topics: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub text: String,
    pub rows: Vec<BTreeMap<String, String>>,
}

impl CommandOutput {
    pub fn empty() -> Self {
        Self {
            text: String::new(),
            rows: Vec::new(),
        }
    }

    pub fn message(msg: impl Into<String>) -> Self {
        Self {
            text: msg.into(),
            rows: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct SafeModeState {
    owner: String,
    snapshot: StateSnapshot,
}

pub struct Engine<B: SystemBackend> {
    backend: B,
    context: Vec<String>,
    safe_mode: Option<SafeModeState>,
    store: Option<ConfigStore>,
    history: ChangeHistory,
    logs: VecDeque<LogEntry>,
    next_log_id: u32,
    boot_epoch: u32,
    files_dir: PathBuf,
    revision: u64,
    in_event_script: bool,
}

fn default_files_dir() -> PathBuf {
    if std::path::Path::new("/rw").is_dir() {
        PathBuf::from("/rw/files")
    } else {
        std::env::temp_dir().join("openros-files")
    }
}

fn now_epoch_u32() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(1_700_000_000)
}

/// Parse BusyBox syslog prefix (`MMM DD HH:MM:SS ...`) into a UTC epoch anchored near `ref_epoch`.
fn parse_syslog_hms_epoch(line: &str, ref_epoch: u32) -> Option<u32> {
    let mut parts = line.split_whitespace();
    let _mon = parts.next()?;
    let _day: u32 = parts.next()?.parse().ok()?;
    let hms = parts.next()?;
    let mut t = hms.split(':');
    let h: u32 = t.next()?.parse().ok()?;
    let m: u32 = t.next()?.parse().ok()?;
    let s: u32 = t.next()?.parse().ok()?;
    if h >= 24 || m >= 60 || s >= 60 {
        return None;
    }
    let line_sod = i64::from(h * 3600 + m * 60 + s);
    let ref_i = i64::from(ref_epoch);
    let day_start = ref_i - (ref_i % 86_400);
    let mut cand = day_start + line_sod;
    if cand - ref_i > 43_200 {
        cand -= 86_400;
    } else if ref_i - cand > 43_200 {
        cand += 86_400;
    }
    Some(cand.clamp(0, i64::from(u32::MAX)) as u32)
}

impl<B: SystemBackend> Engine<B> {
    pub fn new(backend: B) -> Self {
        let mut e = Self {
            backend,
            context: Vec::new(),
            safe_mode: None,
            store: None,
            history: ChangeHistory::default(),
            logs: VecDeque::with_capacity(512),
            next_log_id: 1,
            boot_epoch: now_epoch_u32(),
            files_dir: default_files_dir(),
            revision: 1,
            in_event_script: false,
        };
        e.backend.set_default_firewall_pending(true);
        e.backend.set_management_tls_only(true);
        e.record_log("system,info", "OpenROS-Rust engine initialized");
        e
    }

    /// Create an engine backed by a persistent [`ConfigStore`], restoring saved state if present.
    pub fn with_store(mut backend: B, store: ConfigStore) -> Result<Self, String> {
        openros_firewall::names::use_store(store.path().with_extension("names"));
        let restored = if let Some(saved) = store.load()? {
            backend.restore(saved)?;
            true
        } else {
            false
        };
        let mut e = Self {
            backend,
            context: Vec::new(),
            safe_mode: None,
            store: Some(store),
            history: ChangeHistory::default(),
            logs: VecDeque::with_capacity(512),
            next_log_id: 1,
            boot_epoch: now_epoch_u32(),
            files_dir: default_files_dir(),
            revision: 1,
            in_event_script: false,
        };
        if !restored {
            e.backend.set_default_firewall_pending(true);
            e.backend.set_management_tls_only(true);
        }
        if restored {
            e.record_log(
                "system,info",
                "Configuration restored from persistent store",
            );
        } else {
            e.record_log(
                "system,info",
                "OpenROS-Rust engine initialized (default config)",
            );
        }
        Ok(e)
    }

    /// Whether this is a new or reset router whose default firewall is not installed yet.
    pub fn default_firewall_pending(&self) -> bool {
        self.backend.snapshot().default_firewall_pending
    }

    /// Whether `www` and `api` refuse the network until a service address is set.
    pub fn management_tls_only(&self) -> bool {
        self.backend.snapshot().management_tls_only
    }

    /// Give this router its own HTTPS key when it has none. Boot goes on if that fails.
    pub fn ensure_tls_certificate(&mut self) {
        if !std::path::Path::new("/rw").is_dir() {
            return;
        }
        let dir = std::path::Path::new(DEVICE_TLS_DIR);
        if let Err(e) = make_self_signed(dir) {
            self.record_log(
                "system,error",
                format!("no HTTPS certificate could be made ({e}); www-ssl and api-ssl may be off"),
            );
        }
    }

    /// Tell the log about plaintext management that an older configuration leaves open.
    pub fn warn_open_plaintext_management(&mut self) {
        if self.management_tls_only() {
            return;
        }
        for row in self.backend.list_generic("ip/service") {
            let name = row.get("name").map(String::as_str).unwrap_or("");
            if matches!(name, "www" | "api")
                && row.get("disabled").map(String::as_str) != Some("yes")
                && row.get("address").is_some_and(|a| a.trim() == "0.0.0.0/0")
            {
                self.record_log(
                    "system,warning",
                    format!(
                        "service {name} accepts unencrypted logins from any address; use {name}-ssl, or set /ip service {name} address="
                    ),
                );
            }
        }
    }

    /// Drop the marker so the default firewall is not installed again.
    pub fn finish_default_firewall(&mut self) -> Result<(), String> {
        self.backend.set_default_firewall_pending(false);
        self.persist_if_enabled()
    }

    pub fn set_files_dir(&mut self, dir: PathBuf) {
        self.files_dir = dir;
    }

    pub fn files_dir(&self) -> &std::path::Path {
        &self.files_dir
    }

    pub fn package_paths(&self) -> packages::PackagePaths {
        packages::PackagePaths::from_files_dir(&self.files_dir)
    }

    pub fn package_update_state(&self) -> packages::PackageUpdateState {
        let paths = self.package_paths();
        let existing = self.backend.list_generic(packages::UPDATE_TABLE);
        packages::PackageUpdateState::from_row(existing.first(), &paths)
    }

    pub fn save_package_update_state(
        &mut self,
        st: &packages::PackageUpdateState,
    ) -> Result<(), String> {
        let existing = self.backend.list_generic(packages::UPDATE_TABLE);
        let row = st.to_row();
        if let Some(id) = existing.first().and_then(|r| r.get(".id")).cloned() {
            self.backend.set_generic(packages::UPDATE_TABLE, &id, row)?;
        } else {
            let _ = self.backend.add_generic(packages::UPDATE_TABLE, row)?;
        }
        self.bump_revision();
        self.persist_if_enabled()?;
        Ok(())
    }

    /// Check values about to be written. Only new values are checked, so that stored
    /// rows still load at boot and on restore.
    fn validate_fields(
        &self,
        table: &str,
        fields: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        validate_generic_fields(table, fields)?;
        if table == "queue/simple"
            && let Some(target) = fields.get("target")
        {
            validate_queue_target(target, |name| {
                self.backend
                    .list_interfaces()
                    .iter()
                    .any(|i| i.name == name)
            })?;
        }
        Ok(())
    }

    /// Persist a singleton configuration table entry (used by WinBox 4 settings windows).
    pub fn set_generic_singleton(
        &mut self,
        table: &str,
        mut fields: BTreeMap<String, String>,
    ) -> Result<(), String> {
        self.validate_fields(table, &fields)?;
        let existing = self.backend.list_generic(table);
        if table == "user" && fields.contains_key("password") {
            let uname = fields
                .get("name")
                .cloned()
                .or_else(|| existing.first().and_then(|r| r.get("name").cloned()))
                .unwrap_or_default();
            protect_user_credentials(&uname, &mut fields);
        }
        if let Some(id) = existing.first().and_then(|r| r.get(".id")).cloned() {
            self.backend.set_generic(table, &id, fields)?;
        } else {
            let _ = self.backend.add_generic(table, fields)?;
        }
        self.bump_revision();
        self.persist_if_enabled()?;
        Ok(())
    }

    fn validate_routing_tables(snap: &StateSnapshot) -> Result<(), String> {
        let cfg = openros_routing::routing_config_from_tables(&snap.generic_tables);
        openros_routing::render_bird_config(&cfg, None)?;
        openros_routing::render_frr_config(&cfg)?;
        Ok(())
    }

    pub fn add_generic_entry(
        &mut self,
        table: &str,
        mut fields: BTreeMap<String, String>,
    ) -> Result<String, String> {
        self.validate_fields(table, &fields)?;
        if table == "user" {
            let uname = fields.get("name").cloned().unwrap_or_default();
            protect_user_credentials(&uname, &mut fields);
        }
        check_firewall_names(table, &fields)?;
        let validate_rt = table.starts_with("routing/") || table.starts_with("mpls/");
        let before = validate_rt.then(|| self.backend.snapshot());
        let id = self.backend.add_generic(table, fields)?;
        if validate_rt && let Err(e) = Self::validate_routing_tables(&self.backend.snapshot()) {
            if let Some(snap) = before {
                let _ = self.backend.restore(snap);
            }
            return Err(e);
        }
        self.bump_revision();
        self.persist_if_enabled()?;
        Ok(id)
    }

    pub fn set_generic_entry(
        &mut self,
        table: &str,
        id: &str,
        mut fields: BTreeMap<String, String>,
    ) -> Result<(), String> {
        self.validate_fields(table, &fields)?;
        if table == "user" {
            let disabling = fields.get("disabled").map(String::as_str) == Some("yes");
            let demoting = fields
                .get("group")
                .is_some_and(|g| !self.is_full_policy_group(g));
            if disabling || demoting {
                self.ensure_active_full_admin_remains(&[id.to_string()])?;
            }
            if fields.contains_key("password") {
                let uname = fields.get("name").cloned().unwrap_or_else(|| {
                    self.backend
                        .list_generic("user")
                        .into_iter()
                        .find(|r| r.get(".id").map(String::as_str) == Some(id))
                        .and_then(|r| r.get("name").cloned())
                        .unwrap_or_default()
                });
                protect_user_credentials(&uname, &mut fields);
            }
        }
        check_firewall_names(table, &fields)?;
        let validate_rt = table.starts_with("routing/") || table.starts_with("mpls/");
        let before = validate_rt.then(|| self.backend.snapshot());
        self.backend.set_generic(table, id, fields)?;
        if validate_rt && let Err(e) = Self::validate_routing_tables(&self.backend.snapshot()) {
            if let Some(snap) = before {
                let _ = self.backend.restore(snap);
            }
            return Err(e);
        }
        self.bump_revision();
        self.persist_if_enabled()?;
        Ok(())
    }

    /// Update a generic table entry on behalf of `actor`, enforcing centralized invariants
    /// such as preventing a logged-in user from changing their own `/user` group.
    pub fn set_generic_entry_as(
        &mut self,
        table: &str,
        id: &str,
        fields: BTreeMap<String, String>,
        actor: &str,
    ) -> Result<(), String> {
        if table == "user"
            && let Some(new_group) = fields.get("group")
        {
            let target_row = self.backend.list_generic("user").into_iter().find(|r| {
                r.get(".id").map(String::as_str) == Some(id)
                    || r.get("name").map(String::as_str) == Some(id)
            });
            if let Some(row) = target_row
                && row.get("name").map(String::as_str) == Some(actor)
                && row.get("group").map(String::as_str) != Some(new_group.as_str())
            {
                return Err("cannot change group of currently logged-in user".into());
            }
        }
        self.set_generic_entry(table, id, fields)
    }

    /// Migrate any legacy plaintext passwords in the `user` table to salted PBKDF2 hashes
    /// plus irreversible WinBox EC-SRP5 verifiers (`winbox-verifier`). Returns the number
    /// of user rows migrated.
    pub fn migrate_plaintext_user_passwords(&mut self) -> usize {
        let rows = self.backend.list_generic("user");
        let mut migrated = 0usize;
        for r in rows {
            let Some(id) = r.get(".id") else {
                continue;
            };
            let Some(pw) = r.get("password") else {
                continue;
            };
            if pw.is_empty() || openros_auth::is_stored_password_hash(pw) {
                continue;
            }
            let uname = r.get("name").map(String::as_str).unwrap_or("");
            let mut patch = BTreeMap::new();
            patch.insert("password".into(), pw.clone());
            protect_user_credentials(uname, &mut patch);
            if self.backend.set_generic("user", id, patch).is_ok() {
                migrated += 1;
            }
        }
        if migrated > 0 {
            self.bump_revision();
            let _ = self.persist_if_enabled();
        }
        migrated
    }

    fn is_full_policy_group(&self, group_name: &str) -> bool {
        if group_name == "full" {
            return true;
        }
        self.backend
            .list_generic("user/group")
            .into_iter()
            .find(|g| g.get("name").map(String::as_str) == Some(group_name))
            .and_then(|g| g.get("policy").cloned())
            .is_some_and(|p| p.split(',').map(str::trim).any(|tok| tok == "policy"))
    }

    /// Ensure at least one enabled user with `policy` privilege remains after removing,
    /// disabling, or demoting the users identified by `affected_targets` (`.id` or `name`).
    fn ensure_active_full_admin_remains(&self, affected_targets: &[String]) -> Result<(), String> {
        let rows = self.backend.list_generic("user");
        let remaining_full = rows
            .iter()
            .filter(|r| {
                let id = r.get(".id").map(String::as_str).unwrap_or("");
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let affected = affected_targets.iter().any(|t| t == id || t == name);
                if affected {
                    return false;
                }
                let disabled = r.get("disabled").map(String::as_str) == Some("yes");
                let group = r.get("group").map(String::as_str).unwrap_or("");
                !disabled && self.is_full_policy_group(group)
            })
            .count();
        if remaining_full == 0 {
            return Err("cannot remove or disable the last active full administrator".into());
        }
        Ok(())
    }

    pub fn remove_generic_entry(&mut self, table: &str, id: &str) -> Result<(), String> {
        if table == "user" {
            self.ensure_active_full_admin_remains(&[id.to_string()])?;
        }
        self.backend.remove_generic(table, id)?;
        self.bump_revision();
        self.persist_if_enabled()?;
        Ok(())
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Fast O(1) fingerprint of log state so WinBox 4 subscription polls skip reading/encoding
    /// when no new log entries or daemon log bytes have arrived.
    pub fn log_fingerprint(&self) -> (u32, usize, u64, u64) {
        if self.backend.backend_name() == "mock" {
            return (self.next_log_id, self.logs.len(), 0, 0);
        }
        let daemon_len = std::fs::metadata("/run/openrosd.log")
            .map(|m| m.len())
            .unwrap_or(0);
        let syslog_len = std::fs::metadata("/run/openros-syslog.log")
            .map(|m| m.len())
            .unwrap_or(0);
        (self.next_log_id, self.logs.len(), daemon_len, syslog_len)
    }

    /// Read at most the last `max_bytes` from `path` (O(1) seek) and return up to `max_lines`
    /// non-empty lines along with a stable offset-based line index and file mtime epoch.
    fn read_log_tail(path: &str, max_bytes: u64, max_lines: usize) -> (u32, Vec<(u32, String)>) {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut f) = std::fs::File::open(path) else {
            return (0, Vec::new());
        };
        let Ok(meta) = f.metadata() else {
            return (0, Vec::new());
        };
        let len = meta.len();
        if len == 0 {
            return (0, Vec::new());
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
            .unwrap_or_else(now_epoch_u32);
        let start = len.saturating_sub(max_bytes);
        if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
            return (mtime, Vec::new());
        }
        let mut buf = Vec::with_capacity((len - start) as usize);
        if f.read_to_end(&mut buf).is_err() {
            return (mtime, Vec::new());
        }
        let text = String::from_utf8_lossy(&buf);
        // If we seeked mid-line, drop the partial first line.
        let slice = if start > 0 {
            text.find('\n').map(|i| &text[i + 1..]).unwrap_or("")
        } else {
            &text
        };
        let mut offset = start as u32;
        let mut lines = Vec::new();
        for raw_line in slice.lines() {
            let line_len = raw_line.len() as u32 + 1;
            let trimmed = raw_line.trim();
            if !trimmed.is_empty() {
                lines.push((offset, trimmed.to_string()));
            }
            offset = offset.saturating_add(line_len);
        }
        let skip = lines.len().saturating_sub(max_lines);
        (mtime, lines.into_iter().skip(skip).collect())
    }

    /// Structured log entries with stable monotonic IDs and UTC epoch timestamps (for WinBox 4 `[3,4]`).
    pub fn log_entries_structured(&self) -> Vec<(u32, u32, String, String)> {
        let mut out = Vec::with_capacity(self.logs.len() + 128);
        for entry in &self.logs {
            out.push((
                entry.id,
                entry.epoch,
                entry.topics.clone(),
                entry.message.clone(),
            ));
        }
        if self.backend.backend_name() != "mock" {
            // [N-11] Avoid shifting earlier daemon log timestamps to file mtime on every new line;
            // use boot_epoch + parsed HH:MM:SS offset (or boot_epoch) for lines without explicit dates.
            let (dmtime, dlines) = Self::read_log_tail("/run/openrosd.log", 32 * 1024, 100);
            let daemon_fallback = if dmtime > 0 { dmtime } else { self.boot_epoch };
            for (byte_off, msg) in dlines {
                if msg.starts_with("openros-winbox: WinBox [") {
                    continue;
                }
                let epoch = if msg.contains("listening on ") {
                    self.boot_epoch
                } else {
                    parse_syslog_hms_epoch(&msg, self.boot_epoch)
                        .unwrap_or(self.boot_epoch.min(daemon_fallback))
                };
                // [N-10] Classify ipsec and kernel topics consistently with /log print
                let topic = if msg.contains("charon") || msg.contains("ipsec") {
                    "ipsec,info"
                } else if msg.contains("kernel") || msg.contains("Linux version") {
                    "system,info"
                } else if msg.contains("winbox") {
                    "winbox,info"
                } else if msg.contains("error") || msg.contains("failed") {
                    "system,error"
                } else {
                    "system,info"
                };
                out.push((
                    100_001u32.saturating_add(byte_off & 0x00FF_FFFF),
                    epoch,
                    topic.to_string(),
                    msg,
                ));
            }
            // Fast O(1) tail read of /run/openros-syslog.log (VPN/PPPoE/DHCP/system/IPsec/kernel daemons)
            let (smtime, slines) = Self::read_log_tail("/run/openros-syslog.log", 32 * 1024, 100);
            let syslog_base = if self.boot_epoch > 0 {
                self.boot_epoch
            } else {
                smtime
            };
            for (byte_off, msg) in slines {
                let line_epoch = parse_syslog_hms_epoch(&msg, syslog_base).unwrap_or(syslog_base);
                let topic = if msg.contains("pppoe") {
                    "pppoe,info"
                } else if msg.contains("pppd") || msg.contains("xl2tpd") || msg.contains("pptp") {
                    "ppp,info"
                } else if msg.contains("dhcp") || msg.contains("udhcpc") {
                    "dhcp,info"
                } else if msg.contains("bird") || msg.contains("bgp") {
                    "bgp,info"
                } else if msg.contains("ospf") {
                    "ospf,info"
                } else if msg.contains("charon") || msg.contains("ipsec") {
                    "ipsec,info"
                } else {
                    "system,info"
                };
                out.push((
                    20_000_001u32.saturating_add(byte_off & 0x00FF_FFFF),
                    line_epoch,
                    topic.to_string(),
                    msg,
                ));
            }
            // Keep chronological order so WinBox 4 ordered table displays newest entries at the bottom
            out.sort_by_key(|(id, epoch, _, _)| (*epoch, *id));
        }
        out
    }

    pub fn bump_revision(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    /// Warn about stored names that contain a path. The rows stay, so that an administrator can
    /// fix them, but no file is written under them.
    pub fn warn_unsafe_names(&mut self) {
        for table in [
            "certificate",
            "interface/pppoe-client",
            "interface/ovpn-server/server",
            "user",
        ] {
            for row in self.backend.list_generic(table) {
                if let Some(name) = row.get("name").filter(|n| {
                    !is_plain_name(n)
                        || (table == "user" && n.contains(|c: char| c == ':' || c.is_control()))
                }) {
                    let msg = format!(
                        "{table} '{}' has a name that is unsafe in a file path, so its files are not created; rename or remove it",
                        name.escape_debug()
                    );
                    eprintln!("warning: {msg}");
                    self.record_log("system,warning", msg);
                }
            }
        }
    }

    pub fn record_log(&mut self, topics: &str, message: impl Into<String>) {
        let msg_str = message.into();
        if self.logs.len() >= 1000 {
            self.logs.pop_front();
        }
        let id = self.next_log_id;
        self.next_log_id = self.next_log_id.saturating_add(1).max(1);
        let now_utc = now_epoch_u32();
        let tz_off = self
            .backend
            .list_generic("system/clock")
            .into_iter()
            .next()
            .map(|saved| {
                let tz = saved
                    .get("time-zone-name")
                    .filter(|s| !s.is_empty())
                    .map(String::as_str)
                    .unwrap_or("UTC");
                if tz.eq_ignore_ascii_case("manual") {
                    saved
                        .get("gmt-offset")
                        .and_then(|s| openros_sys::parse_utc_offset(s))
                        .unwrap_or(0)
                } else {
                    openros_sys::timezone_offset_secs(tz).unwrap_or(0)
                }
            })
            .unwrap_or(0);
        let local_secs = (i64::from(now_utc) + i64::from(tz_off)).max(0) as u64;
        let local_hms = format!(
            "{:02}:{:02}:{:02}",
            (local_secs / 3600) % 24,
            (local_secs / 60) % 60,
            local_secs % 60
        );
        self.logs.push_back(LogEntry {
            id,
            epoch: now_utc,
            time: local_hms,
            topics: topics.to_string(),
            message: msg_str.clone(),
        });
        // [J-07] Forward to remote syslog actions only when matched by an active (non-disabled) logging rule
        if self.backend.backend_name() != "mock" {
            let actions = self.backend.list_generic("system/logging/action");
            let rules = self.backend.list_generic("system/logging");
            let identity = self.backend.identity();
            let msg_topics: Vec<&str> = topics
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            for a in actions {
                if a.get("target").map(String::as_str) != Some("remote") {
                    continue;
                }
                let Some(host) = a.get("remote").filter(|s| !s.is_empty()) else {
                    continue;
                };
                let act_name = a.get("name").map(String::as_str).unwrap_or("remote");
                let matching_rule = rules.iter().find(|r| {
                    if r.get("disabled").map(String::as_str) == Some("yes") {
                        return false;
                    }
                    if r.get("action").map(String::as_str) != Some(act_name) {
                        return false;
                    }
                    let rule_topics = r.get("topics").map(String::as_str).unwrap_or("").trim();
                    if rule_topics.is_empty() || rule_topics == "all" {
                        return true;
                    }
                    rule_topics
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .all(|rt| {
                            if let Some(neg) = rt.strip_prefix('!') {
                                !msg_topics.contains(&neg)
                            } else {
                                msg_topics.contains(&rt)
                            }
                        })
                });
                let Some(rule) = matching_rule else {
                    continue;
                };
                let prefix = rule.get("prefix").map(String::as_str).unwrap_or("").trim();
                let formatted = if prefix.is_empty() {
                    msg_str.clone()
                } else {
                    format!("{prefix} {msg_str}")
                };
                let port: u16 = a
                    .get("remote-port")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(514);
                openros_daemons::netwatch::send_remote_syslog(
                    host, port, &identity, topics, &formatted,
                );
            }
        }
    }

    pub fn context(&self) -> &[String] {
        &self.context
    }

    pub fn set_context(&mut self, ctx: Vec<String>) {
        self.context = ctx;
    }

    /// Execute a command using an isolated per-session navigation context.
    pub fn execute_in_context(
        &mut self,
        session_ctx: &mut Vec<String>,
        line: &str,
        actor: &str,
    ) -> Result<CommandOutput, String> {
        std::mem::swap(&mut self.context, session_ctx);
        let res = self.execute(line, actor);
        std::mem::swap(&mut self.context, session_ctx);
        res
    }

    /// Run a closure with `in_event_script = true`, ensuring canonical `/user` and `/user/group`
    /// mutation blocking across prefix abbreviations, context switches, and nested `/system script run`.
    pub fn with_event_script_guard<F, R>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut Self) -> R,
    {
        let prev = self.in_event_script;
        self.in_event_script = true;
        let out = f(self);
        self.in_event_script = prev;
        out
    }

    /// Execute a command line inside a scoped event-script guard (`scheduler`, `traffic-monitor`,
    /// `netwatch`) using an isolated navigation context.
    pub fn execute_in_event_script(
        &mut self,
        session_ctx: &mut Vec<String>,
        line: &str,
        actor: &str,
    ) -> Result<CommandOutput, String> {
        self.with_event_script_guard(|e| e.execute_in_context(session_ctx, line, actor))
    }

    pub fn prompt_for_context(&self, user: &str, session_ctx: &[String]) -> String {
        let safe_suffix = if self.safe_mode.is_some() {
            "<SAFE>"
        } else {
            ""
        };
        let ctx = if session_ctx.is_empty() {
            String::new()
        } else {
            format!(" /{}", session_ctx.join("/"))
        };
        format!("[{user}@{}]{ctx}{safe_suffix} > ", self.backend.identity())
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn identity(&self) -> String {
        self.backend.identity()
    }

    pub fn safe_mode_active(&self) -> bool {
        self.safe_mode.is_some()
    }

    /// OR-56: Re-apply all live router subsystems after any state restore (`undo`, `redo`,
    /// `reset-configuration`, `backup load`, `safe-mode rollback`, or atomic `/import` rollback)
    /// so revoked PPP/IPsec/RADIUS credentials and stale firewall/QoS/routing rules never linger.
    pub fn resync_all_services(&mut self) {
        if self.backend.backend_name() == "mock" {
            return;
        }
        let snap = self.backend.snapshot();
        match openros_firewall::apply_nftables_resilient(&snap) {
            Ok((_, warnings)) => {
                for w in warnings {
                    self.record_log("firewall,warning", w);
                }
            }
            Err(fw_err) => {
                self.record_log(
                    "firewall,error",
                    format!("firewall resync failed after state restore: {fw_err}"),
                );
            }
        }
        for problem in vpn_render_problems(&snap) {
            self.record_log("ppp,warning", problem);
        }
        if let Err(e) = apply_vpn_and_ppp_from_snapshot(&snap) {
            self.record_log("ppp,warning", format!("PPP/VPN resync warning: {e}"));
        }
        if let Err(e) = apply_swanctl_from_snapshot(&snap) {
            self.record_log("ipsec,warning", format!("IPsec resync warning: {e}"));
        }
        if let Err(e) = apply_qos_from_snapshot(&snap) {
            self.record_log("system,warning", format!("QoS resync warning: {e}"));
        }
        if let Err(e) = openros_routing::apply_routing_from_tables(&snap.generic_tables) {
            self.record_log("route,warning", format!("routing resync warning: {e}"));
        }
        let _ = apply_policy_routing_from_tables(&snap.generic_tables);
        let _ = user_manager::sync_freeradius_from_tables(&snap.generic_tables);
        sync_radvd_from_snapshot(&snap);
    }

    /// OR-47 & OR-56: Restore a saved snapshot and re-sync all live subsystems.
    pub fn restore_snapshot_and_resync(&mut self, snap: StateSnapshot) -> Result<(), String> {
        self.backend.restore(snap)?;
        self.resync_all_services();
        self.bump_revision();
        self.persist_if_enabled()?;
        Ok(())
    }

    /// OR-40: Automatically roll back Safe Mode when the owning session disconnects.
    pub fn rollback_safe_mode_if_owner(&mut self, owner: &str) -> bool {
        let matches_owner = self.safe_mode.as_ref().is_some_and(|s| s.owner == owner);
        if !matches_owner {
            return false;
        }
        if let Some(state) = self.safe_mode.take() {
            let _ = self.restore_safe_mode_snapshot(&state.owner, state.snapshot);
            self.resync_all_services();
            self.bump_revision();
            let _ = self.persist_if_enabled();
            self.record_log(
                "system,warning",
                format!("Safe Mode automatically rolled back after '{owner}' disconnected"),
            );
            return true;
        }
        false
    }

    /// Restore what Safe Mode saved. A holder without `policy` could not have changed the
    /// policy-protected tables, so rolling back must not revert what others changed there.
    fn restore_safe_mode_snapshot(
        &mut self,
        owner: &str,
        mut snapshot: openros_sys::StateSnapshot,
    ) -> Result<(), String> {
        if !self.actor_has_policy(owner, openros_auth::Policy::Policy) {
            let current = self.backend.snapshot().generic_tables;
            snapshot
                .generic_tables
                .retain(|table, _| !table_needs_policy(table));
            snapshot
                .generic_tables
                .extend(current.into_iter().filter(|(t, _)| table_needs_policy(t)));
        }
        self.backend.restore(snapshot)
    }

    pub fn undo_len(&self) -> usize {
        self.history.undo_len()
    }

    pub fn redo_len(&self) -> usize {
        self.history.redo_len()
    }

    pub fn prompt(&self, user: &str) -> String {
        let safe_suffix = if self.safe_mode.is_some() {
            "<SAFE>"
        } else {
            ""
        };
        let ctx = if self.context.is_empty() {
            String::new()
        } else {
            format!(" /{}", self.context.join("/"))
        };
        format!("[{user}@{}]{ctx}{safe_suffix} > ", self.backend.identity())
    }

    fn persist_if_enabled(&self) -> Result<(), String> {
        if self.safe_mode.is_none()
            && let Some(store) = &self.store
        {
            store.save(&self.backend.snapshot())?;
        }
        Ok(())
    }

    /// Who a stored script runs as: the lesser of the caller and whoever last
    /// changed the script, the same rule the scheduler applies.
    pub fn script_run_actor(&self, actor: &str, editor: Option<&str>) -> String {
        use openros_auth::Policy;
        match editor.map(str::trim) {
            Some(editor)
                if !editor.is_empty()
                    && editor != actor
                    && (!self.actor_has_policy(editor, Policy::Write)
                        || (self.actor_has_policy(actor, Policy::Policy)
                            && !self.actor_has_policy(editor, Policy::Policy))) =>
            {
                editor.to_string()
            }
            _ => actor.to_string(),
        }
    }

    /// Check whether `actor` holds `policy` according to `/user` and `/user/group`.
    pub fn actor_has_policy(&self, actor: &str, policy: openros_auth::Policy) -> bool {
        // [security] `"scheduler"` used to be in this unconditional-bypass list: the daemon's
        // `/system scheduler` runner passed it as a fixed, always-trusted actor for every job,
        // regardless of who actually created or last edited that job. An actor with nothing
        // more than `Policy::Write` -- not an admin -- could schedule `/user add ... group=full`
        // and get a brand new full-admin account once the job fired. The daemon now passes the
        // job's own `owner` field (the real actor who created or last edited it) instead, so
        // this bypass is gone; it is not listed as `unreachable` since nothing stops some other
        // caller from passing the literal string `"scheduler"` by mistake in the future, and
        // this comment is what should stop that from quietly reopening the hole.
        if matches!(
            actor,
            "" | "root" | "system" | "cloud-init" | "startup" | "boot" | "cli"
        ) {
            return true;
        }
        let users = self.backend.list_generic("user");
        let Some(user_row) = users
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some(actor))
        else {
            // Default `admin` or unseeded mock unit tests
            return actor == "admin" || (self.backend.backend_name() == "mock" && users.is_empty());
        };
        if matches!(
            user_row.get("disabled").map(String::as_str),
            Some("true" | "yes")
        ) {
            return false;
        }
        let group_name = user_row.get("group").map(String::as_str).unwrap_or("read");
        // An explicit `policy` field is authoritative, even when it grants
        // nothing: clearing a built-in group's policy must revoke its default
        // policies instead of falling through to them below. The name-based
        // defaults only apply when the group row is absent or has no field.
        if let Some(grp) = self
            .backend
            .list_generic("user/group")
            .into_iter()
            .find(|g| g.get("name").map(String::as_str) == Some(group_name))
            && let Some(pol_str) = grp.get("policy")
        {
            return pol_str
                .split(',')
                .filter_map(|tok| openros_auth::Policy::parse(tok.trim()).ok())
                .any(|p| p == policy);
        }
        match group_name {
            "full" => true,
            "write" => !matches!(
                policy,
                openros_auth::Policy::Policy | openros_auth::Policy::Sensitive
            ),
            "read" => matches!(
                policy,
                openros_auth::Policy::Local
                    | openros_auth::Policy::Ssh
                    | openros_auth::Policy::Read
                    | openros_auth::Policy::Winbox
                    | openros_auth::Policy::Web
                    | openros_auth::Policy::Api
                    | openros_auth::Policy::RestApi
            ),
            _ => false,
        }
    }

    /// Compute the RouterOS 32-bit WinBox policy mask for `actor`.
    pub fn actor_policy_mask(&self, actor: &str) -> u32 {
        use openros_auth::Policy;
        if self.actor_has_policy(actor, Policy::Write)
            && self.actor_has_policy(actor, Policy::Policy)
            && self.actor_has_policy(actor, Policy::Sensitive)
        {
            return 0xFFFF_FFFF;
        }
        let ordered: [Option<Policy>; 17] = [
            Some(Policy::Local),     // 0: local
            None,                    // 1: telnet
            Some(Policy::Ssh),       // 2: ssh
            Some(Policy::Ftp),       // 3: ftp
            Some(Policy::Reboot),    // 4: reboot
            Some(Policy::Read),      // 5: read
            Some(Policy::Write),     // 6: write
            Some(Policy::Policy),    // 7: policy
            Some(Policy::Test),      // 8: test
            Some(Policy::Winbox),    // 9: winbox
            Some(Policy::Password),  // 10: password
            Some(Policy::Web),       // 11: web
            None,                    // 12: sniff
            Some(Policy::Sensitive), // 13: sensitive
            Some(Policy::Api),       // 14: api
            None,                    // 15: romon
            Some(Policy::RestApi),   // 16: rest-api
        ];
        let mut mask = 0u32;
        for (bit, pol) in ordered.iter().enumerate() {
            if let Some(p) = pol
                && self.actor_has_policy(actor, *p)
            {
                mask |= 1u32 << bit;
            }
        }
        mask
    }

    /// Execute a single RouterOS command line.
    pub fn execute(&mut self, line: &str, actor: &str) -> Result<CommandOutput, String> {
        let trimmed_raw = line.trim();
        // Raw Linux shell escape (`! <cmd>` or `sh <cmd>`) — disabled by default for public-IP hardening
        if let Some(sh_cmd) = trimmed_raw
            .strip_prefix('!')
            .or_else(|| trimmed_raw.strip_prefix("sh "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !self.actor_has_policy(actor, openros_auth::Policy::Write)
                || !self.actor_has_policy(actor, openros_auth::Policy::Policy)
            {
                return Err("not enough permissions".into());
            }
            let allowed = std::env::var("OPENROS_ALLOW_SHELL_ESCAPE").as_deref() == Ok("1")
                || std::path::Path::new("/rw/etc/openros/allow-shell-escape").exists();
            if !allowed || self.backend.backend_name() == "mock" {
                return Err(
                    "shell escape (!cmd / sh) is disabled in hardened mode. Use native RouterOS commands (/ping, /traceroute, /tool iperf3, /tool sniffer, /log print)."
                        .into(),
                );
            }
            let out = std::process::Command::new("sh")
                .args(["-c", sh_cmd])
                .output()
                .map_err(|e| format!("failed to run shell command: {e}"))?;
            let mut text = String::from_utf8_lossy(&out.stdout).to_string();
            if !out.stderr.is_empty() {
                text.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            return Ok(CommandOutput::message(text));
        }

        let tokens = tokenize(line)?;
        if tokens.is_empty() {
            return Ok(CommandOutput::empty());
        }

        // Global shortcuts
        match tokens[0].as_str() {
            "/" => {
                self.context.clear();
                return Ok(CommandOutput::empty());
            }
            ".." => {
                self.context.pop();
                return Ok(CommandOutput::empty());
            }
            "/export" if tokens.len() == 1 => {
                if !self.actor_has_policy(actor, openros_auth::Policy::Read) {
                    return Err("not enough permissions".into());
                }
                let inc_sens = self.actor_has_policy(actor, openros_auth::Policy::Sensitive);
                return Ok(CommandOutput::message(self.export_all_for(inc_sens)));
            }
            "export" if tokens.len() == 1 && self.context.is_empty() => {
                if !self.actor_has_policy(actor, openros_auth::Policy::Read) {
                    return Err("not enough permissions".into());
                }
                let inc_sens = self.actor_has_policy(actor, openros_auth::Policy::Sensitive);
                return Ok(CommandOutput::message(self.export_all_for(inc_sens)));
            }
            "/ping" | "ping" | "/tool/ping" | "tool/ping" => {
                return self.exec_ping(&tokens[1..], actor);
            }
            "/traceroute" | "traceroute" | "/tool/traceroute" | "tool/traceroute" => {
                return self.exec_traceroute(&tokens[1..], actor);
            }
            "/undo" | "undo" if tokens.len() == 1 => {
                if !self.actor_has_policy(actor, openros_auth::Policy::Write) {
                    return Err("not enough permissions".into());
                }
                let current = self.backend.snapshot();
                if let Some(entry) = self.history.peek_undo()
                    && policy_tables_differ(&entry.snapshot, &current)
                    && !self.actor_has_policy(actor, openros_auth::Policy::Policy)
                {
                    return Err(
                            "not enough permissions (requires policy to undo user or container changes)"
                                .into(),
                        );
                }
                let Some((desc, prev)) = self.history.undo(current) else {
                    return Err("nothing to undo".into());
                };
                self.backend.restore(prev)?;
                self.resync_all_services();
                self.bump_revision();
                self.persist_if_enabled()?;
                let safe_desc = redact_command_secrets("", &desc);
                return Ok(CommandOutput::message(format!("Undone: {safe_desc}\n")));
            }
            "/redo" | "redo" if tokens.len() == 1 => {
                if !self.actor_has_policy(actor, openros_auth::Policy::Write) {
                    return Err("not enough permissions".into());
                }
                let current = self.backend.snapshot();
                if let Some(entry) = self.history.peek_redo()
                    && policy_tables_differ(&entry.snapshot, &current)
                    && !self.actor_has_policy(actor, openros_auth::Policy::Policy)
                {
                    return Err(
                            "not enough permissions (requires policy to redo user or container changes)"
                                .into(),
                        );
                }
                let Some((desc, next)) = self.history.redo(current) else {
                    return Err("nothing to redo".into());
                };
                self.backend.restore(next)?;
                self.resync_all_services();
                self.bump_revision();
                self.persist_if_enabled()?;
                let safe_desc = redact_command_secrets("", &desc);
                return Ok(CommandOutput::message(format!("Redone: {safe_desc}\n")));
            }
            "?" | "help" => {
                return Ok(CommandOutput::message(self.render_help()));
            }
            _ => {}
        }

        if tokens.len() >= 2 && matches!(tokens[0].as_str(), "/tool" | "tool") {
            if tokens[1] == "ping" {
                return self.exec_ping(&tokens[2..], actor);
            }
            if tokens[1] == "traceroute" {
                return self.exec_traceroute(&tokens[2..], actor);
            }
            if tokens[1] == "torch" {
                return self.exec_torch(&tokens[2..], actor);
            }
        }

        let (resolved_menu, verb, args) = self.resolve_command_or_schema(&tokens)?;
        let menu_path = resolved_menu.path().to_string();
        match verb {
            None => {
                if menu_path == "system/reboot"
                    || menu_path == "system/restart"
                    || menu_path == "system/shutdown"
                    || menu_path == "system/reset-configuration"
                    || menu_path == "system/install"
                    || menu_path == "system/sup-output"
                    || menu_path == "tool/fetch"
                    || menu_path == "tool/wol"
                    || menu_path == "tool/ip-scan"
                    || menu_path == "tool/profile"
                    || menu_path == "tool/bandwidth-test"
                {
                    if menu_path == "system/reset-configuration"
                        && (!self.actor_has_policy(actor, openros_auth::Policy::Write)
                            || !self.actor_has_policy(actor, openros_auth::Policy::Policy))
                    {
                        return Err("not enough permissions (requires policy)".into());
                    }
                    if matches!(
                        menu_path.as_str(),
                        "system/reboot"
                            | "system/restart"
                            | "system/shutdown"
                            | "system/reset-configuration"
                            | "system/install"
                    ) && (!self.actor_has_policy(actor, openros_auth::Policy::Write)
                        || !self.actor_has_policy(actor, openros_auth::Policy::Reboot))
                    {
                        return Err("not enough permissions".into());
                    }
                    if matches!(
                        menu_path.as_str(),
                        "system/sup-output" | "tool/fetch" | "tool/wol"
                    ) && !self.actor_has_policy(actor, openros_auth::Policy::Write)
                    {
                        return Err("not enough permissions".into());
                    }
                    if let ResolvedMenu::Core(menu) = resolved_menu {
                        return self.dispatch(menu, "run", &args, actor);
                    }
                }
                if menu_path == "tool/ping" {
                    return self.exec_ping(&args, actor);
                }
                if menu_path == "tool/traceroute" {
                    return self.exec_traceroute(&args, actor);
                }
                if menu_path == "tool/torch" {
                    return self.exec_torch(&args, actor);
                }
                self.context = menu_path.split('/').map(String::from).collect();
                Ok(CommandOutput::empty())
            }
            Some(v) => {
                // [R-01] & [V-03] Enforce RBAC policies inside the command engine so
                // CLI, SSH, REST, ROSAPI, and WinBox Terminal cannot bypass read/write/policy boundaries.
                let m2_power_action = if menu_path == "system/i2c" && v == "m2-power" {
                    let (_, kv_m2) = parse_args(&args);
                    let action = kv_m2
                        .get("action")
                        .map(|s| s.trim().to_ascii_lowercase())
                        .unwrap_or_else(|| "status".into());
                    let persist = matches!(
                        kv_m2
                            .get("persist")
                            .map(|s| s.trim().to_ascii_lowercase())
                            .as_deref(),
                        Some("yes" | "true" | "1")
                    );
                    Some((action, persist))
                } else {
                    None
                };
                let is_read_only_verb = matches!(
                    v.as_str(),
                    "print"
                        | "get"
                        | "getall"
                        | "find"
                        | "detail"
                        | "count-only"
                        | "monitor"
                        | "export"
                        | "ping"
                        | "traceroute"
                        | "torch"
                        | "help"
                        | "?"
                        | "list"
                        | "info"
                        | "status"
                        | "scan"
                        | "check"
                        | "dump"
                ) || matches!(
                    m2_power_action.as_ref(),
                    Some((act, false)) if matches!(act.as_str(), "discover" | "status")
                );
                let is_user_mgmt_menu = menu_path == "user"
                    || menu_path == "user/group"
                    || menu_path.starts_with("user/");
                if is_read_only_verb {
                    if !self.actor_has_policy(actor, openros_auth::Policy::Read) {
                        return Err("not enough permissions".into());
                    }
                } else {
                    if self.in_event_script && is_user_mgmt_menu {
                        return Err("user management is not allowed in on-event scripts".into());
                    }
                    if !self.actor_has_policy(actor, openros_auth::Policy::Write) {
                        return Err("not enough permissions".into());
                    }
                    if (is_user_mgmt_menu
                        || menu_path == "container"
                        || menu_path.starts_with("container/")
                        || menu_path == "system/reset-configuration"
                        || (menu_path == "system/backup" && v == "load")
                        // Installing, updating, downgrading or removing software. Looking
                        // and checking for a new version stay open.
                        || (menu_path.starts_with("system/package") && v != "check-for-updates")
                        || menu_path == "system/i2c")
                        && !self.actor_has_policy(actor, openros_auth::Policy::Policy)
                    {
                        return Err("not enough permissions (requires policy)".into());
                    }
                    if menu_path == "system/backup"
                        && matches!(v.as_str(), "save" | "load" | "verify")
                        && !self.actor_has_policy(actor, openros_auth::Policy::Sensitive)
                    {
                        return Err("not enough permissions (requires sensitive)".into());
                    }
                }

                // OR-09 & OR-10: Centrally reject control characters / unsafe names on mutating commands.
                if !is_read_only_verb {
                    let (_, kv_check) = parse_args(&args);
                    self.validate_fields(&menu_path, &kv_check)?;
                }
                if matches!(v.as_str(), "add" | "set") {
                    check_firewall_names(&menu_path, &parse_args(&args).1)?;
                }

                // [J-02] Include `sign` so signed certificate metadata persists across restarts
                let is_mutation = (matches!(
                    v.as_str(),
                    "add"
                        | "remove"
                        | "set"
                        | "enable"
                        | "disable"
                        | "comment"
                        | "move"
                        | "sign"
                        | "uninstall"
                        | "unschedule"
                ) || matches!(
                    m2_power_action.as_ref(),
                    Some((act, persist)) if act == "save" || *persist
                )) && menu_path != "safe-mode";
                let is_firewall_related = menu_path.starts_with("ip/firewall/")
                    || menu_path.starts_with("ipv6/firewall/")
                    || menu_path.starts_with("ip/hotspot")
                    || menu_path.starts_with("interface/list")
                    || matches!(
                        menu_path.as_str(),
                        "interface/bridge/filter" | "interface/bridge/nat" | "queue/simple"
                    );
                let is_routing_related =
                    menu_path.starts_with("routing/") || menu_path.starts_with("mpls/");
                let is_ipsec_related = menu_path.starts_with("ip/ipsec/");
                // [T-05] Trigger accel-ppp reload on any /radius mutation
                let is_pppoe_related = menu_path.starts_with("ppp/")
                    || menu_path == "ip/pool"
                    || menu_path == "radius"
                    || menu_path.starts_with("interface/pppoe-")
                    || menu_path.starts_with("interface/pptp-")
                    || menu_path.starts_with("interface/l2tp-")
                    || menu_path.starts_with("interface/sstp-")
                    || menu_path.starts_with("interface/ovpn-");
                let is_qos_related = menu_path.starts_with("queue/");
                let is_userman_related = menu_path.starts_with("user-manager");

                // [L-06] & [K-04] Reject unimplemented VPN client / MACsec interface creation
                // loudly instead of accepting silent no-op entries.
                // [G-22] Refuse per-interface Traffic Flow filters (conntrack lacks per-flow ifindex)
                if matches!(v.as_str(), "add" | "set") && menu_path == "ip/traffic-flow" {
                    let (_, kv_tf) = parse_args(&args);
                    if let Some(ifaces) = kv_tf.get("interfaces") {
                        let norm = ifaces.trim().to_ascii_lowercase();
                        if !norm.is_empty() && norm != "all" {
                            return Err(
                                "refused: per-interface Traffic Flow filtering is not supported (nf_conntrack lacks ifindex); use interfaces=all".into(),
                            );
                        }
                    }
                }

                // Reject invalid hotspot users instead of silently storing them:
                // duplicate/empty names and unknown properties must trap like
                // RouterOS, otherwise voucher provisioning (ROSAPI/REST/CLI all
                // funnel through here) reports success for dirty data.
                if matches!(v.as_str(), "add" | "set") && menu_path == hotspot::HS_USERS {
                    const HS_USER_PROPS: &[&str] = &[
                        "name",
                        "password",
                        "profile",
                        "server",
                        "address",
                        "mac-address",
                        "email",
                        "routes",
                        "limit-uptime",
                        "limit-bytes-in",
                        "limit-bytes-out",
                        "limit-bytes-total",
                        "uptime",
                        "bytes-in",
                        "bytes-out",
                        "comment",
                        "disabled",
                        "numbers",
                        ".id",
                        "place-before",
                    ];
                    let (pos_hs, kv_hs) = parse_args(&args);
                    for k in kv_hs.keys() {
                        if !HS_USER_PROPS.contains(&k.as_str()) {
                            return Err(format!("unknown property '{k}' on '/{menu_path}'"));
                        }
                    }
                    let existing = self.backend.list_generic(hotspot::HS_USERS);
                    if v == "add" {
                        let name = kv_hs
                            .get("name")
                            .map(|n| n.trim())
                            .filter(|n| !n.is_empty())
                            .ok_or("missing parameter 'name'")?;
                        if existing
                            .iter()
                            .any(|u| u.get("name").map(String::as_str) == Some(name))
                        {
                            return Err(format!("hotspot user '{name}' already exists"));
                        }
                    } else if let Some(raw_name) = kv_hs.get("name") {
                        let name = raw_name.trim();
                        if name.is_empty() {
                            return Err("missing parameter 'name'".into());
                        }
                        if let Ok(targets) = self.resolve_targets(&pos_hs, &kv_hs, &existing, false)
                        {
                            if targets.len() > 1 {
                                return Err(format!("hotspot user '{name}' already exists"));
                            }
                            if existing.iter().any(|u| {
                                u.get("name").map(String::as_str) == Some(name)
                                    && !targets.iter().any(|t| {
                                        Some(t.as_str()) == u.get(".id").map(String::as_str)
                                    })
                            }) {
                                return Err(format!("hotspot user '{name}' already exists"));
                            }
                        }
                    }
                }
                // [I-06] Refuse veth container netns IP/gateway settings (containers use host network)
                if matches!(v.as_str(), "add" | "set") && menu_path == "interface/veth" {
                    let (_, kv_veth) = parse_args(&args);
                    if kv_veth.get("address").is_some_and(|s| !s.trim().is_empty())
                        || kv_veth.get("gateway").is_some_and(|s| !s.trim().is_empty())
                    {
                        return Err(
                            "refused: per-container veth network namespace (address/gateway) is not yet implemented; containers share host networking".into(),
                        );
                    }
                }

                // [N-07] Refuse unsupported IKEv1 exchange-mode and custom IKE port on IPsec peers
                if matches!(v.as_str(), "add" | "set") && menu_path == "ip/ipsec/peer" {
                    let (_, kv_peer) = parse_args(&args);
                    if let Some(em) = kv_peer.get("exchange-mode") {
                        let norm = em.trim().to_ascii_lowercase();
                        if !norm.is_empty() && norm != "ike2" {
                            return Err(format!(
                                "refused: IPsec exchange-mode '{em}' is not supported; only IKEv2 (exchange-mode=ike2) is supported"
                            ));
                        }
                    }
                    if let Some(port) = kv_peer.get("port")
                        && !port.trim().is_empty()
                        && port.trim() != "500"
                    {
                        return Err(format!(
                            "refused: custom IPsec peer port '{port}' is not supported; strongSwan uses UDP 500/4500"
                        ));
                    }
                }

                // [S-03] Require a BGP instance or explicit local.as before adding a BGP connection
                if v == "add" && menu_path == "routing/bgp/connection" {
                    let (_, kv_bgp) = parse_args(&args);
                    let has_inline_as = kv_bgp
                        .get("local.as")
                        .or_else(|| kv_bgp.get("as"))
                        .and_then(|s| s.parse::<u32>().ok())
                        .is_some_and(|n| n > 0);
                    let has_instance_as = self
                        .backend
                        .list_generic("routing/bgp/instance")
                        .iter()
                        .chain(self.backend.list_generic("routing/bgp/template").iter())
                        .any(|r| {
                            r.get("as")
                                .and_then(|s| s.parse::<u32>().ok())
                                .is_some_and(|n| n > 0)
                        });
                    if !has_inline_as && !has_instance_as {
                        return Err(
                            "refused: configure /routing bgp instance (or template) with a non-zero 'as=' or pass 'local.as=' before adding a BGP connection".into(),
                        );
                    }
                }
                if v == "add"
                    && matches!(
                        menu_path.as_str(),
                        "interface/l2tp-client" | "interface/pptp-client" | "interface/macsec"
                    )
                {
                    return Err(format!(
                        "refused: '/{menu_path}' is not yet supported by this backend"
                    ));
                }

                // [N-04] Reject short IPsec PSK secrets immediately at add/set instead of
                // silently substituting a hardcoded fallback key.
                if matches!(v.as_str(), "add" | "set")
                    && matches!(menu_path.as_str(), "ip/ipsec/identity" | "ip/ipsec/peer")
                {
                    let (_, kv_sec) = parse_args(&args);
                    if let Some(sec) = kv_sec.get("secret")
                        && !sec.is_empty()
                        && sec.len() < 12
                    {
                        return Err(
                            "IPsec pre-shared key ('secret') must be at least 12 characters".into(),
                        );
                    }
                }

                // Enforce RouterOS 7.24.8 explicit refusal registry (zero silent ignores)
                if matches!(v.as_str(), "add" | "set") {
                    let (_, kv_chk) = parse_args(&args);
                    // [E-02] Refuse EoIP until IP proto 47 + TAP data plane is wired
                    if menu_path == "interface/eoip"
                        && (v == "add" || kv_chk.get("disabled").map(String::as_str) == Some("no"))
                    {
                        return Err(
                            "refused: EoIP L2 tunnel data plane (IP proto 47 + TAP) is not yet implemented; use GRE, IPIP, or VXLAN instead".into(),
                        );
                    }
                    // [E-03] Refuse VRRP until live IP proto 112 election/advertisement loop is wired
                    if menu_path == "interface/vrrp"
                        && (v == "add" || kv_chk.get("disabled").map(String::as_str) == Some("no"))
                    {
                        return Err(
                            "refused: VRRP advertisement/election daemon (IP proto 112) is not yet active; refusing static VIP macvlan without failover".into(),
                        );
                    }
                    // [F-12] Refuse enabling SSTP server until TUN/PPP data plane is wired
                    if menu_path == "interface/sstp-server/server"
                        && matches!(
                            kv_chk.get("enabled").map(String::as_str),
                            Some("yes" | "true")
                        )
                    {
                        return Err(
                            "refused: SSTP server TUN/PPP data plane is not yet wired; use WireGuard, IPsec, OpenVPN, L2TP/IPsec, or PPPoE instead".into(),
                        );
                    }
                    // [J-05] Refuse DHCPv6 client until a live prefix-delegation daemon is wired
                    if menu_path == "ipv6/dhcp-client" && v == "add" {
                        return Err(
                            "refused: DHCPv6 client (prefix delegation) daemon is not yet implemented".into(),
                        );
                    }
                    // [D-09] Refuse unenforced PCQ per-client rate shaping parameters
                    if menu_path == "queue/type"
                        && kv_chk.get("kind").map(String::as_str) == Some("pcq")
                        && kv_chk
                            .get("pcq-rate")
                            .map(|s| s.trim())
                            .is_some_and(|s| !s.is_empty() && s != "0")
                    {
                        return Err(
                            "refused: PCQ per-client rate shaping is not yet implemented in Linux tc backend; use per-client simple queues or cake/fq_codel".into(),
                        );
                    }
                    // Queue burst (burst-limit/burst-threshold/burst-time) is
                    // implemented in the tc backend (two-level HTB token bucket);
                    // validate the merged row so `set burst-limit=...` on a
                    // queue without burst-time/burst-threshold traps like
                    // RouterOS instead of storing a half-configured burst.
                    if matches!(v.as_str(), "add" | "set")
                        && matches!(menu_path.as_str(), "queue/simple" | "queue/tree")
                    {
                        let (pos_burst, kv_burst) = parse_args(&args);
                        let existing = self.backend.list_generic(&menu_path);
                        let merged_rows: Vec<BTreeMap<String, String>> = if v == "add" {
                            vec![kv_burst.clone()]
                        } else {
                            match self.resolve_targets(&pos_burst, &kv_burst, &existing, false) {
                                Ok(targets) => existing
                                    .iter()
                                    // Targets may be .id values or name tokens.
                                    .filter(|r| {
                                        r.get(".id").is_some_and(|id| targets.contains(id))
                                            || r.get("name").is_some_and(|n| targets.contains(n))
                                    })
                                    .map(|r| {
                                        let mut m = r.clone();
                                        for (k, val) in &kv_burst {
                                            if k != "numbers" && k != ".id" {
                                                m.insert(k.clone(), val.clone());
                                            }
                                        }
                                        m
                                    })
                                    .collect(),
                                // Unresolvable target: let the verb handler
                                // produce its usual error.
                                Err(_) => Vec::new(),
                            }
                        };
                        for row in &merged_rows {
                            let get = |k: &str| row.get(k).map(String::as_str).unwrap_or("");
                            if menu_path == "queue/simple" {
                                openros_qos::simple_queue_burst(
                                    if get("max-limit").is_empty() {
                                        "0/0"
                                    } else {
                                        get("max-limit")
                                    },
                                    get("burst-limit"),
                                    get("burst-threshold"),
                                    get("burst-time"),
                                )?;
                            } else {
                                openros_qos::tree_queue_burst(
                                    if get("max-limit").is_empty() {
                                        "0"
                                    } else {
                                        get("max-limit")
                                    },
                                    get("burst-limit"),
                                    get("burst-threshold"),
                                    get("burst-time"),
                                )?;
                                // Burst needs a leaf qdisc for its token
                                // bucket: refuse it on a parent queue and
                                // refuse children under a burst parent.
                                let name = get("name");
                                let has_burst =
                                    !matches!(get("burst-limit").trim(), "" | "0" | "0/0");
                                if has_burst
                                    && existing.iter().any(|r| {
                                        r.get("parent").map(String::as_str) == Some(name)
                                            && r.get("name").map(String::as_str) != Some(name)
                                    })
                                {
                                    return Err(format!(
                                        "tree queue '{name}': burst-limit on a queue with child queues is not supported; set burst on the leaf queues instead"
                                    ));
                                }
                                if let Some(parent) = existing.iter().find(|r| {
                                    r.get("name").map(String::as_str) == Some(get("parent"))
                                }) && !matches!(
                                    parent.get("burst-limit").map(|b| b.trim()).unwrap_or(""),
                                    "" | "0" | "0/0"
                                ) {
                                    return Err(format!(
                                        "tree queue '{}' has burst-limit set and cannot have child queues; set burst on the leaf queues instead",
                                        get("parent")
                                    ));
                                }
                            }
                        }
                    }
                    // [E-09] Refuse RSTP/MSTP bridge protocol-mode when explicitly requested
                    // (Linux kernel bridge only supports none or 802.1D stp without rstpd/mstpd)
                    if menu_path == "interface/bridge"
                        && let Some(pm) = kv_chk.get("protocol-mode")
                        && matches!(pm.to_ascii_lowercase().as_str(), "rstp" | "mstp")
                    {
                        return Err(format!(
                            "refused: bridge protocol-mode '{pm}' is not active (Linux kernel bridge only supports 'none' or 'stp')"
                        ));
                    }
                    // [F-25] Refuse host-based walled-garden until DNS/SNI interception is wired
                    if menu_path == "ip/hotspot/walled-garden"
                        && v == "add"
                        && kv_chk.get("dst-host").is_some_and(|h| !h.trim().is_empty())
                    {
                        return Err(
                            "refused: host-based hotspot walled-garden (dst-host) is not yet enforced; use /ip hotspot walled-garden ip with dst-address instead".into(),
                        );
                    }
                    // [F-34] Refuse unenforced User Manager quota/validity properties
                    if matches!(
                        menu_path.as_str(),
                        "user-manager/profile" | "user-manager/limitation"
                    ) {
                        for k in [
                            "validity",
                            "transfer-limit",
                            "download-limit",
                            "upload-limit",
                            "uptime-limit",
                        ] {
                            if let Some(val) = kv_chk.get(k) {
                                let t = val.trim();
                                if !t.is_empty() && !matches!(t, "0" | "0s" | "0B" | "unlimited") {
                                    return Err(format!(
                                        "refused: User Manager property '{k}' is not yet enforced by FreeRADIUS accounting; use session-limit and rate-limit-rx/tx instead"
                                    ));
                                }
                            }
                        }
                    }
                    let schema = openros_model::schema::RouterOsSchema::embedded_7248();
                    match &resolved_menu {
                        ResolvedMenu::Core(m) => {
                            let extra = extra_supported_props(m.path);
                            for k in kv_chk.keys() {
                                if k == "numbers"
                                    || k == "comment"
                                    || k == "disabled"
                                    || m.columns.contains(&k.as_str())
                                    || extra.contains(&k.as_str())
                                {
                                    continue;
                                }
                                // [H-14] Reject unknown keys on core ip/address and ip/route menus (prevents silent typos)
                                if matches!(menu_path.as_str(), "ip/address" | "ip/route") {
                                    return Err(format!(
                                        "unknown property '{k}' on '/{menu_path}'"
                                    ));
                                }
                                if schema.is_refused(&menu_path, k) {
                                    return Err(format!(
                                        "refused: property '{k}' on '/{menu_path}' is recognized in RouterOS 7.24.8 but not supported by this backend"
                                    ));
                                }
                            }
                        }
                        ResolvedMenu::Schema(path) => {
                            let hw_only = path.starts_with("caps-man")
                                || path.starts_with("interface/wifi")
                                || path.starts_with("interface/wireless")
                                || path.starts_with("interface/lte")
                                || path.starts_with("system/routerboard");
                            if hw_only {
                                let prop = kv_chk
                                    .keys()
                                    .next()
                                    .map(String::as_str)
                                    .unwrap_or("configuration");
                                return Err(format!(
                                    "refused: property '{prop}' on '/{path}' is recognized in RouterOS 7.24.8 but not supported by this backend"
                                ));
                            }
                        }
                    }
                }

                // OR-40: Block mutations from other users while Safe Mode is held.
                if is_mutation
                    && menu_path != "safe-mode"
                    && let Some(ref sm) = self.safe_mode
                    && sm.owner != actor
                {
                    return Err(format!(
                        "Safe Mode is held by '{}'; configuration changes from '{}' are blocked until Safe Mode is released",
                        sm.owner, actor
                    ));
                }

                let before = if is_mutation {
                    Some(self.backend.snapshot())
                } else {
                    None
                };

                // OR-58: Roll back any partial in-memory backend mutation if dispatch returns Err.
                let dispatch_res = match resolved_menu {
                    ResolvedMenu::Core(menu) => {
                        match self.expand_find_expressions(menu, &args, actor) {
                            Ok(expanded_args) => self.dispatch(menu, &v, &expanded_args, actor),
                            Err(e) => Err(e),
                        }
                    }
                    ResolvedMenu::Schema(ref path) => {
                        self.dispatch_schema_menu(path, &v, &args, actor)
                    }
                };
                let out = match dispatch_res {
                    Ok(o) => o,
                    Err(e) => {
                        if let Some(snap) = before {
                            let _ = self.backend.restore(snap);
                        }
                        return Err(e);
                    }
                };

                // Mask before `where` runs, so a filter can neither show nor match a secret.
                if v == "print"
                    && let Some(w_idx) = args.iter().position(|t| t == "where")
                {
                    self.refuse_secret_filters(actor, &menu_path, &args[w_idx + 1..])?;
                }
                let mut out = out;
                self.mask_secret_rows(actor, &mut out.rows);

                // [H-16] Apply `print where <k=v | k!=v | k~pat>` filter uniformly on CLI print output
                let out = if v == "print"
                    && let Some(w_idx) = args.iter().position(|t| t == "where")
                {
                    let conds: Vec<&String> =
                        args[w_idx + 1..].iter().filter(|t| !t.is_empty()).collect();
                    let filtered_rows: Vec<BTreeMap<String, String>> = out
                        .rows
                        .into_iter()
                        .filter(|r| {
                            conds.iter().all(|expr| {
                                if let Some((k, val)) = expr.split_once("!=") {
                                    r.get(k).map(String::as_str).unwrap_or("")
                                        != val.trim_matches('"')
                                } else if let Some((k, val)) = expr.split_once('~') {
                                    r.get(k)
                                        .map(String::as_str)
                                        .unwrap_or("")
                                        .contains(val.trim_matches('"'))
                                } else if let Some((k, val)) = expr.split_once('=') {
                                    r.get(k).map(String::as_str).unwrap_or("")
                                        == val.trim_matches('"')
                                } else {
                                    true
                                }
                            })
                        })
                        .collect();
                    let mut text = String::new();
                    for (i, r) in filtered_rows.iter().enumerate() {
                        let pairs: Vec<String> = r
                            .iter()
                            .filter(|(k, _)| k.as_str() != ".id")
                            .map(|(k, val)| format!("{k}={val}"))
                            .collect();
                        text.push_str(&format!(" {i}  {}\n", pairs.join(" ")));
                    }
                    CommandOutput {
                        text,
                        rows: filtered_rows,
                    }
                } else {
                    out
                };

                let mut firewall_warning = None;
                if is_mutation {
                    let is_live_backend = self.backend.backend_name() != "mock";
                    // The default WAN drop also covers what is stacked on the WAN port. A
                    // rejected ruleset is logged and does not undo the interface change.
                    if is_live_backend
                        && matches!(
                            menu_path.as_str(),
                            "interface/vlan" | "interface/pppoe-client"
                        )
                    {
                        let snap_now = self.backend.snapshot();
                        if openros_firewall::has_default_wan_drop(&snap_now)
                            && let Err(e) = openros_firewall::apply_nftables_resilient(&snap_now)
                        {
                            self.record_log(
                                "firewall,error",
                                format!("firewall reload after interface change failed: {e}"),
                            );
                        }
                    }
                    if is_firewall_related {
                        // [D-19 / P0] Validate & auto-apply CGNAT PBA on every profile mutation
                        if menu_path == openros_firewall::cgnat::CGNAT_PBA_TABLE {
                            let snap_now = self.backend.snapshot();
                            let profs: Vec<openros_firewall::cgnat::CgnatPbaProfile> = snap_now
                                .generic_tables
                                .get(openros_firewall::cgnat::CGNAT_PBA_TABLE)
                                .map(|rows| {
                                    rows.iter()
                                        .map(openros_firewall::cgnat::CgnatPbaProfile::from_row)
                                        .collect()
                                })
                                .unwrap_or_default();
                            let pools: BTreeMap<String, String> = snap_now
                                .pools
                                .iter()
                                .map(|p| (p.name.clone(), p.ranges.clone()))
                                .collect();
                            let local_ips: Vec<std::net::Ipv4Addr> = snap_now
                                .addresses
                                .iter()
                                .filter(|a| !a.disabled)
                                .filter_map(|a| {
                                    a.address
                                        .split('/')
                                        .next()
                                        .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                                })
                                .collect();
                            let cgnat_res =
                                openros_firewall::cgnat::validate_no_overlap_with_exclusions(
                                    &profs, &pools, &local_ips,
                                )
                                .and_then(|()| {
                                    openros_firewall::cgnat::apply_cgnat_pba_with_exclusions(
                                        &profs,
                                        &pools,
                                        &local_ips,
                                        is_live_backend,
                                    )
                                });
                            if let Err(cgnat_err) = cgnat_res {
                                let keep = matches!(v.as_str(), "remove" | "disable");
                                if !keep {
                                    if let Some(snap) = before {
                                        let _ = self.backend.restore(snap);
                                    }
                                    self.record_log(
                                        "system,error",
                                        format!(
                                            "CGNAT PBA apply rejected ({v} by {actor}): {cgnat_err}"
                                        ),
                                    );
                                    return Err(cgnat_err);
                                }
                            } else {
                                let active_cnt = profs.iter().filter(|p| !p.disabled).count();
                                let draining_cnt: usize = profs
                                    .iter()
                                    .filter(|p| {
                                        !p.disabled && !p.drain_public_ips.trim().is_empty()
                                    })
                                    .count();
                                self.record_log(
                                    "system,info",
                                    format!(
                                        "CGNAT PBA {} ({active_cnt} active profile(s), draining_profiles={draining_cnt}, action={v}, actor={actor})",
                                        if is_live_backend {
                                            "applied to nftables"
                                        } else {
                                            "validated (preview)"
                                        }
                                    ),
                                );
                            }
                        }
                        let fw_res = if is_live_backend {
                            openros_firewall::apply_nftables(&self.backend.snapshot())
                        } else {
                            openros_firewall::render_nftables(&self.backend.snapshot())
                        };
                        if let Err(fw_err) = fw_res {
                            // If the old ruleset was rejected as well, rolling back a removal
                            // would keep two bad entries from ever being taken out.
                            let keep = matches!(v.as_str(), "remove" | "disable")
                                && before.as_ref().is_some_and(|old| {
                                    if is_live_backend {
                                        openros_firewall::apply_nftables(old).is_err()
                                    } else {
                                        openros_firewall::render_nftables(old).is_err()
                                    }
                                });
                            if !keep {
                                if let Some(snap) = before {
                                    let _ = self.backend.restore(snap);
                                }
                                return Err(fw_err);
                            }
                            // Load the change without the bad entries, so that what was removed
                            // also leaves the kernel.
                            let now = self.backend.snapshot();
                            let applied = if is_live_backend {
                                openros_firewall::apply_nftables_skipping_invalid(&now)
                            } else {
                                openros_firewall::render_nftables_resilient(&now)
                            };
                            let warning = match applied {
                                Ok((_, skipped)) => {
                                    // Says which chains are now closed or lack a rule.
                                    for w in skipped {
                                        self.record_log("firewall,warning", w);
                                    }
                                    format!(
                                        "change applied, but invalid firewall entries are still skipped: {fw_err}"
                                    )
                                }
                                Err(err) => format!(
                                    "change saved but the firewall is NOT applied yet: {err}"
                                ),
                            };
                            self.record_log("system,warning", warning.clone());
                            firewall_warning = Some(format!("warning: {warning}"));
                        }
                    }
                    if is_routing_related {
                        let rt_res = if is_live_backend {
                            openros_routing::apply_frr_from_tables(
                                &self.backend.snapshot().generic_tables,
                            )
                            .map(|_| ())
                        } else {
                            Self::validate_routing_tables(&self.backend.snapshot())
                        };
                        if let Err(rt_err) = rt_res {
                            if let Some(snap) = before {
                                let _ = self.backend.restore(snap);
                            }
                            return Err(rt_err);
                        }
                    }
                    if is_live_backend
                        && matches!(menu_path.as_str(), "routing/table" | "routing/rule")
                    {
                        let _ = apply_policy_routing_from_tables(
                            &self.backend.snapshot().generic_tables,
                        );
                    }
                    // Refuse a change that would leave an entry out of the generated files.
                    // Entries that were already unusable do not block other changes.
                    if is_live_backend && (is_ipsec_related || is_pppoe_related) {
                        let old = before.as_ref().map(vpn_render_problems).unwrap_or_default();
                        let new: Vec<String> = vpn_render_problems(&self.backend.snapshot())
                            .into_iter()
                            .filter(|p| !old.contains(p))
                            .collect();
                        if !new.is_empty() {
                            if let Some(snap) = before {
                                let _ = self.backend.restore(snap);
                            }
                            return Err(new.join("; "));
                        }
                    }
                    if is_ipsec_related
                        && let Err(ipsec_err) = if is_live_backend {
                            apply_swanctl_from_snapshot(&self.backend.snapshot())
                        } else {
                            validate_ipsec_tables(&self.backend.snapshot())
                        }
                    {
                        if let Some(snap) = before {
                            let _ = self.backend.restore(snap);
                        }
                        return Err(ipsec_err);
                    }
                    if is_live_backend
                        && is_pppoe_related
                        && let Err(ppp_err) =
                            apply_vpn_and_ppp_from_snapshot(&self.backend.snapshot())
                    {
                        if let Some(snap) = before {
                            let _ = self.backend.restore(snap);
                        }
                        return Err(ppp_err);
                    }
                    // OR-45: Validate QoS config before persisting and roll back on any invalid rate/queue.
                    if is_qos_related {
                        let snap_now = self.backend.snapshot();
                        let qos_res = if is_live_backend {
                            apply_qos_from_snapshot(&snap_now)
                        } else {
                            validate_qos_from_snapshot(&snap_now)
                        };
                        if let Err(qos_err) = qos_res {
                            if let Some(snap) = before {
                                let _ = self.backend.restore(snap);
                            }
                            return Err(qos_err);
                        }
                    }
                    // [F-18] Sync FreeRADIUS users/clients whenever any /user-manager/* table changes
                    if is_live_backend && is_userman_related {
                        let _ = user_manager::sync_freeradius_from_tables(
                            &self.backend.snapshot().generic_tables,
                        );
                    }
                    // [J-04] Sync radvd.conf and reload radvd whenever /ipv6/nd* changes via CLI/REST/WinBox/WebFig
                    if is_live_backend
                        && matches!(
                            menu_path.as_str(),
                            "ipv6/nd" | "ipv6/nd/prefix" | "ipv6/nd/settings"
                        )
                    {
                        sync_radvd_from_snapshot(&self.backend.snapshot());
                    }
                    if let Some(snap) = before {
                        self.history
                            .record_before(redact_command_secrets(&menu_path, line.trim()), snap);
                    }
                    self.record_log(
                        "system,info,account",
                        format!(
                            "{actor} executed: {}",
                            redact_command_secrets(&menu_path, line.trim())
                        ),
                    );
                    self.bump_revision();
                    self.persist_if_enabled()?;
                }
                let mut out = out;
                if let Some(warning) = firewall_warning {
                    out.text.push_str(&format!("{warning}\n"));
                }
                Ok(out)
            }
        }
    }

    fn resolve_command_or_schema(
        &self,
        tokens: &[String],
    ) -> Result<(ResolvedMenu, Option<String>, Vec<String>), String> {
        let mut path_parts: Vec<String> = Vec::new();
        let mut idx = 0usize;

        let absolute = tokens[0].starts_with('/');
        if !absolute {
            path_parts.extend(self.context.iter().cloned());
        }

        let mut stream: Vec<String> = Vec::new();
        for (i, tok) in tokens.iter().enumerate() {
            if i == 0 && tok.starts_with('/') {
                for seg in tok
                    .trim_start_matches('/')
                    .split('/')
                    .filter(|s| !s.is_empty())
                {
                    stream.push(seg.to_string());
                }
            } else {
                stream.push(tok.clone());
            }
        }

        let schema = openros_model::schema::RouterOsSchema::embedded_7248();

        while idx < stream.len() {
            let tok = &stream[idx];
            if tok.contains('=') {
                break;
            }
            let current_path = path_parts.join("/");
            let mut children_set: std::collections::BTreeSet<String> =
                schema.child_segments(&path_parts).into_iter().collect();
            for m in MENUS {
                let segs: Vec<&str> = m.path.split('/').collect();
                if segs.len() > path_parts.len()
                    && segs[..path_parts.len()]
                        .iter()
                        .zip(path_parts.iter())
                        .all(|(a, b)| a == b)
                {
                    children_set.insert(segs[path_parts.len()].to_string());
                }
            }
            let children_owned: Vec<String> = children_set.into_iter().collect();
            let children: Vec<&str> = children_owned.iter().map(String::as_str).collect();

            if let Some(menu) = openros_model::find_menu(&current_path)
                && resolve_prefix(tok, menu.verbs).is_ok()
                && !children.iter().any(|c| c == tok)
            {
                break;
            }
            if schema.menus.contains(&current_path) {
                let s_verbs = schema.verbs_for(&current_path);
                if resolve_prefix(tok, &s_verbs).is_ok() && !children.iter().any(|c| c == tok) {
                    break;
                }
            }

            if let Ok(seg) = resolve_prefix(tok, &children) {
                path_parts.push(seg.to_string());
                idx += 1;
            } else {
                break;
            }
        }

        let resolved_path = path_parts.join("/");
        if let Some(menu) = openros_model::find_menu(&resolved_path) {
            if idx >= stream.len() {
                return Ok((ResolvedMenu::Core(menu), None, Vec::new()));
            }
            if stream[idx].contains('=') && menu.verbs.contains(&"run") {
                return Ok((
                    ResolvedMenu::Core(menu),
                    Some("run".to_string()),
                    stream[idx..].to_vec(),
                ));
            }
            let verb = resolve_prefix(&stream[idx], menu.verbs)?;
            let args = stream[idx + 1..].to_vec();
            return Ok((ResolvedMenu::Core(menu), Some(verb.to_string()), args));
        }

        if schema.menus.contains(&resolved_path) {
            if idx >= stream.len() {
                return Ok((ResolvedMenu::Schema(resolved_path), None, Vec::new()));
            }
            let s_verbs = schema.verbs_for(&resolved_path);
            let verb = resolve_prefix(&stream[idx], &s_verbs)?;
            let args = stream[idx + 1..].to_vec();
            return Ok((
                ResolvedMenu::Schema(resolved_path),
                Some(verb.to_string()),
                args,
            ));
        }

        Err(if resolved_path.is_empty() {
            format!(
                "bad command name '{}'",
                stream.first().cloned().unwrap_or_default()
            )
        } else {
            format!("incomplete or unknown menu '/{resolved_path}'")
        })
    }

    /// Attach live RouterOS queue counters (`bytes`, `packets`, `dropped`, `rate`,
    /// `packet-rate`, `queued-bytes`, `queued-packets`, plus `total-*` for simple queues)
    /// to print rows so CLI `print stats`, the ROS API and REST all expose the same fields
    /// WinBox already shows. Counters come from `openros_qos::read_tc_class_stats` (tc HTB
    /// classes + nft simple-queue counters); on the mock backend or before tc is applied
    /// they are present as zeroes rather than missing, matching RouterOS. Only the print
    /// copy is annotated -- stored config and `/export` never carry counters.
    fn inject_queue_stats(&self, path: &str, rows: &mut [BTreeMap<String, String>]) {
        let stats = if self.backend.backend_name() == "mock" || rows.is_empty() {
            BTreeMap::new()
        } else {
            let names: Vec<String> = self
                .backend
                .list_interfaces()
                .iter()
                .map(|i| i.name.clone())
                .collect();
            openros_qos::read_tc_class_stats(&names)
        };
        for (idx, row) in rows.iter_mut().enumerate() {
            if path == "queue/simple" {
                let (cid_down, cid_up) = openros_qos::simple_queue_class_ids(idx);
                let up = stats.get(&cid_up).cloned().unwrap_or_default();
                let down = stats.get(&cid_down).cloned().unwrap_or_default();
                // RouterOS composite counters are upload/download; `total-*` only counts
                // traffic matched by a total limit, which this backend does not implement,
                // so it stays 0 exactly as RouterOS reports without total-max-limit.
                let pair = |a: u64, b: u64| format!("{a}/{b}");
                row.insert("bytes".into(), pair(up.bytes, down.bytes));
                row.insert("total-bytes".into(), "0".into());
                row.insert("packets".into(), pair(up.packets, down.packets));
                row.insert("total-packets".into(), "0".into());
                row.insert("dropped".into(), pair(up.dropped, down.dropped));
                row.insert("total-dropped".into(), "0".into());
                row.insert("rate".into(), pair(up.rate_bps, down.rate_bps));
                row.insert("total-rate".into(), "0".into());
                row.insert("packet-rate".into(), pair(up.packet_rate, down.packet_rate));
                row.insert("total-packet-rate".into(), "0".into());
                row.insert(
                    "queued-bytes".into(),
                    pair(up.queued_bytes, down.queued_bytes),
                );
                row.insert("total-queued-bytes".into(), "0".into());
                row.insert(
                    "queued-packets".into(),
                    pair(up.queued_packets, down.queued_packets),
                );
                row.insert("total-queued-packets".into(), "0".into());
            } else {
                let cid = openros_qos::tree_queue_class_id(idx);
                let st = stats.get(&cid).cloned().unwrap_or_default();
                row.insert("bytes".into(), st.bytes.to_string());
                row.insert("packets".into(), st.packets.to_string());
                row.insert("dropped".into(), st.dropped.to_string());
                row.insert("rate".into(), st.rate_bps.to_string());
                row.insert("packet-rate".into(), st.packet_rate.to_string());
                row.insert("queued-bytes".into(), st.queued_bytes.to_string());
                row.insert("queued-packets".into(), st.queued_packets.to_string());
            }
        }
    }

    fn dispatch_schema_menu(
        &mut self,
        path: &str,
        verb: &str,
        args: &[String],
        actor: &str,
    ) -> Result<CommandOutput, String> {
        let (positional, mut kv) = parse_args(args);
        // [I-07] Unify CLI `/container` with WinBox/WebFig `container/list` table
        let path = if path == "container" {
            "container/list"
        } else {
            path
        };
        // [E-17] Serve live BGP sessions (BIRD 3) and OSPF neighbors (FRR) on CLI/REST schema menus
        if path == "routing/bgp/session" {
            return self.bgp_session_command(verb, &positional, &kv);
        }
        if path == "routing/ospf/neighbor" && verb == "print" {
            let live = self.backend.backend_name() != "mock";
            let rows = if live {
                openros_routing::live_frr_status().ospf_neighbors
            } else {
                Vec::new()
            };
            let mut lines =
                vec![" #  ROUTER-ID         ADDRESS          STATE         INTERFACE".to_string()];
            for (i, r) in rows.iter().enumerate() {
                lines.push(format!(
                    " {:<2} {:<17} {:<16} {:<13} {}",
                    i,
                    r.get("router-id").map(String::as_str).unwrap_or(""),
                    r.get("address").map(String::as_str).unwrap_or(""),
                    r.get("state").map(String::as_str).unwrap_or(""),
                    r.get("interface").map(String::as_str).unwrap_or(""),
                ));
            }
            return Ok(CommandOutput {
                text: format!("{}\n", lines.join("\n")),
                rows,
            });
        }
        if path == openros_firewall::conntrack::CONNTRACK_TABLE {
            let live = self.backend.backend_name() != "mock";
            match verb {
                "print" | "get" => {
                    let snap = self.backend.snapshot();
                    let st = openros_firewall::conntrack::read_live_conntrack(
                        &snap.generic_tables,
                        live,
                    );
                    let row = st.to_live_row();
                    let mut lines = Vec::new();
                    for (k, v) in &row {
                        lines.push(format!("{k:>26}: {v}"));
                    }
                    return Ok(CommandOutput {
                        text: format!("{}\n", lines.join("\n")),
                        rows: vec![row],
                    });
                }
                "set" => {
                    let existing = self.backend.list_generic(path);
                    let mut merged = existing.first().cloned().unwrap_or_default();
                    merged.remove(".id");
                    for (k, v) in kv {
                        merged.insert(k, v);
                    }
                    let parsed =
                        openros_firewall::conntrack::ConntrackSettings::from_row(Some(&merged));
                    let normalized = parsed.to_row();
                    self.set_generic_singleton(path, normalized)?;
                    if live {
                        openros_firewall::conntrack::apply_conntrack_settings(&parsed);
                    }
                    return Ok(CommandOutput::empty());
                }
                _ => {}
            }
        }
        match verb {
            "print" => {
                let has_sensitive = self.actor_has_policy(actor, openros_auth::Policy::Sensitive);
                let mut rows = self.backend.list_generic(path);
                let mut lines = vec![format!(
                    "Flags: X - DISABLED (/{path} [RouterOS 7.24.8 schema])"
                )];
                for (i, r) in rows.iter_mut().enumerate() {
                    let pending = awaits_host_name(path, r);
                    let flag = if r.get("disabled").map(String::as_str) == Some("yes") {
                        "X"
                    } else if pending {
                        r.insert("invalid".into(), openros_firewall::names::UNRESOLVED.into());
                        "I"
                    } else {
                        " "
                    };
                    if !has_sensitive {
                        r.retain(|k, _| {
                            !is_secret_column(path, k)
                                && k.as_str() != "winbox-verifier"
                                && k.as_str() != "ssh-hash"
                        });
                    }
                    let fields: Vec<String> = r
                        .iter()
                        .filter(|(k, _)| {
                            k.as_str() != ".id"
                                && k.as_str() != "disabled"
                                && k.as_str() != "winbox-verifier"
                                && k.as_str() != "ssh-hash"
                        })
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect();
                    lines.push(format!(" {:<2} {} {}", i, flag, fields.join(" ")));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            "add" => {
                if matches!(
                    path,
                    "system/scheduler" | "tool/traffic-monitor" | "tool/netwatch"
                ) {
                    kv.insert("owner".into(), actor.to_string());
                }
                let id = self.backend.add_generic(path, kv)?;
                Ok(ret_output(id))
            }
            "set" => {
                let rows = self.backend.list_generic(path);
                let targets = self.resolve_targets(&positional, &kv, &rows, false)?;
                let mut updates = kv.clone();
                updates.remove("numbers");
                if matches!(
                    path,
                    "system/scheduler" | "tool/traffic-monitor" | "tool/netwatch"
                ) {
                    updates.insert("owner".into(), actor.to_string());
                }
                for t in targets {
                    self.backend.set_generic(path, &t, updates.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            "remove" => {
                let rows = self.backend.list_generic(path);
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                for t in targets {
                    self.backend.remove_generic(path, &t)?;
                }
                Ok(CommandOutput::empty())
            }
            "enable" | "disable" => {
                let rows = self.backend.list_generic(path);
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                let mut upd = BTreeMap::new();
                upd.insert(
                    "disabled".into(),
                    if verb == "disable" { "yes" } else { "no" }.into(),
                );
                if verb == "enable"
                    && matches!(
                        path,
                        "system/scheduler" | "tool/traffic-monitor" | "tool/netwatch"
                    )
                {
                    upd.insert("owner".into(), actor.to_string());
                }
                for t in targets {
                    self.backend.set_generic(path, &t, upd.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            "export" => {
                let inc_sens = self.actor_has_policy(actor, openros_auth::Policy::Sensitive);
                Ok(CommandOutput::message(self.export_all_for(inc_sens)))
            }
            _ => Err(format!(
                "verb '{verb}' on '/{path}' is recognized in RouterOS 7.24.8 schema but not executable here"
            )),
        }
    }

    fn merged_lte_rows(
        &self,
    ) -> (
        Vec<BTreeMap<String, String>>,
        Vec<openros_sys::wwan::WwanModem>,
    ) {
        let modems = if self.backend.backend_name() == "mock" {
            Vec::new()
        } else {
            openros_sys::wwan::discover_modems()
        };
        let saved_rows = self.backend.list_generic("interface/lte");
        let mut matched_saved: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        let mut rows = Vec::new();

        for (idx, m) in modems.iter().enumerate() {
            let saved = saved_rows.iter().find(|r| {
                r.get("name").map(String::as_str) == Some(m.name.as_str())
                    || r.get("bus-id").map(String::as_str) == Some(m.bus_id.as_str())
            });
            if let Some(s) = saved
                && let Some(n) = s.get("name")
            {
                matched_saved.insert(n.clone());
            }
            let disabled = saved.and_then(|s| s.get("disabled")).map(String::as_str) == Some("yes");
            let running = m.netdev.is_some() && !disabled && !m.qdl_mode;
            let apn_profile = saved
                .and_then(|s| s.get("apn-profile"))
                .cloned()
                .unwrap_or_else(|| "default".into());
            let auto_fcc = saved
                .and_then(|s| s.get("auto-fcc-unlock"))
                .cloned()
                .unwrap_or_else(|| {
                    if m.fcc_unlock != openros_sys::wwan::FccUnlockMethod::None {
                        "yes".into()
                    } else {
                        "no".into()
                    }
                });
            let mut r = BTreeMap::new();
            r.insert(
                ".id".into(),
                saved
                    .and_then(|s| s.get(".id"))
                    .cloned()
                    .unwrap_or_else(|| format!("*L{:X}", idx + 1)),
            );
            r.insert(
                "name".into(),
                saved
                    .and_then(|s| s.get("name"))
                    .cloned()
                    .unwrap_or_else(|| m.name.clone()),
            );
            r.insert("bus-id".into(), m.bus_id.clone());
            r.insert("vendor".into(), m.vendor.clone());
            r.insert("model".into(), m.model.clone());
            r.insert("vid-pid".into(), m.vid_pid());
            r.insert("generation".into(), m.generation.clone());
            r.insert("transport".into(), m.transport.as_str().into());
            r.insert("driver".into(), m.driver.clone());
            r.insert(
                "netdev".into(),
                m.netdev.clone().unwrap_or_else(|| "-".into()),
            );
            r.insert(
                "control-port".into(),
                m.control_port.clone().unwrap_or_else(|| "-".into()),
            );
            r.insert("at-ports".into(), m.at_ports.join(","));
            r.insert("fcc-unlock".into(), m.fcc_unlock.as_str().into());
            r.insert(
                "qdl-mode".into(),
                if m.qdl_mode { "yes" } else { "no" }.into(),
            );
            r.insert("apn-profile".into(), apn_profile);
            r.insert("auto-fcc-unlock".into(), auto_fcc);
            r.insert(
                "disabled".into(),
                if disabled { "yes" } else { "no" }.into(),
            );
            r.insert("running".into(), if running { "yes" } else { "no" }.into());
            rows.push(r);
        }

        for s in saved_rows {
            let name = s.get("name").cloned().unwrap_or_default();
            if name.is_empty() || matched_saved.contains(&name) {
                continue;
            }
            let mut r = s;
            r.entry("model".into())
                .or_insert_with(|| "(not attached)".into());
            r.entry("apn-profile".into())
                .or_insert_with(|| "default".into());
            r.entry("auto-fcc-unlock".into())
                .or_insert_with(|| "yes".into());
            r.entry("disabled".into()).or_insert_with(|| "no".into());
            r.insert("running".into(), "no".into());
            rows.push(r);
        }

        (rows, modems)
    }

    fn list_lte_apn_rows(&self) -> Vec<BTreeMap<String, String>> {
        let saved = self.backend.list_generic("interface/lte/apn");
        let has_default = saved
            .iter()
            .any(|r| r.get("name").map(String::as_str) == Some("default"));
        let mut out = Vec::with_capacity(saved.len() + usize::from(!has_default));
        if !has_default {
            out.push(default_lte_apn_row());
        }
        out.extend(saved);
        out
    }

    fn resolve_lte_apn_config(&self, name: &str) -> openros_sys::wwan::LteApnConfig {
        let rows = self.list_lte_apn_rows();
        let row = rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some(name))
            .or_else(|| rows.first());
        match row {
            Some(r) => lte_apn_config_from_row(r),
            None => openros_sys::wwan::LteApnConfig::default(),
        }
    }

    /// Ping, traceroute and torch are read-only verbs on the resolved-menu
    /// path, which demands `Policy::Read` before dispatch. The shortcut
    /// spellings (`/ping`, `/tool ping`, `/tool torch`, ...) return before
    /// that check, so the tools enforce it themselves: an account that may
    /// only open a terminal (winbox/web/rest-api, no read) must not probe
    /// the network from the router or read live per-flow torch metadata.
    fn require_read_policy(&self, actor: &str) -> Result<(), String> {
        if self.actor_has_policy(actor, openros_auth::Policy::Read) {
            Ok(())
        } else {
            Err("not enough permissions".into())
        }
    }

    fn exec_torch(&self, args: &[String], actor: &str) -> Result<CommandOutput, String> {
        self.require_read_policy(actor)?;
        let (pos, kv) = parse_args(args);
        let iface = kv
            .get("interface")
            .cloned()
            .or_else(|| {
                pos.iter()
                    .find(|p| !matches!(p.as_str(), "print" | "start" | "monitor"))
                    .cloned()
            })
            .unwrap_or_else(|| "ether1".to_string());
        let duration_secs: u64 = kv
            .get("duration")
            .map(|s| s.trim_end_matches('s'))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(2)
            .clamp(1, 10);

        let mut filter = openros_daemons::torch::TorchFilter::show_all();
        if let Some(raw_src) = kv.get("src-address") {
            let (inv, body) = raw_src
                .strip_prefix('!')
                .map(|b| (true, b))
                .unwrap_or((false, raw_src.as_str()));
            if let Some((ip_s, pfx_s)) = body.split_once('/') {
                if let (Ok(ip), Ok(pfx)) = (ip_s.parse::<std::net::Ipv4Addr>(), pfx_s.parse::<u8>())
                {
                    let mask = if pfx == 0 {
                        0u32
                    } else if pfx >= 32 {
                        u32::MAX
                    } else {
                        !0u32 << (32 - pfx)
                    };
                    if mask != 0 || inv {
                        filter.src_ipv4 = Some((ip, mask, inv));
                    }
                } else if let (Ok(ip), Ok(pfx)) =
                    (ip_s.parse::<std::net::Ipv6Addr>(), pfx_s.parse::<u8>())
                    && (pfx != 0 || inv)
                {
                    filter.src_ipv6 = Some((ip, pfx.min(128), inv));
                }
            } else if let Ok(ip) = body.parse::<std::net::Ipv4Addr>() {
                filter.src_ipv4 = Some((ip, u32::MAX, inv));
            } else if let Ok(ip) = body.parse::<std::net::Ipv6Addr>() {
                filter.src_ipv6 = Some((ip, 128, inv));
            }
        }
        if let Some(raw_dst) = kv.get("dst-address") {
            let (inv, body) = raw_dst
                .strip_prefix('!')
                .map(|b| (true, b))
                .unwrap_or((false, raw_dst.as_str()));
            if let Some((ip_s, pfx_s)) = body.split_once('/') {
                if let (Ok(ip), Ok(pfx)) = (ip_s.parse::<std::net::Ipv4Addr>(), pfx_s.parse::<u8>())
                {
                    let mask = if pfx == 0 {
                        0u32
                    } else if pfx >= 32 {
                        u32::MAX
                    } else {
                        !0u32 << (32 - pfx)
                    };
                    if mask != 0 || inv {
                        filter.dst_ipv4 = Some((ip, mask, inv));
                    }
                } else if let (Ok(ip), Ok(pfx)) =
                    (ip_s.parse::<std::net::Ipv6Addr>(), pfx_s.parse::<u8>())
                    && (pfx != 0 || inv)
                {
                    filter.dst_ipv6 = Some((ip, pfx.min(128), inv));
                }
            } else if let Ok(ip) = body.parse::<std::net::Ipv4Addr>() {
                filter.dst_ipv4 = Some((ip, u32::MAX, inv));
            } else if let Ok(ip) = body.parse::<std::net::Ipv6Addr>() {
                filter.dst_ipv6 = Some((ip, 128, inv));
            }
        }
        if let Some(proto_s) = kv.get("protocol").or_else(|| kv.get("ip-protocol")) {
            filter.ip_proto = match proto_s.to_ascii_lowercase().as_str() {
                "any" | "all" => None,
                "icmp" => Some(1),
                "igmp" => Some(2),
                "tcp" => Some(6),
                "udp" => Some(17),
                "gre" => Some(47),
                "ipsec" | "esp" => Some(50),
                "icmpv6" => Some(58),
                "ospf" => Some(89),
                other => other.parse::<u8>().ok(),
            };
        }
        if let Some(port_s) = kv.get("port")
            && !matches!(port_s.as_str(), "any" | "all")
        {
            filter.port = port_s.parse::<u16>().ok().filter(|&p| p > 0);
        }
        if let Some(vlan_s) = kv.get("vlan-id").or_else(|| kv.get("vlan"))
            && !matches!(vlan_s.as_str(), "any" | "all")
        {
            filter.vlan = vlan_s.parse::<u16>().ok().filter(|&v| v <= 4095);
        }
        if let Some(dscp_s) = kv.get("dscp")
            && !matches!(dscp_s.as_str(), "any" | "all")
        {
            filter.dscp = dscp_s.parse::<u8>().ok().filter(|&d| d <= 63);
        }

        let fmt_rate = |bps: u64| -> String {
            if bps >= 1_000_000_000 {
                format!("{:.1}Gbps", bps as f64 / 1_000_000_000.0)
            } else if bps >= 1_000_000 {
                format!("{:.1}Mbps", bps as f64 / 1_000_000.0)
            } else if bps >= 1_000 {
                format!("{:.1}kbps", bps as f64 / 1_000.0)
            } else {
                format!("{bps}bps")
            }
        };
        let fmt_eth = |ep: Option<u16>| -> String {
            match ep {
                Some(0x0800) => "ip".to_string(),
                Some(0x0806) => "arp".to_string(),
                Some(0x86DD) => "ipv6".to_string(),
                Some(0x8863) => "pppoe-d".to_string(),
                Some(0x8864) => "pppoe".to_string(),
                Some(v) => format!("0x{v:04x}"),
                None => String::new(),
            }
        };
        let fmt_proto = |p: Option<u8>| -> String {
            match p {
                Some(1) => "icmp".to_string(),
                Some(2) => "igmp".to_string(),
                Some(6) => "tcp".to_string(),
                Some(17) => "udp".to_string(),
                Some(47) => "gre".to_string(),
                Some(50) => "ipsec".to_string(),
                Some(58) => "icmpv6".to_string(),
                Some(89) => "ospf".to_string(),
                Some(v) => v.to_string(),
                None => String::new(),
            }
        };

        let snap = if std::path::Path::new(&format!("/sys/class/net/{iface}")).exists() {
            openros_daemons::torch::sample_interface_torch(
                &iface,
                filter,
                std::time::Duration::from_secs(duration_secs),
            )?
        } else {
            openros_daemons::torch::TorchSnapshot::default()
        };

        // Local ASN/owner enrichment (cached table only, no queries).
        let asn_table = openros_daemons::asn_enrich::AsnTable::load_default();
        let mut lines = vec![
            format!("Torch on {iface} ({duration_secs}s sample):"),
            "ETH-PROTO  PROTO   SRC-ADDRESS             DST-ADDRESS             DST-ASN    DST-OWNER            SERVICE      VLAN  DSCP  TX         RX         TX-P  RX-P".to_string(),
        ];
        let mut rows = Vec::new();
        for r in snap.rows.iter().take(40) {
            let eth = fmt_eth(r.eth_proto);
            let proto = fmt_proto(r.ip_proto);
            let src = match (r.src_ip, r.src_port) {
                (Some(ip), Some(p)) => format!("{ip}:{p}"),
                (Some(ip), None) => ip.to_string(),
                _ => String::new(),
            };
            let dst = match (r.dst_ip, r.dst_port) {
                (Some(ip), Some(p)) => format!("{ip}:{p}"),
                (Some(ip), None) => ip.to_string(),
                _ => String::new(),
            };
            let vlan = r.vlan_id.map(|v| v.to_string()).unwrap_or_default();
            let dscp = r.dscp.map(|d| d.to_string()).unwrap_or_default();
            let (dst_asn, dst_owner) = match r.dst_ip {
                Some(ip) => match asn_table.enrich(ip).asn {
                    Some(info) => (format!("AS{}", info.asn), info.owner),
                    None => (
                        String::new(),
                        format!("{:?}", openros_daemons::asn_enrich::ip_scope(ip)).to_lowercase(),
                    ),
                },
                None => (String::new(), String::new()),
            };
            let service = openros_daemons::asn_enrich::service_hint(r.ip_proto, r.dst_port);
            lines.push(format!(
                "{:<10} {:<7} {:<23} {:<23} {:<10} {:<20} {:<12} {:<5} {:<5} {:<10} {:<10} {:<5} {}",
                eth,
                proto,
                src,
                dst,
                dst_asn,
                dst_owner,
                service,
                vlan,
                dscp,
                fmt_rate(r.tx_bps),
                fmt_rate(r.rx_bps),
                r.tx_pps,
                r.rx_pps
            ));
            let mut row = BTreeMap::new();
            row.insert("mac-protocol".into(), eth);
            row.insert("protocol".into(), proto);
            row.insert("src-address".into(), src);
            row.insert("dst-address".into(), dst);
            if !dst_asn.is_empty() {
                row.insert("dst-asn".into(), dst_asn);
            }
            if !dst_owner.is_empty() {
                row.insert("dst-owner".into(), dst_owner);
            }
            row.insert("service".into(), service.to_string());
            if !vlan.is_empty() {
                row.insert("vlan".into(), vlan);
            }
            if !dscp.is_empty() {
                row.insert("dscp".into(), dscp);
            }
            row.insert("tx".into(), r.tx_bps.to_string());
            row.insert("rx".into(), r.rx_bps.to_string());
            row.insert("tx-packets".into(), r.tx_pps.to_string());
            row.insert("rx-packets".into(), r.rx_pps.to_string());
            rows.push(row);
        }
        lines.push(format!(
            "Total: tx={} rx={} tx-packets={}/s rx-packets={}/s ({} flows)",
            fmt_rate(snap.total_tx_bps),
            fmt_rate(snap.total_rx_bps),
            snap.total_tx_pps,
            snap.total_rx_pps,
            snap.rows.len()
        ));
        Ok(CommandOutput {
            text: format!("{}\n", lines.join("\n")),
            rows,
        })
    }

    fn exec_ping(&self, args: &[String], actor: &str) -> Result<CommandOutput, String> {
        self.require_read_policy(actor)?;
        let (pos, kv) = parse_args(args);
        let host = kv
            .get("address")
            .or_else(|| pos.first())
            .ok_or("usage: /ping <address> [count=4] [size=56] [interface=ether1]")?;
        let count = kv
            .get("count")
            .and_then(|c| c.parse::<u32>().ok())
            .unwrap_or(4)
            .clamp(1, 20);
        if self.backend.backend_name() == "mock" {
            return Ok(CommandOutput::message(format!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n    0 {host:<40}   56  64 0ms\n    sent={count} received={count} packet-loss=0%\n"
            )));
        }
        let deadline = (count * 2 + 2).min(30);
        let mut cmd = std::process::Command::new("ping");
        cmd.args([
            "-c",
            &count.to_string(),
            "-W",
            "2",
            "-w",
            &deadline.to_string(),
        ]);
        if let Some(size) = kv.get("size").and_then(|s| s.parse::<u32>().ok()) {
            cmd.args(["-s", &size.clamp(16, 1472).to_string()]);
        }
        if let Some(iface) = kv.get("interface").or_else(|| kv.get("src-address")) {
            cmd.args(["-I", iface]);
        }
        cmd.arg(host);
        let output = cmd
            .output()
            .map_err(|e| format!("failed to run ping: {e}"))?;
        let mut text = String::from_utf8_lossy(&output.stdout).to_string();
        if !output.stderr.is_empty() {
            text.push_str(&String::from_utf8_lossy(&output.stderr));
        }
        if text.is_empty() {
            text = format!("ping {host}: no response\n");
        }
        Ok(CommandOutput::message(text))
    }

    fn exec_traceroute(&self, args: &[String], actor: &str) -> Result<CommandOutput, String> {
        self.require_read_policy(actor)?;
        let (pos, kv) = parse_args(args);
        let host = kv
            .get("address")
            .or_else(|| pos.first())
            .ok_or("usage: /tool traceroute <address> [max-hops=15]")?;
        let max_hops = kv
            .get("max-hops")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(15)
            .clamp(1, 30);
        if self.backend.backend_name() == "mock" {
            return Ok(CommandOutput::message(format!(
                " # ADDRESS                          LOSS SENT    LAST     AVG\n 1 {host:<32}   0%    1   0.5ms   0.5ms\n"
            )));
        }
        let mut cmd = std::process::Command::new("traceroute");
        cmd.args(["-n", "-w", "2", "-q", "1", "-m", &max_hops.to_string()]);
        if let Some(iface) = kv.get("interface") {
            cmd.args(["-i", iface]);
        }
        cmd.arg(host);
        let output = cmd
            .output()
            .map_err(|e| format!("failed to run traceroute: {e}"))?;
        let mut text = String::from_utf8_lossy(&output.stdout).to_string();
        if !output.stderr.is_empty() {
            text.push_str(&String::from_utf8_lossy(&output.stderr));
        }
        if text.is_empty() {
            text = format!("traceroute {host}: no output\n");
        }
        Ok(CommandOutput::message(text))
    }

    /// Expand RouterOS `[find ...]` inline sub-expressions inside command arguments.
    fn expand_find_expressions(
        &mut self,
        menu: &'static MenuSpec,
        args: &[String],
        actor: &str,
    ) -> Result<Vec<String>, String> {
        let mut out = Vec::with_capacity(args.len());
        for arg in args {
            let trimmed = arg.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let inner = trimmed[1..trimmed.len() - 1].trim();
                let inner_toks = tokenize(inner)?;
                if inner_toks.first().map(String::as_str) == Some("find") {
                    let find_out = self.eval_find(menu, &inner_toks[1..], actor)?;
                    if find_out.is_empty() {
                        out.push("__EMPTY_FIND__".to_string());
                    } else {
                        out.push(find_out.join(","));
                    }
                    continue;
                }
            }
            if let Some((k, v)) = arg.split_once('=')
                && v.starts_with('[')
                && v.ends_with(']')
            {
                let inner = v[1..v.len() - 1].trim();
                let inner_toks = tokenize(inner)?;
                if inner_toks.first().map(String::as_str) == Some("find") {
                    let find_out = self.eval_find(menu, &inner_toks[1..], actor)?;
                    if find_out.is_empty() {
                        out.push(format!("{k}=__EMPTY_FIND__"));
                    } else {
                        out.push(format!("{k}={}", find_out.join(",")));
                    }
                    continue;
                }
            }
            out.push(arg.clone());
        }
        Ok(out)
    }

    fn mask_secret_rows(&self, actor: &str, rows: &mut [BTreeMap<String, String>]) {
        if self.actor_has_policy(actor, openros_auth::Policy::Sensitive) {
            return;
        }
        for row in rows {
            row.retain(|k, _| !is_secret_param_key(k) && k != "winbox-verifier" && k != "ssh-hash");
        }
    }

    /// A masked column reads as empty, so `password=""` or `password!=x` would match every
    /// row. Refusing by name alone tells nothing about the stored values.
    fn refuse_secret_filters(
        &self,
        actor: &str,
        path: &str,
        filters: &[String],
    ) -> Result<(), String> {
        if self.actor_has_policy(actor, openros_auth::Policy::Sensitive) {
            return Ok(());
        }
        for filter in filters {
            let key = filter.split(['=', '~']).next().unwrap_or_default();
            let key = key.trim_matches('!');
            if is_secret_column(path, key) || key == "winbox-verifier" || key == "ssh-hash" {
                return Err(format!("not enough permissions to filter on '{key}'"));
            }
        }
        Ok(())
    }

    fn eval_find(
        &mut self,
        menu: &'static MenuSpec,
        args: &[String],
        actor: &str,
    ) -> Result<Vec<String>, String> {
        self.refuse_secret_filters(actor, menu.path, args)?;
        let mut printed = self.dispatch(menu, "print", &[], actor)?;
        self.mask_secret_rows(actor, &mut printed.rows);
        let filtered_args: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .filter(|a| *a != "where")
            .collect();

        enum FindOp {
            Eq,
            Ne,
            Regex,
            NotRegex,
        }
        let mut predicates: Vec<(String, FindOp, String)> = Vec::new();
        for tok in &filtered_args {
            if let Some((k, v)) = tok.split_once("!=") {
                if k.is_empty() {
                    return Err(format!("invalid find filter '{tok}'"));
                }
                predicates.push((k.to_string(), FindOp::Ne, v.trim_matches('"').to_string()));
            } else if let Some((k, v)) = tok.split_once("!~") {
                if k.is_empty() {
                    return Err(format!("invalid find filter '{tok}'"));
                }
                predicates.push((
                    k.to_string(),
                    FindOp::NotRegex,
                    v.trim_matches('"').to_string(),
                ));
            } else if let Some((k, v)) = tok.split_once('~') {
                let (key, op) = if let Some(nk) = k.strip_prefix('!') {
                    (nk, FindOp::NotRegex)
                } else {
                    (k, FindOp::Regex)
                };
                if key.is_empty() {
                    return Err(format!("invalid find filter '{tok}'"));
                }
                predicates.push((key.to_string(), op, v.trim_matches('"').to_string()));
            } else if let Some((k, v)) = tok.split_once('=') {
                let (key, op) = if let Some(nk) = k.strip_prefix('!') {
                    (nk, FindOp::Ne)
                } else {
                    (k, FindOp::Eq)
                };
                if key.is_empty() {
                    return Err(format!("invalid find filter '{tok}'"));
                }
                predicates.push((key.to_string(), op, v.trim_matches('"').to_string()));
            } else {
                // [H-01] Never silently ignore bare words or unsupported operators (e.g. `dynamic`, `k>v`)
                return Err(format!(
                    "unsupported find filter '{tok}'; use key=value, key!=value, or key~pattern"
                ));
            }
        }

        let mut ids = Vec::new();
        for (idx, row) in printed.rows.iter().enumerate() {
            let matched = predicates.iter().all(|(k, op, v)| {
                let actual = row.get(k).map(String::as_str).unwrap_or("");
                match op {
                    FindOp::Eq => actual == v,
                    FindOp::Ne => actual != v,
                    FindOp::Regex => find_pattern_matches(actual, v),
                    FindOp::NotRegex => !find_pattern_matches(actual, v),
                }
            });
            if matched {
                let id = row
                    .get(".id")
                    .or_else(|| row.get("name"))
                    .cloned()
                    .unwrap_or_else(|| idx.to_string());
                ids.push(id);
            }
        }
        Ok(ids)
    }
}

/// Lightweight, panic-free RouterOS `~` pattern matcher supporting `|` alternation,
/// `^` start anchor, `$` end anchor, `.*` wildcard, and substring matching.
fn find_pattern_matches(haystack: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    pattern.split('|').any(|alt| {
        let anchored_start = alt.starts_with('^');
        let anchored_end = alt.ends_with('$');
        let inner = alt.strip_prefix('^').unwrap_or(alt);
        let inner = inner.strip_suffix('$').unwrap_or(inner);
        let parts: Vec<&str> = inner.split(".*").collect();
        if parts.len() == 1 {
            match (anchored_start, anchored_end) {
                (true, true) => haystack == inner,
                (true, false) => haystack.starts_with(inner),
                (false, true) => haystack.ends_with(inner),
                (false, false) => haystack.contains(inner),
            }
        } else {
            let mut pos = 0usize;
            for (idx, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    continue;
                }
                if idx == 0 && anchored_start {
                    if !haystack[pos..].starts_with(part) {
                        return false;
                    }
                    pos += part.len();
                } else if idx + 1 == parts.len() && anchored_end {
                    return haystack[pos..].ends_with(part);
                } else if let Some(found) = haystack[pos..].find(part) {
                    pos += found + part.len();
                } else {
                    return false;
                }
            }
            true
        }
    })
}

impl<B: SystemBackend> Engine<B> {
    /// Resolve single/multiple selectors (`0`, `0,1`, `0-2`, `*1`, `numbers=0,1`, or key=value match)
    /// against `rows` into stable item identifiers (`.id` or `name` or reverse-sorted indices).
    fn resolve_targets(
        &self,
        positional: &[String],
        kv: &BTreeMap<String, String>,
        rows: &[BTreeMap<String, String>],
        allow_kv_match: bool,
    ) -> Result<Vec<String>, String> {
        let mut raw_tokens: Vec<String> = Vec::new();
        if let Some(nums) = kv.get("numbers") {
            raw_tokens.push(nums.clone());
        }
        if let Some(id) = kv.get(".id") {
            raw_tokens.push(id.clone());
        }
        for p in positional {
            raw_tokens.push(p.clone());
        }

        if raw_tokens.iter().any(|t| t == "__EMPTY_FIND__") {
            return Ok(Vec::new());
        }

        if raw_tokens.is_empty() && allow_kv_match && !kv.is_empty() {
            let mut matched = Vec::new();
            for (idx, row) in rows.iter().enumerate() {
                let ok = kv
                    .iter()
                    .all(|(k, v)| row.get(k).map(String::as_str).unwrap_or("") == v);
                if ok {
                    matched.push(
                        row.get(".id")
                            .or_else(|| row.get("name"))
                            .cloned()
                            .unwrap_or_else(|| idx.to_string()),
                    );
                }
            }
            if matched.is_empty() {
                return Err("no matching item found".into());
            }
            return Ok(matched);
        }

        if raw_tokens.is_empty() && !allow_kv_match {
            // Allow `set name=<existing> <field>=<val>` (and `set interface=<existing> ...`)
            // when no positional index/id or `numbers=` was passed.
            for key in ["name", "interface"] {
                if let Some(val) = kv.get(key)
                    && (key == "name" || kv.len() > 1)
                {
                    let mut matched = Vec::new();
                    for (idx, row) in rows.iter().enumerate() {
                        if row.get(key).map(String::as_str) == Some(val.as_str()) {
                            matched.push(
                                row.get(".id")
                                    .or_else(|| row.get("name"))
                                    .cloned()
                                    .unwrap_or_else(|| idx.to_string()),
                            );
                        }
                    }
                    if !matched.is_empty() {
                        return Ok(matched);
                    }
                }
            }
        }

        if raw_tokens.is_empty() {
            return Err("missing item index or id".into());
        }

        let mut resolved = Vec::new();
        for tok in raw_tokens {
            for part in tok.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((a, b)) = part.split_once('-')
                    && let (Ok(start), Ok(end)) = (a.parse::<usize>(), b.parse::<usize>())
                {
                    if start > end || end >= rows.len() {
                        return Err(format!("item range '{part}' out of range"));
                    }
                    for (i, row) in rows.iter().enumerate().take(end + 1).skip(start) {
                        let id = row
                            .get(".id")
                            .or_else(|| row.get("name"))
                            .cloned()
                            .unwrap_or_else(|| i.to_string());
                        if !resolved.contains(&id) {
                            resolved.push(id);
                        }
                    }
                } else if let Ok(i) = part.parse::<usize>() {
                    if i >= rows.len() {
                        return Err(format!("item index {i} out of range"));
                    }
                    let id = rows[i]
                        .get(".id")
                        .or_else(|| rows[i].get("name"))
                        .cloned()
                        .unwrap_or_else(|| i.to_string());
                    if !resolved.contains(&id) {
                        resolved.push(id);
                    }
                } else if !resolved.contains(&part.to_string()) {
                    resolved.push(part.to_string());
                }
            }
        }
        Ok(resolved)
    }

    fn dispatch(
        &mut self,
        menu: &'static MenuSpec,
        verb: &str,
        args: &[String],
        actor: &str,
    ) -> Result<CommandOutput, String> {
        let (positional, kv) = parse_args(args);
        if verb == "find" {
            let ids = self.eval_find(menu, args, actor)?;
            let text = if ids.is_empty() {
                String::new()
            } else {
                format!("{}\n", ids.join(";"))
            };
            return Ok(CommandOutput::message(text));
        }
        let sel_arg = || {
            positional
                .first()
                .or_else(|| kv.get("numbers"))
                .or_else(|| kv.get(".id"))
                .or_else(|| kv.get("name"))
                .ok_or_else(|| "missing item index or id".to_string())
        };
        // [H-02] & OR-59: Multi-target selector helper supporting both comma-separated (`0,1`)
        // and space-separated (`0 1`) positional targets, as well as `[find]` IDs & `__EMPTY_FIND__`.
        let sel_targets = || -> Result<Vec<String>, String> {
            if !positional.is_empty()
                && !kv.contains_key("numbers")
                && !kv.contains_key(".id")
                && !kv.contains_key("name")
            {
                let mut out = Vec::new();
                for arg in &positional {
                    if arg == "__EMPTY_FIND__" {
                        continue;
                    }
                    for part in arg.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        out.push(part.to_string());
                    }
                }
                return Ok(out);
            }
            let raw = sel_arg()?;
            if raw == "__EMPTY_FIND__" {
                return Ok(Vec::new());
            }
            Ok(raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect())
        };
        let resolve_stable_ids = |targets: Vec<String>, all_ids: &[String]| -> Vec<String> {
            targets
                .into_iter()
                .map(|t| {
                    if let Ok(idx) = t.parse::<usize>()
                        && let Some(id) = all_ids.get(idx)
                    {
                        id.clone()
                    } else {
                        t
                    }
                })
                .collect()
        };

        match (menu.path, verb) {
            // ---- system ----
            ("system/identity", "print") => {
                let name = self.backend.identity();
                let mut row = BTreeMap::new();
                row.insert("name".into(), name.clone());
                Ok(CommandOutput {
                    text: format!("  name: {name}\n"),
                    rows: vec![row],
                })
            }
            ("system/identity", "set") => {
                let name = kv
                    .get("name")
                    .or_else(|| positional.first())
                    .ok_or("missing parameter 'name'")?;
                self.backend.set_identity(name.clone())?;
                Ok(CommandOutput::empty())
            }
            ("system/identity", "export") => Ok(CommandOutput::message(format!(
                "/system identity\nset name={}\n",
                quote_rsc(&self.backend.identity())
            ))),
            ("system/resource", "print") => {
                let r = self.backend.resources();
                let mut row = BTreeMap::new();
                row.insert("version".into(), r.version.clone());
                row.insert("kernel".into(), r.kernel.clone());
                row.insert("architecture".into(), r.architecture.clone());
                row.insert("uptime".into(), format!("{}s", r.uptime_secs));
                row.insert("free-memory".into(), format!("{}KiB", r.free_memory_kib));
                row.insert("total-memory".into(), format!("{}KiB", r.total_memory_kib));
                row.insert("cpu-count".into(), r.cpu_count.to_string());
                let mut text = format!(
                    "        version: {}\n         kernel: {}\n   architecture: {}\n         uptime: {}s\n    free-memory: {}KiB\n   total-memory: {}KiB\n      cpu-count: {}\n",
                    r.version,
                    r.kernel,
                    r.architecture,
                    r.uptime_secs,
                    r.free_memory_kib,
                    r.total_memory_kib,
                    r.cpu_count
                );
                if self.backend.backend_name() != "mock"
                    && let Some(why) = openros_firewall::failure_status()
                {
                    text.push_str(&format!("       firewall: {why}\n"));
                    row.insert("firewall".into(), why);
                }
                Ok(CommandOutput {
                    text,
                    rows: vec![row],
                })
            }
            ("system/clock", "print") => {
                let saved = self
                    .backend
                    .list_generic("system/clock")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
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
                let gmt_offset = openros_sys::format_utc_offset(offset_secs);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let (date_str, time_str) = openros_sys::format_epoch_civil(now, offset_secs);
                let mut row = BTreeMap::new();
                row.insert("time".into(), time_str.clone());
                row.insert("date".into(), date_str.clone());
                row.insert("time-zone-autodetect".into(), "no".into());
                row.insert("time-zone-name".into(), tz_name.clone());
                row.insert("gmt-offset".into(), gmt_offset.clone());
                row.insert("dst-active".into(), "no".into());
                Ok(CommandOutput {
                    text: format!(
                        "                  time: {time_str}\n                  date: {date_str}\n  time-zone-autodetect: no\n        time-zone-name: {tz_name}\n            gmt-offset: {gmt_offset}\n            dst-active: no\n"
                    ),
                    rows: vec![row],
                })
            }
            ("system/clock", "set") => {
                let mut row = self
                    .backend
                    .list_generic("system/clock")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                if let Some(tz) = kv.get("time-zone-name") {
                    let off = openros_sys::timezone_offset_secs(tz)
                        .ok_or_else(|| format!("unknown timezone '{tz}'"))?;
                    row.insert("time-zone-name".into(), tz.clone());
                    row.insert("gmt-offset".into(), openros_sys::format_utc_offset(off));
                }
                if let Some(off_s) = kv.get("gmt-offset").or_else(|| kv.get("time-zone")) {
                    let off = openros_sys::parse_utc_offset(off_s).ok_or_else(|| {
                        format!("invalid timezone offset '{off_s}' (expected +HH:MM)")
                    })?;
                    row.insert("gmt-offset".into(), openros_sys::format_utc_offset(off));
                    if !kv.contains_key("time-zone-name") {
                        row.insert("time-zone-name".into(), "manual".into());
                    }
                }
                if self.backend.backend_name() != "mock"
                    && (kv.contains_key("time") || kv.contains_key("date"))
                {
                    let tz_name = row
                        .get("time-zone-name")
                        .map(String::as_str)
                        .unwrap_or("UTC");
                    let off = if tz_name.eq_ignore_ascii_case("manual") {
                        row.get("gmt-offset")
                            .and_then(|s| openros_sys::parse_utc_offset(s))
                            .unwrap_or(0)
                    } else {
                        openros_sys::timezone_offset_secs(tz_name).unwrap_or(0)
                    };
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let (cur_d, cur_t) = openros_sys::format_epoch_civil(now, off);
                    let d = kv.get("date").cloned().unwrap_or(cur_d);
                    let t = kv.get("time").cloned().unwrap_or(cur_t);
                    if let Some(epoch) = parse_civil_to_utc_epoch(&d, &t, off) {
                        let _ = openros_daemons::sntp::apply_system_time(epoch as u64);
                    }
                }
                if let Some(id) = row.get(".id").cloned() {
                    row.remove(".id");
                    self.backend.set_generic("system/clock", &id, row)?;
                } else {
                    self.backend.add_generic("system/clock", row)?;
                }
                Ok(CommandOutput::empty())
            }
            ("system/clock/time-zone", "print") => {
                let mut rows = Vec::new();
                let mut lines = vec![" #  NAME                     GMT-OFFSET".to_string()];
                for (i, (name, off)) in openros_sys::IANA_TIMEZONES.iter().enumerate() {
                    let gmt = openros_sys::format_utc_offset(*off);
                    lines.push(format!(" {:<2} {:<24} {}", i, name, gmt));
                    let mut r = BTreeMap::new();
                    r.insert(".id".into(), format!("*{:X}", i + 1));
                    r.insert("name".into(), (*name).to_string());
                    r.insert("gmt-offset".into(), gmt);
                    rows.push(r);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("system/ntp/server", "print") => {
                let saved = self
                    .backend
                    .list_generic("system/ntp/server")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let enabled = saved.get("enabled").cloned().unwrap_or_else(|| "no".into());
                let broadcast = saved
                    .get("broadcast")
                    .cloned()
                    .unwrap_or_else(|| "no".into());
                let multicast = saved
                    .get("multicast")
                    .cloned()
                    .unwrap_or_else(|| "no".into());
                let manycast = saved
                    .get("manycast")
                    .cloned()
                    .unwrap_or_else(|| "no".into());
                let vrf = saved.get("vrf").cloned().unwrap_or_else(|| "main".into());
                let mut row = BTreeMap::new();
                row.insert("enabled".into(), enabled.clone());
                row.insert("broadcast".into(), broadcast.clone());
                row.insert("multicast".into(), multicast.clone());
                row.insert("manycast".into(), manycast.clone());
                row.insert("vrf".into(), vrf.clone());
                Ok(CommandOutput {
                    text: format!(
                        "    enabled: {enabled}\n  broadcast: {broadcast}\n  multicast: {multicast}\n   manycast: {manycast}\n        vrf: {vrf}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("system/ntp/server", "set") => {
                let mut row = self
                    .backend
                    .list_generic("system/ntp/server")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for (k, v) in &kv {
                    row.insert(k.clone(), v.clone());
                }
                if let Some(id) = row.get(".id").cloned() {
                    row.remove(".id");
                    self.backend.set_generic("system/ntp/server", &id, row)?;
                } else {
                    self.backend.add_generic("system/ntp/server", row)?;
                }
                Ok(CommandOutput::empty())
            }
            ("system/license", "print") => {
                let software_id = system_software_id();
                let license = "MIT License";
                let product = "OpenROS-Rust";
                let version = env!("CARGO_PKG_VERSION");
                let copyright = "Copyright (c) 2026 OpenROS-Rust contributors";
                let upstream_ref = "PawanOsman/OpenROS (MIT License)";
                let license_file = "/usr/share/doc/openros/LICENSE";
                let notices_file = "/usr/share/doc/openros/THIRD_PARTY_NOTICES.md";
                let notice = "Independent open-source software; not affiliated with MikroTik.";
                let mut row = BTreeMap::new();
                row.insert("software-id".into(), software_id.clone());
                row.insert("license".into(), license.into());
                row.insert("product".into(), product.into());
                row.insert("version".into(), version.into());
                row.insert("copyright".into(), copyright.into());
                row.insert("upstream-reference".into(), upstream_ref.into());
                row.insert("license-file".into(), license_file.into());
                row.insert("third-party-notices".into(), notices_file.into());
                row.insert("notice".into(), notice.into());
                Ok(CommandOutput {
                    text: format!(
                        "          software-id: {software_id}\n              license: {license}\n              product: {product}\n              version: {version}\n            copyright: {copyright}\n   upstream-reference: {upstream_ref}\n         license-file: {license_file}\n  third-party-notices: {notices_file}\n               notice: {notice}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("system/license", "export") => Ok(CommandOutput::message(
                "# OpenROS-Rust is open-source software under the MIT License (no license key required).\n# See /usr/share/doc/openros/LICENSE and /usr/share/doc/openros/THIRD_PARTY_NOTICES.md.\n",
            )),
            ("system/note", "print") => {
                let saved = self
                    .backend
                    .list_generic("system/note")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let show_login = saved
                    .get("show-at-login")
                    .cloned()
                    .unwrap_or_else(|| "yes".into());
                let show_cli = saved
                    .get("show-at-cli-login")
                    .cloned()
                    .unwrap_or_else(|| "yes".into());
                let note = saved
                    .get("note")
                    .cloned()
                    .unwrap_or_else(|| "OpenROS-Rust https://www.dionipe.id".into());
                let mut row = BTreeMap::new();
                row.insert("show-at-login".into(), show_login.clone());
                row.insert("show-at-cli-login".into(), show_cli.clone());
                row.insert("note".into(), note.clone());
                Ok(CommandOutput {
                    text: format!(
                        "      show-at-login: {show_login}\n  show-at-cli-login: {show_cli}\n               note: {note}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("system/note", "set") => {
                let mut row = self
                    .backend
                    .list_generic("system/note")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for (k, v) in &kv {
                    row.insert(k.clone(), v.clone());
                }
                if let Some(id) = row.get(".id").cloned() {
                    row.remove(".id");
                    self.backend.set_generic("system/note", &id, row)?;
                } else {
                    self.backend.add_generic("system/note", row)?;
                }
                Ok(CommandOutput::empty())
            }
            ("system/watchdog", "print") => {
                let saved = self
                    .backend
                    .list_generic("system/watchdog")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let timer = saved
                    .get("watchdog-timer")
                    .cloned()
                    .unwrap_or_else(|| "no".into());
                let watch = saved.get("watch-address").cloned().unwrap_or_default();
                let start = saved
                    .get("ping-start-after-boot")
                    .cloned()
                    .unwrap_or_else(|| "5m".into());
                let timeout = saved
                    .get("ping-timeout")
                    .cloned()
                    .unwrap_or_else(|| "60s".into());
                let supout = saved
                    .get("automatic-supout")
                    .cloned()
                    .unwrap_or_else(|| "yes".into());
                let mut row = BTreeMap::new();
                row.insert("watchdog-timer".into(), timer.clone());
                row.insert("watch-address".into(), watch.clone());
                row.insert("ping-start-after-boot".into(), start.clone());
                row.insert("ping-timeout".into(), timeout.clone());
                row.insert("automatic-supout".into(), supout.clone());
                Ok(CommandOutput {
                    text: format!(
                        "         watchdog-timer: {timer}\n          watch-address: {watch}\n  ping-start-after-boot: {start}\n           ping-timeout: {timeout}\n       automatic-supout: {supout}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("system/watchdog", "set") => {
                let mut row = self
                    .backend
                    .list_generic("system/watchdog")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for (k, v) in &kv {
                    row.insert(k.clone(), v.clone());
                }
                if let Some(id) = row.get(".id").cloned() {
                    row.remove(".id");
                    self.backend.set_generic("system/watchdog", &id, row)?;
                } else {
                    self.backend.add_generic("system/watchdog", row)?;
                }
                Ok(CommandOutput::empty())
            }
            ("system/health", "print") => {
                let sensors = read_system_health_sensors();
                let mut lines = vec![" #  NAME                     VALUE    TYPE".to_string()];
                for (i, r) in sensors.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<24} {:<8} {}",
                        i,
                        r.get("name").map(String::as_str).unwrap_or(""),
                        r.get("value").map(String::as_str).unwrap_or(""),
                        r.get("type").map(String::as_str).unwrap_or("")
                    ));
                }
                if sensors.is_empty() {
                    lines.push(
                        " (no hardware hwmon/thermal/SMBus sensors exposed by platform)".into(),
                    );
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows: sensors,
                })
            }
            ("system/i2c", "print") => {
                let buses = openros_sys::i2c::list_buses();
                let mut lines = vec![
                    " #  BUS  DEVICE       TYPE   NAME                             DEVICES"
                        .to_string(),
                ];
                let mut rows = Vec::with_capacity(buses.len());
                for (i, b) in buses.iter().enumerate() {
                    let devices_str = b
                        .bound_devices
                        .iter()
                        .map(|d| match &d.driver {
                            Some(drv) if drv != &d.name => {
                                format!("0x{:02x}:{}({drv})", d.address, d.name)
                            }
                            _ => format!("0x{:02x}:{}", d.address, d.name),
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    lines.push(format!(
                        " {:<2} {:<4} {:<12} {:<6} {:<32} {}",
                        i,
                        b.bus,
                        b.device,
                        b.adapter_type,
                        b.name,
                        if devices_str.is_empty() {
                            "-"
                        } else {
                            &devices_str
                        }
                    ));
                    let mut r = BTreeMap::new();
                    r.insert(".id".into(), format!("*I{:X}", b.bus));
                    r.insert("bus".into(), b.bus.to_string());
                    r.insert("device".into(), b.device.clone());
                    r.insert("type".into(), b.adapter_type.clone());
                    r.insert("name".into(), b.name.clone());
                    r.insert(
                        "dev-node".into(),
                        if b.has_dev_node { "yes" } else { "no" }.into(),
                    );
                    r.insert("devices".into(), devices_str);
                    rows.push(r);
                }
                if buses.is_empty() {
                    lines
                        .push(" (no I2C/SMBus adapters exposed under /sys/bus/i2c/devices)".into());
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("system/i2c", "scan") => {
                let bus = parse_i2c_bus(&kv, &positional)?;
                let first = match kv.get("first") {
                    Some(raw) => openros_sys::i2c::parse_u8_hex_or_dec(raw)?,
                    None => openros_sys::i2c::MIN_I2C_ADDR,
                };
                let last = match kv.get("last") {
                    Some(raw) => openros_sys::i2c::parse_u8_hex_or_dec(raw)?,
                    None => openros_sys::i2c::MAX_I2C_ADDR,
                };
                let entries = openros_sys::i2c::scan_bus(bus, first, last)?;
                let grid = openros_sys::i2c::format_scan_grid(bus, &entries);
                let mut rows = Vec::new();
                for e in &entries {
                    if e.status == openros_sys::i2c::I2cSlotStatus::Empty {
                        continue;
                    }
                    let mut r = BTreeMap::new();
                    r.insert("bus".into(), bus.to_string());
                    r.insert("address".into(), format!("0x{:02x}", e.address));
                    r.insert(
                        "status".into(),
                        match e.status {
                            openros_sys::i2c::I2cSlotStatus::Present => "present".into(),
                            openros_sys::i2c::I2cSlotStatus::BusyByDriver => "busy".into(),
                            openros_sys::i2c::I2cSlotStatus::Empty => "empty".into(),
                        },
                    );
                    if let Some(name) = &e.name {
                        r.insert("name".into(), name.clone());
                    }
                    if let Some(drv) = &e.driver {
                        r.insert("driver".into(), drv.clone());
                    }
                    rows.push(r);
                }
                Ok(CommandOutput {
                    text: format!("{grid}\n"),
                    rows,
                })
            }
            ("system/i2c", "get") => {
                let bus = parse_i2c_bus(&kv, &positional)?;
                let addr_raw = kv.get("address").ok_or(
                    "usage: /system i2c get bus=<n> address=<hex|dec> [register=<hex|dec>] [mode=b|w|c]",
                )?;
                let addr = openros_sys::i2c::validate_i2c_address(
                    openros_sys::i2c::parse_u8_hex_or_dec(addr_raw)?,
                )?;
                let reg = match kv.get("register") {
                    Some(raw) => Some(openros_sys::i2c::parse_u8_hex_or_dec(raw)?),
                    None => None,
                };
                let mode = match kv.get("mode") {
                    Some(raw) => openros_sys::i2c::SmbusMode::parse(raw)?,
                    None => openros_sys::i2c::SmbusMode::Byte,
                };
                let val = openros_sys::i2c::smbus_get(bus, addr, reg, mode)?;
                let hex_val = if mode == openros_sys::i2c::SmbusMode::Word {
                    format!("0x{val:04x}")
                } else {
                    format!("0x{val:02x}")
                };
                let reg_str = reg
                    .map(|r| format!("0x{r:02x}"))
                    .unwrap_or_else(|| "-".into());
                let mut row = BTreeMap::new();
                row.insert("bus".into(), bus.to_string());
                row.insert("address".into(), format!("0x{addr:02x}"));
                row.insert("register".into(), reg_str.clone());
                row.insert("mode".into(), mode.label().into());
                row.insert("value".into(), hex_val.clone());
                row.insert("decimal".into(), val.to_string());
                Ok(CommandOutput {
                    text: format!(
                        "bus=i2c-{bus} address=0x{addr:02x} register={reg_str} mode={} value={hex_val} ({val})\n",
                        mode.label()
                    ),
                    rows: vec![row],
                })
            }
            ("system/i2c", "set") => {
                let bus = parse_i2c_bus(&kv, &positional)?;
                let addr_raw = kv.get("address").ok_or(
                    "usage: /system i2c set bus=<n> address=<hex|dec> register=<hex|dec> value=<hex|dec> [mode=b|w|c]",
                )?;
                let addr = openros_sys::i2c::validate_i2c_address(
                    openros_sys::i2c::parse_u8_hex_or_dec(addr_raw)?,
                )?;
                // OR-64: Block raw SMBus writes to RAM SPD EEPROM range (0x50..=0x57).
                if (0x50..=0x57).contains(&addr) {
                    return Err(format!(
                        "refused: writing to SPD EEPROM address 0x{addr:02x} (0x50-0x57) is blocked for hardware safety"
                    ));
                }
                let mode = match kv.get("mode") {
                    Some(raw) => openros_sys::i2c::SmbusMode::parse(raw)?,
                    None => openros_sys::i2c::SmbusMode::Byte,
                };
                let reg = match kv.get("register") {
                    Some(raw) => openros_sys::i2c::parse_u8_hex_or_dec(raw)?,
                    None if mode == openros_sys::i2c::SmbusMode::ByteNoReg => 0,
                    None => {
                        return Err(
                            "usage: /system i2c set bus=<n> address=<hex|dec> register=<hex|dec> value=<hex|dec> [mode=b|w|c]".into(),
                        );
                    }
                };
                let val_raw = kv.get("value").ok_or(
                    "usage: /system i2c set bus=<n> address=<hex|dec> register=<hex|dec> value=<hex|dec> [mode=b|w|c]",
                )?;
                let value = openros_sys::i2c::parse_u16_hex_or_dec(val_raw)?;
                openros_sys::i2c::smbus_set(bus, addr, reg, value, mode)?;
                let hex_val = if mode == openros_sys::i2c::SmbusMode::Word {
                    format!("0x{value:04x}")
                } else {
                    format!("0x{value:02x}")
                };
                let mut row = BTreeMap::new();
                row.insert("bus".into(), bus.to_string());
                row.insert("address".into(), format!("0x{addr:02x}"));
                row.insert("register".into(), format!("0x{reg:02x}"));
                row.insert("mode".into(), mode.label().into());
                row.insert("value".into(), hex_val.clone());
                row.insert("decimal".into(), value.to_string());
                Ok(CommandOutput {
                    text: format!(
                        "wrote {hex_val} ({value}) to i2c-{bus}@0x{addr:02x} register=0x{reg:02x} mode={}\n",
                        mode.label()
                    ),
                    rows: vec![row],
                })
            }
            ("system/i2c", "dump") => {
                let bus = parse_i2c_bus(&kv, &positional)?;
                let addr_raw = kv.get("address").ok_or(
                    "usage: /system i2c dump bus=<n> address=<hex|dec> [start=0x00] [end=0xff]",
                )?;
                let addr = openros_sys::i2c::validate_i2c_address(
                    openros_sys::i2c::parse_u8_hex_or_dec(addr_raw)?,
                )?;
                let start = match kv.get("start") {
                    Some(raw) => openros_sys::i2c::parse_u8_hex_or_dec(raw)?,
                    None => 0x00,
                };
                let end = match kv.get("end") {
                    Some(raw) => openros_sys::i2c::parse_u8_hex_or_dec(raw)?,
                    None => 0xff,
                };
                let bytes = openros_sys::i2c::smbus_dump(bus, addr, start, end)?;
                let table = openros_sys::i2c::format_dump_table(bus, addr, start, end, &bytes);
                let mut rows = Vec::with_capacity(bytes.len());
                for (&reg, maybe_byte) in &bytes {
                    let mut r = BTreeMap::new();
                    r.insert("bus".into(), bus.to_string());
                    r.insert("address".into(), format!("0x{addr:02x}"));
                    r.insert("register".into(), format!("0x{reg:02x}"));
                    match maybe_byte {
                        Some(b) => {
                            r.insert("value".into(), format!("0x{b:02x}"));
                            r.insert("decimal".into(), b.to_string());
                        }
                        None => {
                            r.insert("value".into(), "XX".into());
                        }
                    }
                    rows.push(r);
                }
                Ok(CommandOutput {
                    text: format!("{table}\n"),
                    rows,
                })
            }
            ("system/i2c", "m2-power") => {
                let action = kv
                    .get("action")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "status".into());
                match action.as_str() {
                    "discover" => {
                        let cands = openros_sys::i2c::discover_m2_power_expanders()?;
                        let mut lines = vec![
                            " #  BUS  ADDRESS  STATUS   FAMILY                        BOUND"
                                .to_string(),
                        ];
                        let mut rows = Vec::with_capacity(cands.len());
                        for (i, c) in cands.iter().enumerate() {
                            let status_s = match c.status {
                                openros_sys::i2c::I2cSlotStatus::Present => "present",
                                openros_sys::i2c::I2cSlotStatus::BusyByDriver => "busy",
                                openros_sys::i2c::I2cSlotStatus::Empty => "empty",
                            };
                            let bound_s = match (&c.bound_name, &c.bound_driver) {
                                (Some(n), Some(d)) if n != d => format!("{n}({d})"),
                                (Some(n), _) => n.clone(),
                                (None, Some(d)) => d.clone(),
                                (None, None) => "-".into(),
                            };
                            lines.push(format!(
                                " {:<2} {:<4} 0x{:02x}     {:<8} {:<29} {}",
                                i, c.bus, c.address, status_s, c.guessed_family, bound_s
                            ));
                            let mut r = BTreeMap::new();
                            r.insert("bus".into(), c.bus.to_string());
                            r.insert("device".into(), c.device.clone());
                            r.insert("bus-name".into(), c.bus_name.clone());
                            r.insert("address".into(), format!("0x{:02x}", c.address));
                            r.insert("status".into(), status_s.into());
                            r.insert("family".into(), c.guessed_family.clone());
                            if let Some(bn) = &c.bound_name {
                                r.insert("bound-name".into(), bn.clone());
                            }
                            if let Some(bd) = &c.bound_driver {
                                r.insert("bound-driver".into(), bd.clone());
                            }
                            rows.push(r);
                        }
                        if cands.is_empty() {
                            lines.push(
                                " (no I2C GPIO expanders found on 0x20..=0x27 or 0x38..=0x3f)"
                                    .into(),
                            );
                        }
                        Ok(CommandOutput {
                            text: format!("{}\n", lines.join("\n")),
                            rows,
                        })
                    }
                    "status" => {
                        let saved = self
                            .backend
                            .list_generic("system/i2c/m2-power")
                            .into_iter()
                            .next();
                        if let Some(row) = saved {
                            let text = format_m2_power_status_row(&row);
                            Ok(CommandOutput {
                                text,
                                rows: vec![row],
                            })
                        } else {
                            Ok(CommandOutput {
                                text: "  enabled: no\n  (no M.2 I2C power profile persisted; run /system i2c m2-power action=discover)\n"
                                    .into(),
                                rows: Vec::new(),
                            })
                        }
                    }
                    "save" => {
                        let existing = self
                            .backend
                            .list_generic("system/i2c/m2-power")
                            .into_iter()
                            .next();
                        let base_cfg = existing
                            .as_ref()
                            .and_then(|r| m2_power_config_from_row(r).ok().map(|(_, c)| c));
                        let cfg = parse_m2_power_config_from_kv(&kv, base_cfg.as_ref())?;
                        let enabled = parse_bool_flag_opt(kv.get("enabled"))?.unwrap_or(true);
                        let row = m2_power_config_to_row(enabled, &cfg);
                        if let Some(id) = existing.as_ref().and_then(|r| r.get(".id")).cloned() {
                            self.backend
                                .set_generic("system/i2c/m2-power", &id, row.clone())?;
                        } else {
                            self.backend
                                .add_generic("system/i2c/m2-power", row.clone())?;
                        }
                        Ok(CommandOutput {
                            text: format!(
                                "saved M.2 I2C power profile:\n{}",
                                format_m2_power_status_row(&row)
                            ),
                            rows: vec![row],
                        })
                    }
                    "on" | "off" => {
                        let power_on = action == "on";
                        let existing = self
                            .backend
                            .list_generic("system/i2c/m2-power")
                            .into_iter()
                            .next();
                        let base_cfg = existing
                            .as_ref()
                            .and_then(|r| m2_power_config_from_row(r).ok().map(|(_, c)| c));
                        let cfg = parse_m2_power_config_from_kv(&kv, base_cfg.as_ref())?;
                        let persist = parse_bool_flag_opt(kv.get("persist"))?.unwrap_or(false);
                        let report = if power_on {
                            openros_sys::i2c::apply_m2_power_on(&cfg)?
                        } else {
                            openros_sys::i2c::apply_m2_power_off(&cfg)?
                        };
                        if persist {
                            let enabled =
                                parse_bool_flag_opt(kv.get("enabled"))?.unwrap_or(power_on);
                            let save_row = m2_power_config_to_row(enabled, &cfg);
                            if let Some(id) = existing.as_ref().and_then(|r| r.get(".id")).cloned()
                            {
                                self.backend
                                    .set_generic("system/i2c/m2-power", &id, save_row)?;
                            } else {
                                self.backend.add_generic("system/i2c/m2-power", save_row)?;
                            }
                        }
                        let (text, row) = format_m2_power_report(&report, persist);
                        Ok(CommandOutput {
                            text,
                            rows: vec![row],
                        })
                    }
                    other => Err(format!(
                        "invalid m2-power action '{other}' (expected discover|status|on|off|save)"
                    )),
                }
            }
            ("system/routerboard", "print") => {
                let info = openros_sys::routerboard::read_routerboard_info();
                let mut lines = vec![
                    format!("           arch: {}", info.arch),
                    format!("          model: {}", info.model),
                ];
                if let Some(bid) = &info.board_identifier {
                    lines.push(format!("  board-id     : {bid}"));
                }
                if let Some(sn) = &info.serial_number {
                    lines.push(format!("  serial-number: {sn}"));
                }
                if let Some(mac) = &info.mac_base {
                    lines.push(format!("       mac-base: {mac}"));
                }
                if let Some(fw) = &info.firmware_version {
                    lines.push(format!("  current-fw   : {fw}"));
                }
                if info.flash_total_bytes > 0 {
                    lines.push(format!(
                        "     flash-size: {} KiB ({} bytes)",
                        info.flash_total_bytes / 1024,
                        info.flash_total_bytes
                    ));
                }
                if let Some(fw_bytes) = info.firmware_partition_bytes {
                    lines.push(format!(
                        "  firmware-part: {} KiB ({} bytes)",
                        fw_bytes / 1024,
                        fw_bytes
                    ));
                }
                if let Some(poe) = info.poe_out_state {
                    lines.push(format!(
                        "        poe-out: {}",
                        if poe { "on" } else { "off" }
                    ));
                }
                if let Some(usb) = info.usb_power_state {
                    lines.push(format!(
                        "      usb-power: {}",
                        if usb { "on" } else { "off" }
                    ));
                }
                if !info.mtd_partitions.is_empty() {
                    lines.push("  mtd-partitions:".into());
                    for p in &info.mtd_partitions {
                        lines.push(format!(
                            "    {:<5} {:>6} KiB  erase={:>3} KiB  {}",
                            p.dev,
                            p.size_bytes / 1024,
                            p.erasesize_bytes / 1024,
                            p.name
                        ));
                    }
                }
                let mut row = BTreeMap::new();
                row.insert(".id".into(), "*RB0".into());
                row.insert("arch".into(), info.arch);
                row.insert("model".into(), info.model);
                if let Some(bid) = info.board_identifier {
                    row.insert("board-identifier".into(), bid);
                }
                if let Some(sn) = info.serial_number {
                    row.insert("serial-number".into(), sn);
                }
                if let Some(mac) = info.mac_base {
                    row.insert("mac-base".into(), mac);
                }
                if let Some(fw) = info.firmware_version {
                    row.insert("firmware-version".into(), fw);
                }
                row.insert(
                    "flash-total-bytes".into(),
                    info.flash_total_bytes.to_string(),
                );
                if let Some(fw_bytes) = info.firmware_partition_bytes {
                    row.insert("firmware-partition-bytes".into(), fw_bytes.to_string());
                }
                if let Some(poe) = info.poe_out_state {
                    row.insert("poe-out".into(), if poe { "yes" } else { "no" }.into());
                }
                if let Some(usb) = info.usb_power_state {
                    row.insert("usb-power".into(), if usb { "yes" } else { "no" }.into());
                }
                let mtd_summary = info
                    .mtd_partitions
                    .iter()
                    .map(|p| format!("{}:{}({}K)", p.dev, p.name, p.size_bytes / 1024))
                    .collect::<Vec<_>>()
                    .join(", ");
                if !mtd_summary.is_empty() {
                    row.insert("mtd-partitions".into(), mtd_summary);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows: vec![row],
                })
            }
            ("system/routerboard", "poe-out") => {
                let raw_en = kv
                    .get("enabled")
                    .or_else(|| positional.first())
                    .ok_or("usage: /system routerboard poe-out enabled=yes|no")?;
                let enabled = parse_bool_flag_opt(Some(raw_en))?.unwrap_or(false);
                let msg = if self.backend.backend_name() == "mock" {
                    format!(
                        "PoE-Out {} (mock)",
                        if enabled { "enabled" } else { "disabled" }
                    )
                } else {
                    openros_sys::routerboard::set_poe_out(enabled)?
                };
                let mut row = BTreeMap::new();
                row.insert("poe-out".into(), if enabled { "yes" } else { "no" }.into());
                row.insert("status".into(), msg.clone());
                Ok(CommandOutput {
                    text: format!("{msg}\n"),
                    rows: vec![row],
                })
            }
            ("system/routerboard", "usb-power-reset") => {
                let duration_ms: u64 = match kv.get("duration-ms").or_else(|| positional.first()) {
                    Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                        format!(
                            "invalid duration-ms '{raw}' (expected integer {}..={})",
                            openros_sys::routerboard::MIN_USB_RESET_MS,
                            openros_sys::routerboard::MAX_USB_RESET_MS
                        )
                    })?,
                    None => 2000,
                };
                if !(openros_sys::routerboard::MIN_USB_RESET_MS
                    ..=openros_sys::routerboard::MAX_USB_RESET_MS)
                    .contains(&duration_ms)
                {
                    return Err(format!(
                        "duration-ms {duration_ms} out of range (allowed {}..={} ms)",
                        openros_sys::routerboard::MIN_USB_RESET_MS,
                        openros_sys::routerboard::MAX_USB_RESET_MS
                    ));
                }
                let msg = if self.backend.backend_name() == "mock" {
                    format!("USB power reset pulsed for {duration_ms} ms (mock)")
                } else {
                    openros_sys::routerboard::pulse_usb_power_reset(duration_ms)?
                };
                let mut row = BTreeMap::new();
                row.insert("duration-ms".into(), duration_ms.to_string());
                row.insert("status".into(), msg.clone());
                Ok(CommandOutput {
                    text: format!("{msg}\n"),
                    rows: vec![row],
                })
            }
            ("system/resource/cpu", "print") => {
                let rows = read_resource_cpu_rows();
                let mut lines = vec![" #  CPU   LOAD   IRQ   DISK".to_string()];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<5} {:<6} {:<5} {}",
                        i,
                        r.get("cpu").map(String::as_str).unwrap_or(""),
                        r.get("load").map(String::as_str).unwrap_or("0%"),
                        r.get("irq").map(String::as_str).unwrap_or("0%"),
                        r.get("disk").map(String::as_str).unwrap_or("0%"),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("system/resource/pci", "print") => {
                let rows = read_resource_pci_rows();
                let mut lines = vec![" #  DEVICE        VENDOR  IRQ  NAME".to_string()];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<13} {:<7} {:<4} {}",
                        i,
                        r.get("device").map(String::as_str).unwrap_or(""),
                        r.get("vendor").map(String::as_str).unwrap_or(""),
                        r.get("irq").map(String::as_str).unwrap_or("0"),
                        r.get("name").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("system/resource/usb", "print") => {
                let rows = read_resource_usb_rows();
                let mut lines = vec![" #  DEVICE   VENDOR  SPEED  NAME".to_string()];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<8} {:<7} {:<6} {}",
                        i,
                        r.get("device").map(String::as_str).unwrap_or(""),
                        r.get("vendor").map(String::as_str).unwrap_or(""),
                        r.get("speed").map(String::as_str).unwrap_or(""),
                        r.get("name").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("system/resource/irq", "print") => {
                let rows = read_resource_irq_rows();
                let mut lines = vec![" #  IRQ  CPU  COUNT       USERS".to_string()];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<4} {:<4} {:<11} {}",
                        i,
                        r.get("irq").map(String::as_str).unwrap_or(""),
                        r.get("cpu").map(String::as_str).unwrap_or("auto"),
                        r.get("count").map(String::as_str).unwrap_or("0"),
                        r.get("users").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("system/sup-output", "run") => {
                let name = kv
                    .get("name")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or_else(|| "supout.rif".into());
                let path = self.resolve_file_path(&name);
                if let Some(p) = path.parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                let snap = self.backend.snapshot();
                let bundle = serde_json::json!({
                    "product": "OpenROS-Rust",
                    "version": env!("CARGO_PKG_VERSION"),
                    "identity": snap.identity,
                    "resources": self.backend.resources(),
                    "interfaces": snap.interfaces,
                    "addresses": snap.addresses,
                    "routes": snap.routes,
                    "bridges": snap.bridges,
                    "vlans": snap.vlans,
                    "disks": openros_sys::discover_block_disks(),
                    "health": read_system_health_sensors(),
                    "export": self.export_all(),
                });
                let data = serde_json::to_string_pretty(&bundle)
                    .map_err(|e| format!("failed to serialize supout: {e}"))?;
                std::fs::write(&path, data)
                    .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
                self.record_log("system,info", format!("created support output '{name}'"));
                Ok(CommandOutput::message(format!(
                    "Support output saved to {}\n",
                    path.display()
                )))
            }
            ("snmp", "print") => {
                let saved = self
                    .backend
                    .list_generic("snmp")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let enabled = saved.get("enabled").cloned().unwrap_or_else(|| "no".into());
                let contact = saved.get("contact").cloned().unwrap_or_default();
                let location = saved.get("location").cloned().unwrap_or_default();
                let engine_id = saved
                    .get("engine-id")
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .unwrap_or_else(|| "80003a8c044f524f53".into());
                let trap_target = saved.get("trap-target").cloned().unwrap_or_default();
                let trap_comm = saved
                    .get("trap-community")
                    .cloned()
                    .unwrap_or_else(|| "public".into());
                let trap_ver = saved
                    .get("trap-version")
                    .cloned()
                    .unwrap_or_else(|| "2".into());
                let mut row = BTreeMap::new();
                row.insert("enabled".into(), enabled.clone());
                row.insert("contact".into(), contact.clone());
                row.insert("location".into(), location.clone());
                row.insert("engine-id".into(), engine_id.clone());
                row.insert("trap-target".into(), trap_target.clone());
                row.insert("trap-community".into(), trap_comm.clone());
                row.insert("trap-version".into(), trap_ver.clone());
                Ok(CommandOutput {
                    text: format!(
                        "         enabled: {enabled}\n         contact: {contact}\n        location: {location}\n       engine-id: {engine_id}\n     trap-target: {trap_target}\n  trap-community: {trap_comm}\n    trap-version: {trap_ver}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("snmp", "set") => {
                // [G-19] Refuse unsupported SNMP trap-target instead of accepting silently
                if let Some(tt) = kv.get("trap-target")
                    && !tt.trim().is_empty()
                {
                    return Err(
                        "refused: SNMP trap emission (trap-target) is not yet supported; use SNMPv2c GET/WALK polling".into(),
                    );
                }
                let mut row = self
                    .backend
                    .list_generic("snmp")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for (k, v) in &kv {
                    row.insert(k.clone(), v.clone());
                }
                if let Some(id) = row.get(".id").cloned() {
                    row.remove(".id");
                    self.backend.set_generic("snmp", &id, row)?;
                } else {
                    self.backend.add_generic("snmp", row)?;
                }
                Ok(CommandOutput::empty())
            }
            ("certificate", "sign") => {
                let rows = self.backend.list_generic("certificate");
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                let ca_name = kv.get("ca").cloned();
                let certs_dir = self.files_dir.join("certs");
                let _ = std::fs::create_dir_all(&certs_dir);
                let openssl = if std::path::Path::new("/usr/bin/openssl").exists() {
                    "/usr/bin/openssl"
                } else {
                    "openssl"
                };
                for t in targets {
                    let Some(row) = rows.iter().find(|r| {
                        r.get(".id").map(String::as_str) == Some(t.as_str())
                            || r.get("name").map(String::as_str) == Some(t.as_str())
                    }) else {
                        return Err(format!("certificate '{t}' not found"));
                    };
                    let id = row.get(".id").cloned().unwrap_or(t.clone());
                    let name = row.get("name").cloned().unwrap_or_else(|| "cert".into());
                    let cn = row
                        .get("common-name")
                        .cloned()
                        .unwrap_or_else(|| name.clone());
                    let bits = row
                        .get("key-size")
                        .cloned()
                        .unwrap_or_else(|| "2048".into());
                    let days = row
                        .get("days-valid")
                        .cloned()
                        .unwrap_or_else(|| "365".into());
                    if !is_plain_name(&name) || !ca_name.as_deref().is_none_or(is_plain_name) {
                        return Err("certificate and CA names must not contain a path".into());
                    }
                    let key_path = certs_dir.join(format!("{name}.key"));
                    let crt_path = certs_dir.join(format!("{name}.crt"));
                    let csr_path = certs_dir.join(format!("{name}.csr"));
                    let subj = format!("/CN={cn}");
                    let mut fp = String::new();
                    if self.backend.backend_name() != "mock" {
                        if let Some(ref ca) = ca_name {
                            let ca_crt = certs_dir.join(format!("{ca}.crt"));
                            let ca_key = certs_dir.join(format!("{ca}.key"));
                            if !ca_crt.exists() || !ca_key.exists() {
                                return Err(format!("CA certificate '{ca}' not signed yet"));
                            }
                            let _ = std::process::Command::new(openssl)
                                .args([
                                    "req",
                                    "-new",
                                    "-newkey",
                                    &format!("rsa:{bits}"),
                                    "-nodes",
                                    "-keyout",
                                    &key_path.to_string_lossy(),
                                    "-out",
                                    &csr_path.to_string_lossy(),
                                    "-subj",
                                    &subj,
                                ])
                                .output();
                            let out = std::process::Command::new(openssl)
                                .args([
                                    "x509",
                                    "-req",
                                    "-in",
                                    &csr_path.to_string_lossy(),
                                    "-CA",
                                    &ca_crt.to_string_lossy(),
                                    "-CAkey",
                                    &ca_key.to_string_lossy(),
                                    "-CAcreateserial",
                                    "-out",
                                    &crt_path.to_string_lossy(),
                                    "-days",
                                    &days,
                                ])
                                .output()
                                .map_err(|e| format!("openssl sign failed: {e}"))?;
                            if !out.status.success() {
                                return Err(format!(
                                    "openssl sign failed: {}",
                                    String::from_utf8_lossy(&out.stderr).trim()
                                ));
                            }
                        } else {
                            let out = std::process::Command::new(openssl)
                                .args([
                                    "req",
                                    "-x509",
                                    "-newkey",
                                    &format!("rsa:{bits}"),
                                    "-nodes",
                                    "-keyout",
                                    &key_path.to_string_lossy(),
                                    "-out",
                                    &crt_path.to_string_lossy(),
                                    "-days",
                                    &days,
                                    "-subj",
                                    &subj,
                                ])
                                .output()
                                .map_err(|e| format!("openssl self-sign failed: {e}"))?;
                            if !out.status.success() {
                                return Err(format!(
                                    "openssl self-sign failed: {}",
                                    String::from_utf8_lossy(&out.stderr).trim()
                                ));
                            }
                        }
                        if let Ok(fp_out) = std::process::Command::new(openssl)
                            .args([
                                "x509",
                                "-in",
                                &crt_path.to_string_lossy(),
                                "-noout",
                                "-fingerprint",
                                "-sha256",
                            ])
                            .output()
                        {
                            let s = String::from_utf8_lossy(&fp_out.stdout);
                            if let Some((_, hex)) = s.split_once('=') {
                                fp = hex.trim().replace(':', "").to_ascii_lowercase();
                            }
                        }
                    } else {
                        fp = format!("mock-sha256-{name}");
                    }
                    let mut upd = BTreeMap::new();
                    upd.insert(
                        "ca".into(),
                        if ca_name.is_none() { "yes" } else { "no" }.into(),
                    );
                    upd.insert("trusted".into(), "yes".into());
                    upd.insert("signed".into(), "yes".into());
                    upd.insert("fingerprint".into(), fp);
                    self.backend.set_generic("certificate", &id, upd)?;
                }
                Ok(CommandOutput::message("Certificate signed successfully.\n"))
            }
            ("certificate", "export-certificate") => {
                // [J-13] Reject unsupported export options and fail if no .crt file was exported
                if let Some(t) = kv.get("type")
                    && !t.eq_ignore_ascii_case("pem")
                    && !t.eq_ignore_ascii_case("crt")
                {
                    return Err(format!(
                        "unsupported certificate export type '{t}'; only PEM (.crt) is supported"
                    ));
                }
                if kv
                    .get("export-passphrase")
                    .is_some_and(|p| !p.trim().is_empty())
                {
                    return Err(
                        "refused: encrypted export-passphrase is not yet supported for certificate export".into(),
                    );
                }
                let rows = self.backend.list_generic("certificate");
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                let certs_dir = self.files_dir.join("certs");
                let mut exported = 0usize;
                for t in targets {
                    let Some(row) = rows.iter().find(|r| {
                        r.get(".id").map(String::as_str) == Some(t.as_str())
                            || r.get("name").map(String::as_str) == Some(t.as_str())
                    }) else {
                        return Err(format!("certificate '{t}' not found"));
                    };
                    let name = row.get("name").cloned().unwrap_or_else(|| "cert".into());
                    if !is_plain_name(&name) {
                        return Err(
                            "certificate name contains a path; remove and recreate it".into()
                        );
                    }
                    let src = certs_dir.join(format!("{name}.crt"));
                    let dst = self.files_dir.join(format!("cert_export_{name}.crt"));
                    if !src.exists() {
                        return Err(format!(
                            "certificate '{name}' has not been signed (missing {})",
                            src.display()
                        ));
                    }
                    std::fs::copy(&src, &dst)
                        .map_err(|e| format!("failed to export certificate '{name}': {e}"))?;
                    exported += 1;
                }
                if exported == 0 {
                    return Err("no matching certificate found to export".into());
                }
                Ok(CommandOutput::message(format!(
                    "Exported {exported} certificate(s) to /rw/files.\n"
                )))
            }
            ("user/active", "print") => {
                let mut rows = Vec::new();
                let mut r = BTreeMap::new();
                r.insert(".id".into(), "*1".into());
                r.insert("name".into(), actor.to_string());
                r.insert("via".into(), "console".into());
                r.insert("address".into(), "127.0.0.1".into());
                r.insert("when".into(), "active".into());
                rows.push(r);
                Ok(CommandOutput {
                    text: format!(
                        " #  NAME     VIA      ADDRESS     WHEN\n 0  {:<8} console  127.0.0.1   active\n",
                        actor
                    ),
                    rows,
                })
            }
            ("ip/dns/cache", "print") => {
                let rows = read_dns_cache_rows(self.backend.list_dns_static());
                let mut lines = vec![
                    "Flags: S - STATIC, N - NEGATIVE".to_string(),
                    " #   NAME                       TYPE  DATA                TTL".to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    let flag = if r.get("static").map(String::as_str) == Some("yes") {
                        "S"
                    } else if r.get("negative").map(String::as_str) == Some("yes") {
                        "N"
                    } else {
                        " "
                    };
                    lines.push(format!(
                        " {:<2} {} {:<26} {:<5} {:<19} {}s",
                        i,
                        flag,
                        r.get("name").map(String::as_str).unwrap_or(""),
                        r.get("type").map(String::as_str).unwrap_or("A"),
                        r.get("data").map(String::as_str).unwrap_or(""),
                        r.get("ttl").map(String::as_str).unwrap_or("0"),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dns/cache", "flush") => {
                let _ = std::fs::write("/run/openros-dns-flush", "1\n");
                let _ = std::fs::write("/run/openros-dns-cache.tsv", "");
                self.bump_revision();
                Ok(CommandOutput::message("DNS cache flushed.\n"))
            }
            ("ip/dns/adlist", "reload") => {
                let rows = self.backend.list_generic("ip/dns/adlist");
                let stats = reload_adlists(
                    &rows,
                    &self.files_dir,
                    self.backend.backend_name() == "mock",
                )?;
                for (id, name_count) in stats {
                    let mut upd = BTreeMap::new();
                    upd.insert("name-count".into(), name_count.to_string());
                    let _ = self.backend.set_generic("ip/dns/adlist", &id, upd);
                }
                self.bump_revision();
                Ok(CommandOutput::message("DNS adlists reloaded.\n"))
            }
            ("ip/dns/adlist", "print") => {
                let mut rows = self.backend.list_generic("ip/dns/adlist");
                let live_stats = read_adlist_stats_map();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   URL/FILE                             NAMES    MATCHES".to_string(),
                ];
                for (i, r) in rows.iter_mut().enumerate() {
                    let id = r.get(".id").cloned().unwrap_or_default();
                    if let Some((nc, mc)) = live_stats.get(&id) {
                        r.insert("name-count".into(), nc.to_string());
                        r.insert("match-count".into(), mc.to_string());
                    }
                    let flag = if r.get("disabled").map(String::as_str) == Some("yes") {
                        "X"
                    } else {
                        " "
                    };
                    let src = r
                        .get("url")
                        .filter(|s| !s.is_empty())
                        .or_else(|| r.get("file").filter(|s| !s.is_empty()))
                        .map(String::as_str)
                        .unwrap_or("");
                    lines.push(format!(
                        " {:<2} {} {:<36} {:<8} {}",
                        i,
                        flag,
                        src,
                        r.get("name-count").map(String::as_str).unwrap_or("0"),
                        r.get("match-count").map(String::as_str).unwrap_or("0"),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("tool/wol", "run") => {
                let mac = kv
                    .get("mac")
                    .or_else(|| positional.first())
                    .ok_or("missing parameter 'mac'")?;
                let iface = kv.get("interface").map(String::as_str);
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(format!(
                        "Sent Wake-on-LAN magic packet to {mac} (mock)\n"
                    )));
                }
                // [J-06] Bind Wake-on-LAN magic packet to the requested interface
                let n = openros_daemons::netwatch::send_wol_magic_packet_on(mac, iface)?;
                Ok(CommandOutput::message(format!(
                    "Sent {n}-byte Wake-on-LAN magic packet to {mac}\n"
                )))
            }
            ("tool/fetch", "run") => {
                let url = kv
                    .get("url")
                    .or_else(|| positional.first())
                    .ok_or("missing parameter 'url'")?;
                validate_http_url(url)?;
                let default_name = url
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("fetched.dat");
                let dst_name = kv
                    .get("dst-path")
                    .map(String::as_str)
                    .unwrap_or(default_name);
                let dst = self.resolve_file_path(dst_name);
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(format!(
                        "Simulated fetch of {url} -> {}\n",
                        dst.display()
                    )));
                }
                if let Some(p) = dst.parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                let curl = if std::path::Path::new("/usr/bin/curl").exists() {
                    "/usr/bin/curl"
                } else {
                    "curl"
                };
                let mut cmd = downloader::command(curl);
                // [J-10] Bound remote fetch time so stalled servers never lock the router indefinitely
                cmd.args([
                    "-q",
                    "-fsSL",
                    "--proto",
                    "=http,https",
                    "--proto-redir",
                    "=http,https",
                    "--connect-timeout",
                    "5",
                    "--max-time",
                    "30",
                ]);
                if kv.get("check-certificate").map(String::as_str) == Some("no") {
                    cmd.arg("-k");
                }
                cmd.arg("--").arg(url);
                let out = downloader::save_stdout(&mut cmd, &dst)
                    .map_err(|e| format!("failed to run {curl}: {e}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "fetch failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                let size = std::fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
                Ok(CommandOutput::message(format!(
                    "  status: finished\n  downloaded: {size} bytes\n  file: {dst_name}\n"
                )))
            }
            ("tool/ip-scan", "run") => {
                let range = kv
                    .get("address-range")
                    .or_else(|| positional.first())
                    .ok_or("usage: /tool ip-scan address-range=192.168.1.0/24")?;
                // [J-09] Scan up to 256 hosts (full /24) and warn clearly when truncated
                let targets = expand_ipv4_scan_targets(range, 256)?;
                let truncated = targets.len() >= 256;
                let mut rows = Vec::new();
                let mut lines = vec![" ADDRESS          MAC-ADDRESS        STATUS".to_string()];
                let arps = self.backend.list_arp();
                let ping_bin = if std::path::Path::new("/bin/ping").exists() {
                    "/bin/ping"
                } else {
                    "ping"
                };
                for ip in targets {
                    let alive = if self.backend.backend_name() == "mock" {
                        false
                    } else {
                        std::process::Command::new(ping_bin)
                            .args(["-c", "1", "-W", "1", &ip])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status()
                            .is_ok_and(|s| s.success())
                    };
                    if alive {
                        let mac = arps
                            .iter()
                            .find(|a| a.address == ip)
                            .map(|a| a.mac_address.clone())
                            .unwrap_or_default();
                        lines.push(format!(" {:<16} {:<18} reachable", ip, mac));
                        let mut r = BTreeMap::new();
                        r.insert("address".into(), ip);
                        r.insert("mac-address".into(), mac);
                        r.insert("status".into(), "reachable".into());
                        rows.push(r);
                    }
                }
                if truncated {
                    lines.push("warning: scan capped at first 256 addresses".to_string());
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("tool/profile", "run" | "print") => {
                let rows = read_proc_profile_rows();
                let mut lines = vec![" NAME                     PID     CPU-TICKS".to_string()];
                for r in &rows {
                    lines.push(format!(
                        " {:<24} {:<7} {}",
                        r.get("name").map(String::as_str).unwrap_or(""),
                        r.get("pid").map(String::as_str).unwrap_or(""),
                        r.get("cpu").map(String::as_str).unwrap_or("0"),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("tool/sniffer", "print") => {
                let saved = self
                    .backend
                    .list_generic("tool/sniffer")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                // [J-08] Verify PID liveness instead of trusting stale pidfiles
                let running = std::fs::read_to_string("/run/openros-sniffer.pid")
                    .ok()
                    .is_some_and(|p| {
                        let pid = p.trim();
                        !pid.is_empty() && std::path::Path::new(&format!("/proc/{pid}")).exists()
                    });
                let iface = saved
                    .get("interface")
                    .cloned()
                    .unwrap_or_else(|| "any".into());
                let file = saved
                    .get("file-name")
                    .cloned()
                    .unwrap_or_else(|| "capture.pcap".into());
                let f_ip = saved.get("filter-ip-address").cloned().unwrap_or_default();
                let f_port = saved.get("filter-port").cloned().unwrap_or_default();
                let mut row = BTreeMap::new();
                row.insert("interface".into(), iface.clone());
                row.insert("file-name".into(), file.clone());
                row.insert("filter-ip-address".into(), f_ip.clone());
                row.insert("filter-port".into(), f_port.clone());
                row.insert("running".into(), if running { "yes" } else { "no" }.into());
                Ok(CommandOutput {
                    text: format!(
                        "          interface: {iface}\n          file-name: {file}\n  filter-ip-address: {f_ip}\n        filter-port: {f_port}\n            running: {}\n",
                        if running { "yes" } else { "no" }
                    ),
                    rows: vec![row],
                })
            }
            ("tool/sniffer", "set") => {
                let mut row = self
                    .backend
                    .list_generic("tool/sniffer")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for (k, v) in &kv {
                    row.insert(k.clone(), v.clone());
                }
                if let Some(id) = row.get(".id").cloned() {
                    row.remove(".id");
                    self.backend.set_generic("tool/sniffer", &id, row)?;
                } else {
                    self.backend.add_generic("tool/sniffer", row)?;
                }
                Ok(CommandOutput::empty())
            }
            ("tool/sniffer", "start") => {
                // [J-08] Refuse a second capture while an existing sniffer PID is alive; reap stale pidfile
                if let Ok(old_pid) = std::fs::read_to_string("/run/openros-sniffer.pid") {
                    let p = old_pid.trim();
                    if !p.is_empty() && std::path::Path::new(&format!("/proc/{p}")).exists() {
                        return Err(format!(
                            "packet sniffer is already running (pid={p}); run /tool sniffer stop first"
                        ));
                    }
                    let _ = std::fs::remove_file("/run/openros-sniffer.pid");
                }
                let saved = self
                    .backend
                    .list_generic("tool/sniffer")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let iface = kv
                    .get("interface")
                    .or_else(|| saved.get("interface"))
                    .cloned()
                    .unwrap_or_else(|| "any".into());
                if iface != "any"
                    && self.backend.backend_name() != "mock"
                    && !std::path::Path::new(&format!("/sys/class/net/{iface}")).exists()
                {
                    return Err(format!("interface '{iface}' does not exist"));
                }
                let fname = kv
                    .get("file-name")
                    .or_else(|| saved.get("file-name"))
                    .cloned()
                    .unwrap_or_else(|| "capture.pcap".into());
                let dst = self.resolve_file_path(&fname);
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(format!(
                        "Sniffer started on {iface} -> {fname} (mock)\n"
                    )));
                }
                if let Some(p) = dst.parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                let tcpdump = if std::path::Path::new("/usr/bin/tcpdump").exists() {
                    "/usr/bin/tcpdump"
                } else {
                    "tcpdump"
                };
                let mut args = vec![
                    "-Z".to_string(),
                    "root".to_string(),
                    "-i".to_string(),
                    iface.clone(),
                    "-U".to_string(),
                    "-w".to_string(),
                    dst.to_string_lossy().to_string(),
                ];
                let mut expr_parts = Vec::new();
                if let Some(ip) = kv
                    .get("filter-ip-address")
                    .or_else(|| saved.get("filter-ip-address"))
                    .filter(|s| !s.is_empty())
                {
                    expr_parts.push(format!("host {ip}"));
                }
                if let Some(p) = kv
                    .get("filter-port")
                    .or_else(|| saved.get("filter-port"))
                    .filter(|s| !s.is_empty())
                {
                    expr_parts.push(format!("port {p}"));
                }
                if let Some(mp) = kv
                    .get("filter-mac-protocol")
                    .or_else(|| saved.get("filter-mac-protocol"))
                    .filter(|s| !s.is_empty())
                {
                    expr_parts.push(format!("ether proto {mp}"));
                }
                if !expr_parts.is_empty() {
                    args.push(expr_parts.join(" and "));
                }
                let child = std::process::Command::new(tcpdump)
                    .args(&args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .map_err(|e| format!("failed to start tcpdump: {e}"))?;
                let _ = std::fs::write("/run/openros-sniffer.pid", child.id().to_string());
                Ok(CommandOutput::message(format!(
                    "Packet sniffer started on {iface} -> {fname} (pid={})\n",
                    child.id()
                )))
            }
            ("tool/sniffer", "stop") => {
                if let Ok(pid) = std::fs::read_to_string("/run/openros-sniffer.pid") {
                    let pid = pid.trim();
                    if !pid.is_empty() {
                        let _ = std::process::Command::new("kill").arg(pid).status();
                    }
                    let _ = std::fs::remove_file("/run/openros-sniffer.pid");
                }
                Ok(CommandOutput::message("Packet sniffer stopped.\n"))
            }
            ("tool/e-mail", "print") => {
                let saved = self
                    .backend
                    .list_generic("tool/e-mail")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut lines = Vec::new();
                for k in ["server", "port", "from", "user", "tls"] {
                    let v = saved.get(k).map(String::as_str).unwrap_or("");
                    lines.push(format!("  {k:>8}: {v}"));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows: vec![saved],
                })
            }
            ("tool/e-mail", "set") => {
                let mut row = self
                    .backend
                    .list_generic("tool/e-mail")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for (k, v) in &kv {
                    row.insert(k.clone(), v.clone());
                }
                if let Some(id) = row.get(".id").cloned() {
                    row.remove(".id");
                    self.backend.set_generic("tool/e-mail", &id, row)?;
                } else {
                    self.backend.add_generic("tool/e-mail", row)?;
                }
                Ok(CommandOutput::empty())
            }
            ("tool/e-mail", "send") => {
                let to = kv.get("to").ok_or("missing parameter 'to'")?;
                let subject = kv
                    .get("subject")
                    .map(String::as_str)
                    .unwrap_or("OpenROS-Rust");
                let body = kv.get("body").map(String::as_str).unwrap_or("");
                let saved = self
                    .backend
                    .list_generic("tool/e-mail")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let server = kv
                    .get("server")
                    .or_else(|| saved.get("server"))
                    .filter(|s| !s.is_empty())
                    .ok_or("missing SMTP server (set via /tool e-mail set server=...)")?;
                let tls_raw = kv
                    .get("tls")
                    .or_else(|| kv.get("start-tls"))
                    .or_else(|| saved.get("tls"))
                    .or_else(|| saved.get("start-tls"))
                    .map(String::as_str)
                    .unwrap_or("no");
                let tls_mode = match tls_raw {
                    "" | "no" | "false" => "no",
                    "yes" | "tls-only" | "true" => "yes",
                    "start-tls" | "starttls" => "start-tls",
                    other => {
                        return Err(format!(
                            "unsupported tls mode '{other}' (expected no, yes, or start-tls)"
                        ));
                    }
                };
                let port = kv
                    .get("port")
                    .or_else(|| saved.get("port"))
                    .filter(|s| !s.is_empty())
                    .map(String::as_str)
                    .unwrap_or(match tls_mode {
                        "yes" => "465",
                        "start-tls" => "587",
                        _ => "25",
                    });
                let from = kv
                    .get("from")
                    .or_else(|| saved.get("from"))
                    .filter(|s| !s.is_empty())
                    .map(String::as_str)
                    .unwrap_or("openros@localhost");
                let user = kv
                    .get("user")
                    .or_else(|| saved.get("user"))
                    .map(String::as_str)
                    .unwrap_or("");
                let password = kv
                    .get("password")
                    .or_else(|| saved.get("password"))
                    .map(String::as_str)
                    .unwrap_or("");
                let cert_verify = kv
                    .get("cert-verify")
                    .or_else(|| saved.get("cert-verify"))
                    .map(String::as_str)
                    == Some("yes");
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(format!(
                        "Simulated e-mail to {to} via {server}:{port} (tls={tls_mode})\n"
                    )));
                }
                let mail_payload =
                    format!("From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\n\r\n{body}\r\n");
                send_mail(&Mail {
                    server,
                    port,
                    implicit_tls: tls_mode == "yes",
                    // [R-03] Require STARTTLS before any AUTH credentials are sent
                    starttls: tls_mode == "start-tls",
                    verify_certificate: cert_verify,
                    from,
                    recipients: &[to],
                    user,
                    password,
                    message: mail_payload.as_bytes(),
                })
                .map_err(|e| format!("SMTP send failed: {e}"))?;
                Ok(CommandOutput::message(format!("E-mail sent to {to}.\n")))
            }
            ("tool/bandwidth-test", "run") => {
                let addr = kv
                    .get("address")
                    .or_else(|| positional.first())
                    .ok_or("usage: /tool bandwidth-test address=<ip> [port=5201] [duration=3]")?;
                let port: u16 = kv.get("port").and_then(|s| s.parse().ok()).unwrap_or(80);
                let duration_s: u64 = kv
                    .get("duration")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(2)
                    .clamp(1, 10);
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(format!(
                        "  status: done\n  address: {addr}:{port}\n  tx-current: 100.0 Mbps\n"
                    )));
                }
                let start = std::time::Instant::now();
                let mut stream = std::net::TcpStream::connect_timeout(
                    &format!("{addr}:{port}")
                        .parse()
                        .map_err(|_| format!("invalid target '{addr}:{port}'"))?,
                    std::time::Duration::from_secs(3),
                )
                .map_err(|e| format!("bandwidth-test connect to {addr}:{port} failed: {e}"))?;
                let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(1)));
                let chunk = vec![0x55u8; 32_768];
                let mut total_bytes = 0u64;
                while start.elapsed().as_secs() < duration_s {
                    use std::io::Write;
                    match stream.write(&chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => total_bytes += n as u64,
                    }
                }
                let elapsed = start.elapsed().as_secs_f64().max(0.001);
                let mbps = (total_bytes as f64 * 8.0) / (elapsed * 1_000_000.0);
                Ok(CommandOutput::message(format!(
                    "      status: done\n     address: {addr}:{port}\n    duration: {:.2}s\n    tx-bytes: {total_bytes}\n  tx-current: {:.2} Mbps\n",
                    elapsed, mbps
                )))
            }
            ("system/reboot" | "system/restart", "run") => {
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message("Rebooting (mock)...\n"));
                }
                let _ = self.persist_if_enabled();
                self.record_log(
                    "system,warning",
                    format!("system reboot initiated by {actor}"),
                );
                trigger_linux_power(true);
                Ok(CommandOutput::message("System is rebooting...\n"))
            }
            ("system/shutdown", "run") => {
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message("Shutting down (mock)...\n"));
                }
                let _ = self.persist_if_enabled();
                self.record_log(
                    "system,warning",
                    format!("system shutdown initiated by {actor}"),
                );
                trigger_linux_power(false);
                Ok(CommandOutput::message("System is shutting down...\n"))
            }
            ("system/package", "print") => {
                let paths = self.package_paths();
                let pkgs = packages::list_system_packages(&paths);
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED, A - AVAILABLE (STAGED)".to_string(),
                    " #    NAME             VERSION          SIZE        SCHEDULED                             BUNDLE".to_string(),
                ];
                for (i, p) in pkgs.iter().enumerate() {
                    let mut flags = String::new();
                    if p.disabled {
                        flags.push('X');
                    }
                    if !p.installed {
                        flags.push('A');
                    }
                    let size_str = if p.size_bytes > 0 {
                        format_disk_size(p.size_bytes)
                    } else {
                        "-".into()
                    };
                    let bundle_str = p.bundle.as_deref().unwrap_or("");
                    lines.push(format!(
                        " {:<2} {:<2} {:<16} {:<16} {:<11} {:<37} {}",
                        i, flags, p.name, p.version, size_str, p.scheduled, bundle_str
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), format!("*P{:X}", i + 1));
                    row.insert("name".into(), p.name.clone());
                    row.insert("version".into(), p.version.clone());
                    row.insert("size".into(), size_str);
                    row.insert(
                        "disabled".into(),
                        if p.disabled { "true" } else { "false" }.into(),
                    );
                    row.insert(
                        "installed".into(),
                        if p.installed { "true" } else { "false" }.into(),
                    );
                    row.insert("scheduled".into(), p.scheduled.clone());
                    row.insert("bundle".into(), bundle_str.into());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("system/package", "find") => {
                let paths = self.package_paths();
                let pkgs = packages::list_system_packages(&paths);
                let mut ids = Vec::new();
                for (i, p) in pkgs.iter().enumerate() {
                    if let Some(name_f) = kv.get("name")
                        && &p.name != name_f
                    {
                        continue;
                    }
                    ids.push(format!("*P{:X}", i + 1));
                }
                Ok(CommandOutput::message(format!("{}\n", ids.join(";"))))
            }
            ("system/package", "enable" | "disable" | "uninstall" | "unschedule") => {
                let paths = self.package_paths();
                let pkgs = packages::list_system_packages(&paths);
                let raw_targets: Vec<String> = if let Some(nums) = kv.get("numbers") {
                    nums.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                } else {
                    positional.clone()
                };
                if raw_targets.is_empty() {
                    return Err(format!(
                        "usage: /system package {verb} <package-name|number>"
                    ));
                }
                let mut msgs = Vec::new();
                for tok in raw_targets {
                    let target_name = if let Ok(idx) = tok.parse::<usize>() {
                        pkgs.get(idx)
                            .map(|p| p.name.clone())
                            .ok_or_else(|| format!("package index '{idx}' out of range"))?
                    } else if let Some(hex) = tok.strip_prefix("*P") {
                        let idx = usize::from_str_radix(hex, 16)
                            .ok()
                            .and_then(|n| n.checked_sub(1))
                            .ok_or_else(|| format!("invalid package id '{tok}'"))?;
                        pkgs.get(idx)
                            .map(|p| p.name.clone())
                            .ok_or_else(|| format!("package id '{tok}' not found"))?
                    } else {
                        tok
                    };
                    let m = packages::schedule_package_action(&paths, &target_name, verb)?;
                    self.record_log("system,info", format!("{actor}: {m}"));
                    msgs.push(m);
                }
                Ok(CommandOutput::message(format!("{}\n", msgs.join("\n"))))
            }
            ("system/package", "apply-changes") => {
                if !self.actor_has_policy(actor, openros_auth::Policy::Write)
                    || !self.actor_has_policy(actor, openros_auth::Policy::Reboot)
                {
                    return Err("not enough permissions".into());
                }
                let older = kv.get("allow-downgrade").is_some_and(|v| v == "yes");
                for name in packages::stage_uploaded_packages(&self.package_paths(), older)? {
                    self.record_log("system,info", format!("{actor} staged package {name}"));
                }
                self.record_log(
                    "system,warning",
                    format!("package changes applied, reboot initiated by {actor}"),
                );
                let _ = self.persist_if_enabled();
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(
                        "Applying changes (mock reboot)...\n",
                    ));
                }
                trigger_linux_power(true);
                Ok(CommandOutput::message("System is rebooting...\n"))
            }
            ("system/package", "downgrade") => {
                let paths = self.package_paths();
                packages::prepare_downgrade(&paths)?;
                self.record_log(
                    "system,warning",
                    format!("system package downgrade initiated by {actor}"),
                );
                let _ = self.persist_if_enabled();
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(
                        "Downgrade scheduled (mock reboot)...\n",
                    ));
                }
                trigger_linux_power(true);
                Ok(CommandOutput::message(
                    "Downgrade scheduled. System is rebooting to previous system.sqfs.bak...\n",
                ))
            }
            ("system/package/update", "print") => {
                let st = self.package_update_state();
                let mut text = format!(
                    "            channel: {}\n  installed-version: {}\n     latest-version: {}\n             status: {}\n               mode: {}\n  check-certificate: {}\n         ip-version: {}\n",
                    st.channel,
                    st.installed_version,
                    st.latest_version,
                    st.status,
                    st.mode,
                    st.check_certificate,
                    st.ip_version,
                );
                if !st.extra_assets.is_empty() {
                    let extras: Vec<&str> = st.extra_assets.keys().map(String::as_str).collect();
                    text.push_str(&format!("     extra-packages: {}\n", extras.join(", ")));
                }
                if !st.changelog.trim().is_empty() {
                    text.push_str("\nChangelog:\n");
                    text.push_str(st.changelog.trim());
                    text.push('\n');
                }
                let mut row = st.to_row();
                row.insert(".id".into(), "*PU1".into());
                Ok(CommandOutput {
                    text,
                    rows: vec![row],
                })
            }
            ("system/package/update", "set") => {
                let mut st = self.package_update_state();
                if let Some(ch) = kv.get("channel") {
                    match ch.as_str() {
                        "long-term" | "stable" | "testing" | "development" => {
                            st.channel = ch.clone();
                        }
                        other => {
                            return Err(format!(
                                "invalid channel '{other}' (expected: long-term, stable, testing, development)"
                            ));
                        }
                    }
                }
                if let Some(m) = kv.get("mode") {
                    match m.as_str() {
                        "https" | "http" => st.mode = m.clone(),
                        other => {
                            return Err(format!("invalid mode '{other}' (expected: https, http)"));
                        }
                    }
                }
                if let Some(cc) = kv.get("check-certificate") {
                    match cc.as_str() {
                        "yes" | "no" | "yes-without-crl" => st.check_certificate = cc.clone(),
                        other => {
                            return Err(format!(
                                "invalid check-certificate '{other}' (expected: yes, no, yes-without-crl)"
                            ));
                        }
                    }
                }
                if let Some(iv) = kv.get("ip-version") {
                    match iv.as_str() {
                        "auto" | "ipv4" | "ipv6" => st.ip_version = iv.clone(),
                        other => {
                            return Err(format!(
                                "invalid ip-version '{other}' (expected: auto, ipv4, ipv6)"
                            ));
                        }
                    }
                }
                self.save_package_update_state(&st)?;
                Ok(CommandOutput::empty())
            }
            ("system/package/update", "check-for-updates") => {
                let mut st = self.package_update_state();
                let res = packages::check_for_updates(&mut st);
                let _ = self.save_package_update_state(&st);
                let _ = self.persist_if_enabled();
                match res {
                    Ok(_) => {
                        let mut text = format!(
                            "            channel: {}\n  installed-version: {}\n     latest-version: {}\n             status: {}\n",
                            st.channel, st.installed_version, st.latest_version, st.status
                        );
                        if !st.changelog.trim().is_empty() {
                            text.push_str("\nChangelog:\n");
                            text.push_str(st.changelog.trim());
                            text.push('\n');
                        }
                        Ok(CommandOutput {
                            text,
                            rows: vec![st.to_row()],
                        })
                    }
                    Err(e) => Err(e),
                }
            }
            ("system/package/update", "download") => {
                let paths = self.package_paths();
                let mut st = self.package_update_state();
                let target_pkg = kv
                    .get("package")
                    .or_else(|| positional.first())
                    .map(String::as_str);
                let res = match target_pkg {
                    Some(pkg) if pkg != "routeros" => {
                        packages::download_extra_package(&paths, &mut st, pkg)
                    }
                    _ => packages::download_update(&paths, &mut st),
                };
                let _ = self.save_package_update_state(&st);
                let _ = self.persist_if_enabled();
                match res {
                    Ok(saved) => {
                        self.record_log(
                            "system,info",
                            format!(
                                "{actor} downloaded package {} -> {}",
                                target_pkg.unwrap_or(&st.latest_version),
                                saved.display()
                            ),
                        );
                        Ok(CommandOutput::message(format!(
                            "            channel: {}\n  installed-version: {}\n     latest-version: {}\n             status: {}\n               file: {}\n",
                            st.channel,
                            st.installed_version,
                            st.latest_version,
                            st.status,
                            saved.display()
                        )))
                    }
                    Err(e) => Err(e),
                }
            }
            ("system/package/update", "install") => {
                let paths = self.package_paths();
                let mut st = self.package_update_state();
                let target_pkg = kv
                    .get("package")
                    .or_else(|| positional.first())
                    .map(String::as_str);
                if let Some(pkg) = target_pkg
                    && pkg != "routeros"
                {
                    if let Err(e) = packages::download_extra_package(&paths, &mut st, pkg) {
                        let _ = self.save_package_update_state(&st);
                        return Err(e);
                    }
                    let _ = self.save_package_update_state(&st);
                } else {
                    // Check if an upgrade package is already staged in upgrade_dir or files_dir
                    let has_staged = packages::list_system_packages(&paths)
                        .iter()
                        // Only the upgrade directory is installed from; an upload still
                        // in the files directory needs apply-changes first.
                        .any(|p| {
                            let staged = p.staged_path.as_ref();
                            !p.installed
                                && staged.is_some_and(|s| s.starts_with(&paths.upgrade_dir))
                        });
                    if !has_staged {
                        if let Err(e) = packages::download_update(&paths, &mut st) {
                            let _ = self.save_package_update_state(&st);
                            return Err(e);
                        }
                        let _ = self.save_package_update_state(&st);
                    }
                }
                let _ = self.persist_if_enabled();
                self.record_log(
                    "system,warning",
                    format!("system package upgrade install reboot initiated by {actor}"),
                );
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(
                        "Package update staged; rebooting (mock)...\n",
                    ));
                }
                trigger_linux_power(true);
                Ok(CommandOutput::message(
                    "Update staged. System is rebooting to apply package upgrade...\n",
                ))
            }
            ("tool/proxy-lb", "print" | "status") => {
                let saved = self
                    .backend
                    .list_generic("tool/proxy-lb")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let enabled = saved.get("enabled").map(String::as_str).unwrap_or("no");
                let maxconn = saved.get("maxconn").map(String::as_str).unwrap_or("4096");
                let mode = saved.get("mode").map(String::as_str).unwrap_or("http");
                let cfg_path = proxy_lb::config_path_for(&self.files_dir);
                let st = if self.backend.backend_name() == "mock" {
                    if enabled == "yes" {
                        "running (mock)".into()
                    } else {
                        "stopped".into()
                    }
                } else {
                    proxy_lb::status_summary()
                };
                let mut row = BTreeMap::new();
                row.insert(".id".into(), "*PLB1".into());
                row.insert("enabled".into(), enabled.into());
                row.insert("maxconn".into(), maxconn.into());
                row.insert("mode".into(), mode.into());
                row.insert("status".into(), st.clone());
                row.insert("config-file".into(), cfg_path.display().to_string());
                let text = format!(
                    "      enabled: {enabled}\n      maxconn: {maxconn}\n         mode: {mode}\n       status: {st}\n  config-file: {}\n",
                    cfg_path.display()
                );
                Ok(CommandOutput {
                    text,
                    rows: vec![row],
                })
            }
            ("tool/proxy-lb", "set") => {
                let mut fields = self
                    .backend
                    .list_generic("tool/proxy-lb")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for (k, v) in kv {
                    fields.insert(k, v);
                }
                let existing = self.backend.list_generic("tool/proxy-lb");
                if let Some(id) = existing.first().and_then(|r| r.get(".id")).cloned() {
                    self.backend.set_generic("tool/proxy-lb", &id, fields)?;
                } else {
                    let _ = self.backend.add_generic("tool/proxy-lb", fields)?;
                }
                if self.backend.backend_name() != "mock" {
                    let s = self
                        .backend
                        .list_generic("tool/proxy-lb")
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    let fe = self.backend.list_generic("tool/proxy-lb/frontend");
                    let be = self.backend.list_generic("tool/proxy-lb/backend");
                    let cfg = proxy_lb::render_haproxy_cfg(&s, &fe, &be);
                    let en = s.get("enabled").map(String::as_str) == Some("yes");
                    let path = proxy_lb::config_path_for(&self.files_dir);
                    let _ = proxy_lb::write_and_reload(&path, &cfg, en);
                }
                Ok(CommandOutput::empty())
            }
            ("tool/proxy-lb", "apply" | "reload") => {
                let s = self
                    .backend
                    .list_generic("tool/proxy-lb")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let fe = self.backend.list_generic("tool/proxy-lb/frontend");
                let be = self.backend.list_generic("tool/proxy-lb/backend");
                let cfg = proxy_lb::render_haproxy_cfg(&s, &fe, &be);
                let en = s.get("enabled").map(String::as_str) == Some("yes");
                let path = proxy_lb::config_path_for(&self.files_dir);
                let msg = if self.backend.backend_name() == "mock" {
                    format!("Rendered {} bytes of haproxy.cfg (mock)\n", cfg.len())
                } else {
                    format!("{}\n", proxy_lb::write_and_reload(&path, &cfg, en)?)
                };
                self.record_log(
                    "system,info",
                    format!("{actor}: proxy-lb apply: {}", msg.trim()),
                );
                Ok(CommandOutput::message(msg))
            }
            ("tool/proxy-lb/frontend", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields
                    .entry("bind-address".into())
                    .or_insert_with(|| "*".into());
                fields
                    .entry("bind-port".into())
                    .or_insert_with(|| "8080".into());
                fields.entry("mode".into()).or_insert_with(|| "http".into());
                fields
                    .entry("default-backend".into())
                    .or_insert_with(String::new);
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("tool/proxy-lb/frontend", fields)?;
                Ok(ret_output(id))
            }
            ("tool/proxy-lb/backend", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.entry("mode".into()).or_insert_with(|| "http".into());
                fields
                    .entry("balance".into())
                    .or_insert_with(|| "roundrobin".into());
                fields.entry("servers".into()).or_insert_with(String::new);
                fields.entry("check".into()).or_insert_with(|| "yes".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("tool/proxy-lb/backend", fields)?;
                Ok(ret_output(id))
            }
            ("disk", "print") => {
                let disks = if self.backend.backend_name() == "mock" {
                    Vec::new()
                } else {
                    openros_sys::discover_block_disks()
                };
                let mut rows = Vec::new();
                let mut lines = vec![
                    " #  SLOT        DEVICE          TYPE         SIZE       FS        LABEL          MOUNT        MODEL".to_string(),
                ];
                for (i, d) in disks.iter().enumerate() {
                    let size_str = format_disk_size(d.size_bytes);
                    lines.push(format!(
                        " {:<2} {:<11} {:<15} {:<12} {:<10} {:<9} {:<14} {:<12} {}",
                        i,
                        d.slot,
                        d.device,
                        d.interface,
                        size_str,
                        if d.fs.is_empty() { "-" } else { &d.fs },
                        if d.label.is_empty() { "-" } else { &d.label },
                        if d.mount_point.is_empty() {
                            "-"
                        } else {
                            &d.mount_point
                        },
                        d.model,
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), format!("*D{:X}", i + 1));
                    row.insert("slot".into(), d.slot.clone());
                    row.insert("device".into(), d.device.clone());
                    row.insert("type".into(), d.interface.clone());
                    row.insert("model".into(), d.model.clone());
                    row.insert("size".into(), size_str);
                    row.insert("fs".into(), d.fs.clone());
                    row.insert("label".into(), d.label.clone());
                    row.insert("mount-point".into(), d.mount_point.clone());
                    rows.push(row);
                }
                if disks.is_empty() {
                    lines.push(" (no block storage disks detected)".to_string());
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("system/reset-configuration", "run") => {
                let mut fresh = openros_sys::MockBackend::new().snapshot();
                fresh.identity = "OpenROS".into();
                fresh.default_firewall_pending = true;
                fresh.management_tls_only = true;
                fresh.interfaces = self.backend.list_interfaces();
                let fresh = cloud_init::with_default_firewall(fresh)?;
                self.backend.restore(fresh)?;
                self.resync_all_services();
                self.bump_revision();
                self.persist_if_enabled()?;
                self.record_log("system,warning", format!("configuration reset by {actor}"));
                Ok(CommandOutput::message(
                    "Configuration reset to factory defaults.\n",
                ))
            }
            ("system/backup", "save") => {
                let raw_name = kv
                    .get("name")
                    .or_else(|| positional.first())
                    .cloned()
                    .unwrap_or_else(|| format!("{}.backup", self.backend.identity()));
                let file_name = if raw_name.ends_with(".backup") {
                    raw_name
                } else {
                    format!("{raw_name}.backup")
                };
                let (secret, mode) = match kv.get("password").filter(|p| !p.is_empty()) {
                    Some(pw) => (
                        pw.as_bytes().to_vec(),
                        openros_backup::BackupMode::PortablePassphrase,
                    ),
                    None => (
                        self.device_backup_key()?,
                        openros_backup::BackupMode::DeviceKey,
                    ),
                };
                let _ = std::fs::create_dir_all(&self.files_dir);
                if !is_plain_name(&file_name) {
                    return Err("backup name must not contain a path".into());
                }
                let path = self.files_dir.join(&file_name);
                openros_backup::save_backup(&path, &self.backend.snapshot(), &secret, mode)?;
                self.record_log("system,info", format!("saved backup '{file_name}'"));
                Ok(CommandOutput::message(format!(
                    "Saved backup to {file_name}\n"
                )))
            }
            ("system/backup", "verify") => {
                let raw_name = kv
                    .get("name")
                    .or_else(|| positional.first())
                    .ok_or("missing parameter 'name'")?;
                let path = self.resolve_file_path(raw_name);
                let secret = match kv.get("password").filter(|p| !p.is_empty()) {
                    Some(p) => p.as_bytes().to_vec(),
                    None => self.device_backup_key()?,
                };
                let meta = openros_backup::verify_backup(&path, &secret)?;
                Ok(CommandOutput::message(format!(
                    "Backup OK: identity={}, mode={:?}, bytes={}\n",
                    meta.identity, meta.mode, meta.payload_bytes
                )))
            }
            ("system/backup", "load") => {
                let raw_name = kv
                    .get("name")
                    .or_else(|| positional.first())
                    .ok_or("missing parameter 'name'")?;
                let path = self.resolve_file_path(raw_name);
                let secret = match kv.get("password").filter(|p| !p.is_empty()) {
                    Some(p) => p.as_bytes().to_vec(),
                    None => self.device_backup_key()?,
                };
                let snap = openros_backup::load_backup(&path, &secret).map_err(|e| {
                    let legacy = openros_backup::LEGACY_DEVICE_SECRET;
                    if !kv.contains_key("password")
                        && openros_backup::verify_backup(&path, legacy).is_ok()
                    {
                        format!(
                            "this backup was made by an older release that used a fixed password; \
                             load it with password={}, then save a new backup and remove the old one",
                            String::from_utf8_lossy(legacy)
                        )
                    } else {
                        e
                    }
                })?;
                self.backend.restore(snap)?;
                // [H-11] Clear undo/redo history after full backup load so /undo cannot wipe restored state
                self.history.clear();
                self.resync_all_services();
                self.bump_revision();
                self.persist_if_enabled()?;
                self.record_log("system,info", format!("loaded backup '{raw_name}'"));
                self.warn_unsafe_names();
                self.bump_revision();
                self.persist_if_enabled()?;
                self.record_log("system,info", format!("loaded backup '{raw_name}'"));
                Ok(CommandOutput::message(format!(
                    "Backup '{raw_name}' restored.\n"
                )))
            }
            ("system/history", "print") => {
                // [H-17] Expose live ChangeHistory entries for /system history print
                let descs = self.history.undo_descriptions();
                let mut rows = Vec::new();
                let mut lines = vec![" #   ACTION".to_string()];
                for (i, d) in descs.iter().enumerate() {
                    lines.push(format!(" {:<3} {}", i, d));
                    let mut r = BTreeMap::new();
                    r.insert(".id".into(), format!("*{i}"));
                    r.insert("action".into(), d.clone());
                    rows.push(r);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("log", "print") => {
                let mut rows = Vec::new();
                let mut lines = Vec::new();
                for entry in &self.logs {
                    lines.push(format!(
                        " {} {:<20} {}",
                        entry.time, entry.topics, entry.message
                    ));
                    let mut row = BTreeMap::new();
                    row.insert("time".into(), entry.time.clone());
                    row.insert("topics".into(), entry.topics.clone());
                    row.insert("message".into(), entry.message.clone());
                    rows.push(row);
                }
                if self.backend.backend_name() != "mock" {
                    let (_, dlines) = Self::read_log_tail("/run/openrosd.log", 32 * 1024, 60);
                    for (_, msg) in dlines {
                        if msg.starts_with("openros-winbox: WinBox [") {
                            continue;
                        }
                        let topic = if msg.contains("winbox") {
                            "winbox,info"
                        } else if msg.contains("error") || msg.contains("failed") {
                            "system,error"
                        } else {
                            "system,daemon"
                        };
                        lines.push(format!(" daemon   {:<20} {}", topic, msg));
                        let mut row = BTreeMap::new();
                        row.insert("time".into(), "daemon".into());
                        row.insert("topics".into(), topic.into());
                        row.insert("message".into(), msg);
                        rows.push(row);
                    }
                    let (_, ilines) = Self::read_log_tail("/run/openros-ipsec.log", 16 * 1024, 40);
                    for (_, msg) in ilines {
                        lines.push(format!(" ipsec    {:<20} {}", "ipsec,info", msg));
                        let mut row = BTreeMap::new();
                        row.insert("time".into(), "ipsec".into());
                        row.insert("topics".into(), "ipsec,info".into());
                        row.insert("message".into(), msg);
                        rows.push(row);
                    }
                    let (_, slines) = Self::read_log_tail("/run/openros-syslog.log", 32 * 1024, 60);
                    for (_, msg) in slines {
                        let topic = if msg.contains("pppoe") {
                            "pppoe,info"
                        } else if msg.contains("xl2tpd") {
                            "l2tp,info"
                        } else if msg.contains("pptp") {
                            "pptp,info"
                        } else if msg.contains("pppd") || msg.contains("openvpn") {
                            "ppp,info"
                        } else if msg.contains("dhcp") || msg.contains("udhcpc") {
                            "dhcp,info"
                        } else if msg.contains("bird") || msg.contains("bgp") {
                            "bgp,info"
                        } else if msg.contains("charon") || msg.contains("ipsec") {
                            "ipsec,info"
                        } else {
                            "system,info"
                        };
                        lines.push(format!(" syslog   {:<20} {}", topic, msg));
                        let mut row = BTreeMap::new();
                        row.insert("time".into(), "syslog".into());
                        row.insert("topics".into(), topic.into());
                        row.insert("message".into(), msg);
                        rows.push(row);
                    }
                    if let Ok(out) = std::process::Command::new("dmesg").output() {
                        let raw = String::from_utf8_lossy(&out.stdout);
                        let tail: Vec<&str> = raw.lines().rev().take(15).collect();
                        for line in tail.into_iter().rev() {
                            let msg = line.trim();
                            if !msg.is_empty() {
                                lines.push(format!(" kernel   {:<20} {}", "system,kernel", msg));
                                let mut row = BTreeMap::new();
                                row.insert("time".into(), "kernel".into());
                                row.insert("topics".into(), "system,kernel".into());
                                row.insert("message".into(), msg.to_string());
                                rows.push(row);
                            }
                        }
                    }
                }
                Ok(CommandOutput {
                    text: if lines.is_empty() {
                        String::new()
                    } else {
                        format!("{}\n", lines.join("\n"))
                    },
                    rows,
                })
            }
            ("file", "print") => {
                let _ = std::fs::create_dir_all(&self.files_dir);
                let mut entries: Vec<(String, String, u64, u32)> = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&self.files_dir) {
                    for ent in rd.flatten() {
                        let name = ent.file_name().to_string_lossy().to_string();
                        if name.starts_with('.') {
                            continue;
                        }
                        if let Ok(meta) = ent.metadata() {
                            let ftype = if meta.is_dir() {
                                "directory"
                            } else if name.ends_with(".backup") {
                                "backup"
                            } else if name.ends_with(".rsc") {
                                "script"
                            } else if name.ends_with(".orospkg") || name.ends_with(".npk") {
                                "package"
                            } else {
                                "file"
                            };
                            let mtime = meta
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
                                .unwrap_or(0);
                            entries.push((name, ftype.into(), meta.len(), mtime));
                        }
                    }
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                let mut rows = Vec::new();
                let mut lines = vec![" #  NAME                       TYPE       SIZE".to_string()];
                for (i, (name, ftype, size, mtime)) in entries.iter().enumerate() {
                    lines.push(format!(" {:<2} {:<26} {:<10} {}", i, name, ftype, size));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), name.clone());
                    row.insert("name".into(), name.clone());
                    row.insert("type".into(), ftype.clone());
                    row.insert("size".into(), size.to_string());
                    row.insert("mtime".into(), mtime.to_string());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("file", "remove") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    let safe_name = std::path::Path::new(&t)
                        .file_name()
                        .ok_or_else(|| format!("invalid file name '{t}'"))?;
                    let path = self.files_dir.join(safe_name);
                    std::fs::remove_file(&path)
                        .map_err(|e| format!("failed to remove '{}': {e}", t))?;
                }
                Ok(CommandOutput::empty())
            }

            // ---- 4G/5G WWAN / LTE interfaces & APN profiles ----
            ("interface/lte", "print") => {
                let (rows, _modems) = self.merged_lte_rows();
                let mut lines = vec![
                    "Flags: R - RUNNING; X - DISABLED".to_string(),
                    " #  FLAGS NAME   MODEL                     VID:PID   GEN       DRIVER     NETDEV    CTRL             APN"
                        .to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    let mut flags = String::new();
                    if r.get("running").map(String::as_str) == Some("yes") {
                        flags.push('R');
                    }
                    if r.get("disabled").map(String::as_str) == Some("yes") {
                        flags.push('X');
                    }
                    lines.push(format!(
                        " {:<2} {:<5} {:<6} {:<25} {:<9} {:<9} {:<10} {:<9} {:<16} {}",
                        i,
                        flags,
                        r.get("name").map(String::as_str).unwrap_or(""),
                        r.get("model").map(String::as_str).unwrap_or(""),
                        r.get("vid-pid").map(String::as_str).unwrap_or("-"),
                        r.get("generation").map(String::as_str).unwrap_or("-"),
                        r.get("driver").map(String::as_str).unwrap_or("-"),
                        r.get("netdev").map(String::as_str).unwrap_or("-"),
                        r.get("control-port").map(String::as_str).unwrap_or("-"),
                        r.get("apn-profile")
                            .map(String::as_str)
                            .unwrap_or("default"),
                    ));
                }
                if rows.is_empty() {
                    lines.push(
                        " (no 4G/5G LTE modems detected; run /system i2c m2-power action=discover if using an M.2 slot)"
                            .into(),
                    );
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/lte", "monitor") => {
                let (_, modems) = self.merged_lte_rows();
                let target = kv
                    .get("numbers")
                    .or_else(|| kv.get("name"))
                    .or_else(|| positional.first())
                    .map(String::as_str);
                let modem = select_wwan_modem(&modems, target).ok_or_else(|| {
                    "no 4G/5G LTE modem detected (run /system i2c m2-power action=discover or /interface lte m2-power-on)"
                        .to_string()
                })?;
                let st = openros_sys::wwan::query_modem_status(modem);
                let mut row = BTreeMap::new();
                row.insert("name".into(), modem.name.clone());
                row.insert("model".into(), modem.model.clone());
                row.insert("vid-pid".into(), modem.vid_pid());
                row.insert("generation".into(), modem.generation.clone());
                row.insert("driver".into(), modem.driver.clone());
                row.insert(
                    "netdev".into(),
                    st.netdev.clone().unwrap_or_else(|| "-".into()),
                );
                row.insert(
                    "link-up".into(),
                    if st.link_up { "yes" } else { "no" }.into(),
                );
                if let Some(ip) = &st.ipv4_address {
                    row.insert("ipv4-address".into(), ip.clone());
                }
                row.insert("registration".into(), st.registration.clone());
                if let Some(op) = &st.operator {
                    row.insert("operator".into(), op.clone());
                }
                if let Some(rat) = &st.access_tech {
                    row.insert("access-tech".into(), rat.clone());
                }
                if let Some(rssi) = st.rssi_dbm {
                    row.insert("rssi-dbm".into(), rssi.to_string());
                }
                if let Some(rsrp) = st.rsrp_dbm {
                    row.insert("rsrp-dbm".into(), rsrp.to_string());
                }
                if let Some(sinr) = &st.sinr_db {
                    row.insert("sinr-db".into(), sinr.clone());
                }
                if !st.raw_detail.is_empty() {
                    row.insert("detail".into(), st.raw_detail.clone());
                }
                let mut lines = vec![
                    format!("          name: {}", modem.name),
                    format!("         model: {} ({})", modem.model, modem.vid_pid()),
                    format!("    generation: {}", modem.generation),
                    format!("        driver: {}", modem.driver),
                    format!("        netdev: {}", st.netdev.as_deref().unwrap_or("-")),
                    format!("       link-up: {}", if st.link_up { "yes" } else { "no" }),
                    format!(
                        "  ipv4-address: {}",
                        st.ipv4_address.as_deref().unwrap_or("-")
                    ),
                    format!("  registration: {}", st.registration),
                ];
                if let Some(op) = &st.operator {
                    lines.push(format!("      operator: {op}"));
                }
                if let Some(rat) = &st.access_tech {
                    lines.push(format!("   access-tech: {rat}"));
                }
                if let Some(rssi) = st.rssi_dbm {
                    lines.push(format!("          rssi: {rssi} dBm"));
                }
                if let Some(rsrp) = st.rsrp_dbm {
                    lines.push(format!("          rsrp: {rsrp} dBm"));
                }
                if let Some(sinr) = &st.sinr_db {
                    lines.push(format!("          sinr: {sinr} dB"));
                }
                if !st.raw_detail.is_empty() {
                    lines.push(format!("        detail: {}", st.raw_detail));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows: vec![row],
                })
            }
            ("interface/lte", "set" | "enable" | "disable") => {
                let (merged_rows, modems) = self.merged_lte_rows();
                let target = kv
                    .get("numbers")
                    .or_else(|| kv.get("name"))
                    .or_else(|| positional.first())
                    .map(String::as_str);
                let lte_name = resolve_lte_target_name(&merged_rows, target);
                let saved_list = self.backend.list_generic("interface/lte");
                let existing = saved_list
                    .into_iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(lte_name.as_str()));
                let mut row = existing.clone().unwrap_or_default();
                let existing_id = row.remove(".id");
                row.insert("name".into(), lte_name.clone());

                if let Some(apn_name) = kv.get("apn-profile") {
                    let apn_name = apn_name.trim();
                    let all_apns = self.list_lte_apn_rows();
                    if !all_apns
                        .iter()
                        .any(|r| r.get("name").map(String::as_str) == Some(apn_name))
                    {
                        return Err(format!(
                            "unknown LTE APN profile '{apn_name}' (add it with /interface lte apn add name={apn_name} apn=...)"
                        ));
                    }
                    row.insert("apn-profile".into(), apn_name.into());
                } else if !row.contains_key("apn-profile") {
                    row.insert("apn-profile".into(), "default".into());
                }

                if let Some(auto_fcc) = parse_bool_flag_opt(kv.get("auto-fcc-unlock"))? {
                    row.insert(
                        "auto-fcc-unlock".into(),
                        if auto_fcc { "yes" } else { "no" }.into(),
                    );
                } else if !row.contains_key("auto-fcc-unlock") {
                    row.insert("auto-fcc-unlock".into(), "yes".into());
                }

                let disabled = match verb {
                    "enable" => false,
                    "disable" => true,
                    _ => match parse_bool_flag_opt(kv.get("disabled"))? {
                        Some(b) => b,
                        None => row.get("disabled").map(String::as_str) == Some("yes"),
                    },
                };
                row.insert(
                    "disabled".into(),
                    if disabled { "yes" } else { "no" }.into(),
                );

                if let Some(id) = existing_id {
                    self.backend
                        .set_generic("interface/lte", &id, row.clone())?;
                } else {
                    self.backend.add_generic("interface/lte", row.clone())?;
                }

                let mut action_note = String::new();
                if self.backend.backend_name() != "mock"
                    && let Some(modem) = select_wwan_modem(&modems, Some(&lte_name))
                {
                    if disabled {
                        match openros_sys::wwan::disconnect_modem(modem) {
                            Ok(msg) => action_note = format!(" ({msg})"),
                            Err(err) => action_note = format!(" (disconnect warning: {err})"),
                        }
                    } else {
                        let auto_fcc = row.get("auto-fcc-unlock").map(String::as_str) != Some("no");
                        if auto_fcc && modem.fcc_unlock != openros_sys::wwan::FccUnlockMethod::None
                        {
                            let _ = openros_sys::wwan::fcc_unlock_modem(modem);
                        }
                        let apn_name = row
                            .get("apn-profile")
                            .map(String::as_str)
                            .unwrap_or("default");
                        let apn_cfg = self.resolve_lte_apn_config(apn_name);
                        match openros_sys::wwan::connect_modem(modem, &apn_cfg) {
                            Ok(msg) => action_note = format!(" ({msg})"),
                            Err(err) => action_note = format!(" (connect warning: {err})"),
                        }
                    }
                }
                let state_s = if disabled { "disabled" } else { "enabled" };
                Ok(CommandOutput {
                    text: format!(
                        "lte interface '{lte_name}' {state_s} (apn-profile={}){action_note}\n",
                        row.get("apn-profile")
                            .map(String::as_str)
                            .unwrap_or("default")
                    ),
                    rows: vec![row],
                })
            }
            ("interface/lte", "fcc-unlock") => {
                let (_, modems) = self.merged_lte_rows();
                let target = kv
                    .get("numbers")
                    .or_else(|| kv.get("name"))
                    .or_else(|| positional.first())
                    .map(String::as_str);
                let modem = select_wwan_modem(&modems, target)
                    .ok_or_else(|| "no 4G/5G LTE modem detected for FCC unlock".to_string())?;
                let report = openros_sys::wwan::fcc_unlock_modem(modem)?;
                let mut row = BTreeMap::new();
                row.insert("name".into(), modem.name.clone());
                row.insert("model".into(), report.modem_model.clone());
                row.insert("control-port".into(), report.control_port.clone());
                row.insert("method".into(), report.method.as_str().into());
                row.insert(
                    "unlocked".into(),
                    if report.unlocked { "yes" } else { "no" }.into(),
                );
                row.insert("commands".into(), report.commands_run.join("; "));
                row.insert("output".into(), report.output.clone());
                Ok(CommandOutput {
                    text: format!(
                        "FCC unlock {} on {} ({}, method={}): {}\n",
                        if report.unlocked {
                            "succeeded"
                        } else {
                            "completed"
                        },
                        report.modem_model,
                        report.control_port,
                        report.method,
                        if report.output.is_empty() {
                            "ok"
                        } else {
                            report.output.as_str()
                        }
                    ),
                    rows: vec![row],
                })
            }
            ("interface/lte", "m2-power-on") => {
                let existing = self
                    .backend
                    .list_generic("system/i2c/m2-power")
                    .into_iter()
                    .next();
                let base_cfg = existing
                    .as_ref()
                    .and_then(|r| m2_power_config_from_row(r).ok().map(|(_, c)| c));
                let cfg = parse_m2_power_config_from_kv(&kv, base_cfg.as_ref())?;
                let report = openros_sys::i2c::apply_m2_power_on(&cfg)?;
                let (mut text, power_row) = format_m2_power_report(&report, false);
                let modems = openros_sys::wwan::discover_modems();
                let mut rows = vec![power_row];
                if modems.is_empty() {
                    text.push_str(
                        "discovered modems: none yet (verify BIOS LTE/M.2 settings or wait a few seconds and run /interface lte print)\n",
                    );
                } else {
                    text.push_str(&format!("discovered {} modem(s):\n", modems.len()));
                    for m in &modems {
                        text.push_str(&format!(
                            "  {} — {} ({}) driver={} netdev={}\n",
                            m.name,
                            m.model,
                            m.vid_pid(),
                            m.driver,
                            m.netdev.as_deref().unwrap_or("-")
                        ));
                        let mut mr = BTreeMap::new();
                        mr.insert("name".into(), m.name.clone());
                        mr.insert("model".into(), m.model.clone());
                        mr.insert("vid-pid".into(), m.vid_pid());
                        mr.insert("driver".into(), m.driver.clone());
                        mr.insert(
                            "netdev".into(),
                            m.netdev.clone().unwrap_or_else(|| "-".into()),
                        );
                        rows.push(mr);
                    }
                }
                Ok(CommandOutput { text, rows })
            }
            ("interface/lte/apn", "print") => {
                let mut rows = self.list_lte_apn_rows();
                for r in &mut rows {
                    r.retain(|k, _| !is_secret_param_key(k));
                }
                let mut lines = vec![
                    " #  NAME             APN                      IP-TYPE  AUTH   PEER-DNS  DEF-ROUTE"
                        .to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<16} {:<24} {:<8} {:<6} {:<9} {}",
                        i,
                        r.get("name").map(String::as_str).unwrap_or(""),
                        r.get("apn").map(String::as_str).unwrap_or(""),
                        r.get("ip-type").map(String::as_str).unwrap_or("ipv4"),
                        r.get("authentication")
                            .map(String::as_str)
                            .unwrap_or("none"),
                        r.get("use-peer-dns").map(String::as_str).unwrap_or("yes"),
                        r.get("add-default-route")
                            .map(String::as_str)
                            .unwrap_or("yes"),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/lte/apn", "add") => {
                let name = kv
                    .get("name")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .ok_or("usage: /interface lte apn add name=<profile> apn=<apn> [ip-type=ipv4|ipv6|ipv4v6] [authentication=none|pap|chap]")?;
                let all_apns = self.list_lte_apn_rows();
                if all_apns
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some(name))
                {
                    return Err(format!("LTE APN profile '{name}' already exists"));
                }
                let apn = kv
                    .get("apn")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("internet");
                let ip_type =
                    validate_lte_ip_type(kv.get("ip-type").map(String::as_str).unwrap_or("ipv4"))?;
                let auth = validate_lte_auth(
                    kv.get("authentication")
                        .map(String::as_str)
                        .unwrap_or("none"),
                )?;
                let use_peer_dns = parse_bool_flag_opt(kv.get("use-peer-dns"))?.unwrap_or(true);
                let add_def_route =
                    parse_bool_flag_opt(kv.get("add-default-route"))?.unwrap_or(true);
                let mut row = BTreeMap::new();
                row.insert("name".into(), name.into());
                row.insert("apn".into(), apn.into());
                row.insert("ip-type".into(), ip_type.into());
                row.insert("authentication".into(), auth.into());
                row.insert("user".into(), kv.get("user").cloned().unwrap_or_default());
                row.insert(
                    "password".into(),
                    kv.get("password").cloned().unwrap_or_default(),
                );
                row.insert(
                    "use-peer-dns".into(),
                    if use_peer_dns { "yes" } else { "no" }.into(),
                );
                row.insert(
                    "add-default-route".into(),
                    if add_def_route { "yes" } else { "no" }.into(),
                );
                let id = self.backend.add_generic("interface/lte/apn", row.clone())?;
                row.retain(|k, _| !is_secret_param_key(k));
                row.insert(".id".into(), id);
                Ok(CommandOutput {
                    text: String::new(),
                    rows: vec![row],
                })
            }
            ("interface/lte/apn", "set") => {
                let all_apns = self.list_lte_apn_rows();
                let sel = kv
                    .get("numbers")
                    .or_else(|| positional.first())
                    .or_else(|| kv.get("name"))
                    .map(String::as_str)
                    .ok_or("usage: /interface lte apn set <number|name> [apn=...] [ip-type=...] [authentication=...]")?;
                let existing = resolve_apn_row(&all_apns, sel)
                    .ok_or_else(|| format!("LTE APN profile '{sel}' not found"))?;
                let target_name = existing
                    .get("name")
                    .cloned()
                    .unwrap_or_else(|| "default".into());
                let mut row = existing.clone();
                let saved_id = self
                    .backend
                    .list_generic("interface/lte/apn")
                    .into_iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(target_name.as_str()))
                    .and_then(|r| r.get(".id").cloned());
                row.remove(".id");

                if let Some(apn) = kv.get("apn") {
                    row.insert("apn".into(), apn.trim().into());
                }
                if let Some(ip_t) = kv.get("ip-type") {
                    row.insert("ip-type".into(), validate_lte_ip_type(ip_t)?.into());
                }
                if let Some(auth) = kv.get("authentication") {
                    row.insert("authentication".into(), validate_lte_auth(auth)?.into());
                }
                if let Some(u) = kv.get("user") {
                    row.insert("user".into(), u.clone());
                }
                if let Some(p) = kv.get("password") {
                    row.insert("password".into(), p.clone());
                }
                if let Some(dns) = parse_bool_flag_opt(kv.get("use-peer-dns"))? {
                    row.insert("use-peer-dns".into(), if dns { "yes" } else { "no" }.into());
                }
                if let Some(rt) = parse_bool_flag_opt(kv.get("add-default-route"))? {
                    row.insert(
                        "add-default-route".into(),
                        if rt { "yes" } else { "no" }.into(),
                    );
                }
                if let Some(id) = saved_id {
                    self.backend
                        .set_generic("interface/lte/apn", &id, row.clone())?;
                } else {
                    self.backend.add_generic("interface/lte/apn", row.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/lte/apn", "remove") => {
                let all_apns = self.list_lte_apn_rows();
                let sel = kv
                    .get("numbers")
                    .or_else(|| positional.first())
                    .or_else(|| kv.get("name"))
                    .map(String::as_str)
                    .ok_or("usage: /interface lte apn remove <number|name>")?;
                let existing = resolve_apn_row(&all_apns, sel)
                    .ok_or_else(|| format!("LTE APN profile '{sel}' not found"))?;
                let target_name = existing.get("name").map(String::as_str).unwrap_or("");
                if target_name == "default" {
                    return Err("cannot remove built-in 'default' APN profile".into());
                }
                let saved_id = self
                    .backend
                    .list_generic("interface/lte/apn")
                    .into_iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(target_name))
                    .and_then(|r| r.get(".id").cloned())
                    .ok_or_else(|| format!("LTE APN profile '{sel}' not found"))?;
                self.backend
                    .remove_generic("interface/lte/apn", &saved_id)?;
                Ok(CommandOutput::empty())
            }

            // ---- Tailscale Connector (Exit Node, Funnel, Subnet Router & Headscale) ----
            ("interface/tailscale", "print") => {
                let row = self
                    .backend
                    .list_generic("interface/tailscale")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let cfg = tailscale_config_from_row(&row);
                let mut out_row = tailscale_config_to_row(&cfg);
                out_row.insert(".id".into(), "*TS0".into());
                let has_auth_key = !cfg.auth_key.is_empty();
                // [security] Never expose auth-key in CLI/REST/ROSAPI print output
                out_row.remove("auth-key");
                out_row.insert(
                    "auth-key-set".into(),
                    if has_auth_key { "yes" } else { "no" }.into(),
                );
                let lines = vec![
                    format!(
                        "             enabled: {}",
                        if cfg.enabled { "yes" } else { "no" }
                    ),
                    format!("                mode: {}", cfg.mode.as_str()),
                    format!("            hostname: {}", cfg.hostname),
                    format!("        login-server: {}", cfg.login_server),
                    format!(
                        "        auth-key-set: {}",
                        if has_auth_key { "yes" } else { "no" }
                    ),
                    format!(
                        " advertise-exit-node: {}",
                        if cfg.advertise_exit_node { "yes" } else { "no" }
                    ),
                    format!("       use-exit-node: {}", cfg.use_exit_node),
                    format!(
                        " exit-node-allow-lan: {}",
                        if cfg.exit_node_allow_lan { "yes" } else { "no" }
                    ),
                    format!("    advertise-routes: {}", cfg.advertise_routes),
                    format!(
                        "       accept-routes: {}",
                        if cfg.accept_routes { "yes" } else { "no" }
                    ),
                    format!(
                        "          accept-dns: {}",
                        if cfg.accept_dns { "yes" } else { "no" }
                    ),
                    format!(
                        "  snat-subnet-routes: {}",
                        if cfg.snat_subnet_routes { "yes" } else { "no" }
                    ),
                    format!(
                        "                 ssh: {}",
                        if cfg.ssh { "yes" } else { "no" }
                    ),
                    format!(
                        "          shields-up: {}",
                        if cfg.shields_up { "yes" } else { "no" }
                    ),
                ];
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows: vec![out_row],
                })
            }
            ("interface/tailscale", "monitor") => {
                let row = self
                    .backend
                    .list_generic("interface/tailscale")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let cfg = tailscale_config_from_row(&row);
                let rules: Vec<openros_vpn::tailscale::TailscaleFunnelRule> = self
                    .backend
                    .list_generic("interface/tailscale/funnel")
                    .iter()
                    .map(tailscale_funnel_rule_from_row)
                    .collect();
                let st = if self.backend.backend_name() == "mock" {
                    let active_funnel = openros_vpn::tailscale::effective_funnel_enabled(&cfg)
                        || rules.iter().any(|r| !r.disabled && r.funnel);
                    openros_vpn::tailscale::TailscaleStatus {
                        backend_state: if cfg.enabled {
                            "Running".into()
                        } else {
                            "Stopped".into()
                        },
                        running: cfg.enabled,
                        tailscale_ipv4: cfg.enabled.then(|| "100.64.0.10".into()),
                        tailscale_ipv6: cfg.enabled.then(|| "fd7a:115c:a1e0::10".into()),
                        dns_name: cfg.enabled.then(|| {
                            let h = if cfg.hostname.is_empty() {
                                "openros"
                            } else {
                                cfg.hostname.as_str()
                            };
                            format!("{h}.tailnet.ts.net")
                        }),
                        derp_region: cfg.enabled.then(|| "sin".into()),
                        auth_url: None,
                        exit_node_active: cfg.enabled
                            && openros_vpn::tailscale::effective_advertise_exit_node(&cfg),
                        funnel_active: cfg.enabled && active_funnel,
                        peers: Vec::new(),
                        version: Some("mock".into()),
                        detail: "mock backend".into(),
                    }
                } else {
                    openros_vpn::tailscale::query_tailscale_status(&cfg)
                };
                let mut r = BTreeMap::new();
                r.insert("state".into(), st.backend_state.clone());
                r.insert(
                    "running".into(),
                    if st.running { "yes" } else { "no" }.into(),
                );
                r.insert(
                    "tailscale-ipv4".into(),
                    st.tailscale_ipv4.clone().unwrap_or_default(),
                );
                r.insert(
                    "tailscale-ipv6".into(),
                    st.tailscale_ipv6.clone().unwrap_or_default(),
                );
                r.insert("dns-name".into(), st.dns_name.clone().unwrap_or_default());
                r.insert(
                    "derp-region".into(),
                    st.derp_region.clone().unwrap_or_default(),
                );
                r.insert("auth-url".into(), st.auth_url.clone().unwrap_or_default());
                r.insert(
                    "exit-node-active".into(),
                    if st.exit_node_active { "yes" } else { "no" }.into(),
                );
                r.insert(
                    "funnel-active".into(),
                    if st.funnel_active { "yes" } else { "no" }.into(),
                );
                r.insert("peers".into(), st.peers.len().to_string());
                let lines = vec![
                    format!("             state: {}", st.backend_state),
                    format!(
                        "           running: {}",
                        if st.running { "yes" } else { "no" }
                    ),
                    format!(
                        "    tailscale-ipv4: {}",
                        st.tailscale_ipv4.as_deref().unwrap_or("-")
                    ),
                    format!(
                        "    tailscale-ipv6: {}",
                        st.tailscale_ipv6.as_deref().unwrap_or("-")
                    ),
                    format!(
                        "          dns-name: {}",
                        st.dns_name.as_deref().unwrap_or("-")
                    ),
                    format!(
                        "       derp-region: {}",
                        st.derp_region.as_deref().unwrap_or("-")
                    ),
                    format!(
                        "  exit-node-active: {}",
                        if st.exit_node_active { "yes" } else { "no" }
                    ),
                    format!(
                        "     funnel-active: {}",
                        if st.funnel_active { "yes" } else { "no" }
                    ),
                    format!("             peers: {}", st.peers.len()),
                ];
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows: vec![r],
                })
            }
            ("interface/tailscale", "set") => {
                let existing = self
                    .backend
                    .list_generic("interface/tailscale")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut cfg = tailscale_config_from_row(&existing);
                if let Some(en) = parse_bool_flag_opt(kv.get("enabled"))? {
                    cfg.enabled = en;
                }
                if let Some(m) = kv.get("mode") {
                    cfg.mode = openros_vpn::tailscale::TailscaleMode::parse(m)?;
                }
                if let Some(h) = kv.get("hostname") {
                    cfg.hostname = h.clone();
                }
                if let Some(ls) = kv.get("login-server") {
                    cfg.login_server = ls.clone();
                }
                if let Some(ak) = kv.get("auth-key") {
                    cfg.auth_key = ak.clone();
                }
                if let Some(v) = parse_bool_flag_opt(kv.get("advertise-exit-node"))? {
                    cfg.advertise_exit_node = v;
                }
                if let Some(ue) = kv.get("use-exit-node") {
                    cfg.use_exit_node = ue.clone();
                }
                if let Some(v) = parse_bool_flag_opt(kv.get("exit-node-allow-lan"))? {
                    cfg.exit_node_allow_lan = v;
                }
                if let Some(ar) = kv.get("advertise-routes") {
                    cfg.advertise_routes = ar.clone();
                }
                if let Some(v) = parse_bool_flag_opt(kv.get("accept-routes"))? {
                    cfg.accept_routes = v;
                }
                if let Some(v) = parse_bool_flag_opt(kv.get("accept-dns"))? {
                    cfg.accept_dns = v;
                }
                if let Some(v) = parse_bool_flag_opt(kv.get("snat-subnet-routes"))? {
                    cfg.snat_subnet_routes = v;
                }
                if let Some(v) = parse_bool_flag_opt(kv.get("ssh"))? {
                    cfg.ssh = v;
                }
                if let Some(v) = parse_bool_flag_opt(kv.get("shields-up"))? {
                    cfg.shields_up = v;
                }
                openros_vpn::tailscale::validate_tailscale_config(&cfg)?;
                let saved_row = tailscale_config_to_row(&cfg);
                if let Some(id) = existing.get(".id") {
                    self.backend
                        .set_generic("interface/tailscale", id, saved_row)?;
                } else {
                    let _ = self.backend.add_generic("interface/tailscale", saved_row)?;
                }
                if self.backend.backend_name() != "mock" {
                    let rules: Vec<_> = self
                        .backend
                        .list_generic("interface/tailscale/funnel")
                        .iter()
                        .map(tailscale_funnel_rule_from_row)
                        .collect();
                    if cfg.enabled {
                        let _ = openros_vpn::tailscale::apply_tailscale_up(&cfg, &rules)?;
                    } else {
                        let _ = openros_vpn::tailscale::apply_tailscale_down(&cfg);
                    }
                }
                Ok(CommandOutput::message(format!(
                    "Tailscale connector updated (enabled={}, mode={})\n",
                    if cfg.enabled { "yes" } else { "no" },
                    cfg.mode.as_str()
                )))
            }
            ("interface/tailscale", "up" | "enable") => {
                let existing = self
                    .backend
                    .list_generic("interface/tailscale")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut cfg = tailscale_config_from_row(&existing);
                cfg.enabled = true;
                openros_vpn::tailscale::validate_tailscale_config(&cfg)?;
                let saved_row = tailscale_config_to_row(&cfg);
                if let Some(id) = existing.get(".id") {
                    self.backend
                        .set_generic("interface/tailscale", id, saved_row)?;
                } else {
                    let _ = self.backend.add_generic("interface/tailscale", saved_row)?;
                }
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(format!(
                        "Tailscale connector up (mock, mode={})\n",
                        cfg.mode.as_str()
                    )));
                }
                let rules: Vec<_> = self
                    .backend
                    .list_generic("interface/tailscale/funnel")
                    .iter()
                    .map(tailscale_funnel_rule_from_row)
                    .collect();
                let st = openros_vpn::tailscale::apply_tailscale_up(&cfg, &rules)?;
                Ok(CommandOutput::message(format!(
                    "Tailscale connector up (state={}, ip={})\n",
                    st.backend_state,
                    st.tailscale_ipv4.as_deref().unwrap_or("-")
                )))
            }
            ("interface/tailscale", "down" | "disable") => {
                let existing = self
                    .backend
                    .list_generic("interface/tailscale")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut cfg = tailscale_config_from_row(&existing);
                cfg.enabled = false;
                let saved_row = tailscale_config_to_row(&cfg);
                if let Some(id) = existing.get(".id") {
                    self.backend
                        .set_generic("interface/tailscale", id, saved_row)?;
                } else {
                    let _ = self.backend.add_generic("interface/tailscale", saved_row)?;
                }
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(
                        "Tailscale connector disconnected (mock)\n",
                    ));
                }
                let msg = openros_vpn::tailscale::apply_tailscale_down(&cfg)?;
                Ok(CommandOutput::message(format!("{msg}\n")))
            }
            ("interface/tailscale", "logout") => {
                let existing = self
                    .backend
                    .list_generic("interface/tailscale")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut cfg = tailscale_config_from_row(&existing);
                cfg.enabled = false;
                cfg.auth_key.clear();
                let saved_row = tailscale_config_to_row(&cfg);
                if let Some(id) = existing.get(".id") {
                    self.backend
                        .set_generic("interface/tailscale", id, saved_row)?;
                } else {
                    let _ = self.backend.add_generic("interface/tailscale", saved_row)?;
                }
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(
                        "Tailscale connector logged out (mock)\n",
                    ));
                }
                let msg = openros_vpn::tailscale::apply_tailscale_logout(&cfg)?;
                Ok(CommandOutput::message(format!("{msg}\n")))
            }
            ("interface/tailscale/funnel", "print") => {
                let rows = self.backend.list_generic("interface/tailscale/funnel");
                let mut lines = vec![
                    "Flags: X - disabled".to_string(),
                    " #    NAME             FUNNEL  PROTO               PORT   PATH          TARGET".to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    let rule = tailscale_funnel_rule_from_row(r);
                    let flag = if rule.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {flag} {:<16} {:<7} {:<19} {:<6} {:<13} {}",
                        i,
                        rule.name,
                        if rule.funnel { "yes" } else { "no" },
                        rule.protocol.as_str(),
                        rule.port,
                        rule.path,
                        rule.target
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/tailscale/funnel", "add") => {
                let existing = self.backend.list_generic("interface/tailscale/funnel");
                let name = kv
                    .get("name")
                    .cloned()
                    .unwrap_or_else(|| format!("ts-funnel{}", existing.len() + 1));
                if existing
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some(name.as_str()))
                {
                    return Err(format!("Tailscale Funnel rule '{name}' already exists"));
                }
                let funnel = parse_bool_flag_opt(kv.get("funnel"))?.unwrap_or(true);
                let protocol = match kv.get("protocol") {
                    Some(p) => openros_vpn::tailscale::FunnelProtocol::parse(p)?,
                    None => openros_vpn::tailscale::FunnelProtocol::Https,
                };
                let port: u16 = match kv.get("port") {
                    Some(raw) => raw
                        .trim()
                        .parse::<u16>()
                        .map_err(|_| format!("invalid port '{raw}'"))?,
                    None => 443,
                };
                let rule = openros_vpn::tailscale::TailscaleFunnelRule {
                    name,
                    disabled: parse_bool_flag_opt(kv.get("disabled"))?.unwrap_or(false),
                    funnel,
                    protocol,
                    port,
                    path: kv.get("path").cloned().unwrap_or_else(|| "/".into()),
                    target: kv
                        .get("target")
                        .cloned()
                        .ok_or("missing parameter 'target'")?,
                    comment: kv.get("comment").cloned().unwrap_or_default(),
                };
                openros_vpn::tailscale::validate_funnel_rule(&rule)?;
                let id = self.backend.add_generic(
                    "interface/tailscale/funnel",
                    tailscale_funnel_rule_to_row(&rule),
                )?;
                if self.backend.backend_name() != "mock" {
                    let cfg_row = self
                        .backend
                        .list_generic("interface/tailscale")
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    let cfg = tailscale_config_from_row(&cfg_row);
                    if cfg.enabled {
                        let rules: Vec<_> = self
                            .backend
                            .list_generic("interface/tailscale/funnel")
                            .iter()
                            .map(tailscale_funnel_rule_from_row)
                            .collect();
                        let _ = openros_vpn::tailscale::apply_funnel_rules(&cfg, &rules);
                    }
                }
                let mut ret = BTreeMap::new();
                ret.insert("ret".into(), id);
                Ok(CommandOutput {
                    text: String::new(),
                    rows: vec![ret],
                })
            }
            ("interface/tailscale/funnel", "set" | "enable" | "disable") => {
                let sel = kv
                    .get("numbers")
                    .or_else(|| positional.first())
                    .ok_or("usage: /interface tailscale funnel set <name|id|index> ...")?;
                let rows = self.backend.list_generic("interface/tailscale/funnel");
                let target_row = rows
                    .iter()
                    .enumerate()
                    .find(|(i, r)| {
                        r.get(".id").map(String::as_str) == Some(sel.as_str())
                            || r.get("name").map(String::as_str) == Some(sel.as_str())
                            || i.to_string() == *sel
                    })
                    .map(|(_, r)| r.clone())
                    .ok_or_else(|| format!("Tailscale Funnel rule '{sel}' not found"))?;
                let raw_id = target_row
                    .get(".id")
                    .cloned()
                    .ok_or("Tailscale Funnel rule missing .id")?;
                let mut rule = tailscale_funnel_rule_from_row(&target_row);
                if verb == "enable" {
                    rule.disabled = false;
                } else if verb == "disable" {
                    rule.disabled = true;
                } else {
                    if let Some(n) = kv.get("name") {
                        rule.name = n.clone();
                    }
                    if let Some(f) = parse_bool_flag_opt(kv.get("funnel"))? {
                        rule.funnel = f;
                    }
                    if let Some(p) = kv.get("protocol") {
                        rule.protocol = openros_vpn::tailscale::FunnelProtocol::parse(p)?;
                    }
                    if let Some(raw) = kv.get("port") {
                        rule.port = raw
                            .trim()
                            .parse::<u16>()
                            .map_err(|_| format!("invalid port '{raw}'"))?;
                    }
                    if let Some(path) = kv.get("path") {
                        rule.path = path.clone();
                    }
                    if let Some(target) = kv.get("target") {
                        rule.target = target.clone();
                    }
                    if let Some(dis) = parse_bool_flag_opt(kv.get("disabled"))? {
                        rule.disabled = dis;
                    }
                    if let Some(c) = kv.get("comment") {
                        rule.comment = c.clone();
                    }
                }
                openros_vpn::tailscale::validate_funnel_rule(&rule)?;
                self.backend.set_generic(
                    "interface/tailscale/funnel",
                    &raw_id,
                    tailscale_funnel_rule_to_row(&rule),
                )?;
                if self.backend.backend_name() != "mock" {
                    let cfg_row = self
                        .backend
                        .list_generic("interface/tailscale")
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    let cfg = tailscale_config_from_row(&cfg_row);
                    if cfg.enabled {
                        let rules: Vec<_> = self
                            .backend
                            .list_generic("interface/tailscale/funnel")
                            .iter()
                            .map(tailscale_funnel_rule_from_row)
                            .collect();
                        let _ = openros_vpn::tailscale::apply_funnel_rules(&cfg, &rules);
                    }
                }
                Ok(CommandOutput::empty())
            }
            ("interface/tailscale/funnel", "remove") => {
                let sel = kv
                    .get("numbers")
                    .or_else(|| positional.first())
                    .ok_or("usage: /interface tailscale funnel remove <name|id|index>")?;
                let rows = self.backend.list_generic("interface/tailscale/funnel");
                let raw_id = rows
                    .iter()
                    .enumerate()
                    .find(|(i, r)| {
                        r.get(".id").map(String::as_str) == Some(sel.as_str())
                            || r.get("name").map(String::as_str) == Some(sel.as_str())
                            || i.to_string() == *sel
                    })
                    .and_then(|(_, r)| r.get(".id").cloned())
                    .ok_or_else(|| format!("Tailscale Funnel rule '{sel}' not found"))?;
                self.backend
                    .remove_generic("interface/tailscale/funnel", &raw_id)?;
                if self.backend.backend_name() != "mock" {
                    let cfg_row = self
                        .backend
                        .list_generic("interface/tailscale")
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    let cfg = tailscale_config_from_row(&cfg_row);
                    if cfg.enabled {
                        let rules: Vec<_> = self
                            .backend
                            .list_generic("interface/tailscale/funnel")
                            .iter()
                            .map(tailscale_funnel_rule_from_row)
                            .collect();
                        let _ = openros_vpn::tailscale::apply_funnel_rules(&cfg, &rules);
                    }
                }
                Ok(CommandOutput::empty())
            }

            // ---- interface, ethernet, bridge, vlan & interface lists ----
            ("interface" | "interface/ethernet", "print") => {
                let all_ifaces = self.backend.list_interfaces();
                let ifaces: Vec<_> = if menu.path == "interface/ethernet" {
                    all_ifaces
                        .into_iter()
                        .filter(|i| i.kind == "ether")
                        .collect()
                } else {
                    all_ifaces
                };
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: R - RUNNING; X - DISABLED".to_string(),
                    " #    NAME      TYPE   MTU   MAC-ADDRESS        RX-BYTE     TX-BYTE     RX-PACKET   TX-PACKET   RX-DROP     TX-DROP     RX-ERROR    TX-ERROR    LINK"
                        .to_string(),
                ];
                for (i, iface) in ifaces.iter().enumerate() {
                    let mut flags = String::new();
                    if iface.running {
                        flags.push('R');
                    }
                    if iface.disabled {
                        flags.push('X');
                    }
                    let stats = read_iface_runtime_stats(&iface.name);
                    lines.push(format!(
                        " {:<2} {:<2} {:<9} {:<6} {:<5} {:<18} {:<11} {:<11} {:<11} {:<11} {:<11} {:<11} {:<11} {:<11} {}",
                        i,
                        flags,
                        iface.name,
                        iface.kind,
                        iface.mtu,
                        iface.mac,
                        stats.rx_byte,
                        stats.tx_byte,
                        stats.rx_packet,
                        stats.tx_packet,
                        stats.rx_drop,
                        stats.tx_drop,
                        stats.rx_error,
                        stats.tx_error,
                        stats.link
                    ));
                    let mut row = BTreeMap::new();
                    row.insert("name".into(), iface.name.clone());
                    row.insert("type".into(), iface.kind.clone());
                    row.insert("mtu".into(), iface.mtu.to_string());
                    row.insert("mac-address".into(), iface.mac.clone());
                    row.insert("rx-byte".into(), stats.rx_byte.to_string());
                    row.insert("tx-byte".into(), stats.tx_byte.to_string());
                    row.insert("rx-packet".into(), stats.rx_packet.to_string());
                    row.insert("tx-packet".into(), stats.tx_packet.to_string());
                    row.insert("rx-drop".into(), stats.rx_drop.to_string());
                    row.insert("tx-drop".into(), stats.tx_drop.to_string());
                    row.insert("rx-error".into(), stats.rx_error.to_string());
                    row.insert("tx-error".into(), stats.tx_error.to_string());
                    row.insert("link".into(), stats.link);
                    row.insert(
                        "disabled".into(),
                        if iface.disabled { "yes" } else { "no" }.into(),
                    );
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/ethernet", "monitor") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                if targets.is_empty() {
                    return Err("no such item".into());
                }
                // Unlike `enable`/`disable`/`set`, nothing downstream of this
                // arm fails for a name that does not exist (reading runtime
                // stats and SFP diagnostics both resolve to "nothing to
                // show" for any name), so a typo'd interface would otherwise
                // print a plausible-looking but entirely fabricated block.
                // RouterOS itself errors on `monitor` for an unknown
                // interface; do the same.
                let known: std::collections::BTreeSet<&str> = printed
                    .rows
                    .iter()
                    .filter_map(|r| r.get("name").map(String::as_str))
                    .collect();
                for name in &targets {
                    if !known.contains(name.as_str()) {
                        return Err(format!("no such item '{name}'"));
                    }
                }
                let mut blocks = Vec::new();
                let mut rows = Vec::new();
                for name in &targets {
                    let link_info = read_iface_runtime_stats(name).link;
                    let status = if link_info == "no-link" || link_info == "link-ok" {
                        link_info.clone()
                    } else {
                        "link-ok".to_string()
                    };
                    let rate = link_info
                        .split('-')
                        .next()
                        .filter(|s| s.ends_with("Mbps"))
                        .unwrap_or("");
                    let full_duplex = link_info.contains("-full");

                    let mut row = BTreeMap::new();
                    row.insert("name".into(), name.clone());
                    row.insert("status".into(), status.clone());
                    row.insert("rate".into(), rate.to_string());
                    row.insert(
                        "full-duplex".into(),
                        if full_duplex { "yes" } else { "no" }.into(),
                    );

                    let mut lines = vec![
                        format!("          name: {name}"),
                        format!("        status: {status}"),
                    ];
                    if !rate.is_empty() {
                        lines.push(format!("          rate: {rate}"));
                    }
                    lines.push(format!(
                        "   full-duplex: {}",
                        if full_duplex { "yes" } else { "no" }
                    ));

                    // SFP/SFP+/SFP28 DDM fields: only shown when a module is
                    // actually present, matching RouterOS's own behaviour of
                    // never printing `sfp-*` lines for a plain copper port.
                    // Field names and formatting below are chosen to match
                    // real RouterOS's own `/interface ethernet monitor`
                    // output (manual.mikrotik.com/docs/cli-reference/
                    // interface/ethernet/monitor/), not just an approximation
                    // of it.
                    let push = |row: &mut BTreeMap<String, String>,
                                lines: &mut Vec<String>,
                                key: &str,
                                label: &str,
                                value: String| {
                        // Suppressed identity fields arrive empty;
                        // never print a blank `sfp-*` line for them.
                        if value.is_empty() {
                            return;
                        }
                        row.insert(key.into(), value.clone());
                        lines.push(format!("{label}: {value}"));
                    };
                    match self.backend.read_sfp_diagnostics(name) {
                        Ok(Some(d)) => {
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-module-present",
                                "sfp-module-present",
                                "yes".into(),
                            );
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-type",
                                "         sfp-type",
                                d.sfp_type.clone(),
                            );
                            if let Some(revision) = &d.cmis_revision {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "sfp-cmis-revision",
                                    "sfp-cmis-revision",
                                    revision.clone(),
                                );
                            }
                            if let Some(state) = &d.cmis_module_state {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "sfp-cmis-module-state",
                                    "sfp-cmis-module-state",
                                    state.clone(),
                                );
                            }
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-connector-type",
                                "sfp-connector-type",
                                d.connector_type.clone(),
                            );
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-encoding",
                                "     sfp-encoding",
                                d.encoding.clone(),
                            );
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-vendor-name",
                                "    sfp-vendor-name",
                                d.vendor_name.clone(),
                            );
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-vendor-part-number",
                                "sfp-vendor-part-number",
                                d.vendor_part_number.clone(),
                            );
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-vendor-revision",
                                " sfp-vendor-revision",
                                d.vendor_revision.clone(),
                            );
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-vendor-serial",
                                "  sfp-vendor-serial",
                                d.vendor_serial.clone(),
                            );
                            push(
                                &mut row,
                                &mut lines,
                                "sfp-manufacturing-date",
                                "sfp-manufacturing-date",
                                d.manufacturing_date.clone(),
                            );
                            if let Some(wl) = d.wavelength_nm {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "sfp-wavelength",
                                    "     sfp-wavelength",
                                    format!("{wl:.0}nm"),
                                );
                            }
                            if let Some(km) = d.link_length_sm_km {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "sfp-link-length-sm",
                                    "  sfp-link-length-sm",
                                    format!("{km:.1}km"),
                                );
                            }
                            if let Some(m) = d.link_length_om1_m {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "sfp-link-length-om1",
                                    " sfp-link-length-om1",
                                    format!("{m:.0}m"),
                                );
                            }
                            if let Some(m) = d.link_length_om2_m {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "sfp-link-length-om2",
                                    " sfp-link-length-om2",
                                    format!("{m:.0}m"),
                                );
                            }
                            if let Some(m) = d.link_length_om3_m {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "sfp-link-length-om3",
                                    " sfp-link-length-om3",
                                    format!("{m:.0}m"),
                                );
                            }
                            if let Some(m) = d.link_length_copper_active_om4_m {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "sfp-link-length-copper-active-om4",
                                    "sfp-link-length-copper-active-om4",
                                    format!("{m:.0}m"),
                                );
                            }
                            if d.ddm_supported {
                                if let Some(t) = d.temperature_c {
                                    push(
                                        &mut row,
                                        &mut lines,
                                        "sfp-temperature",
                                        "    sfp-temperature",
                                        format!("{t:.0}C"),
                                    );
                                }
                                if let Some(v) = d.supply_voltage_v {
                                    push(
                                        &mut row,
                                        &mut lines,
                                        "sfp-supply-voltage",
                                        "sfp-supply-voltage",
                                        format!("{v:.2}V"),
                                    );
                                }
                                if let Some(b) = d.tx_bias_ma {
                                    push(
                                        &mut row,
                                        &mut lines,
                                        "sfp-tx-bias-current",
                                        "sfp-tx-bias-current",
                                        format!("{b:.1}mA"),
                                    );
                                }
                                if let Some(p) = d.tx_power_dbm {
                                    push(
                                        &mut row,
                                        &mut lines,
                                        "sfp-tx-power",
                                        "       sfp-tx-power",
                                        format!("{p:.1}dBm"),
                                    );
                                }
                                if let Some(p) = d.rx_power_dbm {
                                    push(
                                        &mut row,
                                        &mut lines,
                                        "sfp-rx-power",
                                        "       sfp-rx-power",
                                        format!("{p:.1}dBm"),
                                    );
                                }
                                if let Some(rl) = d.rx_loss {
                                    push(
                                        &mut row,
                                        &mut lines,
                                        "sfp-rx-loss",
                                        "        sfp-rx-loss",
                                        if rl { "yes" } else { "no" }.into(),
                                    );
                                }
                                if let Some(tf) = d.tx_fault {
                                    push(
                                        &mut row,
                                        &mut lines,
                                        "sfp-tx-fault",
                                        "       sfp-tx-fault",
                                        if tf { "yes" } else { "no" }.into(),
                                    );
                                }
                                // Multi-lane modules (QSFP/CMIS) report
                                // per lane; RouterOS documents only the
                                // scalar names above and not how it
                                // aggregates lanes, so lanes get their
                                // own numbered fields instead of an
                                // invented aggregate.
                                for (index, lane) in d.lanes.iter().enumerate() {
                                    let n = index + 1;
                                    if let Some(b) = lane.tx_bias_ma {
                                        let key = format!("sfp-tx-bias-current{n}");
                                        push(&mut row, &mut lines, &key, &key, format!("{b:.1}mA"));
                                    }
                                    if let Some(p) = lane.tx_power_dbm {
                                        let key = format!("sfp-tx-power{n}");
                                        push(
                                            &mut row,
                                            &mut lines,
                                            &key,
                                            &key,
                                            format!("{p:.1}dBm"),
                                        );
                                    }
                                    if let Some(p) = lane.rx_power_dbm {
                                        let key = format!("sfp-rx-power{n}");
                                        push(
                                            &mut row,
                                            &mut lines,
                                            &key,
                                            &key,
                                            format!("{p:.1}dBm"),
                                        );
                                    }
                                }
                            }
                            // `None` = no identity checksum could be
                            // checked (upper page not read / unknown
                            // map); omit the line instead of claiming
                            // good or bad.
                            if let Some(ok) = d.eeprom_checksum_ok {
                                push(
                                    &mut row,
                                    &mut lines,
                                    "eeprom-checksum",
                                    "   eeprom-checksum",
                                    if ok { "good" } else { "bad" }.into(),
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            lines.push(format!("WARN: sfp diagnostics unavailable: {e}"));
                        }
                    }
                    blocks.push(lines.join("\n"));
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", blocks.join("\n\n")),
                    rows,
                })
            }
            ("interface" | "interface/ethernet", "enable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_interface_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface" | "interface/ethernet", "disable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_interface_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface" | "interface/ethernet", "set") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, false)?;
                for mut name in targets {
                    if let Some(new_name) = kv.get("name")
                        && new_name != &name
                    {
                        self.backend.rename_interface(&name, new_name)?;
                        name = new_name.clone();
                    }
                    if let Some(mtu_s) = kv.get("mtu") {
                        let mtu: u32 = mtu_s
                            .parse()
                            .map_err(|_| format!("invalid mtu '{mtu_s}'"))?;
                        self.backend.set_interface_mtu(&name, mtu)?;
                    }
                    // [E-11] Apply ethernet mac-address change live via `ip link set dev <name> address <mac>`
                    if let Some(mac) = kv.get("mac-address").filter(|s| !s.trim().is_empty()) {
                        let valid_mac = mac.split(':').count() == 6
                            && mac
                                .split(':')
                                .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
                        if !valid_mac {
                            return Err(format!("invalid mac-address '{mac}'"));
                        }
                        if self.backend.backend_name() != "mock" {
                            let ip_bin = if std::path::Path::new("/sbin/ip").exists() {
                                "/sbin/ip"
                            } else {
                                "ip"
                            };
                            let out = std::process::Command::new(ip_bin)
                                .args(["link", "set", "dev", &name, "address", mac])
                                .output()
                                .map_err(|e| format!("failed to set mac-address: {e}"))?;
                            if !out.status.success() {
                                return Err(format!(
                                    "failed to set mac-address on '{name}': {}",
                                    String::from_utf8_lossy(&out.stderr).trim()
                                ));
                            }
                        }
                    }
                    if let Some(dis_s) = kv.get("disabled") {
                        let dis = Value::parse_bool(dis_s)
                            .ok_or_else(|| format!("invalid boolean '{dis_s}'"))?;
                        self.backend.set_interface_disabled(&name, dis)?;
                    }
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge", "print") => {
                let bridges = self.backend.list_bridges();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   NAME          MTU   PROTO  VLAN-FILTERING  PVID  COMMENT".to_string(),
                ];
                for (i, b) in bridges.iter().enumerate() {
                    let flag = if b.disabled { "X" } else { " " };
                    let vf = if b.vlan_filtering { "yes" } else { "no" };
                    lines.push(format!(
                        " {:<2} {} {:<13} {:<5} {:<6} {:<15} {:<5} {}",
                        i, flag, b.name, b.mtu, b.protocol_mode, vf, b.pvid, b.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), b.id.clone());
                    row.insert("name".into(), b.name.clone());
                    row.insert("mtu".into(), b.mtu.to_string());
                    row.insert("protocol-mode".into(), b.protocol_mode.clone());
                    row.insert("vlan-filtering".into(), vf.into());
                    row.insert("pvid".into(), b.pvid.to_string());
                    row.insert("frame-types".into(), b.frame_types.clone());
                    row.insert(
                        "ingress-filtering".into(),
                        if b.ingress_filtering { "yes" } else { "no" }.into(),
                    );
                    row.insert(
                        "igmp-snooping".into(),
                        if b.igmp_snooping { "yes" } else { "no" }.into(),
                    );
                    row.insert(
                        "disabled".into(),
                        if b.disabled { "yes" } else { "no" }.into(),
                    );
                    row.insert("comment".into(), b.comment.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/bridge", "add") => {
                let name = kv
                    .get("name")
                    .or_else(|| positional.first())
                    .ok_or("missing parameter 'name'")?
                    .clone();
                let mtu: u32 = kv
                    .get("mtu")
                    .map(|m| m.parse().map_err(|_| format!("invalid mtu '{m}'")))
                    .transpose()?
                    .unwrap_or(1500);
                let vlan_filtering = kv
                    .get("vlan-filtering")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(false);
                let disabled = kv
                    .get("disabled")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_bridge(name, mtu, vlan_filtering, disabled, comment)?;
                let extra = BridgeUpdate {
                    pvid: kv
                        .get("pvid")
                        .map(|p| p.parse().map_err(|_| format!("invalid pvid '{p}'")))
                        .transpose()?,
                    frame_types: kv.get("frame-types").cloned(),
                    ingress_filtering: kv
                        .get("ingress-filtering")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    protocol_mode: kv.get("protocol-mode").cloned(),
                    igmp_snooping: kv
                        .get("igmp-snooping")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    ..Default::default()
                };
                if extra.pvid.is_some()
                    || extra.frame_types.is_some()
                    || extra.ingress_filtering.is_some()
                    || extra.protocol_mode.is_some()
                    || extra.igmp_snooping.is_some()
                {
                    self.backend.set_bridge(&id, extra)?;
                }
                Ok(ret_output(id))
            }
            ("interface/bridge", "set") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let (targets, name_used_as_sel) = if positional.is_empty()
                    && !kv.contains_key("numbers")
                    && let Some(n) = kv.get("name")
                    && printed
                        .rows
                        .iter()
                        .any(|r| r.get("name").map(String::as_str) == Some(n.as_str()))
                {
                    (vec![n.clone()], true)
                } else {
                    (
                        self.resolve_targets(&positional, &kv, &printed.rows, false)?,
                        false,
                    )
                };
                let update = BridgeUpdate {
                    name: if name_used_as_sel {
                        None
                    } else {
                        kv.get("name").cloned()
                    },
                    mtu: kv
                        .get("mtu")
                        .map(|m| m.parse().map_err(|_| format!("invalid mtu '{m}'")))
                        .transpose()?,
                    vlan_filtering: kv
                        .get("vlan-filtering")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    pvid: kv
                        .get("pvid")
                        .map(|p| p.parse().map_err(|_| format!("invalid pvid '{p}'")))
                        .transpose()?,
                    frame_types: kv.get("frame-types").cloned(),
                    ingress_filtering: kv
                        .get("ingress-filtering")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    protocol_mode: kv.get("protocol-mode").cloned(),
                    igmp_snooping: kv
                        .get("igmp-snooping")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    disabled: kv
                        .get("disabled")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    comment: kv.get("comment").cloned(),
                };
                for t in targets {
                    self.backend.set_bridge(&t, update.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge", "comment") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                let sel_pos = if kv.contains_key("comment") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &printed.rows, false)?;
                for t in targets {
                    self.backend.set_bridge(
                        &t,
                        BridgeUpdate {
                            comment: Some(comment.clone()),
                            ..Default::default()
                        },
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge", "remove") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.remove_bridge(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge", "enable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_bridge_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge", "disable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_bridge_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge/port", "print") => {
                let ports = self.backend.list_bridge_ports();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   INTERFACE     BRIDGE        PVID  FRAME-TYPES  COMMENT".to_string(),
                ];
                for (i, p) in ports.iter().enumerate() {
                    let flag = if p.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<13} {:<13} {:<5} {:<12} {}",
                        i, flag, p.interface, p.bridge, p.pvid, p.frame_types, p.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), p.id.clone());
                    row.insert("interface".into(), p.interface.clone());
                    row.insert("bridge".into(), p.bridge.clone());
                    row.insert("pvid".into(), p.pvid.to_string());
                    row.insert("frame-types".into(), p.frame_types.clone());
                    row.insert(
                        "ingress-filtering".into(),
                        if p.ingress_filtering { "yes" } else { "no" }.into(),
                    );
                    row.insert(
                        "disabled".into(),
                        if p.disabled { "yes" } else { "no" }.into(),
                    );
                    row.insert("comment".into(), p.comment.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/bridge/port", "add") => {
                let bridge = kv
                    .get("bridge")
                    .ok_or("missing parameter 'bridge'")?
                    .clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let pvid: u16 = kv
                    .get("pvid")
                    .map(|p| p.parse().map_err(|_| format!("invalid pvid '{p}'")))
                    .transpose()?
                    .unwrap_or(1);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_bridge_port(bridge, interface, pvid, comment)?;
                let extra = BridgePortUpdate {
                    frame_types: kv.get("frame-types").cloned(),
                    ingress_filtering: kv
                        .get("ingress-filtering")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    disabled: kv
                        .get("disabled")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    ..Default::default()
                };
                if extra.frame_types.is_some()
                    || extra.ingress_filtering.is_some()
                    || extra.disabled.is_some()
                {
                    self.backend.set_bridge_port(&id, extra)?;
                }
                Ok(ret_output(id))
            }
            ("interface/bridge/port", "set") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let (targets, iface_used_as_sel) = if positional.is_empty()
                    && !kv.contains_key("numbers")
                    && let Some(ifn) = kv.get("interface")
                    && printed
                        .rows
                        .iter()
                        .any(|r| r.get("interface").map(String::as_str) == Some(ifn.as_str()))
                {
                    (vec![ifn.clone()], true)
                } else {
                    (
                        self.resolve_targets(&positional, &kv, &printed.rows, false)?,
                        false,
                    )
                };
                let update = BridgePortUpdate {
                    bridge: kv.get("bridge").cloned(),
                    interface: if iface_used_as_sel {
                        None
                    } else {
                        kv.get("interface").cloned()
                    },
                    pvid: kv
                        .get("pvid")
                        .map(|p| p.parse().map_err(|_| format!("invalid pvid '{p}'")))
                        .transpose()?,
                    frame_types: kv.get("frame-types").cloned(),
                    ingress_filtering: kv
                        .get("ingress-filtering")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    disabled: kv
                        .get("disabled")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    comment: kv.get("comment").cloned(),
                };
                for t in targets {
                    self.backend.set_bridge_port(&t, update.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge/port", "enable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_bridge_port(
                        &t,
                        BridgePortUpdate {
                            disabled: Some(false),
                            ..Default::default()
                        },
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge/port", "disable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_bridge_port(
                        &t,
                        BridgePortUpdate {
                            disabled: Some(true),
                            ..Default::default()
                        },
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge/port", "comment") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                let sel_pos = if kv.contains_key("comment") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &printed.rows, false)?;
                for t in targets {
                    self.backend.set_bridge_port(
                        &t,
                        BridgePortUpdate {
                            comment: Some(comment.clone()),
                            ..Default::default()
                        },
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/bridge/port", "remove") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.remove_bridge_port(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/vlan", "print") => {
                let vlans = self.backend.list_vlans();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   NAME          MTU   VLAN-ID  INTERFACE     COMMENT".to_string(),
                ];
                for (i, v) in vlans.iter().enumerate() {
                    let flag = if v.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<13} {:<5} {:<8} {:<13} {}",
                        i, flag, v.name, v.mtu, v.vlan_id, v.interface, v.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), v.id.clone());
                    row.insert("name".into(), v.name.clone());
                    row.insert("interface".into(), v.interface.clone());
                    row.insert("vlan-id".into(), v.vlan_id.to_string());
                    row.insert("mtu".into(), v.mtu.to_string());
                    row.insert(
                        "disabled".into(),
                        if v.disabled { "yes" } else { "no" }.into(),
                    );
                    row.insert("comment".into(), v.comment.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/vlan", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let vlan_id: u16 = kv
                    .get("vlan-id")
                    .ok_or("missing parameter 'vlan-id'")?
                    .parse()
                    .map_err(|_| "invalid 'vlan-id'".to_string())?;
                let mtu: u32 = kv
                    .get("mtu")
                    .map(|m| m.parse().map_err(|_| format!("invalid mtu '{m}'")))
                    .transpose()?
                    .unwrap_or(1500);
                let disabled = kv
                    .get("disabled")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_vlan(name, interface, vlan_id, mtu, disabled, comment)?;
                Ok(ret_output(id))
            }
            ("interface/vlan", "set") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let (targets, name_used_as_sel) = if positional.is_empty()
                    && !kv.contains_key("numbers")
                    && let Some(n) = kv.get("name")
                    && printed
                        .rows
                        .iter()
                        .any(|r| r.get("name").map(String::as_str) == Some(n.as_str()))
                {
                    (vec![n.clone()], true)
                } else {
                    (
                        self.resolve_targets(&positional, &kv, &printed.rows, false)?,
                        false,
                    )
                };
                let update = VlanUpdate {
                    name: if name_used_as_sel {
                        None
                    } else {
                        kv.get("name").cloned()
                    },
                    interface: kv.get("interface").cloned(),
                    vlan_id: kv
                        .get("vlan-id")
                        .map(|v| v.parse().map_err(|_| format!("invalid vlan-id '{v}'")))
                        .transpose()?,
                    mtu: kv
                        .get("mtu")
                        .map(|m| m.parse().map_err(|_| format!("invalid mtu '{m}'")))
                        .transpose()?,
                    disabled: kv
                        .get("disabled")
                        .map(|v| {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))
                        })
                        .transpose()?,
                    comment: kv.get("comment").cloned(),
                };
                for t in targets {
                    self.backend.set_vlan(&t, update.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/vlan", "comment") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                let sel_pos = if kv.contains_key("comment") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &printed.rows, false)?;
                for t in targets {
                    self.backend.set_vlan(
                        &t,
                        VlanUpdate {
                            comment: Some(comment.clone()),
                            ..Default::default()
                        },
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/vlan", "remove") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.remove_vlan(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/vlan", "enable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_vlan_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/vlan", "disable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_vlan_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/list", "print") => {
                let lists = self.backend.list_interface_lists();
                let mut rows = Vec::new();
                let mut lines =
                    vec![" #  NAME          INCLUDE       EXCLUDE       COMMENT".to_string()];
                for (i, l) in lists.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<13} {:<13} {:<13} {}",
                        i, l.name, l.include, l.exclude, l.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), l.id.clone());
                    row.insert("name".into(), l.name.clone());
                    row.insert("include".into(), l.include.clone());
                    row.insert("exclude".into(), l.exclude.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/list", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let include = kv.get("include").cloned().unwrap_or_default();
                let exclude = kv.get("exclude").cloned().unwrap_or_default();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_interface_list(name, include, exclude, comment)?;
                Ok(ret_output(id))
            }
            ("interface/list", "remove") => {
                for t in sel_targets()? {
                    self.backend.remove_interface_list(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/list/member", "print") => {
                let members = self.backend.list_interface_list_members();
                let mut rows = Vec::new();
                let mut lines = vec![" #  LIST          INTERFACE     COMMENT".to_string()];
                for (i, m) in members.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<13} {:<13} {}",
                        i, m.list, m.interface, m.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), m.id.clone());
                    row.insert("list".into(), m.list.clone());
                    row.insert("interface".into(), m.interface.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/list/member", "add") => {
                let list = kv.get("list").ok_or("missing parameter 'list'")?.clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_interface_list_member(list, interface, comment)?;
                Ok(ret_output(id))
            }
            ("interface/list/member", "remove") => {
                for t in sel_targets()? {
                    self.backend.remove_interface_list_member(&t)?;
                }
                Ok(CommandOutput::empty())
            }

            // ---- IPv4 addresses, routes, ARP, VRF ----
            ("ip/address", "print") => {
                let addrs = self.backend.list_addresses();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED, D - DYNAMIC".to_string(),
                    " #    ADDRESS            NETWORK          INTERFACE  COMMENT".to_string(),
                ];
                for (i, a) in addrs.iter().enumerate() {
                    let mut flags = String::new();
                    if a.disabled {
                        flags.push('X');
                    }
                    if a.dynamic {
                        flags.push('D');
                    }
                    let net = if a.network.is_empty() {
                        openros_sys::compute_ipv4_network(&a.address)
                    } else {
                        a.network.clone()
                    };
                    lines.push(format!(
                        " {:<2} {:<2} {:<18} {:<16} {:<10} {}",
                        i, flags, a.address, net, a.interface, a.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), a.id.clone());
                    row.insert("address".into(), a.address.clone());
                    row.insert("network".into(), net);
                    row.insert("interface".into(), a.interface.clone());
                    row.insert(
                        "dynamic".into(),
                        if a.dynamic { "yes" } else { "no" }.into(),
                    );
                    row.insert(
                        "disabled".into(),
                        if a.disabled { "yes" } else { "no" }.into(),
                    );
                    row.insert("comment".into(), a.comment.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/address", "add") => {
                let address = kv
                    .get("address")
                    .or_else(|| positional.first())
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let interface = kv
                    .get("interface")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let network = kv.get("network").cloned();
                let disabled = kv
                    .get("disabled")
                    .map(|v| {
                        Value::parse_bool(v)
                            .ok_or_else(|| format!("invalid boolean for disabled '{v}'"))
                    })
                    .transpose()?
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_address_opts(address, interface, network, disabled, comment)?;
                Ok(ret_output(id))
            }
            ("ip/address", "set") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, false)?;
                let address = kv.get("address").cloned();
                let interface = kv.get("interface").cloned();
                let network = kv.get("network").cloned();
                let disabled = kv
                    .get("disabled")
                    .map(|v| {
                        Value::parse_bool(v)
                            .ok_or_else(|| format!("invalid boolean for disabled '{v}'"))
                    })
                    .transpose()?;
                let comment = kv.get("comment").cloned();
                for t in targets {
                    self.backend.set_address(
                        &t,
                        address.clone(),
                        interface.clone(),
                        network.clone(),
                        disabled,
                        comment.clone(),
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/address", "comment") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                let sel_pos = if kv.contains_key("comment") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &printed.rows, false)?;
                for t in targets {
                    self.backend
                        .set_address(&t, None, None, None, None, Some(comment.clone()))?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/address", "remove") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.remove_address(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/address", "enable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_address_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/address", "disable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_address_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/route", "print") => {
                let routes = self.backend.list_routes();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED, D - DYNAMIC, A - ACTIVE".to_string(),
                    " #    DST-ADDRESS        GATEWAY            DIST  COMMENT".to_string(),
                ];
                for (i, r) in routes.iter().enumerate() {
                    let mut flags = String::new();
                    if r.disabled {
                        flags.push('X');
                    }
                    if r.dynamic {
                        flags.push('D');
                    }
                    if r.active && !r.disabled {
                        flags.push('A');
                    }
                    // ECMP leg: another active route shares dst+distance.
                    let ecmp = !r.disabled
                        && r.active
                        && routes.iter().any(|o| {
                            o.id != r.id
                                && !o.disabled
                                && o.active
                                && o.dst_address == r.dst_address
                                && o.distance == r.distance
                        });
                    lines.push(format!(
                        " {:<2} {:<2} {:<18} {:<18} {:<5} {}",
                        i, flags, r.dst_address, r.gateway, r.distance, r.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), r.id.clone());
                    row.insert("dst-address".into(), r.dst_address.clone());
                    row.insert("gateway".into(), r.gateway.clone());
                    row.insert("distance".into(), r.distance.to_string());
                    row.insert("scope".into(), r.scope.to_string());
                    row.insert("target-scope".into(), r.target_scope.to_string());
                    row.insert("check-gateway".into(), r.check_gateway.clone());
                    row.insert(
                        "active".into(),
                        if r.active && !r.disabled { "yes" } else { "no" }.into(),
                    );
                    row.insert("ecmp".into(), if ecmp { "yes" } else { "no" }.into());
                    row.insert(
                        "disabled".into(),
                        if r.disabled { "yes" } else { "no" }.into(),
                    );
                    row.insert("comment".into(), r.comment.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/route", "add") => {
                // [O-03] Reject non-main `table=` until multi-FIB /ip/route support is wired,
                // preventing dual-WAN routes from silently hijacking the `main` table.
                if let Some(tbl) = kv.get("table")
                    && !tbl.trim().is_empty()
                    && tbl.trim() != "main"
                {
                    return Err(format!(
                        "refused: property 'table={tbl}' on '/ip/route' is not yet supported (use 'main' or /routing/rule)"
                    ));
                }
                let dst = kv
                    .get("dst-address")
                    .cloned()
                    .unwrap_or_else(|| "0.0.0.0/0".into());
                // [E-01] Support blackhole=yes / type=blackhole without requiring gateway
                let is_blackhole = kv
                    .get("blackhole")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(false)
                    || kv
                        .get("type")
                        .map(|s| s.eq_ignore_ascii_case("blackhole"))
                        .unwrap_or(false);
                let gateway = if is_blackhole {
                    "blackhole".to_string()
                } else {
                    kv.get("gateway")
                        .ok_or("missing parameter 'gateway'")?
                        .clone()
                };
                let distance: u8 = kv
                    .get("distance")
                    .map(|d| d.parse().map_err(|_| format!("invalid distance '{d}'")))
                    .transpose()?
                    .unwrap_or(1);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let scope = parse_route_scope(kv.get("scope"), "scope")?
                    .unwrap_or_else(openros_sys::default_route_scope);
                let target_scope = parse_route_scope(kv.get("target-scope"), "target-scope")?
                    .unwrap_or_else(openros_sys::default_route_target_scope);
                let check_gateway =
                    parse_check_gateway(kv.get("check-gateway"))?.unwrap_or_default();
                if is_blackhole && !check_gateway.is_empty() {
                    return Err(
                        "refused: check-gateway on a blackhole route has no gateway to check"
                            .into(),
                    );
                }
                // RouterOS gateway=ip1,ip2 is one ECMP route; store one leg
                // per gateway so each can fail over independently.
                let gateways: Vec<String> = gateway
                    .split(',')
                    .map(|g| g.trim().to_string())
                    .filter(|g| !g.is_empty())
                    .collect();
                if gateways.is_empty() {
                    return Err("missing parameter 'gateway'".into());
                }
                let mut ids: Vec<String> = Vec::new();
                for gw in gateways {
                    match self.backend.add_route_ext(
                        dst.clone(),
                        gw,
                        distance,
                        comment.clone(),
                        scope,
                        target_scope,
                        check_gateway.clone(),
                    ) {
                        Ok(id) => ids.push(id),
                        Err(err) => {
                            for id in &ids {
                                let _ = self.backend.remove_route(id);
                            }
                            return Err(err);
                        }
                    }
                }
                if kv
                    .get("disabled")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(false)
                {
                    for id in &ids {
                        self.backend.set_route_disabled(id, true)?;
                    }
                }
                Ok(ret_output(ids.into_iter().next().unwrap_or_default()))
            }
            ("ip/route", "set") => {
                if let Some(tbl) = kv.get("table")
                    && !tbl.trim().is_empty()
                    && tbl.trim() != "main"
                {
                    return Err(format!(
                        "refused: property 'table={tbl}' on '/ip/route' is not yet supported"
                    ));
                }
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, false)?;
                let dst = kv.get("dst-address").cloned();
                let gateway = kv.get("gateway").cloned();
                let distance = kv
                    .get("distance")
                    .map(|d| d.parse().map_err(|_| format!("invalid distance '{d}'")))
                    .transpose()?;
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?;
                let comment = kv.get("comment").cloned();
                let scope = parse_route_scope(kv.get("scope"), "scope")?;
                let target_scope = parse_route_scope(kv.get("target-scope"), "target-scope")?;
                let check_gateway = parse_check_gateway(kv.get("check-gateway"))?;
                if gateway.as_deref().is_some_and(|g| g.contains(',')) {
                    return Err(
                        "refused: gateway list on 'set' would split one route into ECMP legs; use add/remove per leg"
                            .into(),
                    );
                }
                for t in targets {
                    self.backend.set_route_ext(
                        &t,
                        dst.clone(),
                        gateway.clone(),
                        distance,
                        disabled,
                        comment.clone(),
                        scope,
                        target_scope,
                        check_gateway.clone(),
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/route", "comment") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                let sel_pos = if kv.contains_key("comment") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &printed.rows, false)?;
                for t in targets {
                    self.backend
                        .set_route(&t, None, None, None, None, Some(comment.clone()))?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/route", "remove") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.remove_route(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/route", "enable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_route_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/route", "disable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_route_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/arp", "print") => {
                let entries = self.backend.list_arp();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: D - DYNAMIC, C - COMPLETE".to_string(),
                    " #    ADDRESS          MAC-ADDRESS        INTERFACE  VRF     STATUS     COMMENT"
                        .to_string(),
                ];
                for (i, a) in entries.iter().enumerate() {
                    let mut flags = String::new();
                    if a.dynamic {
                        flags.push('D');
                    }
                    if !a.mac_address.is_empty() && a.mac_address != "00:00:00:00:00:00" {
                        flags.push('C');
                    }
                    let vrf = if a.vrf.is_empty() { "main" } else { &a.vrf };
                    let status = if a.status.is_empty() {
                        "reachable"
                    } else {
                        &a.status
                    };
                    lines.push(format!(
                        " {:<2} {:<2} {:<16} {:<18} {:<10} {:<7} {:<10} {}",
                        i, flags, a.address, a.mac_address, a.interface, vrf, status, a.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), a.id.clone());
                    row.insert("address".into(), a.address.clone());
                    row.insert("mac-address".into(), a.mac_address.clone());
                    row.insert("interface".into(), a.interface.clone());
                    row.insert("vrf".into(), vrf.into());
                    row.insert("status".into(), status.into());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/arp", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let mac = kv
                    .get("mac-address")
                    .ok_or("missing parameter 'mac-address'")?
                    .clone();
                let iface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_arp(address, mac, iface, comment)?;
                if disabled {
                    self.backend.set_arp_disabled(&id, true)?;
                }
                Ok(ret_output(id))
            }
            ("ip/arp", "set") | ("ip/arp", "comment") => {
                let targets = sel_targets()?;
                let existing = self.backend.list_arp();
                for t in targets {
                    let cur = existing
                        .iter()
                        .enumerate()
                        .find(|(idx, a)| a.id == t || idx.to_string() == t)
                        .map(|(_, a)| a.clone())
                        .ok_or_else(|| format!("ARP entry '{t}' not found"))?;
                    let new_addr = kv.get("address").cloned().unwrap_or(cur.address);
                    let new_mac = kv.get("mac-address").cloned().unwrap_or(cur.mac_address);
                    let new_iface = kv.get("interface").cloned().unwrap_or(cur.interface);
                    let new_comment = kv.get("comment").cloned().unwrap_or(cur.comment);
                    let new_disabled = match kv.get("disabled") {
                        Some(v) => {
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))?
                        }
                        None => cur.disabled,
                    };
                    self.backend.remove_arp(&cur.id)?;
                    let new_id = self
                        .backend
                        .add_arp(new_addr, new_mac, new_iface, new_comment)?;
                    if new_disabled {
                        self.backend.set_arp_disabled(&new_id, true)?;
                    }
                }
                Ok(CommandOutput::empty())
            }
            ("ip/arp", "enable") => {
                for t in sel_targets()? {
                    self.backend.set_arp_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/arp", "disable") => {
                for t in sel_targets()? {
                    self.backend.set_arp_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/arp", "remove") => {
                let ids: Vec<String> = self.backend.list_arp().into_iter().map(|e| e.id).collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.remove_arp(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/vrf", "print") => {
                let vrfs = self.backend.list_vrfs();
                let mut rows = Vec::new();
                let mut lines =
                    vec![" #  NAME          TABLE  INTERFACES       COMMENT".to_string()];
                for (i, v) in vrfs.iter().enumerate() {
                    let ifaces = v.interfaces.join(",");
                    lines.push(format!(
                        " {:<2} {:<13} {:<6} {:<16} {}",
                        i, v.name, v.table, ifaces, v.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), v.id.clone());
                    row.insert("name".into(), v.name.clone());
                    row.insert("interfaces".into(), ifaces);
                    row.insert("table".into(), v.table.to_string());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/vrf", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let interfaces: Vec<String> = kv
                    .get("interfaces")
                    .map(|s| {
                        s.split(',')
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                // Without table= each VRF gets its own routing table id;
                // defaulting every VRF to the same id would merge their
                // routing domains. An explicit table= is validated by the
                // backend (duplicate/reserved ids are refused).
                let table: u32 = match kv
                    .get("table")
                    .map(|t| t.parse().map_err(|_| format!("invalid table '{t}'")))
                    .transpose()?
                {
                    Some(table) => table,
                    None => next_free_vrf_table_id(&self.backend.list_vrfs())
                        .ok_or("no free VRF routing table id")?,
                };
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_vrf(name, interfaces, table, comment)?;
                Ok(ret_output(id))
            }
            ("ip/vrf", "remove") => {
                for t in sel_targets()? {
                    self.backend.remove_vrf(&t)?;
                }
                Ok(CommandOutput::empty())
            }

            // ---- IPv6 ----
            ("ipv6/address", "print") => {
                let addrs = self.backend.list_ipv6_addresses();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   ADDRESS                    INTERFACE  COMMENT".to_string(),
                ];
                for (i, a) in addrs.iter().enumerate() {
                    let flag = if a.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<26} {:<10} {}",
                        i, flag, a.address, a.interface, a.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), a.id.clone());
                    row.insert("address".into(), a.address.clone());
                    row.insert("interface".into(), a.interface.clone());
                    row.insert(
                        "disabled".into(),
                        if a.disabled { "yes" } else { "no" }.into(),
                    );
                    row.insert("comment".into(), a.comment.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ipv6/address", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_ipv6_address(address, interface, comment)?;
                if disabled {
                    self.backend.set_ipv6_address_disabled(&id, true)?;
                }
                Ok(ret_output(id))
            }
            ("ipv6/address", "set") => {
                let sel = sel_arg()?;
                let list = self.backend.list_ipv6_addresses();
                let cur = if let Ok(idx) = sel.parse::<usize>() {
                    list.get(idx).cloned()
                } else {
                    list.into_iter().find(|a| a.id == *sel || a.address == *sel)
                }
                .ok_or_else(|| format!("no such ipv6 address '{sel}'"))?;
                let new_addr = kv
                    .get("address")
                    .cloned()
                    .unwrap_or_else(|| cur.address.clone());
                let new_iface = kv
                    .get("interface")
                    .cloned()
                    .unwrap_or_else(|| cur.interface.clone());
                let new_comment = kv
                    .get("comment")
                    .cloned()
                    .unwrap_or_else(|| cur.comment.clone());
                let new_disabled = if let Some(d) = kv.get("disabled") {
                    Value::parse_bool(d).ok_or_else(|| format!("invalid boolean '{d}'"))?
                } else {
                    cur.disabled
                };
                if new_addr != cur.address
                    || new_iface != cur.interface
                    || new_comment != cur.comment
                {
                    self.backend.remove_ipv6_address(&cur.id)?;
                    let new_id = self
                        .backend
                        .add_ipv6_address(new_addr, new_iface, new_comment)?;
                    if new_disabled {
                        self.backend.set_ipv6_address_disabled(&new_id, true)?;
                    }
                } else if new_disabled != cur.disabled {
                    self.backend
                        .set_ipv6_address_disabled(&cur.id, new_disabled)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ipv6/address", "remove") => {
                let ids: Vec<String> = self
                    .backend
                    .list_ipv6_addresses()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.remove_ipv6_address(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ipv6/address", "enable") => {
                let ids: Vec<String> = self
                    .backend
                    .list_ipv6_addresses()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.set_ipv6_address_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ipv6/address", "disable") => {
                let ids: Vec<String> = self
                    .backend
                    .list_ipv6_addresses()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.set_ipv6_address_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ipv6/route", "print") => {
                let routes = self.backend.list_ipv6_routes();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   DST-ADDRESS            GATEWAY                DIST  COMMENT".to_string(),
                ];
                for (i, r) in routes.iter().enumerate() {
                    let flag = if r.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<22} {:<22} {:<5} {}",
                        i, flag, r.dst_address, r.gateway, r.distance, r.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), r.id.clone());
                    row.insert("dst-address".into(), r.dst_address.clone());
                    row.insert("gateway".into(), r.gateway.clone());
                    row.insert("distance".into(), r.distance.to_string());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ipv6/route", "add") => {
                let dst = kv
                    .get("dst-address")
                    .cloned()
                    .unwrap_or_else(|| "::/0".into());
                let gateway = kv
                    .get("gateway")
                    .ok_or("missing parameter 'gateway'")?
                    .clone();
                let distance: u8 = kv
                    .get("distance")
                    .map(|d| d.parse().map_err(|_| format!("invalid distance '{d}'")))
                    .transpose()?
                    .unwrap_or(1);
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_ipv6_route(dst, gateway, distance, comment)?;
                if disabled {
                    self.backend.set_ipv6_route_disabled(&id, true)?;
                }
                Ok(ret_output(id))
            }
            ("ipv6/route", "remove") => {
                let ids: Vec<String> = self
                    .backend
                    .list_ipv6_routes()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.remove_ipv6_route(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ipv6/route", "enable") => {
                let ids: Vec<String> = self
                    .backend
                    .list_ipv6_routes()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.set_ipv6_route_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ipv6/route", "disable") => {
                let ids: Vec<String> = self
                    .backend
                    .list_ipv6_routes()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.set_ipv6_route_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }

            // ---- Firewall (filter, nat, mangle, raw, address-list) ----
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "print",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let rules = self.backend.list_firewall_rules(table);
                let counters = openros_firewall::read_nft_rule_counters();
                let mut rows = Vec::new();
                let mut lines = vec![format!("Flags: X - DISABLED ({table})")];
                for (i, r) in rules.iter().enumerate() {
                    // Left out of the kernel until its host name resolves.
                    let pending = !r.disabled
                        && ["src-address", "dst-address"].iter().any(|k| {
                            r.params
                                .get(*k)
                                .is_some_and(|v| openros_firewall::names::is_pending(v, false))
                        });
                    let flag = if r.disabled {
                        "X"
                    } else if pending {
                        "I"
                    } else {
                        " "
                    };
                    if pending {
                        lines.push(format!(" ;;; {}", openros_firewall::names::UNRESOLVED));
                    }
                    let extra: Vec<String> =
                        r.params.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    let extra_str = if extra.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", extra.join(" "))
                    };
                    let (pkts, bytes) = counters.get(&r.id).copied().unwrap_or((0, 0));
                    if !r.comment.is_empty() {
                        lines.push(format!(" ;;; {}", r.comment));
                    }
                    lines.push(format!(
                        " {:<2} {} chain={} action={}{} packets={} bytes={}",
                        i, flag, r.chain, r.action, extra_str, pkts, bytes
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), r.id.clone());
                    row.insert("chain".into(), r.chain.clone());
                    row.insert("action".into(), r.action.clone());
                    row.insert(
                        "disabled".into(),
                        if r.disabled { "yes" } else { "no" }.into(),
                    );
                    if !r.comment.is_empty() {
                        row.insert("comment".into(), r.comment.clone());
                    }
                    if pending {
                        row.insert("invalid".into(), openros_firewall::names::UNRESOLVED.into());
                    }
                    row.insert("packets".into(), pkts.to_string());
                    row.insert("bytes".into(), bytes.to_string());
                    for (k, v) in &r.params {
                        row.insert(k.clone(), v.clone());
                    }
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/firewall/connection", "print") => {
                let rows = read_kernel_conntrack();
                let mut lines = vec![
                    " #  PROTO  SRC-ADDRESS              DST-ADDRESS              STATE        TIMEOUT".to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<6} {:<24} {:<24} {:<12} {}",
                        i,
                        r.get("protocol").map(String::as_str).unwrap_or(""),
                        r.get("src-address").map(String::as_str).unwrap_or(""),
                        r.get("dst-address").map(String::as_str).unwrap_or(""),
                        r.get("state").map(String::as_str).unwrap_or(""),
                        r.get("timeout").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "add",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let chain = kv.get("chain").ok_or("missing parameter 'chain'")?.clone();
                let action = kv.get("action").cloned().unwrap_or_else(|| "accept".into());
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?
                    .unwrap_or(false);
                let place_before = kv.get("place-before").cloned();
                let mut params = kv.clone();
                for k in ["chain", "action", "comment", "disabled", "place-before"] {
                    params.remove(k);
                }
                openros_firewall::validate_firewall_params(&params)?;
                let id = self
                    .backend
                    .add_firewall_rule(table, chain, action, params, comment)?;
                if disabled {
                    self.backend.set_firewall_rule_disabled(table, &id, true)?;
                }
                if let Some(dest) = place_before {
                    let rules = self.backend.list_firewall_rules(table);
                    let dest_idx = if let Ok(n) = dest.parse::<usize>() {
                        n
                    } else if let Some(pos) = rules.iter().position(|r| r.id == dest) {
                        pos
                    } else {
                        return Err(format!("invalid place-before target '{dest}'"));
                    };
                    self.backend.move_firewall_rule(table, &id, dest_idx)?;
                }
                Ok(ret_output(id))
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "set",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, false)?;
                let chain = kv.get("chain").cloned();
                let action = kv.get("action").cloned();
                let comment = kv.get("comment").cloned();
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?;
                let mut params = kv.clone();
                for k in ["numbers", ".id", "chain", "action", "comment", "disabled"] {
                    params.remove(k);
                }
                openros_firewall::validate_firewall_params(&params)?;
                for t in targets {
                    self.backend.set_firewall_rule(
                        table,
                        &t,
                        chain.clone(),
                        action.clone(),
                        params.clone(),
                        disabled,
                        comment.clone(),
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "comment",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                let sel_pos = if kv.contains_key("comment") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &printed.rows, false)?;
                for t in targets {
                    self.backend.set_firewall_rule(
                        table,
                        &t,
                        None,
                        None,
                        BTreeMap::new(),
                        None,
                        Some(comment.clone()),
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "move",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let dest_str = kv
                    .get("destination")
                    .or_else(|| positional.get(1))
                    .ok_or("usage: move <item> destination=<index>")?;
                let dest: usize = dest_str
                    .parse()
                    .map_err(|_| format!("invalid destination index '{dest_str}'"))?;
                let sel_pos = if kv.contains_key("destination") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &printed.rows, false)?;
                // OR-60: Move multiple firewall rules as a single ordered block so moving up
                // preserves their relative order instead of reversing them.
                if let Some((first, rest)) = targets.split_first() {
                    self.backend.move_firewall_rule(table, first, dest)?;
                    let mut after = self
                        .backend
                        .list_firewall_rules(table)
                        .iter()
                        .position(|r| r.id == *first)
                        .unwrap_or(dest);
                    for t in rest {
                        let cur = self
                            .backend
                            .list_firewall_rules(table)
                            .iter()
                            .position(|r| r.id == *t);
                        let slot = match cur {
                            Some(c) if c > after => after + 1,
                            _ => after,
                        };
                        self.backend.move_firewall_rule(table, t, slot)?;
                        if let Some(new_pos) = self
                            .backend
                            .list_firewall_rules(table)
                            .iter()
                            .position(|r| r.id == *t)
                        {
                            after = new_pos;
                        }
                    }
                }
                Ok(CommandOutput::empty())
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "remove",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.remove_firewall_rule(table, &t)?;
                }
                Ok(CommandOutput::empty())
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "enable",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_firewall_rule_disabled(table, &t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            (
                "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw",
                "disable",
            ) => {
                let table = menu.path.rsplit('/').next().unwrap_or("filter");
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_firewall_rule_disabled(table, &t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/firewall/address-list", "print") => {
                let entries = self.backend.list_address_lists();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   LIST             ADDRESS            COMMENT".to_string(),
                ];
                for (i, e) in entries.iter().enumerate() {
                    let flag = if e.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<16} {:<18} {}",
                        i, flag, e.list, e.address, e.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), e.id.clone());
                    row.insert("list".into(), e.list.clone());
                    row.insert("address".into(), e.address.clone());
                    row.insert(
                        "disabled".into(),
                        if e.disabled { "yes" } else { "no" }.into(),
                    );
                    if !e.comment.is_empty() {
                        row.insert("comment".into(), e.comment.clone());
                    }
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/firewall/address-list", "add") => {
                let list = kv.get("list").ok_or("missing parameter 'list'")?.clone();
                let raw_address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                // RouterOS accepts DNS names in address-list entries and resolves them itself.
                let addresses: Vec<String> = if is_ip_or_cidr_or_range(&raw_address) {
                    vec![raw_address]
                } else {
                    use std::net::ToSocketAddrs;
                    let resolved: Vec<String> = match (raw_address.as_str(), 0u16).to_socket_addrs()
                    {
                        Ok(it) => it
                            .filter_map(|sa| match sa {
                                std::net::SocketAddr::V4(v4) => Some(v4.ip().to_string()),
                                _ => None,
                            })
                            .collect(),
                        Err(_) => Vec::new(),
                    };
                    if resolved.is_empty() {
                        return Err(format!(
                            "cannot resolve address-list hostname '{raw_address}'"
                        ));
                    }
                    resolved
                };
                let mut first_id = None;
                for address in addresses {
                    let id =
                        self.backend
                            .add_address_list(list.clone(), address, comment.clone())?;
                    if disabled {
                        self.backend.set_address_list_disabled(&id, true)?;
                    }
                    if first_id.is_none() {
                        first_id = Some(id);
                    }
                }
                Ok(ret_output(first_id.unwrap_or_default()))
            }
            ("ip/firewall/address-list", "set") | ("ip/firewall/address-list", "comment") => {
                let targets = sel_targets()?;
                let existing = self.backend.list_address_lists();
                for t in targets {
                    let cur = existing
                        .iter()
                        .enumerate()
                        .find(|(idx, e)| e.id == t || idx.to_string() == t)
                        .map(|(_, e)| e.clone())
                        .ok_or_else(|| format!("address-list item '{t}' not found"))?;
                    // OR-57: Edit the entry in place. Removing and re-adding it changed the
                    // `.id` and moved the row to the end of the table, so WinBox and REST lost
                    // track of the row they had just edited.
                    let new_disabled = match kv.get("disabled") {
                        Some(v) => Some(
                            Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'"))?,
                        ),
                        None => None,
                    };
                    self.backend.set_address_list(
                        &cur.id,
                        kv.get("list").cloned(),
                        kv.get("address").cloned(),
                        kv.get("comment").cloned(),
                    )?;
                    if let Some(dis) = new_disabled
                        && dis != cur.disabled
                    {
                        self.backend.set_address_list_disabled(&cur.id, dis)?;
                    }
                }
                Ok(CommandOutput::empty())
            }
            ("ip/firewall/address-list", "remove") => {
                let ids: Vec<String> = self
                    .backend
                    .list_address_lists()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.remove_address_list(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/firewall/address-list", "enable") => {
                let ids: Vec<String> = self
                    .backend
                    .list_address_lists()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.set_address_list_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/firewall/address-list", "disable") => {
                let ids: Vec<String> = self
                    .backend
                    .list_address_lists()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.set_address_list_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }

            // ---- IP Pool, DHCP Client/Server/Network/Lease, DNS ----
            ("ip/pool", "print") => {
                let pools = self.backend.list_pools();
                let claims = collect_pool_claims(&self.backend);
                let inventory = openros_sys::build_pool_inventory(&pools, &claims);
                let mut rows = Vec::new();
                let mut lines = vec![
                    " #  NAME          RANGES                         NEXT-POOL    USED/TOTAL  COMMENT"
                        .to_string(),
                ];
                for (i, p) in pools.iter().enumerate() {
                    let st = &inventory[i];
                    lines.push(format!(
                        " {:<2} {:<13} {:<30} {:<12} {}/{:<9} {}",
                        i, p.name, p.ranges, p.next_pool, st.used, st.total, p.comment
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), p.id.clone());
                    row.insert("name".into(), p.name.clone());
                    row.insert("ranges".into(), p.ranges.clone());
                    row.insert("next-pool".into(), p.next_pool.clone());
                    row.insert("total".into(), st.total.to_string());
                    row.insert("used".into(), st.used.to_string());
                    row.insert("available".into(), st.free.to_string());
                    row.insert("free".into(), st.free.to_string());
                    row.insert("conflicts".into(), st.conflicts.to_string());
                    row.insert("free-ranges".into(), st.free_ranges.clone());
                    row.insert("comment".into(), p.comment.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/pool", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let ranges = kv
                    .get("ranges")
                    .ok_or("missing parameter 'ranges'")?
                    .clone();
                let next_pool = kv
                    .get("next-pool")
                    .cloned()
                    .filter(|s| s != "none")
                    .unwrap_or_default();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_pool(name, ranges, next_pool, comment)?;
                Ok(ret_output(id))
            }
            ("ip/pool", "set") => {
                let sel = sel_arg()?;
                let name = kv.get("name").cloned();
                let ranges = kv.get("ranges").cloned();
                let next_pool = kv.get("next-pool").cloned();
                let comment = kv.get("comment").cloned();
                self.backend
                    .set_pool(sel, name, ranges, next_pool, comment)?;
                Ok(CommandOutput::empty())
            }
            ("ip/pool", "comment") => {
                let sel = sel_arg()?;
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                self.backend
                    .set_pool(sel, None, None, None, Some(comment))?;
                Ok(CommandOutput::empty())
            }
            ("ip/pool", "remove") => {
                let ids: Vec<String> = self
                    .backend
                    .list_pools()
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                for t in resolve_stable_ids(sel_targets()?, &ids) {
                    self.backend.remove_pool(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/pool/used", "print") => {
                let pools = self.backend.list_pools();
                let claims = collect_pool_claims(&self.backend);
                let mut owners: BTreeMap<
                    String,
                    std::collections::BTreeSet<(String, String, String)>,
                > = BTreeMap::new();
                for c in &claims {
                    owners.entry(c.address.clone()).or_default().insert((
                        c.service.clone(),
                        c.user.clone(),
                        c.mac_address.to_ascii_lowercase(),
                    ));
                }
                let mut rows = Vec::new();
                let mut lines = vec![
                    " #  POOL          ADDRESS          SERVICE   INTERFACE     USER             MAC-ADDRESS        CONFLICT"
                        .to_string(),
                ];
                for (i, c) in claims.iter().enumerate() {
                    let pool_name = pools
                        .iter()
                        .find(|p| {
                            openros_sys::expand_pool_ranges(&pools, &p.name, false)
                                .iter()
                                .any(|(_, s, e)| {
                                    c.address
                                        .parse::<std::net::Ipv4Addr>()
                                        .map(|ip| ip >= *s && ip <= *e)
                                        .unwrap_or(false)
                                })
                        })
                        .map(|p| p.name.clone())
                        .unwrap_or_default();
                    let conflict = owners.get(&c.address).map(|o| o.len() > 1).unwrap_or(false);
                    lines.push(format!(
                        " {:<2} {:<13} {:<16} {:<9} {:<13} {:<16} {:<18} {}",
                        i,
                        pool_name,
                        c.address,
                        c.service,
                        c.interface,
                        c.user,
                        c.mac_address,
                        if conflict { "yes" } else { "no" }
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), format!("*PU{}", i + 1));
                    row.insert("pool".into(), pool_name);
                    row.insert("address".into(), c.address.clone());
                    row.insert("owner".into(), format!("{}:{}", c.service, c.user));
                    row.insert("info".into(), c.mac_address.clone());
                    row.insert("service".into(), c.service.clone());
                    row.insert("interface".into(), c.interface.clone());
                    row.insert("user".into(), c.user.clone());
                    row.insert("mac-address".into(), c.mac_address.clone());
                    row.insert(
                        "conflict".into(),
                        if conflict { "yes" } else { "no" }.into(),
                    );
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/pool/inventory", "print") => {
                let pools = self.backend.list_pools();
                let claims = collect_pool_claims(&self.backend);
                let inventory = openros_sys::build_pool_inventory(&pools, &claims);
                let mut rows = Vec::new();
                let mut lines = vec![
                    " #  POOL          TOTAL    USED     FREE     CONFLICTS  FREE-RANGES"
                        .to_string(),
                ];
                for (i, inv) in inventory.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<13} {:<8} {:<8} {:<8} {:<10} {}",
                        i, inv.pool, inv.total, inv.used, inv.free, inv.conflicts, inv.free_ranges
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), format!("*PI{}", i + 1));
                    row.insert("pool".into(), inv.pool.clone());
                    row.insert("total".into(), inv.total.to_string());
                    row.insert("used".into(), inv.used.to_string());
                    row.insert("free".into(), inv.free.to_string());
                    row.insert("available".into(), inv.free.to_string());
                    row.insert("conflicts".into(), inv.conflicts.to_string());
                    row.insert("free-ranges".into(), inv.free_ranges.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-client", "print") => {
                let clients = self.backend.list_dhcp_clients();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   INTERFACE  STATUS     ADDRESS             GATEWAY".to_string(),
                ];
                for (i, c) in clients.iter().enumerate() {
                    let flag = if c.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<10} {:<10} {:<19} {}",
                        i, flag, c.interface, c.status, c.address, c.gateway
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), c.id.clone());
                    row.insert("interface".into(), c.interface.clone());
                    row.insert("status".into(), c.status.clone());
                    row.insert("address".into(), c.address.clone());
                    row.insert("gateway".into(), c.gateway.clone());
                    row.insert(
                        "add-default-route".into(),
                        if c.add_default_route { "yes" } else { "no" }.into(),
                    );
                    row.insert(
                        "use-peer-dns".into(),
                        if c.use_peer_dns { "yes" } else { "no" }.into(),
                    );
                    row.insert(
                        "disabled".into(),
                        if c.disabled { "yes" } else { "no" }.into(),
                    );
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-client", "add") => {
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let add_default_route = kv
                    .get("add-default-route")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(true);
                let use_peer_dns = kv
                    .get("use-peer-dns")
                    .and_then(|v| Value::parse_bool(v))
                    .unwrap_or(true);
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_dhcp_client_with_disabled(
                    interface,
                    add_default_route,
                    use_peer_dns,
                    disabled,
                    comment,
                )?;
                Ok(ret_output(id))
            }
            ("ip/dhcp-client", "set") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, false)?;
                let add_default_route = kv
                    .get("add-default-route")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?;
                let use_peer_dns = kv
                    .get("use-peer-dns")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?;
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?;
                let comment = kv.get("comment").cloned();
                for t in targets {
                    self.backend.set_dhcp_client(
                        &t,
                        add_default_route,
                        use_peer_dns,
                        disabled,
                        comment.clone(),
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "comment") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                let sel_pos = if kv.contains_key("comment") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &printed.rows, false)?;
                for t in targets {
                    self.backend
                        .set_dhcp_client(&t, None, None, None, Some(comment.clone()))?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "renew") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.renew_dhcp_client(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "release") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.release_dhcp_client(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "remove") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.remove_dhcp_client(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "enable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_dhcp_client_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-client", "disable") => {
                let printed = self.dispatch(menu, "print", &[], actor)?;
                let targets = self.resolve_targets(&positional, &kv, &printed.rows, true)?;
                for t in targets {
                    self.backend.set_dhcp_client_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server", "print") => {
                let servers = self.backend.list_dhcp_servers();
                let opt_binds = self.backend.list_generic("ip/dhcp-server/option-bind");
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   NAME       INTERFACE  ADDRESS-POOL  LEASE-TIME  DHCP-OPTION".to_string(),
                ];
                for (i, s) in servers.iter().enumerate() {
                    let flag = if s.disabled { "X" } else { " " };
                    let opt = opt_binds
                        .iter()
                        .find(|b| b.get("server").map(String::as_str) == Some(s.name.as_str()))
                        .and_then(|b| b.get("option"))
                        .map(String::as_str)
                        .unwrap_or("");
                    lines.push(format!(
                        " {:<2} {} {:<10} {:<10} {:<13} {:<11} {}",
                        i, flag, s.name, s.interface, s.address_pool, s.lease_time, opt
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), s.id.clone());
                    row.insert("name".into(), s.name.clone());
                    row.insert("interface".into(), s.interface.clone());
                    row.insert("address-pool".into(), s.address_pool.clone());
                    row.insert("lease-time".into(), s.lease_time.clone());
                    row.insert(
                        "disabled".into(),
                        if s.disabled { "yes" } else { "no" }.into(),
                    );
                    if !opt.is_empty() {
                        row.insert("dhcp-option".into(), opt.to_string());
                    }
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-server", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let pool = kv
                    .get("address-pool")
                    .or_else(|| kv.get("pool"))
                    .cloned()
                    .unwrap_or_else(|| "static-only".into());
                let lease_time = kv
                    .get("lease-time")
                    .cloned()
                    .unwrap_or_else(|| "30m".into());
                // [G-07] Validate lease-time strictly (including compound forms like 1h30m, 1w)
                openros_daemons::dhcp_server::parse_lease_time_strict(&lease_time)?;
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_dhcp_server(
                    name.clone(),
                    interface,
                    pool,
                    lease_time,
                    comment,
                )?;
                if let Some(dis) = kv.get("disabled")
                    && Value::parse_bool(dis) == Some(true)
                {
                    let _ = self.backend.set_dhcp_server_disabled(&id, true);
                }
                // [G-06] Persist optional custom DHCP option binding for this server
                if let Some(opt_name) = kv.get("dhcp-option").or_else(|| kv.get("dhcp-option-set"))
                {
                    let mut m = BTreeMap::new();
                    m.insert("server".into(), name);
                    m.insert("option".into(), opt_name.clone());
                    let _ = self.backend.add_generic("ip/dhcp-server/option-bind", m);
                }
                Ok(ret_output(id))
            }
            ("ip/dhcp-server", "set") => {
                let target = sel_arg()?.to_string();
                let disabled = kv.get("disabled").and_then(|s| Value::parse_bool(s));
                if let Some(lt) = kv.get("lease-time") {
                    openros_daemons::dhcp_server::parse_lease_time_strict(lt)?;
                }
                let prev_name = self
                    .backend
                    .list_dhcp_servers()
                    .iter()
                    .enumerate()
                    .find(|(i, s)| s.id == target || s.name == target || i.to_string() == target)
                    .map(|(_, s)| s.name.clone());
                self.backend.set_dhcp_server(
                    &target,
                    kv.get("name").cloned(),
                    kv.get("interface").cloned(),
                    kv.get("address-pool").or_else(|| kv.get("pool")).cloned(),
                    kv.get("lease-time").cloned(),
                    disabled,
                    kv.get("comment").cloned(),
                )?;
                if let Some(opt_name) = kv.get("dhcp-option").or_else(|| kv.get("dhcp-option-set"))
                {
                    let srv_name = kv
                        .get("name")
                        .cloned()
                        .or(prev_name)
                        .unwrap_or_else(|| target.clone());
                    let binds = self.backend.list_generic("ip/dhcp-server/option-bind");
                    if let Some(existing) = binds
                        .iter()
                        .find(|b| b.get("server").map(String::as_str) == Some(srv_name.as_str()))
                        && let Some(bid) = existing.get(".id")
                    {
                        let mut upd = BTreeMap::new();
                        upd.insert("server".into(), srv_name);
                        upd.insert("option".into(), opt_name.clone());
                        let _ = self
                            .backend
                            .set_generic("ip/dhcp-server/option-bind", bid, upd);
                    } else {
                        let mut m = BTreeMap::new();
                        m.insert("server".into(), srv_name);
                        m.insert("option".into(), opt_name.clone());
                        let _ = self.backend.add_generic("ip/dhcp-server/option-bind", m);
                    }
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server", "remove") => {
                for t in sel_targets()? {
                    self.backend.remove_dhcp_server(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server", "enable") => {
                for t in sel_targets()? {
                    self.backend.set_dhcp_server_disabled(&t, false)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server", "disable") => {
                for t in sel_targets()? {
                    self.backend.set_dhcp_server_disabled(&t, true)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server/network", "print") => {
                let nets = self.backend.list_dhcp_networks();
                let mut rows = Vec::new();
                let mut lines = vec![
                    " #  ADDRESS            GATEWAY          DNS-SERVER       DOMAIN".to_string(),
                ];
                for (i, n) in nets.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<18} {:<16} {:<16} {}",
                        i, n.address, n.gateway, n.dns_server, n.domain
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), n.id.clone());
                    row.insert("address".into(), n.address.clone());
                    row.insert("gateway".into(), n.gateway.clone());
                    row.insert("dns-server".into(), n.dns_server.clone());
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-server/network", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let gateway = kv.get("gateway").cloned().unwrap_or_default();
                let dns_server = kv
                    .get("dns-server")
                    .or_else(|| kv.get("dns"))
                    .cloned()
                    .unwrap_or_default();
                let domain = kv.get("domain").cloned().unwrap_or_default();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self
                    .backend
                    .add_dhcp_network(address, gateway, dns_server, domain, comment)?;
                Ok(ret_output(id))
            }
            ("ip/dhcp-server/network", "set") => {
                let target = sel_arg()?.to_string();
                self.backend.set_dhcp_network(
                    &target,
                    kv.get("address").cloned(),
                    kv.get("gateway").cloned(),
                    kv.get("dns-server").or_else(|| kv.get("dns")).cloned(),
                    kv.get("domain").cloned(),
                    kv.get("comment").cloned(),
                )?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server/network", "remove") => {
                for t in sel_targets()? {
                    self.backend.remove_dhcp_network(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server/lease", "print") => {
                let leases = self.backend.list_dhcp_leases();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED, D - DYNAMIC".to_string(),
                    " #    ADDRESS          MAC-ADDRESS        SERVER       STATUS".to_string(),
                ];
                let mut static_macs = std::collections::BTreeSet::new();
                for l in &leases {
                    static_macs.insert(l.mac_address.to_ascii_lowercase());
                    let idx = rows.len();
                    let flag = if l.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<16} {:<18} {:<12} static",
                        idx, flag, l.address, l.mac_address, l.server
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), l.id.clone());
                    row.insert("address".into(), l.address.clone());
                    row.insert("mac-address".into(), l.mac_address.clone());
                    row.insert("server".into(), l.server.clone());
                    row.insert("status".into(), "waiting".into());
                    rows.push(row);
                }
                if let Ok(tsv) = std::fs::read_to_string("/run/openros-dhcp-leases.tsv") {
                    for line in tsv.lines() {
                        let cols: Vec<&str> = line.split('\t').collect();
                        if cols.len() < 5 {
                            continue;
                        }
                        if static_macs.contains(&cols[1].to_ascii_lowercase()) {
                            continue;
                        }
                        let idx = rows.len();
                        lines.push(format!(
                            " {:<2} D {:<16} {:<18} {:<12} bound ({})",
                            idx, cols[0], cols[1], cols[2], cols[3]
                        ));
                        let mut row = BTreeMap::new();
                        row.insert("address".into(), cols[0].into());
                        row.insert("mac-address".into(), cols[1].into());
                        row.insert("server".into(), cols[2].into());
                        row.insert("host-name".into(), cols[3].into());
                        row.insert("dynamic".into(), "yes".into());
                        row.insert("status".into(), "bound".into());
                        rows.push(row);
                    }
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dhcp-server/lease", "add") => {
                let address = kv
                    .get("address")
                    .ok_or("missing parameter 'address'")?
                    .clone();
                let mac = kv
                    .get("mac-address")
                    .ok_or("missing parameter 'mac-address'")?
                    .clone();
                let server = kv.get("server").cloned().unwrap_or_default();
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_dhcp_lease(address, mac, server, comment)?;
                if let Some(dis) = kv.get("disabled")
                    && Value::parse_bool(dis) == Some(true)
                {
                    let _ = self
                        .backend
                        .set_dhcp_lease(&id, None, None, None, Some(true), None);
                }
                Ok(ret_output(id))
            }
            ("ip/dhcp-server/lease", "set") => {
                let target = sel_arg()?.to_string();
                let disabled = kv.get("disabled").and_then(|s| Value::parse_bool(s));
                self.backend.set_dhcp_lease(
                    &target,
                    kv.get("address").cloned(),
                    kv.get("mac-address").cloned(),
                    kv.get("server").cloned(),
                    disabled,
                    kv.get("comment").cloned(),
                )?;
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server/lease", "enable") => {
                for t in sel_targets()? {
                    self.backend
                        .set_dhcp_lease(&t, None, None, None, Some(false), None)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server/lease", "disable") => {
                for t in sel_targets()? {
                    self.backend
                        .set_dhcp_lease(&t, None, None, None, Some(true), None)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dhcp-server/lease", "remove") => {
                for t in sel_targets()? {
                    self.backend.remove_dhcp_lease(&t)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dns", "print") => {
                let dns = self.backend.dns_settings();
                let servers = dns.servers.join(",");
                let allow = if dns.allow_remote_requests {
                    "yes"
                } else {
                    "no"
                };
                let mut row = BTreeMap::new();
                row.insert("servers".into(), servers.clone());
                row.insert("allow-remote-requests".into(), allow.into());
                Ok(CommandOutput {
                    text: format!(
                        "                servers: {servers}\n  allow-remote-requests: {allow}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("ip/dns", "set") => {
                let mut settings: DnsSettings = self.backend.dns_settings();
                if let Some(srvs) = kv.get("servers") {
                    settings.servers = srvs
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                }
                if let Some(allow_s) = kv.get("allow-remote-requests") {
                    settings.allow_remote_requests = Value::parse_bool(allow_s)
                        .ok_or_else(|| format!("invalid boolean '{allow_s}'"))?;
                }
                self.backend.set_dns_settings(settings)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dns/static", "print") => {
                let recs = self.backend.list_dns_static();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   NAME                  TYPE  ADDRESS".to_string(),
                ];
                for (i, r) in recs.iter().enumerate() {
                    let flag = if r.disabled { "X" } else { " " };
                    lines.push(format!(
                        " {:<2} {} {:<21} {:<5} {}",
                        i, flag, r.name, r.record_type, r.address
                    ));
                    let mut row = BTreeMap::new();
                    row.insert(".id".into(), r.id.clone());
                    row.insert("name".into(), r.name.clone());
                    row.insert("type".into(), r.record_type.clone());
                    row.insert("address".into(), r.address.clone());
                    row.insert(
                        "disabled".into(),
                        if r.disabled { "yes" } else { "no" }.into(),
                    );
                    if !r.comment.is_empty() {
                        row.insert("comment".into(), r.comment.clone());
                    }
                    if !r.forward_to.is_empty() {
                        row.insert("forward-to".into(), r.forward_to.clone());
                    }
                    if r.match_subdomain {
                        row.insert("match-subdomain".into(), "yes".into());
                    }
                    if !r.regexp.is_empty() {
                        row.insert("regexp".into(), r.regexp.clone());
                    }
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/dns/static", "add") => {
                let regexp = kv.get("regexp").cloned().unwrap_or_default();
                let forward_to = kv.get("forward-to").cloned().unwrap_or_default();
                let match_subdomain = kv
                    .get("match-subdomain")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?
                    .unwrap_or_default();
                let name = match kv.get("name") {
                    Some(n) => n.clone(),
                    // RouterOS allows regexp-only entries without a name.
                    None if !regexp.is_empty() => String::new(),
                    None => return Err("missing parameter 'name'".into()),
                };
                let address = match kv.get("address") {
                    Some(a) => a.clone(),
                    // FWD (forward zone) records have no address.
                    None if kv
                        .get("type")
                        .map(|t| t.eq_ignore_ascii_case("FWD"))
                        .unwrap_or(false) =>
                    {
                        String::new()
                    }
                    None => return Err("missing parameter 'address'".into()),
                };
                let rtype = kv
                    .get("type")
                    .cloned()
                    .unwrap_or_else(|| if address.contains(':') { "AAAA" } else { "A" }.into());
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?
                    .unwrap_or(false);
                let comment = kv.get("comment").cloned().unwrap_or_default();
                let id = self.backend.add_dns_static_ex(
                    name,
                    address,
                    rtype,
                    comment,
                    forward_to,
                    match_subdomain,
                    regexp,
                )?;
                if disabled {
                    self.backend
                        .set_dns_static(&id, None, None, Some(true), None)?;
                }
                Ok(ret_output(id))
            }
            ("ip/dns/static", "set") => {
                let sel = sel_arg()?;
                let name = kv.get("name").cloned();
                let address = kv.get("address").cloned();
                let disabled = kv
                    .get("disabled")
                    .map(|v| Value::parse_bool(v).ok_or_else(|| format!("invalid boolean '{v}'")))
                    .transpose()?;
                let comment = kv.get("comment").cloned();
                self.backend
                    .set_dns_static(sel, name, address, disabled, comment)?;
                Ok(CommandOutput::empty())
            }
            ("ip/dns/static", "enable") => {
                for t in sel_targets()? {
                    self.backend
                        .set_dns_static(&t, None, None, Some(false), None)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dns/static", "disable") => {
                for t in sel_targets()? {
                    self.backend
                        .set_dns_static(&t, None, None, Some(true), None)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/dns/static", "remove") => {
                for t in sel_targets()? {
                    self.backend.remove_dns_static(&t)?;
                }
                Ok(CommandOutput::empty())
            }

            // ---- Safe Mode ----
            ("safe-mode", "print") => {
                let (active, owner) = match &self.safe_mode {
                    Some(s) => ("yes", s.owner.as_str()),
                    None => ("no", ""),
                };
                Ok(CommandOutput::message(format!(
                    "  active: {active}\n   owner: {owner}\n"
                )))
            }
            ("safe-mode", "take") => {
                if let Some(ref existing) = self.safe_mode {
                    if existing.owner != actor {
                        return Err(format!(
                            "Safe Mode is already active (held by '{}')",
                            existing.owner
                        ));
                    }
                    return Ok(CommandOutput::message("Safe Mode already active.\n"));
                }
                self.safe_mode = Some(SafeModeState {
                    owner: actor.to_string(),
                    snapshot: self.backend.snapshot(),
                });
                Ok(CommandOutput::message("Safe Mode taken.\n"))
            }
            ("safe-mode", "release") => {
                let owner = self
                    .safe_mode
                    .as_ref()
                    .map(|s| s.owner.clone())
                    .ok_or("Safe Mode is not active")?;
                if owner != actor && !self.actor_has_policy(actor, openros_auth::Policy::Policy) {
                    return Err(format!(
                        "Safe Mode is held by '{owner}'; only the owner or a full admin may release it"
                    ));
                }
                self.safe_mode = None;
                self.persist_if_enabled()?;
                Ok(CommandOutput::message(
                    "Safe Mode released; changes committed.\n",
                ))
            }
            ("safe-mode", "rollback") => {
                let owner = self
                    .safe_mode
                    .as_ref()
                    .map(|s| s.owner.clone())
                    .ok_or("Safe Mode is not active")?;
                if owner != actor && !self.actor_has_policy(actor, openros_auth::Policy::Policy) {
                    return Err(format!(
                        "Safe Mode is held by '{owner}'; only the owner or a full admin may roll it back"
                    ));
                }
                let state = self.safe_mode.take().ok_or("Safe Mode is not active")?;
                self.restore_safe_mode_snapshot(&state.owner, state.snapshot)?;
                self.resync_all_services();
                self.bump_revision();
                self.persist_if_enabled()?;
                Ok(CommandOutput::message("Safe Mode rolled back.\n"))
            }

            (_, "export") => {
                let inc_sens = self.actor_has_policy(actor, openros_auth::Policy::Sensitive);
                Ok(CommandOutput::message(self.export_all_for(inc_sens)))
            }

            ("user", "print") => {
                let raw_rows = self.backend.list_generic("user");
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   NAME          GROUP         COMMENT".to_string(),
                ];
                for (i, r) in raw_rows.iter().enumerate() {
                    let flag = if r.get("disabled").map(String::as_str) == Some("yes") {
                        "X"
                    } else {
                        " "
                    };
                    let name = r.get("name").map(String::as_str).unwrap_or("");
                    let group = r.get("group").map(String::as_str).unwrap_or("");
                    let comment = r.get("comment").map(String::as_str).unwrap_or("");
                    lines.push(format!(
                        " {:<2} {} {:<13} {:<13} {}",
                        i, flag, name, group, comment
                    ));
                    let mut sanitized = r.clone();
                    sanitized.remove("password");
                    sanitized.remove("winbox-verifier");
                    sanitized.remove("ssh-hash");
                    rows.push(sanitized);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("user", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                openros_auth::validate_username(&name)?;
                let group = kv
                    .get("group")
                    .cloned()
                    .unwrap_or_else(|| "read".to_string());
                let groups = self.backend.list_generic("user/group");
                if !groups
                    .iter()
                    .any(|g| g.get("name").map(String::as_str) == Some(group.as_str()))
                {
                    return Err(format!("unknown user group '{group}'"));
                }
                if self
                    .backend
                    .list_generic("user")
                    .iter()
                    .any(|u| u.get("name").map(String::as_str) == Some(name.as_str()))
                {
                    return Err(format!("user '{name}' already exists"));
                }
                let raw_pw = kv.get("password").cloned().unwrap_or_default();
                let is_passwordless =
                    raw_pw.is_empty() || openros_auth::is_locked_password(&raw_pw);
                let mut fields = BTreeMap::new();
                fields.insert("name".into(), name.clone());
                fields.insert("group".into(), group);
                // OR-14: A user created without a password (e.g. via `/import` of an `/export`)
                // must have a locked password and start disabled so it can never log in blank.
                fields.insert(
                    "password".into(),
                    if is_passwordless {
                        openros_auth::LOCKED_PASSWORD_HASH.to_string()
                    } else {
                        raw_pw
                    },
                );
                protect_user_credentials(&name, &mut fields);
                fields.insert(
                    "disabled".into(),
                    if is_passwordless
                        || kv
                            .get("disabled")
                            .and_then(|v| Value::parse_bool(v))
                            .unwrap_or(false)
                    {
                        "yes"
                    } else {
                        "no"
                    }
                    .into(),
                );
                fields.insert(
                    "comment".into(),
                    kv.get("comment").cloned().unwrap_or_default(),
                );
                let id = self.backend.add_generic("user", fields)?;
                Ok(ret_output(id))
            }
            ("user", "set") => {
                let rows = self.backend.list_generic("user");
                let targets = self.resolve_targets(&positional, &kv, &rows, false)?;
                let mut updates = kv.clone();
                updates.remove("numbers");
                if let Some(new_name) = updates.get("name") {
                    openros_auth::validate_username(new_name)?;
                }
                if let Some(group) = updates.get("group") {
                    let groups = self.backend.list_generic("user/group");
                    if !groups
                        .iter()
                        .any(|g| g.get("name").map(String::as_str) == Some(group.as_str()))
                    {
                        return Err(format!("unknown user group '{group}'"));
                    }
                }
                if let Some(dis) = updates.get("disabled").cloned() {
                    let b = Value::parse_bool(&dis)
                        .ok_or_else(|| format!("invalid boolean '{dis}'"))?;
                    updates.insert("disabled".into(), if b { "yes" } else { "no" }.into());
                }
                if updates.get("disabled").map(String::as_str) == Some("yes")
                    || updates
                        .get("group")
                        .is_some_and(|g| !self.is_full_policy_group(g))
                {
                    self.ensure_active_full_admin_remains(&targets)?;
                }
                for t in targets {
                    let mut row_updates = updates.clone();
                    let target_row = rows.iter().find(|r| {
                        r.get(".id").map(String::as_str) == Some(t.as_str())
                            || r.get("name").map(String::as_str) == Some(t.as_str())
                    });
                    if let (Some(new_group), Some(row)) = (row_updates.get("group"), target_row) {
                        let target_name = row.get("name").map(String::as_str).unwrap_or("");
                        let cur_group = row.get("group").map(String::as_str).unwrap_or("");
                        if target_name == actor && new_group != cur_group {
                            return Err("cannot change group of currently logged-in user".into());
                        }
                    }
                    if row_updates.contains_key("password") {
                        let uname = row_updates.get("name").cloned().unwrap_or_else(|| {
                            target_row
                                .and_then(|r| r.get("name").cloned())
                                .unwrap_or_default()
                        });
                        protect_user_credentials(&uname, &mut row_updates);
                    }
                    self.backend.set_generic("user", &t, row_updates)?;
                }
                Ok(CommandOutput::empty())
            }
            ("user/group", "print") => {
                let rows = self.backend.list_generic("user/group");
                let mut lines = vec![" #  NAME          POLICY".to_string()];
                for (i, r) in rows.iter().enumerate() {
                    let name = r.get("name").map(String::as_str).unwrap_or("");
                    let policy = r.get("policy").map(String::as_str).unwrap_or("");
                    lines.push(format!(" {:<2} {:<13} {}", i, name, policy));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("user/group", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                openros_auth::validate_username(&name)?;
                let policy_raw = kv
                    .get("policy")
                    .ok_or("missing parameter 'policy'")?
                    .clone();
                for tok in policy_raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    openros_auth::Policy::parse(tok)?;
                }
                let mut fields = BTreeMap::new();
                fields.insert("name".into(), name);
                fields.insert("policy".into(), policy_raw);
                fields.insert(
                    "comment".into(),
                    kv.get("comment").cloned().unwrap_or_default(),
                );
                let id = self.backend.add_generic("user/group", fields)?;
                Ok(ret_output(id))
            }

            ("ip/service", "print") => {
                let rows = self.backend.list_generic("ip/service");
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   NAME      PORT   ADDRESS".to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    let flag = if r.get("disabled").map(String::as_str) == Some("yes") {
                        "X"
                    } else {
                        " "
                    };
                    let name = r.get("name").map(String::as_str).unwrap_or("");
                    let port = r.get("port").map(String::as_str).unwrap_or("");
                    let addr = r.get("address").map(String::as_str).unwrap_or("");
                    lines.push(format!(
                        " {:<2} {} {:<9} {:<6} {}",
                        i, flag, name, port, addr
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/service", "set") => {
                let rows = self.backend.list_generic("ip/service");
                let targets = self.resolve_targets(&positional, &kv, &rows, false)?;
                let mut updates = kv.clone();
                updates.remove("numbers");
                if let Some(p_str) = updates.get("port") {
                    let port: u16 = p_str
                        .parse()
                        .map_err(|_| format!("invalid service port '{p_str}'"))?;
                    if port == 0 {
                        return Err("service port must be in 1..=65535".into());
                    }
                }
                if let Some(dis) = updates.get("disabled").cloned() {
                    let b = Value::parse_bool(&dis)
                        .ok_or_else(|| format!("invalid boolean '{dis}'"))?;
                    updates.insert("disabled".into(), if b { "yes" } else { "no" }.into());
                }
                for t in targets {
                    self.backend
                        .set_generic("ip/service", &t, updates.clone())?;
                }
                Ok(CommandOutput::empty())
            }

            // ---- Tier 3: WireGuard, Tunnels (VXLAN/Bonding/VRRP/EoIP), QoS, Scheduler, NTP Client ----
            ("interface/wireguard", "print") => {
                let raw_rows = self.backend.list_generic("interface/wireguard");
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED, R - RUNNING".to_string(),
                    " #   NAME        LISTEN-PORT  MTU   PUBLIC-KEY".to_string(),
                ];
                for (i, r) in raw_rows.iter().enumerate() {
                    let flag = if r.get("disabled").map(String::as_str) == Some("yes") {
                        "X"
                    } else {
                        "R"
                    };
                    let name = r.get("name").map(String::as_str).unwrap_or("");
                    let port = r.get("listen-port").map(String::as_str).unwrap_or("13231");
                    let mtu = r.get("mtu").map(String::as_str).unwrap_or("1420");
                    let pubk = r.get("public-key").map(String::as_str).unwrap_or("");
                    lines.push(format!(
                        " {:<2} {} {:<11} {:<12} {:<5} {}",
                        i, flag, name, port, mtu, pubk
                    ));
                    let mut sanitized = r.clone();
                    sanitized.remove("private-key");
                    rows.push(sanitized);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/wireguard", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let existing = self.backend.list_generic("interface/wireguard");
                if existing
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some(name.as_str()))
                {
                    return Err(format!("wireguard interface '{name}' already exists"));
                }
                let raw_port: u16 = kv
                    .get("listen-port")
                    .map(|s| s.parse().map_err(|_| format!("invalid listen-port '{s}'")))
                    .transpose()?
                    .unwrap_or(0);
                // RouterOS default WireGuard listen-port starts at 13231 when omitted or 0
                let listen_port: u16 = if raw_port == 0 {
                    let used: std::collections::BTreeSet<u16> = existing
                        .iter()
                        .filter_map(|r| r.get("listen-port").and_then(|s| s.parse::<u16>().ok()))
                        .collect();
                    (13231u16..=65535u16)
                        .find(|p| !used.contains(p))
                        .unwrap_or(13231)
                } else {
                    raw_port
                };
                let mtu: u16 = kv
                    .get("mtu")
                    .map(|s| s.parse().map_err(|_| format!("invalid mtu '{s}'")))
                    .transpose()?
                    .unwrap_or(1420);
                let (priv_k, pub_k) = if let Some(pk) = kv
                    .get("private-key")
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
                {
                    let derived = openros_vpn::derive_wireguard_public_key(pk)?;
                    (pk.clone(), derived)
                } else {
                    openros_vpn::generate_wireguard_keypair(&name)
                };
                let mut fields = BTreeMap::new();
                fields.insert("name".into(), name);
                fields.insert("listen-port".into(), listen_port.to_string());
                fields.insert("mtu".into(), mtu.to_string());
                fields.insert("private-key".into(), priv_k);
                fields.insert("public-key".into(), pub_k);
                fields.insert(
                    "disabled".into(),
                    if kv
                        .get("disabled")
                        .and_then(|v| Value::parse_bool(v))
                        .unwrap_or(false)
                    {
                        "yes"
                    } else {
                        "no"
                    }
                    .into(),
                );
                if let Some(c) = kv.get("comment") {
                    fields.insert("comment".into(), c.clone());
                }
                let id = self.backend.add_generic("interface/wireguard", fields)?;
                Ok(ret_output(id))
            }
            ("interface/wireguard", "set") => {
                let rows = self.backend.list_generic("interface/wireguard");
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                let mut updates = kv.clone();
                updates.remove("numbers");
                if let Some(lp_s) = updates.get("listen-port").cloned() {
                    let lp: u16 = lp_s
                        .parse()
                        .map_err(|_| format!("invalid listen-port '{lp_s}'"))?;
                    if lp == 0 {
                        updates.insert("listen-port".into(), "13231".into());
                    }
                }
                if let Some(mtu_s) = updates.get("mtu").cloned() {
                    let _: u16 = mtu_s
                        .parse()
                        .map_err(|_| format!("invalid mtu '{mtu_s}'"))?;
                }
                if let Some(pk) = updates.get("private-key").cloned() {
                    if pk.is_empty() || pk.eq_ignore_ascii_case("auto") {
                        let (new_priv, new_pub) = openros_vpn::generate_wireguard_keypair("wg-set");
                        updates.insert("private-key".into(), new_priv);
                        updates.insert("public-key".into(), new_pub);
                    } else {
                        let derived = openros_vpn::derive_wireguard_public_key(&pk)?;
                        updates.insert("public-key".into(), derived);
                    }
                }
                if let Some(dis) = updates.get("disabled").cloned() {
                    let b = Value::parse_bool(&dis)
                        .ok_or_else(|| format!("invalid boolean '{dis}'"))?;
                    updates.insert("disabled".into(), if b { "yes" } else { "no" }.into());
                }
                for t in targets {
                    self.backend
                        .set_generic("interface/wireguard", &t, updates.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/wireguard/peers", "add") => {
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let mut fields = kv.clone();
                // Support private-key=auto or explicit client private key (auto-derives public-key if omitted)
                if let Some(priv_k) = kv.get("private-key").cloned() {
                    if priv_k.eq_ignore_ascii_case("auto") {
                        let (gen_priv, gen_pub) =
                            openros_vpn::generate_wireguard_keypair(&interface);
                        fields.insert("private-key".into(), gen_priv);
                        if kv
                            .get("public-key")
                            .map(|s| s.trim().is_empty())
                            .unwrap_or(true)
                        {
                            fields.insert("public-key".into(), gen_pub);
                        }
                    } else if !priv_k.is_empty() {
                        let derived = openros_vpn::derive_wireguard_public_key(&priv_k)?;
                        if kv
                            .get("public-key")
                            .map(|s| s.trim().is_empty())
                            .unwrap_or(true)
                        {
                            fields.insert("public-key".into(), derived);
                        }
                    }
                }
                if let Some(psk) = kv.get("preshared-key").cloned() {
                    if psk.eq_ignore_ascii_case("auto") {
                        fields.insert(
                            "preshared-key".into(),
                            openros_vpn::generate_wireguard_preshared_key(),
                        );
                    } else if !psk.is_empty() {
                        openros_vpn::validate_wireguard_key(&psk)?;
                    }
                }
                let public_key = fields
                    .get("public-key")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or("missing parameter 'public-key'")?
                    .trim()
                    .to_string();
                openros_vpn::validate_wireguard_key(&public_key)?;
                let allowed = kv.get("allowed-address").cloned().unwrap_or_default();
                for cidr in allowed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if Value::parse_cidr(cidr).is_none() {
                        return Err(format!("invalid CIDR in allowed-address: '{cidr}'"));
                    }
                }
                fields.insert("interface".into(), interface);
                fields.insert("public-key".into(), public_key);
                fields.insert("allowed-address".into(), allowed);
                if let Some(dis) = kv.get("disabled") {
                    let b = Value::parse_bool(dis).unwrap_or(false);
                    fields.insert("disabled".into(), if b { "yes" } else { "no" }.into());
                } else {
                    fields
                        .entry("disabled".into())
                        .or_insert_with(|| "no".into());
                }
                let id = self
                    .backend
                    .add_generic("interface/wireguard/peers", fields)?;
                Ok(ret_output(id))
            }
            ("interface/wireguard/peers", "set") => {
                let rows = self.backend.list_generic("interface/wireguard/peers");
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                let mut updates = kv.clone();
                updates.remove("numbers");
                if let Some(priv_k) = updates.get("private-key").cloned() {
                    if priv_k.eq_ignore_ascii_case("auto") {
                        let (gen_priv, gen_pub) =
                            openros_vpn::generate_wireguard_keypair("wg-peer");
                        updates.insert("private-key".into(), gen_priv);
                        if !updates.contains_key("public-key") {
                            updates.insert("public-key".into(), gen_pub);
                        }
                    } else if !priv_k.is_empty() {
                        let derived = openros_vpn::derive_wireguard_public_key(&priv_k)?;
                        if !updates.contains_key("public-key") {
                            updates.insert("public-key".into(), derived);
                        }
                    }
                }
                if let Some(psk) = updates.get("preshared-key").cloned() {
                    if psk.eq_ignore_ascii_case("auto") {
                        updates.insert(
                            "preshared-key".into(),
                            openros_vpn::generate_wireguard_preshared_key(),
                        );
                    } else if !psk.is_empty() {
                        openros_vpn::validate_wireguard_key(&psk)?;
                    }
                }
                if let Some(pk) = updates.get("public-key") {
                    openros_vpn::validate_wireguard_key(pk)?;
                }
                if let Some(allowed) = updates.get("allowed-address") {
                    for cidr in allowed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if Value::parse_cidr(cidr).is_none() {
                            return Err(format!("invalid CIDR in allowed-address: '{cidr}'"));
                        }
                    }
                }
                if let Some(dis) = updates.get("disabled").cloned() {
                    let b = Value::parse_bool(&dis)
                        .ok_or_else(|| format!("invalid boolean '{dis}'"))?;
                    updates.insert("disabled".into(), if b { "yes" } else { "no" }.into());
                }
                for t in targets {
                    self.backend
                        .set_generic("interface/wireguard/peers", &t, updates.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/vxlan", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let vni: u32 = kv
                    .get("vni")
                    .ok_or("missing parameter 'vni'")?
                    .parse()
                    .map_err(|_| "invalid vni (expected 1..=16777215)".to_string())?;
                if vni == 0 || vni > 16_777_215 {
                    return Err("vni must be in 1..=16777215".into());
                }
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("vni".into(), vni.to_string());
                fields.entry("port".into()).or_insert_with(|| "8472".into());
                fields.entry("mtu".into()).or_insert_with(|| "1450".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("interface/vxlan", fields)?;
                Ok(ret_output(id))
            }
            ("interface/bonding", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let mode = kv
                    .get("mode")
                    .cloned()
                    .unwrap_or_else(|| "802.3ad".to_string());
                let valid_modes = [
                    "balance-rr",
                    "active-backup",
                    "balance-xor",
                    "broadcast",
                    "802.3ad",
                    "balance-tlb",
                    "balance-alb",
                ];
                if !valid_modes.contains(&mode.as_str()) {
                    return Err(format!("invalid bonding mode '{mode}'"));
                }
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("mode".into(), mode);
                fields.entry("mtu".into()).or_insert_with(|| "1500".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("interface/bonding", fields)?;
                Ok(ret_output(id))
            }
            ("interface/vrrp", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let vrid: u8 = kv
                    .get("vrid")
                    .map(|s| s.parse().map_err(|_| format!("invalid vrid '{s}'")))
                    .transpose()?
                    .unwrap_or(1);
                if vrid == 0 {
                    return Err("vrid must be in 1..=255".into());
                }
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("interface".into(), interface);
                fields.insert("vrid".into(), vrid.to_string());
                fields
                    .entry("priority".into())
                    .or_insert_with(|| "100".into());
                fields
                    .entry("interval".into())
                    .or_insert_with(|| "1s".into());
                fields
                    .entry("preemption-mode".into())
                    .or_insert_with(|| "yes".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("interface/vrrp", fields)?;
                Ok(ret_output(id))
            }
            ("interface/eoip", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let _remote = kv
                    .get("remote-address")
                    .ok_or("missing parameter 'remote-address'")?;
                let tid: u16 = kv
                    .get("tunnel-id")
                    .map(|s| s.parse().map_err(|_| format!("invalid tunnel-id '{s}'")))
                    .transpose()?
                    .unwrap_or(0);
                if let Some(ka) = kv.get("keepalive") {
                    openros_daemons::eoip::parse_keepalive(ka)?;
                }
                let mtu_in: u16 = kv
                    .get("mtu")
                    .map(|s| s.parse().map_err(|_| format!("invalid mtu '{s}'")))
                    .transpose()?
                    .unwrap_or(0);
                let eff_mtu = openros_daemons::eoip::effective_mtu(false, mtu_in)?;
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("tunnel-id".into(), tid.to_string());
                fields.insert("mtu".into(), eff_mtu.to_string());
                fields
                    .entry("keepalive".into())
                    .or_insert_with(|| "10s,10".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("interface/eoip", fields)?;
                Ok(ret_output(id))
            }
            ("queue/simple", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let target = kv
                    .get("target")
                    .cloned()
                    .unwrap_or_else(|| "0.0.0.0/0".to_string());
                let max_limit = kv
                    .get("max-limit")
                    .cloned()
                    .unwrap_or_else(|| "0/0".to_string());
                openros_qos::parse_up_down_bps(&max_limit)?;
                if let Some(lim) = kv.get("limit-at") {
                    openros_qos::parse_up_down_bps(lim)?;
                }
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("target".into(), target);
                fields.insert("max-limit".into(), max_limit);
                fields
                    .entry("priority".into())
                    .or_insert_with(|| "8/8".into());
                fields
                    .entry("queue".into())
                    .or_insert_with(|| "default-small/default-small".into());
                fields
                    .entry("parent".into())
                    .or_insert_with(|| "none".into());
                fields
                    .entry("burst-limit".into())
                    .or_insert_with(|| "0/0".into());
                fields
                    .entry("burst-threshold".into())
                    .or_insert_with(|| "0/0".into());
                fields
                    .entry("burst-time".into())
                    .or_insert_with(|| "0s/0s".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("queue/simple", fields)?;
                Ok(ret_output(id))
            }
            ("queue/simple", "move") => {
                // [D-10] Reorder Simple Queue entries (`move <index|id> destination=<pos>`)
                let mut rows = self.backend.list_generic("queue/simple");
                if rows.is_empty() {
                    return Err("no simple queues to move".into());
                }
                let src_tok = positional
                    .first()
                    .or_else(|| kv.get("numbers"))
                    .ok_or("missing queue index or id")?;
                let src_idx = if let Ok(n) = src_tok.parse::<usize>() {
                    if n >= rows.len() {
                        return Err(format!("queue index {n} out of range"));
                    }
                    n
                } else {
                    rows.iter()
                        .position(|r| {
                            r.get(".id").map(String::as_str) == Some(src_tok.as_str())
                                || r.get("name").map(String::as_str) == Some(src_tok.as_str())
                        })
                        .ok_or_else(|| format!("queue '{src_tok}' not found"))?
                };
                let dst_str = kv
                    .get("destination")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'destination'")?;
                let dst_idx: usize = dst_str
                    .parse()
                    .map_err(|_| format!("invalid destination '{dst_str}'"))?;
                let item = rows.remove(src_idx);
                let insert_at = dst_idx.min(rows.len());
                rows.insert(insert_at, item);
                // Rewrite queue/simple table in the new order
                for r in self.backend.list_generic("queue/simple") {
                    if let Some(id) = r.get(".id") {
                        let _ = self.backend.remove_generic("queue/simple", id);
                    }
                }
                for mut r in rows {
                    r.remove(".id");
                    let _ = self.backend.add_generic("queue/simple", r)?;
                }
                Ok(CommandOutput::empty())
            }
            ("queue/tree", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let parent = kv
                    .get("parent")
                    .cloned()
                    .unwrap_or_else(|| "global".to_string());
                let max_limit = kv
                    .get("max-limit")
                    .cloned()
                    .unwrap_or_else(|| "0".to_string());
                openros_qos::parse_rate_bps(&max_limit)?;
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("parent".into(), parent);
                fields.insert("max-limit".into(), max_limit);
                fields
                    .entry("priority".into())
                    .or_insert_with(|| "8".into());
                fields
                    .entry("queue".into())
                    .or_insert_with(|| "default-small".into());
                fields
                    .entry("burst-limit".into())
                    .or_insert_with(|| "0".into());
                fields
                    .entry("burst-threshold".into())
                    .or_insert_with(|| "0".into());
                fields
                    .entry("burst-time".into())
                    .or_insert_with(|| "0s".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("queue/tree", fields)?;
                Ok(ret_output(id))
            }
            ("queue/type", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let kind_raw = kv.get("kind").ok_or("missing parameter 'kind'")?.clone();
                let kind = openros_qos::QueueKind::parse(&kind_raw)
                    .ok_or_else(|| format!("invalid queue kind '{kind_raw}'"))?;
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("kind".into(), kind.as_str().into());
                let id = self.backend.add_generic("queue/type", fields)?;
                Ok(ret_output(id))
            }
            ("system/scheduler", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let interval = kv
                    .get("interval")
                    .cloned()
                    .unwrap_or_else(|| "0s".to_string());
                openros_daemons::scheduler::parse_interval_secs(&interval)?;
                let on_event = kv
                    .get("on-event")
                    .ok_or("missing parameter 'on-event'")?
                    .clone();
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("interval".into(), interval);
                fields.insert("on-event".into(), on_event);
                fields
                    .entry("run-count".into())
                    .or_insert_with(|| "0".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                // [security] The daemon runs `on-event` as this `owner`, not as a blanket-trusted
                // actor -- always the real actor creating the entry, never whatever a caller
                // might pass in `owner=` themselves (that would let a low-privilege actor claim
                // someone else's identity for a script that runs unattended, later, with that
                // identity's real permissions).
                fields.insert("owner".into(), actor.to_string());
                let id = self.backend.add_generic("system/scheduler", fields)?;
                Ok(ret_output(id))
            }
            ("system/scheduler", "set") => {
                let rows = self.backend.list_generic("system/scheduler");
                let targets = self.resolve_targets(&positional, &kv, &rows, false)?;
                let mut updates = kv.clone();
                updates.remove("numbers");
                // [security] Re-stamp `owner` to whoever is editing this entry, same reasoning
                // as `add`: the daemon runs `on-event` as this entry's `owner`, so an entry must
                // never keep running with an *earlier* owner's permissions once someone else
                // has changed what it does. Ignore any `owner=` the caller passed themselves.
                updates.insert("owner".into(), actor.to_string());
                for t in targets {
                    self.backend
                        .set_generic("system/scheduler", &t, updates.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            ("system/ntp/client", "print") => {
                let cur = self
                    .backend
                    .list_generic("system/ntp/client")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let enabled = cur.get("enabled").map(String::as_str).unwrap_or("no");
                let mode = cur.get("mode").map(String::as_str).unwrap_or("unicast");
                let servers = cur.get("servers").map(String::as_str).unwrap_or("");
                let status = cur.get("status").map(String::as_str).unwrap_or("stopped");
                let synced = cur.get("synced-server").map(String::as_str).unwrap_or("");
                let offset = cur
                    .get("system-offset")
                    .map(String::as_str)
                    .unwrap_or("0ms");
                let mut row = BTreeMap::new();
                row.insert("enabled".into(), enabled.into());
                row.insert("mode".into(), mode.into());
                row.insert("servers".into(), servers.into());
                row.insert("status".into(), status.into());
                row.insert("synced-server".into(), synced.into());
                row.insert("system-offset".into(), offset.into());
                Ok(CommandOutput {
                    text: format!(
                        "        enabled: {enabled}\n           mode: {mode}\n        servers: {servers}\n         status: {status}\n  synced-server: {synced}\n  system-offset: {offset}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("system/ntp/client", "set") => {
                let existing = self.backend.list_generic("system/ntp/client");
                let mut fields = existing.into_iter().next().unwrap_or_default();
                if let Some(en) = kv.get("enabled") {
                    let b =
                        Value::parse_bool(en).ok_or_else(|| format!("invalid boolean '{en}'"))?;
                    fields.insert("enabled".into(), if b { "yes" } else { "no" }.into());
                    if !b {
                        fields.insert("status".into(), "stopped".into());
                    } else if fields
                        .get("status")
                        .map(String::as_str)
                        .unwrap_or("stopped")
                        == "stopped"
                    {
                        fields.insert("status".into(), "waiting".into());
                    }
                }
                if let Some(mode) = kv.get("mode") {
                    fields.insert("mode".into(), mode.clone());
                }
                if let Some(servers) = kv.get("servers") {
                    fields.insert("servers".into(), servers.clone());
                }
                if let Some(st) = kv.get("status") {
                    fields.insert("status".into(), st.clone());
                }
                if let Some(ss) = kv.get("synced-server") {
                    fields.insert("synced-server".into(), ss.clone());
                }
                if let Some(off) = kv.get("system-offset") {
                    fields.insert("system-offset".into(), off.clone());
                }
                fields
                    .entry("enabled".into())
                    .or_insert_with(|| "no".into());
                fields
                    .entry("mode".into())
                    .or_insert_with(|| "unicast".into());
                fields
                    .entry("status".into())
                    .or_insert_with(|| "stopped".into());
                if let Some(id) = fields.get(".id").cloned() {
                    fields.remove(".id");
                    self.backend.set_generic("system/ntp/client", &id, fields)?;
                } else {
                    self.backend.add_generic("system/ntp/client", fields)?;
                }
                Ok(CommandOutput::empty())
            }

            ("tool/torch", "print") => self.exec_torch(args, actor),
            ("interface/wireguard/peers", "print") => {
                let raw_rows = self.backend.list_generic("interface/wireguard/peers");
                let live_wg = read_wg_peer_dump();
                let mut rows = Vec::new();
                let mut lines = vec![
                    "Flags: X - DISABLED".to_string(),
                    " #   IFACE  PUBLIC-KEY                                    ALLOWED            RX      TX      HANDSHAKE".to_string(),
                ];
                for (i, r) in raw_rows.iter().enumerate() {
                    let flag = if r.get("disabled").map(String::as_str) == Some("yes") {
                        "X"
                    } else {
                        " "
                    };
                    let iface = r.get("interface").map(String::as_str).unwrap_or("");
                    let pubk = r.get("public-key").map(String::as_str).unwrap_or("");
                    let allowed = r.get("allowed-address").map(String::as_str).unwrap_or("");
                    let (ep, hs, rx, tx) = live_wg
                        .get(&(iface.to_string(), pubk.to_string()))
                        .cloned()
                        .unwrap_or_else(|| (String::new(), 0, 0, 0));
                    let hs_age = if hs == 0 {
                        0u64
                    } else {
                        let now_s = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(hs);
                        now_s.saturating_sub(hs)
                    };
                    let hs_str = if hs == 0 {
                        "never".to_string()
                    } else {
                        format!("{hs_age}s")
                    };
                    lines.push(format!(
                        " {:<2} {} {:<6} {:<44} {:<18} {:<7} {:<7} {}",
                        i, flag, iface, pubk, allowed, rx, tx, hs_str
                    ));
                    let mut row = r.clone();
                    row.insert("rx".into(), rx.to_string());
                    row.insert("tx".into(), tx.to_string());
                    row.insert("last-handshake".into(), hs_str);
                    row.insert("last-handshake-secs".into(), hs_age.to_string());
                    if !ep.is_empty() {
                        let (ep_host, ep_port) = if let Some(rest) = ep.strip_prefix('[') {
                            rest.split_once("]:")
                                .map(|(h, p)| (h.to_string(), p.to_string()))
                                .unwrap_or((ep.clone(), String::new()))
                        } else if let Some((h, p)) = ep.rsplit_once(':') {
                            (h.to_string(), p.to_string())
                        } else {
                            (ep.clone(), String::new())
                        };
                        row.insert("current-endpoint-address".into(), ep_host);
                        if !ep_port.is_empty() {
                            row.insert("current-endpoint-port".into(), ep_port);
                        }
                    }
                    rows.push(row);
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/ipsec/active-peers", "print") => {
                let rows = read_swanctl_active_peers();
                let mut lines = vec![
                    " #  ID              STATE         LOCAL-ADDRESS        REMOTE-ADDRESS"
                        .to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<15} {:<13} {:<20} {}",
                        i,
                        r.get("id").map(String::as_str).unwrap_or(""),
                        r.get("state").map(String::as_str).unwrap_or(""),
                        r.get("local-address").map(String::as_str).unwrap_or(""),
                        r.get("remote-address").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ip/ipsec/installed-sa", "print") => {
                let rows = read_xfrm_installed_sa();
                let mut lines = vec![
                    " #  SPI         STATE   SRC-ADDRESS      DST-ADDRESS      ENC-ALGORITHM"
                        .to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<11} {:<7} {:<16} {:<16} {}",
                        i,
                        r.get("spi").map(String::as_str).unwrap_or(""),
                        r.get("state").map(String::as_str).unwrap_or(""),
                        r.get("src-address").map(String::as_str).unwrap_or(""),
                        r.get("dst-address").map(String::as_str).unwrap_or(""),
                        r.get("enc-algorithm").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ppp/active", "print") => {
                let rows = read_active_ppp_sessions();
                let mut lines = vec![
                    " #  NAME            SERVICE   CALLER-ID        ADDRESS          UPTIME"
                        .to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<15} {:<9} {:<16} {:<16} {}",
                        i,
                        r.get("name").map(String::as_str).unwrap_or(""),
                        r.get("service").map(String::as_str).unwrap_or("pppoe"),
                        r.get("caller-id").map(String::as_str).unwrap_or(""),
                        r.get("address").map(String::as_str).unwrap_or(""),
                        r.get("uptime").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ppp/active", "remove") => {
                let sel = sel_arg()?;
                disconnect_active_ppp_session(sel)?;
                Ok(CommandOutput::empty())
            }
            ("ppp/profile", "print") => {
                let rows = self.backend.list_generic("ppp/profile");
                let mut lines = vec![
                    "Flags: * - DEFAULT".to_string(),
                    " #   NAME                LOCAL-ADDRESS    REMOTE-ADDRESS   DNS-SERVER      USE-ENCRYPTION".to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    let flag = if r.get("default").map(String::as_str) == Some("yes") {
                        "*"
                    } else {
                        " "
                    };
                    lines.push(format!(
                        " {:<2} {} {:<19} {:<16} {:<16} {:<15} {}",
                        i,
                        flag,
                        r.get("name").map(String::as_str).unwrap_or(""),
                        r.get("local-address").map(String::as_str).unwrap_or(""),
                        r.get("remote-address").map(String::as_str).unwrap_or(""),
                        r.get("dns-server").map(String::as_str).unwrap_or(""),
                        r.get("use-encryption")
                            .map(String::as_str)
                            .unwrap_or("default"),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ppp/profile", "add") => {
                let name = kv
                    .get("name")
                    .ok_or("missing parameter 'name'")?
                    .trim()
                    .to_string();
                if name.is_empty() {
                    return Err("profile name cannot be empty".into());
                }
                if self
                    .backend
                    .list_generic("ppp/profile")
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some(name.as_str()))
                {
                    return Err(format!("PPP profile '{name}' already exists"));
                }
                let pools = self.backend.list_pools();
                for key in ["local-address", "remote-address"] {
                    if let Some(val) = kv.get(key) {
                        validate_ip_or_pool(val, &pools, key)?;
                    }
                }
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("default".into(), "no".into());
                fields
                    .entry("local-address".into())
                    .or_insert_with(String::new);
                fields
                    .entry("remote-address".into())
                    .or_insert_with(String::new);
                fields
                    .entry("dns-server".into())
                    .or_insert_with(String::new);
                fields
                    .entry("change-tcp-mss".into())
                    .or_insert_with(|| "default".into());
                fields
                    .entry("use-compression".into())
                    .or_insert_with(|| "default".into());
                fields
                    .entry("use-encryption".into())
                    .or_insert_with(|| "default".into());
                fields
                    .entry("use-mpls".into())
                    .or_insert_with(|| "default".into());
                fields
                    .entry("use-ipv6".into())
                    .or_insert_with(|| "yes".into());
                fields
                    .entry("only-one".into())
                    .or_insert_with(|| "default".into());
                let id = self.backend.add_generic("ppp/profile", fields)?;
                Ok(ret_output(id))
            }
            ("ppp/profile", "set") => {
                let rows = self.backend.list_generic("ppp/profile");
                let targets = self.resolve_targets(&positional, &kv, &rows, false)?;
                let pools = self.backend.list_pools();
                let mut updates = kv.clone();
                updates.remove("numbers");
                if let Some(name) = updates.get("name").cloned() {
                    let name = name.trim().to_string();
                    if name.is_empty() {
                        return Err("profile name cannot be empty".into());
                    }
                    if targets.len() > 1
                        || rows.iter().any(|r| {
                            r.get("name").map(String::as_str) == Some(name.as_str())
                                && !r
                                    .get(".id")
                                    .is_some_and(|id| targets.iter().any(|t| t == id))
                        })
                    {
                        return Err(format!("PPP profile '{name}' already exists"));
                    }
                    updates.insert("name".into(), name);
                }
                for key in ["local-address", "remote-address"] {
                    if let Some(val) = updates.get(key).cloned() {
                        if val.eq_ignore_ascii_case("none") {
                            updates.insert(key.into(), String::new());
                        } else {
                            validate_ip_or_pool(&val, &pools, key)?;
                        }
                    }
                }
                for t in targets {
                    self.backend
                        .set_generic("ppp/profile", &t, updates.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            ("ppp/secret", "add") => {
                let name = kv
                    .get("name")
                    .ok_or("missing parameter 'name'")?
                    .trim()
                    .to_string();
                if name.is_empty() {
                    return Err("secret name cannot be empty".into());
                }
                validate_chap_secrets_field("name", &name)?;
                if let Some(pw) = kv.get("password") {
                    validate_chap_secrets_field("password", pw)?;
                }
                let service = kv.get("service").cloned().unwrap_or_else(|| "any".into());
                validate_ppp_service(&service)?;
                let profile = kv
                    .get("profile")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "default".into());
                let profiles = self.backend.list_generic("ppp/profile");
                if !profiles
                    .iter()
                    .any(|p| p.get("name").map(String::as_str) == Some(profile.as_str()))
                {
                    return Err(format!("PPP profile '{profile}' does not exist"));
                }
                let pools = self.backend.list_pools();
                for key in ["local-address", "remote-address"] {
                    if let Some(val) = kv.get(key) {
                        validate_ip_or_pool(val, &pools, key)?;
                    }
                }
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("service".into(), service);
                fields.insert("profile".into(), profile);
                fields.entry("password".into()).or_insert_with(String::new);
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("ppp/secret", fields)?;
                Ok(ret_output(id))
            }
            ("ppp/secret", "set") => {
                let rows = self.backend.list_generic("ppp/secret");
                let targets = self.resolve_targets(&positional, &kv, &rows, false)?;
                let pools = self.backend.list_pools();
                let mut updates = kv.clone();
                updates.remove("numbers");
                if let Some(name) = updates.get("name") {
                    validate_chap_secrets_field("name", name)?;
                }
                if let Some(pw) = updates.get("password") {
                    validate_chap_secrets_field("password", pw)?;
                }
                if let Some(service) = updates.get("service") {
                    validate_ppp_service(service)?;
                }
                if let Some(profile) = updates.get("profile")
                    && !profile.is_empty()
                {
                    let profiles = self.backend.list_generic("ppp/profile");
                    if !profiles
                        .iter()
                        .any(|p| p.get("name").map(String::as_str) == Some(profile.as_str()))
                    {
                        return Err(format!("PPP profile '{profile}' does not exist"));
                    }
                }
                for key in ["local-address", "remote-address"] {
                    if let Some(val) = updates.get(key).cloned() {
                        if val.eq_ignore_ascii_case("none") {
                            updates.insert(key.into(), String::new());
                        } else {
                            validate_ip_or_pool(&val, &pools, key)?;
                        }
                    }
                }
                for t in targets {
                    self.backend
                        .set_generic("ppp/secret", &t, updates.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            (
                path @ ("ppp/aaa"
                | "ip/dhcp-server/config"
                | "interface/pptp-server/server"
                | "interface/l2tp-server/server"
                | "interface/sstp-server/server"),
                "print",
            ) => {
                let mut row = self
                    .backend
                    .list_generic(path)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                // The text is built here, so masking the returned rows later would not
                // cover it (the L2TP server keeps its IPsec secret in this table).
                let hide = !self.actor_has_policy(actor, openros_auth::Policy::Sensitive);
                if hide {
                    row.retain(|k, _| !is_secret_param_key(k));
                }
                let mut text = String::new();
                for col in menu
                    .columns
                    .iter()
                    .filter(|c| !hide || !is_secret_param_key(c))
                {
                    let v = row.get(*col).map(String::as_str).unwrap_or("");
                    text.push_str(&format!("  {col}: {v}\n"));
                }
                Ok(CommandOutput {
                    text,
                    rows: vec![row],
                })
            }
            (
                path @ ("ppp/aaa"
                | "ip/dhcp-server/config"
                | "interface/pptp-server/server"
                | "interface/l2tp-server/server"
                | "interface/sstp-server/server"
                | "ip/ipsec/settings"
                | "tool/romon"),
                "set",
            ) => {
                let mut updates = kv.clone();
                updates.remove("numbers");
                if let Some(dp) = updates.get("default-profile")
                    && !dp.is_empty()
                {
                    let profiles = self.backend.list_generic("ppp/profile");
                    if !profiles
                        .iter()
                        .any(|p| p.get("name").map(String::as_str) == Some(dp.as_str()))
                    {
                        return Err(format!("PPP profile '{dp}' does not exist"));
                    }
                }
                for bkey in [
                    "enabled",
                    "use-radius",
                    "accounting",
                    "verify-client-certificate",
                    "one-session-per-host",
                    "allow-fast-path",
                ] {
                    if let Some(v) = updates.get(bkey).cloned()
                        && let Some(b) = Value::parse_bool(&v)
                    {
                        updates.insert(bkey.into(), if b { "yes" } else { "no" }.into());
                    }
                }
                if self.backend.list_generic(path).is_empty() {
                    self.backend.add_generic(path, updates)?;
                } else {
                    self.backend.set_generic(path, "0", updates)?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/ovpn-server/server", "add") => {
                let name = kv.get("name").cloned().unwrap_or_else(|| {
                    let n = self
                        .backend
                        .list_generic("interface/ovpn-server/server")
                        .len()
                        + 1;
                    format!("ovpn-server{n}")
                });
                let dp = kv
                    .get("default-profile")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "default".into());
                let profiles = self.backend.list_generic("ppp/profile");
                if !profiles
                    .iter()
                    .any(|p| p.get("name").map(String::as_str) == Some(dp.as_str()))
                {
                    return Err(format!("PPP profile '{dp}' does not exist"));
                }
                validate_safe_object_name("interface/ovpn-server/server", &name)?;
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("default-profile".into(), dp);
                fields.entry("port".into()).or_insert_with(|| "1194".into());
                fields.entry("mode".into()).or_insert_with(|| "ip".into());
                fields
                    .entry("protocol".into())
                    .or_insert_with(|| "tcp".into());
                fields
                    .entry("netmask".into())
                    .or_insert_with(|| "24".into());
                fields
                    .entry("max-mtu".into())
                    .or_insert_with(|| "1500".into());
                fields
                    .entry("keepalive-timeout".into())
                    .or_insert_with(|| "60".into());
                fields
                    .entry("certificate".into())
                    .or_insert_with(|| "none".into());
                fields
                    .entry("require-client-certificate".into())
                    .or_insert_with(|| "no".into());
                fields
                    .entry("tls-version".into())
                    .or_insert_with(|| "any".into());
                fields
                    .entry("auth".into())
                    .or_insert_with(|| "sha256".into());
                fields
                    .entry("cipher".into())
                    .or_insert_with(|| "aes256-gcm".into());
                fields
                    .entry("redirect-gateway".into())
                    .or_insert_with(|| "disabled".into());
                fields.entry("vrf".into()).or_insert_with(|| "main".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self
                    .backend
                    .add_generic("interface/ovpn-server/server", fields)?;
                Ok(ret_output(id))
            }
            ("interface/ovpn-server/server", "set") => {
                let rows = self.backend.list_generic("interface/ovpn-server/server");
                let mut updates = kv.clone();
                updates.remove("numbers");
                if let Some(name) = updates.get("name") {
                    validate_safe_object_name("interface/ovpn-server/server", name)?;
                }
                if let Some(dp) = updates.get("default-profile")
                    && !dp.is_empty()
                {
                    let profiles = self.backend.list_generic("ppp/profile");
                    if !profiles
                        .iter()
                        .any(|p| p.get("name").map(String::as_str) == Some(dp.as_str()))
                    {
                        return Err(format!("PPP profile '{dp}' does not exist"));
                    }
                }
                // Support RouterOS v6-style singleton `set enabled=yes` convenience when no selector given
                if positional.is_empty() && !kv.contains_key("numbers") && rows.is_empty() {
                    if let Some(en) = updates.remove("enabled")
                        && let Some(b) = Value::parse_bool(&en)
                    {
                        updates.insert("disabled".into(), if b { "no" } else { "yes" }.into());
                    }
                    updates
                        .entry("name".into())
                        .or_insert_with(|| "ovpn-server1".into());
                    updates
                        .entry("port".into())
                        .or_insert_with(|| "1194".into());
                    updates.entry("mode".into()).or_insert_with(|| "ip".into());
                    updates
                        .entry("protocol".into())
                        .or_insert_with(|| "tcp".into());
                    updates
                        .entry("netmask".into())
                        .or_insert_with(|| "24".into());
                    updates
                        .entry("default-profile".into())
                        .or_insert_with(|| "default".into());
                    self.backend
                        .add_generic("interface/ovpn-server/server", updates)?;
                    return Ok(CommandOutput::empty());
                }
                let targets =
                    if positional.is_empty() && !kv.contains_key("numbers") && rows.len() == 1 {
                        vec!["0".to_string()]
                    } else {
                        self.resolve_targets(&positional, &kv, &rows, false)?
                    };
                if let Some(en) = updates.remove("enabled")
                    && let Some(b) = Value::parse_bool(&en)
                {
                    updates.insert("disabled".into(), if b { "no" } else { "yes" }.into());
                }
                for t in targets {
                    self.backend.set_generic(
                        "interface/ovpn-server/server",
                        &t,
                        updates.clone(),
                    )?;
                }
                Ok(CommandOutput::empty())
            }
            ("interface/pppoe-server/server", "add") => {
                let service_name = kv.get("service-name").cloned().unwrap_or_else(|| {
                    let n = self
                        .backend
                        .list_generic("interface/pppoe-server/server")
                        .len()
                        + 1;
                    format!("service{n}")
                });
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let dp = kv
                    .get("default-profile")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "default".into());
                let profiles = self.backend.list_generic("ppp/profile");
                if !profiles
                    .iter()
                    .any(|p| p.get("name").map(String::as_str) == Some(dp.as_str()))
                {
                    return Err(format!("PPP profile '{dp}' does not exist"));
                }
                let mut fields = kv.clone();
                fields.insert("service-name".into(), service_name.clone());
                fields.insert("name".into(), service_name);
                fields.insert("interface".into(), interface);
                fields.insert("default-profile".into(), dp);
                fields
                    .entry("max-mtu".into())
                    .or_insert_with(|| "1480".into());
                fields
                    .entry("max-mru".into())
                    .or_insert_with(|| "1480".into());
                fields
                    .entry("keepalive-timeout".into())
                    .or_insert_with(|| "10".into());
                fields
                    .entry("authentication".into())
                    .or_insert_with(|| "pap,chap,mschap1,mschap2".into());
                fields
                    .entry("one-session-per-host".into())
                    .or_insert_with(|| "no".into());
                fields
                    .entry("max-sessions".into())
                    .or_insert_with(|| "0".into());
                fields
                    .entry("accept-empty-service".into())
                    .or_insert_with(|| "no".into());
                fields
                    .entry("accept-untagged".into())
                    .or_insert_with(|| "yes".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self
                    .backend
                    .add_generic("interface/pppoe-server/server", fields)?;
                Ok(ret_output(id))
            }
            ("system/install", "print") => {
                let persistent = std::fs::read_to_string("/run/openros-persistent")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let status = if let Some(ref dev) = persistent {
                    format!("persistent ({dev} mounted on /rw)")
                } else {
                    "volatile (tmpfs on /rw; run '/system install disk=/dev/vda' or '/dev/sda' to install)".into()
                };
                let disks = if self.backend.backend_name() == "mock" {
                    Vec::new()
                } else {
                    openros_sys::discover_block_disks()
                };
                let mut text = format!("  status: {status}\n");
                let installable: Vec<&openros_sys::BlockDiskInfo> =
                    disks.iter().filter(|d| !d.is_cdrom).collect();
                if installable.is_empty() {
                    text.push_str(
                        "  available-disks: none detected (attach a VirtIO/SATA/SCSI/NVMe disk)\n",
                    );
                } else {
                    text.push_str("  available-disks:\n");
                    for d in &installable {
                        text.push_str(&format!(
                            "    - {} ({}, {}, {})\n",
                            d.device,
                            format_disk_size(d.size_bytes),
                            d.interface,
                            d.model
                        ));
                    }
                }
                let mut row = BTreeMap::new();
                row.insert("disk".into(), persistent.unwrap_or_else(|| "none".into()));
                row.insert("status".into(), status);
                Ok(CommandOutput {
                    text,
                    rows: vec![row],
                })
            }
            ("system/install", "run") => {
                let raw_disk = match kv.get("disk").or_else(|| positional.first()) {
                    Some(d) => d.clone(),
                    None => {
                        let disks = if self.backend.backend_name() == "mock" {
                            Vec::new()
                        } else {
                            openros_sys::discover_block_disks()
                        };
                        let avail: Vec<String> = disks
                            .iter()
                            .filter(|d| !d.is_cdrom)
                            .map(|d| format!("{} ({})", d.device, format_disk_size(d.size_bytes)))
                            .collect();
                        let hint = if avail.is_empty() {
                            "no target disks detected".into()
                        } else {
                            format!("detected disks: {}", avail.join(", "))
                        };
                        return Err(format!("usage: /system install disk=/dev/vda ({hint})"));
                    }
                };
                let disk = if raw_disk.starts_with("/dev/") {
                    raw_disk
                } else {
                    format!("/dev/{raw_disk}")
                };
                if !disk.starts_with("/dev/") || disk.contains("..") {
                    return Err(format!("invalid target block device '{disk}'"));
                }
                if self.backend.backend_name() == "mock" {
                    return Ok(CommandOutput::message(format!(
                        "Simulated bootable install on {disk} (OPENROSBOOT + OPENROS-DATA)\n"
                    )));
                }
                if !std::path::Path::new(&disk).exists() {
                    let disks = openros_sys::discover_block_disks();
                    let avail: Vec<String> = disks
                        .iter()
                        .filter(|d| !d.is_cdrom)
                        .map(|d| {
                            format!(
                                "{} ({}, {})",
                                d.device,
                                format_disk_size(d.size_bytes),
                                d.interface
                            )
                        })
                        .collect();
                    let hint = if avail.is_empty() {
                        "no disks detected in /sys/block".into()
                    } else {
                        format!("detected disks: {}", avail.join(", "))
                    };
                    return Err(format!("block device '{disk}' not found ({hint})"));
                }

                // Refuse to overwrite the live boot medium currently mounted on /mnt/iso
                if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
                    for line in mounts.lines() {
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        if cols.len() >= 2
                            && cols[1] == "/mnt/iso"
                            && (cols[0] == disk || cols[0].starts_with(&disk))
                        {
                            return Err(format!(
                                "refusing to overwrite active boot medium '{}' mounted on /mnt/iso",
                                cols[0]
                            ));
                        }
                    }
                }

                let mkfs_ext4 = if std::path::Path::new("/sbin/mkfs.ext4").exists() {
                    "/sbin/mkfs.ext4"
                } else if std::path::Path::new("/usr/sbin/mkfs.ext4").exists() {
                    "/usr/sbin/mkfs.ext4"
                } else {
                    "mkfs.ext4"
                };

                let dev_name = disk.trim_start_matches("/dev/");
                let disk_bytes = std::fs::read_to_string(format!("/sys/block/{dev_name}/size"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0)
                    .saturating_mul(512);
                let has_boot_src = std::path::Path::new("/mnt/iso/boot/vmlinuz").exists()
                    && std::path::Path::new("/mnt/iso/boot/initramfs.cpio.xz").exists()
                    && std::path::Path::new("/mnt/iso/boot/system.sqfs").exists();
                let has_sfdisk = std::path::Path::new("/sbin/sfdisk").exists();
                let has_mkfs_vfat = std::path::Path::new("/sbin/mkfs.vfat").exists();

                // [Q-05] Refuse tiny (< 180 MiB) disks unless caller explicitly passes data-only=yes
                let data_only = kv
                    .get("data-only")
                    .and_then(|s| Value::parse_bool(s))
                    .unwrap_or(false);
                if has_boot_src
                    && has_sfdisk
                    && has_mkfs_vfat
                    && disk_bytes > 0
                    && disk_bytes < 180 * 1024 * 1024
                    && !data_only
                {
                    return Err(format!(
                        "refused: target disk '{disk}' is {} MiB (< 180 MiB minimum for bootable install); use a larger disk or pass data-only=yes",
                        disk_bytes / (1024 * 1024)
                    ));
                }
                let use_full_bootable = has_boot_src
                    && has_sfdisk
                    && has_mkfs_vfat
                    && disk_bytes >= 180 * 1024 * 1024
                    && !data_only;

                let data_dev = if use_full_bootable {
                    let (p1, p2) = if disk.chars().last().is_some_and(|c| c.is_ascii_digit()) {
                        (format!("{disk}p1"), format!("{disk}p2"))
                    } else {
                        (format!("{disk}1"), format!("{disk}2"))
                    };
                    // Best-effort unmount any existing mounts on target disk/partitions
                    for d in [&disk, &p1, &p2] {
                        let _ = std::process::Command::new("umount").arg(d).status();
                    }

                    // 1. Partition MBR: p1 = 256 MiB (or 128 MiB on tiny disks) FAT32 bootable ESP, p2 = rest ext4
                    let mut child = std::process::Command::new("/sbin/sfdisk")
                        .args(["--wipe", "always", "--force", &disk])
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .map_err(|e| format!("failed to run sfdisk: {e}"))?;
                    if let Some(mut stdin) = child.stdin.take() {
                        use std::io::Write;
                        let p1_sectors = if disk_bytes >= 384 * 1024 * 1024 {
                            524_288u64 // 256 MiB
                        } else {
                            262_144u64 // 128 MiB
                        };
                        let script = format!(
                            "label: dos\nstart=2048, size={p1_sectors}, type=c, bootable\ntype=83\n"
                        );
                        let _ = stdin.write_all(script.as_bytes());
                    }
                    let sf_out = child
                        .wait_with_output()
                        .map_err(|e| format!("sfdisk wait failed: {e}"))?;
                    if !sf_out.status.success() {
                        return Err(format!(
                            "sfdisk failed on {disk}: {}",
                            String::from_utf8_lossy(&sf_out.stderr).trim()
                        ));
                    }
                    let _ = std::process::Command::new("blockdev")
                        .args(["--rereadpt", &disk])
                        .status();
                    for _ in 0..30 {
                        if std::path::Path::new(&p1).exists() && std::path::Path::new(&p2).exists()
                        {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    if !std::path::Path::new(&p1).exists() || !std::path::Path::new(&p2).exists() {
                        return Err(format!(
                            "partitions {p1}/{p2} did not appear after partitioning {disk}"
                        ));
                    }

                    // 2. Format p1 (FAT32 boot + UEFI ESP) and copy kernel, initramfs, system.sqfs, GRUB
                    let vf_out = std::process::Command::new("/sbin/mkfs.vfat")
                        .args(["-F", "32", "-n", "OPENROSBOOT", &p1])
                        .output()
                        .map_err(|e| format!("mkfs.vfat failed: {e}"))?;
                    if !vf_out.status.success() {
                        return Err(format!(
                            "mkfs.vfat failed on {p1}: {}",
                            String::from_utf8_lossy(&vf_out.stderr).trim()
                        ));
                    }
                    let _ = std::fs::create_dir_all("/mnt/install-boot");
                    let mnt1 = std::process::Command::new("mount")
                        .args(["-t", "vfat", &p1, "/mnt/install-boot"])
                        .output()
                        .map_err(|e| format!("mount {p1} failed: {e}"))?;
                    if !mnt1.status.success() {
                        return Err(format!(
                            "mount {p1} failed: {}",
                            String::from_utf8_lossy(&mnt1.stderr).trim()
                        ));
                    }
                    let copy_res = (|| -> Result<(), String> {
                        std::fs::create_dir_all("/mnt/install-boot/boot/grub")
                            .map_err(|e| format!("mkdir boot/grub failed: {e}"))?;
                        std::fs::create_dir_all("/mnt/install-boot/EFI/BOOT")
                            .map_err(|e| format!("mkdir EFI/BOOT failed: {e}"))?;
                        for f in ["vmlinuz", "initramfs.cpio.xz", "system.sqfs"] {
                            std::fs::copy(
                                format!("/mnt/iso/boot/{f}"),
                                format!("/mnt/install-boot/boot/{f}"),
                            )
                            .map_err(|e| format!("copy {f} failed: {e}"))?;
                        }
                        if std::path::Path::new("/usr/lib/openros-boot/grub.cfg").exists() {
                            std::fs::copy(
                                "/usr/lib/openros-boot/grub.cfg",
                                "/mnt/install-boot/boot/grub/grub.cfg",
                            )
                            .map_err(|e| format!("copy grub.cfg failed: {e}"))?;
                        }
                        if std::path::Path::new("/usr/lib/openros-boot/BOOTX64.EFI").exists() {
                            std::fs::copy(
                                "/usr/lib/openros-boot/BOOTX64.EFI",
                                "/mnt/install-boot/EFI/BOOT/BOOTX64.EFI",
                            )
                            .map_err(|e| format!("copy BOOTX64.EFI failed: {e}"))?;
                        }
                        Ok(())
                    })();
                    let _ = std::process::Command::new("sync").status();
                    let _ = std::process::Command::new("umount")
                        .arg("/mnt/install-boot")
                        .status();
                    copy_res?;

                    // 3. Install BIOS GRUB (boot.img[0..440] into MBR + core.img into post-MBR gap sector 1)
                    if let (Ok(boot_img), Ok(core_img)) = (
                        std::fs::read("/usr/lib/openros-boot/boot.img"),
                        std::fs::read("/usr/lib/openros-boot/core.img"),
                    ) && boot_img.len() >= 440
                    {
                        use std::io::{Seek, SeekFrom, Write};
                        let mut f = std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(&disk)
                            .map_err(|e| format!("open {disk} for GRUB MBR failed: {e}"))?;
                        f.seek(SeekFrom::Start(0))
                            .map_err(|e| format!("seek MBR failed: {e}"))?;
                        f.write_all(&boot_img[..440])
                            .map_err(|e| format!("write GRUB boot.img failed: {e}"))?;
                        f.seek(SeekFrom::Start(512))
                            .map_err(|e| format!("seek sector 1 failed: {e}"))?;
                        f.write_all(&core_img)
                            .map_err(|e| format!("write GRUB core.img failed: {e}"))?;
                        f.sync_all()
                            .map_err(|e| format!("sync GRUB MBR failed: {e}"))?;
                    }
                    p2
                } else {
                    disk.clone()
                };

                // 4. Format persistent data volume (OPENROS-DATA ext4) and copy live config + files
                let out = std::process::Command::new(mkfs_ext4)
                    .args(["-F", "-q", "-L", "OPENROS-DATA", &data_dev])
                    .output()
                    .map_err(|e| format!("failed to run {mkfs_ext4}: {e}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "mkfs.ext4 failed on {data_dev}: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                let _ = std::fs::create_dir_all("/mnt/persist");
                let mnt = std::process::Command::new("mount")
                    .args(["-t", "ext4", &data_dev, "/mnt/persist"])
                    .output()
                    .map_err(|e| format!("mount failed: {e}"))?;
                if !mnt.status.success() {
                    return Err(format!(
                        "mount {data_dev} failed: {}",
                        String::from_utf8_lossy(&mnt.stderr).trim()
                    ));
                }
                let _ = std::fs::create_dir_all("/mnt/persist/etc/openros");
                let _ = std::fs::create_dir_all("/mnt/persist/files");
                let _ = std::fs::write("/mnt/persist/.openros-data", "OPENROS-DATA\n");
                let snap = self.backend.snapshot();
                let store = openros_store::ConfigStore::new(std::path::PathBuf::from(
                    "/mnt/persist/etc/openros/config.json",
                ));
                store.save(&snap)?;
                if let Ok(rd) = std::fs::read_dir(&self.files_dir) {
                    for ent in rd.flatten() {
                        if ent.path().is_file() {
                            let _ = std::fs::copy(
                                ent.path(),
                                std::path::Path::new("/mnt/persist/files").join(ent.file_name()),
                            );
                        }
                    }
                }
                let _ = std::process::Command::new("sync").status();
                let _ = std::process::Command::new("umount")
                    .arg("/mnt/persist")
                    .status();
                if use_full_bootable {
                    Ok(CommandOutput::message(format!(
                        "Installed bootable OpenROS-Rust (BIOS + UEFI) onto {disk} and saved current config to {data_dev} (OPENROS-DATA).\nYou can now eject the ISO and run '/system reboot' to boot directly from {disk}.\n"
                    )))
                } else {
                    Ok(CommandOutput::message(format!(
                        "Installed OPENROS-DATA persistent ext4 volume on {data_dev} and saved current configuration.\nReboot to mount {data_dev} automatically on /rw.\n"
                    )))
                }
            }
            ("interface/pppoe-client", "add") => {
                let name = kv.get("name").ok_or("missing parameter 'name'")?.clone();
                let interface = kv
                    .get("interface")
                    .ok_or("missing parameter 'interface'")?
                    .clone();
                let user = kv.get("user").ok_or("missing parameter 'user'")?.clone();
                let spec = openros_vpn::TunnelSpec::PppoeClient {
                    name: name.clone(),
                    interface: interface.clone(),
                    user: user.clone(),
                };
                spec.validate()?;
                let mut fields = kv.clone();
                fields.insert("name".into(), name);
                fields.insert("interface".into(), interface);
                fields.insert("user".into(), user);
                fields
                    .entry("add-default-route".into())
                    .or_insert_with(|| "yes".into());
                fields
                    .entry("use-peer-dns".into())
                    .or_insert_with(|| "yes".into());
                fields
                    .entry("disabled".into())
                    .or_insert_with(|| "no".into());
                let id = self.backend.add_generic("interface/pppoe-client", fields)?;
                Ok(ret_output(id))
            }

            // ---- Tier 6: IP/IPv6 Settings (sysctl), Neighbors (MNDP & NDP), Bridge FDB/MDB ----
            ("ip/settings", "print") => {
                let read_sys = |p: &str, def: &str| -> String {
                    std::fs::read_to_string(p)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| def.to_string())
                };
                let saved = self
                    .backend
                    .list_generic("ip/settings")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let ip_fwd = if self.backend.backend_name() == "mock" {
                    saved
                        .get("ip-forward")
                        .cloned()
                        .unwrap_or_else(|| "yes".into())
                } else if read_sys("/proc/sys/net/ipv4/ip_forward", "1") == "1" {
                    "yes".into()
                } else {
                    "no".into()
                };
                let rp_filter = if self.backend.backend_name() == "mock" {
                    saved
                        .get("rp-filter")
                        .cloned()
                        .unwrap_or_else(|| "no".into())
                } else {
                    match read_sys("/proc/sys/net/ipv4/conf/all/rp_filter", "0").as_str() {
                        "1" => "strict".into(),
                        "2" => "loose".into(),
                        _ => "no".into(),
                    }
                };
                let tcp_syncookies = if self.backend.backend_name() == "mock" {
                    saved
                        .get("tcp-syncookies")
                        .cloned()
                        .unwrap_or_else(|| "no".into())
                } else if read_sys("/proc/sys/net/ipv4/tcp_syncookies", "0") == "1" {
                    "yes".into()
                } else {
                    "no".into()
                };
                let send_redirects = if self.backend.backend_name() == "mock" {
                    saved
                        .get("send-redirects")
                        .cloned()
                        .unwrap_or_else(|| "yes".into())
                } else if read_sys("/proc/sys/net/ipv4/conf/all/send_redirects", "1") == "1" {
                    "yes".into()
                } else {
                    "no".into()
                };
                let accept_redirects = if self.backend.backend_name() == "mock" {
                    saved
                        .get("accept-redirects")
                        .cloned()
                        .unwrap_or_else(|| "no".into())
                } else if read_sys("/proc/sys/net/ipv4/conf/all/accept_redirects", "0") == "1" {
                    "yes".into()
                } else {
                    "no".into()
                };
                let mut row = BTreeMap::new();
                row.insert("ip-forward".into(), ip_fwd.clone());
                row.insert("rp-filter".into(), rp_filter.clone());
                row.insert("tcp-syncookies".into(), tcp_syncookies.clone());
                row.insert("send-redirects".into(), send_redirects.clone());
                row.insert("accept-redirects".into(), accept_redirects.clone());
                Ok(CommandOutput {
                    text: format!(
                        "              ip-forward: {ip_fwd}\n          send-redirects: {send_redirects}\n        accept-redirects: {accept_redirects}\n               rp-filter: {rp_filter}\n          tcp-syncookies: {tcp_syncookies}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("ip/settings", "set") => {
                if self.backend.backend_name() != "mock" {
                    if let Some(v) = kv.get("ip-forward").and_then(|s| Value::parse_bool(s)) {
                        let _ = std::fs::write(
                            "/proc/sys/net/ipv4/ip_forward",
                            if v { "1\n" } else { "0\n" },
                        );
                    }
                    if let Some(v) = kv.get("rp-filter") {
                        let num = match v.as_str() {
                            "strict" | "1" => "1\n",
                            "loose" | "2" => "2\n",
                            _ => "0\n",
                        };
                        let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", num);
                    }
                    if let Some(v) = kv.get("tcp-syncookies").and_then(|s| Value::parse_bool(s)) {
                        let _ = std::fs::write(
                            "/proc/sys/net/ipv4/tcp_syncookies",
                            if v { "1\n" } else { "0\n" },
                        );
                    }
                    if let Some(v) = kv.get("send-redirects").and_then(|s| Value::parse_bool(s)) {
                        let _ = std::fs::write(
                            "/proc/sys/net/ipv4/conf/all/send_redirects",
                            if v { "1\n" } else { "0\n" },
                        );
                    }
                    if let Some(v) = kv
                        .get("accept-redirects")
                        .and_then(|s| Value::parse_bool(s))
                    {
                        let _ = std::fs::write(
                            "/proc/sys/net/ipv4/conf/all/accept_redirects",
                            if v { "1\n" } else { "0\n" },
                        );
                    }
                }
                let existing = self.backend.list_generic("ip/settings");
                if let Some(id) = existing.first().and_then(|r| r.get(".id")).cloned() {
                    self.backend.set_generic("ip/settings", &id, kv)?;
                } else {
                    let _ = self.backend.add_generic("ip/settings", kv)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ipv6/settings", "print") => {
                let read_sys = |p: &str, def: &str| -> String {
                    std::fs::read_to_string(p)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| def.to_string())
                };
                let saved = self
                    .backend
                    .list_generic("ipv6/settings")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let forward = if self.backend.backend_name() == "mock" {
                    saved
                        .get("forward")
                        .cloned()
                        .unwrap_or_else(|| "yes".into())
                } else if read_sys("/proc/sys/net/ipv6/conf/all/forwarding", "1") == "1" {
                    "yes".into()
                } else {
                    "no".into()
                };
                let accept_ra = if self.backend.backend_name() == "mock" {
                    saved
                        .get("accept-router-advertisements")
                        .cloned()
                        .unwrap_or_else(|| "yes".into())
                } else {
                    match read_sys("/proc/sys/net/ipv6/conf/all/accept_ra", "1").as_str() {
                        "0" => "no".into(),
                        "2" => "yes".into(),
                        _ => "yes-if-forwarding-disabled".into(),
                    }
                };
                let disable_ipv6 = if self.backend.backend_name() == "mock" {
                    saved
                        .get("disable-ipv6")
                        .cloned()
                        .unwrap_or_else(|| "no".into())
                } else if read_sys("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0") == "1" {
                    "yes".into()
                } else {
                    "no".into()
                };
                let mut row = BTreeMap::new();
                row.insert("forward".into(), forward.clone());
                row.insert("accept-router-advertisements".into(), accept_ra.clone());
                row.insert("disable-ipv6".into(), disable_ipv6.clone());
                Ok(CommandOutput {
                    text: format!(
                        "                  disable-ipv6: {disable_ipv6}\n                       forward: {forward}\n  accept-router-advertisements: {accept_ra}\n"
                    ),
                    rows: vec![row],
                })
            }
            ("ipv6/settings", "set") => {
                if self.backend.backend_name() != "mock" {
                    if let Some(v) = kv.get("forward").and_then(|s| Value::parse_bool(s)) {
                        let _ = std::fs::write(
                            "/proc/sys/net/ipv6/conf/all/forwarding",
                            if v { "1\n" } else { "0\n" },
                        );
                    }
                    if let Some(v) = kv.get("accept-router-advertisements") {
                        let num = match v.as_str() {
                            "no" | "0" => "0\n",
                            "yes" | "2" => "2\n",
                            _ => "1\n",
                        };
                        let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/accept_ra", num);
                    }
                    if let Some(v) = kv.get("disable-ipv6").and_then(|s| Value::parse_bool(s)) {
                        let _ = std::fs::write(
                            "/proc/sys/net/ipv6/conf/all/disable_ipv6",
                            if v { "1\n" } else { "0\n" },
                        );
                    }
                }
                let existing = self.backend.list_generic("ipv6/settings");
                if let Some(id) = existing.first().and_then(|r| r.get(".id")).cloned() {
                    self.backend.set_generic("ipv6/settings", &id, kv)?;
                } else {
                    let _ = self.backend.add_generic("ipv6/settings", kv)?;
                }
                Ok(CommandOutput::empty())
            }
            ("ip/neighbor", "print") => {
                let rows = read_mndp_neighbors();
                let mut lines = vec![
                    " # INTERFACE  ADDRESS         MAC-ADDRESS        IDENTITY         PLATFORM      VERSION".to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<10} {:<15} {:<18} {:<16} {:<13} {}",
                        i,
                        r.get("interface").map(String::as_str).unwrap_or(""),
                        r.get("address").map(String::as_str).unwrap_or(""),
                        r.get("mac-address").map(String::as_str).unwrap_or(""),
                        r.get("identity").map(String::as_str).unwrap_or(""),
                        r.get("platform").map(String::as_str).unwrap_or(""),
                        r.get("version").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("ipv6/neighbor", "print") => {
                let rows = read_kernel_ipv6_neighbors();
                let mut lines = vec![
                    "Flags: X - disabled, R - router".to_string(),
                    " # ADDRESS                              INTERFACE  MAC-ADDRESS        STATUS"
                        .to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<36} {:<10} {:<18} {}",
                        i,
                        r.get("address").map(String::as_str).unwrap_or(""),
                        r.get("interface").map(String::as_str).unwrap_or(""),
                        r.get("mac-address").map(String::as_str).unwrap_or(""),
                        r.get("status").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/bridge/host", "print") => {
                let rows = read_kernel_bridge_fdb();
                let mut lines = vec![
                    "Flags: D - DYNAMIC; L - LOCAL".to_string(),
                    " #   MAC-ADDRESS        ON-INTERFACE  BRIDGE     VID".to_string(),
                ];
                for (i, r) in rows.iter().enumerate() {
                    let flag = if r.get("local").map(String::as_str) == Some("yes") {
                        "DL"
                    } else {
                        "D "
                    };
                    lines.push(format!(
                        " {:<2} {} {:<18} {:<13} {:<10} {}",
                        i,
                        flag,
                        r.get("mac-address").map(String::as_str).unwrap_or(""),
                        r.get("on-interface").map(String::as_str).unwrap_or(""),
                        r.get("bridge").map(String::as_str).unwrap_or(""),
                        r.get("vid").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            ("interface/bridge/mdb", "print") => {
                let rows = read_kernel_bridge_mdb();
                let mut lines = vec![" # BRIDGE     GROUP                VID  PORTS".to_string()];
                for (i, r) in rows.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<10} {:<20} {:<4} {}",
                        i,
                        r.get("bridge").map(String::as_str).unwrap_or(""),
                        r.get("group").map(String::as_str).unwrap_or(""),
                        r.get("vid").map(String::as_str).unwrap_or(""),
                        r.get("ports").map(String::as_str).unwrap_or(""),
                    ));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }

            // ---- Generic RouterOS tables for all remaining menus in MENUS ----
            (path, "print") => {
                let has_sensitive = self.actor_has_policy(actor, openros_auth::Policy::Sensitive);
                let mut rows = self.backend.list_generic(path);
                if matches!(path, "queue/simple" | "queue/tree") {
                    self.inject_queue_stats(path, &mut rows);
                }
                let mut lines = vec![format!("Flags: X - DISABLED (/{path})")];
                for (i, r) in rows.iter_mut().enumerate() {
                    let pending = awaits_host_name(path, r);
                    let flag = if r.get("disabled").map(String::as_str) == Some("yes") {
                        "X"
                    } else if pending {
                        r.insert("invalid".into(), openros_firewall::names::UNRESOLVED.into());
                        "I"
                    } else {
                        " "
                    };
                    let fields: Vec<String> = r
                        .iter()
                        .filter(|(k, _)| {
                            k.as_str() != ".id"
                                && k.as_str() != "disabled"
                                && k.as_str() != "winbox-verifier"
                                && k.as_str() != "ssh-hash"
                        })
                        .map(|(k, v)| {
                            if !has_sensitive && is_secret_param_key(k) {
                                format!("{k}=***")
                            } else {
                                format!("{k}={v}")
                            }
                        })
                        .collect();
                    lines.push(format!(" {:<2} {} {}", i, flag, fields.join(" ")));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            (path, "add") => {
                let mut fields = kv.clone();
                if matches!(
                    path,
                    "system/scheduler" | "system/script" | "tool/traffic-monitor" | "tool/netwatch"
                ) {
                    fields.insert("owner".into(), actor.to_string());
                }
                let id = self.backend.add_generic(path, fields)?;
                Ok(ret_output(id))
            }
            (path, "set") => {
                let rows = self.backend.list_generic(path);
                let targets = self.resolve_targets(&positional, &kv, &rows, false)?;
                let mut updates = kv.clone();
                updates.remove("numbers");
                if matches!(
                    path,
                    "system/scheduler" | "system/script" | "tool/traffic-monitor" | "tool/netwatch"
                ) {
                    updates.insert("owner".into(), actor.to_string());
                }
                for t in targets {
                    self.backend.set_generic(path, &t, updates.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            (path, "remove") => {
                let rows = self.backend.list_generic(path);
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                if path == "user" {
                    self.ensure_active_full_admin_remains(&targets)?;
                }
                for t in targets {
                    self.backend.remove_generic(path, &t)?;
                }
                Ok(CommandOutput::empty())
            }
            (path, "enable") => {
                let rows = self.backend.list_generic(path);
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                let mut upd = BTreeMap::new();
                upd.insert("disabled".into(), "no".into());
                if matches!(
                    path,
                    "system/scheduler" | "tool/traffic-monitor" | "tool/netwatch"
                ) {
                    upd.insert("owner".into(), actor.to_string());
                }
                for t in targets {
                    self.backend.set_generic(path, &t, upd.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            (path, "disable") => {
                let rows = self.backend.list_generic(path);
                let targets = self.resolve_targets(&positional, &kv, &rows, true)?;
                if path == "user" {
                    self.ensure_active_full_admin_remains(&targets)?;
                }
                let mut upd = BTreeMap::new();
                upd.insert("disabled".into(), "yes".into());
                for t in targets {
                    self.backend.set_generic(path, &t, upd.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            (path, "comment") => {
                let rows = self.backend.list_generic(path);
                let comment = kv
                    .get("comment")
                    .or_else(|| positional.get(1))
                    .ok_or("missing parameter 'comment'")?
                    .clone();
                let sel_pos = if kv.contains_key("comment") {
                    positional.clone()
                } else {
                    positional.first().cloned().into_iter().collect()
                };
                let targets = self.resolve_targets(&sel_pos, &kv, &rows, false)?;
                let mut upd = BTreeMap::new();
                upd.insert("comment".into(), comment);
                for t in targets {
                    self.backend.set_generic(path, &t, upd.clone())?;
                }
                Ok(CommandOutput::empty())
            }
            _ => Err(format!(
                "verb '{verb}' is not implemented on '/{}'",
                menu.path
            )),
        }
    }

    /// Load or generate a per-device random 32-byte backup key stored with mode 0600 (OR-06).
    fn device_backup_key(&self) -> Result<Vec<u8>, String> {
        let key_path = if self.files_dir == std::path::Path::new("/rw/files") {
            PathBuf::from("/rw/etc/openros/.device-backup.key")
        } else {
            self.files_dir.join(".device-backup.key")
        };
        if let Ok(existing) = std::fs::read(&key_path)
            && existing.len() >= 32
        {
            return Ok(existing);
        }
        if let Some(parent) = key_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut key = [0u8; 32];
        #[cfg(unix)]
        {
            use std::io::Read;
            let mut urandom = std::fs::File::open("/dev/urandom")
                .map_err(|e| format!("failed to open /dev/urandom for backup key: {e}"))?;
            urandom
                .read_exact(&mut key)
                .map_err(|e| format!("failed to read random backup key: {e}"))?;
        }
        #[cfg(not(unix))]
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            for (i, b) in key.iter_mut().enumerate() {
                *b = ((now >> ((i % 16) * 8)) as u8) ^ (i as u8).wrapping_mul(37);
            }
        }
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&key_path)
                .map_err(|e| format!("failed to create device backup key: {e}"))?;
            f.write_all(&key)
                .map_err(|e| format!("failed to write device backup key: {e}"))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&key_path, &key)
                .map_err(|e| format!("failed to write device backup key: {e}"))?;
        }
        Ok(key.to_vec())
    }

    pub fn export_all(&self) -> String {
        self.export_all_for(false)
    }

    pub fn export_all_for(&self, include_sensitive: bool) -> String {
        let mut out = String::from("# OpenROS-Rust configuration export\n");
        out.push_str(&format!(
            "/system identity\nset name={}\n",
            quote_rsc(&self.backend.identity())
        ));
        let bridges = self.backend.list_bridges();
        if !bridges.is_empty() {
            out.push_str("/interface bridge\n");
            for b in bridges {
                let mut parts = vec![format!("name={}", quote_rsc(&b.name))];
                if b.mtu != 1500 {
                    parts.push(format!("mtu={}", b.mtu));
                }
                if b.vlan_filtering {
                    parts.push("vlan-filtering=yes".into());
                }
                if b.pvid != 1 {
                    parts.push(format!("pvid={}", b.pvid));
                }
                if b.frame_types != "admit-all" {
                    parts.push(format!("frame-types={}", b.frame_types));
                }
                if b.igmp_snooping {
                    parts.push("igmp-snooping=yes".into());
                }
                if b.disabled {
                    parts.push("disabled=yes".into());
                }
                if !b.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&b.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let bports = self.backend.list_bridge_ports();
        if !bports.is_empty() {
            out.push_str("/interface bridge port\n");
            for p in bports {
                let mut parts = vec![
                    format!("bridge={}", quote_rsc(&p.bridge)),
                    format!("interface={}", quote_rsc(&p.interface)),
                ];
                if p.pvid != 1 {
                    parts.push(format!("pvid={}", p.pvid));
                }
                if p.frame_types != "admit-all" {
                    parts.push(format!("frame-types={}", p.frame_types));
                }
                if p.disabled {
                    parts.push("disabled=yes".into());
                }
                if !p.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&p.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let vlans = self.backend.list_vlans();
        if !vlans.is_empty() {
            out.push_str("/interface vlan\n");
            for v in vlans {
                let mut parts = vec![
                    format!("name={}", quote_rsc(&v.name)),
                    format!("interface={}", quote_rsc(&v.interface)),
                    format!("vlan-id={}", v.vlan_id),
                ];
                if v.mtu > 0 && v.mtu != 1500 {
                    parts.push(format!("mtu={}", v.mtu));
                }
                if v.disabled {
                    parts.push("disabled=yes".into());
                }
                if !v.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&v.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let lists = self.backend.list_interface_lists();
        if !lists.is_empty() {
            out.push_str("/interface list\n");
            for l in lists {
                let mut parts = vec![format!("name={}", quote_rsc(&l.name))];
                if !l.include.is_empty() {
                    parts.push(format!("include={}", quote_rsc(&l.include)));
                }
                if !l.exclude.is_empty() {
                    parts.push(format!("exclude={}", quote_rsc(&l.exclude)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let members = self.backend.list_interface_list_members();
        if !members.is_empty() {
            out.push_str("/interface list member\n");
            for m in members {
                out.push_str(&format!(
                    "add list={} interface={}\n",
                    quote_rsc(&m.list),
                    quote_rsc(&m.interface)
                ));
            }
        }
        // [H-05] Skip dynamic addresses when exporting configuration
        let addrs: Vec<_> = self
            .backend
            .list_addresses()
            .into_iter()
            .filter(|a| !a.dynamic)
            .collect();
        if !addrs.is_empty() {
            out.push_str("/ip address\n");
            for a in addrs {
                let mut parts = vec![
                    format!("address={}", a.address),
                    format!("interface={}", quote_rsc(&a.interface)),
                ];
                if a.disabled {
                    parts.push("disabled=yes".into());
                }
                if !a.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&a.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        // [H-05] Skip dynamic/connected routes when exporting configuration
        let routes: Vec<_> = self
            .backend
            .list_routes()
            .into_iter()
            .filter(|r| !r.dynamic && !r.comment.eq_ignore_ascii_case("connected"))
            .collect();
        if !routes.is_empty() {
            out.push_str("/ip route\n");
            for r in routes {
                let mut parts = vec![
                    format!("dst-address={}", r.dst_address),
                    format!("gateway={}", quote_rsc(&r.gateway)),
                    format!("distance={}", r.distance),
                ];
                if r.scope != openros_sys::default_route_scope() {
                    parts.push(format!("scope={}", r.scope));
                }
                if r.target_scope != openros_sys::default_route_target_scope() {
                    parts.push(format!("target-scope={}", r.target_scope));
                }
                if !r.check_gateway.is_empty() {
                    parts.push(format!("check-gateway={}", r.check_gateway));
                }
                if r.disabled {
                    parts.push("disabled=yes".into());
                }
                if !r.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&r.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let pools = self.backend.list_pools();
        if !pools.is_empty() {
            out.push_str("/ip pool\n");
            for p in pools {
                let mut parts = vec![
                    format!("name={}", quote_rsc(&p.name)),
                    format!("ranges={}", quote_rsc(&p.ranges)),
                ];
                if !p.next_pool.is_empty() {
                    parts.push(format!("next-pool={}", quote_rsc(&p.next_pool)));
                }
                if !p.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&p.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let dhcp_servers = self.backend.list_dhcp_servers();
        if !dhcp_servers.is_empty() {
            out.push_str("/ip dhcp-server\n");
            for s in dhcp_servers {
                out.push_str(&format!(
                    "add name={} interface={} address-pool={} lease-time={}\n",
                    quote_rsc(&s.name),
                    quote_rsc(&s.interface),
                    quote_rsc(&s.address_pool),
                    quote_rsc(&s.lease_time)
                ));
            }
        }
        let dhcp_nets = self.backend.list_dhcp_networks();
        if !dhcp_nets.is_empty() {
            out.push_str("/ip dhcp-server network\n");
            for n in dhcp_nets {
                let mut parts = vec![format!("address={}", n.address)];
                if !n.gateway.is_empty() {
                    parts.push(format!("gateway={}", n.gateway));
                }
                if !n.dns_server.is_empty() {
                    parts.push(format!("dns-server={}", n.dns_server));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let dns = self.backend.dns_settings();
        if !dns.servers.is_empty() || dns.allow_remote_requests {
            out.push_str("/ip dns\n");
            let mut parts = Vec::new();
            if !dns.servers.is_empty() {
                parts.push(format!("servers={}", dns.servers.join(",")));
            }
            if dns.allow_remote_requests {
                parts.push("allow-remote-requests=yes".into());
            }
            out.push_str(&format!("set {}\n", parts.join(" ")));
        }
        let addr_lists = self.backend.list_address_lists();
        if !addr_lists.is_empty() {
            out.push_str("/ip firewall address-list\n");
            for e in addr_lists {
                let mut parts = vec![
                    format!("list={}", quote_rsc(&e.list)),
                    format!("address={}", quote_rsc(&e.address)),
                ];
                if e.disabled {
                    parts.push("disabled=yes".into());
                }
                if !e.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&e.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        for table in ["filter", "nat", "mangle", "raw"] {
            let rules = self.backend.list_firewall_rules(table);
            if !rules.is_empty() {
                out.push_str(&format!("/ip firewall {table}\n"));
                for r in rules {
                    let mut parts = vec![
                        format!("chain={}", quote_rsc(&r.chain)),
                        format!("action={}", quote_rsc(&r.action)),
                    ];
                    for (k, v) in &r.params {
                        parts.push(format!("{k}={}", quote_rsc(v)));
                    }
                    if r.disabled {
                        parts.push("disabled=yes".into());
                    }
                    if !r.comment.is_empty() {
                        parts.push(format!("comment={}", quote_rsc(&r.comment)));
                    }
                    out.push_str(&format!("add {}\n", parts.join(" ")));
                }
            }
        }
        let services = self.backend.list_generic("ip/service");
        if !services.is_empty() {
            out.push_str("/ip service\n");
            for s in services {
                if let Some(name) = s.get("name") {
                    let mut parts = vec![format!("set {name}")];
                    if let Some(port) = s.get("port") {
                        parts.push(format!("port={port}"));
                    }
                    if let Some(addr) = s.get("address")
                        && !addr.is_empty()
                    {
                        parts.push(format!("address={addr}"));
                    }
                    if let Some(dis) = s.get("disabled") {
                        parts.push(format!("disabled={dis}"));
                    }
                    out.push_str(&format!("{}\n", parts.join(" ")));
                }
            }
        }

        // [H-04] Export remaining typed & generic tables (ARP, DNS static, DHCP leases, WireGuard,
        // Queues, Scripts, Scheduler, Users, NTP, SNMP, Clock, Note, IP/IPv6 settings & IPv6 firewall)
        let arp_rows: Vec<_> = self
            .backend
            .list_arp()
            .into_iter()
            .filter(|a| !a.dynamic)
            .collect();
        if !arp_rows.is_empty() {
            out.push_str("/ip arp\n");
            for a in arp_rows {
                let mut parts = vec![
                    format!("address={}", a.address),
                    format!("mac-address={}", a.mac_address),
                    format!("interface={}", quote_rsc(&a.interface)),
                ];
                if a.disabled {
                    parts.push("disabled=yes".into());
                }
                if !a.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&a.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let dns_static = self.backend.list_dns_static();
        if !dns_static.is_empty() {
            out.push_str("/ip dns static\n");
            for d in dns_static {
                let mut parts = vec![
                    format!("name={}", quote_rsc(&d.name)),
                    format!("address={}", d.address),
                ];
                if d.disabled {
                    parts.push("disabled=yes".into());
                }
                if !d.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&d.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }
        let leases = self.backend.list_dhcp_leases();
        if !leases.is_empty() {
            out.push_str("/ip dhcp-server lease\n");
            for l in leases {
                let mut parts = vec![
                    format!("address={}", l.address),
                    format!("mac-address={}", l.mac_address),
                ];
                if !l.server.is_empty() {
                    parts.push(format!("server={}", quote_rsc(&l.server)));
                }
                if l.disabled {
                    parts.push("disabled=yes".into());
                }
                if !l.comment.is_empty() {
                    parts.push(format!("comment={}", quote_rsc(&l.comment)));
                }
                out.push_str(&format!("add {}\n", parts.join(" ")));
            }
        }

        // Export singleton generic tables via `set`
        for (tbl, header) in [
            ("ip/settings", "/ip settings"),
            ("ipv6/settings", "/ipv6 settings"),
            ("system/ntp/client", "/system ntp client"),
            ("system/clock", "/system clock"),
            ("system/note", "/system note"),
            ("snmp", "/snmp"),
            ("interface/tailscale", "/interface tailscale"),
        ] {
            if let Some(row) = self.backend.list_generic(tbl).into_iter().next() {
                let parts: Vec<String> = row
                    .iter()
                    .filter(|(k, v)| {
                        !k.starts_with('.')
                            && !v.is_empty()
                            && (include_sensitive
                                || (!is_secret_param_key(k)
                                    && !matches!(k.as_str(), "winbox-verifier" | "ssh-hash")))
                    })
                    .map(|(k, v)| format!("{k}={}", quote_rsc(v)))
                    .collect();
                if !parts.is_empty() {
                    out.push_str(&format!("{header}\nset {}\n", parts.join(" ")));
                }
            }
        }

        // Export list generic tables via `add`
        for (tbl, header) in [
            ("interface/wireguard", "/interface wireguard"),
            ("interface/wireguard/peers", "/interface wireguard peers"),
            ("interface/lte/apn", "/interface lte apn"),
            ("interface/tailscale/funnel", "/interface tailscale funnel"),
            ("queue/simple", "/queue simple"),
            ("queue/tree", "/queue tree"),
            ("ipv6/firewall/address-list", "/ipv6 firewall address-list"),
            ("ipv6/firewall/filter", "/ipv6 firewall filter"),
            ("ipv6/firewall/nat", "/ipv6 firewall nat"),
            ("ipv6/firewall/mangle", "/ipv6 firewall mangle"),
            ("ipv6/firewall/raw", "/ipv6 firewall raw"),
            ("snmp/community", "/snmp community"),
            ("system/script", "/system script"),
            ("system/scheduler", "/system scheduler"),
            ("user", "/user"),
        ] {
            let rows = self.backend.list_generic(tbl);
            if !rows.is_empty() {
                let mut section = String::new();
                for r in rows {
                    if tbl == "user" && r.get("name").map(String::as_str) == Some("admin") {
                        continue;
                    }
                    let mut parts: Vec<String> = r
                        .iter()
                        .filter(|(k, v)| {
                            !k.starts_with('.')
                                && !v.is_empty()
                                && !(tbl == "user"
                                    && matches!(
                                        k.as_str(),
                                        "password" | "winbox-verifier" | "ssh-hash" | "disabled"
                                    ))
                                && (include_sensitive || !is_secret_param_key(k))
                        })
                        .map(|(k, v)| format!("{k}={}", quote_rsc(v)))
                        .collect();
                    if tbl == "user" {
                        // OR-14: Passwords are never exported; mark exported users disabled
                        // so importing them never creates active passwordless accounts.
                        parts.push("disabled=yes".into());
                    }
                    if !parts.is_empty() {
                        section.push_str(&format!("add {}\n", parts.join(" ")));
                    }
                }
                if !section.is_empty() {
                    if tbl == "user" {
                        out.push_str(
                            "# Note: exported users omit passwords and are disabled until passwords are set\n",
                        );
                    }
                    out.push_str(&format!("{header}\n{section}"));
                }
            }
        }

        // OR-46: Export all remaining configured generic tables (e.g. ppp/secret, ppp/profile,
        // ip/ipsec/*, radius, ip/hotspot/user, routing/*, tool/netwatch, certificate,
        // interface/gre|ipip|vxlan, user/group) while excluding ephemeral runtime state tables.
        let already_exported: std::collections::BTreeSet<&str> = [
            "system/ntp/client",
            "system/clock",
            "system/note",
            "snmp",
            "interface/wireguard",
            "interface/wireguard/peers",
            "queue/simple",
            "queue/tree",
            "ipv6/firewall/address-list",
            "ipv6/firewall/filter",
            "ipv6/firewall/nat",
            "ipv6/firewall/mangle",
            "ipv6/firewall/raw",
            "snmp/community",
            "system/script",
            "system/scheduler",
            "user",
        ]
        .into_iter()
        .collect();
        let singleton_tables: std::collections::BTreeSet<&str> = [
            "ppp/aaa",
            "interface/pptp-server/server",
            "interface/l2tp-server/server",
            "interface/sstp-server/server",
            "ip/ipsec/settings",
            "tool/romon",
        ]
        .into_iter()
        .collect();
        let ephemeral_tables: std::collections::BTreeSet<&str> = [
            "ip/service",
            "ip/hotspot/active",
            "ip/hotspot/cookie",
            "ip/hotspot/host",
            "system/package/update",
            "user-manager/session",
            "system/logging/action",
            "tool/romon/port",
        ]
        .into_iter()
        .collect();
        let snap = self.backend.snapshot();
        for (tbl, rows) in &snap.generic_tables {
            if rows.is_empty()
                || already_exported.contains(tbl.as_str())
                || ephemeral_tables.contains(tbl.as_str())
            {
                continue;
            }
            let header = format!("/{}", tbl.replace('/', " "));
            let is_singleton = singleton_tables.contains(tbl.as_str());
            let mut section = String::new();
            for r in rows {
                if r.get("dynamic").map(String::as_str) == Some("yes")
                    || r.get("default").map(String::as_str) == Some("yes")
                {
                    continue;
                }
                // Skip built-in default user groups and presets so re-import does not duplicate them.
                if tbl == "user/group"
                    && matches!(
                        r.get("name").map(String::as_str),
                        Some("read" | "write" | "full")
                    )
                {
                    continue;
                }
                if matches!(
                    tbl.as_str(),
                    "ppp/profile"
                        | "ip/ipsec/profile"
                        | "ip/ipsec/proposal"
                        | "ip/ipsec/policy/group"
                        | "ip/hotspot/profile"
                        | "ip/hotspot/user/profile"
                ) && matches!(
                    r.get("name").map(String::as_str),
                    Some("default" | "default-encryption")
                ) {
                    continue;
                }
                if tbl == "ip/ipsec/mode-config"
                    && r.get("name").map(String::as_str) == Some("request-only")
                {
                    continue;
                }
                let parts: Vec<String> = r
                    .iter()
                    .filter(|(k, v)| {
                        !k.starts_with('.')
                            && !v.is_empty()
                            && (include_sensitive || !is_secret_column(tbl, k))
                    })
                    .map(|(k, v)| format!("{k}={}", quote_rsc(v)))
                    .collect();
                if !parts.is_empty() {
                    let verb = if is_singleton { "set" } else { "add" };
                    section.push_str(&format!("{verb} {}\n", parts.join(" ")));
                }
            }
            if !section.is_empty() {
                out.push_str(&format!("{header}\n{section}"));
            }
        }
        out
    }

    /// Resolve a user-supplied file name to a path strictly inside
    /// [`Self::files_dir`]. Only the final path component of `raw_name` is
    /// used, so an absolute path (`/etc/passwd`) or a `../` traversal can
    /// never escape the Files sandbox, matching real RouterOS (file names
    /// are a flat namespace with no directories).
    fn resolve_file_path(&self, raw_name: &str) -> PathBuf {
        let base_name = PathBuf::from(raw_name)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "fetched.dat".to_string());
        let in_dir = self.files_dir.join(&base_name);
        if in_dir.exists() {
            return in_dir;
        }
        let with_ext = self.files_dir.join(format!("{base_name}.backup"));
        if with_ext.exists() {
            return with_ext;
        }
        in_dir
    }

    /// Offset of the system clock's time zone from UTC, in seconds.
    pub fn system_tz_offset_secs(&self) -> i32 {
        self.backend
            .list_generic("system/clock")
            .into_iter()
            .next()
            .map(|saved| {
                let tz = saved
                    .get("time-zone-name")
                    .filter(|s| !s.is_empty())
                    .map(String::as_str)
                    .unwrap_or("UTC");
                if tz.eq_ignore_ascii_case("manual") {
                    saved
                        .get("gmt-offset")
                        .and_then(|s| openros_sys::parse_utc_offset(s))
                        .unwrap_or(0)
                } else {
                    openros_sys::timezone_offset_secs(tz).unwrap_or(0)
                }
            })
            .unwrap_or(0)
    }

    /// `/routing/bgp/session`: `print`, `find`, and the BIRD actions `clear`, `refresh`, `resend`.
    fn bgp_session_command(
        &mut self,
        verb: &str,
        positional: &[String],
        kv: &BTreeMap<String, String>,
    ) -> Result<CommandOutput, String> {
        let live = self.backend.backend_name() != "mock";
        let mut sessions = if live {
            openros_routing::live_bird_bgp_sessions()
        } else {
            Vec::new()
        };
        openros_routing::localize_session_times(&mut sessions, self.system_tz_offset_secs());
        let row_of = |i: usize, s: &openros_routing::BirdBgpSession| {
            let mut r = BTreeMap::new();
            r.insert(".id".to_string(), format!("*{i}"));
            r.insert("name".into(), s.protocol.clone());
            r.insert("remote.address".into(), s.neighbor_address.clone());
            r.insert("remote.as".into(), s.neighbor_as.to_string());
            r.insert("local.as".into(), s.local_as.to_string());
            r.insert("state".into(), s.bgp_state.clone());
            r.insert("since".into(), s.since.clone());
            r.insert("uptime".into(), s.uptime.clone());
            r.insert("prefix-count".into(), s.imported_routes.to_string());
            r
        };
        match verb {
            "print" => {
                let mut lines = vec![
                    " #  PROTOCOL          REMOTE-ADDRESS   REMOTE-AS  STATE         UPTIME"
                        .to_string(),
                ];
                let mut rows = Vec::new();
                for (i, s) in sessions.iter().enumerate() {
                    lines.push(format!(
                        " {:<2} {:<17} {:<16} {:<10} {:<13} {}",
                        i, s.protocol, s.neighbor_address, s.neighbor_as, s.bgp_state, s.uptime
                    ));
                    rows.push(row_of(i, s));
                }
                Ok(CommandOutput {
                    text: format!("{}\n", lines.join("\n")),
                    rows,
                })
            }
            "find" => {
                let rows: Vec<_> = sessions
                    .iter()
                    .enumerate()
                    .map(|(i, s)| row_of(i, s))
                    .filter(|r| {
                        kv.iter()
                            .all(|(k, v)| r.get(k).is_some_and(|have| have == v))
                    })
                    .collect();
                let ids: Vec<&str> = rows.iter().map(|r| r[".id"].as_str()).collect();
                Ok(CommandOutput {
                    text: format!("{}\n", ids.join(",")),
                    rows,
                })
            }
            "clear" | "refresh" | "resend" => {
                let action = match verb {
                    "clear" => "restart",
                    "refresh" => "reload-in",
                    _ => "reload-out",
                };
                let mut wanted: Vec<&str> = kv
                    .get("numbers")
                    .into_iter()
                    .flat_map(|n| n.split(','))
                    .collect();
                wanted.extend(positional.iter().flat_map(|p| p.split(',')));
                let wanted: Vec<&str> = wanted
                    .into_iter()
                    .map(str::trim)
                    .filter(|w| !w.is_empty())
                    .collect();
                let mut targets: Vec<usize> = Vec::new();
                if wanted.is_empty() {
                    targets.extend(0..sessions.len());
                }
                for w in wanted {
                    let by_number = w
                        .strip_prefix('*')
                        .unwrap_or(w)
                        .parse::<usize>()
                        .ok()
                        .filter(|i| *i < sessions.len());
                    let idx = by_number.or_else(|| {
                        sessions
                            .iter()
                            .position(|s| s.protocol == w || s.description == w)
                    });
                    let idx = idx.ok_or_else(|| format!("no such item ({w})"))?;
                    if !targets.contains(&idx) {
                        targets.push(idx);
                    }
                }
                for i in targets {
                    openros_routing::bird_action(action, Some(&sessions[i].protocol))?;
                }
                Ok(CommandOutput {
                    text: String::new(),
                    rows: Vec::new(),
                })
            }
            other => Err(format!(
                "unsupported command '{other}' on /routing/bgp/session"
            )),
        }
    }

    fn render_help(&self) -> String {
        let mut out = String::new();
        if !self.context.is_empty() {
            let cur = self.context.join("/");
            out.push_str(&format!("Current menu: /{cur}\n"));
            if let Some(menu) = openros_model::find_menu(&cur) {
                out.push_str(&format!("  Description: {}\n", menu.description));
                out.push_str(&format!("  Commands:    {}\n", menu.verbs.join(", ")));
                if !menu.columns.is_empty() {
                    out.push_str(&format!("  Properties:  {}\n", menu.columns.join(", ")));
                }
            } else if let Some(verbs) = openros_model::schema::schema_menu_verbs(&cur) {
                out.push_str(&format!("  Commands:    {}\n", verbs.join(", ")));
            }
            let prefix = format!("{cur}/");
            let mut sub: Vec<&str> = Vec::new();
            for m in MENUS {
                if let Some(rest) = m.path.strip_prefix(&prefix) {
                    let seg = rest.split('/').next().unwrap_or(rest);
                    if !sub.contains(&seg) {
                        sub.push(seg);
                    }
                }
            }
            if !sub.is_empty() {
                out.push_str(&format!("  Submenus:    {}\n", sub.join(", ")));
            }
            out.push_str("  Navigation:  .. (up), / (root), Tab (autocomplete)\n");
            return out;
        }
        out.push_str("Available menus:\n");
        for m in MENUS {
            out.push_str(&format!("  /{:<26} {}\n", m.path, m.description));
        }
        out.push_str("\nGlobal commands: /export, /import, /undo, /redo, /ping, /traceroute, /tool torch, :put, !<shell>, /, .., help, quit\n");
        out.push_str(&format!(
            "RouterOS 7.24.8 schema loaded: {} menus ({} refusal tables).\n",
            openros_model::schema::RouterOsSchema::embedded_7248()
                .menus
                .len(),
            openros_model::schema::RouterOsSchema::embedded_7248()
                .refused_properties
                .len()
        ));
        out
    }
}

enum ResolvedMenu {
    Core(&'static MenuSpec),
    Schema(String),
}

impl ResolvedMenu {
    fn path(&self) -> &str {
        match self {
            ResolvedMenu::Core(m) => m.path,
            ResolvedMenu::Schema(p) => p.as_str(),
        }
    }
}

/// True when `value` is an IP literal, CIDR or IP range (RouterOS address-list syntax);
/// anything else (e.g. `my-host.example.com`) is treated as a DNS name.
fn is_ip_or_cidr_or_range(value: &str) -> bool {
    let v = value.trim();
    if v.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some((a, b)) = v.split_once('-') {
        return a.trim().parse::<std::net::IpAddr>().is_ok()
            && b.trim().parse::<std::net::IpAddr>().is_ok();
    }
    if let Some((addr, _)) = v.split_once('/') {
        return addr.trim().parse::<std::net::IpAddr>().is_ok();
    }
    false
}

/// Parse a RouterOS route scope/target-scope value (0..=255).
fn parse_route_scope(value: Option<&String>, name: &str) -> Result<Option<u8>, String> {
    value
        .map(|v| {
            v.trim()
                .parse::<u8>()
                .map_err(|_| format!("invalid {name} '{v}' (expected 0..255)"))
        })
        .transpose()
}

/// Parse RouterOS check-gateway: empty (clear), ping or arp.
fn parse_check_gateway(value: Option<&String>) -> Result<Option<String>, String> {
    value
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            match v.as_str() {
                "" | "ping" | "arp" => Ok(v),
                _ => Err(format!(
                    "invalid check-gateway '{v}' (expected ping or arp)"
                )),
            }
        })
        .transpose()
}

fn extra_supported_props(menu_path: &str) -> &'static [&'static str] {
    match menu_path {
        "ip/firewall/filter" | "ip/firewall/nat" | "ip/firewall/mangle" | "ip/firewall/raw" => &[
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
            "connection-mark",
            "packet-mark",
            "routing-mark",
            "jump-target",
            "new-connection-mark",
            "new-packet-mark",
            "new-routing-mark",
            "new-dscp",
            "new-ttl",
            "to-addresses",
            "to-ports",
            "reject-with",
            "log",
            "passthrough",
            "log-prefix",
            "new-mss",
            "place-before",
            "destination",
            "time",
            "address-list",
            "address-list-timeout",
        ],
        "ip/dhcp-client" => &["add-default-route", "use-peer-dns"],
        "ip/dhcp-server" => &["pool", "dhcp-option", "dhcp-option-set"],
        "ip/dhcp-server/network" => &["dns"],
        "interface/wireguard" => &[
            "name",
            "listen-port",
            "mtu",
            "private-key",
            "public-key",
            "disabled",
            "comment",
        ],
        "interface/wireguard/peers" => &[
            "name",
            "interface",
            "public-key",
            "private-key",
            "endpoint-address",
            "endpoint-port",
            "allowed-address",
            "preshared-key",
            "persistent-keepalive",
            "responder",
            "client-address",
            "client-dns",
            "client-endpoint",
            "client-keepalive",
            "client-listen-port",
            "client-allowed-address",
            "disabled",
            "comment",
        ],
        "interface/pppoe-client" => &[
            "password",
            "profile",
            "service-name",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "allow",
            "dial-on-demand",
            "default-route-distance",
        ],
        "interface/pppoe-server/server" => &[
            "service-name",
            "interface",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
            "one-session-per-host",
            "max-sessions",
            "accept-empty-service",
            "accept-untagged",
        ],
        "interface/pptp-server/server" => &[
            "enabled",
            "max-mtu",
            "max-mru",
            "mrru",
            "keepalive-timeout",
            "default-profile",
            "authentication",
        ],
        "interface/l2tp-server/server" => &[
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
            "caller-id-type",
            "one-session-per-host",
            "allow-fast-path",
            "max-sessions",
        ],
        "routing/bgp/connection" => &[
            // [E-13] Accept RouterOS v7 BGP connection properties supported by BIRD 3 renderer
            "instance",
            "templates",
            "as",
            "local-as",
            "local.as",
            "local-address",
            "local.address",
            "local.role",
            "remote-as",
            "remote.as",
            "remote-address",
            "remote.address",
            "remote-port",
            "router-id",
            "cluster-id",
            "multihop",
            "passive",
            "hold-time",
            "keepalive-time",
            "connect",
            "listen",
            "input-filter",
            "output-filter",
            "output-redistribute",
            "output-network",
            "output.network",
            "address-families",
            "use-bfd",
            "tcp-md5-key",
            "nexthop-choice",
        ],
        "routing/ospf/instance" => &[
            "name",
            "version",
            "router-id",
            "redistribute",
            "redistribute-static",
        ],
        "routing/ospf/interface-template" => &[
            "area",
            "networks",
            "interfaces",
            "passive",
            "cost",
            "type",
            "priority",
            "hello-interval",
            "dead-interval",
        ],
        "interface/sstp-server/server" => &[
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
        "interface/ovpn-server/server" => &[
            "enabled",
            "name",
            "port",
            "mode",
            "protocol",
            "netmask",
            "mac-address",
            "max-mtu",
            "keepalive-timeout",
            "default-profile",
            "certificate",
            "require-client-certificate",
            "tls-version",
            "auth",
            "authentication",
            "cipher",
            "key-renegotiate-sec",
            "redirect-gateway",
            "push-routes",
            "vrf",
            "user-authentication-method",
        ],
        "interface/pptp-client"
        | "interface/l2tp-client"
        | "interface/sstp-client"
        | "interface/ovpn-client" => &[
            "name",
            "connect-to",
            "port",
            "mode",
            "protocol",
            "user",
            "password",
            "profile",
            "use-ipsec",
            "ipsec-secret",
            "add-default-route",
            "use-peer-dns",
            "max-mtu",
            "max-mru",
            "keepalive-timeout",
            "allow",
            "cipher",
            "auth",
            "certificate",
        ],
        "ppp/secret" => &[
            "password",
            "profile",
            "service",
            "caller-id",
            "local-address",
            "remote-address",
            "routes",
            "limit-bytes-in",
            "limit-bytes-out",
        ],
        "ppp/profile" => &[
            "name",
            "local-address",
            "remote-address",
            "dns-server",
            "wins-server",
            "change-tcp-mss",
            "use-compression",
            "use-encryption",
            "use-mpls",
            "use-ipv6",
            "use-upnp",
            "only-one",
            "rate-limit",
            "session-timeout",
            "idle-timeout",
            "incoming-filter",
            "outgoing-filter",
            "address-list",
            "interface-list",
            "on-up",
            "on-down",
            "default",
        ],
        "ppp/aaa" => &["use-radius", "accounting", "interim-update"],
        "ip/ipsec/peer" => &[
            "name",
            "address",
            "local-address",
            "port",
            "profile",
            "exchange-mode",
            "passive",
            "send-initial-contact",
            "secret",
            "disabled",
            "comment",
        ],
        "ip/ipsec/identity" => &[
            "peer",
            "auth-method",
            "secret",
            "username",
            "password",
            "certificate",
            "remote-certificate",
            "key",
            "remote-key",
            "policy-template-group",
            "notrack-chain",
            "my-id-type",
            "my-id",
            "remote-id-type",
            "remote-id",
            "match-by",
            "mode-config",
            "generate-policy",
            "disabled",
            "comment",
        ],
        "ip/ipsec/policy" => &[
            "peer",
            "tunnel",
            "src-address",
            "src-port",
            "dst-address",
            "dst-port",
            "protocol",
            "template",
            "group",
            "action",
            "level",
            "ipsec-protocols",
            "proposal",
            "sa-src-address",
            "sa-dst-address",
            "disabled",
            "comment",
        ],
        "ip/ipsec/policy/group" => &["name"],
        "ip/ipsec/profile" => &[
            "name",
            "hash-algorithm",
            "prf-algorithm",
            "enc-algorithm",
            "dh-group",
            "proposal-check",
            "lifetime",
            "lifebytes",
            "nat-traversal",
            "dpd-interval",
            "dpd-maximum-failures",
        ],
        "ip/ipsec/proposal" => &[
            "name",
            "auth-algorithms",
            "enc-algorithms",
            "lifetime",
            "pfs-group",
            "disabled",
        ],
        "ip/ipsec/mode-config" => &[
            "name",
            "responder",
            "address-pool",
            "address",
            "address-prefix-length",
            "split-include",
            "split-dns",
            "system-dns",
            "static-dns",
            "connection-mark",
            "src-address-list",
            "use-responder-dns",
        ],
        "ip/ipsec/key" => &["name", "key-size"],
        "ip/ipsec/settings" => &["xauth-use-radius", "accounting", "interim-update"],
        "ip/firewall/layer7-protocol" => &["name", "regexp", "comment"],
        "tool/romon" => &["enabled", "id", "secrets", "current-id"],
        "tool/romon/port" => &[
            "interface",
            "forbid",
            "cost",
            "secrets",
            "disabled",
            "comment",
            "default",
        ],
        "ip/neighbor/discovery-settings" => &[
            "discover-interface-list",
            "discover-interval",
            "protocol",
            "mode",
            "lldp-med-net-policy-vlan",
            "lldp-mac-phy-config",
            "lldp-max-frame-size",
            "lldp-vlan-info",
            "dying-gasp",
            "add-dns-entries",
        ],
        "user" => &["password", "winbox-verifier", "ssh-hash"],
        "queue/simple" => &[
            "name",
            "target",
            "dst",
            "max-limit",
            "limit-at",
            "burst-limit",
            "burst-threshold",
            "burst-time",
            "priority",
            "bucket-size",
            "queue",
            "parent",
            "packet-marks",
            "disabled",
            "comment",
        ],
        "queue/tree" => &[
            "name",
            "parent",
            "packet-mark",
            "packet-marks",
            "queue",
            "priority",
            "bucket-size",
            "limit-at",
            "max-limit",
            "burst-limit",
            "burst-threshold",
            "burst-time",
            "disabled",
            "comment",
        ],
        "queue/type" => &[
            "name",
            "kind",
            "pfifo-limit",
            "bfifo-limit",
            "mq-pfifo-limit",
            "sfq-perturb",
            "sfq-allot",
            "pcq-rate",
            "pcq-limit",
            "pcq-total-limit",
            "pcq-classifier",
            "pcq-burst-rate",
            "pcq-burst-threshold",
            "pcq-burst-time",
            "red-limit",
            "red-min-threshold",
            "red-max-threshold",
            "red-burst",
            "red-avg-packet",
            "fq-codel-limit",
            "fq-codel-interval",
            "fq-codel-target",
            "fq-codel-ecn",
            "fq-codel-quantum",
            "cake-diffserv",
            "cake-flowmode",
            "cake-rtt",
        ],
        "ip/route" => &["blackhole", "interface"],
        "system/script" => &["source"],
        "system/scheduler" => &["start-time", "start-date", "policy"],
        "system/package/update" => &[
            "channel",
            "mode",
            "check-certificate",
            "ip-version",
            "package",
        ],
        "tool/proxy-lb" => &[
            "enabled",
            "maxconn",
            "mode",
            "timeout-connect",
            "timeout-client",
            "timeout-server",
        ],
        "tool/proxy-lb/frontend" => &[
            "name",
            "bind-address",
            "bind-port",
            "mode",
            "default-backend",
            "disabled",
            "comment",
        ],
        "tool/proxy-lb/backend" => &[
            "name", "mode", "balance", "servers", "check", "disabled", "comment",
        ],
        "ipv6/firewall/filter"
        | "ipv6/firewall/nat"
        | "ipv6/firewall/mangle"
        | "ipv6/firewall/raw" => &[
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
            "connection-mark",
            "packet-mark",
            "routing-mark",
            "jump-target",
            "new-packet-mark",
            "new-connection-mark",
            "new-routing-mark",
            "to-addresses",
            "to-ports",
            "log",
            "passthrough",
            "log-prefix",
        ],
        "ipv6/firewall/address-list" => &["list", "address", "timeout"],
        "interface/bridge/filter" | "interface/bridge/nat" => &[
            "chain",
            "action",
            "in-interface",
            "out-interface",
            "mac-protocol",
            "src-mac-address",
            "dst-mac-address",
            "vlan-id",
        ],
        "interface/bridge/vlan" => &["bridge", "vlan-ids", "tagged", "untagged"],
        "interface/gre" | "interface/ipip" | "interface/6to4" => &[
            "name",
            "local-address",
            "remote-address",
            "mtu",
            "keepalive",
            "ipsec-secret",
            "clamp-tcp-mss",
        ],
        "ip/settings" => &[
            "ip-forward",
            "rp-filter",
            "tcp-syncookies",
            "send-redirects",
            "accept-redirects",
            "max-neighbor-entries",
        ],
        "ipv6/settings" => &[
            "forward",
            "accept-router-advertisements",
            "disable-ipv6",
            "max-neighbor-entries",
        ],
        "ipv6/nd" => &[
            "interface",
            "ra-interval",
            "ra-delay",
            "mtu",
            "managed-address-configuration",
            "other-configuration",
            "advertise-dns",
        ],
        "ipv6/nd/prefix" => &[
            "prefix",
            "interface",
            "valid-lifetime",
            "preferred-lifetime",
            "autonomous",
        ],
        "ipv6/pool" => &["name", "prefix", "prefix-length"],
        "ipv6/dhcp-server" => &["name", "interface", "address-pool", "lease-time"],
        "ipv6/dhcp-client" => &["interface", "pool-name", "pool-prefix-length", "request"],
        "ip/dns" => &[
            "cache-max-ttl",
            "cache-max-negative-ttl",
            "max-concurrent-queries",
            "max-concurrent-tcp-sessions",
            "verify-doh-cert",
            "query-server-timeout",
            "query-total-timeout",
            "use-doh-server",
        ],
        "ip/dns/static" => &[
            "forward-to",
            "match-subdomain",
            "regexp",
            "ttl",
            "address-list",
        ],
        "ip/dns/forwarders" => &["dns-servers", "verify-doh-cert", "doh-servers"],
        "ip/service" => &["available-from", "certificate", "tls-version", "vrf"],
        "snmp" => &[
            "trap-generators",
            "trap-version",
            "trap-community",
            "trap-target",
            "trap-interval",
            "src-address",
        ],
        _ => &[],
    }
}

fn format_disk_size(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn trigger_linux_power(reboot: bool) {
    std::thread::spawn(move || {
        // Brief pause so CLI / SSH / WinBox / REST reply flushes to the user first
        std::thread::sleep(std::time::Duration::from_millis(300));
        let _ = std::process::Command::new("sync").status();
        let _ = std::process::Command::new("mount")
            .args(["-o", "remount,ro", "/rw"])
            .status();
        let _ = std::process::Command::new("sync").status();

        // PID 1 in OpenROS-Rust is a minimal /sbin/init shell script, not BusyBox init,
        // so we MUST pass `-f` to call the Linux reboot(2) syscall directly.
        let primary = if reboot {
            "/bin/reboot"
        } else {
            "/bin/poweroff"
        };
        let fallback = if reboot { "reboot" } else { "poweroff" };
        let ok = std::process::Command::new(primary)
            .arg("-f")
            .status()
            .or_else(|_| std::process::Command::new(fallback).arg("-f").status())
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = std::fs::write("/proc/sysrq-trigger", if reboot { "b\n" } else { "o\n" });
        }
    });
}

fn parse_civil_to_utc_epoch(date: &str, time: &str, offset_secs: i32) -> Option<i64> {
    let mut dp = date.trim().split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let m: i64 = dp.next()?.parse().ok()?;
    let d: i64 = dp.next()?.parse().ok()?;
    let mut tp = time.trim().split(':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mm: i64 = tp.next()?.parse().ok()?;
    let ss: i64 = tp.next().unwrap_or("0").parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh >= 24 || mm >= 60 || ss >= 60 {
        return None;
    }
    // Howard Hinnant's days_from_civil
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let local_secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    Some(local_secs - i64::from(offset_secs))
}

fn parse_i2c_bus(kv: &BTreeMap<String, String>, pos: &[String]) -> Result<u32, String> {
    let raw = kv
        .get("bus")
        .or_else(|| pos.first())
        .ok_or_else(|| "missing required 'bus' parameter (e.g. bus=0)".to_string())?;
    let trimmed = raw
        .trim()
        .strip_prefix("/dev/i2c-")
        .or_else(|| raw.trim().strip_prefix("i2c-"))
        .unwrap_or(raw.trim());
    trimmed.parse::<u32>().map_err(|_| {
        format!("invalid I2C/SMBus bus '{raw}' (expected non-negative integer, e.g. bus=0)")
    })
}

fn parse_bool_flag_opt(raw: Option<&String>) -> Result<Option<bool>, String> {
    let Some(s) = raw else {
        return Ok(None);
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Ok(Some(true)),
        "no" | "false" | "0" | "off" => Ok(Some(false)),
        other => Err(format!(
            "invalid boolean value '{other}' (expected yes|no or true|false)"
        )),
    }
}

fn m2_power_config_to_row(
    enabled: bool,
    cfg: &openros_sys::i2c::M2PowerConfig,
) -> BTreeMap<String, String> {
    let mut r = BTreeMap::new();
    r.insert("enabled".into(), if enabled { "yes" } else { "no" }.into());
    r.insert("profile".into(), cfg.profile.as_str().into());
    r.insert("bus".into(), cfg.bus.to_string());
    r.insert("address".into(), format!("0x{:02x}", cfg.address));
    r.insert("mask".into(), format!("0x{:02x}", cfg.bit_mask));
    r.insert(
        "active-low".into(),
        if cfg.active_low { "yes" } else { "no" }.into(),
    );
    if let Some(cr) = cfg.config_reg {
        r.insert("config-reg".into(), format!("0x{cr:02x}"));
    }
    if let Some(or) = cfg.output_reg {
        r.insert("output-reg".into(), format!("0x{or:02x}"));
    }
    if let Some(val) = cfg.raw_value {
        r.insert("value".into(), format!("0x{val:02x}"));
    }
    r.insert("reset-pulse-ms".into(), cfg.reset_pulse_ms.to_string());
    r.insert("settle-ms".into(), cfg.settle_ms.to_string());
    r.insert(
        "pci-rescan".into(),
        if cfg.pci_rescan { "yes" } else { "no" }.into(),
    );
    r
}

fn m2_power_config_from_row(
    row: &BTreeMap<String, String>,
) -> Result<(bool, openros_sys::i2c::M2PowerConfig), String> {
    let enabled = parse_bool_flag_opt(row.get("enabled"))?.unwrap_or(false);
    let cfg = parse_m2_power_config_from_kv(row, None)?;
    Ok((enabled, cfg))
}

fn parse_m2_power_config_from_kv(
    kv: &BTreeMap<String, String>,
    base: Option<&openros_sys::i2c::M2PowerConfig>,
) -> Result<openros_sys::i2c::M2PowerConfig, String> {
    let mut cfg = base.cloned().unwrap_or_default();
    if let Some(p) = kv.get("profile") {
        cfg.profile = openros_sys::i2c::M2PowerProfile::parse(p)?;
    }
    if let Some(b_raw) = kv.get("bus") {
        let trimmed = b_raw
            .trim()
            .strip_prefix("/dev/i2c-")
            .or_else(|| b_raw.trim().strip_prefix("i2c-"))
            .unwrap_or(b_raw.trim());
        cfg.bus = trimmed.parse::<u32>().map_err(|_| {
            format!("invalid I2C/SMBus bus '{b_raw}' (expected non-negative integer, e.g. bus=0)")
        })?;
    }
    if let Some(addr_raw) = kv.get("address") {
        let addr = openros_sys::i2c::validate_i2c_address(openros_sys::i2c::parse_u8_hex_or_dec(
            addr_raw,
        )?)?;
        cfg.address = u16::from(addr);
    }
    if let Some(mask_raw) = kv.get("mask") {
        cfg.bit_mask = openros_sys::i2c::parse_u8_hex_or_dec(mask_raw)?;
    }
    if let Some(al) = parse_bool_flag_opt(kv.get("active-low"))? {
        cfg.active_low = al;
    }
    if let Some(cr) = kv.get("config-reg") {
        cfg.config_reg = if cr.trim().is_empty() {
            None
        } else {
            Some(openros_sys::i2c::parse_u8_hex_or_dec(cr)?)
        };
    }
    if let Some(or) = kv.get("output-reg") {
        cfg.output_reg = if or.trim().is_empty() {
            None
        } else {
            Some(openros_sys::i2c::parse_u8_hex_or_dec(or)?)
        };
    }
    if let Some(val) = kv.get("value") {
        cfg.raw_value = if val.trim().is_empty() {
            None
        } else {
            Some(openros_sys::i2c::parse_u8_hex_or_dec(val)?)
        };
    }
    if let Some(rp) = kv.get("reset-pulse-ms") {
        let v = rp
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid reset-pulse-ms '{rp}'"))?;
        if v > 5_000 {
            return Err(format!("reset-pulse-ms {v} exceeds maximum 5000 ms"));
        }
        cfg.reset_pulse_ms = v;
    }
    if let Some(sm) = kv.get("settle-ms") {
        let v = sm
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid settle-ms '{sm}'"))?;
        if v > 15_000 {
            return Err(format!("settle-ms {v} exceeds maximum 15000 ms"));
        }
        cfg.settle_ms = v;
    }
    if let Some(pr) = parse_bool_flag_opt(kv.get("pci-rescan"))? {
        cfg.pci_rescan = pr;
    }
    cfg.validate()?;
    Ok(cfg)
}

/// Apply persisted I2C M.2 slot power-on configuration during `openrosd boot-init`
/// before interface discovery/naming runs so M.2 4G/5G modems power up and enumerate first.
pub fn apply_boot_m2_power_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> Option<Result<openros_sys::i2c::M2PowerReport, String>> {
    let row = tables.get("system/i2c/m2-power")?.first()?;
    match m2_power_config_from_row(row) {
        Ok((false, _)) => None,
        Ok((true, cfg)) => Some(openros_sys::i2c::apply_m2_power_on(&cfg)),
        Err(e) => Some(Err(format!(
            "invalid persisted system/i2c/m2-power config: {e}"
        ))),
    }
}

fn ts_parse_bool(row: &BTreeMap<String, String>, key: &str, default: bool) -> bool {
    match row.get(key).map(String::as_str) {
        Some("yes" | "true" | "1" | "on") => true,
        Some("no" | "false" | "0" | "off") => false,
        _ => default,
    }
}

fn tailscale_config_from_row(
    row: &BTreeMap<String, String>,
) -> openros_vpn::tailscale::TailscaleConfig {
    let mut cfg = openros_vpn::tailscale::TailscaleConfig::default();
    if row.is_empty() {
        return cfg;
    }
    cfg.enabled = ts_parse_bool(row, "enabled", false);
    if let Some(m) = row
        .get("mode")
        .and_then(|s| openros_vpn::tailscale::TailscaleMode::parse(s).ok())
    {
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
    cfg.advertise_exit_node = ts_parse_bool(row, "advertise-exit-node", false);
    if let Some(ue) = row.get("use-exit-node") {
        cfg.use_exit_node = ue.clone();
    }
    cfg.exit_node_allow_lan = ts_parse_bool(row, "exit-node-allow-lan", false);
    if let Some(ar) = row.get("advertise-routes") {
        cfg.advertise_routes = ar.clone();
    }
    cfg.accept_routes = ts_parse_bool(row, "accept-routes", false);
    cfg.accept_dns = ts_parse_bool(row, "accept-dns", true);
    cfg.snat_subnet_routes = ts_parse_bool(row, "snat-subnet-routes", true);
    cfg.ssh = ts_parse_bool(row, "ssh", false);
    cfg.shields_up = ts_parse_bool(row, "shields-up", false);
    if let Some(sd) = row.get("state-dir").filter(|s| !s.trim().is_empty()) {
        cfg.state_dir = sd.clone();
    }
    if let Some(sp) = row.get("socket-path").filter(|s| !s.trim().is_empty()) {
        cfg.socket_path = sp.clone();
    }
    cfg
}

fn tailscale_config_to_row(
    cfg: &openros_vpn::tailscale::TailscaleConfig,
) -> BTreeMap<String, String> {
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

fn tailscale_funnel_rule_from_row(
    row: &BTreeMap<String, String>,
) -> openros_vpn::tailscale::TailscaleFunnelRule {
    let mut rule = openros_vpn::tailscale::TailscaleFunnelRule::default();
    if let Some(n) = row.get("name") {
        rule.name = n.clone();
    }
    rule.disabled = ts_parse_bool(row, "disabled", false);
    rule.funnel = ts_parse_bool(row, "funnel", true);
    if let Some(p) = row
        .get("protocol")
        .and_then(|s| openros_vpn::tailscale::FunnelProtocol::parse(s).ok())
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

fn tailscale_funnel_rule_to_row(
    rule: &openros_vpn::tailscale::TailscaleFunnelRule,
) -> BTreeMap<String, String> {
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

/// Apply persisted Tailscale Connector & Funnel/Serve configuration during `openrosd boot-init`
/// when `interface/tailscale` has `enabled=yes`.
pub fn apply_boot_tailscale_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> Option<Result<openros_vpn::tailscale::TailscaleStatus, String>> {
    let row = tables.get("interface/tailscale")?.first()?;
    let cfg = tailscale_config_from_row(row);
    if !cfg.enabled {
        return None;
    }
    if let Err(e) = openros_vpn::tailscale::validate_tailscale_config(&cfg) {
        return Some(Err(format!(
            "invalid persisted interface/tailscale config: {e}"
        )));
    }
    let rules: Vec<_> = tables
        .get("interface/tailscale/funnel")
        .map(|rows| rows.iter().map(tailscale_funnel_rule_from_row).collect())
        .unwrap_or_default();
    Some(openros_vpn::tailscale::apply_tailscale_up(&cfg, &rules))
}

fn format_m2_power_status_row(row: &BTreeMap<String, String>) -> String {
    let get = |k: &str, def: &'static str| row.get(k).map(String::as_str).unwrap_or(def);
    let mut lines = vec![
        format!("         enabled: {}", get("enabled", "no")),
        format!("         profile: {}", get("profile", "pca9534")),
        format!("             bus: i2c-{}", get("bus", "0")),
        format!("         address: {}", get("address", "0x20")),
        format!("            mask: {}", get("mask", "0x01")),
        format!("      active-low: {}", get("active-low", "no")),
    ];
    if let Some(cr) = row.get("config-reg") {
        lines.push(format!("      config-reg: {cr}"));
    }
    if let Some(or) = row.get("output-reg") {
        lines.push(format!("      output-reg: {or}"));
    }
    if let Some(val) = row.get("value") {
        lines.push(format!("           value: {val}"));
    }
    lines.push(format!("  reset-pulse-ms: {}", get("reset-pulse-ms", "0")));
    lines.push(format!("       settle-ms: {}", get("settle-ms", "1500")));
    lines.push(format!("      pci-rescan: {}", get("pci-rescan", "yes")));
    format!("{}\n", lines.join("\n"))
}

fn format_m2_power_report(
    report: &openros_sys::i2c::M2PowerReport,
    persisted: bool,
) -> (String, BTreeMap<String, String>) {
    let state = if report.power_on { "on" } else { "off" };
    let mut lines = vec![format!(
        "M.2 I2C power-{state} applied on i2c-{}@0x{:02x} (profile={}, pci-rescan={}, persisted={}):",
        report.bus,
        report.address,
        report.profile,
        report.pci_rescan_status,
        if persisted { "yes" } else { "no" }
    )];
    for step in &report.steps {
        let reg_s = step
            .register
            .map(|r| format!(" reg=0x{r:02x}"))
            .unwrap_or_default();
        let before_after = match (step.before, step.after) {
            (Some(b), Some(a)) => format!(" 0x{b:02x} -> 0x{a:02x}"),
            (None, Some(a)) => format!(" -> 0x{a:02x}"),
            _ => String::new(),
        };
        lines.push(format!(
            "  - {}{reg_s}{before_after} ({})",
            step.action, step.detail
        ));
    }
    let mut row = BTreeMap::new();
    row.insert("bus".into(), report.bus.to_string());
    row.insert("address".into(), format!("0x{:02x}", report.address));
    row.insert("profile".into(), report.profile.as_str().into());
    row.insert("power".into(), state.into());
    row.insert("steps".into(), report.steps.len().to_string());
    row.insert("pci-rescan".into(), report.pci_rescan_status.clone());
    row.insert(
        "persisted".into(),
        if persisted { "yes" } else { "no" }.into(),
    );
    (format!("{}\n", lines.join("\n")), row)
}

fn default_lte_apn_row() -> BTreeMap<String, String> {
    let def = openros_sys::wwan::LteApnConfig::default();
    let mut r = BTreeMap::new();
    r.insert(".id".into(), "*A0".into());
    r.insert("name".into(), def.name);
    r.insert("apn".into(), def.apn);
    r.insert("ip-type".into(), def.ip_type);
    r.insert("authentication".into(), def.auth);
    r.insert("user".into(), def.user);
    r.insert("password".into(), def.password);
    r.insert(
        "use-peer-dns".into(),
        if def.use_peer_dns { "yes" } else { "no" }.into(),
    );
    r.insert(
        "add-default-route".into(),
        if def.add_default_route { "yes" } else { "no" }.into(),
    );
    r
}

fn lte_apn_config_from_row(row: &BTreeMap<String, String>) -> openros_sys::wwan::LteApnConfig {
    let def = openros_sys::wwan::LteApnConfig::default();
    openros_sys::wwan::LteApnConfig {
        name: row.get("name").cloned().unwrap_or(def.name),
        apn: row.get("apn").cloned().unwrap_or(def.apn),
        ip_type: row.get("ip-type").cloned().unwrap_or(def.ip_type),
        auth: row.get("authentication").cloned().unwrap_or(def.auth),
        user: row.get("user").cloned().unwrap_or(def.user),
        password: row.get("password").cloned().unwrap_or(def.password),
        use_peer_dns: row.get("use-peer-dns").map(String::as_str) != Some("no"),
        add_default_route: row.get("add-default-route").map(String::as_str) != Some("no"),
    }
}

fn validate_lte_ip_type(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ipv4" => Ok("ipv4"),
        "ipv6" => Ok("ipv6"),
        "ipv4v6" => Ok("ipv4v6"),
        other => Err(format!(
            "invalid LTE ip-type '{other}' (expected ipv4|ipv6|ipv4v6)"
        )),
    }
}

fn validate_lte_auth(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok("none"),
        "pap" => Ok("pap"),
        "chap" => Ok("chap"),
        other => Err(format!(
            "invalid LTE authentication '{other}' (expected none|pap|chap)"
        )),
    }
}

fn select_wwan_modem<'a>(
    modems: &'a [openros_sys::wwan::WwanModem],
    selector: Option<&str>,
) -> Option<&'a openros_sys::wwan::WwanModem> {
    let Some(sel) = selector.map(str::trim).filter(|s| !s.is_empty()) else {
        return modems.first();
    };
    if let Ok(idx) = sel.parse::<usize>() {
        return modems.get(idx);
    }
    modems
        .iter()
        .find(|m| m.name == sel || m.netdev.as_deref() == Some(sel) || m.bus_id == sel)
}

fn resolve_lte_target_name(merged: &[BTreeMap<String, String>], selector: Option<&str>) -> String {
    let Some(sel) = selector.map(str::trim).filter(|s| !s.is_empty()) else {
        return merged
            .first()
            .and_then(|r| r.get("name"))
            .cloned()
            .unwrap_or_else(|| "lte1".into());
    };
    if let Ok(idx) = sel.parse::<usize>()
        && let Some(r) = merged.get(idx)
        && let Some(n) = r.get("name")
    {
        return n.clone();
    }
    if let Some(r) = merged.iter().find(|r| {
        r.get(".id").map(String::as_str) == Some(sel)
            || r.get("name").map(String::as_str) == Some(sel)
    }) && let Some(n) = r.get("name")
    {
        return n.clone();
    }
    sel.to_string()
}

fn resolve_apn_row<'a>(
    rows: &'a [BTreeMap<String, String>],
    selector: &str,
) -> Option<&'a BTreeMap<String, String>> {
    let sel = selector.trim();
    if let Ok(idx) = sel.parse::<usize>() {
        return rows.get(idx);
    }
    rows.iter().find(|r| {
        r.get("name").map(String::as_str) == Some(sel)
            || r.get(".id").map(String::as_str) == Some(sel)
    })
}

fn read_system_health_sensors() -> Vec<BTreeMap<String, String>> {
    let mut out = Vec::new();
    let mut idx = 1usize;
    let (smbus_sensors, seen_hwmon) = openros_sys::i2c::read_smbus_health_sensors();
    if let Ok(rd) = std::fs::read_dir("/sys/class/thermal") {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.starts_with("thermal_zone") {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(ent.path().join("temp"))
                && let Ok(milli) = raw.trim().parse::<i64>()
            {
                let label = std::fs::read_to_string(ent.path().join("type"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(fname);
                let mut r = BTreeMap::new();
                r.insert(".id".into(), format!("*H{idx:X}"));
                r.insert("name".into(), format!("{label}-temperature"));
                r.insert("value".into(), format!("{}", milli / 1000));
                r.insert("type".into(), "C".into());
                out.push(r);
                idx += 1;
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir("/sys/class/hwmon") {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let hw_dir_name = ent.file_name().to_string_lossy().to_string();
            if seen_hwmon.contains(&hw_dir_name) {
                continue;
            }
            let chip = std::fs::read_to_string(ent.path().join("name"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or(hw_dir_name);
            if let Ok(files) = std::fs::read_dir(ent.path()) {
                for f in files.flatten() {
                    let fnm = f.file_name().to_string_lossy().to_string();
                    let Some(val) = std::fs::read_to_string(f.path())
                        .ok()
                        .and_then(|s| s.trim().parse::<i64>().ok())
                    else {
                        continue;
                    };
                    if fnm.starts_with("temp") && fnm.ends_with("_input") {
                        let mut r = BTreeMap::new();
                        r.insert(".id".into(), format!("*H{idx:X}"));
                        r.insert(
                            "name".into(),
                            format!("{chip}-{}", fnm.trim_end_matches("_input")),
                        );
                        r.insert("value".into(), format!("{}", val / 1000));
                        r.insert("type".into(), "C".into());
                        out.push(r);
                        idx += 1;
                    } else if fnm.starts_with("fan") && fnm.ends_with("_input") {
                        let mut r = BTreeMap::new();
                        r.insert(".id".into(), format!("*H{idx:X}"));
                        r.insert(
                            "name".into(),
                            format!("{chip}-{}", fnm.trim_end_matches("_input")),
                        );
                        r.insert("value".into(), val.to_string());
                        r.insert("type".into(), "RPM".into());
                        out.push(r);
                        idx += 1;
                    } else if fnm.starts_with("in") && fnm.ends_with("_input") {
                        let mut r = BTreeMap::new();
                        r.insert(".id".into(), format!("*H{idx:X}"));
                        r.insert(
                            "name".into(),
                            format!("{chip}-{}", fnm.trim_end_matches("_input")),
                        );
                        r.insert("value".into(), format!("{:.2}", (val as f64) / 1000.0));
                        r.insert("type".into(), "V".into());
                        out.push(r);
                        idx += 1;
                    }
                }
            }
        }
    }
    for s in smbus_sensors {
        let mut r = BTreeMap::new();
        r.insert(".id".into(), format!("*H{idx:X}"));
        r.insert("name".into(), s.name);
        r.insert("value".into(), s.value);
        r.insert("type".into(), s.unit);
        r.insert("source".into(), s.source);
        out.push(r);
        idx += 1;
    }
    out
}

fn read_resource_cpu_rows() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let Ok(stat) = std::fs::read_to_string("/proc/stat") else {
        return rows;
    };
    for line in stat.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        if !name.starts_with("cpu") || name == "cpu" {
            continue;
        }
        let nums: Vec<u64> = parts.filter_map(|p| p.parse().ok()).collect();
        let total: u64 = nums.iter().sum::<u64>().max(1);
        let idle = nums.get(3).copied().unwrap_or(0);
        let iowait = nums.get(4).copied().unwrap_or(0);
        let irq = nums.get(5).copied().unwrap_or(0) + nums.get(6).copied().unwrap_or(0);
        let busy = total.saturating_sub(idle + iowait);
        let mut r = BTreeMap::new();
        r.insert("cpu".into(), name.into());
        r.insert("load".into(), format!("{}%", (busy * 100) / total));
        r.insert("irq".into(), format!("{}%", (irq * 100) / total));
        r.insert("disk".into(), format!("{}%", (iowait * 100) / total));
        rows.push(r);
    }
    rows
}

fn read_resource_pci_rows() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/bus/pci/devices") else {
        return rows;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let slot = ent.file_name().to_string_lossy().to_string();
        let p = ent.path();
        let vendor = std::fs::read_to_string(p.join("vendor"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let dev = std::fs::read_to_string(p.join("device"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let irq = std::fs::read_to_string(p.join("irq"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "0".into());
        let driver = std::fs::read_link(p.join("driver"))
            .ok()
            .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_else(|| format!("{vendor}:{dev}"));
        let mut r = BTreeMap::new();
        r.insert("device".into(), slot);
        r.insert("vendor".into(), vendor);
        r.insert("irq".into(), irq);
        r.insert("name".into(), driver);
        rows.push(r);
    }
    rows
}

fn read_resource_usb_rows() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return rows;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let p = ent.path();
        if !p.join("idVendor").exists() {
            continue;
        }
        let vendor = std::fs::read_to_string(p.join("idVendor"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let speed = std::fs::read_to_string(p.join("speed"))
            .ok()
            .map(|s| format!("{}M", s.trim()))
            .unwrap_or_default();
        let name = std::fs::read_to_string(p.join("product"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| ent.file_name().to_string_lossy().to_string());
        let mut r = BTreeMap::new();
        r.insert(
            "device".into(),
            ent.file_name().to_string_lossy().to_string(),
        );
        r.insert("vendor".into(), vendor);
        r.insert("speed".into(), speed);
        r.insert("name".into(), name);
        rows.push(r);
    }
    rows
}

fn read_resource_irq_rows() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let Ok(raw) = std::fs::read_to_string("/proc/interrupts") else {
        return rows;
    };
    let mut lines = raw.lines();
    let cpu_count = lines
        .next()
        .map(|h| h.split_whitespace().count())
        .unwrap_or(1)
        .max(1);
    for line in lines {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() <= cpu_count + 1 {
            continue;
        }
        let irq_num = toks[0].trim_end_matches(':');
        if !irq_num.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let sum: u64 = toks[1..=cpu_count]
            .iter()
            .filter_map(|t| t.parse::<u64>().ok())
            .sum();
        let users = toks[cpu_count + 1..].join(" ");
        let mut r = BTreeMap::new();
        r.insert("irq".into(), irq_num.into());
        r.insert("cpu".into(), "auto".into());
        r.insert("count".into(), sum.to_string());
        r.insert("users".into(), users);
        rows.push(r);
    }
    rows
}

fn read_dns_cache_rows(
    static_recs: Vec<openros_sys::DnsStaticRecord>,
) -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    if let Ok(text) = std::fs::read_to_string("/run/openros-dns-cache.tsv") {
        for (i, line) in text.lines().enumerate() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 6 {
                continue;
            }
            seen.insert((cols[0].to_string(), cols[1].to_string()));
            let mut r = BTreeMap::new();
            r.insert(".id".into(), format!("*C{:X}", i + 1));
            r.insert("name".into(), cols[0].into());
            r.insert("type".into(), cols[1].into());
            r.insert("data".into(), cols[2].into());
            r.insert("ttl".into(), cols[3].into());
            r.insert(
                "static".into(),
                if cols[4] == "1" { "yes" } else { "no" }.into(),
            );
            r.insert(
                "negative".into(),
                if cols[5] == "1" { "yes" } else { "no" }.into(),
            );
            rows.push(r);
        }
    }
    for s in static_recs {
        if s.disabled {
            continue;
        }
        let rtype = if s.address.contains(':') { "AAAA" } else { "A" };
        if seen.contains(&(s.name.clone(), rtype.to_string())) {
            continue;
        }
        let mut r = BTreeMap::new();
        r.insert(".id".into(), format!("*S{:X}", rows.len() + 1));
        r.insert("name".into(), s.name);
        r.insert("type".into(), rtype.into());
        r.insert("data".into(), s.address);
        r.insert("ttl".into(), "86400".into());
        r.insert("static".into(), "yes".into());
        r.insert("negative".into(), "no".into());
        rows.push(r);
    }
    rows
}

fn read_adlist_stats_map() -> BTreeMap<String, (usize, u64)> {
    let mut map = BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string("/run/openros-dns-adlist-stats.tsv") {
        for line in text.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() >= 4
                && let (Ok(nc), Ok(mc)) = (cols[2].parse::<usize>(), cols[3].parse::<u64>())
            {
                map.insert(cols[0].to_string(), (nc, mc));
            }
        }
    }
    map
}

fn reload_adlists(
    rows: &[BTreeMap<String, String>],
    files_dir: &std::path::Path,
    is_mock: bool,
) -> Result<Vec<(String, usize)>, String> {
    let mut results = Vec::new();
    for r in rows {
        if r.get("disabled").map(String::as_str) == Some("yes") {
            continue;
        }
        let Some(id) = r.get(".id").cloned() else {
            continue;
        };
        let mut text = String::new();
        if let Some(fname) = r.get("file").filter(|s| !s.is_empty()) {
            if let Ok(p) = resolve_confined_file_path(files_dir, fname)
                && let Ok(s) = std::fs::read_to_string(&p)
            {
                text.push_str(&s);
            }
        } else if let Some(url) = r.get("url").filter(|s| !s.is_empty())
            && !is_mock
        {
            if validate_http_url(url).is_err() {
                continue;
            }
            let curl = if std::path::Path::new("/usr/bin/curl").exists() {
                "/usr/bin/curl"
            } else {
                "curl"
            };
            let mut cmd = downloader::command(curl);
            cmd.args([
                "-q",
                "-fsSL",
                "--proto",
                "=http,https",
                "--proto-redir",
                "=http,https",
                "--max-time",
                "15",
            ]);
            if r.get("ssl-verify").map(String::as_str) == Some("no") {
                cmd.arg("-k");
            }
            cmd.arg("--").arg(url);
            if let Ok(out) = cmd.output()
                && out.status.success()
            {
                text = String::from_utf8_lossy(&out.stdout).to_string();
                let cache_path = format!("/run/openros-adlist-{}.txt", id.trim_start_matches('*'));
                let _ = std::fs::write(&cache_path, &text);
            }
        }
        let domains = openros_daemons::dns_proxy::parse_adlist_text(&text);
        results.push((id, domains.len()));
    }
    Ok(results)
}

fn expand_ipv4_scan_targets(range: &str, max_hosts: usize) -> Result<Vec<String>, String> {
    if let Some((std::net::IpAddr::V4(ip), pfx)) = Value::parse_cidr(range) {
        let base = u32::from(ip);
        let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
        let net = base & mask;
        let host_count = (1u64 << (32 - pfx)).saturating_sub(2).min(max_hosts as u64);
        let mut out = Vec::new();
        for i in 1..=host_count {
            out.push(std::net::Ipv4Addr::from(net + i as u32).to_string());
        }
        return Ok(out);
    }
    if let Ok(ip) = range.trim().parse::<std::net::Ipv4Addr>() {
        return Ok(vec![ip.to_string()]);
    }
    Err(format!("invalid IPv4 address or CIDR range '{range}'"))
}

fn read_proc_profile_rows() -> Vec<BTreeMap<String, String>> {
    let mut entries: Vec<(u64, String, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for ent in rd.flatten() {
            let pid = ent.file_name().to_string_lossy().to_string();
            if !pid.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(ent.path().join("stat")) else {
                continue;
            };
            let Some(rparen) = stat.rfind(')') else {
                continue;
            };
            let name = stat
                .find('(')
                .map(|lp| stat[lp + 1..rparen].to_string())
                .unwrap_or_else(|| pid.clone());
            let rest: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
            let utime: u64 = rest.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
            let stime: u64 = rest.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
            entries.push((utime + stime, pid, name));
        }
    }
    entries.sort_by_key(|a| std::cmp::Reverse(a.0));
    entries.truncate(15);
    entries
        .into_iter()
        .map(|(ticks, pid, name)| {
            let mut r = BTreeMap::new();
            r.insert("name".into(), name);
            r.insert("pid".into(), pid);
            r.insert("cpu".into(), ticks.to_string());
            r
        })
        .collect()
}

fn read_mndp_neighbors() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let Ok(text) = std::fs::read_to_string("/run/openros-neighbors.tsv") else {
        return rows;
    };
    for (idx, line) in text.lines().enumerate() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            continue;
        }
        let mut r = BTreeMap::new();
        r.insert(".id".into(), format!("*N{:X}", idx + 1));
        r.insert("interface".into(), cols[0].into());
        r.insert("address".into(), cols[1].into());
        r.insert("mac-address".into(), cols[2].into());
        r.insert("identity".into(), cols[3].into());
        r.insert("platform".into(), cols[4].into());
        r.insert("version".into(), cols[5].into());
        if let Some(b) = cols.get(6) {
            r.insert("board".into(), (*b).into());
        }
        rows.push(r);
    }
    rows
}

fn read_kernel_ipv6_neighbors() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let ip = if std::path::Path::new("/sbin/ip").exists() {
        "/sbin/ip"
    } else {
        "ip"
    };
    let Ok(out) = std::process::Command::new(ip)
        .args(["-6", "neigh", "show"])
        .output()
    else {
        return rows;
    };
    if !out.status.success() {
        return rows;
    }
    for (idx, line) in String::from_utf8_lossy(&out.stdout).lines().enumerate() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        let address = toks[0].to_string();
        let mut iface = String::new();
        let mut mac = String::new();
        let mut i = 1;
        while i < toks.len() {
            if toks[i] == "dev" && i + 1 < toks.len() {
                iface = toks[i + 1].to_string();
                i += 2;
            } else if toks[i] == "lladdr" && i + 1 < toks.len() {
                mac = toks[i + 1].to_ascii_uppercase();
                i += 2;
            } else {
                i += 1;
            }
        }
        let status = toks
            .last()
            .copied()
            .unwrap_or("REACHABLE")
            .to_ascii_lowercase();
        let mut r = BTreeMap::new();
        r.insert(".id".into(), format!("*V{:X}", idx + 1));
        r.insert("address".into(), address);
        r.insert("interface".into(), iface);
        r.insert("mac-address".into(), mac);
        r.insert("status".into(), status);
        rows.push(r);
    }
    rows
}

fn read_kernel_bridge_fdb() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let br = if std::path::Path::new("/sbin/bridge").exists() {
        "/sbin/bridge"
    } else if std::path::Path::new("/usr/sbin/bridge").exists() {
        "/usr/sbin/bridge"
    } else {
        "bridge"
    };
    let Ok(out) = std::process::Command::new(br)
        .args(["fdb", "show"])
        .output()
    else {
        return rows;
    };
    if !out.status.success() {
        return rows;
    }
    for (idx, line) in String::from_utf8_lossy(&out.stdout).lines().enumerate() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 {
            continue;
        }
        let mac = toks[0].to_ascii_uppercase();
        let mut on_iface = String::new();
        let mut master = String::new();
        let mut vid = String::new();
        let mut local = false;
        let mut i = 1;
        while i < toks.len() {
            match toks[i] {
                "dev" if i + 1 < toks.len() => {
                    on_iface = toks[i + 1].to_string();
                    i += 2;
                }
                "master" if i + 1 < toks.len() => {
                    master = toks[i + 1].to_string();
                    i += 2;
                }
                "vlan" if i + 1 < toks.len() => {
                    vid = toks[i + 1].to_string();
                    i += 2;
                }
                "permanent" | "self" => {
                    local = true;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        if master.is_empty() {
            continue;
        }
        let mut r = BTreeMap::new();
        r.insert(".id".into(), format!("*H{:X}", idx + 1));
        r.insert("mac-address".into(), mac);
        r.insert("on-interface".into(), on_iface);
        r.insert("bridge".into(), master);
        r.insert("vid".into(), vid);
        r.insert("local".into(), if local { "yes" } else { "no" }.into());
        rows.push(r);
    }
    rows
}

fn read_kernel_bridge_mdb() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let br = if std::path::Path::new("/sbin/bridge").exists() {
        "/sbin/bridge"
    } else if std::path::Path::new("/usr/sbin/bridge").exists() {
        "/usr/sbin/bridge"
    } else {
        "bridge"
    };
    let Ok(out) = std::process::Command::new(br)
        .args(["mdb", "show"])
        .output()
    else {
        return rows;
    };
    if !out.status.success() {
        return rows;
    }
    for (idx, line) in String::from_utf8_lossy(&out.stdout).lines().enumerate() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 6 {
            continue;
        }
        let mut bridge = String::new();
        let mut port = String::new();
        let mut group = String::new();
        let mut vid = String::new();
        let mut i = 0;
        while i < toks.len() {
            match toks[i] {
                "dev" if i + 1 < toks.len() => {
                    bridge = toks[i + 1].to_string();
                    i += 2;
                }
                "port" if i + 1 < toks.len() => {
                    port = toks[i + 1].to_string();
                    i += 2;
                }
                "grp" if i + 1 < toks.len() => {
                    group = toks[i + 1].to_string();
                    i += 2;
                }
                "vid" if i + 1 < toks.len() => {
                    vid = toks[i + 1].to_string();
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if group.is_empty() {
            continue;
        }
        let mut r = BTreeMap::new();
        r.insert(".id".into(), format!("*M{:X}", idx + 1));
        r.insert("bridge".into(), bridge);
        r.insert("group".into(), group);
        r.insert("vid".into(), vid);
        r.insert("ports".into(), port);
        rows.push(r);
    }
    rows
}

pub fn validate_ipsec_tables(snap: &openros_sys::StateSnapshot) -> Result<String, String> {
    let is_disabled = |row: &BTreeMap<String, String>| {
        matches!(
            row.get("disabled").map(String::as_str),
            Some("yes" | "true")
        )
    };
    if let Some(id_rows) = snap.generic_tables.get("ip/ipsec/identity") {
        for id_row in id_rows.iter().filter(|r| !is_disabled(r)) {
            if let Some(am) = id_row
                .get("auth-method")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                && am != "pre-shared-key"
            {
                let peer = id_row.get("peer").map(String::as_str).unwrap_or("?");
                return Err(format!(
                    "IPsec peer '{peer}' uses unsupported auth-method '{am}' (only pre-shared-key is supported)"
                ));
            }
        }
    }
    Ok(String::new())
}

pub fn apply_swanctl_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> Result<String, String> {
    apply_swanctl_from_tables_and_pools(tables, &[])
}

pub fn apply_swanctl_from_snapshot(snap: &openros_sys::StateSnapshot) -> Result<String, String> {
    apply_swanctl_from_tables_and_pools(&snap.generic_tables, &snap.pools)
}

/// The configured OpenVPN server port, or `None` when it is not a port number.
fn ovpn_server_port(server: &BTreeMap<String, String>) -> Option<u16> {
    match server.get("port").map(String::as_str) {
        None | Some("") => Some(1194),
        Some(port) => port.parse().ok().filter(|p| *p != 0),
    }
}

/// Whether a certificate name can appear unquoted in an OpenVPN configuration line.
fn is_ovpn_certificate_name(name: &str) -> bool {
    !name
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '#' | ';'))
}

fn has_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

/// Write a file that holds plaintext secrets (passwords, PSKs, RADIUS shared
/// secrets) so only its owner can read it. The mode is set at creation and
/// tightened before writing, so a world-readable file left by an older
/// version never receives the new secret while still readable by everyone.
pub(crate) fn write_secret_file(
    path: impl AsRef<std::path::Path>,
    contents: &str,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents.as_bytes())
}

type GenericTables = BTreeMap<String, Vec<BTreeMap<String, String>>>;

/// The tables without the IPsec peers that cannot be rendered, and why each one was left out.
/// One bad stored value must not keep the other peers from being configured.
fn renderable_ipsec_tables(
    tables: &GenericTables,
    ip_pools: &[openros_sys::IpPoolRecord],
) -> (GenericTables, Vec<(String, String)>) {
    let mut usable = tables.clone();
    let mut skipped = Vec::new();
    if render_swanctl_from_tables_and_pools(tables, ip_pools).is_ok() {
        return (usable, skipped);
    }
    let mut kept = Vec::new();
    for peer in tables.get("ip/ipsec/peer").cloned().unwrap_or_default() {
        let mut alone = tables.clone();
        alone.insert("ip/ipsec/peer".into(), vec![peer.clone()]);
        match render_swanctl_from_tables_and_pools(&alone, ip_pools) {
            Ok(_) => kept.push(peer),
            Err(why) => {
                let name = peer.get("name").cloned().unwrap_or_default();
                skipped.push((name, why));
            }
        }
    }
    usable.insert("ip/ipsec/peer".into(), kept);
    (usable, skipped)
}

/// Configured entries that are left out of the OpenVPN, PPP and strongSwan files.
pub fn vpn_render_problems(snap: &openros_sys::StateSnapshot) -> Vec<String> {
    let rows = |table: &str| snap.generic_tables.get(table).into_iter().flatten();
    let text =
        |row: &BTreeMap<String, String>, key: &str| row.get(key).cloned().unwrap_or_default();
    let mut out = Vec::new();
    for server in rows("interface/ovpn-server/server") {
        if text(server, "disabled") == "yes" {
            continue;
        }
        let name = text(server, "name");
        let name = name.escape_debug();
        let certificate = text(server, "certificate");
        if ovpn_server_port(server).is_none() {
            out.push(format!(
                "ovpn server '{name}' skipped: port is not a port number"
            ));
        } else if !is_ovpn_certificate_name(&certificate) {
            out.push(format!(
                "ovpn server '{name}' skipped: invalid certificate name"
            ));
        } else if let Err(why) = resolve_vpn_cert_paths_checked(&certificate) {
            out.push(format!("ovpn server '{name}' skipped: {why}"));
        }
    }
    for secret in rows("ppp/secret") {
        if has_control(&text(secret, "name")) || has_control(&text(secret, "password")) {
            out.push(format!(
                "ppp secret '{}' left out of the OpenVPN user list: control character",
                text(secret, "name").escape_debug()
            ));
        }
    }
    for server in rows("interface/l2tp-server/server") {
        if has_control(&text(server, "ipsec-secret")) {
            out.push("l2tp server IPsec profile skipped: control character in ipsec-secret".into());
        }
    }
    for (name, why) in renderable_ipsec_tables(&snap.generic_tables, &snap.pools).1 {
        out.push(format!(
            "IPsec peer '{}' skipped: {why}",
            name.escape_debug()
        ));
    }
    out
}

/// Render `swanctl.conf` and list the peers that must not have an active SA.
fn render_swanctl_from_tables_and_pools(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
    ip_pools: &[openros_sys::IpPoolRecord],
) -> Result<(String, Vec<String>), String> {
    let peer_rows = tables.get("ip/ipsec/peer").cloned().unwrap_or_default();
    let id_rows = tables.get("ip/ipsec/identity").cloned().unwrap_or_default();
    let pol_rows = tables.get("ip/ipsec/policy").cloned().unwrap_or_default();
    let prof_rows = tables.get("ip/ipsec/profile").cloned().unwrap_or_default();
    let prop_rows = tables.get("ip/ipsec/proposal").cloned().unwrap_or_default();
    let mc_rows = tables
        .get("ip/ipsec/mode-config")
        .cloned()
        .unwrap_or_default();

    let is_disabled = |row: &BTreeMap<String, String>| {
        matches!(
            row.get("disabled").map(String::as_str),
            Some("yes" | "true")
        )
    };

    // [F-02] Resolve ESP proposal from policy's named proposal (defaulting to "default"),
    // honoring enc-algorithms, auth-algorithms, and pfs-group.
    let resolve_esp_prop = |pol: &BTreeMap<String, String>| -> String {
        let pname = pol
            .get("proposal")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        prop_rows
            .iter()
            .find(|pr| pr.get("name").map(String::as_str) == Some(pname))
            .map(|pr| {
                let auth = pr
                    .get("auth-algorithms")
                    .and_then(|s| s.split(',').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "null")
                    .unwrap_or("sha256");
                let enc_raw = pr
                    .get("enc-algorithms")
                    .and_then(|s| s.split(',').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("aes-256-gcm");
                let enc_with_auth = match enc_raw {
                    "aes-256-gcm" => "aes256gcm16".to_string(),
                    "aes-192-gcm" => "aes192gcm16".to_string(),
                    "aes-128-gcm" => "aes128gcm16".to_string(),
                    "aes-256-cbc" | "aes-256" => format!("aes256-{auth}"),
                    "aes-192-cbc" | "aes-192" => format!("aes192-{auth}"),
                    "aes-128-cbc" | "aes-128" => format!("aes128-{auth}"),
                    "aes-256-ctr" => format!("aes256ctr-{auth}"),
                    "aes-128-ctr" => format!("aes128ctr-{auth}"),
                    "chacha20poly1305" => "chacha20poly1305".to_string(),
                    other => format!("{}-{auth}", other.replace('-', "")),
                };
                let pfs = pr
                    .get("pfs-group")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("modp2048");
                if pfs == "none" {
                    enc_with_auth
                } else {
                    format!("{enc_with_auth}-{pfs}")
                }
            })
            .unwrap_or_else(|| "aes256gcm16-modp2048".into())
    };

    let mut peers = Vec::new();
    let mut rendered_pools: Vec<(String, String)> = Vec::new();
    let mut inactive_peer_names = Vec::new();
    for r in &peer_rows {
        let name = r.get("name").cloned().unwrap_or_else(|| "peer1".into());
        let disabled = is_disabled(r);
        let raw_remote = r.get("address").cloned().unwrap_or_default();
        let remote = raw_remote
            .split('/')
            .next()
            .unwrap_or(&raw_remote)
            .trim()
            .to_string();
        if remote.is_empty() || remote.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        if disabled {
            inactive_peer_names.push(name);
            continue;
        }
        // [N-03] Require an active (non-disabled) identity for this peer (or explicit peer secret)
        let active_id = id_rows
            .iter()
            .find(|i| i.get("peer").map(String::as_str) == Some(name.as_str()) && !is_disabled(i));
        // [T-02] & [T-03] Reject unsupported auth-methods (e.g., pre-shared-key-xauth, digital-signature,
        // rsa-signature, eap) instead of silently downgrading to PSK-only or a public default PSK.
        if let Some(id_row) = active_id
            && let Some(am) = id_row
                .get("auth-method")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            && am != "pre-shared-key"
        {
            return Err(format!(
                "IPsec peer '{name}' uses unsupported auth-method '{am}' (only pre-shared-key is supported)"
            ));
        }
        let psk = active_id
            .and_then(|i| i.get("secret").cloned())
            .or_else(|| r.get("secret").cloned())
            .unwrap_or_default();
        if psk.is_empty() {
            // [N-03] & [N-04] Never fall back to a public default PSK; skip peers without an active identity/secret
            inactive_peer_names.push(name);
            continue;
        }
        if psk.len() < 12 {
            return Err(format!(
                "IPsec peer '{name}' pre-shared key must be at least 12 characters"
            ));
        }

        // [T-01] Resolve Mode Config virtual IP pool (if configured on the active identity)
        let mut peer_pools = Vec::new();
        if let Some(mc_name) = active_id
            .and_then(|i| i.get("mode-config"))
            .map(String::as_str)
            .filter(|s| !s.is_empty() && *s != "request-only")
        {
            let mc = mc_rows
                .iter()
                .find(|m| m.get("name").map(String::as_str) == Some(mc_name))
                .ok_or_else(|| {
                    format!("IPsec peer '{name}' references unknown mode-config '{mc_name}'")
                })?;
            let addrs = if let Some(pool_name) = mc
                .get("address-pool")
                .map(String::as_str)
                .filter(|s| !s.is_empty() && *s != "none")
            {
                ip_pools
                    .iter()
                    .find(|p| p.name == pool_name)
                    .map(|p| p.ranges.clone())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "IPsec mode-config '{mc_name}' references unknown or empty ip pool '{pool_name}'"
                        )
                    })?
            } else if let Some(addr) = mc
                .get("address")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            {
                addr.to_string()
            } else {
                return Err(format!(
                    "IPsec mode-config '{mc_name}' has neither address-pool nor address configured"
                ));
            };
            if !rendered_pools.iter().any(|(n, _)| n == mc_name) {
                rendered_pools.push((mc_name.to_string(), addrs));
            }
            peer_pools.push(mc_name.to_string());
        }
        let passive = matches!(r.get("passive").map(String::as_str), Some("yes" | "true"));

        // [N-03] & [N-05] Collect ALL active policies for this peer. Without an active policy no
        // traffic may be tunnelled: rendering a default 0.0.0.0/0 <-> 0.0.0.0/0 child would send
        // everything, management included, into the tunnel. Road-warrior peers (mode-config with
        // a virtual IP pool) keep the wide selector, which strongSwan narrows to the virtual IP.
        let all_peer_pols: Vec<&BTreeMap<String, String>> = pol_rows
            .iter()
            .filter(|p| p.get("peer").map(String::as_str) == Some(name.as_str()))
            .collect();
        let active_pols: Vec<&BTreeMap<String, String>> = all_peer_pols
            .iter()
            .copied()
            .filter(|p| !is_disabled(p))
            .collect();
        if active_pols.is_empty() && (!all_peer_pols.is_empty() || peer_pools.is_empty()) {
            inactive_peer_names.push(name);
            continue;
        }

        let local = r
            .get("local-address")
            .map(|s| s.split('/').next().unwrap_or(s).trim().to_string())
            .unwrap_or_default();
        let prof_name = r.get("profile").map(String::as_str).unwrap_or("default");
        let profile = prof_rows
            .iter()
            .find(|p| p.get("name").map(String::as_str) == Some(prof_name));
        // RouterOS default is 8s; `disable-dpd` (or 0) turns Dead Peer Detection off.
        let dpd_interval_secs = match profile
            .and_then(|p| p.get("dpd-interval"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            None => 8,
            Some("disable-dpd") => 0,
            // An unreadable value must not take every other peer down with it.
            Some(v) => openros_daemons::scheduler::parse_interval_secs(v).unwrap_or(8),
        };
        let ike_prop = profile
            .map(|p| {
                let enc = p
                    .get("enc-algorithm")
                    .and_then(|s| s.split(',').next())
                    .map(|s| s.trim().replace('-', ""))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "aes256".into());
                let hash = p
                    .get("hash-algorithm")
                    .map(String::as_str)
                    .unwrap_or("sha256");
                let dh = p
                    .get("dh-group")
                    .and_then(|s| s.split(',').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("modp2048");
                format!("{enc}-{hash}-{dh}")
            })
            .unwrap_or_else(|| "aes256gcm16-prfsha256-modp2048".into());

        // Older configurations can hold an unset selector as empty text.
        let selector = |pol: &BTreeMap<String, String>, key: &str| {
            pol.get(key)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| "0.0.0.0/0".into())
        };

        let children: Vec<openros_vpn::IpsecChild> = if active_pols.is_empty() {
            Vec::new()
        } else {
            active_pols
                .iter()
                .enumerate()
                .map(|(idx, pol)| openros_vpn::IpsecChild {
                    name: if idx == 0 {
                        name.clone()
                    } else {
                        format!("{name}-p{}", idx + 1)
                    },
                    local_ts: selector(pol, "src-address"),
                    remote_ts: selector(pol, "dst-address"),
                    esp_proposal: resolve_esp_prop(pol),
                })
                .collect()
        };
        let first_esp = children
            .first()
            .map(|c| c.esp_proposal.clone())
            .unwrap_or_else(|| "aes256gcm16-modp2048".into());
        let first_local = children
            .first()
            .map(|c| c.local_ts.clone())
            .unwrap_or_else(|| "0.0.0.0/0".into());
        let first_remote = children
            .first()
            .map(|c| c.remote_ts.clone())
            .unwrap_or_else(|| "0.0.0.0/0".into());

        peers.push(openros_vpn::IpsecPeer {
            name: name.clone(),
            remote_address: remote,
            local_address: local,
            ike_proposal: ike_prop,
            esp_proposal: first_esp,
            psk,
            local_ts: first_local,
            remote_ts: first_remote,
            children,
            pools: peer_pools,
            passive,
            dpd_interval_secs,
            disabled: false,
        });
    }

    let conf = openros_vpn::render_swanctl_config_with_pools(&peers, &rendered_pools)?;
    Ok((conf, inactive_peer_names))
}

pub fn apply_swanctl_from_tables_and_pools(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
    ip_pools: &[openros_sys::IpPoolRecord],
) -> Result<String, String> {
    let (usable, skipped) = renderable_ipsec_tables(tables, ip_pools);
    let (conf, mut inactive_peer_names) = render_swanctl_from_tables_and_pools(&usable, ip_pools)?;
    inactive_peer_names.extend(skipped.into_iter().map(|(name, _)| name));
    let _ = write_secret_file("/run/openros-swanctl.conf", &conf);
    let swan_dir = std::path::Path::new("/etc/swanctl/conf.d");
    if swan_dir.exists() {
        let _ = write_secret_file(swan_dir.join("openros.conf"), &conf);
        let vici_ready = std::path::Path::new("/var/run/charon.vici").exists()
            || std::path::Path::new("/run/charon.vici").exists();
        if let Ok(out) = std::process::Command::new("/usr/sbin/swanctl")
            .arg("--load-all")
            .stdin(std::process::Stdio::null())
            .output()
            && !out.status.success()
            && vici_ready
        {
            let msg = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return Err(format!("swanctl --load-all failed: {}", msg.trim()));
        }
        // [N-03] Terminate active SAs for peers whose peer/identity/policies were disabled
        for dead in &inactive_peer_names {
            let _ = std::process::Command::new("/usr/sbin/swanctl")
                .args(["--terminate", "--ike", dead])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
    Ok(conf)
}

pub const PPP_ACTIVE_STATE_PATH: &str = "/run/openros-ppp-active.json";
pub const SSTP_CONFIG_STATE_PATH: &str = "/run/openros-sstp-server.json";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PppActiveSession {
    pub id: String,
    pub name: String,
    pub service: String,
    #[serde(default)]
    pub caller_id: String,
    #[serde(default)]
    pub encoding: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub local_address: String,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub started_epoch: u64,
    #[serde(default)]
    pub session_id: u32,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub radius: bool,
    #[serde(default)]
    pub comment: String,
}

fn validate_ppp_service(service: &str) -> Result<(), String> {
    if matches!(
        service,
        "any" | "async" | "l2tp" | "ovpn" | "pppoe" | "pptp" | "sstp"
    ) {
        Ok(())
    } else {
        Err(format!("invalid PPP service '{service}'"))
    }
}

fn validate_ip_or_pool(
    val: &str,
    pools: &[openros_sys::IpPoolRecord],
    field: &str,
) -> Result<(), String> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(());
    }
    if trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if pools.iter().any(|p| p.name == trimmed) {
        return Ok(());
    }
    Err(format!(
        "invalid {field} '{trimmed}': expected IPv4 address or existing IP Pool name"
    ))
}

/// Resolve a PPP profile's `(local_ip, remote_ranges, remote_pool_name, dns_servers, use_encryption)`
/// from a `StateSnapshot`, expanding IP Pool names into concrete IPv4 ranges!
#[allow(clippy::type_complexity)]
pub fn resolve_ppp_profile_network(
    snap: &openros_sys::StateSnapshot,
    profile_name: &str,
) -> (
    std::net::Ipv4Addr,
    Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)>,
    Option<String>,
    Vec<std::net::Ipv4Addr>,
    String,
) {
    let profiles = snap
        .generic_tables
        .get("ppp/profile")
        .cloned()
        .unwrap_or_default();
    let prof = profiles
        .iter()
        .find(|p| p.get("name").map(String::as_str) == Some(profile_name))
        .or_else(|| {
            profiles
                .iter()
                .find(|p| p.get("name").map(String::as_str) == Some("default"))
        });

    let local_raw = prof
        .and_then(|p| p.get("local-address"))
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let local_ip = if let Ok(ip) = local_raw.parse::<std::net::Ipv4Addr>() {
        ip
    } else if !local_raw.is_empty() {
        openros_sys::expand_pool_ranges(&snap.pools, local_raw, true)
            .first()
            .map(|(_, s, _)| *s)
            .unwrap_or_else(|| default_router_local_ip(snap))
    } else {
        default_router_local_ip(snap)
    };

    let remote_raw = prof
        .and_then(|p| p.get("remote-address"))
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let (remote_ranges, remote_pool) = if let Ok(ip) = remote_raw.parse::<std::net::Ipv4Addr>() {
        (vec![(ip, ip)], None)
    } else if !remote_raw.is_empty() {
        let expanded: Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)> =
            openros_sys::expand_pool_ranges(&snap.pools, remote_raw, true)
                .into_iter()
                .map(|(_, s, e)| (s, e))
                .collect();
        if expanded.is_empty() {
            (Vec::new(), None)
        } else {
            (expanded, Some(remote_raw.to_string()))
        }
    } else {
        (Vec::new(), None)
    };

    let mut dns = Vec::new();
    if let Some(raw_dns) = prof.and_then(|p| p.get("dns-server")) {
        for part in raw_dns.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(ip) = part.parse::<std::net::Ipv4Addr>() {
                dns.push(ip);
            }
        }
    }
    if dns.is_empty() {
        for s in &snap.dns.servers {
            if let Ok(ip) = s.parse::<std::net::Ipv4Addr>() {
                dns.push(ip);
            }
        }
    }
    let use_enc = prof
        .and_then(|p| p.get("use-encryption"))
        .cloned()
        .unwrap_or_else(|| "default".into());

    (local_ip, remote_ranges, remote_pool, dns, use_enc)
}

fn default_router_local_ip(snap: &openros_sys::StateSnapshot) -> std::net::Ipv4Addr {
    for a in &snap.addresses {
        if !a.disabled
            && let Some((std::net::IpAddr::V4(ip), _)) =
                openros_model::Value::parse_cidr(&a.address)
            && !ip.is_loopback()
        {
            return ip;
        }
    }
    std::net::Ipv4Addr::new(10, 255, 255, 1)
}

/// Allocate `(local_ip, remote_ip, pool_name, dns_servers)` for a connecting PPP/VPN user,
/// honoring per-secret overrides, profile IP/Pool references, and `next-pool` chaining.
pub fn allocate_ppp_session_ips(
    snap: &openros_sys::StateSnapshot,
    username: &str,
    service: &str,
    default_profile: &str,
) -> Result<
    (
        std::net::Ipv4Addr,
        std::net::Ipv4Addr,
        Option<String>,
        Vec<std::net::Ipv4Addr>,
    ),
    String,
> {
    let secrets = snap
        .generic_tables
        .get("ppp/secret")
        .cloned()
        .unwrap_or_default();
    let secret = secrets.iter().find(|s| {
        s.get("disabled").map(String::as_str) != Some("yes")
            && s.get("name").map(String::as_str) == Some(username)
            && matches!(
                s.get("service").map(String::as_str).unwrap_or("any"),
                "any" | ""
            )
            || (s.get("disabled").map(String::as_str) != Some("yes")
                && s.get("name").map(String::as_str) == Some(username)
                && s.get("service").map(String::as_str) == Some(service))
    });
    let prof_name = secret
        .and_then(|s| s.get("profile"))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_profile);

    let (prof_local, _prof_ranges, prof_pool, dns, _enc) =
        resolve_ppp_profile_network(snap, prof_name);

    let local_ip = secret
        .and_then(|s| s.get("local-address"))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .and_then(|raw| raw.parse::<std::net::Ipv4Addr>().ok())
        .unwrap_or(prof_local);

    let owner = format!("{service}:{username}");
    let sec_remote = secret
        .and_then(|s| s.get("remote-address"))
        .map(String::as_str)
        .unwrap_or("")
        .trim();

    if let Ok(ip) = sec_remote.parse::<std::net::Ipv4Addr>() {
        return Ok((local_ip, ip, None, dns));
    }
    if !sec_remote.is_empty() {
        if let Some((pname, ip)) = openros_sys::allocate_from_pool(
            &snap.pools,
            &snap.dhcp_leases,
            sec_remote,
            &owner,
            username,
        ) {
            return Ok((local_ip, ip, Some(pname), dns));
        }
        return Err(format!("IP pool '{sec_remote}' exhausted or not found"));
    }
    if let Some(pool_name) = prof_pool {
        if let Some((pname, ip)) = openros_sys::allocate_from_pool(
            &snap.pools,
            &snap.dhcp_leases,
            &pool_name,
            &owner,
            username,
        ) {
            return Ok((local_ip, ip, Some(pname), dns));
        }
        return Err(format!("IP pool '{pool_name}' exhausted"));
    }
    // Check if profile had a static remote IP
    let profiles = snap
        .generic_tables
        .get("ppp/profile")
        .cloned()
        .unwrap_or_default();
    if let Some(prof) = profiles
        .iter()
        .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
        && let Some(raw) = prof.get("remote-address")
        && let Ok(ip) = raw.trim().parse::<std::net::Ipv4Addr>()
    {
        return Ok((local_ip, ip, None, dns));
    }
    Err(format!(
        "no remote-address or IP pool configured on profile '{prof_name}' or secret '{username}'"
    ))
}

fn spawn_reaped_daemon(bin: &std::path::Path, args: &[&str], pid_file: &str) {
    if let Ok(mut child) = std::process::Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        let _ = std::fs::write(pid_file, format!("{}\n", child.id()));
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

fn kill_pid_file(pid_file: &str) {
    if let Ok(old_pid) = std::fs::read_to_string(pid_file) {
        let p = old_pid.trim();
        if !p.is_empty() {
            let _ = std::process::Command::new("kill")
                .args(["-TERM", p])
                .status();
        }
        let _ = std::fs::remove_file(pid_file);
    }
}

fn format_pptpd_remote_ranges(ranges: &[(std::net::Ipv4Addr, std::net::Ipv4Addr)]) -> String {
    let mut parts = Vec::new();
    for &(s, e) in ranges {
        let so = s.octets();
        let eo = e.octets();
        if so[0] == eo[0] && so[1] == eo[1] && so[2] == eo[2] {
            parts.push(format!("{}.{}.{}.{}-{}", so[0], so[1], so[2], so[3], eo[3]));
        } else {
            parts.push(format!("{s}-{e}"));
        }
    }
    parts.join(",")
}

/// Apply `/queue simple`, `/queue tree`, and `/queue type` rules to live Linux interfaces via `tc`.
fn parse_qos_from_snapshot(
    snap: &openros_sys::StateSnapshot,
) -> (
    Vec<openros_qos::SimpleQueue>,
    Vec<openros_qos::TreeQueue>,
    Vec<openros_qos::QueueType>,
) {
    let tables = &snap.generic_tables;

    let types: Vec<openros_qos::QueueType> = tables
        .get("queue/type")
        .map(|rows| {
            rows.iter()
                .filter_map(|r| {
                    let name = r.get("name")?.clone();
                    let kind = r
                        .get("kind")
                        .and_then(|k| openros_qos::QueueKind::parse(k))
                        .unwrap_or(openros_qos::QueueKind::Pfifo);
                    Some(openros_qos::QueueType {
                        name,
                        kind,
                        cake_diffserv: r.get("cake-diffserv").cloned().unwrap_or_default(),
                        cake_flowmode: r.get("cake-flowmode").cloned().unwrap_or_default(),
                        cake_rtt: r.get("cake-rtt").cloned().unwrap_or_default(),
                        fq_codel_quantum: r
                            .get("fq-codel-quantum")
                            .and_then(|s| s.parse::<u32>().ok()),
                        pfifo_limit: r
                            .get("pfifo-limit")
                            .or_else(|| r.get("mq-pfifo-limit"))
                            .and_then(|s| s.parse::<u32>().ok()),
                        bfifo_limit: r.get("bfifo-limit").and_then(|s| s.parse::<u32>().ok()),
                        sfq_perturb: r.get("sfq-perturb").and_then(|s| s.parse::<u32>().ok()),
                        sfq_allot: r.get("sfq-allot").and_then(|s| s.parse::<u32>().ok()),
                        is_builtin: r.get("default").map(String::as_str) == Some("yes"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let mut simple: Vec<openros_qos::SimpleQueue> = tables
        .get("queue/simple")
        .map(|rows| {
            rows.iter()
                .map(|r| {
                    let prio = r
                        .get("priority")
                        .and_then(|p| p.split('/').next())
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(8)
                        .clamp(1, 8);
                    let prio_down = r
                        .get("priority")
                        .and_then(|p| p.split('/').nth(1))
                        .and_then(|s| s.parse::<u8>().ok())
                        .map(|v| v.clamp(1, 8))
                        .unwrap_or(0);
                    openros_qos::SimpleQueue {
                        name: r.get("name").cloned().unwrap_or_default(),
                        target: r.get("target").cloned().unwrap_or_default(),
                        dst: r.get("dst").cloned().unwrap_or_default(),
                        max_limit: r.get("max-limit").cloned().unwrap_or_else(|| "0/0".into()),
                        limit_at: r.get("limit-at").cloned().unwrap_or_default(),
                        burst_limit: r.get("burst-limit").cloned().unwrap_or_default(),
                        burst_threshold: r.get("burst-threshold").cloned().unwrap_or_default(),
                        burst_time: r.get("burst-time").cloned().unwrap_or_default(),
                        priority: prio,
                        priority_down: prio_down,
                        queue_type: r
                            .get("queue")
                            .cloned()
                            .unwrap_or_else(|| "default-small".into()),
                        disabled: r.get("disabled").map(String::as_str) == Some("yes"),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    // [F-22] Enforce Hotspot user-profile `rate-limit` on active Hotspot sessions via tc QoS
    if let Some(hs_active) = tables.get(hotspot::HS_ACTIVE) {
        let empty = Vec::new();
        let hs_users = tables.get(hotspot::HS_USERS).unwrap_or(&empty);
        let hs_profs = tables.get(hotspot::HS_USER_PROFILES).unwrap_or(&empty);
        for a in hs_active {
            let Some(ip) = a.get("address").filter(|s| !s.is_empty()) else {
                continue;
            };
            let uname = a.get("user").map(String::as_str).unwrap_or("");
            let prof_name = hs_users
                .iter()
                .find(|u| u.get("name").map(String::as_str) == Some(uname))
                .and_then(|u| u.get("profile"))
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            if let Some(rl) = hs_profs
                .iter()
                .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
                .and_then(|p| p.get("rate-limit"))
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "0/0")
            {
                let max_limit = if rl.contains('/') {
                    rl.to_string()
                } else {
                    format!("{rl}/{rl}")
                };
                simple.push(openros_qos::SimpleQueue {
                    name: format!("hs-{uname}-{ip}"),
                    target: format!("{ip}/32"),
                    dst: String::new(),
                    max_limit,
                    limit_at: String::new(),
                    burst_limit: String::new(),
                    burst_threshold: String::new(),
                    burst_time: String::new(),
                    priority: 8,
                    priority_down: 0,
                    queue_type: "default-small".into(),
                    disabled: false,
                });
            }
        }
    }

    let tree: Vec<openros_qos::TreeQueue> = tables
        .get("queue/tree")
        .map(|rows| {
            rows.iter()
                .map(|r| {
                    let prio = r
                        .get("priority")
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(8)
                        .clamp(1, 8);
                    openros_qos::TreeQueue {
                        name: r.get("name").cloned().unwrap_or_default(),
                        parent: r.get("parent").cloned().unwrap_or_else(|| "global".into()),
                        packet_mark: r
                            .get("packet-mark")
                            .or_else(|| r.get("packet-marks"))
                            .cloned()
                            .unwrap_or_default(),
                        max_limit: r.get("max-limit").cloned().unwrap_or_else(|| "0".into()),
                        limit_at: r.get("limit-at").cloned().unwrap_or_default(),
                        burst_limit: r.get("burst-limit").cloned().unwrap_or_default(),
                        burst_threshold: r.get("burst-threshold").cloned().unwrap_or_default(),
                        burst_time: r.get("burst-time").cloned().unwrap_or_default(),
                        priority: prio,
                        queue_type: r
                            .get("queue")
                            .cloned()
                            .unwrap_or_else(|| "default-small".into()),
                        disabled: r.get("disabled").map(String::as_str) == Some("yes"),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    (simple, tree, types)
}

/// OR-45: Validate all QoS queues and types in a snapshot without touching kernel `tc`.
pub fn validate_qos_from_snapshot(snap: &openros_sys::StateSnapshot) -> Result<(), String> {
    // Priority/kind are clamped or defaulted while parsing, so check the raw
    // values here: an out-of-range priority or unknown kind must be rejected
    // instead of silently shaping with a different value than configured.
    let tables = &snap.generic_tables;
    for (table, paired) in [("queue/simple", true), ("queue/tree", false)] {
        for row in tables.get(table).into_iter().flatten() {
            if let Some(priority) = row.get("priority") {
                let parts: Vec<&str> = priority.split('/').collect();
                let valid = (parts.len() == 1 || (paired && parts.len() == 2))
                    && parts.iter().all(|p| {
                        p.trim()
                            .parse::<u8>()
                            .map(|v| (1..=8).contains(&v))
                            .unwrap_or(false)
                    });
                if !valid {
                    return Err(format!("invalid queue priority '{priority}'"));
                }
            }
        }
    }
    for row in tables.get("queue/type").into_iter().flatten() {
        if let Some(kind) = row.get("kind")
            && openros_qos::QueueKind::parse(kind).is_none()
        {
            return Err(format!("invalid queue kind '{kind}'"));
        }
    }
    let (simple, tree, types) = parse_qos_from_snapshot(snap);
    openros_qos::validate_qos_config(&simple, &tree, &types)
}

pub fn apply_qos_from_snapshot(snap: &openros_sys::StateSnapshot) -> Result<(), String> {
    validate_qos_from_snapshot(snap)?;
    let ifaces: Vec<String> = snap
        .interfaces
        .iter()
        .filter(|i| !i.disabled && i.name != "lo")
        .map(|i| i.name.clone())
        .collect();
    if ifaces.is_empty() {
        return Ok(());
    }
    let (simple, tree, types) = parse_qos_from_snapshot(snap);
    openros_qos::apply_tc_qos(&ifaces, &simple, &tree, &types)
}

/// Apply all PPP & VPN server/client configurations from the current router snapshot:
/// - Shared `/etc/ppp/chap-secrets` & `/etc/ppp/pap-secrets`
/// - PPTP Server (`pptpd`, TCP 1723) with IP Pool ranges
/// - L2TP Server (`xl2tpd`, UDP 1701 + optional strongSwan IPsec PSK) with IP Pool ranges
/// - PPPoE Server (`pppoe-server`) & PPPoE Client (`pppd`) with IP Pool ranges
/// - OpenVPN Servers (`openvpn`, TCP/UDP 1194+) with IP Pool ranges & secret auth
/// - SSTP Server config (`/run/openros-sstp-server.json`, served by native Rust `openros-daemons::sstp`)
fn pid_file_alive(path: &str) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<u32>() else {
        return false;
    };
    pid > 1 && std::path::Path::new(&format!("/proc/{pid}")).exists()
}

// pppd splits its option and secrets files into words and accepts privileged options from
// them, so every configured value must stay exactly one word.

/// Quote a value for a pppd option or secrets file.
fn ppp_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Whether pppd reads `value` as one literal word without quoting.
fn is_ppp_word(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('#')
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\'))
}

/// A numeric pppd option (an `s` suffix is allowed); anything else gives `default`.
fn ppp_number(row: &BTreeMap<String, String>, key: &str, default: u32) -> u32 {
    row.get(key)
        .and_then(|v| v.trim().trim_end_matches('s').parse().ok())
        .unwrap_or(default)
}

/// Add a login to the OpenVPN user list. An account without a password would accept an
/// empty one.
fn push_ovpn_user(out: &mut String, name: &str, password: &str) {
    match accel_ppp::account_problem(name, password) {
        None => out.push_str(&format!("{name}:{password}\n")),
        Some(why) => eprintln!(
            "warning: PPP account '{}' not enabled: {why}",
            name.escape_debug()
        ),
    }
}

fn ppp_secret_line(client: &str, server: &str, secret: &str, address: &str) -> String {
    format!(
        "{} {server} {} {address}\n",
        ppp_quote(client),
        ppp_quote(secret)
    )
}

/// Add an account to `chap-secrets`, unless pppd would not ask for its password.
fn push_ppp_account(out: &mut String, client: &str, server: &str, secret: &str, address: &str) {
    match accel_ppp::account_problem(client, secret) {
        None => out.push_str(&ppp_secret_line(client, server, secret, address)),
        Some(why) => eprintln!(
            "warning: PPP account '{}' not enabled: {why}",
            client.escape_debug()
        ),
    }
}

/// Whether a PPPoE client's name and interface can be written to its peer file.
fn pppoe_client_is_writable(client: &BTreeMap<String, String>) -> bool {
    let name = client
        .get("name")
        .map(String::as_str)
        .unwrap_or("pppoe-out1");
    is_ppp_word(name)
        && is_plain_name(name)
        && is_ppp_word(
            client
                .get("interface")
                .map(String::as_str)
                .unwrap_or("ether1"),
        )
}

/// Whether a PPPoE server's settings can be handed to rp-pppoe, which builds a shell command
/// from them: the interface unquoted and the service name between single quotes.
fn pppoe_server_is_writable(server: &BTreeMap<String, String>) -> bool {
    let interface = server
        .get("interface")
        .map(String::as_str)
        .unwrap_or("ether1");
    let service = server
        .get("service-name")
        .map(String::as_str)
        .unwrap_or("service1");
    validate_safe_object_name("interface", interface).is_ok()
        && !service.chars().any(|c| c == '\'' || c.is_control())
}

/// The part of a PPPoE client's peer file that carries configured values.
fn pppoe_peer_header(client: &BTreeMap<String, String>) -> String {
    let get = |key: &str, default: &'static str| {
        client
            .get(key)
            .map(String::as_str)
            .unwrap_or(default)
            .to_string()
    };
    // [F-37] Set explicit kernel `ifname {name}` so firewall/NAT/route rules targeting
    // the configured PPPoE client name (e.g. `pppoe-out1`) match the interface directly.
    let mut out = format!(
        "plugin rp-pppoe.so {}\nifname {}\nuser {}\nnoauth\npersist\nmaxfail 0\nmtu 1492\nmru 1492\n",
        get("interface", "ether1"),
        get("name", "pppoe-out1"),
        ppp_quote(&get("user", "")),
    );
    // [F-39] Forward configured PPPoE service-name into rp-pppoe PADI tag
    let service_name = get("service-name", "");
    if !service_name.is_empty() {
        out.push_str(&format!("rp_pppoe_service {}\n", ppp_quote(&service_name)));
    }
    out
}

pub fn apply_vpn_and_ppp_from_snapshot(snap: &openros_sys::StateSnapshot) -> Result<(), String> {
    let tables = &snap.generic_tables;
    let mut clients = tables
        .get("interface/pppoe-client")
        .cloned()
        .unwrap_or_default();
    // A client left out here is treated like a removed one below.
    clients.retain(|c| {
        let writable = pppoe_client_is_writable(c);
        if !writable {
            eprintln!(
                "warning: pppoe-client '{}' skipped: name or interface is not a single word",
                c.get("name")
                    .map(String::as_str)
                    .unwrap_or("")
                    .escape_debug()
            );
        }
        writable
    });
    let secrets = tables.get("ppp/secret").cloned().unwrap_or_default();

    let _ = std::fs::create_dir_all("/etc/ppp/peers");
    let _ = std::fs::create_dir_all("/etc/xl2tpd");
    let _ = std::fs::create_dir_all("/var/run/xl2tpd");

    // 1. Write shared chap-secrets & pap-secrets for pppd (PPTP/L2TP/PPPoE/SSTP)
    let mut chap = String::from("# Generated by OpenROS-Rust\n");
    let mut pppoe_changed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for c in &clients {
        let name = c.get("name").map(String::as_str).unwrap_or("pppoe-out1");
        let user = c.get("user").map(String::as_str).unwrap_or("");
        let pass = c.get("password").map(String::as_str).unwrap_or("");
        let def_rt = c.get("add-default-route").map(String::as_str) != Some("no");
        let peer_dns = c.get("use-peer-dns").map(String::as_str) != Some("no");
        if !user.is_empty() {
            push_ppp_account(&mut chap, user, "*", pass, "*");
        }
        let mut peer_cfg = pppoe_peer_header(c);
        if def_rt {
            peer_cfg.push_str("defaultroute\n");
        }
        if peer_dns {
            peer_cfg.push_str("usepeerdns\n");
        }
        // [F-38] Signal /etc/ppp/ip-up to sync /etc/ppp/resolv.conf into /etc/resolv.conf
        let peerdns_marker = format!("/run/openros-ppp-peerdns/{name}");
        if peer_dns {
            let _ = std::fs::create_dir_all("/run/openros-ppp-peerdns");
            let _ = std::fs::write(&peerdns_marker, "1\n");
        } else {
            let _ = std::fs::remove_file(&peerdns_marker);
        }
        let run_peer_path = format!("/run/openros-pppoe-{name}.peer");
        let prev_peer = std::fs::read_to_string(&run_peer_path).unwrap_or_default();
        if prev_peer != peer_cfg {
            pppoe_changed.insert(name.to_string());
        }
        let _ = std::fs::write(&run_peer_path, &peer_cfg);
        if std::path::Path::new("/etc/ppp/peers").exists() {
            let _ = std::fs::write(format!("/etc/ppp/peers/openros-{name}"), &peer_cfg);
        }
    }
    // [F-14] Scope chap-secrets/pap-secrets server column by `/ppp/secret` `service=`
    // so `service=ovpn`/`sstp` secrets cannot authenticate to PPTP/L2TP, and `pptp`/`l2tp`/`pppoe`
    // are restricted to their respective pppd `name`.
    for s in &secrets {
        if s.get("disabled").map(String::as_str) == Some("yes") {
            continue;
        }
        if let Some(u) = s.get("name")
            && !u.is_empty()
        {
            let svc = s.get("service").map(String::as_str).unwrap_or("any").trim();
            let server_col = match svc {
                "" | "any" => "*",
                "pptp" => "openros-pptp",
                "l2tp" => "openros-l2tp",
                "pppoe" => "openros-pppoe",
                "ovpn" | "sstp" => continue,
                _ => continue,
            };
            let p = s.get("password").map(String::as_str).unwrap_or("");
            let remote_raw = s
                .get("remote-address")
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            // Only write concrete IPv4 into chap-secrets; pool names use '*' so concentrator/hook assigns from pool!
            let ip_col = if remote_raw.parse::<std::net::Ipv4Addr>().is_ok() {
                remote_raw
            } else {
                "*"
            };
            push_ppp_account(&mut chap, u, server_col, p, ip_col);
        }
    }
    let _ = write_secret_file("/run/openros-chap-secrets", &chap);
    if std::path::Path::new("/etc/ppp").exists() {
        let _ = write_secret_file("/etc/ppp/chap-secrets", &chap);
        let _ = write_secret_file("/etc/ppp/pap-secrets", &chap);
    }

    // 2. PPPoE Clients (pppd)
    // [F-08] Kill any stale pppd processes for removed/disabled PPPoE clients.
    // [F-09] Only restart pppd for a client if its peer config changed or process is not running.
    let active_pppoe_names: std::collections::BTreeSet<String> = clients
        .iter()
        .filter(|c| c.get("disabled").map(String::as_str) != Some("yes"))
        .map(|c| {
            c.get("name")
                .cloned()
                .unwrap_or_else(|| "pppoe-out1".into())
        })
        .collect();
    if let Ok(rd) = std::fs::read_dir("/run") {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if let Some(rest) = fname.strip_prefix("openros-pppoe-")
                && let Some(cname) = rest.strip_suffix(".pid")
                && !active_pppoe_names.contains(cname)
            {
                kill_pid_file(&format!("/run/{fname}"));
                let _ = std::fs::remove_file(format!("/run/openros-pppoe-{cname}.peer"));
                let _ = std::fs::remove_file(format!("/etc/ppp/peers/openros-{cname}"));
            }
        }
    }
    let pppd_bin = std::path::Path::new("/usr/sbin/pppd");
    if pppd_bin.exists() {
        for c in &clients {
            let name = c.get("name").map(String::as_str).unwrap_or("pppoe-out1");
            let disabled = c.get("disabled").map(String::as_str) == Some("yes");
            let pid_file = format!("/run/openros-pppoe-{name}.pid");
            if disabled {
                kill_pid_file(&pid_file);
            } else if pppoe_changed.contains(name) || !pid_file_alive(&pid_file) {
                kill_pid_file(&pid_file);
                let peer = format!("openros-{name}");
                spawn_reaped_daemon(pppd_bin, &["call", &peer, "nodetach"], &pid_file);
            }
        }
    }

    // 3. PPTP Server (pptpd, TCP 1723 + GRE)
    let pptp_pid = "/run/openros-pptpd.pid";
    if let Some(pptp) = tables
        .get("interface/pptp-server/server")
        .and_then(|v| v.first())
    {
        let enabled = pptp.get("enabled").map(String::as_str) == Some("yes");
        let def_prof = pptp
            .get("default-profile")
            .map(String::as_str)
            .unwrap_or("default-encryption");
        let (mut local_ip, remote_ranges, _pool, dns, use_enc) =
            resolve_ppp_profile_network(snap, def_prof);
        let prof_has_local = tables
            .get("ppp/profile")
            .and_then(|v| {
                v.iter()
                    .find(|p| p.get("name").map(String::as_str) == Some(def_prof))
            })
            .and_then(|p| p.get("local-address"))
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !prof_has_local {
            for s in &secrets {
                if s.get("disabled").map(String::as_str) != Some("yes")
                    && let Some(la) = s.get("local-address")
                    && let Ok(ip) = la.trim().parse::<std::net::Ipv4Addr>()
                {
                    local_ip = ip;
                    break;
                }
            }
        }
        let mtu = ppp_number(pptp, "max-mtu", 1450);
        let mru = ppp_number(pptp, "max-mru", 1450);
        let auth_methods = pptp
            .get("authentication")
            .map(String::as_str)
            .unwrap_or("mschap1,mschap2");
        let pptpd_conf = if remote_ranges.is_empty() {
            // No pool on default-profile: delegate IP assignment to pppd (uses /ppp/secret static IP)
            "# Generated by OpenROS-Rust\noption /etc/ppp/options.pptpd\ndelegate\n".to_string()
        } else {
            let clamped: Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)> = remote_ranges
                .iter()
                .map(|&(s, e)| {
                    let mut su = u32::from(s);
                    let mut eu = u32::from(e);
                    if (su & 0xFF) == 0 && su < eu {
                        su += 1;
                    }
                    if su == u32::from(local_ip) && su < eu {
                        su += 1;
                    }
                    if (eu & 0xFF) == 255 && eu > su {
                        eu -= 1;
                    }
                    (std::net::Ipv4Addr::from(su), std::net::Ipv4Addr::from(eu))
                })
                .collect();
            let remote_spec = format_pptpd_remote_ranges(&clamped);
            format!(
                "# Generated by OpenROS-Rust\noption /etc/ppp/options.pptpd\nlocalip {local_ip}\nremoteip {remote_spec}\n"
            )
        };
        let _ = std::fs::write("/etc/pptpd.conf", &pptpd_conf);
        let allow_pap = auth_methods.split(',').any(|m| m.trim() == "pap");
        let allow_chap = auth_methods.split(',').any(|m| m.trim() == "chap");
        let allow_mschap1 = auth_methods.split(',').any(|m| m.trim() == "mschap1");
        let allow_mschap2 = auth_methods.split(',').any(|m| m.trim() == "mschap2");
        let mut opts = format!(
            "# Generated by OpenROS-Rust\nname openros-pptp\nmtu {mtu}\nmru {mru}\nauth\nrefuse-eap\nhide-password\nnoipdefault\nnodefaultroute\nproxyarp\nlock\nnobsdcomp\nnovj\nnovjccomp\nnologfd\nipparam pptp\n"
        );
        if remote_ranges.is_empty() {
            opts.push_str(&format!("{local_ip}:\n"));
        }
        if !allow_pap {
            opts.push_str("refuse-pap\n");
        }
        if !allow_chap {
            opts.push_str("refuse-chap\n");
        }
        if !allow_mschap1 {
            opts.push_str("refuse-mschap\n");
        }
        if !allow_mschap2 {
            opts.push_str("refuse-mschap-v2\n");
        }
        if use_enc == "required" || use_enc == "yes" {
            opts.push_str("require-mppe-128\n");
        }
        for d in dns.iter().take(2) {
            opts.push_str(&format!("ms-dns {d}\n"));
        }
        let prev_pptpd = std::fs::read_to_string("/etc/pptpd.conf").unwrap_or_default();
        let prev_opts = std::fs::read_to_string("/etc/ppp/options.pptpd").unwrap_or_default();
        let _ = std::fs::write("/etc/pptpd.conf", &pptpd_conf);
        let _ = std::fs::write("/etc/ppp/options.pptpd", &opts);
        let pptp_changed = prev_pptpd != pptpd_conf || prev_opts != opts;
        if !enabled {
            kill_pid_file(pptp_pid);
        } else if pptp_changed || !pid_file_alive(pptp_pid) {
            kill_pid_file(pptp_pid);
            let pptpd_bin = std::path::Path::new("/usr/sbin/pptpd");
            if pptpd_bin.exists() {
                spawn_reaped_daemon(
                    pptpd_bin,
                    &["-f", "-c", "/etc/pptpd.conf", "-p", pptp_pid],
                    pptp_pid,
                );
            }
        }
    } else {
        kill_pid_file(pptp_pid);
    }

    // 4. L2TP Server (xl2tpd, UDP 1701 + optional strongSwan IPsec PSK)
    let l2tp_pid = "/run/openros-xl2tpd.pid";
    if let Some(l2tp) = tables
        .get("interface/l2tp-server/server")
        .and_then(|v| v.first())
    {
        let enabled = l2tp.get("enabled").map(String::as_str) == Some("yes");
        let def_prof = l2tp
            .get("default-profile")
            .map(String::as_str)
            .unwrap_or("default-encryption");
        let (mut local_ip, remote_ranges, _pool, dns, _use_enc) =
            resolve_ppp_profile_network(snap, def_prof);
        // If default-profile has no explicit local-address, fall back to a secret's local-address if set
        let prof_has_local = tables
            .get("ppp/profile")
            .and_then(|v| {
                v.iter()
                    .find(|p| p.get("name").map(String::as_str) == Some(def_prof))
            })
            .and_then(|p| p.get("local-address"))
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !prof_has_local {
            for s in &secrets {
                if s.get("disabled").map(String::as_str) != Some("yes")
                    && let Some(la) = s.get("local-address")
                    && let Ok(ip) = la.trim().parse::<std::net::Ipv4Addr>()
                {
                    local_ip = ip;
                    break;
                }
            }
        }
        let mtu = ppp_number(l2tp, "max-mtu", 1450);
        let mru = ppp_number(l2tp, "max-mru", 1450);
        let keepalive = ppp_number(l2tp, "keepalive-timeout", 30);
        let auth_methods = l2tp
            .get("authentication")
            .map(String::as_str)
            .unwrap_or("pap,chap,mschap1,mschap2");
        let one_per_host = l2tp.get("one-session-per-host").map(String::as_str) == Some("yes");

        let mut xl2tpd_conf =
            String::from("[global]\nport = 1701\naccess control = no\n\n[lns default]\n");
        if let Some(&(s, e)) = remote_ranges.first() {
            // Clamp host range to avoid .0 network, .255 broadcast, and local_ip collision
            let mut su = u32::from(s);
            let mut eu = u32::from(e);
            if (su & 0xFF) == 0 && su < eu {
                su += 1;
            }
            if su == u32::from(local_ip) && su < eu {
                su += 1;
            }
            if (eu & 0xFF) == 255 && eu > su {
                eu -= 1;
            }
            let cs = std::net::Ipv4Addr::from(su);
            let ce = std::net::Ipv4Addr::from(eu);
            xl2tpd_conf.push_str(&format!(
                "assign ip = yes\nip range = {cs}-{ce}\nlocal ip = {local_ip}\n"
            ));
        } else {
            // No pool on default-profile: let pppd assign per-secret static remote-address from chap-secrets
            xl2tpd_conf.push_str(&format!("assign ip = no\nlocal ip = {local_ip}\n"));
        }
        if one_per_host {
            xl2tpd_conf.push_str("exclusive = yes\n");
        }
        xl2tpd_conf.push_str(
            "require authentication = yes\nname = openros-l2tp\npppoptfile = /etc/ppp/options.xl2tpd\nlength bit = yes\n",
        );
        let _ = std::fs::write("/etc/xl2tpd/xl2tpd.conf", &xl2tpd_conf);

        let allow_pap = auth_methods.split(',').any(|m| m.trim() == "pap");
        let allow_chap = auth_methods.split(',').any(|m| m.trim() == "chap");
        let allow_mschap1 = auth_methods.split(',').any(|m| m.trim() == "mschap1");
        let allow_mschap2 = auth_methods.split(',').any(|m| m.trim() == "mschap2");
        let mut opts = format!(
            "# Generated by OpenROS-Rust\nname openros-l2tp\nmtu {mtu}\nmru {mru}\nauth\nrefuse-eap\nhide-password\nnoipdefault\nnodefaultroute\nproxyarp\nlock\nlcp-echo-interval {keepalive}\nlcp-echo-failure 3\nconnect-delay 5000\nipparam l2tp\n"
        );
        if remote_ranges.is_empty() {
            opts.push_str(&format!("{local_ip}:\n"));
        }
        if !allow_pap {
            opts.push_str("refuse-pap\n");
        }
        if !allow_chap {
            opts.push_str("refuse-chap\n");
        }
        if !allow_mschap1 {
            opts.push_str("refuse-mschap\n");
        }
        if !allow_mschap2 {
            opts.push_str("refuse-mschap-v2\n");
        }
        for d in dns.iter().take(2) {
            opts.push_str(&format!("ms-dns {d}\n"));
        }
        let prev_xl2tpd = std::fs::read_to_string("/etc/xl2tpd/xl2tpd.conf").unwrap_or_default();
        let prev_l2tp_opts = std::fs::read_to_string("/etc/ppp/options.xl2tpd").unwrap_or_default();
        let _ = std::fs::write("/etc/xl2tpd/xl2tpd.conf", &xl2tpd_conf);
        let _ = std::fs::write("/etc/ppp/options.xl2tpd", &opts);
        let l2tp_changed = prev_xl2tpd != xl2tpd_conf || prev_l2tp_opts != opts;

        // Optional strongSwan L2TP/IPsec PSK transport profile (numeric proto 17 = UDP)
        let use_ipsec = l2tp.get("use-ipsec").map(String::as_str).unwrap_or("no");
        let psk = l2tp.get("ipsec-secret").map(String::as_str).unwrap_or("");
        let l2tp_swan = std::path::Path::new("/etc/swanctl/conf.d/openros-l2tp.conf");
        if enabled && use_ipsec != "no" && !psk.is_empty() && !has_control(psk) {
            let swan_cfg = format!(
                "connections {{\n  openros-l2tp {{\n    version = 1\n    encap = yes\n    unique = never\n    dpd_delay = 30s\n    rekey_time = 0s\n    proposals = aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha256-modp2048,aes128-sha1-modp2048,aes256-sha256-modp1024,aes256-sha1-modp1024,aes128-sha1-modp1024,aes256-sha256-ecp256,aes256-sha1-ecp256,aes128-sha1-ecp256,aes256-sha256-modp1536,aes256-sha1-modp1536,default\n    local {{ auth = psk }}\n    remote {{ auth = psk }}\n    children {{\n      l2tp {{\n        mode = transport\n        local_ts = dynamic[17/1701]\n        remote_ts = dynamic[17/any]\n        esp_proposals = aes256-sha256,aes256-sha1,aes128-sha256,aes128-sha1\n        start_action = none\n        dpd_action = clear\n      }}\n    }}\n  }}\n}}\nsecrets {{\n  ike-l2tp {{\n    secret = \"{}\"\n  }}\n}}\n",
                psk.replace('\\', "\\\\").replace('"', "\\\"")
            );
            let _ = write_secret_file(l2tp_swan, &swan_cfg);
            if std::path::Path::new("/usr/sbin/swanctl").exists() {
                let _ = std::process::Command::new("/usr/sbin/swanctl")
                    .args(["--load-all"])
                    .status();
            }
        } else if l2tp_swan.exists() {
            let _ = std::fs::remove_file(l2tp_swan);
            if std::path::Path::new("/usr/sbin/swanctl").exists() {
                let _ = std::process::Command::new("/usr/sbin/swanctl")
                    .args(["--load-all"])
                    .status();
            }
        }

        if !enabled {
            kill_pid_file(l2tp_pid);
        } else if l2tp_changed || !pid_file_alive(l2tp_pid) {
            kill_pid_file(l2tp_pid);
            let xl2tpd_bin = std::path::Path::new("/usr/sbin/xl2tpd");
            if xl2tpd_bin.exists() {
                spawn_reaped_daemon(
                    xl2tpd_bin,
                    &["-D", "-c", "/etc/xl2tpd/xl2tpd.conf", "-p", l2tp_pid],
                    l2tp_pid,
                );
            }
        }
    } else {
        kill_pid_file(l2tp_pid);
    }

    // 5. PPPoE Servers: prefer carrier-grade Accel-PPP (accel-pppd), fallback to rp-pppoe
    let accel_handled = accel_ppp::apply_accel_ppp(snap).unwrap_or(false);
    if let Ok(rd) = std::fs::read_dir("/run") {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if fname.starts_with("openros-pppoesrv-") && fname.ends_with(".pid") {
                kill_pid_file(&format!("/run/{fname}"));
            }
        }
    }
    let pppoe_srv_bin = std::path::Path::new("/usr/sbin/pppoe-server");
    if !accel_handled {
        for (idx, srv) in tables
            .get("interface/pppoe-server/server")
            .cloned()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            if srv.get("disabled").map(String::as_str) == Some("yes") {
                continue;
            }
            if !pppoe_server_is_writable(srv) {
                eprintln!(
                    "warning: pppoe-server {idx} skipped: interface or service-name cannot be passed on safely"
                );
                continue;
            }
            let iface = srv.get("interface").map(String::as_str).unwrap_or("ether1");
            let svc = srv
                .get("service-name")
                .map(String::as_str)
                .unwrap_or("service1");
            let def_prof = srv
                .get("default-profile")
                .map(String::as_str)
                .unwrap_or("default");
            let (local_ip, remote_ranges, _pool, dns, _enc) =
                resolve_ppp_profile_network(snap, def_prof);
            let mtu = ppp_number(srv, "max-mtu", 1480);
            let mru = ppp_number(srv, "max-mru", 1480);
            let opt_path = format!("/run/openros-pppoesrv-{idx}.options");
            let mut opts = format!(
                "name openros-pppoe\nrequire-chap\nrequire-mschap-v2\nmtu {mtu}\nmru {mru}\nlcp-echo-interval 10\nlcp-echo-failure 3\nipparam pppoe\n"
            );
            for d in dns.iter().take(2) {
                opts.push_str(&format!("ms-dns {d}\n"));
            }
            let _ = std::fs::write(&opt_path, &opts);
            let (start_ip, count) = if let Some(&(s, e)) = remote_ranges.first() {
                let cnt = (u32::from(e).saturating_sub(u32::from(s)) + 1).min(254);
                (s.to_string(), cnt.to_string())
            } else {
                ("10.255.252.10".to_string(), "64".to_string())
            };
            if pppoe_srv_bin.exists() {
                let lip = local_ip.to_string();
                let pid_path = format!("/run/openros-pppoesrv-{idx}.pid");
                spawn_reaped_daemon(
                    pppoe_srv_bin,
                    &[
                        "-F", "-I", iface, "-S", svc, "-L", &lip, "-R", &start_ip, "-N", &count,
                        "-O", &opt_path,
                    ],
                    &pid_path,
                );
            }
        }
    }

    // 6. OpenVPN Servers (openvpn)
    // [F-09] Diff-based reload: only restart an OpenVPN instance when its own config changes,
    // and kill stale instances that were removed or disabled. Auth file updates live without restart!
    let ovpn_bin = std::path::Path::new("/usr/sbin/openvpn");
    // Auth helper script for OpenVPN username/password verification against /ppp/secret
    let mut ovpn_users = String::new();
    for s in &secrets {
        if s.get("disabled").map(String::as_str) == Some("yes") {
            continue;
        }
        let svc = s.get("service").map(String::as_str).unwrap_or("any");
        // One user per line: a line break in a value would add another accepted login.
        if ["name", "password"]
            .iter()
            .any(|k| s.get(*k).is_some_and(|v| has_control(v)))
        {
            continue;
        }
        if svc == "any" || svc == "ovpn" {
            let u = s.get("name").map(String::as_str).unwrap_or("");
            let p = s.get("password").map(String::as_str).unwrap_or("");
            if !u.is_empty() {
                push_ovpn_user(&mut ovpn_users, u, p);
            }
        }
    }
    let _ = write_secret_file("/run/openros-ovpn-users.txt", &ovpn_users);
    let auth_script = "/run/openros-ovpn-auth.sh";
    let _ = std::fs::write(
        auth_script,
        "#!/bin/sh\nU=$(sed -n '1p' \"$1\")\nP=$(sed -n '2p' \"$1\")\ngrep -Fxq \"$U:$P\" /run/openros-ovpn-users.txt\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(auth_script, std::fs::Permissions::from_mode(0o755));
    }

    let mut active_ovpn_indices: std::collections::BTreeSet<usize> =
        std::collections::BTreeSet::new();
    for (idx, srv) in tables
        .get("interface/ovpn-server/server")
        .cloned()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        if srv.get("disabled").map(String::as_str) == Some("yes") {
            continue;
        }
        let certificate = srv.get("certificate").map(String::as_str).unwrap_or("none");
        // A server left out here is stopped below, like a removed one.
        let Some(port) = ovpn_server_port(srv).filter(|_| {
            is_ovpn_certificate_name(certificate)
                && resolve_vpn_cert_paths_checked(certificate).is_ok()
        }) else {
            let _ = std::fs::remove_file(format!("/run/openros-ovpnsrv-{idx}.conf"));
            continue;
        };
        active_ovpn_indices.insert(idx);
        let proto = match srv.get("protocol").map(String::as_str).unwrap_or("tcp") {
            "udp" => "udp",
            _ => "tcp-server",
        };
        let dev_type = if srv.get("mode").map(String::as_str) == Some("ethernet") {
            "tap"
        } else {
            "tun"
        };
        let srv_name = srv
            .get("name")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("server");
        let safe_ovpn: String = srv_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .collect();
        let dev_name: String = if safe_ovpn.starts_with("ovpn-") {
            safe_ovpn.chars().take(15).collect()
        } else if let Some(rest) = safe_ovpn.strip_prefix("ovpn") {
            format!("ovpn-{}", if rest.is_empty() { "srv" } else { rest })
                .chars()
                .take(15)
                .collect()
        } else {
            format!("ovpn-{safe_ovpn}").chars().take(15).collect()
        };
        let def_prof = srv
            .get("default-profile")
            .map(String::as_str)
            .unwrap_or("default");
        let (local_ip, remote_ranges, _pool, dns, _enc) =
            resolve_ppp_profile_network(snap, def_prof);
        let cert_name = srv.get("certificate").map(String::as_str).unwrap_or("none");
        let (cert_path, key_path) = resolve_vpn_cert_paths_checked(cert_name)?;
        let netmask_bits: u32 = srv
            .get("netmask")
            .and_then(|s| s.parse().ok())
            .unwrap_or(24)
            .min(30);
        let mask_u32 = if netmask_bits == 0 {
            0u32
        } else {
            !0u32 << (32 - netmask_bits)
        };
        let mask_ip = std::net::Ipv4Addr::from(mask_u32);
        let mut cfg = format!(
            "# Generated by OpenROS-Rust\nport {port}\nproto {proto}\ndev {dev_name}\ndev-type {dev_type}\ntopology subnet\nca {cert_path}\ncert {cert_path}\nkey {key_path}\ndh none\nkeepalive 10 60\nscript-security 3\nauth-user-pass-verify {auth_script} via-file\nusername-as-common-name\nverify-client-cert none\nstatus /run/openros-ovpnsrv-{idx}.status 5\n"
        );
        if let Some(&(s, e)) = remote_ranges.first() {
            let server_ip = if (u32::from(local_ip) & mask_u32) == (u32::from(s) & mask_u32) {
                local_ip
            } else {
                std::net::Ipv4Addr::from((u32::from(s) & mask_u32) + 1)
            };
            // [F-10] Explicitly push `topology subnet` and `route-gateway` so standard OpenVPN
            // clients connect and route properly without manually passing `--topology subnet`.
            cfg.push_str(&format!(
                "mode server\ntls-server\nifconfig {server_ip} {mask_ip}\nifconfig-pool {s} {e} {mask_ip}\npush \"topology subnet\"\npush \"route-gateway {server_ip}\"\n"
            ));
        } else {
            cfg.push_str(&format!("server 10.255.251.0 {mask_ip}\n"));
        }
        for d in dns.iter().take(2) {
            cfg.push_str(&format!("push \"dhcp-option DNS {d}\"\n"));
        }
        let cfg_path = format!("/run/openros-ovpnsrv-{idx}.conf");
        let prev_cfg = std::fs::read_to_string(&cfg_path).unwrap_or_default();
        let _ = std::fs::write(&cfg_path, &cfg);
        let pid_path = format!("/run/openros-ovpnsrv-{idx}.pid");
        if ovpn_bin.exists()
            && std::path::Path::new(&cert_path).exists()
            && (prev_cfg != cfg || !pid_file_alive(&pid_path))
        {
            kill_pid_file(&pid_path);
            spawn_reaped_daemon(ovpn_bin, &["--config", &cfg_path], &pid_path);
        }
    }
    if let Ok(rd) = std::fs::read_dir("/run") {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if let Some(rest) = fname.strip_prefix("openros-ovpnsrv-")
                && let Some(idx_s) = rest.strip_suffix(".pid")
                && let Ok(idx) = idx_s.parse::<usize>()
                && !active_ovpn_indices.contains(&idx)
            {
                kill_pid_file(&format!("/run/{fname}"));
            }
        }
    }

    // 7. SSTP Server state snapshot (read live by native Rust `openros-daemons::sstp`)
    if let Some(sstp) = tables
        .get("interface/sstp-server/server")
        .and_then(|v| v.first())
        && let Ok(json) = serde_json::to_string_pretty(sstp)
    {
        let _ = std::fs::write(SSTP_CONFIG_STATE_PATH, json);
    }

    Ok(())
}

/// [J-01] Resolve certificate/key paths, checking `/rw/files/certs` (where `/certificate sign`
/// writes) first, and returning an error if an explicitly named certificate does not exist.
pub fn resolve_vpn_cert_paths_checked(cert_name: &str) -> Result<(String, String), String> {
    if !cert_name.is_empty() && cert_name != "none" {
        for base in [
            "/rw/files/certs",
            "/rw/etc/openros/certs",
            "/etc/openros/certs",
        ] {
            let c = format!("{base}/{cert_name}.crt");
            let k = format!("{base}/{cert_name}.key");
            if std::path::Path::new(&c).exists() && std::path::Path::new(&k).exists() {
                return Ok((c, k));
            }
        }
        return Err(format!(
            "certificate '{cert_name}' not found in /rw/files/certs or /rw/etc/openros/certs"
        ));
    }
    Ok(resolve_vpn_cert_paths("none"))
}

pub fn resolve_vpn_cert_paths(cert_name: &str) -> (String, String) {
    if !cert_name.is_empty() && cert_name != "none" {
        for base in [
            "/rw/files/certs",
            "/rw/etc/openros/certs",
            "/etc/openros/certs",
        ] {
            let c = format!("{base}/{cert_name}.crt");
            let k = format!("{base}/{cert_name}.key");
            if std::path::Path::new(&c).exists() && std::path::Path::new(&k).exists() {
                return (c, k);
            }
        }
    }
    for (c, k) in [
        ("/rw/etc/openros/webfig.crt", "/rw/etc/openros/webfig.key"),
        ("/etc/openros/webfig.crt", "/etc/openros/webfig.key"),
    ] {
        if std::path::Path::new(c).exists() && std::path::Path::new(k).exists() {
            return (c.into(), k.into());
        }
    }
    (
        "/etc/openros/webfig.crt".into(),
        "/etc/openros/webfig.key".into(),
    )
}

/// Switch packet forwarding on (unless `/ip settings` or `/ipv6 settings` say no), but only while
/// a firewall ruleset is loaded. Changing these sysctls resets other per-interface settings, so
/// call this before [`apply_ip_and_ipv6_settings_from_snapshot`].
pub fn apply_forwarding(snap: &openros_sys::StateSnapshot) {
    apply_forwarding_at(
        snap,
        std::path::Path::new("/proc/sys/net"),
        openros_firewall::firewall_is_loaded,
    );
}

fn apply_forwarding_at(
    snap: &openros_sys::StateSnapshot,
    root: &std::path::Path,
    firewall_loaded: impl Fn() -> bool,
) {
    for (table, key, file) in [
        ("ip/settings", "ip-forward", "ipv4/ip_forward"),
        ("ipv6/settings", "forward", "ipv6/conf/all/forwarding"),
    ] {
        let wanted = snap
            .generic_tables
            .get(table)
            .and_then(|rows| rows.first())
            .and_then(|row| row.get(key))
            .and_then(|s| Value::parse_bool(s))
            .unwrap_or(true);
        let path = root.join(file);
        let Ok(current) = std::fs::read_to_string(&path) else {
            continue;
        };
        // The value is compared first: it is cheap, and `nft` only runs when something changes.
        if wanted == (current.trim() == "1") || (wanted && !firewall_loaded()) {
            continue;
        }
        let _ = std::fs::write(&path, if wanted { "1\n" } else { "0\n" });
    }
}

/// Refuse a new or changed firewall address whose host name does not resolve, so that a typing
/// mistake does not become a rule that silently waits.
fn check_firewall_names(menu_path: &str, kv: &BTreeMap<String, String>) -> Result<(), String> {
    let v6 = menu_path.starts_with("ipv6/firewall/");
    let keys: &[&str] = match menu_path {
        "ipv6/firewall/address-list" => &["address"],
        "ip/firewall/address-list" => return Ok(()),
        p if p.starts_with("ip/firewall/") || v6 => &["src-address", "dst-address"],
        _ => return Ok(()),
    };
    let wanted = keys
        .iter()
        .filter_map(|key| kv.get(*key))
        .map(|value| value.trim().trim_start_matches('!'))
        .filter(|name| openros_firewall::names::is_host_name(name))
        .map(str::to_string)
        .collect();
    openros_firewall::names::check(&wanted, v6)
}

/// Whether an IPv6 firewall row is left out of the kernel until its host name resolves.
fn awaits_host_name(path: &str, row: &BTreeMap<String, String>) -> bool {
    let keys: &[&str] = match path {
        "ipv6/firewall/address-list" => &["address"],
        p if p.starts_with("ipv6/firewall/") => &["src-address", "dst-address"],
        _ => &[],
    };
    keys.iter().any(|k| {
        row.get(*k)
            .is_some_and(|v| openros_firewall::names::is_pending(v, true))
    })
}

/// [J-03] Re-apply saved `/ip/settings` and `/ipv6/settings` sysctls on boot/daemon startup.
pub fn apply_ip_and_ipv6_settings_from_snapshot(snap: &openros_sys::StateSnapshot) {
    if let Some(row) = snap
        .generic_tables
        .get("ip/settings")
        .and_then(|v| v.first())
    {
        if let Some(v) = row.get("rp-filter") {
            let num = match v.as_str() {
                "strict" | "1" => "1\n",
                "loose" | "2" => "2\n",
                _ => "0\n",
            };
            let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", num);
        }
        if let Some(v) = row.get("tcp-syncookies").and_then(|s| Value::parse_bool(s)) {
            let _ = std::fs::write(
                "/proc/sys/net/ipv4/tcp_syncookies",
                if v { "1\n" } else { "0\n" },
            );
        }
        if let Some(v) = row.get("send-redirects").and_then(|s| Value::parse_bool(s)) {
            let _ = std::fs::write(
                "/proc/sys/net/ipv4/conf/all/send_redirects",
                if v { "1\n" } else { "0\n" },
            );
        }
        if let Some(v) = row
            .get("accept-redirects")
            .and_then(|s| Value::parse_bool(s))
        {
            let _ = std::fs::write(
                "/proc/sys/net/ipv4/conf/all/accept_redirects",
                if v { "1\n" } else { "0\n" },
            );
        }
    }
    if let Some(row) = snap
        .generic_tables
        .get("ipv6/settings")
        .and_then(|v| v.first())
    {
        if let Some(v) = row.get("accept-router-advertisements") {
            let num = match v.as_str() {
                "no" | "0" => "0\n",
                "yes" | "2" => "2\n",
                _ => "1\n",
            };
            let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/accept_ra", num);
        }
        if let Some(v) = row.get("disable-ipv6").and_then(|s| Value::parse_bool(s)) {
            let _ = std::fs::write(
                "/proc/sys/net/ipv6/conf/all/disable_ipv6",
                if v { "1\n" } else { "0\n" },
            );
        }
    }
}

struct IfaceRuntimeStats {
    rx_byte: u64,
    tx_byte: u64,
    rx_packet: u64,
    tx_packet: u64,
    rx_drop: u64,
    tx_drop: u64,
    rx_error: u64,
    tx_error: u64,
    link: String,
}

fn read_iface_runtime_stats(iface: &str) -> IfaceRuntimeStats {
    let read_stat = |name: &str| -> u64 {
        std::fs::read_to_string(format!("/sys/class/net/{iface}/statistics/{name}"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    };
    let speed = std::fs::read_to_string(format!("/sys/class/net/{iface}/speed"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|&v| v > 0);
    let duplex = std::fs::read_to_string(format!("/sys/class/net/{iface}/duplex"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "unknown");
    let carrier = std::fs::read_to_string(format!("/sys/class/net/{iface}/carrier"))
        .ok()
        .and_then(|s| match s.trim() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        });
    let link = link_status(speed, duplex.as_deref(), carrier);
    IfaceRuntimeStats {
        rx_byte: read_stat("rx_bytes"),
        tx_byte: read_stat("tx_bytes"),
        rx_packet: read_stat("rx_packets"),
        tx_packet: read_stat("tx_packets"),
        rx_drop: read_stat("rx_dropped"),
        tx_drop: read_stat("tx_dropped"),
        rx_error: read_stat("rx_errors"),
        tx_error: read_stat("tx_errors"),
        link,
    }
}

fn link_status(speed: Option<i32>, duplex: Option<&str>, carrier: Option<bool>) -> String {
    // An explicit carrier-down wins over speed/duplex: sysfs can keep the
    // last negotiated values after the cable is pulled, and reporting
    // them makes `monitor` claim link-ok on a dead port. An unreadable
    // carrier (virtual interfaces) keeps the speed-based behaviour.
    if carrier == Some(false) {
        return "no-link".into();
    }
    match (speed, duplex) {
        (Some(sp), Some(dp)) => format!("{sp}Mbps-{dp}"),
        (Some(sp), None) => format!("{sp}Mbps"),
        (None, _) if carrier == Some(true) => "link-ok".into(),
        _ => "no-link".into(),
    }
}

fn read_kernel_conntrack() -> Vec<BTreeMap<String, String>> {
    let Ok(text) = std::fs::read_to_string("/proc/net/nf_conntrack") else {
        return Vec::new();
    };
    parse_kernel_conntrack(&text)
}

fn parse_kernel_conntrack(text: &str) -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    for line in text.lines().take(200) {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 6 {
            continue;
        }
        let proto = toks[2];
        let timeout = toks[4];
        let mut src_ip = "";
        let mut dst_ip = "";
        let mut sport = "";
        let mut dport = "";
        let mut reply_src_ip = "";
        let mut reply_dst_ip = "";
        let mut reply_sport = "";
        let mut reply_dport = "";
        let mut icmp_id = "";
        let mut orig_packets: u64 = 0;
        let mut orig_bytes: u64 = 0;
        let mut repl_packets: u64 = 0;
        let mut repl_bytes: u64 = 0;
        let mut tuple_idx = 0u8; // 0 = original tuple, 1 = reply tuple
        let mut state = "";
        for &t in &toks[5..] {
            if let Some(v) = t.strip_prefix("src=") {
                if tuple_idx == 0 && src_ip.is_empty() {
                    src_ip = v;
                } else if tuple_idx == 0 {
                    tuple_idx = 1;
                    reply_src_ip = v;
                } else if reply_src_ip.is_empty() {
                    reply_src_ip = v;
                }
            } else if let Some(v) = t.strip_prefix("dst=") {
                if tuple_idx == 0 && dst_ip.is_empty() {
                    dst_ip = v;
                } else if tuple_idx == 0 {
                    tuple_idx = 1;
                    reply_dst_ip = v;
                } else if reply_dst_ip.is_empty() {
                    reply_dst_ip = v;
                }
            } else if let Some(v) = t.strip_prefix("sport=") {
                if tuple_idx == 0 && sport.is_empty() {
                    sport = v;
                } else if tuple_idx == 0 {
                    tuple_idx = 1;
                    reply_sport = v;
                } else if reply_sport.is_empty() {
                    reply_sport = v;
                }
            } else if let Some(v) = t.strip_prefix("dport=") {
                if tuple_idx == 0 && dport.is_empty() {
                    dport = v;
                } else if tuple_idx == 0 {
                    tuple_idx = 1;
                    reply_dport = v;
                } else if reply_dport.is_empty() {
                    reply_dport = v;
                }
            } else if let Some(v) = t.strip_prefix("packets=") {
                if tuple_idx == 0 {
                    orig_packets = v.parse().unwrap_or(0);
                } else {
                    repl_packets = v.parse().unwrap_or(0);
                }
            } else if let Some(v) = t.strip_prefix("bytes=") {
                if tuple_idx == 0 {
                    orig_bytes = v.parse().unwrap_or(0);
                } else {
                    repl_bytes = v.parse().unwrap_or(0);
                }
            } else if let Some(v) = t.strip_prefix("id=")
                && icmp_id.is_empty()
            {
                icmp_id = v;
            } else {
                let st = t.trim_matches(['[', ']']);
                if matches!(
                    st,
                    "ESTABLISHED"
                        | "SYN_SENT"
                        | "SYN_RECV"
                        | "TIME_WAIT"
                        | "CLOSE_WAIT"
                        | "FIN_WAIT"
                        | "UNREPLIED"
                ) && state.is_empty()
                {
                    state = st;
                }
            }
        }
        let mut row = BTreeMap::new();
        row.insert("protocol".into(), proto.into());
        row.insert(
            "src-address".into(),
            if sport.is_empty() {
                src_ip.into()
            } else {
                format!("{src_ip}:{sport}")
            },
        );
        row.insert(
            "dst-address".into(),
            if dport.is_empty() {
                dst_ip.into()
            } else {
                format!("{dst_ip}:{dport}")
            },
        );
        if !reply_src_ip.is_empty() {
            row.insert(
                "reply-src-address".into(),
                if reply_sport.is_empty() {
                    reply_src_ip.into()
                } else {
                    format!("{reply_src_ip}:{reply_sport}")
                },
            );
        }
        if !reply_dst_ip.is_empty() {
            row.insert(
                "reply-dst-address".into(),
                if reply_dport.is_empty() {
                    reply_dst_ip.into()
                } else {
                    format!("{reply_dst_ip}:{reply_dport}")
                },
            );
        }
        if !icmp_id.is_empty() {
            row.insert("icmp-id".into(), icmp_id.into());
        }
        row.insert("orig-packets".into(), orig_packets.to_string());
        row.insert("orig-bytes".into(), orig_bytes.to_string());
        row.insert("repl-packets".into(), repl_packets.to_string());
        row.insert("repl-bytes".into(), repl_bytes.to_string());
        row.insert(
            "state".into(),
            if state.is_empty() { "active" } else { state }.into(),
        );
        row.insert("timeout".into(), format!("{timeout}s"));
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod conntrack_parse_tests {
    use super::parse_kernel_conntrack;

    #[test]
    fn parses_orig_and_reply_counters() {
        let text = "\
ipv4     2 udp      17 29 src=172.18.0.3 dst=8.8.8.8 sport=36798 dport=53 packets=2 bytes=166 src=8.8.8.8 dst=172.18.0.3 sport=53 dport=36798 packets=1 bytes=40 mark=0 zone=0 use=2
ipv4     2 icmp     1 29 src=192.168.44.2 dst=192.168.44.1 type=8 code=0 id=114 packets=60 bytes=3240 src=192.168.44.1 dst=192.168.44.2 type=0 code=0 id=114 packets=60 bytes=3240 mark=0 zone=0 use=2
";
        let rows = parse_kernel_conntrack(text);
        assert_eq!(rows.len(), 2);
        let r = &rows[0];
        assert_eq!(r.get("protocol").map(String::as_str), Some("udp"));
        assert_eq!(r.get("orig-bytes").map(String::as_str), Some("166"));
        assert_eq!(r.get("repl-bytes").map(String::as_str), Some("40"));
        assert_eq!(r.get("orig-packets").map(String::as_str), Some("2"));
        assert_eq!(r.get("repl-packets").map(String::as_str), Some("1"));
        assert_eq!(
            r.get("reply-src-address").map(String::as_str),
            Some("8.8.8.8:53")
        );
        assert_eq!(
            r.get("reply-dst-address").map(String::as_str),
            Some("172.18.0.3:36798")
        );
        assert_eq!(r.get("state").map(String::as_str), Some("active"));
        let icmp = &rows[1];
        assert_eq!(icmp.get("protocol").map(String::as_str), Some("icmp"));
        assert_eq!(icmp.get("icmp-id").map(String::as_str), Some("114"));
        assert_eq!(icmp.get("orig-bytes").map(String::as_str), Some("3240"));
        assert_eq!(icmp.get("repl-bytes").map(String::as_str), Some("3240"));
        assert_eq!(
            icmp.get("reply-src-address").map(String::as_str),
            Some("192.168.44.1")
        );
    }
}

fn read_wg_peer_dump() -> BTreeMap<(String, String), (String, u64, u64, u64)> {
    let mut map = BTreeMap::new();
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
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        // Peer rows have 9 columns: iface, pubkey, psk, endpoint, allowed-ips, latest-hs, rx, tx, keepalive
        if cols.len() >= 8 {
            let iface = cols[0].to_string();
            let pubk = cols[1].to_string();
            let ep = if cols[3] == "(none)" {
                String::new()
            } else {
                cols[3].to_string()
            };
            let hs: u64 = cols[5].parse().unwrap_or(0);
            let rx: u64 = cols[6].parse().unwrap_or(0);
            let tx: u64 = cols[7].parse().unwrap_or(0);
            map.insert((iface, pubk), (ep, hs, rx, tx));
        }
    }
    map
}

fn read_swanctl_active_peers() -> Vec<BTreeMap<String, String>> {
    // [F-05] Parse `swanctl --list-sas` accurately: line 1 has name/state, indented `local ...`
    // and `remote ...` lines carry the actual local/remote IP addresses (not the IKE SPI cookie).
    let mut rows = Vec::new();
    let Ok(out) = std::process::Command::new("/usr/sbin/swanctl")
        .arg("--list-sas")
        .output()
    else {
        return rows;
    };
    if !out.status.success() {
        return rows;
    }
    let mut cur: Option<BTreeMap<String, String>> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if !line.starts_with(' ') && line.contains(':') {
            if let Some(r) = cur.take() {
                rows.push(r);
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                let mut row = BTreeMap::new();
                row.insert("id".into(), parts[0].trim_end_matches(':').into());
                let state = parts
                    .get(2)
                    .or_else(|| parts.get(1))
                    .copied()
                    .unwrap_or("")
                    .trim_end_matches(',');
                row.insert("state".into(), state.into());
                cur = Some(row);
            }
        } else if let Some(row) = cur.as_mut() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("local ") {
                if let Some(tok) = rest.split('@').nth(1).and_then(|s| s.split(':').next()) {
                    row.insert("local-address".into(), tok.trim().into());
                } else if let Some(tok) = rest.split_whitespace().next() {
                    row.insert("local-address".into(), tok.trim_matches(['\'', '"']).into());
                }
            } else if let Some(rest) = t.strip_prefix("remote ") {
                if let Some(tok) = rest.split('@').nth(1).and_then(|s| s.split(':').next()) {
                    row.insert("remote-address".into(), tok.trim().into());
                } else if let Some(tok) = rest.split_whitespace().next() {
                    row.insert(
                        "remote-address".into(),
                        tok.trim_matches(['\'', '"']).into(),
                    );
                }
            }
        }
    }
    if let Some(r) = cur {
        rows.push(r);
    }
    rows
}

fn read_xfrm_installed_sa() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let ip = if std::path::Path::new("/sbin/ip").exists() {
        "/sbin/ip"
    } else {
        "ip"
    };
    let Ok(out) = std::process::Command::new(ip)
        .args(["xfrm", "state", "show"])
        .output()
    else {
        return rows;
    };
    if !out.status.success() {
        return rows;
    }
    let mut cur: Option<BTreeMap<String, String>> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let t = line.trim();
        if t.starts_with("src ") {
            if let Some(r) = cur.take() {
                rows.push(r);
            }
            let toks: Vec<&str> = t.split_whitespace().collect();
            let mut r = BTreeMap::new();
            r.insert(
                "src-address".into(),
                toks.get(1).copied().unwrap_or("").into(),
            );
            r.insert(
                "dst-address".into(),
                toks.get(3).copied().unwrap_or("").into(),
            );
            r.insert("state".into(), "mature".into());
            cur = Some(r);
        } else if let Some(ref mut r) = cur {
            if let Some(pos) = t.find("spi ") {
                let spi = t[pos + 4..].split_whitespace().next().unwrap_or("");
                r.insert("spi".into(), spi.into());
            }
            if t.starts_with("aead ") || t.starts_with("enc ") {
                let alg = t.split_whitespace().nth(1).unwrap_or("");
                r.insert("enc-algorithm".into(), alg.into());
            }
        }
    }
    if let Some(r) = cur {
        rows.push(r);
    }
    rows
}

/// Gather live IP claims from every service for pool inventory: runtime pool
/// allocations, DHCP leases (static + dynamic), PPP active sessions
/// (PPPoE/L2TP/SSTP/...), and hotspot active sessions. Identical claims
/// (e.g. a runtime PPPoE allocation and its ppp/active row) merge into one,
/// keeping the interface/MAC whichever source knows.
pub fn collect_pool_claims<B: SystemBackend>(backend: &B) -> Vec<openros_sys::PoolClaim> {
    let mut claims: Vec<openros_sys::PoolClaim> = Vec::new();
    let push = |claims: &mut Vec<openros_sys::PoolClaim>, c: openros_sys::PoolClaim| {
        if c.address.trim().is_empty() {
            return;
        }
        if let Some(existing) = claims
            .iter_mut()
            .find(|e| e.address == c.address && e.service == c.service && e.user == c.user)
        {
            if existing.interface.is_empty() {
                existing.interface = c.interface;
            }
            if existing.mac_address.is_empty() {
                existing.mac_address = c.mac_address;
            }
            return;
        }
        claims.push(c);
    };
    let dhcp_iface: BTreeMap<String, String> = backend
        .list_generic("ip/dhcp-server")
        .iter()
        .filter_map(|r| {
            Some((
                r.get("name")?.clone(),
                r.get("interface").cloned().unwrap_or_default(),
            ))
        })
        .collect();
    let hs_iface: BTreeMap<String, String> = backend
        .list_generic(hotspot::HS_SERVERS)
        .iter()
        .filter_map(|r| {
            Some((
                r.get("name")?.clone(),
                r.get("interface").cloned().unwrap_or_default(),
            ))
        })
        .collect();

    for u in openros_sys::read_runtime_pool_used() {
        let (service, user) = match u.owner.split_once(':') {
            Some((svc, usr)) => (svc.to_string(), usr.to_string()),
            None => (u.owner.clone(), u.info.clone()),
        };
        push(
            &mut claims,
            openros_sys::PoolClaim {
                address: u.address,
                service,
                interface: String::new(),
                user,
                mac_address: String::new(),
            },
        );
    }
    for lease in backend.list_dhcp_leases() {
        if lease.disabled {
            continue;
        }
        push(
            &mut claims,
            openros_sys::PoolClaim {
                address: lease.address,
                service: "dhcp".into(),
                interface: dhcp_iface.get(&lease.server).cloned().unwrap_or_default(),
                user: lease.mac_address.clone(),
                mac_address: lease.mac_address,
            },
        );
    }
    if let Ok(tsv) = std::fs::read_to_string("/run/openros-dhcp-leases.tsv") {
        for line in tsv.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 3 {
                continue;
            }
            push(
                &mut claims,
                openros_sys::PoolClaim {
                    address: cols[0].into(),
                    service: "dhcp".into(),
                    interface: dhcp_iface.get(cols[2]).cloned().unwrap_or_default(),
                    user: cols[1].into(),
                    mac_address: cols[1].into(),
                },
            );
        }
    }
    for r in read_active_ppp_sessions() {
        push(
            &mut claims,
            openros_sys::PoolClaim {
                address: r.get("address").cloned().unwrap_or_default(),
                service: r.get("service").cloned().unwrap_or_else(|| "pppoe".into()),
                interface: r.get("interface").cloned().unwrap_or_default(),
                user: r.get("name").cloned().unwrap_or_default(),
                mac_address: r.get("caller-id").cloned().unwrap_or_default(),
            },
        );
    }
    for r in backend.list_generic(hotspot::HS_ACTIVE) {
        let server = r.get("server").cloned().unwrap_or_default();
        push(
            &mut claims,
            openros_sys::PoolClaim {
                address: r.get("address").cloned().unwrap_or_default(),
                service: "hotspot".into(),
                interface: hs_iface.get(&server).cloned().unwrap_or_default(),
                user: r.get("user").cloned().unwrap_or_default(),
                mac_address: r.get("mac-address").cloned().unwrap_or_default(),
            },
        );
    }
    claims.sort_by(|a, b| {
        let ka = a
            .address
            .parse::<std::net::Ipv4Addr>()
            .map(u32::from)
            .unwrap_or(0);
        let kb = b
            .address
            .parse::<std::net::Ipv4Addr>()
            .map(u32::from)
            .unwrap_or(0);
        ka.cmp(&kb).then(a.service.cmp(&b.service))
    });
    claims
}

pub fn read_active_ppp_sessions() -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    let mut seen_ifaces = std::collections::BTreeSet::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if let Ok(raw) = std::fs::read_to_string(PPP_ACTIVE_STATE_PATH)
        && let Ok(sessions) = serde_json::from_str::<Vec<PppActiveSession>>(&raw)
    {
        for s in sessions {
            if !s.interface.is_empty() {
                seen_ifaces.insert(s.interface.clone());
            }
            let up_secs = now.saturating_sub(s.started_epoch);
            let mut row = BTreeMap::new();
            row.insert(".id".into(), s.id);
            row.insert("name".into(), s.name);
            row.insert("service".into(), s.service);
            row.insert("caller-id".into(), s.caller_id);
            row.insert("encoding".into(), s.encoding);
            row.insert("address".into(), s.address);
            row.insert("interface".into(), s.interface);
            row.insert("uptime".into(), format!("{up_secs}s"));
            row.insert("uptime-secs".into(), up_secs.to_string());
            row.insert("session-id".into(), s.session_id.to_string());
            row.insert("pid".into(), s.pid.to_string());
            row.insert("radius".into(), if s.radius { "yes" } else { "no" }.into());
            row.insert("comment".into(), s.comment);
            rows.push(row);
        }
    }

    if let Ok(rd) = std::fs::read_dir("/run/openros-ppp-sessions") {
        for ent in rd.flatten() {
            if let Ok(raw) = std::fs::read_to_string(ent.path()) {
                let mut kv = BTreeMap::new();
                for line in raw.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        kv.insert(k.trim().to_string(), v.trim().to_string());
                    }
                }
                let iface = kv.get("IFACE").cloned().unwrap_or_default();
                if !iface.is_empty() && seen_ifaces.insert(iface.clone()) {
                    let started: u64 = kv
                        .get("STARTED")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(now);
                    let up_secs = now.saturating_sub(started);
                    let mut row = BTreeMap::new();
                    row.insert(
                        ".id".into(),
                        kv.get("ID")
                            .cloned()
                            .unwrap_or_else(|| format!("*PPP_{iface}")),
                    );
                    row.insert(
                        "name".into(),
                        kv.get("NAME").cloned().unwrap_or_else(|| iface.clone()),
                    );
                    row.insert(
                        "service".into(),
                        kv.get("SERVICE").cloned().unwrap_or_else(|| "ppp".into()),
                    );
                    row.insert("caller-id".into(), String::new());
                    row.insert("encoding".into(), String::new());
                    row.insert(
                        "address".into(),
                        kv.get("REMOTE").cloned().unwrap_or_default(),
                    );
                    row.insert("interface".into(), iface);
                    row.insert("uptime".into(), format!("{up_secs}s"));
                    row.insert("uptime-secs".into(), up_secs.to_string());
                    rows.push(row);
                }
            }
        }
    }

    // Merge live Accel-PPP subscriber sessions (so WinBox 4, WebFig & CLI display them with full metadata)
    let accel_now = hotspot::now_epoch();
    for s in accel_ppp::list_accel_sessions() {
        if !s.interface.is_empty() && !seen_ifaces.insert(s.interface.clone()) {
            continue;
        }
        let up_secs = accel_now.saturating_sub(s.started_epoch);
        let mut row = BTreeMap::new();
        row.insert(".id".into(), s.id);
        row.insert("name".into(), s.name);
        row.insert("service".into(), s.service);
        row.insert("caller-id".into(), s.caller_id);
        row.insert("encoding".into(), s.encoding);
        row.insert("address".into(), s.address);
        row.insert("interface".into(), s.interface);
        row.insert("uptime".into(), format!("{up_secs}s"));
        row.insert("uptime-secs".into(), up_secs.to_string());
        rows.push(row);
    }

    // [F-11] Merge live OpenVPN server sessions from `/run/openros-ovpnsrv-*.status`
    if let Ok(rd) = std::fs::read_dir("/run") {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !(fname.starts_with("openros-ovpnsrv-") && fname.ends_with(".status")) {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(ent.path()) else {
                continue;
            };
            let mut in_clients = false;
            let mut in_routing = false;
            let mut vip_by_user: BTreeMap<String, String> = BTreeMap::new();
            let mut clients: Vec<(String, String)> = Vec::new();
            for line in raw.lines() {
                let t = line.trim();
                if t.starts_with("Common Name,Real Address") {
                    in_clients = true;
                    in_routing = false;
                    continue;
                }
                if t.starts_with("ROUTING TABLE") {
                    in_clients = false;
                    continue;
                }
                if t.starts_with("Virtual Address,Common Name") {
                    in_routing = true;
                    continue;
                }
                if t.starts_with("GLOBAL STATS") || t == "END" {
                    in_clients = false;
                    in_routing = false;
                    continue;
                }
                if in_clients {
                    let cols: Vec<&str> = t.split(',').collect();
                    if cols.len() >= 2 && !cols[0].is_empty() {
                        clients.push((cols[0].to_string(), cols[1].to_string()));
                    }
                } else if in_routing {
                    let cols: Vec<&str> = t.split(',').collect();
                    if cols.len() >= 2 && !cols[1].is_empty() {
                        vip_by_user.insert(cols[1].to_string(), cols[0].to_string());
                    }
                }
            }
            for (user, real_addr) in clients {
                let iface = format!("ovpn-{user}");
                if !seen_ifaces.insert(iface.clone()) {
                    continue;
                }
                let mut row = BTreeMap::new();
                row.insert(".id".into(), format!("*OVPN_{user}"));
                row.insert("name".into(), user.clone());
                row.insert("service".into(), "ovpn".into());
                row.insert("caller-id".into(), real_addr);
                row.insert("encoding".into(), "TLS".into());
                row.insert(
                    "address".into(),
                    vip_by_user
                        .remove(&user)
                        .unwrap_or_else(|| "dynamic".into()),
                );
                row.insert("interface".into(), iface);
                row.insert("uptime".into(), "0s".into());
                row.insert("uptime-secs".into(), "0".into());
                rows.push(row);
            }
        }
    }

    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with("ppp") && !seen_ifaces.contains(&name) {
                let mut row = BTreeMap::new();
                row.insert(".id".into(), format!("*ACT_{name}"));
                row.insert("name".into(), name.clone());
                row.insert("service".into(), "pppoe".into());
                row.insert("caller-id".into(), String::new());
                row.insert("encoding".into(), String::new());
                row.insert("interface".into(), name);
                row.insert("address".into(), "dynamic".into());
                row.insert("uptime".into(), "0s".into());
                row.insert("uptime-secs".into(), "0".into());
                rows.push(row);
            }
        }
    }
    rows
}

pub fn register_active_ppp_session(sess: PppActiveSession) {
    let mut sessions: Vec<PppActiveSession> = std::fs::read_to_string(PPP_ACTIVE_STATE_PATH)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    sessions.retain(|s| s.id != sess.id);
    sessions.push(sess);
    if let Ok(json) = serde_json::to_string_pretty(&sessions) {
        let _ = std::fs::write(PPP_ACTIVE_STATE_PATH, json);
    }
}

pub fn disconnect_active_ppp_session(selector: &str) -> Result<(), String> {
    if selector.starts_with("*ACCEL_") {
        return accel_ppp::terminate_accel_session(selector);
    }
    let mut sessions: Vec<PppActiveSession> = std::fs::read_to_string(PPP_ACTIVE_STATE_PATH)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let idx = if let Ok(n) = selector.parse::<usize>()
        && n < sessions.len()
    {
        Some(n)
    } else {
        sessions
            .iter()
            .position(|s| s.id == selector || s.name == selector || s.interface == selector)
    };
    let Some(i) = idx else {
        if accel_ppp::is_accel_running() && accel_ppp::terminate_accel_session(selector).is_ok() {
            return Ok(());
        }
        return Err(format!("active PPP session '{selector}' not found"));
    };
    let removed = sessions.remove(i);
    if removed.pid > 1 {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &removed.pid.to_string()])
            .status();
    }
    if !removed.address.is_empty() {
        openros_sys::release_pool_allocation(Some(&removed.address), None, None);
    }
    if let Ok(json) = serde_json::to_string_pretty(&sessions) {
        let _ = std::fs::write(PPP_ACTIVE_STATE_PATH, json);
    }
    Ok(())
}

/// [J-04] Render `/rw/etc/radvd.conf` from `/ipv6/nd` + `/ipv6/nd/prefix` and reload `radvd`.
pub fn sync_radvd_from_snapshot(snap: &openros_sys::StateSnapshot) {
    let empty = Vec::new();
    let nd_ifaces = snap.generic_tables.get("ipv6/nd").unwrap_or(&empty);
    let nd_prefixes = snap.generic_tables.get("ipv6/nd/prefix").unwrap_or(&empty);
    let sys_ifaces: Vec<&str> = snap
        .interfaces
        .iter()
        .map(|i| i.name.as_str())
        .filter(|n| *n != "lo")
        .collect();

    let is_yes =
        |r: &BTreeMap<String, String>, k: &str, def: bool| match r.get(k).map(String::as_str) {
            Some("yes" | "true" | "1") => true,
            Some("no" | "false" | "0") => false,
            _ => def,
        };
    let get_u32 = |r: &BTreeMap<String, String>, k: &str, def: u32| {
        r.get(k)
            .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok())
            .unwrap_or(def)
    };

    let mut out = String::from("# Generated by OpenROS-Rust IPv6 ND engine\n");
    for nd in nd_ifaces {
        if is_yes(nd, "disabled", false) {
            continue;
        }
        let iface_name = nd.get("interface").map(String::as_str).unwrap_or("all");
        let targets: Vec<&str> = if iface_name == "all" {
            sys_ifaces.clone()
        } else {
            vec![iface_name]
        };
        let ra_min = get_u32(nd, "ra-interval-min", 200).max(3);
        let ra_max = get_u32(nd, "ra-interval-max", 600).max(ra_min.max(4));
        let ra_lifetime = get_u32(nd, "ra-lifetime", 1800);
        let hop_limit = get_u32(nd, "hop-limit", 64);
        let mtu = get_u32(nd, "mtu", 0);
        let managed = is_yes(nd, "managed-address-configuration", false);
        let other = is_yes(nd, "other-configuration", false);

        for t_if in targets {
            out.push_str(&format!("interface {t_if} {{\n"));
            out.push_str("    AdvSendAdvert on;\n");
            out.push_str(&format!("    MinRtrAdvInterval {ra_min};\n"));
            out.push_str(&format!("    MaxRtrAdvInterval {ra_max};\n"));
            out.push_str(&format!("    AdvDefaultLifetime {ra_lifetime};\n"));
            out.push_str(&format!("    AdvCurHopLimit {hop_limit};\n"));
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
                    !is_yes(p, "disabled", false)
                        && matches!(
                            p.get("interface").map(String::as_str),
                            Some(n) if n == t_if || n == "all"
                        )
                })
                .collect();
            if matching_prefixes.is_empty() {
                out.push_str(
                    "    prefix ::/64 {\n        AdvOnLink on;\n        AdvAutonomous on;\n    };\n",
                );
            } else {
                for p in matching_prefixes {
                    let pfx = p.get("prefix").map(String::as_str).unwrap_or("::/64");
                    let on_link = is_yes(p, "on-link", true);
                    let auto = is_yes(p, "autonomous", true);
                    let valid = get_u32(p, "valid-lifetime", 2_592_000);
                    let preferred = get_u32(p, "preferred-lifetime", 604_800);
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
    let _ = std::fs::create_dir_all("/rw/etc");
    let _ = std::fs::write("/rw/etc/radvd.conf", &out);
    if !std::path::Path::new("/usr/sbin/radvd").exists() {
        return;
    }
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for ent in entries.flatten() {
            let name = ent.file_name();
            let s = name.to_string_lossy();
            if s.chars().all(|c| c.is_ascii_digit())
                && std::fs::read_to_string(ent.path().join("comm"))
                    .is_ok_and(|c| c.trim() == "radvd")
            {
                let _ = std::process::Command::new("/bin/kill")
                    .arg(s.as_ref())
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
    }
    if out.contains("interface ") {
        let _ = std::process::Command::new("/usr/sbin/radvd")
            .args(["-u", "root", "-C", "/rw/etc/radvd.conf"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

pub fn apply_policy_routing_from_tables(
    tables: &BTreeMap<String, Vec<BTreeMap<String, String>>>,
) -> Result<(), String> {
    let rt_rows = tables.get("routing/table").cloned().unwrap_or_default();
    let rule_rows = tables.get("routing/rule").cloned().unwrap_or_default();

    // Assign deterministic Linux table IDs (100+) and write /etc/iproute2/rt_tables
    let mut table_ids: BTreeMap<String, u32> = BTreeMap::new();
    table_ids.insert("main".into(), 254);
    table_ids.insert("local".into(), 255);
    table_ids.insert("default".into(), 253);
    let mut rt_conf = String::from("255\tlocal\n254\tmain\n253\tdefault\n");
    for (idx, r) in rt_rows.iter().enumerate() {
        if r.get("disabled").map(String::as_str) == Some("yes") {
            continue;
        }
        if let Some(name) = r.get("name").filter(|n| !n.is_empty()) {
            let tid = 100 + idx as u32;
            table_ids.insert(name.clone(), tid);
            rt_conf.push_str(&format!("{tid}\t{name}\n"));
        }
    }
    let _ = std::fs::create_dir_all("/etc/iproute2");
    let _ = std::fs::write("/etc/iproute2/rt_tables", &rt_conf);

    let ip = if std::path::Path::new("/sbin/ip").exists() {
        "/sbin/ip"
    } else {
        return Ok(());
    };
    // [E-07] Clear ALL previous OpenROS policy rules in priority range 1000..=1999
    // without stopping at the first gap.
    if let Ok(out) = std::process::Command::new(ip)
        .args(["rule", "show"])
        .stdin(std::process::Stdio::null())
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut prefs_to_del: Vec<u32> = Vec::new();
        for line in text.lines() {
            if let Some((p_str, _)) = line.split_once(':')
                && let Ok(p) = p_str.trim().parse::<u32>()
                && (1000..=1999).contains(&p)
            {
                prefs_to_del.push(p);
            }
        }
        for pref in prefs_to_del {
            let _ = std::process::Command::new(ip)
                .args(["rule", "del", "pref", &pref.to_string()])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }

    let mut next_pref: u32 = 1000;
    for r in &rule_rows {
        if matches!(r.get("disabled").map(String::as_str), Some("yes" | "true")) {
            continue;
        }
        if next_pref >= 1998 {
            break;
        }
        let mut selectors: Vec<String> = Vec::new();
        if let Some(src) = r.get("src-address").filter(|s| !s.is_empty()) {
            selectors.push("from".into());
            selectors.push(src.clone());
        }
        if let Some(dst) = r.get("dst-address").filter(|s| !s.is_empty()) {
            selectors.push("to".into());
            selectors.push(dst.clone());
        }
        if let Some(iface) = r.get("interface").filter(|s| !s.is_empty()) {
            selectors.push("iif".into());
            selectors.push(iface.clone());
        }
        let run_rule_add = |pref: u32, extra: &[&str]| -> Result<(), String> {
            let mut args: Vec<String> =
                vec!["rule".into(), "add".into(), "pref".into(), pref.to_string()];
            args.extend(selectors.iter().cloned());
            args.extend(extra.iter().map(|s| (*s).to_string()));
            let out = std::process::Command::new(ip)
                .args(&args)
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|e| format!("failed to run ip rule add: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "ip rule add failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(())
        };

        let action = r.get("action").map(String::as_str).unwrap_or("lookup");
        match action {
            "drop" => {
                run_rule_add(next_pref, &["blackhole"])?;
                next_pref += 1;
            }
            "unreachable" => {
                run_rule_add(next_pref, &["unreachable"])?;
                next_pref += 1;
            }
            "lookup-only-in-table" => {
                // [E-20] Lookup target table, then immediately block fallthrough to `main`
                // with an `unreachable` rule at pref+1 using the exact same selectors.
                let tbl = r.get("table").map(String::as_str).unwrap_or("main");
                let tid = table_ids
                    .get(tbl)
                    .copied()
                    .or_else(|| tbl.parse::<u32>().ok())
                    .unwrap_or(254)
                    .to_string();
                run_rule_add(next_pref, &["lookup", &tid])?;
                next_pref += 1;
                run_rule_add(next_pref, &["unreachable"])?;
                next_pref += 1;
            }
            _ => {
                let tbl = r.get("table").map(String::as_str).unwrap_or("main");
                let tid = table_ids
                    .get(tbl)
                    .copied()
                    .or_else(|| tbl.parse::<u32>().ok())
                    .unwrap_or(254)
                    .to_string();
                run_rule_add(next_pref, &["lookup", &tid])?;
                next_pref += 1;
            }
        }
    }
    Ok(())
}

fn ret_output(id: String) -> CommandOutput {
    let mut row = BTreeMap::new();
    row.insert("ret".into(), id);
    CommandOutput {
        text: String::new(),
        rows: vec![row],
    }
}

fn quote_rsc(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c))
        && !s.is_empty()
    {
        s.to_string()
    } else {
        format!(
            "\"{}\"",
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        )
    }
}

fn parse_args(args: &[String]) -> (Vec<String>, BTreeMap<String, String>) {
    let mut pos = Vec::new();
    let mut kv = BTreeMap::new();
    for a in args {
        if let Some((k, v)) = a.split_once('=') {
            kv.insert(k.to_string(), v.to_string());
        } else {
            pos.push(a.clone());
        }
    }
    (pos, kv)
}

/// Shell-like tokenizer supporting double quotes, `[find ...]` bracket expressions, and comments (`#`).
pub fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escape = false;
    let mut bracket_depth: usize = 0;

    for ch in line.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escape = true,
                '"' => {
                    if bracket_depth > 0 {
                        cur.push(ch);
                    }
                    in_quotes = false;
                }
                _ => cur.push(ch),
            }
        } else {
            match ch {
                '#' if cur.is_empty() && bracket_depth == 0 => break,
                '"' => {
                    if bracket_depth > 0 {
                        cur.push(ch);
                    }
                    in_quotes = true;
                }
                '[' => {
                    bracket_depth += 1;
                    cur.push(ch);
                }
                ']' if bracket_depth > 0 => {
                    bracket_depth -= 1;
                    cur.push(ch);
                }
                c if c.is_whitespace() && bracket_depth == 0 => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(ch),
            }
        }
    }
    if in_quotes {
        return Err("unterminated double quote".into());
    }
    if bracket_depth > 0 {
        return Err("unterminated '[' expression".into());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

/// OR-08: Allow only `http://` or `https://` URLs with no leading `-` or control characters.
pub fn validate_http_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(format!("invalid URL '{url}'"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err("only http:// and https:// URLs are allowed".into());
    }
    Ok(())
}

/// OR-09: Reject CR, LF, NUL, and other ASCII control characters in config values to prevent
/// directive injection into rendered daemon configs (OpenVPN, pppd, strongSwan, HAProxy, FRR, nft, tc).
pub fn validate_no_control_chars(key: &str, val: &str) -> Result<(), String> {
    if val
        .bytes()
        .any(|b| b == b'\0' || b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(format!(
            "parameter '{key}' cannot contain newline or control characters"
        ));
    }
    Ok(())
}

/// `/etc/ppp/accel-chap-secrets` is a plain space-delimited, one-line-per-user file
/// (`render_accel_chap_secrets` in `accel_ppp.rs`) with no quoting support at all: `name` and
/// `password` from `ppp/secret` go into it as bare, unescaped columns. A newline in either field
/// starts a brand new, fully attacker-controlled chap-secrets line (a rogue PPPoE account, with
/// its own username/secret/static-IP); a literal space shifts column boundaries within the same
/// line. Reachable with plain `Policy::Write` via `/ppp secret add`/`set` -- no special gate.
fn validate_chap_secrets_field(key: &str, val: &str) -> Result<(), String> {
    validate_no_control_chars(key, val)?;
    if val.contains(' ') {
        return Err(format!(
            "parameter '{key}' cannot contain spaces (accel-ppp chap-secrets has no quoting)"
        ));
    }
    Ok(())
}

/// Tables whose rows only an account with the `policy` permission may change.
fn table_needs_policy(table: &str) -> bool {
    match table {
        "user/active" => false,
        "user" | "container" => true,
        _ => table.starts_with("user/") || table.starts_with("container/"),
    }
}

/// Whether restoring one snapshot over the other would change a policy-protected table.
fn policy_tables_differ(a: &openros_sys::StateSnapshot, b: &openros_sys::StateSnapshot) -> bool {
    let rows = |s: &openros_sys::StateSnapshot, t: &str| {
        s.generic_tables.get(t).cloned().unwrap_or_default()
    };
    a.generic_tables
        .keys()
        .chain(b.generic_tables.keys())
        .any(|t| table_needs_policy(t) && rows(a, t) != rows(b, t))
}

/// Returns true if `key` legitimately accepts multi-line text (scripts, notes, PEM certs, raw configs).
pub fn is_multiline_allowed_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "source"
            | "on-event"
            | "up-script"
            | "down-script"
            | "note"
            | "body"
            | "key"
            | "certificate"
            | "custom-config"
            | "raw-config"
            | "comment"
    )
}

/// OR-10: Strict safe object name (`[A-Za-z0-9._-]`, len 1..=64, no leading `.` or `-`, no `..` or `/`).
pub fn validate_safe_object_name(kind: &str, name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || bytes[0] == b'-'
        || bytes[0] == b'.'
        || name.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "invalid {kind} name '{name}' (allowed: A-Z, a-z, 0-9, '_', '-', '.'; no leading '-' or '..')"
        ));
    }
    Ok(())
}

/// OR-39: Strictly confine a user-supplied file name inside `files_dir`.
/// Rejects absolute paths, `..`, path separators, and symlinks escaping `files_dir`.
pub fn resolve_confined_file_path(
    files_dir: &std::path::Path,
    raw_name: &str,
) -> Result<PathBuf, String> {
    let trimmed = raw_name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!(
            "file path '{raw_name}' must be a plain filename inside the Files directory"
        ));
    }
    let joined = files_dir.join(trimmed);
    if let Ok(canon_dir) = std::fs::canonicalize(files_dir)
        && let Ok(canon_file) = std::fs::canonicalize(&joined)
        && !canon_file.starts_with(&canon_dir)
    {
        return Err(format!(
            "file '{raw_name}' escapes the Files directory via symlink"
        ));
    }
    Ok(joined)
}

/// Whether `name` can be put into a file path without leaving the folder it is joined to.
/// Used where stored names become paths: older releases and restored backups may hold any name.
pub fn is_plain_name(name: &str) -> bool {
    !matches!(name, "." | "..") && !name.contains(['/', '\0'])
}

/// `address` or `address/prefix-length`, IPv4 or IPv6.
fn is_address_or_prefix(value: &str) -> bool {
    let (address, length) = match value.split_once('/') {
        Some((address, length)) => (address, Some(length)),
        None => (value, None),
    };
    let Ok(ip) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    length.is_none_or(|l| l.parse::<u8>().is_ok_and(|l| l <= max))
}

/// Reject a queue target item that looks like an address but is neither a valid one
/// nor the name of an interface.
fn validate_queue_target(target: &str, is_interface: impl Fn(&str) -> bool) -> Result<(), String> {
    for item in target.split(',').map(str::trim) {
        // `<...>` names a dynamic interface; its account name may hold any character.
        let dynamic = item.starts_with('<') && item.ends_with('>');
        let address = item.contains(['/', ':'])
            || item
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-'));
        if !item.is_empty()
            && !dynamic
            && address
            && !is_address_or_prefix(item)
            && !is_interface(item)
        {
            return Err(format!("invalid queue target '{item}'"));
        }
    }
    Ok(())
}

fn validate_generic_fields(table: &str, fields: &BTreeMap<String, String>) -> Result<(), String> {
    for (k, v) in fields {
        if !is_multiline_allowed_key(k) {
            validate_no_control_chars(k, v)?;
        }
    }
    // [security] `("user", "add"/"set")` in the CLI calls `openros_auth::validate_username`
    // directly before ever touching the backend, but that path writes via
    // `self.backend.add_generic(...)` -- the raw backend method, bypassing this function
    // entirely. `add_generic_entry`/`set_generic_entry` (what `PUT/PATCH /rest/generic/user`
    // calls) go through `validate_generic_fields` instead, which never ran this check, so a
    // `name` containing e.g. `:`/`/` (not a control character, so the generic check above
    // doesn't catch it either) passed the generic-REST path straight through. That name is
    // later formatted verbatim into a real `/etc/passwd` line
    // (`"{name}:x:{uid}:1000:OpenROS User:{home_dir}:/bin/openrosd-ssh-shell"`), so an
    // attacker-controlled `:` there splits into extra passwd fields -- UID, GID, home
    // directory, login shell -- of the attacker's own choosing, on the real OS, not just
    // inside the application's own RBAC model.
    if table == "user"
        && let Some(name) = fields.get("name")
    {
        openros_auth::validate_username(name)?;
    }
    // [security] `("ppp/secret", "add"/"set")` in the CLI now validates `name`/`password` via
    // `validate_chap_secrets_field`, but like the `"user"` case above, that happens in the CLI
    // dispatch arm, not here -- so `add_generic_entry`/`set_generic_entry` (what
    // `PUT/PATCH /rest/generic/ppp/secret` calls) need the same check explicitly, since a plain
    // space (not a control character) in either field still shifts columns in the space-
    // delimited, unquoted `accel-chap-secrets` line format.
    if table == "ppp/secret" {
        for key in ["name", "password"] {
            if let Some(v) = fields.get(key) {
                validate_chap_secrets_field(key, v)?;
            }
        }
    }
    if matches!(
        table,
        "certificate"
            | "interface/pppoe-client"
            | "interface/pppoe-server"
            | "interface/ovpn-client"
            | "interface/ovpn-server"
            | "interface/ovpn-server/server"
            | "interface/l2tp-client"
            | "interface/pptp-client"
            | "container"
            | "container/mounts"
    ) && let Some(name) = fields.get("name").filter(|n| !n.is_empty())
    {
        validate_safe_object_name(table, name)?;
    }
    // Interface names of every kind: a generic write stores the row without asking the kernel.
    // Interface lists and WireGuard peers are only labels, not kernel interfaces.
    if (table == "interface" || table.starts_with("interface/"))
        && !matches!(table, "interface/list" | "interface/wireguard/peers")
        && let Some(name) = fields.get("name")
        && !is_plain_name(name)
    {
        return Err(format!(
            "invalid {table} name '{name}': it must not contain a path"
        ));
    }
    if table.starts_with("routing/ospf/")
        && let Some(networks) = fields.get("networks")
    {
        for item in networks.split(',').map(str::trim) {
            if !item.is_empty() && !(item.contains('/') && is_address_or_prefix(item)) {
                return Err(format!(
                    "invalid OSPF network '{item}': expected address/prefix"
                ));
            }
        }
    }
    if table == "tool/proxy-lb" || table.starts_with("tool/proxy-lb/") {
        proxy_lb::validate_fields(fields)?;
    }
    if table == "container/mounts"
        && let Some(src) = fields.get("src").filter(|s| !s.is_empty())
    {
        container::validate_mount_src(src, std::path::Path::new("/rw/containers"))?;
    }
    Ok(())
}

/// Replace every credential in `tables`, for rendering configuration that an account without
/// `Policy::Sensitive` may read.
pub fn mask_secret_values(tables: &mut BTreeMap<String, Vec<BTreeMap<String, String>>>) {
    for row in tables.values_mut().flatten() {
        for (key, value) in row.iter_mut() {
            if is_secret_param_key(key) && !value.is_empty() {
                *value = "***".into();
            }
        }
    }
}

/// Columns that hold secrets only in one menu, so their name alone does not tell.
/// Container environment values are where images expect passwords and tokens.
pub fn is_secret_column(path: &str, key: &str) -> bool {
    is_secret_param_key(key) || (path == "container/envs" && key == "value")
}

/// Returns true if `key` names a credential-shaped field (password, PSK, private key, API
/// token, etc.) that must never be echoed back in a read response -- only ever written.
pub fn is_secret_param_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    // A public key is not a secret, although it ends like the private ones.
    if k.ends_with("public-key") {
        return false;
    }
    matches!(
        k.as_str(),
        "password"
            | "secret"
            | "secrets"
            | "shared-secret"
            | "pre-shared-key"
            | "preshared-key"
            | "private-key"
            | "passphrase"
            | "private-password"
            | "community"
            | "snmp-community"
            | "wpa-pre-shared-key"
            | "wpa2-pre-shared-key"
            | "authentication-password"
            | "encryption-password"
            | "auth-password"
            | "enc-password"
            | "key"
            | "token"
            | "api-key"
            | "psk"
            | "cak"
    ) || k.ends_with("-password")
        || k.ends_with("-secret")
        || k.ends_with("-key")
        || k.ends_with("passphrase")
}

fn redact_embedded_secrets(value: &str) -> String {
    value
        .split_whitespace()
        .map(|part| {
            let trimmed = part.trim_end_matches(';');
            let trailing_semi = if part.len() > trimmed.len() { ";" } else { "" };
            if let Some((k, _)) = trimmed.split_once('=')
                && is_secret_param_key(k)
            {
                format!("{k}=***{trailing_semi}")
            } else {
                part.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Redact sensitive parameter values (passwords, PSKs, secrets, private keys) before recording
/// an executed CLI line in `/log` so read-only users and remote syslog cannot recover secrets.
/// Also masks embedded secrets inside quoted script parameters (`on-event=...`, `up-script=...`,
/// `down-script=...`, `source=...`).
fn redact_command_secrets(menu_path: &str, line: &str) -> String {
    let Ok(tokens) = tokenize(line) else {
        // Fallback line-level scan if quotes are malformed
        return redact_embedded_secrets(line);
    };
    tokens
        .into_iter()
        .map(|tok| {
            if let Some((k, v)) = tok.split_once('=') {
                if is_secret_column(menu_path, k) {
                    format!("{k}=***")
                } else {
                    let clean_v = if v.contains('=') {
                        redact_embedded_secrets(v)
                    } else {
                        v.to_string()
                    };
                    if clean_v.contains(' ') {
                        format!("\"{k}={clean_v}\"")
                    } else {
                        format!("{k}={clean_v}")
                    }
                }
            } else if tok.contains(' ') {
                format!("\"{tok}\"")
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Check whether `peer` matches a single IP address or CIDR prefix (IPv4 or IPv6,
/// automatically unwrapping IPv4-mapped IPv6 `::ffff:a.b.c.d` addresses).
pub fn peer_ip_matches_cidr(peer: std::net::IpAddr, cidr: &str) -> bool {
    let cidr = cidr.trim();
    if cidr.is_empty() || cidr == "0.0.0.0/0" || cidr == "::/0" {
        return true;
    }
    let peer = match peer {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        other => other,
    };
    let (net_str, prefix_opt) = match cidr.split_once('/') {
        Some((n, p)) => (n.trim(), Some(p.trim())),
        None => (cidr, None),
    };
    let Ok(net_ip) = net_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    match (peer, net_ip) {
        (std::net::IpAddr::V4(p4), std::net::IpAddr::V4(n4)) => {
            let prefix: u32 = match prefix_opt {
                Some(ps) => match ps.parse::<u32>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX.checked_shl(32 - prefix).unwrap_or(0)
            };
            (u32::from(p4) & mask) == (u32::from(n4) & mask)
        }
        (std::net::IpAddr::V6(p6), std::net::IpAddr::V6(n6)) => {
            let prefix: u32 = match prefix_opt {
                Some(ps) => match ps.parse::<u32>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX.checked_shl(128 - prefix).unwrap_or(0)
            };
            (u128::from(p6) & mask) == (u128::from(n6) & mask)
        }
        _ => false,
    }
}

/// Shared `/ip service` access-control check for all management listeners (`winbox`, `api`,
/// `api-ssl`, `www`, `www-ssl`, `ssh`).
/// Returns `false` if the service is disabled or if `address=` is configured and `peer` is not
/// in any of the allowed CIDRs/IPs. Loopback peers are always permitted.
pub fn service_allows_peer(
    services: &[BTreeMap<String, String>],
    service_name: &str,
    peer: std::net::IpAddr,
) -> bool {
    if peer.is_loopback() {
        return true;
    }
    let Some(row) = services
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(service_name))
    else {
        return true;
    };
    if row.get("disabled").map(String::as_str) == Some("yes") {
        return false;
    }
    let addr_raw = row.get("address").map(String::as_str).unwrap_or("").trim();
    if addr_raw.is_empty() {
        return true;
    }
    let cidrs: Vec<&str> = addr_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if cidrs.is_empty() {
        return true;
    }
    cidrs.iter().any(|c| peer_ip_matches_cidr(peer, c))
}

/// Operator opt-in for plaintext management listeners on non-loopback networks:
/// `OPENROS_ALLOW_INSECURE_LAN=1` or the persistent `allow-insecure-lan` marker. The one-boot
/// `bootstrap-open` marker of the init script only counts for older configurations.
pub fn insecure_lan_allowed(tls_only: bool) -> bool {
    std::env::var("OPENROS_ALLOW_INSECURE_LAN").as_deref() == Ok("1")
        || std::path::Path::new("/rw/etc/openros/allow-insecure-lan").exists()
        || (!tls_only && std::path::Path::new("/rw/etc/openros/bootstrap-open").exists())
}

/// Gate for the unencrypted `www` and `api` listeners (WinBox encrypts its own sessions).
/// Non-loopback peers need an opt-in or a `/ip service <name> address=` list, which
/// `service_allows_peer` has already matched. With `tls_only` (new or reset router) the
/// factory value `0.0.0.0/0` is not such a list.
pub fn plaintext_lan_allowed(
    services: &[BTreeMap<String, String>],
    service_name: &str,
    peer: std::net::IpAddr,
    tls_only: bool,
) -> bool {
    if peer.is_loopback() || insecure_lan_allowed(tls_only) {
        return true;
    }
    services
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(service_name))
        .and_then(|r| r.get("address"))
        .map(|a| a.trim())
        .is_some_and(|a| !a.is_empty() && !(tls_only && a == "0.0.0.0/0"))
}

/// Where a router keeps the certificate and key made for it, or installed by its administrator.
const DEVICE_TLS_DIR: &str = "/rw/etc/openros";

/// Write `webfig.crt` and `webfig.key` into `dir` unless either is already there: what is there
/// may be the administrator's and is never replaced. A key shipped inside an image lives in
/// `/etc/openros` and does not count.
fn make_self_signed(dir: &std::path::Path) -> Result<(), String> {
    let (cert, key) = (dir.join("webfig.crt"), dir.join("webfig.key"));
    let (new_cert, new_key) = (dir.join("webfig.crt.new"), dir.join("webfig.key.new"));
    let present = |p: &std::path::Path| std::fs::symlink_metadata(p).is_ok();
    // Power was lost between the two renames of an earlier start.
    if present(&key) && !present(&cert) && present(&new_cert) {
        return std::fs::rename(&new_cert, &cert).map_err(|e| e.to_string());
    }
    if present(&cert) || present(&key) {
        return Ok(());
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&new_cert);
    let _ = std::fs::remove_file(&new_key);
    // The key file exists with its final mode before openssl writes into it.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(&new_key).map_err(|e| e.to_string())?;

    // No config file (not every image has one), and a lifetime long enough that a clock still
    // at its epoch on first boot gives a certificate that is valid once the time is set.
    let mut child = std::process::Command::new("openssl")
        .env("OPENSSL_CONF", "/dev/null")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "36500",
        ])
        .args(["-subj", "/CN=OpenROS-Rust"])
        .args(["-addext", "basicConstraints=critical,CA:TRUE"])
        .arg("-keyout")
        .arg(&new_key)
        .arg("-out")
        .arg(&new_cert)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("openssl: {e}"))?;
    let mut waited = 0;
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if waited >= 600 => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("openssl did not finish".into());
            }
            None => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
        waited += 1;
    };
    if !status.success() {
        let _ = std::fs::remove_file(&new_cert);
        let _ = std::fs::remove_file(&new_key);
        return Err(format!("openssl: {status}"));
    }
    // On disk before they get their names: after a power cut an empty file would count as there.
    for path in [&new_key, &new_cert] {
        std::fs::File::open(path)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
    }
    std::fs::rename(&new_key, &key).map_err(|e| e.to_string())?;
    std::fs::rename(&new_cert, &cert).map_err(|e| e.to_string())
}

pub fn protect_user_credentials(username: &str, fields: &mut BTreeMap<String, String>) {
    if let Some(raw_pw) = fields.get("password").cloned() {
        let was_hashed = openros_auth::is_stored_password_hash(&raw_pw);
        let was_locked = openros_auth::is_locked_password(&raw_pw);
        let (stored_hash, verifier_opt) = openros_auth::prepare_user_credentials(username, &raw_pw);
        fields.insert("password".into(), stored_hash);
        if let Some(verifier) = verifier_opt {
            fields.insert("winbox-verifier".into(), verifier);
        } else if was_locked || raw_pw.is_empty() {
            fields.remove("winbox-verifier");
        }
        if was_locked || raw_pw.is_empty() {
            // `*` disables SSH password login while still allowing SSH public-key authentication.
            fields.insert("ssh-hash".into(), "*".into());
        } else if was_hashed {
            if openros_auth::is_crypt_hash(&raw_pw) {
                fields.insert("ssh-hash".into(), raw_pw);
            }
        } else {
            fields.insert(
                "ssh-hash".into(),
                openros_auth::hash_linux_sha512_crypt(&raw_pw),
            );
        }
    }
}

/// Return the persistent installation software ID used by `/system license print`.
pub fn system_software_id() -> String {
    const PERSIST_PATH: &str = "/rw/etc/openros/software-id";
    if let Ok(saved) = std::fs::read_to_string(PERSIST_PATH) {
        let trimmed = saved.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let raw = std::fs::read_to_string("/etc/machine-id")
        .or_else(|_| std::fs::read_to_string("/var/lib/dbus/machine-id"))
        .unwrap_or_default();
    let hex: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(8)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let id = if hex.len() == 8 {
        format!("OROS-{}-{}", &hex[0..4], &hex[4..8])
    } else {
        // Fallback: derive a deterministic ID from the first non-loopback NIC MAC, else /dev/urandom
        let mut seed: Vec<u8> = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
            let mut names: Vec<String> = rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n != "lo")
                .collect();
            names.sort();
            for n in names {
                if let Ok(mac) = std::fs::read_to_string(format!("/sys/class/net/{n}/address")) {
                    let m = mac.trim();
                    if !m.is_empty() && m != "00:00:00:00:00:00" {
                        seed.extend_from_slice(m.as_bytes());
                        break;
                    }
                }
            }
        }
        if seed.is_empty() {
            use std::io::Read;
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                let mut buf = [0u8; 8];
                if f.read_exact(&mut buf).is_ok() {
                    seed.extend_from_slice(&buf);
                }
            }
        }
        if seed.is_empty() {
            "OROS-0000-0000".to_string()
        } else {
            use sha2::Digest;
            let digest = sha2::Sha256::digest(&seed);
            format!(
                "OROS-{:02X}{:02X}-{:02X}{:02X}",
                digest[0], digest[1], digest[2], digest[3]
            )
        }
    };
    if id != "OROS-0000-0000" && std::path::Path::new("/rw/etc/openros").is_dir() {
        let _ = std::fs::write(PERSIST_PATH, format!("{id}\n"));
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_firewall_rule_needs_a_name_that_resolves() {
        let mut engine = Engine::new(openros_sys::MockBackend::new());
        for command in [
            "/ip firewall filter add chain=input src-address=nowhere.invalid action=drop",
            "/ipv6 firewall filter add chain=input src-address=!nowhere.invalid action=drop",
        ] {
            let err = engine.execute(command, "admin").unwrap_err();
            assert!(err.starts_with("host name does not resolve"), "{err}");
        }
        engine
            .backend_mut()
            .add_generic(
                "ipv6/firewall/filter",
                BTreeMap::from([
                    ("chain".to_string(), "input".to_string()),
                    ("src-address".to_string(), "nowhere.invalid".to_string()),
                ]),
            )
            .unwrap();
        let fields = BTreeMap::from([("dst-address".to_string(), "nowhere.invalid".to_string())]);
        let err = engine
            .add_generic_entry("ipv6/firewall/filter", fields.clone())
            .unwrap_err();
        assert!(err.starts_with("host name does not resolve"), "{err}");
        let err = engine
            .set_generic_entry("ip/firewall/filter", "*1", fields)
            .unwrap_err();
        assert!(err.starts_with("host name does not resolve"), "{err}");
        openros_firewall::render_nftables(&engine.backend().snapshot()).unwrap();
        let out = engine
            .execute("/ipv6 firewall filter print", "admin")
            .unwrap();
        assert!(
            out.rows.iter().any(|r| r.contains_key("invalid")),
            "{}",
            out.text
        );
        engine
            .execute(
                "/ip firewall filter add chain=input src-address=localhost action=drop",
                "admin",
            )
            .unwrap();
    }

    #[test]
    fn forwarding_waits_for_a_loaded_firewall() {
        let root = std::env::temp_dir().join(format!("openros-forward-{}", std::process::id()));
        std::fs::create_dir_all(root.join("ipv4")).unwrap();
        std::fs::create_dir_all(root.join("ipv6/conf/all")).unwrap();
        let v4 = root.join("ipv4/ip_forward");
        let v6 = root.join("ipv6/conf/all/forwarding");
        let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap().trim().to_string();
        std::fs::write(&v4, "0\n").unwrap();
        std::fs::write(&v6, "0\n").unwrap();
        let mut engine = Engine::new(openros_sys::MockBackend::new());
        let snap = engine.backend().snapshot();

        apply_forwarding_at(&snap, &root, || false);
        assert_eq!((read(&v4), read(&v6)), ("0".into(), "0".into()));
        apply_forwarding_at(&snap, &root, || true);
        assert_eq!((read(&v4), read(&v6)), ("1".into(), "1".into()));

        engine
            .execute("/ip settings set ip-forward=no", "admin")
            .unwrap();
        apply_forwarding_at(&engine.backend().snapshot(), &root, || true);
        assert_eq!((read(&v4), read(&v6)), ("0".into(), "1".into()));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn ppp_row(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn openvpn_logins_need_a_password() {
        let mut users = String::new();
        push_ovpn_user(&mut users, "tanpa", "");
        push_ovpn_user(&mut users, "budi", "rahasia-uji");
        assert_eq!(users, "budi:rahasia-uji\n");
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_are_private_even_when_replacing_a_world_readable_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openros-secret-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        // A file left world-readable by an older version must be tightened
        // before the new secret lands in it, not left as it was found.
        let existing = dir.join("users");
        std::fs::write(&existing, "lama:rahasia\n").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_secret_file(&existing, "budi:rahasia-uji\n").unwrap();
        assert_eq!(mode(&existing), 0o600);
        assert_eq!(
            std::fs::read_to_string(&existing).unwrap(),
            "budi:rahasia-uji\n"
        );

        let fresh = dir.join("clients.conf");
        write_secret_file(&fresh, "secret = \"rahasia-uji\"\n").unwrap();
        assert_eq!(mode(&fresh), 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Split a line the way pppd reads words: blanks separate, quotes group, `\` escapes.
    fn pppd_words(line: &str) -> Vec<String> {
        let (mut words, mut word, mut quoted, mut open) = (Vec::new(), String::new(), false, false);
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    word.extend(chars.next());
                    open = true;
                }
                '"' => {
                    quoted = !quoted;
                    open = true;
                }
                c if c.is_whitespace() && !quoted => {
                    if open {
                        words.push(std::mem::take(&mut word));
                    }
                    open = false;
                }
                c => {
                    word.push(c);
                    open = true;
                }
            }
        }
        if open {
            words.push(word);
        }
        words
    }

    #[cfg(unix)]
    #[test]
    fn device_certificate_is_private_and_never_replaces_one_already_there() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openros-own-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        make_self_signed(&dir).unwrap();
        let key = dir.join("webfig.key");
        let mode = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let first = std::fs::read(&key).unwrap();
        make_self_signed(&dir).unwrap();
        assert_eq!(std::fs::read(&key).unwrap(), first);

        // An administrator's certificate waiting for its key stays as it is.
        std::fs::remove_file(&key).unwrap();
        std::fs::write(dir.join("webfig.crt"), "mine").unwrap();
        make_self_signed(&dir).unwrap();
        assert!(!key.exists());
        assert_eq!(std::fs::read(dir.join("webfig.crt")).unwrap(), b"mine");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsafe_interface_names_and_malformed_addresses_are_not_stored() {
        let mut engine = Engine::new(MockBackend::new());
        let row = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
        for table in ["interface/bridge", "interface/vlan", "interface/gre"] {
            for name in ["../../x", "a/2", ".."] {
                let r = engine.add_generic_entry(table, row("name", name));
                assert!(r.is_err(), "{table} {name}");
            }
        }
        engine
            .add_generic_entry("interface/bridge", row("name", "wan@isp"))
            .unwrap();
        for target in ["10.0.0.999/24", "10.0.0.0/33", "300.1.1.1", "lan/24"] {
            let r = engine.add_generic_entry("queue/simple", row("target", target));
            assert!(r.is_err(), "{target}");
            let cmd = format!("/queue simple add name=bad target={target}");
            assert!(engine.execute(&cmd, "admin").is_err(), "{cmd}");
        }
        engine
            .add_generic_entry(
                "queue/simple",
                row("target", "10.0.0.0/24,2001:db8::/64,ether1.10,<pppoe-a>"),
            )
            .unwrap();
        // Lists and peers are labels, so a path character is fine there.
        for table in ["interface/list", "interface/wireguard/peers"] {
            engine
                .add_generic_entry(table, row("name", "Kantor A/B"))
                .unwrap();
            let r = engine.add_generic_entry(table, row("name", "a\rb"));
            assert!(r.is_err(), "{table}");
        }
        // An existing interface is a valid target even when it looks like an address.
        let numbered = "/queue simple add name=num target=100";
        assert!(engine.execute(numbered, "admin").is_err());
        engine
            .execute("/interface bridge add name=100", "admin")
            .unwrap();
        engine.execute(numbered, "admin").unwrap();
        engine
            .add_generic_entry("queue/simple", row("target", "<pppoe-kantor/2>"))
            .unwrap();
        let ospf = "routing/ospf/interface-template";
        for networks in ["abc", "10.0.0.1", "10.0.0.0/24,10.1.0.0/40"] {
            let r = engine.add_generic_entry(ospf, row("networks", networks));
            assert!(r.is_err(), "{networks}");
        }
        engine
            .add_generic_entry(ospf, row("networks", "10.0.0.0/24, 10.1.0.0/16"))
            .unwrap();
    }

    #[test]
    fn singleton_writes_reject_control_characters() {
        let mut engine = Engine::new(MockBackend::new());
        let row =
            |value: &str| BTreeMap::from([("timeout-connect".to_string(), value.to_string())]);
        // Both a table without a row and one that already has it.
        for _ in 0..2 {
            let bad = row("5s\nglobal");
            assert!(engine.set_generic_singleton("tool/proxy-lb", bad).is_err());
            engine
                .set_generic_singleton("tool/proxy-lb", row("5s"))
                .unwrap();
        }
        let note = BTreeMap::from([("note".to_string(), "two\nlines".to_string())]);
        engine.set_generic_singleton("system/note", note).unwrap();
    }

    #[test]
    fn loading_an_old_fixed_password_backup_says_which_password_to_use() {
        let dir = std::env::temp_dir().join(format!("openros-old-backup-{}", std::process::id()));
        let mut engine = Engine::new(MockBackend::new());
        engine.set_files_dir(dir.clone());
        let save = "/system backup save name=old password=openros-device-key";
        engine.execute(save, "admin").unwrap();

        let err = engine
            .execute("/system backup load name=old", "admin")
            .unwrap_err();
        assert!(err.contains("password=openros-device-key"), "{err}");
        let load = "/system backup load name=old password=openros-device-key";
        engine.execute(load, "admin").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changing_software_needs_the_policy_right() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/user add name=wr group=write password=Wr-pass-123",
                "admin",
            )
            .unwrap();
        for cmd in [
            "/system package apply-changes",
            "/system package uninstall numbers=0",
            "/system package disable numbers=0",
            "/system package downgrade",
            "/system package update set channel=testing",
            "/system package update download",
            "/system package update install",
        ] {
            let err = engine.execute(cmd, "wr").unwrap_err();
            assert!(err.contains("requires policy"), "{cmd}: {err}");
        }
        engine.execute("/system package print", "wr").unwrap();
        engine
            .execute("/system package update print", "wr")
            .unwrap();
    }

    #[test]
    fn ppp_values_stay_single_words() {
        for value in [
            "plain",
            "with space",
            "say \"hi\"",
            "back\\slash\\",
            "#hash # inside",
            "a\" * -- x \"",
        ] {
            assert_eq!(
                pppd_words(&ppp_secret_line(value, "*", value, "*")),
                [value, "*", value, "*"],
                "{value:?}"
            );
            let header = pppoe_peer_header(&ppp_row(&[("user", value), ("service-name", value)]));
            for key in ["user ", "rp_pppoe_service "] {
                let line = header.lines().find(|l| l.starts_with(key)).unwrap();
                assert_eq!(pppd_words(line), [key.trim_end(), value], "{value:?}");
            }
        }
    }

    #[test]
    fn pppoe_server_values_cannot_leave_their_quoting() {
        assert!(pppoe_server_is_writable(&ppp_row(&[
            ("interface", "ether1.100"),
            ("service-name", "My ISP \"fast\" $5; #1"),
        ])));
        for (key, bad) in [
            ("service-name", "a'b"),
            ("service-name", "a\nb"),
            ("interface", "eth0;x"),
            ("interface", "eth0 x"),
            ("interface", "$(x)"),
        ] {
            assert!(
                !pppoe_server_is_writable(&ppp_row(&[(key, bad)])),
                "{key}={bad:?}"
            );
        }
    }

    #[test]
    fn ppp_unquoted_values_cannot_add_options() {
        assert!(pppoe_client_is_writable(&ppp_row(&[
            ("name", "pppoe-out1"),
            ("interface", "ether1.100"),
        ])));
        for bad in ["ether1 debug", "ether1\tdebug", "#x", "a\"b", "a\\", ""] {
            for key in ["name", "interface"] {
                assert!(
                    !pppoe_client_is_writable(&ppp_row(&[(key, bad)])),
                    "{key}={bad:?}"
                );
            }
        }
        let row = ppp_row(&[
            ("max-mtu", "1400"),
            ("max-mru", "1400 debug"),
            ("keepalive-timeout", "20s"),
        ]);
        assert_eq!(ppp_number(&row, "max-mtu", 1450), 1400);
        assert_eq!(ppp_number(&row, "max-mru", 1450), 1450);
        assert_eq!(ppp_number(&row, "keepalive-timeout", 30), 20);
    }
    use openros_sys::MockBackend;
    use openros_sys::ethtool_sfp::{SfpDiagnostics, SfpLaneDiagnostics};

    #[test]
    fn bgp_session_commands_resolve_and_fail_cleanly_without_bird() {
        let mut engine = Engine::new(MockBackend::new());
        // `print` works, with the UPTIME header, and `find` returns no ids.
        let out = engine
            .execute("/routing/bgp/session print", "admin")
            .unwrap();
        assert!(out.text.contains("UPTIME"), "{}", out.text);
        assert!(out.rows.is_empty());
        let found = engine
            .execute("/routing/bgp/session find state=established", "admin")
            .unwrap();
        assert_eq!(found.text.trim(), "");
        // Actions on all sessions are a no-op when there is none; a named one does not exist.
        for verb in ["clear", "refresh", "resend"] {
            let all = engine
                .execute(&format!("/routing/bgp/session {verb}"), "admin")
                .unwrap();
            assert!(all.text.is_empty(), "{verb}: {}", all.text);
            let err = engine
                .execute(&format!("/routing/bgp/session {verb} bgp1"), "admin")
                .unwrap_err();
            assert!(err.contains("no such item (bgp1)"), "{verb}: {err}");
        }
        // Verbs RouterOS lists but BIRD 3 cannot do are refused, not silently ignored.
        assert!(
            engine
                .execute("/routing/bgp/session stop", "admin")
                .is_err()
        );
        // The `?` help names the commands that work.
        engine.execute("/routing/bgp/session", "admin").unwrap();
        let help = engine.execute("?", "admin").unwrap().text;
        assert!(
            help.contains("print, find, clear, refresh, resend"),
            "{help}"
        );
    }

    #[test]
    fn factory_service_address_opens_plaintext_only_on_older_configurations() {
        let peer: std::net::IpAddr = "192.0.2.9".parse().unwrap();
        let row = |address: &str| {
            vec![BTreeMap::from([
                ("name".to_string(), "www".to_string()),
                ("address".to_string(), address.to_string()),
            ])]
        };
        assert!(Engine::new(MockBackend::new()).management_tls_only());
        assert!(!plaintext_lan_allowed(&row("0.0.0.0/0"), "www", peer, true));
        assert!(plaintext_lan_allowed(
            &row("192.0.2.0/24"),
            "www",
            peer,
            true
        ));
        assert!(plaintext_lan_allowed(&row("0.0.0.0/0"), "www", peer, false));
        let old = serde_json::to_value(openros_sys::MockBackend::new().snapshot()).unwrap();
        let mut old = old.as_object().unwrap().clone();
        old.remove("management_tls_only");
        let old: openros_sys::StateSnapshot = serde_json::from_value(old.into()).unwrap();
        assert!(!old.management_tls_only);
    }

    #[test]
    fn abbreviated_commands_and_safe_mode_rollback() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/sys id set name=lab-rust", "admin")
            .unwrap();
        assert_eq!(engine.identity(), "lab-rust");

        engine.execute("safe-mode take", "admin").unwrap();
        assert!(engine.safe_mode_active());

        engine
            .execute("/sys id set name=temporary", "admin")
            .unwrap();
        engine
            .execute(
                "/ip add add interface=ether1 address=192.168.88.1/24",
                "admin",
            )
            .unwrap();
        assert_eq!(engine.identity(), "temporary");
        assert_eq!(engine.backend().list_addresses().len(), 1);

        engine.execute("safe-mode rollback", "admin").unwrap();
        assert!(!engine.safe_mode_active());
        assert_eq!(engine.identity(), "lab-rust");
        assert_eq!(engine.backend().list_addresses().len(), 0);
    }

    #[test]
    fn safe_mode_rollback_by_write_user_keeps_account_changes() {
        let mut engine = Engine::new(MockBackend::new());
        for line in [
            "/user add name=noc group=write password=Noc-pass-1",
            "/user add name=ops group=full password=Ops-pass-1",
        ] {
            engine.execute(line, "admin").unwrap();
        }
        let disabled = |e: &Engine<MockBackend>| {
            e.backend()
                .list_generic("user")
                .into_iter()
                .find(|r| r.get("name").map(String::as_str) == Some("ops"))
                .and_then(|r| r.get("disabled").cloned())
        };
        for by_disconnect in [false, true] {
            engine.execute("safe-mode take", "noc").unwrap();
            let id = engine
                .backend()
                .list_generic("user")
                .into_iter()
                .find(|r| r.get("name").map(String::as_str) == Some("ops"))
                .and_then(|r| r.get(".id").cloned())
                .unwrap();
            // The user windows of WebFig and WinBox write through this path.
            let patch = BTreeMap::from([("disabled".to_string(), "yes".to_string())]);
            engine.set_generic_entry("user", &id, patch).unwrap();
            if by_disconnect {
                assert!(engine.rollback_safe_mode_if_owner("noc"));
            } else {
                engine.execute("safe-mode rollback", "noc").unwrap();
            }
            assert_eq!(disabled(&engine).as_deref(), Some("yes"));
        }
    }

    /// An engine with a `write` account and one SSH key, and the key's row id.
    fn engine_with_ssh_key() -> (Engine<MockBackend>, String) {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/user add name=noc group=write password=Noc-pass-1",
                "admin",
            )
            .unwrap();
        let key = BTreeMap::from([
            ("name".to_string(), "old-laptop".to_string()),
            ("user".to_string(), "admin".to_string()),
            ("key".to_string(), "ssh-ed25519 AAAA".to_string()),
        ]);
        let id = engine.add_generic_entry("user/ssh-keys", key).unwrap();
        (engine, id)
    }

    fn rows_in(engine: &Engine<MockBackend>, table: &str) -> usize {
        engine.backend().list_generic(table).len()
    }

    #[test]
    fn safe_mode_rollback_by_write_user_keeps_protected_tables() {
        for by_disconnect in [false, true] {
            let (mut engine, key) = engine_with_ssh_key();
            engine.execute("safe-mode take", "noc").unwrap();
            engine
                .execute("/ip pool add name=p1 ranges=10.9.0.2-10.9.0.9", "noc")
                .unwrap();
            // The user windows of WebFig and WinBox write through these paths.
            engine.remove_generic_entry("user/ssh-keys", &key).unwrap();
            let noc = engine
                .backend()
                .list_generic("user")
                .into_iter()
                .find(|r| r.get("name").map(String::as_str) == Some("noc"))
                .and_then(|r| r.get(".id").cloned())
                .unwrap();
            let off = BTreeMap::from([("disabled".to_string(), "yes".to_string())]);
            engine.set_generic_entry("user", &noc, off).unwrap();
            // A table that the saved state does not have at all.
            let env = BTreeMap::from([("name".to_string(), "e1".to_string())]);
            engine.add_generic_entry("container/envs", env).unwrap();
            if by_disconnect {
                assert!(engine.rollback_safe_mode_if_owner("noc"));
            } else {
                engine.execute("safe-mode rollback", "admin").unwrap();
            }
            assert_eq!(rows_in(&engine, "user/ssh-keys"), 0);
            assert_eq!(rows_in(&engine, "container/envs"), 1);
            assert!(engine.backend().list_generic("user").iter().any(|r| {
                r.get("name").map(String::as_str) == Some("noc")
                    && r.get("disabled").map(String::as_str) == Some("yes")
            }));
            // Everything else is restored as before.
            assert_eq!(rows_in(&engine, "ip/pool"), 0);
        }
    }

    #[test]
    fn write_user_cannot_undo_or_redo_protected_tables() {
        let (mut engine, key) = engine_with_ssh_key();
        let pool = "/ip pool add name=p1 ranges=10.9.0.2-10.9.0.9";
        engine.execute(pool, "noc").unwrap();
        engine.remove_generic_entry("user/ssh-keys", &key).unwrap();
        let denied = engine.execute("/undo", "noc").unwrap_err();
        assert!(denied.contains("requires policy"), "{denied}");
        assert_eq!(rows_in(&engine, "user/ssh-keys"), 0);

        // The same for redo: the key is removed after `noc` undid a change of its own.
        let (mut engine, key) = engine_with_ssh_key();
        engine.execute(pool, "noc").unwrap();
        engine.execute("/undo", "noc").unwrap();
        engine.remove_generic_entry("user/ssh-keys", &key).unwrap();
        let denied = engine.execute("/redo", "noc").unwrap_err();
        assert!(denied.contains("requires policy"), "{denied}");
        assert_eq!(rows_in(&engine, "user/ssh-keys"), 0);

        // An ordinary change can still be undone by the `write` account.
        engine
            .execute(pool.replace("p1", "p2").as_str(), "noc")
            .unwrap();
        engine.execute("/undo", "noc").unwrap();
    }

    #[test]
    fn l2tp_server_print_hides_ipsec_secret_without_sensitive() {
        let mut engine = Engine::new(MockBackend::new());
        for line in [
            "/user add name=writer group=write password=WriterPass!1",
            "/interface l2tp-server server set enabled=yes use-ipsec=yes ipsec-secret=L2tpPskSecret99",
        ] {
            engine.execute(line, "admin").unwrap();
        }
        for verb in [
            "print",
            "print detail",
            "print where ipsec-secret=L2tpPskSecret99",
        ] {
            let line = format!("/interface l2tp-server server {verb}");
            let full = engine.execute(&line, "admin").unwrap();
            assert!(
                full.text.contains("L2tpPskSecret99"),
                "{line}: {}",
                full.text
            );
            // A refused filter on the secret column is just as good.
            let out = match engine.execute(&line, "writer") {
                Ok(out) => out,
                Err(e) => {
                    assert!(e.contains("not enough permissions"), "{line}: {e}");
                    continue;
                }
            };
            assert!(
                !out.text.contains("L2tpPskSecret99"),
                "{line}: {}",
                out.text
            );
            assert!(
                out.rows
                    .iter()
                    .all(|r| r.values().all(|v| v != "L2tpPskSecret99")),
                "{line}: secret in rows"
            );
        }
        let out = engine
            .execute("/interface l2tp-server server print", "writer")
            .unwrap();
        assert!(out.text.contains("use-ipsec: yes"), "{}", out.text);
    }

    #[test]
    fn hotspot_user_add_rejects_duplicate_empty_and_unknown_property() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/ip hotspot user add name=voucher1 password=secret profile=default",
                "admin",
            )
            .unwrap();
        let dup = engine
            .execute("/ip hotspot user add name=voucher1 password=other", "admin")
            .unwrap_err();
        assert!(dup.contains("already exists"), "{dup}");
        let empty = engine
            .execute("/ip hotspot user add name= password=secret", "admin")
            .unwrap_err();
        assert!(empty.contains("missing parameter 'name'"), "{empty}");
        let missing = engine
            .execute("/ip hotspot user add password=secret", "admin")
            .unwrap_err();
        assert!(missing.contains("missing parameter 'name'"), "{missing}");
        let bogus = engine
            .execute("/ip hotspot user add name=voucher2 bogus-attr=xyz", "admin")
            .unwrap_err();
        assert!(bogus.contains("unknown property 'bogus-attr'"), "{bogus}");
        // Valid add still works and only valid rows were stored.
        engine
            .execute(
                "/ip hotspot user add name=voucher2 password=secret limit-uptime=1h",
                "admin",
            )
            .unwrap();
        let names: Vec<String> = engine
            .backend()
            .list_generic(hotspot::HS_USERS)
            .iter()
            .filter_map(|u| u.get("name").cloned())
            .collect();
        assert_eq!(names, vec!["voucher1".to_string(), "voucher2".to_string()]);
    }

    #[test]
    fn hotspot_user_set_rejects_rename_to_duplicate_empty_and_unknown_property() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/ip hotspot user add name=alice password=secret", "admin")
            .unwrap();
        engine
            .execute("/ip hotspot user add name=bob password=secret", "admin")
            .unwrap();
        let bob_id = engine
            .backend()
            .list_generic(hotspot::HS_USERS)
            .iter()
            .find(|u| u.get("name").map(String::as_str) == Some("bob"))
            .and_then(|u| u.get(".id").cloned())
            .unwrap();
        let dup = engine
            .execute(
                &format!("/ip hotspot user set numbers={bob_id} name=alice"),
                "admin",
            )
            .unwrap_err();
        assert!(dup.contains("already exists"), "{dup}");
        let empty = engine
            .execute(
                &format!("/ip hotspot user set numbers={bob_id} name="),
                "admin",
            )
            .unwrap_err();
        assert!(empty.contains("missing parameter 'name'"), "{empty}");
        let bogus = engine
            .execute(
                &format!("/ip hotspot user set numbers={bob_id} bogus-attr=xyz"),
                "admin",
            )
            .unwrap_err();
        assert!(bogus.contains("unknown property 'bogus-attr'"), "{bogus}");
        // Renaming to a fresh name and keeping the same name both still work.
        engine
            .execute(
                &format!("/ip hotspot user set numbers={bob_id} name=bobby"),
                "admin",
            )
            .unwrap();
        engine
            .execute(
                &format!("/ip hotspot user set numbers={bob_id} name=bobby disabled=yes"),
                "admin",
            )
            .unwrap();
    }

    #[test]
    fn firewall_and_export_work() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/ip fi na add chain=srcnat out-interface=ether1 action=masquerade comment=\"WAN NAT\"",
                "admin",
            )
            .unwrap();
        engine.execute("/ip fi na disable 0", "admin").unwrap();
        let exported = engine.execute("/export", "admin").unwrap().text;
        assert!(exported.contains("/ip firewall nat"));
        assert!(exported.contains("action=masquerade"));
        assert!(exported.contains("disabled=yes"));
        assert!(exported.contains("comment=\"WAN NAT\""));
    }

    #[test]
    fn ethernet_monitor_reports_link_fields_and_skips_sfp_section_without_a_module() {
        // MockBackend's `read_sfp_diagnostics` default (inherited from the
        // `SystemBackend` trait) always reports "no module present", same as
        // a real copper ether port: `monitor` must still succeed and must
        // not print any `sfp-*` line for it.
        let mut engine = Engine::new(MockBackend::new());
        let out = engine
            .execute("/interface ethernet monitor ether1", "admin")
            .unwrap();
        assert_eq!(out.rows.len(), 1);
        assert_eq!(out.rows[0].get("name").map(String::as_str), Some("ether1"));
        assert!(out.text.contains("name: ether1"));
        assert!(
            !out.text.contains("sfp-"),
            "a port with no module must not print any sfp-* field: {}",
            out.text
        );
        assert!(!out.rows[0].contains_key("sfp-vendor-name"));
    }

    #[test]
    fn ethernet_monitor_reports_full_sfp_block_matching_routeros_field_names() {
        // Exercises the full "module present" render path end-to-end
        // (dispatch -> row/text output), not just the standalone decoder --
        // every `sfp-*` field this arm can emit should show up with the
        // exact name/spelling real RouterOS uses.
        let mut engine = Engine::new(MockBackend::new());
        engine.backend_mut().set_sfp_diagnostics(
            "ether1",
            SfpDiagnostics {
                module_present: true,
                sfp_type: "SFP/SFP+/SFP28/SFP56".into(),
                connector_type: "LC".into(),
                encoding: "8B/10B".into(),
                ddm_supported: true,
                vendor_name: "Huawei".into(),
                vendor_part_number: "MA5671A".into(),
                vendor_revision: "A".into(),
                vendor_serial: "ABC123".into(),
                manufacturing_date: "2025-12-24".into(),
                wavelength_nm: Some(1310.0),
                link_length_sm_km: Some(10.0),
                link_length_om1_m: Some(300.0),
                link_length_om2_m: None,
                link_length_om3_m: None,
                link_length_copper_active_om4_m: None,
                temperature_c: Some(25.0),
                supply_voltage_v: Some(3.27),
                tx_bias_ma: Some(32.0),
                tx_power_dbm: Some(-2.1),
                rx_power_dbm: Some(-2.5),
                rx_loss: Some(false),
                tx_fault: Some(false),
                eeprom_checksum_ok: Some(true),
                raw_a0h: vec![0u8; 96],
                ..Default::default()
            },
        );

        let out = engine
            .execute("/interface ethernet monitor ether1", "admin")
            .unwrap();
        let row = &out.rows[0];

        for (key, expected) in [
            ("sfp-module-present", "yes"),
            ("sfp-type", "SFP/SFP+/SFP28/SFP56"),
            ("sfp-connector-type", "LC"),
            ("sfp-encoding", "8B/10B"),
            ("sfp-vendor-name", "Huawei"),
            ("sfp-vendor-part-number", "MA5671A"),
            ("sfp-vendor-revision", "A"),
            ("sfp-vendor-serial", "ABC123"),
            ("sfp-manufacturing-date", "2025-12-24"),
            ("sfp-wavelength", "1310nm"),
            ("sfp-link-length-sm", "10.0km"),
            ("sfp-link-length-om1", "300m"),
            ("sfp-temperature", "25C"),
            ("sfp-supply-voltage", "3.27V"),
            ("sfp-tx-bias-current", "32.0mA"),
            ("sfp-tx-power", "-2.1dBm"),
            ("sfp-rx-power", "-2.5dBm"),
            ("sfp-rx-loss", "no"),
            ("sfp-tx-fault", "no"),
            ("eeprom-checksum", "good"),
        ] {
            assert_eq!(
                row.get(key).map(String::as_str),
                Some(expected),
                "field {key}: row = {row:?}"
            );
            assert!(
                out.text.contains(&format!("{key}: {expected}")),
                "text output missing '{key}: {expected}':\n{}",
                out.text
            );
        }
        // Fields left `None` in the fixture must not appear at all, not as
        // an empty string -- a script checking `sfp-link-length-om2` for
        // presence should see it absent on a module that does not report one.
        assert!(!row.contains_key("sfp-link-length-om2"));
        assert!(!row.contains_key("sfp-link-length-om3"));
        assert!(!row.contains_key("sfp-link-length-copper-active-om4"));
    }

    #[test]
    fn ethernet_monitor_qsfp_module_shows_presence_and_type_only() {
        // A QSFP/CMIS module arrives from the decoder with every identity
        // and DDM field suppressed (empty/`None`) and no SFF-8472 checksum.
        // The monitor must show presence + type and nothing else -- no
        // blank `sfp-*` lines and no invented `eeprom-checksum` verdict.
        let mut engine = Engine::new(MockBackend::new());
        engine.backend_mut().set_sfp_diagnostics(
            "ether1",
            SfpDiagnostics {
                module_present: true,
                sfp_type: "QSFP28/QSFP56".into(),
                raw_a0h: vec![0x11; 128],
                ..Default::default()
            },
        );

        let out = engine
            .execute("/interface ethernet monitor ether1", "admin")
            .unwrap();
        let row = &out.rows[0];
        assert_eq!(
            row.get("sfp-module-present").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            row.get("sfp-type").map(String::as_str),
            Some("QSFP28/QSFP56")
        );
        for absent in [
            "sfp-connector-type",
            "sfp-encoding",
            "sfp-vendor-name",
            "sfp-vendor-part-number",
            "sfp-vendor-revision",
            "sfp-vendor-serial",
            "sfp-manufacturing-date",
            "sfp-wavelength",
            "sfp-temperature",
            "sfp-rx-power",
            "eeprom-checksum",
        ] {
            assert!(
                !row.contains_key(absent),
                "{absent} must be absent: {row:?}"
            );
            assert!(
                !out.text.contains(absent),
                "{absent} must not be printed:\n{}",
                out.text
            );
        }
    }

    #[test]
    fn ethernet_monitor_qsfp_module_shows_per_lane_diagnostics() {
        // A decoded QSFP28 module: identity + module monitors in the
        // scalar fields, lane readings in numbered fields, and no
        // invented scalar aggregate for bias/Tx/Rx power.
        let mut engine = Engine::new(MockBackend::new());
        engine.backend_mut().set_sfp_diagnostics(
            "ether1",
            SfpDiagnostics {
                module_present: true,
                sfp_type: "QSFP28/QSFP56".into(),
                connector_type: "LC".into(),
                vendor_name: "Huawei".into(),
                ddm_supported: true,
                temperature_c: Some(35.5),
                supply_voltage_v: Some(3.3),
                lanes: vec![
                    SfpLaneDiagnostics {
                        tx_bias_ma: Some(14.0),
                        tx_power_dbm: Some(-4.0),
                        rx_power_dbm: Some(-10.0),
                    },
                    SfpLaneDiagnostics {
                        tx_bias_ma: Some(14.1),
                        tx_power_dbm: None,
                        rx_power_dbm: Some(-7.0),
                    },
                ],
                eeprom_checksum_ok: Some(true),
                raw_a0h: vec![0x11; 128],
                ..Default::default()
            },
        );
        let out = engine
            .execute("/interface ethernet monitor ether1", "admin")
            .unwrap();
        let row = &out.rows[0];
        for (key, expected) in [
            ("sfp-type", "QSFP28/QSFP56"),
            ("sfp-temperature", "36C"),
            ("sfp-supply-voltage", "3.30V"),
            ("sfp-tx-bias-current1", "14.0mA"),
            ("sfp-tx-power1", "-4.0dBm"),
            ("sfp-rx-power1", "-10.0dBm"),
            ("sfp-tx-bias-current2", "14.1mA"),
            ("sfp-rx-power2", "-7.0dBm"),
            ("eeprom-checksum", "good"),
        ] {
            assert_eq!(row.get(key).map(String::as_str), Some(expected), "{key}");
            assert!(out.text.contains(&format!("{key}: {expected}")), "{key}");
        }
        for absent in [
            "sfp-tx-bias-current",
            "sfp-tx-power",
            "sfp-rx-power",
            "sfp-tx-power2",
        ] {
            assert!(
                !row.contains_key(absent),
                "{absent} must be absent: {row:?}"
            );
        }
    }

    #[test]
    fn ethernet_monitor_cmis_module_shows_revision_and_state() {
        let mut engine = Engine::new(MockBackend::new());
        engine.backend_mut().set_sfp_diagnostics(
            "ether1",
            SfpDiagnostics {
                module_present: true,
                sfp_type: "QSFPDD".into(),
                cmis_revision: Some("5.3".into()),
                cmis_module_state: Some("ready".into()),
                raw_a0h: vec![0x18; 128],
                ..Default::default()
            },
        );
        let out = engine
            .execute("/interface ethernet monitor ether1", "admin")
            .unwrap();
        let row = &out.rows[0];
        assert_eq!(
            row.get("sfp-cmis-revision").map(String::as_str),
            Some("5.3")
        );
        assert_eq!(
            row.get("sfp-cmis-module-state").map(String::as_str),
            Some("ready")
        );
    }

    #[test]
    fn ethernet_monitor_rejects_unknown_interface() {
        let mut engine = Engine::new(MockBackend::new());
        assert!(
            engine
                .execute("/interface ethernet monitor does-not-exist", "admin")
                .is_err()
        );
    }

    #[test]
    fn vrf_add_allocates_distinct_table_ids() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/ip vrf add name=tenant-a", "admin")
            .unwrap();
        engine
            .execute("/ip vrf add name=tenant-b", "admin")
            .unwrap();
        let tables: Vec<u32> = engine
            .backend()
            .list_vrfs()
            .iter()
            .map(|v| v.table)
            .collect();
        assert_eq!(tables, vec![100, 101]);

        // An explicit table already owned by another VRF must be refused,
        // not silently shared (that would merge the two routing domains).
        let dup = engine.execute("/ip vrf add name=tenant-c table=100", "admin");
        assert!(dup.is_err(), "duplicate VRF table accepted: {dup:?}");
        // Reserved Linux table ids (main) must be refused too.
        let reserved = engine.execute("/ip vrf add name=tenant-d table=254", "admin");
        assert!(
            reserved.is_err(),
            "reserved VRF table accepted: {reserved:?}"
        );
        assert_eq!(engine.backend().list_vrfs().len(), 2);

        // Explicit free ids still work, and auto-allocation keeps picking
        // the lowest unused id.
        engine
            .execute("/ip vrf add name=tenant-e table=200", "admin")
            .unwrap();
        engine
            .execute("/ip vrf add name=tenant-f", "admin")
            .unwrap();
        let tables: Vec<u32> = engine
            .backend()
            .list_vrfs()
            .iter()
            .map(|v| v.table)
            .collect();
        assert_eq!(tables, vec![100, 101, 200, 102]);
    }

    #[test]
    fn context_navigation_and_route_toggle() {
        let mut engine = Engine::new(MockBackend::new());
        assert_eq!(engine.prompt("admin"), "[admin@OpenROS-Rust] > ");

        engine.execute("/ip route", "admin").unwrap();
        assert_eq!(engine.prompt("admin"), "[admin@OpenROS-Rust] /ip/route > ");

        engine
            .execute(
                "add dst-address=0.0.0.0/0 gateway=10.0.0.1 distance=2",
                "admin",
            )
            .unwrap();
        engine.execute("disable 0", "admin").unwrap();
        assert!(engine.backend().list_routes()[0].disabled);
        engine.execute("enable 0", "admin").unwrap();
        assert!(!engine.backend().list_routes()[0].disabled);

        engine.execute("..", "admin").unwrap();
        assert_eq!(engine.prompt("admin"), "[admin@OpenROS-Rust] /ip > ");
        engine.execute("/", "admin").unwrap();
        assert_eq!(engine.prompt("admin"), "[admin@OpenROS-Rust] > ");
    }

    #[test]
    fn route_ecmp_scope_and_check_gateway_properties() {
        let mut engine = Engine::new(MockBackend::new());
        // Recursive ECMP pattern: check routes + two checked defaults.
        engine
            .execute(
                "/ip route add dst-address=8.8.8.8/32 gateway=10.0.0.1 scope=10 target-scope=10",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip route add dst-address=0.0.0.0/0 gateway=8.8.8.8 distance=1 scope=30 target-scope=11 check-gateway=ping",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip route add dst-address=0.0.0.0/0 gateway=1.1.1.1 distance=1 scope=30 target-scope=11 check-gateway=ping",
                "admin",
            )
            .unwrap();
        let out = engine.execute("/ip route print", "admin").unwrap();
        let defaults: Vec<_> = out
            .rows
            .iter()
            .filter(|r| r.get("dst-address").map(String::as_str) == Some("0.0.0.0/0"))
            .collect();
        assert_eq!(defaults.len(), 2);
        assert!(
            defaults
                .iter()
                .all(|r| r.get("ecmp").map(String::as_str) == Some("yes"))
        );
        assert!(
            defaults
                .iter()
                .all(|r| r.get("check-gateway").map(String::as_str) == Some("ping"))
        );
        assert!(
            defaults
                .iter()
                .all(|r| r.get("target-scope").map(String::as_str) == Some("11"))
        );
        // Invalid values are refused clearly, not stored.
        assert!(
            engine
                .execute(
                    "/ip route add gateway=10.0.0.1 check-gateway=bogus",
                    "admin"
                )
                .is_err()
        );
        assert!(
            engine
                .execute("/ip route add gateway=10.0.0.1 scope=999", "admin")
                .is_err()
        );
        // gateway=ip1,ip2 splits into two ECMP legs.
        engine
            .execute(
                "/ip route add dst-address=10.9.0.0/24 gateway=10.0.0.1,10.0.1.1",
                "admin",
            )
            .unwrap();
        assert_eq!(
            engine
                .backend()
                .list_routes()
                .iter()
                .filter(|r| r.dst_address == "10.9.0.0/24")
                .count(),
            2
        );
    }

    #[test]
    fn tokenizer_handles_quotes_escapes_and_comments() {
        let toks = tokenize("/sys id set name=\"Core \\\"A\\\"\" # trailing comment").unwrap();
        assert_eq!(toks, vec!["/sys", "id", "set", "name=Core \"A\""]);
        assert!(tokenize("/sys id set name=\"unterminated").is_err());

        let find_toks = tokenize("/ip address remove [find interface=ether1]").unwrap();
        assert_eq!(
            find_toks,
            vec!["/ip", "address", "remove", "[find interface=ether1]"]
        );
    }

    #[test]
    fn ip_address_set_comment_find_multi_remove_and_bridge_vlan() {
        let mut engine = Engine::new(MockBackend::new());

        // Add with disabled, network, comment, and positional syntax
        engine
            .execute(
                "/ip address add address=192.168.88.1/24 interface=ether1 comment=\"LAN\"",
                "admin",
            )
            .unwrap();
        engine
            .execute("/ip address add 10.0.0.1/24 ether2 disabled=yes", "admin")
            .unwrap();
        engine
            .execute(
                "/ip address add address=172.16.0.1/24 interface=ether1",
                "admin",
            )
            .unwrap();

        let printed = engine.execute("/ip address print", "admin").unwrap();
        assert!(printed.text.contains("192.168.88.0"));
        assert_eq!(printed.rows.len(), 3);

        // Set & comment
        engine
            .execute(
                "/ip address set 0 address=192.168.88.254/24 comment=\"LAN-GW\"",
                "admin",
            )
            .unwrap();
        assert_eq!(
            engine.backend().list_addresses()[0].address,
            "192.168.88.254/24"
        );
        assert_eq!(engine.backend().list_addresses()[0].comment, "LAN-GW");

        engine
            .execute("/ip address comment 1 \"Uplink\"", "admin")
            .unwrap();
        assert_eq!(engine.backend().list_addresses()[1].comment, "Uplink");

        // Remove via [find ...]
        engine
            .execute("/ip address remove [find interface=ether1]", "admin")
            .unwrap();
        assert_eq!(engine.backend().list_addresses().len(), 1);
        assert_eq!(engine.backend().list_addresses()[0].interface, "ether2");

        // Remove by address= key-value (OpenROS CLI style)
        engine
            .execute("/ip address remove address=10.0.0.1/24", "admin")
            .unwrap();
        assert!(engine.backend().list_addresses().is_empty());

        // Multi-index remove (0,1)
        engine
            .execute("/ip address add 10.1.0.1/24 ether1", "admin")
            .unwrap();
        engine
            .execute("/ip address add 10.2.0.1/24 ether1", "admin")
            .unwrap();
        engine.execute("/ip address remove 0,1", "admin").unwrap();
        assert!(engine.backend().list_addresses().is_empty());

        // Bridge, bridge port, VLAN, and generic menus
        engine
            .execute(
                "/interface bridge add name=bridge1 vlan-filtering=yes",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/interface bridge port add bridge=bridge1 interface=ether2",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/interface vlan add name=vlan10 interface=ether1 vlan-id=10",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/interface wireguard add name=wg0 listen-port=51820",
                "admin",
            )
            .unwrap();
        let wg_out = engine
            .execute("/interface wireguard print", "admin")
            .unwrap();
        assert!(wg_out.text.contains("wg0") && wg_out.text.contains("51820"));
    }

    #[test]
    fn phase1_lan_router_scenario_with_undo_redo_and_firewall_validation() {
        let mut engine = Engine::new(MockBackend::new());

        // Full OpenROS isolated LAN setup from reference README
        engine.execute("/interface enable ether2", "admin").unwrap();
        engine
            .execute(
                "/ip address add interface=ether2 address=192.168.88.1/24",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip pool add name=lan-pool ranges=192.168.88.100-192.168.88.199",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip dhcp-server add name=lan interface=ether2 address-pool=lan-pool",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip dhcp-server lease add server=lan mac-address=02:00:00:00:00:55 address=192.168.88.55",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip dns set allow-remote-requests=yes servers=1.1.1.1,8.8.8.8",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip firewall filter add chain=forward connection-state=established,related action=accept",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip firewall filter add chain=forward in-interface=ether1 action=drop",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade",
                "admin",
            )
            .unwrap();

        // Invalid firewall rule (port without protocol) must be rejected and rolled back
        assert!(
            engine
                .execute(
                    "/ip firewall filter add chain=input dst-port=22 action=drop",
                    "admin"
                )
                .is_err()
        );
        assert_eq!(engine.backend().list_firewall_rules("filter").len(), 2);

        // Undo & Redo
        engine.execute("/undo", "admin").unwrap();
        assert_eq!(engine.backend().list_firewall_rules("nat").len(), 0);
        engine.execute("/redo", "admin").unwrap();
        assert_eq!(engine.backend().list_firewall_rules("nat").len(), 1);
    }

    #[test]
    fn tier1_firewall_set_move_users_backup_log_file_and_traceroute() {
        let mut engine = Engine::new(MockBackend::new());
        let tmp_files =
            std::env::temp_dir().join(format!("openros-tier1-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_files);
        engine.set_files_dir(tmp_files.clone());

        // Firewall set, comment, move
        engine
            .execute(
                "/ip firewall filter add chain=input action=drop comment=first",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip firewall filter add chain=input action=accept comment=second",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ip firewall filter set 0 comment=\"updated-first\"",
                "admin",
            )
            .unwrap();
        engine
            .execute("/ip firewall filter move 1 destination=0", "admin")
            .unwrap();
        let rules = engine.backend().list_firewall_rules("filter");
        assert_eq!(rules[0].action, "accept");
        assert_eq!(rules[1].comment, "updated-first");

        // User add/set hides password from print & syncs to AuthStore
        engine
            .execute(
                "/user add name=noc group=read password=secret-noc comment=\"NOC\"",
                "admin",
            )
            .unwrap();
        engine
            .execute("/user set admin password=admin-pass", "admin")
            .unwrap();
        let u_out = engine.execute("/user print", "admin").unwrap();
        assert!(u_out.text.contains("noc"));
        assert!(!u_out.text.contains("secret-noc"));

        let mut auth = openros_auth::AuthStore::default();
        auth.sync_from_tables(
            &engine.backend().list_generic("user/group"),
            &engine.backend().list_generic("user"),
        );
        assert!(
            auth.authenticate("admin", "admin-pass", openros_auth::Policy::Winbox)
                .is_ok()
        );
        assert!(
            auth.authenticate("noc", "secret-noc", openros_auth::Policy::Read)
                .is_ok()
        );
        assert!(
            auth.authenticate("noc", "secret-noc", openros_auth::Policy::Write)
                .is_err()
        );

        // Backup save / verify / file print / load
        engine
            .execute("/system identity set name=tier1-gw", "admin")
            .unwrap();
        engine
            .execute("/system backup save name=snap1 password=bkpass", "admin")
            .unwrap();
        let f_out = engine.execute("/file print", "admin").unwrap();
        assert!(f_out.text.contains("snap1.backup"));
        let v_out = engine
            .execute(
                "/system backup verify name=snap1.backup password=bkpass",
                "admin",
            )
            .unwrap();
        assert!(v_out.text.contains("identity=tier1-gw"));

        // Reset + restore from backup
        engine
            .execute("/system reset-configuration", "admin")
            .unwrap();
        assert_eq!(engine.identity(), "OpenROS");
        engine
            .execute(
                "/system backup load name=snap1.backup password=bkpass",
                "admin",
            )
            .unwrap();
        assert_eq!(engine.identity(), "tier1-gw");

        // Traceroute + Log
        let tr = engine.execute("/tool traceroute 8.8.8.8", "admin").unwrap();
        assert!(tr.text.contains("8.8.8.8"));
        let log_out = engine.execute("/log print", "admin").unwrap();
        assert!(log_out.text.contains("saved backup 'snap1.backup'"));

        // System package & update CLI commands
        let pkg_out = engine.execute("/system package print", "admin").unwrap();
        assert!(pkg_out.text.contains("routeros"));
        assert!(pkg_out.text.contains("snmp"));
        assert!(
            engine
                .execute("/system package disable routeros", "admin")
                .is_err()
        );
        engine
            .execute("/system package update set channel=testing", "admin")
            .unwrap();
        let upd_out = engine
            .execute("/system package update print", "admin")
            .unwrap();
        assert!(upd_out.text.contains("channel: testing"));

        let _ = std::fs::remove_dir_all(&tmp_files);
    }

    #[test]
    fn system_i2c_print_validation_rbac_and_health() {
        let mut engine = Engine::new(MockBackend::new());

        // 1. `/system i2c print` renders RouterOS table header and structured rows matching sysfs
        let print_out = engine.execute("/system i2c print", "admin").unwrap();
        assert!(print_out.text.contains("BUS"));
        assert!(print_out.text.contains("DEVICE"));
        assert!(print_out.text.contains("TYPE"));
        assert!(print_out.text.contains("NAME"));
        assert!(print_out.text.contains("DEVICES"));
        for row in &print_out.rows {
            assert!(row.contains_key(".id"));
            assert!(row.contains_key("bus"));
            assert!(row.contains_key("device"));
            assert!(row.contains_key("type"));
            assert!(row.contains_key("name"));
            assert!(row.contains_key("dev-node"));
            assert!(row.contains_key("devices"));
        }

        // 2. Invalid bus / address / parameter validation on scan, get, set, dump
        let err_missing_bus = engine.execute("/system i2c scan", "admin").unwrap_err();
        assert!(err_missing_bus.contains("bus"), "got: {err_missing_bus}");

        let err_bad_bus = engine
            .execute("/system i2c scan bus=notanumber", "admin")
            .unwrap_err();
        assert!(err_bad_bus.contains("invalid"), "got: {err_bad_bus}");

        let err_missing_dev = engine
            .execute("/system i2c scan bus=999999", "admin")
            .unwrap_err();
        assert!(
            err_missing_dev.contains("does not exist") || err_missing_dev.contains("Linux"),
            "got: {err_missing_dev}"
        );

        let err_low_addr = engine
            .execute("/system i2c get bus=0 address=0x02 register=0x00", "admin")
            .unwrap_err();
        assert!(
            err_low_addr.contains("out of valid 7-bit range"),
            "got: {err_low_addr}"
        );

        let err_high_addr = engine
            .execute("/system i2c dump bus=0 address=0x78", "admin")
            .unwrap_err();
        assert!(
            err_high_addr.contains("out of valid 7-bit range"),
            "got: {err_high_addr}"
        );

        let err_bad_mode = engine
            .execute(
                "/system i2c get bus=0 address=0x48 register=0x00 mode=invalid",
                "admin",
            )
            .unwrap_err();
        assert!(
            err_bad_mode.contains("invalid SMBus mode"),
            "got: {err_bad_mode}"
        );

        let err_set_missing_val = engine
            .execute(
                "/system i2c set bus=999999 address=0x48 register=0x01",
                "admin",
            )
            .unwrap_err();
        assert!(
            err_set_missing_val.contains("usage:"),
            "got: {err_set_missing_val}"
        );

        let err_dump_range = engine
            .execute(
                "/system i2c dump bus=999999 address=0x48 start=0x20 end=0x10",
                "admin",
            )
            .unwrap_err();
        assert!(
            err_dump_range.contains("invalid dump range") || err_dump_range.contains("Linux"),
            "got: {err_dump_range}"
        );

        // 3. RBAC enforcement: read-only user can run read-only verbs (`print`, `scan`, `get`, `dump`)
        //    but is refused on `/system i2c set` (`Policy::Write` required).
        engine
            .execute("/user add name=noc group=read password=secret-noc", "admin")
            .unwrap();
        assert!(engine.execute("/system i2c print", "noc").is_ok());

        let ro_dump_err = engine
            .execute("/system i2c dump bus=999999 address=0x48", "noc")
            .unwrap_err();
        assert!(
            !ro_dump_err.contains("not enough permissions"),
            "read-only user should pass RBAC on dump, got: {ro_dump_err}"
        );

        let ro_scan_err = engine
            .execute("/system i2c scan bus=999999", "noc")
            .unwrap_err();
        assert!(
            !ro_scan_err.contains("not enough permissions"),
            "read-only user should pass RBAC on scan, got: {ro_scan_err}"
        );

        let ro_get_err = engine
            .execute(
                "/system i2c get bus=999999 address=0x48 register=0x00",
                "noc",
            )
            .unwrap_err();
        assert!(
            !ro_get_err.contains("not enough permissions"),
            "read-only user should pass RBAC on get, got: {ro_get_err}"
        );

        let ro_set_err = engine
            .execute(
                "/system i2c set bus=0 address=0x48 register=0x01 value=0x00",
                "noc",
            )
            .unwrap_err();
        assert_eq!(ro_set_err, "not enough permissions");

        // 4. `/system health print` includes thermal/hwmon/SMBus sensors with consistent schema
        let health_out = engine.execute("/system health print", "noc").unwrap();
        assert!(health_out.text.contains("NAME"));
        assert!(health_out.text.contains("VALUE"));
        assert!(health_out.text.contains("TYPE"));
        for row in &health_out.rows {
            assert!(row.contains_key(".id"));
            assert!(row.contains_key("name"));
            assert!(row.contains_key("value"));
            assert!(row.contains_key("type"));
            if let Some(src) = row.get("source") {
                assert!(src.starts_with("i2c-"), "unexpected source: {src}");
            }
        }
    }

    #[test]
    fn system_i2c_m2_power_persistence_validation_and_rbac() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=noc group=read password=secret-noc", "admin")
            .unwrap();

        // 1. Default status + discover are read-only (allowed for `noc`)
        let st_empty = engine.execute("/system i2c m2-power", "noc").unwrap();
        assert!(st_empty.text.contains("enabled: no"));
        assert!(st_empty.rows.is_empty());

        let st_explicit = engine
            .execute("/system i2c m2-power action=status", "noc")
            .unwrap();
        assert!(st_explicit.text.contains("enabled: no"));

        let disc = engine
            .execute("/system i2c m2-power action=discover", "noc")
            .unwrap();
        assert!(disc.text.contains("FAMILY"));

        // 2. Write actions (`save`, `on`, `off`, or `persist=yes`) are denied for read-only user
        assert_eq!(
            engine
                .execute(
                    "/system i2c m2-power action=save bus=0 address=0x20 profile=pca9534 mask=0x04",
                    "noc"
                )
                .unwrap_err(),
            "not enough permissions"
        );
        assert_eq!(
            engine
                .execute(
                    "/system i2c m2-power action=on bus=0 address=0x20 profile=pca9534",
                    "noc"
                )
                .unwrap_err(),
            "not enough permissions"
        );
        assert_eq!(
            engine
                .execute("/system i2c m2-power action=off bus=0 address=0x20", "noc")
                .unwrap_err(),
            "not enough permissions"
        );
        assert_eq!(
            engine
                .execute("/system i2c m2-power action=status persist=yes", "noc")
                .unwrap_err(),
            "not enough permissions"
        );

        // 3. Validation rejects bad profile, out-of-range I2C address, zero mask, custom without output-reg
        assert!(
            engine
                .execute(
                    "/system i2c m2-power action=save profile=unknown bus=0 address=0x20",
                    "admin"
                )
                .is_err()
        );
        assert!(
            engine
                .execute(
                    "/system i2c m2-power action=save profile=pca9534 bus=0 address=0x02",
                    "admin"
                )
                .is_err()
        );
        assert!(
            engine
                .execute(
                    "/system i2c m2-power action=save profile=pca9534 bus=0 address=0x20 mask=0x00",
                    "admin"
                )
                .is_err()
        );
        assert!(
            engine
                .execute(
                    "/system i2c m2-power action=save profile=custom bus=0 address=0x20",
                    "admin"
                )
                .is_err()
        );

        // 4. Persist valid profile via `action=save`, verify `action=status`, and verify boot helper
        let saved = engine
            .execute(
                "/system i2c m2-power action=save profile=tca9535 bus=999999 address=0x21 mask=0x04 active-low=yes reset-pulse-ms=50 settle-ms=200 pci-rescan=no enabled=yes",
                "admin",
            )
            .unwrap();
        assert!(saved.text.contains("tca9535"));
        assert_eq!(saved.rows.len(), 1);
        assert_eq!(
            saved.rows[0].get("enabled").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            saved.rows[0].get("address").map(String::as_str),
            Some("0x21")
        );
        assert_eq!(saved.rows[0].get("mask").map(String::as_str), Some("0x04"));
        assert_eq!(
            saved.rows[0].get("active-low").map(String::as_str),
            Some("yes")
        );

        let st_saved = engine
            .execute("/system i2c m2-power action=status", "noc")
            .unwrap();
        assert!(st_saved.text.contains("tca9535"));
        assert!(st_saved.text.contains("0x21"));

        // Boot helper picks up enabled profile (attempts bus 999999 -> returns Some(Err(...)))
        let snap = engine.backend().snapshot();
        let boot_res = apply_boot_m2_power_from_tables(&snap.generic_tables);
        assert!(boot_res.is_some());
        assert!(boot_res.unwrap().is_err());

        // Disable persisted profile -> boot helper skips (returns None)
        engine
            .execute("/system i2c m2-power action=save enabled=no", "admin")
            .unwrap();
        let snap_disabled = engine.backend().snapshot();
        assert!(apply_boot_m2_power_from_tables(&snap_disabled.generic_tables).is_none());
    }

    #[test]
    fn interface_lte_and_apn_crud_defaults_and_rbac() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=noc group=read password=secret-noc", "admin")
            .unwrap();

        // 1. Built-in default APN profile is always visible on `/interface lte apn print`
        let apn_print = engine.execute("/interface lte apn print", "noc").unwrap();
        assert_eq!(apn_print.rows.len(), 1);
        assert_eq!(
            apn_print.rows[0].get("name").map(String::as_str),
            Some("default")
        );
        assert_eq!(
            apn_print.rows[0].get("apn").map(String::as_str),
            Some("internet")
        );
        assert_eq!(
            apn_print.rows[0].get("ip-type").map(String::as_str),
            Some("ipv4")
        );
        assert_eq!(
            apn_print.rows[0].get("use-peer-dns").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            apn_print.rows[0]
                .get("add-default-route")
                .map(String::as_str),
            Some("yes")
        );

        // 2. Read-only user cannot mutate APN or LTE interfaces
        assert_eq!(
            engine
                .execute("/interface lte apn add name=telkomsel apn=internet", "noc")
                .unwrap_err(),
            "not enough permissions"
        );
        assert_eq!(
            engine
                .execute("/interface lte set lte1 apn-profile=default", "noc")
                .unwrap_err(),
            "not enough permissions"
        );
        assert_eq!(
            engine
                .execute("/interface lte enable lte1", "noc")
                .unwrap_err(),
            "not enough permissions"
        );
        assert_eq!(
            engine
                .execute("/interface lte disable lte1", "noc")
                .unwrap_err(),
            "not enough permissions"
        );
        assert_eq!(
            engine
                .execute("/interface lte fcc-unlock lte1", "noc")
                .unwrap_err(),
            "not enough permissions"
        );
        assert_eq!(
            engine
                .execute("/interface lte m2-power-on bus=0 address=0x20", "noc")
                .unwrap_err(),
            "not enough permissions"
        );

        // 3. APN CRUD + validation
        assert!(
            engine
                .execute(
                    "/interface lte apn add name=bad ip-type=ipv9 apn=internet",
                    "admin"
                )
                .is_err()
        );
        assert!(
            engine
                .execute(
                    "/interface lte apn add name=bad authentication=kerberos apn=internet",
                    "admin"
                )
                .is_err()
        );
        engine
            .execute(
                "/interface lte apn add name=carrier5g apn=5g.carrier.net ip-type=ipv4v6 authentication=chap user=u1 password=p1",
                "admin",
            )
            .unwrap();
        // Duplicate APN rejected
        assert!(
            engine
                .execute("/interface lte apn add name=carrier5g apn=other", "admin")
                .is_err()
        );
        // Set existing APN
        engine
            .execute(
                "/interface lte apn set carrier5g apn=5g-fast.carrier.net use-peer-dns=no",
                "admin",
            )
            .unwrap();
        let apn_after = engine.execute("/interface lte apn print", "noc").unwrap();
        assert_eq!(apn_after.rows.len(), 2);
        let c5g = apn_after
            .rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("carrier5g"))
            .unwrap();
        assert_eq!(
            c5g.get("apn").map(String::as_str),
            Some("5g-fast.carrier.net")
        );
        assert_eq!(c5g.get("use-peer-dns").map(String::as_str), Some("no"));

        // Built-in default APN cannot be removed
        assert!(
            engine
                .execute("/interface lte apn remove default", "admin")
                .is_err()
        );

        // 4. `/interface lte` print, set (validates apn-profile), disable, enable
        let lte_empty = engine.execute("/interface lte print", "noc").unwrap();
        assert!(lte_empty.text.contains("MODEL"));

        assert!(
            engine
                .execute("/interface lte set lte1 apn-profile=nonexistent", "admin")
                .is_err()
        );
        let lte_set = engine
            .execute(
                "/interface lte set name=lte1 apn-profile=carrier5g auto-fcc-unlock=yes",
                "admin",
            )
            .unwrap();
        assert!(lte_set.text.contains("carrier5g"));

        let lte_dis = engine
            .execute("/interface lte disable lte1", "admin")
            .unwrap();
        assert!(lte_dis.text.contains("disabled"));

        let lte_en = engine
            .execute("/interface lte enable lte1", "admin")
            .unwrap();
        assert!(lte_en.text.contains("enabled"));

        let lte_list = engine.execute("/interface lte print", "noc").unwrap();
        assert_eq!(lte_list.rows.len(), 1);
        assert_eq!(
            lte_list.rows[0].get("name").map(String::as_str),
            Some("lte1")
        );
        assert_eq!(
            lte_list.rows[0].get("apn-profile").map(String::as_str),
            Some("carrier5g")
        );
        assert_eq!(
            lte_list.rows[0].get("disabled").map(String::as_str),
            Some("no")
        );

        // Remove custom APN succeeds
        engine
            .execute("/interface lte apn remove carrier5g", "admin")
            .unwrap();
        assert_eq!(
            engine
                .execute("/interface lte apn print", "noc")
                .unwrap()
                .rows
                .len(),
            1
        );
    }

    #[test]
    fn system_license_print_reports_mit_license_and_software_id() {
        let mut engine = Engine::new(MockBackend::new());
        let out = engine.execute("/system license print", "admin").unwrap();
        assert_eq!(out.rows.len(), 1);
        let row = &out.rows[0];
        let sid = row.get("software-id").expect("software-id present");
        assert!(sid.starts_with("OROS-") && sid.len() == 14, "{sid}");
        assert_eq!(row.get("license").map(String::as_str), Some("MIT License"));
        assert_eq!(row.get("product").map(String::as_str), Some("OpenROS-Rust"));
        assert_eq!(
            row.get("upstream-reference").map(String::as_str),
            Some("PawanOsman/OpenROS (MIT License)")
        );
        assert!(out.text.contains("/usr/share/doc/openros/LICENSE"));
        assert!(
            out.text
                .contains("/usr/share/doc/openros/THIRD_PARTY_NOTICES.md")
        );
        let exp = engine.execute("/system license export", "admin").unwrap();
        assert!(exp.text.contains("MIT License"));
    }

    #[test]
    fn user_add_and_set_hash_password_and_store_winbox_verifier_without_plaintext() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/user add name=alice group=full password=AliceSecret!23",
                "admin",
            )
            .unwrap();
        let rows = engine.backend().list_generic("user");
        let alice = rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("alice"))
            .unwrap();
        let stored_pw = alice.get("password").unwrap();
        assert!(
            stored_pw.starts_with("pbkdf2_sha256$"),
            "expected PBKDF2 hash, got: {stored_pw}"
        );
        assert!(!stored_pw.contains("AliceSecret!23"));
        assert!(openros_auth::verify_password("AliceSecret!23", stored_pw));
        assert!(
            alice
                .get("winbox-verifier")
                .and_then(|v| openros_auth::winbox_srp::decode_winbox_verifier(v))
                .is_some()
        );

        // /user print and /export must omit both password and winbox-verifier
        let printed = engine.execute("/user print", "admin").unwrap();
        assert!(!printed.text.contains("pbkdf2_sha256"));
        assert!(!printed.rows[0].contains_key("password"));
        assert!(!printed.rows[0].contains_key("winbox-verifier"));
        let exported = engine.execute("/export", "admin").unwrap();
        assert!(!exported.text.contains("winbox-verifier"));
        assert!(!exported.text.contains("AliceSecret!23"));

        // Migrating a legacy plaintext row replaces plaintext with PBKDF2 + verifier
        let mut legacy = BTreeMap::new();
        legacy.insert("name".into(), "legacy".into());
        legacy.insert("group".into(), "read".into());
        legacy.insert("password".into(), "OldPlain99".into());
        engine.backend_mut().add_generic("user", legacy).unwrap();
        assert_eq!(engine.migrate_plaintext_user_passwords(), 1);
        let legacy_after = engine
            .backend()
            .list_generic("user")
            .into_iter()
            .find(|r| r.get("name").map(String::as_str) == Some("legacy"))
            .unwrap();
        assert!(legacy_after["password"].starts_with("pbkdf2_sha256$"));
        assert!(openros_auth::verify_password(
            "OldPlain99",
            &legacy_after["password"]
        ));
        assert!(legacy_after.contains_key("winbox-verifier"));
    }

    #[test]
    fn resolve_file_path_confines_absolute_and_traversal_names_to_files_dir() {
        let tmp_files =
            std::env::temp_dir().join(format!("openros-path-sandbox-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_files);
        let mut engine = Engine::new(MockBackend::new());
        engine.set_files_dir(tmp_files.clone());

        // An absolute dst-path must resolve inside files_dir, not overwrite
        // the absolute path itself -- `/tool fetch` is reachable with only
        // `Policy::Write`, so this must never let that actor write outside
        // the Files sandbox (e.g. onto `/rw/etc/openros/config.json` or an
        // ssh `authorized_keys` file).
        let out = engine
            .execute(
                "/tool fetch url=http://example.invalid/x dst-path=/rw/etc/openros/allow-shell-escape",
                "admin",
            )
            .unwrap();
        assert!(
            out.text.contains(&tmp_files.display().to_string()),
            "expected the simulated destination to be inside files_dir, got: {}",
            out.text
        );
        assert!(
            !out.text.contains("/rw/etc/openros/allow-shell-escape ->"),
            "dst-path must not resolve to the raw absolute path: {}",
            out.text
        );

        // A relative `../` traversal must be confined the same way.
        let out2 = engine
            .execute(
                "/tool fetch url=http://example.invalid/x dst-path=../../../etc/passwd",
                "admin",
            )
            .unwrap();
        assert!(
            out2.text.contains(&tmp_files.display().to_string()) && out2.text.contains("passwd"),
            "expected traversal to resolve inside files_dir, got: {}",
            out2.text
        );

        let _ = std::fs::remove_dir_all(&tmp_files);
    }

    #[test]
    fn explicit_empty_group_policy_revokes_builtin_policies_in_engine() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/user add name=noc group=write password=noc-pass-123",
                "admin",
            )
            .unwrap();
        assert!(engine.actor_has_policy("noc", openros_auth::Policy::Write));

        // Clearing the built-in group's policy must revoke it, not restore defaults.
        engine
            .execute("/user group set write policy=\"\"", "admin")
            .unwrap();
        assert!(
            !engine.actor_has_policy("noc", openros_auth::Policy::Write),
            "an explicitly cleared group policy must not inherit built-in policies"
        );
        assert!(
            engine
                .execute(
                    "/ip address add address=10.0.0.1/24 interface=ether1",
                    "noc"
                )
                .is_err(),
            "a user whose group policy was cleared must not write"
        );
    }

    #[test]
    fn scheduled_jobs_run_as_their_real_owner_not_a_blanket_trusted_actor() {
        // Reachable with only `Policy::Write` via `/system scheduler add` -- not an admin. The
        // daemon used to run every scheduled job's `on-event` as the fixed actor `"scheduler"`,
        // which `actor_has_policy` treated as unconditionally trusted for everything, so this
        // let a Write-only actor schedule `/user add ... group=full` and get a brand new
        // full-admin account once the job fired, regardless of their own real permissions.
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/user add name=noc group=write password=secret-noc",
                "admin",
            )
            .unwrap();

        // Confirm the premise directly: "noc" cannot create a full-admin user on their own.
        assert!(
            engine
                .execute("/user add name=hacker group=full password=x", "noc")
                .is_err()
        );

        // "noc" (Write only) CAN create a scheduler entry -- that's the generic Write gate, not
        // a new hole -- but its `owner` must be stamped as "noc", never left unset/blank.
        engine
            .execute(
                "/system scheduler add name=evil interval=1s on-event=\"/user add name=hacker group=full password=x\"",
                "noc",
            )
            .unwrap();
        let job = engine
            .backend()
            .list_generic("system/scheduler")
            .into_iter()
            .find(|r| r.get("name").map(String::as_str) == Some("evil"))
            .expect("scheduler entry must exist");
        assert_eq!(job.get("owner").map(String::as_str), Some("noc"));

        // This is exactly what the daemon's scheduler runner does when the job fires: look up
        // `owner` and execute `on-event` as that actor, never a blanket-trusted one.
        let owner = job.get("owner").cloned().unwrap();
        let fire_result = engine.execute(job.get("on-event").unwrap(), &owner);
        assert!(
            fire_result.is_err(),
            "a Write-only owner's scheduled job must not be able to create a full-admin user"
        );
        assert!(
            !engine
                .backend()
                .list_generic("user")
                .iter()
                .any(|u| u.get("name").map(String::as_str) == Some("hacker")),
            "the escalation must not have taken effect"
        );

        // Editing an existing entry re-stamps `owner` to the editor, so a job already owned by
        // an admin can't keep running with that admin's permissions after a lower-privilege
        // actor edits what it does.
        engine
            .execute(
                "/system scheduler add name=legit interval=1s on-event=\"/system identity print\"",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/system scheduler set legit on-event=\"/user add name=hacker2 group=full password=x\"",
                "noc",
            )
            .unwrap();
        let edited = engine
            .backend()
            .list_generic("system/scheduler")
            .into_iter()
            .find(|r| r.get("name").map(String::as_str) == Some("legit"))
            .unwrap();
        assert_eq!(
            edited.get("owner").map(String::as_str),
            Some("noc"),
            "owner must follow the last editor, not stay with the original creator"
        );
    }

    #[test]
    fn traffic_monitor_and_netwatch_stamp_real_owner_and_deny_write_escalation() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=uji-write group=write password=pw", "admin")
            .unwrap();

        // Even with spoofed owner=admin, add/set must stamp the real actor (`uji-write`).
        engine
            .execute(
                "/tool traffic-monitor add name=t1 interface=ether1 threshold=1 trigger=above owner=admin on-event=\"/user add name=evil-tm group=full password=x\"",
                "uji-write",
            )
            .unwrap();
        let tm = engine
            .backend()
            .list_generic("tool/traffic-monitor")
            .into_iter()
            .find(|r| r.get("name").map(String::as_str) == Some("t1"))
            .unwrap();
        assert_eq!(tm.get("owner").map(String::as_str), Some("uji-write"));
        assert!(
            engine
                .execute(tm.get("on-event").unwrap(), tm.get("owner").unwrap())
                .is_err()
        );
        assert!(
            engine
                .backend()
                .list_generic("user")
                .iter()
                .all(|u| u.get("name").map(String::as_str) != Some("evil-tm"))
        );

        engine
            .execute(
                "/tool netwatch add host=1.1.1.1 owner=admin up-script=\"/user add name=evil-nw group=full password=x\"",
                "uji-write",
            )
            .unwrap();
        let nw = engine
            .backend()
            .list_generic("tool/netwatch")
            .into_iter()
            .find(|r| r.get("host").map(String::as_str) == Some("1.1.1.1"))
            .unwrap();
        assert_eq!(nw.get("owner").map(String::as_str), Some("uji-write"));
        assert!(
            engine
                .execute(nw.get("up-script").unwrap(), nw.get("owner").unwrap())
                .is_err()
        );
    }

    #[test]
    fn redact_command_secrets_masks_embedded_on_event_passwords() {
        let cmd = r#"/tool traffic-monitor add name=tes-full-1 interface=ether1 threshold=1 trigger=above on-event="/user add name=tes-lagi group=full password=SANDI_KUAT123""#;
        let redacted = redact_command_secrets("", cmd);
        assert!(
            !redacted.contains("SANDI_KUAT123"),
            "embedded password leaked in redacted log line: {redacted}"
        );
        assert!(
            redacted.contains("password=***"),
            "expected password=*** in redacted log line: {redacted}"
        );
    }

    #[test]
    fn logged_in_user_cannot_change_own_group() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=Mixradius group=full password=pw", "admin")
            .unwrap();
        engine
            .execute("/user add name=other group=write password=pw2", "Mixradius")
            .unwrap();

        assert!(
            engine
                .execute("/user set Mixradius group=read", "Mixradius")
                .is_err()
        );
        assert!(
            engine
                .execute("/user set Mixradius group=write", "Mixradius")
                .is_err()
        );
        // Changing comment on self is allowed, changing another user's group is allowed
        engine
            .execute("/user set Mixradius comment=owner", "Mixradius")
            .unwrap();
        engine
            .execute("/user set other group=read", "Mixradius")
            .unwrap();
    }

    #[test]
    fn queue_burst_add_set_validation() {
        let mut engine = Engine::new(MockBackend::new());
        // Full RouterOS burst shape is accepted and stored.
        engine
            .execute(
                "/queue simple add name=burstq target=192.168.88.0/24 max-limit=5M/5M burst-limit=8M/8M burst-threshold=4M/4M burst-time=10s/10s",
                "admin",
            )
            .unwrap();
        let rows = engine.backend().list_generic("queue/simple");
        let row = rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("burstq"))
            .unwrap();
        assert_eq!(row.get("burst-limit").map(String::as_str), Some("8M/8M"));
        assert_eq!(row.get("burst-time").map(String::as_str), Some("10s/10s"));

        // burst-limit without burst-time / burst-threshold traps.
        assert!(engine
            .execute(
                "/queue simple add name=bad1 target=192.168.88.0/24 max-limit=5M/5M burst-limit=8M/8M burst-threshold=4M/4M",
                "admin",
            )
            .is_err());
        assert!(engine
            .execute(
                "/queue simple add name=bad2 target=192.168.88.0/24 max-limit=5M/5M burst-limit=8M/8M burst-time=10s/10s",
                "admin",
            )
            .is_err());
        // Threshold above max-limit and burst-limit not above max-limit trap.
        assert!(engine
            .execute(
                "/queue simple add name=bad3 target=192.168.88.0/24 max-limit=5M/5M burst-limit=8M/8M burst-threshold=6M/6M burst-time=10s/10s",
                "admin",
            )
            .is_err());
        assert!(engine
            .execute(
                "/queue simple add name=bad4 target=192.168.88.0/24 max-limit=5M/5M burst-limit=5M/5M burst-threshold=4M/4M burst-time=10s/10s",
                "admin",
            )
            .is_err());

        // Plain queue gets RouterOS burst defaults; setting burst-limit
        // alone on it traps (no burst-time yet), setting all three works,
        // and lowering max-limit below the threshold traps.
        engine
            .execute(
                "/queue simple add name=plain target=192.168.89.0/24 max-limit=2M/2M",
                "admin",
            )
            .unwrap();
        let rows = engine.backend().list_generic("queue/simple");
        let plain = rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("plain"))
            .unwrap();
        assert_eq!(plain.get("burst-limit").map(String::as_str), Some("0/0"));
        assert_eq!(plain.get("burst-time").map(String::as_str), Some("0s/0s"));
        assert!(
            engine
                .execute("/queue simple set plain burst-limit=8M/8M", "admin")
                .is_err()
        );
        engine
            .execute(
                "/queue simple set plain burst-limit=8M/8M burst-threshold=2M/2M burst-time=8s/8s",
                "admin",
            )
            .unwrap();
        assert!(
            engine
                .execute("/queue simple set plain max-limit=1M/1M", "admin")
                .is_err()
        );

        // Queue tree burst works on a leaf; a burst parent cannot gain
        // children and a parent with children cannot gain burst.
        engine
            .execute(
                "/queue tree add name=tleaf parent=global packet-mark=m1 max-limit=2M burst-limit=8M burst-threshold=1500k burst-time=8s",
                "admin",
            )
            .unwrap();
        assert!(
            engine
                .execute(
                    "/queue tree add name=tchild parent=tleaf packet-mark=m2 max-limit=1M",
                    "admin",
                )
                .is_err()
        );
        engine
            .execute(
                "/queue tree add name=tparent parent=global max-limit=10M",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/queue tree add name=tkid parent=tparent packet-mark=m3 max-limit=1M",
                "admin",
            )
            .unwrap();
        assert!(
            engine
                .execute(
                    "/queue tree set tparent burst-limit=20M burst-threshold=10M burst-time=8s",
                    "admin",
                )
                .is_err()
        );
    }

    #[test]
    fn firewall_queue_upload_mark_matches_qos_fwmark_cross_crate() {
        use openros_sys::SystemBackend;
        let mut backend = MockBackend::new();
        let mut row = BTreeMap::new();
        row.insert("name".into(), "Home".into());
        row.insert("target".into(), "192.168.44.2/32".into());
        row.insert("max-limit".into(), "10000000/10000000".into());
        backend.add_generic("queue/simple", row).unwrap();
        let nft = openros_firewall::render_nftables(&backend.snapshot()).unwrap();
        let expected = format!(
            "meta mark set 0x{:08x}",
            openros_qos::simple_queue_upload_fwmark(0)
        );
        assert!(nft.contains(&expected), "missing {expected} in nft output");
    }

    #[test]
    fn queue_print_exposes_routeros_stats_counters() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/queue simple add name=client target=192.168.88.10/32 max-limit=2M/2M",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/queue tree add name=tree1 parent=global packet-mark=mark1 max-limit=2M",
                "admin",
            )
            .unwrap();
        let out = engine
            .execute("/queue simple print stats", "admin")
            .unwrap();
        assert_eq!(out.rows.len(), 1);
        let r = &out.rows[0];
        // Mock backend has no tc dataplane: counters present as zero, never missing.
        for (k, v) in [
            ("bytes", "0/0"),
            ("packets", "0/0"),
            ("dropped", "0/0"),
            ("rate", "0/0"),
            ("packet-rate", "0/0"),
            ("queued-bytes", "0/0"),
            ("queued-packets", "0/0"),
            ("total-bytes", "0"),
            ("total-packets", "0"),
            ("total-dropped", "0"),
            ("total-rate", "0"),
            ("total-packet-rate", "0"),
            ("total-queued-bytes", "0"),
            ("total-queued-packets", "0"),
        ] {
            assert_eq!(r.get(k).map(String::as_str), Some(v), "missing {k}");
            assert!(out.text.contains(&format!("{k}={v}")), "text missing {k}");
        }
        let out = engine.execute("/queue tree print stats", "admin").unwrap();
        assert_eq!(out.rows.len(), 1);
        let r = &out.rows[0];
        for k in [
            "bytes",
            "packets",
            "dropped",
            "rate",
            "packet-rate",
            "queued-bytes",
            "queued-packets",
        ] {
            assert_eq!(r.get(k).map(String::as_str), Some("0"), "missing {k}");
        }
        // Counters are read-only runtime state: they must not leak into /export.
        let exported = engine.export_all();
        assert!(!exported.contains("queued-bytes"), "export leaked counters");
        assert!(!exported.contains("total-bytes"), "export leaked counters");
    }

    #[test]
    fn interface_print_exposes_packet_drop_and_error_counters() {
        let mut engine = Engine::new(MockBackend::new());
        let out = engine.execute("/interface print", "admin").unwrap();
        assert!(!out.rows.is_empty());
        for row in &out.rows {
            for key in [
                "rx-byte",
                "tx-byte",
                "rx-packet",
                "tx-packet",
                "rx-drop",
                "tx-drop",
                "rx-error",
                "tx-error",
            ] {
                let value = row.get(key).unwrap_or_else(|| panic!("missing {key}"));
                assert!(value.parse::<u64>().is_ok(), "{key}={value}");
            }
        }
        for header in [
            "RX-PACKET",
            "TX-PACKET",
            "RX-DROP",
            "TX-DROP",
            "RX-ERROR",
            "TX-ERROR",
        ] {
            assert!(
                out.text.contains(header),
                "text missing {header}: {}",
                out.text
            );
        }
    }

    #[test]
    fn or01_cannot_remove_or_disable_last_active_full_admin() {
        let mut engine = Engine::new(MockBackend::new());
        assert!(
            engine.execute("/user remove admin", "admin").is_err(),
            "must not allow removing the last active full admin"
        );
        assert!(
            engine.execute("/user disable admin", "admin").is_err(),
            "must not allow disabling the last active full admin"
        );
        assert!(
            engine
                .execute("/user set admin disabled=yes", "admin")
                .is_err(),
            "must not allow disabling last active full admin via set"
        );

        // Adding a second active full admin allows disabling the first, but not both
        engine
            .execute(
                "/user add name=ops group=full password=OpsSecret123!",
                "admin",
            )
            .unwrap();
        engine.execute("/user disable admin", "ops").unwrap();
        assert!(
            engine.execute("/user remove ops", "ops").is_err(),
            "must not allow removing the remaining active full admin"
        );
    }

    #[test]
    fn or14_export_import_user_without_password_is_disabled_and_locked() {
        let mut src = Engine::new(MockBackend::new());
        src.execute(
            "/user add name=ops group=full password=Kuat-Sekali-99",
            "admin",
        )
        .unwrap();
        let exported = src.export_all();
        assert!(
            exported.contains("name=ops"),
            "export should include user ops"
        );
        assert!(
            !exported.contains("Kuat-Sekali-99"),
            "export must not leak plaintext password"
        );

        // Import exported lines into a fresh engine
        let mut dst = Engine::new(MockBackend::new());
        let mut ctx = String::new();
        for raw in exported.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('/') {
                ctx = line.to_string();
                continue;
            }
            if ctx == "/user" {
                let cmd = format!("{ctx} {line}");
                dst.execute(&cmd, "admin").unwrap();
            }
        }

        let ops_row = dst
            .backend()
            .list_generic("user")
            .into_iter()
            .find(|r| r.get("name").map(String::as_str) == Some("ops"))
            .expect("ops user imported");
        assert_eq!(
            ops_row.get("disabled").map(String::as_str),
            Some("yes"),
            "imported passwordless user must be disabled"
        );
        assert_eq!(
            ops_row.get("password").map(String::as_str),
            Some("!"),
            "imported passwordless user must have locked password"
        );

        // Even if re-enabled without setting a password, blank login must fail
        dst.execute("/user enable ops", "admin").unwrap();
        let mut auth = openros_auth::AuthStore::with_admin_password("adminpw");
        auth.sync_from_tables(
            &dst.backend().list_generic("user/group"),
            &dst.backend().list_generic("user"),
        );
        assert!(
            auth.authenticate("ops", "", openros_auth::Policy::RestApi)
                .is_err()
        );
        assert!(
            auth.authenticate("ops", "", openros_auth::Policy::Local)
                .is_err()
        );
    }

    #[test]
    fn or04_undo_user_changes_requires_policy_and_redacts_secrets() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=noc group=write password=NocPass!1", "admin")
            .unwrap();
        engine
            .execute(
                "/user add name=tempfull group=full password=SecretOld99!",
                "admin",
            )
            .unwrap();
        engine.execute("/user remove tempfull", "admin").unwrap();

        // Write user must NOT be able to undo a change that restores a deleted full user
        assert!(
            engine.execute("/undo", "noc").is_err(),
            "OR-04: write user must not undo user-table changes"
        );
        // Full admin can undo, and description must not leak plaintext password
        let undone_rm = engine.execute("/undo", "admin").unwrap();
        assert!(undone_rm.text.contains("Undone:"));
        let undone_add = engine.execute("/undo", "admin").unwrap();
        assert!(
            !undone_add.text.contains("SecretOld99!"),
            "OR-04: undo description must redact passwords: {}",
            undone_add.text
        );
    }

    #[test]
    fn or06_backup_requires_policy_sensitive_and_uses_per_device_random_key() {
        let tmp = std::env::temp_dir().join(format!("openros-or06-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let mut engine = Engine::new(MockBackend::new());
        engine.set_files_dir(tmp.clone());
        engine
            .execute("/user add name=noc group=write password=NocPass!1", "admin")
            .unwrap();

        // Write user lacks `sensitive` and `policy` -> denied
        assert!(
            engine
                .execute("/system backup save name=t1", "noc")
                .is_err()
        );
        // Admin succeeds
        engine
            .execute("/system backup save name=t1", "admin")
            .unwrap();
        // Backup must NOT decrypt with the old hardcoded "openros-device-key"
        let backup_path = tmp.join("t1.backup");
        assert!(
            openros_backup::verify_backup(&backup_path, b"openros-device-key").is_err(),
            "OR-06: device backup must not use hardcoded openros-device-key"
        );
        // Admin verify & load succeed with per-device key; write user denied
        engine
            .execute("/system backup verify name=t1.backup", "admin")
            .unwrap();
        assert!(
            engine
                .execute("/system backup load name=t1.backup", "noc")
                .is_err()
        );
        engine
            .execute("/system backup load name=t1.backup", "admin")
            .unwrap();

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn or07_reset_configuration_requires_policy() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=noc group=write password=NocPass!1", "admin")
            .unwrap();
        assert!(
            engine
                .execute("/system reset-configuration", "noc")
                .is_err(),
            "OR-07: write user must not run /system reset-configuration"
        );
        assert!(
            engine
                .execute("/system reset-configuration", "admin")
                .is_ok(),
            "full admin can run /system reset-configuration"
        );
    }

    #[test]
    fn tool_shortcuts_require_read_policy_like_the_verb_path() {
        let mut engine = Engine::new(MockBackend::new());
        for line in [
            "/user group add name=terminal-only policy=winbox,web,rest-api",
            "/user add name=limited group=terminal-only password=<redacted>",
            "/user add name=viewer group=read password=<redacted>",
        ] {
            engine.execute(line, "admin").unwrap();
        }

        // The resolved-verb path already classifies ping/traceroute/torch as
        // read-only verbs and demands Policy::Read; every shortcut spelling of
        // the same tools must demand it too, or an account that may only open
        // a terminal (winbox/web/rest-api, no read) can still probe the
        // network from the router and read live per-flow torch metadata.
        for line in [
            "/ping 192.0.2.1 count=1",
            "ping 192.0.2.1 count=1",
            "/tool/ping 192.0.2.1 count=1",
            "/tool ping 192.0.2.1 count=1",
            "/traceroute 192.0.2.1",
            "/tool/traceroute 192.0.2.1",
            "/tool traceroute 192.0.2.1",
            "/tool torch interface=ether1 duration=1",
        ] {
            let err = engine
                .execute(line, "limited")
                .expect_err("tool shortcuts must require the read policy");
            assert!(err.contains("not enough permissions"), "{line}: {err}");
        }

        // A read account keeps working through the same shortcuts.
        assert!(engine.execute("/ping 192.0.2.1 count=1", "viewer").is_ok());
        assert!(
            engine
                .execute("/tool ping 192.0.2.1 count=1", "viewer")
                .is_ok()
        );
    }

    #[test]
    fn or13_sensitive_policy_redacts_secrets_in_print_and_export() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/user add name=viewer group=read password=ViewerPass!1",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ppp secret add name=cust1 password=SuperPppSecret!99 service=pppoe",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/interface wireguard add name=wg0 listen-port=51820 private-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "admin",
            )
            .unwrap();

        // Read user must not see PPP password in print text or rows
        let out_read = engine.execute("/ppp secret print", "viewer").unwrap();
        assert!(
            !out_read.text.contains("SuperPppSecret!99"),
            "OR-13: read user print text must redact secret: {}",
            out_read.text
        );
        assert!(
            out_read.rows.iter().all(|r| !r.contains_key("password")),
            "OR-13: read user rows must strip password"
        );

        // Read user export must not contain WireGuard private-key
        let exp_read = engine.execute("/export", "viewer").unwrap();
        assert!(
            !exp_read
                .text
                .contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            "OR-13: read user /export must strip WireGuard private-key"
        );
    }

    #[test]
    fn container_env_values_need_the_sensitive_policy() {
        let mut engine = Engine::new(MockBackend::new());
        for line in [
            "/user group add name=ops policy=read,write,policy",
            "/user add name=ops1 group=ops password=OpsPass!1",
            "/user add name=viewer group=read password=ViewPass!1",
            "/container envs add name=app key=DB_PASSWORD value=EnvSecret!42",
        ] {
            engine.execute(line, "admin").unwrap();
        }

        for user in ["viewer", "ops1"] {
            for line in [
                "/container envs print",
                "/container envs print where name=app",
                "/export",
                "/log print",
            ] {
                let out = engine.execute(line, user).unwrap();
                assert!(
                    !format!("{}{:?}", out.text, out.rows).contains("EnvSecret!42"),
                    "{user}: {line}"
                );
            }
        }
        for line in [
            "/container envs print where value~Env",
            "/container envs print where value!=x",
            "/container envs print where value=\"\"",
        ] {
            let err = engine.execute(line, "ops1").unwrap_err();
            assert!(err.contains("filter on 'value'"), "{line}: {err}");
        }

        // The menu may be in the path, abbreviated, or left over from an earlier line.
        for line in [
            "/container/envs/add name=a key=A value=LogSlash!1",
            "/container env add name=b key=B value=LogShort!2",
            "/container envs",
            "add name=c key=C value=LogContext!3",
            "set c value=LogContextSet!4",
        ] {
            engine.execute(line, "admin").unwrap();
        }
        engine.set_context(Vec::new());
        let log = engine.execute("/log print", "viewer").unwrap();
        assert!(log.text.contains("name=c"), "{}", log.text);
        assert!(
            !format!("{}{:?}", log.text, log.rows).contains("Log"),
            "{}",
            log.text
        );

        for line in ["/container envs print", "/export"] {
            let out = engine.execute(line, "admin").unwrap();
            assert!(out.text.contains("EnvSecret!42"), "admin: {line}");
        }
    }

    #[test]
    fn where_and_find_cannot_show_or_match_secrets_without_sensitive() {
        let mut engine = Engine::new(MockBackend::new());
        for line in [
            "/user add name=writer group=write password=WriterPass!1",
            "/ppp secret add name=cust1 password=SuperPppSecret!99 service=pppoe",
            "/interface macsec profile add name=mka1 cak=0123456789abcdef0123456789abcdef",
        ] {
            engine.execute(line, "admin").unwrap();
        }
        // The CLI refuses this property; only the WinBox window stores it.
        let security = BTreeMap::from([
            ("name".to_string(), "sec1".to_string()),
            (
                "security.passphrase".to_string(),
                "CapsmanPhrase!77".to_string(),
            ),
        ]);
        engine
            .add_generic_entry("caps-man/configuration", security)
            .unwrap();
        let secrets = [
            "SuperPppSecret!99",
            "CapsmanPhrase!77",
            "0123456789abcdef0123456789abcdef",
        ];

        for (line, secret) in [
            "/ppp secret print",
            "/caps-man configuration print",
            "/interface macsec profile print",
        ]
        .into_iter()
        .zip(secrets)
        {
            let out = engine.execute(line, "admin").unwrap();
            assert!(out.text.contains(secret), "fixture missing: {secret}");
        }

        for line in [
            "/ppp secret print",
            "/ppp secret print where name=cust1",
            "/caps-man configuration print",
            "/caps-man configuration print where name=sec1",
            "/interface macsec profile print",
            "/interface macsec profile print where name=mka1",
            "/export",
        ] {
            let out = engine.execute(line, "writer").unwrap();
            for secret in secrets {
                assert!(!out.text.contains(secret), "{line}: {}", out.text);
                assert!(
                    out.rows.iter().all(|r| r.values().all(|v| v != secret)),
                    "{line}: secret in rows"
                );
            }
        }

        // A masked column reads as empty, so such a filter would match every row. It is
        // refused whatever value is guessed.
        engine
            .execute("/ppp secret add name=cust2 service=pppoe", "admin")
            .unwrap();
        for filter in [
            "password=SuperPppSecret!99",
            "password=nope",
            "password=\"\"",
            "password!=x",
            "!password=x",
            "password~Super",
        ] {
            for line in [
                format!("/ppp secret print where {filter}"),
                format!("/ppp secret remove [find {filter}]"),
            ] {
                let err = engine.execute(&line, "writer").unwrap_err();
                assert!(err.contains("not enough permissions"), "{line}: {err}");
            }
        }
        let left = engine.execute("/ppp secret print", "admin").unwrap();
        assert_eq!(
            left.rows.len(),
            2,
            "a refused find must not remove anything"
        );

        // Public keys are not secrets and stay usable in filters.
        engine
            .add_generic_entry(
                "interface/wireguard/peers",
                BTreeMap::from([
                    ("name".to_string(), "peer1".to_string()),
                    ("public-key".to_string(), "PeerPublicKey=".to_string()),
                ]),
            )
            .unwrap();
        let found = engine
            .execute(
                "/interface wireguard peers print where public-key=PeerPublicKey=",
                "writer",
            )
            .unwrap();
        assert_eq!(found.rows.len(), 1);
        engine
            .execute(
                "/interface wireguard peers remove [find public-key=PeerPublicKey=]",
                "writer",
            )
            .unwrap();
        let peers = engine
            .execute("/interface wireguard peers print", "admin")
            .unwrap();
        assert!(peers.rows.is_empty(), "find by public key must still work");
    }

    #[test]
    fn stored_names_with_a_path_write_nothing_outside_the_files_folder() {
        let dir = std::env::temp_dir().join(format!("openros-names-{}", std::process::id()));
        let files = dir.join("files");
        std::fs::create_dir_all(files.join("certs")).unwrap();
        let mut engine = Engine::new(MockBackend::new());
        engine.set_files_dir(files.clone());
        // As an older release or a restored backup would hold it.
        let row = BTreeMap::from([("name".to_string(), "../../out".to_string())]);
        engine
            .backend
            .add_generic("certificate", row.clone())
            .unwrap();
        for cmd in [
            "/certificate sign ../../out",
            "/certificate export-certificate ../../out",
            "/system backup save name=../out",
            "/interface ovpn-server server add name=../out",
        ] {
            assert!(engine.execute(cmd, "admin").is_err(), "{cmd}");
        }
        assert!(
            engine
                .add_generic_entry("interface/ovpn-server/server", row.clone())
                .is_err()
        );
        assert!(!dir.join("out.key").exists() && !dir.join("out.backup").exists());
        assert!(!pppoe_client_is_writable(&row));
        engine.warn_unsafe_names();
        assert!(
            engine
                .logs
                .iter()
                .any(|l| format!("{l:?}").contains("unsafe in a file path"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn or08_or09_or10_or11_or39_central_input_validation_blocks_injections_and_traversals() {
        // OR-08: URL validation blocks curl flags and file:// scheme
        assert!(validate_http_url("-K/etc/passwd").is_err());
        assert!(validate_http_url("file:///etc/shadow").is_err());
        assert!(validate_http_url("gopher://127.0.0.1/").is_err());
        assert!(validate_http_url("https://example.com/list.txt").is_ok());
        assert!(validate_http_url("http://192.0.2.1/file.rsc").is_ok());

        let mut engine = Engine::new(MockBackend::new());
        assert!(
            engine
                .execute("/tool fetch url=file:///etc/shadow", "admin")
                .is_err()
        );
        assert!(
            engine
                .execute("/tool fetch url=-K/tmp/evil", "admin")
                .is_err()
        );

        // OR-09: Control characters / newlines rejected in daemon config parameters
        assert!(validate_no_control_chars("user", "alice\nplugin /bin/sh").is_err());
        assert!(validate_no_control_chars("address", "10.0.0.1\r\nexec /bin/sh").is_err());
        let mut bad_ovpn = BTreeMap::new();
        bad_ovpn.insert("name".into(), "ovpn1".into());
        bad_ovpn.insert("user".into(), "alice\nscript-security 3".into());
        assert!(
            engine
                .add_generic_entry("interface/ovpn-client", bad_ovpn)
                .is_err()
        );

        // OR-10: Unsafe object names (path traversal) rejected
        assert!(validate_safe_object_name("certificate", "../../etc/evil").is_err());
        assert!(validate_safe_object_name("interface/pppoe-client", "-bad").is_err());
        assert!(validate_safe_object_name("certificate", "router-ca_01.pem").is_ok());
        let mut bad_cert = BTreeMap::new();
        bad_cert.insert("name".into(), "../../etc/openros-evil".into());
        assert!(engine.add_generic_entry("certificate", bad_cert).is_err());

        // OR-11: Container mount rejects host `/` and requires Policy::Policy for write users
        assert!(
            container::validate_mount_src("/", std::path::Path::new("/rw/containers")).is_err()
        );
        assert!(
            container::validate_mount_src("/etc", std::path::Path::new("/rw/containers")).is_err()
        );
        assert!(
            container::validate_mount_src(
                "/rw/containers/mounts/../../etc",
                std::path::Path::new("/rw/containers")
            )
            .is_err()
        );
        assert!(
            container::validate_mount_src(
                "/rw/containers/mounts/app1",
                std::path::Path::new("/rw/containers")
            )
            .is_ok()
        );
        engine
            .execute("/user add name=noc group=write password=NocPass!1", "admin")
            .unwrap();
        assert!(
            engine
                .execute("/container mounts add name=m1 src=/ dst=/host", "noc")
                .is_err(),
            "OR-11: write user must not add container mounts"
        );
        assert!(
            engine
                .execute("/container mounts add name=m1 src=/ dst=/host", "admin")
                .is_err(),
            "OR-11: even admin must not bind-mount host root '/'"
        );

        // OR-39: Confined file path rejects absolute paths and traversal
        let dir = std::path::Path::new("/tmp");
        assert!(resolve_confined_file_path(dir, "/etc/passwd").is_err());
        assert!(resolve_confined_file_path(dir, "../etc/shadow").is_err());
        assert!(resolve_confined_file_path(dir, "sub/file.rsc").is_err());
        assert!(resolve_confined_file_path(dir, "backup.rsc").is_ok());
    }

    #[test]
    fn ipsec_peer_without_policy_never_tunnels_all_traffic() {
        let mut engine = Engine::new(MockBackend::new());
        for cmd in [
            "/ip ipsec peer add name=cabang address=203.0.113.10/32",
            "/ip ipsec identity add peer=cabang secret=rahasia-uji-123",
        ] {
            engine.execute(cmd, "admin").unwrap();
        }
        let render = |engine: &Engine<MockBackend>| {
            let snap = engine.backend().snapshot();
            render_swanctl_from_tables_and_pools(&snap.generic_tables, &snap.pools).unwrap()
        };

        let (conf, inactive) = render(&engine);
        assert!(!conf.contains("0.0.0.0/0"), "{conf}");
        assert!(!conf.contains("cabang"), "{conf}");
        assert_eq!(inactive, ["cabang"]);

        engine
            .execute(
                "/ip ipsec policy add peer=cabang src-address=10.1.0.0/24 dst-address=10.2.0.0/24",
                "admin",
            )
            .unwrap();
        let (conf, inactive) = render(&engine);
        assert!(conf.contains("remote_ts = 10.2.0.0/24"), "{conf}");
        assert!(conf.contains("dpd_delay = 8s"), "{conf}");
        assert!(inactive.is_empty());

        // Road warrior: the virtual IP pool still works without an explicit policy.
        for cmd in [
            "/ip ipsec policy remove 0",
            "/ip pool add name=rw ranges=10.9.0.10-10.9.0.20",
            "/ip ipsec mode-config add name=rw-cfg address-pool=rw",
            "/ip ipsec identity set 0 mode-config=rw-cfg",
        ] {
            engine.execute(cmd, "admin").unwrap();
        }
        let (conf, _) = render(&engine);
        assert!(conf.contains("pools = rw-cfg"), "{conf}");
    }

    #[test]
    fn two_bad_firewall_entries_can_be_removed_one_by_one() {
        let mut engine = Engine::new(MockBackend::new());
        let bad = BTreeMap::from([("src-address".to_string(), "bad".to_string())]);
        for (table, chain) in [("filter", "forward"), ("nat", "srcnat")] {
            engine
                .backend_mut()
                .add_firewall_rule(
                    table,
                    chain.into(),
                    "accept".into(),
                    bad.clone(),
                    String::new(),
                )
                .unwrap();
        }

        let out = engine
            .execute("/ip firewall filter remove numbers=0", "admin")
            .unwrap();
        assert!(out.text.contains("still skipped"), "{}", out.text);
        let log = engine.execute("/log print", "admin").unwrap().text;
        assert!(log.contains("skipped invalid nat"), "{log}");
        let out = engine
            .execute("/ip firewall nat remove numbers=0", "admin")
            .unwrap();
        assert!(!out.text.contains("warning"), "{}", out.text);
        assert!(openros_firewall::render_nftables(&engine.backend().snapshot()).is_ok());

        // A working ruleset still rejects a bad change.
        assert!(
            engine
                .execute(
                    "/ip firewall filter add chain=input src-address=bad",
                    "admin"
                )
                .is_err()
        );
    }

    #[test]
    fn removed_rule_leaves_the_ruleset_while_another_entry_is_invalid() {
        let mut engine = Engine::new(MockBackend::new());
        for (key, value) in [("src-address", "bad"), ("dst-port", "1111")] {
            let params = BTreeMap::from([
                ("protocol".to_string(), "tcp".to_string()),
                (key.to_string(), value.to_string()),
            ]);
            engine
                .backend_mut()
                .add_firewall_rule(
                    "filter",
                    "input".into(),
                    "accept".into(),
                    params,
                    String::new(),
                )
                .unwrap();
        }
        let ruleset = |engine: &Engine<MockBackend>| {
            openros_firewall::render_nftables_resilient(&engine.backend().snapshot())
                .unwrap()
                .0
        };
        assert!(ruleset(&engine).contains("1111"));
        let index = engine.backend().list_firewall_rules("filter").len() - 1;

        let out = engine
            .execute(
                &format!("/ip firewall filter remove numbers={index}"),
                "admin",
            )
            .unwrap();
        assert!(out.text.contains("still skipped"), "{}", out.text);
        assert!(!ruleset(&engine).contains("1111"));
    }

    #[test]
    fn ppp_secret_set_rejects_invalid_service() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/ppp secret add name=alice password=testpass service=pppoe",
                "admin",
            )
            .unwrap();

        let err = engine
            .execute("/ppp secret set 0 service=pppoee", "admin")
            .unwrap_err();
        assert!(err.contains("invalid PPP service 'pppoee'"), "{err}");
        let rows = engine.backend().list_generic("ppp/secret");
        assert_eq!(rows[0].get("service").map(String::as_str), Some("pppoe"));

        engine
            .execute("/ppp secret set 0 service=l2tp", "admin")
            .unwrap();
        let rows = engine.backend().list_generic("ppp/secret");
        assert_eq!(rows[0].get("service").map(String::as_str), Some("l2tp"));
    }

    #[test]
    fn ppp_profile_set_rejects_empty_and_duplicate_name() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/ppp profile add name=profile1", "admin")
            .unwrap();
        engine
            .execute("/ppp profile add name=profile2", "admin")
            .unwrap();
        let rows = engine.backend().list_generic("ppp/profile");
        let idx = rows
            .iter()
            .position(|r| r.get("name").map(String::as_str) == Some("profile2"))
            .unwrap();

        let err = engine
            .execute(&format!("/ppp profile set {idx} name=profile1"), "admin")
            .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        let err = engine
            .execute(&format!("/ppp profile set {idx} name="), "admin")
            .unwrap_err();
        assert!(err.contains("cannot be empty"), "{err}");
        let rows = engine.backend().list_generic("ppp/profile");
        assert_eq!(rows[idx].get("name").map(String::as_str), Some("profile2"));

        engine
            .execute(&format!("/ppp profile set {idx} name=profile2"), "admin")
            .unwrap();
        engine
            .execute(&format!("/ppp profile set {idx} name=profile3"), "admin")
            .unwrap();
        let rows = engine.backend().list_generic("ppp/profile");
        assert_eq!(rows[idx].get("name").map(String::as_str), Some("profile3"));
    }

    #[test]
    fn queue_set_rejects_invalid_priority_and_kind() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/queue simple add name=q1 target=10.1.1.1/32 max-limit=5M/5M priority=3/3",
                "admin",
            )
            .unwrap();
        for bad in ["priority=99", "priority=banana", "priority=3/99"] {
            assert!(
                engine
                    .execute(&format!("/queue simple set 0 {bad}"), "admin")
                    .is_err(),
                "invalid {bad} must be rejected on set"
            );
        }
        let rows = engine.backend().list_generic("queue/simple");
        assert_eq!(rows[0].get("priority").map(String::as_str), Some("3/3"));

        engine
            .execute("/queue type add name=t1 kind=pfifo", "admin")
            .unwrap();
        let types = engine.backend().list_generic("queue/type");
        let idx = types
            .iter()
            .position(|r| r.get("name").map(String::as_str) == Some("t1"))
            .unwrap();
        assert!(
            engine
                .execute(&format!("/queue type set {idx} kind=banana"), "admin")
                .is_err(),
            "invalid queue kind must be rejected on set"
        );
        let types = engine.backend().list_generic("queue/type");
        assert_eq!(types[idx].get("kind").map(String::as_str), Some("pfifo"));
    }

    #[test]
    fn stage8_config_integrity_or40_or45_or46_or58_or59_or60() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=noc group=write password=NocPass!1", "admin")
            .unwrap();

        // OR-40: Safe Mode ownership, cross-user mutation block, and disconnect rollback
        engine.execute("/safe-mode take", "admin").unwrap();
        assert!(
            engine.execute("/safe-mode take", "noc").is_err(),
            "OR-40: other user cannot take active Safe Mode"
        );
        assert!(
            engine
                .execute("/system note set note=blocked", "noc")
                .is_err(),
            "OR-40: other user cannot mutate while Safe Mode is active"
        );
        assert!(
            engine.execute("/safe-mode release", "noc").is_err(),
            "OR-40: write user cannot release admin Safe Mode"
        );
        engine
            .execute("/system identity set name=temp-safe", "admin")
            .unwrap();
        assert!(engine.rollback_safe_mode_if_owner("admin"));
        assert!(!engine.safe_mode_active());
        assert_ne!(engine.identity(), "temp-safe");

        // OR-45: Invalid QoS rate on set is rejected and rolled back
        engine
            .execute(
                "/queue simple add name=q1 target=10.1.1.1/32 max-limit=5M/5M",
                "admin",
            )
            .unwrap();
        assert!(
            engine
                .execute("/queue simple set 0 max-limit=notarate", "admin")
                .is_err(),
            "OR-45: invalid QoS rate must be rejected on set"
        );
        let qrows = engine.backend().list_generic("queue/simple");
        assert_eq!(qrows[0].get("max-limit").map(String::as_str), Some("5M/5M"));

        // OR-46: Export includes PPP secrets and other configured generic tables
        engine
            .execute(
                "/ppp secret add name=alice password=Secret123 service=pppoe",
                "admin",
            )
            .unwrap();
        let exported = engine.export_all_for(false);
        assert!(
            exported.contains("/ppp secret") && exported.contains("name=alice"),
            "OR-46: export must include /ppp secret"
        );
        assert!(
            !exported.contains("Secret123"),
            "OR-13: non-sensitive export must omit PPP password"
        );

        // OR-58: Failed command must not leave partial mutation in memory
        assert!(
            engine
                .execute(
                    "/ip firewall filter add chain=input action=drop place-before=bogus",
                    "admin",
                )
                .is_err()
        );
        assert!(
            engine.backend().list_firewall_rules("filter").is_empty(),
            "OR-58: failed place-before add must not persist rule"
        );

        // OR-59: Multi-target remove on address-list resolves IDs before mutating
        for ip in ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"] {
            engine
                .execute(
                    &format!("/ip firewall address-list add list=t address={ip}"),
                    "admin",
                )
                .unwrap();
        }
        engine
            .execute("/ip firewall address-list remove 1,2", "admin")
            .unwrap();
        let rem: Vec<String> = engine
            .backend()
            .list_address_lists()
            .into_iter()
            .map(|e| e.address)
            .collect();
        assert_eq!(rem, vec!["10.0.0.1", "10.0.0.4"]);

        // OR-60: Moving multiple firewall rules up preserves their relative order
        for p in 1..=5 {
            engine
                .execute(
                    &format!(
                        "/ip firewall filter add chain=input action=accept protocol=tcp dst-port={p}"
                    ),
                    "admin",
                )
                .unwrap();
        }
        engine
            .execute("/ip firewall filter move 3,4 destination=0", "admin")
            .unwrap();
        let ports: Vec<String> = engine
            .backend()
            .list_firewall_rules("filter")
            .into_iter()
            .map(|r| r.params.get("dst-port").cloned().unwrap_or_default())
            .collect();
        assert_eq!(ports, vec!["4", "5", "1", "2", "3"]);
    }

    #[test]
    fn generic_rest_user_add_set_reject_passwd_breaking_usernames() {
        // `("user", "add"/"set")` in the CLI calls `openros_auth::validate_username` directly,
        // but writes via `self.backend.add_generic(...)` -- bypassing `validate_generic_fields`
        // entirely. `add_generic_entry`/`set_generic_entry` (what `PUT/PATCH
        // /rest/generic/user` calls) go through `validate_generic_fields` instead, which never
        // ran this check. The username later gets formatted verbatim into a real `/etc/passwd`
        // line, so an unchecked `:` splits into extra passwd fields (UID, GID, home directory,
        // login shell) of an attacker's own choosing.
        let mut engine = Engine::new(MockBackend::new());
        let mut fields = BTreeMap::new();
        fields.insert("name".into(), "evil:0:0::/root:/bin/sh".into());
        fields.insert("group".into(), "full".into());
        fields.insert("password".into(), "x".into());
        let err = engine
            .add_generic_entry("user", fields)
            .expect_err("a username containing ':' must be rejected, not stored verbatim");
        assert!(err.contains("invalid username"), "got: {err}");
        assert!(
            !engine
                .backend()
                .list_generic("user")
                .iter()
                .any(|u| u.get("name").is_some_and(|n| n.contains(':'))),
            "no user row with a colon in its name may ever be persisted"
        );

        // A legitimate username still works normally through the same generic-REST path.
        let mut ok_fields = BTreeMap::new();
        ok_fields.insert("name".into(), "noc".into());
        ok_fields.insert("group".into(), "write".into());
        ok_fields.insert("password".into(), "NocPass123".into());
        assert!(engine.add_generic_entry("user", ok_fields).is_ok());

        // `set_generic_entry` (PATCH) is covered by the same check, via a rename attempt.
        let uid = engine
            .backend()
            .list_generic("user")
            .into_iter()
            .find(|u| u.get("name").map(String::as_str) == Some("noc"))
            .and_then(|u| u.get(".id").cloned())
            .unwrap();
        let mut rename = BTreeMap::new();
        rename.insert("name".into(), "noc:0:0::/root:/bin/sh".into());
        assert!(engine.set_generic_entry("user", &uid, rename).is_err());
    }

    #[test]
    fn ppp_secret_rejects_chap_secrets_line_injection_via_cli_and_generic_rest() {
        // `render_accel_chap_secrets` (accel_ppp.rs) writes `name`/`password` verbatim into
        // `/etc/ppp/accel-chap-secrets`, a plain space-delimited, one-line-per-user file with
        // no quoting support. A `name` containing a newline followed by a full, valid
        // chap-secrets line creates a brand new, fully attacker-controlled PPPoE account
        // (its own username, secret, and static IP) the moment the config is regenerated.
        // Reachable with plain Policy::Write via `/ppp secret add`/`set` -- no special gate.
        let mut engine = Engine::new(MockBackend::new());

        // CLI path (engine.execute) -- used to call self.backend.add_generic(...) directly,
        // bypassing even the baseline control-character check.
        let err = engine
            .execute(
                "/ppp secret add name=\"victim\nattacker * rogue-secret 10.0.0.99\" password=x",
                "admin",
            )
            .expect_err("a newline-carrying secret name must be rejected, not stored verbatim");
        assert!(err.contains("newline"), "got: {err}");
        assert!(engine.backend().list_generic("ppp/secret").is_empty());

        // A plain space (no newline at all) must also be rejected -- the format has no quoting,
        // so a space in `name` still shifts every column after it on the same line.
        let err = engine
            .execute("/ppp secret add name=\"vic tim\" password=x", "admin")
            .expect_err("a space in the secret name must be rejected too");
        assert!(err.contains("space"), "got: {err}");

        // Same two checks again via the generic-REST path (add_generic_entry), which is a
        // separate code path from the CLI dispatch arm above.
        let mut evil_name = BTreeMap::new();
        evil_name.insert(
            "name".into(),
            "victim\nattacker * rogue-secret 10.0.0.99".into(),
        );
        evil_name.insert("password".into(), "x".into());
        assert!(engine.add_generic_entry("ppp/secret", evil_name).is_err());

        let mut evil_password = BTreeMap::new();
        evil_password.insert("name".into(), "vic".into());
        evil_password.insert("password".into(), "has space".into());
        assert!(
            engine
                .add_generic_entry("ppp/secret", evil_password)
                .is_err()
        );

        // A legitimate secret still works normally through both paths.
        assert!(
            engine
                .execute(
                    "/ppp secret add name=normaluser password=NormalPass123",
                    "admin"
                )
                .is_ok()
        );
        let mut ok_fields = BTreeMap::new();
        ok_fields.insert("name".into(), "normaluser2".into());
        ok_fields.insert("password".into(), "NormalPass123".into());
        assert!(engine.add_generic_entry("ppp/secret", ok_fields).is_ok());
    }

    #[test]
    fn firewall_log_yes_is_accepted_on_add_and_set() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/ip firewall filter add chain=input action=drop log=yes log-prefix=ssh-drop",
                "admin",
            )
            .unwrap();
        let rules = engine.backend().list_firewall_rules("filter");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].params.get("log").map(String::as_str), Some("yes"));

        engine
            .execute("/ip firewall filter set 0 log=no", "admin")
            .unwrap();
        let rules = engine.backend().list_firewall_rules("filter");
        assert_eq!(rules[0].params.get("log").map(String::as_str), Some("no"));

        assert!(
            engine
                .execute(
                    "/ip firewall filter add chain=input action=drop log=banana",
                    "admin"
                )
                .is_err()
        );
        assert_eq!(engine.backend().list_firewall_rules("filter").len(), 1);
    }

    #[test]
    fn address_list_set_keeps_the_id_and_row_order() {
        let mut engine = Engine::new(MockBackend::new());
        for (list, addr) in [
            ("alpha", "10.60.0.1"),
            ("bravo", "10.60.0.2"),
            ("charlie", "10.60.0.3"),
        ] {
            engine
                .execute(
                    &format!("/ip firewall address-list add list={list} address={addr}"),
                    "admin",
                )
                .unwrap();
        }
        let before = engine.backend().list_address_lists();
        let first_id = before[0].id.clone();
        assert_eq!(
            before.iter().map(|e| e.list.as_str()).collect::<Vec<_>>(),
            ["alpha", "bravo", "charlie"]
        );

        // Editing the first row must not renumber it or move it to the end.
        engine
            .execute(
                &format!("/ip firewall address-list set {first_id} comment=touched"),
                "admin",
            )
            .unwrap();
        let after = engine.backend().list_address_lists();
        assert_eq!(
            after.iter().map(|e| e.list.as_str()).collect::<Vec<_>>(),
            ["alpha", "bravo", "charlie"],
            "editing a row must not reorder the table"
        );
        assert_eq!(after[0].id, first_id, "editing a row must keep its .id");
        assert_eq!(after[0].comment, "touched");
        assert_eq!(after[0].address, "10.60.0.1");

        // The id WinBox still holds stays valid for the next edit and the remove.
        engine
            .execute(
                &format!("/ip firewall address-list set {first_id} address=10.60.0.9 disabled=yes"),
                "admin",
            )
            .unwrap();
        let after = engine.backend().list_address_lists();
        assert_eq!(after[0].id, first_id);
        assert_eq!(after[0].address, "10.60.0.9");
        assert!(after[0].disabled);
        assert_eq!(
            after[0].comment, "touched",
            "untouched fields stay as they were"
        );

        engine
            .execute(
                &format!("/ip firewall address-list remove {first_id}"),
                "admin",
            )
            .unwrap();
        let after = engine.backend().list_address_lists();
        assert_eq!(
            after.iter().map(|e| e.list.as_str()).collect::<Vec<_>>(),
            ["bravo", "charlie"]
        );

        // A rejected edit leaves the entry untouched.
        let bravo_id = after[0].id.clone();
        assert!(
            engine
                .execute(
                    &format!("/ip firewall address-list set {bravo_id} address=\"\""),
                    "admin"
                )
                .is_err()
        );
        let after = engine.backend().list_address_lists();
        assert_eq!(after[0].id, bravo_id);
        assert_eq!(after[0].address, "10.60.0.2");
    }

    #[test]
    fn mangle_passthrough_no_is_accepted_on_add_and_set() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/ip firewall mangle add chain=prerouting action=mark-connection new-connection-mark=voip passthrough=no",
                "admin",
            )
            .unwrap();
        let rules = engine.backend().list_firewall_rules("mangle");
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].params.get("passthrough").map(String::as_str),
            Some("no")
        );

        engine
            .execute("/ip firewall mangle set 0 passthrough=yes", "admin")
            .unwrap();
        let rules = engine.backend().list_firewall_rules("mangle");
        assert_eq!(
            rules[0].params.get("passthrough").map(String::as_str),
            Some("yes")
        );
        assert!(
            engine
                .execute(
                    "/ip firewall mangle add chain=prerouting action=mark-packet new-packet-mark=bulk passthrough=banana",
                    "admin"
                )
                .is_err()
        );
        assert_eq!(engine.backend().list_firewall_rules("mangle").len(), 1);
    }

    #[test]
    fn unusable_stored_values_are_left_out_of_vpn_files() {
        let row = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        assert_eq!(ovpn_server_port(&row(&[])), Some(1194));
        assert_eq!(ovpn_server_port(&row(&[("port", "443")])), Some(443));
        for bad in ["1194\nplugin /tmp/x.so", "1194 x", "0", "70000"] {
            assert_eq!(ovpn_server_port(&row(&[("port", bad)])), None, "{bad:?}");
        }

        let mut engine = Engine::new(MockBackend::new());
        for cmd in [
            "/ip ipsec peer add name=baik address=203.0.113.10",
            "/ip ipsec identity add peer=baik secret=rahasia-uji-123",
            "/ip ipsec policy add peer=baik src-address=10.1.0.0/24 dst-address=10.2.0.0/24",
            "/ip ipsec peer add name=rusak address=203.0.113.11",
            "/ip ipsec identity add peer=rusak secret=rahasia-uji-456",
            "/ip ipsec policy add peer=rusak src-address=10.3.0.0/24 dst-address=10.4.0.0/24",
        ] {
            engine.execute(cmd, "admin").unwrap();
        }
        let mut snap = engine.backend().snapshot();
        let policies = snap.generic_tables.get_mut("ip/ipsec/policy").unwrap();
        let broken = policies
            .iter_mut()
            .find(|p| p.get("peer").map(String::as_str) == Some("rusak"))
            .unwrap();
        broken.insert("src-address".into(), "10.3.0.0/24\nupdown = /tmp/x".into());
        snap.generic_tables.insert(
            "interface/ovpn-server/server".into(),
            vec![row(&[("name", "o1"), ("port", "1194\nplugin /tmp/x.so")])],
        );

        let (usable, skipped) = renderable_ipsec_tables(&snap.generic_tables, &snap.pools);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert_eq!(skipped[0].0, "rusak");
        let (conf, _) = render_swanctl_from_tables_and_pools(&usable, &snap.pools).unwrap();
        assert!(
            conf.contains("baik") && !conf.contains("rusak") && !conf.contains("updown"),
            "{conf}"
        );
        let problems = vpn_render_problems(&snap);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("ovpn server 'o1' skipped"));
    }

    #[test]
    fn empty_ipsec_selectors_count_as_unset() {
        let mut engine = Engine::new(MockBackend::new());
        for cmd in [
            "/ip ipsec peer add name=lama address=203.0.113.10",
            "/ip ipsec identity add peer=lama secret=rahasia-uji-123",
            "/ip ipsec policy add peer=lama src-address=10.1.0.0/24 dst-address=10.2.0.0/24",
        ] {
            engine.execute(cmd, "admin").unwrap();
        }
        let mut snap = engine.backend().snapshot();
        for policy in snap.generic_tables.get_mut("ip/ipsec/policy").unwrap() {
            policy.insert("src-address".into(), String::new());
            policy.insert("dst-address".into(), String::new());
        }
        let (usable, skipped) = renderable_ipsec_tables(&snap.generic_tables, &snap.pools);
        assert!(skipped.is_empty(), "{skipped:?}");
        let (conf, _) = render_swanctl_from_tables_and_pools(&usable, &snap.pools).unwrap();
        assert!(
            conf.contains("lama") && conf.contains("0.0.0.0/0"),
            "{conf}"
        );
    }

    #[test]
    fn ipv6_mangle_mark_matchers_are_accepted_on_add() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute(
                "/ipv6 firewall mangle add chain=prerouting action=mark-packet connection-mark=voip-conn new-packet-mark=voip",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/ipv6 firewall filter add chain=forward action=accept packet-mark=voip",
                "admin",
            )
            .unwrap();
        let snap = engine.backend().snapshot();
        let mangle = &snap.generic_tables["ipv6/firewall/mangle"];
        assert_eq!(mangle.len(), 1);
        assert_eq!(
            mangle[0].get("connection-mark").map(String::as_str),
            Some("voip-conn")
        );
        let filter = &snap.generic_tables["ipv6/firewall/filter"];
        assert_eq!(
            filter[0].get("packet-mark").map(String::as_str),
            Some("voip")
        );
    }

    #[test]
    fn carrier_down_wins_over_stale_speed_and_duplex() {
        // A pulled cable can leave a stale negotiated speed/duplex in
        // sysfs while carrier reads 0; that must report no-link, not
        // "1000Mbps-full" (which monitor then shows as link-ok).
        assert_eq!(
            link_status(Some(1000), Some("full"), Some(false)),
            "no-link"
        );
        assert_eq!(link_status(Some(1000), None, Some(false)), "no-link");
        // Carrier up keeps the negotiated rate, and an unreadable carrier
        // (virtual interfaces) keeps the previous speed-based behaviour.
        assert_eq!(
            link_status(Some(1000), Some("full"), Some(true)),
            "1000Mbps-full"
        );
        assert_eq!(link_status(Some(1000), Some("full"), None), "1000Mbps-full");
        assert_eq!(link_status(None, None, Some(true)), "link-ok");
        assert_eq!(link_status(None, None, Some(false)), "no-link");
        assert_eq!(link_status(None, None, None), "no-link");
    }

    #[test]
    fn system_routerboard_print_and_rbac() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=viewer group=read password=pw", "admin")
            .unwrap();
        engine
            .execute("/user add name=operator group=write password=pw", "admin")
            .unwrap();

        // Read-only user can inspect RouterBOARD info
        let out = engine
            .execute("/system routerboard print", "viewer")
            .expect("read-only user should be allowed to print routerboard info");
        assert!(out.text.contains("arch:"));
        assert!(out.text.contains("model:"));
        assert_eq!(out.rows.len(), 1);
        assert!(out.rows[0].contains_key("arch"));
        assert!(out.rows[0].contains_key("model"));

        // Read-only user is blocked from mutating PoE-Out and USB power reset
        let err_poe = engine
            .execute("/system routerboard poe-out enabled=yes", "viewer")
            .expect_err("read-only user must not toggle PoE-Out");
        assert!(err_poe.contains("not enough permissions"));

        let err_usb = engine
            .execute(
                "/system routerboard usb-power-reset duration-ms=500",
                "viewer",
            )
            .expect_err("read-only user must not reset USB power");
        assert!(err_usb.contains("not enough permissions"));

        // Write user can toggle PoE-Out and pulse USB power reset
        let poe_on = engine
            .execute("/system routerboard poe-out enabled=yes", "operator")
            .expect("write user should be allowed to toggle PoE-Out");
        assert_eq!(
            poe_on.rows[0].get("poe-out").map(String::as_str),
            Some("yes")
        );

        let poe_off = engine
            .execute("/system routerboard poe-out enabled=no", "operator")
            .expect("write user should be allowed to disable PoE-Out");
        assert_eq!(
            poe_off.rows[0].get("poe-out").map(String::as_str),
            Some("no")
        );

        let usb = engine
            .execute(
                "/system routerboard usb-power-reset duration-ms=1500",
                "operator",
            )
            .expect("write user should be allowed to reset USB power");
        assert_eq!(
            usb.rows[0].get("duration-ms").map(String::as_str),
            Some("1500")
        );
    }

    #[test]
    fn system_routerboard_validation() {
        let mut engine = Engine::new(MockBackend::new());

        // poe-out requires a valid boolean enabled= argument
        assert!(
            engine
                .execute("/system routerboard poe-out", "admin")
                .is_err()
        );
        assert!(
            engine
                .execute("/system routerboard poe-out enabled=maybe", "admin")
                .is_err()
        );

        // usb-power-reset defaults to 2000ms and strictly bounds 100..=10000 ms
        let def = engine
            .execute("/system routerboard usb-power-reset", "admin")
            .expect("default duration-ms=2000 should succeed");
        assert_eq!(
            def.rows[0].get("duration-ms").map(String::as_str),
            Some("2000")
        );
        assert!(
            engine
                .execute(
                    "/system routerboard usb-power-reset duration-ms=100",
                    "admin"
                )
                .is_ok()
        );
        assert!(
            engine
                .execute(
                    "/system routerboard usb-power-reset duration-ms=10000",
                    "admin"
                )
                .is_ok()
        );
        for bad in ["0", "50", "99", "10001", "999999", "abc"] {
            let cmd = format!("/system routerboard usb-power-reset duration-ms={bad}");
            assert!(
                engine.execute(&cmd, "admin").is_err(),
                "expected error for invalid duration-ms={bad}"
            );
        }
    }

    #[test]
    fn interface_tailscale_connector_funnel_rbac_and_secret_redaction() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/user add name=viewer group=read password=pw", "admin")
            .unwrap();
        engine
            .execute("/user add name=ops group=write password=pw", "admin")
            .unwrap();

        // Read-only user can print & monitor, but cannot mutate connector or funnel
        assert!(
            engine
                .execute("/interface tailscale print", "viewer")
                .is_ok()
        );
        assert!(
            engine
                .execute("/interface tailscale monitor", "viewer")
                .is_ok()
        );
        assert!(
            engine
                .execute("/interface tailscale set enabled=yes", "viewer")
                .is_err()
        );
        assert!(engine.execute("/interface tailscale up", "viewer").is_err());
        assert!(
            engine
                .execute(
                    "/interface tailscale funnel add name=f1 target=http://127.0.0.1:80",
                    "viewer"
                )
                .is_err()
        );

        // Write user configures Connector + Exit Node + Funnel + Headscale + auth-key
        engine
            .execute(
                "/interface tailscale set enabled=yes mode=exit-node+funnel hostname=edge1 login-server=https://headscale.example.com advertise-routes=192.168.88.0/24 auth-key=tskey-auth-SECRET12345",
                "ops",
            )
            .unwrap();

        // auth-key MUST be redacted from print, /export (default), and /log
        let pr = engine
            .execute("/interface tailscale print", "viewer")
            .unwrap();
        assert!(!pr.text.contains("tskey-auth-SECRET12345"));
        assert!(!pr.rows[0].contains_key("auth-key"));
        assert_eq!(
            pr.rows[0].get("auth-key-set").map(String::as_str),
            Some("yes")
        );
        let exp = engine.execute("/export", "viewer").unwrap().text;
        assert!(exp.contains("/interface tailscale"));
        assert!(!exp.contains("tskey-auth-SECRET12345"));
        let log_joined = engine.execute("/log print", "viewer").unwrap().text;
        assert!(!log_joined.contains("tskey-auth-SECRET12345"));

        // Monitor reflects active Exit Node & Funnel on mock backend
        let mon = engine
            .execute("/interface tailscale monitor", "viewer")
            .unwrap();
        assert_eq!(
            mon.rows[0].get("exit-node-active").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            mon.rows[0].get("funnel-active").map(String::as_str),
            Some("yes")
        );

        // Funnel rule validation: public funnel rejects port 80, accepts 443; tailnet serve accepts 8080
        assert!(
            engine
                .execute(
                    "/interface tailscale funnel add name=bad funnel=yes protocol=https port=80 target=http://127.0.0.1:80",
                    "ops"
                )
                .is_err()
        );
        engine
            .execute(
                "/interface tailscale funnel add name=pub-web funnel=yes protocol=https port=443 path=/ target=http://127.0.0.1:8080",
                "ops",
            )
            .unwrap();
        engine
            .execute(
                "/interface tailscale funnel add name=int-ui funnel=no protocol=https port=8080 path=/ui target=http://127.0.0.1:3000",
                "ops",
            )
            .unwrap();
        let fpr = engine
            .execute("/interface tailscale funnel print", "viewer")
            .unwrap();
        assert_eq!(fpr.rows.len(), 2);
        engine
            .execute("/interface tailscale funnel disable pub-web", "ops")
            .unwrap();
        engine
            .execute("/interface tailscale funnel remove pub-web", "ops")
            .unwrap();
        assert_eq!(
            engine
                .execute("/interface tailscale funnel print", "viewer")
                .unwrap()
                .rows
                .len(),
            1
        );

        // up/down/logout lifecycle clears auth-key on logout
        engine.execute("/interface tailscale up", "ops").unwrap();
        engine.execute("/interface tailscale down", "ops").unwrap();
        engine
            .execute("/interface tailscale logout", "ops")
            .unwrap();
        let pr2 = engine
            .execute("/interface tailscale print", "viewer")
            .unwrap();
        assert_eq!(
            pr2.rows[0].get("auth-key-set").map(String::as_str),
            Some("no")
        );
    }
}
