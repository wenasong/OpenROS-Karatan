//! Atomic configuration persistence and bounded undo/redo history for OpenROS-Rust.
//!
//! Persists router state to `/rw/etc/openros/config.json` (on the `OPENROS-DATA` ext4 volume)
//! using an advisory lock file, temporary file + `sync_all()` + atomic `rename()`, and keeps
//! a bounded 100-entry undo/redo history for interactive and transactional recovery.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use openros_sys::StateSnapshot;
use serde::{Deserialize, Serialize};

/// Default persistent configuration path on the `OPENROS-DATA` volume.
pub const DEFAULT_CONFIG_PATH: &str = "/rw/etc/openros/config.json";

/// Maximum number of undo/redo history entries retained in memory.
pub const MAX_HISTORY: usize = 100;

/// OR-48: Maximum estimated RAM budget (32 MiB) across all undo snapshots combined.
pub const MAX_HISTORY_BYTES: usize = 32 * 1024 * 1024;

const CURRENT_SCHEMA_VERSION: u32 = 1;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// On-disk JSON wrapper for [`StateSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedConfig {
    pub schema_version: u32,
    pub state: StateSnapshot,
}

/// Atomic file-backed configuration store with exclusive advisory locking.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Resolve configuration path from `OPENROS_CONFIG` or fall back to [`DEFAULT_CONFIG_PATH`].
    pub fn from_env() -> Self {
        let path = std::env::var("OPENROS_CONFIG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_string());
        Self::new(path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_path(&self) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }

    fn acquire_lock(&self) -> Result<File, String> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create config directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
        let lock_path = self.lock_path();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("failed to open lock file '{}': {e}", lock_path.display()))?;
        file.lock()
            .map_err(|e| format!("failed to lock '{}': {e}", lock_path.display()))?;
        Ok(file)
    }

    /// Load the persisted snapshot if the config file exists.
    pub fn load(&self) -> Result<Option<StateSnapshot>, String> {
        if !self.path.exists() {
            return Ok(None);
        }
        let _lock = self.acquire_lock()?;
        let raw = fs::read_to_string(&self.path)
            .map_err(|e| format!("failed to read '{}': {e}", self.path.display()))?;
        let parsed: PersistedConfig = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in '{}': {e}", self.path.display()))?;
        if parsed.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported config schema version {} (expected {})",
                parsed.schema_version, CURRENT_SCHEMA_VERSION
            ));
        }
        let mut state = parsed.state;
        // Older versions persisted DHCP/PPP addresses, which then came back as permanent ones.
        state.addresses.retain(|a| !a.dynamic);
        // Migrate legacy firewall rules that persisted transient `place-before` parameters.
        for rule in &mut state.firewall_rules {
            rule.params.remove("place-before");
        }
        for v6_tbl in [
            "ipv6/firewall/raw",
            "ipv6/firewall/mangle",
            "ipv6/firewall/filter",
            "ipv6/firewall/nat",
        ] {
            if let Some(rows) = state.generic_tables.get_mut(v6_tbl) {
                for row in rows {
                    row.remove("place-before");
                }
            }
        }
        Ok(Some(state))
    }

    /// Atomically persist `snapshot` to disk under an exclusive lock.
    pub fn save(&self, snapshot: &StateSnapshot) -> Result<(), String> {
        let _lock = self.acquire_lock()?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.json");
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

        let mut state = snapshot.clone();
        state.addresses.retain(|a| !a.dynamic);
        let payload = PersistedConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            state,
        };
        let encoded = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize config: {e}"))?;

        let write_result = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;
            file.write_all(encoded.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("failed to write temp file '{}': {e}", tmp_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            }
            fs::rename(&tmp_path, &self.path).map_err(|e| {
                format!(
                    "failed to atomically replace '{}': {e}",
                    self.path.display()
                )
            })?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub description: String,
    pub snapshot: StateSnapshot,
}

fn approx_snapshot_bytes(snap: &StateSnapshot) -> usize {
    let mut bytes = 1024usize;
    bytes += snap.interfaces.len() * 128;
    bytes += snap.addresses.len() * 96;
    bytes += snap.routes.len() * 128;
    bytes += snap.firewall_rules.len() * 256;
    for rows in snap.generic_tables.values() {
        for r in rows {
            bytes += 64;
            for (k, v) in r {
                bytes += k.len() + v.len() + 32;
            }
        }
    }
    bytes
}

/// Bounded undo/redo stack keeping up to [`MAX_HISTORY`] changes within [`MAX_HISTORY_BYTES`].
#[derive(Debug, Clone)]
pub struct ChangeHistory {
    max_entries: usize,
    max_bytes: usize,
    undo_stack: VecDeque<HistoryEntry>,
    redo_stack: VecDeque<HistoryEntry>,
}

impl Default for ChangeHistory {
    fn default() -> Self {
        Self::new(MAX_HISTORY)
    }
}

impl ChangeHistory {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: MAX_HISTORY_BYTES,
            undo_stack: VecDeque::new(),
            redo_stack: VecDeque::new(),
        }
    }

    /// Record the state *before* a mutating command executes, evicting oldest entries when
    /// either `max_entries` or `max_bytes` (OR-48) would be exceeded.
    pub fn record_before(&mut self, description: impl Into<String>, before: StateSnapshot) {
        if self.undo_stack.len() >= self.max_entries {
            self.undo_stack.pop_front();
        }
        self.undo_stack.push_back(HistoryEntry {
            description: description.into(),
            snapshot: before,
        });
        while self.undo_stack.len() > 1 {
            let total: usize = self
                .undo_stack
                .iter()
                .map(|e| approx_snapshot_bytes(&e.snapshot))
                .sum();
            if total <= self.max_bytes {
                break;
            }
            self.undo_stack.pop_front();
        }
        self.redo_stack.clear();
    }

    /// Undo the latest change, returning `(description, restored_snapshot)`.
    pub fn undo(&mut self, current: StateSnapshot) -> Option<(String, StateSnapshot)> {
        let entry = self.undo_stack.pop_back()?;
        if self.redo_stack.len() >= self.max_entries {
            self.redo_stack.pop_front();
        }
        self.redo_stack.push_back(HistoryEntry {
            description: entry.description.clone(),
            snapshot: current,
        });
        Some((entry.description, entry.snapshot))
    }

    /// Redo the most recently undone change, returning `(description, restored_snapshot)`.
    pub fn redo(&mut self, current: StateSnapshot) -> Option<(String, StateSnapshot)> {
        let entry = self.redo_stack.pop_back()?;
        if self.undo_stack.len() >= self.max_entries {
            self.undo_stack.pop_front();
        }
        self.undo_stack.push_back(HistoryEntry {
            description: entry.description.clone(),
            snapshot: current,
        });
        Some((entry.description, entry.snapshot))
    }

    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    pub fn redo_len(&self) -> usize {
        self.redo_stack.len()
    }

    /// Peek at the latest undo entry without modifying the stack.
    pub fn peek_undo(&self) -> Option<&HistoryEntry> {
        self.undo_stack.back()
    }

    /// Peek at the latest redo entry without modifying the stack.
    pub fn peek_redo(&self) -> Option<&HistoryEntry> {
        self.redo_stack.back()
    }

    /// [H-17] Return undo history descriptions (newest first) for `/system history print`.
    pub fn undo_descriptions(&self) -> Vec<String> {
        self.undo_stack
            .iter()
            .rev()
            .map(|e| e.description.clone())
            .collect()
    }

    pub fn clear(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::{MockBackend, SystemBackend};

    #[test]
    fn atomic_save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("openros-store-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg_path = dir.join("etc/openros/config.json");
        let store = ConfigStore::new(&cfg_path);

        assert!(store.load().unwrap().is_none());

        let mut backend = MockBackend::new();
        backend.set_identity("rtr-persist".into()).unwrap();
        backend
            .add_address("192.168.88.1/24".into(), "ether1".into(), "LAN".into())
            .unwrap();
        let snap = backend.snapshot();

        store.save(&snap).unwrap();
        let loaded = store.load().unwrap().expect("config should exist");
        assert_eq!(loaded, snap);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dynamic_addresses_are_not_persisted() {
        let dir =
            std::env::temp_dir().join(format!("openros-store-dynamic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ConfigStore::new(dir.join("config.json"));

        let mut backend = MockBackend::new();
        backend
            .add_address("192.168.88.1/24".into(), "ether1".into(), "LAN".into())
            .unwrap();
        let mut snap = backend.snapshot();
        let mut lease = snap.addresses[0].clone();
        lease.id = "*D1".into();
        lease.address = "10.9.9.50/24".into();
        lease.dynamic = true;
        snap.addresses.push(lease);

        store.save(&snap).unwrap();
        let raw = fs::read_to_string(store.path()).unwrap();
        assert!(!raw.contains("10.9.9.50"));

        // A config written by an older version still holds the dynamic entry.
        let legacy = PersistedConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            state: snap,
        };
        fs::write(store.path(), serde_json::to_string(&legacy).unwrap()).unwrap();
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.addresses.len(), 1);
        assert_eq!(loaded.addresses[0].address, "192.168.88.1/24");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_strips_legacy_place_before_from_firewall_rules() {
        let dir = std::env::temp_dir().join(format!(
            "openros-store-migrate-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("config.json");
        let store = ConfigStore::new(&path);

        let mut backend = MockBackend::new();
        let mut params = std::collections::BTreeMap::new();
        params.insert("chain".into(), "input".into());
        params.insert("place-before".into(), "2".into());
        params.insert("protocol".into(), "icmp".into());
        backend
            .add_firewall_rule(
                "filter",
                "input".into(),
                "accept".into(),
                params,
                String::new(),
            )
            .unwrap();
        let mut snap = backend.snapshot();
        let mut v6_row = std::collections::BTreeMap::new();
        v6_row.insert("chain".into(), "input".into());
        v6_row.insert("action".into(), "accept".into());
        v6_row.insert("place-before".into(), "0".into());
        snap.generic_tables
            .insert("ipv6/firewall/filter".into(), vec![v6_row]);

        store.save(&snap).unwrap();
        let loaded = store.load().unwrap().expect("config should exist");
        assert!(!loaded.firewall_rules[0].params.contains_key("place-before"));
        assert!(loaded.firewall_rules[0].params.contains_key("protocol"));
        assert!(!loaded.generic_tables["ipv6/firewall/filter"][0].contains_key("place-before"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn change_history_bounds_to_max_and_supports_undo_redo() {
        let mut backend = MockBackend::new();
        let mut history = ChangeHistory::new(3);

        for i in 1..=5 {
            history.record_before(format!("step {i}"), backend.snapshot());
            backend.set_identity(format!("rtr-{i}")).unwrap();
        }
        assert_eq!(history.undo_len(), 3);
        assert_eq!(history.redo_len(), 0);

        let (desc, prev) = history.undo(backend.snapshot()).unwrap();
        assert_eq!(desc, "step 5");
        backend.restore(prev).unwrap();
        assert_eq!(backend.identity(), "rtr-4");
        assert_eq!(history.redo_len(), 1);

        let (desc_redo, next) = history.redo(backend.snapshot()).unwrap();
        assert_eq!(desc_redo, "step 5");
        backend.restore(next).unwrap();
        assert_eq!(backend.identity(), "rtr-5");
        assert_eq!(history.redo_len(), 0);
    }

    #[test]
    fn or48_change_history_evicts_oldest_when_memory_budget_exceeded() {
        let backend = MockBackend::new();
        let mut history = ChangeHistory::new(100);
        let big_comment = "x".repeat(512 * 1024);
        for i in 0..80 {
            let mut snap = backend.snapshot();
            let mut row = std::collections::BTreeMap::new();
            row.insert("comment".into(), format!("{big_comment}-{i}"));
            snap.generic_tables.insert("test/big".into(), vec![row; 2]);
            history.record_before(format!("big-{i}"), snap);
        }
        // 80 * ~1 MiB = 80 MiB exceeds MAX_HISTORY_BYTES (32 MiB), so oldest entries must be evicted.
        assert!(
            history.undo_len() <= 35,
            "expected memory-capped undo stack, got {} entries",
            history.undo_len()
        );
        assert!(history.undo_len() >= 1);
    }
}
