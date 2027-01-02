//! Host names in firewall addresses. A name without any known address leaves only its own rule
//! or address-list entry out of the ruleset; it is looked up again until it can be installed.
//! The last addresses of every name are kept on disk, so that a rule is in force at boot before
//! DNS answers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Start of the error and warning text for a name that does not resolve.
pub const UNRESOLVED: &str = "host name does not resolve";

/// Longer than the retry period, so that a render seldom has to look a name up again.
const CACHE_FOR: Duration = Duration::from_secs(90);
/// How long one firewall load, or one command, waits for all its names together.
const LOOKUP_WAIT: Duration = Duration::from_secs(2);
/// The retry holds no lock, so it can wait for a slow DNS server.
const RETRY_WAIT: Duration = Duration::from_secs(30);
const MAX_LOOKUPS: usize = 32;

#[derive(Default)]
struct Entry {
    /// `None` for addresses read from disk.
    looked_up: Option<Instant>,
    /// The result of the last lookup that found something.
    addresses: Vec<IpAddr>,
    failed: bool,
}

struct Names {
    cache: BTreeMap<String, Entry>,
    queue: VecDeque<String>,
    /// Queued or being looked up.
    running: BTreeSet<String>,
    workers: usize,
    /// What the last render used for `(name, wants IPv6)`; `None` means it was left out.
    installed: BTreeMap<(String, bool), Option<String>>,
    store: Option<PathBuf>,
}

static NAMES: Mutex<Names> = Mutex::new(Names {
    cache: BTreeMap::new(),
    queue: VecDeque::new(),
    running: BTreeSet::new(),
    workers: 0,
    installed: BTreeMap::new(),
    store: None,
});
static LOOKED_UP: Condvar = Condvar::new();

fn names() -> MutexGuard<'static, Names> {
    NAMES.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn is_host_name(value: &str) -> bool {
    (value.contains('.') || value == "localhost")
        && value.len() <= 253
        && value.chars().any(|c| c.is_ascii_alphabetic())
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// Keep the last known addresses in `path`, and read those saved there before.
pub fn use_store(path: PathBuf) {
    let saved = std::fs::read_to_string(&path).unwrap_or_default();
    let mut guard = names();
    for line in saved.lines() {
        let mut words = line.split_whitespace();
        let Some(name) = words.next().filter(|n| is_host_name(n)) else {
            continue;
        };
        let addresses: Vec<IpAddr> = words.filter_map(|w| w.parse().ok()).collect();
        if !addresses.is_empty() {
            guard
                .cache
                .entry(name.to_string())
                .or_insert_with(|| Entry {
                    looked_up: None,
                    addresses,
                    failed: true,
                });
        }
    }
    guard.store = Some(path);
}

/// Called with the lock held, so that two writers cannot interleave.
fn save(guard: &Names) {
    let Some(path) = &guard.store else {
        return;
    };
    let mut text = String::new();
    for (name, entry) in &guard.cache {
        if entry.addresses.is_empty() {
            continue;
        }
        text.push_str(name);
        for a in &entry.addresses {
            text.push_str(&format!(" {a}"));
        }
        text.push('\n');
    }
    let tmp = path.with_extension("names.tmp");
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn worker() {
    loop {
        let name = {
            let mut guard = names();
            match guard.queue.pop_front() {
                Some(name) => name,
                None => {
                    guard.workers -= 1;
                    return;
                }
            }
        };
        let mut found: Vec<IpAddr> = (name.as_str(), 0u16)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip()).collect())
            .unwrap_or_default();
        found.sort();
        found.dedup();
        let mut guard = names();
        guard.running.remove(&name);
        let entry = guard.cache.entry(name).or_default();
        entry.looked_up = Some(Instant::now());
        entry.failed = found.is_empty();
        if !found.is_empty() && entry.addresses != found {
            entry.addresses = found;
            save(&guard);
        }
        LOOKED_UP.notify_all();
    }
}

/// Look `wanted` up in parallel and wait at most `wait` for all of them together. A recent
/// answer is reused unless `force`. A lookup that takes longer finishes in the background.
fn lookup_all(wanted: &BTreeSet<String>, force: bool, wait: Duration) {
    let deadline = Instant::now() + wait;
    let mut guard = names();
    for name in wanted {
        let recent = guard
            .cache
            .get(name)
            .and_then(|e| e.looked_up)
            .is_some_and(|at| at.elapsed() < CACHE_FOR);
        if (force || !recent) && guard.running.insert(name.clone()) {
            guard.queue.push_back(name.clone());
        }
    }
    while guard.workers < MAX_LOOKUPS.min(guard.queue.len()) {
        guard.workers += 1;
        std::thread::spawn(worker);
    }
    while wanted.iter().any(|n| guard.running.contains(n)) {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            return;
        };
        guard = LOOKED_UP
            .wait_timeout(guard, left)
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

/// Look up all the names of a ruleset at once, before it is rendered.
pub fn prefetch(wanted: &BTreeSet<String>) {
    lookup_all(wanted, false, LOOKUP_WAIT);
}

fn expression(guard: &Names, name: &str, v6: bool) -> Option<String> {
    let found: Vec<String> = guard
        .cache
        .get(name)?
        .addresses
        .iter()
        .filter(|a| a.is_ipv6() == v6)
        .map(ToString::to_string)
        .collect();
    match found.as_slice() {
        [] => None,
        [one] => Some(one.clone()),
        _ => Some(format!("{{ {} }}", found.join(", "))),
    }
}

/// The addresses of `name` in one family, as an nftables expression, for a ruleset after
/// [`prefetch`].
pub fn resolve(name: &str, v6: bool) -> Result<String, String> {
    let mut guard = names();
    let found = expression(&guard, name, v6);
    guard
        .installed
        .insert((name.to_string(), v6), found.clone());
    found.ok_or_else(|| format!("{UNRESOLVED}: '{name}'"))
}

/// Fail on the first of `wanted` that has no address in the family.
pub fn check(wanted: &BTreeSet<String>, v6: bool) -> Result<(), String> {
    prefetch(wanted);
    let guard = names();
    match wanted.iter().find(|n| expression(&guard, n, v6).is_none()) {
        Some(name) => Err(format!("{UNRESOLVED}: '{name}'")),
        None => Ok(()),
    }
}

/// `true` when the last render left `value` (optionally negated) out. Never looks anything up.
pub fn is_pending(value: &str, v6: bool) -> bool {
    let name = value.trim().trim_start_matches('!').trim();
    matches!(names().installed.get(&(name.to_string(), v6)), Some(None))
}

/// Look up again every name that was left out or whose last lookup failed. Returns the names
/// whose addresses now differ from the ruleset; the caller reloads the firewall when there are
/// any. Blocks for the lookups.
pub fn retry() -> Vec<String> {
    let wanted: BTreeSet<String> = {
        let guard = names();
        guard
            .installed
            .iter()
            .filter(|((name, _), used)| {
                used.is_none() || guard.cache.get(name).is_none_or(|e| e.failed)
            })
            .map(|((name, _), _)| name.clone())
            .collect()
    };
    lookup_all(&wanted, true, RETRY_WAIT);
    let mut guard = names();
    let changed: Vec<((String, bool), Option<String>)> = guard
        .installed
        .iter()
        .filter_map(|(key, used)| {
            let now = expression(&guard, &key.0, key.1);
            (now != *used).then(|| (key.clone(), now))
        })
        .collect();
    let mut resolved = BTreeSet::new();
    for (key, now) in changed {
        resolved.insert(key.0.clone());
        guard.installed.insert(key, now);
    }
    resolved.into_iter().collect()
}
