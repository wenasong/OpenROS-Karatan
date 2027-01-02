//! Native OCI container image puller, bundle generator, and `crun` runtime controller
//! for OpenROS-Rust (`container-*.orospkg`).
//!
//! Supports:
//! - Pulling OCI / Docker v2 images from Docker Hub, GHCR, Quay, or custom registries via `curl`
//!   (handling Bearer auth tokens, multi-arch manifest lists/OCI indexes, and layer caching).
//! - Extracting local `.tar` / `.tar.gz` rootfs tarballs from `/rw/files/`.
//! - Zero-config minimal BusyBox rootfs scaffolding when no image is specified.
//! - Generating valid OCI 1.0.2 `config.json` specs and running detached containers via `crun`.
//! - Live status (`running`/`stopped`/`extracting`/`failed`), container log tailing, and live RAM stats.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};

use serde_json::{Value as JsonValue, json};

pub const CONTAINERS_DIR: &str = "/rw/containers";
pub const LAYERS_DIR: &str = "/rw/containers/layers";
pub const CRUN_ROOT: &str = "/run/crun";

/// Host ids behind the ids `0..USERNS_SIZE` of a container, so that no container user, root
/// included, is a user of the router.
const USERNS_BASE: u32 = 100_000;
const USERNS_SIZE: u32 = 65_536;

#[derive(Debug, Clone)]
pub struct ContainerSpec {
    pub name: String,
    pub remote_image: String,
    pub file: String,
    pub root_dir: PathBuf,
    pub entrypoint: String,
    pub cmd: String,
    pub hostname: String,
    pub start_on_boot: bool,
    pub envs: Vec<(String, String)>,
    pub mounts: Vec<(String, String, bool)>, // (src, dst, readonly)
    pub registry_user: String,
    pub registry_pass: String,
}

#[derive(Debug, Clone)]
pub struct RuntimeOverlayState {
    /// "stopped", "starting", "running", "stopping", "extracting", "failed"
    pub status: String,
    pub last_error: String,
}

static RUNTIME_STATES: OnceLock<Mutex<BTreeMap<String, RuntimeOverlayState>>> = OnceLock::new();

fn state_map() -> &'static Mutex<BTreeMap<String, RuntimeOverlayState>> {
    RUNTIME_STATES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn set_runtime_state(name: &str, status: &str, err: &str) {
    if let Ok(mut g) = state_map().lock() {
        g.insert(
            name.to_string(),
            RuntimeOverlayState {
                status: status.to_string(),
                last_error: err.to_string(),
            },
        );
    }
}

pub fn get_runtime_state(name: &str) -> Option<RuntimeOverlayState> {
    state_map().lock().ok().and_then(|g| g.get(name).cloned())
}

pub fn crun_bin() -> Option<&'static str> {
    ["/usr/bin/crun", "/bin/crun", "/usr/sbin/crun"]
        .into_iter()
        .find(|&p| Path::new(p).exists())
        .map(|v| v as _)
}

fn curl_bin() -> Option<&'static str> {
    ["/usr/bin/curl", "/bin/curl"]
        .into_iter()
        .find(|&p| Path::new(p).exists())
        .map(|v| v as _)
}

/// Sanitize a container name for filesystem and crun usage.
pub fn safe_container_name(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "container1".into()
    } else {
        clean
    }
}

/// Resolve bundle root directory for a container.
///
/// Always confined under [`CONTAINERS_DIR`] -- only the final path component of `configured` is
/// used (same sandboxing as `openros_engine::Engine::resolve_file_path`), so an absolute path or
/// a `../` traversal can never point this at an arbitrary directory. This matters beyond simple
/// confinement: the container's bundle directory is `std::fs::remove_dir_all`'d on delete, so an
/// unconfined `root-dir` -- reachable with only `Policy::Write` via
/// `PUT /rest/generic/container/list` -- would let that actor recursively delete anything on the
/// filesystem their privilege can reach, not just this container's own files.
pub fn resolve_root_dir(name: &str, configured: &str) -> PathBuf {
    let trimmed = configured.trim();
    let base_name = if trimmed.is_empty() {
        safe_container_name(name)
    } else {
        PathBuf::from(trimmed)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| safe_container_name(name))
    };
    PathBuf::from(CONTAINERS_DIR).join(base_name)
}

/// Parse an OCI / Docker image reference into `(registry, repository, tag)`.
pub fn parse_image_ref(raw: &str) -> (String, String, String) {
    let s = raw.trim();
    let (without_digest, digest_opt) = match s.split_once('@') {
        Some((a, d)) => (a, Some(d)),
        None => (s, None),
    };
    // Split tag only if ':' appears after the last '/'
    let last_slash = without_digest.rfind('/');
    let (name_part, tag) = match without_digest.rfind(':') {
        Some(colon) if last_slash.is_none_or(|sl| colon > sl) => (
            &without_digest[..colon],
            digest_opt
                .unwrap_or(&without_digest[colon + 1..])
                .to_string(),
        ),
        _ => (without_digest, digest_opt.unwrap_or("latest").to_string()),
    };

    let (registry, repo) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            let reg = if first == "docker.io" || first == "index.docker.io" {
                "registry-1.docker.io"
            } else {
                first
            };
            let full_repo = if reg == "registry-1.docker.io" && !rest.contains('/') {
                format!("library/{rest}")
            } else {
                rest.to_string()
            };
            (reg.to_string(), full_repo)
        }
        Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
        None => (
            "registry-1.docker.io".to_string(),
            format!("library/{name_part}"),
        ),
    };
    (registry, repo, tag)
}

pub fn append_container_log(root_dir: &Path, line: &str) {
    let _ = fs::create_dir_all(root_dir);
    let log_path = root_dir.join("container.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{now}] {line}");
    }
}

pub fn read_container_log_lines(root_dir: &Path, max_lines: usize) -> Vec<(u32, String)> {
    let log_path = root_dir.join("container.log");
    let Ok(text) = fs::read_to_string(&log_path) else {
        return Vec::new();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(max_lines);
    all[start..]
        .iter()
        .map(|line| {
            if let Some(rest) = line.strip_prefix('[')
                && let Some((ts_str, msg)) = rest.split_once("] ")
                && let Ok(ts) = ts_str.parse::<u32>()
            {
                return (ts, msg.to_string());
            }
            (now, (*line).to_string())
        })
        .collect()
}

/// Query `crun --root /run/crun list -f json` and return `name -> (status, pid)`.
pub fn live_crun_states() -> BTreeMap<String, (String, u32)> {
    let mut out = BTreeMap::new();
    let Some(crun) = crun_bin() else {
        return out;
    };
    let Ok(res) = Command::new(crun)
        .args(["--root", CRUN_ROOT, "list", "-f", "json"])
        .output()
    else {
        return out;
    };
    if !res.status.success() {
        return out;
    }
    let Ok(JsonValue::Array(arr)) = serde_json::from_slice::<JsonValue>(&res.stdout) else {
        return out;
    };
    for item in arr {
        if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
            let status = item
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("stopped")
                .to_string();
            let pid = item.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            out.insert(id.to_string(), (status, pid));
        }
    }
    out
}

/// Read resident memory (RSS bytes) for a running container PID from `/proc/<pid>/statm`.
pub fn process_rss_bytes(pid: u32) -> u64 {
    if pid == 0 {
        return 0;
    }
    let Ok(statm) = fs::read_to_string(format!("/proc/{pid}/statm")) else {
        return 0;
    };
    let pages = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    pages.saturating_mul(4096)
}

/// OR-11: Validate a container bind-mount source path so host root `/` or sensitive system
/// directories can never be mounted into a container. Only paths strictly inside
/// `<base_dir>/mounts/` (no `..` traversal) are permitted.
pub fn validate_mount_src(src: &str, base_dir: &Path) -> Result<PathBuf, String> {
    let trimmed = src.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err("invalid container mount source".into());
    }
    let raw_path = Path::new(trimmed);
    for comp in raw_path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err("container mount source cannot contain '..'".into());
        }
    }
    let mounts_root = base_dir.join("mounts");
    let resolved = if raw_path.is_absolute() {
        if !raw_path.starts_with(&mounts_root) || raw_path == mounts_root {
            return Err(format!(
                "container mount source '{}' must reside inside '{}'",
                trimmed,
                mounts_root.display()
            ));
        }
        raw_path.to_path_buf()
    } else {
        mounts_root.join(raw_path)
    };
    if let Ok(canon_root) = fs::canonicalize(&mounts_root)
        && let Ok(canon_target) = fs::canonicalize(&resolved)
        && !canon_target.starts_with(&canon_root)
    {
        return Err("container mount source escapes mounts directory via symlink".into());
    }
    Ok(resolved)
}

/// Apply the current limits to bundles written by older releases.
///
/// The container package's boot hook starts bundles from their stored
/// `config.json`, so without this an upgraded router keeps running them as root
/// with their old mounts. A config that cannot be read or has the wrong shape
/// loses its autostart flag; a missing uid counts as root.
pub fn harden_stale_bundles(containers: &Path) -> Vec<String> {
    // Take the limits from the generator, so that they cannot drift apart.
    let unnamed = ContainerSpec {
        name: String::new(),
        remote_image: String::new(),
        file: String::new(),
        root_dir: PathBuf::new(),
        entrypoint: String::new(),
        cmd: String::new(),
        hostname: String::new(),
        start_on_boot: false,
        envs: Vec::new(),
        mounts: Vec::new(),
        registry_user: String::new(),
        registry_pass: String::new(),
    };
    let current: JsonValue =
        serde_json::from_str(&build_oci_config_json(&unnamed, &[], &[], &[], "/"))
            .unwrap_or_default();
    let mut notes = Vec::new();
    for dir in fs::read_dir(containers).into_iter().flatten().flatten() {
        let dir = dir.path();
        let config_path = dir.join("config.json");
        if !config_path.is_file() {
            continue;
        }
        let disable = |reason: String| {
            let _ = fs::remove_file(dir.join("autostart"));
            format!(
                "container bundle {} not autostarted: {reason}",
                dir.display()
            )
        };
        let parsed = fs::read(&config_path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<JsonValue>(&raw).ok());
        let Some(mut config) = parsed else {
            notes.push(disable("unreadable config.json".into()));
            continue;
        };
        // Writing into anything but an object would panic and stop the boot replay.
        let object_or_absent = |value: &JsonValue| value.is_null() || value.is_object();
        if !config["process"].is_object()
            || !object_or_absent(&config["process"]["user"])
            || !object_or_absent(&config["linux"])
            || !(config["mounts"].is_null() || config["mounts"].is_array())
        {
            notes.push(disable("malformed config.json".into()));
            continue;
        }
        if config["process"]["user"]["uid"].as_u64().unwrap_or(0) != 0 {
            continue;
        }
        for key in ["user", "capabilities", "noNewPrivileges"] {
            config["process"][key] = current["process"][key].clone();
        }
        for key in ["resources", "maskedPaths", "readonlyPaths"] {
            config["linux"][key] = current["linux"][key].clone();
        }
        if let Some(mounts) = config["mounts"].as_array_mut() {
            mounts.retain(|mount| {
                let source = mount["source"].as_str().unwrap_or("");
                let allowed = mount["type"] != "bind"
                    || source == "/etc/resolv.conf"
                    || (Path::new(source).is_absolute()
                        && validate_mount_src(source, containers).is_ok());
                if !allowed {
                    notes.push(format!(
                        "container bundle {}: mount of '{source}' removed",
                        dir.display()
                    ));
                }
                allowed
            });
        }
        if let Err(e) = fs::write(&config_path, config.to_string()) {
            notes.push(disable(e.to_string()));
        }
    }
    notes
}

/// Render a valid OCI 1.0.2 `config.json` tailored for OpenROS-Rust `crun`.
pub fn build_oci_config_json(
    spec: &ContainerSpec,
    image_entrypoint: &[String],
    image_cmd: &[String],
    image_env: &[String],
    image_workdir: &str,
) -> String {
    let mut args: Vec<String> = Vec::new();
    if !spec.entrypoint.trim().is_empty() {
        args.extend(spec.entrypoint.split_whitespace().map(String::from));
    } else if !image_entrypoint.is_empty() {
        args.extend(image_entrypoint.iter().cloned());
    }
    if !spec.cmd.trim().is_empty() {
        args.extend(spec.cmd.split_whitespace().map(String::from));
    } else if args.is_empty() && !image_cmd.is_empty() {
        args.extend(image_cmd.iter().cloned());
    }

    // Keep interactive base shells (e.g. alpine:latest -> ["/bin/sh"]) alive in detached mode
    let is_bare_shell = args.len() == 1
        && matches!(
            args[0].as_str(),
            "/bin/sh" | "sh" | "/bin/ash" | "ash" | "/bin/bash" | "bash"
        );
    if args.is_empty() || is_bare_shell {
        let sh = if is_bare_shell {
            args[0].clone()
        } else {
            "/bin/sh".to_string()
        };
        args = vec![
            sh,
            "-c".into(),
            "echo 'OpenROS container started' && while true; do sleep 3600; done".into(),
        ];
    }

    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    env_map.insert(
        "PATH".into(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
    );
    env_map.insert("TERM".into(), "xterm".into());
    for e in image_env {
        if let Some((k, v)) = e.split_once('=') {
            env_map.insert(k.to_string(), v.to_string());
        }
    }
    for (k, v) in &spec.envs {
        if !k.is_empty() {
            env_map.insert(k.clone(), v.clone());
        }
    }
    let env_list: Vec<String> = env_map
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();

    let cwd = if image_workdir.trim().is_empty() {
        "/"
    } else {
        image_workdir.trim()
    };
    let hostname = if spec.hostname.trim().is_empty() {
        spec.name.as_str()
    } else {
        spec.hostname.trim()
    };

    let mut mounts: Vec<JsonValue> = vec![
        json!({"destination":"/proc","type":"proc","source":"proc"}),
        json!({"destination":"/dev","type":"tmpfs","source":"tmpfs","options":["nosuid","strictatime","mode=755","size=65536k"]}),
        json!({"destination":"/dev/pts","type":"devpts","source":"devpts","options":["nosuid","noexec","newinstance","ptmxmode=0666","mode=0620"]}),
        json!({"destination":"/dev/shm","type":"tmpfs","source":"shm","options":["nosuid","noexec","nodev","mode=1777","size=65536k"]}),
        json!({"destination":"/sys","type":"sysfs","source":"sysfs","options":["nosuid","noexec","nodev","ro"]}),
    ];
    if Path::new("/etc/resolv.conf").exists() {
        mounts.push(json!({
            "destination": "/etc/resolv.conf",
            "type": "bind",
            "source": "/etc/resolv.conf",
            "options": ["rbind", "ro"]
        }));
    }
    let mounts_base = Path::new("/rw/containers");
    for (src, dst, ro) in &spec.mounts {
        if src.is_empty() || dst.is_empty() {
            continue;
        }
        let Ok(safe_src) = validate_mount_src(src, mounts_base) else {
            continue;
        };
        let opts = if *ro {
            vec!["rbind", "ro"]
        } else {
            vec!["rbind", "rw"]
        };
        mounts.push(json!({
            "destination": dst,
            "type": "bind",
            "source": safe_src.to_string_lossy(),
            "options": opts
        }));
    }

    let doc = json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 1000, "gid": 1000 },
            "args": args,
            "env": env_list,
            "cwd": cwd,
            "capabilities": {
                "bounding": ["CAP_NET_BIND_SERVICE"],
                "effective": ["CAP_NET_BIND_SERVICE"],
                "permitted": ["CAP_NET_BIND_SERVICE"]
            },
            "noNewPrivileges": true
        },
        "root": {
            "path": "rootfs",
            "readonly": false
        },
        "hostname": hostname,
        "mounts": mounts,
        "linux": {
            "namespaces": [
                { "type": "pid" },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" },
                { "type": "user" }
            ],
            "uidMappings": [{ "containerID": 0, "hostID": USERNS_BASE, "size": USERNS_SIZE }],
            "gidMappings": [{ "containerID": 0, "hostID": USERNS_BASE, "size": USERNS_SIZE }],
            "resources": {
                "pids": { "limit": 256 },
                "devices": [{ "allow": false, "access": "rwm" }]
            },
            "maskedPaths": [
                "/proc/acpi",
                "/proc/kcore",
                "/proc/keys",
                "/proc/latency_stats",
                "/proc/timer_list",
                "/proc/timer_stats",
                "/proc/sched_debug",
                "/proc/scsi",
                "/sys/firmware"
            ],
            "readonlyPaths": [
                "/proc/asound",
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger"
            ]
        }
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

/// Scaffold a minimal runnable BusyBox rootfs when no remote image or tarball is configured.
fn scaffold_minimal_rootfs(root_dir: &Path) -> Result<(), String> {
    let rootfs = root_dir.join("rootfs");
    for sub in [
        "bin", "sbin", "etc", "tmp", "proc", "dev", "sys", "var/log", "root",
    ] {
        fs::create_dir_all(rootfs.join(sub))
            .map_err(|e| format!("failed to create rootfs/{sub}: {e}"))?;
    }
    let bb_src = ["/bin/busybox", "/usr/bin/busybox"]
        .iter()
        .find(|p| Path::new(p).exists())
        .copied()
        .ok_or_else(|| "cannot scaffold minimal rootfs: /bin/busybox not found".to_string())?;
    let bb_dst = rootfs.join("bin/busybox");
    fs::copy(bb_src, &bb_dst).map_err(|e| format!("copy busybox failed: {e}"))?;

    // Make busybox executable and link core applets (pure std via Command chmod/ln or unix symlink)
    let _ = Command::new("chmod").args(["0755"]).arg(&bb_dst).status();
    for applet in [
        "sh", "ash", "sleep", "echo", "cat", "ls", "ps", "mkdir", "rm", "cp", "mv", "vi", "grep",
        "awk", "sed", "ping", "wget", "nc", "env", "id", "uname", "hostname",
    ] {
        let link = rootfs.join("bin").join(applet);
        if !link.exists() {
            let _ = std::os::unix::fs::symlink("busybox", &link);
        }
    }
    let _ = fs::write(
        rootfs.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
    );
    let _ = fs::write(rootfs.join("etc/group"), "root:x:0:\nnogroup:x:65534:\n");
    let _ = fs::write(rootfs.join("etc/hosts"), "127.0.0.1 localhost\n");
    Ok(())
}

/// OR-22: Strictly validate OCI content digests (`sha256:<64 hex chars>`) before using them
/// in URLs or cache filenames.
pub fn validate_oci_digest(digest: &str) -> Result<&str, String> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("unsupported OCI digest '{digest}' (expected sha256:<64-hex>)"))?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("malformed OCI sha256 digest '{digest}'"));
    }
    Ok(hex)
}

/// OR-61: Check whether a Bearer `realm` URL is HTTPS and scoped to the configured `registry` host.
pub fn realm_allows_credentials(realm: &str, registry: &str) -> bool {
    let Some(rest) = realm.strip_prefix("https://") else {
        return false;
    };
    let realm_host = rest
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let reg_host = registry
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if realm_host.is_empty() || reg_host.is_empty() {
        return false;
    }
    if realm_host == reg_host {
        return true;
    }
    // Allow official Docker Hub auth realm for registry-1.docker.io
    if reg_host == "registry-1.docker.io" && realm_host == "auth.docker.io" {
        return true;
    }
    // Allow sibling subdomain under the same eTLD+1 only when registry has >= 2 labels
    if let Some((_, reg_parent)) = reg_host.split_once('.')
        && reg_parent.contains('.')
        && realm_host.ends_with(&format!(".{reg_parent}"))
    {
        return true;
    }
    false
}

/// A `curl -K` line. The value is quoted so that it cannot add options.
fn curl_config(option: &str, value: &str) -> String {
    let mut quoted = String::new();
    for c in value.chars() {
        match c {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            _ => quoted.push(c),
        }
    }
    format!("{option} = \"{quoted}\"\n")
}

/// The `-K` line that sends `token`. curl leaves this header out when a redirect goes to
/// another host.
fn bearer_config(token: Option<&str>) -> String {
    token.map_or_else(String::new, |t| {
        curl_config("header", &format!("Authorization: Bearer {t}"))
    })
}

/// Run a curl that was given `-K -`, passing `secrets` on stdin so that they never appear
/// in the process list.
fn run_curl(cmd: &mut Command, secrets: &str, stdout: Stdio) -> std::io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A curl that gives up early closes the pipe; its status says why.
        let _ = std::io::Write::write_all(&mut stdin, secrets.as_bytes());
    }
    child.wait_with_output()
}

fn fetch_registry_token(
    curl: &str,
    registry: &str,
    repo: &str,
    user: &str,
    pass: &str,
) -> Option<String> {
    // Probe /v2/ to discover WWW-Authenticate Bearer realm/service
    let probe_url = format!("https://{registry}/v2/");
    let probe = crate::downloader::command(curl)
        .args([
            "-q",
            "-sSI",
            "--proto",
            "=https",
            "--max-time",
            "15",
            "--",
            &probe_url,
        ])
        .output()
        .ok()?;
    let hdrs = String::from_utf8_lossy(&probe.stdout);
    let auth_line = hdrs
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("www-authenticate:"))?;
    let mut realm = String::new();
    let mut service = String::new();
    for part in auth_line.split(',') {
        let p = part.trim();
        if let Some(idx) = p.find("realm=\"") {
            let rest = &p[idx + 7..];
            if let Some(end) = rest.find('"') {
                realm = rest[..end].to_string();
            }
        }
        if let Some(idx) = p.find("service=\"") {
            let rest = &p[idx + 9..];
            if let Some(end) = rest.find('"') {
                service = rest[..end].to_string();
            }
        }
    }
    if !realm.starts_with("https://") || realm.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let token_url = if service.is_empty() {
        format!("{realm}?scope=repository:{repo}:pull")
    } else {
        format!("{realm}?service={service}&scope=repository:{repo}:pull")
    };
    let mut cmd = crate::downloader::command(curl);
    cmd.args([
        "-q",
        "-fsSL",
        "--max-filesize",
        MAX_METADATA_BYTES,
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "20",
    ]);
    let mut secrets = String::new();
    // OR-61: Only transmit Basic Auth credentials if `realm` belongs to the configured registry.
    if !user.is_empty() && realm_allows_credentials(&realm, registry) {
        secrets = curl_config("user", &format!("{user}:{pass}"));
    }
    cmd.args(["-K", "-", "--", &token_url]);
    let out = run_curl(&mut cmd, &secrets, Stdio::piped()).ok()?;
    if !out.status.success() {
        return None;
    }
    let v: JsonValue = serde_json::from_slice(&out.stdout).ok()?;
    v.get("token")
        .or_else(|| v.get("access_token"))
        .and_then(|t| t.as_str())
        // It goes into a request header; a line break would add another one.
        .filter(|t| !t.chars().any(char::is_control))
        .map(String::from)
}

fn curl_get_json(
    curl: &str,
    url: &str,
    token: Option<&str>,
    accept: &str,
) -> Result<JsonValue, String> {
    let mut cmd = crate::downloader::command(curl);
    cmd.args([
        "-q",
        "-fsSL",
        "--max-filesize",
        MAX_METADATA_BYTES,
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "30",
        "-H",
        &format!("Accept: {accept}"),
    ]);
    cmd.args(["-K", "-", "--", url]);
    let out = run_curl(&mut cmd, &bearer_config(token), Stdio::piped())
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("registry request failed ({url}): {err}"));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid JSON from registry ({url}): {e}"))
}

/// Largest single layer download and registry metadata reply, and the unpacked size of an image.
const MAX_LAYER_BYTES: &str = "2147483648";
const MAX_METADATA_BYTES: &str = "8388608";
const MAX_IMAGE_BYTES: u64 = 4 << 30;

fn escapes_root(path: &str) -> bool {
    path.starts_with('/') || path.split('/').any(|c| c == "..")
}

/// Size of a `tar -tv` entry: the number in front of the date. The owner name is free text, so
/// the largest candidate wins.
fn listed_size(line: &str) -> u64 {
    let words: Vec<&str> = line.split_whitespace().collect();
    words
        .windows(2)
        .filter(|w| w[1].len() == 10 && w[1].split('-').count() == 3)
        .filter_map(|w| w[0].parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

/// Unpack `tar_path` into `rootfs`, taking the unpacked size out of `budget`.
fn extract_tar_into(tar_path: &Path, rootfs: &Path, budget: &mut u64) -> Result<(), String> {
    let mut magic = [0u8; 2];
    if let Ok(mut f) = fs::File::open(tar_path) {
        use std::io::Read;
        let _ = f.read(&mut magic);
    }
    let (list_flag, extract_flag) = match magic {
        [0x1F, 0x8B] => ("-tzvf", "-xzf"),
        [0xFD, 0x37] => ("-tJvf", "-xJf"),
        _ => ("-tvf", "-xf"),
    };
    // OR-22: Pre-scan tar archive entries to reject path traversal (`..`), absolute paths,
    // device nodes, or symlinks/hardlinks escaping rootfs before extraction.
    let list_out = Command::new("tar")
        .args([list_flag])
        .arg(tar_path)
        .output()
        .map_err(|e| format!("failed to inspect tar archive: {e}"))?;
    if !list_out.status.success() {
        return Err(format!("tar inspection failed ({})", tar_path.display()));
    }
    let listing = String::from_utf8_lossy(&list_out.stdout);
    for line in listing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('b') || trimmed.starts_with('c') {
            return Err(format!("tar contains forbidden device node: {trimmed}"));
        }
        // Symlinks may point anywhere: `merge_layer` confines them to the rootfs. Every other
        // link is a hard link and must stay inside the archive. A name may itself contain the
        // separator, so every possible target is checked.
        if !trimmed.starts_with('l') {
            if let Some(word) = trimmed.split_whitespace().last()
                && escapes_root(word)
            {
                return Err(format!("tar contains unsafe path: {word}"));
            }
            for separator in [" -> ", " link to "] {
                for (at, _) in line.match_indices(separator) {
                    let target = &line[at + separator.len()..];
                    if escapes_root(target) {
                        return Err(format!("tar contains unsafe link target: {target}"));
                    }
                }
            }
        }
        *budget = budget
            .checked_sub(listed_size(trimmed))
            .ok_or("image unpacks to more than the size limit")?;
    }
    // Names are checked from the plain listing, where spaces cannot hide part of a path.
    let names_out = Command::new("tar")
        .args([list_flag.replace('v', "")])
        .arg(tar_path)
        .output()
        .map_err(|e| format!("failed to inspect tar archive: {e}"))?;
    if !names_out.status.success() {
        return Err(format!("tar inspection failed ({})", tar_path.display()));
    }
    let names = String::from_utf8_lossy(&names_out.stdout);
    // BusyBox tar prints a newline inside a link target as it is, which leaves the rest of the
    // target on a line of its own where nothing above recognises it.
    if names.lines().count() != listing.lines().count() {
        return Err("tar contains a link target or owner name with a line break".into());
    }
    if let Some(name) = names.lines().find(|name| escapes_root(name)) {
        return Err(format!("tar contains unsafe path: {name}"));
    }
    // Unpack into an empty directory, where tar has no earlier link to follow, then move the
    // result into the rootfs without following links out of it.
    let stage = rootfs.with_file_name(".layer");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| format!("mkdir {}: {e}", stage.display()))?;
    let result = Command::new("tar")
        .args([extract_flag])
        .arg(tar_path)
        .arg("-C")
        .arg(&stage)
        .output()
        .map_err(|e| format!("failed to run tar: {e}"))
        .and_then(|out| {
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!(
                    "tar extract failed ({}): {err}",
                    tar_path.display()
                ));
            }
            // BusyBox tar makes hard links last and follows a symlink in their target.
            if links_outside(&stage).map_err(|e| format!("check layer: {e}"))? {
                return Err("tar contains a hard link to a file outside the layer".into());
            }
            let root = fs::canonicalize(rootfs).map_err(|e| format!("resolve rootfs: {e}"))?;
            merge_layer(&stage, &root, &root).map_err(|e| format!("merge layer: {e}"))
        });
    let _ = fs::remove_dir_all(&stage);
    result
}

/// Whether a file under `dir` has more names than `dir` holds, so that one of them is elsewhere.
#[cfg(unix)]
fn links_outside(dir: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let mut unseen = BTreeMap::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                dirs.push(path);
            } else if meta.nlink() > 1 {
                *unseen
                    .entry((meta.dev(), meta.ino()))
                    .or_insert(meta.nlink()) -= 1;
            }
        }
    }
    Ok(unseen.values().any(|&names| names > 0))
}

#[cfg(not(unix))]
fn links_outside(_dir: &Path) -> std::io::Result<bool> {
    Ok(false)
}

/// Move the unpacked layer at `src` into `dst`, a real directory inside the rootfs at `root`.
#[cfg(unix)]
fn merge_layer(src: &Path, dst: &Path, root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, lchown, symlink};
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let (from, to) = (entry.path(), dst.join(entry.file_name()));
        let meta = fs::symlink_metadata(&from)?;
        let old = fs::symlink_metadata(&to).ok();
        if meta.is_dir() {
            // A link to a directory is kept and merged into; it can only lead inside the rootfs.
            let linked = old.as_ref().is_some_and(|m| m.is_symlink()) && to.is_dir();
            if !linked {
                if old.as_ref().is_none_or(|m| !m.is_dir()) {
                    if old.is_some() {
                        fs::remove_file(&to)?;
                    }
                    fs::create_dir(&to)?;
                }
                let _ = lchown(&to, Some(meta.uid()), Some(meta.gid()));
                fs::set_permissions(&to, meta.permissions())?;
            }
            let real = fs::canonicalize(&to)?;
            if !real.starts_with(root) {
                return Err(std::io::Error::other("directory leaves the rootfs"));
            }
            merge_layer(&from, &real, root)?;
            continue;
        }
        match old {
            Some(m) if m.is_dir() => fs::remove_dir_all(&to)?,
            Some(_) => fs::remove_file(&to)?,
            None => {}
        }
        if meta.is_symlink() {
            let parent = dst.strip_prefix(root).map_err(std::io::Error::other)?;
            symlink(confined_target(&fs::read_link(&from)?, parent), &to)?;
            let _ = lchown(&to, Some(meta.uid()), Some(meta.gid()));
        } else {
            fs::rename(&from, &to)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn merge_layer(_src: &Path, _dst: &Path, _root: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other("container images need a Unix host"))
}

/// Target for a symlink in directory `parent` (relative to the rootfs) that the host resolves the
/// way the container does: relative, with `..` only in front and never above the rootfs.
#[cfg(unix)]
fn confined_target(target: &Path, parent: &Path) -> PathBuf {
    use std::path::Component;
    let depth = parent.components().count();
    let ups = target
        .components()
        .take_while(|c| *c == Component::ParentDir)
        .count();
    if target.is_relative()
        && ups <= depth
        && target
            .components()
            .skip(ups)
            .all(|c| c != Component::ParentDir)
    {
        return target.to_path_buf();
    }
    let mut inside: Vec<Component> = if target.is_absolute() {
        Vec::new()
    } else {
        parent.components().collect()
    };
    for c in target.components() {
        match c {
            Component::ParentDir => {
                inside.pop();
            }
            Component::Normal(_) => inside.push(c),
            _ => {}
        }
    }
    let mut out: PathBuf = std::iter::repeat_n(Component::ParentDir, depth)
        .chain(inside)
        .collect();
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Pull an OCI / Docker image into `spec.root_dir/rootfs` and return `(entrypoint, cmd, env, workdir)`.
#[allow(clippy::type_complexity)]
fn pull_remote_image(
    spec: &ContainerSpec,
) -> Result<(Vec<String>, Vec<String>, Vec<String>, String), String> {
    let curl = curl_bin().ok_or_else(|| "curl binary not found in rootfs".to_string())?;
    let (registry, repo, tag) = parse_image_ref(&spec.remote_image);
    append_container_log(
        &spec.root_dir,
        &format!("Pulling image {registry}/{repo}:{tag}..."),
    );

    let token = fetch_registry_token(
        curl,
        &registry,
        &repo,
        &spec.registry_user,
        &spec.registry_pass,
    );
    let accept_all = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json";
    let manifest_url = format!("https://{registry}/v2/{repo}/manifests/{tag}");
    let mut manifest = curl_get_json(curl, &manifest_url, token.as_deref(), accept_all)?;

    // Handle multi-arch manifest list / OCI image index -> select linux/amd64 (or host arch)
    if let Some(list) = manifest.get("manifests").and_then(|v| v.as_array()) {
        let want_arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            _ => "amd64",
        };
        let chosen = list
            .iter()
            .find(|m| {
                m.get("platform")
                    .and_then(|p| p.get("os"))
                    .and_then(|s| s.as_str())
                    == Some("linux")
                    && m.get("platform")
                        .and_then(|p| p.get("architecture"))
                        .and_then(|s| s.as_str())
                        == Some(want_arch)
            })
            .or_else(|| list.first())
            .and_then(|m| m.get("digest"))
            .and_then(|d| d.as_str())
            .ok_or_else(|| "no matching linux manifest found in image index".to_string())?;
        let child_url = format!("https://{registry}/v2/{repo}/manifests/{chosen}");
        let accept_v2 = "application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json";
        manifest = curl_get_json(curl, &child_url, token.as_deref(), accept_v2)?;
    }

    // Fetch image config blob for Entrypoint/Cmd/Env/WorkingDir
    let mut img_ep = Vec::new();
    let mut img_cmd = Vec::new();
    let mut img_env = Vec::new();
    let mut img_wd = String::new();
    if let Some(cfg_digest) = manifest
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|d| d.as_str())
    {
        let cfg_url = format!("https://{registry}/v2/{repo}/blobs/{cfg_digest}");
        if let Ok(cfg_json) = curl_get_json(curl, &cfg_url, token.as_deref(), "*/*")
            && let Some(cfg) = cfg_json.get("config")
        {
            if let Some(arr) = cfg.get("Entrypoint").and_then(|v| v.as_array()) {
                img_ep = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
            }
            if let Some(arr) = cfg.get("Cmd").and_then(|v| v.as_array()) {
                img_cmd = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
            }
            if let Some(arr) = cfg.get("Env").and_then(|v| v.as_array()) {
                img_env = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
            }
            if let Some(wd) = cfg.get("WorkingDir").and_then(|v| v.as_str()) {
                img_wd = wd.to_string();
            }
        }
    }

    // Download & extract layers
    let layers = manifest
        .get("layers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "image manifest contains no layers".to_string())?;
    fs::create_dir_all(LAYERS_DIR).map_err(|e| format!("mkdir layers: {e}"))?;
    let rootfs = spec.root_dir.join("rootfs");
    fs::create_dir_all(&rootfs).map_err(|e| format!("mkdir rootfs: {e}"))?;

    let mut budget = MAX_IMAGE_BYTES;
    for (idx, layer) in layers.iter().enumerate() {
        let Some(digest) = layer.get("digest").and_then(|d| d.as_str()) else {
            continue;
        };
        // OR-22: Strictly validate sha256 digest before constructing filename or URL.
        let expected_hex = validate_oci_digest(digest)?.to_ascii_lowercase();
        let fname = format!("sha256_{expected_hex}.tar.gz");
        let layer_path = Path::new(LAYERS_DIR).join(&fname);
        if !layer_path.exists() {
            append_container_log(
                &spec.root_dir,
                &format!(
                    "Downloading layer {}/{} ({digest})...",
                    idx + 1,
                    layers.len()
                ),
            );
            let tmp_path = layer_path.with_extension("part");
            let blob_url = format!("https://{registry}/v2/{repo}/blobs/sha256:{expected_hex}");
            let mut cmd = crate::downloader::command(curl);
            cmd.args([
                "-q",
                "-fsSL",
                "--max-filesize",
                MAX_LAYER_BYTES,
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-time",
                "300",
            ]);
            cmd.args(["-K", "-", "--", &blob_url]);
            let _ = fs::remove_file(&tmp_path);
            // The daemon opens the file, so curl needs no write access to the cache.
            let out = fs::File::create_new(&tmp_path)
                .and_then(|file| run_curl(&mut cmd, &bearer_config(token.as_deref()), file.into()))
                .map_err(|e| format!("failed to run curl for layer: {e}"))?;
            if !out.status.success() {
                let _ = fs::remove_file(&tmp_path);
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("layer download failed ({digest}): {err}"));
            }
            // OR-22: Verify downloaded layer SHA-256 matches manifest digest before caching/extracting.
            let actual_hex = crate::packages::sha256_file_hex(&tmp_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("layer sha256 computation failed ({digest}): {e}")
            })?;
            if actual_hex != expected_hex {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "layer digest mismatch: expected {expected_hex}, got {actual_hex}"
                ));
            }
            fs::rename(&tmp_path, &layer_path)
                .map_err(|e| format!("rename layer cache failed: {e}"))?;
        }
        append_container_log(
            &spec.root_dir,
            &format!("Extracting layer {}/{}...", idx + 1, layers.len()),
        );
        extract_tar_into(&layer_path, &rootfs, &mut budget)?;
    }

    append_container_log(
        &spec.root_dir,
        &format!(
            "Image {registry}/{repo}:{tag} extracted ({} layers)",
            layers.len()
        ),
    );
    Ok((img_ep, img_cmd, img_env, img_wd))
}

/// A rootfs directory that still belongs to a host id has not been given to the user namespace.
#[cfg(unix)]
fn needs_shift(rootfs: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    rootfs.is_dir() && rootfs.uid() < USERNS_SIZE
}

/// Give a tree to the container's user namespace: image id N becomes host id `USERNS_BASE + N`.
/// Links are not followed, and a directory is shifted after its content so that an interrupted
/// run is done again.
#[cfg(unix)]
fn shift_ownership(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, lchown};
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            shift_ownership(&entry?.path())?;
        }
    }
    // An id that is already shifted, such as a second name of the same file, stays.
    let shifted = |id: u32| {
        if id < USERNS_SIZE {
            USERNS_BASE + id
        } else {
            id
        }
    };
    let (uid, gid) = (shifted(meta.uid()), shifted(meta.gid()));
    if (uid, gid) != (meta.uid(), meta.gid()) {
        lchown(path, Some(uid), Some(gid))?;
        // Changing the owner clears the set-id bits.
        if !meta.is_symlink() {
            fs::set_permissions(path, meta.permissions())?;
        }
    }
    Ok(())
}

/// Whether `dir` or an entry right under it belongs to uid 1000, as a container without the user
/// namespace left it.
#[cfg(unix)]
fn has_data_of_earlier_release(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let old = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.uid() == 1000);
    old(dir)
        || fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| old(&entry.path()))
}

#[cfg(not(unix))]
fn has_data_of_earlier_release(_dir: &Path) -> bool {
    false
}

#[cfg(not(unix))]
fn needs_shift(_rootfs: &fs::Metadata) -> bool {
    false
}

#[cfg(not(unix))]
fn shift_ownership(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Ensure `<root_dir>/rootfs` and `<root_dir>/config.json` are ready.
pub fn prepare_bundle(spec: &ContainerSpec, force_repull: bool) -> Result<(), String> {
    fs::create_dir_all(&spec.root_dir)
        .map_err(|e| format!("mkdir {}: {e}", spec.root_dir.display()))?;
    let rootfs = spec.root_dir.join("rootfs");
    let cfg_path = spec.root_dir.join("config.json");

    if force_repull && rootfs.exists() {
        let _ = fs::remove_dir_all(&rootfs);
    }

    let mut img_ep = Vec::new();
    let mut img_cmd = Vec::new();
    let mut img_env = Vec::new();
    let mut img_wd = String::new();

    if !rootfs.exists()
        || fs::read_dir(&rootfs)
            .map(|mut d| d.next().is_none())
            .unwrap_or(true)
    {
        if !spec.file.trim().is_empty() {
            let src = if spec.file.starts_with('/') {
                PathBuf::from(spec.file.trim())
            } else {
                PathBuf::from("/rw/files").join(spec.file.trim())
            };
            if !src.exists() {
                return Err(format!("container archive not found: {}", src.display()));
            }
            fs::create_dir_all(&rootfs).map_err(|e| format!("mkdir rootfs: {e}"))?;
            append_container_log(&spec.root_dir, &format!("Extracting {}...", src.display()));
            let mut budget = MAX_IMAGE_BYTES;
            extract_tar_into(&src, &rootfs, &mut budget).inspect_err(|_| {
                let _ = fs::remove_dir_all(&rootfs);
            })?;
        } else if !spec.remote_image.trim().is_empty() {
            // A half unpacked image must not be taken for a complete one on the next start.
            let (ep, cmd, env, wd) = pull_remote_image(spec).inspect_err(|_| {
                let _ = fs::remove_dir_all(&rootfs);
            })?;
            img_ep = ep;
            img_cmd = cmd;
            img_env = env;
            img_wd = wd;
        } else {
            append_container_log(
                &spec.root_dir,
                "No remote image specified; scaffolding minimal BusyBox rootfs...",
            );
            scaffold_minimal_rootfs(&spec.root_dir)?;
        }
    }

    let owner = fs::symlink_metadata(&rootfs).map_err(|e| format!("stat rootfs: {e}"))?;
    if needs_shift(&owner) {
        // An instance started without the user namespace must not change the tree meanwhile.
        stop_container(&spec.name, &spec.root_dir);
        shift_ownership(&rootfs).map_err(|e| format!("shift rootfs ownership: {e}"))?;
    }

    // Data in mounts is the user's: its owner is reported, never changed.
    for (src, _, read_only) in &spec.mounts {
        if !read_only
            && let Ok(dir) = validate_mount_src(src, Path::new("/rw/containers"))
            && has_data_of_earlier_release(&dir)
        {
            let id = USERNS_BASE + 1000;
            eprintln!(
                "warning: container '{}' cannot write '{}', its files belong to uid 1000; run: chown -R {id}:{id} {}",
                spec.name.escape_debug(),
                dir.display(),
                dir.display()
            );
        }
    }

    // [I-04] Always regenerate config.json so edited hostname/cmd/entrypoint/env/mounts apply on restart
    let cfg_str = build_oci_config_json(spec, &img_ep, &img_cmd, &img_env, &img_wd);
    fs::write(&cfg_path, cfg_str).map_err(|e| format!("write {}: {e}", cfg_path.display()))?;

    let autostart_flag = spec.root_dir.join("autostart");
    if spec.start_on_boot {
        let _ = fs::write(&autostart_flag, "1\n");
    } else {
        let _ = fs::remove_file(&autostart_flag);
    }
    Ok(())
}

/// Start an already-prepared OCI bundle with `crun --root /run/crun run -d`.
fn exec_crun_start(spec: &ContainerSpec) -> Result<(), String> {
    let crun = crun_bin().ok_or_else(|| {
        "container package not installed (install container-*.orospkg and reboot)".to_string()
    })?;
    let _ = fs::create_dir_all(CRUN_ROOT);
    let _ = fs::create_dir_all("/sys/fs/cgroup");
    let _ = Command::new("mount")
        .args(["-t", "cgroup2", "none", "/sys/fs/cgroup"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let cname = safe_container_name(&spec.name);
    // Clean up any stale exited container state with the same name
    let _ = Command::new(crun)
        .args(["--root", CRUN_ROOT, "delete", "-f", &cname])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let log_path = spec.root_dir.join("container.log");
    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("open container.log: {e}"))?;
    let log_err = log_out
        .try_clone()
        .map_err(|e| format!("clone container.log handle: {e}"))?;

    // [I-02] Store PID files outside `CRUN_ROOT` (`/run/crun`) because `crun --root /run/crun list`
    // treats every entry inside `CRUN_ROOT` as a container directory and fails on `*.pid` files.
    let pid_dir = "/run/openros-crun-pids";
    let _ = fs::create_dir_all(pid_dir);
    let _ = fs::remove_file(format!("{CRUN_ROOT}/{cname}.pid"));
    let pid_file = format!("{pid_dir}/{cname}.pid");
    let status = Command::new(crun)
        .args([
            "--root",
            CRUN_ROOT,
            "run",
            "-d",
            "--pid-file",
            &pid_file,
            "-b",
        ])
        .arg(&spec.root_dir)
        .arg(&cname)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err))
        .status()
        .map_err(|e| format!("failed to execute crun: {e}"))?;

    if !status.success() {
        let tail = read_container_log_lines(&spec.root_dir, 4)
            .into_iter()
            .map(|(_, m)| m)
            .collect::<Vec<_>>()
            .join(" | ");
        return Err(if tail.is_empty() {
            format!("crun exited with status {status}")
        } else {
            tail
        });
    }
    append_container_log(&spec.root_dir, &format!("Container '{cname}' started"));
    Ok(())
}

/// Start a container. If a remote image needs to be downloaded first, spawns a background
/// pull-and-start task (marking status `extracting`) so WinBox/WebFig never times out!
pub fn start_container(spec: ContainerSpec) -> Result<String, String> {
    if crun_bin().is_none() {
        return Err(
            "container package not installed (install container-*.orospkg and reboot)".into(),
        );
    }
    let cfg_path = spec.root_dir.join("config.json");
    let rootfs = spec.root_dir.join("rootfs");
    let needs_pull = !spec.remote_image.trim().is_empty()
        && (!cfg_path.exists()
            || !rootfs.exists()
            || fs::read_dir(&rootfs)
                .map(|mut d| d.next().is_none())
                .unwrap_or(true));

    if needs_pull {
        let cname = spec.name.clone();
        set_runtime_state(&cname, "extracting", "");
        std::thread::spawn(move || {
            match prepare_bundle(&spec, false).and_then(|_| exec_crun_start(&spec)) {
                Ok(()) => set_runtime_state(&spec.name, "running", ""),
                Err(e) => {
                    append_container_log(&spec.root_dir, &format!("ERROR: {e}"));
                    set_runtime_state(&spec.name, "failed", &e);
                }
            }
        });
        return Ok("extracting".into());
    }

    set_runtime_state(&spec.name, "starting", "");
    prepare_bundle(&spec, false)?;
    match exec_crun_start(&spec) {
        Ok(()) => {
            set_runtime_state(&spec.name, "running", "");
            Ok("running".into())
        }
        Err(e) => {
            append_container_log(&spec.root_dir, &format!("ERROR: {e}"));
            set_runtime_state(&spec.name, "failed", &e);
            Err(e)
        }
    }
}

/// Stop and remove the live `crun` instance (preserving rootfs & config.json).
pub fn stop_container(name: &str, root_dir: &Path) {
    set_runtime_state(name, "stopping", "");
    if let Some(crun) = crun_bin() {
        let cname = safe_container_name(name);
        let _ = Command::new(crun)
            .args(["--root", CRUN_ROOT, "kill", &cname, "TERM"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        std::thread::sleep(std::time::Duration::from_millis(250));
        let _ = Command::new(crun)
            .args(["--root", CRUN_ROOT, "delete", "-f", &cname])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    append_container_log(root_dir, &format!("Container '{name}' stopped"));
    set_runtime_state(name, "stopped", "");
}

/// Trigger asynchronous repull of a container's remote image.
pub fn repull_container(spec: ContainerSpec) -> Result<(), String> {
    if spec.remote_image.trim().is_empty() {
        return Err("no remote-image configured to repull".into());
    }
    stop_container(&spec.name, &spec.root_dir);
    set_runtime_state(&spec.name, "extracting", "");
    std::thread::spawn(move || match prepare_bundle(&spec, true) {
        Ok(()) => set_runtime_state(&spec.name, "stopped", ""),
        Err(e) => {
            append_container_log(&spec.root_dir, &format!("REPULL ERROR: {e}"));
            set_runtime_state(&spec.name, "failed", &e);
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_config_values_stay_one_option() {
        assert_eq!(
            curl_config("user", "a:b\"c\\d\noutput = x"),
            "user = \"a:b\\\"c\\\\d\\noutput = x\"\n"
        );
        assert_eq!(bearer_config(None), "");
        assert_eq!(
            bearer_config(Some("t0k")),
            "header = \"Authorization: Bearer t0k\"\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn image_links_are_kept_and_never_lead_out_of_rootfs() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("openros-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (host, root) = (dir.join("host"), dir.join("b/rootfs"));
        fs::create_dir_all(&host).unwrap();
        fs::create_dir_all(&root).unwrap();
        fs::write(host.join("keep"), "host").unwrap();
        let unpack = |name: &str, build: &dyn Fn(&Path)| {
            let src = dir.join(name);
            fs::create_dir_all(&src).unwrap();
            build(&src);
            let tar = dir.join(format!("{name}.tar"));
            let status = Command::new("/usr/bin/tar")
                .arg("-cf")
                .arg(&tar)
                .arg("-C")
                .arg(&src)
                .arg(".")
                .status()
                .unwrap();
            assert!(status.success());
            extract_tar_into(&tar, &root, &mut (1 << 20))
        };

        // The usual Alpine layout, plus links that name a host directory.
        unpack("one", &|s| {
            fs::create_dir_all(s.join("bin")).unwrap();
            fs::create_dir_all(s.join("usr/bin")).unwrap();
            fs::write(s.join("bin/busybox"), "bb").unwrap();
            symlink("/bin/busybox", s.join("bin/sh")).unwrap();
            symlink("../../bin/busybox", s.join("usr/bin/env")).unwrap();
            symlink(&host, s.join("abs")).unwrap();
            symlink("../../../../../../../..", s.join("up")).unwrap();
            fs::hard_link(s.join("bin/busybox"), s.join("bin/hard")).unwrap();
        })
        .unwrap();
        assert_eq!(fs::read_to_string(root.join("bin/sh")).unwrap(), "bb");
        assert_eq!(fs::read_to_string(root.join("usr/bin/env")).unwrap(), "bb");
        assert_eq!(fs::read_to_string(root.join("bin/hard")).unwrap(), "bb");
        assert!(
            fs::canonicalize(root.join("up"))
                .unwrap()
                .ends_with("b/rootfs")
        );

        // A later layer writes through those links and replaces one of them.
        unpack("two", &|s| {
            for sub in ["abs", "up/etc"] {
                fs::create_dir_all(s.join(sub)).unwrap();
            }
            fs::write(s.join("abs/keep"), "layer").unwrap();
            fs::write(s.join("up/etc/motd"), "layer").unwrap();
            fs::write(s.join("bin-sh"), "x").unwrap();
        })
        .unwrap();
        assert_eq!(fs::read_to_string(host.join("keep")).unwrap(), "host");
        assert_eq!(fs::read_dir(&host).unwrap().count(), 1);
        assert_eq!(fs::read_to_string(root.join("etc/motd")).unwrap(), "layer");
        assert!(!dir.join("b/.layer").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn hard_link_through_a_symlink_does_not_reach_outside_the_layer() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let dir = std::env::temp_dir().join(format!("openros-hard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (host, root, src) = (dir.join("host"), dir.join("b/rootfs"), dir.join("src"));
        for d in [&host, &root, &src] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(host.join("f"), "host").unwrap();
        // The archive holds the symlink `d` and `h`, a hard link to `d/f`.
        symlink(&host, src.join("d")).unwrap();
        fs::write(src.join("f"), "x").unwrap();
        fs::hard_link(src.join("f"), src.join("h")).unwrap();
        let tar = dir.join("layer.tar");
        let gnu = |args: &[&str]| {
            let status = Command::new("/usr/bin/tar")
                .args(args)
                .current_dir(&src)
                .status()
                .unwrap();
            assert!(status.success());
        };
        let path = tar.to_str().unwrap();
        gnu(&["-cf", path, "--transform=s,^f$,d/f,S", "d", "f", "h"]);
        gnu(&["--delete", "-f", path, "d/f"]);

        assert!(extract_tar_into(&tar, &root, &mut (1 << 20)).is_err());
        assert!(!root.join("h").exists());
        assert_eq!(fs::metadata(host.join("f")).unwrap().nlink(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rootfs_is_given_to_the_user_namespace_once() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
        let dir = std::env::temp_dir().join(format!("openros-shift-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();
        // Changing owners needs root.
        if fs::metadata(&root).unwrap().uid() != 0 {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        fs::write(dir.join("outside"), "host").unwrap();
        fs::write(root.join("su"), "x").unwrap();
        fs::set_permissions(root.join("su"), fs::Permissions::from_mode(0o4755)).unwrap();
        fs::hard_link(root.join("su"), root.join("su2")).unwrap();
        fs::write(root.join("app"), "x").unwrap();
        chown(root.join("app"), Some(1000), Some(1000)).unwrap();
        symlink("../outside", root.join("link")).unwrap();

        assert!(has_data_of_earlier_release(&root));
        assert!(needs_shift(&fs::symlink_metadata(&root).unwrap()));
        shift_ownership(&root).unwrap();
        let owner = |name: &str| {
            let meta = fs::symlink_metadata(root.join(name)).unwrap();
            (meta.uid(), meta.gid())
        };
        for name in [".", "su", "su2", "link"] {
            assert_eq!(owner(name), (USERNS_BASE, USERNS_BASE), "{name}");
        }
        assert_eq!(owner("app"), (USERNS_BASE + 1000, USERNS_BASE + 1000));
        assert_eq!(
            fs::metadata(root.join("su")).unwrap().mode() & 0o7777,
            0o4755
        );
        assert_eq!(fs::metadata(dir.join("outside")).unwrap().uid(), 0);
        assert!(!needs_shift(&fs::symlink_metadata(&root).unwrap()));
        assert!(!has_data_of_earlier_release(&root));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn odd_names_and_link_targets_cannot_write_outside_rootfs() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("openros-odd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let odd = ["a\nb", "a b", "x -> y", "a\n-rw x", "t\n", "p link to q"];
        let pack = |src: &Path, extra: &[&str]| {
            let tar = src.with_extension("tar");
            let status = Command::new("/usr/bin/tar")
                .arg("-cf")
                .arg(&tar)
                .arg("-C")
                .arg(src)
                .args(extra)
                .status()
                .unwrap();
            assert!(status.success());
            tar
        };
        let mut case = 0;
        for name in odd {
            for target_name in odd {
                // `None`: the host path itself, or `..` from the rootfs. `Some`: a directory of the
                // image with an odd name, followed by enough `..` to leave the rootfs.
                let climbs = [None, Some("d\nz"), Some("d "), Some("d -> ")];
                for (climb, relative) in climbs.into_iter().flat_map(|c| [(c, false), (c, true)]) {
                    if climb.is_some() && !relative {
                        continue;
                    }
                    case += 1;
                    let base = dir.join(case.to_string());
                    let (root, host) = (base.join("b/rootfs"), base.join(target_name));
                    let (one, two) = (base.join("one"), base.join("two"));
                    for d in [&root, &host, &one, &two.join(name)] {
                        fs::create_dir_all(d).unwrap();
                    }
                    fs::write(host.join("keep"), "host").unwrap();
                    let target = match climb {
                        Some(first) => {
                            fs::create_dir_all(one.join(first)).unwrap();
                            Path::new(first).join("../../..").join(target_name)
                        }
                        None if relative => Path::new("../..").join(target_name),
                        None => host.clone(),
                    };
                    symlink(&target, one.join(name)).unwrap();
                    fs::write(two.join(name).join("keep"), "layer").unwrap();
                    // The second layer holds the file alone: a directory entry would make tar
                    // replace the link instead of writing through it.
                    let file = format!("{name}/keep");
                    for (layer, member) in [(&one, "."), (&two, file.as_str())] {
                        let _ = extract_tar_into(&pack(layer, &[member]), &root, &mut (1 << 20));
                    }
                    assert_eq!(
                        fs::read_to_string(host.join("keep")).unwrap(),
                        "host",
                        "name {name:?} target {target:?}"
                    );
                    assert_eq!(fs::read_dir(&host).unwrap().count(), 1);
                }
            }
        }

        // A hard link that names a file outside the archive is refused.
        let base = dir.join("hard");
        let (root, src) = (base.join("rootfs"), base.join("src"));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&src).unwrap();
        let outside = base.join("outside");
        fs::write(&outside, "host").unwrap();
        fs::write(src.join("f"), "x").unwrap();
        fs::hard_link(src.join("f"), src.join("g")).unwrap();
        let rename = format!("--transform=s,^\\./[fg]$,{},RS", outside.display());
        let tar = pack(&src, &["-P", &rename, "."]);
        assert!(extract_tar_into(&tar, &root, &mut (1 << 20)).is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "host");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn layer_extraction_stays_inside_rootfs_and_within_the_size_limit() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("openros-layer-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (src, root) = (dir.join("src"), dir.join("root"));
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&root).unwrap();
        fs::write(src.join("f"), vec![7u8; 4096]).unwrap();
        symlink("f", src.join("ok")).unwrap();
        let pack = |name: &str, args: &[&str]| {
            let tar = dir.join(name);
            let status = Command::new("/usr/bin/tar")
                .arg("-cf")
                .arg(&tar)
                .arg("-C")
                .arg(&src)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success());
            tar
        };
        let climbing = pack("climb.tar", &["-P", "--transform=s,^f$,../out side,", "f"]);
        let good = pack("good.tar", &["f", "ok"]);

        let mut budget = 1 << 20;
        // GNU tar refuses such a name, BusyBox tar drops the leading `../`.
        let _ = extract_tar_into(&climbing, &root, &mut budget);
        assert!(!dir.join("out side").exists());
        assert!(extract_tar_into(&good, &root, &mut 100).is_err());
        extract_tar_into(&good, &root, &mut budget).unwrap();
        assert_eq!(fs::read(root.join("ok")).unwrap().len(), 4096);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_docker_and_oci_image_refs_correctly() {
        assert_eq!(
            parse_image_ref("alpine"),
            (
                "registry-1.docker.io".into(),
                "library/alpine".into(),
                "latest".into()
            )
        );
        assert_eq!(
            parse_image_ref("nginx:alpine"),
            (
                "registry-1.docker.io".into(),
                "library/nginx".into(),
                "alpine".into()
            )
        );
        assert_eq!(
            parse_image_ref("pihole/pihole:2024.07.0"),
            (
                "registry-1.docker.io".into(),
                "pihole/pihole".into(),
                "2024.07.0".into()
            )
        );
        assert_eq!(
            parse_image_ref("ghcr.io/adguardteam/adguardhome:latest"),
            (
                "ghcr.io".into(),
                "adguardteam/adguardhome".into(),
                "latest".into()
            )
        );
    }

    #[test]
    fn generates_valid_oci_config_json_and_keeps_bare_shell_alive() {
        let spec = ContainerSpec {
            name: "app1".into(),
            remote_image: "alpine:latest".into(),
            file: String::new(),
            root_dir: PathBuf::from("/rw/containers/app1"),
            entrypoint: String::new(),
            cmd: String::new(),
            hostname: "app1".into(),
            start_on_boot: false,
            envs: vec![("TZ".into(), "Asia/Jakarta".into())],
            mounts: vec![
                ("/rw/containers/mounts/data".into(), "/data".into(), false),
                ("/".into(), "/host-escape".into(), false),
            ],
            registry_user: String::new(),
            registry_pass: String::new(),
        };
        let cfg = build_oci_config_json(&spec, &[], &["/bin/sh".into()], &[], "/");
        let parsed: JsonValue = serde_json::from_str(&cfg).expect("valid JSON");
        assert_eq!(parsed["ociVersion"], "1.0.2");
        assert_eq!(parsed["process"]["terminal"], false);
        assert_eq!(parsed["process"]["user"]["uid"], 1000);
        assert_eq!(parsed["process"]["noNewPrivileges"], true);
        assert_eq!(parsed["process"]["args"][0], "/bin/sh");
        assert_eq!(parsed["process"]["args"][1], "-c");
        assert!(cfg.contains("TZ=Asia/Jakarta"));
        assert!(cfg.contains("\"/data\""));
        assert!(
            !cfg.contains("\"/host-escape\""),
            "OR-11: host root bind mount must be omitted from OCI config"
        );
        assert!(
            cfg.contains("\"/proc/kcore\""),
            "OR-23: maskedPaths must include /proc/kcore"
        );
        assert_eq!(parsed["linux"]["resources"]["pids"]["limit"], 256);
        assert_eq!(parsed["linux"]["uidMappings"][0]["hostID"], USERNS_BASE);
        assert_eq!(parsed["linux"]["gidMappings"][0]["hostID"], USERNS_BASE);

        // OR-22: OCI digest validation
        assert!(validate_oci_digest("sha256:../../etc/passwd").is_err());
        assert!(validate_oci_digest("md5:0123456789abcdef").is_err());
        assert!(
            validate_oci_digest(
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .is_ok()
        );

        // OR-61: Registry realm credential scoping
        assert!(realm_allows_credentials(
            "https://auth.docker.io/token",
            "registry-1.docker.io"
        ));
        assert!(realm_allows_credentials("https://ghcr.io/token", "ghcr.io"));
        assert!(!realm_allows_credentials("http://ghcr.io/token", "ghcr.io"));
        assert!(!realm_allows_credentials(
            "https://evil.example/token",
            "ghcr.io"
        ));
    }

    #[test]
    fn bundles_from_older_releases_are_limited_before_autostart() {
        let base = std::env::temp_dir().join(format!("openros-stale-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let bundle = base.join("app");
        fs::create_dir_all(&bundle).unwrap();
        fs::create_dir_all(base.join("mounts/data")).unwrap();
        let inside = base.join("mounts/data").display().to_string();
        let old = json!({
            "process": {"user": {"uid": 0, "gid": 0}, "noNewPrivileges": false},
            "mounts": [
                {"type": "proc", "source": "proc", "destination": "/proc"},
                {"type": "bind", "source": "/etc/resolv.conf", "destination": "/etc/resolv.conf"},
                {"type": "bind", "source": inside, "destination": "/data"},
                {"type": "bind", "source": "/", "destination": "/host"},
            ],
        });
        fs::write(bundle.join("config.json"), old.to_string()).unwrap();

        let notes = harden_stale_bundles(&base);

        assert_eq!(notes.len(), 1, "{notes:?}");
        let new: JsonValue =
            serde_json::from_str(&fs::read_to_string(bundle.join("config.json")).unwrap()).unwrap();
        assert_eq!(new["process"]["user"]["uid"], 1000);
        assert_eq!(new["process"]["noNewPrivileges"], true);
        assert_eq!(new["linux"]["resources"]["pids"]["limit"], 256);
        assert!(
            new["linux"]["maskedPaths"]
                .as_array()
                .is_some_and(|p| !p.is_empty())
        );
        assert_eq!(new["mounts"].as_array().unwrap().len(), 3);
        assert!(harden_stale_bundles(&base).is_empty());

        // A config without a uid runs as root, so it is limited as well.
        fs::write(bundle.join("config.json"), r#"{"process":{}}"#).unwrap();
        assert!(harden_stale_bundles(&base).is_empty());
        let limited = fs::read_to_string(bundle.join("config.json")).unwrap();
        let limited: JsonValue = serde_json::from_str(&limited).unwrap();
        assert_eq!(limited["process"]["user"]["uid"], 1000);

        // Broken or oddly shaped configs lose autostart instead of stopping the boot.
        for broken in [
            &b"\xff\xfe"[..],
            b"[]",
            br#"{"process":"sh"}"#,
            br#"{"process":{"user":0}}"#,
            br#"{"process":{"user":{"uid":0}},"linux":[]}"#,
            br#"{"process":{"user":{"uid":0}},"mounts":{}}"#,
        ] {
            fs::write(bundle.join("config.json"), broken).unwrap();
            fs::write(bundle.join("autostart"), "").unwrap();
            let notes = harden_stale_bundles(&base);
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(!bundle.join("autostart").exists());
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_root_dir_never_escapes_containers_dir() {
        // Reachable with only `Policy::Write` via `PUT /rest/generic/container/list` -- an
        // unconfined `root-dir` here is a recursive-delete-anything primitive, since the
        // resolved path is `std::fs::remove_dir_all`'d when the container is removed.
        for evil in ["/", "/rw/etc/openros", "/etc", "../../etc", "../../../"] {
            let resolved = resolve_root_dir("victim", evil);
            assert!(
                resolved.starts_with(CONTAINERS_DIR),
                "{evil:?} resolved to {resolved:?}, escaping {CONTAINERS_DIR}"
            );
            assert_ne!(
                resolved,
                PathBuf::from(CONTAINERS_DIR),
                "{evil:?} must not resolve to the containers dir itself"
            );
        }
        // Legitimate configured name still resolves predictably inside the sandbox.
        assert_eq!(
            resolve_root_dir("victim", "my-bundle"),
            PathBuf::from(CONTAINERS_DIR).join("my-bundle")
        );
        assert_eq!(
            resolve_root_dir("victim", ""),
            PathBuf::from(CONTAINERS_DIR).join("victim")
        );
    }
}
