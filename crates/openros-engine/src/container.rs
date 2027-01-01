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
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

use serde_json::{Value as JsonValue, json};

pub const CONTAINERS_DIR: &str = "/rw/containers";
pub const LAYERS_DIR: &str = "/rw/containers/layers";
pub const CRUN_ROOT: &str = "/run/crun";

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
    for (src, dst, ro) in &spec.mounts {
        if src.is_empty() || dst.is_empty() {
            continue;
        }
        let opts = if *ro {
            vec!["rbind", "ro"]
        } else {
            vec!["rbind", "rw"]
        };
        mounts.push(json!({
            "destination": dst,
            "type": "bind",
            "source": src,
            "options": opts
        }));
    }

    let doc = json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": args,
            "env": env_list,
            "cwd": cwd,
            "capabilities": {
                "bounding": [
                    "CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER",
                    "CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID",
                    "CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE",
                    "CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"
                ],
                "effective": [
                    "CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER",
                    "CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID",
                    "CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE",
                    "CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"
                ],
                "permitted": [
                    "CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER",
                    "CAP_MKNOD","CAP_NET_RAW","CAP_SETGID","CAP_SETUID",
                    "CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE",
                    "CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"
                ]
            },
            "noNewPrivileges": false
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
                { "type": "mount" }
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

fn fetch_registry_token(
    curl: &str,
    registry: &str,
    repo: &str,
    user: &str,
    pass: &str,
) -> Option<String> {
    // Probe /v2/ to discover WWW-Authenticate Bearer realm/service
    let probe_url = format!("https://{registry}/v2/");
    let probe = Command::new(curl)
        .args(["-sSI", "--max-time", "15", &probe_url])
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
    if realm.is_empty() {
        return None;
    }
    let token_url = if service.is_empty() {
        format!("{realm}?scope=repository:{repo}:pull")
    } else {
        format!("{realm}?service={service}&scope=repository:{repo}:pull")
    };
    let mut cmd = Command::new(curl);
    cmd.args(["-fsSL", "--max-time", "20"]);
    if !user.is_empty() {
        cmd.args(["-u", &format!("{user}:{pass}")]);
    }
    cmd.arg(&token_url);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let v: JsonValue = serde_json::from_slice(&out.stdout).ok()?;
    v.get("token")
        .or_else(|| v.get("access_token"))
        .and_then(|t| t.as_str())
        .map(String::from)
}

fn curl_get_json(
    curl: &str,
    url: &str,
    token: Option<&str>,
    accept: &str,
) -> Result<JsonValue, String> {
    let mut cmd = Command::new(curl);
    cmd.args([
        "-fsSL",
        "--max-time",
        "30",
        "-H",
        &format!("Accept: {accept}"),
    ]);
    if let Some(t) = token {
        cmd.args(["-H", &format!("Authorization: Bearer {t}")]);
    }
    cmd.arg(url);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("registry request failed ({url}): {err}"));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid JSON from registry ({url}): {e}"))
}

fn extract_tar_into(tar_path: &Path, rootfs: &Path) -> Result<(), String> {
    let mut magic = [0u8; 2];
    if let Ok(mut f) = fs::File::open(tar_path) {
        use std::io::Read;
        let _ = f.read(&mut magic);
    }
    let flag = match magic {
        [0x1F, 0x8B] => "-xzf",
        [0xFD, 0x37] => "-xJf",
        _ => "-xf",
    };
    let out = Command::new("tar")
        .args([flag])
        .arg(tar_path)
        .arg("-C")
        .arg(rootfs)
        .output()
        .map_err(|e| format!("failed to run tar: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "tar extract failed ({}): {err}",
            tar_path.display()
        ));
    }
    Ok(())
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

    for (idx, layer) in layers.iter().enumerate() {
        let Some(digest) = layer.get("digest").and_then(|d| d.as_str()) else {
            continue;
        };
        let fname = format!("{}.tar.gz", digest.replace(':', "_"));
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
            let blob_url = format!("https://{registry}/v2/{repo}/blobs/{digest}");
            let mut cmd = Command::new(curl);
            cmd.args(["-fsSL", "--max-time", "300", "-o"]);
            cmd.arg(&tmp_path);
            if let Some(t) = token.as_deref() {
                cmd.args(["-H", &format!("Authorization: Bearer {t}")]);
            }
            cmd.arg(&blob_url);
            let out = cmd
                .output()
                .map_err(|e| format!("failed to run curl for layer: {e}"))?;
            if !out.status.success() {
                let _ = fs::remove_file(&tmp_path);
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("layer download failed ({digest}): {err}"));
            }
            fs::rename(&tmp_path, &layer_path)
                .map_err(|e| format!("rename layer cache failed: {e}"))?;
        }
        append_container_log(
            &spec.root_dir,
            &format!("Extracting layer {}/{}...", idx + 1, layers.len()),
        );
        extract_tar_into(&layer_path, &rootfs)?;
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
            extract_tar_into(&src, &rootfs)?;
        } else if !spec.remote_image.trim().is_empty() {
            let (ep, cmd, env, wd) = pull_remote_image(spec)?;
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
            mounts: vec![("/rw/data".into(), "/data".into(), false)],
            registry_user: String::new(),
            registry_pass: String::new(),
        };
        let cfg = build_oci_config_json(&spec, &[], &["/bin/sh".into()], &[], "/");
        let parsed: JsonValue = serde_json::from_str(&cfg).expect("valid JSON");
        assert_eq!(parsed["ociVersion"], "1.0.2");
        assert_eq!(parsed["process"]["terminal"], false);
        assert_eq!(parsed["process"]["args"][0], "/bin/sh");
        assert_eq!(parsed["process"]["args"][1], "-c");
        assert!(cfg.contains("TZ=Asia/Jakarta"));
        assert!(cfg.contains("\"/data\""));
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
