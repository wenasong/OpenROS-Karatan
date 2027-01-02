//! Single multi-call binary for OpenROS-Rust (`serve`, `cli`, `exec`, `rosapi`, `rest`, `winbox`, `nft`, `version`).

mod daemon;

use std::env;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use openros_cli::CliSession;
use openros_engine::Engine;
use openros_store::ConfigStore;
use openros_sys::SystemBackend;

/// Build a Tokio runtime tuned for either standard hosts or low-memory 1-core embedded targets
/// (`mips` / `OPENROS_LOW_MEM=1` such as 64 MB MikroTik RBmAP2nD: 1 worker thread, 512 KiB stack).
fn build_tokio_runtime() -> tokio::runtime::Runtime {
    let low_mem = cfg!(target_arch = "mips")
        || env::var("OPENROS_LOW_MEM")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if low_mem {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_stack_size(512 * 1024)
            .enable_all()
            .build()
            .expect("compact tokio runtime")
    } else {
        tokio::runtime::Runtime::new().expect("tokio runtime")
    }
}

fn make_engine(config_path: Option<String>) -> Result<Engine<Box<dyn SystemBackend>>, String> {
    let backend: Box<dyn SystemBackend> = select_backend()?;
    if let Some(path) = config_path {
        Engine::with_store(backend, ConfigStore::new(path))
    } else if let Ok(env_path) = env::var("OPENROS_CONFIG")
        && !env_path.trim().is_empty()
    {
        Engine::with_store(backend, ConfigStore::new(env_path))
    } else {
        Ok(Engine::new(backend))
    }
}

#[cfg(target_os = "linux")]
fn select_backend() -> Result<Box<dyn SystemBackend>, String> {
    openros_sys::linux::native::LinuxBackend::new()
        .map(|linux| Box::new(linux) as Box<dyn SystemBackend>)
}

#[cfg(not(target_os = "linux"))]
fn select_backend() -> Result<Box<dyn SystemBackend>, String> {
    Err("openrosd requires Linux (rtnetlink) backend".into())
}

/// Secure-by-default perimeter guard: refuse non-loopback plaintext management listeners
/// unless TLS is configured or `OPENROS_ALLOW_INSECURE_LAN=1` is explicitly set.
fn check_management_perimeter(listen: &str, has_tls: bool) -> Result<(), String> {
    let addr: std::net::SocketAddr = listen
        .parse()
        .map_err(|e| format!("invalid listen address '{listen}': {e}"))?;
    if !addr.ip().is_loopback()
        && !has_tls
        && env::var("OPENROS_ALLOW_INSECURE_LAN").as_deref() != Ok("1")
    {
        return Err(format!(
            "refusing plaintext listener on non-loopback address '{listen}'; configure --tls-cert/--tls-key or set OPENROS_ALLOW_INSECURE_LAN=1"
        ));
    }
    Ok(())
}

fn parse_global_flags(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut config_path = None;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                rest.push(other.to_string());
                i += 1;
            }
        }
    }
    (config_path, rest)
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let (config_path, args) = parse_global_flags(&raw_args);
    let sub = args.first().map(String::as_str).unwrap_or("cli");

    match sub {
        "serve" => {
            let mut socket_path = daemon::ipc_socket_path();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--socket" && i + 1 < args.len() {
                    socket_path = std::path::PathBuf::from(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let engine = match make_engine(config_path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = daemon::run_unified_daemon(engine, &socket_path) {
                eprintln!("daemon error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "boot-init" => {
            #[cfg(target_os = "linux")]
            {
                // Power on M.2 4G/5G WWAN slot via persisted pure-Rust I2C/SMBus profile
                // BEFORE boot_init() port naming and interface replay so modems enumerate first.
                let boot_store = if let Some(ref path) = config_path {
                    ConfigStore::new(path)
                } else {
                    ConfigStore::from_env()
                };
                if let Ok(Some(mut snap)) = boot_store.load() {
                    // Defensively clamp persisted M.2 delays so corrupted/crafted config.json
                    // values can never hang boot-init before networking & SSH start.
                    if let Some(rows) = snap.generic_tables.get_mut("system/i2c/m2-power") {
                        for row in rows.iter_mut() {
                            if let Some(v) = row.get_mut("reset-pulse-ms")
                                && let Ok(ms) = v.trim().parse::<u64>()
                                && ms > openros_sys::i2c::MAX_M2_RESET_PULSE_MS
                            {
                                *v = openros_sys::i2c::MAX_M2_RESET_PULSE_MS.to_string();
                            }
                            if let Some(v) = row.get_mut("settle-ms")
                                && let Ok(ms) = v.trim().parse::<u64>()
                                && ms > openros_sys::i2c::MAX_M2_SETTLE_MS
                            {
                                *v = openros_sys::i2c::MAX_M2_SETTLE_MS.to_string();
                            }
                        }
                    }
                    if let Some(res) =
                        openros_engine::apply_boot_m2_power_from_tables(&snap.generic_tables)
                    {
                        match res {
                            Ok(report) => {
                                eprintln!(
                                    "openros: M.2 I2C power-on applied (bus={} addr=0x{:02x} profile={} steps={} pci-rescan={})",
                                    report.bus,
                                    report.address,
                                    report.profile,
                                    report.steps.len(),
                                    report.pci_rescan_status
                                );
                            }
                            Err(e) => {
                                eprintln!("warning: boot-init M.2 I2C power-on failed: {e}");
                            }
                        }
                    }
                }
                // Before the container package's boot hook starts stored bundles.
                for note in openros_engine::container::harden_stale_bundles(
                    openros_engine::container::CONTAINERS_DIR.as_ref(),
                ) {
                    eprintln!("openros: {note}");
                }
                match openros_sys::linux::native::boot_init() {
                    Ok(renamed) => {
                        for (old, new) in renamed {
                            eprintln!("openros: renamed port {old} -> {new}");
                        }
                    }
                    Err(e) => {
                        eprintln!("warning: boot-init port naming failed: {e}");
                    }
                }
            }
            // Replay saved configuration (hostname, bridges, VLANs, IPs, routes, firewall, QoS, BIRD 3 + FRR routing)
            // + apply Cloud-Init (NoCloud/ConfigDrive) & Default DHCP Client on first boot
            if let Err(err) = make_engine(config_path).map(|mut e| {
                // Before the VPN servers that use it are configured.
                e.ensure_tls_certificate();
                match openros_engine::cloud_init::apply_cloud_init_and_default_dhcp(&mut e) {
                    Ok(actions) => {
                        for a in actions {
                            eprintln!("openros: {a}");
                        }
                    }
                    Err(ci_err) => {
                        eprintln!("warning: cloud-init/default-dhcp skipped ({ci_err})");
                    }
                }
                let snap = e.backend().snapshot();
                match openros_firewall::apply_nftables_resilient(&snap) {
                    Ok((_, warnings)) => {
                        for w in warnings {
                            eprintln!("warning: firewall: {w}");
                        }
                    }
                    Err(fw_err) => {
                        eprintln!("error: firewall apply failed at boot-init: {fw_err}");
                    }
                }
                if e.backend().backend_name() != "mock" {
                    openros_engine::apply_forwarding(&snap);
                }
                if let Some(why) = openros_firewall::failure_status() {
                    eprintln!("error: firewall: {why}");
                }
                let _ =
                    openros_firewall::conntrack::apply_conntrack_from_tables(&snap.generic_tables);
                let _ = openros_engine::apply_qos_from_snapshot(&snap);
                let _ = openros_routing::apply_routing_from_tables(&snap.generic_tables);
                let _ = openros_engine::apply_policy_routing_from_tables(&snap.generic_tables);
                let _ = openros_engine::apply_vpn_and_ppp_from_snapshot(&snap);
                if let Some(res) =
                    openros_engine::apply_boot_tailscale_from_tables(&snap.generic_tables)
                {
                    match res {
                        Ok(st) => {
                            eprintln!(
                                "openros: Tailscale connector started (state={}, ip={})",
                                st.backend_state,
                                st.tailscale_ipv4.as_deref().unwrap_or("-")
                            );
                        }
                        Err(ts_err) => {
                            eprintln!("warning: boot-init Tailscale start failed: {ts_err}");
                        }
                    }
                }
                openros_engine::sync_radvd_from_snapshot(&snap);
                if std::path::Path::new(openros_engine::user_manager::FREERADIUS_BIN).exists() {
                    let _ = openros_engine::user_manager::sync_freeradius_from_tables(
                        &snap.generic_tables,
                    );
                }
            }) {
                eprintln!("warning: boot config replay skipped ({err})");
            }
            ExitCode::SUCCESS
        }
        "cli" => {
            let require_login = args[1..].iter().any(|a| a == "--login");
            let env_actor = std::env::var("USER")
                .or_else(|_| std::env::var("LOGNAME"))
                .ok()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty() && u != "root")
                .unwrap_or_else(|| "admin".to_string());

            let actor = if require_login {
                match prompt_console_login(config_path.as_deref()) {
                    Some(u) => u,
                    None => return ExitCode::SUCCESS,
                }
            } else {
                env_actor
            };

            #[cfg(unix)]
            {
                let sock = daemon::ipc_socket_path();
                if config_path.is_none()
                    && sock.exists()
                    && let Ok(mut ipc_session) = daemon::IpcCliSession::connect(&sock, &actor)
                {
                    if let Err(e) = openros_cli::run_interactive_session(&mut ipc_session) {
                        eprintln!("cli error: {e}");
                        return ExitCode::FAILURE;
                    }
                    return ExitCode::SUCCESS;
                }
            }
            let mut engine = match make_engine(config_path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = openros_cli::run_interactive(&mut engine, &actor) {
                eprintln!("cli error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "exec" => {
            let cmd = args[1..].join(" ");
            if cmd.trim().is_empty() {
                eprintln!("usage: openrosd [--config <path>] exec <command>");
                return ExitCode::FAILURE;
            }
            let actor = std::env::var("USER")
                .or_else(|_| std::env::var("LOGNAME"))
                .ok()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty() && u != "root")
                .unwrap_or_else(|| "admin".to_string());
            #[cfg(unix)]
            {
                let sock = daemon::ipc_socket_path();
                let over_ssh = std::env::var_os("SSH_CONNECTION").is_some()
                    || std::env::var_os("SSH_CLIENT").is_some();
                if over_ssh && (config_path.is_some() || !sock.exists()) {
                    eprintln!("error: daemon IPC socket not available");
                    return ExitCode::FAILURE;
                }
                if config_path.is_none() && sock.exists() {
                    match daemon::IpcCliSession::connect(&sock, &actor) {
                        Ok(mut ipc_session) => {
                            return match ipc_session.execute_line(&cmd) {
                                Ok(text) => {
                                    if !text.is_empty() {
                                        print!("{text}");
                                    }
                                    ExitCode::SUCCESS
                                }
                                Err(err) => {
                                    eprintln!("error: {err}");
                                    ExitCode::FAILURE
                                }
                            };
                        }
                        Err(err) if over_ssh => {
                            // Never fall back to an in-process admin engine for SSH
                            // sessions: daemon outage, ACL denial, or IPC errors must
                            // fail closed instead of bypassing /ip service and RBAC.
                            eprintln!("error: {err}");
                            return ExitCode::FAILURE;
                        }
                        Err(_) => {}
                    }
                }
            }
            let mut engine = match make_engine(config_path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let mut vm = openros_script::ScriptVm::new();
            let mut ctx = Vec::new();
            match openros_script::execute_cli_line(&mut vm, &mut engine, &mut ctx, &cmd, "admin") {
                Ok(out) => {
                    if !out.text.is_empty() {
                        print!("{}", out.text);
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "nft" => {
            let engine = match make_engine(config_path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            match openros_firewall::render_nftables(&engine.backend().snapshot()) {
                Ok(script) => {
                    print!("{script}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("nft error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "rosapi" => {
            let mut listen = "127.0.0.1:8728".to_string();
            let mut password = String::new();
            let mut tls_cert: Option<String> = None;
            let mut tls_key: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" if i + 1 < args.len() => {
                        listen = args[i + 1].clone();
                        i += 2;
                    }
                    "--password" if i + 1 < args.len() => {
                        password = args[i + 1].clone();
                        i += 2;
                    }
                    "--tls-cert" if i + 1 < args.len() => {
                        tls_cert = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--tls-key" if i + 1 < args.len() => {
                        tls_key = Some(args[i + 1].clone());
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let engine = match make_engine(config_path) {
                Ok(e) => Arc::new(Mutex::new(e)),
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let auth = Arc::new(Mutex::new(openros_auth::AuthStore::with_admin_password(
                &password,
            )));
            let tls = match (tls_cert, tls_key) {
                (Some(c), Some(k)) => match openros_proto_rosapi::load_tls_config(
                    std::path::Path::new(&c),
                    std::path::Path::new(&k),
                ) {
                    Ok(cfg) => Some(cfg),
                    Err(e) => {
                        eprintln!("tls error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                _ => None,
            };
            if let Err(e) = check_management_perimeter(&listen, tls.is_some()) {
                eprintln!("security error: {e}");
                return ExitCode::FAILURE;
            }
            let rt = build_tokio_runtime();
            if let Err(e) = rt.block_on(openros_proto_rosapi::serve_async(
                &listen, engine, auth, tls,
            )) {
                eprintln!("rosapi error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "rest" => {
            let mut listen: Option<String> = None;
            let mut password = String::new();
            let mut tls_cert: Option<String> = None;
            let mut tls_key: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" if i + 1 < args.len() => {
                        listen = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--password" if i + 1 < args.len() => {
                        password = args[i + 1].clone();
                        i += 2;
                    }
                    "--tls-cert" if i + 1 < args.len() => {
                        tls_cert = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--tls-key" if i + 1 < args.len() => {
                        tls_key = Some(args[i + 1].clone());
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let engine = match make_engine(config_path) {
                Ok(e) => Arc::new(Mutex::new(e)),
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let listen_addr = listen.unwrap_or_else(|| {
                let port = {
                    let guard = engine.lock().expect("engine mutex poisoned");
                    guard
                        .backend()
                        .list_generic("ip/service")
                        .into_iter()
                        .find(|r| r.get("name").map(String::as_str) == Some("www"))
                        .and_then(|r| r.get("port").cloned())
                        .unwrap_or_else(|| "80".to_string())
                };
                format!("0.0.0.0:{port}")
            });
            let auth = Arc::new(Mutex::new(openros_auth::AuthStore::with_admin_password(
                &password,
            )));
            let tls = match (tls_cert, tls_key) {
                (Some(c), Some(k)) => match openros_proto_rosapi::load_tls_config(
                    std::path::Path::new(&c),
                    std::path::Path::new(&k),
                ) {
                    Ok(cfg) => Some(cfg),
                    Err(e) => {
                        eprintln!("tls error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                _ => None,
            };
            if let Err(e) = check_management_perimeter(&listen_addr, tls.is_some()) {
                eprintln!("security error: {e}");
                return ExitCode::FAILURE;
            }
            let rt = build_tokio_runtime();
            if let Err(e) = rt.block_on(openros_proto_rest::serve_async(
                &listen_addr,
                engine,
                auth,
                tls,
            )) {
                eprintln!("rest error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "winbox" => {
            let mut listen: Option<String> = None;
            let mut password = String::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" if i + 1 < args.len() => {
                        listen = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--password" if i + 1 < args.len() => {
                        password = args[i + 1].clone();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let engine = match make_engine(config_path) {
                Ok(e) => Arc::new(Mutex::new(e)),
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let listen_addr = listen.unwrap_or_else(|| {
                let port = {
                    let guard = engine.lock().expect("engine mutex poisoned");
                    guard
                        .backend()
                        .list_generic("ip/service")
                        .into_iter()
                        .find(|r| r.get("name").map(String::as_str) == Some("winbox"))
                        .and_then(|r| r.get("port").cloned())
                        .unwrap_or_else(|| "8291".to_string())
                };
                format!("0.0.0.0:{port}")
            });
            let auth = Arc::new(Mutex::new(openros_auth::AuthStore::with_admin_password(
                &password,
            )));
            let rt = build_tokio_runtime();
            if let Err(e) = rt.block_on(openros_proto_winbox::serve_async_with_password(
                &listen_addr,
                engine,
                auth,
                &password,
            )) {
                eprintln!("winbox error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "dns-proxy" => {
            let mut listen = "127.0.0.1:5353".to_string();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--listen" && i + 1 < args.len() {
                    listen = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let engine = match make_engine(config_path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let snap = engine.backend().snapshot();
            let mut resolver = openros_daemons::dns_proxy::DnsResolver::default();
            for rec in &snap.dns_static {
                if !rec.disabled
                    && let Ok(ip) = rec.address.parse()
                {
                    resolver.add_static(&rec.name, ip);
                }
            }
            for srv in &snap.dns.servers {
                if let Ok(ip) = srv.parse::<std::net::IpAddr>() {
                    resolver.upstreams.push(std::net::SocketAddr::new(ip, 53));
                }
            }
            let bind_addr: std::net::SocketAddr = match listen.parse() {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("invalid --listen address '{listen}': {e}");
                    return ExitCode::FAILURE;
                }
            };
            let rt = build_tokio_runtime();
            eprintln!("openros-dns-proxy listening on {bind_addr}");
            if let Err(e) = rt.block_on(openros_daemons::dns_proxy::serve_udp(
                bind_addr,
                Arc::new(Mutex::new(resolver)),
                None,
            )) {
                eprintln!("dns-proxy error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "mndp" => {
            let mut listen = "127.0.0.1:5678".to_string();
            let mut iface = "ether1".to_string();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" if i + 1 < args.len() => {
                        listen = args[i + 1].clone();
                        i += 2;
                    }
                    "--interface" if i + 1 < args.len() => {
                        iface = args[i + 1].clone();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let engine = match make_engine(config_path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let bind_addr: std::net::SocketAddr = match listen.parse() {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("invalid --listen address '{listen}': {e}");
                    return ExitCode::FAILURE;
                }
            };
            let target_addr: std::net::SocketAddr = "255.255.255.255:5678".parse().unwrap();
            let msg = openros_daemons::mndp::MndpAnnouncement {
                seq: 0,
                mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                identity: engine.identity(),
                version: format!("7.3 (OpenROS-Rust {})", env!("CARGO_PKG_VERSION")),
                platform: "OpenROS-Rust".into(),
                uptime_secs: engine.backend().resources().uptime_secs as u32,
                software_id: "OROS-RUST".into(),
                board: std::env::consts::ARCH.into(),
                interface_name: iface,
                ipv4: None,
            };
            let rt = build_tokio_runtime();
            eprintln!("openros-mndp advertising from {bind_addr}");
            if let Err(e) = rt.block_on(openros_daemons::mndp::run_advertiser(
                bind_addr,
                target_addr,
                msg,
                std::time::Duration::from_secs(30),
                None,
            )) {
                eprintln!("mndp error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "script" => {
            let source = args[1..].join(" ");
            if source.trim().is_empty() {
                eprintln!("usage: openrosd script <routeros-script-source>");
                return ExitCode::FAILURE;
            }
            let mut engine = match make_engine(config_path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let mut vm = openros_script::ScriptVm::new();
            match vm.eval(&source, &mut engine, "admin") {
                Ok(lines) => {
                    for l in lines {
                        println!("{l}");
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("script error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "import" => {
            let mut file_path = None;
            let mut dry_run = false;
            for a in &args[1..] {
                if a == "--dry-run" {
                    dry_run = true;
                } else if file_path.is_none() {
                    file_path = Some(a.clone());
                }
            }
            let Some(path) = file_path else {
                eprintln!("usage: openrosd import <file.rsc> [--dry-run]");
                return ExitCode::FAILURE;
            };
            let source = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed to read '{path}': {e}");
                    return ExitCode::FAILURE;
                }
            };
            let mut engine = match make_engine(config_path) {
                Ok(e) => e,
                Err(err) => {
                    eprintln!("startup error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            match openros_script::import_rsc_reporting(&mut engine, &source, "admin", dry_run) {
                Ok(report) => {
                    println!(
                        "{} {} configuration statements from {path}",
                        if dry_run {
                            "Validated (dry-run)"
                        } else {
                            "Imported"
                        },
                        report.statements
                    );
                    print!("{}", report.password_note());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("import error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "backup" => {
            let action = args.get(1).map(String::as_str).unwrap_or("");
            let file = args.get(2).map(String::as_str).unwrap_or("");
            let mut passphrase = String::new();
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--passphrase" && i + 1 < args.len() {
                    passphrase = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if file.is_empty() || passphrase.is_empty() {
                eprintln!("usage: openrosd backup <save|verify|load> <file> --passphrase <pw>");
                return ExitCode::FAILURE;
            }
            let path = std::path::Path::new(file);
            match action {
                "save" => {
                    let engine = match make_engine(config_path) {
                        Ok(e) => e,
                        Err(err) => {
                            eprintln!("startup error: {err}");
                            return ExitCode::FAILURE;
                        }
                    };
                    if let Err(e) = openros_backup::save_backup(
                        path,
                        &engine.backend().snapshot(),
                        passphrase.as_bytes(),
                        openros_backup::BackupMode::PortablePassphrase,
                    ) {
                        eprintln!("backup save error: {e}");
                        return ExitCode::FAILURE;
                    }
                    println!("Backup saved to {file}");
                    ExitCode::SUCCESS
                }
                "verify" => match openros_backup::verify_backup(path, passphrase.as_bytes()) {
                    Ok(meta) => {
                        println!(
                            "Backup OK: identity={}, mode={:?}, bytes={}",
                            meta.identity, meta.mode, meta.payload_bytes
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("backup verify error: {e}");
                        ExitCode::FAILURE
                    }
                },
                "load" => match openros_backup::load_backup(path, passphrase.as_bytes()) {
                    Ok(snap) => {
                        if let Some(cfg) = config_path
                            && let Err(e) = ConfigStore::new(cfg).save(&snap)
                        {
                            eprintln!("failed to persist restored backup: {e}");
                            return ExitCode::FAILURE;
                        }
                        println!("Backup loaded (identity={})", snap.identity);
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("backup load error: {e}");
                        ExitCode::FAILURE
                    }
                },
                _ => {
                    eprintln!("usage: openrosd backup <save|verify|load> <file> --passphrase <pw>");
                    ExitCode::FAILURE
                }
            }
        }
        // Exit status only: the SSH login shell uses it to pick the SFTP access mode.
        #[cfg(unix)]
        "may-write" => {
            let actor = std::env::var("USER").unwrap_or_default();
            let allowed = daemon::IpcCliSession::connect(&daemon::ipc_socket_path(), &actor)
                .is_ok_and(|mut session| session.may_write());
            if allowed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "version" | "--version" | "-V" => {
            println!(
                "openrosd {} (target: Linux next-20261229)",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("OpenROS-Rust multi-call daemon");
            eprintln!("Usage:");
            eprintln!("  openrosd [--config <path>] serve [--socket /run/openrosd.sock]");
            eprintln!("  openrosd [--config <path>] boot-init");
            eprintln!("  openrosd [--config <path>] cli [--login]");
            eprintln!("  openrosd [--config <path>] exec <routeros-command>");
            eprintln!("  openrosd [--config <path>] nft");
            eprintln!(
                "  openrosd [--config <path>] rosapi [--listen 127.0.0.1:8728] [--password <pw>] [--tls-cert <c> --tls-key <k>]"
            );
            eprintln!(
                "  openrosd [--config <path>] rest [--listen 127.0.0.1:8080] [--password <pw>] [--tls-cert <c> --tls-key <k>]"
            );
            eprintln!(
                "  openrosd [--config <path>] winbox [--listen 127.0.0.1:8291] [--password <pw>]"
            );
            eprintln!("  openrosd [--config <path>] dns-proxy [--listen 127.0.0.1:5353]");
            eprintln!(
                "  openrosd [--config <path>] mndp [--listen 127.0.0.1:5678] [--interface ether1]"
            );
            eprintln!("  openrosd [--config <path>] script <routeros-script>");
            eprintln!("  openrosd [--config <path>] import <file.rsc> [--dry-run]");
            eprintln!(
                "  openrosd [--config <path>] backup <save|verify|load> <file> --passphrase <pw>"
            );
            eprintln!("  openrosd version");
            ExitCode::FAILURE
        }
    }
}

fn prompt_console_login(config_path: Option<&str>) -> Option<String> {
    use std::io::{self, Write};
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    println!();
    println!("OpenROS-Rust {} (Console Login)", env!("CARGO_PKG_VERSION"));
    loop {
        print!("Login: ");
        let _ = stdout.flush();
        let mut user_buf = String::new();
        match stdin.read_line(&mut user_buf) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        let username = user_buf.trim();
        if username.is_empty() {
            continue;
        }

        print!("Password: ");
        let _ = stdout.flush();
        #[cfg(unix)]
        let _ = std::process::Command::new("stty").arg("-echo").status();
        let mut pass_buf = String::new();
        let read_res = stdin.read_line(&mut pass_buf);
        #[cfg(unix)]
        let _ = std::process::Command::new("stty").arg("echo").status();
        println!();
        match read_res {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        let password = pass_buf.trim_end_matches(['\r', '\n']);

        #[cfg(unix)]
        let auth_res = {
            let sock = daemon::ipc_socket_path();
            if config_path.is_none() && sock.exists() {
                daemon::authenticate_over_ipc(&sock, username, password)
            } else {
                make_engine(config_path.map(str::to_string)).and_then(|eng| {
                    let mut store = openros_auth::AuthStore::with_admin_password("");
                    store.sync_from_tables(
                        &eng.backend().list_generic("user/group"),
                        &eng.backend().list_generic("user"),
                    );
                    store.authenticate(username, password, openros_auth::Policy::Local)
                })
            }
        };
        #[cfg(not(unix))]
        let auth_res = make_engine(config_path.map(str::to_string)).and_then(|eng| {
            let mut store = openros_auth::AuthStore::with_admin_password("");
            store.sync_from_tables(
                &eng.backend().list_generic("user/group"),
                &eng.backend().list_generic("user"),
            );
            store.authenticate(username, password, openros_auth::Policy::Read)
        });

        match auth_res {
            Ok(canonical) => return Some(canonical),
            Err(msg) => {
                if msg.contains("too many failed") {
                    println!("Login locked: {msg}");
                } else {
                    println!("Login failed, incorrect username or password");
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    }
}
