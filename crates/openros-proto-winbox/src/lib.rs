//! MikroTik WinBox 3/4 server (TCP 8291) for OpenROS-Rust.
//!
//! - [`m2`]: Bounded M2 TLV message codec (`b"M2"` header + typed TLVs & arrays)
//! - [`ecsrp5`]: Curve25519 Weierstrass EC-SRP5 handshake, validator & HKDF stream key derivation
//! - [`transport`]: AES-128-CBC + HMAC-SHA1 MAC-then-Encrypt chunked (`0x06`/`0xFF`) framing

pub mod capsman;
pub mod ecsrp5;
pub mod extra_packages;
pub mod hotspot;
pub mod ipsec;
pub mod m2;
pub mod routing_mpls;
mod secrets;
pub mod tailscale;
pub mod transport;
mod windows;

use std::collections::BTreeMap;
use std::io;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use openros_auth::AuthStore;
use openros_engine::Engine;
use openros_sys::SystemBackend;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::ecsrp5::{SrpServer, StreamKeys, fill_random, make_validator};
use crate::m2::{
    ERR_FAILED, ERR_NO_ITEM, ERR_UNSUPPORTED, M2Message, MEPTY_DATA, MEPTY_LOGIN, MEPTY_LOGOUT,
    MEPTY_RESIZE, STD_ADD, STD_CANCEL, STD_CAPABILITIES, STD_COMMENT, STD_COUNT, STD_DEAD,
    STD_DISABLED, STD_DYNAMIC, STD_FINISHED, STD_FLAGS, STD_FRESH, STD_GET, STD_GET_COUNT, STD_ID,
    STD_ITEM_GET, STD_ITEM_SET, STD_LIST, STD_MOVE, STD_NAME, STD_OBJECTS, STD_POLL, STD_REMOVE,
    STD_SET, STD_SETUP, STD_START, STD_SUBSCRIBE, STD_UNSUBSCRIBE, SYS_BANNER, SYS_CMD, SYS_ERRNO,
    SYS_ERRSTR, SYS_FROM, SYS_REQID, SYS_STATUS, SYS_TO, SYS_TYPE,
};
use crate::transport::{decrypt_frame, encrypt_wire};

pub const WINBOX_PORT: u16 = 8291;
pub const VERSION_BANNER: &str = "msg-proxy-7.3";
const CLIENT_VERSION: &str = "3.42rc1";
/// RouterOS version reported in `[24, 1]`. RouterOS sends a bare number here and the MikroTik
/// Android app rejects anything else ("Unknown version").
const ROS_VERSION: &str = "7.3";
/// Interface list "none", the RouterOS default for Detect Internet.
const INTERFACE_LIST_NONE: u32 = 0x0200_0001;

/// Pre-computed WinBox EC-SRP5 account store (username -> (salt, 33-byte x_gamma)).
#[derive(Debug, Clone)]
pub struct WinboxCredentials {
    accounts: BTreeMap<String, ([u8; 16], [u8; 33])>,
}

impl WinboxCredentials {
    pub fn with_admin_password(password: &str) -> Self {
        let mut store = Self {
            accounts: BTreeMap::new(),
        };
        if !password.is_empty() && !openros_auth::is_locked_password(password) {
            store.set_user("admin", password);
        }
        store
    }

    pub fn set_user(&mut self, username: &str, password: &str) {
        if password.is_empty() || openros_auth::is_locked_password(password) {
            self.accounts.remove(username);
            return;
        }
        let mut salt = [0u8; 16];
        fill_random(&mut salt);
        let xg = make_validator(username, password, &salt);
        self.accounts.insert(username.to_string(), (salt, xg));
    }

    pub fn lookup(&self, username: &str) -> Option<([u8; 16], [u8; 33])> {
        let canonical = if username == "root" {
            "admin"
        } else {
            username
        };
        self.accounts.get(canonical).copied()
    }

    /// Synchronize WinBox EC-SRP5 accounts from the live `/user` table.
    ///
    /// Prefers the stored irreversible `winbox-verifier` (`<salt_hex>:<x_gamma_hex>`) so plaintext
    /// passwords never need to be stored on disk. Falls back to deriving from `password` only for
    /// legacy unhashed/empty entries (never hashing `$6$` or `pbkdf2_sha256$` strings).
    pub fn sync_from_users(&mut self, user_rows: &[BTreeMap<String, String>]) {
        let mut next = BTreeMap::new();
        for u in user_rows {
            if u.get("disabled").map(String::as_str) == Some("yes") {
                continue;
            }
            let Some(name) = u.get("name") else {
                continue;
            };
            let pass = u.get("password").map(String::as_str).unwrap_or("");
            // OR-01 / OR-15: Never allow blank or locked passwords over WinBox.
            if pass.is_empty() || openros_auth::is_locked_password(pass) {
                continue;
            }
            if let Some(verifier) = u.get("winbox-verifier")
                && let Some((salt, xg)) = openros_auth::winbox_srp::decode_winbox_verifier(verifier)
            {
                next.insert(name.clone(), (salt, xg));
                continue;
            }
            if openros_auth::is_stored_password_hash(pass) {
                // One-way password hash without a WinBox verifier yet; do not treat the hash
                // string itself as the user's password.
                continue;
            }
            let mut salt = [0u8; 16];
            fill_random(&mut salt);
            let xg = make_validator(name, pass, &salt);
            next.insert(name.clone(), (salt, xg));
        }
        self.accounts = next;
    }
}

/// Start the async WinBox TCP 8291 server.
pub async fn serve_async<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
) -> io::Result<()> {
    serve_async_with_password(addr, engine, auth, "").await
}

/// Start the async WinBox TCP server with an explicit initial `admin` password.
pub async fn serve_async_with_password<B: SystemBackend + 'static>(
    addr: &str,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    admin_password: &str,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let creds = Arc::new(Mutex::new(WinboxCredentials::with_admin_password(
        admin_password,
    )));
    serve_listener(listener, engine, auth, creds).await
}

/// Accept loop on an already-bound `TcpListener` (handy for tests and managed listeners).
pub async fn serve_listener<B: SystemBackend + 'static>(
    listener: TcpListener,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    creds: Arc<Mutex<WinboxCredentials>>,
) -> io::Result<()> {
    let local = listener.local_addr()?;
    // OR-17: Cap concurrent WinBox connections and recover on transient accept errors (EMFILE/ENFILE).
    let limiter = openros_engine::conn_limit::ConnLimiter::default();
    eprintln!("openros-winbox ({VERSION_BANNER}) listening on {local}");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("openros-winbox accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let allowed = {
            let g = engine.lock().expect("engine mutex poisoned");
            let svcs = g.backend().list_generic("ip/service");
            // WinBox encrypts its sessions, so only the address list applies.
            openros_engine::service_allows_peer(&svcs, "winbox", peer.ip())
        };
        if !allowed {
            drop(stream);
            continue;
        }
        let Some(permit) = limiter.try_acquire(peer.ip()) else {
            drop(stream);
            continue;
        };
        let engine = Arc::clone(&engine);
        let auth = Arc::clone(&auth);
        let creds = Arc::clone(&creds);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_client(stream, engine, auth, creds).await;
        });
    }
}

async fn read_handshake_packet(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let len = hdr[0] as usize;
    let tag = hdr[1];
    if tag != 0x06 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected WinBox handshake tag 0x{tag:02x}"),
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn send_handshake_packet(stream: &mut TcpStream, body: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(2 + body.len());
    frame.push(body.len() as u8);
    frame.push(0x06);
    frame.extend_from_slice(body);
    stream.write_all(&frame).await
}

async fn read_encrypted_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    loop {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let clen = hdr[0] as usize;
        let tag = hdr[1];
        // Ignore idle keepalive frames [0x00, 0xFF]
        if payload.is_empty() && clen == 0 && tag == 0xFF {
            continue;
        }
        let expected_tag = if payload.is_empty() { 0x06 } else { 0xFF };
        if tag != expected_tag || payload.len() + clen > 65_554 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected WinBox frame tag 0x{tag:02x}"),
            ));
        }
        let start = payload.len();
        payload.resize(start + clen, 0);
        stream.read_exact(&mut payload[start..]).await?;

        let done_by_len = payload.len() >= 2
            && payload.len() == 18 + u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if clen != 0xFF || done_by_len {
            return Ok(payload);
        }
    }
}

struct TerminalStream {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    child: Arc<Mutex<Option<std::process::Child>>>,
    cancel_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl TerminalStream {
    fn from_rx(
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        cancel_flag: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            rx,
            child: Arc::new(Mutex::new(None)),
            cancel_flag: Some(cancel_flag),
        }
    }

    fn spawn(program: &str, args: &[String]) -> Result<Self, String> {
        use std::io::Read;
        use std::process::{Command, Stdio};

        let (run_prog, run_args) = openros_cli::wrap_with_pty(program, args);
        let mut child = Command::new(&run_prog)
            .args(&run_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to start {program}: {e}"))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let child_arc = Arc::new(Mutex::new(Some(child)));

        if let Some(mut out) = stdout {
            let tx_out = tx.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                while let Ok(n) = out.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if tx_out.send(buf[..n].to_vec()).is_err() {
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
                    if n == 0 {
                        break;
                    }
                    if tx_err.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
        } else {
            drop(tx);
        }

        Ok(Self {
            rx,
            child: child_arc,
            cancel_flag: None,
        })
    }

    fn stop(&self) {
        if let Some(ref flag) = self.cancel_flag {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if let Ok(mut g) = self.child.lock()
            && let Some(mut c) = g.take()
        {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn reap(&self) {
        if let Ok(mut g) = self.child.lock()
            && let Some(mut c) = g.take()
        {
            let _ = c.wait();
        }
    }
}

struct TerminalChannel {
    target: Vec<u32>,
    line_buf: String,
    offset: u32,
    ctx: Vec<String>,
    vm: openros_script::ScriptVm,
    history: Vec<String>,
    history_idx: Option<usize>,
    esc_state: u8,
    active_stream: Option<TerminalStream>,
    /// Long command output waiting for the next key (`-- [Q quit|D dump|up|down]`).
    pager: Option<openros_cli::pager::Pager>,
    /// Bytes of an escape sequence (arrow or page key) being collected while paging.
    pager_seq: Vec<u8>,
    rows: usize,
    cols: usize,
}

/// Terminal size assumed until the WinBox client reports one.
const TERMINAL_DEFAULT_ROWS: usize = 24;
const TERMINAL_DEFAULT_COLS: usize = 80;

/// Best-effort `(rows, cols)` from a MEPTY login/resize message. The field ids are not
/// documented, so take the two small numeric fields (pixel sizes are larger than 400) and
/// treat the larger one as the width. Set `OPENROS_DEBUG_TERMINAL=1` to log the raw fields.
fn terminal_size_from_msg(msg: &M2Message) -> Option<(usize, usize)> {
    if std::env::var_os("OPENROS_DEBUG_TERMINAL").is_some() {
        eprintln!("winbox: terminal size message fields={:?}", msg.fields);
    }
    let vals: Vec<usize> = msg
        .fields
        .iter()
        .filter(|(id, _)| (id & 0x00FF_0000) != 0x00FF_0000 && ![STD_ID, 0x02, 0x03].contains(id))
        .filter_map(|(_, v)| match v {
            crate::m2::M2Value::U32(n) if (5..=400).contains(n) => Some(*n as usize),
            _ => None,
        })
        .collect();
    let [a, b, ..] = vals[..] else { return None };
    Some((a.min(b), a.max(b)))
}

#[derive(Clone, Copy)]
struct IfaceRateSample {
    rx_bytes: u64,
    tx_bytes: u64,
    rx_pkts: u64,
    tx_pkts: u64,
    ts: Instant,
    rx_bps: u64,
    tx_bps: u64,
    rx_pps: u32,
    tx_pps: u32,
}

struct UploadTransfer {
    file: std::fs::File,
    part_path: std::path::PathBuf,
    final_path: std::path::PathBuf,
    file_name: String,
    expected_size: u64,
    bytes_written: u64,
}

impl UploadTransfer {
    fn finalize(mut self) -> io::Result<(String, u64)> {
        use std::io::Write;
        self.file.flush()?;
        let _ = self.file.sync_all();
        drop(self.file);
        std::fs::rename(&self.part_path, &self.final_path)?;
        Ok((self.file_name, self.bytes_written))
    }

    fn abort(self) {
        drop(self.file);
        let _ = std::fs::remove_file(&self.part_path);
    }
}

/// Active RoMON Ping task state (`Tools -> RoMON -> Ping` [127, 2]).
pub(crate) struct RomonPingTask {
    pub target_mac: [u8; 6],
    pub pkt_size: u32,
    pub max_count: Option<u32>,
    pub session_id: u16,
    pub seq: u32,
    pub rows: Vec<M2Message>,
    pub received: u32,
    pub min_ms: u32,
    pub max_ms: u32,
    pub sum_ms: u64,
}

pub(crate) struct SessionState {
    pub(crate) username: String,
    downloads: BTreeMap<u32, (Vec<u8>, usize)>,
    uploads: BTreeMap<u32, UploadTransfer>,
    next_download: u32,
    terminals: BTreeMap<u32, TerminalChannel>,
    next_terminal: u32,
    /// Active table subscriptions: `(table_path, client_target) -> { obj_id -> encoded_hash }`.
    #[allow(clippy::type_complexity)]
    subscriptions: BTreeMap<(Vec<u32>, Vec<u32>), BTreeMap<u32, u64>>,
    /// Large subscribed tables that must not be read again before this moment.
    table_poll_after: BTreeMap<Vec<u32>, Instant>,
    /// Rest of large list replies, waiting for WinBox to ask for the next page.
    pending_lists: BTreeMap<u32, PendingList>,
    next_list_token: u32,
    /// Cached log fingerprint for `[3, 4]` so 1s subscription ticks skip work when no logs changed.
    last_log_fingerprint: Option<(u32, usize, u64, u64)>,
    /// Previous interface counter sample + cached steady rate for live Tx/Rx bps & pps.
    iface_prev_stats: BTreeMap<String, IfaceRateSample>,
    /// Per-interface baseline counters set by `Reset Traffic Counters` (`cmd=10`).
    iface_counter_offsets: BTreeMap<String, [u64; 8]>,
    /// Per-interface Auto-Negotiation toggle (defaults to `true` for Ethernet).
    iface_autoneg: BTreeMap<String, bool>,
    /// Per-interface selected Queue Type ID (for WinBox 4 `Queues -> Interface Queues` [20, 0]).
    iface_queue_types: BTreeMap<String, u32>,
    /// Per-firewall-rule baseline `(packets, bytes)` set by `Reset Counters` (`cmd=2`) / `Reset All` (`cmd=1`).
    pub(crate) fw_counter_offsets: BTreeMap<String, (u64, u64)>,
    /// Live background tool tasks (`Tools -> Ping` [22], `Tools -> Traceroute` [26]).
    pub(crate) live_tasks: BTreeMap<u32, windows::LiveTask>,
    /// Live background Speed Test tasks (`Tools -> Speed Test` [29, 2]).
    pub(crate) speed_tests: BTreeMap<u32, windows::SpeedTestTask>,
    /// Live packet-capture Torch sessions (`Tools -> Torch` [45, 5]).
    pub(crate) torch_tasks: BTreeMap<u32, openros_daemons::torch::LiveTorchHandle>,
    /// Active RoMON Discovery query task IDs (`Tools -> RoMON -> Discovery` [127, 4]).
    pub(crate) romon_discovery_tasks: std::collections::BTreeSet<u32>,
    /// Active RoMON Ping tasks (`Tools -> RoMON -> Ping` [127, 2]).
    pub(crate) romon_ping_tasks: BTreeMap<u32, RomonPingTask>,
    /// Traffic Generator running flag (`Tools -> Traffic Generator` [119, 1]).
    pub(crate) traffic_gen_running: bool,
    pub(crate) next_task: u32,
}

impl SessionState {
    fn new(username: String) -> Self {
        Self {
            username,
            downloads: BTreeMap::new(),
            uploads: BTreeMap::new(),
            next_download: 1,
            terminals: BTreeMap::new(),
            next_terminal: 1,
            subscriptions: BTreeMap::new(),
            table_poll_after: BTreeMap::new(),
            pending_lists: BTreeMap::new(),
            next_list_token: LIST_TOKEN_BASE,
            last_log_fingerprint: None,
            iface_prev_stats: BTreeMap::new(),
            iface_counter_offsets: BTreeMap::new(),
            iface_autoneg: BTreeMap::new(),
            iface_queue_types: BTreeMap::new(),
            fw_counter_offsets: BTreeMap::new(),
            live_tasks: BTreeMap::new(),
            speed_tests: BTreeMap::new(),
            torch_tasks: BTreeMap::new(),
            romon_discovery_tasks: std::collections::BTreeSet::new(),
            romon_ping_tasks: BTreeMap::new(),
            traffic_gen_running: false,
            next_task: 1,
        }
    }
}

async fn handle_client<B: SystemBackend + 'static>(
    mut stream: TcpStream,
    engine: Arc<Mutex<Engine<B>>>,
    auth: Arc<Mutex<AuthStore>>,
    creds: Arc<Mutex<WinboxCredentials>>,
) -> io::Result<()> {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".into());
    let _ = stream.set_nodelay(true);

    // Stage 0: EC-SRP5 username + client public key (with 15s handshake timeout)
    let s0_body =
        match tokio::time::timeout(Duration::from_secs(15), read_handshake_packet(&mut stream))
            .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                let note = format!("WinBox [{peer}] stage0 read failed: {e}");
                eprintln!("openros-winbox: {note}");
                if let Ok(mut g) = engine.lock() {
                    g.record_log("winbox,warning", note);
                }
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
    // OR-36: Copy only the target account's `(salt, xg)` under a brief `creds` lock, then
    // release the lock BEFORE running EC-SRP5 curve math so concurrent handshakes never serialize.
    let s0_user = s0_body
        .iter()
        .position(|&b| b == 0)
        .and_then(|nul| std::str::from_utf8(&s0_body[..nul]).ok())
        .map(ToString::to_string);
    let looked_up = s0_user.as_deref().and_then(|u| {
        let guard = creds.lock().expect("creds mutex poisoned");
        guard.lookup(u)
    });
    let (srp, s0_reply) = match SrpServer::stage0(&s0_body, |_| looked_up) {
        Ok(v) => v,
        Err(e) => {
            let preview: String = s0_body
                .iter()
                .take(8)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let note = format!(
                "WinBox [{peer}] stage0 rejected ({e}; len={}, head=[{preview}])",
                s0_body.len()
            );
            eprintln!("openros-winbox: {note}");
            if let Ok(mut g) = engine.lock() {
                g.record_log("winbox,warning", note);
            }
            return Ok(());
        }
    };
    send_handshake_packet(&mut stream, &s0_reply).await?;

    // Stage 1: EC-SRP5 client confirmation -> derive AES-128-CBC + HMAC-SHA1 keys
    let peer_ip = peer
        .parse::<std::net::SocketAddr>()
        .map(|s| s.ip().to_string())
        .unwrap_or_else(|_| peer.clone());
    // OR-30: Enforce unified per-IP brute-force lockout on WinBox login.
    if let Some(rem) = auth
        .lock()
        .expect("auth mutex poisoned")
        .is_ip_locked(&peer_ip)
    {
        let note = format!("WinBox [{peer}] login blocked: brute-force lockout ({rem}s remaining)");
        eprintln!("openros-winbox: {note}");
        if let Ok(mut g) = engine.lock() {
            g.record_log("winbox,warning", note);
        }
        return Ok(());
    }
    let s1_body =
        match tokio::time::timeout(Duration::from_secs(15), read_handshake_packet(&mut stream))
            .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                let note = format!("WinBox [{peer}] stage1 read failed: {e}");
                eprintln!("openros-winbox: {note}");
                if let Ok(mut g) = engine.lock() {
                    g.record_log("winbox,warning", note);
                }
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
    let (server_cc, keys): ([u8; 32], StreamKeys) = match srp.stage1(&s1_body) {
        Ok(v) => {
            auth.lock()
                .expect("auth mutex poisoned")
                .record_login_success(&peer_ip);
            v
        }
        Err(e) => {
            auth.lock()
                .expect("auth mutex poisoned")
                .record_login_failure(&peer_ip);
            let is_crypt_only = engine
                .lock()
                .ok()
                .map(|g| {
                    let canonical = if srp.username == "root" {
                        "admin"
                    } else {
                        srp.username.as_str()
                    };
                    g.backend()
                        .list_generic("user")
                        .into_iter()
                        .find(|r| r.get("name").map(String::as_str) == Some(canonical))
                        .and_then(|r| r.get("password").cloned())
                        .is_some_and(|pw| openros_auth::is_stored_password_hash(&pw))
                })
                .unwrap_or(false);
            let note = if is_crypt_only {
                format!(
                    "WinBox [{peer}] login failed for '{}': password is stored as a one-way hash without a WinBox verifier; log in once via WebFig or run '/user set {} password=...' to unlock WinBox EC-SRP5",
                    srp.username, srp.username
                )
            } else {
                format!("WinBox [{peer}] login failed for '{}': {e}", srp.username)
            };
            eprintln!("openros-winbox: {note}");
            if let Ok(mut g) = engine.lock() {
                g.record_log("winbox,warning", note);
            }
            return Ok(());
        }
    };
    // OR-33 & OR-34: Canonicalize `root` -> `admin` and enforce `Policy::Winbox` before completing login.
    let canonical_user = if srp.username == "root" {
        "admin".to_string()
    } else {
        srp.username.clone()
    };
    let has_winbox = {
        let guard = auth.lock().expect("auth mutex poisoned");
        guard.has_policy(&canonical_user, openros_auth::Policy::Winbox)
    };
    if !has_winbox {
        let note = format!(
            "WinBox [{peer}] login denied for '{canonical_user}': user disabled or lacks 'winbox' policy"
        );
        eprintln!("openros-winbox: {note}");
        if let Ok(mut g) = engine.lock() {
            g.record_log("winbox,warning", note);
        }
        return Ok(());
    }

    send_handshake_packet(&mut stream, &server_cc).await?;
    {
        let note = format!("WinBox [{peer}] user '{canonical_user}' logged in");
        eprintln!("openros-winbox: {note}");
        if let Ok(mut g) = engine.lock() {
            g.record_log("winbox,info", note);
        }
    }

    let mut session = SessionState::new(canonical_user.clone());
    // OR-40: Automatically roll back Safe Mode held by this user if the WinBox session disconnects
    // (including early return on I/O error or abrupt TCP close).
    struct SafeModeDropGuard<B: SystemBackend> {
        engine: Arc<Mutex<Engine<B>>>,
        owner: String,
    }
    impl<B: SystemBackend> Drop for SafeModeDropGuard<B> {
        fn drop(&mut self) {
            if let Ok(mut g) = self.engine.lock() {
                g.rollback_safe_mode_if_owner(&self.owner);
            }
        }
    }
    let _safe_mode_guard = SafeModeDropGuard {
        engine: Arc::clone(&engine),
        owner: canonical_user,
    };
    let mut last_poll = Instant::now();
    let mut last_sub_poll = Instant::now();

    // Encrypted M2 command/reply loop with 60ms terminal live streaming & 1s subscription push notifications
    loop {
        let has_active_term = session
            .terminals
            .values()
            .any(|t| t.active_stream.is_some());
        let poll_interval = if has_active_term {
            Duration::from_millis(60)
        } else {
            Duration::from_secs(1)
        };
        let wait = poll_interval.saturating_sub(last_poll.elapsed());
        let mut peek_buf = [0u8; 1];
        match tokio::time::timeout(wait, stream.peek(&mut peek_buf)).await {
            Ok(Ok(0)) => break, // clean EOF
            Ok(Ok(_)) => {
                let payload = match read_encrypted_frame(&mut stream).await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let Ok(plain) = decrypt_frame(&keys.rx_aes, &keys.rx_hmac, &payload) else {
                    eprintln!("openros-winbox [{peer}]: frame decrypt/HMAC failed");
                    break;
                };
                let Ok(msg) = M2Message::parse(&plain) else {
                    eprintln!("openros-winbox [{peer}]: invalid M2 message");
                    break;
                };

                let cmd = msg.get_u32(SYS_CMD).unwrap_or(0);
                let to = msg.get_u32_array(SYS_TO).unwrap_or(&[]).to_vec();
                let had_uploads = !session.uploads.is_empty();
                let mut replies = dispatch_paged(&mut session, &msg, &engine);
                let upload_finished = to == [2, 2] && had_uploads && session.uploads.is_empty();
                let is_mutation = (to != [2, 2]
                    && matches!(
                        cmd,
                        STD_ADD
                            | STD_SET
                            | STD_REMOVE
                            | STD_MOVE
                            | STD_SETUP
                            | STD_ITEM_SET
                            | 1
                            | 2
                            | 3
                            | 4
                            | 5
                            | 9
                            | 10
                    ))
                    || upload_finished
                    || (to == [76] && cmd == MEPTY_DATA)
                    || (to == [17] && (0x80001..=0x80005).contains(&cmd));
                if is_mutation {
                    // The edited table is read at once, whatever its size.
                    session.table_poll_after.remove(&to);
                    replies.extend(collect_subscription_events(&mut session, &engine));
                    last_sub_poll = Instant::now();
                }
                if has_active_term {
                    replies.extend(drain_terminal_streams(&mut session, &engine));
                }
                for reply in replies.into_iter().flat_map(split_oversized_list_reply) {
                    let wire_plain = reply.encode();
                    let mut iv = [0u8; 16];
                    fill_random(&mut iv);
                    let wire = encrypt_wire(&keys.tx_aes, &keys.tx_hmac, &iv, &wire_plain);
                    if stream.write_all(&wire).await.is_err() {
                        return Ok(());
                    }
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                last_poll = Instant::now();
                let mut events = drain_terminal_streams(&mut session, &engine);
                if last_sub_poll.elapsed() >= Duration::from_secs(1) {
                    last_sub_poll = Instant::now();
                    events.extend(collect_subscription_events(&mut session, &engine));
                }
                for ev in events {
                    let wire_plain = ev.encode();
                    let mut iv = [0u8; 16];
                    fill_random(&mut iv);
                    let wire = encrypt_wire(&keys.tx_aes, &keys.tx_hmac, &iv, &wire_plain);
                    if stream.write_all(&wire).await.is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }
    for term in session.terminals.values() {
        if let Some(s) = &term.active_stream {
            s.stop();
        }
    }
    for task in session.live_tasks.values() {
        task.stop();
    }
    for st in session.speed_tests.values() {
        st.stop();
    }
    for up in session.uploads.into_values() {
        up.abort();
    }
    Ok(())
}

pub(crate) fn base_reply(msg: &M2Message) -> M2Message {
    let mut rep = M2Message::new();
    if let Some(frm) = msg.get_u32_array(SYS_FROM) {
        rep.add_u32_array(SYS_TO, frm.to_vec());
    }
    if let Some(to) = msg.get_u32_array(SYS_TO) {
        rep.add_u32_array(SYS_FROM, to.to_vec());
    }
    rep.add_string_array(SYS_BANNER, vec![VERSION_BANNER.to_string()]);
    rep.add_u32(SYS_TYPE, 2);
    rep.add_u32(SYS_REQID, msg.get_u32(SYS_REQID).unwrap_or(0));
    rep
}

pub(crate) fn error_reply(msg: &M2Message, code: u32, text: &str) -> M2Message {
    let mut rep = base_reply(msg);
    rep.add_u32(SYS_STATUS, 2);
    rep.add_u32(SYS_ERRNO, code);
    rep.add_string(SYS_ERRSTR, text);
    rep
}

pub(crate) fn ipv4_to_le_u32(ip: Ipv4Addr) -> u32 {
    u32::from_le_bytes(ip.octets())
}

pub(crate) fn le_u32_to_ipv4(val: u32) -> Ipv4Addr {
    Ipv4Addr::from(val.to_le_bytes())
}

pub(crate) fn prefix_to_mask_le(prefix: u8) -> u32 {
    let mask_be: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    ipv4_to_le_u32(Ipv4Addr::from(mask_be))
}

pub(crate) fn stable_obj_id(raw: &str) -> u32 {
    if let Some(hex) = raw.strip_prefix('*')
        && let Ok(n) = u32::from_str_radix(hex, 16)
        && n > 0
        && n < u32::MAX
    {
        return n;
    }
    // `u32::MAX` means "no object" to WinBox, so a saved `*FFFFFFFF` is hashed like any other id.
    let h = Sha256::digest(raw.as_bytes());
    let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x7FFF_FFFF;
    if n == 0 { 1 } else { n }
}

/// OR-53: Stable interface object ID derived from the interface name (never positional).
/// Stays in `0x0100..=0xFFFE` so it never collides with `CAP_IFACE_ID_BASE` (`0x0001_0000`)
/// or `MACSEC_IFACE_ID_BASE` (`0x0002_0000`).
pub(crate) fn stable_iface_id(name: &str) -> u32 {
    let h = stable_obj_id(&format!("if:{name}"));
    0x0100 | (h & 0xFEFF)
}

/// OR-53: Resolve an interface by its stable ID without falling back to a shifted positional index.
pub(crate) fn find_iface_by_id(
    ifaces: &[openros_sys::InterfaceRecord],
    id: u32,
) -> Option<&openros_sys::InterfaceRecord> {
    ifaces.iter().find(|i| stable_iface_id(&i.name) == id)
}

/// [B-02] Split any oversized `STD_OBJECTS` list reply (> 44 KB) into sequential WinBox chunks
/// with the same header, keeping `STD_FINISHED`, `STD_FRESH` and the cursor only on the final chunk.
fn split_oversized_list_reply(reply: M2Message) -> Vec<M2Message> {
    let objs_key = STD_OBJECTS & 0x00FF_FFFF;
    let fin_key = STD_FINISHED & 0x00FF_FFFF;
    let fresh_key = STD_FRESH & 0x00FF_FFFF;
    let cursor_key = STD_CURSOR & 0x00FF_FFFF;

    let Some(obj_pos) = reply
        .fields
        .iter()
        .position(|(k, v)| *k == objs_key && matches!(v, crate::m2::M2Value::MsgArray(_)))
    else {
        return vec![reply];
    };

    if reply.encode().len() <= 44_000 {
        return vec![reply];
    }

    let mut base_fields = Vec::with_capacity(reply.fields.len());
    let mut tail_fields = Vec::new();
    let mut all_objs: Vec<M2Message> = Vec::new();
    for (idx, (k, v)) in reply.fields.into_iter().enumerate() {
        if idx == obj_pos {
            if let crate::m2::M2Value::MsgArray(arr) = v {
                all_objs = arr;
            }
        } else if k == fin_key || k == fresh_key || k == cursor_key {
            tail_fields.push((k, v));
        } else {
            base_fields.push((k, v));
        }
    }

    let mut chunks: Vec<Vec<M2Message>> = Vec::new();
    let mut batch = Vec::new();
    let mut body_bytes = 0usize;
    for o in all_objs {
        let sz = o.encode().len() + 6;
        if body_bytes + sz > 44_000 && !batch.is_empty() {
            chunks.push(std::mem::take(&mut batch));
            body_bytes = 0;
        }
        body_bytes += sz;
        batch.push(o);
    }
    if !batch.is_empty() || chunks.is_empty() {
        chunks.push(batch);
    }

    let last_idx = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| {
            let mut m = M2Message {
                fields: base_fields.clone(),
            };
            m.add_msg_array(STD_OBJECTS, chunk);
            if i == last_idx {
                m.fields.extend(tail_fields.clone());
            }
            m
        })
        .collect()
}

use crate::m2::STD_CURSOR;
/// Most rows WinBox wants in one reply.
const STD_LIMIT: u32 = 0x00FE_0018;
/// Page tokens start here, far above the row offsets `list_reply` uses as cursors.
const LIST_TOKEN_BASE: u32 = 0x4000_0000;
/// Large lists one session may have half read at the same time.
const MAX_PENDING_LISTS: usize = 4;
/// A half-read list is dropped when its next page is not asked for within this time.
const PENDING_LIST_TTL: Duration = Duration::from_secs(60);

/// Pages of one list still to be sent, encoded to keep big tables small in memory.
struct PendingList {
    table: Vec<u32>,
    pages: std::collections::VecDeque<Vec<u8>>,
    last_used: Instant,
}

/// Dispatch a request and hand out large lists one page per request.
///
/// WinBox keeps only the first reply to a list request. It asks for more by repeating the
/// request with the cursor of that reply, until a reply carries `STD_FINISHED`.
fn dispatch_paged<B: SystemBackend + 'static>(
    session: &mut SessionState,
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    session
        .pending_lists
        .retain(|_, list| list.last_used.elapsed() < PENDING_LIST_TTL);
    if msg.get_u32(SYS_CMD) != Some(STD_LIST) {
        return dispatch_message(session, msg, engine);
    }
    if let Some(token) = msg.get_u32(STD_CURSOR).filter(|&c| c >= LIST_TOKEN_BASE) {
        return vec![next_list_page(session, msg, token, engine)];
    }
    // The limit is per reply. A page never holds that many rows, so leave the cutting to the
    // pages instead of reading the whole table again for every 10000 rows.
    let mut request = msg.clone();
    let limit_key = STD_LIMIT & 0x00FF_FFFF;
    request.fields.retain(|(k, v)| {
        !(*k == limit_key && matches!(v, crate::m2::M2Value::U32(n) if *n >= 10_000))
    });
    let table = msg.get_u32_array(SYS_TO).unwrap_or(&[]).to_vec();
    dispatch_message(session, &request, engine)
        .into_iter()
        .map(|reply| first_list_page(session, &table, reply))
        .collect()
}

fn first_list_page(session: &mut SessionState, table: &[u32], reply: M2Message) -> M2Message {
    let mut pages = split_oversized_list_reply(reply).into_iter();
    let mut first = pages.next().unwrap_or_default();
    let pages: std::collections::VecDeque<Vec<u8>> = pages.map(|p| p.encode()).collect();
    if pages.is_empty() {
        return first;
    }
    while session.pending_lists.len() >= MAX_PENDING_LISTS {
        let oldest = session
            .pending_lists
            .iter()
            .min_by_key(|(_, list)| list.last_used)
            .map(|(&token, _)| token);
        oldest.and_then(|token| session.pending_lists.remove(&token));
    }
    let token = session.next_list_token;
    session.next_list_token = token.checked_add(1).unwrap_or(LIST_TOKEN_BASE);
    first.add_u32(STD_CURSOR, token);
    session.pending_lists.insert(
        token,
        PendingList {
            table: table.to_vec(),
            pages,
            last_used: Instant::now(),
        },
    );
    first
}

fn next_list_page<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    token: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let table = msg.get_u32_array(SYS_TO).unwrap_or(&[]);
    let allowed = session_is_active(session, engine);
    let page = session
        .pending_lists
        .get_mut(&token)
        .filter(|list| allowed && list.table == table)
        .and_then(|list| {
            list.last_used = Instant::now();
            let page = M2Message::parse(&list.pages.pop_front()?).ok()?;
            Some((page, list.pages.is_empty()))
        });
    let mut rep = base_reply(msg);
    let Some((page, last)) = page else {
        // Expired or unknown: end the list so that WinBox does not keep waiting.
        session.pending_lists.remove(&token);
        rep.add_msg_array(STD_OBJECTS, Vec::new());
        rep.add_bool(STD_FINISHED, true);
        return rep;
    };
    // The header must answer this request, not the one that started the list.
    let header: Vec<u32> = rep.fields.iter().map(|(k, _)| *k).collect();
    rep.fields
        .extend(page.fields.into_iter().filter(|(k, _)| !header.contains(k)));
    if last {
        session.pending_lists.remove(&token);
    } else {
        rep.add_u32(STD_CURSOR, token);
    }
    rep
}

pub(crate) fn list_reply(msg: &M2Message, mut objs: Vec<M2Message>) -> M2Message {
    let wanted_ids = msg.get_target_ids();
    if !wanted_ids.is_empty() && !wanted_ids.iter().all(|&id| id == 0 || id == u32::MAX) {
        objs.retain(|o| o.get_u32(STD_ID).is_some_and(|id| wanted_ids.contains(&id)));
    }
    let total_count = objs.len() as u32;
    let start = msg.get_u32(0x00FE_0003).unwrap_or(0) as usize;
    let explicit_limit = msg
        .get_u32(0x00FE_0018)
        .filter(|&n| n > 0)
        .map(|n| n as usize);
    let remaining: Vec<M2Message> = objs.into_iter().skip(start).collect();
    let (mut selected, was_truncated) = match explicit_limit {
        Some(lim) if remaining.len() > lim => (remaining.into_iter().take(lim).collect(), true),
        _ => (remaining, false),
    };
    // Never leave a dangling STD_NEXT on the final object of a truncated ordered list
    if was_truncated && let Some(last) = selected.last_mut() {
        for (k, v) in &mut last.fields {
            if *k == (crate::m2::STD_NEXT & 0x00FF_FFFF) {
                *v = crate::m2::M2Value::U32(u32::MAX);
            }
        }
    }
    let next_cursor = (start + selected.len()) as u32;
    let mut rep = base_reply(msg);
    rep.add_u32(STD_COUNT, total_count);
    rep.add_msg_array(STD_OBJECTS, selected);
    if was_truncated {
        rep.add_u32(0x00FE_0003, next_cursor);
    } else {
        if msg.get_u32(STD_FLAGS).unwrap_or(0) & 0x2000_0000 != 0 {
            rep.add_msg(STD_FRESH, M2Message::new());
        }
        rep.add_bool(STD_FINISHED, true);
    }
    rep
}

fn handle_capabilities(msg: &M2Message, to: &[u32]) -> M2Message {
    let is_singleton = matches!(
        to,
        [24, 0]
            | [24, 1]
            | [24, 2]
            | [24, 14]
            | [24, 24]
            | [24, 33]
            | [14, 2]
            | [34]
            | [47, 1]
            | [48, 5]
            | [20, 17]
            | [129, 1]
            | [19, 13]
            | [27, 21]
            | [27, 31]
            | [27, 61]
            | [27, 104]
            | [23, 5]
            | [28, 0]
            | [29, 1]
            | [40]
            | [45, 1]
            | [97, 1]
            | [119, 1]
            | [58, 1]
            | [100, 1]
            | [100, 2]
            | [100, 13]
            | [146, 5]
            | [31, 4]
            | [85, 8]
            | [85, 12]
            | [88, 155]
            | [88, 162]
            | [127, 2]
            | [138, 16]
    );
    let is_firewall_table = matches!(
        to,
        [20, 3] | [20, 5] | [20, 7] | [20, 87] | [20, 42] | [20, 111] | [20, 44] | [20, 89]
    );
    let is_live_tool = matches!(to, [22] | [26] | [27, 15] | [88, 153] | [127, 4]);
    let is_torch = to == [45, 5];
    let is_readonly = matches!(
        to,
        [3, 3]
            | [3, 4]
            | [3, 5]
            | [10, 1]
            | [20, 38]
            | [16, 3]
            | [24, 7]
            | [24, 29]
            | [52, 1]
            | [54, 2]
            | [84, 1]
            | [85, 2]
            | [85, 9]
            | [100, 12]
            | [146, 6]
            | [146, 9]
            | [44, 33]
            | [44, 162]
            | [63, 8]
            | [88, 35]
            | [88, 159]
    );
    let is_removable_only = matches!(
        to,
        [27, 103] | [63, 13] | [63, 5] | [88, 158] | [88, 156] | [138, 17]
    );
    let mut cmds: Vec<(u32, bool)> = vec![
        (STD_LIST, false),
        (STD_GET, false),
        (STD_SUBSCRIBE, false),
        (STD_UNSUBSCRIBE, false),
    ];
    if is_live_tool {
        cmds.push((STD_START, false));
        cmds.push((STD_CANCEL, false));
    } else if is_torch {
        cmds.push((1, false)); // Torch Start (startcmd=1)
        cmds.push((2, false)); // Torch Stop/Cancel (cancelcmd=2)
    } else if to == [29, 2] {
        // Speed Test (startcmd=2, pollcmd=1, cancelcmd=3)
        cmds.push((1, false));
        cmds.push((2, false));
        cmds.push((3, false));
    } else if to == [27, 53] {
        // OVPN Export .ovpn (421/422/423) & Import .ovpn (401/402/403)
        for op in [401, 402, 403, 421, 422, 423] {
            cmds.push((op, true));
        }
    } else if is_singleton {
        cmds.push((STD_ITEM_GET, false));
        cmds.push((STD_ITEM_SET, true));
        if to == [24, 24] {
            cmds.push((1, true)); // Download
            cmds.push((2, true)); // Cancel
            cmds.push((3, true)); // Download&Install
            cmds.push((4, false)); // Check For Updates
            cmds.push((5, true)); // Apply Changes
        }
        if to == [40] {
            cmds.push((123, true)); // Send Email
        }
        if to == [97, 1] {
            cmds.push((1, false)); // Traffic Flow Status poll
        }
        if to == [58, 1] {
            cmds.push((1, false)); // GPS Status poll
            cmds.push((STD_POLL, false));
        }
        if to == [119, 1] {
            cmds.push((1, true)); // Traffic Gen Start
            cmds.push((2, true)); // Traffic Gen Stop
            cmds.push((6, true)); // Inject Pcap Start
            cmds.push((7, true)); // Inject Pcap Cancel
            cmds.push((8, false)); // Inject Pcap Poll
        }
        if to == [127, 2] {
            cmds.push((7, false)); // RoMON Ping Start
            cmds.push((8, false)); // RoMON Ping Cancel
            cmds.push((0x00FE_0010, true)); // RoMON Settings Reset
        }
    } else if to == [24, 23] {
        // System -> Packages (ro: 1 map with schedule actions + Check Installation)
        cmds.push((1, true)); // Unschedule
        cmds.push((2, true)); // Uninstall
        cmds.push((3, true)); // Disable
        cmds.push((4, true)); // Enable
        cmds.push((STD_START, false)); // Check Installation Start
        cmds.push((STD_POLL, false)); // Check Installation Poll
        cmds.push((STD_CANCEL, false)); // Check Installation Cancel
    } else if is_removable_only {
        cmds.push((STD_REMOVE, true));
    } else if !is_readonly {
        cmds.push((STD_ADD, true));
        cmds.push((STD_SET, true));
        cmds.push((STD_REMOVE, true));
        if is_firewall_table {
            cmds.push((STD_MOVE, true));
            cmds.push((1, true)); // Reset All Counters
            cmds.push((2, true)); // Reset Counters
        }
        if to == [20, 0] {
            cmds.push((3, true)); // CAP Interface Reselect Channel
            cmds.push((10, true)); // Reset Traffic Counters
        }
        if to == [13, 1] {
            cmds.push((3, true)); // Change Password
        }
        if to == [24] {
            cmds.push((5, true)); // System Reboot
            cmds.push((6, true)); // System Shutdown
            cmds.push((9, true)); // System Downgrade
        }
        if to == [14, 1] {
            cmds.push((1, true)); // DNS Flush Cache
        }
        if to == [14, 5] {
            cmds.push((1, true)); // Adlist Pause
            cmds.push((2, true)); // Adlist Reload
        }
        if to == [3, 1] {
            cmds.push((4, true)); // Clear Log Action
        }
        if to == [19, 1] {
            cmds.push((1, true)); // Import Certificate
            cmds.push((5, true)); // Export Certificate
            cmds.push((9, true)); // Sign Start
            cmds.push((10, false)); // Sign Cancel
            cmds.push((11, false)); // Sign Poll
        }
        if to == [23, 0] {
            cmds.push((STD_SETUP, true)); // DHCP Setup Wizard
        }
        if to == [23, 1] {
            cmds.push((2, false)); // Check Status
            cmds.push((3, true)); // Make Static
        }
        if to == [23, 4] {
            cmds.push((1, true)); // DHCP Relay Reset Counters
        }
        if to == [20, 9] {
            cmds.push((STD_MOVE, true)); // Simple Queues reorder
            cmds.push((1, true)); // Reset All Counters
            cmds.push((2, true)); // Reset Counters
            cmds.push((3, false)); // Statusbar
        }
        if to == [20, 12] {
            cmds.push((1, true)); // Reset All Counters
            cmds.push((2, true)); // Reset Counters
            cmds.push((3, false)); // Statusbar
        }
        if to == [43, 3] {
            cmds.push((1, true)); // Reset Alert
        }
        if to == [146] {
            cmds.push((2, true)); // Container Start
            cmds.push((3, true)); // Container Stop
            cmds.push((4, true)); // Container Repull
            cmds.push((8, true)); // Container Shell/Action
        }
        if to == [143, 1] {
            cmds.push((1, true)); // IoT MQTT Publish
            cmds.push((2, true)); // IoT MQTT Connect
            cmds.push((3, true)); // IoT MQTT Disconnect
            cmds.push((5, true)); // IoT MQTT Clear
        }
        if to == [100, 4] {
            cmds.push((1, true)); // User Manager Add Batch Users
        }
        if to == [20, 127] {
            cmds.push((2, true)); // MPLS Mangle Reset Counters
            cmds.push((3, true)); // MPLS Mangle Reset Counters All
        }
        if to == [63] {
            cmds.push((STD_SETUP, true)); // Hotspot Setup Wizard
        }
        if to == [63, 11] {
            cmds.push((1, true)); // Hotspot Reset HTML
        }
        if to == [63, 1] {
            cmds.push((1, true)); // Hotspot Users Reset Counters
        }
        if to == [88, 161] {
            cmds.push((STD_MOVE, true)); // CAPsMAN Access List reorder
        }
    }
    if to == [88, 158] {
        // Remote CAP Provision / Upgrade / Set Identity
        cmds.push((1, true));
        cmds.push((2, true));
        cmds.push((3, true));
    }
    if to == [88, 159] {
        // CAPsMAN Radio Provision
        cmds.push((1, true));
    }
    if to == [44, 33] {
        // BGP Sessions Resend/Refresh/Clear
        for op in 1..=5 {
            cmds.push((op, true));
        }
    }
    let entries: Vec<M2Message> = cmds
        .into_iter()
        .map(|(op, is_write)| {
            let mut e = M2Message::new();
            e.add_bool(0x02, true);
            e.add_u32(STD_ID, op);
            e.add_u32(0x01, if is_write { 128 } else { 64 });
            e
        })
        .collect();
    let mut rep = base_reply(msg);
    rep.add_msg_array(STD_OBJECTS, entries);
    rep
}

/// How long to leave a subscribed table alone after reading it took `cost`.
///
/// Small tables are read on every poll. Reading a large one (a full BGP table takes seconds)
/// holds the engine lock, so it is limited to about 5% of the time, and at most 30 s apart.
fn table_poll_pause(cost: Duration) -> Option<Duration> {
    (cost >= Duration::from_millis(50)).then(|| (cost * 20).min(Duration::from_secs(30)))
}

/// Change-detection hash of an encoded object (only compared within this process).
fn object_hash(encoded: &[u8]) -> u64 {
    use std::hash::{DefaultHasher, Hasher};
    let mut h = DefaultHasher::new();
    h.write(encoded);
    h.finish()
}

fn snapshot_objects(objs: &[M2Message]) -> BTreeMap<u32, u64> {
    objs.iter()
        .filter_map(|o| Some((o.get_u32(STD_ID)?, object_hash(&o.encode()))))
        .collect()
}

fn build_item_event_for_path<B: SystemBackend>(
    path: &[u32],
    target: &[u32],
    engine: &Arc<Mutex<Engine<B>>>,
) -> Option<M2Message> {
    if path == [24, 24] {
        let st = engine
            .lock()
            .expect("engine mutex poisoned")
            .package_update_state();
        let mut ev = M2Message::new();
        ev.add_u32_array(SYS_TO, target.to_vec());
        ev.add_u32_array(SYS_FROM, path.to_vec());
        ev.add_u32(SYS_TYPE, 1);
        windows::encode_package_update_fields(&mut ev, &st);
        return Some(ev);
    }
    None
}

fn item_snapshot_for_path<B: SystemBackend>(
    path: &[u32],
    engine: &Arc<Mutex<Engine<B>>>,
) -> Option<BTreeMap<u32, u64>> {
    let ev = build_item_event_for_path(path, &[0, 0], engine)?;
    let mut m = BTreeMap::new();
    m.insert(0, object_hash(&ev.encode()));
    Some(m)
}

fn list_objects_for_path<B: SystemBackend + 'static>(
    session: &mut SessionState,
    path: &[u32],
    engine: &Arc<Mutex<Engine<B>>>,
) -> Option<Vec<M2Message>> {
    let mut synth = M2Message::new();
    synth.add_u32_array(SYS_TO, path.to_vec());
    synth.add_u32_array(SYS_FROM, vec![0, 0]);
    synth.add_u32(SYS_CMD, STD_LIST);
    let replies = dispatch_message(session, &synth, engine);
    let mut all_objs = Vec::new();
    let mut found_any = false;
    for rep in replies {
        for (k, v) in rep.fields {
            if k == (STD_OBJECTS & 0x00FF_FFFF)
                && let crate::m2::M2Value::MsgArray(objs) = v
            {
                found_any = true;
                all_objs.extend(objs);
            }
        }
    }
    found_any.then_some(all_objs)
}

/// Whether the account behind an open session still exists and may use WinBox.
fn session_is_active<B: SystemBackend>(
    session: &SessionState,
    engine: &Arc<Mutex<Engine<B>>>,
) -> bool {
    let guard = engine.lock().expect("engine mutex poisoned");
    // The engine still trusts the name `admin` without a `/user` row, for the local console.
    let has_account = guard
        .backend()
        .list_generic("user")
        .iter()
        .any(|u| u.get("name") == Some(&session.username));
    has_account
        && guard.actor_has_policy(&session.username, openros_auth::Policy::Read)
        && guard.actor_has_policy(&session.username, openros_auth::Policy::Winbox)
}

fn collect_subscription_events<B: SystemBackend + 'static>(
    session: &mut SessionState,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    let mut events = subscription_events(session, engine);
    secrets::withhold(&mut events, None, &session.username, engine);
    events
}

fn subscription_events<B: SystemBackend + 'static>(
    session: &mut SessionState,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    if session.subscriptions.is_empty() || !session_is_active(session, engine) {
        return Vec::new();
    }
    let keys: Vec<(Vec<u32>, Vec<u32>)> = session.subscriptions.keys().cloned().collect();
    let unique_paths: std::collections::BTreeSet<Vec<u32>> =
        keys.iter().map(|(p, _)| p.clone()).collect();

    let mut path_data: BTreeMap<Vec<u32>, Vec<M2Message>> = BTreeMap::new();
    let mut item_paths: std::collections::BTreeSet<Vec<u32>> = std::collections::BTreeSet::new();
    for path in unique_paths {
        if session
            .table_poll_after
            .get(&path)
            .is_some_and(|t| Instant::now() < *t)
        {
            continue;
        }
        if path == [3, 4] {
            let fp = engine
                .lock()
                .expect("engine mutex poisoned")
                .log_fingerprint();
            if session.last_log_fingerprint == Some(fp) {
                continue;
            }
            session.last_log_fingerprint = Some(fp);
        }
        if item_snapshot_for_path(&path, engine).is_some() {
            item_paths.insert(path);
        } else {
            let started = Instant::now();
            let objs = list_objects_for_path(session, &path, engine);
            match table_poll_pause(started.elapsed()) {
                Some(pause) => session
                    .table_poll_after
                    .insert(path.clone(), Instant::now() + pause),
                None => session.table_poll_after.remove(&path),
            };
            if let Some(objs) = objs {
                path_data.insert(path, objs);
            }
        }
    }

    let mut events = Vec::new();
    for (path, target) in keys {
        if item_paths.contains(&path) {
            if let Some(current) = item_snapshot_for_path(&path, engine) {
                let old = session
                    .subscriptions
                    .get(&(path.clone(), target.clone()))
                    .cloned()
                    .unwrap_or_default();
                if current != old {
                    session
                        .subscriptions
                        .insert((path.clone(), target.clone()), current);
                    if let Some(ev) = build_item_event_for_path(&path, &target, engine) {
                        events.push(ev);
                    }
                }
            }
            continue;
        }
        let Some(objs) = path_data.get(&path) else {
            continue;
        };
        let current = snapshot_objects(objs);
        let old = session
            .subscriptions
            .get(&(path.clone(), target.clone()))
            .cloned()
            .unwrap_or_default();
        let mut changed = Vec::new();
        for o in objs {
            if let Some(id) = o.get_u32(STD_ID)
                && current.get(&id) != old.get(&id)
            {
                changed.push(o.clone());
            }
        }
        for id in old.keys() {
            if !current.contains_key(id) {
                let mut dead = M2Message::new();
                dead.add_u32(STD_ID, *id);
                dead.add_u32(STD_DEAD, 1);
                changed.push(dead);
            }
        }
        session
            .subscriptions
            .insert((path.clone(), target.clone()), current);
        if !changed.is_empty() {
            // Chunk pushes so no single M2 frame exceeds 50 KB
            let total_count = objs.len() as u32;
            let mut batch = Vec::new();
            let mut size = 0usize;
            for obj in changed {
                let n = obj.encode().len() + 6;
                if size + n > 48_000 && !batch.is_empty() {
                    let mut ev = M2Message::new();
                    ev.add_u32_array(SYS_TO, target.clone());
                    ev.add_u32_array(SYS_FROM, path.clone());
                    ev.add_u32(SYS_TYPE, 1);
                    ev.add_u32(STD_COUNT, total_count);
                    ev.add_msg_array(STD_OBJECTS, std::mem::take(&mut batch));
                    events.push(ev);
                    size = 0;
                }
                batch.push(obj);
                size += n;
            }
            if !batch.is_empty() {
                let mut ev = M2Message::new();
                ev.add_u32_array(SYS_TO, target);
                ev.add_u32_array(SYS_FROM, path);
                ev.add_u32(SYS_TYPE, 1);
                ev.add_u32(STD_COUNT, total_count);
                ev.add_msg_array(STD_OBJECTS, batch);
                events.push(ev);
            }
        }
    }
    events
}

fn dispatch_message<B: SystemBackend + 'static>(
    session: &mut SessionState,
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    let msg = secrets::keep_stored(msg, &session.username, engine);
    let path = msg.get_u32_array(SYS_TO).unwrap_or(&[]).to_vec();
    let mut replies = dispatch_unmasked(session, &msg, engine);
    secrets::withhold(&mut replies, Some(&path), &session.username, engine);
    replies
}

fn dispatch_unmasked<B: SystemBackend + 'static>(
    session: &mut SessionState,
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    let to = msg.get_u32_array(SYS_TO).unwrap_or(&[]);
    let cmd = msg.get_u32(SYS_CMD).unwrap_or(0);

    // Universal capabilities query (0xFE0001) used by WinBox 3/4 on every table/window
    if cmd == STD_CAPABILITIES && !matches!(to, [2, 2] | [76] | [17]) {
        return vec![handle_capabilities(msg, to)];
    }

    // Universal live subscription management (STD_SUBSCRIBE / STD_UNSUBSCRIBE)
    if cmd == STD_SUBSCRIBE && !matches!(to, [2, 2] | [76] | [17] | [45, 5]) {
        if let Some(target) = msg.get_u32_array(SYS_FROM) {
            let path = to.to_vec();
            let tgt = target.to_vec();
            if session.subscriptions.len() < 48 {
                let snap = item_snapshot_for_path(&path, engine)
                    .or_else(|| {
                        list_objects_for_path(session, &path, engine)
                            .map(|objs| snapshot_objects(&objs))
                    })
                    .unwrap_or_default();
                session.subscriptions.insert((path, tgt), snap);
            }
        }
        return vec![base_reply(msg)];
    }
    if cmd == STD_UNSUBSCRIBE && !matches!(to, [2, 2] | [76] | [17]) {
        if let Some(target) = msg.get_u32_array(SYS_FROM) {
            session
                .subscriptions
                .remove(&(to.to_vec(), target.to_vec()));
        }
        return vec![base_reply(msg)];
    }

    // [R-01], [V-03], OR-31 & OR-34: Re-verify user exists, is enabled, and holds Winbox/Read
    // (plus Write/Policy for mutations) on EVERY WinBox message so deleted/disabled users are
    // immediately cut off.
    if !session_is_active(session, engine) {
        return vec![error_reply(
            msg,
            ERR_FAILED,
            "session revoked: user disabled or lacks winbox/read policy",
        )];
    }

    let is_read_only_winbox = matches!(
        cmd,
        STD_LIST
            | STD_GET
            | STD_ITEM_GET
            | STD_COUNT
            | STD_GET_COUNT
            | STD_CAPABILITIES
            | STD_SUBSCRIBE
            | STD_UNSUBSCRIBE
            | STD_POLL
            | STD_CANCEL
    ) || matches!((to, cmd), ([13, 4], 7) | ([120], 5))
        || matches!(to, [76] | [22] | [26] | [45, 5] | [127, 4])
        || (to == [2, 2] && !matches!(cmd, 1 | 2));
    if !is_read_only_winbox {
        let allowed = {
            let guard = engine.lock().expect("engine mutex poisoned");
            let has_write = guard.actor_has_policy(&session.username, openros_auth::Policy::Write);
            let needs_policy = matches!(
                to,
                [13, 1]
                    | [13, 2]
                    | [146]
                    | [146, 1]
                    | [146, 2]
                    | [146, 3]
                    | [146, 4]
                    | [146, 5]
                    | [148, 2]
            );
            // System > Packages and its update window change software; checking for a
            // new version ([24, 24] command 4) stays open.
            let needs_policy = needs_policy || to == [24, 23] || (to == [24, 24] && cmd != 4);
            has_write
                && (!needs_policy
                    || guard.actor_has_policy(&session.username, openros_auth::Policy::Policy))
        };
        if !allowed {
            return vec![error_reply(msg, ERR_FAILED, "not enough permissions")];
        }
    }

    match (to, cmd) {
        // WinBox 3/4 login sysinfo & capabilities
        ([13, 4], 7) => vec![handle_login_sysinfo(session, msg, engine)],
        // System Clock ([24, 0]) & Timezone dropdown ([24, 7])
        ([24, 0], _) => vec![windows::handle_system_clock(session, msg, cmd, engine)],
        ([24, 7], _) => vec![windows::handle_system_timezones(msg, cmd)],
        // System Note ([24, 33]), Health ([24, 29] / [24, 14]), Watchdog ([129, 1]), Supout ([24, 25])
        ([24, 33], _) => vec![windows::handle_system_note(session, msg, cmd, engine)],
        ([24, 29] | [24, 14], _) => vec![windows::handle_system_health(msg, cmd, to)],
        ([129, 1], _) => vec![windows::handle_system_watchdog(session, msg, cmd, engine)],
        ([24, 25], _) => vec![windows::handle_supout(session, msg, cmd, engine)],
        // SNMP Settings ([34]), Communities ([34, 1]), Trap Generators ([34, 2])
        ([34], _) => vec![windows::handle_snmp_settings(session, msg, cmd, engine)],
        ([34, 1], _) => vec![windows::handle_snmp_communities(session, msg, cmd, engine)],
        ([34, 2], _) => vec![windows::handle_snmp_traps(msg, cmd)],
        // Certificates ([19, 1] & [19, 13])
        ([19, 1], _) => vec![windows::handle_certificates(session, msg, cmd, engine)],
        ([19, 13], _) => vec![base_reply(msg)],
        // Tools -> Netwatch ([51, 1])
        ([51, 1], _) => vec![windows::handle_netwatch(session, msg, cmd, engine)],
        // Tools -> Ping ([22]), Traceroute ([26]), Speed Test ([29, 2]), BTest Server ([29, 1])
        ([22], _) => vec![windows::handle_ping_tool(session, msg, cmd)],
        ([26], _) => vec![windows::handle_traceroute_tool(session, msg, cmd)],
        ([29, 2], _) => vec![windows::handle_speed_test(session, msg, cmd)],
        ([29, 1], _) => vec![windows::handle_btest_server(msg, cmd, engine)],
        // Tools -> Traffic Monitor ([20, 49]), Traffic Generator ([119, 1]), Email ([40]), Packet Sniffer ([45, 1])
        ([20, 49], _) => vec![windows::handle_traffic_monitor(session, msg, cmd, engine)],
        ([119, 1], _) => vec![windows::handle_traffic_generator(session, msg, cmd, engine)],
        ([40], _) => vec![windows::handle_email(session, msg, cmd, engine)],
        ([45, 1], _) => vec![windows::handle_packet_sniffer_settings(msg, cmd, engine)],
        // Tools -> Graphing ([25, 1..=10]): Interface/Queue/Resource Rules, Settings & Live Graphs
        ([25, 1], _) => vec![windows::handle_graphing_queue_graphs(msg, cmd, engine)],
        ([25, 2], _) => vec![windows::handle_graphing_queue_rules(msg, cmd, engine)],
        ([25, 3], _) => vec![windows::handle_graphing_interface_rules(msg, cmd, engine)],
        ([25, 4], _) => vec![windows::handle_graphing_interface_graphs(
            session, msg, cmd, engine,
        )],
        ([25, 5], _) => vec![windows::handle_graphing_resource_rules(msg, cmd, engine)],
        ([25, 6], _) => vec![windows::handle_graphing_resource_graphs(msg, cmd, engine)],
        ([25, 10], _) => vec![windows::handle_graphing_settings(msg, cmd, engine)],
        // IP -> Traffic Flow Settings ([97, 1]) & Targets ([97, 2]), IP -> UPnP ([28, 0])
        ([97, 1], _) => vec![windows::handle_traffic_flow_settings(msg, cmd, engine)],
        ([97, 2], _) => vec![windows::handle_traffic_flow_targets(msg, cmd, engine)],
        ([28, 0], _) => vec![windows::handle_upnp_settings(msg, cmd, engine)],
        // Extra Packages WinBox 4 Backends:
        // System -> Ports ([52, 1]), GPS ([58, 1]), UPS ([54, 1], [54, 2])
        ([52, 1], _) => vec![extra_packages::handle_system_ports(msg, cmd)],
        ([58, 1], _) => vec![extra_packages::handle_gps(session, msg, cmd, engine)],
        ([54, 1], _) => vec![extra_packages::handle_ups(session, msg, cmd, engine)],
        ([54, 2], _) => vec![extra_packages::handle_ups_ports(msg, cmd)],
        // Container ([146], [146, 1], [146, 3], [146, 4], [146, 5], [146, 6], [146, 9])
        ([146], _) => vec![extra_packages::handle_container_actions(
            session, msg, cmd, engine,
        )],
        ([146, 1], _) => vec![extra_packages::handle_containers(session, msg, cmd, engine)],
        ([146, 3], _) => vec![extra_packages::handle_container_envs(msg, cmd, engine)],
        ([146, 4], _) => vec![extra_packages::handle_container_mounts(msg, cmd, engine)],
        ([146, 5], _) => vec![extra_packages::handle_container_config(msg, cmd, engine)],
        ([146, 6], _) => vec![extra_packages::handle_container_logs(msg, cmd, engine)],
        ([146, 9], _) => vec![extra_packages::handle_container_layers(msg, cmd)],
        // User Manager / FreeRADIUS ([100, 1..=13])
        ([100, 1], _) => vec![extra_packages::handle_userman_settings(msg, cmd, engine)],
        ([100, 2], _) => vec![extra_packages::handle_userman_advanced(msg, cmd, engine)],
        ([100, 3], _) => vec![extra_packages::handle_userman_routers(msg, cmd, engine)],
        ([100, 4], _) => vec![extra_packages::handle_userman_users(msg, cmd, engine)],
        ([100, 5], _) => vec![extra_packages::handle_userman_groups(msg, cmd, engine)],
        ([100, 7], _) => vec![extra_packages::handle_userman_profiles(msg, cmd, engine)],
        ([100, 8], _) => vec![extra_packages::handle_userman_user_profiles(
            msg, cmd, engine,
        )],
        ([100, 9], _) => vec![extra_packages::handle_userman_limitations(msg, cmd, engine)],
        ([100, 10], _) => vec![extra_packages::handle_userman_profile_limits(
            msg, cmd, engine,
        )],
        ([100, 12], _) => vec![extra_packages::handle_userman_sessions(msg, cmd, engine)],
        ([100, 13], _) => vec![extra_packages::handle_userman_database(msg, cmd, engine)],
        // IoT / MQTT ([143, 1], [143, 2], [143, 3])
        ([143, 1], _) => vec![extra_packages::handle_iot_mqtt_actions(msg, cmd, engine)],
        ([143, 2], _) => vec![extra_packages::handle_iot_mqtt_brokers(msg, cmd, engine)],
        ([143, 3], _) => vec![extra_packages::handle_iot_mqtt_subscriptions(
            msg, cmd, engine,
        )],
        // IPv6 -> ND / radvd ([31, 1], [31, 2], [31, 4])
        ([31, 1], _) => vec![extra_packages::handle_ipv6_nd_interfaces(msg, cmd, engine)],
        ([31, 2], _) => vec![extra_packages::handle_ipv6_nd_prefixes(msg, cmd, engine)],
        ([31, 4], _) => vec![extra_packages::handle_ipv6_nd_settings(msg, cmd, engine)],
        // Tailscale Connector ([148, 1]), Funnel / Serve ([148, 2]), Live Peers ([148, 3])
        ([148, 1], _) => vec![tailscale::handle_tailscale_connector(
            session, msg, cmd, engine,
        )],
        ([148, 2], _) => vec![tailscale::handle_tailscale_funnel(msg, cmd, engine)],
        ([148, 3], _) => vec![tailscale::handle_tailscale_peers(msg, cmd, engine)],
        // Quick Set modes
        ([120], 5) => {
            let mut rep = base_reply(msg);
            rep.add_u32(0x01, 0);
            vec![rep]
        }
        // System Identity ([24, 1])
        ([24, 1], STD_ITEM_GET) => {
            let mut rep = base_reply(msg);
            let guard = engine.lock().expect("engine mutex poisoned");
            rep.add_string(0x0C, guard.identity());
            rep.add_string(0x0D, ROS_VERSION);
            vec![rep]
        }
        ([24, 1], STD_ITEM_SET) => {
            if let Some(name) = msg.get_text(0x0C) {
                let mut guard = engine.lock().expect("engine mutex poisoned");
                if let Err(e) = guard.execute(
                    &format!("/system identity set name=\"{name}\""),
                    &session.username,
                ) {
                    return vec![error_reply(msg, ERR_FAILED, &e)];
                }
            }
            vec![base_reply(msg)]
        }
        ([24, 1], STD_LIST) => vec![list_reply(msg, Vec::new())],
        // WinBox 4 License (System -> License): return a valid license item so the
        // startup "License Info" warning popup is not triggered.
        ([65], STD_ITEM_GET | STD_GET) => {
            let software_id = openros_engine::system_software_id();
            let mut rep = base_reply(msg);
            // Path [65] non-CHR schema: s1 Software ID, sc Serial Number, u4 Level.
            rep.add_string(0x01, &software_id);
            rep.add_string(0x0C, &software_id);
            rep.add_u32(0x04, 6);
            vec![rep]
        }
        ([65], STD_SUBSCRIBE | STD_UNSUBSCRIBE) => vec![base_reply(msg)],
        ([65], STD_LIST) => vec![list_reply(msg, Vec::new())],
        // System Resources ([24, 2]): ITEM_GET = overview, LIST = CPU per-core table
        ([24, 2], STD_ITEM_GET) => vec![handle_resources(msg, engine)],
        ([24, 2], STD_LIST) => vec![windows::handle_resources_cpu(msg, engine)],
        // System Resources -> Hardware ([6, 2]), IRQ ([20, 57]), RPS ([20, 58])
        ([6, 2], _) => vec![windows::handle_resources_hardware(msg)],
        ([20, 57], _) => vec![windows::handle_resources_irq(msg, engine)],
        ([20, 58], _) => vec![windows::handle_resources_rps(msg, cmd, engine)],
        // System Note ([48, 5]) — note SYS_FROM carries [48, 5, 24, 33]
        ([48, 5], STD_ITEM_GET) => {
            let mut rep = base_reply(msg);
            rep.fields.retain(|(k, _)| *k != (SYS_FROM & 0x00FF_FFFF));
            rep.add_u32_array(SYS_FROM, vec![48, 5, 24, 33]);
            rep.add_bool(0x1F6, false);
            rep.add_bool(0x1F7, false);
            rep.add_raw(0x1F5, Vec::new());
            vec![rep]
        }
        // System -> Packages ([24, 23]) & Check For Updates ([24, 24])
        ([24, 23], _) => vec![windows::handle_system_packages(session, msg, cmd, engine)],
        ([24, 24], _) => {
            let mut replies = vec![windows::handle_system_package_update(
                session, msg, cmd, engine,
            )];
            // Immediately push updated Check For Updates item state to any subscribed [24, 24] window
            // so WinBox 4 refreshes Latest Version, Changelog, Status, and Download buttons live!
            if matches!(cmd, 1 | 2 | 3 | 4 | STD_ITEM_SET | STD_SET) {
                let targets: Vec<Vec<u32>> = session
                    .subscriptions
                    .keys()
                    .filter(|(p, _)| p.as_slice() == [24, 24])
                    .map(|(_, t)| t.clone())
                    .collect();
                if let Some(snap) = item_snapshot_for_path(&[24, 24], engine) {
                    for tgt in targets {
                        session
                            .subscriptions
                            .insert((vec![24, 24], tgt.clone()), snap.clone());
                        if let Some(ev) = build_item_event_for_path(&[24, 24], &tgt, engine) {
                            replies.push(ev);
                        }
                    }
                }
            }
            replies
        }
        // System Reboot ([24] cmd=5), Shutdown ([24] cmd=6), & Downgrade ([24] cmd=9)
        ([24], 5) => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute("/system reboot", &session.username) {
                Ok(_) => vec![base_reply(msg)],
                Err(e) => vec![error_reply(msg, ERR_FAILED, &e)],
            }
        }
        ([24], 6) => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute("/system shutdown", &session.username) {
                Ok(_) => vec![base_reply(msg)],
                Err(e) => vec![error_reply(msg, ERR_FAILED, &e)],
            }
        }
        ([24], 9) => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute("/system package downgrade", &session.username) {
                Ok(_) => vec![base_reply(msg)],
                Err(e) => vec![error_reply(msg, ERR_FAILED, &e)],
            }
        }
        // Disks ([79, 1])
        ([79, 1], _) => vec![windows::handle_disks(session, msg, cmd, engine)],
        // DNS Cache ([14, 1]), Settings ([14, 2]), Static ([14, 3]), Adlist ([14, 5]), Forwarders ([14, 6])
        ([14, 1], _) => vec![windows::handle_dns_cache(session, msg, cmd, engine)],
        ([14, 2], _) => vec![windows::handle_dns_settings(session, msg, cmd, engine)],
        ([14, 3], _) => vec![windows::handle_dns_static(session, msg, cmd, engine)],
        ([14, 5], _) => vec![windows::handle_dns_adlist(session, msg, cmd, engine)],
        ([14, 6], _) => vec![windows::handle_dns_forwarders(session, msg, cmd, engine)],
        // Log ([3, 4], [3, 3] topics, [3, 5] buffers) & Logging Actions ([3, 1]) / Rules ([3, 2])
        ([3, 3] | [3, 4] | [3, 5], _) => windows::handle_log(msg, cmd, to, engine),
        ([3, 1], _) => vec![windows::handle_logging_actions(session, msg, cmd, engine)],
        ([3, 2], _) => vec![windows::handle_logging_rules(session, msg, cmd, engine)],
        // Files ([72], [72, 5])
        ([72] | [72, 5], _) => vec![windows::handle_files(session, msg, cmd, to, engine)],
        // Bridge Ports ([16, 2]) & Bridge Settings ([20, 17])
        ([16, 2], _) => vec![windows::handle_bridge_ports(session, msg, cmd, engine)],
        ([20, 17], _) => vec![windows::handle_bridge_settings(session, msg, cmd, engine)],
        // Scripts ([48, 101]) & Scheduler ([48, 3])
        ([48, 101], _) => vec![windows::handle_scripts(session, msg, cmd, engine)],
        ([48, 3], _) => vec![windows::handle_scheduler(session, msg, cmd, engine)],
        // GUI menu & user file transfer ([2, 2])
        ([2, 2], 1..=7) => vec![handle_gui_transfer(session, msg, cmd, engine)],
        // Interactive New Terminal ([76])
        ([76], _) => handle_terminal(session, msg, cmd, engine),
        // Safe Mode & Undo/Redo buttons ([17])
        ([17], 0x80001..=0x80008) => vec![handle_safemode_buttons(session, msg, cmd, engine)],
        // Interfaces ([20, 0]) — Ethernet, Bridge, VLAN, WireGuard, VXLAN, Bonding, EoIP, GRE, IPIP, MACVLAN, MACsec, VRRP
        ([20, 0], _) => vec![handle_interfaces(session, msg, cmd, engine)],
        // MACsec MKA Profiles ([130, 6])
        ([130, 6], _) => vec![windows::handle_macsec_profiles(msg, cmd, engine)],
        // WireGuard Peers ([20, 110])
        ([20, 110], _) => vec![windows::handle_wireguard_peers(session, msg, cmd, engine)],
        // Simple Queues ([20, 9]), Queue Types ([20, 10]), & Queue Tree ([20, 12])
        ([20, 9], _) => vec![windows::handle_simple_queues(session, msg, cmd, engine)],
        ([20, 10], _) => vec![windows::handle_queue_types(session, msg, cmd, engine)],
        ([20, 12], _) => vec![windows::handle_queue_tree(session, msg, cmd, engine)],
        // NTP Client ([47, 1]) & NTP Servers ([47, 2])
        ([47, 1], _) => vec![windows::handle_ntp_client(session, msg, cmd, engine)],
        ([47, 2], _) => vec![windows::handle_ntp_servers(session, msg, cmd, engine)],
        // BGP ([44,48] Instances, [44,32] Templates, [44,34] Connections, [44,33] Sessions, [44,44] VPN)
        // & Routing Filters ([44,81]), Tables ([44,20]), Rules ([44,18])
        ([44, 48], _) => vec![routing_mpls::handle_bgp_instances(msg, cmd, engine)],
        ([44, 32], _) => vec![routing_mpls::handle_bgp_templates(msg, cmd, engine)],
        ([44, 34], _) => vec![routing_mpls::handle_bgp_connections(msg, cmd, engine)],
        ([44, 33], _) => vec![routing_mpls::handle_bgp_sessions(msg, cmd, engine)],
        ([44, 44], _) => vec![routing_mpls::handle_bgp_vpn(msg, cmd, engine)],
        ([44, 80], STD_LIST) => vec![routing_mpls::handle_routing_filter_chains(msg, engine)],
        ([44, 81], _) => vec![routing_mpls::handle_routing_filter_rules(msg, cmd, engine)],
        ([44, 20], _) => vec![windows::handle_routing_tables(session, msg, cmd, engine)],
        ([44, 18], _) => vec![windows::handle_routing_rules(session, msg, cmd, engine)],
        // MPLS / LDP ([44,144..=153], [44,162] Forwarding Table, [20,127] Mangle)
        ([44, 144], _) => vec![routing_mpls::handle_mpls_ldp_instances(msg, cmd, engine)],
        ([44, 145], _) => vec![routing_mpls::handle_mpls_ldp_interfaces(msg, cmd, engine)],
        ([44, 146], _) => vec![routing_mpls::handle_mpls_ldp_neighbors(msg, cmd, engine)],
        ([44, 149], _) => vec![routing_mpls::handle_mpls_ldp_filters(
            msg, cmd, engine, false,
        )],
        ([44, 150], _) => vec![routing_mpls::handle_mpls_ldp_filters(
            msg, cmd, engine, true,
        )],
        ([44, 151], _) => vec![routing_mpls::handle_mpls_interfaces(msg, cmd, engine)],
        ([44, 152], _) => vec![routing_mpls::handle_mpls_mappings(msg, cmd, engine, true)],
        ([44, 153], _) => vec![routing_mpls::handle_mpls_mappings(msg, cmd, engine, false)],
        ([44, 162], _) => vec![routing_mpls::handle_mpls_forwarding_table(msg, cmd, engine)],
        ([20, 127], _) => vec![routing_mpls::handle_mpls_mangle(msg, cmd, engine)],
        ([85, 1..=16], _) => vec![ipsec::handle_ipsec(session, msg, cmd, to, engine)],
        ([20, 32] | [20, 59], _) => vec![windows::handle_firewall_connections(
            session, msg, cmd, engine,
        )],
        ([45, 5], _) => vec![windows::handle_torch(session, msg, cmd, engine)],
        // Tier 6: Neighbors ([10,1]), Bridge VLANs ([16,13]), Bridge Hosts ([16,3]), IPv6 Neighbors ([20,38]), IPv6 Firewall ([20,42]/[20,111]/[20,44]/[20,89]/[20,48])
        ([10, 1], _) => vec![windows::handle_neighbors(session, msg, cmd, engine)],
        ([16, 13], _) => vec![windows::handle_bridge_vlans(session, msg, cmd, engine)],
        ([16, 3], _) => vec![windows::handle_bridge_hosts(session, msg, cmd, engine)],
        ([20, 38], _) => vec![windows::handle_ipv6_neighbors(session, msg, cmd, engine)],
        ([20, 42], _) => vec![windows::handle_ipv6_firewall_table(
            session, msg, cmd, engine, "filter",
        )],
        ([20, 111], _) => vec![windows::handle_ipv6_firewall_table(
            session, msg, cmd, engine, "nat",
        )],
        ([20, 44], _) => vec![windows::handle_ipv6_firewall_table(
            session, msg, cmd, engine, "mangle",
        )],
        ([20, 89], _) => vec![windows::handle_ipv6_firewall_table(
            session, msg, cmd, engine, "raw",
        )],
        ([20, 48], _) => vec![windows::handle_ipv6_address_lists(
            session, msg, cmd, engine,
        )],
        // Firewall Chain Name dropdowns ([20,2] filter, [20,4] nat, [20,6] mangle, [20,86] raw, and IPv6 chains)
        ([20, 2], STD_LIST) => vec![windows::handle_firewall_chains(
            msg, engine, "filter", false,
        )],
        ([20, 4], STD_LIST) => vec![windows::handle_firewall_chains(msg, engine, "nat", false)],
        ([20, 6], STD_LIST) => vec![windows::handle_firewall_chains(
            msg, engine, "mangle", false,
        )],
        ([20, 86], STD_LIST) => vec![windows::handle_firewall_chains(msg, engine, "raw", false)],
        ([20, 41], STD_LIST) => vec![windows::handle_firewall_chains(msg, engine, "filter", true)],
        ([20, 112], STD_LIST) => vec![windows::handle_firewall_chains(msg, engine, "nat", true)],
        ([20, 43], STD_LIST) => vec![windows::handle_firewall_chains(msg, engine, "mangle", true)],
        ([20, 88], STD_LIST) => vec![windows::handle_firewall_chains(msg, engine, "raw", true)],
        // IPv4 Addresses ([20, 1])
        ([20, 1], _) => vec![handle_ip_addresses(session, msg, cmd, engine)],
        // Firewall Filter ([20, 3]), NAT ([20, 5]), Mangle ([20, 7]), Raw ([20, 87]), Address-List ([20, 35]/[20, 34]), Layer7 ([20, 45])
        ([20, 3], _) => vec![windows::handle_firewall(
            session, msg, cmd, engine, "filter",
        )],
        ([20, 45], _) => vec![windows::handle_firewall_layer7(session, msg, cmd, engine)],
        ([20, 5], _) => vec![windows::handle_firewall(session, msg, cmd, engine, "nat")],
        ([20, 7], _) => vec![windows::handle_firewall(
            session, msg, cmd, engine, "mangle",
        )],
        ([20, 87], _) => vec![windows::handle_firewall(session, msg, cmd, engine, "raw")],
        ([20, 35], _) => vec![windows::handle_address_lists(
            session, msg, cmd, engine, false,
        )],
        ([20, 34], _) => vec![windows::handle_address_lists(
            session, msg, cmd, engine, true,
        )],
        // ARP List ([20, 8])
        ([20, 8], _) => vec![handle_arp(session, msg, cmd, engine)],
        // Interface Lists ([20, 90]) and Interface List Members ([20, 91])
        ([20, 90], _) => vec![handle_interface_lists(session, msg, cmd, engine)],
        ([20, 91], _) => vec![handle_interface_list_members(session, msg, cmd, engine)],
        // VRFs ([20, 101])
        ([20, 101], STD_LIST | STD_GET) => vec![handle_vrfs(msg, cmd, engine)],
        // DHCP Client ([43, 1]), Alerts ([43, 3]), Server ([23, 0]), Leases ([23, 1]),
        // Networks ([23, 2]), Config ([23, 5]), Options ([23, 6]), Option Sets ([23, 9]),
        // Option Matcher ([23, 13])
        ([43, 1], _) => vec![windows::handle_dhcp_clients(session, msg, cmd, engine)],
        ([43, 3], _) => vec![windows::handle_dhcp_alerts(session, msg, cmd, engine)],
        ([23, 0], _) => vec![windows::handle_dhcp_servers(session, msg, cmd, engine)],
        ([23, 1], _) => vec![windows::handle_dhcp_leases(session, msg, cmd, engine)],
        ([23, 2], _) => vec![windows::handle_dhcp_networks(session, msg, cmd, engine)],
        ([23, 4], _) => vec![windows::handle_dhcp_relays(session, msg, cmd, engine)],
        ([23, 5], _) => vec![windows::handle_dhcp_config(session, msg, cmd, engine)],
        ([23, 6], _) => vec![windows::handle_dhcp_options(session, msg, cmd, engine)],
        ([23, 9], _) => vec![windows::handle_dhcp_option_sets(session, msg, cmd, engine)],
        ([23, 13], _) => vec![windows::handle_dhcp_option_matcher(
            session, msg, cmd, engine,
        )],
        // IPv4 Routes ([44, 21])
        ([44, 21], _) => vec![handle_ip_routes(session, msg, cmd, engine)],
        // IP Services ([68, 1])
        ([68, 1], _) => vec![handle_ip_services(session, msg, cmd, engine)],
        // IP Pools ([84, 2]) & Used Addresses ([84, 1])
        ([84, 2], _) => vec![windows::handle_ip_pools(session, msg, cmd, engine)],
        ([84, 1], _) => vec![windows::handle_ip_pool_used(msg, cmd, engine)],
        // IP -> Hotspot ([63], [63, 1..=14], [96, 4])
        ([63], _) => vec![hotspot::handle_hotspot_root(session, msg, cmd, engine)],
        ([63, 11], _) => vec![hotspot::handle_hotspot_servers(msg, cmd, engine)],
        ([63, 14], _) => vec![hotspot::handle_hotspot_server_profiles(msg, cmd, engine)],
        ([63, 1], _) => vec![hotspot::handle_hotspot_users(msg, cmd, engine)],
        ([63, 3], _) => vec![hotspot::handle_hotspot_user_profiles(msg, cmd, engine)],
        ([63, 13], STD_GET_COUNT) => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let mut rep = base_reply(msg);
            rep.add_u32(
                STD_COUNT,
                guard.backend().list_generic("ip/hotspot/active").len() as u32,
            );
            vec![rep]
        }
        ([63, 13], _) => vec![hotspot::handle_hotspot_active(msg, cmd, engine)],
        // Detect Internet ([132, 1]) is not implemented: answer the RouterOS defaults (disabled)
        ([132, 1], STD_ITEM_GET) => {
            let mut rep = base_reply(msg);
            for key in 1..=4 {
                rep.add_u32(key, INTERFACE_LIST_NONE);
            }
            rep.add_u32(5, 120);
            vec![rep]
        }
        ([63, 8], _) => vec![hotspot::handle_hotspot_hosts(msg, cmd, engine)],
        ([63, 5], _) => vec![hotspot::handle_hotspot_cookies(msg, cmd, engine)],
        ([63, 10], _) => vec![hotspot::handle_hotspot_ip_bindings(msg, cmd, engine)],
        ([63, 9], _) => vec![hotspot::handle_hotspot_service_ports(msg, cmd, engine)],
        ([96, 4], _) => vec![hotspot::handle_hotspot_walled_garden(msg, cmd, engine)],
        ([63, 12], _) => vec![hotspot::handle_hotspot_walled_garden_ip(msg, cmd, engine)],
        // PPP & VPN Servers ([27, *])
        ([27, 102], _) => vec![windows::handle_ppp_profiles(session, msg, cmd, engine)],
        ([27, 101], _) => vec![windows::handle_ppp_secrets(session, msg, cmd, engine)],
        ([27, 103], _) => vec![windows::handle_ppp_active(session, msg, cmd, engine)],
        ([27, 104], _) => vec![windows::handle_ppp_aaa(session, msg, cmd, engine)],
        ([27, 21], _) => vec![windows::handle_pptp_server(session, msg, cmd, engine)],
        ([27, 31], _) => vec![windows::handle_l2tp_server(session, msg, cmd, engine)],
        ([27, 33], _) => vec![windows::handle_l2tp_secrets(session, msg, cmd, engine)],
        ([27, 61], _) => vec![windows::handle_sstp_server(session, msg, cmd, engine)],
        ([27, 54], _) => vec![windows::handle_ovpn_servers(session, msg, cmd, engine)],
        ([27, 53], _) => vec![windows::handle_ovpn_export_import(msg, cmd, engine)],
        ([27, 15], _) => vec![windows::handle_pppoe_scan(msg, cmd, engine)],
        ([27, 12], _) => vec![windows::handle_pppoe_servers(session, msg, cmd, engine)],
        // CAPsMAN Classic ([88, *]) & WiFi Wave2 CAPsMAN ([138, 16..=19])
        ([88, 35], _) => vec![capsman::handle_countries(msg, cmd)],
        ([88, 150], _) => vec![capsman::handle_security(msg, cmd, engine)],
        ([88, 152], _) => vec![capsman::handle_configurations(msg, cmd, engine)],
        ([88, 153], _) => vec![capsman::handle_scanner(msg, cmd)],
        ([88, 154], _) => vec![capsman::handle_provisioning(msg, cmd, engine)],
        ([88, 155], _) => vec![capsman::handle_manager(msg, cmd, engine)],
        ([88, 156], _) => vec![capsman::handle_registration_table(msg, cmd, engine)],
        ([88, 157], _) => vec![capsman::handle_channels(msg, cmd, engine)],
        ([88, 158], _) => vec![capsman::handle_remote_cap(msg, cmd, engine)],
        ([88, 159], _) => vec![capsman::handle_radio(msg, cmd, engine)],
        ([88, 160], _) => vec![capsman::handle_datapaths(
            msg,
            cmd,
            engine,
            capsman::CM_DATAPATH,
        )],
        ([88, 161], _) => vec![capsman::handle_access_list(msg, cmd, engine)],
        ([88, 162], _) => vec![capsman::handle_aaa(msg, cmd, engine)],
        ([88, 163], _) => vec![capsman::handle_lb_group(msg, cmd, engine)],
        ([88, 164], _) => vec![capsman::handle_rates(msg, cmd, engine)],
        ([88, 165], _) => vec![capsman::handle_manager_interfaces(msg, cmd, engine)],
        ([138, 16], _) => vec![capsman::handle_wifi_capsman_manager(msg, cmd, engine)],
        ([138, 17], _) => vec![capsman::handle_remote_cap(msg, cmd, engine)],
        ([138, 18], _) => vec![capsman::handle_provisioning(msg, cmd, engine)],
        ([138, 19], _) => vec![capsman::handle_datapaths(
            msg,
            cmd,
            engine,
            capsman::WIFI_DATAPATH,
        )],
        // Users ([13, 1]), Groups ([13, 2]), Policies ([13, 3]), Skins ([13, 8])
        ([13, 1], _) => vec![handle_users(session, msg, cmd, engine)],
        ([13, 2], _) => vec![handle_user_groups(session, msg, cmd, engine)],
        ([13, 3], STD_LIST) => vec![handle_user_policies(msg)],
        ([13, 8], STD_LIST) => vec![handle_user_skins(msg)],
        // Tools -> RoMON: Ports ([127, 1]), Settings & Ping ([127, 2]), Discovery ([127, 4])
        ([127, 1], _) => vec![windows::handle_romon_ports(session, msg, cmd, engine)],
        ([127, 2], _) => vec![windows::handle_romon_settings_and_ping(
            session, msg, cmd, engine,
        )],
        ([127, 4], _) => vec![windows::handle_romon_discovery(session, msg, cmd, engine)],
        // Graceful empty responses for subscriptions, gets & auxiliary item/list windows
        (p, STD_SUBSCRIBE | STD_UNSUBSCRIBE | STD_ITEM_GET | STD_GET) => {
            if cmd != STD_UNSUBSCRIBE && !p.is_empty() {
                eprintln!("winbox: unhandled to={p:?} cmd=0x{cmd:x}");
            }
            vec![base_reply(msg)]
        }
        (p, STD_LIST) => {
            if !p.is_empty() {
                eprintln!("winbox: unhandled list to={p:?}");
            }
            vec![list_reply(msg, Vec::new())]
        }
        (p, c) => {
            if !p.is_empty() {
                eprintln!("winbox: unsupported to={p:?} cmd=0x{c:x}");
            }
            vec![error_reply(
                msg,
                ERR_UNSUPPORTED,
                "Unsupported management command",
            )]
        }
    }
}

fn handle_login_sysinfo<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let policy_mask = {
        let guard = engine.lock().expect("engine mutex poisoned");
        guard.actor_policy_mask(&session.username)
    };
    let mut rep = base_reply(msg);
    rep.add_bool(0x26, false); // password not expired
    rep.add_bool(0x1C, true); // password present
    rep.add_bool(0x13, false); // no default-config popup
    rep.add_u32(0x0F, 0);
    rep.add_u32(0x10, 0);
    rep.add_u32(0x0B, policy_mask);

    // Feature capability bitmask (matching openros_winbox_shell_session.py exactly)
    let mut bits: Vec<u32> = vec![
        0, 1, 7, 10, 12, 19, 22, 29, 36, 46, 52, 61, 65, 74, 75, 108, 112,
    ];
    // 21 device-mode flags (0x0B..=0x1F) + feature bits (78..=98); deny indices 0,1,18,19,20
    let denied_modes: &[u32] = &[0, 1, 18, 19, 20];
    for at in 0u32..21 {
        if !denied_modes.contains(&at) {
            bits.push(78 + at);
        }
    }
    let mut words = vec![0u32; 4];
    for bit in bits {
        let w = (bit / 32) as usize;
        if w < 4 {
            words[w] |= 1u32 << (bit % 32);
        }
    }
    let mut facts = M2Message::new();
    facts.add_u32_array(0x6D, words);
    for at in 0u32..21 {
        facts.add_bool(0x0B + at, !denied_modes.contains(&at));
    }
    facts.add_bool(0x65, true);
    facts.add_bool(0x66, false);
    facts.add_u32(0x64, 255);
    for k in [0x69, 0x6A, 0x6B, 0x6C, 0x6E] {
        facts.add_u32(k, 0);
    }
    facts.add_u64(0x68, 0);
    facts.add_u64(0x66, 2);

    rep.add_msg(0x28, facts);
    rep.add_string(0x18, "default");
    rep.add_string(0x16, CLIENT_VERSION);
    // WinBox 4 evaluates window predicates against board="x86" and arch="i386"
    let (board_str, arch_str) = if matches!(std::env::consts::ARCH, "x86_64" | "x86") {
        ("x86", "i386")
    } else {
        (std::env::consts::ARCH, std::env::consts::ARCH)
    };
    rep.add_string(0x17, board_str);
    rep.add_string(0x15, board_str);
    rep.add_string(0x11, arch_str);
    rep
}

fn encode_arp_obj(
    a: &openros_sys::ArpRecord,
    ifaces: &[openros_sys::InterfaceRecord],
    vrfs: &[openros_sys::VrfRecord],
) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, stable_obj_id(&a.id));
    if let Ok(ip) = Ipv4Addr::from_str(&a.address) {
        o.add_u32(0x01, ipv4_to_le_u32(ip));
    }
    let mac_bytes: Vec<u8> = a
        .mac_address
        .split(':')
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    let has_mac = mac_bytes.len() == 6;
    let complete = has_mac && mac_bytes.iter().any(|&b| b != 0);
    o.add_bool(0x07, has_mac); // MAC Address opt flag
    if has_mac {
        o.add_raw(0x02, mac_bytes);
    }
    if let Some(pos) = ifaces.iter().position(|i| i.name == a.interface) {
        o.add_u32(0x03, crate::stable_iface_id(&ifaces[pos].name));
    }
    // VRF ID (ua / 0x0A): 1 = built-in 'main' VRF, or matching custom VRF ID
    let vrf_name = if a.vrf.is_empty() {
        "main"
    } else {
        a.vrf.as_str()
    };
    let vrf_id = if vrf_name == "main" {
        1
    } else {
        vrfs.iter()
            .find(|v| v.name == vrf_name)
            .map(|v| {
                let raw = stable_obj_id(&v.id);
                if raw == 1 { 2 } else { raw }
            })
            .unwrap_or(1)
    };
    o.add_u32(0x0A, vrf_id);
    let status = if !a.status.is_empty() {
        a.status.as_str()
    } else if !a.dynamic {
        "permanent"
    } else if complete {
        "reachable"
    } else {
        "incomplete"
    };
    o.add_string(0x09, status); // Status column
    o.add_bool(0x05, false); // Published
    o.add_bool(0x06, complete); // Complete (C flag)
    o.add_bool(0x04, false); // DHCP flag
    o.add_bool(STD_DYNAMIC, a.dynamic);
    o.add_bool(STD_DISABLED, a.disabled);
    if !a.comment.is_empty() {
        o.add_string(STD_COMMENT, &a.comment);
    }
    o
}

fn handle_arp<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let vrfs = guard.backend().list_vrfs();
            let entries = guard.backend().list_arp();
            let objs: Vec<M2Message> = entries
                .iter()
                .map(|a| encode_arp_obj(a, &ifaces, &vrfs))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let vrfs = guard.backend().list_vrfs();
            let entries = guard.backend().list_arp();
            let Some(a) = entries.iter().find(|a| stable_obj_id(&a.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "ARP entry not found");
            };
            let mut rep = base_reply(msg);
            for (k, v) in encode_arp_obj(a, &ifaces, &vrfs).fields {
                rep.fields.push((k, v));
            }
            rep
        }
        STD_ADD => {
            let Some(ip_u32) = msg.get_u32(0x01) else {
                return error_reply(msg, ERR_FAILED, "Missing ARP IPv4 address");
            };
            let mac = msg
                .get_raw(0x02)
                .filter(|b| b.len() == 6)
                .map(|b| {
                    format!(
                        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                        b[0], b[1], b[2], b[3], b[4], b[5]
                    )
                })
                .unwrap_or_else(|| "00:00:00:00:00:00".into());
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface = ifaces
                .get(msg.get_u32(0x03).unwrap_or(1).saturating_sub(1) as usize)
                .map(|i| i.name.clone())
                .unwrap_or_else(|| "ether1".into());
            let comment = msg.get_text(STD_COMMENT).unwrap_or_default();
            let cmd_str = if comment.is_empty() {
                format!(
                    "/ip arp add address={} mac-address={mac} interface={iface}",
                    le_u32_to_ipv4(ip_u32)
                )
            } else {
                format!(
                    "/ip arp add address={} mac-address={mac} interface={iface} comment=\"{}\"",
                    le_u32_to_ipv4(ip_u32),
                    comment.replace('"', "\\\"")
                )
            };
            match guard.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            // [C-17] Apply ARP entry edits via `/ip arp set` instead of silent no-op ok
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing ARP id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let arps = guard.backend().list_arp();
            let ifaces = guard.backend().list_interfaces();
            for &id in &ids {
                let Some(rec) = arps.iter().find(|a| stable_obj_id(&a.id) == id) else {
                    return error_reply(msg, ERR_NO_ITEM, "ARP entry not found");
                };
                let mut parts = Vec::new();
                if let Some(ip_u32) = msg.get_u32(0x01) {
                    parts.push(format!("address={}", le_u32_to_ipv4(ip_u32)));
                }
                if let Some(b) = msg.get_raw(0x02).filter(|b| b.len() == 6) {
                    parts.push(format!(
                        "mac-address={:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                        b[0], b[1], b[2], b[3], b[4], b[5]
                    ));
                }
                if let Some(if_id) = msg.get_u32(0x03)
                    && let Some(iface) = crate::find_iface_by_id(&ifaces, if_id)
                {
                    parts.push(format!("interface={}", iface.name));
                }
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                }
                if !parts.is_empty()
                    && let Err(e) = guard.execute(
                        &format!("/ip arp set {} {}", rec.id, parts.join(" ")),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for id in &ids {
                let entries = guard.backend().list_arp();
                if let Some(rec) = entries.iter().find(|a| stable_obj_id(&a.id) == *id) {
                    let _ = guard.execute(&format!("/ip arp remove {}", rec.id), &session.username);
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

fn handle_interface_lists<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let lists = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_interface_lists()
            };
            let mut objs = Vec::new();
            let has_all = lists.iter().any(|l| l.name.eq_ignore_ascii_case("all"));
            if !has_all {
                let mut all_o = M2Message::new();
                all_o.add_u32(STD_ID, 0x00FF_0001);
                all_o.add_string(STD_NAME, "all");
                all_o.add_string(0x01, "all");
                objs.push(all_o);
            }
            let has_none = lists.iter().any(|l| l.name.eq_ignore_ascii_case("none"));
            if !has_none {
                let mut none_o = M2Message::new();
                none_o.add_u32(STD_ID, 0x00FF_0002);
                none_o.add_string(STD_NAME, "none");
                none_o.add_string(0x01, "none");
                objs.push(none_o);
            }
            for l in &lists {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&l.id));
                o.add_string(STD_NAME, &l.name);
                o.add_string(0x01, &l.name);
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(name) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) else {
                return error_reply(msg, ERR_FAILED, "Missing interface list name");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(
                &format!("/interface list add name=\"{}\"", name.replace('"', "\\\"")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for id in &ids {
                let lists = guard.backend().list_interface_lists();
                if let Some(rec) = lists.iter().find(|l| stable_obj_id(&l.id) == *id) {
                    let _ = guard.execute(
                        &format!("/interface list remove {}", rec.id),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

fn handle_interface_list_members<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (lists, ifaces, members) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_interface_lists(),
                    guard.backend().list_interfaces(),
                    guard.backend().list_interface_list_members(),
                )
            };
            let objs = members
                .iter()
                .map(|m| {
                    let mut o = M2Message::new();
                    let raw_id = stable_obj_id(&m.id);
                    // RouterOS/WinBox treats *FFFFFFFF / 0 as invalid sentinel; derive a stable ID
                    // from (list, interface) for migrated rows that still carry that sentinel.
                    let row_id = if raw_id == 0 || raw_id == u32::MAX {
                        stable_obj_id(&format!("ilm:{}:{}", m.list, m.interface))
                    } else {
                        raw_id
                    };
                    o.add_u32(STD_ID, row_id);
                    // WinBox [20,91] schema: u1 = Interface, u2 = List (enum object IDs).
                    // [20,0] Interface enum rows use 1-based index IDs (idx+1), not hashes.
                    let iface_id = ifaces
                        .iter()
                        .position(|i| i.name == m.interface)
                        .map(|i| (i + 1) as u32)
                        .unwrap_or(0);
                    let list_id = lists
                        .iter()
                        .find(|l| l.name == m.list)
                        .map(|l| stable_obj_id(&l.id))
                        .unwrap_or(0);
                    o.add_u32(0x01, iface_id);
                    o.add_u32(0x02, list_id);
                    if !m.comment.is_empty() {
                        o.add_string(STD_COMMENT, &m.comment);
                    }
                    o
                })
                .collect();
            list_reply(msg, objs)
        }
        STD_ADD => {
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let lists = guard.backend().list_interface_lists();
            let ifaces = guard.backend().list_interfaces();
            let list_name = msg
                .get_u32(0x02)
                .and_then(|id| {
                    lists
                        .iter()
                        .find(|l| stable_obj_id(&l.id) == id)
                        .map(|l| l.name.clone())
                })
                .or_else(|| msg.get_text(0x02))
                .or_else(|| msg.get_text(STD_NAME))
                .or_else(|| {
                    msg.get_u32(0x02).and_then(|id| {
                        if id == 0x00FF_0001 {
                            Some("all".into())
                        } else if id == 0x00FF_0002 {
                            Some("none".into())
                        } else {
                            None
                        }
                    })
                });
            let iface_name = msg
                .get_u32(0x01)
                .and_then(|id| {
                    // Interface enum [20,0] uses 1-based index IDs.
                    if id >= 1 && (id as usize) <= ifaces.len() {
                        Some(ifaces[(id - 1) as usize].name.clone())
                    } else {
                        ifaces
                            .iter()
                            .find(|i| stable_obj_id(&i.name) == id)
                            .map(|i| i.name.clone())
                    }
                })
                .or_else(|| msg.get_text(0x01));
            let (Some(list_name), Some(iface_name)) = (list_name, iface_name) else {
                return error_reply(
                    msg,
                    ERR_FAILED,
                    "Missing interface list member list/interface",
                );
            };
            let mut props = vec![
                format!("list=\"{}\"", list_name.replace('"', "\\\"")),
                format!("interface=\"{}\"", iface_name.replace('"', "\\\"")),
            ];
            if let Some(c) = msg.get_text(STD_COMMENT)
                && !c.is_empty()
            {
                props.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
            }
            match guard.execute(
                &format!("/interface list member add {}", props.join(" ")),
                &session.username,
            ) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for id in &ids {
                let members = guard.backend().list_interface_list_members();
                if let Some(rec) = members.iter().find(|m| stable_obj_id(&m.id) == *id) {
                    let _ = guard.execute(
                        &format!("/interface list member remove {}", rec.id),
                        &session.username,
                    );
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

fn handle_vrfs<B: SystemBackend>(
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let vrfs = {
        let guard = engine.lock().expect("engine mutex poisoned");
        guard.backend().list_vrfs()
    };
    let mut objs = Vec::new();
    // RouterOS 7 always exposes built-in "main" VRF (id=1) so VRF dropdowns (DNS, Addresses, Routes, etc.) default cleanly
    if !vrfs.iter().any(|v| v.name == "main") {
        let mut main_vrf = M2Message::new();
        main_vrf.add_u32(STD_ID, 1);
        main_vrf.add_string(STD_NAME, "main");
        main_vrf.add_string(0x01, "main");
        main_vrf.add_bool(0x01, true); // builtin flag (*)
        main_vrf.add_bool(STD_DISABLED, false);
        objs.push(main_vrf);
    }
    for v in &vrfs {
        let mut o = M2Message::new();
        let id = if v.name == "main" {
            1
        } else {
            let raw = stable_obj_id(&v.id);
            if raw == 1 { 2 } else { raw }
        };
        o.add_u32(STD_ID, id);
        o.add_string(STD_NAME, &v.name);
        o.add_string(0x01, &v.name);
        o.add_bool(0x01, v.name == "main");
        o.add_bool(STD_DISABLED, false);
        objs.push(o);
    }
    let total = objs.len();
    for i in 0..total {
        let next_id = if i + 1 < total {
            objs[i + 1].get_u32(STD_ID).unwrap_or(u32::MAX)
        } else {
            u32::MAX
        };
        objs[i].add_u32(crate::m2::STD_NEXT, next_id);
    }
    if cmd == STD_GET {
        if let Some(want) = msg.get_u32(STD_ID)
            && let Some(found) = objs.into_iter().find(|o| o.get_u32(STD_ID) == Some(want))
        {
            let mut rep = base_reply(msg);
            rep.fields.extend(found.fields);
            return rep;
        }
        return base_reply(msg);
    }
    list_reply(msg, objs)
}

fn handle_users<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (rows, groups) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_generic("user"),
                    guard.backend().list_generic("user/group"),
                )
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id = r
                    .get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((idx + 1) as u32);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let group = r.get("group").map(String::as_str).unwrap_or("read");
                let disabled = r.get("disabled").map(String::as_str) == Some("yes");
                o.add_u32(STD_ID, id);
                o.add_string(STD_NAME, name);
                o.add_string(0x01, name);
                o.add_u32(0x12, 2); // Type=2 (standard user)
                let gid = groups
                    .iter()
                    .enumerate()
                    .find(|(_, g)| g.get("name").map(String::as_str) == Some(group))
                    .map(|(gi, g)| {
                        g.get(".id")
                            .map(|s| stable_obj_id(s))
                            .unwrap_or((gi + 1) as u32)
                    })
                    .unwrap_or(1);
                o.add_u32(0x02, gid);
                o.add_bool(STD_DISABLED, disabled);
                if let Some(c) = r.get("comment")
                    && !c.is_empty()
                {
                    o.add_string(STD_COMMENT, c);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_ADD => {
            let Some(name) = msg.get_text(0x01).or_else(|| msg.get_text(STD_NAME)) else {
                return error_reply(msg, ERR_FAILED, "Missing username");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let groups = guard.backend().list_generic("user/group");
            let gid = msg.get_u32(0x02).unwrap_or(1);
            let group_name = groups
                .iter()
                .enumerate()
                .find(|(gi, g)| {
                    g.get(".id")
                        .map(|s| stable_obj_id(s))
                        .unwrap_or((gi + 1) as u32)
                        == gid
                })
                .and_then(|(_, g)| g.get("name").cloned())
                .unwrap_or_else(|| "full".into());
            let pw = msg
                .get_text(0x03)
                .or_else(|| msg.get_text(0x1D))
                .unwrap_or_default();
            let comment = msg.get_text(STD_COMMENT).unwrap_or_default();
            let disabled = msg.get_bool(STD_DISABLED).unwrap_or(false);
            let mut fields = BTreeMap::new();
            fields.insert("name".into(), name.clone());
            fields.insert("group".into(), group_name);
            fields.insert("password".into(), pw);
            fields.insert(
                "disabled".into(),
                if disabled { "yes" } else { "no" }.into(),
            );
            fields.insert("comment".into(), comment);
            match guard.add_generic_entry("user", fields) {
                Ok(raw_id) => {
                    let id = stable_obj_id(&raw_id);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET | 3 => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let groups = guard.backend().list_generic("user/group");
            for id in &ids {
                let rows = guard.backend().list_generic("user");
                if let Some(row) = rows
                    .iter()
                    .enumerate()
                    .find(|(i, r)| {
                        r.get(".id")
                            .map(|s| stable_obj_id(s))
                            .unwrap_or((i + 1) as u32)
                            == *id
                    })
                    .map(|(_, r)| r.clone())
                {
                    let target = row.get(".id").cloned().unwrap_or_default();
                    let mut patch = BTreeMap::new();
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        patch.insert("disabled".into(), if dis { "yes" } else { "no" }.into());
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        patch.insert("comment".into(), c);
                    }
                    if let Some(gid) = msg.get_u32(0x02)
                        && let Some(gname) = groups
                            .iter()
                            .enumerate()
                            .find(|(gi, g)| {
                                g.get(".id")
                                    .map(|s| stable_obj_id(s))
                                    .unwrap_or((gi + 1) as u32)
                                    == gid
                            })
                            .and_then(|(_, g)| g.get("name"))
                    {
                        patch.insert("group".into(), gname.clone());
                    }
                    if let Some(pw) = msg.get_text(0x03).or_else(|| msg.get_text(0x1D)) {
                        patch.insert("password".into(), pw);
                    }
                    if !patch.is_empty() && !target.is_empty() {
                        let _ = guard.set_generic_entry("user", &target, patch);
                    }
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for id in &ids {
                let rows = guard.backend().list_generic("user");
                if let Some(row) = rows
                    .iter()
                    .enumerate()
                    .find(|(i, r)| {
                        r.get(".id")
                            .map(|s| stable_obj_id(s))
                            .unwrap_or((i + 1) as u32)
                            == *id
                    })
                    .map(|(_, r)| r.clone())
                {
                    let target = row
                        .get(".id")
                        .or_else(|| row.get("name"))
                        .cloned()
                        .unwrap_or_default();
                    if let Err(e) =
                        guard.execute(&format!("/user remove {target}"), &session.username)
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

const USER_POLICY_NAMES: [&str; 17] = [
    "local",
    "telnet",
    "ssh",
    "ftp",
    "reboot",
    "read",
    "write",
    "policy",
    "test",
    "winbox",
    "password",
    "web",
    "sniff",
    "sensitive",
    "api",
    "romon",
    "rest-api",
];
const USER_POLICY_ALL: u32 = (1 << USER_POLICY_NAMES.len()) - 1;

fn user_policy_bitmask(policy: &str) -> u32 {
    let selected: Vec<&str> = policy
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    USER_POLICY_NAMES
        .iter()
        .enumerate()
        .filter(|(_, name)| selected.iter().any(|p| p.eq_ignore_ascii_case(name)))
        .fold(0u32, |bits, (idx, _)| bits | (1u32 << idx))
}

fn user_policy_names_from_bits(bits: u32) -> String {
    USER_POLICY_NAMES
        .iter()
        .enumerate()
        .filter(|(idx, _)| bits & (1u32 << idx) != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(",")
}

fn ros_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn encode_user_group_obj(r: &BTreeMap<String, String>, fallback_id: u32) -> M2Message {
    let mut o = M2Message::new();
    let id = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or(fallback_id);
    let name = r.get("name").map(String::as_str).unwrap_or("");
    let policy = r.get("policy").map(String::as_str).unwrap_or("");
    o.add_u32(STD_ID, id);
    o.add_string(STD_NAME, name);
    o.add_string(0x01, name);
    let selected = user_policy_bitmask(policy);
    o.add_u32(0x02, selected);
    // WinBox's set field encodes the unselected mask in the maskid slot.
    o.add_u32(0x03, USER_POLICY_ALL & !selected);
    // Skin dropdown values are served by [13,8]; default skin id is 0.
    o.add_u32(0x05, 0);
    if let Some(c) = r.get("comment")
        && !c.is_empty()
    {
        o.add_string(STD_COMMENT, c);
    }
    o
}

fn handle_user_groups<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("user/group")
            };
            let objs = rows
                .iter()
                .enumerate()
                .map(|(idx, r)| encode_user_group_obj(r, (idx + 1) as u32))
                .collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("user/group")
            };
            let found = rows.iter().enumerate().find(|(idx, r)| {
                r.get(".id")
                    .map(|s| stable_obj_id(s))
                    .unwrap_or((*idx + 1) as u32)
                    == id
            });
            let Some((idx, row)) = found else {
                return error_reply(msg, ERR_NO_ITEM, "User group not found");
            };
            let mut rep = base_reply(msg);
            for (k, v) in encode_user_group_obj(row, (idx + 1) as u32).fields {
                rep.fields.push((k, v));
            }
            rep
        }
        STD_ADD => {
            let Some(name) = msg
                .get_text(0x01)
                .or_else(|| msg.get_text(STD_NAME))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                return error_reply(msg, ERR_FAILED, "Missing group name");
            };
            let policy = if let Some(text) = msg
                .get_text(0x02)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                text
            } else {
                let bits = match msg.get_u32(0x03) {
                    Some(unselected) => USER_POLICY_ALL & !unselected,
                    None => msg.get_u32(0x02).unwrap_or(0),
                };
                user_policy_names_from_bits(bits)
            };
            if policy.is_empty() {
                return error_reply(msg, ERR_FAILED, "Missing group policies");
            }
            let comment = msg.get_text(STD_COMMENT).unwrap_or_default();
            let command = format!(
                "/user group add name=\"{}\" policy=\"{}\" comment=\"{}\"",
                ros_quote(&name),
                ros_quote(&policy),
                ros_quote(&comment)
            );
            let mut guard = engine.lock().expect("engine mutex poisoned");
            match guard.execute(&command, &session.username) {
                Ok(out) => {
                    let raw_id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .cloned()
                        .unwrap_or_else(|| "*G".into());
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, stable_obj_id(&raw_id));
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported user group command"),
    }
}

fn handle_user_skins(msg: &M2Message) -> M2Message {
    let mut o = M2Message::new();
    o.add_u32(STD_ID, 0);
    o.add_string(STD_NAME, "default");
    o.add_string(0x01, "default");
    list_reply(msg, vec![o])
}

fn handle_user_policies(msg: &M2Message) -> M2Message {
    let mut objs = Vec::new();
    for (idx, name) in USER_POLICY_NAMES.iter().enumerate() {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, idx as u32);
        o.add_string(0x02, *name);
        objs.push(o);
    }
    list_reply(msg, objs)
}

fn handle_resources<B: SystemBackend>(
    msg: &M2Message,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let (res, identity) = {
        let guard = engine.lock().expect("engine mutex poisoned");
        (guard.backend().resources(), guard.identity())
    };
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (total_disk, free_disk) = openros_sys::df_kib("/rw")
        .filter(|(t, _, _)| *t > 0)
        .map(|(t, a, _)| (t.saturating_mul(1024), a.saturating_mul(1024)))
        .unwrap_or((128 * 1024 * 1024, 96 * 1024 * 1024));
    let used_disk: u64 = total_disk.saturating_sub(free_disk);

    let mut rep = base_reply(msg);
    rep.add_u32(0x01, res.uptime_secs.min(u32::MAX as u64) as u32);
    rep.add_u32(0x18, res.cpu_count as u32);
    // 0x02 / 0x03 are memory in KiB; 0x28 / 0x29 are memory in bytes
    rep.add_u32(0x02, res.total_memory_kib.min(u32::MAX as u64) as u32);
    rep.add_u32(0x03, res.free_memory_kib.min(u32::MAX as u64) as u32);
    rep.add_string(0x04, &res.architecture);
    rep.add_u32(0x09, 1);
    rep.add_u32(0x0A, (total_disk / 1024) as u32);
    rep.add_u32(0x0B, (free_disk / 1024) as u32);
    rep.add_u32(0x0C, now_secs.min(u32::MAX as u64) as u32);
    rep.add_string(0x16, format!("7.3 ({})", res.version));
    rep.add_string(0x1B, "OpenROS");
    rep.add_string(0x19, &identity);
    rep.add_string(0x1A, &res.architecture);
    rep.add_u32(0x1C, (used_disk / 1024) as u32);
    rep.add_u32(0x1D, ((free_disk * 100) / total_disk) as u32);
    rep.add_u32(0x23, (res.total_memory_kib / 1024) as u32);
    rep.add_u32(0x24, (res.free_memory_kib * 10 / 1024) as u32);
    rep.add_u32(0x25, (total_disk >> 20) as u32);
    rep.add_u32(0x26, ((free_disk * 10) >> 20) as u32);
    rep.add_u64(0x28, res.total_memory_kib * 1024);
    rep.add_u64(0x29, res.free_memory_kib * 1024);
    rep.add_u64(0x2A, total_disk);
    rep.add_u64(0x2B, free_disk);
    rep.add_u32_array(0x22, vec![1; res.cpu_count.max(1)]);
    rep.add_u32(0x2E, ((res.uptime_secs * 100) & 0xFFFF_FFFF) as u32);
    rep.add_string(0x2C, format!("x86 {}", res.version));
    rep.add_u64(0x13, 0);
    rep.add_u64(0x14, 0);
    rep.add_string(0x27, "2026-12-26 00:00:00");
    rep
}

fn read_sys_net_stats(name: &str) -> [u64; 8] {
    let read_u64 = |field: &str| -> u64 {
        std::fs::read_to_string(format!("/sys/class/net/{name}/statistics/{field}"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    };
    [
        read_u64("rx_bytes"),
        read_u64("tx_bytes"),
        read_u64("rx_packets"),
        read_u64("tx_packets"),
        read_u64("rx_dropped"),
        read_u64("tx_dropped"),
        read_u64("rx_errors"),
        read_u64("tx_errors"),
    ]
}

fn iface_caps_mask(kind: &str) -> u32 {
    match kind {
        "ether" => 270_947,
        "bridge" => 98_851,
        "vlan" | "vxlan" | "bonding" | "eoip" | "veth" => 8_803,
        "macvlan" => 8_291,
        "vrrp" => 547,
        "l2tp-in" | "l2tp-out" | "pptp-in" | "pptp-out" | "sstp-in" | "sstp-out" | "ovpn-in"
        | "ovpn-out" | "pppoe-in" | "pppoe-out" | "ppp-in" | "ppp-out" => 1,
        _ => 8_803,
    }
}

fn iface_kind_to_code(kind: &str, is_vrrp: bool, is_eoip: bool) -> u32 {
    if is_vrrp {
        3
    } else if is_eoip {
        17
    } else {
        match kind {
            "ether" => 1,
            "pptp-in" => 10,
            "pptp-out" => 11,
            "bridge" => 12,
            "pppoe-in" => 16,
            "pppoe-out" => 18,
            "ppp-in" => 19,
            "ppp-out" => 20,
            "ipip" => 21,
            "vlan" => 30,
            "l2tp-in" => 33,
            "l2tp-out" => 34,
            "bonding" => 40,
            "6to4" => 43,
            "ovpn-out" => 44,
            "ovpn-in" => 45,
            "sstp-in" => 51,
            "sstp-out" => 52,
            "gre" => 55,
            "macsec" => 65,
            "vxlan" => 66,
            "wireguard" => 70,
            "macvlan" => 75,
            "vrf" => 83,
            _ => 1,
        }
    }
}

fn is_vpn_ppp_kind(kind: &str) -> bool {
    matches!(
        kind,
        "l2tp-in"
            | "l2tp-out"
            | "pptp-in"
            | "pptp-out"
            | "sstp-in"
            | "sstp-out"
            | "ovpn-in"
            | "ovpn-out"
            | "pppoe-in"
            | "pppoe-out"
            | "ppp-in"
            | "ppp-out"
    )
}

fn append_vpn_ppp_iface_fields(o: &mut M2Message, iface: &openros_sys::InterfaceRecord) {
    if !is_vpn_ppp_kind(&iface.kind) {
        return;
    }
    if iface.kind.ends_with("-in") {
        o.add_bool(STD_DYNAMIC, true);
    }
    o.add_u32(0x0B_0007, iface.mtu); // actual-mru
    o.add_string(
        0x0B_0004,
        if iface.running {
            "connected"
        } else {
            "disconnected"
        },
    );
    // Look up session metadata from /run/openros-ppp-sessions/<name>.env
    let mut user = iface
        .name
        .split_once('-')
        .map(|(_, u)| u.to_string())
        .unwrap_or_else(|| iface.name.clone());
    let mut caller = String::new();
    let mut local_ip = None;
    let mut remote_ip = None;
    let mut uptime = 0u32;
    if let Ok(raw) =
        std::fs::read_to_string(format!("/run/openros-ppp-sessions/{}.env", iface.name))
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim();
                match k.trim() {
                    "NAME" if !v.is_empty() => user = v.to_string(),
                    "CALLER" => caller = v.to_string(),
                    "LOCAL" => local_ip = Ipv4Addr::from_str(v).ok(),
                    "REMOTE" => remote_ip = Ipv4Addr::from_str(v).ok(),
                    "STARTED" => {
                        if let Ok(st) = v.parse::<u64>() {
                            uptime = now.saturating_sub(st).min(u32::MAX as u64) as u32;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    o.add_string(0x0B_0005, &user); // User
    if !caller.is_empty() {
        o.add_string(0x0B_0006, &caller); // Caller ID
    }
    o.add_u32(0x0B_0002, uptime); // Uptime
    if let Some(ip) = local_ip {
        o.add_u32(0x0B_0009, ipv4_to_le_u32(ip));
    }
    if let Some(ip) = remote_ip {
        o.add_u32(0x0B_000A, ipv4_to_le_u32(ip));
    }
}

/// Traffic counted between two samples of a kernel interface counter.
/// A raw value below the previous sample means the interface was
/// recreated (PPPoE/VLAN redial, driver reload) and counting restarted
/// from zero, so everything in the new raw value arrived since the
/// reset. A plain saturating subtraction reported a zero rate for one
/// interval; a wrapping subtraction would report a near-u64::MAX spike.
fn iface_counter_delta(prev: u64, raw: u64) -> u64 {
    raw.checked_sub(prev).unwrap_or(raw)
}

/// `Reset Traffic Counters` offsets rebased after an interface
/// recreation. An offset taken from the previous incarnation sits above
/// the restarted raw counter and would pin the displayed total at zero
/// until the new counter climbs past it, so such offsets drop to zero.
/// A raw zero keeps its offset: an unreadable sysfs entry also reports
/// zero, and the displayed total is zero either way until traffic
/// appears, at which point the offset rebases.
fn iface_counter_base_after_reset(raw: [u64; 8], base: [u64; 8]) -> [u64; 8] {
    let mut out = base;
    for i in 0..8 {
        if raw[i] > 0 && raw[i] < base[i] {
            out[i] = 0;
        }
    }
    out
}

fn append_iface_traffic_stats(
    session: &mut SessionState,
    o: &mut M2Message,
    iface_name: &str,
    uptime_secs: u32,
    now: Instant,
) {
    let raw = read_sys_net_stats(iface_name);
    let stored_base = session
        .iface_counter_offsets
        .get(iface_name)
        .copied()
        .unwrap_or([0; 8]);
    let base = iface_counter_base_after_reset(raw, stored_base);
    if base != stored_base {
        session
            .iface_counter_offsets
            .insert(iface_name.to_string(), base);
    }
    let rx_bytes = raw[0].saturating_sub(base[0]);
    let tx_bytes = raw[1].saturating_sub(base[1]);
    let rx_pkts = raw[2].saturating_sub(base[2]);
    let tx_pkts = raw[3].saturating_sub(base[3]);
    let rx_drops = raw[4].saturating_sub(base[4]).min(u32::MAX as u64) as u32;
    let tx_drops = raw[5].saturating_sub(base[5]).min(u32::MAX as u64) as u32;
    let rx_errs = raw[6].saturating_sub(base[6]).min(u32::MAX as u64) as u32;
    let tx_errs = raw[7].saturating_sub(base[7]).min(u32::MAX as u64) as u32;

    let (rx_bps, tx_bps, rx_pps, tx_pps) =
        if let Some(&prev) = session.iface_prev_stats.get(iface_name) {
            let dt = now.duration_since(prev.ts).as_secs_f64();
            if dt >= 0.5 {
                let new_rx_bps =
                    ((iface_counter_delta(prev.rx_bytes, raw[0]) as f64) * 8.0 / dt) as u64;
                let new_tx_bps =
                    ((iface_counter_delta(prev.tx_bytes, raw[1]) as f64) * 8.0 / dt) as u64;
                let new_rx_pps = ((iface_counter_delta(prev.rx_pkts, raw[2]) as f64) / dt) as u32;
                let new_tx_pps = ((iface_counter_delta(prev.tx_pkts, raw[3]) as f64) / dt) as u32;
                session.iface_prev_stats.insert(
                    iface_name.to_string(),
                    IfaceRateSample {
                        rx_bytes: raw[0],
                        tx_bytes: raw[1],
                        rx_pkts: raw[2],
                        tx_pkts: raw[3],
                        ts: now,
                        rx_bps: new_rx_bps,
                        tx_bps: new_tx_bps,
                        rx_pps: new_rx_pps,
                        tx_pps: new_tx_pps,
                    },
                );
                (new_rx_bps, new_tx_bps, new_rx_pps, new_tx_pps)
            } else {
                // Keep steady cached rate when multiple windows/dialogs poll within <0.5s
                (prev.rx_bps, prev.tx_bps, prev.rx_pps, prev.tx_pps)
            }
        } else {
            session.iface_prev_stats.insert(
                iface_name.to_string(),
                IfaceRateSample {
                    rx_bytes: raw[0],
                    tx_bytes: raw[1],
                    rx_pkts: raw[2],
                    tx_pkts: raw[3],
                    ts: now,
                    rx_bps: 0,
                    tx_bps: 0,
                    rx_pps: 0,
                    tx_pps: 0,
                },
            );
            (0, 0, 0, 0)
        };

    // Answer Time (age) travels as monotonic system uptime in seconds so live graphs plot across X-axis
    o.add_u32(0x100CA, uptime_secs);
    o.add_u64(0x100D3, rx_bps);
    o.add_u64(0x100D4, tx_bps);
    o.add_u32(0x100CB, rx_pps);
    o.add_u32(0x100CD, tx_pps);
    o.add_u64(0x100FC, rx_bytes);
    o.add_u64(0x100FD, tx_bytes);
    o.add_u64(0x100FE, rx_pkts);
    o.add_u64(0x100FF, tx_pkts);
    o.add_u32(0x100F8, rx_drops);
    o.add_u32(0x100F9, tx_drops);
    o.add_u32(0x100FA, rx_errs);
    o.add_u32(0x100FB, tx_errs);
}

fn append_ethernet_link_fields(
    session: &SessionState,
    o: &mut M2Message,
    iface: &openros_sys::InterfaceRecord,
) {
    if iface.kind != "ether" {
        return;
    }
    let autoneg = session
        .iface_autoneg
        .get(&iface.name)
        .copied()
        .unwrap_or(true);
    o.add_bool(0x03F3, autoneg); // Auto Negotiation checkbox
    let autoneg_state = if !autoneg {
        5 // disabled
    } else if iface.running && !iface.disabled {
        1 // done
    } else {
        0 // incomplete
    };
    o.add_u32(0x044D, autoneg_state); // Status -> Auto Negotiation

    if iface.running && !iface.disabled {
        let sys_speed = std::fs::read_to_string(format!("/sys/class/net/{}/speed", iface.name))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|&v| v > 0);
        let rate_code = match sys_speed {
            Some(10) => 1,
            Some(100) => 2,
            Some(1000) => 3,
            Some(2500) => 4,
            Some(5000) => 5,
            Some(10000) => 6,
            Some(25000) => 7,
            Some(40000) => 8,
            Some(50000) => 9,
            Some(100000) => 10,
            _ => 3, // virtio/paravirt running link -> 1Gbps
        };
        let full_duplex = std::fs::read_to_string(format!("/sys/class/net/{}/duplex", iface.name))
            .ok()
            .map(|s| s.trim() != "half")
            .unwrap_or(true);
        o.add_u32(0x044E, rate_code); // Status -> Rate
        o.add_bool(0x044F, full_duplex); // Status -> Full Duplex
        // Advertise / Advertising / Link Partner Advertising matching detected link speed
        let std_modes = match sys_speed {
            Some(s) if s >= 100_000 => vec![5, 7, 10, 11, 13, 15],
            Some(s) if s >= 40_000 => vec![5, 7, 10, 11, 13],
            Some(s) if s >= 25_000 => vec![5, 7, 10, 11],
            Some(s) if s >= 10_000 => vec![5, 7, 10],
            Some(s) if s >= 2_500 => vec![0, 1, 2, 3, 5, 8, 9],
            _ => vec![0, 1, 2, 3, 5],
        };
        o.add_u32_array(0x040C, std_modes.clone());
        o.add_u32_array(0x046D, std_modes.clone());
        o.add_u32_array(0x046E, std_modes);
    } else {
        o.add_u32_array(0x040C, vec![0, 1, 2, 3, 5]);
    }
}

fn frame_types_to_code(ft: &str) -> u32 {
    match ft {
        "admit-only-vlan-tagged" => 1,
        "admit-only-untagged-and-priority-tagged" => 2,
        _ => 0,
    }
}

fn code_to_frame_types(code: u32) -> &'static str {
    match code {
        1 => "admit-only-vlan-tagged",
        2 => "admit-only-untagged-and-priority-tagged",
        _ => "admit-all",
    }
}

fn proto_mode_to_code(pm: &str) -> u32 {
    match pm.to_ascii_lowercase().as_str() {
        "none" => 0,
        "stp" => 1,
        "mstp" => 3,
        _ => 2, // rstp
    }
}

fn code_to_proto_mode(code: u32) -> &'static str {
    match code {
        0 => "none",
        1 => "stp",
        3 => "mstp",
        _ => "rstp",
    }
}

fn append_bridge_vlan_fields(
    o: &mut M2Message,
    iface: &openros_sys::InterfaceRecord,
    ifaces: &[openros_sys::InterfaceRecord],
    bridges: &[openros_sys::BridgeRecord],
    vlans: &[openros_sys::VlanRecord],
) {
    if iface.kind == "bridge" {
        if let Some(br) = bridges.iter().find(|b| b.name == iface.name) {
            o.add_u32(0x0064, proto_mode_to_code(&br.protocol_mode));
            o.add_u32(0x0002, 0x8000);
            o.add_u32(0x0004, 300);
            o.add_bool(0x0068, true); // fast-forward
            o.add_bool(0x0069, br.igmp_snooping);
            o.add_bool(0x006A, br.vlan_filtering);
            o.add_u32(0x006B, u32::from(br.pvid));
            o.add_u32(0x006C, frame_types_to_code(&br.frame_types));
            o.add_bool(0x006D, br.ingress_filtering);
            o.add_u32(0x006E, 0x8100);
            o.add_u32(0x00C8, if br.disabled { 4 } else { 2 });
            if !br.comment.is_empty() {
                o.add_string(STD_COMMENT, &br.comment);
            }
        }
    } else if iface.kind == "vlan"
        && let Some(v) = vlans.iter().find(|v| v.name == iface.name)
    {
        o.add_u32(0x07D1, u32::from(v.vlan_id));
        if let Some(pos) = ifaces.iter().position(|i| i.name == v.interface) {
            o.add_u32(0x07D2, crate::stable_iface_id(&ifaces[pos].name));
        }
        o.add_bool(0x07D3, false); // use-service-tag
        o.add_bool(0x07D4, false); // mvrp
        if !v.comment.is_empty() {
            o.add_string(STD_COMMENT, &v.comment);
        }
    }
}

const MACSEC_IFACE_ID_BASE: u32 = 0x0002_0000;

fn macsec_iface_obj_id(r: &BTreeMap<String, String>, idx: usize) -> u32 {
    let raw = r
        .get(".id")
        .map(|s| stable_obj_id(s))
        .unwrap_or((idx + 1) as u32);
    MACSEC_IFACE_ID_BASE + raw
}

fn hex_encode_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn hex_decode_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let Ok(hex) = std::str::from_utf8(&bytes[i..i + 2])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
        }
        i += 2;
    }
    out
}

fn encode_macsec_interface<B: SystemBackend>(
    r: &BTreeMap<String, String>,
    idx: usize,
    engine: &Engine<B>,
) -> M2Message {
    let b = engine.backend();
    let ifaces = b.list_interfaces();
    let profiles = b.list_generic("interface/macsec/profile");
    let id = macsec_iface_obj_id(r, idx);
    let name = r.get("name").map(String::as_str).unwrap_or("macsec1");
    let disabled = r.get("disabled").map(String::as_str) == Some("yes");
    let mtu = r
        .get("mtu")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1468);
    let mut o = M2Message::new();
    o.add_u32(STD_ID, id);
    o.add_string(STD_NAME, name);
    o.add_string(0x10006, name);
    o.add_string(0x10031, name);
    o.add_u32(0x10001, 65); // MACsec
    o.add_u32(0x10002, 8_803);
    o.add_u32(0x10004, id);
    o.add_u32(0x10064, mtu);
    o.add_u32(0x10069, mtu);
    o.add_u32(0x10065, mtu);
    o.add_u32(0x10066, 1); // VRF = main
    o.add_bool(0x1000E, !disabled);
    o.add_bool(STD_DISABLED, disabled);
    let parent = r.get("interface").map(String::as_str).unwrap_or("ether1");
    if let Some(pos) = ifaces.iter().position(|i| i.name == parent) {
        o.add_u32(0x01, crate::stable_iface_id(&ifaces[pos].name));
        let mac_bytes: Vec<u8> = ifaces[pos]
            .mac
            .split(':')
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        if mac_bytes.len() == 6 {
            o.add_raw(0x03E9, mac_bytes);
        }
    }
    o.add_bool(
        0x06,
        r.get("hardware-offload").map(String::as_str) == Some("yes"),
    );
    if let Some(cak) = r.get("cak").filter(|s| !s.is_empty()) {
        o.add_raw(0x03, hex_decode_bytes(cak));
    }
    if let Some(ckn) = r.get("ckn").filter(|s| !s.is_empty()) {
        o.add_raw(0x04, hex_decode_bytes(ckn));
    }
    let prof_name = r.get("profile").map(String::as_str).unwrap_or("default");
    let prof_id = if prof_name == "default" || prof_name.is_empty() {
        1
    } else {
        profiles
            .iter()
            .find(|p| p.get("name").map(String::as_str) == Some(prof_name))
            .and_then(|p| p.get(".id"))
            .map(|s| {
                let raw = stable_obj_id(s);
                if raw <= 1 { raw + 100 } else { raw }
            })
            .unwrap_or(1)
    };
    o.add_u32(0x05, prof_id);
    o.add_string(0x02, if disabled { "disabled" } else { "running" });
    if let Some(c) = r.get("comment").filter(|s| !s.is_empty()) {
        o.add_string(STD_COMMENT, c);
    }
    o
}

fn extract_macsec_fields<B: SystemBackend>(
    msg: &M2Message,
    engine: &Engine<B>,
    out: &mut BTreeMap<String, String>,
) {
    let ifaces = engine.backend().list_interfaces();
    let profiles = engine.backend().list_generic("interface/macsec/profile");
    if let Some(n) = msg.get_text(0x10006).or_else(|| msg.get_text(STD_NAME))
        && !n.trim().is_empty()
    {
        out.insert("name".into(), n);
    }
    if let Some(if_id) = msg.get_u32(0x01)
        && let Some(p) = crate::find_iface_by_id(&ifaces, if_id)
    {
        out.insert("interface".into(), p.name.clone());
    }
    if let Some(v) = msg.get_bool(0x06) {
        out.insert(
            "hardware-offload".into(),
            if v { "yes" } else { "no" }.into(),
        );
    }
    if let Some(cak) = msg.get_raw(0x03) {
        out.insert("cak".into(), hex_encode_bytes(cak));
    }
    if let Some(ckn) = msg.get_raw(0x04) {
        out.insert("ckn".into(), hex_encode_bytes(ckn));
    }
    if let Some(pid) = msg.get_u32(0x05) {
        let pname = if pid <= 1 {
            "default".to_string()
        } else {
            profiles
                .iter()
                .find(|p| {
                    let raw = p.get(".id").map(|s| stable_obj_id(s)).unwrap_or(0);
                    let mapped = if raw <= 1 { raw + 100 } else { raw };
                    mapped == pid
                })
                .and_then(|p| p.get("name"))
                .cloned()
                .unwrap_or_else(|| "default".into())
        };
        out.insert("profile".into(), pname);
    }
    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
        out.insert("mtu".into(), mtu.to_string());
    }
    if let Some(dis) = msg.get_bool(STD_DISABLED) {
        out.insert("disabled".into(), if dis { "yes" } else { "no" }.into());
    }
    if let Some(c) = msg.get_text(STD_COMMENT) {
        out.insert("comment".into(), c);
    }
}

fn append_tunnel_and_macvlan_fields(
    o: &mut M2Message,
    iface: &openros_sys::InterfaceRecord,
    ifaces: &[openros_sys::InterfaceRecord],
    gre_rows: &[BTreeMap<String, String>],
    ipip_rows: &[BTreeMap<String, String>],
    eoip_rows: &[BTreeMap<String, String>],
    macvlan_rows: &[BTreeMap<String, String>],
) {
    if let Some(g) = gre_rows
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
    {
        if let Some(la) = g
            .get("local-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
            && !la.is_unspecified()
        {
            o.add_u32(0x07D1, ipv4_to_le_u32(la));
        }
        if let Some(ra) = g
            .get("remote-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
        {
            o.add_msg(0x07E5, make_v4_addr_msg(ra, None));
        }
        if let Some(sec) = g.get("ipsec-secret").filter(|s| !s.is_empty()) {
            o.add_bool(0x07DA, true);
            o.add_string(0x07DB, sec);
        }
        o.add_bool(
            0x07D6,
            g.get("clamp-tcp-mss").map(String::as_str) != Some("no"),
        );
        o.add_bool(0x07DF, true);
        if let Some(c) = g.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
    }
    if let Some(ip_row) = ipip_rows
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
    {
        if let Some(la) = ip_row
            .get("local-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
            && !la.is_unspecified()
        {
            o.add_u32(0x03E9, ipv4_to_le_u32(la));
        }
        if let Some(ra) = ip_row
            .get("remote-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
        {
            o.add_msg(0x07E3, make_v4_addr_msg(ra, None));
        }
        if let Some(sec) = ip_row.get("ipsec-secret").filter(|s| !s.is_empty()) {
            o.add_bool(0x07DA, true);
            o.add_string(0x07DB, sec);
        }
        o.add_bool(
            0x07D6,
            ip_row.get("clamp-tcp-mss").map(String::as_str) != Some("no"),
        );
        o.add_bool(0x07DF, true);
        if let Some(c) = ip_row.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
    }
    if let Some(eo) = eoip_rows
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
    {
        if let Some(la) = eo
            .get("local-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
            && !la.is_unspecified()
        {
            o.add_u32(0x07D1, ipv4_to_le_u32(la));
        }
        if let Some(ra) = eo
            .get("remote-address")
            .and_then(|s| Ipv4Addr::from_str(s).ok())
        {
            o.add_msg(0x07E1, make_v4_addr_msg(ra, None));
        }
        if let Some(tid) = eo.get("tunnel-id").and_then(|s| s.parse::<u32>().ok()) {
            o.add_u32(0x07D3, tid);
        }
        if let Some(c) = eo.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
    }
    if let Some(mv) = macvlan_rows
        .iter()
        .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
    {
        if let Some(parent) = mv.get("interface")
            && let Some(pos) = ifaces.iter().position(|i| i.name == *parent)
        {
            o.add_u32(0x07D1, crate::stable_iface_id(&ifaces[pos].name));
        }
        let mode_code = match mv.get("mode").map(String::as_str) {
            Some("bridge") => 4,
            _ => 1, // private
        };
        o.add_u32(0x07D2, mode_code);
        if let Some(c) = mv.get("comment").filter(|s| !s.is_empty()) {
            o.add_string(STD_COMMENT, c);
        }
    }
}

fn handle_interfaces<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let (
                ifaces,
                bridges,
                vlans,
                uptime_secs,
                wg_rows,
                vxlan_rows,
                bond_rows,
                eoip_rows,
                vrrp_rows,
                gre_rows,
                ipip_rows,
                macvlan_rows,
            ) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_interfaces(),
                    b.list_bridges(),
                    b.list_vlans(),
                    b.resources().uptime_secs.min(u32::MAX as u64) as u32,
                    b.list_generic("interface/wireguard"),
                    b.list_generic("interface/vxlan"),
                    b.list_generic("interface/bonding"),
                    b.list_generic("interface/eoip"),
                    b.list_generic("interface/vrrp"),
                    b.list_generic("interface/gre"),
                    b.list_generic("interface/ipip"),
                    b.list_generic("interface/macvlan"),
                )
            };
            let now = Instant::now();
            let mut objs = Vec::new();
            for iface in &ifaces {
                let if_id = stable_iface_id(&iface.name);
                let mut o = M2Message::new();
                o.add_u32(STD_ID, if_id);
                o.add_string(STD_NAME, &iface.name);
                o.add_string(0x10006, &iface.name);
                o.add_string(0x10031, &iface.name);
                let is_vrrp = vrrp_rows
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()));
                let is_eoip = eoip_rows
                    .iter()
                    .any(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()));
                let kind_code = iface_kind_to_code(&iface.kind, is_vrrp, is_eoip);
                o.add_u32(0x10001, kind_code);
                o.add_u32(0x10002, iface_caps_mask(&iface.kind));
                o.add_u32(0x10004, if_id);
                o.add_u32(0x10064, iface.mtu);
                o.add_u32(0x10069, iface.mtu);
                o.add_u32(0x10065, iface.mtu);
                o.add_u32(0x10066, 1); // VRF = main (id=1)
                let def_qt = if iface.kind == "ether" {
                    0xFFFF_FFFC // ethernet-default
                } else {
                    0xFFFF_FFF6 // only-hardware-queue
                };
                let active_qt = session
                    .iface_queue_types
                    .get(&iface.name)
                    .copied()
                    .unwrap_or(def_qt);
                o.add_u32(0x1000C, active_qt); // Interface Queue Type
                o.add_u32(0x1003A, active_qt); // Active Queue Type
                o.add_u32(0x1002F, def_qt); // Default Queue Type
                if iface.kind != "wireguard" {
                    o.add_u32(0x03EA, 1); // ARP = enabled (WireGuard uses s3ea for Public Key)
                }
                o.add_bool(0x1000E, iface.running);
                o.add_bool(STD_DISABLED, iface.disabled);

                append_iface_traffic_stats(session, &mut o, &iface.name, uptime_secs, now);
                append_ethernet_link_fields(session, &mut o, iface);
                append_bridge_vlan_fields(&mut o, iface, &ifaces, &bridges, &vlans);
                append_vpn_ppp_iface_fields(&mut o, iface);
                append_tunnel_and_macvlan_fields(
                    &mut o,
                    iface,
                    &ifaces,
                    &gre_rows,
                    &ipip_rows,
                    &eoip_rows,
                    &macvlan_rows,
                );
                if iface.kind != "wireguard" && iface.kind != "ipip" {
                    let mac_bytes: Vec<u8> = iface
                        .mac
                        .split(':')
                        .filter_map(|p| u8::from_str_radix(p, 16).ok())
                        .collect();
                    if mac_bytes.len() == 6 {
                        o.add_raw(0x03E9, mac_bytes);
                    }
                }
                if let Some(wg) = wg_rows
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
                {
                    if let Some(lp) = wg.get("listen-port").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x03EB, lp);
                    }
                    if let Some(pk) = wg.get("private-key") {
                        o.add_string(0x03E9, pk);
                    }
                    if let Some(pubk) = wg.get("public-key") {
                        o.add_string(0x03EA, pubk);
                    }
                    if let Some(c) = wg.get("comment")
                        && !c.is_empty()
                    {
                        o.add_string(STD_COMMENT, c);
                    }
                }
                if let Some(vx) = vxlan_rows
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
                {
                    if let Some(vni) = vx.get("vni").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x01, vni);
                    }
                    if let Some(p) = vx.get("port").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x04, p);
                    }
                }
                if let Some(_bd) = bond_rows
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
                {
                    o.add_u32(0x07D2, 4); // 802.3ad
                }
                if let Some(vr) = vrrp_rows
                    .iter()
                    .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
                {
                    if let Some(vrid) = vr.get("vrid").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x03, vrid);
                    }
                    if let Some(prio) = vr.get("priority").and_then(|s| s.parse::<u32>().ok()) {
                        o.add_u32(0x04, prio);
                    }
                }
                objs.push(o);
            }
            // Append CAPsMAN CAP Interfaces (type = 61, IDs 0x10000..0x20000) & MACsec Interfaces (type = 65, IDs >= 0x20000)
            {
                let guard = engine.lock().expect("engine mutex poisoned");
                let cap_rows = guard.backend().list_generic(capsman::CM_INTERFACE);
                for (ci, cr) in cap_rows.iter().enumerate() {
                    objs.push(capsman::encode_cap_interface(cr, ci, &guard));
                }
                let ms_rows = guard.backend().list_generic("interface/macsec");
                for (mi, mr) in ms_rows.iter().enumerate() {
                    objs.push(encode_macsec_interface(mr, mi, &guard));
                }
            }
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            if id >= MACSEC_IFACE_ID_BASE {
                let guard = engine.lock().expect("engine mutex poisoned");
                let ms_rows = guard.backend().list_generic("interface/macsec");
                if let Some((mi, mr)) = ms_rows
                    .iter()
                    .enumerate()
                    .find(|(i, r)| macsec_iface_obj_id(r, *i) == id)
                {
                    let mut rep = base_reply(msg);
                    rep.fields
                        .extend(encode_macsec_interface(mr, mi, &guard).fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "MACsec interface not found");
            }
            if id >= capsman::CAP_IFACE_ID_BASE {
                let guard = engine.lock().expect("engine mutex poisoned");
                let cap_rows = guard.backend().list_generic(capsman::CM_INTERFACE);
                if let Some((ci, cr)) = cap_rows
                    .iter()
                    .enumerate()
                    .find(|(i, r)| capsman::cap_iface_obj_id(r, *i) == id)
                {
                    let mut rep = base_reply(msg);
                    rep.fields
                        .extend(capsman::encode_cap_interface(cr, ci, &guard).fields);
                    return rep;
                }
                return error_reply(msg, ERR_NO_ITEM, "CAP interface not found");
            }
            let (
                ifaces,
                bridges,
                vlans,
                wg_rows,
                gre_rows,
                ipip_rows,
                eoip_rows,
                macvlan_rows,
                uptime_secs,
            ) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let b = guard.backend();
                (
                    b.list_interfaces(),
                    b.list_bridges(),
                    b.list_vlans(),
                    b.list_generic("interface/wireguard"),
                    b.list_generic("interface/gre"),
                    b.list_generic("interface/ipip"),
                    b.list_generic("interface/eoip"),
                    b.list_generic("interface/macvlan"),
                    b.resources().uptime_secs.min(u32::MAX as u64) as u32,
                )
            };
            let Some(iface) = find_iface_by_id(&ifaces, id) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let kind_code = iface_kind_to_code(&iface.kind, false, false);
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, id);
            rep.add_string(STD_NAME, &iface.name);
            rep.add_string(0x10006, &iface.name);
            rep.add_string(0x10031, &iface.name);
            rep.add_u32(0x10001, kind_code);
            rep.add_u32(0x10002, iface_caps_mask(&iface.kind));
            rep.add_u32(0x10004, id);
            rep.add_u32(0x10064, iface.mtu);
            rep.add_u32(0x10069, iface.mtu);
            rep.add_u32(0x10065, iface.mtu);
            rep.add_u32(0x10066, 1); // VRF = main (id=1)
            if iface.kind != "wireguard" {
                rep.add_u32(0x03EA, 1); // ARP = enabled
            }
            rep.add_bool(0x1000E, iface.running);
            rep.add_bool(STD_DISABLED, iface.disabled);
            if iface.kind != "wireguard" && iface.kind != "ipip" {
                let mac_bytes: Vec<u8> = iface
                    .mac
                    .split(':')
                    .filter_map(|p| u8::from_str_radix(p, 16).ok())
                    .collect();
                if mac_bytes.len() == 6 {
                    rep.add_raw(0x03E9, mac_bytes);
                }
            }
            append_tunnel_and_macvlan_fields(
                &mut rep,
                iface,
                &ifaces,
                &gre_rows,
                &ipip_rows,
                &eoip_rows,
                &macvlan_rows,
            );
            if let Some(wg) = wg_rows
                .iter()
                .find(|r| r.get("name").map(String::as_str) == Some(iface.name.as_str()))
            {
                if let Some(lp) = wg.get("listen-port").and_then(|s| s.parse::<u32>().ok()) {
                    rep.add_u32(0x03EB, lp);
                }
                if let Some(pk) = wg.get("private-key") {
                    rep.add_string(0x03E9, pk);
                }
                if let Some(pubk) = wg.get("public-key") {
                    rep.add_string(0x03EA, pubk);
                }
                if let Some(c) = wg.get("comment")
                    && !c.is_empty()
                {
                    rep.add_string(STD_COMMENT, c);
                }
            }
            append_iface_traffic_stats(session, &mut rep, &iface.name, uptime_secs, Instant::now());
            append_ethernet_link_fields(session, &mut rep, iface);
            append_bridge_vlan_fields(&mut rep, iface, &ifaces, &bridges, &vlans);
            append_vpn_ppp_iface_fields(&mut rep, iface);
            rep
        }
        STD_ADD => {
            let name = msg
                .get_text(0x10006)
                .or_else(|| msg.get_text(STD_NAME))
                .unwrap_or_default();
            if name.is_empty() {
                return error_reply(msg, ERR_FAILED, "Missing interface name");
            }
            let kind = msg.get_u32(0x10001).unwrap_or(12);
            let mut guard = engine.lock().expect("engine mutex poisoned");
            if kind == capsman::CAP_IFACE_TYPE_CODE {
                return capsman::add_cap_interface(msg, &mut guard);
            }
            if kind == 65 {
                let mut row = BTreeMap::new();
                row.insert("name".into(), name.clone());
                row.insert("interface".into(), "ether1".into());
                row.insert("profile".into(), "default".into());
                row.insert("mtu".into(), "1468".into());
                row.insert("disabled".into(), "no".into());
                extract_macsec_fields(msg, &guard, &mut row);
                return match guard.add_generic_entry("interface/macsec", row) {
                    Ok(id) => {
                        let mut rep = base_reply(msg);
                        rep.add_u32(STD_ID, MACSEC_IFACE_ID_BASE + stable_obj_id(&id));
                        rep
                    }
                    Err(e) => error_reply(msg, ERR_FAILED, &e),
                };
            }
            let cmd_str = match kind {
                12 => {
                    let mut parts = vec![format!("name=\"{name}\"")];
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(vf) = msg.get_bool(0x006A) {
                        parts.push(format!("vlan-filtering={}", if vf { "yes" } else { "no" }));
                    }
                    if let Some(pvid) = msg.get_u32(0x006B).filter(|&v| (1..=4094).contains(&v)) {
                        parts.push(format!("pvid={pvid}"));
                    }
                    if let Some(ft) = msg.get_u32(0x006C) {
                        parts.push(format!("frame-types={}", code_to_frame_types(ft)));
                    }
                    if let Some(ing) = msg.get_bool(0x006D) {
                        parts.push(format!(
                            "ingress-filtering={}",
                            if ing { "yes" } else { "no" }
                        ));
                    }
                    if let Some(pm) = msg.get_u32(0x0064) {
                        parts.push(format!("protocol-mode={}", code_to_proto_mode(pm)));
                    }
                    if let Some(igmp) = msg.get_bool(0x0069) {
                        parts.push(format!("igmp-snooping={}", if igmp { "yes" } else { "no" }));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    format!("/interface bridge add {}", parts.join(" "))
                }
                30 => {
                    let vid = msg.get_u32(0x07D1).filter(|&v| v > 0).unwrap_or(1);
                    let parent_id = msg.get_u32(0x07D2).unwrap_or(1);
                    let ifaces = guard.backend().list_interfaces();
                    let Some(parent) = crate::find_iface_by_id(&ifaces, parent_id) else {
                        return error_reply(msg, ERR_NO_ITEM, "Parent interface not found");
                    };
                    let mut parts = vec![
                        format!("name=\"{name}\""),
                        format!("interface={}", parent.name),
                        format!("vlan-id={vid}"),
                    ];
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    format!("/interface vlan add {}", parts.join(" "))
                }
                70 => {
                    let mtu = msg.get_u32(0x10064).filter(|&m| m >= 64).unwrap_or(1420);
                    let mut parts = vec![format!("name=\"{name}\""), format!("mtu={mtu}")];
                    if let Some(lp) = msg.get_u32(0x03EB).filter(|&p| p > 0 && p <= 65535) {
                        parts.push(format!("listen-port={lp}"));
                    }
                    if let Some(pk) = msg.get_text(0x03E9).filter(|s| !s.trim().is_empty()) {
                        parts.push(format!("private-key=\"{}\"", pk.replace('"', "\\\"")));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    format!("/interface wireguard add {}", parts.join(" "))
                }
                66 => {
                    let vni = msg.get_u32(0x01).unwrap_or(100);
                    let port = msg.get_u32(0x04).unwrap_or(8472);
                    format!("/interface vxlan add name=\"{name}\" vni={vni} port={port}")
                }
                40 => format!("/interface bonding add name=\"{name}\" mode=802.3ad"),
                17 => {
                    let tid = msg.get_u32(0x07D3).unwrap_or(0);
                    let remote = msg
                        .get_msg(0x07E1)
                        .and_then(extract_addr_msg_v4)
                        .map(|(ip, _)| ip)
                        .or_else(|| msg.get_text(0x07E1))
                        .unwrap_or_else(|| "0.0.0.0".into());
                    let mut parts = vec![
                        format!("name=\"{name}\""),
                        format!("remote-address={remote}"),
                        format!("tunnel-id={tid}"),
                    ];
                    if let Some(la) = msg.get_u32(0x07D1).filter(|&v| v != 0) {
                        parts.push(format!("local-address={}", le_u32_to_ipv4(la)));
                    }
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    format!("/interface eoip add {}", parts.join(" "))
                }
                55 => {
                    let remote = msg
                        .get_msg(0x07E5)
                        .and_then(extract_addr_msg_v4)
                        .map(|(ip, _)| ip)
                        .or_else(|| msg.get_text(0x07E5))
                        .filter(|s| !s.is_empty() && s != "0.0.0.0");
                    let Some(remote) = remote else {
                        return error_reply(
                            msg,
                            ERR_FAILED,
                            "Remote Address is required for GRE Tunnel",
                        );
                    };
                    let mut parts = vec![
                        format!("name=\"{name}\""),
                        format!("remote-address={remote}"),
                    ];
                    if let Some(la) = msg.get_u32(0x07D1).filter(|&v| v != 0) {
                        parts.push(format!("local-address={}", le_u32_to_ipv4(la)));
                    }
                    if let Some(sec) = msg.get_text(0x07DB).filter(|s| !s.is_empty()) {
                        parts.push(format!("ipsec-secret=\"{}\"", sec.replace('"', "\\\"")));
                    }
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(clamp) = msg.get_bool(0x07D6) {
                        parts.push(format!(
                            "clamp-tcp-mss={}",
                            if clamp { "yes" } else { "no" }
                        ));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    format!("/interface gre add {}", parts.join(" "))
                }
                21 => {
                    let remote = msg
                        .get_msg(0x07E3)
                        .and_then(extract_addr_msg_v4)
                        .map(|(ip, _)| ip)
                        .or_else(|| msg.get_text(0x07E3))
                        .filter(|s| !s.is_empty() && s != "0.0.0.0");
                    let Some(remote) = remote else {
                        return error_reply(
                            msg,
                            ERR_FAILED,
                            "Remote Address is required for IP Tunnel",
                        );
                    };
                    let mut parts = vec![
                        format!("name=\"{name}\""),
                        format!("remote-address={remote}"),
                    ];
                    if let Some(la) = msg.get_u32(0x03E9).filter(|&v| v != 0) {
                        parts.push(format!("local-address={}", le_u32_to_ipv4(la)));
                    }
                    if let Some(sec) = msg.get_text(0x07DB).filter(|s| !s.is_empty()) {
                        parts.push(format!("ipsec-secret=\"{}\"", sec.replace('"', "\\\"")));
                    }
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(clamp) = msg.get_bool(0x07D6) {
                        parts.push(format!(
                            "clamp-tcp-mss={}",
                            if clamp { "yes" } else { "no" }
                        ));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    format!("/interface ipip add {}", parts.join(" "))
                }
                43 => {
                    let mut parts = vec![format!("name=\"{name}\"")];
                    if let Some(la) = msg.get_u32(0x03E9).filter(|&v| v != 0) {
                        parts.push(format!("local-address={}", le_u32_to_ipv4(la)));
                    }
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    format!("/interface 6to4 add {}", parts.join(" "))
                }
                75 => {
                    let parent_id = msg.get_u32(0x07D1).unwrap_or(1);
                    let ifaces = guard.backend().list_interfaces();
                    let Some(parent) = crate::find_iface_by_id(&ifaces, parent_id) else {
                        return error_reply(msg, ERR_NO_ITEM, "Parent interface not found");
                    };
                    let mode = match msg.get_u32(0x07D2).unwrap_or(1) {
                        4 => "bridge",
                        2 => "vepa",
                        3 => "passthru",
                        _ => "private",
                    };
                    let mut parts = vec![
                        format!("name=\"{name}\""),
                        format!("interface={}", parent.name),
                        format!("mode={mode}"),
                    ];
                    if let Some(mac) = msg.get_raw(0x03E9)
                        && mac.len() == 6
                    {
                        parts.push(format!(
                            "mac-address={:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                        ));
                    }
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT).filter(|s| !s.is_empty()) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    format!("/interface macvlan add {}", parts.join(" "))
                }
                3 => {
                    let vrid = msg.get_u32(0x03).unwrap_or(1);
                    let prio = msg.get_u32(0x04).unwrap_or(100);
                    let parent_id = msg.get_u32(0x02).unwrap_or(1);
                    let ifaces = guard.backend().list_interfaces();
                    let parent = ifaces
                        .get(parent_id.saturating_sub(1) as usize)
                        .map(|i| i.name.clone())
                        .unwrap_or_else(|| "ether1".into());
                    format!(
                        "/interface vrrp add name=\"{name}\" interface={parent} vrid={vrid} priority={prio}"
                    )
                }
                _ => {
                    return error_reply(msg, ERR_UNSUPPORTED, "Unsupported virtual interface kind");
                }
            };
            if let Err(e) = guard.execute(&cmd_str, &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let new_id = stable_iface_id(&name);
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, new_id);
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing interface id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            for &id in &ids {
                if id >= MACSEC_IFACE_ID_BASE {
                    let ms_rows = guard.backend().list_generic("interface/macsec");
                    if let Some((_, ex)) = ms_rows
                        .iter()
                        .enumerate()
                        .find(|(i, r)| macsec_iface_obj_id(r, *i) == id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let _ = guard.remove_generic_entry("interface/macsec", &rid);
                    }
                    continue;
                }
                if id >= capsman::CAP_IFACE_ID_BASE {
                    capsman::remove_cap_interface(id, &mut guard);
                    continue;
                }
                let Some(iface) = find_iface_by_id(&ifaces, id) else {
                    return error_reply(msg, ERR_NO_ITEM, "Interface not found");
                };
                let cmd_str = match iface.kind.as_str() {
                    "bridge" => format!("/interface bridge remove {}", iface.name),
                    "vlan" => format!("/interface vlan remove {}", iface.name),
                    "wireguard" => format!("/interface wireguard remove {}", iface.name),
                    "vxlan" => format!("/interface vxlan remove {}", iface.name),
                    "bonding" => format!("/interface bonding remove {}", iface.name),
                    "eoip" => format!("/interface eoip remove {}", iface.name),
                    "gre" => format!("/interface gre remove {}", iface.name),
                    "ipip" => format!("/interface ipip remove {}", iface.name),
                    "6to4" => format!("/interface 6to4 remove {}", iface.name),
                    "macvlan" => format!("/interface macvlan remove {}", iface.name),
                    "vrrp" => format!("/interface vrrp remove {}", iface.name),
                    "veth" => format!("/interface veth remove {}", iface.name),
                    _ => return error_reply(msg, ERR_FAILED, "Cannot remove physical interface"),
                };
                if let Err(e) = guard.execute(&cmd_str, &session.username) {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing interface id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            for &id in &ids {
                if id >= MACSEC_IFACE_ID_BASE {
                    let ms_rows = guard.backend().list_generic("interface/macsec");
                    if let Some((_, ex)) = ms_rows
                        .iter()
                        .enumerate()
                        .find(|(i, r)| macsec_iface_obj_id(r, *i) == id)
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let mut patch = BTreeMap::new();
                        extract_macsec_fields(msg, &guard, &mut patch);
                        if !patch.is_empty() {
                            let _ = guard.set_generic_entry("interface/macsec", &rid, patch);
                        }
                    }
                    continue;
                }
                if id >= capsman::CAP_IFACE_ID_BASE {
                    capsman::set_cap_interface(id, msg, &mut guard);
                    continue;
                }
                let Some(iface) = find_iface_by_id(&ifaces, id) else {
                    return error_reply(msg, ERR_NO_ITEM, "Interface not found");
                };
                let name = iface.name.clone();
                if matches!(iface.kind.as_str(), "gre" | "ipip" | "eoip" | "macvlan") {
                    let tbl = match iface.kind.as_str() {
                        "gre" => "interface/gre",
                        "ipip" => "interface/ipip",
                        "eoip" => "interface/eoip",
                        _ => "interface/macvlan",
                    };
                    let rows = guard.backend().list_generic(tbl);
                    if let Some(ex) = rows
                        .iter()
                        .find(|r| r.get("name").map(String::as_str) == Some(name.as_str()))
                        && let Some(rid) = ex.get(".id").cloned()
                    {
                        let mut patch = BTreeMap::new();
                        if iface.kind == "gre" {
                            if let Some((ip, _)) = msg.get_msg(0x07E5).and_then(extract_addr_msg_v4)
                            {
                                patch.insert("remote-address".into(), ip);
                            }
                            if let Some(la) = msg.get_u32(0x07D1) {
                                patch.insert(
                                    "local-address".into(),
                                    if la == 0 {
                                        String::new()
                                    } else {
                                        le_u32_to_ipv4(la).to_string()
                                    },
                                );
                            }
                        } else if iface.kind == "ipip" {
                            if let Some((ip, _)) = msg.get_msg(0x07E3).and_then(extract_addr_msg_v4)
                            {
                                patch.insert("remote-address".into(), ip);
                            }
                            if let Some(la) = msg.get_u32(0x03E9) {
                                patch.insert(
                                    "local-address".into(),
                                    if la == 0 {
                                        String::new()
                                    } else {
                                        le_u32_to_ipv4(la).to_string()
                                    },
                                );
                            }
                        } else if iface.kind == "eoip" {
                            if let Some((ip, _)) = msg.get_msg(0x07E1).and_then(extract_addr_msg_v4)
                            {
                                patch.insert("remote-address".into(), ip);
                            }
                            if let Some(la) = msg.get_u32(0x07D1) {
                                patch.insert(
                                    "local-address".into(),
                                    if la == 0 {
                                        String::new()
                                    } else {
                                        le_u32_to_ipv4(la).to_string()
                                    },
                                );
                            }
                            if let Some(tid) = msg.get_u32(0x07D3) {
                                patch.insert("tunnel-id".into(), tid.to_string());
                            }
                        } else if iface.kind == "macvlan"
                            && let Some(m) = msg.get_u32(0x07D2)
                        {
                            patch.insert(
                                "mode".into(),
                                if m == 4 { "bridge" } else { "private" }.into(),
                            );
                        }
                        if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                            patch.insert("mtu".into(), mtu.to_string());
                        }
                        if let Some(dis) = msg.get_bool(STD_DISABLED) {
                            patch.insert("disabled".into(), if dis { "yes" } else { "no" }.into());
                        }
                        if let Some(c) = msg.get_text(STD_COMMENT) {
                            patch.insert("comment".into(), c);
                        }
                        if !patch.is_empty() {
                            let _ = guard.set_generic_entry(tbl, &rid, patch);
                        }
                    }
                    continue;
                }
                if let Some(qt_id) = msg.get_u32(0x1000C) {
                    session.iface_queue_types.insert(name.clone(), qt_id);
                }
                if iface.kind == "bridge" {
                    let mut parts = Vec::new();
                    if let Some(new_name) = msg
                        .get_text(0x10006)
                        .or_else(|| msg.get_text(STD_NAME))
                        .filter(|s| !s.is_empty() && s != &name)
                    {
                        parts.push(format!("name=\"{new_name}\""));
                    }
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(vf) = msg.get_bool(0x006A) {
                        parts.push(format!("vlan-filtering={}", if vf { "yes" } else { "no" }));
                    }
                    if let Some(pvid) = msg.get_u32(0x006B).filter(|&v| (1..=4094).contains(&v)) {
                        parts.push(format!("pvid={pvid}"));
                    }
                    if let Some(ft) = msg.get_u32(0x006C) {
                        parts.push(format!("frame-types={}", code_to_frame_types(ft)));
                    }
                    if let Some(ing) = msg.get_bool(0x006D) {
                        parts.push(format!(
                            "ingress-filtering={}",
                            if ing { "yes" } else { "no" }
                        ));
                    }
                    if let Some(pm) = msg.get_u32(0x0064) {
                        parts.push(format!("protocol-mode={}", code_to_proto_mode(pm)));
                    }
                    if let Some(igmp) = msg.get_bool(0x0069) {
                        parts.push(format!("igmp-snooping={}", if igmp { "yes" } else { "no" }));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    if !parts.is_empty() {
                        let cmd_str = format!("/interface bridge set {name} {}", parts.join(" "));
                        if let Err(e) = guard.execute(&cmd_str, &session.username) {
                            return error_reply(msg, ERR_FAILED, &e);
                        }
                    }
                    continue;
                }
                if iface.kind == "vlan" {
                    let mut parts = Vec::new();
                    if let Some(new_name) = msg
                        .get_text(0x10006)
                        .or_else(|| msg.get_text(STD_NAME))
                        .filter(|s| !s.is_empty() && s != &name)
                    {
                        parts.push(format!("name=\"{new_name}\""));
                    }
                    if let Some(vid) = msg.get_u32(0x07D1).filter(|&v| (1..=4094).contains(&v)) {
                        parts.push(format!("vlan-id={vid}"));
                    }
                    if let Some(parent_id) = msg.get_u32(0x07D2)
                        && let Some(parent) = crate::find_iface_by_id(&ifaces, parent_id)
                    {
                        parts.push(format!("interface={}", parent.name));
                    }
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    if !parts.is_empty() {
                        let cmd_str = format!("/interface vlan set {name} {}", parts.join(" "));
                        if let Err(e) = guard.execute(&cmd_str, &session.username) {
                            return error_reply(msg, ERR_FAILED, &e);
                        }
                    }
                    continue;
                }
                if iface.kind == "wireguard" {
                    let mut parts = Vec::new();
                    if let Some(new_name) = msg
                        .get_text(0x10006)
                        .or_else(|| msg.get_text(STD_NAME))
                        .filter(|s| !s.is_empty() && s != &name)
                    {
                        parts.push(format!("name=\"{new_name}\""));
                    }
                    if let Some(lp) = msg.get_u32(0x03EB).filter(|&p| p <= 65535) {
                        parts.push(format!("listen-port={lp}"));
                    }
                    if let Some(pk) = msg.get_text(0x03E9).filter(|s| !s.trim().is_empty()) {
                        parts.push(format!("private-key=\"{}\"", pk.replace('"', "\\\"")));
                    }
                    if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64) {
                        parts.push(format!("mtu={mtu}"));
                    }
                    if let Some(dis) = msg.get_bool(STD_DISABLED) {
                        parts.push(format!("disabled={}", if dis { "yes" } else { "no" }));
                    }
                    if let Some(c) = msg.get_text(STD_COMMENT) {
                        parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                    }
                    if !parts.is_empty() {
                        let cmd_str =
                            format!("/interface wireguard set {name} {}", parts.join(" "));
                        if let Err(e) = guard.execute(&cmd_str, &session.username) {
                            return error_reply(msg, ERR_FAILED, &e);
                        }
                    }
                    continue;
                }
                if let Some(disabled) = msg.get_bool(STD_DISABLED) {
                    let verb = if disabled { "disable" } else { "enable" };
                    if let Err(e) =
                        guard.execute(&format!("/interface {verb} {name}"), &session.username)
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                if let Some(autoneg) = msg.get_bool(0x03F3) {
                    session.iface_autoneg.insert(name.clone(), autoneg);
                }
                if let Some(new_name) = msg
                    .get_text(0x10006)
                    .or_else(|| msg.get_text(STD_NAME))
                    .filter(|s| !s.is_empty() && s != &name)
                    && let Err(e) = guard.execute(
                        &format!("/interface set {name} name=\"{new_name}\""),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
                if let Some(mtu) = msg.get_u32(0x10064).filter(|&m| m >= 64)
                    && let Err(e) = guard.execute(
                        &format!("/interface set {name} mtu={mtu}"),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
                // [C-16] Persist comments for ether, bonding, veth, vxlan, and other interfaces
                if let Some(c) = msg.get_text(STD_COMMENT)
                    && let Err(e) = guard.execute(
                        &format!(
                            "/interface set {name} comment=\"{}\"",
                            c.replace('"', "\\\"")
                        ),
                        &session.username,
                    )
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        3 => base_reply(msg), // CAP Interface Reselect Channel
        10 => {
            // Reset Traffic Counters for selected interface(s)
            let ids = msg.get_target_ids();
            let ifaces = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_interfaces()
            };
            if ids.is_empty() {
                for iface in &ifaces {
                    session
                        .iface_counter_offsets
                        .insert(iface.name.clone(), read_sys_net_stats(&iface.name));
                }
            } else {
                for &id in &ids {
                    if let Some(iface) = crate::find_iface_by_id(&ifaces, id) {
                        session
                            .iface_counter_offsets
                            .insert(iface.name.clone(), read_sys_net_stats(&iface.name));
                    }
                }
            }
            let mut rep = base_reply(msg);
            if let Some(&first) = ids.first() {
                rep.add_u32(STD_ID, first);
            }
            rep
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported interface command"),
    }
}

fn handle_ip_addresses<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let addrs = guard.backend().list_addresses();
            let mut objs = Vec::new();
            for a in &addrs {
                let mut o = M2Message::new();
                o.add_u32(STD_ID, stable_obj_id(&a.id));
                if let Some((std::net::IpAddr::V4(ip), pfx)) =
                    openros_model::Value::parse_cidr(&a.address)
                {
                    o.add_u32(0x01, ipv4_to_le_u32(ip));
                    o.add_u32(0x03, prefix_to_mask_le(pfx));
                }
                let net_str = if a.network.is_empty() {
                    openros_sys::compute_ipv4_network(&a.address)
                } else {
                    a.network.clone()
                };
                if let Ok(net_ip) = Ipv4Addr::from_str(&net_str) {
                    o.add_u32(0x02, ipv4_to_le_u32(net_ip));
                }
                if let Some(pos) = ifaces.iter().position(|i| i.name == a.interface) {
                    o.add_u32(0x0A, crate::stable_iface_id(&ifaces[pos].name));
                }
                o.add_u32(0x06, 1); // VRF = main (id=1)
                o.add_string(STD_NAME, &a.address);
                o.add_bool(STD_DISABLED, a.disabled);
                o.add_bool(STD_DYNAMIC, a.dynamic);
                if !a.comment.is_empty() {
                    o.add_string(STD_COMMENT, &a.comment);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let addrs = guard.backend().list_addresses();
            let Some(a) = addrs.iter().find(|a| stable_obj_id(&a.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Address not found");
            };
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, id);
            if let Some((std::net::IpAddr::V4(ip), pfx)) =
                openros_model::Value::parse_cidr(&a.address)
            {
                rep.add_u32(0x01, ipv4_to_le_u32(ip));
                rep.add_u32(0x03, prefix_to_mask_le(pfx));
            }
            let net_str = if a.network.is_empty() {
                openros_sys::compute_ipv4_network(&a.address)
            } else {
                a.network.clone()
            };
            if let Ok(net_ip) = Ipv4Addr::from_str(&net_str) {
                rep.add_u32(0x02, ipv4_to_le_u32(net_ip));
            }
            if let Some(pos) = ifaces.iter().position(|i| i.name == a.interface) {
                rep.add_u32(0x0A, crate::stable_iface_id(&ifaces[pos].name));
            }
            rep.add_u32(0x06, 1); // VRF = main (id=1)
            rep.add_bool(STD_DISABLED, a.disabled);
            rep.add_bool(STD_DYNAMIC, a.dynamic);
            if !a.comment.is_empty() {
                rep.add_string(STD_COMMENT, &a.comment);
            }
            rep
        }
        STD_ADD => {
            let Some(ip_u32) = msg.get_u32(0x01) else {
                return error_reply(msg, ERR_FAILED, "Missing IPv4 address");
            };
            let mask_or_pfx = msg.get_u32(0x03).unwrap_or(0xFFFF_FFFF);
            let pfx = if mask_or_pfx <= 32 {
                mask_or_pfx as u8
            } else {
                u32::from(le_u32_to_ipv4(mask_or_pfx)).leading_ones() as u8
            };
            let cidr = format!("{}/{pfx}", le_u32_to_ipv4(ip_u32));
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let iface_id = msg.get_u32(0x0A).unwrap_or(1);
            let Some(iface) = crate::find_iface_by_id(&ifaces, iface_id) else {
                return error_reply(msg, ERR_NO_ITEM, "Interface not found");
            };
            let comment = msg.get_text(STD_COMMENT).unwrap_or_default();
            let disabled = msg.get_bool(STD_DISABLED).unwrap_or(false);
            let mut cmd_str = format!(
                "/ip address add address={cidr} interface={} disabled={}",
                iface.name,
                if disabled { "yes" } else { "no" }
            );
            if !comment.is_empty() {
                cmd_str.push_str(&format!(" comment=\"{}\"", comment.replace('"', "\\\"")));
            }
            match guard.execute(&cmd_str, &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing address id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for &id in &ids {
                let addrs = guard.backend().list_addresses();
                let Some(rec) = addrs.iter().find(|a| stable_obj_id(&a.id) == id).cloned() else {
                    continue;
                };
                let mut parts = vec![format!("/ip address set {}", rec.id)];
                if let Some(disabled) = msg.get_bool(STD_DISABLED) {
                    parts.push(format!("disabled={}", if disabled { "yes" } else { "no" }));
                }
                if let Some(comment) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", comment.replace('"', "\\\"")));
                }
                if parts.len() > 1
                    && let Err(e) = guard.execute(&parts.join(" "), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing address id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for &id in &ids {
                let addrs = guard.backend().list_addresses();
                let Some(rec) = addrs.iter().find(|a| stable_obj_id(&a.id) == id).cloned() else {
                    continue;
                };
                if let Err(e) =
                    guard.execute(&format!("/ip address remove {}", rec.id), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported address command"),
    }
}

fn make_v4_addr_msg(ip: Ipv4Addr, prefix: Option<u8>) -> M2Message {
    let mut m = M2Message::new();
    m.add_u32(0xFEFF1F, 1); // FAMILY = IPV4
    m.add_u32(0xFEFF20, ipv4_to_le_u32(ip));
    if let Some(pfx) = prefix {
        m.add_u32(0xFEFF25, u32::from(pfx)); // RouterOS 7 prefix length tag (NOT 0xFEFF22 which is interface scope!)
    }
    m
}

fn extract_addr_msg_v4(m: &M2Message) -> Option<(String, Option<u8>)> {
    if let Some(ip_u32) = m.get_u32(0xFEFF20) {
        let pfx = m.get_u32(0xFEFF25).map(|v| v as u8);
        return Some((le_u32_to_ipv4(ip_u32).to_string(), pfx));
    }
    if let Some(host) = m.get_text(0xFEFF26).filter(|s| !s.is_empty()) {
        return Some((host, None));
    }
    None
}

/// WinBox route kind (`0x112`) for a route. WinBox derives the protocol letter of the flags
/// column from it: 1 = none, 2 = connect (`C`), 3 = static (`S`), 4 = RIP (`r`),
/// 6 = OSPF (`o`), 8 = BGP (`b`), 10 = DHCP (`d`).
pub(crate) fn route_kind_code(protocol: &str, dynamic: bool) -> u32 {
    match protocol {
        "connect" => 2,
        "static" => 3,
        "rip" => 4,
        "ospf" => 6,
        "bgp" => 8,
        "dhcp" => 10,
        // Dynamic route of an origin WinBox has no letter for: plain dynamic.
        _ if dynamic => 1,
        // Routes configured through OpenROS carry no protocol label.
        _ => 3,
    }
}

fn handle_ip_routes<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let encode_route = |r: &openros_sys::RouteRecord, ifaces: &[openros_sys::InterfaceRecord]| {
        let mut o = M2Message::new();
        o.add_u32(STD_ID, stable_obj_id(&r.id));
        o.add_u32(0x81, 2); // rtype = 2 (IPv4 route)
        o.add_u32(0x22, if r.disabled { 0 } else { 4 }); // active
        o.add_u32(0x112, route_kind_code(&r.protocol, r.dynamic));
        o.add_u32(0x29, 1); // AFI = ip
        o.add_u32(0x4F, 1); // Routing Table = main (id=1)
        o.add_u32(0x10C, 30); // scope
        o.add_u32(0x10B, 10); // target-scope
        if let Some((std::net::IpAddr::V4(ip), pfx)) =
            openros_model::Value::parse_cidr(&r.dst_address)
        {
            o.add_u32(0x01, ipv4_to_le_u32(ip));
            o.add_u32(0x02, prefix_to_mask_le(pfx));
            o.add_msg(0x105, make_v4_addr_msg(ip, Some(pfx)));
        }
        let gw_target = if !r.gateway.is_empty() {
            r.gateway.as_str()
        } else {
            r.interface.as_str()
        };
        o.add_string(0x03, gw_target);
        if let Ok(gw_ip) = Ipv4Addr::from_str(gw_target) {
            o.add_msg(0x10D, make_v4_addr_msg(gw_ip, None));
        } else if let Some(pos) = ifaces.iter().position(|i| i.name == gw_target) {
            let mut m = M2Message::new();
            m.add_u32(0xFEFF1F, 9); // FAMILY = LINK
            m.add_u32(0xFEFF22, crate::stable_iface_id(&ifaces[pos].name)); // Interface ID (0xFEFF22)
            o.add_msg(0x10D, m);
        }
        o.add_u32(0x04, u32::from(r.distance));
        o.add_u32(0x107, u32::from(r.distance));
        o.add_bool(0x109, r.blackhole);
        o.add_bool(STD_DISABLED, r.disabled);
        o.add_bool(STD_DYNAMIC, r.dynamic);
        if !r.comment.is_empty() {
            o.add_string(STD_COMMENT, &r.comment);
        }
        o
    };

    match cmd {
        STD_LIST => {
            let (routes, ifaces) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                (
                    guard.backend().list_routes(),
                    guard.backend().list_interfaces(),
                )
            };
            let objs: Vec<M2Message> = routes.iter().map(|r| encode_route(r, &ifaces)).collect();
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let routes = guard.backend().list_routes();
            let Some(rec) = routes.iter().find(|r| stable_obj_id(&r.id) == id) else {
                return error_reply(msg, ERR_NO_ITEM, "Route not found");
            };
            let mut rep = base_reply(msg);
            rep.fields.extend(encode_route(rec, &ifaces).fields);
            rep
        }
        STD_ADD => {
            let dst = if let Some(m) = msg.get_msg(0x105)
                && let Some((ip, pfx)) = extract_addr_msg_v4(m)
            {
                let default_pfx = if ip == "0.0.0.0" { 0 } else { 32 };
                format!("{ip}/{}", pfx.unwrap_or(default_pfx))
            } else if let Some(ip_u32) = msg.get_u32(0x01) {
                let mask = msg.get_u32(0x02).unwrap_or(0);
                let pfx = u32::from(le_u32_to_ipv4(mask)).leading_ones();
                format!("{}/{pfx}", le_u32_to_ipv4(ip_u32))
            } else {
                "0.0.0.0/0".into()
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            let gw = if let Some(m) = msg.get_msg(0x10D) {
                if let Some((ip, _)) = extract_addr_msg_v4(m) {
                    ip
                } else if let Some(if_id) = m.get_u32(0xFEFF22).or_else(|| m.get_u32(0xFEFF24))
                    && let Some(iface) = crate::find_iface_by_id(&ifaces, if_id)
                {
                    iface.name.clone()
                } else {
                    String::new()
                }
            } else {
                msg.get_text(0x03).unwrap_or_default()
            };
            let dist = msg
                .get_u32(0x107)
                .or_else(|| msg.get_u32(0x04))
                .unwrap_or(1);
            let mut parts = vec![format!("/ip route add dst-address={dst} distance={dist}")];
            if !gw.is_empty() {
                parts.push(format!("gateway={gw}"));
            }
            if msg.get_bool(0x109) == Some(true) {
                parts.push("blackhole=yes".into());
            }
            if let Some(c) = msg.get_text(STD_COMMENT)
                && !c.is_empty()
            {
                parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
            }
            match guard.execute(&parts.join(" "), &session.username) {
                Ok(out) => {
                    let id = out
                        .rows
                        .first()
                        .and_then(|r| r.get("ret"))
                        .map(|s| stable_obj_id(s))
                        .unwrap_or(1);
                    let mut rep = base_reply(msg);
                    rep.add_u32(STD_ID, id);
                    rep
                }
                Err(e) => error_reply(msg, ERR_FAILED, &e),
            }
        }
        STD_SET => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing route id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let ifaces = guard.backend().list_interfaces();
            for &id in &ids {
                let routes = guard.backend().list_routes();
                let Some(rec) = routes.iter().find(|r| stable_obj_id(&r.id) == id).cloned() else {
                    continue;
                };
                if let Some(dis) = msg.get_bool(STD_DISABLED) {
                    let verb = if dis { "disable" } else { "enable" };
                    if let Err(e) =
                        guard.execute(&format!("/ip route {verb} {}", rec.id), &session.username)
                    {
                        return error_reply(msg, ERR_FAILED, &e);
                    }
                }
                let mut parts = vec![format!("/ip route set {}", rec.id)];
                if let Some(m) = msg.get_msg(0x105)
                    && let Some((ip, pfx)) = extract_addr_msg_v4(m)
                {
                    let default_pfx = if ip == "0.0.0.0" { 0 } else { 32 };
                    parts.push(format!("dst-address={ip}/{}", pfx.unwrap_or(default_pfx)));
                }
                if let Some(m) = msg.get_msg(0x10D) {
                    if let Some((ip, _)) = extract_addr_msg_v4(m) {
                        parts.push(format!("gateway={ip}"));
                    } else if let Some(if_id) = m.get_u32(0xFEFF22).or_else(|| m.get_u32(0xFEFF24))
                        && let Some(iface) = crate::find_iface_by_id(&ifaces, if_id)
                    {
                        parts.push(format!("gateway={}", iface.name));
                    }
                }
                if let Some(dist) = msg.get_u32(0x107).or_else(|| msg.get_u32(0x04)) {
                    parts.push(format!("distance={dist}"));
                }
                if let Some(c) = msg.get_text(STD_COMMENT) {
                    parts.push(format!("comment=\"{}\"", c.replace('"', "\\\"")));
                }
                if parts.len() > 1
                    && let Err(e) = guard.execute(&parts.join(" "), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_REMOVE => {
            let ids = msg.get_target_ids();
            if ids.is_empty() {
                return error_reply(msg, ERR_NO_ITEM, "Missing route id");
            }
            let mut guard = engine.lock().expect("engine mutex poisoned");
            for &id in &ids {
                let routes = guard.backend().list_routes();
                let Some(rec) = routes.iter().find(|r| stable_obj_id(&r.id) == id).cloned() else {
                    continue;
                };
                if let Err(e) =
                    guard.execute(&format!("/ip route remove {}", rec.id), &session.username)
                {
                    return error_reply(msg, ERR_FAILED, &e);
                }
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, ids[0]);
            rep
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported route command"),
    }
}

fn encode_service_address_list(raw: &str) -> Vec<M2Message> {
    // WinBox [68,1] Available From: multi M6 of network (u1 addr + u2 mask) /
    // network6 (a3 addr + u4 prefix length).
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (ip_s, pfx) = match part.split_once('/') {
            Some((ip, p)) => match p.parse::<u8>() {
                Ok(p) => (ip, Some(p)),
                Err(_) => continue,
            },
            None => (part, None),
        };
        let mut m = M2Message::new();
        if let Ok(ip) = ip_s.parse::<std::net::Ipv4Addr>() {
            m.add_u32(0x01, ipv4_to_le_u32(ip));
            m.add_u32(0x02, prefix_to_mask_le(pfx.unwrap_or(32).min(32)));
            out.push(m);
        } else if let Ok(ip) = ip_s.parse::<std::net::Ipv6Addr>() {
            m.add_ip6(0x03, ip.octets());
            m.add_u32(0x04, u32::from(pfx.unwrap_or(128).min(128)));
            out.push(m);
        }
    }
    out
}

fn handle_ip_services<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    match cmd {
        STD_LIST => {
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("ip/service")
            };
            let mut objs = Vec::new();
            for (idx, r) in rows.iter().enumerate() {
                let mut o = M2Message::new();
                let id_str = r.get(".id").map(String::as_str).unwrap_or("");
                let id = if id_str.is_empty() {
                    (idx + 1) as u32
                } else {
                    stable_obj_id(id_str)
                };
                o.add_u32(STD_ID, id);
                o.add_u32(0x13, 0xFFFF_FFFF);
                let name = r.get("name").map(String::as_str).unwrap_or("");
                let port: u32 = r.get("port").and_then(|p| p.parse().ok()).unwrap_or(0);
                let disabled = r.get("disabled").map(String::as_str) == Some("yes");
                o.add_string(0x01, name);
                o.add_string(STD_NAME, name);
                o.add_u32(0x02, port);
                o.add_u32(0x08, 1); // VRF = main (id=1)
                o.add_bool(STD_DISABLED, disabled);
                let addr_msgs =
                    encode_service_address_list(r.get("address").map(String::as_str).unwrap_or(""));
                if !addr_msgs.is_empty() {
                    o.add_msg_array(0x06, addr_msgs);
                }
                objs.push(o);
            }
            list_reply(msg, objs)
        }
        STD_GET => {
            let Some(want) = msg.get_u32(STD_ID) else {
                return base_reply(msg);
            };
            let rows = {
                let guard = engine.lock().expect("engine mutex poisoned");
                guard.backend().list_generic("ip/service")
            };
            for (idx, r) in rows.iter().enumerate() {
                let id_str = r.get(".id").map(String::as_str).unwrap_or("");
                let id = if id_str.is_empty() {
                    (idx + 1) as u32
                } else {
                    stable_obj_id(id_str)
                };
                if id == want {
                    let mut rep = base_reply(msg);
                    let name = r.get("name").map(String::as_str).unwrap_or("");
                    let port: u32 = r.get("port").and_then(|p| p.parse().ok()).unwrap_or(0);
                    let disabled = r.get("disabled").map(String::as_str) == Some("yes");
                    rep.add_u32(STD_ID, id);
                    rep.add_u32(0x13, 0xFFFF_FFFF);
                    rep.add_string(0x01, name);
                    rep.add_string(STD_NAME, name);
                    rep.add_u32(0x02, port);
                    rep.add_u32(0x08, 1); // VRF = main
                    rep.add_bool(STD_DISABLED, disabled);
                    let addr_msgs = encode_service_address_list(
                        r.get("address").map(String::as_str).unwrap_or(""),
                    );
                    if !addr_msgs.is_empty() {
                        rep.add_msg_array(0x06, addr_msgs);
                    }
                    return rep;
                }
            }
            base_reply(msg)
        }
        STD_SET => {
            let Some(id) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "Missing service id");
            };
            let mut guard = engine.lock().expect("engine mutex poisoned");
            let rows = guard.backend().list_generic("ip/service");
            let Some(row) = rows.iter().find(|r| {
                r.get(".id")
                    .map(|s| stable_obj_id(s) == id)
                    .unwrap_or(false)
            }) else {
                return error_reply(msg, ERR_NO_ITEM, "Service not found");
            };
            let Some(name) = row.get("name") else {
                return error_reply(msg, ERR_NO_ITEM, "Service has no name");
            };
            let mut parts = vec![format!("/ip service set {name}")];
            if let Some(port) = msg.get_u32(0x02) {
                parts.push(format!("port={port}"));
            }
            if let Some(disabled) = msg.get_bool(STD_DISABLED) {
                parts.push(format!("disabled={}", if disabled { "yes" } else { "no" }));
            }
            let cleared_m6 = msg
                .get_u32_array(0x00FF_0014)
                .map(|a| a.iter().any(|v| v & 0x00FF_FFFF == 0x06))
                .unwrap_or(false);
            if let Some(arr) = msg.get_msg_array(0x06) {
                let mut cidrs = Vec::new();
                for sub in arr {
                    if let Some(ip_u32) = sub.get_u32(0x01) {
                        let mask_u32 = sub.get_u32(0x02).unwrap_or(0xFFFF_FFFF);
                        let pfx = u32::from(le_u32_to_ipv4(mask_u32)).leading_ones();
                        cidrs.push(format!("{}/{}", le_u32_to_ipv4(ip_u32), pfx));
                    } else if let Some(ip6) = sub.get_ip6(0x03) {
                        let pfx = sub.get_u32(0x04).unwrap_or(128).min(128);
                        cidrs.push(format!("{}/{}", std::net::Ipv6Addr::from(ip6), pfx));
                    }
                }
                parts.push(format!("address={}", cidrs.join(",")));
            } else if cleared_m6 {
                parts.push("address=".to_string());
            }
            if let Err(e) = guard.execute(&parts.join(" "), &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        STD_SUBSCRIBE | STD_UNSUBSCRIBE => base_reply(msg),
        _ => error_reply(msg, ERR_UNSUPPORTED, "Unsupported service command"),
    }
}

fn handle_terminal<B: SystemBackend + 'static>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    let target = msg.get_u32_array(SYS_FROM).unwrap_or(&[]).to_vec();
    match cmd {
        MEPTY_LOGIN => {
            let handle = session.next_terminal;
            session.next_terminal = session.next_terminal.wrapping_add(1).max(1);
            let banner = openros_cli::motd_banner(true).replace('\n', "\r\n");
            let prompt = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let raw_prompt = guard.prompt_for_context(&session.username, &[]);
                format!(
                    "{banner}\x1b[2mTab: complete, ?: help, Up/Down: history, '!cmd': shell.\x1b[0m\r\n\r\n{}",
                    openros_cli::format_colored_prompt(&raw_prompt)
                )
            };
            let prompt_bytes = prompt.into_bytes();
            let offset = prompt_bytes.len() as u32;
            let (rows, cols) = terminal_size_from_msg(msg)
                .unwrap_or((TERMINAL_DEFAULT_ROWS, TERMINAL_DEFAULT_COLS));
            session.terminals.insert(
                handle,
                TerminalChannel {
                    target: target.clone(),
                    line_buf: String::new(),
                    offset,
                    ctx: Vec::new(),
                    vm: openros_script::ScriptVm::new(),
                    history: Vec::new(),
                    history_idx: None,
                    esc_state: 0,
                    active_stream: None,
                    pager: None,
                    pager_seq: Vec::new(),
                    rows,
                    cols,
                },
            );
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, handle);

            let mut ev = M2Message::new();
            ev.add_u32_array(SYS_TO, target);
            ev.add_u32_array(SYS_FROM, vec![76]);
            ev.add_u32(SYS_CMD, MEPTY_DATA);
            ev.add_u32(STD_ID, handle);
            ev.add_u32(0x03, 0);
            ev.add_raw(0x02, prompt_bytes);

            vec![rep, ev]
        }
        MEPTY_DATA => {
            let Some(handle) = msg.get_u32(STD_ID) else {
                return vec![error_reply(msg, ERR_NO_ITEM, "Unknown terminal")];
            };
            let input = msg.get_raw(0x02).unwrap_or(&[]);
            let Some(chan) = session.terminals.get_mut(&handle) else {
                return vec![error_reply(msg, ERR_NO_ITEM, "Unknown terminal")];
            };

            let redraw_line = |out: &mut Vec<u8>, prompt: &str, line: &str, ctx: &[String]| {
                out.extend_from_slice(b"\r\x1b[K");
                out.extend_from_slice(openros_cli::format_colored_prompt(prompt).as_bytes());
                out.extend_from_slice(openros_cli::highlight_routeros_line(line, ctx).as_bytes());
            };

            let mut out_bytes = Vec::new();
            let mut utf8_buf: Vec<u8> = Vec::new();
            for &b in input {
                // Long output is waiting on a key: Space/Enter/arrows/D/Q drive the pager.
                if let Some(pager) = chan.pager.as_mut() {
                    use openros_cli::pager::{PagerKey, parse_key};
                    let key = if chan.pager_seq.is_empty() {
                        if b == 0x1B {
                            chan.pager_seq.push(b);
                            None
                        } else {
                            Some(parse_key(&[b]))
                        }
                    } else {
                        chan.pager_seq.push(b);
                        let seq = &chan.pager_seq;
                        if seq.len() == 2 && seq[1] != b'[' && seq[1] != b'O' {
                            Some(PagerKey::Quit) // Esc followed by another key
                        } else if seq.len() >= 3 && (b == b'~' || b.is_ascii_alphabetic()) {
                            Some(parse_key(seq))
                        } else if seq.len() > 6 {
                            Some(PagerKey::Ignore)
                        } else {
                            None
                        }
                    };
                    if let Some(key) = key {
                        chan.pager_seq.clear();
                        let step = pager.key(key);
                        out_bytes.extend_from_slice(step.out.replace('\n', "\r\n").as_bytes());
                        if step.done {
                            chan.pager = None;
                            let guard = engine.lock().expect("engine mutex poisoned");
                            let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
                            out_bytes.extend_from_slice(
                                openros_cli::format_colored_prompt(&prompt).as_bytes(),
                            );
                        }
                    }
                    continue;
                }
                // If a live-streaming command is currently running, only Ctrl+C interrupts it
                if chan.active_stream.is_some() {
                    if b == 0x03 {
                        if let Some(s) = chan.active_stream.take() {
                            s.stop();
                        }
                        let guard = engine.lock().expect("engine mutex poisoned");
                        let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
                        out_bytes.extend_from_slice(b"^C\r\n");
                        out_bytes.extend_from_slice(
                            openros_cli::format_colored_prompt(&prompt).as_bytes(),
                        );
                    }
                    continue;
                }
                // Handle ANSI CSI escape sequences (Up/Down arrow history)
                if chan.esc_state == 1 {
                    chan.esc_state = if b == b'[' { 2 } else { 0 };
                    continue;
                }
                if chan.esc_state == 2 {
                    chan.esc_state = 0;
                    match b {
                        b'A' => {
                            // Up arrow: older history entry
                            if !chan.history.is_empty() {
                                let next_idx = match chan.history_idx {
                                    None => chan.history.len() - 1,
                                    Some(i) => i.saturating_sub(1),
                                };
                                chan.history_idx = Some(next_idx);
                                chan.line_buf = chan.history[next_idx].clone();
                                let prompt = {
                                    let guard = engine.lock().expect("engine mutex poisoned");
                                    guard.prompt_for_context(&session.username, &chan.ctx)
                                };
                                redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                            }
                        }
                        b'B' => {
                            // Down arrow: newer history entry
                            if let Some(i) = chan.history_idx {
                                if i + 1 < chan.history.len() {
                                    chan.history_idx = Some(i + 1);
                                    chan.line_buf = chan.history[i + 1].clone();
                                } else {
                                    chan.history_idx = None;
                                    chan.line_buf.clear();
                                }
                                let prompt = {
                                    let guard = engine.lock().expect("engine mutex poisoned");
                                    guard.prompt_for_context(&session.username, &chan.ctx)
                                };
                                redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                match b {
                    0x1B => {
                        chan.esc_state = 1;
                    }
                    b'\t' => {
                        let (prompt, ifaces) = {
                            let guard = engine.lock().expect("engine mutex poisoned");
                            let p = guard.prompt_for_context(&session.username, &chan.ctx);
                            let ifs = guard
                                .backend()
                                .list_interfaces()
                                .into_iter()
                                .map(|i| i.name)
                                .collect::<Vec<_>>();
                            (p, ifs)
                        };
                        let (start, cands) = openros_cli::complete_line_with_context(
                            &chan.line_buf,
                            &chan.ctx,
                            &ifaces,
                        );
                        if cands.len() == 1 {
                            let repl = &cands[0];
                            chan.line_buf.truncate(start);
                            chan.line_buf.push_str(repl);
                            if !repl.ends_with('=') && !repl.ends_with('/') {
                                chan.line_buf.push(' ');
                            }
                            redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                        } else if cands.len() > 1 {
                            let lcp = openros_cli::longest_common_prefix(&cands);
                            if lcp.len() > chan.line_buf.len().saturating_sub(start) {
                                chan.line_buf.truncate(start);
                                chan.line_buf.push_str(&lcp);
                            }
                            out_bytes.extend_from_slice(b"\r\n");
                            out_bytes.extend_from_slice(
                                openros_cli::format_completion_columns(&cands).as_bytes(),
                            );
                            redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                        } else {
                            out_bytes.push(0x07); // bell
                        }
                    }
                    b'?' if chan.line_buf.trim().is_empty() => {
                        out_bytes.extend_from_slice(b"?\r\n");
                        let mut guard = engine.lock().expect("engine mutex poisoned");
                        if let Ok(out) = openros_script::execute_cli_line(
                            &mut chan.vm,
                            &mut guard,
                            &mut chan.ctx,
                            "?",
                            &session.username,
                        ) {
                            out_bytes.extend_from_slice(out.text.replace('\n', "\r\n").as_bytes());
                        }
                        let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
                        redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                    }
                    b'\r' | b'\n' => {
                        out_bytes.extend_from_slice(b"\r\n");
                        let cmd_line = std::mem::take(&mut chan.line_buf);
                        chan.history_idx = None;
                        let trimmed = cmd_line.trim();
                        if !trimmed.is_empty()
                            && chan.history.last().map(String::as_str) != Some(trimmed)
                        {
                            chan.history.push(trimmed.to_string());
                            if chan.history.len() > 200 {
                                chan.history.remove(0);
                            }
                        }
                        let is_mock = {
                            let guard = engine.lock().expect("engine mutex poisoned");
                            guard.backend().backend_name() == "mock"
                        };
                        if !is_mock
                            && let Some(action) =
                                openros_engine::packages::parse_update_stream_action(
                                    trimmed, &chan.ctx,
                                )
                            // Without the right, the engine answers with its refusal instead.
                            && (action == "check"
                                || engine
                                    .lock()
                                    .expect("engine mutex poisoned")
                                    .actor_has_policy(&session.username, openros_auth::Policy::Policy))
                        {
                            let (paths, mut st) = {
                                let guard = engine.lock().expect("engine mutex poisoned");
                                (guard.package_paths(), guard.package_update_state())
                            };
                            let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
                            let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                            let cancel_thr = Arc::clone(&cancel);
                            let eng = Arc::clone(engine);
                            let user = session.username.clone();
                            std::thread::spawn(move || {
                                let mut last_sent = String::new();
                                let mut on_progress =
                                    |s: &openros_engine::packages::PackageUpdateState| {
                                        if s.status != last_sent {
                                            last_sent = s.status.clone();
                                            let _ = tx.send(
                                                format!("  status: {}\r\n", s.status).into_bytes(),
                                            );
                                            let mut g = eng.lock().expect("engine mutex poisoned");
                                            let _ = g.save_package_update_state(s);
                                        }
                                    };
                                if action == "check" {
                                    match openros_engine::packages::check_for_updates_with_progress(
                                        &mut st,
                                        &mut on_progress,
                                    ) {
                                        Ok(_) => {
                                            let _ = tx.send(
                                                format!(
                                                    "  installed-version: {}\r\n     latest-version: {}\r\n",
                                                    st.installed_version, st.latest_version
                                                )
                                                .into_bytes(),
                                            );
                                        }
                                        Err(e) => {
                                            let _ = tx.send(
                                                format!("\x1b[1;31merror:\x1b[0m {e}\r\n")
                                                    .into_bytes(),
                                            );
                                        }
                                    }
                                } else {
                                    let auto_install = action == "install";
                                    let res =
                                        openros_engine::packages::download_update_with_progress(
                                            &paths,
                                            &mut st,
                                            Some(&cancel_thr),
                                            &mut on_progress,
                                        );
                                    let mut g = eng.lock().expect("engine mutex poisoned");
                                    let _ = g.save_package_update_state(&st);
                                    match res {
                                        Ok(p) if auto_install => {
                                            let _ = tx.send(
                                                format!("staged: {}\r\n", p.display()).into_bytes(),
                                            );
                                            match g.execute("/system package update install", &user)
                                            {
                                                Ok(out) => {
                                                    let _ = tx.send(
                                                        out.text.replace('\n', "\r\n").into_bytes(),
                                                    );
                                                }
                                                Err(e) => {
                                                    let _ = tx.send(
                                                        format!("\x1b[1;31merror:\x1b[0m {e}\r\n")
                                                            .into_bytes(),
                                                    );
                                                }
                                            }
                                        }
                                        Ok(p) => {
                                            let _ = tx.send(
                                                format!("staged: {}\r\n", p.display()).into_bytes(),
                                            );
                                        }
                                        Err(e) => {
                                            let _ = tx.send(
                                                format!("\x1b[1;31merror:\x1b[0m {e}\r\n")
                                                    .into_bytes(),
                                            );
                                        }
                                    }
                                }
                            });
                            chan.active_stream = Some(TerminalStream::from_rx(rx, cancel));
                            continue;
                        }
                        if !is_mock
                            && let Some((program, args)) =
                                openros_cli::parse_streaming_command(trimmed, &chan.ctx)
                        {
                            // OR-20 & OR-21: Enforce RBAC before spawning terminal streaming commands.
                            let allowed_stream = {
                                let guard = engine.lock().expect("engine mutex poisoned");
                                if program == "sh" {
                                    guard.actor_has_policy(
                                        &session.username,
                                        openros_auth::Policy::Write,
                                    ) && guard.actor_has_policy(
                                        &session.username,
                                        openros_auth::Policy::Policy,
                                    )
                                } else {
                                    let needs_write =
                                        matches!(program.as_str(), "iperf3" | "openros-pkg");
                                    guard.actor_has_policy(
                                        &session.username,
                                        openros_auth::Policy::Read,
                                    ) && (!needs_write
                                        || guard.actor_has_policy(
                                            &session.username,
                                            openros_auth::Policy::Write,
                                        ))
                                }
                            };
                            if !allowed_stream {
                                out_bytes.extend_from_slice(
                                    b"\x1b[1;31merror:\x1b[0m not enough permissions\r\n",
                                );
                                let prompt = {
                                    let guard = engine.lock().expect("engine mutex poisoned");
                                    guard.prompt_for_context(&session.username, &chan.ctx)
                                };
                                out_bytes.extend_from_slice(
                                    openros_cli::format_colored_prompt(&prompt).as_bytes(),
                                );
                                continue;
                            }
                            match TerminalStream::spawn(&program, &args) {
                                Ok(stream) => {
                                    chan.active_stream = Some(stream);
                                    continue;
                                }
                                Err(err) => {
                                    out_bytes.extend_from_slice(
                                        format!("\x1b[1;31merror:\x1b[0m {err}\r\n").as_bytes(),
                                    );
                                }
                            }
                        }
                        let mut guard = engine.lock().expect("engine mutex poisoned");
                        let mut paging_started = false;
                        if !trimmed.is_empty() {
                            let (exec_line, paging) = openros_cli::split_without_paging(trimmed);
                            match openros_script::execute_cli_line(
                                &mut chan.vm,
                                &mut guard,
                                &mut chan.ctx,
                                &exec_line,
                                &session.username,
                            ) {
                                Ok(out) => {
                                    let pager = if paging {
                                        openros_cli::pager::Pager::new(
                                            &out.text, chan.rows, chan.cols,
                                        )
                                    } else {
                                        None
                                    };
                                    if let Some(pager) = pager {
                                        let step = pager.begin();
                                        out_bytes.extend_from_slice(
                                            step.out.replace('\n', "\r\n").as_bytes(),
                                        );
                                        chan.pager = Some(pager);
                                        paging_started = true;
                                    } else {
                                        out_bytes.extend_from_slice(
                                            out.text.replace('\n', "\r\n").as_bytes(),
                                        );
                                    }
                                }
                                Err(err) => {
                                    out_bytes.extend_from_slice(
                                        format!("\x1b[1;31merror:\x1b[0m {err}\r\n").as_bytes(),
                                    );
                                }
                            }
                        }
                        if !paging_started {
                            let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
                            out_bytes.extend_from_slice(
                                openros_cli::format_colored_prompt(&prompt).as_bytes(),
                            );
                        }
                    }
                    0x08 | 0x7F => {
                        if chan.line_buf.pop().is_some() {
                            let prompt = {
                                let guard = engine.lock().expect("engine mutex poisoned");
                                guard.prompt_for_context(&session.username, &chan.ctx)
                            };
                            redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                        }
                    }
                    0x15 => {
                        // Ctrl+U: clear current input line
                        chan.line_buf.clear();
                        let prompt = {
                            let guard = engine.lock().expect("engine mutex poisoned");
                            guard.prompt_for_context(&session.username, &chan.ctx)
                        };
                        redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                    }
                    0x0C => {
                        // Ctrl+L: clear screen and redraw prompt
                        out_bytes.extend_from_slice(b"\x1b[2J\x1b[H");
                        let prompt = {
                            let guard = engine.lock().expect("engine mutex poisoned");
                            guard.prompt_for_context(&session.username, &chan.ctx)
                        };
                        redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                    }
                    0x03 => {
                        chan.line_buf.clear();
                        chan.history_idx = None;
                        let guard = engine.lock().expect("engine mutex poisoned");
                        let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
                        out_bytes.extend_from_slice(b"^C\r\n");
                        out_bytes.extend_from_slice(
                            openros_cli::format_colored_prompt(&prompt).as_bytes(),
                        );
                    }
                    c if (0x20..=0x7E).contains(&c) => {
                        utf8_buf.clear();
                        // OR-52: Cap line_buf to 4 KiB and out_bytes to 128 KiB to prevent O(N^2) frame amplification.
                        if chan.line_buf.len() < 4096 {
                            chan.line_buf.push(c as char);
                        }
                        if out_bytes.len() < 128 * 1024 {
                            let prompt = {
                                let guard = engine.lock().expect("engine mutex poisoned");
                                guard.prompt_for_context(&session.username, &chan.ctx)
                            };
                            redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                        }
                    }
                    c if c >= 0x80 => {
                        // [B-05] Accept multi-byte UTF-8 characters (e.g., Café, passwords, comments)
                        utf8_buf.push(c);
                        if let Ok(s) = std::str::from_utf8(&utf8_buf) {
                            if chan.line_buf.len() + s.len() <= 4096 {
                                chan.line_buf.push_str(s);
                            }
                            utf8_buf.clear();
                            let prompt = {
                                let guard = engine.lock().expect("engine mutex poisoned");
                                guard.prompt_for_context(&session.username, &chan.ctx)
                            };
                            redraw_line(&mut out_bytes, &prompt, &chan.line_buf, &chan.ctx);
                        } else if utf8_buf.len() >= 4 {
                            utf8_buf.clear();
                        }
                    }
                    _ => {
                        utf8_buf.clear();
                    }
                }
            }

            if out_bytes.is_empty() {
                return Vec::new();
            }
            // [B-04] Chunk terminal output into <=32 KB M2 frames so ciphertext never overflows u16
            const MEPTY_CHUNK_MAX: usize = 32_768;
            let mut events = Vec::new();
            for chunk in out_bytes.chunks(MEPTY_CHUNK_MAX) {
                let send_offset = chan.offset;
                chan.offset = chan.offset.wrapping_add(chunk.len() as u32);
                let mut ev = M2Message::new();
                ev.add_u32_array(SYS_TO, chan.target.clone());
                ev.add_u32_array(SYS_FROM, vec![76]);
                ev.add_u32(SYS_CMD, MEPTY_DATA);
                ev.add_u32(STD_ID, handle);
                ev.add_u32(0x03, send_offset);
                ev.add_raw(0x02, chunk.to_vec());
                events.push(ev);
            }
            events
        }
        MEPTY_RESIZE => {
            if let Some(handle) = msg.get_u32(STD_ID)
                && let Some(chan) = session.terminals.get_mut(&handle)
                && let Some((rows, cols)) = terminal_size_from_msg(msg)
            {
                chan.rows = rows;
                chan.cols = cols;
            }
            Vec::new()
        }
        MEPTY_LOGOUT => {
            if let Some(handle) = msg.get_u32(STD_ID)
                && let Some(chan) = session.terminals.remove(&handle)
                && let Some(s) = chan.active_stream
            {
                s.stop();
            }
            Vec::new()
        }
        _ => vec![error_reply(
            msg,
            ERR_UNSUPPORTED,
            "Unsupported terminal action",
        )],
    }
}

fn drain_terminal_streams<B: SystemBackend>(
    session: &mut SessionState,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Vec<M2Message> {
    let mut events = Vec::new();
    if session.terminals.is_empty() || !session_is_active(session, engine) {
        return events;
    }
    for (&handle, chan) in &mut session.terminals {
        let mut out_bytes = Vec::new();
        let mut finished = false;
        if let Some(stream) = &chan.active_stream {
            loop {
                match stream.rx.try_recv() {
                    Ok(chunk) => {
                        let mut prev = 0u8;
                        for &b in &chunk {
                            if b == b'\n' && prev != b'\r' {
                                out_bytes.extend_from_slice(b"\r\n");
                            } else {
                                out_bytes.push(b);
                            }
                            prev = b;
                        }
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        finished = true;
                        break;
                    }
                }
            }
        }
        if finished {
            if let Some(s) = chan.active_stream.take() {
                s.reap();
            }
            let guard = engine.lock().expect("engine mutex poisoned");
            let prompt = guard.prompt_for_context(&session.username, &chan.ctx);
            out_bytes.extend_from_slice(openros_cli::format_colored_prompt(&prompt).as_bytes());
        }
        if !out_bytes.is_empty() {
            const MEPTY_CHUNK_MAX: usize = 32_768;
            for chunk in out_bytes.chunks(MEPTY_CHUNK_MAX) {
                let send_offset = chan.offset;
                chan.offset = chan.offset.wrapping_add(chunk.len() as u32);
                let mut ev = M2Message::new();
                ev.add_u32_array(SYS_TO, chan.target.clone());
                ev.add_u32_array(SYS_FROM, vec![76]);
                ev.add_u32(SYS_CMD, MEPTY_DATA);
                ev.add_u32(STD_ID, handle);
                ev.add_u32(0x03, send_offset);
                ev.add_raw(0x02, chunk.to_vec());
                events.push(ev);
            }
        }
    }
    events
}

fn handle_safemode_buttons<B: SystemBackend>(
    session: &SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    let mut guard = engine.lock().expect("engine mutex poisoned");
    match cmd {
        0x80001 => {
            if let Err(e) = guard.execute("/undo", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        0x80002 => {
            if let Err(e) = guard.execute("/redo", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        0x80003 => {
            if let Err(e) = guard.execute("safe-mode take", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, 1);
            rep
        }
        0x80004 => {
            if let Err(e) = guard.execute("safe-mode rollback", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        0x80005 => {
            if let Err(e) = guard.execute("safe-mode release", &session.username) {
                return error_reply(msg, ERR_FAILED, &e);
            }
            base_reply(msg)
        }
        0x80006 => {
            let mut rep = base_reply(msg);
            if guard.safe_mode_active() {
                rep.add_u32_array(0xE8, vec![2, 1, 0, 1]);
                rep.add_u32(STD_ID, 1);
                rep.add_string(STD_NAME, &session.username);
            }
            rep
        }
        _ => base_reply(msg),
    }
}

// ---------------------------------------------------------------------------
// Minimal WinBox GUI menu file transfer ([2, 2]) with pure-Rust CRC32 + GZIP
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Embedded modular RouterOS 7.24.8 WinBox 4 GUI descriptors (`*.jg.gz`) in strict dependency order.
/// `roteros.jg` MUST be listed first so generic maps (`iface`, `route`, `file`, `file2`, `ppp`, `snoop`)
/// are registered before package modules (`wave2`, `wlan6`, `ppp`, ...) inherit from them in `CMap::parse`.
const GUI_MODULES: &[(&str, &[u8])] = &[
    ("roteros", include_bytes!("gui/roteros.jg.gz")),
    ("wave2", include_bytes!("gui/wave2.jg.gz")),
    ("userman5", include_bytes!("gui/userman5.jg.gz")),
    ("wlan6", include_bytes!("gui/wlan6.jg.gz")),
    ("ppp", include_bytes!("gui/ppp.jg.gz")),
    ("oflow", include_bytes!("gui/oflow.jg.gz")),
    ("dhcp", include_bytes!("gui/dhcp.jg.gz")),
    ("hotspot", include_bytes!("gui/hotspot.jg.gz")),
    ("secure", include_bytes!("gui/secure.jg.gz")),
    ("ipv6", include_bytes!("gui/ipv6.jg.gz")),
    ("gps", include_bytes!("gui/gps.jg.gz")),
    ("ups", include_bytes!("gui/ups.jg.gz")),
    ("tr069", include_bytes!("gui/tr069.jg.gz")),
    ("iot", include_bytes!("gui/iot.jg.gz")),
    ("advtool", include_bytes!("gui/advtool.jg.gz")),
    ("dude", include_bytes!("gui/dude.jg.gz")),
    ("container", include_bytes!("gui/container.jg.gz")),
    ("tailscale", include_bytes!("gui/tailscale.jg.gz")),
];

fn gui_files() -> &'static BTreeMap<String, Vec<u8>> {
    static CACHE: OnceLock<BTreeMap<String, Vec<u8>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut files = BTreeMap::new();
        files.insert("skins/.json".into(), b"{}".to_vec());
        let mut listing = String::new();
        for &(module, gz) in GUI_MODULES {
            let hash = Sha256::digest(gz);
            let token: String = hash[..6].iter().map(|b| format!("{b:02x}")).collect();
            let name = format!("{module}.jg");
            let unique = format!("{module}-{token}.jg");
            listing.push_str(&format!(
                "{{ crc: {}, size: {}, name: \"{name}\", unique: \"{unique}\", version: \"7.3\" }},\n",
                crc32(gz),
                gz.len()
            ));
            for alias in [
                name.clone(),
                unique.clone(),
                format!("{name}.gz"),
                format!("{unique}.gz"),
            ] {
                files.insert(alias, gz.to_vec());
            }
        }
        files.insert("list".into(), listing.into_bytes());
        files
    })
}

fn handle_gui_transfer<B: SystemBackend>(
    session: &mut SessionState,
    msg: &M2Message,
    cmd: u32,
    engine: &Arc<Mutex<Engine<B>>>,
) -> M2Message {
    use std::io::Write;
    match cmd {
        // Upload: Open destination file in /rw/files
        1 => {
            let raw_path = msg.get_text(0x01).or_else(|| {
                msg.fields.iter().find_map(|(_, v)| match v {
                    crate::m2::M2Value::Str(s) if !s.is_empty() => Some(s.clone()),
                    _ => None,
                })
            });
            let Some(raw_path) = raw_path else {
                return error_reply(msg, ERR_FAILED, "missing upload filename");
            };
            let clean_path = raw_path.replace('\\', "/");
            let Some(fname_os) =
                std::path::Path::new(clean_path.trim_start_matches('/')).file_name()
            else {
                return error_reply(msg, ERR_FAILED, "invalid upload filename");
            };
            let fname = fname_os.to_string_lossy().to_string();
            if fname.is_empty() || fname == "." || fname == ".." {
                return error_reply(msg, ERR_FAILED, "invalid upload filename");
            }
            if session.uploads.len() >= 16 {
                return error_reply(msg, ERR_FAILED, "too many open uploads");
            }
            let (dir, can_upload) = {
                let guard = engine.lock().expect("engine mutex poisoned");
                let ok = guard.actor_has_policy(&session.username, openros_auth::Policy::Write)
                    && guard.actor_has_policy(&session.username, openros_auth::Policy::Ftp);
                (guard.files_dir().to_path_buf(), ok)
            };
            if !can_upload {
                return error_reply(
                    msg,
                    ERR_FAILED,
                    "not enough permissions (requires ftp and write)",
                );
            }
            if let Err(e) = std::fs::create_dir_all(&dir) {
                return error_reply(msg, ERR_FAILED, &format!("cannot create files dir: {e}"));
            }
            let final_path = dir.join(&fname);
            let part_path = dir.join(format!(".{fname}.upload.part"));
            let file = match std::fs::File::create(&part_path) {
                Ok(f) => f,
                Err(e) => {
                    return error_reply(
                        msg,
                        ERR_FAILED,
                        &format!("cannot open destination file: {e}"),
                    );
                }
            };
            let expected_size = msg.get_u64(0x02).unwrap_or(0);
            let handle = session.next_download;
            session.next_download = session.next_download.wrapping_add(1).max(1);
            session.uploads.insert(
                handle,
                UploadTransfer {
                    file,
                    part_path,
                    final_path,
                    file_name: fname,
                    expected_size,
                    bytes_written: 0,
                },
            );
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, handle);
            rep
        }
        // Upload: Write chunk bytes directly to disk
        2 => {
            let handle = msg.get_u32(STD_ID).or_else(|| {
                if session.uploads.len() == 1 {
                    session.uploads.keys().next().copied()
                } else {
                    None
                }
            });
            let Some(handle) = handle else {
                return error_reply(msg, ERR_NO_ITEM, "unknown upload session id");
            };
            let chunk: &[u8] = msg
                .get_raw(0x03)
                .or_else(|| {
                    msg.fields.iter().find_map(|(_, v)| match v {
                        crate::m2::M2Value::Raw(b) => Some(b.as_slice()),
                        _ => None,
                    })
                })
                .unwrap_or(&[]);
            let eof_flag = msg.get_bool(0x04) == Some(true);
            let should_finalize = {
                let Some(up) = session.uploads.get_mut(&handle) else {
                    return error_reply(msg, ERR_NO_ITEM, "unknown upload session id");
                };
                if !chunk.is_empty() {
                    if let Err(e) = up.file.write_all(chunk) {
                        let failed = session.uploads.remove(&handle);
                        if let Some(u) = failed {
                            u.abort();
                        }
                        return error_reply(msg, ERR_FAILED, &format!("write failed: {e}"));
                    }
                    up.bytes_written = up.bytes_written.saturating_add(chunk.len() as u64);
                }
                eof_flag || (up.expected_size > 0 && up.bytes_written >= up.expected_size)
            };
            if should_finalize && let Some(up) = session.uploads.remove(&handle) {
                match up.finalize() {
                    Ok((fname, sz)) => {
                        if let Ok(mut g) = engine.lock() {
                            g.record_log(
                                "winbox,info",
                                format!(
                                    "{} uploaded file '{}' ({} bytes)",
                                    session.username, fname, sz
                                ),
                            );
                        }
                    }
                    Err(e) => {
                        return error_reply(
                            msg,
                            ERR_FAILED,
                            &format!("finalize upload failed: {e}"),
                        );
                    }
                }
            }
            base_reply(msg)
        }
        // Download: Open GUI asset (cmd=7) or user file from /rw/files (cmd=3)
        7 | 3 => {
            let Some(raw_path) = msg.get_text(0x01) else {
                return error_reply(msg, ERR_FAILED, "cannot open source file");
            };
            let path = raw_path.trim_start_matches('/');
            let files = gui_files();
            let data = if let Some(d) = files.get(path) {
                d.clone()
            } else if cmd == 3 {
                // OR-06 & OR-34: Require `Policy::Ftp` to download files from /rw/files, and
                // additionally require `Policy::Sensitive` for backup/export/key files.
                let safe_name = std::path::Path::new(path).file_name();
                let is_sensitive_file = safe_name
                    .and_then(|n| n.to_str())
                    .map(|n| n.to_ascii_lowercase())
                    .is_some_and(|n| {
                        n.ends_with(".backup")
                            || n.ends_with(".rsc")
                            || n.ends_with(".key")
                            || n.ends_with(".pem")
                    });
                let (dir, can_download) = {
                    let guard = engine.lock().expect("engine mutex poisoned");
                    let has_ftp =
                        guard.actor_has_policy(&session.username, openros_auth::Policy::Ftp);
                    let has_sens = !is_sensitive_file
                        || guard
                            .actor_has_policy(&session.username, openros_auth::Policy::Sensitive);
                    (guard.files_dir().to_path_buf(), has_ftp && has_sens)
                };
                if !can_download {
                    return error_reply(
                        msg,
                        ERR_FAILED,
                        "not enough permissions (requires ftp/sensitive)",
                    );
                }
                if let Some(fname) = safe_name
                    && let Ok(bytes) = std::fs::read(dir.join(fname))
                {
                    // A backup is still a backup under another name.
                    if openros_backup::is_backup_data(&bytes)
                        && !engine
                            .lock()
                            .expect("engine mutex poisoned")
                            .actor_has_policy(&session.username, openros_auth::Policy::Sensitive)
                    {
                        return error_reply(
                            msg,
                            ERR_FAILED,
                            "not enough permissions (requires sensitive)",
                        );
                    }
                    bytes
                } else {
                    return error_reply(msg, ERR_NO_ITEM, "cannot open source file");
                }
            } else {
                return error_reply(msg, ERR_FAILED, "cannot open source file");
            };
            if session.downloads.len() >= 64 {
                return error_reply(msg, ERR_FAILED, "too many open downloads");
            }
            let handle = session.next_download;
            session.next_download = session.next_download.wrapping_add(1).max(1);
            let len = data.len() as u32;
            session.downloads.insert(handle, (data, 0));
            let mut rep = base_reply(msg);
            rep.add_u32(STD_ID, handle);
            rep.add_u32(0x02, len);
            rep
        }
        // Download: Read next chunk
        4 => {
            let Some(handle) = msg.get_u32(STD_ID) else {
                return error_reply(msg, ERR_NO_ITEM, "unknown session id");
            };
            let req_size = msg.get_u32(0x02).unwrap_or(32768).clamp(1, 32768) as usize;
            let Some((data, pos)) = session.downloads.get_mut(&handle) else {
                return error_reply(msg, ERR_NO_ITEM, "unknown session id");
            };
            let end = (*pos + req_size).min(data.len());
            let chunk = data[*pos..end].to_vec();
            *pos = end;
            let eof = *pos >= data.len();
            if eof {
                session.downloads.remove(&handle);
            }
            let mut rep = base_reply(msg);
            rep.add_bool(0x04, eof);
            rep.add_raw(0x03, chunk);
            rep
        }
        // Close / Finish transfer (download or upload)
        5 | 6 => {
            let handle = msg.get_u32(STD_ID).or_else(|| {
                if session.uploads.len() == 1 {
                    session.uploads.keys().next().copied()
                } else {
                    None
                }
            });
            if let Some(h) = handle {
                session.downloads.remove(&h);
                if let Some(up) = session.uploads.remove(&h) {
                    let complete = up.expected_size == 0 || up.bytes_written >= up.expected_size;
                    if (cmd == 5 || cmd == 6) && complete && up.bytes_written > 0 {
                        if let Ok((fname, sz)) = up.finalize()
                            && let Ok(mut g) = engine.lock()
                        {
                            g.record_log(
                                "winbox,info",
                                format!(
                                    "{} uploaded file '{}' ({} bytes)",
                                    session.username, fname, sz
                                ),
                            );
                        }
                    } else {
                        up.abort();
                    }
                }
            }
            base_reply(msg)
        }
        _ => base_reply(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_filter_chain_dropdown_lists_rule_and_bgp_chains() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        {
            let mut g = engine.lock().unwrap();
            let mut rule = BTreeMap::new();
            rule.insert("chain".to_string(), "RTBH-IN".to_string());
            rule.insert("rule".to_string(), "set blackhole yes; accept;".to_string());
            g.add_generic_entry("routing/filter/rule", rule).unwrap();
            let mut conn = BTreeMap::new();
            conn.insert("name".to_string(), "peer1".to_string());
            conn.insert("input-filter".to_string(), "RTBH-IN".to_string());
            conn.insert("output-filter".to_string(), "export-out".to_string());
            g.add_generic_entry("routing/bgp/connection", conn).unwrap();
        }
        let mut session = SessionState::new("admin".into());
        let mut req = M2Message::new();
        req.add_u32_array(SYS_TO, vec![44, 80]);
        req.add_u32(SYS_CMD, STD_LIST);
        let rep = dispatch_message(&mut session, &req, &engine);
        let mut names = Vec::new();
        for (_, v) in &rep[0].fields {
            if let crate::m2::M2Value::MsgArray(arr) = v {
                names.extend(arr.iter().filter_map(|m| m.get_text(STD_NAME)));
            }
        }
        names.sort();
        assert_eq!(names, vec!["RTBH-IN".to_string(), "export-out".to_string()]);
    }

    #[test]
    fn license_probe_returns_valid_license_item() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());
        let mut get = M2Message::new();
        get.add_u32_array(SYS_TO, vec![65]);
        get.add_u32(SYS_CMD, STD_GET);
        let rep = dispatch_message(&mut session, &get, &engine)
            .pop()
            .expect("license get reply");
        assert!(rep.get_u32(SYS_ERRNO).is_none());
        let sid = openros_engine::system_software_id();
        assert_eq!(rep.get_text(0x01).as_deref(), Some(sid.as_str()));
        assert_eq!(rep.get_text(0x0C).as_deref(), Some(sid.as_str()));
        assert_eq!(rep.get_u32(0x04), Some(6));

        let mut list = M2Message::new();
        list.add_u32_array(SYS_TO, vec![65]);
        list.add_u32(SYS_CMD, STD_LIST);
        let list_rep = dispatch_message(&mut session, &list, &engine)
            .pop()
            .expect("license list reply");
        assert_eq!(list_rep.get_u32(STD_COUNT), Some(0));
    }

    fn terminal_text(events: &[M2Message]) -> String {
        events
            .iter()
            .filter_map(|m| m.get_raw(0x02))
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect()
    }

    #[test]
    fn terminal_pager_pauses_long_output_and_follows_keys() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());
        let mut login = M2Message::new();
        login.add_u32_array(SYS_TO, vec![76]);
        login.add_u32_array(SYS_FROM, vec![0, 1]);
        login.add_u32(SYS_CMD, MEPTY_LOGIN);
        let handle = dispatch_message(&mut session, &login, &engine)[0]
            .get_u32(STD_ID)
            .unwrap();
        session.terminals.get_mut(&handle).unwrap().rows = 5;

        let mut press = |bytes: &[u8]| -> String {
            let mut m = M2Message::new();
            m.add_u32_array(SYS_TO, vec![76]);
            m.add_u32_array(SYS_FROM, vec![0, 1]);
            m.add_u32(SYS_CMD, MEPTY_DATA);
            m.add_u32(STD_ID, handle);
            m.add_raw(0x02, bytes.to_vec());
            terminal_text(&dispatch_message(&mut session, &m, &engine))
        };

        let paged = press(b"/system resource print\r");
        // The output stops on the pager prompt, with no new CLI prompt after it.
        assert!(
            paged.ends_with(openros_cli::pager::PAGER_PROMPT),
            "{paged:?}"
        );
        // Enter and Down scroll one line, and the pager keeps the terminal until it ends.
        assert!(press(b"\r").contains(openros_cli::pager::PAGER_PROMPT));
        assert!(press(b"\x1b[B").contains(openros_cli::pager::PAGER_PROMPT));
        // Typing while paging is not added to the command line.
        let ignored = press(b"x");
        assert!(
            ignored.contains(openros_cli::pager::PAGER_PROMPT),
            "{ignored:?}"
        );
        let quit = press(b"q");
        assert!(quit.contains("[admin@"), "prompt returns after Q: {quit:?}");
        assert!(!quit.contains(openros_cli::pager::PAGER_PROMPT));

        // D dumps the rest, and `without-paging` skips the pager.
        press(b"/system resource print\r");
        let dumped = press(b"d");
        assert!(dumped.contains("[admin@") && !dumped.contains(openros_cli::pager::PAGER_PROMPT));
        let plain = press(b"/system resource print without-paging\r");
        assert!(
            !plain.contains(openros_cli::pager::PAGER_PROMPT),
            "{plain:?}"
        );
        assert!(plain.contains("[admin@"));
    }

    #[test]
    fn terminal_size_is_read_from_small_numeric_fields_only() {
        let mut m = M2Message::new();
        m.add_u32_array(SYS_TO, vec![76]);
        m.add_u32(STD_ID, 1);
        m.add_u32(0x05, 120);
        m.add_u32(0x06, 40);
        assert_eq!(terminal_size_from_msg(&m), Some((40, 120)));
        // Pixel sizes and a lone value are not a size.
        let mut px = M2Message::new();
        px.add_u32(0x05, 1024);
        px.add_u32(0x06, 768);
        assert_eq!(terminal_size_from_msg(&px), None);
        let mut one = M2Message::new();
        one.add_u32(0x05, 80);
        assert_eq!(terminal_size_from_msg(&one), None);
    }

    #[test]
    fn large_tables_are_polled_less_often_but_edits_show_at_once() {
        assert_eq!(table_poll_pause(Duration::from_millis(5)), None);
        assert_eq!(
            table_poll_pause(Duration::from_millis(400)),
            Some(Duration::from_secs(8))
        );
        assert_eq!(
            table_poll_pause(Duration::from_secs(9)),
            Some(Duration::from_secs(30))
        );

        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());
        let path = vec![44, 21];
        session
            .subscriptions
            .insert((path.clone(), vec![0, 72]), BTreeMap::new());
        session
            .table_poll_after
            .insert(path.clone(), Instant::now() + Duration::from_secs(30));
        engine
            .lock()
            .unwrap()
            .execute(
                "/ip route add dst-address=203.0.113.0/24 gateway=198.51.100.1",
                "admin",
            )
            .unwrap();
        assert!(collect_subscription_events(&mut session, &engine).is_empty());
        session.table_poll_after.remove(&path);
        assert_eq!(collect_subscription_events(&mut session, &engine).len(), 1);
        assert!(collect_subscription_events(&mut session, &engine).is_empty());
    }

    #[test]
    fn large_lists_are_sent_one_page_per_request() {
        let mut session = SessionState::new("admin".into());
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let request = |reqid: u32, cursor: Option<u32>| {
            let mut m = M2Message::new();
            m.add_u32_array(SYS_TO, vec![44, 21]);
            m.add_u32_array(SYS_FROM, vec![0, 72]);
            m.add_u32(SYS_CMD, STD_LIST);
            m.add_u32(SYS_REQID, reqid);
            match cursor {
                Some(c) => m.add_u32(STD_CURSOR, c),
                None => m.add_u32(STD_LIMIT, 10_000),
            };
            m
        };
        for i in 0..1200u32 {
            engine
                .lock()
                .unwrap()
                .execute(
                    &format!(
                        "/ip route add dst-address=198.18.{}.{}/32 blackhole=yes",
                        i / 256,
                        i % 256
                    ),
                    "admin",
                )
                .unwrap();
        }
        let expected = engine.lock().unwrap().backend().list_routes().len();

        let mut ids = std::collections::BTreeSet::new();
        let (mut cursor, mut pages) = (None, 0);
        loop {
            pages += 1;
            let reqid = 100 + pages;
            let replies = dispatch_paged(&mut session, &request(reqid, cursor), &engine);
            assert_eq!(replies.len(), 1, "WinBox keeps only one reply per request");
            let rep = &replies[0];
            assert_eq!(rep.get_u32(SYS_REQID), Some(reqid));
            assert!(rep.encode().len() < 60_000);
            for o in rep.get_msg_array(STD_OBJECTS).unwrap() {
                assert!(ids.insert(o.get_u32(STD_ID).unwrap()));
            }
            cursor = rep.get_u32(STD_CURSOR);
            assert_eq!(rep.get_bool(STD_FINISHED) == Some(true), cursor.is_none());
            if cursor.is_none() {
                break;
            }
        }
        assert!(pages > 2);
        assert_eq!(ids.len(), expected);
        assert!(session.pending_lists.is_empty());

        // Lists that are opened and never read on do not pile up.
        for i in 0..10 {
            dispatch_paged(&mut session, &request(i, None), &engine);
        }
        assert_eq!(session.pending_lists.len(), MAX_PENDING_LISTS);

        // A cursor only works for the table it came from, and an unknown one ends the list.
        let token = *session.pending_lists.keys().next().unwrap();
        let mut other = request(1, Some(token));
        other.fields.retain(|(k, _)| *k != (SYS_TO & 0x00FF_FFFF));
        other.add_u32_array(SYS_TO, vec![20, 1]);
        for m in [other, request(2, Some(LIST_TOKEN_BASE + 999))] {
            let rep = dispatch_paged(&mut session, &m, &engine).remove(0);
            assert!(rep.get_msg_array(STD_OBJECTS).unwrap().is_empty());
            assert_eq!(rep.get_bool(STD_FINISHED), Some(true));
        }
    }

    #[test]
    fn route_kind_matches_winbox_protocol_letters() {
        assert_eq!(route_kind_code("bgp", true), 8);
        assert_eq!(route_kind_code("connect", true), 2);
        assert_eq!(route_kind_code("dhcp", true), 10);
        assert_eq!(route_kind_code("ospf", true), 6);
        assert_eq!(route_kind_code("rip", true), 4);
        assert_eq!(route_kind_code("static", false), 3);
        // Routes configured through OpenROS have no protocol label and stay static.
        assert_eq!(route_kind_code("", false), 3);
        // Unknown dynamic origins are plain dynamic, not "connected".
        assert_eq!(route_kind_code("dynamic", true), 1);
    }

    use crate::ecsrp5::{
        ec_add, ec_mul, ec_neg, gen_stream_keys, generator_g, lift_x, password_validator_priv,
        redp1, to_montgomery,
    };
    use num_bigint::BigUint;
    use openros_sys::MockBackend;

    #[test]
    fn winbox_end_to_end_ec_srp5_login_services_and_terminal() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("testpass123")));
        let creds = Arc::new(Mutex::new(WinboxCredentials::with_admin_password(
            "testpass123",
        )));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(serve_listener(listener, engine, auth, creds));

        let mut stream = TcpStream::connect(addr).await.unwrap();

        // Client EC-SRP5 stage 0
        let a_bytes = [0x44u8; 32];
        let a_int = BigUint::from_bytes_be(&a_bytes);
        let w_a_pt = ec_mul(&a_int, &generator_g()).unwrap();
        let (x_w_a, x_w_a_par) = to_montgomery(&w_a_pt);

        let mut s0_body = b"admin\0".to_vec();
        s0_body.extend_from_slice(&x_w_a);
        s0_body.push(x_w_a_par);
        send_handshake_packet(&mut stream, &s0_body).await.unwrap();

        let s0_rep = read_handshake_packet(&mut stream).await.unwrap();
        assert_eq!(s0_rep.len(), 49);
        let x_w_b = &s0_rep[..32];
        let x_w_b_par = s0_rep[32];
        let salt = &s0_rep[33..49];

        // Client EC-SRP5 stage 1
        let i_priv = password_validator_priv("admin", "testpass123", salt);
        let i_int = BigUint::from_bytes_be(&i_priv);
        let (xg_cli, _) = to_montgomery(&ec_mul(&i_int, &generator_g()).unwrap());
        let w_b_pt = lift_x(&BigUint::from_bytes_be(x_w_b), x_w_b_par).unwrap();
        let mask_pt = redp1(&xg_cli, 0);
        let pub_b = ec_add(Some(&w_b_pt), Some(&ec_neg(&mask_pt))).unwrap();

        let mut j_h = Sha256::new();
        j_h.update(x_w_a);
        j_h.update(x_w_b);
        let j: [u8; 32] = j_h.finalize().into();
        let exp = &a_int + BigUint::from_bytes_be(&j) * &i_int;
        let (z_cli, _) = to_montgomery(&ec_mul(&exp, &pub_b).unwrap());

        let mut cc_h = Sha256::new();
        cc_h.update(j);
        cc_h.update(z_cli);
        let client_cc: [u8; 32] = cc_h.finalize().into();
        send_handshake_packet(&mut stream, &client_cc).await.unwrap();

        let srv_cc = read_handshake_packet(&mut stream).await.unwrap();
        assert_eq!(srv_cc.len(), 32);

        let cli_secret: [u8; 32] = Sha256::digest(z_cli).into();
        let cli_keys = gen_stream_keys(false, &cli_secret);

        // Send encrypted M2 request: [68, 1] STD_LIST (/ip service)
        let mut req = M2Message::new();
        req.add_u32_array(SYS_TO, vec![68, 1]);
        req.add_u32_array(SYS_FROM, vec![0, 1]);
        req.add_u32(SYS_CMD, STD_LIST);
        req.add_u32(SYS_REQID, 1);

        let iv = [0x55u8; 16];
        let wire = encrypt_wire(&cli_keys.tx_aes, &cli_keys.tx_hmac, &iv, &req.encode());
        stream.write_all(&wire).await.unwrap();

        let rep_payload = read_encrypted_frame(&mut stream).await.unwrap();
        let rep_plain = decrypt_frame(&cli_keys.rx_aes, &cli_keys.rx_hmac, &rep_payload).unwrap();
        let rep = M2Message::parse(&rep_plain).unwrap();
        let has_winbox_8291 = rep.fields.iter().any(|(k, v)| {
            *k == (STD_OBJECTS & 0x00FF_FFFF)
                && matches!(v, m2::M2Value::MsgArray(arr) if arr.iter().any(|row| row.get_str(0x01) == Some("winbox") && row.get_u32(0x02) == Some(8291)))
        });
        assert!(has_winbox_8291, "expected winbox service on port 8291 in reply");

        srv_task.abort();
        });
    }

    #[test]
    fn gui_files_lists_roteros_first_and_all_modules() {
        let files = gui_files();
        let list_txt = std::str::from_utf8(files.get("list").expect("list")).unwrap();
        let lines: Vec<&str> = list_txt.lines().collect();
        assert_eq!(lines.len(), GUI_MODULES.len());
        assert!(
            lines[0].contains("name: \"roteros.jg\""),
            "roteros.jg must be first so generic maps precede inherit maps: {}",
            lines[0]
        );
        for &(module, _) in GUI_MODULES {
            let gz = files.get(&format!("{module}.jg")).expect("module present");
            assert_eq!(&gz[..2], &[0x1f, 0x8b], "{module}.jg must be gzipped");
        }
        assert_eq!(
            files.get("skins/.json").map(Vec::as_slice),
            Some(&b"{}"[..])
        );
    }

    #[test]
    fn winbox_subscriptions_counters_remove_move_and_ping_work() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
            let auth = Arc::new(Mutex::new(AuthStore::with_admin_password("testpass123")));
            let creds = Arc::new(Mutex::new(WinboxCredentials::with_admin_password(
                "testpass123",
            )));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_task = tokio::spawn(serve_listener(listener, engine, auth, creds));

            let mut stream = TcpStream::connect(addr).await.unwrap();
            let a_int = BigUint::from_bytes_be(&[0x33u8; 32]);
            let (x_w_a, x_w_a_par) = to_montgomery(&ec_mul(&a_int, &generator_g()).unwrap());
            let mut s0_body = b"admin\0".to_vec();
            s0_body.extend_from_slice(&x_w_a);
            s0_body.push(x_w_a_par);
            send_handshake_packet(&mut stream, &s0_body).await.unwrap();
            let s0_rep = read_handshake_packet(&mut stream).await.unwrap();
            let i_int = BigUint::from_bytes_be(&password_validator_priv(
                "admin",
                "testpass123",
                &s0_rep[33..49],
            ));
            let (xg_cli, _) = to_montgomery(&ec_mul(&i_int, &generator_g()).unwrap());
            let w_b_pt = lift_x(&BigUint::from_bytes_be(&s0_rep[..32]), s0_rep[32]).unwrap();
            let pub_b = ec_add(Some(&w_b_pt), Some(&ec_neg(&redp1(&xg_cli, 0)))).unwrap();
            let mut j_h = Sha256::new();
            j_h.update(x_w_a);
            j_h.update(&s0_rep[..32]);
            let j: [u8; 32] = j_h.finalize().into();
            let (z_cli, _) = to_montgomery(&ec_mul(&(&a_int + BigUint::from_bytes_be(&j) * &i_int), &pub_b).unwrap());
            let mut cc_h = Sha256::new();
            cc_h.update(j);
            cc_h.update(z_cli);
            let client_cc: [u8; 32] = cc_h.finalize().into();
            send_handshake_packet(&mut stream, &client_cc).await.unwrap();
            let _ = read_handshake_packet(&mut stream).await.unwrap();
            let cli_secret: [u8; 32] = Sha256::digest(z_cli).into();
            let cli_keys = gen_stream_keys(false, &cli_secret);

            async fn send_m2(stream: &mut TcpStream, keys: &StreamKeys, msg: &M2Message) {
                let wire = encrypt_wire(&keys.tx_aes, &keys.tx_hmac, &[0x77u8; 16], &msg.encode());
                stream.write_all(&wire).await.unwrap();
            }
            async fn recv_m2(stream: &mut TcpStream, keys: &StreamKeys) -> M2Message {
                let payload = read_encrypted_frame(stream).await.unwrap();
                let plain = decrypt_frame(&keys.rx_aes, &keys.rx_hmac, &payload).unwrap();
                M2Message::parse(&plain).unwrap()
            }

            // 1. Subscribe to NAT table [20, 5]
            let mut sub = M2Message::new();
            sub.add_u32_array(SYS_TO, vec![20, 5]);
            sub.add_u32_array(SYS_FROM, vec![0, 50]);
            sub.add_u32(SYS_CMD, STD_SUBSCRIBE);
            sub.add_u32(SYS_REQID, 1);
            send_m2(&mut stream, &cli_keys, &sub).await;
            let _ = recv_m2(&mut stream, &cli_keys).await;

            // 2. Add a masquerade NAT rule -> expect reply + immediate SYS_TYPE=1 push with q2710/q2711
            let mut add = M2Message::new();
            add.add_u32_array(SYS_TO, vec![20, 5]);
            add.add_u32_array(SYS_FROM, vec![0, 50]);
            add.add_u32(SYS_CMD, STD_ADD);
            add.add_u32(SYS_REQID, 2);
            add.add_string(0x27, "srcnat");
            add.add_u32(0x28, 21); // masquerade
            send_m2(&mut stream, &cli_keys, &add).await;
            let add_rep = recv_m2(&mut stream, &cli_keys).await;
            let rule_id = add_rep.get_u32(STD_ID).expect("rule id returned");
            let push_add = recv_m2(&mut stream, &cli_keys).await;
            assert_eq!(push_add.get_u32(SYS_TYPE), Some(1));
            assert_eq!(push_add.get_u32(STD_COUNT), Some(1));

            // 3. Remove NAT rule -> expect reply with STD_ID + immediate SYS_TYPE=1 push with STD_DEAD=1
            let mut rem = M2Message::new();
            rem.add_u32_array(SYS_TO, vec![20, 5]);
            rem.add_u32_array(SYS_FROM, vec![0, 50]);
            rem.add_u32(SYS_CMD, STD_REMOVE);
            rem.add_u32(SYS_REQID, 3);
            rem.add_u32(STD_ID, rule_id);
            send_m2(&mut stream, &cli_keys, &rem).await;
            let rem_rep = recv_m2(&mut stream, &cli_keys).await;
            assert_eq!(rem_rep.get_u32(STD_ID), Some(rule_id));
            let push_del = recv_m2(&mut stream, &cli_keys).await;
            assert_eq!(push_del.get_u32(SYS_TYPE), Some(1));
            assert_eq!(push_del.get_u32(STD_COUNT), Some(0));
            let has_dead = push_del.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if arr.iter().any(|o| o.get_u32(STD_ID) == Some(rule_id) && o.get_u32(STD_DEAD) == Some(1)))
            });
            assert!(has_dead, "expected STD_DEAD=1 push event on remove");

            // 4. Interfaces [20, 0] includes live Tx/Rx traffic fields (0x100D3/0x100D4/0x100FC/0x100FD)
            let mut if_req = M2Message::new();
            if_req.add_u32_array(SYS_TO, vec![20, 0]);
            if_req.add_u32_array(SYS_FROM, vec![0, 51]);
            if_req.add_u32(SYS_CMD, STD_LIST);
            if_req.add_u32(SYS_REQID, 4);
            send_m2(&mut stream, &cli_keys, &if_req).await;
            let if_rep = recv_m2(&mut stream, &cli_keys).await;
            let has_traffic = if_rep.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if !arr.is_empty() && arr[0].fields.iter().any(|(fk, _)| *fk == 0x100D4))
            });
            assert!(has_traffic, "expected Tx/Rx traffic counters on [20,0]");

            // 5. Tools -> Ping [22] START + CANCEL
            let mut addr_sub = M2Message::new();
            addr_sub.add_u32(0xFEFF1F, 1);
            addr_sub.add_u32(0xFEFF20, ipv4_to_le_u32(Ipv4Addr::LOCALHOST));
            let mut ping_start = M2Message::new();
            ping_start.add_u32_array(SYS_TO, vec![22]);
            ping_start.add_u32_array(SYS_FROM, vec![0, 52]);
            ping_start.add_u32(SYS_CMD, STD_START);
            ping_start.add_u32(SYS_REQID, 5);
            ping_start.add_msg(0x16, addr_sub);
            ping_start.add_u32(0x11, 2);
            send_m2(&mut stream, &cli_keys, &ping_start).await;
            let ping_rep = recv_m2(&mut stream, &cli_keys).await;
            let task_id = ping_rep.get_u32(STD_ID).expect("ping task id");
            let mut ping_cancel = M2Message::new();
            ping_cancel.add_u32_array(SYS_TO, vec![22]);
            ping_cancel.add_u32_array(SYS_FROM, vec![0, 52]);
            ping_cancel.add_u32(SYS_CMD, STD_CANCEL);
            ping_cancel.add_u32(SYS_REQID, 6);
            ping_cancel.add_u32(STD_ID, task_id);
            send_m2(&mut stream, &cli_keys, &ping_cancel).await;
            let _ = recv_m2(&mut stream, &cli_keys).await;

            srv_task.abort();
        });
    }

    #[test]
    #[ignore]
    fn winbox_live_qemu_probe() {
        let addr = std::env::var("WINBOX_ADDR").unwrap_or_else(|_| "127.0.0.1:18296".into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let mut stream = TcpStream::connect(&addr).await.expect("connect to QEMU WinBox");
            let a_int = BigUint::from_bytes_be(&[0x29u8; 32]);
            let (x_w_a, x_w_a_par) = to_montgomery(&ec_mul(&a_int, &generator_g()).unwrap());
            let mut s0_body = b"admin\0".to_vec();
            s0_body.extend_from_slice(&x_w_a);
            s0_body.push(x_w_a_par);
            send_handshake_packet(&mut stream, &s0_body).await.unwrap();
            let s0_rep = read_handshake_packet(&mut stream).await.unwrap();
            let i_int = BigUint::from_bytes_be(&password_validator_priv("admin", "", &s0_rep[33..49]));
            let (xg_cli, _) = to_montgomery(&ec_mul(&i_int, &generator_g()).unwrap());
            let w_b_pt = lift_x(&BigUint::from_bytes_be(&s0_rep[..32]), s0_rep[32]).unwrap();
            let pub_b = ec_add(Some(&w_b_pt), Some(&ec_neg(&redp1(&xg_cli, 0)))).unwrap();
            let mut j_h = Sha256::new();
            j_h.update(x_w_a);
            j_h.update(&s0_rep[..32]);
            let j: [u8; 32] = j_h.finalize().into();
            let (z_cli, _) = to_montgomery(
                &ec_mul(&(&a_int + BigUint::from_bytes_be(&j) * &i_int), &pub_b).unwrap(),
            );
            let mut cc_h = Sha256::new();
            cc_h.update(j);
            cc_h.update(z_cli);
            let client_cc: [u8; 32] = cc_h.finalize().into();
            send_handshake_packet(&mut stream, &client_cc).await.unwrap();
            let _ = read_handshake_packet(&mut stream).await.unwrap();
            let cli_secret: [u8; 32] = Sha256::digest(z_cli).into();
            let cli_keys = gen_stream_keys(false, &cli_secret);

            async fn send_m2(stream: &mut TcpStream, keys: &StreamKeys, msg: &M2Message) {
                let wire = encrypt_wire(&keys.tx_aes, &keys.tx_hmac, &[0x66u8; 16], &msg.encode());
                stream.write_all(&wire).await.unwrap();
            }
            async fn recv_req(stream: &mut TcpStream, keys: &StreamKeys, req_id: u32) -> M2Message {
                loop {
                    let payload = read_encrypted_frame(stream).await.unwrap();
                    let plain = decrypt_frame(&keys.rx_aes, &keys.rx_hmac, &payload).unwrap();
                    let m = M2Message::parse(&plain).unwrap();
                    if m.get_u32(SYS_REQID) == Some(req_id) {
                        return m;
                    }
                }
            }
            async fn recv_push(stream: &mut TcpStream, keys: &StreamKeys) -> M2Message {
                loop {
                    let payload = read_encrypted_frame(stream).await.unwrap();
                    let plain = decrypt_frame(&keys.rx_aes, &keys.rx_hmac, &payload).unwrap();
                    let m = M2Message::parse(&plain).unwrap();
                    if m.get_u32(SYS_TYPE) == Some(1) {
                        return m;
                    }
                }
            }

            // 1. [20,0] Interfaces: clean list + real non-zero rx_bytes/tx_bytes + Reset Traffic Counters
            let mut req = M2Message::new();
            req.add_u32_array(SYS_TO, vec![20, 0]);
            req.add_u32_array(SYS_FROM, vec![0, 10]);
            req.add_u32(SYS_CMD, STD_LIST);
            req.add_u32(SYS_REQID, 1);
            send_m2(&mut stream, &cli_keys, &req).await;
            let if_rep = recv_req(&mut stream, &cli_keys, 1).await;
            let objs = if_rep.fields.iter().find_map(|(k, v)| {
                if *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && let m2::M2Value::MsgArray(arr) = v
                {
                    Some(arr.clone())
                } else {
                    None
                }
            }).expect("interface list");
            let names: Vec<String> = objs.iter().filter_map(|o| o.get_text(STD_NAME)).collect();
            assert!(names.contains(&"ether1".to_string()), "missing ether1: {names:?}");
            assert!(!names.contains(&"gre0".to_string()), "kernel stub gre0 leaked: {names:?}");
            let ether1 = objs.iter().find(|o| o.get_text(STD_NAME).as_deref() == Some("ether1")).unwrap();
            assert_eq!(ether1.get_bool(0x03F3), Some(true), "expected ether1 autoneg=true");
            assert_eq!(ether1.get_u32(0x044D), Some(1), "expected ether1 autoneg status=done (1)");
            assert!(ether1.get_u32(0x044E).unwrap_or(0) >= 1, "expected ether1 link rate");
            assert_eq!(ether1.get_bool(0x044F), Some(true), "expected ether1 full-duplex=true");
            let rx_b = ether1.fields.iter().find_map(|(k, v)| match v {
                m2::M2Value::U64(n) if *k == 0x100FC => Some(*n),
                _ => None,
            }).unwrap_or(0);
            assert!(rx_b > 0, "expected live non-zero rx_bytes on ether1");

            // 2. [20,5] Subscribe -> Add NAT -> Push -> Counters q2710/q2711 -> Reset -> Remove -> STD_DEAD=1 push
            let mut sub = M2Message::new();
            sub.add_u32_array(SYS_TO, vec![20, 5]);
            sub.add_u32_array(SYS_FROM, vec![0, 20]);
            sub.add_u32(SYS_CMD, STD_SUBSCRIBE);
            sub.add_u32(SYS_REQID, 2);
            send_m2(&mut stream, &cli_keys, &sub).await;
            let _ = recv_req(&mut stream, &cli_keys, 2).await;

            let mut add = M2Message::new();
            add.add_u32_array(SYS_TO, vec![20, 5]);
            add.add_u32_array(SYS_FROM, vec![0, 20]);
            add.add_u32(SYS_CMD, STD_ADD);
            add.add_u32(SYS_REQID, 3);
            add.add_string(0x27, "srcnat");
            add.add_u32(0x28, 21);
            send_m2(&mut stream, &cli_keys, &add).await;
            let add_rep = recv_req(&mut stream, &cli_keys, 3).await;
            let rid = add_rep.get_u32(STD_ID).expect("nat rule id");
            let push_add = recv_push(&mut stream, &cli_keys).await;
            let has_q2710 = push_add.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if arr.iter().any(|o| o.fields.iter().any(|(fk, _)| *fk == 0x2710)))
            });
            assert!(has_q2710, "expected q2710 Bytes counter in NAT push");

            let mut rst = M2Message::new();
            rst.add_u32_array(SYS_TO, vec![20, 5]);
            rst.add_u32_array(SYS_FROM, vec![0, 20]);
            rst.add_u32(SYS_CMD, 2);
            rst.add_u32(SYS_REQID, 4);
            rst.add_u32(STD_ID, rid);
            send_m2(&mut stream, &cli_keys, &rst).await;
            let _ = recv_req(&mut stream, &cli_keys, 4).await;

            let mut rem = M2Message::new();
            rem.add_u32_array(SYS_TO, vec![20, 5]);
            rem.add_u32_array(SYS_FROM, vec![0, 20]);
            rem.add_u32(SYS_CMD, STD_REMOVE);
            rem.add_u32(SYS_REQID, 5);
            rem.add_u32(STD_ID, rid);
            send_m2(&mut stream, &cli_keys, &rem).await;
            let rem_rep = recv_req(&mut stream, &cli_keys, 5).await;
            assert_eq!(rem_rep.get_u32(STD_ID), Some(rid));
            let push_del = recv_push(&mut stream, &cli_keys).await;
            let has_dead = push_del.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if arr.iter().any(|o| o.get_u32(STD_ID) == Some(rid) && o.get_u32(STD_DEAD) == Some(1)))
            });
            assert!(has_dead, "expected STD_DEAD=1 push on NAT remove");

            // 3. [22] Tools -> Ping live ICMP replies
            let mut addr_m = M2Message::new();
            addr_m.add_u32(0xFEFF1F, 1);
            addr_m.add_u32(0xFEFF20, ipv4_to_le_u32(Ipv4Addr::LOCALHOST));
            let mut ps = M2Message::new();
            ps.add_u32_array(SYS_TO, vec![22]);
            ps.add_u32_array(SYS_FROM, vec![0, 30]);
            ps.add_u32(SYS_CMD, STD_START);
            ps.add_u32(SYS_REQID, 6);
            ps.add_msg(0x16, addr_m);
            ps.add_u32(0x11, 2);
            ps.add_u32(0x02, 250);
            send_m2(&mut stream, &cli_keys, &ps).await;
            let ps_rep = recv_req(&mut stream, &cli_keys, 6).await;
            let tid = ps_rep.get_u32(STD_ID).expect("ping task id");
            tokio::time::sleep(Duration::from_millis(900)).await;
            let mut pl = M2Message::new();
            pl.add_u32_array(SYS_TO, vec![22]);
            pl.add_u32_array(SYS_FROM, vec![0, 30]);
            pl.add_u32(SYS_CMD, STD_LIST);
            pl.add_u32(SYS_REQID, 7);
            pl.add_u32(STD_ID, tid);
            send_m2(&mut stream, &cli_keys, &pl).await;
            let pl_rep = recv_req(&mut stream, &cli_keys, 7).await;
            let ping_rows = pl_rep.fields.iter().find_map(|(k, v)| {
                if *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && let m2::M2Value::MsgArray(arr) = v
                {
                    Some(arr.clone())
                } else {
                    None
                }
            }).unwrap_or_default();
            assert!(!ping_rows.is_empty(), "expected live ICMP ping rows from [22]");
            assert!(ping_rows[0].get_u32(0x07).is_some(), "expected RTT us in ping row");

            // 4. [20, 101] built-in 'main' VRF & [14, 2] DNS Settings roundtrip
            let mut vrf_req = M2Message::new();
            vrf_req.add_u32_array(SYS_TO, vec![20, 101]);
            vrf_req.add_u32_array(SYS_FROM, vec![0, 31]);
            vrf_req.add_u32(SYS_CMD, STD_LIST);
            vrf_req.add_u32(SYS_REQID, 8);
            send_m2(&mut stream, &cli_keys, &vrf_req).await;
            let vrf_rep = recv_req(&mut stream, &cli_keys, 8).await;
            let has_main_vrf = vrf_rep.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if arr.iter().any(|o| o.get_u32(STD_ID) == Some(1) && o.get_text(STD_NAME).as_deref() == Some("main")))
            });
            assert!(has_main_vrf, "expected built-in 'main' VRF id=1 in [20,101]");

            let mut dns_srv = M2Message::new();
            dns_srv.add_u32(0xFEFF1F, 1);
            dns_srv.add_u32(0xFEFF20, ipv4_to_le_u32(Ipv4Addr::new(1, 1, 1, 1)));
            let mut dns_set = M2Message::new();
            dns_set.add_u32_array(SYS_TO, vec![14, 2]);
            dns_set.add_u32_array(SYS_FROM, vec![0, 32]);
            dns_set.add_u32(SYS_CMD, STD_ITEM_SET);
            dns_set.add_u32(SYS_REQID, 9);
            dns_set.add_msg_array(0x0A, vec![dns_srv]);
            dns_set.add_bool(0x03, true);
            send_m2(&mut stream, &cli_keys, &dns_set).await;
            let _ = recv_req(&mut stream, &cli_keys, 9).await;

            let mut dns_get = M2Message::new();
            dns_get.add_u32_array(SYS_TO, vec![14, 2]);
            dns_get.add_u32_array(SYS_FROM, vec![0, 32]);
            dns_get.add_u32(SYS_CMD, STD_ITEM_GET);
            dns_get.add_u32(SYS_REQID, 10);
            send_m2(&mut stream, &cli_keys, &dns_get).await;
            let dns_rep = recv_req(&mut stream, &cli_keys, 10).await;
            assert_eq!(dns_rep.get_u32(0x16), Some(1), "DNS VRF must default to main (1)");
            assert_eq!(dns_rep.get_bool(0x03), Some(true), "DNS allow-remote-requests must persist");

            // 5. Resources -> Hardware [6,2], CPU [24,2] LIST, IRQ [20,57], RPS [20,58], NTP [47,1]/[47,2]
            for (rid_n, path, label) in [
                (11u32, vec![6, 2], "Hardware"),
                (12, vec![24, 2], "CPU"),
                (13, vec![20, 57], "IRQ"),
                (14, vec![20, 58], "RPS"),
            ] {
                let mut r = M2Message::new();
                r.add_u32_array(SYS_TO, path);
                r.add_u32_array(SYS_FROM, vec![0, 40]);
                r.add_u32(SYS_CMD, STD_LIST);
                r.add_u32(SYS_REQID, rid_n);
                send_m2(&mut stream, &cli_keys, &r).await;
                let rep = recv_req(&mut stream, &cli_keys, rid_n).await;
                let cnt = rep.get_u32(STD_COUNT).unwrap_or(0);
                assert!(cnt > 0, "expected non-empty {label} list in WinBox 4");
            }

            let mut ntp_srv = M2Message::new();
            ntp_srv.add_u32(0xFEFF1F, 0);
            ntp_srv.add_string(0xFEFF26, "pool.ntp.org");
            let mut ntp_set = M2Message::new();
            ntp_set.add_u32_array(SYS_TO, vec![47, 1]);
            ntp_set.add_u32_array(SYS_FROM, vec![0, 41]);
            ntp_set.add_u32(SYS_CMD, STD_ITEM_SET);
            ntp_set.add_u32(SYS_REQID, 15);
            ntp_set.add_bool(0x04, true);
            ntp_set.add_msg_array(0x0D, vec![ntp_srv]);
            send_m2(&mut stream, &cli_keys, &ntp_set).await;
            let _ = recv_req(&mut stream, &cli_keys, 15).await;

            let mut ntp_get = M2Message::new();
            ntp_get.add_u32_array(SYS_TO, vec![47, 1]);
            ntp_get.add_u32_array(SYS_FROM, vec![0, 41]);
            ntp_get.add_u32(SYS_CMD, STD_ITEM_GET);
            ntp_get.add_u32(SYS_REQID, 16);
            send_m2(&mut stream, &cli_keys, &ntp_get).await;
            let ntp_rep = recv_req(&mut stream, &cli_keys, 16).await;
            assert_eq!(ntp_rep.get_bool(0x04), Some(true), "NTP enabled must persist");
            assert_eq!(ntp_rep.get_u32(0x14), Some(1), "NTP VRF must default to main (1)");
            let has_ntp_srv = ntp_rep.fields.iter().any(|(k, v)| {
                *k == 0x0D && matches!(v, m2::M2Value::MsgArray(arr) if !arr.is_empty())
            });
            assert!(has_ntp_srv, "NTP servers Md must persist pool.ntp.org");

            // 6. Bridge [20,0] edit (vlan-filtering/pvid), Bridge Port [16,2] edit, Bridge VLAN [16,13] add/set/remove, VLAN [20,0] add/edit
            let mut br_add = M2Message::new();
            br_add.add_u32_array(SYS_TO, vec![20, 0]);
            br_add.add_u32_array(SYS_FROM, vec![0, 42]);
            br_add.add_u32(SYS_CMD, STD_ADD);
            br_add.add_u32(SYS_REQID, 17);
            br_add.add_u32(0x10001, 12);
            br_add.add_string(0x10006, "br-wbtest");
            send_m2(&mut stream, &cli_keys, &br_add).await;
            let br_add_rep = recv_req(&mut stream, &cli_keys, 17).await;
            let br_id = br_add_rep.get_u32(STD_ID).expect("bridge add STD_ID");
            assert!(br_add_rep.get_u32(SYS_ERRNO).is_none(), "bridge add error");

            let mut br_set = M2Message::new();
            br_set.add_u32_array(SYS_TO, vec![20, 0]);
            br_set.add_u32_array(SYS_FROM, vec![0, 42]);
            br_set.add_u32(SYS_CMD, STD_SET);
            br_set.add_u32(SYS_REQID, 18);
            br_set.add_u32(STD_ID, br_id);
            br_set.add_bool(0x006A, true); // vlan-filtering=yes
            br_set.add_u32(0x006B, 10); // pvid=10
            send_m2(&mut stream, &cli_keys, &br_set).await;
            let br_set_rep = recv_req(&mut stream, &cli_keys, 18).await;
            assert!(
                br_set_rep.get_u32(SYS_ERRNO).is_none(),
                "bridge set must succeed without missing item index/id: {:?}",
                br_set_rep.get_text(SYS_ERRSTR)
            );

            let mut br_get = M2Message::new();
            br_get.add_u32_array(SYS_TO, vec![20, 0]);
            br_get.add_u32_array(SYS_FROM, vec![0, 42]);
            br_get.add_u32(SYS_CMD, STD_GET);
            br_get.add_u32(SYS_REQID, 19);
            br_get.add_u32(STD_ID, br_id);
            send_m2(&mut stream, &cli_keys, &br_get).await;
            let br_get_rep = recv_req(&mut stream, &cli_keys, 19).await;
            assert_eq!(br_get_rep.get_bool(0x006A), Some(true), "bridge vlan-filtering must persist");
            assert_eq!(br_get_rep.get_u32(0x006B), Some(10), "bridge pvid must persist");

            let mut vl_add = M2Message::new();
            vl_add.add_u32_array(SYS_TO, vec![20, 0]);
            vl_add.add_u32_array(SYS_FROM, vec![0, 42]);
            vl_add.add_u32(SYS_CMD, STD_ADD);
            vl_add.add_u32(SYS_REQID, 20);
            vl_add.add_u32(0x10001, 30);
            vl_add.add_string(0x10006, "vlan-wb10");
            vl_add.add_u32(0x07D1, 10);
            vl_add.add_u32(0x07D2, br_id);
            send_m2(&mut stream, &cli_keys, &vl_add).await;
            let vl_add_rep = recv_req(&mut stream, &cli_keys, 20).await;
            let vl_id = vl_add_rep.get_u32(STD_ID).expect("vlan add STD_ID");

            let mut vl_set = M2Message::new();
            vl_set.add_u32_array(SYS_TO, vec![20, 0]);
            vl_set.add_u32_array(SYS_FROM, vec![0, 42]);
            vl_set.add_u32(SYS_CMD, STD_SET);
            vl_set.add_u32(SYS_REQID, 21);
            vl_set.add_u32(STD_ID, vl_id);
            vl_set.add_u32(0x07D1, 20);
            send_m2(&mut stream, &cli_keys, &vl_set).await;
            let vl_set_rep = recv_req(&mut stream, &cli_keys, 21).await;
            assert!(
                vl_set_rep.get_u32(SYS_ERRNO).is_none(),
                "vlan set must succeed: {:?}",
                vl_set_rep.get_text(SYS_ERRSTR)
            );

            let mut vl_get = M2Message::new();
            vl_get.add_u32_array(SYS_TO, vec![20, 0]);
            vl_get.add_u32_array(SYS_FROM, vec![0, 42]);
            vl_get.add_u32(SYS_CMD, STD_GET);
            vl_get.add_u32(SYS_REQID, 22);
            vl_get.add_u32(STD_ID, vl_id);
            send_m2(&mut stream, &cli_keys, &vl_get).await;
            let vl_get_rep = recv_req(&mut stream, &cli_keys, 22).await;
            assert_eq!(vl_get_rep.get_u32(0x07D1), Some(20), "edited vlan-id must be 20");
            assert_eq!(vl_get_rep.get_u32(0x07D2), Some(br_id), "vlan parent must be br-wbtest");

            let mut bv_add = M2Message::new();
            bv_add.add_u32_array(SYS_TO, vec![16, 13]);
            bv_add.add_u32_array(SYS_FROM, vec![0, 43]);
            bv_add.add_u32(SYS_CMD, STD_ADD);
            bv_add.add_u32(SYS_REQID, 23);
            bv_add.add_u32(0x02, br_id);
            bv_add.add_u32_array(0x01, vec![20, 20]); // multinumberrange pair
            bv_add.add_u32_array(0x03, vec![br_id]);
            send_m2(&mut stream, &cli_keys, &bv_add).await;
            let bv_add_rep = recv_req(&mut stream, &cli_keys, 23).await;
            let bv_id = bv_add_rep.get_u32(STD_ID).expect("bridge vlan add STD_ID");

            let mut bv_set = M2Message::new();
            bv_set.add_u32_array(SYS_TO, vec![16, 13]);
            bv_set.add_u32_array(SYS_FROM, vec![0, 43]);
            bv_set.add_u32(SYS_CMD, STD_SET);
            bv_set.add_u32(SYS_REQID, 24);
            bv_set.add_u32(STD_ID, bv_id);
            bv_set.add_u32_array(0x01, vec![20, 25]);
            send_m2(&mut stream, &cli_keys, &bv_set).await;
            let bv_set_rep = recv_req(&mut stream, &cli_keys, 24).await;
            assert!(bv_set_rep.get_u32(SYS_ERRNO).is_none(), "bridge vlan set error");

            let mut bv_get = M2Message::new();
            bv_get.add_u32_array(SYS_TO, vec![16, 13]);
            bv_get.add_u32_array(SYS_FROM, vec![0, 43]);
            bv_get.add_u32(SYS_CMD, STD_GET);
            bv_get.add_u32(SYS_REQID, 25);
            bv_get.add_u32(STD_ID, bv_id);
            send_m2(&mut stream, &cli_keys, &bv_get).await;
            let bv_get_rep = recv_req(&mut stream, &cli_keys, 25).await;
            assert_eq!(bv_get_rep.get_u32_array(0x01), Some(&[20, 25][..]), "U1 must return [20, 25] pair");

            // Cleanup test bridge/vlan
            for (rid_n, path, target_id) in [
                (26u32, vec![16, 13], bv_id),
                (27, vec![20, 0], vl_id),
                (28, vec![20, 0], br_id),
            ] {
                let mut rm = M2Message::new();
                rm.add_u32_array(SYS_TO, path);
                rm.add_u32_array(SYS_FROM, vec![0, 43]);
                rm.add_u32(SYS_CMD, STD_REMOVE);
                rm.add_u32(SYS_REQID, rid_n);
                rm.add_u32(STD_ID, target_id);
                send_m2(&mut stream, &cli_keys, &rm).await;
                let _ = recv_req(&mut stream, &cli_keys, rid_n).await;
            }

            // 7. Log [3,3]/[3,4] non-zero IDs + STD_NEXT, Clock [24,7]/[24,0] Asia/Jakarta, DNS Cache [14,1] + Adlist [14,5], ARP [20,8] VRF main + Status
            let mut lt_req = M2Message::new();
            lt_req.add_u32_array(SYS_TO, vec![3, 3]);
            lt_req.add_u32_array(SYS_FROM, vec![0, 44]);
            lt_req.add_u32(SYS_CMD, STD_LIST);
            lt_req.add_u32(SYS_REQID, 29);
            send_m2(&mut stream, &cli_keys, &lt_req).await;
            let lt_rep = recv_req(&mut stream, &cli_keys, 29).await;
            let lt_ok = lt_rep.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if !arr.is_empty() && arr.iter().all(|o| o.get_u32(STD_ID).unwrap_or(0) > 0))
            });
            assert!(lt_ok, "Log topics [3,3] must all have non-zero STD_ID");

            let mut lg_req = M2Message::new();
            lg_req.add_u32_array(SYS_TO, vec![3, 4]);
            lg_req.add_u32_array(SYS_FROM, vec![0, 44]);
            lg_req.add_u32(SYS_CMD, STD_LIST);
            lg_req.add_u32(SYS_REQID, 30);
            send_m2(&mut stream, &cli_keys, &lg_req).await;
            let lg_rep = recv_req(&mut stream, &cli_keys, 30).await;
            let lg_ok = lg_rep.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if !arr.is_empty() && arr.iter().all(|o| o.get_u32(m2::STD_NEXT).is_some() && o.get_u32_array(0x04).is_some_and(|t| t.iter().all(|&x| x > 0))))
            });
            assert!(lg_ok, "Log entries [3,4] must carry STD_NEXT and non-zero topic IDs");

            let mut tz_req = M2Message::new();
            tz_req.add_u32_array(SYS_TO, vec![24, 7]);
            tz_req.add_u32_array(SYS_FROM, vec![0, 45]);
            tz_req.add_u32(SYS_CMD, STD_LIST);
            tz_req.add_u32(SYS_REQID, 31);
            send_m2(&mut stream, &cli_keys, &tz_req).await;
            let tz_rep = recv_req(&mut stream, &cli_keys, 31).await;
            assert!(tz_rep.get_u32(STD_COUNT).unwrap_or(0) > 20, "Timezone list [24,7] must be populated");

            let mut ck_set = M2Message::new();
            ck_set.add_u32_array(SYS_TO, vec![24, 0]);
            ck_set.add_u32_array(SYS_FROM, vec![0, 45]);
            ck_set.add_u32(SYS_CMD, STD_ITEM_SET);
            ck_set.add_u32(SYS_REQID, 32);
            ck_set.add_string(0x1A, "Asia/Jakarta");
            send_m2(&mut stream, &cli_keys, &ck_set).await;
            let _ = recv_req(&mut stream, &cli_keys, 32).await;

            let mut ck_get = M2Message::new();
            ck_get.add_u32_array(SYS_TO, vec![24, 0]);
            ck_get.add_u32_array(SYS_FROM, vec![0, 45]);
            ck_get.add_u32(SYS_CMD, STD_ITEM_GET);
            ck_get.add_u32(SYS_REQID, 33);
            send_m2(&mut stream, &cli_keys, &ck_get).await;
            let ck_rep = recv_req(&mut stream, &cli_keys, 33).await;
            assert_eq!(ck_rep.get_text(0x1A).as_deref(), Some("Asia/Jakarta"));
            assert_eq!(ck_rep.get_u32(0x1B), Some(25_200));

            let mut dc_req = M2Message::new();
            dc_req.add_u32_array(SYS_TO, vec![14, 1]);
            dc_req.add_u32_array(SYS_FROM, vec![0, 46]);
            dc_req.add_u32(SYS_CMD, STD_LIST);
            dc_req.add_u32(SYS_REQID, 34);
            send_m2(&mut stream, &cli_keys, &dc_req).await;
            let dc_rep = recv_req(&mut stream, &cli_keys, 34).await;
            assert!(dc_rep.get_u32(STD_COUNT).is_some(), "DNS Cache [14,1] must return list");

            let mut arp_req = M2Message::new();
            arp_req.add_u32_array(SYS_TO, vec![20, 8]);
            arp_req.add_u32_array(SYS_FROM, vec![0, 47]);
            arp_req.add_u32(SYS_CMD, STD_LIST);
            arp_req.add_u32(SYS_REQID, 35);
            send_m2(&mut stream, &cli_keys, &arp_req).await;
            let arp_rep = recv_req(&mut stream, &cli_keys, 35).await;
            let arp_ok = arp_rep.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if !arr.is_empty() && arr.iter().all(|o| o.get_u32(0x0A) == Some(1) && o.get_text(0x09).is_some()))
            });
            assert!(arp_ok, "ARP [20,8] entries must all have VRF=main (1) and Status (s9)");

            // 8. Addresses [20,1] VRF=main (u6=1), Routes [44,21] Dst prefix 0xFEFF25 + Routing Table u4f=1 + connected GW 0xFEFF22, Log Buffers [3,5] STD_NAME
            let mut addr_req = M2Message::new();
            addr_req.add_u32_array(SYS_TO, vec![20, 1]);
            addr_req.add_u32_array(SYS_FROM, vec![0, 48]);
            addr_req.add_u32(SYS_CMD, STD_LIST);
            addr_req.add_u32(SYS_REQID, 36);
            send_m2(&mut stream, &cli_keys, &addr_req).await;
            let addr_rep = recv_req(&mut stream, &cli_keys, 36).await;
            let addr_vrf_ok = addr_rep.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if !arr.is_empty() && arr.iter().all(|o| o.get_u32(0x06) == Some(1)))
            });
            assert!(addr_vrf_ok, "Addresses [20,1] must all have VRF=main (u6=1)");

            let mut rt_req = M2Message::new();
            rt_req.add_u32_array(SYS_TO, vec![44, 21]);
            rt_req.add_u32_array(SYS_FROM, vec![0, 49]);
            rt_req.add_u32(SYS_CMD, STD_LIST);
            rt_req.add_u32(SYS_REQID, 37);
            send_m2(&mut stream, &cli_keys, &rt_req).await;
            let rt_rep = recv_req(&mut stream, &cli_keys, 37).await;
            let rt_ok = rt_rep.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if !arr.is_empty()
                        && arr.iter().all(|o| o.get_u32(0x4F) == Some(1)
                            && o.get_msg(0x105).and_then(|m| m.get_u32(0xFEFF25)).is_some())
                        && arr.iter().any(|o| o.get_msg(0x10D).and_then(|m| m.get_u32(0xFEFF22)).is_some()))
            });
            assert!(rt_ok, "Routes [44,21] must have Routing Table u4f=1, Dst prefix 0xFEFF25, and connected GW 0xFEFF22");

            let mut lb_req = M2Message::new();
            lb_req.add_u32_array(SYS_TO, vec![3, 5]);
            lb_req.add_u32_array(SYS_FROM, vec![0, 50]);
            lb_req.add_u32(SYS_CMD, STD_LIST);
            lb_req.add_u32(SYS_REQID, 38);
            send_m2(&mut stream, &cli_keys, &lb_req).await;
            let lb_rep = recv_req(&mut stream, &cli_keys, 38).await;
            let lb_ok = lb_rep.fields.iter().any(|(k, v)| {
                *k == (STD_OBJECTS & 0x00FF_FFFF)
                    && matches!(v, m2::M2Value::MsgArray(arr) if !arr.is_empty() && arr[0].get_text(STD_NAME).as_deref() == Some("memory"))
            });
            assert!(lb_ok, "Log Buffers [3,5] must carry STD_NAME='memory'");

            println!(
                "[OK] Live QEMU WinBox 4 probe: clean interfaces ({names:?}, autoneg=done, ether1 rx={rx_b}B), Hardware/CPU/IRQ/RPS, NAT sub/add/q2710/reset/remove/STD_DEAD, Ping [22] ({} live replies), DNS [14,1]/[14,2]/[14,5]+VRF main, NTP [47,1]+[47,2], Bridge/VLAN CRUD, Log [3,3]/[3,4]/[3,5] safe, Clock Asia/Jakarta (+07:00), ARP/Addr/Route VRF=main + Route dst/24 & connected GW",
                ping_rows.len()
            );
        });
    }

    #[test]
    fn bridge_and_vlan_winbox_edit_roundtrip() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let mut session = SessionState::new("admin".to_string());

        // 1. Add bridge via [20, 0]
        let mut add_br = M2Message::new();
        add_br.add_u32_array(SYS_TO, vec![20, 0]);
        add_br.add_u32(SYS_CMD, STD_ADD);
        add_br.add_u32(0x10001, 12);
        add_br.add_string(0x10006, "bridge1");
        let rep = dispatch_message(&mut session, &add_br, &engine);
        let br_id = rep[0].get_u32(STD_ID).expect("bridge id");
        assert!(rep[0].get_u32(SYS_ERRNO).is_none());

        // 2. Edit bridge vlan-filtering & pvid via [20, 0] STD_SET
        let mut set_br = M2Message::new();
        set_br.add_u32_array(SYS_TO, vec![20, 0]);
        set_br.add_u32(SYS_CMD, STD_SET);
        set_br.add_u32(STD_ID, br_id);
        set_br.add_bool(0x006A, true);
        set_br.add_u32(0x006B, 99);
        set_br.add_string(STD_COMMENT, "core-bridge");
        let rep = dispatch_message(&mut session, &set_br, &engine);
        assert!(
            rep[0].get_u32(SYS_ERRNO).is_none(),
            "bridge set failed: {:?}",
            rep[0].get_text(SYS_ERRSTR)
        );

        let mut get_br = M2Message::new();
        get_br.add_u32_array(SYS_TO, vec![20, 0]);
        get_br.add_u32(SYS_CMD, STD_GET);
        get_br.add_u32(STD_ID, br_id);
        let rep = dispatch_message(&mut session, &get_br, &engine);
        assert_eq!(rep[0].get_bool(0x006A), Some(true));
        assert_eq!(rep[0].get_u32(0x006B), Some(99));
        assert_eq!(rep[0].get_text(STD_COMMENT).as_deref(), Some("core-bridge"));

        // 3. Add & Edit bridge port via [16, 2]
        let mut add_p = M2Message::new();
        add_p.add_u32_array(SYS_TO, vec![16, 2]);
        add_p.add_u32(SYS_CMD, STD_ADD);
        add_p.add_u32(0x03, stable_iface_id("ether1")); // ether1
        add_p.add_u32(0x04, br_id);
        add_p.add_u32(0x13, 1);
        let rep = dispatch_message(&mut session, &add_p, &engine);
        let p_id = rep[0].get_u32(STD_ID).expect("port id");

        let mut set_p = M2Message::new();
        set_p.add_u32_array(SYS_TO, vec![16, 2]);
        set_p.add_u32(SYS_CMD, STD_SET);
        set_p.add_u32(STD_ID, p_id);
        set_p.add_u32(0x13, 10);
        set_p.add_u32(0x14, 2); // admit-only-untagged-and-priority-tagged
        let rep = dispatch_message(&mut session, &set_p, &engine);
        assert!(rep[0].get_u32(SYS_ERRNO).is_none());

        let mut get_p = M2Message::new();
        get_p.add_u32_array(SYS_TO, vec![16, 2]);
        get_p.add_u32(SYS_CMD, STD_GET);
        get_p.add_u32(STD_ID, p_id);
        let rep = dispatch_message(&mut session, &get_p, &engine);
        assert_eq!(rep[0].get_u32(0x13), Some(10));
        assert_eq!(rep[0].get_u32(0x14), Some(2));

        // 4. Add & Edit VLAN interface on bridge1 via [20, 0]
        let mut add_v = M2Message::new();
        add_v.add_u32_array(SYS_TO, vec![20, 0]);
        add_v.add_u32(SYS_CMD, STD_ADD);
        add_v.add_u32(0x10001, 30);
        add_v.add_string(0x10006, "vlan10");
        add_v.add_u32(0x07D1, 10);
        add_v.add_u32(0x07D2, br_id);
        let rep = dispatch_message(&mut session, &add_v, &engine);
        let v_id = rep[0].get_u32(STD_ID).expect("vlan id");

        let mut set_v = M2Message::new();
        set_v.add_u32_array(SYS_TO, vec![20, 0]);
        set_v.add_u32(SYS_CMD, STD_SET);
        set_v.add_u32(STD_ID, v_id);
        set_v.add_u32(0x07D1, 20);
        let rep = dispatch_message(&mut session, &set_v, &engine);
        assert!(rep[0].get_u32(SYS_ERRNO).is_none());

        let mut get_v = M2Message::new();
        get_v.add_u32_array(SYS_TO, vec![20, 0]);
        get_v.add_u32(SYS_CMD, STD_GET);
        get_v.add_u32(STD_ID, v_id);
        let rep = dispatch_message(&mut session, &get_v, &engine);
        assert_eq!(rep[0].get_u32(0x07D1), Some(20));
        assert_eq!(rep[0].get_u32(0x07D2), Some(br_id));

        // 5. Bridge VLAN [16, 13] ADD/SET/GET with multinumberrange pairs + dynamic current-tagged/untagged
        let mut add_bv = M2Message::new();
        add_bv.add_u32_array(SYS_TO, vec![16, 13]);
        add_bv.add_u32(SYS_CMD, STD_ADD);
        add_bv.add_u32(0x02, br_id);
        add_bv.add_u32_array(0x01, vec![10, 10, 20, 20]);
        add_bv.add_u32_array(0x03, vec![br_id]);
        let rep = dispatch_message(&mut session, &add_bv, &engine);
        let bv_id = rep[0].get_u32(STD_ID).expect("bridge vlan id");

        let mut get_bv = M2Message::new();
        get_bv.add_u32_array(SYS_TO, vec![16, 13]);
        get_bv.add_u32(SYS_CMD, STD_GET);
        get_bv.add_u32(STD_ID, bv_id);
        let rep = dispatch_message(&mut session, &get_bv, &engine);
        assert_eq!(rep[0].get_u32_array(0x01), Some(&[10, 10, 20, 20][..]));
        // ether1 has pvid=10 so it must appear in current-untagged (0x06)
        assert_eq!(rep[0].get_u32_array(0x06), Some(&[1][..]));

        // 6. System Reboot [24] cmd=5, Shutdown [24] cmd=6, Disks [79, 1] STD_LIST
        for cmd_id in [5u32, 6] {
            let mut pwr = M2Message::new();
            pwr.add_u32_array(SYS_TO, vec![24]);
            pwr.add_u32(SYS_CMD, cmd_id);
            let rep = dispatch_message(&mut session, &pwr, &engine);
            assert!(
                rep[0].get_u32(SYS_ERRNO).is_none(),
                "power cmd {cmd_id} must succeed: {:?}",
                rep[0].get_text(SYS_ERRSTR)
            );
        }
        let mut d_req = M2Message::new();
        d_req.add_u32_array(SYS_TO, vec![79, 1]);
        d_req.add_u32(SYS_CMD, STD_LIST);
        let d_rep = dispatch_message(&mut session, &d_req, &engine);
        assert!(d_rep[0].get_u32(SYS_ERRNO).is_none());

        // 7. Log [3,3] topics MUST have strictly non-zero IDs (0 crashes WinBox 4) and [3,4] MUST have STD_NEXT
        let mut lt = M2Message::new();
        lt.add_u32_array(SYS_TO, vec![3, 3]);
        lt.add_u32(SYS_CMD, STD_LIST);
        let lt_rep = dispatch_message(&mut session, &lt, &engine);
        let lt_objs = lt_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(arr),
                _ => None,
            })
            .expect("log topics array");
        assert!(!lt_objs.is_empty());
        assert!(
            lt_objs.iter().all(|o| o.get_u32(STD_ID).unwrap_or(0) > 0),
            "every log topic STD_ID must be > 0"
        );

        let mut lg = M2Message::new();
        lg.add_u32_array(SYS_TO, vec![3, 4]);
        lg.add_u32(SYS_CMD, STD_LIST);
        let lg_rep = dispatch_message(&mut session, &lg, &engine);
        let lg_objs = lg_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(arr),
                _ => None,
            })
            .expect("log rows array");
        assert!(!lg_objs.is_empty());
        assert!(
            lg_objs[0].get_u32(m2::STD_NEXT).is_some(),
            "ordered log row must carry STD_NEXT"
        );
        let topic_arr = lg_objs[0].get_u32_array(0x04).expect("log topics U4");
        assert!(
            topic_arr.iter().all(|&id| id > 0),
            "log topic refs must be > 0"
        );

        // 8. Clock [24,7] Timezone dropdown + [24,0] set Asia/Jakarta (+07:00 = 25200s)
        let mut tz_req = M2Message::new();
        tz_req.add_u32_array(SYS_TO, vec![24, 7]);
        tz_req.add_u32(SYS_CMD, STD_LIST);
        let tz_rep = dispatch_message(&mut session, &tz_req, &engine);
        let has_jkt = tz_rep[0].fields.iter().any(|(k, v)| {
            *k == (STD_OBJECTS & 0x00FF_FFFF)
                && matches!(v, m2::M2Value::MsgArray(arr) if arr.iter().any(|o| o.get_text(STD_NAME).as_deref() == Some("Asia/Jakarta")))
        });
        assert!(has_jkt, "expected Asia/Jakarta in [24,7] timezone list");

        let mut ck_set = M2Message::new();
        ck_set.add_u32_array(SYS_TO, vec![24, 0]);
        ck_set.add_u32(SYS_CMD, STD_ITEM_SET);
        ck_set.add_string(0x1A, "Asia/Jakarta");
        let _ = dispatch_message(&mut session, &ck_set, &engine);
        let mut ck_get = M2Message::new();
        ck_get.add_u32_array(SYS_TO, vec![24, 0]);
        ck_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let ck_rep = dispatch_message(&mut session, &ck_get, &engine);
        assert_eq!(ck_rep[0].get_text(0x1A).as_deref(), Some("Asia/Jakarta"));
        assert_eq!(ck_rep[0].get_u32(0x1B), Some(25_200));

        // 9. DNS Cache [14,1] + DNS Adlist [14,5]
        let mut dc_req = M2Message::new();
        dc_req.add_u32_array(SYS_TO, vec![14, 1]);
        dc_req.add_u32(SYS_CMD, STD_LIST);
        let dc_rep = dispatch_message(&mut session, &dc_req, &engine);
        assert!(
            dc_rep[0].get_u32(STD_COUNT).is_some(),
            "DNS Cache [14,1] must return list_reply"
        );

        let mut ad_add = M2Message::new();
        ad_add.add_u32_array(SYS_TO, vec![14, 5]);
        ad_add.add_u32(SYS_CMD, STD_ADD);
        ad_add.add_string(0x02, "https://example.invalid/hosts");
        let ad_rep = dispatch_message(&mut session, &ad_add, &engine);
        assert!(ad_rep[0].get_u32(STD_ID).is_some());

        // 10. ARP [20,8] VRF main (ua=1) and Status (s9)
        let mut arp_add = M2Message::new();
        arp_add.add_u32_array(SYS_TO, vec![20, 8]);
        arp_add.add_u32(SYS_CMD, STD_ADD);
        arp_add.add_u32(0x01, ipv4_to_le_u32(Ipv4Addr::new(192, 168, 88, 50)));
        arp_add.add_raw(0x02, vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        arp_add.add_u32(0x03, 1);
        let _ = dispatch_message(&mut session, &arp_add, &engine);

        let mut arp_ls = M2Message::new();
        arp_ls.add_u32_array(SYS_TO, vec![20, 8]);
        arp_ls.add_u32(SYS_CMD, STD_LIST);
        let arp_rep = dispatch_message(&mut session, &arp_ls, &engine);
        let arp_objs = arp_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(arr),
                _ => None,
            })
            .expect("arp list");
        assert_eq!(
            arp_objs[0].get_u32(0x0A),
            Some(1),
            "ARP VRF must be main (1)"
        );
        assert_eq!(
            arp_objs[0].get_text(0x09).as_deref(),
            Some("permanent"),
            "ARP status must be populated"
        );
        assert_eq!(
            arp_objs[0].get_bool(0x06),
            Some(true),
            "ARP complete flag must be set"
        );

        // 11. Tier 7 WinBox windows: SNMP [34], Netwatch [51,1], Certificates [19,1]
        let mut snmp_set = M2Message::new();
        snmp_set.add_u32_array(SYS_TO, vec![34]);
        snmp_set.add_u32(SYS_CMD, STD_ITEM_SET);
        snmp_set.add_bool(0x01, true);
        snmp_set.add_string(0x03, "Jakarta-DC");
        let _ = dispatch_message(&mut session, &snmp_set, &engine);
        let mut snmp_get = M2Message::new();
        snmp_get.add_u32_array(SYS_TO, vec![34]);
        snmp_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let snmp_rep = dispatch_message(&mut session, &snmp_get, &engine);
        assert_eq!(snmp_rep[0].get_bool(0x01), Some(true));
        assert_eq!(snmp_rep[0].get_text(0x03).as_deref(), Some("Jakarta-DC"));
    }

    #[test]
    fn winbox_ppp_profiles_vpn_servers_and_ip_pool_allocation() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let mut session = SessionState::new("admin".to_string());

        // 1. Built-in PPP Profiles [27, 102] exist with exact wire IDs 0 & 0xFFFFFFFE
        let mut prof_ls = M2Message::new();
        prof_ls.add_u32_array(SYS_TO, vec![27, 102]);
        prof_ls.add_u32(SYS_CMD, STD_LIST);
        let prof_rep = dispatch_message(&mut session, &prof_ls, &engine);
        let prof_objs = prof_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(arr),
                _ => None,
            })
            .expect("profiles list");
        assert_eq!(prof_objs.len(), 2);
        assert_eq!(prof_objs[0].get_u32(STD_ID), Some(0));
        assert_eq!(prof_objs[0].get_text(0x01).as_deref(), Some("default"));
        assert_eq!(prof_objs[0].get_bool(m2::STD_DEFAULT), Some(true));
        assert_eq!(prof_objs[1].get_u32(STD_ID), Some(0xFFFF_FFFE));
        assert_eq!(
            prof_objs[1].get_text(0x01).as_deref(),
            Some("default-encryption")
        );

        // 2. Add IP Pool [84, 2] and verify Total/Used/Available
        let mut pool_add = M2Message::new();
        pool_add.add_u32_array(SYS_TO, vec![84, 2]);
        pool_add.add_u32(SYS_CMD, STD_ADD);
        pool_add.add_string(0x0A, "vpn-pool");
        pool_add.add_u32_array(
            0x0B,
            vec![
                ipv4_to_le_u32(Ipv4Addr::new(10, 50, 0, 10)),
                ipv4_to_le_u32(Ipv4Addr::new(10, 50, 0, 19)),
            ],
        );
        let padd_rep = dispatch_message(&mut session, &pool_add, &engine);
        let pool_id = padd_rep[0].get_u32(STD_ID).expect("pool id");

        let mut pool_get = M2Message::new();
        pool_get.add_u32_array(SYS_TO, vec![84, 2]);
        pool_get.add_u32(SYS_CMD, STD_GET);
        pool_get.add_u32(STD_ID, pool_id);
        let pget_rep = dispatch_message(&mut session, &pool_get, &engine);
        assert_eq!(pget_rep[0].get_text(0x0A).as_deref(), Some("vpn-pool"));
        assert_eq!(pget_rep[0].get_u32(0x0D), Some(10)); // Total = 10

        // 3. Assign IP Pool to default PPP Profile remote-address via WinBox union tag 0x09!
        let mut prof_set = M2Message::new();
        prof_set.add_u32_array(SYS_TO, vec![27, 102]);
        prof_set.add_u32(SYS_CMD, STD_SET);
        prof_set.add_u32(STD_ID, 0);
        prof_set.add_bool(0x6B, true);
        prof_set.add_u32(0x07, ipv4_to_le_u32(Ipv4Addr::new(10, 50, 0, 1)));
        prof_set.add_bool(0x6E, true);
        prof_set.add_u32(0x09, pool_id); // Pool enum ID!
        let _ = dispatch_message(&mut session, &prof_set, &engine);

        let mut prof_get = M2Message::new();
        prof_get.add_u32_array(SYS_TO, vec![27, 102]);
        prof_get.add_u32(SYS_CMD, STD_GET);
        prof_get.add_u32(STD_ID, 0);
        let p_rep = dispatch_message(&mut session, &prof_get, &engine);
        assert_eq!(
            p_rep[0].get_u32(0x09),
            Some(pool_id),
            "remote-address must roundtrip as Pool ID"
        );
        assert_eq!(
            p_rep[0].get_u32(0x07),
            Some(ipv4_to_le_u32(Ipv4Addr::new(10, 50, 0, 1)))
        );

        // 4. [F-12] Enabling SSTP [27, 61] must be refused until TUN/PPP data plane is wired;
        //    L2TP [27, 31] remains enabled & roundtrips Default Profile ID.
        let mut sstp_set = M2Message::new();
        sstp_set.add_u32_array(SYS_TO, vec![27, 61]);
        sstp_set.add_u32(SYS_CMD, STD_ITEM_SET);
        sstp_set.add_bool(0x03, true);
        sstp_set.add_u32(0x04, 0); // default
        let s_set_rep = dispatch_message(&mut session, &sstp_set, &engine);
        assert!(
            s_set_rep[0].get_u32(SYS_ERRNO).is_some(),
            "enabling SSTP server without data plane must return an error"
        );

        let mut sstp_get = M2Message::new();
        sstp_get.add_u32_array(SYS_TO, vec![27, 61]);
        sstp_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let s_rep = dispatch_message(&mut session, &sstp_get, &engine);
        assert_eq!(s_rep[0].get_bool(0x03), Some(false));
        assert_eq!(s_rep[0].get_u32(0x04), Some(0));

        let mut l2tp_set = M2Message::new();
        l2tp_set.add_u32_array(SYS_TO, vec![27, 31]);
        l2tp_set.add_u32(SYS_CMD, STD_ITEM_SET);
        l2tp_set.add_bool(0xC8, true);
        l2tp_set.add_u32(0xCC, 0xFFFF_FFFE); // default-encryption
        l2tp_set.add_u32(0xD0, 1); // use-ipsec=yes
        l2tp_set.add_string(0xD1, "sharedsecret");
        let _ = dispatch_message(&mut session, &l2tp_set, &engine);

        let mut l2tp_get = M2Message::new();
        l2tp_get.add_u32_array(SYS_TO, vec![27, 31]);
        l2tp_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let l_rep = dispatch_message(&mut session, &l2tp_get, &engine);
        assert_eq!(l_rep[0].get_bool(0xC8), Some(true));
        assert_eq!(l_rep[0].get_u32(0xCC), Some(0xFFFF_FFFE));
        assert_eq!(l_rep[0].get_u32(0xD0), Some(1));

        // 5. Add PPP Secret [27, 101], OVPN Server [27, 54], PPPoE Server [27, 12]
        let mut sec_add = M2Message::new();
        sec_add.add_u32_array(SYS_TO, vec![27, 101]);
        sec_add.add_u32(SYS_CMD, STD_ADD);
        sec_add.add_string(0x01, "bob");
        sec_add.add_string(0x02, "pw");
        sec_add.add_u32(0x03, 7); // sstp
        sec_add.add_u32(0x05, 0); // default
        let sa = dispatch_message(&mut session, &sec_add, &engine);
        assert!(sa[0].get_u32(STD_ID).is_some());

        let mut ovpn_add = M2Message::new();
        ovpn_add.add_u32_array(SYS_TO, vec![27, 54]);
        ovpn_add.add_u32(SYS_CMD, STD_ADD);
        ovpn_add.add_string(STD_NAME, "ovpn-main");
        ovpn_add.add_u32(0xCC, 0);
        let oa = dispatch_message(&mut session, &ovpn_add, &engine);
        assert!(oa[0].get_u32(STD_ID).is_some());

        let mut pppoe_add = M2Message::new();
        pppoe_add.add_u32_array(SYS_TO, vec![27, 12]);
        pppoe_add.add_u32(SYS_CMD, STD_ADD);
        pppoe_add.add_string(0x01, "svc1");
        pppoe_add.add_u32(0x02, 1); // ether1
        pppoe_add.add_u32(0x0D, 0); // default
        let pa = dispatch_message(&mut session, &pppoe_add, &engine);
        assert!(pa[0].get_u32(STD_ID).is_some());
    }

    #[test]
    fn winbox_torch_capabilities_and_snapshot_encoding() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. Capabilities on [45, 5] must advertise startcmd=1, cancelcmd=2, STD_LIST (not ADD/SET/REMOVE)
        let mut cap_req = M2Message::new();
        cap_req.add_u32_array(SYS_TO, vec![45, 5]);
        cap_req.add_u32(SYS_CMD, STD_CAPABILITIES);
        let cap_rep = dispatch_message(&mut session, &cap_req, &engine);
        let cap_ids: Vec<u32> = cap_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                crate::m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(
                    arr.iter()
                        .filter_map(|m| m.get_u32(STD_ID))
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .unwrap_or_default();
        assert!(cap_ids.contains(&1), "Torch must advertise startcmd=1");
        assert!(cap_ids.contains(&2), "Torch must advertise cancelcmd=2");
        assert!(cap_ids.contains(&STD_LIST), "Torch must advertise STD_LIST");
        assert!(!cap_ids.contains(&STD_ADD));

        // 2. Empty STD_LIST without STD_ID succeeds cleanly; unknown STD_ID returns ERR_NO_ITEM
        let mut list_empty = M2Message::new();
        list_empty.add_u32_array(SYS_TO, vec![45, 5]);
        list_empty.add_u32(SYS_CMD, STD_LIST);
        let r0 = dispatch_message(&mut session, &list_empty, &engine);
        assert!(r0[0].get_u32(SYS_ERRNO).is_none());

        let mut list_missing = M2Message::new();
        list_missing.add_u32_array(SYS_TO, vec![45, 5]);
        list_missing.add_u32(SYS_CMD, STD_LIST);
        list_missing.add_u32(STD_ID, 999);
        let r1 = dispatch_message(&mut session, &list_missing, &engine);
        assert_eq!(r1[0].get_u32(SYS_ERRNO), Some(ERR_NO_ITEM));

        // 3. Verify M2 encoding of Torch rows + statusbar totals attached to last row
        let snap = openros_daemons::torch::TorchSnapshot {
            rows: vec![
                openros_daemons::torch::TorchFlowRow {
                    id: 1,
                    eth_proto: Some(0x0800),
                    ip_proto: Some(6),
                    src_ip: Some(std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 200, 5))),
                    src_port: Some(8291),
                    dst_ip: Some(std::net::IpAddr::V4(Ipv4Addr::new(172, 16, 27, 1))),
                    dst_port: Some(51602),
                    vlan_id: Some(202),
                    dscp: Some(46),
                    tx_bps: 120_000,
                    rx_bps: 64_000,
                    tx_pps: 42,
                    rx_pps: 31,
                },
                openros_daemons::torch::TorchFlowRow {
                    id: 2,
                    eth_proto: Some(0x0800),
                    ip_proto: Some(17),
                    src_ip: Some(std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 200, 5))),
                    src_port: Some(53),
                    dst_ip: Some(std::net::IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                    dst_port: Some(53),
                    vlan_id: None,
                    dscp: Some(0),
                    tx_bps: 8_000,
                    rx_bps: 16_000,
                    tx_pps: 5,
                    rx_pps: 5,
                },
            ],
            total_tx_bps: 128_000,
            total_rx_bps: 80_000,
            total_tx_pps: 47,
            total_rx_pps: 36,
        };
        let encoded = windows::encode_torch_snapshot(&snap);
        assert_eq!(encoded.len(), 2);
        assert_eq!(encoded[0].get_u32(0x08), Some(0x0800));
        assert_eq!(encoded[0].get_u32(0x09), Some(6));
        assert_eq!(
            encoded[0].get_u32(0x02),
            Some(ipv4_to_le_u32(Ipv4Addr::new(192, 168, 200, 5)))
        );
        assert_eq!(encoded[0].get_u32(0x0A), Some(8291));
        assert_eq!(
            encoded[0].get_u32(0x05),
            Some(ipv4_to_le_u32(Ipv4Addr::new(172, 16, 27, 1)))
        );
        assert_eq!(encoded[0].get_u32(0x0B), Some(51602));
        assert_eq!(encoded[0].get_u32(0x0C), Some(202));
        assert_eq!(encoded[0].get_u32(0x16), Some(46));
        assert_eq!(encoded[0].get_u32(0x0E), Some(120_000));
        assert_eq!(encoded[0].get_u32(0x0F), Some(64_000));
        assert_eq!(encoded[0].get_u32(0x10), Some(42));
        assert_eq!(encoded[0].get_u32(0x11), Some(31));
        assert!(encoded[0].get_u32(0x18).is_none());
        // Totals live on the last row object
        assert_eq!(encoded[1].get_u32(0x18), Some(128_000));
        assert_eq!(encoded[1].get_u32(0x19), Some(80_000));
        assert_eq!(encoded[1].get_u32(0x1A), Some(47));
        assert_eq!(encoded[1].get_u32(0x1B), Some(36));
    }

    #[test]
    #[ignore]
    fn winbox_live_torch_qemu_probe() {
        let addr = std::env::var("WINBOX_ADDR").unwrap_or_else(|_| "127.0.0.1:18298".into());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let mut stream = TcpStream::connect(&addr).await.expect("connect to QEMU WinBox");
            let a_int = BigUint::from_bytes_be(&[0x29u8; 32]);
            let (x_w_a, x_w_a_par) = to_montgomery(&ec_mul(&a_int, &generator_g()).unwrap());
            let mut s0_body = b"admin\0".to_vec();
            s0_body.extend_from_slice(&x_w_a);
            s0_body.push(x_w_a_par);
            send_handshake_packet(&mut stream, &s0_body).await.unwrap();
            let s0_rep = read_handshake_packet(&mut stream).await.unwrap();
            let i_int = BigUint::from_bytes_be(&password_validator_priv("admin", "", &s0_rep[33..49]));
            let (xg_cli, _) = to_montgomery(&ec_mul(&i_int, &generator_g()).unwrap());
            let w_b_pt = lift_x(&BigUint::from_bytes_be(&s0_rep[..32]), s0_rep[32]).unwrap();
            let pub_b = ec_add(Some(&w_b_pt), Some(&ec_neg(&redp1(&xg_cli, 0)))).unwrap();
            let mut j_h = Sha256::new();
            j_h.update(x_w_a);
            j_h.update(&s0_rep[..32]);
            let j: [u8; 32] = j_h.finalize().into();
            let (z_cli, _) = to_montgomery(
                &ec_mul(&(&a_int + BigUint::from_bytes_be(&j) * &i_int), &pub_b).unwrap(),
            );
            let mut cc_h = Sha256::new();
            cc_h.update(j);
            cc_h.update(z_cli);
            let client_cc: [u8; 32] = cc_h.finalize().into();
            send_handshake_packet(&mut stream, &client_cc).await.unwrap();
            let _ = read_handshake_packet(&mut stream).await.unwrap();
            let cli_secret: [u8; 32] = Sha256::digest(z_cli).into();
            let cli_keys = gen_stream_keys(false, &cli_secret);

            async fn send_m2(stream: &mut TcpStream, keys: &StreamKeys, msg: &M2Message) {
                let wire = encrypt_wire(&keys.tx_aes, &keys.tx_hmac, &[0x77u8; 16], &msg.encode());
                stream.write_all(&wire).await.unwrap();
            }
            async fn recv_req(stream: &mut TcpStream, keys: &StreamKeys, req_id: u32) -> M2Message {
                loop {
                    let payload = read_encrypted_frame(stream).await.unwrap();
                    let plain = decrypt_frame(&keys.rx_aes, &keys.rx_hmac, &payload).unwrap();
                    let m = M2Message::parse(&plain).unwrap();
                    if m.get_u32(SYS_REQID) == Some(req_id) {
                        return m;
                    }
                }
            }

            // 1. Check [45, 5] capabilities
            let mut caps = M2Message::new();
            caps.add_u32_array(SYS_TO, vec![45, 5]);
            caps.add_u32_array(SYS_FROM, vec![0, 60]);
            caps.add_u32(SYS_CMD, STD_CAPABILITIES);
            caps.add_u32(SYS_REQID, 1);
            send_m2(&mut stream, &cli_keys, &caps).await;
            let cap_rep = recv_req(&mut stream, &cli_keys, 1).await;
            let cap_ids: Vec<u32> = cap_rep
                .fields
                .iter()
                .find_map(|(k, v)| match v {
                    m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => {
                        Some(arr.iter().filter_map(|m| m.get_u32(STD_ID)).collect())
                    }
                    _ => None,
                })
                .unwrap_or_default();
            assert!(cap_ids.contains(&1) && cap_ids.contains(&2), "Torch caps missing 1/2: {cap_ids:?}");

            // 2. Start Torch (cmd=1) on ether1 (u1=1) with default all-checked filters
            let mut start = M2Message::new();
            start.add_u32_array(SYS_TO, vec![45, 5]);
            start.add_u32_array(SYS_FROM, vec![0, 60]);
            start.add_u32(SYS_CMD, 1);
            start.add_u32(SYS_REQID, 2);
            start.add_u32(0x01, 1); // ether1
            start.add_u32(0x00FE_0011, 3000); // 3s entry timeout
            start.add_bool(0x64, true);
            start.add_bool(0x65, true);
            start.add_bool(0x6B, true);
            start.add_bool(0x66, true);
            start.add_bool(0x67, true);
            start.add_bool(0x68, true);
            start.add_bool(0x6C, true);
            send_m2(&mut stream, &cli_keys, &start).await;
            let start_rep = recv_req(&mut stream, &cli_keys, 2).await;
            assert!(start_rep.get_u32(SYS_ERRNO).is_none(), "Torch start error: {:?}", start_rep.get_text(SYS_ERRSTR));
            let task_id = start_rep.get_u32(STD_ID).expect("Torch task_id");

            // 3. Wait ~1.5s while live WinBox + HTTP traffic flows, then poll STD_LIST
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let mut poll = M2Message::new();
            poll.add_u32_array(SYS_TO, vec![45, 5]);
            poll.add_u32_array(SYS_FROM, vec![0, 60]);
            poll.add_u32(SYS_CMD, STD_LIST);
            poll.add_u32(SYS_REQID, 3);
            poll.add_u32(STD_ID, task_id);
            send_m2(&mut stream, &cli_keys, &poll).await;
            let poll_rep = recv_req(&mut stream, &cli_keys, 3).await;
            assert!(poll_rep.get_bool(STD_FINISHED).is_none(), "Torch must stay streaming (no STD_FINISHED)");
            let rows = poll_rep
                .fields
                .iter()
                .find_map(|(k, v)| match v {
                    m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(arr.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            assert!(!rows.is_empty(), "Expected live Torch flow rows on ether1");
            println!("WinBox 4 Torch live poll returned {} flows:", rows.len());
            let mut saw_real_tcp = false;
            for r in &rows {
                let ep = r.get_u32(0x08).unwrap_or(0);
                let pr = r.get_u32(0x09).unwrap_or(0);
                let src = r.get_u32(0x02).map(le_u32_to_ipv4);
                let sp = r.get_u32(0x0A);
                let dst = r.get_u32(0x05).map(le_u32_to_ipv4);
                let dp = r.get_u32(0x0B);
                let tx = r.get_u32(0x0E).unwrap_or(0);
                let rx = r.get_u32(0x0F).unwrap_or(0);
                let tp = r.get_u32(0x10).unwrap_or(0);
                let rp = r.get_u32(0x11).unwrap_or(0);
                println!("  eth=0x{ep:04x} proto={pr} src={src:?}:{sp:?} dst={dst:?}:{dp:?} tx={tx}bps rx={rx}bps txp={tp} rxp={rp}");
                if ep == 0x0800 && pr == 6 && src.is_some() && dst.is_some() && (tx > 0 || rx > 0) && (tp > 0 || rp > 0) {
                    saw_real_tcp = true;
                }
            }
            assert!(saw_real_tcp, "Expected at least one real IPv4 TCP flow with IPs, ports, bps & pps");
            let last = rows.last().unwrap();
            let tot_tx = last.get_u32(0x18).unwrap_or(0);
            let tot_rx = last.get_u32(0x19).unwrap_or(0);
            let tot_tp = last.get_u32(0x1A).unwrap_or(0);
            let tot_rp = last.get_u32(0x1B).unwrap_or(0);
            println!("  Statusbar Totals: TotalTx={tot_tx}bps TotalRx={tot_rx}bps TotalTxP={tot_tp} TotalRxP={tot_rp}");
            assert!(tot_tx > 0 || tot_rx > 0, "Statusbar Total Tx/Rx bps must be non-zero");
            assert!(tot_tp > 0 || tot_rp > 0, "Statusbar Total Tx/Rx pps must be non-zero");

            // 4. Cancel Torch (cmd=2) and verify subsequent poll returns ERR_NO_ITEM
            let mut cancel = M2Message::new();
            cancel.add_u32_array(SYS_TO, vec![45, 5]);
            cancel.add_u32_array(SYS_FROM, vec![0, 60]);
            cancel.add_u32(SYS_CMD, 2);
            cancel.add_u32(SYS_REQID, 4);
            cancel.add_u32(STD_ID, task_id);
            send_m2(&mut stream, &cli_keys, &cancel).await;
            let _ = recv_req(&mut stream, &cli_keys, 4).await;

            let mut poll_after = M2Message::new();
            poll_after.add_u32_array(SYS_TO, vec![45, 5]);
            poll_after.add_u32_array(SYS_FROM, vec![0, 60]);
            poll_after.add_u32(SYS_CMD, STD_LIST);
            poll_after.add_u32(SYS_REQID, 5);
            poll_after.add_u32(STD_ID, task_id);
            send_m2(&mut stream, &cli_keys, &poll_after).await;
            let after_rep = recv_req(&mut stream, &cli_keys, 5).await;
            assert_eq!(after_rep.get_u32(SYS_ERRNO), Some(ERR_NO_ITEM));
        });
    }

    #[test]
    fn winbox_wireguard_interface_and_peers_roundtrip() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. Add WireGuard interface via [20, 0] with listen-port=0 -> must auto-assign 13231
        let mut wg_add = M2Message::new();
        wg_add.add_u32_array(SYS_TO, vec![20, 0]);
        wg_add.add_u32(SYS_CMD, STD_ADD);
        wg_add.add_u32(0x10001, 70);
        wg_add.add_string(0x10006, "wg1");
        wg_add.add_u32(0x03EB, 0);
        wg_add.add_u32(0x10064, 1420);
        let add_rep = dispatch_message(&mut session, &wg_add, &engine);
        assert!(add_rep[0].get_u32(SYS_ERRNO).is_none());
        let wgs = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic("interface/wireguard");
        assert_eq!(wgs.len(), 1);
        assert_eq!(wgs[0].get("listen-port").map(String::as_str), Some("13231"));
        assert!(!wgs[0].get("public-key").unwrap().is_empty());

        // 2. Add WireGuard peer via [20, 110] using WinBox 4 M3f0 addr format + private-key=auto + preshared-key=auto
        let mut allowed_v4 = M2Message::new();
        allowed_v4.add_u32(0xFEFF1F, 1);
        allowed_v4.add_u32(0xFEFF20, ipv4_to_le_u32(Ipv4Addr::new(10, 88, 0, 2)));
        allowed_v4.add_u32(0xFEFF25, 32);
        let mut allowed_v6 = M2Message::new();
        allowed_v6.add_u32(0xFEFF1F, 2);
        allowed_v6.add_ip6(
            0xFEFF21,
            "fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        );
        allowed_v6.add_u32(0xFEFF25, 128);
        let mut client_ep = M2Message::new();
        client_ep.add_u32(0xFEFF1F, 1);
        client_ep.add_u32(0xFEFF20, ipv4_to_le_u32(Ipv4Addr::new(203, 0, 113, 1)));

        let mut peer_add = M2Message::new();
        peer_add.add_u32_array(SYS_TO, vec![20, 110]);
        peer_add.add_u32(SYS_CMD, STD_ADD);
        peer_add.add_string(STD_NAME, "laptop");
        peer_add.add_u32(0x401, 1); // private-key=auto
        peer_add.add_u32(0x402, 1); // preshared-key=auto
        peer_add.add_msg_array(0x3F0, vec![allowed_v4, allowed_v6]);
        peer_add.add_u32(0x3F2, 25); // keepalive 25s
        peer_add.add_u32(0x404, 25); // client-keepalive 25s
        peer_add.add_u32(0x405, 51820); // client-listen-port
        peer_add.add_bool(0x406, true); // responder
        peer_add.add_msg(0x3FD, client_ep);
        let p_rep = dispatch_message(&mut session, &peer_add, &engine);
        assert!(
            p_rep[0].get_u32(SYS_ERRNO).is_none(),
            "peer add err: {:?}",
            p_rep[0].get_text(SYS_ERRSTR)
        );
        let pid = p_rep[0].get_u32(STD_ID).expect("peer id");

        // 3. STD_GET on [20, 110] must return M3f0 with 0xFEFF1F/0xFEFF20/0xFEFF25 + Client Config s403
        let mut peer_get = M2Message::new();
        peer_get.add_u32_array(SYS_TO, vec![20, 110]);
        peer_get.add_u32(SYS_CMD, STD_GET);
        peer_get.add_u32(STD_ID, pid);
        let g_rep = dispatch_message(&mut session, &peer_get, &engine);
        assert_eq!(g_rep[0].get_text(STD_NAME).as_deref(), Some("laptop"));
        assert!(g_rep[0].get_text(0x3ED).unwrap().len() >= 40); // auto-derived public-key
        assert!(g_rep[0].get_text(0x3F1).unwrap().len() >= 40); // auto preshared-key
        let m3f0 = g_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                m2::M2Value::MsgArray(arr) if *k == 0x3F0 => Some(arr.clone()),
                _ => None,
            })
            .expect("M3f0 allowed-address");
        assert_eq!(m3f0.len(), 2);
        assert_eq!(m3f0[0].get_u32(0xFEFF1F), Some(1));
        assert_eq!(
            m3f0[0].get_u32(0xFEFF20),
            Some(ipv4_to_le_u32(Ipv4Addr::new(10, 88, 0, 2)))
        );
        assert_eq!(m3f0[0].get_u32(0xFEFF25), Some(32));
        assert_eq!(m3f0[1].get_u32(0xFEFF1F), Some(2));
        assert_eq!(m3f0[1].get_u32(0xFEFF25), Some(128));
        let cfg = g_rep[0].get_text(0x403).expect("Client Config s403");
        assert!(
            cfg.contains("[Interface]")
                && cfg.contains("[Peer]")
                && cfg.contains("Endpoint = 203.0.113.1:13231")
        );

        // 4. STD_SET on [20, 110] updates allowed-address to 0.0.0.0/0 & comment
        let mut all0 = M2Message::new();
        all0.add_u32(0xFEFF1F, 1);
        all0.add_u32(0xFEFF20, 0);
        all0.add_u32(0xFEFF25, 0);
        let mut peer_set = M2Message::new();
        peer_set.add_u32_array(SYS_TO, vec![20, 110]);
        peer_set.add_u32(SYS_CMD, STD_SET);
        peer_set.add_u32(STD_ID, pid);
        peer_set.add_msg_array(0x3F0, vec![all0]);
        peer_set.add_string(STD_COMMENT, "updated peer");
        let s_rep = dispatch_message(&mut session, &peer_set, &engine);
        assert!(s_rep[0].get_u32(SYS_ERRNO).is_none());

        let g2 = dispatch_message(&mut session, &peer_get, &engine);
        assert_eq!(g2[0].get_text(STD_COMMENT).as_deref(), Some("updated peer"));
        let m3f0_2 = g2[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                m2::M2Value::MsgArray(arr) if *k == 0x3F0 => Some(arr.clone()),
                _ => None,
            })
            .expect("updated M3f0");
        assert_eq!(m3f0_2.len(), 1);
        assert_eq!(m3f0_2[0].get_u32(0xFEFF20), Some(0));
        assert_eq!(m3f0_2[0].get_u32(0xFEFF25), Some(0));
    }

    #[test]
    #[ignore]
    fn winbox_live_wireguard_qemu_probe() {
        let addr = std::env::var("WINBOX_ADDR").unwrap_or_else(|_| "127.0.0.1:18297".into());
        let expected_pubkey = std::env::var("WG_PEER_PUBKEY").expect("WG_PEER_PUBKEY");
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let mut stream = TcpStream::connect(&addr).await.expect("connect to QEMU WinBox");
            let a_int = BigUint::from_bytes_be(&[0x29u8; 32]);
            let (x_w_a, x_w_a_par) = to_montgomery(&ec_mul(&a_int, &generator_g()).unwrap());
            let mut s0_body = b"admin\0".to_vec();
            s0_body.extend_from_slice(&x_w_a);
            s0_body.push(x_w_a_par);
            send_handshake_packet(&mut stream, &s0_body).await.unwrap();
            let s0_rep = read_handshake_packet(&mut stream).await.unwrap();
            let i_int = BigUint::from_bytes_be(&password_validator_priv("admin", "", &s0_rep[33..49]));
            let (xg_cli, _) = to_montgomery(&ec_mul(&i_int, &generator_g()).unwrap());
            let w_b_pt = lift_x(&BigUint::from_bytes_be(&s0_rep[..32]), s0_rep[32]).unwrap();
            let pub_b = ec_add(Some(&w_b_pt), Some(&ec_neg(&redp1(&xg_cli, 0)))).unwrap();
            let mut j_h = Sha256::new();
            j_h.update(x_w_a);
            j_h.update(&s0_rep[..32]);
            let j: [u8; 32] = j_h.finalize().into();
            let (z_cli, _) = to_montgomery(
                &ec_mul(&(&a_int + BigUint::from_bytes_be(&j) * &i_int), &pub_b).unwrap(),
            );
            let mut cc_h = Sha256::new();
            cc_h.update(j);
            cc_h.update(z_cli);
            let client_cc: [u8; 32] = cc_h.finalize().into();
            send_handshake_packet(&mut stream, &client_cc).await.unwrap();
            let _ = read_handshake_packet(&mut stream).await.unwrap();
            let cli_secret: [u8; 32] = Sha256::digest(z_cli).into();
            let cli_keys = gen_stream_keys(false, &cli_secret);

            async fn send_m2(stream: &mut TcpStream, keys: &StreamKeys, msg: &M2Message) {
                let wire = encrypt_wire(&keys.tx_aes, &keys.tx_hmac, &[0x88u8; 16], &msg.encode());
                stream.write_all(&wire).await.unwrap();
            }
            async fn recv_req(stream: &mut TcpStream, keys: &StreamKeys, req_id: u32) -> M2Message {
                loop {
                    let payload = read_encrypted_frame(stream).await.unwrap();
                    let plain = decrypt_frame(&keys.rx_aes, &keys.rx_hmac, &payload).unwrap();
                    let m = M2Message::parse(&plain).unwrap();
                    if m.get_u32(SYS_REQID) == Some(req_id) {
                        return m;
                    }
                }
            }

            // 1. Verify [20, 0] STD_LIST & STD_GET on wg1: type=70, listen-port=13231, public-key present, NO ARP u32 collision
            let mut if_list = M2Message::new();
            if_list.add_u32_array(SYS_TO, vec![20, 0]);
            if_list.add_u32_array(SYS_FROM, vec![0, 70]);
            if_list.add_u32(SYS_CMD, STD_LIST);
            if_list.add_u32(SYS_REQID, 1);
            send_m2(&mut stream, &cli_keys, &if_list).await;
            let if_rep = recv_req(&mut stream, &cli_keys, 1).await;
            let ifaces = if_rep
                .fields
                .iter()
                .find_map(|(k, v)| match v {
                    m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(arr.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            let wg1 = ifaces
                .iter()
                .find(|o| o.get_text(STD_NAME).as_deref() == Some("wg1"))
                .expect("wg1 missing in [20, 0]");
            let wg1_id = wg1.get_u32(STD_ID).expect("wg1 id");
            assert_eq!(wg1.get_u32(0x10001), Some(70), "wg1 kind must be 70");
            assert_eq!(wg1.get_u32(0x03EB), Some(13231), "wg1 listen-port must be 13231");
            assert!(wg1.get_u32(0x03EA).is_none(), "wg1 must not emit ARP u32 on 0x03EA");
            assert!(wg1.get_text(0x03EA).unwrap().len() >= 40, "wg1 public-key s3ea missing");

            let mut wg_get = M2Message::new();
            wg_get.add_u32_array(SYS_TO, vec![20, 0]);
            wg_get.add_u32_array(SYS_FROM, vec![0, 70]);
            wg_get.add_u32(SYS_CMD, STD_GET);
            wg_get.add_u32(SYS_REQID, 2);
            wg_get.add_u32(STD_ID, wg1_id);
            send_m2(&mut stream, &cli_keys, &wg_get).await;
            let wg_get_rep = recv_req(&mut stream, &cli_keys, 2).await;
            assert_eq!(wg_get_rep.get_u32(0x03EB), Some(13231));
            assert!(wg_get_rep.get_text(0x03EA).unwrap().len() >= 40);

            // 2. Verify [20, 110] STD_LIST & STD_GET show proper M3f0 Allowed Address + live Rx/Tx/Endpoint/Handshake!
            let mut p_list = M2Message::new();
            p_list.add_u32_array(SYS_TO, vec![20, 110]);
            p_list.add_u32_array(SYS_FROM, vec![0, 71]);
            p_list.add_u32(SYS_CMD, STD_LIST);
            p_list.add_u32(SYS_REQID, 3);
            send_m2(&mut stream, &cli_keys, &p_list).await;
            let p_rep = recv_req(&mut stream, &cli_keys, 3).await;
            let peers = p_rep
                .fields
                .iter()
                .find_map(|(k, v)| match v {
                    m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(arr.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            let peer = peers
                .iter()
                .find(|o| o.get_text(0x3ED).as_deref() == Some(expected_pubkey.as_str()))
                .expect("WG peer missing in [20, 110]");
            let m3f0 = peer
                .fields
                .iter()
                .find_map(|(k, v)| match v {
                    m2::M2Value::MsgArray(arr) if *k == 0x3F0 => Some(arr.clone()),
                    _ => None,
                })
                .expect("M3f0 allowed-address missing on live peer");
            assert_eq!(m3f0[0].get_u32(0xFEFF1F), Some(1), "M3f0 must use 0xFEFF1F family=1");
            let rx = peer.fields.iter().find_map(|(k, v)| match v {
                m2::M2Value::U64(n) if *k == 0x3F3 => Some(*n),
                _ => None,
            }).unwrap_or(0);
            let tx = peer.fields.iter().find_map(|(k, v)| match v {
                m2::M2Value::U64(n) if *k == 0x3F4 => Some(*n),
                _ => None,
            }).unwrap_or(0);
            let ep_port = peer.get_u32(0x3F8).unwrap_or(0);
            let cur_ep = peer.get_msg(0x3F7).and_then(|m| m.get_u32(0xFEFF20)).map(le_u32_to_ipv4);
            println!("WinBox 4 WG Peer live stats: cur_ep={cur_ep:?}:{ep_port} rx={rx}B tx={tx}B hs_age={:?}s", peer.get_u32(0x3F5));
            assert!(rx > 0 && tx > 0, "Expected non-zero encrypted WireGuard Rx/Tx bytes (rx={rx}, tx={tx})");
            assert!(cur_ep.is_some() && ep_port > 0, "Expected live Current Endpoint Address & Port");

            // 3. Verify adding a second peer via WinBox 4 [20, 110] with client-keepalive / client-listen-port succeeds (no refusal!)
            let mut add2 = M2Message::new();
            add2.add_u32_array(SYS_TO, vec![20, 110]);
            add2.add_u32_array(SYS_FROM, vec![0, 71]);
            add2.add_u32(SYS_CMD, STD_ADD);
            add2.add_u32(SYS_REQID, 4);
            add2.add_u32(0x3EF, wg1_id);
            add2.add_u32(0x401, 1); // private-key=auto
            add2.add_u32(0x404, 25); // client-keepalive
            add2.add_u32(0x405, 51820); // client-listen-port
            add2.add_bool(0x406, false);
            send_m2(&mut stream, &cli_keys, &add2).await;
            let add2_rep = recv_req(&mut stream, &cli_keys, 4).await;
            assert!(
                add2_rep.get_u32(SYS_ERRNO).is_none(),
                "WinBox 4 WG peer add with client-keepalive must not be refused: {:?}",
                add2_rep.get_text(SYS_ERRSTR)
            );

            // 4. Verify [24, 2] System Resources reports version 7.3 (not 7.24.8)
            let mut si = M2Message::new();
            si.add_u32_array(SYS_TO, vec![24, 2]);
            si.add_u32_array(SYS_FROM, vec![0, 72]);
            si.add_u32(SYS_CMD, STD_ITEM_GET);
            si.add_u32(SYS_REQID, 5);
            send_m2(&mut stream, &cli_keys, &si).await;
            let si_rep = recv_req(&mut stream, &cli_keys, 5).await;
            let ver = si_rep.get_text(0x16).unwrap_or_default();
            println!("WinBox 4 System Resources version: {ver}");
            assert!(ver.starts_with("7.3 "), "Expected version 7.3, got {ver}");
        });
    }

    #[test]
    fn winbox_dhcp_setup_wizard_and_full_crud() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        {
            let mut g = engine.lock().unwrap();
            g.execute(
                "/ip address add address=192.168.211.1/24 interface=ether2",
                "admin",
            )
            .unwrap();
        }
        let mut session = SessionState::new("admin".into());

        // 1. Capabilities on [23, 0] must advertise STD_SETUP (0x00FE_0008)
        let mut cap_req = M2Message::new();
        cap_req.add_u32_array(SYS_TO, vec![23, 0]);
        cap_req.add_u32(SYS_CMD, STD_CAPABILITIES);
        let cap_rep = dispatch_message(&mut session, &cap_req, &engine);
        let cap_ids: Vec<u32> = cap_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                crate::m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(
                    arr.iter()
                        .filter_map(|m| m.get_u32(STD_ID))
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .unwrap_or_default();
        assert!(
            cap_ids.contains(&STD_SETUP),
            "DHCP Server must advertise STD_SETUP"
        );

        // 2. Step through WinBox 4 DHCP Setup wizard on ether2 (index 2)
        let mut cur_state = M2Message::new();
        cur_state.add_u32(0x0B, stable_iface_id("ether2")); // ether2
        let mut cur_page = 1u32;
        let mut finished = false;
        for _ in 0..10 {
            let mut req = M2Message::new();
            req.add_u32_array(SYS_TO, vec![23, 0]);
            req.add_u32(SYS_CMD, STD_SETUP);
            req.add_u32(crate::m2::STD_SETUP_PAGE, cur_page);
            req.add_msg(crate::m2::STD_SETUP_STATE, cur_state.clone());
            let rep = dispatch_message(&mut session, &req, &engine);
            assert!(
                rep[0].get_u32(SYS_ERRNO).is_none(),
                "DHCP Setup page {cur_page} failed: {:?}",
                rep[0].get_text(SYS_ERRSTR)
            );
            if rep[0].get_bool(STD_FINISHED) == Some(true) {
                finished = true;
                break;
            }
            cur_page = rep[0].get_u32(crate::m2::STD_SETUP_PAGE).unwrap();
            cur_state = rep[0]
                .get_msg(crate::m2::STD_SETUP_STATE)
                .cloned()
                .unwrap_or_default();
        }
        assert!(
            finished,
            "DHCP Setup wizard must complete with STD_FINISHED=true"
        );

        // 3. Verify wizard created Pool, Network, and DHCP Server
        let (pools, nets, servers) = {
            let g = engine.lock().unwrap();
            let b = g.backend();
            (
                b.list_pools(),
                b.list_dhcp_networks(),
                b.list_dhcp_servers(),
            )
        };
        assert_eq!(pools.len(), 1);
        assert_eq!(pools[0].ranges, "192.168.211.2-192.168.211.254");
        assert_eq!(nets.len(), 1);
        assert_eq!(nets[0].address, "192.168.211.0/24");
        assert_eq!(nets[0].gateway, "192.168.211.1");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].interface, "ether2");
        assert_eq!(servers[0].address_pool, pools[0].name);

        // 4. Verify STD_SET (disable/enable) on [23, 0] and STD_ADD on [23, 1] Leases & [23, 2] Networks
        let srv_id = stable_obj_id(&servers[0].id);
        let mut srv_set = M2Message::new();
        srv_set.add_u32_array(SYS_TO, vec![23, 0]);
        srv_set.add_u32(SYS_CMD, STD_SET);
        srv_set.add_u32(STD_ID, srv_id);
        srv_set.add_bool(STD_DISABLED, true);
        let set_rep = dispatch_message(&mut session, &srv_set, &engine);
        assert!(set_rep[0].get_u32(SYS_ERRNO).is_none());
        assert!(engine.lock().unwrap().backend().list_dhcp_servers()[0].disabled);

        let mut lease_add = M2Message::new();
        lease_add.add_u32_array(SYS_TO, vec![23, 1]);
        lease_add.add_u32(SYS_CMD, STD_ADD);
        lease_add.add_u32(0x65, ipv4_to_le_u32(Ipv4Addr::new(192, 168, 211, 50)));
        lease_add.add_raw(0x64, vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        lease_add.add_u32(0x79, srv_id);
        let la_rep = dispatch_message(&mut session, &lease_add, &engine);
        assert!(la_rep[0].get_u32(SYS_ERRNO).is_none());
        assert_eq!(engine.lock().unwrap().backend().list_dhcp_leases().len(), 1);
    }

    #[test]
    fn winbox_system_packages_and_update_flow() {
        let tmp_dir =
            std::env::temp_dir().join(format!("openros-wb-pkg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(tmp_dir.join("packages")).unwrap();
        std::fs::write(tmp_dir.join("packages/extra-tools.sqfs"), b"fake-sqfs").unwrap();
        std::fs::write(
            tmp_dir.join("packages/extra-tools.meta"),
            "NAME=extra-tools\nVERSION=0.2.6\nDESCRIPTION=Extra CLI tools\n",
        )
        .unwrap();

        let mut eng = Engine::new(openros_sys::MockBackend::new());
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let mut session = SessionState::new("admin".into());

        // 1. Capabilities on [24, 23] (Packages) & [24, 24] (Check For Updates)
        let mut cap_pkg = M2Message::new();
        cap_pkg.add_u32_array(SYS_TO, vec![24, 23]);
        cap_pkg.add_u32(SYS_CMD, STD_CAPABILITIES);
        let cap_pkg_rep = dispatch_message(&mut session, &cap_pkg, &engine);
        let pkg_cmds: Vec<u32> = cap_pkg_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                crate::m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => {
                    Some(arr.iter().filter_map(|m| m.get_u32(STD_ID)).collect())
                }
                _ => None,
            })
            .unwrap_or_default();
        assert!(pkg_cmds.contains(&1));
        assert!(pkg_cmds.contains(&2));
        assert!(pkg_cmds.contains(&3));
        assert!(pkg_cmds.contains(&4));
        assert!(pkg_cmds.contains(&STD_START));
        assert!(pkg_cmds.contains(&STD_POLL));

        let mut cap_upd = M2Message::new();
        cap_upd.add_u32_array(SYS_TO, vec![24, 24]);
        cap_upd.add_u32(SYS_CMD, STD_CAPABILITIES);
        let cap_upd_rep = dispatch_message(&mut session, &cap_upd, &engine);
        let upd_cmds: Vec<u32> = cap_upd_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                crate::m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => {
                    Some(arr.iter().filter_map(|m| m.get_u32(STD_ID)).collect())
                }
                _ => None,
            })
            .unwrap_or_default();
        assert!(upd_cmds.contains(&4)); // Check For Updates
        assert!(upd_cmds.contains(&5)); // Apply Changes

        // 2. List [24, 23] must contain routeros, sub-packages, and extra-tools
        let mut list_req = M2Message::new();
        list_req.add_u32_array(SYS_TO, vec![24, 23]);
        list_req.add_u32(SYS_CMD, STD_LIST);
        let list_rep = dispatch_message(&mut session, &list_req, &engine);
        let objs = list_rep[0]
            .fields
            .iter()
            .find_map(|(k, v)| match v {
                crate::m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => {
                    Some(arr.clone())
                }
                _ => None,
            })
            .unwrap_or_default();
        let routeros_obj = objs
            .iter()
            .find(|o| o.get_text(0x01).as_deref() == Some("routeros"))
            .expect("routeros package missing");
        let extra_obj = objs
            .iter()
            .find(|o| o.get_text(0x01).as_deref() == Some("extra-tools"))
            .expect("extra-tools package missing");
        let routeros_id = routeros_obj.get_u32(STD_ID).unwrap();
        let extra_id = extra_obj.get_u32(STD_ID).unwrap();

        // 3. Disabling core 'routeros' must fail cleanly; disabling 'extra-tools' schedules it
        let mut dis_core = M2Message::new();
        dis_core.add_u32_array(SYS_TO, vec![24, 23]);
        dis_core.add_u32(SYS_CMD, 3);
        dis_core.add_u32(STD_ID, routeros_id);
        let dis_core_rep = dispatch_message(&mut session, &dis_core, &engine);
        assert!(dis_core_rep[0].get_u32(SYS_ERRNO).is_some());

        let mut dis_extra = M2Message::new();
        dis_extra.add_u32_array(SYS_TO, vec![24, 23]);
        dis_extra.add_u32(SYS_CMD, 3);
        dis_extra.add_u32(STD_ID, extra_id);
        let dis_extra_rep = dispatch_message(&mut session, &dis_extra, &engine);
        assert!(dis_extra_rep[0].get_u32(SYS_ERRNO).is_none());

        // 4. Check Installation ([24, 23] STD_START)
        let mut chk_req = M2Message::new();
        chk_req.add_u32_array(SYS_TO, vec![24, 23]);
        chk_req.add_u32(SYS_CMD, STD_START);
        let chk_rep = dispatch_message(&mut session, &chk_req, &engine);
        assert_eq!(chk_rep[0].get_bool(STD_FINISHED), Some(true));
        assert!(
            chk_rep[0]
                .get_text(0x01)
                .unwrap_or_default()
                .contains("extra packages: 1")
        );

        // 5. Check For Updates [24, 24] STD_SUBSCRIBE + SET channel=testing pushes live item update
        let mut upd_sub = M2Message::new();
        upd_sub.add_u32_array(SYS_TO, vec![24, 24]);
        upd_sub.add_u32_array(SYS_FROM, vec![7, 42]);
        upd_sub.add_u32(SYS_CMD, STD_SUBSCRIBE);
        assert!(
            dispatch_message(&mut session, &upd_sub, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let mut upd_set = M2Message::new();
        upd_set.add_u32_array(SYS_TO, vec![24, 24]);
        upd_set.add_u32(SYS_CMD, STD_ITEM_SET);
        upd_set.add_u32(0x0A, 2); // testing
        let upd_set_rep = dispatch_message(&mut session, &upd_set, &engine);
        assert_eq!(upd_set_rep[0].get_u32(0x0A), Some(2));
        assert_eq!(
            upd_set_rep[0].get_text(0x01).as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        // Immediate live push event to subscribed [24, 24] client window [7, 42]
        assert_eq!(upd_set_rep.len(), 2);
        assert_eq!(upd_set_rep[1].get_u32_array(SYS_TO), Some(&[7, 42][..]));
        assert_eq!(upd_set_rep[1].get_u32_array(SYS_FROM), Some(&[24, 24][..]));
        assert_eq!(upd_set_rep[1].get_u32(SYS_TYPE), Some(1));
        assert_eq!(upd_set_rep[1].get_u32(0x0A), Some(2));

        // 6. Stale older cached latest-version is automatically cleared on reload
        {
            let mut stale = engine.lock().unwrap().package_update_state();
            stale.latest_version = "0.1.0".into();
            stale.changelog = "stale old changelog".into();
            engine
                .lock()
                .unwrap()
                .save_package_update_state(&stale)
                .unwrap();
            let refreshed = engine.lock().unwrap().package_update_state();
            assert_eq!(refreshed.latest_version, env!("CARGO_PKG_VERSION"));
            assert!(refreshed.changelog.is_empty());
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn winbox_file_upload_and_files_list_roundtrip() {
        let tmp_dir =
            std::env::temp_dir().join(format!("openros-wb-upload-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let mut eng = Engine::new(openros_sys::MockBackend::new());
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let mut session = SessionState::new("admin".into());

        // Build a minimal valid tar .orospkg payload
        let manifest = b"KIND=extra\nNAME=iot\nVERSION=0.3.1\nDESCRIPTION=MQTT\n";
        let mut payload = vec![0u8; 512 + 512 + 1024];
        payload[..12].copy_from_slice(b"manifest.env");
        let oct = format!("{:011o}\0", manifest.len());
        payload[124..136].copy_from_slice(oct.as_bytes());
        payload[512..512 + manifest.len()].copy_from_slice(manifest);

        // 1. Open upload ([2, 2] cmd=1)
        let mut open_req = M2Message::new();
        open_req.add_u32_array(SYS_TO, vec![2, 2]);
        open_req.add_u32(SYS_CMD, 1);
        open_req.add_string(0x01, "iot-0.3.1-x86_64.orospkg");
        open_req.add_u64(0x02, payload.len() as u64);
        let open_rep = dispatch_message(&mut session, &open_req, &engine);
        assert!(open_rep[0].get_u32(SYS_ERRNO).is_none());
        let handle = open_rep[0].get_u32(STD_ID).expect("upload handle missing");

        // 2. Write two chunks ([2, 2] cmd=2)
        for chunk in payload.chunks(1024) {
            let mut wr = M2Message::new();
            wr.add_u32_array(SYS_TO, vec![2, 2]);
            wr.add_u32(SYS_CMD, 2);
            wr.add_u32(STD_ID, handle);
            wr.add_raw(0x03, chunk.to_vec());
            let wr_rep = dispatch_message(&mut session, &wr, &engine);
            assert!(wr_rep[0].get_u32(SYS_ERRNO).is_none());
        }

        // 3. Close ([2, 2] cmd=5)
        let mut close_req = M2Message::new();
        close_req.add_u32_array(SYS_TO, vec![2, 2]);
        close_req.add_u32(SYS_CMD, 5);
        close_req.add_u32(STD_ID, handle);
        let close_rep = dispatch_message(&mut session, &close_req, &engine);
        assert!(close_rep[0].get_u32(SYS_ERRNO).is_none());

        // 4. Verify file exists on disk and appears in [72] & [72, 5] with exact schema fields
        let saved = tmp_dir.join("iot-0.3.1-x86_64.orospkg");
        assert_eq!(std::fs::read(&saved).unwrap(), payload);

        let mut list_req = M2Message::new();
        list_req.add_u32_array(SYS_TO, vec![72, 5]);
        list_req.add_u32(SYS_CMD, STD_LIST);
        let list_rep = dispatch_message(&mut session, &list_req, &engine);
        let objs = list_rep[0].get_msg_array(STD_OBJECTS).unwrap_or(&[]);
        assert_eq!(objs.len(), 1);
        assert_eq!(
            objs[0].get_text(0x01).as_deref(),
            Some("iot-0.3.1-x86_64.orospkg")
        );
        assert_eq!(objs[0].get_text(0x07).as_deref(), Some("package"));
        assert_eq!(objs[0].get_u64(0x0E), Some(payload.len() as u64));

        // 5. Also verify System -> Packages ([24, 23]) immediately sees staged 'iot' package
        let mut pkg_req = M2Message::new();
        pkg_req.add_u32_array(SYS_TO, vec![24, 23]);
        pkg_req.add_u32(SYS_CMD, STD_LIST);
        let pkg_rep = dispatch_message(&mut session, &pkg_req, &engine);
        let pkg_objs = pkg_rep[0].get_msg_array(STD_OBJECTS).unwrap_or(&[]);
        assert!(
            pkg_objs
                .iter()
                .any(|o| o.get_text(0x01).as_deref() == Some("iot")
                    && o.get_bool(0x0B) == Some(false)
                    && o.get_u32(0x07) == Some(4))
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn winbox_queue_types_simple_queues_and_queue_tree() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. Built-in Queue Types ([20, 10]) must be pre-populated with default-small = 0xFFFF_FFFE
        let mut qt_list = M2Message::new();
        qt_list.add_u32_array(SYS_TO, vec![20, 10]);
        qt_list.add_u32(SYS_CMD, STD_LIST);
        let qt_rep = dispatch_message(&mut session, &qt_list, &engine);
        let qts = qt_rep[0].get_msg_array(STD_OBJECTS).unwrap_or(&[]);
        assert!(qts.len() >= 10, "expected built-in RouterOS queue types");
        assert!(
            qts.iter().any(|q| q.get_u32(STD_ID) == Some(0xFFFF_FFFE)
                && q.get_text(0x16).as_deref() == Some("default-small")
                && q.get_u32(0x15) == Some(2)),
            "default-small must have STD_ID=0xFFFF_FFFE and kind=2 (pfifo)"
        );

        // 2. Add custom CAKE queue type (kind=10)
        let mut qt_add = M2Message::new();
        qt_add.add_u32_array(SYS_TO, vec![20, 10]);
        qt_add.add_u32(SYS_CMD, STD_ADD);
        qt_add.add_string(0x16, "my-cake");
        qt_add.add_u32(0x15, 10);
        let qt_add_rep = dispatch_message(&mut session, &qt_add, &engine);
        assert!(qt_add_rep[0].get_u32(SYS_ERRNO).is_none());
        let cake_id = qt_add_rep[0].get_u32(STD_ID).unwrap();

        // 3. Add Simple Queue ([20, 9]) with IPv4 Target 192.168.200.5/32 & Max Limit 2M/5M
        let mut tgt = M2Message::new();
        tgt.add_u32(0x01, ipv4_to_le_u32(Ipv4Addr::new(192, 168, 200, 5)));
        tgt.add_u32(0x02, prefix_to_mask_le(32));
        let mut sq_add = M2Message::new();
        sq_add.add_u32_array(SYS_TO, vec![20, 9]);
        sq_add.add_u32(SYS_CMD, STD_ADD);
        sq_add.add_string(0x02, "client-5");
        sq_add.add_msg_array(0x72, vec![tgt]);
        sq_add.add_u64(0xD8, 2_000_000);
        sq_add.add_u64(0x13C, 5_000_000);
        sq_add.add_u32(0x0A, cake_id);
        sq_add.add_u32(0x4B, cake_id);
        let sq_rep = dispatch_message(&mut session, &sq_add, &engine);
        assert!(
            sq_rep[0].get_u32(SYS_ERRNO).is_none(),
            "Simple Queue add failed: {:?}",
            sq_rep[0].get_text(SYS_ERRSTR)
        );
        let sq_id = sq_rep[0].get_u32(STD_ID).unwrap();

        // Verify Simple Queue list roundtrip
        let mut sq_list = M2Message::new();
        sq_list.add_u32_array(SYS_TO, vec![20, 9]);
        sq_list.add_u32(SYS_CMD, STD_LIST);
        let sq_list_rep = dispatch_message(&mut session, &sq_list, &engine);
        let sqs = sq_list_rep[0].get_msg_array(STD_OBJECTS).unwrap_or(&[]);
        assert_eq!(sqs.len(), 1);
        assert_eq!(sqs[0].get_u32(STD_ID), Some(sq_id));
        assert_eq!(sqs[0].get_u64(0xD8), Some(2_000_000));
        assert_eq!(sqs[0].get_u64(0x13C), Some(5_000_000));
        assert_eq!(sqs[0].get_u32(0x0A), Some(cake_id));

        // 4. Add Queue Tree ([20, 12]) under global (16777204) with default-small (0xFFFF_FFFE)
        let mut tree_add = M2Message::new();
        tree_add.add_u32_array(SYS_TO, vec![20, 12]);
        tree_add.add_u32(SYS_CMD, STD_ADD);
        tree_add.add_string(0x02, "wan-download");
        tree_add.add_u32(0x01, 16_777_204);
        tree_add.add_u32(0x0A, 0xFFFF_FFFE);
        tree_add.add_u64(0xD8, 50_000_000);
        let tree_rep = dispatch_message(&mut session, &tree_add, &engine);
        assert!(
            tree_rep[0].get_u32(SYS_ERRNO).is_none(),
            "Queue Tree add failed: {:?}",
            tree_rep[0].get_text(SYS_ERRSTR)
        );
        let mut tree_list = M2Message::new();
        tree_list.add_u32_array(SYS_TO, vec![20, 12]);
        tree_list.add_u32(SYS_CMD, STD_LIST);
        let tree_list_rep = dispatch_message(&mut session, &tree_list, &engine);
        let trees = tree_list_rep[0].get_msg_array(STD_OBJECTS).unwrap_or(&[]);
        assert_eq!(trees.len(), 1);
        assert_eq!(trees[0].get_u32(0x01), Some(16_777_204));
        assert_eq!(trees[0].get_u32(0x0A), Some(0xFFFF_FFFE));
        assert_eq!(trees[0].get_u64(0xD8), Some(50_000_000));
    }

    #[test]
    fn winbox_tools_traffic_monitor_gen_email_speedtest_and_traffic_flow() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. Traffic Monitor ([20, 49]) CRUD
        let mut tm_add = M2Message::new();
        tm_add.add_u32_array(SYS_TO, vec![20, 49]);
        tm_add.add_u32(SYS_CMD, STD_ADD);
        tm_add.add_string(STD_NAME, "tmon1");
        tm_add.add_u32(0x07, 1); // ether1
        tm_add.add_u32(0x0C, 1); // transmitted
        tm_add.add_u32(0x0B, 1); // above
        tm_add.add_u32(0x0A, 10_000_000);
        let tm_rep = dispatch_message(&mut session, &tm_add, &engine);
        assert!(tm_rep[0].get_u32(SYS_ERRNO).is_none());
        let mut tm_list = M2Message::new();
        tm_list.add_u32_array(SYS_TO, vec![20, 49]);
        tm_list.add_u32(SYS_CMD, STD_LIST);
        let tm_list_rep = dispatch_message(&mut session, &tm_list, &engine);
        let tms = tm_list_rep[0].get_msg_array(STD_OBJECTS).unwrap_or(&[]);
        assert_eq!(tms.len(), 1);
        assert_eq!(tms[0].get_text(STD_NAME).as_deref(), Some("tmon1"));

        // 2. Traffic Generator ([119, 1]) settings + Start/Stop
        let mut tg_set = M2Message::new();
        tg_set.add_u32_array(SYS_TO, vec![119, 1]);
        tg_set.add_u32(SYS_CMD, STD_ITEM_SET);
        tg_set.add_u32(0x05, 7);
        assert!(
            dispatch_message(&mut session, &tg_set, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let mut tg_start = M2Message::new();
        tg_start.add_u32_array(SYS_TO, vec![119, 1]);
        tg_start.add_u32(SYS_CMD, 1);
        assert_eq!(
            dispatch_message(&mut session, &tg_start, &engine)[0].get_bool(0x01),
            Some(true)
        );
        let mut tg_get = M2Message::new();
        tg_get.add_u32_array(SYS_TO, vec![119, 1]);
        tg_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let tg_get_rep = dispatch_message(&mut session, &tg_get, &engine);
        assert_eq!(tg_get_rep[0].get_u32(0x05), Some(7));
        assert_eq!(tg_get_rep[0].get_bool(0x01), Some(true));

        // 3. Email Settings ([40]) SET + GET
        let mut em_set = M2Message::new();
        em_set.add_u32_array(SYS_TO, vec![40]);
        em_set.add_u32(SYS_CMD, STD_ITEM_SET);
        em_set.add_u32(0x01, ipv4_to_le_u32(Ipv4Addr::new(103, 142, 214, 75)));
        em_set.add_u32(0x07, 587);
        em_set.add_u32(0x0D, 2); // start tls
        em_set.add_string(0x03, "dionipe@openros.id");
        assert!(
            dispatch_message(&mut session, &em_set, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let mut em_get = M2Message::new();
        em_get.add_u32_array(SYS_TO, vec![40]);
        em_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let em_rep = dispatch_message(&mut session, &em_get, &engine);
        assert_eq!(em_rep[0].get_u32(0x07), Some(587));
        assert_eq!(em_rep[0].get_u32(0x0D), Some(2));
        assert_eq!(
            em_rep[0].get_text(0x03).as_deref(),
            Some("dionipe@openros.id")
        );

        // 4. Traffic Flow Settings ([97, 1]) & Targets ([97, 2])
        let mut tf_set = M2Message::new();
        tf_set.add_u32_array(SYS_TO, vec![97, 1]);
        tf_set.add_u32(SYS_CMD, STD_ITEM_SET);
        tf_set.add_bool(0x01, true);
        tf_set.add_u32_array(0x02, vec![1]); // ether1
        tf_set.add_u32(0x04, 1024);
        assert!(
            dispatch_message(&mut session, &tf_set, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let mut tf_get = M2Message::new();
        tf_get.add_u32_array(SYS_TO, vec![97, 1]);
        tf_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let tf_rep = dispatch_message(&mut session, &tf_get, &engine);
        assert_eq!(tf_rep[0].get_bool(0x01), Some(true));
        assert_eq!(tf_rep[0].get_u32(0x04), Some(1024));

        let mut tgt_add = M2Message::new();
        tgt_add.add_u32_array(SYS_TO, vec![97, 2]);
        tgt_add.add_u32(SYS_CMD, STD_ADD);
        tgt_add.add_u32(0x01, ipv4_to_le_u32(Ipv4Addr::new(10, 0, 0, 50)));
        tgt_add.add_u32(0x02, 2055);
        tgt_add.add_u32(0x03, 10); // IPFIX
        assert!(
            dispatch_message(&mut session, &tgt_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        // 5. Speed Test ([29, 2]) capabilities & cancel
        let mut st_cap = M2Message::new();
        st_cap.add_u32_array(SYS_TO, vec![29, 2]);
        st_cap.add_u32(SYS_CMD, STD_CAPABILITIES);
        let st_cap_rep = dispatch_message(&mut session, &st_cap, &engine);
        let st_cmds: Vec<u32> = st_cap_rep[0]
            .get_msg_array(STD_OBJECTS)
            .unwrap_or(&[])
            .iter()
            .filter_map(|m| m.get_u32(STD_ID))
            .collect();
        assert!(st_cmds.contains(&1) && st_cmds.contains(&2) && st_cmds.contains(&3));
    }

    #[test]
    fn winbox_extra_packages_all_six_backends_and_config_renderers() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 0. System -> Ports ([52, 1]) dropdown
        let mut ports_req = M2Message::new();
        ports_req.add_u32_array(SYS_TO, vec![52, 1]);
        ports_req.add_u32(SYS_CMD, STD_LIST);
        let ports_rep = dispatch_message(&mut session, &ports_req, &engine);
        assert!(ports_rep[0].get_msg_array(STD_OBJECTS).unwrap().len() >= 4);

        // 1. GPS ([58, 1]) SET + GET + config render
        let mut gps_set = M2Message::new();
        gps_set.add_u32_array(SYS_TO, vec![58, 1]);
        gps_set.add_u32(SYS_CMD, STD_ITEM_SET);
        gps_set.add_bool(0x01, true);
        gps_set.add_u32(0x02, 4); // usb1 (/dev/ttyACM0)
        gps_set.add_bool(0x03, true);
        assert!(
            dispatch_message(&mut session, &gps_set, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let mut gps_get = M2Message::new();
        gps_get.add_u32_array(SYS_TO, vec![58, 1]);
        gps_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let gps_rep = dispatch_message(&mut session, &gps_get, &engine);
        assert_eq!(gps_rep[0].get_bool(0x01), Some(true));
        assert_eq!(gps_rep[0].get_u32(0x02), Some(4));
        let gps_row = engine.lock().unwrap().backend().list_generic("system/gps")[0].clone();
        assert!(extra_packages::render_gps_conf(&gps_row).contains("GPS_DEV=\"/dev/ttyACM0\""));

        // 2. UPS ([54, 1]) ADD + LIST + NUT ups.conf render
        let mut ups_add = M2Message::new();
        ups_add.add_u32_array(SYS_TO, vec![54, 1]);
        ups_add.add_u32(SYS_CMD, STD_ADD);
        ups_add.add_string(0x02, "apc-rack");
        ups_add.add_u32(0x1A, 100); // usbhid1
        assert!(
            dispatch_message(&mut session, &ups_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let ups_rows = engine.lock().unwrap().backend().list_generic("system/ups");
        let nut_cfg = extra_packages::render_nut_ups_conf(&ups_rows);
        assert!(nut_cfg.contains("[apc-rack]") && nut_cfg.contains("driver = usbhid-ups"));

        // 3. Container ([146, 1] + [146] Start/Stop + [146, 5] Config)
        let mut c_add = M2Message::new();
        c_add.add_u32_array(SYS_TO, vec![146, 1]);
        c_add.add_u32(SYS_CMD, STD_ADD);
        c_add.add_string(STD_NAME, "pihole");
        c_add.add_string(0x13, "pihole/pihole:latest");
        let c_id = dispatch_message(&mut session, &c_add, &engine)[0]
            .get_u32(STD_ID)
            .unwrap();
        let mut c_start = M2Message::new();
        c_start.add_u32_array(SYS_TO, vec![146]);
        c_start.add_u32(SYS_CMD, 2);
        c_start.add_u32(STD_ID, c_id);
        assert!(
            dispatch_message(&mut session, &c_start, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let mut c_list = M2Message::new();
        c_list.add_u32_array(SYS_TO, vec![146, 1]);
        c_list.add_u32(SYS_CMD, STD_LIST);
        let c_objs = dispatch_message(&mut session, &c_list, &engine)[0]
            .get_msg_array(STD_OBJECTS)
            .unwrap()
            .to_vec();
        assert_eq!(c_objs.len(), 1);
        assert_eq!(c_objs[0].get_u32(0x05), Some(2)); // running (R)

        // 4. User Manager ([100, 3] Router + [100, 4] User + FreeRADIUS render)
        let mut r_addr = M2Message::new();
        r_addr.add_u32(0xFEFF1F, 1);
        r_addr.add_u32(0xFEFF20, ipv4_to_le_u32(Ipv4Addr::new(10, 10, 0, 1)));
        let mut um_r = M2Message::new();
        um_r.add_u32_array(SYS_TO, vec![100, 3]);
        um_r.add_u32(SYS_CMD, STD_ADD);
        um_r.add_string(STD_NAME, "nas-core");
        um_r.add_msg(0x05, r_addr);
        um_r.add_string(0x01, "supersecret");
        assert!(
            dispatch_message(&mut session, &um_r, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let mut um_u = M2Message::new();
        um_u.add_u32_array(SYS_TO, vec![100, 4]);
        um_u.add_u32(SYS_CMD, STD_ADD);
        um_u.add_string(STD_NAME, "alice");
        um_u.add_string(0x01, "pass123");
        assert!(
            dispatch_message(&mut session, &um_u, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let (um_routers, um_users) = {
            let g = engine.lock().unwrap();
            (
                g.backend().list_generic("user-manager/router"),
                g.backend().list_generic("user-manager/user"),
            )
        };
        let clients_cfg = extra_packages::render_freeradius_clients(&um_routers);
        assert!(clients_cfg.contains("client nas-core") && clients_cfg.contains("10.10.0.1"));
        let users_cfg = extra_packages::render_freeradius_users(&um_users, &[], &[], &[]);
        assert!(users_cfg.contains("alice Cleartext-Password := \"pass123\""));

        // 5. IoT MQTT ([143, 2] Broker + [143, 1] Publish)
        let mut mq_add = M2Message::new();
        mq_add.add_u32_array(SYS_TO, vec![143, 2]);
        mq_add.add_u32(SYS_CMD, STD_ADD);
        mq_add.add_string(STD_NAME, "local-mqtt");
        mq_add.add_string(0x01, "127.0.0.1");
        mq_add.add_u32(0x02, 1883);
        let mq_id = dispatch_message(&mut session, &mq_add, &engine)[0]
            .get_u32(STD_ID)
            .unwrap();
        let mut mq_pub = M2Message::new();
        mq_pub.add_u32_array(SYS_TO, vec![143, 1]);
        mq_pub.add_u32(SYS_CMD, 1);
        mq_pub.add_u32(STD_ID, mq_id);
        mq_pub.add_string(0x02, "openros/test");
        mq_pub.add_string(0x03, "hello");
        assert!(
            dispatch_message(&mut session, &mq_pub, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        // 6. IPv6 ND ([31, 1] Interface + [31, 2] Prefix + radvd.conf render)
        let mut nd_if = M2Message::new();
        nd_if.add_u32_array(SYS_TO, vec![31, 1]);
        nd_if.add_u32(SYS_CMD, STD_ADD);
        nd_if.add_u32(0x01, 1); // ether1
        nd_if.add_u32(0x0A, 1800);
        assert!(
            dispatch_message(&mut session, &nd_if, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let mut nd_pfx = M2Message::new();
        nd_pfx.add_u32_array(SYS_TO, vec![31, 2]);
        nd_pfx.add_u32(SYS_CMD, STD_ADD);
        nd_pfx.add_ip6(
            0x01,
            std::net::Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 0).octets(),
        );
        nd_pfx.add_u32(0x02, 64);
        nd_pfx.add_u32(0x03, 1); // ether1
        assert!(
            dispatch_message(&mut session, &nd_pfx, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let (nd_ifs, nd_pfxs) = {
            let g = engine.lock().unwrap();
            (
                g.backend().list_generic("ipv6/nd"),
                g.backend().list_generic("ipv6/nd/prefix"),
            )
        };
        let radvd = extra_packages::render_radvd_conf(&nd_ifs, &nd_pfxs, &["ether1".into()]);
        assert!(radvd.contains("interface ether1") && radvd.contains("prefix 2001:db8:1::/64"));
    }

    #[test]
    fn winbox_certificates_sign_ovpn_export_and_pppoe_scan() {
        let mut eng = Engine::new(openros_sys::MockBackend::new());
        let tmp_dir =
            std::env::temp_dir().join(format!("openros-ovpn-winbox-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let mut session = SessionState::new("admin".into());

        // 1. Certificates ([19, 1]) exposes built-in signed 'openros-tls' (u5b=1) immediately
        let mut c_list = M2Message::new();
        c_list.add_u32_array(SYS_TO, vec![19, 1]);
        c_list.add_u32(SYS_CMD, STD_LIST);
        let c_objs = dispatch_message(&mut session, &c_list, &engine)[0]
            .get_msg_array(STD_OBJECTS)
            .unwrap()
            .to_vec();
        assert!(
            c_objs
                .iter()
                .any(|o| o.get_text(STD_NAME).as_deref() == Some("openros-tls")
                    && o.get_u32(0x5B) == Some(1)
                    && o.get_bool(0x5C) == Some(true)
                    && o.get_bool(0x0C) == Some(true))
        );

        // 2. Add cert1 + Sign via cmd=9 -> u5b becomes 1 (selectable in OVPN Server!)
        let mut c_add = M2Message::new();
        c_add.add_u32_array(SYS_TO, vec![19, 1]);
        c_add.add_u32(SYS_CMD, STD_ADD);
        c_add.add_string(STD_NAME, "cert1");
        c_add.add_string(0x71, "vpn.openros.local");
        let c1_id = dispatch_message(&mut session, &c_add, &engine)[0]
            .get_u32(STD_ID)
            .unwrap();
        let mut c_sign = M2Message::new();
        c_sign.add_u32_array(SYS_TO, vec![19, 1]);
        c_sign.add_u32(SYS_CMD, 9);
        c_sign.add_u32(STD_ID, c1_id);
        let sign_rep = dispatch_message(&mut session, &c_sign, &engine);
        assert!(sign_rep[0].get_u32(SYS_ERRNO).is_none());
        let c_objs2 = dispatch_message(&mut session, &c_list, &engine)[0]
            .get_msg_array(STD_OBJECTS)
            .unwrap()
            .to_vec();
        assert!(c_objs2.iter().any(
            |o| o.get_text(STD_NAME).as_deref() == Some("cert1") && o.get_u32(0x5B) == Some(1)
        ));

        // 3. Add OVPN Server ([27, 54]) using signed cert1 + Export .ovpn ([27, 53] cmd=421)
        let mut ov_add = M2Message::new();
        ov_add.add_u32_array(SYS_TO, vec![27, 54]);
        ov_add.add_u32(SYS_CMD, STD_ADD);
        ov_add.add_string(STD_NAME, "ovpn-server1");
        ov_add.add_u32(0xC9, 1194);
        ov_add.add_u32(0xD1, c1_id);
        let ov_rep = dispatch_message(&mut session, &ov_add, &engine);
        assert!(ov_rep[0].get_u32(SYS_ERRNO).is_none());
        let ov_id = ov_rep[0].get_u32(STD_ID).unwrap();

        let mut ov_exp = M2Message::new();
        ov_exp.add_u32_array(SYS_TO, vec![27, 53]);
        ov_exp.add_u32(SYS_CMD, 421);
        ov_exp.add_u32(0x1AC, ov_id);
        ov_exp.add_string(0x1A8, "vpn.dionipe.id");
        let exp_rep = dispatch_message(&mut session, &ov_exp, &engine);
        assert!(exp_rep[0].get_u32(SYS_ERRNO).is_none());
        let ovpn_txt = std::fs::read_to_string(tmp_dir.join("ovpn-server1.ovpn")).unwrap();
        assert!(ovpn_txt.contains("remote vpn.dionipe.id 1194"));

        // 4. [R-05] PPPoE AC Scan ([27, 15] STD_START) explicitly refuses until active PADI scan exists
        let mut scan_req = M2Message::new();
        scan_req.add_u32_array(SYS_TO, vec![27, 15]);
        scan_req.add_u32(SYS_CMD, STD_START);
        scan_req.add_u32(0x01, 1);
        let scan_rep = dispatch_message(&mut session, &scan_req, &engine);
        assert_eq!(scan_rep[0].get_u32(SYS_ERRNO), Some(ERR_UNSUPPORTED));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn winbox_bgp_instances_connections_and_mpls_ldp_roundtrip() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. BGP Instance ([44, 48]) ADD + LIST
        let mut bi_add = M2Message::new();
        bi_add.add_u32_array(SYS_TO, vec![44, 48]);
        bi_add.add_u32(SYS_CMD, STD_ADD);
        bi_add.add_string(STD_NAME, "bgp-core");
        bi_add.add_u32(0x2C3005, 65001);
        bi_add.add_u32(0x2C3004, ipv4_to_le_u32(Ipv4Addr::new(10, 255, 0, 1)));
        let bi_rep = dispatch_message(&mut session, &bi_add, &engine);
        assert!(bi_rep[0].get_u32(SYS_ERRNO).is_none());
        let bi_id = bi_rep[0].get_u32(STD_ID).unwrap();

        // 2. BGP Connection ([44, 34]) referencing Instance -> renders valid FRR BGP config
        let mut r_addr = M2Message::new();
        r_addr.add_u32(0xFEFF1F, 1);
        r_addr.add_u32(0xFEFF20, ipv4_to_le_u32(Ipv4Addr::new(192, 168, 200, 254)));
        let mut bc_add = M2Message::new();
        bc_add.add_u32_array(SYS_TO, vec![44, 34]);
        bc_add.add_u32(SYS_CMD, STD_ADD);
        bc_add.add_string(STD_NAME, "peer-isp");
        bc_add.add_u32(0x2C220A, bi_id);
        bc_add.add_msg(0x2C2202, r_addr);
        bc_add.add_u32(0x2C2011, 65000);
        assert!(
            dispatch_message(&mut session, &bc_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        // 3. MPLS LDP Instance ([44, 144]) + LDP Interface ([44, 145]) + MPLS Interface ([44, 151])
        let mut ldp_add = M2Message::new();
        ldp_add.add_u32_array(SYS_TO, vec![44, 144]);
        ldp_add.add_u32(SYS_CMD, STD_ADD);
        ldp_add.add_u32(0x2C9001, ipv4_to_le_u32(Ipv4Addr::new(10, 255, 0, 1)));
        ldp_add.add_string(STD_COMMENT, "core-ldp");
        assert!(
            dispatch_message(&mut session, &ldp_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let mut ldp_if = M2Message::new();
        ldp_if.add_u32_array(SYS_TO, vec![44, 145]);
        ldp_if.add_u32(SYS_CMD, STD_ADD);
        ldp_if.add_u32(0x2C9101, stable_iface_id("ether1")); // ether1
        assert!(
            dispatch_message(&mut session, &ldp_if, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        // 4. Verify Hybrid routing configs: BIRD 3 owns BGP (inherited from instance!), FRR owns MPLS LDP
        let snap = engine.lock().unwrap().backend().snapshot();
        let cfg = openros_routing::routing_config_from_tables(&snap.generic_tables);
        let bird = openros_routing::render_bird_config(&cfg, None).unwrap();
        assert!(
            bird.contains("protocol bgp bgp_peer_isp")
                && bird.contains("local as 65001;")
                && bird.contains("neighbor 192.168.200.254 as 65000;")
        );
        let frr = openros_routing::render_frr_config(&cfg).unwrap();
        assert!(!frr.contains("router bgp"));
        assert!(
            frr.contains("mpls ldp")
                && frr.contains("router-id 10.255.0.1")
                && frr.contains("interface ether1")
        );
    }

    #[test]
    fn winbox_hotspot_setup_wizard_and_tables_roundtrip() {
        let mut eng = Engine::new(openros_sys::MockBackend::new());
        let tmp_dir = std::env::temp_dir().join(format!(
            "openros-hotspot-winbox-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        eng.set_files_dir(tmp_dir.clone());
        let engine = Arc::new(Mutex::new(eng));
        let mut session = SessionState::new("admin".into());

        // 1. Run 9-page Hotspot Setup Wizard ([63], STD_SETUP)
        let mut state = M2Message::new();
        for page in 1u32..=9 {
            match page {
                1 => {
                    state.add_u32(0x01, 1); // ether1
                }
                2 => {
                    state.fields.retain(|(k, _)| !matches!(*k, 0x0B..=0x0D));
                    state.add_u32(0x0B, ipv4_to_le_u32(Ipv4Addr::new(10, 5, 50, 1)));
                    state.add_u32(0x0C, ipv4_to_le_u32(Ipv4Addr::new(255, 255, 255, 0)));
                    state.add_bool(0x0D, true);
                }
                8 => {
                    state.fields.retain(|(k, _)| *k != 0x51);
                    state.add_string(0x51, "hotspot.openros.local");
                }
                9 => {
                    state.fields.retain(|(k, _)| !matches!(*k, 0x29 | 0x2A));
                    state.add_string(0x29, "guest");
                    state.add_string(0x2A, "pass123");
                }
                _ => {}
            }
            let mut req = M2Message::new();
            req.add_u32_array(SYS_TO, vec![63]);
            req.add_u32(SYS_CMD, STD_SETUP);
            req.add_u32(crate::m2::STD_SETUP_PAGE, page);
            req.add_msg(crate::m2::STD_SETUP_STATE, state.clone());
            let rep = dispatch_message(&mut session, &req, &engine);
            assert!(
                rep[0].get_u32(SYS_ERRNO).is_none(),
                "wizard page {page} failed: {:?}",
                rep[0].get_text(SYS_ERRSTR)
            );
            if let Some(next_st) = rep[0].get_msg(crate::m2::STD_SETUP_STATE) {
                state = next_st.clone();
            }
        }

        // 2. Verify Servers ([63, 11]), Server Profiles ([63, 14]), Users ([63, 1]), User Profiles ([63, 3])
        for (path, min_len) in [
            (vec![63, 11], 1usize),
            (vec![63, 14], 2usize), // default + hsprof1
            (vec![63, 1], 1usize),
            (vec![63, 3], 1usize),
            (vec![63, 9], 1usize), // built-in ftp service port
        ] {
            let mut list_req = M2Message::new();
            list_req.add_u32_array(SYS_TO, path.clone());
            list_req.add_u32(SYS_CMD, STD_LIST);
            let rep = dispatch_message(&mut session, &list_req, &engine);
            let objs = rep[0].get_msg_array(STD_OBJECTS).unwrap_or(&[]);
            assert!(
                objs.len() >= min_len,
                "path {path:?} expected >= {min_len} items, got {}",
                objs.len()
            );
        }

        // 3. Add IP Binding bypassed ([63, 10]) and Walled Garden IP ([63, 12])
        let mut bind_add = M2Message::new();
        bind_add.add_u32_array(SYS_TO, vec![63, 10]);
        bind_add.add_u32(SYS_CMD, STD_ADD);
        bind_add.add_u32(0x07, ipv4_to_le_u32(Ipv4Addr::new(10, 5, 50, 99)));
        bind_add.add_u32(0x06, 1); // bypassed
        assert!(
            dispatch_message(&mut session, &bind_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let mut wg_add = M2Message::new();
        wg_add.add_u32_array(SYS_TO, vec![63, 12]);
        wg_add.add_u32(SYS_CMD, STD_ADD);
        wg_add.add_u32(0x34, ipv4_to_le_u32(Ipv4Addr::new(1, 1, 1, 1)));
        wg_add.add_u32(0x28, 0); // accept
        assert!(
            dispatch_message(&mut session, &wg_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        // 4. Verify nftables renders live table inet openros_hotspot with bypassed host & walled garden
        let snap = engine.lock().unwrap().backend().snapshot();
        let nft = openros_firewall::render_nftables(&snap).unwrap();
        assert!(
            nft.contains("table inet openros_hotspot")
                && nft.contains("chain hs_prerouting")
                && nft.contains("chain hs_forward")
                && nft.contains("10.5.50.99")
                && nft.contains("1.1.1.1")
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn winbox_dhcp_relay_full_crud_and_counters() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. Add DHCP Relay ([23, 4]) with two upstream DHCP servers, Option 82, delay threshold & local-address
        let mut add = M2Message::new();
        add.add_u32_array(SYS_TO, vec![23, 4]);
        add.add_u32(SYS_CMD, STD_ADD);
        add.add_string(0x02, "relay1");
        add.add_u32(0x01, stable_iface_id("ether1")); // ether1
        add.add_u32(0x08, 1); // VRF main
        add.add_u32_array(
            0x03,
            vec![
                ipv4_to_le_u32(Ipv4Addr::new(10, 10, 0, 2)),
                ipv4_to_le_u32(Ipv4Addr::new(10, 10, 0, 3)),
            ],
        );
        add.add_u32(0x05, 3); // delay-threshold 3s
        add.add_u32(0x04, ipv4_to_le_u32(Ipv4Addr::new(192, 168, 50, 1)));
        add.add_bool(0x09, true);
        add.add_bool(0x06, true);
        add.add_string(0x07, "core-sw-1");
        let add_rep = dispatch_message(&mut session, &add, &engine);
        assert!(add_rep[0].get_u32(SYS_ERRNO).is_none());
        let id = add_rep[0].get_u32(STD_ID).unwrap();

        // 2. LIST returns encoded relay with valid flags & servers
        let mut list = M2Message::new();
        list.add_u32_array(SYS_TO, vec![23, 4]);
        list.add_u32(SYS_CMD, STD_LIST);
        let objs = dispatch_message(&mut session, &list, &engine)[0]
            .get_msg_array(STD_OBJECTS)
            .unwrap()
            .to_vec();
        assert_eq!(objs.len(), 1);
        assert_eq!(objs[0].get_text(0x02).as_deref(), Some("relay1"));
        assert_eq!(objs[0].get_u32_array(0x03).unwrap().len(), 2);
        assert_eq!(objs[0].get_bool(0x06), Some(true));
        assert_eq!(objs[0].get_text(0x07).as_deref(), Some("core-sw-1"));
        assert_eq!(objs[0].get_bool(crate::m2::STD_INVALID), Some(false));

        // 3. SET disable + Reset Counters (cmd=1) + REMOVE
        let mut set = M2Message::new();
        set.add_u32_array(SYS_TO, vec![23, 4]);
        set.add_u32(SYS_CMD, STD_SET);
        set.add_u32(STD_ID, id);
        set.add_bool(STD_DISABLED, true);
        assert!(
            dispatch_message(&mut session, &set, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let mut rst = M2Message::new();
        rst.add_u32_array(SYS_TO, vec![23, 4]);
        rst.add_u32(SYS_CMD, 1);
        assert!(
            dispatch_message(&mut session, &rst, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let mut rem = M2Message::new();
        rem.add_u32_array(SYS_TO, vec![23, 4]);
        rem.add_u32(SYS_CMD, STD_REMOVE);
        rem.add_u32(STD_ID, id);
        assert!(
            dispatch_message(&mut session, &rem, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let after = dispatch_message(&mut session, &list, &engine)[0]
            .get_msg_array(STD_OBJECTS)
            .unwrap()
            .to_vec();
        assert!(after.is_empty());
    }

    #[test]
    fn winbox_capsman_manager_profiles_cap_interface_and_provisioning() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. Enable CAPsMAN Manager ([88, 155])
        let mut mgr_set = M2Message::new();
        mgr_set.add_u32_array(SYS_TO, vec![88, 155]);
        mgr_set.add_u32(SYS_CMD, STD_ITEM_SET);
        mgr_set.add_bool(0x01, true);
        mgr_set.add_u32(0x08, 1); // suggest-same-version
        assert!(
            dispatch_message(&mut session, &mgr_set, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        let mut mgr_get = M2Message::new();
        mgr_get.add_u32_array(SYS_TO, vec![88, 155]);
        mgr_get.add_u32(SYS_CMD, STD_ITEM_GET);
        let mgr_rep = &dispatch_message(&mut session, &mgr_get, &engine)[0];
        assert_eq!(mgr_rep.get_bool(0x01), Some(true));
        assert_eq!(mgr_rep.get_u32(0x08), Some(1));

        // 2. Create Channel ([88, 157]), Datapath ([88, 160]), Security ([88, 150]), Configuration ([88, 152])
        let mut ch_add = M2Message::new();
        ch_add.add_u32_array(SYS_TO, vec![88, 157]);
        ch_add.add_u32(SYS_CMD, STD_ADD);
        ch_add.add_string(STD_NAME, "ch-2g");
        ch_add.add_u32_array(0x6008, vec![2412, 2437, 2462]);
        ch_add.add_u32(0x6002, 7); // 2ghz-b/g/n
        let ch_id = dispatch_message(&mut session, &ch_add, &engine)[0]
            .get_u32(STD_ID)
            .unwrap();

        let mut dp_add = M2Message::new();
        dp_add.add_u32_array(SYS_TO, vec![88, 160]);
        dp_add.add_u32(SYS_CMD, STD_ADD);
        dp_add.add_string(STD_NAME, "dp-lan");
        dp_add.add_bool(0x8005, true); // local-forwarding
        let dp_id = dispatch_message(&mut session, &dp_add, &engine)[0]
            .get_u32(STD_ID)
            .unwrap();

        let mut sec_add = M2Message::new();
        sec_add.add_u32_array(SYS_TO, vec![88, 150]);
        sec_add.add_u32(SYS_CMD, STD_ADD);
        sec_add.add_string(STD_NAME, "sec-wpa2");
        sec_add.add_u32(0x2001, 2); // WPA2 PSK
        sec_add.add_string(0x2004, "supersecret123");
        let sec_id = dispatch_message(&mut session, &sec_add, &engine)[0]
            .get_u32(STD_ID)
            .unwrap();

        let mut cfg_add = M2Message::new();
        cfg_add.add_u32_array(SYS_TO, vec![88, 152]);
        cfg_add.add_u32(SYS_CMD, STD_ADD);
        cfg_add.add_string(STD_NAME, "cfg-office");
        cfg_add.add_string(0x1004, "OpenROS-WiFi");
        cfg_add.add_u32(0x100D, ch_id);
        cfg_add.add_u32(0x1010, dp_id);
        cfg_add.add_u32(0x1001, sec_id);
        let cfg_id = dispatch_message(&mut session, &cfg_add, &engine)[0]
            .get_u32(STD_ID)
            .unwrap();

        // 3. Create Provisioning rule ([88, 154])
        let mut prov_add = M2Message::new();
        prov_add.add_u32_array(SYS_TO, vec![88, 154]);
        prov_add.add_u32(SYS_CMD, STD_ADD);
        prov_add.add_u32(0x500A, 3); // create-dynamic-enabled
        prov_add.add_u32(0x500B, cfg_id);
        prov_add.add_string(0x500D, "office");
        assert!(
            dispatch_message(&mut session, &prov_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );

        // 4. Create CAP Interface ([20, 0] kind=61) — previously failed with "Unsupported virtual interface kind"!
        let mut cap_add = M2Message::new();
        cap_add.add_u32_array(SYS_TO, vec![20, 0]);
        cap_add.add_u32(SYS_CMD, STD_ADD);
        cap_add.add_u32(0x10001, capsman::CAP_IFACE_TYPE_CODE);
        cap_add.add_string(0x10006, "cap1");
        cap_add.add_u32(0x4001, cfg_id);
        cap_add.add_string(0x1004, "OpenROS-WiFi");
        let cap_rep = dispatch_message(&mut session, &cap_add, &engine);
        assert!(
            cap_rep[0].get_u32(SYS_ERRNO).is_none(),
            "CAP interface add failed: {:?}",
            cap_rep[0].get_text(SYS_ERRSTR)
        );
        let cap_id = cap_rep[0].get_u32(STD_ID).unwrap();
        assert!(cap_id >= capsman::CAP_IFACE_ID_BASE);

        // 5. LIST [20, 0] includes cap1 with type=61 & VRF=main (1), and REMOVE cleans it up
        let mut if_list = M2Message::new();
        if_list.add_u32_array(SYS_TO, vec![20, 0]);
        if_list.add_u32(SYS_CMD, STD_LIST);
        let if_objs = dispatch_message(&mut session, &if_list, &engine)[0]
            .get_msg_array(STD_OBJECTS)
            .unwrap()
            .to_vec();
        assert!(if_objs.iter().any(|o| {
            o.get_u32(STD_ID) == Some(cap_id)
                && o.get_u32(0x10001) == Some(61)
                && o.get_u32(0x10066) == Some(1)
                && o.get_text(0x1004).as_deref() == Some("OpenROS-WiFi")
        }));

        let mut cap_rem = M2Message::new();
        cap_rem.add_u32_array(SYS_TO, vec![20, 0]);
        cap_rem.add_u32(SYS_CMD, STD_REMOVE);
        cap_rem.add_u32(STD_ID, cap_id);
        assert!(
            dispatch_message(&mut session, &cap_rem, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
    }

    #[test]
    fn winbox_gre_ipip_eoip_macvlan_macsec_and_mka_profiles_roundtrip() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. MKA Profile ([130, 6]): built-in default + ADD new profile '1' with Server Priority 0
        let mut mp_add = M2Message::new();
        mp_add.add_u32_array(SYS_TO, vec![130, 6]);
        mp_add.add_u32(SYS_CMD, STD_ADD);
        mp_add.add_string(STD_NAME, "1");
        mp_add.add_u32(0x02, 0);
        let mp_rep = dispatch_message(&mut session, &mp_add, &engine);
        assert!(mp_rep[0].get_u32(SYS_ERRNO).is_none());
        let mp_id = mp_rep[0].get_u32(STD_ID).unwrap();

        let mut mp_list = M2Message::new();
        mp_list.add_u32_array(SYS_TO, vec![130, 6]);
        mp_list.add_u32(SYS_CMD, STD_LIST);
        let mp_objs = dispatch_message(&mut session, &mp_list, &engine)[0]
            .get_msg_array(STD_OBJECTS)
            .unwrap()
            .to_vec();
        assert!(
            mp_objs
                .iter()
                .any(|o| o.get_text(STD_NAME).as_deref() == Some("default"))
        );
        assert!(
            mp_objs.iter().any(|o| o.get_u32(STD_ID) == Some(mp_id)
                && o.get_text(STD_NAME).as_deref() == Some("1"))
        );

        // 2. MACsec interface ([20, 0] kind=65)
        let mut ms_add = M2Message::new();
        ms_add.add_u32_array(SYS_TO, vec![20, 0]);
        ms_add.add_u32(SYS_CMD, STD_ADD);
        ms_add.add_u32(0x10001, 65);
        ms_add.add_string(0x10006, "macsec1");
        ms_add.add_u32(0x01, stable_iface_id("ether1")); // ether1
        ms_add.add_u32(0x05, mp_id);
        let ms_rep = dispatch_message(&mut session, &ms_add, &engine);
        assert!(ms_rep[0].get_u32(SYS_ERRNO).is_none());
        let ms_id = ms_rep[0].get_u32(STD_ID).unwrap();
        assert!(ms_id >= MACSEC_IFACE_ID_BASE);

        // 3. MACVLAN interface ([20, 0] kind=75)
        let mut mv_add = M2Message::new();
        mv_add.add_u32_array(SYS_TO, vec![20, 0]);
        mv_add.add_u32(SYS_CMD, STD_ADD);
        mv_add.add_u32(0x10001, 75);
        mv_add.add_string(0x10006, "macvlan1");
        mv_add.add_u32(0x07D1, stable_iface_id("ether1")); // ether1
        mv_add.add_u32(0x07D2, 1); // private
        assert!(
            dispatch_message(&mut session, &mv_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let mv_rows = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic("interface/macvlan");
        assert_eq!(mv_rows.len(), 1);
        assert_eq!(mv_rows[0].get("mode").map(String::as_str), Some("private"));

        // 4. GRE Tunnel ([20, 0] kind=55) extracts real Remote Address (m7e5 = 192.168.200.254)
        let mut gre_add = M2Message::new();
        gre_add.add_u32_array(SYS_TO, vec![20, 0]);
        gre_add.add_u32(SYS_CMD, STD_ADD);
        gre_add.add_u32(0x10001, 55);
        gre_add.add_string(0x10006, "gre-tunnel1");
        gre_add.add_msg(
            0x07E5,
            make_v4_addr_msg(Ipv4Addr::new(192, 168, 200, 254), None),
        );
        assert!(
            dispatch_message(&mut session, &gre_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let gre_rows = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic("interface/gre");
        assert_eq!(
            gre_rows[0].get("remote-address").map(String::as_str),
            Some("192.168.200.254")
        );

        // 5. IP Tunnel / IPIP ([20, 0] kind=21) extracts real Remote Address (m7e3 = 192.168.200.254)
        let mut ipip_add = M2Message::new();
        ipip_add.add_u32_array(SYS_TO, vec![20, 0]);
        ipip_add.add_u32(SYS_CMD, STD_ADD);
        ipip_add.add_u32(0x10001, 21);
        ipip_add.add_string(0x10006, "ipip-tunnel1");
        ipip_add.add_msg(
            0x07E3,
            make_v4_addr_msg(Ipv4Addr::new(192, 168, 200, 254), None),
        );
        assert!(
            dispatch_message(&mut session, &ipip_add, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
        let ipip_rows = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic("interface/ipip");
        assert_eq!(
            ipip_rows[0].get("remote-address").map(String::as_str),
            Some("192.168.200.254")
        );
    }

    #[test]
    fn winbox_ipsec_full_suite_crud_and_presets() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());

        // 1. Default presets exist for Profiles [85,13], Proposals [85,7], Groups [85,10], Mode Configs [85,6], Policies [85,1]
        for (path, expected_name) in [
            (vec![85, 13], Some("default")),
            (vec![85, 7], Some("default")),
            (vec![85, 10], Some("default")),
            (vec![85, 6], Some("request-only")),
            (vec![85, 1], None),
        ] {
            let mut req = M2Message::new();
            req.add_u32_array(SYS_TO, path.clone());
            req.add_u32(SYS_CMD, STD_LIST);
            let rep = dispatch_message(&mut session, &req, &engine).pop().unwrap();
            let objs = rep
                .fields
                .iter()
                .find_map(|(k, v)| match v {
                    crate::m2::M2Value::MsgArray(a) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(a),
                    _ => None,
                })
                .expect("STD_OBJECTS");
            assert!(!objs.is_empty(), "expected default preset for {path:?}");
            assert_eq!(objs[0].get_u32(STD_ID), Some(1));
            if let Some(name) = expected_name {
                assert_eq!(objs[0].get_text(STD_NAME).as_deref(), Some(name));
            }
        }

        // 2. Add IPsec Peer [85, 4] (site-b -> 203.0.113.10/32, IKE2)
        let mut peer_add = M2Message::new();
        peer_add.add_u32_array(SYS_TO, vec![85, 4]);
        peer_add.add_u32(SYS_CMD, STD_ADD);
        peer_add.add_string(STD_NAME, "site-b");
        peer_add.add_u32(0x01, ipv4_to_le_u32(Ipv4Addr::new(203, 0, 113, 10)));
        peer_add.add_u32(0x0D, prefix_to_mask_le(32));
        peer_add.add_u32(0x30, 1); // default profile
        peer_add.add_u32(0x04, 8); // IKE2
        let peer_rep = dispatch_message(&mut session, &peer_add, &engine)
            .pop()
            .unwrap();
        assert!(peer_rep.get_u32(SYS_ERRNO).is_none());
        let peer_id = peer_rep.get_u32(STD_ID).expect("peer id");

        // 3. Add IPsec Identity [85, 14] referencing site-b with PSK
        let mut id_add = M2Message::new();
        id_add.add_u32_array(SYS_TO, vec![85, 14]);
        id_add.add_u32(SYS_CMD, STD_ADD);
        id_add.add_u32(0x02, peer_id);
        id_add.add_u32(0x01, 1); // pre-shared-key
        id_add.add_string(0x07, "SuperSecretIKEv2Key123!");
        let id_rep = dispatch_message(&mut session, &id_add, &engine)
            .pop()
            .unwrap();
        assert!(id_rep.get_u32(SYS_ERRNO).is_none());

        // 4. Add IPsec Policy [85, 1] referencing site-b, tunnel=yes, 10.10.0.0/24 -> 10.20.0.0/24
        let mut pol_add = M2Message::new();
        pol_add.add_u32_array(SYS_TO, vec![85, 1]);
        pol_add.add_u32(SYS_CMD, STD_ADD);
        pol_add.add_u32_array(0x1F, vec![peer_id]);
        pol_add.add_bool(0x0B, true);
        pol_add.add_u32(0x01, ipv4_to_le_u32(Ipv4Addr::new(10, 10, 0, 0)));
        pol_add.add_u32(0x02, prefix_to_mask_le(24));
        pol_add.add_u32(0x04, ipv4_to_le_u32(Ipv4Addr::new(10, 20, 0, 0)));
        pol_add.add_u32(0x05, prefix_to_mask_le(24));
        pol_add.add_u32(0x0F, 1); // default proposal
        let pol_rep = dispatch_message(&mut session, &pol_add, &engine)
            .pop()
            .unwrap();
        assert!(
            pol_rep.get_u32(SYS_ERRNO).is_none(),
            "policy add failed: {:?}",
            pol_rep.get_text(SYS_ERRSTR)
        );

        let pols: Vec<_> = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic("ip/ipsec/policy")
            .into_iter()
            .filter(|r| r.get("default").map(String::as_str) != Some("yes"))
            .collect();
        assert_eq!(pols.len(), 1);
        assert_eq!(pols[0].get("peer").map(String::as_str), Some("site-b"));
        assert_eq!(
            pols[0].get("src-address").map(String::as_str),
            Some("10.10.0.0/24")
        );
        assert_eq!(
            pols[0].get("dst-address").map(String::as_str),
            Some("10.20.0.0/24")
        );

        // 5. Settings [85,12] & Statistics [85,8] singleton queries succeed
        let mut st_req = M2Message::new();
        st_req.add_u32_array(SYS_TO, vec![85, 8]);
        st_req.add_u32(SYS_CMD, STD_ITEM_GET);
        let st_rep = dispatch_message(&mut session, &st_req, &engine)
            .pop()
            .unwrap();
        assert!(st_rep.get_u32(0x01).is_some());

        let mut cfg_set = M2Message::new();
        cfg_set.add_u32_array(SYS_TO, vec![85, 12]);
        cfg_set.add_u32(SYS_CMD, STD_ITEM_SET);
        cfg_set.add_bool(0x01, true);
        assert!(
            dispatch_message(&mut session, &cfg_set, &engine)[0]
                .get_u32(SYS_ERRNO)
                .is_none()
        );
    }

    #[test]
    fn android_dashboard_queries_are_answered() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());
        let mut ask = |to: Vec<u32>, cmd: u32| {
            let mut m = M2Message::new();
            m.add_u32_array(SYS_TO, to);
            m.add_u32(SYS_CMD, cmd);
            dispatch_message(&mut session, &m, &engine).remove(0)
        };
        let version = ask(vec![24, 1], STD_ITEM_GET).get_text(0x0D).unwrap();
        assert!(
            version.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            "{version}"
        );
        assert_eq!(ask(vec![63, 13], STD_GET_COUNT).get_u32(STD_COUNT), Some(0));
        assert_eq!(
            ask(vec![132, 1], STD_ITEM_GET).get_u32(1),
            Some(INTERFACE_LIST_NONE)
        );
        let model = ask(vec![24, 2], STD_ITEM_GET).get_text(0x2C).unwrap();
        assert!(model.contains(env!("CARGO_PKG_VERSION")), "{model}");
    }

    #[test]
    fn winbox_sync_uses_verifier_and_skips_unverified_crypt_hash() {
        let mut creds = WinboxCredentials::with_admin_password("");
        let verifier = openros_auth::winbox_srp::encode_winbox_verifier("alice", "AlicePass!9");
        let (exp_salt, exp_xg) =
            openros_auth::winbox_srp::decode_winbox_verifier(&verifier).unwrap();

        let mut alice = BTreeMap::new();
        alice.insert("name".into(), "alice".into());
        alice.insert(
            "password".into(),
            openros_auth::hash_password("AlicePass!9"),
        );
        alice.insert("winbox-verifier".into(), verifier);

        let mut bob = BTreeMap::new();
        bob.insert("name".into(), "bob".into());
        bob.insert(
            "password".into(),
            "$6$rounds=4096$testsalt$7T7zDYN/7i9k9DrQ5ozs5WYJ4KP0TH/jHwOYU4Yl5idWOMGsBCuHn/IYroZ0YrbiEpzDQ54Z8oPe/sdM0Hs7x0".into(),
        );

        creds.sync_from_users(&[alice, bob]);
        assert_eq!(creds.lookup("alice"), Some((exp_salt, exp_xg)));
        assert_eq!(
            creds.lookup("bob"),
            None,
            "hash without winbox-verifier must not be treated as plaintext password"
        );
    }

    #[test]
    fn winbox_traffic_monitor_stamps_and_updates_owner() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        {
            let mut g = engine.lock().unwrap();
            g.execute("/user add name=noc group=write password=nocpw", "admin")
                .unwrap();
            g.execute(
                "/tool traffic-monitor add name=tm-cli interface=ether1 threshold=1000 on-event=\":log info init\"",
                "admin",
            )
            .unwrap();
        }

        // 1. STD_ADD via WinBox [20, 49] must stamp `owner` so daemon executes `on-event`
        let mut admin_sess = SessionState::new("admin".into());
        let mut add_msg = M2Message::new();
        add_msg.add_u32_array(SYS_TO, vec![20, 49]);
        add_msg.add_u32(SYS_CMD, STD_ADD);
        add_msg.add_string(STD_NAME, "tm-winbox");
        add_msg.add_string(0x09, ":log info from-winbox");
        let add_rep = dispatch_message(&mut admin_sess, &add_msg, &engine)
            .pop()
            .unwrap();
        assert!(add_rep.get_u32(SYS_ERRNO).is_none());

        // 2. STD_SET via WinBox [20, 49] by `noc` (group=write) on an `admin`-owned rule must re-stamp `owner` to `noc`
        let tm_cli_obj_id = {
            let g = engine.lock().unwrap();
            let rows = g.backend().list_generic("tool/traffic-monitor");
            let r = rows
                .iter()
                .find(|r| r.get("name").map(String::as_str) == Some("tm-cli"))
                .unwrap();
            stable_obj_id(r.get(".id").unwrap())
        };
        let mut noc_sess = SessionState::new("noc".into());
        let mut set_msg = M2Message::new();
        set_msg.add_u32_array(SYS_TO, vec![20, 49]);
        set_msg.add_u32(SYS_CMD, STD_SET);
        set_msg.add_u32_array(STD_ID, vec![tm_cli_obj_id]);
        set_msg.add_string(0x09, ":log info edited-by-noc");
        let set_rep = dispatch_message(&mut noc_sess, &set_msg, &engine)
            .pop()
            .unwrap();
        assert!(set_rep.get_u32(SYS_ERRNO).is_none());

        let rows = engine
            .lock()
            .unwrap()
            .backend()
            .list_generic("tool/traffic-monitor");
        let tm_winbox = rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("tm-winbox"))
            .unwrap();
        let tm_cli = rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("tm-cli"))
            .unwrap();

        assert_eq!(
            tm_winbox.get("owner").map(String::as_str),
            Some("admin"),
            "WinBox STD_ADD must stamp owner"
        );
        assert_eq!(
            tm_cli.get("owner").map(String::as_str),
            Some("noc"),
            "WinBox STD_SET must re-stamp owner to editing session user"
        );

        // 3. CLI `enable` by `noc` on a disabled `admin`-owned rule must also re-stamp `owner` to `noc`
        {
            let mut g = engine.lock().unwrap();
            g.execute("/tool traffic-monitor disable tm-winbox", "admin")
                .unwrap();
            g.execute("/tool traffic-monitor enable tm-winbox", "noc")
                .unwrap();
            let after = g
                .backend()
                .list_generic("tool/traffic-monitor")
                .into_iter()
                .find(|r| r.get("name").map(String::as_str) == Some("tm-winbox"))
                .unwrap();
            assert_eq!(
                after.get("owner").map(String::as_str),
                Some("noc"),
                "CLI enable must re-stamp owner to enabling actor"
            );
        }
    }

    #[test]
    fn service_address_list_encodes_v4_v6_and_bare_host() {
        let msgs = encode_service_address_list("10.0.0.0/8,1.2.3.4,fd00::/64");
        assert_eq!(msgs.len(), 3);
        assert_eq!(
            msgs[0].get_u32(0x01),
            Some(u32::from_le_bytes([10, 0, 0, 0]))
        );
        assert_eq!(
            msgs[0].get_u32(0x02),
            Some(u32::from_le_bytes([255, 0, 0, 0]))
        );
        assert_eq!(msgs[1].get_u32(0x02), Some(u32::MAX));
        assert_eq!(
            msgs[2].get_ip6(0x03).map(std::net::Ipv6Addr::from),
            Some("fd00::".parse().unwrap())
        );
        assert_eq!(msgs[2].get_u32(0x04), Some(64));
    }

    #[test]
    fn emptied_user_table_drops_credentials_and_open_sessions() {
        let mut creds = WinboxCredentials::with_admin_password("initialpw");
        creds.sync_from_users(&[]);
        assert!(creds.lookup("admin").is_none());

        let mut engine = Engine::new(openros_sys::MockBackend::new());
        for line in [
            "/user add name=noc group=full password=StrongPass123!",
            "/user remove admin",
        ] {
            engine.execute(line, "system").expect(line);
        }
        let engine = Arc::new(Mutex::new(engine));
        let mut session = SessionState::new("admin".into());
        let mut list = M2Message::new();
        list.add_u32_array(SYS_TO, vec![20, 0]);
        list.add_u32(SYS_CMD, STD_LIST);
        let replies = dispatch_message(&mut session, &list, &engine);
        assert!(replies[0].get_u32(SYS_ERRNO).is_some());
    }

    #[test]
    fn or01_winbox_rejects_blank_and_locked_password_accounts() {
        let creds_default = WinboxCredentials::with_admin_password("");
        assert!(
            creds_default.lookup("admin").is_none(),
            "blank admin password must not be accepted by WinBox"
        );

        let mut creds = WinboxCredentials::with_admin_password("initialpw");
        assert!(creds.lookup("admin").is_some());

        let mut blank_user = BTreeMap::new();
        blank_user.insert("name".into(), "admin".into());
        blank_user.insert("password".into(), String::new());
        blank_user.insert("disabled".into(), "no".into());

        let mut locked_user = BTreeMap::new();
        locked_user.insert("name".into(), "ops".into());
        locked_user.insert("password".into(), "!".into());
        locked_user.insert("disabled".into(), "no".into());

        let mut valid_user = BTreeMap::new();
        valid_user.insert("name".into(), "noc".into());
        valid_user.insert("password".into(), "StrongPass123!".into());
        valid_user.insert("disabled".into(), "no".into());

        creds.sync_from_users(&[blank_user, locked_user, valid_user]);
        assert!(
            creds.lookup("admin").is_none(),
            "blank-password user must be excluded from WinBox credentials"
        );
        assert!(
            creds.lookup("ops").is_none(),
            "locked-password user must be excluded from WinBox credentials"
        );
        assert!(
            creds.lookup("noc").is_some(),
            "user with non-empty password must be present in WinBox credentials"
        );
    }

    #[test]
    fn or06_or31_or34_winbox_enforces_ftp_sensitive_and_revokes_disabled_sessions() {
        let tmp = std::env::temp_dir().join(format!("openros-wb-rbac-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("secret.backup"), b"dummy-backup-bytes").unwrap();

        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        {
            let mut g = engine.lock().unwrap();
            g.set_files_dir(tmp.clone());
            g.execute(
                "/user add name=viewer group=read password=ViewerPass!1",
                "admin",
            )
            .unwrap();
        }

        // 1. Read user (lacks ftp & sensitive) must be denied downloading .backup via WinBox [2, 2] cmd=3
        let mut viewer_sess = SessionState::new("viewer".into());
        let mut dl = M2Message::new();
        dl.add_u32_array(SYS_TO, vec![2, 2]);
        dl.add_u32(SYS_CMD, 3);
        dl.add_string(0x01, "secret.backup");
        let rep = dispatch_message(&mut viewer_sess, &dl, &engine);
        assert!(
            rep[0].get_u32(SYS_ERRNO).is_some(),
            "OR-06/OR-34: read user must not download .backup via WinBox"
        );

        // 2. Full admin can download .backup
        let mut admin_sess = SessionState::new("admin".into());
        let rep_admin = dispatch_message(&mut admin_sess, &dl, &engine);
        assert!(
            rep_admin[0].get_u32(SYS_ERRNO).is_none(),
            "admin should be allowed to download .backup"
        );

        // 3. Disabling viewer immediately revokes their active WinBox session (OR-31)
        {
            let mut g = engine.lock().unwrap();
            g.execute("/user disable viewer", "admin").unwrap();
        }
        let mut list_req = M2Message::new();
        list_req.add_u32_array(SYS_TO, vec![13, 4]);
        list_req.add_u32(SYS_CMD, 7);
        let rep_revoked = dispatch_message(&mut viewer_sess, &list_req, &engine);
        assert!(
            rep_revoked[0].get_u32(SYS_ERRNO).is_some(),
            "OR-31: disabled user must be immediately cut off on existing WinBox session"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Text, list and raw fields, at any depth, that contain `needle`.
    fn fields_with(msg: &M2Message, needle: &str, out: &mut Vec<u32>) {
        use crate::m2::M2Value;
        for (id, value) in &msg.fields {
            let found = match value {
                M2Value::Str(s) => s.contains(needle),
                M2Value::StrArray(a) => a.iter().any(|s| s.contains(needle)),
                M2Value::Raw(b) => b.windows(needle.len()).any(|w| w == needle.as_bytes()),
                M2Value::Msg(m) => {
                    fields_with(m, needle, out);
                    false
                }
                M2Value::MsgArray(all) => {
                    for m in all {
                        fields_with(m, needle, out);
                    }
                    false
                }
                _ => false,
            };
            if found {
                out.push(*id);
            }
        }
    }

    #[test]
    fn winbox_secret_columns_stay_with_accounts_holding_the_sensitive_policy() {
        const MARK: &str = "hunter2SECRET";
        let mut engine = Engine::new(MockBackend::new());
        for line in [
            "/user add name=wr group=write password=Pw-123456",
            "/interface gre add name=gre1 remote-address=192.0.2.3 ipsec-secret=hunter2SECRET",
            "/interface ipip add name=ipip1 remote-address=192.0.2.4 ipsec-secret=hunter2SECRET",
            "/interface wireguard add name=wg0 listen-port=51820 private-key=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=",
        ] {
            engine.execute(line, "admin").unwrap();
        }
        let hex: String = MARK.bytes().map(|b| format!("{b:02x}")).collect();
        for (table, keys) in [
            ("interface/macsec", &["cak"][..]),
            (
                "interface/wireguard/peers",
                &["private-key", "preshared-key"],
            ),
            ("interface/l2tp-server/server", &["ipsec-secret"]),
            ("interface/l2tp-server/l2tp-secret", &["secret"]),
            ("ppp/secret", &["password"]),
            ("tool/e-mail", &["password"]),
            ("ip/hotspot/user", &["password"]),
            ("ip/ipsec/identity", &["secret", "password"]),
            ("caps-man/interface", &["security.passphrase"]),
            ("caps-man/security", &["passphrase"]),
            ("caps-man/configuration", &["security.passphrase"]),
            ("caps-man/access-list", &["private-passphrase"]),
            ("user-manager/advanced", &["private-password"]),
            ("user-manager/router", &["shared-secret"]),
            ("user-manager/user", &["password", "otp-secret"]),
            ("tool/romon", &["secrets"]),
            ("tool/romon/port", &["secrets"]),
            ("iot/mqtt/brokers", &["password"]),
            ("container/envs", &["value"]),
            ("container/config", &["password"]),
        ] {
            let mut row = BTreeMap::from([("name".to_string(), "row1".to_string())]);
            for key in keys {
                let value = if *key == "cak" { &hex } else { MARK };
                row.insert((*key).to_string(), value.to_string());
            }
            let backend = engine.backend_mut();
            let existing = backend.list_generic(table);
            match existing.first().and_then(|r| r.get(".id")) {
                Some(id) => backend.set_generic(table, id, row).unwrap(),
                None => {
                    backend.add_generic(table, row).unwrap();
                }
            }
        }
        let engine = Arc::new(Mutex::new(engine));
        let paths: [&[u32]; 22] = [
            &[20, 0],
            &[20, 110],
            &[27, 31],
            &[27, 33],
            &[27, 101],
            &[40],
            &[63, 1],
            &[85, 14],
            &[88, 150],
            &[88, 152],
            &[100, 2],
            &[100, 3],
            &[100, 4],
            &[127, 1],
            &[127, 2],
            &[130, 6],
            &[143, 2],
            &[146, 3],
            &[146, 5],
            &[88, 161],
            &[88, 153],
            &[27, 100],
        ];
        let seen = |user: &str| {
            let mut session = SessionState::new(user.into());
            let mut leaks = Vec::new();
            for path in paths {
                for cmd in [STD_LIST, STD_GET, STD_ITEM_GET, STD_SUBSCRIBE] {
                    let mut msg = M2Message::new();
                    msg.add_u32_array(SYS_TO, path.to_vec());
                    msg.add_u32(SYS_CMD, cmd);
                    for reply in dispatch_message(&mut session, &msg, &engine) {
                        let mut ids = Vec::new();
                        fields_with(&reply, MARK, &mut ids);
                        leaks.extend(ids.into_iter().map(|id| (path.to_vec(), id)));
                    }
                }
            }
            leaks.sort();
            leaks.dedup();
            leaks
        };
        let admin_windows: std::collections::BTreeSet<Vec<u32>> =
            seen("admin").into_iter().map(|(path, _)| path).collect();
        assert!(
            admin_windows.len() >= 17,
            "fixtures reach too few windows: {admin_windows:?}"
        );
        assert_eq!(seen("wr"), Vec::new());

        // The WireGuard interface key has its own column, which also carries MAC addresses.
        let mut session = SessionState::new("wr".into());
        let mut list = M2Message::new();
        list.add_u32_array(SYS_TO, vec![20, 0]);
        list.add_u32(SYS_CMD, STD_LIST);
        let mut subscribe = M2Message::new();
        subscribe.add_u32_array(SYS_TO, vec![27, 101]);
        subscribe.add_u32_array(SYS_FROM, vec![0, 8]);
        subscribe.add_u32(SYS_CMD, STD_SUBSCRIBE);
        dispatch_message(&mut session, &subscribe, &engine);
        for reply in dispatch_message(&mut session, &list, &engine) {
            let mut ids = Vec::new();
            fields_with(&reply, "QUJDREVGR0hJSktM", &mut ids);
            assert_eq!(ids, Vec::<u32>::new());
        }
        // Live updates go through the same filter.
        engine
            .lock()
            .unwrap()
            .execute("/ppp secret set row1 comment=changed", "admin")
            .unwrap();
        let events = collect_subscription_events(&mut session, &engine);
        assert!(!events.is_empty(), "the change must reach the subscriber");
        for event in events {
            let mut ids = Vec::new();
            fields_with(&event, MARK, &mut ids);
            assert_eq!(ids, Vec::<u32>::new());
        }

        // Saving a window sends the withheld column back empty.
        let stored = || engine.lock().unwrap().backend().list_generic("ppp/secret")[0].clone();
        let mut session = SessionState::new("wr".into());
        let mut save = M2Message::new();
        save.add_u32_array(SYS_TO, vec![27, 101]);
        save.add_u32(SYS_CMD, STD_SET);
        save.add_u32(STD_ID, stable_obj_id(&stored()[".id"]));
        save.add_string(0x02, "");
        save.add_string(crate::m2::STD_COMMENT, "edited");
        dispatch_message(&mut session, &save, &engine);
        assert_eq!(stored().get("comment").map(String::as_str), Some("edited"));
        assert_eq!(stored().get("password").map(String::as_str), Some(MARK));

        // The peer window can also say "no key" as a mode instead of an empty string.
        let peer = || {
            engine
                .lock()
                .unwrap()
                .backend()
                .list_generic("interface/wireguard/peers")[0]
                .clone()
        };
        let before = peer();
        let mut save = M2Message::new();
        save.add_u32_array(SYS_TO, vec![20, 110]);
        save.add_u32(SYS_CMD, STD_SET);
        save.add_u32(STD_ID, stable_obj_id(&before[".id"]));
        save.add_u32(0x401, 0);
        save.add_u32(0x402, 0);
        save.add_u32_array(0x00FF_0014, vec![0x400, 0x401, 0x3F1, 0x402]);
        save.add_string(crate::m2::STD_COMMENT, "edited");
        dispatch_message(&mut session, &save, &engine);
        assert_eq!(peer().get("private-key"), before.get("private-key"));
        assert_eq!(peer().get("preshared-key"), before.get("preshared-key"));

        // The configuration text of a container is only sent on a real router.
        let mut reply = M2Message::new();
        let mut container = M2Message::new();
        container.add_string(0x1E, MARK);
        reply.add_msg_array(STD_OBJECTS, vec![container]);
        let mut replies = [reply];
        crate::secrets::withhold(&mut replies, Some(&[146, 1]), "wr", &engine);
        let mut ids = Vec::new();
        fields_with(&replies[0], MARK, &mut ids);
        assert_eq!(ids, Vec::<u32>::new());
    }
}

#[cfg(test)]
mod filter_rule_edit_tests {
    use super::*;
    use openros_sys::MockBackend;

    #[test]
    fn editing_a_filter_rule_in_winbox_keeps_its_prefix_and_action() {
        let engine = Arc::new(Mutex::new(Engine::new(MockBackend::new())));
        let mut session = SessionState::new("admin".into());
        let request = |cmd: u32, id: Option<u32>| {
            let mut msg = M2Message::new();
            msg.add_u32_array(SYS_TO, vec![44, 81]);
            msg.add_u32_array(SYS_FROM, vec![0, 1]);
            msg.add_u32(SYS_CMD, cmd);
            if let Some(id) = id {
                msg.add_u32(STD_ID, id);
            }
            msg.add_string(0x2C5101, "in");
            msg.add_string(0x2C5102, "if (dst in 10.0.0.0/8) { reject }");
            msg
        };
        let compiled = || {
            let tables = engine.lock().unwrap().backend().snapshot().generic_tables;
            let cfg = openros_routing::routing_config_from_tables(&tables);
            (cfg.filters[0].prefix.clone(), cfg.filters[0].action.clone())
        };
        let want = ("10.0.0.0/8".to_string(), "reject".to_string());

        let added = dispatch_message(&mut session, &request(STD_ADD, None), &engine);
        let id = added[0].get_u32(STD_ID).unwrap();
        assert_eq!(compiled(), want);

        dispatch_message(&mut session, &request(STD_SET, Some(id)), &engine);
        assert_eq!(compiled(), want, "after an edit");
    }
}

#[cfg(test)]
mod reserved_id_tests {
    use super::*;

    #[test]
    fn stable_obj_id_never_returns_the_no_object_values() {
        let id = stable_obj_id("*FFFFFFFF");
        assert!(id != 0 && id != u32::MAX);
        assert_eq!(stable_obj_id("*FFFFFFFE"), 0xFFFF_FFFE);
        assert_eq!(stable_obj_id("*2"), 2);
    }
}

#[cfg(test)]
mod iface_counter_reset_tests {
    use super::*;

    #[test]
    fn rate_delta_counts_traffic_after_a_counter_reset() {
        assert_eq!(iface_counter_delta(1_000, 1_500), 500);
        assert_eq!(iface_counter_delta(1_000, 1_000), 0);
        // Interface recreated (PPPoE/VLAN redial, driver reload): the raw
        // counter restarted below the previous sample, so the traffic since
        // the reset is the new raw value, not zero for one interval.
        assert_eq!(iface_counter_delta(1_000_000, 25_000), 25_000);
        assert_eq!(iface_counter_delta(1_000_000, 0), 0);
        // A wrapped counter must not turn into a near-u64::MAX spike.
        assert_eq!(iface_counter_delta(u64::MAX - 10, 5), 5);
    }

    #[test]
    fn reset_offset_from_a_previous_incarnation_does_not_pin_totals_at_zero() {
        let raw = [25_000, 900, 40, 0, 2, 0, 1, 0];
        let base = [1_000_000, 500, 900, 10, 5, 0, 1, 0];
        // Counters below their offset rebase to zero; counters still above
        // it keep it. A raw zero keeps its offset: that is also what an
        // unreadable sysfs entry reports, and the displayed total is zero
        // either way until traffic appears.
        assert_eq!(
            iface_counter_base_after_reset(raw, base),
            [0, 500, 0, 10, 0, 0, 1, 0]
        );
        assert_eq!(iface_counter_base_after_reset(base, base), base);
    }

    #[test]
    fn address_list_list_emits_creation_time() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        {
            let mut g = engine.lock().unwrap();
            g.execute(
                "/ip firewall address-list add list=Test address=192.0.2.1",
                "admin",
            )
            .unwrap();
        }
        let mut session = SessionState::new("admin".into());
        let mut req = M2Message::new();
        req.add_u32_array(SYS_TO, vec![20, 35]);
        req.add_u32(SYS_CMD, STD_LIST);
        let rep = dispatch_message(&mut session, &req, &engine);
        let created = rep[0].fields.iter().find_map(|(k, v)| match v {
            crate::m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => {
                arr.first().and_then(|m| m.get_u32(0x0A))
            }
            _ => None,
        });
        assert!(created.unwrap_or(0) > 0, "Creation Time (0x0A) must be set");
    }
}

#[cfg(test)]
mod advertised_command_tests {
    use super::*;

    /// Every read command a window advertises in its capabilities must be answered rather than
    /// refused with `ERR_UNSUPPORTED`. `ERR_NO_ITEM` is fine: these requests carry no object id.
    #[test]
    fn windows_answer_every_read_command_they_advertise() {
        // Singleton windows that previously refused a command they advertise. `[23,5]` is the
        // DHCP Config window that answered LIST with "Unsupported dhcp config command".
        let paths: &[&[u32]] = &[
            &[23, 5],
            &[24, 0],
            &[24, 33],
            &[14, 2],
            &[34],
            &[47, 1],
            &[20, 17],
            &[129, 1],
            &[28, 0],
            &[40],
            &[45, 1],
            &[97, 1],
            &[31, 4],
            &[146, 5],
            &[100, 1],
            &[100, 2],
            &[100, 13],
        ];
        let read_cmds = [STD_LIST, STD_GET, STD_ITEM_GET];

        for path in paths {
            let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
            let mut session = SessionState::new("admin".into());

            let mut cap_req = M2Message::new();
            cap_req.add_u32_array(SYS_TO, path.to_vec());
            cap_req.add_u32(SYS_CMD, STD_CAPABILITIES);
            let cap_rep = dispatch_message(&mut session, &cap_req, &engine);
            let advertised: Vec<u32> = cap_rep[0]
                .fields
                .iter()
                .find_map(|(k, v)| match v {
                    crate::m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(
                        arr.iter()
                            .filter_map(|m| m.get_u32(STD_ID))
                            .collect::<Vec<_>>(),
                    ),
                    _ => None,
                })
                .unwrap_or_default();

            for cmd in read_cmds {
                if !advertised.contains(&cmd) {
                    continue;
                }
                let mut req = M2Message::new();
                req.add_u32_array(SYS_TO, path.to_vec());
                req.add_u32(SYS_CMD, cmd);
                let rep = dispatch_message(&mut session, &req, &engine);
                assert_eq!(
                    rep[0].get_u32(SYS_ERRNO),
                    None,
                    "{path:?} advertises command 0x{cmd:x} but refused it: {:?}",
                    rep[0].get_text(SYS_ERRSTR)
                );
            }
        }
    }

    #[test]
    fn user_group_add_decodes_winbox_inverted_policy_mask() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());
        let mut req = M2Message::new();
        req.add_u32_array(SYS_TO, vec![13, 2]);
        req.add_u32(SYS_CMD, STD_ADD);
        req.add_string(0x01, "group1");
        req.add_u32(0x03, USER_POLICY_ALL & !(1u32 << 5)); // all unselected except "read"
        req.add_u32(0x05, 0);
        let rep = dispatch_message(&mut session, &req, &engine);
        assert!(
            rep[0]
                .fields
                .iter()
                .any(|(k, v)| *k == STD_ID && matches!(v, crate::m2::M2Value::U32(_))),
            "ADD must return the new group id"
        );
        let rows = engine.lock().unwrap().backend().list_generic("user/group");
        let created = rows
            .iter()
            .find(|r| r.get("name").map(String::as_str) == Some("group1"));
        assert_eq!(
            created.and_then(|r| r.get("policy")).map(String::as_str),
            Some("read")
        );
    }

    #[test]
    fn user_skins_list_returns_default_skin() {
        let mut session = SessionState::new("admin".into());
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut req = M2Message::new();
        req.add_u32_array(SYS_TO, vec![13, 8]);
        req.add_u32(SYS_CMD, STD_LIST);
        let rep = dispatch_message(&mut session, &req, &engine);
        let skins = rep[0].fields.iter().find_map(|(k, v)| match v {
            crate::m2::M2Value::MsgArray(arr) if *k == (STD_OBJECTS & 0x00FF_FFFF) => Some(arr),
            _ => None,
        });
        let name = skins
            .and_then(|arr| arr.first())
            .and_then(|m| m.get_text(STD_NAME));
        assert_eq!(name.as_deref(), Some("default"));
    }

    #[test]
    fn user_group_get_returns_flat_fields() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let raw_id = engine
            .lock()
            .unwrap()
            .execute("/user group add name=group1 policy=read", "admin")
            .unwrap()
            .rows
            .first()
            .and_then(|r| r.get("ret"))
            .cloned()
            .expect("engine returns group id");
        let mut session = SessionState::new("admin".into());
        let mut req = M2Message::new();
        req.add_u32_array(SYS_TO, vec![13, 2]);
        req.add_u32(SYS_CMD, STD_GET);
        req.add_u32(STD_ID, stable_obj_id(&raw_id));
        let rep = dispatch_message(&mut session, &req, &engine);
        assert_eq!(rep[0].get_u32(SYS_ERRNO), None);
        assert_eq!(rep[0].get_text(STD_NAME).as_deref(), Some("group1"));
        assert_eq!(rep[0].get_u32(0x02), Some(1u32 << 5));
        assert_eq!(rep[0].get_u32(0x03), Some(USER_POLICY_ALL & !(1u32 << 5)));
        assert_eq!(rep[0].get_u32(0x05), Some(0));
    }

    #[test]
    fn user_group_unsupported_commands_return_error() {
        let engine = Arc::new(Mutex::new(Engine::new(openros_sys::MockBackend::new())));
        let mut session = SessionState::new("admin".into());
        for cmd in [STD_SET, STD_REMOVE] {
            let mut req = M2Message::new();
            req.add_u32_array(SYS_TO, vec![13, 2]);
            req.add_u32(SYS_CMD, cmd);
            let rep = dispatch_message(&mut session, &req, &engine);
            assert_eq!(
                rep[0].get_u32(SYS_ERRNO),
                Some(ERR_UNSUPPORTED),
                "command 0x{cmd:x} must not silently succeed"
            );
        }
    }
}
