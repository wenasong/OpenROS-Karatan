//! Pure-Rust RFC 4330 SNTPv4 client for `/system/ntp/client`.
//!
//! Queries UDP port 123 without external dependencies, computes stratum and
//! clock offset in milliseconds, and can synchronize the Linux system clock.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seconds between NTP epoch (1900-01-01) and Unix epoch (1970-01-01).
pub const NTP_UNIX_EPOCH_OFFSET: u64 = 2_208_988_800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SntpReply {
    pub server: String,
    pub stratum: u8,
    pub unix_secs: u64,
    pub offset_ms: i64,
}

/// Build a 48-byte SNTPv4 client request packet (LI=0, VN=4, Mode=3).
pub fn build_request_packet() -> [u8; 48] {
    let mut pkt = [0u8; 48];
    pkt[0] = (4 << 3) | 3; // VN=4, Mode=3 (client)
    pkt
}

/// Parse a 48-byte SNTPv4 server response packet given local Unix epoch milliseconds.
pub fn parse_response_packet(
    server: &str,
    pkt: &[u8],
    local_unix_ms: i64,
) -> Result<SntpReply, String> {
    if pkt.len() < 48 {
        return Err("SNTP reply shorter than 48 bytes".into());
    }
    let mode = pkt[0] & 0x07;
    if mode != 4 && mode != 5 {
        return Err(format!("unexpected SNTP mode {mode}"));
    }
    // LI=3 is the alarm condition: the server clock is not synchronized,
    // so its timestamps must not step the local clock even if the stratum
    // still looks usable. Rejecting here lets the caller try the next
    // configured server instead.
    if pkt[0] >> 6 == 3 {
        return Err("unsynchronized SNTP leap indicator 3".into());
    }
    let stratum = pkt[1];
    if stratum == 0 || stratum > 15 {
        return Err(format!("unsynchronized SNTP stratum {stratum}"));
    }
    let tx_secs = u32::from_be_bytes([pkt[40], pkt[41], pkt[42], pkt[43]]) as u64;
    let tx_frac = u32::from_be_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]) as u64;
    if tx_secs < NTP_UNIX_EPOCH_OFFSET {
        return Err("SNTP transmit timestamp predates Unix epoch".into());
    }
    let unix_secs = tx_secs - NTP_UNIX_EPOCH_OFFSET;
    let frac_ms = (tx_frac * 1000) >> 32;
    let remote_unix_ms = (unix_secs as i64) * 1000 + (frac_ms as i64);
    let offset_ms = remote_unix_ms - local_unix_ms;
    Ok(SntpReply {
        server: server.to_string(),
        stratum,
        unix_secs,
        offset_ms,
    })
}

/// Query an SNTP server (IP or hostname, default port 123) synchronously with timeout.
pub fn query_sntp(server: &str, timeout: Duration) -> Result<SntpReply, String> {
    let target = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:123")
    };
    let addr: SocketAddr = target
        .to_socket_addrs()
        .map_err(|e| format!("failed resolving NTP server '{server}': {e}"))?
        .next()
        .ok_or_else(|| format!("no address for NTP server '{server}'"))?;

    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("SNTP bind failed: {e}"))?;
    // OR-71: Connect socket to target NTP server so kernel drops off-path packets from other IPs/ports.
    sock.connect(addr)
        .map_err(|e| format!("SNTP connect to {server} failed: {e}"))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| format!("SNTP timeout setup failed: {e}"))?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| format!("SNTP timeout setup failed: {e}"))?;

    let mut req = build_request_packet();
    // OR-71: Stamp a random 8-byte client transmit timestamp nonce and verify it matches Originate.
    let mut nonce = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut nonce);
    } else {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xA5A5_5A5A_1234_5678);
        nonce = nanos.to_be_bytes();
    }
    req[40..48].copy_from_slice(&nonce);

    sock.send(&req)
        .map_err(|e| format!("SNTP send to {server} failed: {e}"))?;

    let mut buf = [0u8; 64];
    let n = sock
        .recv(&mut buf)
        .map_err(|e| format!("SNTP recv from {server} failed: {e}"))?;
    if n < 48 || buf[24..32] != nonce {
        return Err("SNTP reply originate timestamp mismatch".into());
    }

    let local_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    parse_response_packet(server, &buf[..n], local_ms)
}

/// Apply synced Unix timestamp to the OS clock via BusyBox/GNU `date -u -s @<epoch>` if root.
pub fn apply_system_time(unix_secs: u64) -> bool {
    std::process::Command::new("date")
        .args(["-u", "-s", &format!("@{unix_secs}")])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Build an RFC 4330 SNTPv4 server response (Mode 4, Stratum 2) echoing client transmit timestamp.
pub fn build_server_response(req: &[u8], now_unix_secs: u64, now_nanos: u32) -> Option<[u8; 48]> {
    if req.len() < 48 {
        return None;
    }
    let vn = (req[0] >> 3) & 0x07;
    let mode = req[0] & 0x07;
    if mode != 3 {
        return None;
    }
    let mut rep = [0u8; 48];
    rep[0] = ((if vn == 0 { 4 } else { vn }) << 3) | 4; // LI=0, VN, Mode=4 (Server)
    rep[1] = 2; // Stratum 2
    rep[2] = req[2].clamp(4, 10); // Poll
    rep[3] = 0xEC; // Precision (-20, ~1us)
    rep[12..16].copy_from_slice(b"OROS"); // Reference ID
    // Copy client Transmit Timestamp -> Originate Timestamp
    rep[24..32].copy_from_slice(&req[40..48]);

    let ntp_secs = (now_unix_secs.saturating_add(NTP_UNIX_EPOCH_OFFSET)) as u32;
    let ntp_frac = ((u64::from(now_nanos) << 32) / 1_000_000_000) as u32;
    // Reference, Receive, Transmit timestamps
    for off in [16usize, 32, 40] {
        rep[off..off + 4].copy_from_slice(&ntp_secs.to_be_bytes());
        rep[off + 4..off + 8].copy_from_slice(&ntp_frac.to_be_bytes());
    }
    Some(rep)
}

/// Run an async RFC 4330 SNTPv4 server on `bind_addr` (typically `0.0.0.0:123`).
pub async fn serve_ntp_udp(
    bind_addr: SocketAddr,
    enabled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    max_requests: Option<u32>,
) -> std::io::Result<()> {
    let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
    let mut buf = [0u8; 64];
    let mut handled = 0u32;
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        if enabled.load(std::sync::atomic::Ordering::Relaxed) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if let Some(rep) = build_server_response(&buf[..n], now.as_secs(), now.subsec_nanos()) {
                let _ = sock.send_to(&rep, peer).await;
            }
        }
        handled += 1;
        if let Some(limit) = max_requests
            && handled >= limit
        {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_sntp_v4_packets() {
        let req = build_request_packet();
        assert_eq!(req[0], 0x23);

        let mut rep = [0u8; 48];
        rep[0] = (4 << 3) | 4; // VN=4, Mode=4 (server)
        rep[1] = 2; // stratum 2
        let unix_secs: u64 = 1_766_750_000;
        let ntp_secs = (unix_secs + NTP_UNIX_EPOCH_OFFSET) as u32;
        rep[40..44].copy_from_slice(&ntp_secs.to_be_bytes());
        rep[44..48].copy_from_slice(&0x8000_0000u32.to_be_bytes()); // +500ms

        let parsed =
            parse_response_packet("pool.ntp.org", &rep, (unix_secs as i64) * 1000 + 250).unwrap();
        assert_eq!(parsed.stratum, 2);
        assert_eq!(parsed.unix_secs, unix_secs);
        assert_eq!(parsed.offset_ms, 250);
    }

    #[test]
    fn unsynchronized_leap_indicator_is_rejected() {
        // LI=3 means the server clock is not synchronized (RFC 4330),
        // even when it still advertises a usable stratum.
        let mut rep = [0u8; 48];
        rep[0] = (3 << 6) | (4 << 3) | 4; // LI=3, VN=4, Mode=4 (server)
        rep[1] = 2; // stratum 2
        let unix_secs: u64 = 1_766_750_000;
        let ntp_secs = (unix_secs + NTP_UNIX_EPOCH_OFFSET) as u32;
        rep[40..44].copy_from_slice(&ntp_secs.to_be_bytes());

        let err = parse_response_packet("pool.ntp.org", &rep, (unix_secs as i64) * 1000)
            .expect_err("LI=3 reply must not be trusted for clock stepping");
        assert!(err.contains("unsynchronized"), "unexpected error: {err}");
    }
}
