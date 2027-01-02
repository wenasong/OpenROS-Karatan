//! MikroTik Neighbor Discovery Protocol (MNDP, UDP port 5678).
//!
//! Opt-in per management interface, encoding and decoding standard RouterOS MNDP TLVs:
//! MAC (1), Identity (5), Version (7), Platform (8), Uptime (10), Software ID (11),
//! Board (12), Unpack (14), Interface Name (16), and IPv4 Address (17).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;

pub const MNDP_PORT: u16 = 5678;

pub const TLV_MAC: u16 = 1;
pub const TLV_IDENTITY: u16 = 5;
pub const TLV_VERSION: u16 = 7;
pub const TLV_PLATFORM: u16 = 8;
pub const TLV_UPTIME: u16 = 10;
pub const TLV_SOFTWARE_ID: u16 = 11;
pub const TLV_BOARD: u16 = 12;
pub const TLV_UNPACK: u16 = 14;
pub const TLV_INTERFACE: u16 = 16;
pub const TLV_IPV4: u16 = 17;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MndpAnnouncement {
    pub seq: u16,
    pub mac: [u8; 6],
    pub identity: String,
    pub version: String,
    pub platform: String,
    pub uptime_secs: u32,
    pub software_id: String,
    pub board: String,
    pub interface_name: String,
    pub ipv4: Option<Ipv4Addr>,
}

fn push_tlv(buf: &mut Vec<u8>, kind: u16, value: &[u8]) {
    if value.len() > u16::MAX as usize {
        return;
    }
    buf.extend_from_slice(&kind.to_be_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
}

/// Encode an [`MndpAnnouncement`] into a standard RouterOS MNDP UDP payload.
pub fn encode_packet(msg: &MndpAnnouncement) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    // 4-byte MNDP header: [0x00, 0x00, seq_hi, seq_lo]
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&msg.seq.to_be_bytes());

    push_tlv(&mut buf, TLV_MAC, &msg.mac);
    push_tlv(&mut buf, TLV_IDENTITY, msg.identity.as_bytes());
    push_tlv(&mut buf, TLV_VERSION, msg.version.as_bytes());
    push_tlv(&mut buf, TLV_PLATFORM, msg.platform.as_bytes());
    push_tlv(&mut buf, TLV_UPTIME, &msg.uptime_secs.to_le_bytes());
    push_tlv(&mut buf, TLV_SOFTWARE_ID, msg.software_id.as_bytes());
    push_tlv(&mut buf, TLV_BOARD, msg.board.as_bytes());
    push_tlv(&mut buf, TLV_UNPACK, &[1u8]);
    push_tlv(&mut buf, TLV_INTERFACE, msg.interface_name.as_bytes());
    if let Some(ip) = msg.ipv4 {
        push_tlv(&mut buf, TLV_IPV4, &ip.octets());
    }
    buf
}

/// Decode a RouterOS MNDP UDP payload. Returns `None` if malformed.
pub fn decode_packet(data: &[u8]) -> Option<MndpAnnouncement> {
    if data.len() < 4 {
        return None;
    }
    let seq = u16::from_be_bytes([data[2], data[3]]);
    let mut msg = MndpAnnouncement {
        seq,
        mac: [0; 6],
        identity: String::new(),
        version: String::new(),
        platform: String::new(),
        uptime_secs: 0,
        software_id: String::new(),
        board: String::new(),
        interface_name: String::new(),
        ipv4: None,
    };

    let mut pos = 4;
    while pos + 4 <= data.len() {
        let kind = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + len > data.len() {
            return None;
        }
        let val = &data[pos..pos + len];
        pos += len;

        match kind {
            TLV_MAC if val.len() == 6 => msg.mac.copy_from_slice(val),
            TLV_IDENTITY => msg.identity = String::from_utf8_lossy(val).into_owned(),
            TLV_VERSION => msg.version = String::from_utf8_lossy(val).into_owned(),
            TLV_PLATFORM => msg.platform = String::from_utf8_lossy(val).into_owned(),
            TLV_UPTIME if val.len() == 4 => {
                msg.uptime_secs = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
            }
            TLV_SOFTWARE_ID => msg.software_id = String::from_utf8_lossy(val).into_owned(),
            TLV_BOARD => msg.board = String::from_utf8_lossy(val).into_owned(),
            TLV_INTERFACE => msg.interface_name = String::from_utf8_lossy(val).into_owned(),
            TLV_IPV4 if val.len() == 4 => {
                msg.ipv4 = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            _ => {}
        }
    }
    Some(msg)
}

/// Run an opt-in MNDP advertiser on `bind_addr`, broadcasting periodically to `target_addr`.
pub async fn run_advertiser(
    bind_addr: SocketAddr,
    target_addr: SocketAddr,
    mut base: MndpAnnouncement,
    interval: Duration,
    max_packets: Option<u32>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let _ = sock.set_broadcast(true);
    let mut sent = 0u32;
    let mut ticker = tokio::time::interval(interval);

    loop {
        ticker.tick().await;
        base.seq = base.seq.wrapping_add(1);
        let pkt = encode_packet(&base);
        sock.send_to(&pkt, target_addr).await?;
        sent += 1;
        if let Some(limit) = max_packets
            && sent >= limit
        {
            break;
        }
    }
    Ok(())
}

/// Discovered neighbor record populated by MNDP UDP 5678 listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborEntry {
    pub identity: String,
    pub mac: String,
    pub ipv4: String,
    pub interface: String,
    pub platform: String,
    pub version: String,
    pub board: String,
    pub software_id: String,
    pub uptime_secs: u32,
    pub last_seen_unix: u64,
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn sanitize_tsv(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ")
}

/// Persist discovered neighbors to a tab-separated file readable by `/ip/neighbor print`.
pub fn write_neighbors_tsv(path: &Path, entries: &BTreeMap<String, NeighborEntry>) {
    let mut out = String::new();
    for e in entries.values() {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            sanitize_tsv(&e.interface),
            sanitize_tsv(&e.ipv4),
            sanitize_tsv(&e.mac),
            sanitize_tsv(&e.identity),
            sanitize_tsv(&e.platform),
            sanitize_tsv(&e.version),
            sanitize_tsv(&e.board),
            sanitize_tsv(&e.software_id),
            e.uptime_secs,
            e.last_seen_unix
        ));
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, out);
}

/// [G-23] Read the real hardware MAC address of a Linux network interface.
pub fn read_iface_mac(iface: &str) -> Option<[u8; 6]> {
    let raw = std::fs::read_to_string(format!("/sys/class/net/{iface}/address")).ok()?;
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

/// [G-23] Broadcast MNDP discovery announcements per allowed interface (never hardcoded to ether1),
/// while receiving peer announcements on UDP 5678 into `out_path`.
pub async fn run_advertiser_and_receiver_per_iface(
    bind_addr: SocketAddr,
    target_addr: SocketAddr,
    mut base: MndpAnnouncement,
    iface_targets: Vec<(String, [u8; 6], Option<Ipv4Addr>)>,
    interval: Duration,
    out_path: std::path::PathBuf,
    max_events: Option<u32>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let _ = sock.set_broadcast(true);
    let mut buf = [0u8; 2048];
    let mut peers: BTreeMap<String, NeighborEntry> = BTreeMap::new();
    let mut events = 0u32;
    let mut next_tx = tokio::time::Instant::now();

    loop {
        let now_inst = tokio::time::Instant::now();
        if now_inst >= next_tx {
            for (if_name, mac, ipv4) in &iface_targets {
                base.seq = base.seq.wrapping_add(1);
                base.interface_name = if_name.clone();
                base.mac = *mac;
                base.ipv4 = *ipv4;
                let pkt = encode_packet(&base);
                if let Ok(tx) = socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                ) {
                    let _ = tx.set_broadcast(true);
                    let _ = tx.set_reuse_address(true);
                    #[cfg(target_os = "linux")]
                    let _ = tx.bind_device(Some(if_name.as_bytes()));
                    if tx
                        .bind(&socket2::SockAddr::from(
                            "0.0.0.0:0".parse::<SocketAddr>().unwrap(),
                        ))
                        .is_ok()
                    {
                        let _ = tx.send_to(&pkt, &socket2::SockAddr::from(target_addr));
                    }
                }
            }
            next_tx = now_inst + interval;

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let before = peers.len();
            peers.retain(|_, v| now.saturating_sub(v.last_seen_unix) <= 180);
            if peers.len() != before {
                write_neighbors_tsv(&out_path, &peers);
            }
        }

        let wait = next_tx.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Ok((n, src))) = tokio::time::timeout(wait, sock.recv_from(&mut buf)).await
            && let Some(msg) = decode_packet(&buf[..n])
        {
            if iface_targets
                .iter()
                .any(|(_, m, _)| *m == msg.mac && msg.identity == base.identity)
            {
                continue;
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mac_str = format_mac(&msg.mac);
            let ip_str = msg
                .ipv4
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| src.ip().to_string());
            let key = format!("{mac_str}|{}", msg.identity);
            // OR-69: Cap MNDP neighbor table to 1024 entries (prune stale entries first) and
            // debounce TSV disk flushes to at most once every 5 seconds.
            if peers.len() >= 1024 && !peers.contains_key(&key) {
                peers.retain(|_, v| now.saturating_sub(v.last_seen_unix) <= 180);
                if peers.len() >= 1024 {
                    continue;
                }
            }
            peers.insert(
                key,
                NeighborEntry {
                    identity: msg.identity,
                    mac: mac_str,
                    ipv4: ip_str,
                    interface: if msg.interface_name.is_empty() {
                        "ether1".into()
                    } else {
                        msg.interface_name
                    },
                    platform: if msg.platform.is_empty() {
                        "MikroTik".into()
                    } else {
                        msg.platform
                    },
                    version: msg.version,
                    board: msg.board,
                    software_id: msg.software_id,
                    uptime_secs: msg.uptime_secs,
                    last_seen_unix: now,
                },
            );
            events += 1;
            let hit_limit = max_events.is_some_and(|limit| events >= limit);
            static LAST_MNDP_FLUSH: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let prev_flush = LAST_MNDP_FLUSH.load(std::sync::atomic::Ordering::Relaxed);
            if hit_limit || now.saturating_sub(prev_flush) >= 5 {
                LAST_MNDP_FLUSH.store(now, std::sync::atomic::Ordering::Relaxed);
                write_neighbors_tsv(&out_path, &peers);
            }
            if hit_limit {
                break;
            }
        }
    }
    Ok(())
}

/// Run combined MNDP advertiser + receiver on UDP 5678, writing discovered peers to `out_path`.
pub async fn run_advertiser_and_receiver(
    bind_addr: SocketAddr,
    target_addr: SocketAddr,
    mut base: MndpAnnouncement,
    interval: Duration,
    out_path: std::path::PathBuf,
    max_events: Option<u32>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let _ = sock.set_broadcast(true);
    let mut buf = [0u8; 2048];
    let mut peers: BTreeMap<String, NeighborEntry> = BTreeMap::new();
    let mut events = 0u32;
    let mut next_tx = tokio::time::Instant::now();

    loop {
        let now_inst = tokio::time::Instant::now();
        if now_inst >= next_tx {
            base.seq = base.seq.wrapping_add(1);
            let pkt = encode_packet(&base);
            let _ = sock.send_to(&pkt, target_addr).await;
            next_tx = now_inst + interval;

            // Prune neighbors older than 180s
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let before = peers.len();
            peers.retain(|_, v| now.saturating_sub(v.last_seen_unix) <= 180);
            if peers.len() != before {
                write_neighbors_tsv(&out_path, &peers);
            }
        }

        let wait = next_tx.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Ok((n, src))) = tokio::time::timeout(wait, sock.recv_from(&mut buf)).await
            && let Some(msg) = decode_packet(&buf[..n])
        {
            if msg.mac == base.mac && msg.identity == base.identity {
                continue;
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mac_str = format_mac(&msg.mac);
            let ip_str = msg
                .ipv4
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| src.ip().to_string());
            let key = format!("{mac_str}|{}", msg.identity);
            // OR-69: Cap MNDP neighbor table to 1024 entries (prune stale entries first) and
            // debounce TSV disk flushes to at most once every 5 seconds.
            if peers.len() >= 1024 && !peers.contains_key(&key) {
                peers.retain(|_, v| now.saturating_sub(v.last_seen_unix) <= 180);
                if peers.len() >= 1024 {
                    continue;
                }
            }
            peers.insert(
                key,
                NeighborEntry {
                    identity: msg.identity,
                    mac: mac_str,
                    ipv4: ip_str,
                    interface: if msg.interface_name.is_empty() {
                        "ether1".into()
                    } else {
                        msg.interface_name
                    },
                    platform: if msg.platform.is_empty() {
                        "MikroTik".into()
                    } else {
                        msg.platform
                    },
                    version: msg.version,
                    board: msg.board,
                    software_id: msg.software_id,
                    uptime_secs: msg.uptime_secs,
                    last_seen_unix: now,
                },
            );
            events += 1;
            let hit_limit = max_events.is_some_and(|limit| events >= limit);
            static LAST_MNDP_FLUSH: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let prev_flush = LAST_MNDP_FLUSH.load(std::sync::atomic::Ordering::Relaxed);
            if hit_limit || now.saturating_sub(prev_flush) >= 5 {
                LAST_MNDP_FLUSH.store(now, std::sync::atomic::Ordering::Relaxed);
                write_neighbors_tsv(&out_path, &peers);
            }
            if hit_limit {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mndp_tlv_roundtrip() {
        let orig = MndpAnnouncement {
            seq: 7,
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            identity: "OpenROS-Rust".into(),
            version: "0.1.0".into(),
            platform: "OpenROS".into(),
            uptime_secs: 3600,
            software_id: "OROS-RUST".into(),
            board: "x86_64".into(),
            interface_name: "ether1".into(),
            ipv4: Some(Ipv4Addr::new(192, 168, 88, 1)),
        };
        let wire = encode_packet(&orig);
        let decoded = decode_packet(&wire).unwrap();
        assert_eq!(decoded, orig);
    }

    #[test]
    fn mndp_udp_advertiser_sends_decodable_packet() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = rx.local_addr().unwrap();

            let msg = MndpAnnouncement {
                seq: 0,
                mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
                identity: "lab-mndp".into(),
                version: "0.1.0".into(),
                platform: "OpenROS".into(),
                uptime_secs: 42,
                software_id: "OROS".into(),
                board: "QEMU".into(),
                interface_name: "ether1".into(),
                ipv4: Some(Ipv4Addr::new(10, 0, 2, 15)),
            };

            let tx_task = tokio::spawn(run_advertiser(
                "127.0.0.1:0".parse().unwrap(),
                target,
                msg,
                Duration::from_millis(5),
                Some(1),
            ));

            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .expect("timed out waiting for MNDP UDP packet")
                .unwrap();
            tx_task.await.unwrap().unwrap();

            let decoded = decode_packet(&buf[..n]).unwrap();
            assert_eq!(decoded.identity, "lab-mndp");
            assert_eq!(decoded.seq, 1);
            assert_eq!(decoded.ipv4, Some(Ipv4Addr::new(10, 0, 2, 15)));
        });
    }
}
