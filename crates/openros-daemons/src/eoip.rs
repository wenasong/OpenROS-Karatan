//! EoIP (IP protocol 47) and EoIPv6 (IPv6 next header 97) tunnel codec, keepalive & validation.
//!
//! Wire format matches MikroTik RouterOS & OpenROS `openros_eoip.py`:
//! - **EoIPv4**: `[0x20, 0x01, 0x64, 0x00, len_be_hi, len_be_lo, tid_le_lo, tid_le_hi] + eth_frame`
//! - **EoIPv6**: `[((tid >> 8) << 4) | 3, (tid & 0xFF)] + eth_frame`

use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const EOIP_IP_PROTO: u8 = 47;
pub const EOIPV6_NEXT_HEADER: u8 = 97;
pub const DEFAULT_EOIP_MTU: u16 = 1458;
pub const DEFAULT_EOIPV6_MTU: u16 = 1444;

/// Keepalive timer configuration (`interval`, `retries`). `None` means disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepaliveConfig {
    pub interval: Duration,
    pub retries: u8,
}

/// Parse RouterOS keepalive syntax: `"disabled"` or `"<interval>,<retries>"` (e.g. `"10s,10"`).
pub fn parse_keepalive(raw: &str) -> Result<Option<KeepaliveConfig>, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("disabled") || trimmed.is_empty() {
        return Ok(None);
    }
    let (dur_s, retry_s) = trimmed.split_once(',').ok_or_else(|| {
        format!("keepalive must be 'disabled' or '<interval>,<retries>', got '{raw}'")
    })?;
    let secs = parse_short_duration(dur_s)?;
    if !(1..=3600).contains(&secs) {
        return Err(format!(
            "keepalive interval {secs}s out of range (1..=3600)"
        ));
    }
    let retries: u8 = retry_s
        .trim()
        .parse()
        .map_err(|_| format!("invalid keepalive retry count '{retry_s}'"))?;
    if retries == 0 {
        return Err("keepalive retries must be 1..=255".into());
    }
    Ok(Some(KeepaliveConfig {
        interval: Duration::from_secs(secs),
        retries,
    }))
}

fn parse_short_duration(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Ok(plain) = s.parse::<u64>() {
        return Ok(plain);
    }
    let mut total = 0u64;
    let mut num = 0u64;
    let mut has_digit = false;
    for ch in s.chars() {
        if let Some(d) = ch.to_digit(10) {
            num = num.saturating_mul(10).saturating_add(u64::from(d));
            has_digit = true;
        } else {
            if !has_digit {
                return Err(format!("invalid duration '{raw}'"));
            }
            let mult = match ch {
                'h' => 3600,
                'm' => 60,
                's' => 1,
                _ => return Err(format!("invalid duration unit '{ch}' in '{raw}'")),
            };
            total = total.saturating_add(num.saturating_mul(mult));
            num = 0;
            has_digit = false;
        }
    }
    if has_digit {
        total = total.saturating_add(num);
    }
    Ok(total)
}

/// Compute effective tunnel MTU (auto-selecting 1458 for EoIPv4 or 1444 for EoIPv6 when `mtu == 0`).
pub fn effective_mtu(ipv6: bool, configured_mtu: u16) -> Result<u16, String> {
    if configured_mtu == 0 {
        return Ok(if ipv6 {
            DEFAULT_EOIPV6_MTU
        } else {
            DEFAULT_EOIP_MTU
        });
    }
    if !(576..=9000).contains(&configured_mtu) {
        return Err(format!(
            "EoIP MTU {configured_mtu} out of range (576..=9000)"
        ));
    }
    Ok(configured_mtu)
}

/// Encode an Ethernet frame into an EoIPv4 (GRE proto 47) or EoIPv6 (EtherIP proto 97) payload.
pub fn encode_frame(ipv6: bool, tunnel_id: u16, eth_frame: &[u8]) -> Result<Vec<u8>, String> {
    if ipv6 {
        if tunnel_id > 4095 {
            return Err(format!("EoIPv6 tunnel-id {tunnel_id} exceeds 4095"));
        }
        let mut out = Vec::with_capacity(2 + eth_frame.len());
        out.push((((tunnel_id >> 8) as u8) << 4) | 3);
        out.push((tunnel_id & 0xFF) as u8);
        out.extend_from_slice(eth_frame);
        Ok(out)
    } else {
        let len: u16 = eth_frame
            .len()
            .try_into()
            .map_err(|_| "Ethernet frame exceeds 65535 bytes".to_string())?;
        let mut out = Vec::with_capacity(8 + eth_frame.len());
        out.extend_from_slice(&0x2001u16.to_be_bytes());
        out.extend_from_slice(&0x6400u16.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&tunnel_id.to_le_bytes());
        out.extend_from_slice(eth_frame);
        Ok(out)
    }
}

/// Decode an EoIPv4 (starting at the GRE header, or full IPv4 packet) or EoIPv6 payload.
pub fn decode_frame(ipv6: bool, expected_tid: u16, payload: &[u8]) -> Option<&[u8]> {
    if ipv6 {
        if expected_tid > 4095 || payload.len() < 2 {
            return None;
        }
        let b0 = (((expected_tid >> 8) as u8) << 4) | 3;
        let b1 = (expected_tid & 0xFF) as u8;
        if payload[0] == b0 && payload[1] == b1 {
            Some(&payload[2..])
        } else {
            None
        }
    } else {
        // Support both raw GRE payload (from UDP/encap) and raw IPv4 socket packet (with IPv4 header)
        let gre = if payload.len() >= 28 && (payload[0] >> 4) == 4 && payload[9] == EOIP_IP_PROTO {
            let ihl = ((payload[0] & 0x0F) as usize) * 4;
            if ihl < 20 || payload.len() < ihl + 8 {
                return None;
            }
            &payload[ihl..]
        } else if payload.len() >= 8 {
            payload
        } else {
            return None;
        };

        if gre[0..4] != [0x20, 0x01, 0x64, 0x00] {
            return None;
        }
        let frame_len = u16::from_be_bytes([gre[4], gre[5]]) as usize;
        let tid = u16::from_le_bytes([gre[6], gre[7]]);
        if tid != expected_tid || gre.len() != 8 + frame_len {
            return None;
        }
        Some(&gre[8..])
    }
}

/// Runtime tunnel keepalive & statistics tracker.
#[derive(Debug, Clone)]
pub struct EoipTunnelState {
    pub name: String,
    pub remote: IpAddr,
    pub tunnel_id: u16,
    pub mtu: u16,
    pub keepalive: Option<KeepaliveConfig>,
    pub running: bool,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    missed_keepalives: u8,
    last_rx: Option<Instant>,
}

impl EoipTunnelState {
    pub fn new(
        name: impl Into<String>,
        remote: IpAddr,
        tunnel_id: u16,
        configured_mtu: u16,
        keepalive: Option<KeepaliveConfig>,
    ) -> Result<Self, String> {
        let ipv6 = remote.is_ipv6();
        let mtu = effective_mtu(ipv6, configured_mtu)?;
        if ipv6 && tunnel_id > 4095 {
            return Err(format!("EoIPv6 tunnel-id {tunnel_id} exceeds 4095"));
        }
        Ok(Self {
            name: name.into(),
            remote,
            tunnel_id,
            mtu,
            running: keepalive.is_none(),
            keepalive,
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            missed_keepalives: 0,
            last_rx: None,
        })
    }

    pub fn record_rx(&mut self, bytes: usize, now: Instant) {
        self.rx_packets = self.rx_packets.saturating_add(1);
        self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);
        self.missed_keepalives = 0;
        self.last_rx = Some(now);
        self.running = true;
    }

    pub fn record_tx(&mut self, bytes: usize) {
        self.tx_packets = self.tx_packets.saturating_add(1);
        self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);
    }

    /// Advance keepalive state by one interval tick. Returns `true` if a keepalive probe should be sent.
    pub fn on_keepalive_tick(&mut self, now: Instant) -> bool {
        let Some(cfg) = self.keepalive else {
            return false;
        };
        let fresh = self
            .last_rx
            .map(|t| now.saturating_duration_since(t) < cfg.interval)
            .unwrap_or(false);
        if !fresh {
            self.missed_keepalives = self.missed_keepalives.saturating_add(1);
            if self.missed_keepalives >= cfg.retries {
                self.running = false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn eoip_v4_and_v6_wire_roundtrip() {
        let eth = b"\xff\xff\xff\xff\xff\xff\x02\x00\x00\x00\x00\x01\x08\x00hello";
        let pkt4 = encode_frame(false, 42, eth).unwrap();
        assert_eq!(&pkt4[0..4], &[0x20, 0x01, 0x64, 0x00]);
        assert_eq!(decode_frame(false, 42, &pkt4), Some(eth.as_slice()));
        assert_eq!(decode_frame(false, 43, &pkt4), None);

        // Wrap in a synthetic 20-byte IPv4 header with proto=47
        let mut ip4 = vec![0u8; 20];
        ip4[0] = 0x45;
        ip4[9] = EOIP_IP_PROTO;
        ip4.extend_from_slice(&pkt4);
        assert_eq!(decode_frame(false, 42, &ip4), Some(eth.as_slice()));

        let pkt6 = encode_frame(true, 0x03AB, eth).unwrap();
        assert_eq!(pkt6[0], 0x33);
        assert_eq!(pkt6[1], 0xAB);
        assert_eq!(decode_frame(true, 0x03AB, &pkt6), Some(eth.as_slice()));
        assert!(encode_frame(true, 4096, eth).is_err());
    }

    #[test]
    fn keepalive_transitions_tunnel_up_and_down() {
        let ka = parse_keepalive("10s,2").unwrap().unwrap();
        let mut st = EoipTunnelState::new(
            "eoip1",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            10,
            0,
            Some(ka),
        )
        .unwrap();
        assert_eq!(st.mtu, DEFAULT_EOIP_MTU);
        assert!(!st.running);

        let t0 = Instant::now();
        st.record_rx(64, t0);
        assert!(st.running);

        // Two missed intervals bring the tunnel down
        let t1 = t0 + Duration::from_secs(15);
        st.on_keepalive_tick(t1);
        assert!(st.running);
        st.on_keepalive_tick(t1 + Duration::from_secs(15));
        assert!(!st.running);
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let mut st = EoipTunnelState::new(
            "eoip1",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            10,
            0,
            None,
        )
        .unwrap();
        st.rx_packets = u64::MAX;
        st.rx_bytes = u64::MAX - 10;
        st.tx_packets = u64::MAX;
        st.tx_bytes = u64::MAX - 10;
        st.record_rx(64, Instant::now());
        st.record_tx(64);
        assert_eq!(st.rx_packets, u64::MAX);
        assert_eq!(st.rx_bytes, u64::MAX);
        assert_eq!(st.tx_packets, u64::MAX);
        assert_eq!(st.tx_bytes, u64::MAX);
    }
}
