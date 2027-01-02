//! Pure-Rust RFC 8415 DHCPv6 Server (UDP 547 -> 546) for `/ipv6/dhcp-server`.
//!
//! Handles SOLICIT -> ADVERTISE and REQUEST -> REPLY with IA_NA address allocation,
//! IA_PD prefix delegation, and Option 23 DNS Recursive Name Servers.

use std::collections::BTreeMap;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;

pub const DHCPV6_SERVER_PORT: u16 = 547;
pub const DHCPV6_CLIENT_PORT: u16 = 546;

pub const MSG_SOLICIT: u8 = 1;
pub const MSG_ADVERTISE: u8 = 2;
pub const MSG_REQUEST: u8 = 3;
pub const MSG_RENEW: u8 = 5;
pub const MSG_REBIND: u8 = 6;
pub const MSG_REPLY: u8 = 7;
pub const MSG_RELEASE: u8 = 8;
pub const MSG_INFORMATION_REQUEST: u8 = 11;

const OPT_CLIENTID: u16 = 1;
const OPT_SERVERID: u16 = 2;
const OPT_IA_NA: u16 = 3;
const OPT_IAADDR: u16 = 5;
const OPT_DNS_SERVERS: u16 = 23;
const OPT_IA_PD: u16 = 25;
const OPT_IAPREFIX: u16 = 26;

#[derive(Debug, Clone)]
pub struct Dhcpv6Pool {
    pub name: String,
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub delegate_len: u8,
    pub dns_servers: Vec<Ipv6Addr>,
}

#[derive(Debug, Default)]
pub struct Dhcpv6ServerState {
    pub enabled: bool,
    pub server_duid: Vec<u8>,
    pub pools: Vec<Dhcpv6Pool>,
    pub allocated: BTreeMap<Vec<u8>, Ipv6Addr>,
    /// [G-15] Per-DUID delegated prefixes (`IA_PD`) so clients never collide on the same `/64`.
    pub allocated_pd: BTreeMap<Vec<u8>, Ipv6Addr>,
    pub next_host: u16,
    pub next_pd_index: u32,
}

/// OR-29: Safety caps for DHCPv6 server state so unauthenticated floods cannot exhaust RAM.
const MAX_DHCPV6_BINDINGS: usize = 4096;
const MAX_DUID_LEN: usize = 130;

impl Dhcpv6ServerState {
    pub fn with_default_duid() -> Self {
        Self {
            enabled: false,
            server_duid: vec![0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            pools: Vec::new(),
            allocated: BTreeMap::new(),
            allocated_pd: BTreeMap::new(),
            next_host: 0x100,
            next_pd_index: 1,
        }
    }

    fn allocate_for(&mut self, duid: &[u8]) -> Option<(Ipv6Addr, Vec<Ipv6Addr>)> {
        if duid.is_empty() || duid.len() > MAX_DUID_LEN {
            return None;
        }
        let pool = self.pools.first()?.clone();
        if let Some(&addr) = self.allocated.get(duid) {
            return Some((addr, pool.dns_servers));
        }
        if self.allocated.len() >= MAX_DHCPV6_BINDINGS {
            return None;
        }
        let host = self.next_host.max(0x100);
        self.next_host = host.wrapping_add(1).max(0x100);
        let mut segs = pool.prefix.segments();
        segs[7] = host;
        let ip = Ipv6Addr::from(segs);
        self.allocated.insert(duid.to_vec(), ip);
        Some((ip, pool.dns_servers))
    }

    /// [G-15] Allocate a distinct delegated prefix (e.g. `/64`) per client DUID.
    fn allocate_pd_for(&mut self, duid: &[u8]) -> Option<(Ipv6Addr, u8)> {
        if duid.is_empty() || duid.len() > MAX_DUID_LEN {
            return None;
        }
        let pool = self.pools.first()?.clone();
        if let Some(&pfx) = self.allocated_pd.get(duid) {
            return Some((pfx, pool.delegate_len));
        }
        if self.allocated_pd.len() >= MAX_DHCPV6_BINDINGS {
            return None;
        }
        let dlen = pool.delegate_len.clamp(1, 128);
        let shift = 128u32.saturating_sub(u32::from(dlen));
        let base = u128::from(pool.prefix);
        let step = 1u128 << shift;
        let idx = self.next_pd_index.max(1);
        self.next_pd_index = idx.saturating_add(1);
        let assigned = Ipv6Addr::from(base.wrapping_add(u128::from(idx).wrapping_mul(step)));
        self.allocated_pd.insert(duid.to_vec(), assigned);
        Some((assigned, dlen))
    }
}

fn push_opt(out: &mut Vec<u8>, code: u16, payload: &[u8]) {
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Process a single RFC 8415 DHCPv6 client message and build an ADVERTISE or REPLY packet.
pub fn handle_dhcpv6_packet(state: &mut Dhcpv6ServerState, pkt: &[u8]) -> Option<Vec<u8>> {
    if !state.enabled || pkt.len() < 4 {
        return None;
    }
    let msg_type = pkt[0];
    // [G-16] Handle REBIND (6), RELEASE (8), and INFORMATION-REQUEST (11)
    let reply_type = match msg_type {
        MSG_SOLICIT => MSG_ADVERTISE,
        MSG_REQUEST | MSG_RENEW | MSG_REBIND | MSG_RELEASE | MSG_INFORMATION_REQUEST => MSG_REPLY,
        _ => return None,
    };
    let txid = &pkt[1..4];

    // Parse client options
    let mut client_duid: Option<Vec<u8>> = None;
    let mut ia_na_id: Option<[u8; 4]> = None;
    let mut ia_pd_id: Option<[u8; 4]> = None;

    let mut pos = 4usize;
    while pos + 4 <= pkt.len() {
        let code = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + len > pkt.len() {
            break;
        }
        let data = &pkt[pos..pos + len];
        match code {
            OPT_CLIENTID => client_duid = Some(data.to_vec()),
            OPT_IA_NA if data.len() >= 12 => {
                ia_na_id = Some([data[0], data[1], data[2], data[3]]);
            }
            OPT_IA_PD if data.len() >= 12 => {
                ia_pd_id = Some([data[0], data[1], data[2], data[3]]);
            }
            _ => {}
        }
        pos += len;
    }

    let c_duid = client_duid?;
    let pool = state.pools.first()?.clone();

    let mut resp = Vec::with_capacity(128);
    resp.push(reply_type);
    resp.extend_from_slice(txid);

    push_opt(&mut resp, OPT_CLIENTID, &c_duid);
    push_opt(&mut resp, OPT_SERVERID, &state.server_duid);

    // [G-16] RELEASE clears client bindings and returns REPLY; INFORMATION-REQUEST skips allocation
    if msg_type == MSG_RELEASE {
        state.allocated.remove(&c_duid);
        state.allocated_pd.remove(&c_duid);
        return Some(resp);
    }

    if msg_type != MSG_INFORMATION_REQUEST {
        if let Some(iaid) = ia_na_id
            && let Some((ip, _)) = state.allocate_for(&c_duid)
        {
            let mut ia_body = Vec::with_capacity(40);
            ia_body.extend_from_slice(&iaid);
            ia_body.extend_from_slice(&1800u32.to_be_bytes()); // T1
            ia_body.extend_from_slice(&2880u32.to_be_bytes()); // T2
            let mut iaaddr = Vec::with_capacity(24);
            iaaddr.extend_from_slice(&ip.octets());
            iaaddr.extend_from_slice(&3600u32.to_be_bytes()); // preferred
            iaaddr.extend_from_slice(&7200u32.to_be_bytes()); // valid
            push_opt(&mut ia_body, OPT_IAADDR, &iaaddr);
            push_opt(&mut resp, OPT_IA_NA, &ia_body);
        }

        if let Some(iaid) = ia_pd_id
            && let Some((pfx, dlen)) = state.allocate_pd_for(&c_duid)
        {
            let mut pd_body = Vec::with_capacity(45);
            pd_body.extend_from_slice(&iaid);
            pd_body.extend_from_slice(&1800u32.to_be_bytes());
            pd_body.extend_from_slice(&2880u32.to_be_bytes());
            let mut iaprefix = Vec::with_capacity(25);
            iaprefix.extend_from_slice(&3600u32.to_be_bytes());
            iaprefix.extend_from_slice(&7200u32.to_be_bytes());
            iaprefix.push(dlen);
            iaprefix.extend_from_slice(&pfx.octets());
            push_opt(&mut pd_body, OPT_IAPREFIX, &iaprefix);
            push_opt(&mut resp, OPT_IA_PD, &pd_body);
        }
    }

    if !pool.dns_servers.is_empty() {
        let mut dns_raw = Vec::with_capacity(pool.dns_servers.len() * 16);
        for d in &pool.dns_servers {
            dns_raw.extend_from_slice(&d.octets());
        }
        push_opt(&mut resp, OPT_DNS_SERVERS, &dns_raw);
    }

    Some(resp)
}

/// Async UDP server loop for DHCPv6 (UDP 547).
pub async fn serve_udp(
    bind_addr: SocketAddr,
    state: Arc<Mutex<Dhcpv6ServerState>>,
    max_packets: Option<usize>,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    // [G-14] Join IPv6 All_DHCP_Relay_Agents_and_Servers multicast group (ff02::1:2)
    // on all active Linux interfaces so real DHCPv6 SOLICIT packets are received.
    if bind_addr.is_ipv6() {
        let mcast = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
        let _ = sock.join_multicast_v6(&mcast, 0);
        if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
            for ent in rd.flatten() {
                let name = ent.file_name();
                if name == "lo" {
                    continue;
                }
                if let Ok(raw) = std::fs::read_to_string(ent.path().join("ifindex"))
                    && let Ok(ifidx) = raw.trim().parse::<u32>()
                    && ifidx > 0
                {
                    let _ = sock.join_multicast_v6(&mcast, ifidx);
                }
            }
        }
    }
    let mut buf = [0u8; 1500];
    let mut handled = 0usize;
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let reply = {
            let mut g = state.lock().expect("dhcpv6 state mutex poisoned");
            handle_dhcpv6_packet(&mut g, &buf[..n])
        };
        if let Some(resp) = reply {
            let _ = sock.send_to(&resp, peer).await;
        }
        handled += 1;
        if let Some(limit) = max_packets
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
    fn dhcpv6_solicit_advertise_and_request_reply_work() {
        let mut st = Dhcpv6ServerState::with_default_duid();
        st.enabled = true;
        st.pools.push(Dhcpv6Pool {
            name: "lan6".into(),
            prefix: "2001:db8:1::".parse().unwrap(),
            prefix_len: 64,
            delegate_len: 64,
            dns_servers: vec!["2001:4860:4860::8888".parse().unwrap()],
        });

        let mut req = vec![MSG_SOLICIT, 0x11, 0x22, 0x33];
        push_opt(
            &mut req,
            OPT_CLIENTID,
            &[0x00, 0x03, 0x00, 0x01, 0xAA, 0xBB],
        );
        push_opt(&mut req, OPT_IA_NA, &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let adv = handle_dhcpv6_packet(&mut st, &req).unwrap();
        assert_eq!(adv[0], MSG_ADVERTISE);
        assert_eq!(&adv[1..4], &[0x11, 0x22, 0x33]);

        req[0] = MSG_REQUEST;
        let rep = handle_dhcpv6_packet(&mut st, &req).unwrap();
        assert_eq!(rep[0], MSG_REPLY);
        assert_eq!(st.allocated.len(), 1);
    }

    #[test]
    fn dhcpv6_pd_unique_per_duid_and_rebind_release_info() {
        let mut st = Dhcpv6ServerState::with_default_duid();
        st.enabled = true;
        st.pools.push(Dhcpv6Pool {
            name: "lan6".into(),
            prefix: "2001:db8:88::".parse().unwrap(),
            prefix_len: 56,
            delegate_len: 64,
            dns_servers: vec!["2001:4860:4860::8888".parse().unwrap()],
        });
        let duid_a = [0x00, 0x03, 0x00, 0x01, 0xAA, 0x01];
        let duid_b = [0x00, 0x03, 0x00, 0x01, 0xAA, 0x02];
        let mk_pd = |mtype: u8, d: &[u8]| {
            let mut p = vec![mtype, 1, 2, 3];
            push_opt(&mut p, OPT_CLIENTID, d);
            push_opt(&mut p, OPT_IA_PD, &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
            p
        };
        let _ = handle_dhcpv6_packet(&mut st, &mk_pd(MSG_REQUEST, &duid_a)).unwrap();
        let _ = handle_dhcpv6_packet(&mut st, &mk_pd(MSG_REQUEST, &duid_b)).unwrap();
        assert_ne!(st.allocated_pd[&duid_a[..]], st.allocated_pd[&duid_b[..]]);

        // REBIND
        let reb = handle_dhcpv6_packet(&mut st, &mk_pd(MSG_REBIND, &duid_a)).unwrap();
        assert_eq!(reb[0], MSG_REPLY);

        // INFORMATION-REQUEST returns DNS without allocating new bindings
        let mut info = vec![MSG_INFORMATION_REQUEST, 4, 5, 6];
        push_opt(&mut info, OPT_CLIENTID, &[0x00, 0x03, 0x00, 0x01, 0xCC]);
        let info_rep = handle_dhcpv6_packet(&mut st, &info).unwrap();
        assert_eq!(info_rep[0], MSG_REPLY);
        assert_eq!(st.allocated.len(), 0);

        // RELEASE removes client bindings
        let rel = handle_dhcpv6_packet(&mut st, &mk_pd(MSG_RELEASE, &duid_a)).unwrap();
        assert_eq!(rel[0], MSG_REPLY);
        assert!(!st.allocated_pd.contains_key(&duid_a[..]));
    }
}
