//! High-performance async Rust L2/L3 network daemons for OpenROS-Rust.
//!
//! Replaces heavy Python daemons with low-memory `tokio`-based implementations:
//! - [`eoip`]: EoIP (IP proto 47) & EoIPv6 (next header 97) wire codec, keepalive & tunnel state
//! - [`mndp`]: MikroTik Neighbor Discovery Protocol (UDP 5678, opt-in per interface)
//! - [`rstpd`]: IEEE 802.1w RSTP / 802.1s MSTP BPDU codec & rapid-convergence bridge state machine
//! - [`mvrpd`]: IEEE 802.1ak MVRP PDU codec & dynamic VLAN registrar
//! - [`scheduler`]: Precision `/system scheduler` interval parser & async job runner
//! - [`dns_proxy`]: RFC 1035 DNS caching forwarder with static records, adlist blocking & UDP server
//! - [`dhcp_server`]: RFC 2131 pure-Rust async DHCPv4 server with pools & static leases
//! - [`dhcpv6`]: RFC 8415 pure-Rust async DHCPv6 server (IA_NA, IA_PD, DNS option 23)
//! - [`vrrp`]: RFC 5798 VRRPv2/v3 wire codec & Master/Backup election state machine

pub mod asn_enrich;
pub mod capsman;
pub mod dhcp_server;
pub mod dhcpv6;
pub mod dns_proxy;
pub mod eoip;
pub mod graphing;
pub mod mndp;
pub mod mvrpd;
pub mod netwatch;
pub mod romon;
pub mod rstpd;
pub mod scheduler;
pub mod snmp;
pub mod sntp;
pub mod sstp;
pub mod torch;
pub mod traffic_flow;
pub mod vrrp;

#[cfg(test)]
mod fuzz_tests {
    use super::*;

    #[test]
    fn daemon_wire_parsers_never_panic_on_malformed_inputs() {
        // Deterministic PRNG (xorshift64) generating 1,000 adversarial payloads
        let mut seed = 0xDEAD_BEEF_CAFE_BABEu64;
        for len in 0..256 {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = (seed & 0xFF) as u8;
            }
            let _ = eoip::decode_frame(false, 1, &buf);
            let _ = eoip::decode_frame(true, 1, &buf);
            let _ = rstpd::decode_bpdu(&buf);
            let _ = mvrpd::unpack_mvrp_pdu(&buf);
            let _ = mndp::decode_packet(&buf);
            let _ = dns_proxy::parse_query(&buf);
            let _ = dhcp_server::parse_packet(&buf);
            let _ = vrrp::decode_vrrp(&buf);
        }
    }
}
