//! Local IP-to-ASN/owner enrichment and src→dst workload aggregation.
//!
//! Stage 1 of traffic inspection: this module never queries the network.
//! The caller loads a cached iptoasn-style table
//! (`range_start<TAB>range_end<TAB>asn<TAB>country<TAB>owner`) from disk
//! and refreshes it on its own schedule (daily is plenty); lookups are a
//! binary search over the in-memory ranges, so enriching a Torch or
//! connection row costs no packets and no per-flow API calls — important
//! on small (mipsel-class) routers. The owner string is the AS holder
//! name from the table, not a person, and no payload is inspected here:
//! application labels come from the well-known port only and are a hint,
//! not deep packet inspection of encrypted traffic.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::torch::TorchFlowRow;

/// Hard caps so a hostile or corrupt cache file cannot exhaust RAM on a
/// small router. The real iptoasn table is well under both limits.
pub const MAX_ASN_TABLE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_ASN_RANGES: usize = 800_000;
pub const MAX_OWNER_CHARS: usize = 128;
pub const MAX_WORKLOAD_ROWS: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct AsnRange {
    start: u128,
    end: u128,
    asn: u32,
    country: String,
    owner: String,
}

/// Sorted, non-overlapping IPv4 and IPv6 range tables for binary search.
#[derive(Debug, Clone, Default)]
pub struct AsnTable {
    v4: Vec<AsnRange>,
    v6: Vec<AsnRange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsnInfo {
    pub asn: u32,
    pub country: String,
    pub owner: String,
}

/// Where an address lives, independent of any table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpScope {
    Public,
    Private,
    Cgnat,
    Loopback,
    LinkLocal,
    Multicast,
    Documentation,
    Reserved,
    Unspecified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpEnrichment {
    pub scope: IpScope,
    /// `None` for non-public addresses and for public addresses that are
    /// not routed / not present in the local table.
    pub asn: Option<AsnInfo>,
}

/// Default on-disk cache location for the iptoasn-style table. The
/// refresh job (a later stage) writes it atomically; readers here only
/// ever load it, never fetch.
pub const DEFAULT_ASN_TABLE_PATH: &str = "/var/lib/openros/asn-table.tsv";

impl AsnTable {
    /// Load the cached table from `path`. Missing, oversized, or
    /// malformed files yield an empty table (enrichment degrades to
    /// scope labels) instead of failing the caller.
    pub fn load_file(path: &std::path::Path) -> Self {
        let Ok(meta) = std::fs::metadata(path) else {
            return Self::default();
        };
        if meta.len() > MAX_ASN_TABLE_BYTES as u64 {
            return Self::default();
        }
        let Ok(body) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        Self::parse_iptoasn(&body).unwrap_or_default()
    }

    /// Table from `$OPENROS_ASN_TABLE` or [`DEFAULT_ASN_TABLE_PATH`].
    pub fn load_default() -> Self {
        let path = std::env::var_os("OPENROS_ASN_TABLE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_ASN_TABLE_PATH));
        Self::load_file(&path)
    }

    pub fn range_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Parse an iptoasn-style TSV body. Rows with ASN 0 (unrouted space)
    /// are skipped; malformed, overlapping, or over-cap input is an
    /// error rather than a silently wrong table.
    pub fn parse_iptoasn(body: &str) -> Result<Self, String> {
        if body.len() > MAX_ASN_TABLE_BYTES {
            return Err(format!(
                "asn table: {} bytes exceeds the {MAX_ASN_TABLE_BYTES}-byte cap",
                body.len()
            ));
        }
        let mut table = AsnTable::default();
        for (lineno, line) in body.lines().enumerate() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split('\t');
            let (Some(start), Some(end), Some(asn)) = (fields.next(), fields.next(), fields.next())
            else {
                return Err(format!("asn table: line {} has too few fields", lineno + 1));
            };
            let asn: u32 = asn
                .trim()
                .parse()
                .map_err(|_| format!("asn table: line {} has an invalid ASN", lineno + 1))?;
            if asn == 0 {
                continue;
            }
            let start: IpAddr = start
                .trim()
                .parse()
                .map_err(|_| format!("asn table: line {} has an invalid start", lineno + 1))?;
            let end: IpAddr = end
                .trim()
                .parse()
                .map_err(|_| format!("asn table: line {} has an invalid end", lineno + 1))?;
            let country = fields.next().unwrap_or("").trim().to_string();
            let owner: String = fields
                .next()
                .unwrap_or("")
                .trim()
                .chars()
                .take(MAX_OWNER_CHARS)
                .collect();
            let (ranges, lo, hi) = match (start, end) {
                (IpAddr::V4(a), IpAddr::V4(b)) => (
                    &mut table.v4,
                    u128::from(u32::from(a)),
                    u128::from(u32::from(b)),
                ),
                (IpAddr::V6(a), IpAddr::V6(b)) => (&mut table.v6, u128::from(a), u128::from(b)),
                _ => {
                    return Err(format!(
                        "asn table: line {} mixes address families",
                        lineno + 1
                    ));
                }
            };
            if lo > hi {
                return Err(format!(
                    "asn table: line {} range start is after its end",
                    lineno + 1
                ));
            }
            ranges.push(AsnRange {
                start: lo,
                end: hi,
                asn,
                country,
                owner,
            });
            if table.range_count() > MAX_ASN_RANGES {
                return Err(format!("asn table: more than {MAX_ASN_RANGES} ranges"));
            }
        }
        for ranges in [&mut table.v4, &mut table.v6] {
            ranges.sort_by_key(|r| (r.start, r.end));
            for pair in ranges.windows(2) {
                if pair[1].start <= pair[0].end {
                    return Err("asn table: overlapping ranges".to_string());
                }
            }
        }
        Ok(table)
    }

    /// Binary-search lookup; `None` when the address is unrouted or the
    /// table has no covering range.
    pub fn lookup(&self, ip: IpAddr) -> Option<AsnInfo> {
        let (ranges, key) = match ip {
            IpAddr::V4(a) => (&self.v4, u128::from(u32::from(a))),
            IpAddr::V6(a) => (&self.v6, u128::from(a)),
        };
        let idx = ranges.partition_point(|r| r.start <= key);
        let range = ranges.get(idx.checked_sub(1)?)?;
        if key > range.end {
            return None;
        }
        Some(AsnInfo {
            asn: range.asn,
            country: range.country.clone(),
            owner: range.owner.clone(),
        })
    }

    /// Scope classification plus table lookup for public addresses.
    /// Non-public addresses never consult the table.
    pub fn enrich(&self, ip: IpAddr) -> IpEnrichment {
        let scope = ip_scope(ip);
        let asn = if scope == IpScope::Public {
            self.lookup(ip)
        } else {
            None
        };
        IpEnrichment { scope, asn }
    }
}

pub fn ip_scope(ip: IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            if a.is_unspecified() {
                IpScope::Unspecified
            } else if a.is_loopback() {
                IpScope::Loopback
            } else if a.is_private() {
                IpScope::Private
            } else if o[0] == 100 && (64..128).contains(&o[1]) {
                IpScope::Cgnat
            } else if a.is_link_local() {
                IpScope::LinkLocal
            } else if a.is_multicast() {
                IpScope::Multicast
            } else if a.is_documentation() {
                IpScope::Documentation
            } else if o[0] == 0 || o[0] >= 240 {
                IpScope::Reserved
            } else {
                IpScope::Public
            }
        }
        IpAddr::V6(a) => {
            if a.is_unspecified() {
                IpScope::Unspecified
            } else if a.is_loopback() {
                IpScope::Loopback
            } else if a.is_unique_local() {
                IpScope::Private
            } else if a.is_unicast_link_local() {
                IpScope::LinkLocal
            } else if a.is_multicast() {
                IpScope::Multicast
            } else if a.segments()[..2] == [0x2001, 0x0db8] {
                // 2001:db8::/32 documentation (is_documentation is unstable for v6)
                IpScope::Documentation
            } else {
                IpScope::Public
            }
        }
    }
}

/// Well-known-port service hint. This is a label for display and
/// aggregation only; it does not inspect payloads and must not be
/// treated as proof of the application (ports can be reused, and most
/// modern traffic is encrypted).
pub fn service_hint(ip_proto: Option<u8>, dst_port: Option<u16>) -> &'static str {
    match (ip_proto, dst_port) {
        (_, Some(53)) => "dns",
        (Some(17), Some(443)) => "quic/https",
        (_, Some(443)) => "https",
        (_, Some(80)) => "http",
        (_, Some(22)) => "ssh",
        (_, Some(853)) => "dns-over-tls",
        (Some(17), Some(51820)) => "wireguard",
        (Some(17), Some(1194)) => "openvpn",
        (_, Some(1723)) => "pptp",
        (_, Some(3389)) => "rdp",
        (_, Some(8291)) => "winbox",
        (_, Some(8728 | 8729)) => "routeros-api",
        (_, Some(1812 | 1813)) => "radius",
        (_, Some(5060)) => "sip",
        (_, Some(1935)) => "rtmp",
        _ => "other",
    }
}

/// One aggregated "who is talking to whom" row: a local source, the
/// destination AS/owner (or scope when not public/routed), and the
/// service hint, with summed rates over the Torch snapshot window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadRow {
    pub src_ip: Option<IpAddr>,
    pub dst_asn: Option<u32>,
    pub dst_owner: String,
    pub dst_country: Option<String>,
    pub service: &'static str,
    pub flows: u32,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub tx_pps: u64,
    pub rx_pps: u64,
}

/// Aggregate Torch flow rows into src → destination-AS workload rows,
/// heaviest first. Sums saturate instead of wrapping; `top_n` is
/// clamped to [`MAX_WORKLOAD_ROWS`].
type WorkloadKey = (Option<IpAddr>, Option<u32>, String, &'static str);

pub fn aggregate_workload(
    rows: &[TorchFlowRow],
    table: &AsnTable,
    top_n: usize,
) -> Vec<WorkloadRow> {
    let mut grouped: BTreeMap<WorkloadKey, WorkloadRow> = BTreeMap::new();
    for row in rows {
        let (dst_asn, dst_owner, dst_country) = match row.dst_ip {
            Some(dst) => {
                let enriched = table.enrich(dst);
                match enriched.asn {
                    Some(info) => (Some(info.asn), info.owner, Some(info.country)),
                    None => (None, format!("{:?}", enriched.scope).to_lowercase(), None),
                }
            }
            None => (None, "unknown".to_string(), None),
        };
        let service = service_hint(row.ip_proto, row.dst_port);
        let key = (row.src_ip, dst_asn, dst_owner.clone(), service);
        let entry = grouped.entry(key).or_insert_with(|| WorkloadRow {
            src_ip: row.src_ip,
            dst_asn,
            dst_owner,
            dst_country,
            service,
            flows: 0,
            tx_bps: 0,
            rx_bps: 0,
            tx_pps: 0,
            rx_pps: 0,
        });
        entry.flows = entry.flows.saturating_add(1);
        entry.tx_bps = entry.tx_bps.saturating_add(row.tx_bps);
        entry.rx_bps = entry.rx_bps.saturating_add(row.rx_bps);
        entry.tx_pps = entry.tx_pps.saturating_add(u64::from(row.tx_pps));
        entry.rx_pps = entry.rx_pps.saturating_add(u64::from(row.rx_pps));
    }
    let mut out: Vec<WorkloadRow> = grouped.into_values().collect();
    out.sort_by(|a, b| {
        b.tx_bps
            .saturating_add(b.rx_bps)
            .cmp(&a.tx_bps.saturating_add(a.rx_bps))
            .then_with(|| a.src_ip.cmp(&b.src_ip))
            .then_with(|| a.dst_asn.cmp(&b.dst_asn))
    });
    out.truncate(top_n.min(MAX_WORKLOAD_ROWS));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "\
1.1.1.0\t1.1.1.255\t13335\tAU\tCLOUDFLARENET
8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE
8.8.9.0\t8.8.9.255\t0\tZZ\tNot routed
2001:4860::\t2001:4860:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tGOOGLE
";

    fn table() -> AsnTable {
        AsnTable::parse_iptoasn(TABLE).expect("fixture table parses")
    }

    #[test]
    fn lookup_resolves_asn_owner_and_country() {
        let t = table();
        let info = t.lookup("8.8.8.8".parse().unwrap()).expect("routed");
        assert_eq!(info.asn, 15169);
        assert_eq!(info.owner, "GOOGLE");
        assert_eq!(info.country, "US");
        assert_eq!(
            t.lookup("1.1.1.1".parse().unwrap()).map(|i| i.asn),
            Some(13335)
        );
        // Range edges are inclusive; just outside is unrouted.
        assert!(t.lookup("8.8.8.0".parse().unwrap()).is_some());
        assert!(t.lookup("8.8.8.255".parse().unwrap()).is_some());
        assert!(t.lookup("8.8.7.255".parse().unwrap()).is_none());
        // ASN 0 rows are unrouted space, never an owner.
        assert!(t.lookup("8.8.9.1".parse().unwrap()).is_none());
        // IPv6 ranges work through the same table.
        assert_eq!(
            t.lookup("2001:4860:4860::8888".parse().unwrap())
                .map(|i| i.asn),
            Some(15169)
        );
    }

    #[test]
    fn enrich_classifies_non_public_without_table() {
        let t = table();
        for (ip, scope) in [
            ("192.168.88.10", IpScope::Private),
            ("100.64.1.2", IpScope::Cgnat),
            ("127.0.0.1", IpScope::Loopback),
            ("169.254.1.1", IpScope::LinkLocal),
            ("224.0.0.1", IpScope::Multicast),
            ("192.0.2.1", IpScope::Documentation),
            ("fd00::1", IpScope::Private),
            ("fe80::1", IpScope::LinkLocal),
        ] {
            let enriched = t.enrich(ip.parse().unwrap());
            assert_eq!(enriched.scope, scope, "{ip}");
            assert_eq!(enriched.asn, None, "{ip}");
        }
        assert_eq!(t.enrich("8.8.8.8".parse().unwrap()).scope, IpScope::Public);
    }

    #[test]
    fn malformed_tables_are_rejected_not_guessed() {
        assert!(AsnTable::parse_iptoasn("8.8.8.0\t8.8.8.255\tnotanumber\tUS\tX\n").is_err());
        assert!(AsnTable::parse_iptoasn("8.8.8.255\t8.8.8.0\t15169\tUS\tX\n").is_err());
        assert!(
            AsnTable::parse_iptoasn(
                "8.8.8.0\t8.8.8.255\t15169\tUS\tX\n8.8.8.128\t8.8.9.255\t64500\tUS\tY\n"
            )
            .is_err()
        );
        assert!(AsnTable::parse_iptoasn("8.8.8.0\t2001:db8::1\t15169\tUS\tX\n").is_err());
    }

    fn flow(src: &str, dst: &str, port: u16, tx: u64, rx: u64) -> TorchFlowRow {
        TorchFlowRow {
            id: 0,
            eth_proto: Some(0x0800),
            ip_proto: Some(6),
            src_ip: Some(src.parse().unwrap()),
            src_port: Some(51000),
            dst_ip: Some(dst.parse().unwrap()),
            dst_port: Some(port),
            vlan_id: None,
            dscp: None,
            tx_bps: tx,
            rx_bps: rx,
            tx_pps: 10,
            rx_pps: 20,
        }
    }

    #[test]
    fn workload_aggregates_src_to_destination_asn() {
        let rows = vec![
            flow("192.168.88.10", "8.8.8.8", 443, 1_000, 9_000),
            flow("192.168.88.10", "8.8.8.9", 443, 500, 500),
            flow("192.168.88.10", "1.1.1.1", 53, 100, 100),
            flow("192.168.88.11", "8.8.8.8", 443, 2_000, 2_000),
            flow("192.168.88.10", "192.168.88.1", 8291, 50, 50),
        ];
        let out = aggregate_workload(&rows, &table(), 10);
        assert_eq!(out.len(), 4);
        // Heaviest first: .10 -> GOOGLE https, two flows summed.
        assert_eq!(out[0].dst_asn, Some(15169));
        assert_eq!(out[0].dst_owner, "GOOGLE");
        assert_eq!(out[0].service, "https");
        assert_eq!(out[0].flows, 2);
        assert_eq!(out[0].tx_bps, 1_500);
        assert_eq!(out[0].rx_bps, 9_500);
        // Private destination is labelled by scope, never a fake ASN.
        let local = out.iter().find(|r| r.service == "winbox").unwrap();
        assert_eq!(local.dst_asn, None);
        assert_eq!(local.dst_owner, "private");
        // top_n clamps the output.
        assert_eq!(aggregate_workload(&rows, &table(), 2).len(), 2);
    }
}
