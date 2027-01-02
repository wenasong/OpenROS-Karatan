//! RFC 1035 DNS caching forwarder with static records, adlist blocking, and async UDP server.
//!
//! Mirrors OpenROS `openros_dns_proxy.py`:
//! - Resolution order: **static records** (`/ip dns static`) → **adlist block** (`0.0.0.0` / `::`)
//!   → **in-memory TTL cache** → **upstream UDP forwarder**.
//! - Pure safe Rust (`#![forbid(unsafe_code)]`) with tiny memory footprint (< 10 MB).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Parse the header and first question of an RFC 1035 DNS query packet.
pub fn parse_query(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // OR-65: Drop DNS responses (QR=1) and non-standard opcodes (opcode != 0) to prevent
    // reflection/infinite response loops.
    if (flags & 0x8000) != 0 || ((flags >> 11) & 0x0F) != 0 {
        return None;
    }
    // Only the first question is parsed, matched and cached, so a packet
    // claiming more questions would smuggle the rest past validation.
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount != 1 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Reject compression pointers in question section
        if len & 0xC0 != 0 || pos + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        // OR-28: Reject embedded dots/control chars inside a single DNS wire label so
        // `\x0dwww.bank.test` can never collide with `www.bank.test` in the cache.
        if label.contains('.') || label.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;

    Some(DnsQuestion {
        id,
        flags,
        qname: labels.join("."),
        qtype,
        qclass,
        question_end: pos,
    })
}

/// Build an RFC 1035 DNS query packet (useful for clients and tests).
pub fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in domain
        .trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
    {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    pkt
}

/// RouterOS `/ip dns static` default TTL (`ttl=1d`).
const STATIC_TTL_SECS: u32 = 86_400;

/// Build a synthetic A/AAAA DNS response echoing the original query's question section.
pub fn build_ip_response(query_pkt: &[u8], q: &DnsQuestion, ip: IpAddr, ttl: u32) -> Vec<u8> {
    build_ips_response(query_pkt, q, &[ip], ttl)
}

/// Like [`build_ip_response`], with one answer record per address. RouterOS returns
/// same-name, same-type static entries together in a single answer.
fn build_ips_response(query_pkt: &[u8], q: &DnsQuestion, ips: &[IpAddr], ttl: u32) -> Vec<u8> {
    let answers = ips.len().min(usize::from(u16::MAX));
    let mut resp = Vec::with_capacity(q.question_end.saturating_add(answers.saturating_mul(28)));
    resp.extend_from_slice(&q.id.to_be_bytes());
    let rd = q.flags & 0x0100;
    let resp_flags: u16 = 0x8080 | rd; // QR=1, RA=1, RCODE=0
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&(answers as u16).to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    resp.extend_from_slice(&query_pkt[12..q.question_end]);

    for ip in &ips[..answers] {
        // Answer: compression pointer to offset 12 (0xC00C)
        resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => {
                resp.extend_from_slice(&QTYPE_A.to_be_bytes());
                resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
                resp.extend_from_slice(&ttl.to_be_bytes());
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                resp.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
                resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
                resp.extend_from_slice(&ttl.to_be_bytes());
                resp.extend_from_slice(&16u16.to_be_bytes());
                resp.extend_from_slice(&v6.octets());
            }
        }
    }
    resp
}

/// Build an NXDOMAIN response.
pub fn build_nxdomain(query_pkt: &[u8], q: &DnsQuestion) -> Vec<u8> {
    build_error_response(query_pkt, q, 3)
}

/// [G-11] Build a SERVFAIL response (RCODE=2) when upstream servers fail or time out.
pub fn build_servfail(query_pkt: &[u8], q: &DnsQuestion) -> Vec<u8> {
    build_error_response(query_pkt, q, 2)
}

/// True for server-error RCODEs (FORMERR, SERVFAIL, NOTIMP, REFUSED): the
/// upstream failed to answer, so the next upstream should be tried and the
/// response must never be cached. NOERROR and NXDOMAIN are definitive.
fn is_server_error_response(raw: &[u8]) -> bool {
    raw.len() >= 12 && matches!(raw[3] & 0x0F, 1 | 2 | 4 | 5)
}

/// True only when `raw` is a complete IN-class response whose single
/// question is exactly (`qname`, `qtype`): the cache key carries no class,
/// so anything else cached under it would be served to IN queries verbatim.
fn cacheable_response(raw: &[u8], qname: &str, qtype: u16) -> bool {
    // QR=1, opcode 0, TC=0 (a truncated answer must not be replayed to a
    // client retrying over TCP because of the truncation), QDCOUNT=1.
    if raw.len() < 12
        || raw[2] & 0x80 == 0
        || raw[2] & 0x7A != 0
        || u16::from_be_bytes([raw[4], raw[5]]) != 1
    {
        return false;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        let Some(&len) = raw.get(pos) else {
            return false;
        };
        pos += 1;
        if len == 0 {
            break;
        }
        let len = usize::from(len);
        if len & 0xC0 != 0 || pos + len > raw.len() {
            return false;
        }
        let Ok(label) = std::str::from_utf8(&raw[pos..pos + len]) else {
            return false;
        };
        if label.contains('.') || label.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return false;
        }
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    pos + 4 <= raw.len()
        && labels.join(".") == qname.trim_end_matches('.').to_ascii_lowercase()
        && u16::from_be_bytes([raw[pos], raw[pos + 1]]) == qtype
        && u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) == QCLASS_IN
}

fn build_error_response(query_pkt: &[u8], q: &DnsQuestion, rcode: u16) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.question_end);
    resp.extend_from_slice(&q.id.to_be_bytes());
    let rd = q.flags & 0x0100;
    let resp_flags: u16 = 0x8080 | rd | (rcode & 0x0F); // QR=1, RA=1
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query_pkt[12..q.question_end]);
    resp
}

/// [G-10] Extract the minimum TTL (seconds) across answer/authority RRs of a DNS response.
pub fn extract_min_ttl(raw: &[u8]) -> Option<u32> {
    if raw.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
    let ancount = u16::from_be_bytes([raw[6], raw[7]]);
    let nscount = u16::from_be_bytes([raw[8], raw[9]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        while pos < raw.len() {
            let l = raw[pos] as usize;
            if l == 0 {
                pos += 1;
                break;
            }
            if l & 0xC0 == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + l;
        }
        pos += 4;
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..(ancount.saturating_add(nscount)) {
        if pos >= raw.len() {
            break;
        }
        if raw[pos] & 0xC0 == 0xC0 {
            pos += 2;
        } else {
            while pos < raw.len() {
                let l = raw[pos] as usize;
                pos += 1;
                if l == 0 {
                    break;
                }
                pos += l;
            }
        }
        if pos + 10 > raw.len() {
            break;
        }
        let ttl = u32::from_be_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]);
        let rdlen = u16::from_be_bytes([raw[pos + 8], raw[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > raw.len() {
            break;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        pos += rdlen;
    }
    min_ttl
}

#[derive(Debug, Clone)]
struct CacheEntry {
    raw_response: Vec<u8>,
    data_text: String,
    negative: bool,
    expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCacheSnapshotEntry {
    pub name: String,
    pub rtype: String,
    pub data: String,
    pub ttl_secs: u32,
    pub is_static: bool,
    pub negative: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AdlistEntry {
    pub id: String,
    pub source: String,
    pub domains: BTreeSet<String>,
    pub match_count: u64,
}

/// Extract the first A/AAAA IP address or status summary from a raw DNS wire response.
fn summarize_dns_response(raw: &[u8]) -> (String, bool) {
    if raw.len() < 12 {
        return (String::new(), true);
    }
    let rcode = raw[3] & 0x0F;
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
    let ancount = u16::from_be_bytes([raw[6], raw[7]]);
    if rcode == 3 || ancount == 0 {
        return ("NXDOMAIN".into(), true);
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        while pos < raw.len() {
            let l = raw[pos] as usize;
            if l == 0 {
                pos += 1;
                break;
            }
            if l & 0xC0 == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + l;
        }
        pos += 4;
    }
    for _ in 0..ancount {
        if pos >= raw.len() {
            break;
        }
        if raw[pos] & 0xC0 == 0xC0 {
            pos += 2;
        } else {
            while pos < raw.len() {
                let l = raw[pos] as usize;
                pos += 1;
                if l == 0 {
                    break;
                }
                pos += l;
            }
        }
        if pos + 10 > raw.len() {
            break;
        }
        let rtype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let rdlen = u16::from_be_bytes([raw[pos + 8], raw[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > raw.len() {
            break;
        }
        if rtype == QTYPE_A && rdlen == 4 {
            let ip = Ipv4Addr::new(raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]);
            return (ip.to_string(), false);
        }
        if rtype == QTYPE_AAAA && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&raw[pos..pos + 16]);
            return (Ipv6Addr::from(b).to_string(), false);
        }
        pos += rdlen;
    }
    (String::new(), false)
}

/// Parse hosts-format or domain-per-line adlist text into a normalized domain set.
pub fn parse_adlist_text(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let toks: Vec<&str> = stripped.split_whitespace().collect();
        let dom = if toks.len() >= 2
            && (toks[0] == "0.0.0.0"
                || toks[0] == "127.0.0.1"
                || toks[0] == "::"
                || toks[0] == "::1")
        {
            toks[1]
        } else {
            toks[0]
        };
        let d = dom.trim_matches('.').to_ascii_lowercase();
        if !d.is_empty()
            && d.contains('.')
            && d != "localhost"
            && d != "localhost.localdomain"
            && !d.starts_with("http://")
            && !d.starts_with("https://")
        {
            out.insert(d);
        }
    }
    out
}

/// Match a hostname against a RouterOS DNS `regexp=` pattern (full Rust `regex` syntax,
/// case-insensitive since DNS names are case-insensitive).
pub fn ros_pattern_matches(pattern: &str, name: &str) -> bool {
    let n = name.trim_end_matches('.');
    match regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
    {
        Ok(re) => re.is_match(n),
        Err(_) => false,
    }
}

/// Stateful DNS resolver holding static records, adlist domains, TTL cache, and upstream servers.
#[derive(Debug)]
pub struct DnsResolver {
    pub allow_remote_requests: bool,
    pub static_a: BTreeMap<String, BTreeSet<Ipv4Addr>>,
    pub static_aaaa: BTreeMap<String, BTreeSet<Ipv6Addr>>,
    /// RouterOS `regexp=` static entries: (pattern, IPv4).
    pub regex_static: Vec<(String, Ipv4Addr)>,
    /// RouterOS `type=FWD` zones: (zone, match_subdomain, forwarder servers).
    pub forward_zones: Vec<(String, bool, Vec<SocketAddr>)>,
    pub adlist: BTreeSet<String>,
    pub adlist_entries: Vec<AdlistEntry>,
    pub adlist_paused_until: Option<Instant>,
    pub upstreams: Vec<SocketAddr>,
    cache: BTreeMap<(String, u16), CacheEntry>,
    /// Debounce timestamps for periodic TSV persistence (`OR-72`).
    last_cache_flush: Option<Instant>,
    last_adlist_flush: Option<Instant>,
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self {
            allow_remote_requests: true,
            static_a: BTreeMap::new(),
            static_aaaa: BTreeMap::new(),
            regex_static: Vec::new(),
            forward_zones: Vec::new(),
            adlist: BTreeSet::new(),
            adlist_entries: Vec::new(),
            adlist_paused_until: None,
            upstreams: Vec::new(),
            cache: BTreeMap::new(),
            last_cache_flush: None,
            last_adlist_flush: None,
        }
    }
}

impl DnsResolver {
    /// Hot-reload DNS proxy settings from live router configuration without restarting the socket.
    pub fn reconfigure(
        &mut self,
        allow_remote_requests: bool,
        upstreams: Vec<SocketAddr>,
        static_records: Vec<(String, IpAddr)>,
    ) {
        self.allow_remote_requests = allow_remote_requests;
        self.upstreams = upstreams;
        self.static_a.clear();
        self.static_aaaa.clear();
        for (name, ip) in static_records {
            self.add_static(&name, ip);
        }
    }

    /// RouterOS `regexp=` static records (wildcard/subdomain patterns).
    pub fn set_regex_static(&mut self, entries: Vec<(String, Ipv4Addr)>) {
        self.regex_static = entries;
    }

    /// RouterOS `type=FWD` forward zones bound to `/ip dns forwarders` server lists.
    pub fn set_forward_zones(&mut self, zones: Vec<(String, bool, Vec<SocketAddr>)>) {
        self.forward_zones = zones;
    }

    /// Upstream servers to use for `qname`: the longest matching FWD zone wins.
    pub fn upstreams_for(&self, qname: &str) -> Vec<SocketAddr> {
        let q = qname.trim_end_matches('.').to_ascii_lowercase();
        let mut best: Option<(usize, &Vec<SocketAddr>)> = None;
        for (zone, match_subdomain, servers) in &self.forward_zones {
            let z = zone.trim_matches('.').to_ascii_lowercase();
            if z.is_empty() || servers.is_empty() {
                continue;
            }
            let hit = q == z || (*match_subdomain && q.ends_with(&format!(".{z}")));
            if hit && best.is_none_or(|(len, _)| z.len() > len) {
                best = Some((z.len(), servers));
            }
        }
        match best {
            Some((_, servers)) => servers.clone(),
            None => self.upstreams.clone(),
        }
    }

    pub fn flush_cache(&mut self) {
        self.cache.clear();
        self.write_cache_tsv(std::path::Path::new("/run/openros-dns-cache.tsv"));
    }

    pub fn set_adlist_entries(&mut self, entries: Vec<AdlistEntry>) {
        let mut combined = BTreeSet::new();
        for e in &entries {
            combined.extend(e.domains.iter().cloned());
        }
        self.adlist = combined;
        self.adlist_entries = entries;
        self.write_adlist_stats_tsv(std::path::Path::new("/run/openros-dns-adlist-stats.tsv"));
    }

    pub fn cache_snapshot(&self, now: Instant) -> Vec<DnsCacheSnapshotEntry> {
        let mut out = Vec::new();
        for (name, ips) in &self.static_a {
            for ip in ips {
                out.push(DnsCacheSnapshotEntry {
                    name: name.clone(),
                    rtype: "A".into(),
                    data: ip.to_string(),
                    ttl_secs: STATIC_TTL_SECS,
                    is_static: true,
                    negative: false,
                });
            }
        }
        for (name, ips) in &self.static_aaaa {
            for ip in ips {
                out.push(DnsCacheSnapshotEntry {
                    name: name.clone(),
                    rtype: "AAAA".into(),
                    data: ip.to_string(),
                    ttl_secs: STATIC_TTL_SECS,
                    is_static: true,
                    negative: false,
                });
            }
        }
        for ((name, qtype), entry) in &self.cache {
            if now < entry.expires_at {
                let rem = entry.expires_at.saturating_duration_since(now).as_secs() as u32;
                let rtype = match *qtype {
                    QTYPE_A => "A",
                    QTYPE_AAAA => "AAAA",
                    2 => "NS",
                    5 => "CNAME",
                    12 => "PTR",
                    15 => "MX",
                    16 => "TXT",
                    _ => "A",
                };
                out.push(DnsCacheSnapshotEntry {
                    name: name.clone(),
                    rtype: rtype.into(),
                    data: entry.data_text.clone(),
                    ttl_secs: rem,
                    is_static: false,
                    negative: entry.negative,
                });
            }
        }
        out
    }

    pub fn write_cache_tsv(&self, path: &std::path::Path) {
        let entries = self.cache_snapshot(Instant::now());
        let mut out = String::new();
        for e in entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                e.name.replace('\t', " "),
                e.rtype,
                e.data.replace('\t', " "),
                e.ttl_secs,
                if e.is_static { "1" } else { "0" },
                if e.negative { "1" } else { "0" },
            ));
        }
        let _ = std::fs::write(path, out);
    }

    pub fn write_adlist_stats_tsv(&self, path: &std::path::Path) {
        let mut out = String::new();
        for e in &self.adlist_entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                e.id.replace('\t', " "),
                e.source.replace('\t', " "),
                e.domains.len(),
                e.match_count,
            ));
        }
        let _ = std::fs::write(path, out);
    }
    pub fn add_static(&mut self, name: &str, ip: IpAddr) {
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        match ip {
            IpAddr::V4(v4) => {
                self.static_a.entry(key).or_default().insert(v4);
            }
            IpAddr::V6(v6) => {
                self.static_aaaa.entry(key).or_default().insert(v6);
            }
        }
    }

    pub fn add_adlist_domain(&mut self, domain: &str) {
        self.adlist
            .insert(domain.trim_end_matches('.').to_ascii_lowercase());
    }

    pub fn is_blocked(&self, qname: &str) -> bool {
        let lower = qname.trim_end_matches('.').to_ascii_lowercase();
        if self.adlist.contains(&lower) {
            return true;
        }
        // Match parent domains (e.g. sub.ads.example.com blocked by ads.example.com)
        let mut rest = lower.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if self.adlist.contains(parent) {
                return true;
            }
            rest = parent;
        }
        false
    }

    /// Resolve locally via static records, adlist, or cache. Returns `None` if upstream lookup needed.
    pub fn resolve_local(&mut self, query_pkt: &[u8], now: Instant) -> Option<Vec<u8>> {
        let q = parse_query(query_pkt)?;
        // Static records, the adlist and the cache are IN-class data. A
        // query in another class (e.g. CH) must go upstream instead of
        // being answered with an IN record or a cached IN response.
        if q.qclass != QCLASS_IN {
            return None;
        }

        // 1. Static records first
        if q.qtype == QTYPE_A
            && let Some(addrs) = self.static_a.get(&q.qname)
            && !addrs.is_empty()
        {
            let ips: Vec<IpAddr> = addrs.iter().copied().map(IpAddr::V4).collect();
            return Some(build_ips_response(query_pkt, &q, &ips, STATIC_TTL_SECS));
        }
        if q.qtype == QTYPE_AAAA
            && let Some(addrs) = self.static_aaaa.get(&q.qname)
            && !addrs.is_empty()
        {
            let ips: Vec<IpAddr> = addrs.iter().copied().map(IpAddr::V6).collect();
            return Some(build_ips_response(query_pkt, &q, &ips, STATIC_TTL_SECS));
        }
        if q.qtype == QTYPE_A && !self.regex_static.is_empty() {
            let hit = self
                .regex_static
                .iter()
                .find(|(pat, _)| ros_pattern_matches(pat, &q.qname))
                .map(|(_, ip)| *ip);
            if let Some(v4) = hit {
                return Some(build_ip_response(
                    query_pkt,
                    &q,
                    IpAddr::V4(v4),
                    STATIC_TTL_SECS,
                ));
            }
        }

        // 2. Adlist sinkhole (0.0.0.0 / ::)
        let paused = self.adlist_paused_until.is_some_and(|t| now < t);
        if !paused && self.is_blocked(&q.qname) {
            let lower = q.qname.trim_end_matches('.').to_ascii_lowercase();
            for entry in &mut self.adlist_entries {
                if entry.domains.contains(&lower)
                    || lower
                        .split_once('.')
                        .is_some_and(|(_, p)| entry.domains.contains(p))
                {
                    entry.match_count = entry.match_count.saturating_add(1);
                }
            }
            // OR-72: Debounce adlist stats TSV writes (at most once per 10 seconds) instead of
            // rewriting the entire file on every blocked DNS query.
            if self
                .last_adlist_flush
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(10))
            {
                self.last_adlist_flush = Some(now);
                self.write_adlist_stats_tsv(std::path::Path::new(
                    "/run/openros-dns-adlist-stats.tsv",
                ));
            }
            return match q.qtype {
                QTYPE_A => Some(build_ip_response(
                    query_pkt,
                    &q,
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    60,
                )),
                QTYPE_AAAA => Some(build_ip_response(
                    query_pkt,
                    &q,
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    60,
                )),
                _ => Some(build_nxdomain(query_pkt, &q)),
            };
        }

        // 3. TTL Cache
        let key = (q.qname.clone(), q.qtype);
        if let Some(entry) = self.cache.get(&key) {
            if now < entry.expires_at {
                let mut cached = entry.raw_response.clone();
                if cached.len() >= 2 {
                    cached[0..2].copy_from_slice(&q.id.to_be_bytes());
                }
                return Some(cached);
            }
            self.cache.remove(&key);
        }
        None
    }

    pub fn insert_cache(
        &mut self,
        qname: String,
        qtype: u16,
        raw_response: Vec<u8>,
        ttl: Duration,
    ) {
        // Never cache a server-error response: it would shadow a later
        // successful answer from another upstream until the TTL expires.
        if is_server_error_response(&raw_response)
            || !cacheable_response(&raw_response, &qname, qtype)
        {
            return;
        }
        let now = Instant::now();
        // OR-72: Evict expired entries first, then oldest 10% — never wipe the entire cache.
        if self.cache.len() >= 8192 {
            self.cache.retain(|_, v| now < v.expires_at);
            if self.cache.len() >= 8192 {
                let mut by_exp: Vec<((String, u16), Instant)> = self
                    .cache
                    .iter()
                    .map(|(k, v)| (k.clone(), v.expires_at))
                    .collect();
                by_exp.sort_by_key(|(_, exp)| *exp);
                for (k, _) in by_exp.into_iter().take(820) {
                    self.cache.remove(&k);
                }
            }
        }
        let (data_text, negative) = summarize_dns_response(&raw_response);
        self.cache.insert(
            (qname, qtype),
            CacheEntry {
                raw_response,
                data_text,
                negative,
                expires_at: now + ttl,
            },
        );
        // OR-72: Debounce cache TSV flush (at most once per 10s) instead of rewriting on every insert.
        if self
            .last_cache_flush
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(10))
        {
            self.last_cache_flush = Some(now);
            self.write_cache_tsv(std::path::Path::new("/run/openros-dns-cache.tsv"));
        }
    }
}

/// Run an async UDP DNS proxy server on `bind_addr`.
pub async fn serve_udp(
    bind_addr: SocketAddr,
    resolver: Arc<Mutex<DnsResolver>>,
    max_queries: Option<u32>,
) -> std::io::Result<SocketAddr> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let local_addr = sock.local_addr()?;
    serve_udp_on_socket(sock, resolver, max_queries).await?;
    Ok(local_addr)
}

fn random_u16_txid() -> u16 {
    let mut b = [0u8; 2];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut b).is_ok() {
            return u16::from_be_bytes(b);
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0x5A3C);
    ((nanos ^ (nanos >> 16)) & 0xFFFF) as u16
}

fn response_matches_question(
    query: &[u8],
    q: &DnsQuestion,
    resp: &[u8],
    expected_txid: u16,
) -> bool {
    if resp.len() < q.question_end || resp.len() < 12 {
        return false;
    }
    // Check TXID matches our randomized upstream TXID
    if u16::from_be_bytes([resp[0], resp[1]]) != expected_txid {
        return false;
    }
    // Must be a standard-query response (QR=1, opcode 0)
    if (resp[2] & 0x80) == 0 || (resp[2] >> 3) & 0x0F != 0 {
        return false;
    }
    // Exactly one question, matching the query on the wire (ASCII
    // case-insensitive); extra claimed questions are never validated.
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    if qdcount != 1 {
        return false;
    }
    let q_sec = &query[12..q.question_end];
    let r_sec = &resp[12..q.question_end];
    q_sec
        .iter()
        .zip(r_sec.iter())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

async fn resolve_with_upstream(
    query: Vec<u8>,
    resolver: Arc<Mutex<DnsResolver>>,
) -> Option<Vec<u8>> {
    let q = parse_query(&query)?;
    let local_reply = {
        let mut guard = resolver.lock().expect("dns resolver mutex poisoned");
        guard.resolve_local(&query, Instant::now())
    };
    if let Some(resp) = local_reply {
        return Some(resp);
    }
    let upstreams = {
        let guard = resolver.lock().expect("dns resolver mutex poisoned");
        guard.upstreams_for(&q.qname)
    };
    let mut last_error: Option<Vec<u8>> = None;
    for upstream in upstreams {
        let bind_addr = if upstream.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(up_sock) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        // OR-27: Connect UDP socket to the upstream address so the kernel rejects spoofed
        // packets from any other source IP/port, and randomize TXID per upstream query.
        if up_sock.connect(upstream).await.is_err() {
            continue;
        }
        let up_txid = random_u16_txid();
        let mut up_query = query.clone();
        up_query[0..2].copy_from_slice(&up_txid.to_be_bytes());
        if up_sock.send(&up_query).await.is_err() {
            continue;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut up_buf = [0u8; 4096];
        while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            match tokio::time::timeout(rem, up_sock.recv(&mut up_buf)).await {
                Ok(Ok(un)) => {
                    if !response_matches_question(&query, &q, &up_buf[..un], up_txid) {
                        // Ignore forged/mismatched packet and keep waiting until timeout
                        continue;
                    }
                    let mut resp_vec = up_buf[..un].to_vec();
                    // Restore client's original TXID before returning and caching
                    resp_vec[0..2].copy_from_slice(&q.id.to_be_bytes());
                    if is_server_error_response(&resp_vec) {
                        // This upstream failed to answer; try the next one
                        // instead of returning (and caching) its error.
                        last_error = Some(resp_vec);
                        break;
                    }
                    // [G-10] Cache using the response's minimum RR TTL (skip caching when TTL is 0)
                    let ttl_secs = extract_min_ttl(&resp_vec).unwrap_or(60).min(86_400);
                    if ttl_secs > 0 {
                        let mut guard = resolver.lock().expect("dns resolver mutex poisoned");
                        guard.insert_cache(
                            q.qname,
                            q.qtype,
                            resp_vec.clone(),
                            Duration::from_secs(u64::from(ttl_secs)),
                        );
                    }
                    return Some(resp_vec);
                }
                _ => break,
            }
        }
    }
    // Every upstream either timed out or returned a server error. Surface
    // the last upstream error if there was one; otherwise [G-11] SERVFAIL
    // (RCODE 2) instead of NXDOMAIN when upstreams are unreachable.
    Some(last_error.unwrap_or_else(|| build_servfail(&query, &q)))
}

pub async fn serve_udp_on_socket(
    sock: UdpSocket,
    resolver: Arc<Mutex<DnsResolver>>,
    max_queries: Option<u32>,
) -> std::io::Result<()> {
    let sock = Arc::new(sock);
    let mut buf = [0u8; 1232];
    let mut handled = 0u32;

    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let query = buf[..n].to_vec();
        // OR-65: Ignore loopback self-port-53 packets and any non-query (QR=1) packet.
        if (peer.ip().is_loopback() && peer.port() == 53) || parse_query(&query).is_none() {
            continue;
        }

        let allowed = {
            let guard = resolver.lock().expect("dns resolver mutex poisoned");
            guard.allow_remote_requests || peer.ip().is_loopback()
        };
        if !allowed {
            continue;
        }

        // [G-12] Fast-path local hits immediately; spawn async task for upstream lookups
        // so slow/dead upstreams never block static, adlist, or cached DNS queries.
        let fast_local = {
            let mut guard = resolver.lock().expect("dns resolver mutex poisoned");
            guard.resolve_local(&query, Instant::now())
        };
        if let Some(resp) = fast_local {
            let _ = sock.send_to(&resp, peer).await;
        } else {
            let sock_tx = Arc::clone(&sock);
            let res_tx = Arc::clone(&resolver);
            tokio::spawn(async move {
                if let Some(resp) = resolve_with_upstream(query, res_tx).await {
                    let _ = sock_tx.send_to(&resp, peer).await;
                }
            });
        }
        handled += 1;
        if let Some(limit) = max_queries
            && handled >= limit
        {
            break;
        }
    }
    Ok(())
}

/// [G-09] Run an async TCP DNS proxy server (RFC 1035 2-byte length-prefixed framing).
pub async fn serve_tcp(
    bind_addr: SocketAddr,
    resolver: Arc<Mutex<DnsResolver>>,
    max_queries: Option<u32>,
) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    // OR-17: Bound concurrent TCP DNS connections and recover on transient accept errors (EMFILE/ENFILE).
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut handled = 0u32;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("dns-tcp accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let allowed = {
            let guard = resolver.lock().expect("dns resolver mutex poisoned");
            guard.allow_remote_requests || peer.ip().is_loopback()
        };
        if !allowed {
            continue;
        }
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            continue;
        };
        let res = Arc::clone(&resolver);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_tcp_conn(stream, res).await;
        });
        handled += 1;
        if let Some(limit) = max_queries
            && handled >= limit
        {
            break;
        }
    }
    Ok(local_addr)
}

async fn handle_tcp_conn(
    mut stream: TcpStream,
    resolver: Arc<Mutex<DnsResolver>>,
) -> std::io::Result<()> {
    let mut len_buf = [0u8; 2];
    while tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf))
        .await
        .ok()
        .and_then(Result::ok)
        .is_some()
    {
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if !(12..=4096).contains(&qlen) {
            break;
        }
        let mut query = vec![0u8; qlen];
        if tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut query))
            .await
            .ok()
            .and_then(Result::ok)
            .is_none()
        {
            break;
        }
        if let Some(resp) = resolve_with_upstream(query, Arc::clone(&resolver)).await {
            let rlen = (resp.len() as u16).to_be_bytes();
            if stream.write_all(&rlen).await.is_err() || stream.write_all(&resp).await.is_err() {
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
    fn static_record_and_adlist_resolution() {
        let mut res = DnsResolver::default();
        res.add_static("router.lan", IpAddr::V4(Ipv4Addr::new(192, 168, 88, 1)));
        res.add_adlist_domain("ads.example.com");

        let q1 = build_query(0x1234, "router.lan", QTYPE_A);
        let r1 = res.resolve_local(&q1, Instant::now()).unwrap();
        assert_eq!(&r1[0..2], &[0x12, 0x34]);
        assert_eq!(&r1[r1.len() - 4..], &[192, 168, 88, 1]);

        let q2 = build_query(0x5678, "tracker.ads.example.com", QTYPE_A);
        let r2 = res.resolve_local(&q2, Instant::now()).unwrap();
        assert_eq!(&r2[r2.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn duplicate_static_records_are_answered_together_with_default_ttl() {
        let mut res = DnsResolver::default();
        res.add_static("nas.lan", IpAddr::V4(Ipv4Addr::new(192, 168, 88, 20)));
        res.add_static("nas.lan", IpAddr::V4(Ipv4Addr::new(192, 168, 88, 21)));
        res.add_static("nas.lan", IpAddr::V4(Ipv4Addr::new(192, 168, 88, 20)));
        res.add_static("nas.lan", IpAddr::V6("fd00::20".parse().unwrap()));
        res.add_static("nas.lan", IpAddr::V6("fd00::21".parse().unwrap()));

        let q = build_query(0x2222, "nas.lan", QTYPE_A);
        let r = res.resolve_local(&q, Instant::now()).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 2, "ANCOUNT");
        assert_eq!(extract_min_ttl(&r), Some(86_400));
        assert!(r.windows(4).any(|w| w == [192, 168, 88, 20]));
        assert!(r.windows(4).any(|w| w == [192, 168, 88, 21]));

        let q6 = build_query(0x3333, "nas.lan", QTYPE_AAAA);
        let r6 = res.resolve_local(&q6, Instant::now()).unwrap();
        assert_eq!(u16::from_be_bytes([r6[6], r6[7]]), 2, "ANCOUNT");
        assert_eq!(extract_min_ttl(&r6), Some(86_400));
    }

    #[test]
    fn udp_dns_proxy_serves_static_and_adlist_over_loopback() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();

            let mut res = DnsResolver::default();
            res.add_static("gw.home", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
            let shared = Arc::new(Mutex::new(res));

            let server = tokio::spawn(serve_udp_on_socket(sock, shared, Some(1)));

            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let q = build_query(0xABCD, "gw.home", QTYPE_A);
            client.send_to(&q, addr).await.unwrap();

            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .expect("timed out waiting for DNS proxy UDP reply")
                .unwrap();
            server.await.unwrap().unwrap();

            assert_eq!(&buf[0..2], &[0xAB, 0xCD]);
            assert_eq!(&buf[n - 4..n], &[10, 0, 0, 1]);
        });
    }

    #[test]
    fn dns_ttl_servfail_and_tcp_work() {
        let q = build_query(0x2222, "short.test", QTYPE_A);
        let pq = parse_query(&q).unwrap();
        let resp = build_ip_response(&q, &pq, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5);
        assert_eq!(extract_min_ttl(&resp), Some(5));

        let sf = build_servfail(&q, &pq);
        assert_eq!(sf[3] & 0x0F, 2); // RCODE=2 (SERVFAIL)

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut res = DnsResolver::default();
            res.add_static("tcp.home", IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4)));
            let shared = Arc::new(Mutex::new(res));
            let srv = tokio::spawn(async move {
                let (st, _) = listener.accept().await.unwrap();
                handle_tcp_conn(st, shared).await
            });
            let mut cli = TcpStream::connect(addr).await.unwrap();
            let q = build_query(0x4321, "tcp.home", QTYPE_A);
            cli.write_all(&(q.len() as u16).to_be_bytes())
                .await
                .unwrap();
            cli.write_all(&q).await.unwrap();
            let mut rlen_b = [0u8; 2];
            cli.read_exact(&mut rlen_b).await.unwrap();
            let rlen = u16::from_be_bytes(rlen_b) as usize;
            let mut rbuf = vec![0u8; rlen];
            cli.read_exact(&mut rbuf).await.unwrap();
            assert_eq!(&rbuf[0..2], &[0x43, 0x21]);
            assert_eq!(&rbuf[rlen - 4..rlen], &[10, 2, 3, 4]);
            drop(cli);
            srv.await.unwrap().unwrap();
        });
    }

    #[test]
    fn servfail_response_is_not_cached() {
        let mut res = DnsResolver::default();
        let q = build_query(0x3333, "flaky.test", QTYPE_A);
        let pq = parse_query(&q).unwrap();
        let sf = build_servfail(&q, &pq);
        res.insert_cache("flaky.test".into(), QTYPE_A, sf, Duration::from_secs(60));
        // A cached SERVFAIL would shadow a later successful upstream answer.
        assert!(res.resolve_local(&q, Instant::now()).is_none());
        assert!(res.cache_snapshot(Instant::now()).is_empty());
    }

    #[test]
    fn non_in_qclass_and_multi_question_never_use_local_or_cache() {
        let mut res = DnsResolver::default();
        res.add_static("nas.lan", IpAddr::V4(Ipv4Addr::new(192, 168, 88, 20)));

        // A CH-class query must not be answered with the IN static record;
        // it belongs to the upstream, not the local IN-only data.
        let mut ch = build_query(0x4444, "nas.lan", QTYPE_A);
        let n = ch.len();
        ch[n - 2..].copy_from_slice(&3u16.to_be_bytes()); // QCLASS=CH
        assert!(res.resolve_local(&ch, Instant::now()).is_none());

        // Multiple questions are undefined for a forwarder that only
        // parses, matches and caches the first one.
        let mut multi = build_query(0x4445, "nas.lan", QTYPE_A);
        multi[4..6].copy_from_slice(&2u16.to_be_bytes()); // QDCOUNT=2
        assert!(parse_query(&multi).is_none());
        assert!(res.resolve_local(&multi, Instant::now()).is_none());

        // A CH-class upstream answer cached under (name, qtype) would be
        // served verbatim to the next IN query for the same name.
        let pq = parse_query(&ch).unwrap();
        let ch_resp = build_ip_response(&ch, &pq, IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), 60);
        res.insert_cache("nas.lan".into(), QTYPE_A, ch_resp, Duration::from_secs(60));
        let in_q = build_query(0x4446, "other.lan", QTYPE_A);
        assert!(res.resolve_local(&in_q, Instant::now()).is_none());
        assert!(
            res.cache_snapshot(Instant::now())
                .iter()
                .all(|e| e.is_static),
            "CH answer must not enter the IN cache"
        );

        // A truncated (TC=1) answer must not be cached and replayed to a
        // client that retries over TCP precisely because of truncation.
        let q = build_query(0x4447, "big.test", QTYPE_A);
        let pq = parse_query(&q).unwrap();
        let mut tc_resp = build_ip_response(&q, &pq, IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)), 60);
        tc_resp[2] |= 0x02; // TC
        res.insert_cache("big.test".into(), QTYPE_A, tc_resp, Duration::from_secs(60));
        assert!(res.resolve_local(&q, Instant::now()).is_none());

        // The normal IN path still works.
        let q = build_query(0x4448, "nas.lan", QTYPE_A);
        assert!(res.resolve_local(&q, Instant::now()).is_some());
    }

    #[test]
    fn routeros_regexp_patterns_match_expected() {
        assert!(ros_pattern_matches(
            r"(^|.*\.)mikrotik\.com$",
            "foo.mikrotik.com"
        ));
        assert!(ros_pattern_matches(
            r"(^|.*\.)mikrotik\.com$",
            "mikrotik.com"
        ));
        assert!(ros_pattern_matches(
            r"^.*\.mikrotik\.com$",
            "foo.mikrotik.com"
        ));
        assert!(ros_pattern_matches(
            r"^.*\.mikrotik\.com$",
            "a.b.mikrotik.com"
        ));
        assert!(!ros_pattern_matches(r"^.*\.mikrotik\.com$", "mikrotik.com"));
        assert!(!ros_pattern_matches(
            r"(^|.*\.)mikrotik\.com$",
            "notmikrotik.com"
        ));
        assert!(ros_pattern_matches(r".*\.example\.net$", "x.example.net"));
        assert!(
            !ros_pattern_matches(r"(", "whatever.com"),
            "invalid regexp must not match"
        );
    }

    #[test]
    fn forward_zone_uses_longest_suffix() {
        let a: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:53".parse().unwrap();
        let mut r = DnsResolver {
            upstreams: vec!["192.0.2.9:53".parse().unwrap()],
            ..Default::default()
        };
        r.set_forward_zones(vec![
            ("example.com".into(), true, vec![a]),
            ("sub.example.com".into(), true, vec![b]),
        ]);
        assert_eq!(r.upstreams_for("host.sub.example.com"), vec![b]);
        assert_eq!(r.upstreams_for("example.com"), vec![a]);
        assert_eq!(
            r.upstreams_for("other.org"),
            vec!["192.0.2.9:53".parse::<SocketAddr>().unwrap()]
        );
    }
}
