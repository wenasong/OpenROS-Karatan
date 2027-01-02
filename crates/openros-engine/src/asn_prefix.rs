//! Pure core for building firewall address-lists from an AS number.
//!
//! No network access lives here: callers fetch a response body from one of
//! the selectable sources and hand it to the matching parser. Keeping the
//! parsing, diffing and conflict checks pure makes them fixture-testable
//! and keeps a failed or rate-limited fetch from touching any list.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Hard cap on one fetch result. The largest origins announce tens of
/// thousands of prefixes; anything beyond this is treated as a broken or
/// hostile response instead of being allocated into a list.
pub const MAX_FETCHED_PREFIXES: usize = 100_000;

/// Hard cap on a response body handed to a parser, checked before parsing.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

fn check_body(body: &str) -> Result<(), String> {
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(format!(
            "response of {} bytes exceeds the {MAX_RESPONSE_BYTES} byte limit",
            body.len()
        ));
    }
    Ok(())
}

fn check_count(count: usize) -> Result<(), String> {
    if count > MAX_FETCHED_PREFIXES {
        return Err(format!(
            "{count} prefixes exceeds the {MAX_FETCHED_PREFIXES} entry limit"
        ));
    }
    Ok(())
}

/// A normalized CIDR prefix (host bits masked off).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (addr_text, len_text) = text
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("prefix '{text}' has no /length"))?;
        let addr: IpAddr = addr_text
            .trim()
            .parse()
            .map_err(|_| format!("prefix '{text}' has an invalid address"))?;
        let len: u8 = len_text
            .trim()
            .parse()
            .map_err(|_| format!("prefix '{text}' has an invalid length"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if len > max {
            return Err(format!("prefix '{text}' length exceeds /{max}"));
        }
        Ok(Self {
            addr: mask_addr(addr, len),
            len,
        })
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    pub fn is_default_route(&self) -> bool {
        self.len == 0
    }

    /// True when `other` is fully inside this prefix.
    pub fn contains(&self, other: &Prefix) -> bool {
        if self.addr.is_ipv4() != other.addr.is_ipv4() || self.len > other.len {
            return false;
        }
        mask_addr(other.addr, self.len) == self.addr
    }

    pub fn overlaps(&self, other: &Prefix) -> bool {
        self.contains(other) || other.contains(self)
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

fn mask_addr(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let masked = if len == 0 {
                0
            } else {
                bits & (u32::MAX << (32 - len))
            };
            IpAddr::V4(Ipv4Addr::from(masked))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let masked = if len == 0 {
                0
            } else {
                bits & (u128::MAX << (128 - len))
            };
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

/// Parse an AS number given as `13335`, `AS13335` or `as13335`.
pub fn parse_asn(text: &str) -> Result<u32, String> {
    let digits = text
        .trim()
        .strip_prefix("AS")
        .or_else(|| text.trim().strip_prefix("as"))
        .unwrap_or(text.trim());
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid AS number '{text}'"));
    }
    let asn: u32 = digits
        .parse()
        .map_err(|_| format!("invalid AS number '{text}'"))?;
    if asn == 0 {
        return Err("AS0 is not a routable origin".to_string());
    }
    Ok(asn)
}

/// One selectable prefix source. Several are offered on purpose: no single
/// third-party service is the only way to build a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrefixSource {
    /// RIPEstat announced-prefixes (RIS collectors), no key.
    Ripestat,
    /// ipctl.io announced prefixes, no key for the free tier.
    Ipctl,
    /// asn.ipinfo.app flat CIDR list, no key.
    AsnIpinfoApp,
    /// IRR route/route6 objects via RADB whois (registration data).
    Irr,
    /// bgp.tools full routing table dump, filtered locally.
    BgpTools,
    /// iptoasn.com range table, filtered and converted locally.
    IpToAsn,
    /// Cloudflare Radar prefix-to-ASN, needs the user's own API token.
    CloudflareRadar,
}

impl PrefixSource {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Ripestat => "ripestat",
            Self::Ipctl => "ipctl",
            Self::AsnIpinfoApp => "asn-ipinfo",
            Self::Irr => "irr",
            Self::BgpTools => "bgp-tools",
            Self::IpToAsn => "iptoasn",
            Self::CloudflareRadar => "cloudflare-radar",
        }
    }

    /// Whether the source works without any API key.
    pub fn keyless(&self) -> bool {
        !matches!(self, Self::CloudflareRadar)
    }

    /// Endpoint template; `{asn}` is replaced with the validated number.
    /// Bulk sources have no per-ASN endpoint and are filtered locally.
    pub fn endpoint(&self) -> &'static str {
        match self {
            Self::Ripestat => {
                "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
            }
            Self::Ipctl => "https://api.ipctl.io/v1/asn/{asn}/prefixes?limit=1000&offset={offset}",
            Self::AsnIpinfoApp => "https://asn.ipinfo.app/api/json/list/AS{asn}",
            Self::Irr => "whois.radb.net:43 !gAS{asn} / !6AS{asn}",
            Self::BgpTools => "https://bgp.tools/table.jsonl",
            Self::IpToAsn => "https://iptoasn.com/data/ip2asn-combined.tsv.gz",
            Self::CloudflareRadar => {
                "https://api.cloudflare.com/client/v4/radar/bgp/routes/pfx2as?origin={asn}"
            }
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "ripestat" | "ripe" | "ripe-stat" => Ok(Self::Ripestat),
            "ipctl" => Ok(Self::Ipctl),
            "asn-ipinfo" | "ipinfo-app" => Ok(Self::AsnIpinfoApp),
            "irr" | "radb" => Ok(Self::Irr),
            "bgp-tools" | "bgptools" => Ok(Self::BgpTools),
            "iptoasn" | "ip2asn" => Ok(Self::IpToAsn),
            "cloudflare-radar" | "radar" => Ok(Self::CloudflareRadar),
            other => Err(format!(
                "unknown prefix source '{other}' (ripestat|ipctl|asn-ipinfo|irr|bgp-tools|iptoasn|cloudflare-radar|auto)"
            )),
        }
    }
}

/// What the operator asked for: one named source, or the automatic chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceSelection {
    One(PrefixSource),
    Auto,
}

impl SourceSelection {
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.trim().eq_ignore_ascii_case("auto") {
            Ok(Self::Auto)
        } else {
            PrefixSource::parse(text).map(Self::One)
        }
    }

    /// Sources to try, in order. The automatic chain only contains keyless
    /// per-ASN sources first, then the bulk dumps as a last resort; a
    /// keyed source is never used unless named explicitly.
    pub fn chain(&self) -> Vec<PrefixSource> {
        match self {
            Self::One(source) => vec![*source],
            Self::Auto => vec![
                PrefixSource::Ripestat,
                PrefixSource::Ipctl,
                PrefixSource::AsnIpinfoApp,
                PrefixSource::Irr,
                PrefixSource::BgpTools,
                PrefixSource::IpToAsn,
            ],
        }
    }
}

/// A failed fetch attempt, kept so the operator sees exactly which source
/// failed, why, and when it may be retried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchFailure {
    pub source: PrefixSource,
    pub status: Option<u16>,
    pub retry_after_secs: Option<u64>,
    pub reason: String,
}

impl FetchFailure {
    pub fn is_rate_limited(&self) -> bool {
        self.status == Some(429)
    }

    pub fn warning(&self) -> String {
        let mut text = format!("source {} failed: {}", self.source.name(), self.reason);
        if let Some(status) = self.status {
            text.push_str(&format!(" (HTTP {status})"));
        }
        if self.is_rate_limited() {
            text.push_str(" - rate limited");
        }
        if let Some(secs) = self.retry_after_secs {
            text.push_str(&format!(", retry after {secs}s"));
        }
        text
    }
}

/// Given the failures so far, the next source to try and the warnings to
/// show. `None` means the chain is exhausted and nothing may be applied.
pub fn next_source(
    selection: SourceSelection,
    failures: &[FetchFailure],
) -> (Option<PrefixSource>, Vec<String>) {
    let warnings = failures.iter().map(FetchFailure::warning).collect();
    let tried: BTreeSet<PrefixSource> = failures.iter().map(|f| f.source).collect();
    let next = selection
        .chain()
        .into_iter()
        .find(|source| !tried.contains(source));
    (next, warnings)
}

fn collect_prefixes<'a, I>(items: I) -> Result<Vec<Prefix>, String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(Prefix::parse(item)?);
        check_count(set.len())?;
    }
    Ok(set.into_iter().collect())
}

/// RIPEstat announced-prefixes: `data.prefixes[].prefix`.
pub fn parse_ripestat(body: &str) -> Result<Vec<Prefix>, String> {
    check_body(body)?;
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("ripestat: invalid JSON: {e}"))?;
    let items = value
        .pointer("/data/prefixes")
        .and_then(|v| v.as_array())
        .ok_or("ripestat: response has no data.prefixes array")?;
    let texts: Vec<&str> = items
        .iter()
        .map(|item| {
            item.get("prefix")
                .and_then(|v| v.as_str())
                .ok_or("ripestat: prefix entry without a prefix string")
        })
        .collect::<Result<_, _>>()?;
    collect_prefixes(texts)
}

/// ipctl announced prefixes. Paginated by the caller (`limit`/`offset`,
/// `pagination.total`); each page carries prefix entries as strings or as
/// objects with a `prefix` field.
pub fn parse_ipctl_page(body: &str) -> Result<(Vec<Prefix>, Option<u64>), String> {
    check_body(body)?;
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("ipctl: invalid JSON: {e}"))?;
    let total = value.pointer("/pagination/total").and_then(|v| v.as_u64());
    let items = value
        .get("prefixes")
        .or_else(|| value.pointer("/data/prefixes"))
        .and_then(|v| v.as_array())
        .ok_or("ipctl: response has no prefixes array")?;
    let texts: Vec<&str> = items
        .iter()
        .map(|item| {
            item.as_str()
                .or_else(|| item.get("prefix").and_then(|v| v.as_str()))
                .ok_or("ipctl: prefix entry without a prefix string")
        })
        .collect::<Result<_, _>>()?;
    Ok((collect_prefixes(texts)?, total))
}

/// asn.ipinfo.app flat list: `{name, type, list: [cidr, ...]}`.
pub fn parse_asn_ipinfo_app(body: &str) -> Result<Vec<Prefix>, String> {
    check_body(body)?;
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("asn-ipinfo: invalid JSON: {e}"))?;
    let items = value
        .get("list")
        .and_then(|v| v.as_array())
        .ok_or("asn-ipinfo: response has no list array")?;
    let texts: Vec<&str> = items
        .iter()
        .map(|item| {
            item.as_str()
                .ok_or("asn-ipinfo: list entry is not a string")
        })
        .collect::<Result<_, _>>()?;
    collect_prefixes(texts)
}

/// Cloudflare Radar pfx2as: `result.prefix_origins[].prefix`, keeping only
/// rows whose origin is the requested ASN.
pub fn parse_cloudflare_radar(body: &str, asn: u32) -> Result<Vec<Prefix>, String> {
    check_body(body)?;
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("cloudflare-radar: invalid JSON: {e}"))?;
    let items = value
        .pointer("/result/prefix_origins")
        .and_then(|v| v.as_array())
        .ok_or("cloudflare-radar: response has no result.prefix_origins array")?;
    let mut texts = Vec::new();
    for item in items {
        if item.get("origin").and_then(|v| v.as_u64()) == Some(u64::from(asn)) {
            texts.push(
                item.get("prefix")
                    .and_then(|v| v.as_str())
                    .ok_or("cloudflare-radar: entry without a prefix string")?,
            );
        }
    }
    collect_prefixes(texts)
}

/// IRR whois answer (RADB `!gAS<n>` / `!6AS<n>` or `-i origin AS<n>`):
/// either a plain prefix-per-line list or full RPSL route/route6 objects.
/// RPSL objects are only accepted when their origin matches `asn`.
pub fn parse_irr_whois(body: &str, asn: u32) -> Result<Vec<Prefix>, String> {
    check_body(body)?;
    let mut set = BTreeSet::new();
    let mut pending: Option<Prefix> = None;
    let mut pending_origin: Option<u32> = None;
    fn flush(
        set: &mut BTreeSet<Prefix>,
        pending: &mut Option<Prefix>,
        origin: &mut Option<u32>,
        asn: u32,
    ) {
        if let (Some(prefix), Some(origin)) = (pending.take(), origin.take()) {
            if origin == asn {
                set.insert(prefix);
            }
        } else {
            *pending = None;
            *origin = None;
        }
    }
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            flush(&mut set, &mut pending, &mut pending_origin, asn);
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("route:")
            .or_else(|| line.strip_prefix("route6:"))
        {
            flush(&mut set, &mut pending, &mut pending_origin, asn);
            pending = Some(Prefix::parse(rest.trim())?);
        } else if let Some(rest) = line.strip_prefix("origin:") {
            pending_origin = Some(parse_asn(rest.trim())?);
        } else if pending.is_none() {
            // Plain `!g` answer: one CIDR per line, comments start with %.
            if line.starts_with('%') || line.starts_with('#') {
                continue;
            }
            if let Ok(prefix) = Prefix::parse(line) {
                set.insert(prefix);
            }
        }
    }
    flush(&mut set, &mut pending, &mut pending_origin, asn);
    Ok(set.into_iter().collect())
}

/// bgp.tools table.jsonl lines (`{"CIDR": ..., "ASN": ..., "Hits": ...}`),
/// filtered to one origin ASN. Lines for other ASNs are skipped without
/// parsing their prefix, so a huge dump stays cheap to scan.
pub fn parse_bgp_tools_table(body: &str, asn: u32) -> Result<Vec<Prefix>, String> {
    check_body(body)?;
    let mut set = BTreeSet::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("bgp-tools: invalid JSON line: {e}"))?;
        let row_asn = value
            .get("ASN")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .ok_or("bgp-tools: line without an ASN")?;
        if row_asn != u64::from(asn) {
            continue;
        }
        let cidr = value
            .get("CIDR")
            .and_then(|v| v.as_str())
            .ok_or("bgp-tools: line without a CIDR")?;
        set.insert(Prefix::parse(cidr)?);
    }
    Ok(set.into_iter().collect())
}

/// iptoasn TSV rows: `range_start<TAB>range_end<TAB>asn<TAB>country<TAB>name`.
/// Ranges for the requested ASN are converted to their minimal CIDR set.
pub fn parse_iptoasn_table(body: &str, asn: u32) -> Result<Vec<Prefix>, String> {
    check_body(body)?;
    let mut set = BTreeSet::new();
    for line in body.lines() {
        let mut fields = line.split('\t');
        let (Some(start), Some(end), Some(row_asn)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if row_asn.trim().parse::<u32>().ok() != Some(asn) {
            continue;
        }
        let start: IpAddr = start
            .trim()
            .parse()
            .map_err(|_| "iptoasn: invalid range start".to_string())?;
        let end: IpAddr = end
            .trim()
            .parse()
            .map_err(|_| "iptoasn: invalid range end".to_string())?;
        for prefix in range_to_prefixes(start, end)? {
            set.insert(prefix);
        }
    }
    Ok(set.into_iter().collect())
}

fn range_to_prefixes(start: IpAddr, end: IpAddr) -> Result<Vec<Prefix>, String> {
    let (mut lo, hi, max_len) = match (start, end) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u128::from(u32::from(a)), u128::from(u32::from(b)), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
        _ => return Err("iptoasn: range mixes address families".to_string()),
    };
    if lo > hi {
        return Err("iptoasn: range start is after range end".to_string());
    }
    let mut out = Vec::new();
    while lo <= hi {
        let remaining = hi - lo + 1;
        let align = if lo == 0 {
            max_len
        } else {
            lo.trailing_zeros().min(max_len)
        };
        let fit = 127 - remaining.leading_zeros();
        let host_bits = align.min(fit);
        let len = (max_len - host_bits) as u8;
        let addr = if max_len == 32 {
            IpAddr::V4(Ipv4Addr::from(lo as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(lo))
        };
        out.push(Prefix { addr, len });
        if host_bits >= 128 {
            break;
        }
        match lo.checked_add(1u128 << host_bits) {
            Some(next) if next > lo => lo = next,
            _ => break,
        }
    }
    Ok(out)
}

/// Remove duplicates and, when `aggregate` is set, prefixes fully covered
/// by a larger one. Input order does not matter; output is sorted.
pub fn dedup_prefixes(prefixes: &[Prefix], aggregate: bool) -> Vec<Prefix> {
    let sorted: Vec<Prefix> = prefixes
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !aggregate {
        return sorted;
    }
    // Sorted order puts a covering prefix before everything it covers, and
    // kept prefixes are disjoint, so only the last kept prefix of each
    // family can cover the current one: O(n log n) overall, not O(n^2).
    let mut kept: Vec<Prefix> = Vec::with_capacity(sorted.len());
    for prefix in sorted {
        let covered = kept
            .iter()
            .rev()
            .find(|other| other.is_ipv4() == prefix.is_ipv4())
            .is_some_and(|other| other.contains(&prefix));
        if !covered {
            kept.push(prefix);
        }
    }
    kept
}

/// Ownership tag stored in an entry comment, e.g.
/// `asn-fetch AS13335 ripestat 2027-01-02T00:40:00+07:00`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchTag {
    pub asn: u32,
    pub source: PrefixSource,
    pub fetched_at: String,
}

impl FetchTag {
    pub fn comment(&self) -> String {
        format!(
            "asn-fetch AS{} {} {}",
            self.asn,
            self.source.name(),
            self.fetched_at
        )
    }

    pub fn parse(comment: &str) -> Option<Self> {
        let mut parts = comment.split_whitespace();
        if parts.next()? != "asn-fetch" {
            return None;
        }
        let asn = parse_asn(parts.next()?).ok()?;
        let source = PrefixSource::parse(parts.next()?).ok()?;
        let fetched_at = parts.next()?.to_string();
        Some(Self {
            asn,
            source,
            fetched_at,
        })
    }
}

/// One existing address-list entry as the diff sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingEntry {
    pub prefix: Prefix,
    /// `None` for a manual entry the operator added by hand.
    pub tag: Option<FetchTag>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshPlan {
    pub add: Vec<Prefix>,
    pub remove: Vec<Prefix>,
    pub keep: Vec<Prefix>,
    /// Fetched prefixes overlapping a manual entry or another ASN's entry.
    /// A non-empty list means: warn and do not apply without force.
    pub conflicts: Vec<(Prefix, Prefix)>,
}

fn prefix_interval(prefix: &Prefix) -> (bool, u128, u128) {
    let (lo, max_len) = match prefix.addr {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    };
    let host_bits = max_len - u32::from(prefix.len);
    let hi = if host_bits >= 128 {
        u128::MAX
    } else {
        lo.saturating_add((1u128 << host_bits) - 1)
    };
    (prefix.is_ipv4(), lo, hi)
}

/// Plan a refresh for one ASN. Only entries tagged for this ASN may be
/// removed; manual entries and other ASNs' entries are never touched, and
/// overlaps with them are reported as conflicts instead of silently
/// duplicating address space.
pub fn plan_refresh(existing: &[ExistingEntry], asn: u32, fetched: &[Prefix]) -> RefreshPlan {
    let fetched_set: BTreeSet<Prefix> = fetched.iter().copied().collect();
    // Sorted intervals let conflict checks binary-search instead of
    // scanning every fetched prefix for every existing entry.
    let mut intervals: Vec<(bool, u128, u128, Prefix)> = fetched_set
        .iter()
        .map(|prefix| {
            let (v4, lo, hi) = prefix_interval(prefix);
            (v4, lo, hi, *prefix)
        })
        .collect();
    intervals.sort();
    let mut plan = RefreshPlan::default();
    let mut owned: BTreeSet<Prefix> = BTreeSet::new();
    for entry in existing {
        match &entry.tag {
            Some(tag) if tag.asn == asn => {
                owned.insert(entry.prefix);
                if fetched_set.contains(&entry.prefix) {
                    plan.keep.push(entry.prefix);
                } else {
                    plan.remove.push(entry.prefix);
                }
            }
            _ => {
                // Fetched prefixes inside this entry: binary-searched range.
                let (v4, lo, hi) = prefix_interval(&entry.prefix);
                let begin = intervals
                    .partition_point(|(f, start, _, _)| (*f && !v4) || (*f == v4 && *start < lo));
                let end = intervals
                    .partition_point(|(f, start, _, _)| (*f && !v4) || (*f == v4 && *start <= hi));
                for (_, _, _, prefix) in &intervals[begin..end] {
                    if prefix.overlaps(&entry.prefix) {
                        plan.conflicts.push((*prefix, entry.prefix));
                    }
                }
                // Fetched ancestors covering this entry: at most one per
                // prefix length, checked directly in the set.
                for len in 0..entry.prefix.len {
                    let ancestor = Prefix {
                        addr: mask_addr(entry.prefix.addr, len),
                        len,
                    };
                    if fetched_set.contains(&ancestor) {
                        plan.conflicts.push((ancestor, entry.prefix));
                    }
                }
            }
        }
    }
    for prefix in &fetched_set {
        if !owned.contains(prefix) {
            plan.add.push(*prefix);
        }
    }
    plan.add.sort();
    plan.remove.sort();
    plan.keep.sort();
    plan.conflicts.sort();
    plan.conflicts.dedup();
    plan
}

/// Entries a remove action may delete: only this ASN's tagged entries.
pub fn plan_remove(existing: &[ExistingEntry], asn: u32) -> Vec<Prefix> {
    let mut out: Vec<Prefix> = existing
        .iter()
        .filter(|entry| entry.tag.as_ref().is_some_and(|tag| tag.asn == asn))
        .map(|entry| entry.prefix)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// What to do when a fetched prefix overlaps a manual entry or another
/// ASN's entry. The default never silently duplicates address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Keep the existing entry, skip the conflicting fetched prefix and
    /// report it in `RefreshPlan::conflicts`.
    #[default]
    SkipConflicting,
    /// Apply anyway; only on an explicit operator request.
    Force,
}

/// Apply a conflict policy to a refresh plan: with the default policy the
/// conflicting fetched prefixes are dropped from `add` (existing entries
/// win), with `Force` the plan is returned unchanged.
pub fn apply_conflict_policy(mut plan: RefreshPlan, policy: ConflictPolicy) -> RefreshPlan {
    if policy == ConflictPolicy::SkipConflicting {
        let conflicting: BTreeSet<Prefix> =
            plan.conflicts.iter().map(|(fetched, _)| *fetched).collect();
        plan.add.retain(|prefix| !conflicting.contains(prefix));
    }
    plan
}

/// Per-list automatic refresh schedule. `interval_secs == 0` means manual
/// refresh only. The same diff plan as a manual refresh is used; a failed
/// or rate-limited attempt only moves the next try out with backoff and
/// never touches the existing list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoUpdate {
    pub interval_secs: u64,
    pub next_due_unix: u64,
    pub consecutive_failures: u32,
}

impl AutoUpdate {
    /// Parse a RouterOS duration (`1d02:00:00`, `6h`, `30m`); `0`, `off`
    /// and `none` disable automatic updates.
    pub fn parse(text: &str, now_unix: u64) -> Result<Self, String> {
        let text = text.trim();
        if matches!(
            text.to_ascii_lowercase().as_str(),
            "0" | "off" | "none" | ""
        ) {
            return Ok(Self {
                interval_secs: 0,
                next_due_unix: u64::MAX,
                consecutive_failures: 0,
            });
        }
        let interval_secs = crate::hotspot::parse_duration_secs(text);
        if interval_secs == 0 {
            return Err(format!("invalid update interval '{text}'"));
        }
        Ok(Self {
            interval_secs,
            next_due_unix: now_unix.saturating_add(interval_secs),
            consecutive_failures: 0,
        })
    }

    pub fn enabled(&self) -> bool {
        self.interval_secs > 0
    }

    pub fn due(&self, now_unix: u64) -> bool {
        self.enabled() && now_unix >= self.next_due_unix
    }

    /// Schedule the next run after a successful refresh.
    pub fn on_success(&mut self, now_unix: u64) {
        self.consecutive_failures = 0;
        self.next_due_unix = now_unix.saturating_add(self.interval_secs);
    }

    /// Schedule the next try after a failure: exponential backoff from
    /// five minutes, capped at the configured interval, and never sooner
    /// than a source's Retry-After. Returns the warning to log/show.
    pub fn on_failure(&mut self, now_unix: u64, failure: &FetchFailure) -> String {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let backoff = (300u64 << self.consecutive_failures.min(6)).min(self.interval_secs.max(300));
        let wait = backoff.max(failure.retry_after_secs.unwrap_or(0));
        self.next_due_unix = now_unix.saturating_add(wait);
        format!(
            "auto-update kept the existing list unchanged; {}; next try in {wait}s",
            failure.warning()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> Prefix {
        Prefix::parse(text).unwrap()
    }

    #[test]
    fn asn_and_prefix_validation() {
        assert_eq!(parse_asn("AS13335").unwrap(), 13335);
        assert_eq!(parse_asn("13335").unwrap(), 13335);
        assert!(parse_asn("AS0").is_err());
        assert!(parse_asn("AS13x35").is_err());
        assert_eq!(p("1.1.1.7/24").to_string(), "1.1.1.0/24");
        assert!(Prefix::parse("1.1.1.0/33").is_err());
        assert!(p("10.0.0.0/8").contains(&p("10.1.0.0/16")));
        assert!(p("10.0.0.0/8").overlaps(&p("10.128.0.0/9")));
        assert!(!p("10.0.0.0/8").overlaps(&p("192.168.0.0/16")));
    }

    #[test]
    fn every_keyless_source_parses_its_fixture() {
        let ripestat = r#"{"data":{"prefixes":[
            {"prefix":"1.1.1.0/24","timelines":[]},
            {"prefix":"2606:4700::/32","timelines":[]},
            {"prefix":"1.1.1.0/24","timelines":[]}]}}"#;
        assert_eq!(
            parse_ripestat(ripestat).unwrap(),
            vec![p("1.1.1.0/24"), p("2606:4700::/32")]
        );

        let ipctl = r#"{"prefixes":[{"prefix":"1.0.0.0/24"},"2606:4700:4700::/48"],
            "pagination":{"total":2,"limit":1000,"offset":0}}"#;
        let (prefixes, total) = parse_ipctl_page(ipctl).unwrap();
        assert_eq!(prefixes, vec![p("1.0.0.0/24"), p("2606:4700:4700::/48")]);
        assert_eq!(total, Some(2));

        let app = r#"{"name":"CLOUDFLARENET","type":"asn","list":["1.1.1.0/24","2606:4700::/32"]}"#;
        assert_eq!(
            parse_asn_ipinfo_app(app).unwrap(),
            vec![p("1.1.1.0/24"), p("2606:4700::/32")]
        );

        let irr = "route: 1.1.1.0/24\norigin: AS13335\nsource: RADB\n\n\
                   route6: 2606:4700::/32\norigin: AS13335\n\n\
                   route: 8.8.8.0/24\norigin: AS15169\n";
        assert_eq!(
            parse_irr_whois(irr, 13335).unwrap(),
            vec![p("1.1.1.0/24"), p("2606:4700::/32")]
        );
        assert_eq!(
            parse_irr_whois("% comment\n1.0.0.0/24\n", 13335).unwrap(),
            vec![p("1.0.0.0/24")]
        );

        let table = "{\"CIDR\":\"1.1.1.0/24\",\"ASN\":13335,\"Hits\":10}\n\
                     {\"CIDR\":\"8.8.8.0/24\",\"ASN\":15169,\"Hits\":10}\n";
        assert_eq!(
            parse_bgp_tools_table(table, 13335).unwrap(),
            vec![p("1.1.1.0/24")]
        );

        let tsv = "1.1.1.0\t1.1.1.255\t13335\tUS\tCLOUDFLARENET\n\
                   8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n";
        assert_eq!(
            parse_iptoasn_table(tsv, 13335).unwrap(),
            vec![p("1.1.1.0/24")]
        );

        let radar = r#"{"result":{"prefix_origins":[
            {"origin":13335,"prefix":"1.1.1.0/24"},
            {"origin":15169,"prefix":"8.8.8.0/24"}]}}"#;
        assert_eq!(
            parse_cloudflare_radar(radar, 13335).unwrap(),
            vec![p("1.1.1.0/24")]
        );
    }

    #[test]
    fn auto_chain_is_multi_source_with_rate_limit_warnings() {
        let selection = SourceSelection::parse("auto").unwrap();
        let chain = selection.chain();
        assert!(chain.len() >= 5, "auto must not be a single source");
        assert!(chain.iter().all(|source| source.keyless()));

        let failures = vec![
            FetchFailure {
                source: PrefixSource::Ripestat,
                status: Some(429),
                retry_after_secs: Some(60),
                reason: "too many requests".to_string(),
            },
            FetchFailure {
                source: PrefixSource::Ipctl,
                status: Some(503),
                retry_after_secs: None,
                reason: "service unavailable".to_string(),
            },
        ];
        let (next, warnings) = next_source(selection, &failures);
        assert_eq!(next, Some(PrefixSource::AsnIpinfoApp));
        assert!(warnings[0].contains("ripestat") && warnings[0].contains("429"));
        assert!(warnings[0].contains("rate limited") && warnings[0].contains("60s"));
        assert!(warnings[1].contains("ipctl") && warnings[1].contains("503"));
    }

    #[test]
    fn refresh_only_touches_own_tagged_entries_and_reports_conflicts() {
        let tag = FetchTag {
            asn: 13335,
            source: PrefixSource::Ripestat,
            fetched_at: "2027-01-02T00:40:00+07:00".to_string(),
        };
        assert_eq!(FetchTag::parse(&tag.comment()), Some(tag.clone()));
        let existing = vec![
            ExistingEntry {
                prefix: p("1.1.1.0/24"),
                tag: Some(tag.clone()),
            },
            ExistingEntry {
                prefix: p("1.0.0.0/24"),
                tag: Some(tag),
            },
            ExistingEntry {
                prefix: p("192.168.0.0/16"),
                tag: None,
            },
            ExistingEntry {
                prefix: p("8.8.8.0/24"),
                tag: Some(FetchTag {
                    asn: 15169,
                    source: PrefixSource::Ipctl,
                    fetched_at: "2027-01-01T00:00:00+07:00".to_string(),
                }),
            },
        ];
        let fetched = vec![p("1.1.1.0/24"), p("1.1.0.0/24"), p("192.168.1.0/24")];
        let plan = plan_refresh(&existing, 13335, &fetched);
        assert_eq!(plan.keep, vec![p("1.1.1.0/24")]);
        assert_eq!(plan.remove, vec![p("1.0.0.0/24")]);
        assert_eq!(plan.add, vec![p("1.1.0.0/24"), p("192.168.1.0/24")]);
        assert_eq!(
            plan.conflicts,
            vec![(p("192.168.1.0/24"), p("192.168.0.0/16"))]
        );
        assert_eq!(
            plan_remove(&existing, 13335),
            vec![p("1.0.0.0/24"), p("1.1.1.0/24")]
        );
    }

    #[test]
    fn dedup_and_aggregate() {
        let input = vec![p("10.0.0.0/8"), p("10.1.0.0/16"), p("10.0.0.0/8")];
        assert_eq!(dedup_prefixes(&input, false).len(), 2);
        assert_eq!(dedup_prefixes(&input, true), vec![p("10.0.0.0/8")]);
    }

    #[test]
    fn auto_update_interval_and_backoff() {
        let mut auto = AutoUpdate::parse("6h", 1_000).unwrap();
        assert!(auto.enabled() && !auto.due(1_000) && auto.due(1_000 + 6 * 3600));
        assert!(!AutoUpdate::parse("off", 0).unwrap().enabled());
        assert!(AutoUpdate::parse("banana", 0).is_err());
        let failure = FetchFailure {
            source: PrefixSource::Ripestat,
            status: Some(429),
            retry_after_secs: Some(3600),
            reason: "too many requests".to_string(),
        };
        let warning = auto.on_failure(2_000, &failure);
        assert!(warning.contains("kept the existing list unchanged"));
        assert!(warning.contains("rate limited"));
        assert_eq!(auto.next_due_unix, 2_000 + 3600);
        auto.on_success(3_000);
        assert_eq!(auto.consecutive_failures, 0);
    }

    #[test]
    fn conflict_policy_skips_cross_asn_overlap_by_default() {
        let existing = vec![ExistingEntry {
            prefix: p("8.8.8.0/24"),
            tag: Some(FetchTag {
                asn: 15169,
                source: PrefixSource::Ipctl,
                fetched_at: "2027-01-01T00:00:00+07:00".to_string(),
            }),
        }];
        let plan = plan_refresh(&existing, 13335, &[p("8.8.8.0/24"), p("1.1.1.0/24")]);
        let skipped = apply_conflict_policy(plan.clone(), ConflictPolicy::default());
        assert_eq!(skipped.add, vec![p("1.1.1.0/24")]);
        assert_eq!(skipped.conflicts.len(), 1);
        let forced = apply_conflict_policy(plan, ConflictPolicy::Force);
        assert_eq!(forced.add.len(), 2);
    }
}
