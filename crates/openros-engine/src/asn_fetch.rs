//! Fetch clients for the keyless ASN prefix sources (RIPEstat, ipctl.io,
//! asn.ipinfo.app) and the automatic fallback chain over them.
//!
//! Stage 2 of the ASN address-list feature: stage 1 (`asn_prefix`)
//! parses and plans, this module is the only place that talks to the
//! network for it. Hosts are fixed by construction (an endpoint
//! template plus a validated AS number, never a caller-supplied URL)
//! and re-checked against an exact host allowlist in the transport,
//! redirects are not followed, and every response is size-capped
//! and parsed before any caller may touch an address-list. Cache and
//! rate-limit guards are per source: a 429 from one source blocks that
//! source (the anonymous limits are per client IP, so every ASN waits)
//! while the chain falls through to the next source, and each failure
//! stays visible as a warning. A failed fetch never returns partial
//! data; ipctl pagination must prove completeness against its reported
//! total before anything is accepted.

use std::collections::{BTreeSet, HashMap};

use crate::asn_prefix::{
    FetchFailure, MAX_FETCHED_PREFIXES, MAX_RESPONSE_BYTES, Prefix, PrefixSource, SourceSelection,
    parse_asn_ipinfo_app, parse_ipctl_page, parse_ripestat,
};

/// Largest header block accepted from a response; RIPEstat sends a handful
/// of small headers, anything beyond this is treated as hostile.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Retry-After values are honoured up to one week; a larger value from a
/// broken or hostile server must not block a source forever.
pub const MAX_RETRY_AFTER_SECS: u64 = 7 * 24 * 3600;

/// One raw HTTP response as handed over by a transport. The body is
/// already bounded by the transport and re-checked by the fetcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub retry_after_secs: Option<u64>,
    /// `X-RateLimit-Reset` as a Unix timestamp (ipctl sends this; on a
    /// daily-limit 429 it is the next UTC midnight). The fetcher turns
    /// it into a retry delay when no `Retry-After` is present.
    pub rate_limit_reset_unix: Option<u64>,
    pub body: Vec<u8>,
}

/// Sources with a fetch client, in automatic-chain order. All three are
/// keyless; the remaining stage-1 sources (IRR, bgp.tools, iptoasn,
/// Cloudflare Radar) are later stages and are rejected explicitly.
pub const SUPPORTED_SOURCES: [PrefixSource; 3] = [
    PrefixSource::Ripestat,
    PrefixSource::Ipctl,
    PrefixSource::AsnIpinfoApp,
];

pub fn supported_source(source: PrefixSource) -> bool {
    SUPPORTED_SOURCES.contains(&source)
}

/// ipctl page size: the documented maximum `limit` for
/// `/asn/{asn}/prefixes`.
pub const IPCTL_PAGE_LIMIT: usize = 1000;

/// How the fetcher reaches the network. The production implementation is
/// `CurlTransport`; tests use a local mock, so no test touches the network.
pub trait HttpTransport {
    /// GET `url`, giving up after `total_timeout_secs` (connect phase
    /// bounded by `connect_timeout_secs`) and refusing a body larger
    /// than `max_response_bytes`.
    fn get(
        &self,
        url: &str,
        connect_timeout_secs: u64,
        total_timeout_secs: u64,
        max_response_bytes: usize,
    ) -> Result<HttpResponse, String>;
}

/// Bounds for one fetcher. Every value is validated in
/// `AsnFetcher::new`; there is no way to configure an unbounded
/// fetch, an unbounded cache, or a response cap above the parser's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchConfig {
    pub connect_timeout_secs: u64,
    pub total_timeout_secs: u64,
    pub max_response_bytes: usize,
    /// How long a successful result is served from cache. `0` disables
    /// serving from cache (results are still stored for status use).
    pub cache_ttl_secs: u64,
    /// Minimum spacing between two network fetches for the same ASN,
    /// enforced locally even for a forced refresh. A 429 blocks for at
    /// least its Retry-After, whichever is longer.
    pub min_fetch_interval_secs: u64,
    pub max_cached_asns: usize,
    pub max_cached_prefixes: usize,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 10,
            total_timeout_secs: 30,
            max_response_bytes: MAX_RESPONSE_BYTES,
            cache_ttl_secs: 3600,
            min_fetch_interval_secs: 60,
            max_cached_asns: 64,
            max_cached_prefixes: 200_000,
        }
    }
}

impl FetchConfig {
    fn validate(&self) -> Result<(), String> {
        if self.connect_timeout_secs == 0 || self.connect_timeout_secs > 60 {
            return Err("connect timeout must be 1..=60 seconds".to_string());
        }
        if self.total_timeout_secs < self.connect_timeout_secs || self.total_timeout_secs > 300 {
            return Err(
                "total timeout must be at least the connect timeout and at most 300 seconds"
                    .to_string(),
            );
        }
        if self.max_response_bytes < 1024 || self.max_response_bytes > MAX_RESPONSE_BYTES {
            return Err(format!(
                "response cap must be 1024..={MAX_RESPONSE_BYTES} bytes"
            ));
        }
        if self.cache_ttl_secs > MAX_RETRY_AFTER_SECS {
            return Err("cache TTL must be at most one week".to_string());
        }
        if self.min_fetch_interval_secs > 3600 {
            return Err("minimum fetch interval must be at most 3600 seconds".to_string());
        }
        if self.max_cached_asns == 0 || self.max_cached_asns > 1024 {
            return Err("cached ASN limit must be 1..=1024".to_string());
        }
        if self.max_cached_prefixes == 0 {
            return Err("cached prefix limit must be at least 1".to_string());
        }
        Ok(())
    }
}

/// A successful fetch: the full validated prefix set, never a partial one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchOutcome {
    pub prefixes: Vec<Prefix>,
    pub from_cache: bool,
    pub fetched_at_unix: u64,
    /// Source that actually answered (the fallback winner in a chain).
    pub source: PrefixSource,
    /// Failures from earlier sources in an automatic chain, kept so the
    /// operator sees every rate limit / failure, not just the winner.
    pub warnings: Vec<FetchFailure>,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    /// Last successful result; empty until the first success.
    prefixes: Vec<Prefix>,
    has_result: bool,
    fetched_at_unix: u64,
    last_attempt_unix: u64,
    /// Local rate-limit guard: no network fetch for this ASN before this
    /// time, set from the minimum fetch interval and any Retry-After.
    blocked_until_unix: u64,
    blocked_status: Option<u16>,
}

impl CacheEntry {
    fn new(now_unix: u64) -> Self {
        Self {
            prefixes: Vec::new(),
            has_result: false,
            fetched_at_unix: 0,
            last_attempt_unix: now_unix,
            blocked_until_unix: 0,
            blocked_status: None,
        }
    }
}

/// Keep an externally influenced message safe and bounded for logs/UI:
/// control characters dropped, length capped.
fn sanitize_message(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty() {
        "unknown error".to_string()
    } else {
        cleaned
    }
}

/// Multi-source fetcher with per-source in-memory caches and local
/// rate-limit guards.
/// Time is injected (`now_unix`) so behaviour is deterministic in tests
/// and a wall-clock jump backwards can only cause a refetch, never a
/// stale result being served as fresh.
pub struct AsnFetcher<T: HttpTransport> {
    transport: T,
    config: FetchConfig,
    /// Cache and per-ASN guards, keyed by (source, asn): one source's
    /// result or rate limit never masquerades as another's.
    cache: HashMap<(PrefixSource, u32), CacheEntry>,
    /// Whole-source rate-limit block (until, status) from a 429: the
    /// anonymous limits are per client IP, not per ASN, so a limited
    /// source must not be retried for a different ASN either.
    source_blocked: HashMap<PrefixSource, (u64, u16)>,
}

impl<T: HttpTransport> AsnFetcher<T> {
    pub fn new(transport: T, config: FetchConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            transport,
            config,
            cache: HashMap::new(),
            source_blocked: HashMap::new(),
        })
    }

    /// The fixed RIPEstat URL for `asn`. The AS number is the only
    /// variable part and it is a validated integer, so no caller input
    /// can steer the request to another host (no SSRF surface).
    pub fn url_for(asn: u32) -> String {
        let template = PrefixSource::Ripestat.endpoint();
        format!(
            "{}&sourceapp=OpenROS-Rust",
            template.replace("{asn}", &asn.to_string())
        )
    }

    /// Fixed URL for one supported source (`offset` only used by the
    /// paginated ipctl endpoint). `None` for sources without a fetch
    /// client yet. The AS number is the only variable part.
    pub fn url_for_source(source: PrefixSource, asn: u32, offset: usize) -> Option<String> {
        match source {
            PrefixSource::Ripestat => Some(Self::url_for(asn)),
            PrefixSource::Ipctl => Some(
                source
                    .endpoint()
                    .replace("{asn}", &asn.to_string())
                    .replace("{offset}", &offset.to_string()),
            ),
            PrefixSource::AsnIpinfoApp => {
                Some(source.endpoint().replace("{asn}", &asn.to_string()))
            }
            _ => None,
        }
    }

    /// RIPEstat fetch, the first source in the automatic chain.
    pub fn fetch(
        &mut self,
        asn: u32,
        now_unix: u64,
        force_refresh: bool,
    ) -> Result<FetchOutcome, FetchFailure> {
        self.fetch_source(PrefixSource::Ripestat, asn, now_unix, force_refresh)
    }

    /// Automatic chain: try each supported source in order until one
    /// answers. Earlier failures ride along in `FetchOutcome::warnings`
    /// so a rate limit is visible even when a fallback succeeds; if
    /// every source fails, all failures are returned and nothing may
    /// be applied. A named source is tried alone.
    pub fn fetch_chain(
        &mut self,
        selection: SourceSelection,
        asn: u32,
        now_unix: u64,
        force_refresh: bool,
    ) -> Result<FetchOutcome, Vec<FetchFailure>> {
        let chain: Vec<PrefixSource> = match selection {
            SourceSelection::One(source) => vec![source],
            SourceSelection::Auto => SUPPORTED_SOURCES.to_vec(),
        };
        let mut warnings = Vec::new();
        for source in chain {
            match self.fetch_source(source, asn, now_unix, force_refresh) {
                Ok(mut outcome) => {
                    outcome.warnings = warnings;
                    return Ok(outcome);
                }
                Err(failure) => warnings.push(failure),
            }
        }
        Err(warnings)
    }

    /// Fetch every prefix `asn` announces from one named source, from
    /// that source's cache when fresh.
    ///
    /// On any failure (unsupported source, transport, HTTP status, rate
    /// limit, oversized or unparsable body, incomplete pagination,
    /// empty result, default route) this returns a `FetchFailure`
    /// describing the source, status and Retry-After, and the previous
    /// cache entry is left untouched.
    pub fn fetch_source(
        &mut self,
        source: PrefixSource,
        asn: u32,
        now_unix: u64,
        force_refresh: bool,
    ) -> Result<FetchOutcome, FetchFailure> {
        if asn == 0 {
            return Err(failure(
                source,
                None,
                None,
                "AS0 is not a routable origin".to_string(),
            ));
        }
        if !supported_source(source) {
            return Err(failure(
                source,
                None,
                None,
                format!(
                    "source '{}' has no fetch client yet; use source=ripestat, source=ipctl, source=asn-ipinfo or source=auto",
                    source.name()
                ),
            ));
        }
        if !force_refresh
            && self.config.cache_ttl_secs > 0
            && let Some(entry) = self.cache.get(&(source, asn))
            && entry.has_result
            && now_unix >= entry.fetched_at_unix
            && now_unix - entry.fetched_at_unix < self.config.cache_ttl_secs
        {
            return Ok(FetchOutcome {
                prefixes: entry.prefixes.clone(),
                from_cache: true,
                fetched_at_unix: entry.fetched_at_unix,
                source,
                warnings: Vec::new(),
            });
        }
        // Local guards: the per-(source, asn) minimum interval and the
        // whole-source 429 block, whichever runs longer. A forced
        // refresh honours both.
        let mut blocked: Option<(u64, Option<u16>)> = None;
        if let Some(entry) = self.cache.get(&(source, asn))
            && entry.blocked_until_unix > now_unix
        {
            blocked = Some((entry.blocked_until_unix, entry.blocked_status));
        }
        if let Some(&(until, status)) = self.source_blocked.get(&source)
            && until > now_unix
            && blocked.is_none_or(|(known, _)| until > known)
        {
            blocked = Some((until, Some(status)));
        }
        if let Some((until, status)) = blocked {
            let reason = if status == Some(429) {
                "rate limited by the source; not retrying yet".to_string()
            } else {
                "fetching too frequently; local minimum interval not reached".to_string()
            };
            return Err(failure(source, status, Some(until - now_unix), reason));
        }

        let result = self.retrieve(source, asn, now_unix);
        let entry = self
            .cache
            .entry((source, asn))
            .or_insert_with(|| CacheEntry::new(now_unix));
        entry.last_attempt_unix = now_unix;
        // Every attempt, successful or not, spaces the next one out; a
        // Retry-After from the source can only push it further.
        entry.blocked_until_unix = now_unix.saturating_add(self.config.min_fetch_interval_secs);
        entry.blocked_status = None;
        // Bound the map even when attempts keep failing: a stream of
        // distinct ASNs must not grow it without limit.
        self.evict_overflowing(source, asn);

        let prefixes = match result {
            Ok(prefixes) => prefixes,
            Err(failed) => {
                if let Some(secs) = failed.retry_after_secs
                    && let Some(entry) = self.cache.get_mut(&(source, asn))
                {
                    entry.blocked_until_unix =
                        entry.blocked_until_unix.max(now_unix.saturating_add(secs));
                    entry.blocked_status = failed.status;
                }
                if failed.status == Some(429) {
                    // The limit is per client IP: block the whole
                    // source, not just this ASN, until it resets (or
                    // the local minimum interval, whichever is longer).
                    let until = now_unix.saturating_add(
                        failed
                            .retry_after_secs
                            .unwrap_or(0)
                            .max(self.config.min_fetch_interval_secs),
                    );
                    let known = self.source_blocked.get(&source).map(|&(u, _)| u);
                    if known.is_none_or(|u| until > u) {
                        self.source_blocked.insert(source, (until, 429));
                    }
                }
                return Err(failed);
            }
        };
        if prefixes.is_empty() {
            return Err(failure(
                source,
                Some(200),
                None,
                "source announced no prefixes; keeping the existing list".to_string(),
            ));
        }
        if prefixes.iter().any(Prefix::is_default_route) {
            return Err(failure(
                source,
                Some(200),
                None,
                "source returned a default route; refusing the whole result".to_string(),
            ));
        }
        if let Some(entry) = self.cache.get_mut(&(source, asn)) {
            entry.prefixes.clone_from(&prefixes);
            entry.has_result = true;
            entry.fetched_at_unix = now_unix;
        }
        self.evict_overflowing(source, asn);
        Ok(FetchOutcome {
            prefixes,
            from_cache: false,
            fetched_at_unix: now_unix,
            source,
            warnings: Vec::new(),
        })
    }

    /// Network part of one fetch: one request for RIPEstat /
    /// asn.ipinfo.app, a proven-complete page walk for ipctl. Returns
    /// the full validated set or a failure; never a partial set.
    fn retrieve(
        &self,
        source: PrefixSource,
        asn: u32,
        now_unix: u64,
    ) -> Result<Vec<Prefix>, FetchFailure> {
        if source == PrefixSource::Ipctl {
            return self.retrieve_ipctl(asn, now_unix);
        }
        let url = Self::url_for_source(source, asn, 0).ok_or_else(|| {
            failure(
                source,
                None,
                None,
                "source has no fetch client yet".to_string(),
            )
        })?;
        let body = self.get_body(source, &url, now_unix, self.config.max_response_bytes)?;
        let parsed = match source {
            PrefixSource::Ripestat => parse_ripestat(&body),
            PrefixSource::AsnIpinfoApp => parse_asn_ipinfo_app(&body),
            _ => Err("source has no fetch client yet".to_string()),
        };
        parsed.map_err(|reason| failure(source, Some(200), None, sanitize_message(&reason)))
    }

    /// ipctl announced prefixes, paginated at the documented maximum
    /// page size. Completeness is proven against `pagination.total`:
    /// a missing total on a full page, a total that changes or exceeds
    /// the prefix cap, an empty/short page before the total is
    /// reached, or a final count that differs from the total all fail
    /// closed instead of installing a partial list. The cumulative
    /// body size across pages is capped like a single response.
    fn retrieve_ipctl(&self, asn: u32, now_unix: u64) -> Result<Vec<Prefix>, FetchFailure> {
        let source = PrefixSource::Ipctl;
        let mut collected: BTreeSet<Prefix> = BTreeSet::new();
        let mut expected_total: Option<u64> = None;
        let mut offset = 0usize;
        let mut bytes_read = 0usize;
        loop {
            // At most MAX_FETCHED_PREFIXES / page-size pages can be
            // legitimate; the total check below bounds it sooner.
            if offset > MAX_FETCHED_PREFIXES {
                return Err(failure(
                    source,
                    Some(200),
                    None,
                    "ipctl pagination exceeds the prefix limit".to_string(),
                ));
            }
            let remaining = self.config.max_response_bytes.saturating_sub(bytes_read);
            if remaining == 0 {
                return Err(failure(
                    source,
                    Some(200),
                    None,
                    format!(
                        "paginated response exceeds the {} byte limit",
                        self.config.max_response_bytes
                    ),
                ));
            }
            let url = Self::url_for_source(source, asn, offset).ok_or_else(|| {
                failure(
                    source,
                    None,
                    None,
                    "source has no fetch client yet".to_string(),
                )
            })?;
            let body = self.get_body(source, &url, now_unix, remaining)?;
            bytes_read = bytes_read.saturating_add(body.len());
            let (page, total) = parse_ipctl_page(&body)
                .map_err(|reason| failure(source, Some(200), None, sanitize_message(&reason)))?;
            if page.len() > IPCTL_PAGE_LIMIT {
                return Err(failure(
                    source,
                    Some(200),
                    None,
                    "ipctl page exceeds the requested limit".to_string(),
                ));
            }
            match (expected_total, total) {
                (None, Some(total)) => {
                    if total > MAX_FETCHED_PREFIXES as u64 {
                        return Err(failure(
                            source,
                            Some(200),
                            None,
                            format!(
                                "ipctl reports {total} prefixes, over the {MAX_FETCHED_PREFIXES} entry limit"
                            ),
                        ));
                    }
                    expected_total = Some(total);
                }
                (Some(expected), Some(total)) if total != expected => {
                    return Err(failure(
                        source,
                        Some(200),
                        None,
                        "ipctl pagination total changed between pages".to_string(),
                    ));
                }
                (Some(_), None) => {
                    return Err(failure(
                        source,
                        Some(200),
                        None,
                        "ipctl page lost its pagination total".to_string(),
                    ));
                }
                _ => {}
            }
            let page_len = page.len();
            collected.extend(page);
            if collected.len() > MAX_FETCHED_PREFIXES {
                return Err(failure(
                    source,
                    Some(200),
                    None,
                    format!("more than {MAX_FETCHED_PREFIXES} prefixes announced"),
                ));
            }
            match expected_total {
                Some(total) => {
                    offset = offset.saturating_add(IPCTL_PAGE_LIMIT);
                    if (offset as u64) >= total {
                        if collected.len() as u64 != total {
                            return Err(failure(
                                source,
                                Some(200),
                                None,
                                format!(
                                    "ipctl pagination incomplete: {} of {total} prefixes received",
                                    collected.len()
                                ),
                            ));
                        }
                        return Ok(collected.into_iter().collect());
                    }
                    if page_len == 0 {
                        return Err(failure(
                            source,
                            Some(200),
                            None,
                            "ipctl pagination ended before its reported total".to_string(),
                        ));
                    }
                }
                None => {
                    // No total: only a short page proves the list is
                    // complete; a full page might be truncated.
                    if page_len >= IPCTL_PAGE_LIMIT {
                        return Err(failure(
                            source,
                            Some(200),
                            None,
                            "ipctl page has no pagination total; completeness unproven".to_string(),
                        ));
                    }
                    return Ok(collected.into_iter().collect());
                }
            }
        }
    }

    /// One bounded GET with status handling shared by every source:
    /// 429 becomes a rate-limit failure carrying Retry-After, or the
    /// `X-RateLimit-Reset` delay when the source sends that instead
    /// (ipctl's daily limit), capped at one week either way.
    fn get_body(
        &self,
        source: PrefixSource,
        url: &str,
        now_unix: u64,
        max_bytes: usize,
    ) -> Result<String, FetchFailure> {
        let response = self
            .transport
            .get(
                url,
                self.config.connect_timeout_secs,
                self.config.total_timeout_secs,
                max_bytes,
            )
            .map_err(|reason| failure(source, None, None, sanitize_message(&reason)))?;
        if response.body.len() > max_bytes {
            return Err(failure(
                source,
                Some(response.status),
                None,
                format!(
                    "response of {} bytes exceeds the {max_bytes} byte limit",
                    response.body.len()
                ),
            ));
        }
        if response.status != 200 {
            let retry_after = response
                .retry_after_secs
                .map(|secs| secs.min(MAX_RETRY_AFTER_SECS))
                .or_else(|| {
                    if response.status == 429 {
                        response
                            .rate_limit_reset_unix
                            .filter(|reset| *reset > now_unix)
                            .map(|reset| (reset - now_unix).min(MAX_RETRY_AFTER_SECS))
                    } else {
                        None
                    }
                });
            let reason = if response.status == 429 {
                "too many requests".to_string()
            } else {
                format!("unexpected HTTP status {}", response.status)
            };
            return Err(failure(source, Some(response.status), retry_after, reason));
        }
        String::from_utf8(response.body).map_err(|_| {
            failure(
                source,
                Some(200),
                None,
                "response is not valid UTF-8".to_string(),
            )
        })
    }

    /// Keep one source's cache inside its ASN/prefix bounds by dropping
    /// its least recently attempted entries. Other sources' entries are
    /// never evicted by this source's growth. The just-fetched ASN is
    /// kept unless its own result alone exceeds the prefix bound, in
    /// which case it is returned to the caller but not cached.
    fn evict_overflowing(&mut self, source: PrefixSource, keep_asn: u32) {
        loop {
            let mut entries = 0usize;
            let mut total_prefixes = 0usize;
            for ((entry_source, _), entry) in &self.cache {
                if *entry_source == source {
                    entries += 1;
                    total_prefixes = total_prefixes.saturating_add(entry.prefixes.len());
                }
            }
            if entries <= self.config.max_cached_asns
                && total_prefixes <= self.config.max_cached_prefixes
            {
                return;
            }
            let victim = self
                .cache
                .iter()
                .filter(|((entry_source, asn), _)| *entry_source == source && *asn != keep_asn)
                .min_by_key(|(_, entry)| entry.last_attempt_unix)
                .map(|(key, _)| *key);
            match victim {
                Some(key) => {
                    self.cache.remove(&key);
                }
                None => {
                    self.cache.remove(&(source, keep_asn));
                    return;
                }
            }
        }
    }
}

fn failure(
    source: PrefixSource,
    status: Option<u16>,
    retry_after_secs: Option<u64>,
    reason: String,
) -> FetchFailure {
    FetchFailure {
        source,
        status,
        retry_after_secs,
        reason,
    }
}

/// Split a raw `curl -i` response into status, Retry-After and body.
/// The header block is capped, the status line is parsed strictly, and
/// only the delta-seconds form of Retry-After is honoured (capped at
/// `MAX_RETRY_AFTER_SECS`); an HTTP-date value is ignored rather than
/// guessed at.
pub fn parse_http_response(raw: &[u8], max_response_bytes: usize) -> Result<HttpResponse, String> {
    parse_http_response_depth(raw, max_response_bytes, 0)
}

fn parse_http_response_depth(
    raw: &[u8],
    max_response_bytes: usize,
    depth: usize,
) -> Result<HttpResponse, String> {
    // Skip interim 1xx header blocks (for example `100 Continue`) that
    // curl -i prints ahead of the real response, at most a few: a stream
    // of tiny interim blocks must not recurse without bound.
    if depth > 4 {
        return Err("response has too many interim header blocks".to_string());
    }
    let response = parse_one_response(raw, max_response_bytes)?;
    if (100..200).contains(&response.status) && response.status != 101 {
        if response.body.is_empty() {
            return Err("response ended after an interim header block".to_string());
        }
        return parse_http_response_depth(&response.body, max_response_bytes, depth + 1);
    }
    Ok(response)
}

fn parse_one_response(raw: &[u8], max_response_bytes: usize) -> Result<HttpResponse, String> {
    let (header_len, body_start) =
        find_header_end(raw).ok_or_else(|| "response has no complete header block".to_string())?;
    if header_len > MAX_HEADER_BYTES {
        return Err(format!(
            "response headers of {header_len} bytes exceed the {MAX_HEADER_BYTES} byte limit"
        ));
    }
    let header_text = std::str::from_utf8(&raw[..header_len])
        .map_err(|_| "response headers are not valid UTF-8".to_string())?;
    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status: u16 = parts
        .next()
        .and_then(|text| text.parse().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| "response has no valid HTTP status line".to_string())?;
    if !version.starts_with("HTTP/") {
        return Err("response has no valid HTTP status line".to_string());
    }
    let mut retry_after_secs = None;
    let mut rate_limit_reset_unix = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("retry-after")
            && retry_after_secs.is_none()
            && let Ok(secs) = value.trim().parse::<u64>()
        {
            retry_after_secs = Some(secs.min(MAX_RETRY_AFTER_SECS));
        } else if name.trim().eq_ignore_ascii_case("x-ratelimit-reset")
            && rate_limit_reset_unix.is_none()
            && let Ok(reset) = value.trim().parse::<u64>()
        {
            rate_limit_reset_unix = Some(reset);
        }
    }
    let body = &raw[body_start..];
    if body.len() > max_response_bytes {
        return Err(format!(
            "response of {} bytes exceeds the {max_response_bytes} byte limit",
            body.len()
        ));
    }
    Ok(HttpResponse {
        status,
        retry_after_secs,
        rate_limit_reset_unix,
        body: body.to_vec(),
    })
}

/// Locate the blank line ending the header block, accepting CRLF or LF
/// line endings. Returns `(header_len, body_start)`.
fn find_header_end(raw: &[u8]) -> Option<(usize, usize)> {
    let crlf = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| (pos, pos + 4));
    let lf = raw
        .windows(2)
        .position(|window| window == b"\n\n")
        .map(|pos| (pos, pos + 2));
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

impl HttpTransport for Box<dyn HttpTransport + Send> {
    fn get(
        &self,
        url: &str,
        connect_timeout_secs: u64,
        total_timeout_secs: u64,
        max_response_bytes: usize,
    ) -> Result<HttpResponse, String> {
        (**self).get(
            url,
            connect_timeout_secs,
            total_timeout_secs,
            max_response_bytes,
        )
    }
}

/// Exact hosts the transport may talk to: the three supported sources
/// and nothing else, so even a future caller bug cannot turn this
/// fetcher into an SSRF primitive against an internal or third-party
/// address.
const ALLOWED_HOSTS: [&str; 3] = ["stat.ripe.net", "api.ipctl.io", "asn.ipinfo.app"];

/// True only for an `https://` URL whose authority is exactly one
/// allowlisted host: no userinfo, no port, no lookalike suffix, no
/// control characters. The fetcher builds URLs from fixed templates,
/// so this is a second, independent check at the transport boundary.
pub fn url_host_allowed(url: &str) -> bool {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.contains('@')
        && !authority.contains(':')
        && ALLOWED_HOSTS
            .iter()
            .any(|host| authority.eq_ignore_ascii_case(host))
}

/// Production transport: the system `curl`, run through the
/// unprivileged downloader like every other network fetch in the
/// engine and hardened the same way as the package/container fetchers
/// (no curlrc, HTTPS only, no redirects, no globbing), plus
/// connect/total timeouts and a hard response-size cap. TLS
/// verification is never disabled.
pub struct CurlTransport;

fn find_curl() -> Option<&'static str> {
    ["/usr/bin/curl", "/bin/curl", "curl"]
        .into_iter()
        .find(|&path| path == "curl" || std::path::Path::new(path).exists())
}

/// The exact curl argument list, kept pure so it can be asserted in tests
/// without running curl or touching the network.
pub fn build_curl_args(
    url: &str,
    connect_timeout_secs: u64,
    total_timeout_secs: u64,
    max_response_bytes: usize,
) -> Vec<String> {
    vec![
        // `-q` must stay first so that no curlrc file is read.
        "-q".into(),
        "-sS".into(),
        "--globoff".into(),
        "--proto".into(),
        "=https".into(),
        "--proto-redir".into(),
        "=https".into(),
        "--max-redirs".into(),
        "0".into(),
        "--connect-timeout".into(),
        connect_timeout_secs.to_string(),
        "--max-time".into(),
        total_timeout_secs.to_string(),
        "--max-filesize".into(),
        max_response_bytes.to_string(),
        "-H".into(),
        format!("User-Agent: OpenROS-Rust/{}", env!("CARGO_PKG_VERSION")),
        "-H".into(),
        "Accept: application/json".into(),
        // Include the response headers so status and Retry-After are
        // visible; HTTP error statuses are data here, not curl failures,
        // so there is deliberately no `-f` and no `-L`.
        "-i".into(),
        "--url".into(),
        url.to_string(),
    ]
}

impl HttpTransport for CurlTransport {
    fn get(
        &self,
        url: &str,
        connect_timeout_secs: u64,
        total_timeout_secs: u64,
        max_response_bytes: usize,
    ) -> Result<HttpResponse, String> {
        if !url_host_allowed(url) {
            return Err("refusing a URL outside the source host allowlist".to_string());
        }
        let curl = find_curl().ok_or("curl binary not found")?;
        let args = build_curl_args(
            url,
            connect_timeout_secs,
            total_timeout_secs,
            max_response_bytes,
        );
        let mut child = crate::downloader::command(curl)
            .args(&args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to run curl: {}", sanitize_message(&e.to_string())))?;
        // Read stdout with a hard allocation bound (body cap plus one
        // header block) instead of collecting whatever a hostile or
        // broken server streams within the timeout.
        let stdout_limit = max_response_bytes
            .saturating_add(MAX_HEADER_BYTES)
            .saturating_add(4096);
        let mut stdout = Vec::new();
        if let Some(pipe) = child.stdout.take() {
            use std::io::Read;
            let read = pipe
                .take(stdout_limit.saturating_add(1) as u64)
                .read_to_end(&mut stdout);
            if read.is_err() || stdout.len() > stdout_limit {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "response exceeds the {max_response_bytes} byte limit"
                ));
            }
        }
        let mut stderr = Vec::new();
        if let Some(pipe) = child.stderr.take() {
            use std::io::Read;
            let _ = pipe.take(4096).read_to_end(&mut stderr);
        }
        let status = child
            .wait()
            .map_err(|e| format!("failed to run curl: {}", sanitize_message(&e.to_string())))?;
        if !status.success() {
            return Err(match status.code() {
                Some(6) => "could not resolve the source host".to_string(),
                Some(7) => "could not connect to the source".to_string(),
                Some(28) => format!("timed out after {total_timeout_secs}s"),
                Some(47) => "source tried to redirect; redirects are not followed".to_string(),
                Some(60) => "TLS certificate verification failed".to_string(),
                Some(63) => {
                    format!("response exceeds the {max_response_bytes} byte limit")
                }
                _ => {
                    let stderr = sanitize_message(&String::from_utf8_lossy(&stderr));
                    if stderr.is_empty() {
                        "curl failed without an error message".to_string()
                    } else {
                        stderr
                    }
                }
            });
        }
        parse_http_response(&stdout, max_response_bytes)
    }
}

/// The production fetcher behind a boxed transport, so the engine can
/// swap in a mock in tests. Built directly from the default bounds
/// (valid by construction, asserted in tests) instead of through the
/// fallible constructor, so engine startup can never panic on it.
pub fn boxed_curl_fetcher() -> AsnFetcher<Box<dyn HttpTransport + Send>> {
    AsnFetcher {
        transport: Box::new(CurlTransport),
        config: FetchConfig::default(),
        cache: HashMap::new(),
        source_blocked: HashMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    const FIXTURE: &str = r#"{"data":{"prefixes":[
        {"prefix":"1.1.1.0/24","timelines":[]},
        {"prefix":"2606:4700::/32","timelines":[]}]}}"#;

    /// Local mock transport: canned responses, call counting, no network.
    struct MockTransport {
        responses: RefCell<VecDeque<Result<HttpResponse, String>>>,
        calls: Cell<usize>,
        last_url: RefCell<String>,
        urls: RefCell<Vec<String>>,
    }

    impl MockTransport {
        fn new(responses: Vec<Result<HttpResponse, String>>) -> Self {
            Self {
                responses: RefCell::new(responses.into()),
                calls: Cell::new(0),
                last_url: RefCell::new(String::new()),
                urls: RefCell::new(Vec::new()),
            }
        }
    }

    impl HttpTransport for MockTransport {
        fn get(
            &self,
            url: &str,
            _connect_timeout_secs: u64,
            _total_timeout_secs: u64,
            _max_response_bytes: usize,
        ) -> Result<HttpResponse, String> {
            self.calls.set(self.calls.get() + 1);
            *self.last_url.borrow_mut() = url.to_string();
            self.urls.borrow_mut().push(url.to_string());
            self.responses
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Err("mock ran out of responses".to_string()))
        }
    }

    fn ok(body: &str) -> Result<HttpResponse, String> {
        Ok(HttpResponse {
            status: 200,
            retry_after_secs: None,
            rate_limit_reset_unix: None,
            body: body.as_bytes().to_vec(),
        })
    }

    fn status(code: u16, retry_after_secs: Option<u64>) -> Result<HttpResponse, String> {
        Ok(HttpResponse {
            status: code,
            retry_after_secs,
            rate_limit_reset_unix: None,
            body: Vec::new(),
        })
    }

    fn fetcher(
        responses: Vec<Result<HttpResponse, String>>,
        config: FetchConfig,
    ) -> AsnFetcher<MockTransport> {
        AsnFetcher::new(MockTransport::new(responses), config).unwrap()
    }

    #[test]
    fn fetches_parses_and_serves_from_cache() {
        let mut client = fetcher(vec![ok(FIXTURE), ok(FIXTURE)], FetchConfig::default());
        let first = client.fetch(13335, 1_000, false).unwrap();
        assert!(!first.from_cache);
        assert_eq!(first.prefixes.len(), 2);
        assert_eq!(first.fetched_at_unix, 1_000);
        let url = client.transport.last_url.borrow().clone();
        assert!(url.starts_with("https://stat.ripe.net/"), "{url}");
        assert!(url.contains("resource=AS13335"), "{url}");
        assert!(url.contains("sourceapp=OpenROS-Rust"), "{url}");

        let cached = client.fetch(13335, 1_010, false).unwrap();
        assert!(cached.from_cache);
        assert_eq!(cached.prefixes, first.prefixes);
        assert_eq!(client.transport.calls.get(), 1);

        // A forced refresh after the local minimum interval refetches.
        let forced = client.fetch(13335, 1_061, true).unwrap();
        assert!(!forced.from_cache);
        assert_eq!(client.transport.calls.get(), 2);
    }

    #[test]
    fn rate_limit_429_warns_and_blocks_locally_until_retry_after() {
        let mut client = fetcher(
            vec![status(429, Some(120)), ok(FIXTURE)],
            FetchConfig::default(),
        );
        let failure = client.fetch(13335, 1_000, false).unwrap_err();
        assert!(failure.is_rate_limited());
        assert_eq!(failure.retry_after_secs, Some(120));
        let warning = failure.warning();
        assert!(warning.contains("ripestat"), "{warning}");
        assert!(warning.contains("429"), "{warning}");
        assert!(warning.contains("rate limited"), "{warning}");
        assert!(warning.contains("120s"), "{warning}");

        // Even a forced refresh must not hammer a rate-limited source.
        let blocked = client.fetch(13335, 1_030, true).unwrap_err();
        assert!(blocked.is_rate_limited());
        assert_eq!(blocked.retry_after_secs, Some(90));
        assert_eq!(client.transport.calls.get(), 1);

        let recovered = client.fetch(13335, 1_121, false).unwrap();
        assert_eq!(recovered.prefixes.len(), 2);
        assert_eq!(client.transport.calls.get(), 2);
    }

    #[test]
    fn bad_bodies_fail_closed_and_do_not_poison_the_cache() {
        let config = FetchConfig {
            max_response_bytes: 1024,
            min_fetch_interval_secs: 0,
            ..FetchConfig::default()
        };
        let oversized = "x".repeat(2048);
        let mut client = fetcher(
            vec![
                ok(&oversized),
                Ok(HttpResponse {
                    status: 200,
                    retry_after_secs: None,
                    rate_limit_reset_unix: None,
                    body: vec![0xff, 0xfe],
                }),
                ok("not json"),
                ok(r#"{"data":{"prefixes":[]}}"#),
                ok(r#"{"data":{"prefixes":[{"prefix":"0.0.0.0/0"}]}}"#),
                ok(FIXTURE),
            ],
            config,
        );
        for attempt in 0..5 {
            let failure = client.fetch(13335, 1_000 + attempt, false).unwrap_err();
            assert_eq!(failure.source, PrefixSource::Ripestat, "{failure:?}");
        }
        let recovered = client.fetch(13335, 2_000, false).unwrap();
        assert_eq!(recovered.prefixes.len(), 2);
    }

    #[test]
    fn transport_and_http_errors_become_fetch_failures() {
        let config = FetchConfig {
            min_fetch_interval_secs: 0,
            ..FetchConfig::default()
        };
        let mut client = fetcher(
            vec![Err("timed out after 30s".to_string()), status(503, None)],
            config,
        );
        let failure = client.fetch(13335, 1_000, false).unwrap_err();
        assert_eq!(failure.status, None);
        assert!(
            failure.warning().contains("timed out"),
            "{}",
            failure.warning()
        );
        let failure = client.fetch(13335, 1_001, false).unwrap_err();
        assert_eq!(failure.status, Some(503));
        assert!(!failure.is_rate_limited());
        // AS0 is rejected before any network call.
        assert!(client.fetch(0, 1_002, false).is_err());
        assert_eq!(client.transport.calls.get(), 2);
    }

    #[test]
    fn cache_is_bounded_and_evicts_the_oldest_asn() {
        let config = FetchConfig {
            min_fetch_interval_secs: 0,
            max_cached_asns: 2,
            ..FetchConfig::default()
        };
        let mut client = fetcher(
            vec![ok(FIXTURE), ok(FIXTURE), ok(FIXTURE), ok(FIXTURE)],
            config,
        );
        client.fetch(111, 1_000, false).unwrap();
        client.fetch(222, 1_001, false).unwrap();
        client.fetch(333, 1_002, false).unwrap();
        // 111 was evicted, so it is fetched again instead of served.
        let again = client.fetch(111, 1_003, false).unwrap();
        assert!(!again.from_cache);
        assert_eq!(client.transport.calls.get(), 4);
    }

    #[test]
    fn config_rejects_unbounded_or_inverted_bounds() {
        let mock = || MockTransport::new(Vec::new());
        assert!(
            AsnFetcher::new(
                mock(),
                FetchConfig {
                    connect_timeout_secs: 0,
                    ..FetchConfig::default()
                }
            )
            .is_err()
        );
        assert!(
            AsnFetcher::new(
                mock(),
                FetchConfig {
                    connect_timeout_secs: 20,
                    total_timeout_secs: 10,
                    ..FetchConfig::default()
                }
            )
            .is_err()
        );
        assert!(
            AsnFetcher::new(
                mock(),
                FetchConfig {
                    max_response_bytes: MAX_RESPONSE_BYTES + 1,
                    ..FetchConfig::default()
                }
            )
            .is_err()
        );
        assert!(AsnFetcher::new(mock(), FetchConfig::default()).is_ok());
    }

    #[test]
    fn parses_status_line_and_retry_after_from_raw_response() {
        let raw = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\n\
                    Content-Type: application/json\r\n\r\n{}";
        let response = parse_http_response(raw, 1024).unwrap();
        assert_eq!(response.status, 429);
        assert_eq!(response.retry_after_secs, Some(120));
        assert_eq!(response.body, b"{}");

        let raw = b"HTTP/2 200 \r\nretry-after: Wed, 21 Oct 2026 07:28:00 GMT\r\n\r\nok";
        let response = parse_http_response(raw, 1024).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.retry_after_secs, None);

        let raw = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 999999999\r\n\r\n";
        let response = parse_http_response(raw, 1024).unwrap();
        assert_eq!(response.retry_after_secs, Some(MAX_RETRY_AFTER_SECS));

        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nok";
        let response = parse_http_response(raw, 1024).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");

        assert!(parse_http_response(b"garbage\r\n\r\nbody", 1024).is_err());
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nno terminator", 1024).is_err());
        let big_header = format!("HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n", "a".repeat(70_000));
        assert!(parse_http_response(big_header.as_bytes(), MAX_RESPONSE_BYTES).is_err());
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\n\r\n12345", 4).is_err());
    }

    #[test]
    fn curl_args_are_hardened_and_bounded() {
        let args = build_curl_args("https://stat.ripe.net/x?resource=AS13335", 10, 30, 4096);
        let joined = args.join(" ");
        assert!(joined.contains("--proto =https"), "{joined}");
        assert!(joined.contains("--proto-redir =https"), "{joined}");
        assert!(joined.contains("--max-redirs 0"), "{joined}");
        assert!(joined.contains("--connect-timeout 10"), "{joined}");
        assert!(joined.contains("--max-time 30"), "{joined}");
        assert!(joined.contains("--max-filesize 4096"), "{joined}");
        assert!(joined.contains("User-Agent: OpenROS-Rust/"), "{joined}");
        assert!(
            !args.iter().any(|arg| arg == "-k" || arg == "-L"),
            "{joined}"
        );
        assert_eq!(args.first().map(String::as_str), Some("-q"));
        assert_eq!(
            args.last().map(String::as_str),
            Some("https://stat.ripe.net/x?resource=AS13335")
        );
    }
    fn ipctl_page(prefixes: &[String], total: u64) -> Result<HttpResponse, String> {
        let items: Vec<String> = prefixes
            .iter()
            .map(|p| format!("{{\"prefix\":\"{p}\"}}"))
            .collect();
        ok(&format!(
            "{{\"prefixes\":[{}],\"pagination\":{{\"total\":{total},\"limit\":1000,\"offset\":0}}}}",
            items.join(",")
        ))
    }

    fn asn_ipinfo(prefixes: &[&str]) -> Result<HttpResponse, String> {
        let items: Vec<String> = prefixes.iter().map(|p| format!("\"{p}\"")).collect();
        ok(&format!(
            "{{\"name\":\"AS13335\",\"type\":\"list\",\"list\":[{}]}}",
            items.join(",")
        ))
    }

    #[test]
    fn ipctl_paginates_until_total_and_caches_per_source() {
        let page1: Vec<String> = (0..1000)
            .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
            .collect();
        let page2 = vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()];
        let mut client = fetcher(
            vec![
                ipctl_page(&page1, 1002),
                ipctl_page(&page2, 1002),
                ok(FIXTURE),
            ],
            FetchConfig::default(),
        );
        let outcome = client
            .fetch_source(PrefixSource::Ipctl, 13335, 1_000, false)
            .unwrap();
        assert_eq!(outcome.source, PrefixSource::Ipctl);
        assert_eq!(outcome.prefixes.len(), 1002);
        let urls = client.transport.urls.borrow().clone();
        assert_eq!(urls.len(), 2);
        assert!(
            urls[0].starts_with("https://api.ipctl.io/v1/asn/13335/prefixes?"),
            "{urls:?}"
        );
        assert!(urls[0].contains("limit=1000&offset=0"), "{urls:?}");
        assert!(urls[1].contains("offset=1000"), "{urls:?}");

        // Cache is per source: ipctl is served locally, RIPEstat is not
        // served the ipctl result and goes to the network.
        let cached = client
            .fetch_source(PrefixSource::Ipctl, 13335, 1_010, false)
            .unwrap();
        assert!(cached.from_cache);
        assert_eq!(client.transport.calls.get(), 2);
        let ripe = client.fetch(13335, 1_010, false).unwrap();
        assert_eq!(ripe.source, PrefixSource::Ripestat);
        assert_eq!(ripe.prefixes.len(), 2);
        assert_eq!(client.transport.calls.get(), 3);
    }

    #[test]
    fn asn_ipinfo_fetches_and_unsupported_sources_are_rejected() {
        let mut client = fetcher(
            vec![asn_ipinfo(&["1.1.1.0/24", "2606:4700::/32"])],
            FetchConfig::default(),
        );
        let outcome = client
            .fetch_source(PrefixSource::AsnIpinfoApp, 13335, 1_000, false)
            .unwrap();
        assert_eq!(outcome.source, PrefixSource::AsnIpinfoApp);
        assert_eq!(outcome.prefixes.len(), 2);
        let url = client.transport.last_url.borrow().clone();
        assert_eq!(url, "https://asn.ipinfo.app/api/json/list/AS13335");
        for source in [
            PrefixSource::Irr,
            PrefixSource::BgpTools,
            PrefixSource::IpToAsn,
            PrefixSource::CloudflareRadar,
        ] {
            let failure = client
                .fetch_source(source, 13335, 1_001, false)
                .unwrap_err();
            assert_eq!(failure.source, source);
            assert!(
                failure.warning().contains("no fetch client"),
                "{}",
                failure.warning()
            );
        }
        assert_eq!(
            client.transport.calls.get(),
            1,
            "no network for unsupported"
        );
    }

    #[test]
    fn auto_chain_falls_back_with_a_warning_per_failed_source() {
        let mut client = fetcher(
            vec![
                status(429, Some(120)),
                status(503, None),
                asn_ipinfo(&["1.1.1.0/24"]),
            ],
            FetchConfig::default(),
        );
        let outcome = client
            .fetch_chain(SourceSelection::Auto, 13335, 1_000, false)
            .unwrap();
        assert_eq!(outcome.source, PrefixSource::AsnIpinfoApp);
        assert_eq!(outcome.warnings.len(), 2);
        assert!(outcome.warnings[0].warning().contains("ripestat"));
        assert!(outcome.warnings[0].warning().contains("rate limited"));
        assert!(outcome.warnings[0].warning().contains("120s"));
        assert!(outcome.warnings[1].warning().contains("ipctl"));
        assert!(outcome.warnings[1].warning().contains("503"));
        assert_eq!(client.transport.calls.get(), 3);

        // Per-source guards: ripestat/ipctl stay blocked locally while
        // the asn-ipinfo cache answers; no new network calls.
        let again = client
            .fetch_chain(SourceSelection::Auto, 13335, 1_010, false)
            .unwrap();
        assert_eq!(again.source, PrefixSource::AsnIpinfoApp);
        assert!(again.from_cache);
        assert_eq!(again.warnings.len(), 2);
        assert_eq!(client.transport.calls.get(), 3);
    }

    #[test]
    fn auto_chain_all_fail_is_fail_closed_and_honours_rate_limit_reset() {
        let ipctl_429 = Ok(HttpResponse {
            status: 429,
            retry_after_secs: None,
            rate_limit_reset_unix: Some(1_000 + 3600),
            body: Vec::new(),
        });
        let mut client = fetcher(
            vec![status(429, Some(120)), ipctl_429, status(500, None)],
            FetchConfig::default(),
        );
        let failures = client
            .fetch_chain(SourceSelection::Auto, 13335, 1_000, false)
            .unwrap_err();
        assert_eq!(failures.len(), 3);
        assert_eq!(failures[0].source, PrefixSource::Ripestat);
        assert_eq!(failures[1].source, PrefixSource::Ipctl);
        assert!(failures[1].is_rate_limited());
        assert_eq!(
            failures[1].retry_after_secs,
            Some(3600),
            "X-RateLimit-Reset"
        );
        assert_eq!(failures[2].source, PrefixSource::AsnIpinfoApp);
        assert_eq!(client.transport.calls.get(), 3);

        // Every source is locally blocked now: a forced retry must not
        // touch the network at all.
        let failures = client
            .fetch_chain(SourceSelection::Auto, 13335, 1_010, true)
            .unwrap_err();
        assert_eq!(failures.len(), 3);
        assert_eq!(client.transport.calls.get(), 3);
    }

    #[test]
    fn ipctl_pagination_inconsistencies_fail_closed() {
        let full: Vec<String> = (0..1000)
            .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
            .collect();
        // Second page empty while total says more remain: no partial set.
        let mut client = fetcher(
            vec![ipctl_page(&full, 2000), ipctl_page(&[], 2000)],
            FetchConfig::default(),
        );
        assert!(
            client
                .fetch_source(PrefixSource::Ipctl, 13335, 1_000, false)
                .is_err()
        );
        // Total shrinks between pages.
        let mut client = fetcher(
            vec![ipctl_page(&full, 2000), ipctl_page(&full[..2], 1002)],
            FetchConfig::default(),
        );
        assert!(
            client
                .fetch_source(PrefixSource::Ipctl, 13335, 1_000, false)
                .is_err()
        );
        // Absurd total is rejected from the first page alone.
        let mut client = fetcher(vec![ipctl_page(&full, 9_999_999)], FetchConfig::default());
        assert!(
            client
                .fetch_source(PrefixSource::Ipctl, 13335, 1_000, false)
                .is_err()
        );
        assert_eq!(client.transport.calls.get(), 1);
        // A full page without a total cannot prove completeness.
        let no_total = ok(&format!(
            "{{\"prefixes\":[{}]}}",
            full.iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(",")
        ));
        let mut client = fetcher(vec![no_total], FetchConfig::default());
        assert!(
            client
                .fetch_source(PrefixSource::Ipctl, 13335, 1_000, false)
                .is_err()
        );
    }

    #[test]
    fn rate_limit_blocks_the_whole_source_not_other_sources() {
        let mut client = fetcher(
            vec![status(429, Some(600)), asn_ipinfo(&["1.1.1.0/24"])],
            FetchConfig::default(),
        );
        assert!(
            client
                .fetch_source(PrefixSource::Ipctl, 111, 1_000, false)
                .is_err()
        );
        // The anonymous limit is per client IP, so another ASN must not
        // hammer ipctl either...
        let blocked = client
            .fetch_source(PrefixSource::Ipctl, 222, 1_010, true)
            .unwrap_err();
        assert!(blocked.is_rate_limited());
        assert_eq!(client.transport.calls.get(), 1);
        // ...but a different source is unaffected.
        let outcome = client
            .fetch_source(PrefixSource::AsnIpinfoApp, 222, 1_010, false)
            .unwrap();
        assert_eq!(outcome.prefixes.len(), 1);
        assert_eq!(client.transport.calls.get(), 2);
    }

    #[test]
    fn parses_rate_limit_reset_header() {
        let raw = b"HTTP/1.1 429 Too Many Requests\r\nX-RateLimit-Limit: 250\r\n\
                    X-RateLimit-Reset: 1893456000\r\n\r\n{}";
        let response = parse_http_response(raw, 1024).unwrap();
        assert_eq!(response.status, 429);
        assert_eq!(response.rate_limit_reset_unix, Some(1_893_456_000));
    }

    #[test]
    fn transport_url_host_allowlist_is_exact() {
        for url in [
            "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335",
            "https://api.ipctl.io/v1/asn/13335/prefixes?limit=1000&offset=0",
            "https://asn.ipinfo.app/api/json/list/AS13335",
        ] {
            assert!(url_host_allowed(url), "{url}");
        }
        for url in [
            "http://stat.ripe.net/data/announced-prefixes/data.json",
            "https://stat.ripe.net.evil.example/data",
            "https://evil.example/stat.ripe.net",
            "https://stat.ripe.net@evil.example/data",
            "https://user:pass@api.ipctl.io/v1/asn/13335/prefixes",
            "https://api.ipctl.io:8443/v1/asn/13335/prefixes",
            "https://127.0.0.1/admin",
            "https://[::1]/admin",
            "file:///etc/passwd",
            "https://stat.ripe.net\u{7f}/data",
        ] {
            assert!(!url_host_allowed(url), "{url}");
        }
    }
}
