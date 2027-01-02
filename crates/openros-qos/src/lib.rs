//! RouterOS QoS (`/queue simple`, `/queue tree`, `/queue type`) to Linux `tc` translator
//! and live dataplane applier.
//!
//! - Built-in RouterOS 7 default queue types (`default`, `default-small`, `ethernet-default`,
//!   `wireless-default`, `synchronous-default`, `hotspot-default`, `pcq-upload-default`,
//!   `pcq-download-default`, `only-hardware-queue`, `multi-queue-ethernet-default`,
//!   `fq-codel-default`, `cake-default`).
//! - Parses RouterOS bitrates (`500k`, `10M`, `1G`, `10M/50M` upload/download).
//! - Generates and applies Linux `tc` HTB + leaf qdiscs + `u32`/`fw` traffic filters so
//!   bandwidth shaping actually enforces upload/download limits on routed interfaces.
//! - Reads live `tc -s class show` byte/packet/drop/rate counters for WinBox 4 & CLI.

use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QueueKind {
    Bfifo,
    Pfifo,
    Red,
    Sfq,
    Pcq,
    MqPfifo,
    None,
    Codel,
    FqCodel,
    Cake,
}

impl QueueKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bfifo" => Some(Self::Bfifo),
            "pfifo" => Some(Self::Pfifo),
            "red" => Some(Self::Red),
            "sfq" => Some(Self::Sfq),
            "pcq" => Some(Self::Pcq),
            "mq-pfifo" | "mq pfifo" => Some(Self::MqPfifo),
            "none" => Some(Self::None),
            "codel" => Some(Self::Codel),
            "fq-codel" | "fq codel" | "fq_codel" => Some(Self::FqCodel),
            "cake" => Some(Self::Cake),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bfifo => "bfifo",
            Self::Pfifo => "pfifo",
            Self::Red => "red",
            Self::Sfq => "sfq",
            Self::Pcq => "pcq",
            Self::MqPfifo => "mq-pfifo",
            Self::None => "none",
            Self::Codel => "codel",
            Self::FqCodel => "fq-codel",
            Self::Cake => "cake",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueType {
    pub name: String,
    pub kind: QueueKind,
    #[serde(default)]
    pub cake_diffserv: String,
    #[serde(default)]
    pub cake_flowmode: String,
    #[serde(default)]
    pub cake_rtt: String,
    #[serde(default)]
    pub fq_codel_quantum: Option<u32>,
    #[serde(default)]
    pub pfifo_limit: Option<u32>,
    #[serde(default)]
    pub bfifo_limit: Option<u32>,
    #[serde(default)]
    pub sfq_perturb: Option<u32>,
    #[serde(default)]
    pub sfq_allot: Option<u32>,
    #[serde(default)]
    pub is_builtin: bool,
}

impl QueueType {
    fn builtin(name: &str, kind: QueueKind, pfifo_limit: Option<u32>) -> Self {
        Self {
            name: name.into(),
            kind,
            cake_diffserv: String::new(),
            cake_flowmode: String::new(),
            cake_rtt: String::new(),
            fq_codel_quantum: None,
            pfifo_limit,
            bfifo_limit: None,
            sfq_perturb: None,
            sfq_allot: None,
            is_builtin: true,
        }
    }
}

/// Built-in default RouterOS 7 queue types (always present on a fresh router).
pub fn default_queue_types() -> Vec<QueueType> {
    vec![
        QueueType::builtin("default", QueueKind::Pfifo, Some(50)),
        QueueType::builtin("ethernet-default", QueueKind::Pfifo, Some(50)),
        QueueType::builtin("wireless-default", QueueKind::Sfq, None),
        QueueType::builtin("synchronous-default", QueueKind::Red, None),
        QueueType::builtin("hotspot-default", QueueKind::Sfq, None),
        QueueType::builtin("pcq-upload-default", QueueKind::Pcq, None),
        QueueType::builtin("pcq-download-default", QueueKind::Pcq, None),
        QueueType::builtin("only-hardware-queue", QueueKind::None, None),
        QueueType::builtin("multi-queue-ethernet-default", QueueKind::MqPfifo, Some(50)),
        // OR-78: Use fq_codel for `default-small` instead of tiny `pfifo 10` which starves TCP throughput.
        QueueType::builtin("default-small", QueueKind::FqCodel, None),
        QueueType::builtin("fq-codel-default", QueueKind::FqCodel, None),
        QueueType::builtin("cake-default", QueueKind::Cake, None),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleQueue {
    pub name: String,
    pub target: String,
    #[serde(default)]
    pub dst: String,
    pub max_limit: String, // "upload/download" e.g. "10M/50M"
    #[serde(default)]
    pub limit_at: String,
    /// RouterOS burst properties, `"upload/download"` pairs (empty = unset).
    #[serde(default)]
    pub burst_limit: String,
    #[serde(default)]
    pub burst_threshold: String,
    #[serde(default)]
    pub burst_time: String,
    #[serde(default = "default_prio")]
    pub priority: u8,
    /// Download half of RouterOS `priority=upload/download`;
    /// 0 = same as `priority` (single value given).
    #[serde(default)]
    pub priority_down: u8,
    #[serde(default)]
    pub queue_type: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeQueue {
    pub name: String,
    pub parent: String,
    pub packet_mark: String,
    pub max_limit: String,
    #[serde(default)]
    pub limit_at: String,
    /// RouterOS burst properties, single-direction values (empty = unset).
    #[serde(default)]
    pub burst_limit: String,
    #[serde(default)]
    pub burst_threshold: String,
    #[serde(default)]
    pub burst_time: String,
    #[serde(default = "default_prio")]
    pub priority: u8,
    #[serde(default)]
    pub queue_type: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcClassStats {
    pub bytes: u64,
    pub packets: u64,
    pub dropped: u64,
    pub rate_bps: u64,
    pub packet_rate: u64,
    pub queued_bytes: u64,
    pub queued_packets: u64,
}

fn default_prio() -> u8 {
    8
}

/// Parse a RouterOS bitrate (`0`, `500k`, `10M`, `1G`, or bare bps) into bits per second.
pub fn parse_rate_bps(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" || s.eq_ignore_ascii_case("unlimited") {
        return Ok(0);
    }
    let (num_s, mult) = match s.chars().last() {
        Some('k' | 'K') => (&s[..s.len() - 1], 1_000u64),
        Some('m' | 'M') => (&s[..s.len() - 1], 1_000_000u64),
        Some('g' | 'G') => (&s[..s.len() - 1], 1_000_000_000u64),
        _ => (s, 1u64),
    };
    let n: u64 = num_s
        .parse()
        .map_err(|_| format!("invalid QoS rate '{raw}'"))?;
    Ok(n.saturating_mul(mult))
}

/// Format bits-per-second into compact RouterOS notation (`0`, `500k`, `10M`, `1G`).
pub fn format_rate_bps(bps: u64) -> String {
    if bps == 0 {
        "0".into()
    } else if bps.is_multiple_of(1_000_000_000) {
        format!("{}G", bps / 1_000_000_000)
    } else if bps.is_multiple_of(1_000_000) {
        format!("{}M", bps / 1_000_000)
    } else if bps.is_multiple_of(1_000) {
        format!("{}k", bps / 1_000)
    } else {
        bps.to_string()
    }
}

/// Parse `"upload/download"` rate string into `(upload_bps, download_bps)`.
/// A single value applies to both directions, as RouterOS paired
/// properties do (`max-limit=10M` limits upload and download alike).
pub fn parse_up_down_bps(raw: &str) -> Result<(u64, u64), String> {
    if let Some((up, down)) = raw.split_once('/') {
        Ok((parse_rate_bps(up)?, parse_rate_bps(down)?))
    } else {
        let bps = parse_rate_bps(raw)?;
        Ok((bps, bps))
    }
}

/// RouterOS queue burst for one direction: while the average rate over
/// `time_secs` stays below `threshold_bps`, traffic may reach `limit_bps`
/// instead of `max-limit` (see the RouterOS "Queue Burst" manual page; the
/// longest possible burst lasts `threshold * time / limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Burst {
    pub limit_bps: u64,
    pub threshold_bps: u64,
    pub time_secs: u64,
}

impl Burst {
    /// Token-bucket size (bytes) that reproduces the RouterOS burst volume
    /// on the Linux HTB token bucket described at `push_class_and_leaf`:
    /// RouterOS lets `threshold * time` bits through during the longest
    /// burst, of which the bucket must supply the part above `max-limit`,
    /// i.e. `threshold * time * (limit - max) / limit` bits. The bucket
    /// refills at `max-limit`, so sustained traffic settles at `max-limit`
    /// and cannot re-burst until usage drops, matching RouterOS for
    /// `threshold <= max-limit`. Capped so extreme `burst-time` values
    /// cannot produce an unbounded kernel queue.
    pub fn bucket_bytes(&self, max_bps: u64) -> u64 {
        let bits = (self.threshold_bps as u128)
            * (self.time_secs as u128)
            * (self.limit_bps.saturating_sub(max_bps) as u128)
            / (self.limit_bps.max(1) as u128);
        ((bits / 8) as u64).clamp(4_096, 64 * 1024 * 1024)
    }
}

/// Parse a RouterOS burst-time value (`10`, `10s`, `2m`, `1h`, `00:00:10`)
/// into seconds. Empty means unset (0).
pub fn parse_burst_time_secs(raw: &str) -> Result<u64, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(0);
    }
    if t.contains(':') {
        let mut secs: u64 = 0;
        for part in t.split(':') {
            let n: u64 = part
                .parse()
                .map_err(|_| format!("invalid burst-time '{raw}'"))?;
            secs = secs
                .checked_mul(60)
                .and_then(|v| v.checked_add(n))
                .ok_or_else(|| format!("invalid burst-time '{raw}'"))?;
        }
        return Ok(secs);
    }
    let (num, mult) = match t.chars().last() {
        Some('s' | 'S') => (&t[..t.len() - 1], 1u64),
        Some('m' | 'M') => (&t[..t.len() - 1], 60),
        Some('h' | 'H') => (&t[..t.len() - 1], 3600),
        _ => (t, 1),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid burst-time '{raw}'"))?;
    Ok(n.saturating_mul(mult))
}

/// Parse `"upload/download"` burst-time into `(upload_secs, download_secs)`.
pub fn parse_burst_time_pair(raw: &str) -> Result<(u64, u64), String> {
    if let Some((up, down)) = raw.split_once('/') {
        Ok((parse_burst_time_secs(up)?, parse_burst_time_secs(down)?))
    } else {
        Ok((parse_burst_time_secs(raw)?, 0))
    }
}

/// Validate one direction of burst configuration against its `max-limit`.
/// Returns `Ok(None)` when burst is unset (`burst-limit` 0/empty).
/// Unsupported combinations are refused instead of silently mis-shaped:
/// a burst needs a non-zero `max-limit` below `burst-limit`, a non-zero
/// `burst-threshold` no higher than `max-limit` (a higher threshold would
/// re-burst under sustained load and average above `max-limit`, which the
/// token-bucket mapping cannot reproduce), and a non-zero `burst-time`
/// (RouterOS likewise refuses `burst-limit` without `burst-time`).
pub fn validate_burst_direction(
    max_bps: u64,
    limit_bps: u64,
    threshold_bps: u64,
    time_secs: u64,
    direction: &str,
) -> Result<Option<Burst>, String> {
    if limit_bps == 0 {
        return Ok(None);
    }
    let dir = if direction.is_empty() {
        String::new()
    } else {
        format!(" ({direction})")
    };
    if max_bps == 0 {
        return Err(format!("burst-limit requires a non-zero max-limit{dir}"));
    }
    if limit_bps <= max_bps {
        return Err(format!("burst-limit must be greater than max-limit{dir}"));
    }
    if threshold_bps == 0 {
        return Err(format!(
            "burst-limit requires a non-zero burst-threshold{dir}"
        ));
    }
    if threshold_bps > max_bps {
        return Err(format!(
            "burst-threshold must not exceed max-limit{dir}: a higher threshold would average above max-limit under sustained load, which this backend cannot reproduce"
        ));
    }
    if time_secs == 0 {
        return Err(format!("burst-limit requires a non-zero burst-time{dir}"));
    }
    Ok(Some(Burst {
        limit_bps,
        threshold_bps,
        time_secs,
    }))
}

/// Validate a simple queue's burst properties; returns `(upload, download)`.
pub fn simple_queue_burst(
    max_limit: &str,
    burst_limit: &str,
    burst_threshold: &str,
    burst_time: &str,
) -> Result<(Option<Burst>, Option<Burst>), String> {
    let (max_up, max_down) = parse_up_down_bps(max_limit)?;
    let (lim_up, lim_down) = parse_up_down_bps(burst_limit)?;
    let (thr_up, thr_down) = parse_up_down_bps(burst_threshold)?;
    let (time_up, time_down) = parse_burst_time_pair(burst_time)?;
    Ok((
        validate_burst_direction(max_up, lim_up, thr_up, time_up, "upload")?,
        validate_burst_direction(max_down, lim_down, thr_down, time_down, "download")?,
    ))
}

/// Validate a queue tree entry's burst properties (single direction).
pub fn tree_queue_burst(
    max_limit: &str,
    burst_limit: &str,
    burst_threshold: &str,
    burst_time: &str,
) -> Result<Option<Burst>, String> {
    validate_burst_direction(
        parse_rate_bps(max_limit)?,
        parse_rate_bps(burst_limit)?,
        parse_rate_bps(burst_threshold)?,
        parse_burst_time_secs(burst_time)?,
        "",
    )
}

/// Emit one HTB class plus its leaf qdisc. Without burst this is exactly the
/// historical `rate = limit-at|max-limit, ceil = max-limit` class.
///
/// With burst, a plain `ceil = burst-limit` class would sustain the ceiling
/// forever (HTB borrowing), and the shipped kernel has no `sch_tbf`, so the
/// burst token bucket is built from two HTB levels: an intermediate parent
/// class with `rate = ceil = max-limit` and `burst`/`cburst` buckets summing
/// to [`Burst::bucket_bytes`], and the queue's own class below it with
/// `ceil = burst-limit`. While the parent buckets hold tokens the child may
/// borrow up to `burst-limit`; once they drain (net rate
/// `burst-limit - max-limit`) the parent turns red and the child settles at
/// its `rate`, refilling the buckets whenever usage drops below
/// `max-limit`. The configured leaf qdisc (fq_codel, sfq, ...) stays under
/// the queue class so queue-type behaviour is preserved. The parent class
/// minor ID comes from its own reserved range (see `burst_parent_class_id`),
/// outside the simple/tree ranges, so per-queue statistics keep reading the
/// queue class itself.
#[allow(clippy::too_many_arguments)]
fn push_class_and_leaf(
    lines: &mut Vec<String>,
    iface: &str,
    parent_class: &str,
    cid: u16,
    priority: u8,
    guaranteed_bps: u64,
    max_bps: u64,
    burst: Option<Burst>,
    leaf: &str,
) {
    match burst {
        None => {
            lines.push(format!(
                "class replace dev {iface} parent {parent_class} classid 7100:{cid:x} htb rate {guaranteed_bps}bit ceil {max_bps}bit prio {priority}"
            ));
            lines.push(format!(
                "qdisc replace dev {iface} parent 7100:{cid:x} handle {cid:x}: {leaf}"
            ));
        }
        Some(b) => {
            let bucket = b.bucket_bytes(max_bps);
            let parent_cid = burst_parent_class_id(cid);
            lines.push(format!(
                "class replace dev {iface} parent {parent_class} classid 7100:{parent_cid:x} htb rate {max_bps}bit ceil {max_bps}bit burst {} cburst {} prio {priority}",
                bucket / 2,
                bucket - bucket / 2
            ));
            lines.push(format!(
                "class replace dev {iface} parent 7100:{parent_cid:x} classid 7100:{cid:x} htb rate {guaranteed_bps}bit ceil {}bit prio {priority}",
                b.limit_bps
            ));
            lines.push(format!(
                "qdisc replace dev {iface} parent 7100:{cid:x} handle {cid:x}: {leaf}"
            ));
        }
    }
}

/// Reserved HTB class minor-ID ranges. The ranges must stay disjoint:
/// with the old layout (simple `0x10 + idx*2`, tree `0x400 + idx`, burst
/// parent `cid + 0x2000`) simple queue 504 landed on the first tree class
/// and burst parents landed on later queue classes, so `tc class replace`
/// silently overwrote another queue's shaping on ordinary per-client ISP
/// setups. Each range now holds 8192 queues (simple queues use two IDs
/// each, download + upload, and one burst parent per direction).
const MAX_SIMPLE_QUEUES: usize = 8192;
const MAX_TREE_QUEUES: usize = 8192;
const SIMPLE_CLASS_BASE: u16 = 0x0010;
const TREE_CLASS_BASE: u16 = 0x4010;
const SIMPLE_BURST_PARENT_BASE: u16 = 0x8010;
const TREE_BURST_PARENT_BASE: u16 = 0xc010;

/// Deterministic HTB class minor IDs for Simple Queues (`0x10 + idx*2` download, `+1` upload).
/// Indexes past the reserved range clamp to the last queue instead of
/// truncating/saturating into another range; `render_tc_batch` rejects
/// configs past the range before anything is applied.
pub fn simple_queue_class_ids(idx: usize) -> (u16, u16) {
    let idx = idx.min(MAX_SIMPLE_QUEUES - 1) as u16;
    let base = SIMPLE_CLASS_BASE + idx * 2;
    (base, base + 1)
}

/// Deterministic HTB class minor ID for Queue Tree (`0x4010 + idx`).
pub fn tree_queue_class_id(idx: usize) -> u16 {
    TREE_CLASS_BASE + idx.min(MAX_TREE_QUEUES - 1) as u16
}

/// Burst token-bucket parent class ID for a queue class ID, from the
/// reserved burst ranges above the simple/tree ranges.
fn burst_parent_class_id(cid: u16) -> u16 {
    if cid < TREE_CLASS_BASE {
        SIMPLE_BURST_PARENT_BASE + (cid - SIMPLE_CLASS_BASE)
    } else {
        TREE_BURST_PARENT_BASE + (cid - TREE_CLASS_BASE)
    }
}

/// Render a leaf `tc qdisc` specification for a [`QueueType`].
pub fn render_leaf_qdisc(qt: &QueueType) -> String {
    match qt.kind {
        QueueKind::Cake => {
            let mut parts = vec!["cake".to_string()];
            if !qt.cake_diffserv.is_empty() {
                parts.push(qt.cake_diffserv.clone());
            } else {
                parts.push("diffserv3".into());
            }
            if !qt.cake_flowmode.is_empty() {
                parts.push(qt.cake_flowmode.clone());
            } else {
                parts.push("triple-isolate".into());
            }
            if !qt.cake_rtt.is_empty() {
                parts.push(format!("rtt {}", qt.cake_rtt));
            }
            parts.join(" ")
        }
        QueueKind::FqCodel => {
            let q = qt.fq_codel_quantum.unwrap_or(1514);
            format!("fq_codel quantum {q} ecn")
        }
        QueueKind::Codel => "fq_codel".to_string(),
        QueueKind::Sfq => format!("sfq perturb {}", qt.sfq_perturb.unwrap_or(5)),
        QueueKind::Pfifo | QueueKind::MqPfifo => {
            format!("pfifo limit {}", qt.pfifo_limit.unwrap_or(50))
        }
        QueueKind::Bfifo => format!("bfifo limit {}", qt.bfifo_limit.unwrap_or(15000)),
        QueueKind::Red => "fq_codel ecn".to_string(),
        QueueKind::Pcq => "fq_codel flows 1024".to_string(),
        QueueKind::None => "pfifo limit 1000".to_string(),
    }
}

fn normalize_cidr(raw: &str) -> Option<(String, bool)> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Some((ip_s, pfx_s)) = t.split_once('/') {
        if ip_s.parse::<std::net::Ipv4Addr>().is_ok() && pfx_s.parse::<u8>().is_ok_and(|p| p <= 32)
        {
            return Some((t.to_string(), false));
        }
        if ip_s.parse::<std::net::Ipv6Addr>().is_ok() && pfx_s.parse::<u8>().is_ok_and(|p| p <= 128)
        {
            return Some((t.to_string(), true));
        }
        return None;
    }
    if t.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some((format!("{t}/32"), false));
    }
    if t.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((format!("{t}/128"), true));
    }
    None
}

/// [D-07] Deterministic non-zero 32-bit FNV-1a fwmark matching `openros_firewall::mark_hash_u32`.
pub fn packet_mark_to_fwmark(mark: &str) -> u32 {
    if let Ok(n) = mark.trim().parse::<u32>()
        && n > 0
    {
        return n;
    }
    if let Some(hex) = mark.trim().strip_prefix("0x")
        && let Ok(n) = u32::from_str_radix(hex, 16)
        && n > 0
    {
        return n;
    }
    let mut h: u32 = 0x811c_9dc5;
    for b in mark.trim().as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 { 1 } else { h }
}

/// [D-05] Deterministic pre-NAT fwmark for Simple Queue upload shaping across masquerade.
pub fn simple_queue_upload_fwmark(idx: usize) -> u32 {
    0x7100_0000 | (simple_queue_class_ids(idx).1 as u32)
}

/// Render a `tc -batch -` script configuring HTB classes, leaf qdiscs, and `u32`/`fw` filters
/// on `iface` (note: callers should run `tc qdisc del dev <iface> root` beforehand).
pub fn render_tc_batch(
    iface: &str,
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<String, String> {
    if simple.len() > MAX_SIMPLE_QUEUES {
        return Err(format!(
            "too many simple queues: {} (max {MAX_SIMPLE_QUEUES})",
            simple.len()
        ));
    }
    if tree.len() > MAX_TREE_QUEUES {
        return Err(format!(
            "too many tree queues: {} (max {MAX_TREE_QUEUES})",
            tree.len()
        ));
    }
    let mut all_types = default_queue_types();
    for t in types {
        if let Some(slot) = all_types.iter_mut().find(|x| x.name == t.name) {
            *slot = t.clone();
        } else {
            all_types.push(t.clone());
        }
    }

    let mut lines = vec![
        format!("qdisc replace dev {iface} root handle 7100: htb default 1"),
        format!(
            "class replace dev {iface} parent 7100: classid 7100:1 htb rate 100gbit ceil 100gbit"
        ),
    ];

    let mut any_rule = false;
    let mut filter_prio = 10u16;

    for (idx, q) in simple.iter().enumerate() {
        if q.disabled {
            continue;
        }
        if !(1..=8).contains(&q.priority) {
            return Err(format!(
                "queue '{}' priority {} out of range (1..=8)",
                q.name, q.priority
            ));
        }
        let (up_bps, down_bps) = parse_up_down_bps(&q.max_limit)?;
        if up_bps == 0 && down_bps == 0 {
            continue;
        }
        let (lat_up, lat_down) = if q.limit_at.trim().is_empty() {
            (0, 0)
        } else {
            parse_up_down_bps(&q.limit_at).unwrap_or((0, 0))
        };
        let (burst_up, burst_down) = simple_queue_burst(
            &q.max_limit,
            &q.burst_limit,
            &q.burst_threshold,
            &q.burst_time,
        )
        .map_err(|e| format!("queue '{}': {e}", q.name))?;

        if q.priority_down != 0 && !(1..=8).contains(&q.priority_down) {
            return Err(format!(
                "queue '{}' download priority {} out of range (1..=8)",
                q.name, q.priority_down
            ));
        }
        let prio_down = if q.priority_down == 0 {
            q.priority
        } else {
            q.priority_down
        };
        let (cid_down, cid_up) = simple_queue_class_ids(idx);
        // RouterOS queue=upload-type/download-type; a single type is both.
        let (qtype_up, qtype_down) = match q.queue_type.split_once('/') {
            Some((up, down)) => (up.trim(), down.trim()),
            None => (q.queue_type.trim(), q.queue_type.trim()),
        };
        let leaf_for = |name: &str| {
            all_types
                .iter()
                .find(|t| t.name == name)
                .map(render_leaf_qdisc)
                .unwrap_or_else(|| "fq_codel ecn".to_string())
        };
        let leaf_up = leaf_for(qtype_up);
        let leaf_down = leaf_for(qtype_down);

        let targets: Vec<&str> = q
            .target
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let dst_cidr = normalize_cidr(&q.dst);

        for tgt in targets {
            if tgt == iface {
                // Interface target: egress shapes download (router -> client)
                let ceil = if down_bps > 0 { down_bps } else { up_bps }.max(1_000);
                let rate = if lat_down > 0 {
                    lat_down.min(ceil)
                } else {
                    ceil
                }
                .max(1_000);
                let burst = if down_bps > 0 { burst_down } else { burst_up };
                push_class_and_leaf(
                    &mut lines, iface, "7100:1", cid_down, prio_down, rate, ceil, burst, &leaf_down,
                );
                lines.push(format!(
                    "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} u32 match u32 0 0 flowid 7100:{cid_down:x}"
                ));
                filter_prio = filter_prio.saturating_add(1);
                any_rule = true;
            } else if let Some((cidr, is_v6)) = normalize_cidr(tgt) {
                let proto = if is_v6 { "ipv6" } else { "ip" };
                let ip_kw = if is_v6 { "ip6" } else { "ip" };

                if cidr == "0.0.0.0/0" || cidr == "::/0" {
                    // Catch-all target: single egress class per interface
                    let ceil = if down_bps > 0 { down_bps } else { up_bps }.max(1_000);
                    let rate = if lat_down > 0 {
                        lat_down.min(ceil)
                    } else {
                        ceil
                    }
                    .max(1_000);
                    let burst = if down_bps > 0 { burst_down } else { burst_up };
                    push_class_and_leaf(
                        &mut lines, iface, "7100:1", cid_down, prio_down, rate, ceil, burst,
                        &leaf_down,
                    );
                    lines.push(format!(
                        "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} dst {cidr} flowid 7100:{cid_down:x}"
                    ));
                    filter_prio = filter_prio.saturating_add(1);
                    any_rule = true;
                } else {
                    // Specific IP/subnet target: Download = dst match, Upload = src match
                    if down_bps > 0 {
                        let ceil = down_bps.max(1_000);
                        let rate = if lat_down > 0 {
                            lat_down.min(ceil)
                        } else {
                            ceil
                        }
                        .max(1_000);
                        push_class_and_leaf(
                            &mut lines, iface, "7100:1", cid_down, prio_down, rate, ceil,
                            burst_down, &leaf_down,
                        );
                        let extra_dst = match &dst_cidr {
                            Some((d, dv6)) if *dv6 == is_v6 => format!(" match {ip_kw} src {d}"),
                            _ => String::new(),
                        };
                        lines.push(format!(
                            "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} dst {cidr}{extra_dst} flowid 7100:{cid_down:x}"
                        ));
                        filter_prio = filter_prio.saturating_add(1);
                        any_rule = true;
                    }
                    if up_bps > 0 {
                        let ceil = up_bps.max(1_000);
                        let rate = if lat_up > 0 { lat_up.min(ceil) } else { ceil }.max(1_000);
                        push_class_and_leaf(
                            &mut lines, iface, "7100:1", cid_up, q.priority, rate, ceil, burst_up,
                            &leaf_up,
                        );
                        let extra_dst = match &dst_cidr {
                            Some((d, dv6)) if *dv6 == is_v6 => format!(" match {ip_kw} dst {d}"),
                            _ => String::new(),
                        };
                        lines.push(format!(
                            "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} u32 match {ip_kw} src {cidr}{extra_dst} flowid 7100:{cid_up:x}"
                        ));
                        filter_prio = filter_prio.saturating_add(1);
                        // [D-05] Also match pre-NAT fwmark set in nftables mangle_prerouting so upload
                        // shaping still works on WAN egress after srcnat/masquerade rewrites src IP.
                        let up_fw = simple_queue_upload_fwmark(idx);
                        lines.push(format!(
                            "filter replace dev {iface} protocol {proto} parent 7100: prio {filter_prio} handle {up_fw} fw flowid 7100:{cid_up:x}"
                        ));
                        filter_prio = filter_prio.saturating_add(1);
                        any_rule = true;
                    }
                }
            }
        }
    }

    // [D-08] Build full HTB parent/child hierarchy for Queue Tree entries
    let name_to_idx: std::collections::BTreeMap<&str, usize> = tree
        .iter()
        .enumerate()
        .filter(|(_, q)| !q.disabled && !q.name.is_empty())
        .map(|(i, q)| (q.name.as_str(), i))
        .collect();
    let resolve_root = |start_idx: usize| -> Option<(String, usize)> {
        let mut cur = start_idx;
        let mut depth = 0usize;
        while depth <= tree.len() {
            let p = tree[cur].parent.as_str();
            if p == iface || p == "global" {
                return Some((p.to_string(), depth));
            }
            if let Some(&pidx) = name_to_idx.get(p) {
                if pidx == cur {
                    return None;
                }
                cur = pidx;
                depth += 1;
            } else {
                return None;
            }
        }
        None
    };
    let mut active_tree: Vec<(usize, usize)> = Vec::new();
    let mut has_children: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for (t_idx, q) in tree.iter().enumerate() {
        if q.disabled {
            continue;
        }
        if let Some((_, depth)) = resolve_root(t_idx) {
            active_tree.push((t_idx, depth));
            if let Some(&pidx) = name_to_idx.get(q.parent.as_str()) {
                has_children.insert(pidx);
            }
        }
    }
    // Emit parents before children (ascending depth)
    active_tree.sort_by_key(|&(idx, depth)| (depth, idx));

    for (t_idx, _depth) in active_tree {
        let q = &tree[t_idx];
        if !(1..=8).contains(&q.priority) {
            return Err(format!(
                "tree queue '{}' priority {} out of range",
                q.name, q.priority
            ));
        }
        let ceil = parse_rate_bps(&q.max_limit)?;
        if ceil == 0 {
            continue;
        }
        let lat = if q.limit_at.trim().is_empty() {
            0
        } else {
            parse_rate_bps(&q.limit_at).unwrap_or(0)
        };
        let ceil = ceil.max(1_000);
        let rate = if lat > 0 { lat.min(ceil) } else { ceil }.max(1_000);
        let burst = tree_queue_burst(
            &q.max_limit,
            &q.burst_limit,
            &q.burst_threshold,
            &q.burst_time,
        )
        .map_err(|e| format!("tree queue '{}': {e}", q.name))?;
        if burst.is_some() && has_children.contains(&t_idx) {
            // A parent class has no leaf qdisc to hang the burst token
            // bucket on; refuse rather than silently cap at max-limit.
            return Err(format!(
                "tree queue '{}': burst-limit on a queue with child queues is not supported; set burst on the leaf queues instead",
                q.name
            ));
        }
        let cid = tree_queue_class_id(t_idx);
        let parent_class = if let Some(&pidx) = name_to_idx.get(q.parent.as_str()) {
            format!("7100:{:x}", tree_queue_class_id(pidx))
        } else {
            "7100:1".to_string()
        };
        let leaf = all_types
            .iter()
            .find(|t| t.name == q.queue_type)
            .map(render_leaf_qdisc)
            .unwrap_or_else(|| "sfq perturb 5".to_string());
        if has_children.contains(&t_idx) {
            lines.push(format!(
                "class replace dev {iface} parent {parent_class} classid 7100:{cid:x} htb rate {rate}bit ceil {ceil}bit prio {}",
                q.priority
            ));
        } else {
            push_class_and_leaf(
                &mut lines,
                iface,
                &parent_class,
                cid,
                q.priority,
                rate,
                ceil,
                burst,
                &leaf,
            );
        }
        if !q.packet_mark.trim().is_empty() {
            for mark in q
                .packet_mark
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let fw = packet_mark_to_fwmark(mark);
                lines.push(format!(
                    "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} handle {fw} fw flowid 7100:{cid:x}"
                ));
                filter_prio = filter_prio.saturating_add(1);
            }
        } else if q.parent == iface && !has_children.contains(&t_idx) {
            lines.push(format!(
                "filter replace dev {iface} protocol ip parent 7100: prio {filter_prio} u32 match u32 0 0 flowid 7100:{cid:x}"
            ));
            filter_prio = filter_prio.saturating_add(1);
        }
        any_rule = true;
    }

    if !any_rule {
        return Ok(String::new());
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn find_tc() -> Option<&'static str> {
    ["/sbin/tc", "/usr/sbin/tc", "/bin/tc", "tc"]
        .into_iter()
        .find(|&p| p == "tc" || std::path::Path::new(p).exists())
        .map(|v| v as _)
}

/// OR-45: Validate all Simple Queues, Queue Trees, and Queue Types before persisting or mutating tc.
pub fn validate_qos_config(
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<(), String> {
    render_tc_batch("eth0", simple, tree, types).map(|_| ())
}

/// Apply all Simple Queues, Queue Trees, and Queue Types to live Linux interfaces via `tc`.
pub fn apply_tc_qos(
    ifaces: &[String],
    simple: &[SimpleQueue],
    tree: &[TreeQueue],
    types: &[QueueType],
) -> Result<(), String> {
    let Some(tc) = find_tc() else {
        return Ok(());
    };
    // OR-45: Pre-render all interface tc batches BEFORE deleting any existing qdisc so a single
    // invalid queue parameter never wipes shaping on any interface.
    let mut rendered: Vec<(&str, String)> = Vec::new();
    for iface in ifaces {
        if iface == "lo" || iface.is_empty() {
            continue;
        }
        let batch = render_tc_batch(iface, simple, tree, types)?;
        rendered.push((iface.as_str(), batch));
    }
    for (iface, batch) in rendered {
        // Always clear previous root/ingress qdisc cleanly (ignore errors if none existed)
        let _ = Command::new(tc)
            .args(["qdisc", "del", "dev", iface, "root"])
            .output();
        let _ = Command::new(tc)
            .args(["qdisc", "del", "dev", iface, "ingress"])
            .output();

        if !batch.is_empty() {
            let mut child = Command::new(tc)
                .args(["-batch", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed to spawn tc: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(batch.as_bytes());
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("tc wait failed: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("tc apply failed on {iface}: {stderr}"));
            }
        }

        // Apply ingress policing for interface-targeted Simple Queues that specify upload limit
        for q in simple.iter().filter(|q| !q.disabled) {
            let targets_iface = q.target.split(',').map(str::trim).any(|t| t == iface);
            if !targets_iface {
                continue;
            }
            if let Ok((up_bps, _)) = parse_up_down_bps(&q.max_limit)
                && up_bps > 0
            {
                let burst_up = simple_queue_burst(
                    &q.max_limit,
                    &q.burst_limit,
                    &q.burst_threshold,
                    &q.burst_time,
                )
                .ok()
                .and_then(|(up, _)| up);
                let _ = Command::new(tc)
                    .args([
                        "qdisc", "replace", "dev", iface, "handle", "ffff:", "ingress",
                    ])
                    .output();
                let _ = Command::new(tc)
                    .args(ingress_police_args(iface, up_bps, burst_up))
                    .output();
            }
        }
    }
    Ok(())
}

/// Parse one `tc -s class show dev <iface>` output into `totals`, summing per HTB minor ID.
/// Handles the `Sent ... (dropped ...)` line and the `backlog <bytes>b <pkts>p` line that
/// reports packets currently queued in the class (RouterOS `queued-bytes`/`queued-packets`).
pub fn parse_tc_class_stats_text(text: &str, totals: &mut BTreeMap<u16, TcClassStats>) {
    let mut cur_minor: Option<u16> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("class htb 7100:") {
            let cid_tok = trimmed.split_whitespace().nth(2).unwrap_or("");
            cur_minor = cid_tok
                .strip_prefix("7100:")
                .and_then(|h| u16::from_str_radix(h, 16).ok());
        } else if let Some(minor) = cur_minor {
            if let Some(rest) = trimmed.strip_prefix("Sent ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                let bytes = toks
                    .first()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let pkts = toks.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let dropped = rest
                    .split("dropped ")
                    .nth(1)
                    .and_then(|s| s.split([',', ')']).next())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let e = totals.entry(minor).or_default();
                e.bytes = e.bytes.saturating_add(bytes);
                e.packets = e.packets.saturating_add(pkts);
                e.dropped = e.dropped.saturating_add(dropped);
            } else if let Some(rest) = trimmed.strip_prefix("backlog ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                let qb = toks
                    .first()
                    .and_then(|t| t.strip_suffix('b'))
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0);
                let qp = toks
                    .get(1)
                    .and_then(|t| t.strip_suffix('p'))
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0);
                let e = totals.entry(minor).or_default();
                e.queued_bytes = e.queued_bytes.saturating_add(qb);
                e.queued_packets = e.queued_packets.saturating_add(qp);
            } else if let Some(rest) = trimmed.strip_prefix("rate ")
                && let Some(rate_tok) = rest.split_whitespace().next()
            {
                let bps = parse_tc_rate_token(rate_tok);
                let e = totals.entry(minor).or_default();
                e.rate_bps = e.rate_bps.saturating_add(bps);
            }
        }
    }
}

/// Read live Linux `tc -s class show` statistics summed across interfaces per HTB minor ID.
///
/// Simple-queue upload classes are overridden with the per-queue nft counter from the
/// `mangle_prerouting` mark rules: tc classifies a packet into only one HTB class per
/// interface, so traffic between two queue targets (e.g. peer-to-peer tunnel traffic whose
/// destination matches an earlier queue's download filter) is counted as that queue's
/// download and never reaches the upload class. The nft counter sees every marked upload
/// packet, independent of tc classification.
///
/// Rates are derived by sampling the byte counters between calls (delta bytes / delta time);
/// `tc -s class show` on iproute2 6.x does not print a measured rate line.
pub fn read_tc_class_stats(ifaces: &[String]) -> BTreeMap<u16, TcClassStats> {
    let mut totals: BTreeMap<u16, TcClassStats> = BTreeMap::new();
    let Some(tc) = find_tc() else {
        return totals;
    };
    for iface in ifaces {
        if iface == "lo" || iface.is_empty() {
            continue;
        }
        let Ok(out) = Command::new(tc)
            .args(["-s", "class", "show", "dev", iface])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        parse_tc_class_stats_text(&String::from_utf8_lossy(&out.stdout), &mut totals);
    }
    let (up, down) = read_nft_queue_counters();
    for (cid, (bytes, pkts)) in up {
        let e = totals.entry(cid).or_default();
        e.bytes = bytes;
        e.packets = pkts;
    }
    for (cid, (bytes, pkts)) in down {
        let e = totals.entry(cid).or_default();
        e.bytes = bytes;
        e.packets = pkts;
    }
    apply_rate_samples(&mut totals);
    totals
}

/// `tc filter ... police` arguments for interface-target upload limiting.
/// With burst configured the policer token bucket uses the same bucket size
/// as the egress HTB burst bucket and `peakrate = burst-limit`; without burst it
/// keeps the historical small bucket (0.1 s of `max-limit`).
fn ingress_police_args(iface: &str, up_bps: u64, burst: Option<Burst>) -> Vec<String> {
    let mut args: Vec<String> = [
        "filter", "replace", "dev", iface, "parent", "ffff:", "protocol", "ip", "prio", "1", "u32",
        "match", "u32", "0", "0", "police", "rate",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.push(format!("{up_bps}bit"));
    match burst {
        Some(b) => {
            args.push("burst".into());
            args.push(b.bucket_bytes(up_bps).to_string());
            args.push("peakrate".into());
            args.push(format!("{}bit", b.limit_bps));
            args.push("mtu".into());
            args.push("1540".into());
        }
        None => {
            args.push("burst".into());
            args.push((up_bps / 8 / 10).clamp(16_384, 1_048_576).to_string());
        }
    }
    args.push("drop".into());
    args.push("flowid".into());
    args.push(":1".into());
    args
}

type QueueCounters = (BTreeMap<u16, (u64, u64)>, BTreeMap<u16, (u64, u64)>);

fn find_nft() -> Option<&'static str> {
    ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "nft"]
        .into_iter()
        .find(|&p| p == "nft" || std::path::Path::new(p).exists())
}

/// Returns `(upload_counters, download_counters)`, each mapping HTB class minor ->
/// `(bytes, packets)`.
fn read_nft_queue_counters() -> QueueCounters {
    let mut up: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    let mut down: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    let Some(nft) = find_nft() else {
        return (up, down);
    };
    // Upload marks live in `mangle_prerouting`; download counters in the dedicated `sq_stats`
    // forward chain (post-DNAT destination).
    for chain in ["mangle_prerouting", "sq_stats"] {
        let Ok(out) = Command::new(nft)
            .args(["list", "chain", "inet", "openros", chain])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let (u, d) = parse_nft_queue_counters_text(&String::from_utf8_lossy(&out.stdout));
        for (cid, (b, p)) in u {
            let e = up.entry(cid).or_insert((0, 0));
            e.0 = e.0.saturating_add(b);
            e.1 = e.1.saturating_add(p);
        }
        for (cid, (b, p)) in d {
            let e = down.entry(cid).or_insert((0, 0));
            e.0 = e.0.saturating_add(b);
            e.1 = e.1.saturating_add(p);
        }
    }
    (up, down)
}

/// Parse `nft list chain inet openros mangle_prerouting` text for the simple-queue stats
/// rules. Upload rules carry `meta mark set 0x7100xxxx ... comment "sq-up-<hex cid>"`,
/// download rules carry `counter comment "sq-down-<hex cid>"`. Returns
/// `(up, down)`, each `class minor -> (bytes, packets)`, summed across multiple targets of
/// the same queue. Keying on the comment tag keeps user mangle rules out.
fn parse_nft_queue_counters_text(text: &str) -> QueueCounters {
    let mut up: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    let mut down: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    for line in text.lines() {
        if !line.contains("counter") || !line.contains("comment") {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut packets: Option<u64> = None;
        let mut bytes: Option<u64> = None;
        let mut tag: Option<String> = None;
        for (i, t) in toks.iter().enumerate() {
            match *t {
                "packets" => packets = toks.get(i + 1).and_then(|s| s.parse::<u64>().ok()),
                "bytes" => bytes = toks.get(i + 1).and_then(|s| s.parse::<u64>().ok()),
                "comment" => {
                    tag = toks.get(i + 1).map(|s| s.trim_matches('"').to_string());
                }
                _ => {}
            }
        }
        let (Some(p), Some(b), Some(tag)) = (packets, bytes, tag) else {
            continue;
        };
        let (target, hex) = if let Some(h) = tag.strip_prefix("sq-up-") {
            (&mut up, h)
        } else if let Some(h) = tag.strip_prefix("sq-down-") {
            (&mut down, h)
        } else {
            continue;
        };
        let Some(cid) = u16::from_str_radix(hex, 16).ok() else {
            continue;
        };
        let e = target.entry(cid).or_insert((0, 0));
        e.0 = e.0.saturating_add(b);
        e.1 = e.1.saturating_add(p);
    }
    (up, down)
}

/// Per-class sampling state: cumulative offsets across counter resets (queue/firewall edits
/// re-render nft and rebuild tc, zeroing raw counters), last raw counters, last cumulative
/// total, last computed rate and time.
#[derive(Clone, Copy)]
struct ClassSample {
    offset_bytes: u64,
    offset_packets: u64,
    last_raw_bytes: u64,
    last_raw_packets: u64,
    last_total_bytes: u64,
    last_total_packets: u64,
    last_rate: u64,
    last_packet_rate: u64,
    at: Instant,
}

static RATE_SAMPLES: OnceLock<Mutex<BTreeMap<u16, ClassSample>>> = OnceLock::new();

/// Minimum interval between rate samples. Calls closer than this reuse the last computed rate
/// (WinBox sends list/get back to back).
const RATE_MIN_INTERVAL_SECS: f64 = 0.5;

fn apply_rate_samples(totals: &mut BTreeMap<u16, TcClassStats>) {
    let Some(lock) = RATE_SAMPLES
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .ok()
    else {
        return;
    };
    let mut samples = lock;
    let now = Instant::now();
    for (cid, st) in totals.iter_mut() {
        let raw_b = st.bytes;
        let raw_p = st.packets;
        match samples.get(cid).copied() {
            None => {
                st.rate_bps = 0;
                st.packet_rate = 0;
                samples.insert(
                    *cid,
                    ClassSample {
                        offset_bytes: 0,
                        offset_packets: 0,
                        last_raw_bytes: raw_b,
                        last_raw_packets: raw_p,
                        last_total_bytes: raw_b,
                        last_total_packets: raw_p,
                        last_rate: 0,
                        last_packet_rate: 0,
                        at: now,
                    },
                );
            }
            Some(mut e) => {
                if raw_b < e.last_raw_bytes {
                    e.offset_bytes = e.offset_bytes.saturating_add(e.last_raw_bytes);
                }
                if raw_p < e.last_raw_packets {
                    e.offset_packets = e.offset_packets.saturating_add(e.last_raw_packets);
                }
                let total_b = e.offset_bytes.saturating_add(raw_b);
                let total_p = e.offset_packets.saturating_add(raw_p);
                st.bytes = total_b;
                st.packets = total_p;
                let elapsed = now.duration_since(e.at).as_secs_f64();
                if elapsed >= RATE_MIN_INTERVAL_SECS {
                    let delta = total_b.saturating_sub(e.last_total_bytes);
                    let rate = ((delta as f64) * 8.0 / elapsed) as u64;
                    st.rate_bps = rate;
                    e.last_rate = rate;
                    let delta_p = total_p.saturating_sub(e.last_total_packets);
                    let packet_rate = ((delta_p as f64) / elapsed) as u64;
                    st.packet_rate = packet_rate;
                    e.last_packet_rate = packet_rate;
                    e.at = now;
                } else {
                    st.rate_bps = e.last_rate;
                    st.packet_rate = e.last_packet_rate;
                }
                e.last_raw_bytes = raw_b;
                e.last_raw_packets = raw_p;
                e.last_total_bytes = total_b;
                e.last_total_packets = total_p;
                samples.insert(*cid, e);
            }
        }
    }
}

fn parse_tc_rate_token(tok: &str) -> u64 {
    let s = tok.trim();
    if let Some(n) = s.strip_suffix("Gbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000_000_000)
    } else if let Some(n) = s.strip_suffix("Mbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000_000)
    } else if let Some(n) = s.strip_suffix("Kbit") {
        n.parse::<u64>().unwrap_or(0).saturating_mul(1_000)
    } else if let Some(n) = s.strip_suffix("bit") {
        n.parse::<u64>().unwrap_or(0)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rates_and_renders_htb_cake_tc_batch_with_filters() {
        assert_eq!(
            parse_up_down_bps("10M/50M").unwrap(),
            (10_000_000, 50_000_000)
        );
        assert_eq!(parse_rate_bps("512k").unwrap(), 512_000);
        assert_eq!(format_rate_bps(10_000_000), "10M");
        assert!(
            default_queue_types()
                .iter()
                .any(|t| t.name == "default-small")
        );

        let qt = QueueType {
            name: "wan-cake".into(),
            kind: QueueKind::Cake,
            cake_diffserv: "diffserv4".into(),
            cake_flowmode: "triple-isolate".into(),
            cake_rtt: "50ms".into(),
            fq_codel_quantum: None,
            pfifo_limit: None,
            bfifo_limit: None,
            sfq_perturb: None,
            sfq_allot: None,
            is_builtin: false,
        };
        let sq = SimpleQueue {
            name: "lan-client".into(),
            target: "192.168.88.0/24".into(),
            dst: String::new(),
            max_limit: "20M/100M".into(),
            limit_at: String::new(),
            burst_limit: String::new(),
            burst_threshold: String::new(),
            burst_time: String::new(),
            priority: 4,
            priority_down: 0,
            queue_type: "wan-cake".into(),
            disabled: false,
        };

        let batch = render_tc_batch("ether1", &[sq], &[], &[qt]).unwrap();
        assert!(batch.contains("qdisc replace dev ether1 root handle 7100: htb default 1"));
        assert!(batch.contains("class replace dev ether1 parent 7100:1 classid 7100:10 htb rate 100000000bit ceil 100000000bit prio 4"));
        assert!(batch.contains("u32 match ip dst 192.168.88.0/24 flowid 7100:10"));
        assert!(batch.contains("class replace dev ether1 parent 7100:1 classid 7100:11 htb rate 20000000bit ceil 20000000bit prio 4"));
        assert!(batch.contains("u32 match ip src 192.168.88.0/24 flowid 7100:11"));
        assert!(batch.contains("cake diffserv4 triple-isolate rtt 50ms"));
    }

    #[test]
    fn single_max_limit_and_paired_queue_type_apply_to_both_directions() {
        // RouterOS paired properties given one value apply to upload and
        // download alike; max-limit=10M must not leave download unlimited.
        assert_eq!(parse_up_down_bps("10M").unwrap(), (10_000_000, 10_000_000));

        let sq = SimpleQueue {
            name: "single".into(),
            target: "192.168.88.10/32".into(),
            dst: String::new(),
            max_limit: "10M".into(),
            limit_at: String::new(),
            burst_limit: String::new(),
            burst_threshold: String::new(),
            burst_time: String::new(),
            priority: 4,
            priority_down: 2,
            queue_type: "default-small/pcq-download-default".into(),
            disabled: false,
        };
        let batch = render_tc_batch("ether1", &[sq], &[], &[]).unwrap();
        assert!(
            batch.contains("u32 match ip dst 192.168.88.10/32 flowid 7100:10"),
            "download class missing:\n{batch}"
        );
        assert!(
            batch.contains("u32 match ip src 192.168.88.10/32 flowid 7100:11"),
            "upload class missing:\n{batch}"
        );
        assert_eq!(batch.matches("ceil 10000000bit").count(), 2, "{batch}");
        // priority=4/2: download class prio 2, upload class prio 4.
        assert!(
            batch.contains("classid 7100:10 htb rate 10000000bit ceil 10000000bit prio 2"),
            "{batch}"
        );
        assert!(
            batch.contains("classid 7100:11 htb rate 10000000bit ceil 10000000bit prio 4"),
            "{batch}"
        );
        // queue=upload-type/download-type: the download leaf must use the
        // second type (pcq-download-default), not the upload type.
        assert!(
            batch.contains("fq_codel flows 1024"),
            "download queue type ignored:\n{batch}"
        );
    }

    #[test]
    fn parses_nft_queue_counters_by_comment() {
        let text = r#"
table inet openros {
	chain mangle_prerouting {
		type filter hook prerouting priority mangle; policy accept;
		ip saddr 192.168.44.2/32 counter packets 10 bytes 1000 meta mark set 0x71000011 comment "sq-up-11"
		ip daddr 192.168.44.2/32 counter packets 7 bytes 700 comment "sq-down-10"
		ip saddr 192.168.44.4 counter packets 5 bytes 500 meta mark set 0x71000015 comment "sq-up-15"
		ip saddr 192.168.44.5 counter packets 0 bytes 7 meta mark set 0x71000015 comment "sq-up-15"
		ip daddr 192.168.44.5/32 counter packets 3 bytes 333 comment "sq-down-18"
		ip saddr 10.0.0.0/8 counter packets 99 bytes 9999 meta mark set 0x71000011
	}
}
"#;
        let (up, down) = parse_nft_queue_counters_text(text);
        assert_eq!(up.get(&0x11), Some(&(1000, 10)));
        assert_eq!(up.get(&0x15), Some(&(507, 5)));
        assert_eq!(down.get(&0x10), Some(&(700, 7)));
        assert_eq!(down.get(&0x18), Some(&(333, 3)));
    }

    #[test]
    fn rate_and_cumulative_bytes_survive_counter_reset() {
        let cid = 0x7777u16;
        {
            let lock = RATE_SAMPLES.get_or_init(|| Mutex::new(BTreeMap::new()));
            lock.lock().unwrap().remove(&cid);
        }
        let mut first = BTreeMap::new();
        first.insert(
            cid,
            TcClassStats {
                bytes: 1000,
                packets: 1,
                dropped: 0,
                rate_bps: 0,
                ..Default::default()
            },
        );
        apply_rate_samples(&mut first);
        assert_eq!(first[&cid].rate_bps, 0, "first sample has no baseline");
        {
            let lock = RATE_SAMPLES.get().unwrap();
            let mut m = lock.lock().unwrap();
            m.get_mut(&cid).unwrap().at = Instant::now() - std::time::Duration::from_secs(2);
        }
        let mut second = BTreeMap::new();
        second.insert(
            cid,
            TcClassStats {
                bytes: 3_000,
                packets: 5,
                dropped: 0,
                rate_bps: 0,
                ..Default::default()
            },
        );
        apply_rate_samples(&mut second);
        let r = second[&cid].rate_bps;
        assert!((6_000..=12_000).contains(&r), "unexpected rate {r}");
        assert_eq!(second[&cid].bytes, 3_000);
        assert!(
            (1..=2).contains(&second[&cid].packet_rate),
            "4 packets over ~2s, got {}",
            second[&cid].packet_rate
        );
        // Counters reset to a small value after a rule/qdisc rebuild: cumulative total must not
        // drop, and the new raw bytes are added to the offset.
        {
            let lock = RATE_SAMPLES.get().unwrap();
            let mut m = lock.lock().unwrap();
            m.get_mut(&cid).unwrap().at = Instant::now() - std::time::Duration::from_secs(2);
        }
        let mut third = BTreeMap::new();
        third.insert(
            cid,
            TcClassStats {
                bytes: 100,
                packets: 1,
                dropped: 0,
                rate_bps: 0,
                ..Default::default()
            },
        );
        apply_rate_samples(&mut third);
        assert_eq!(third[&cid].bytes, 3_100);
        assert_eq!(third[&cid].packets, 6);
    }

    #[test]
    fn parses_tc_class_sent_and_backlog_counters() {
        let text = "class htb 7100:10 parent 7100:1 leaf 10: prio 8 rate 2Mbit ceil 2Mbit burst 1600b cburst 1600b\n Sent 123456 bytes 90 pkt (dropped 3, overlimits 40 requeues 0)\n backlog 4500b 3p requeues 0\nclass htb 7100:11 parent 7100:1 leaf 11: prio 8 rate 2Mbit ceil 2Mbit\n Sent 789 bytes 5 pkt (dropped 0, overlimits 0 requeues 0)\n backlog 0b 0p requeues 0\n";
        let mut totals = BTreeMap::new();
        parse_tc_class_stats_text(text, &mut totals);
        // Summed again (second interface) must accumulate, not replace.
        parse_tc_class_stats_text(text, &mut totals);
        assert_eq!(totals[&0x10].bytes, 246_912);
        assert_eq!(totals[&0x10].packets, 180);
        assert_eq!(totals[&0x10].dropped, 6);
        assert_eq!(totals[&0x10].queued_bytes, 9_000);
        assert_eq!(totals[&0x10].queued_packets, 6);
        assert_eq!(totals[&0x11].bytes, 1_578);
        assert_eq!(totals[&0x11].queued_bytes, 0);
    }

    fn burst_simple_queue() -> SimpleQueue {
        SimpleQueue {
            name: "burstq".into(),
            target: "192.168.88.0/24".into(),
            dst: String::new(),
            max_limit: "2M/2M".into(),
            limit_at: String::new(),
            burst_limit: "8M/8M".into(),
            burst_threshold: "2M/2M".into(),
            burst_time: "8s/8s".into(),
            priority: 8,
            priority_down: 0,
            queue_type: "default-small".into(),
            disabled: false,
        }
    }

    #[test]
    fn burst_validation_accepts_routeros_shape_and_refuses_bad_combos() {
        let (up, down) = simple_queue_burst("5M/5M", "8M/8M", "4M/4M", "10s/10s").unwrap();
        assert_eq!(up.unwrap().limit_bps, 8_000_000);
        assert_eq!(down.unwrap().time_secs, 10);
        // Unset burst is fine, including stored threshold/time alone.
        assert_eq!(
            simple_queue_burst("5M/5M", "", "", "").unwrap(),
            (None, None)
        );
        assert_eq!(
            simple_queue_burst("5M/5M", "0/0", "4M/4M", "10s/10s").unwrap(),
            (None, None)
        );
        // burst-limit without burst-time / burst-threshold (RouterOS refuses too).
        assert!(simple_queue_burst("5M/5M", "8M/8M", "4M/4M", "").is_err());
        assert!(simple_queue_burst("5M/5M", "8M/8M", "", "10s/10s").is_err());
        // Per-direction: download burst without download burst-time.
        let err = simple_queue_burst("5M/5M", "0/8M", "0/4M", "10s/0s").unwrap_err();
        assert!(err.contains("download"), "{err}");
        // burst-limit must exceed max-limit; threshold must not exceed max-limit.
        assert!(simple_queue_burst("5M/5M", "5M/5M", "4M/4M", "10s/10s").is_err());
        assert!(simple_queue_burst("5M/5M", "8M/8M", "6M/6M", "10s/10s").is_err());
        assert!(simple_queue_burst("5M/5M", "8M/8M", "8M/8M", "10s/10s").is_err());
        // Burst without a max-limit to settle back to.
        assert!(simple_queue_burst("0/0", "8M/8M", "4M/4M", "10s/10s").is_err());
        // Tree single-direction values and time formats.
        assert!(tree_queue_burst("2M", "8M", "1500k", "00:00:08").is_ok());
        assert_eq!(parse_burst_time_secs("2m").unwrap(), 120);
        assert!(parse_burst_time_secs("soon").is_err());
    }

    #[test]
    fn burst_bucket_matches_routeros_longest_burst_volume() {
        // max 2M, burst 8M, threshold 2M, time 8s: RouterOS longest burst
        // is threshold*time/burst = 2s at 8M = 16Mbit total, of which the
        // bucket supplies (8-2)M * 2s = 12Mbit = 1.5MB.
        let b = Burst {
            limit_bps: 8_000_000,
            threshold_bps: 2_000_000,
            time_secs: 8,
        };
        assert_eq!(b.bucket_bytes(2_000_000), 1_500_000);
        // Extreme values stay bounded.
        let huge = Burst {
            limit_bps: 10_000_000_000,
            threshold_bps: 1_000_000_000,
            time_secs: 3600,
        };
        assert_eq!(huge.bucket_bytes(1_000_000_000), 64 * 1024 * 1024);
    }

    #[test]
    fn burst_simple_queue_renders_two_level_htb_bucket() {
        let batch = render_tc_batch("ether2", &[burst_simple_queue()], &[], &[]).unwrap();
        // Intermediate bucket parents: rate = ceil = max-limit, burst and
        // cburst buckets summing to the 1.5MB burst bucket.
        assert!(
            batch.contains(
                "parent 7100:1 classid 7100:8010 htb rate 2000000bit ceil 2000000bit burst 750000 cburst 750000"
            ),
            "{batch}"
        );
        assert!(batch.contains("classid 7100:8011 htb rate 2000000bit ceil 2000000bit"));
        // Queue classes below them carry the burst ceiling...
        assert!(
            batch.contains("parent 7100:8010 classid 7100:10 htb rate 2000000bit ceil 8000000bit"),
            "{batch}"
        );
        assert!(
            batch.contains("parent 7100:8011 classid 7100:11 htb rate 2000000bit ceil 8000000bit")
        );
        // ...and the queue-type leaf stays under the queue class.
        assert!(
            batch.contains("qdisc replace dev ether2 parent 7100:10 handle 10: fq_codel"),
            "{batch}"
        );
        assert!(
            batch.contains("qdisc replace dev ether2 parent 7100:11 handle 11: fq_codel"),
            "{batch}"
        );
    }

    #[test]
    fn burst_tree_leaf_renders_and_parent_burst_is_refused() {
        let leaf = TreeQueue {
            name: "leaf".into(),
            parent: "global".into(),
            packet_mark: "mark1".into(),
            max_limit: "2M".into(),
            limit_at: String::new(),
            burst_limit: "8M".into(),
            burst_threshold: "2M".into(),
            burst_time: "8s".into(),
            priority: 8,
            queue_type: "default-small".into(),
            disabled: false,
        };
        let batch = render_tc_batch("ether2", &[], std::slice::from_ref(&leaf), &[]).unwrap();
        assert!(batch.contains("ceil 8000000bit"), "{batch}");
        assert!(
            batch.contains("classid 7100:c010 htb rate 2000000bit ceil 2000000bit"),
            "{batch}"
        );

        let mut parent = leaf.clone();
        parent.name = "parent".into();
        let mut child = leaf;
        child.name = "child".into();
        child.parent = "parent".into();
        child.burst_limit = String::new();
        child.burst_threshold = String::new();
        child.burst_time = String::new();
        let err = render_tc_batch("ether2", &[], &[parent, child], &[]).unwrap_err();
        assert!(err.contains("child queues"), "{err}");
    }

    #[test]
    fn ingress_police_args_carry_burst_peakrate() {
        let plain = ingress_police_args("ether1", 2_000_000, None).join(" ");
        assert!(
            plain.contains("police rate 2000000bit burst 25000 drop"),
            "{plain}"
        );
        let b = Burst {
            limit_bps: 8_000_000,
            threshold_bps: 2_000_000,
            time_secs: 8,
        };
        let burst = ingress_police_args("ether1", 2_000_000, Some(b)).join(" ");
        assert!(
            burst
                .contains("police rate 2000000bit burst 1500000 peakrate 8000000bit mtu 1540 drop"),
            "{burst}"
        );
    }

    #[test]
    fn queue_class_ids_never_collide_across_simple_tree_and_burst() {
        // 505 simple queues is an ordinary per-client ISP setup; the old
        // ranges put simple queue 504 on the first tree class and burst
        // parents on top of later queue classes, so `tc class replace`
        // silently overwrote another queue's shaping.
        let simple: Vec<SimpleQueue> = (0..505)
            .map(|i| {
                let mut q = burst_simple_queue();
                q.name = format!("client-{i}");
                q.target = format!("10.{}.{}.2/32", i / 256, i % 256);
                q
            })
            .collect();
        let tree = TreeQueue {
            name: "leaf".into(),
            parent: "global".into(),
            packet_mark: "mark1".into(),
            max_limit: "2M".into(),
            limit_at: String::new(),
            burst_limit: "8M".into(),
            burst_threshold: "2M".into(),
            burst_time: "8s".into(),
            priority: 8,
            queue_type: "default-small".into(),
            disabled: false,
        };
        let batch = render_tc_batch("ether2", &simple, &[tree], &[]).unwrap();
        let mut class_ids: Vec<&str> = Vec::new();
        let mut words = batch.split_whitespace().peekable();
        while let Some(word) = words.next() {
            if word == "classid" {
                class_ids.push(words.next().unwrap());
            }
        }
        let unique: std::collections::BTreeSet<&&str> = class_ids.iter().collect();
        assert_eq!(
            unique.len(),
            class_ids.len(),
            "duplicate tc class ids in batch"
        );

        // Beyond the reserved ranges the render must fail closed with a
        // clear error instead of saturating/truncating into another queue.
        let mut too_many = vec![burst_simple_queue(); 8193];
        for q in &mut too_many {
            q.disabled = true;
        }
        let err = render_tc_batch("ether2", &too_many, &[], &[]).unwrap_err();
        assert!(err.contains("8192"), "{err}");
    }

    #[test]
    fn or78_default_small_uses_fq_codel_not_tiny_pfifo() {
        let types = default_queue_types();
        let ds = types
            .iter()
            .find(|t| t.name == "default-small")
            .expect("default-small queue type must exist");
        assert_eq!(ds.kind, QueueKind::FqCodel);
        assert!(
            render_leaf_qdisc(ds).contains("fq_codel"),
            "default-small must render fq_codel leaf qdisc"
        );
    }
}
