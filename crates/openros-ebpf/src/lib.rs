//! eBPF / XDP FastTrack fast-path engine, `/tool torch` live flow aggregator,
//! and `/tool traffic-monitor` threshold evaluator for Linux next-20261229 (`linux-next`).
//!
//! Designed to pair with Linux next-20261229 XDP / TC BPF maps (`aya`):
//! - 5-tuple established-connection fast-path lookup table (`FastTrackTable`) with atomic
//!   packet/byte accounting and idle timeout eviction.
//! - High-speed live flow tracker (`TorchAggregator`) for `/tool torch`.
//! - Hysteresis-safe threshold evaluator (`TrafficMonitor`) for `/tool traffic-monitor`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// 5-tuple connection key mirrored in the XDP/TC BPF `HashMap<FlowKey, FlowEntry>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEntry {
    pub out_ifindex: u32,
    pub next_hop_mac: [u8; 6],
    pub packets: u64,
    pub bytes: u64,
    pub last_seen: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastPathVerdict {
    /// Redirect directly to `out_ifindex` via XDP_REDIRECT / TC fast-path.
    Redirect {
        out_ifindex: u32,
        next_hop_mac: [u8; 6],
    },
    /// Fall back to standard Linux kernel slow-path (netfilter / routing).
    SlowPath,
}

/// FastTrack established-connection flow table (`action=fasttrack-connection`).
#[derive(Debug, Default)]
pub struct FastTrackTable {
    entries: BTreeMap<FlowKey, FlowEntry>,
    pub fast_packets: u64,
    pub fast_bytes: u64,
    pub slow_packets: u64,
}

impl FastTrackTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: FlowKey, out_ifindex: u32, next_hop_mac: [u8; 6], now: Instant) {
        self.entries.insert(
            key,
            FlowEntry {
                out_ifindex,
                next_hop_mac,
                packets: 0,
                bytes: 0,
                last_seen: now,
            },
        );
    }

    /// Evaluate a packet against the FastTrack table, updating fast/slow-path counters.
    pub fn process_packet(
        &mut self,
        key: &FlowKey,
        pkt_len: usize,
        now: Instant,
    ) -> FastPathVerdict {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.packets = entry.packets.saturating_add(1);
            entry.bytes = entry.bytes.saturating_add(pkt_len as u64);
            entry.last_seen = now;
            self.fast_packets = self.fast_packets.saturating_add(1);
            self.fast_bytes = self.fast_bytes.saturating_add(pkt_len as u64);
            FastPathVerdict::Redirect {
                out_ifindex: entry.out_ifindex,
                next_hop_mac: entry.next_hop_mac,
            }
        } else {
            self.slow_packets = self.slow_packets.saturating_add(1);
            FastPathVerdict::SlowPath
        }
    }

    /// Evict idle connections older than `timeout`.
    pub fn evict_idle(&mut self, now: Instant, timeout: Duration) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, v| now.saturating_duration_since(v.last_seen) < timeout);
        before - self.entries.len()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Live flow sample for `/tool torch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorchRow {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub packets: u64,
}

#[derive(Debug, Default)]
pub struct TorchAggregator {
    buckets: BTreeMap<FlowKey, (u64, u64, u64)>, // (tx_bytes, rx_bytes, packets)
}

impl TorchAggregator {
    pub fn record(&mut self, key: FlowKey, tx_bytes: u64, rx_bytes: u64) {
        let entry = self.buckets.entry(key).or_insert((0, 0, 0));
        entry.0 = entry.0.saturating_add(tx_bytes);
        entry.1 = entry.1.saturating_add(rx_bytes);
        entry.2 = entry.2.saturating_add(1);
    }

    /// Snapshot current bitrates over `window` and reset the sampling window.
    pub fn snapshot_and_reset(&mut self, window: Duration) -> Vec<TorchRow> {
        let secs = window.as_secs_f64().max(0.001);
        let mut rows: Vec<TorchRow> = self
            .buckets
            .iter()
            .map(|(k, &(tx, rx, pkts))| TorchRow {
                src_ip: k.src_ip,
                dst_ip: k.dst_ip,
                proto: k.proto,
                src_port: k.src_port,
                dst_port: k.dst_port,
                tx_bps: ((tx as f64 * 8.0) / secs) as u64,
                rx_bps: ((rx as f64 * 8.0) / secs) as u64,
                packets: pkts,
            })
            .collect();
        rows.sort_by_key(|a| std::cmp::Reverse(a.tx_bps.saturating_add(a.rx_bps)));
        self.buckets.clear();
        rows
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TriggerMode {
    Above,
    Below,
}

/// Edge-triggered `/tool traffic-monitor` evaluator.
#[derive(Debug, Clone)]
pub struct TrafficMonitor {
    pub name: String,
    pub interface: String,
    pub threshold_bps: u64,
    pub trigger: TriggerMode,
    armed: bool,
}

impl TrafficMonitor {
    pub fn new(
        name: impl Into<String>,
        interface: impl Into<String>,
        threshold_bps: u64,
        trigger: TriggerMode,
    ) -> Self {
        Self {
            name: name.into(),
            interface: interface.into(),
            threshold_bps,
            trigger,
            armed: true,
        }
    }

    /// Apply a freshly re-read `/tool traffic-monitor` config row to this running monitor.
    /// Editing `interface`, `threshold`, or `trigger` (e.g. `/tool traffic-monitor set`) re-arms
    /// the hysteresis state, since the old `armed` flag was computed against a threshold that no
    /// longer applies; leaving the config unchanged tick-to-tick leaves `armed` untouched, so an
    /// already-fired monitor still needs to drop back below threshold once before firing again.
    pub fn update_config(
        &mut self,
        interface: impl Into<String>,
        threshold_bps: u64,
        trigger: TriggerMode,
    ) {
        let interface = interface.into();
        if self.interface != interface
            || self.threshold_bps != threshold_bps
            || self.trigger != trigger
        {
            self.interface = interface;
            self.threshold_bps = threshold_bps;
            self.trigger = trigger;
            self.armed = true;
        }
    }

    /// Feed a new interface rate sample in bps. Returns `true` on threshold crossing.
    pub fn observe(&mut self, current_bps: u64) -> bool {
        let matched = match self.trigger {
            TriggerMode::Above => current_bps >= self.threshold_bps,
            TriggerMode::Below => current_bps <= self.threshold_bps,
        };
        if matched && self.armed {
            self.armed = false;
            true
        } else {
            if !matched {
                self.armed = true;
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn fasttrack_redirects_established_flow_and_evicts_idle() {
        let mut ft = FastTrackTable::new();
        let key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 88, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            src_port: 54321,
            dst_port: 443,
            proto: 6,
        };
        let t0 = Instant::now();
        assert_eq!(ft.process_packet(&key, 1500, t0), FastPathVerdict::SlowPath);

        ft.insert(key, 2, [0x02, 0x00, 0x00, 0x00, 0x00, 0x99], t0);
        assert_eq!(
            ft.process_packet(&key, 1500, t0),
            FastPathVerdict::Redirect {
                out_ifindex: 2,
                next_hop_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
            }
        );
        assert_eq!(ft.fast_packets, 1);
        assert_eq!(ft.fast_bytes, 1500);

        let evicted = ft.evict_idle(t0 + Duration::from_secs(120), Duration::from_secs(60));
        assert_eq!(evicted, 1);
        assert!(ft.is_empty());
    }

    #[test]
    fn torch_and_traffic_monitor_compute_bps_and_edge_trigger() {
        let mut torch = TorchAggregator::default();
        let key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: 12345,
            dst_port: 53,
            proto: 17,
        };
        torch.record(key, 1000, 2000);
        let rows = torch.snapshot_and_reset(Duration::from_secs(1));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].tx_bps, 8_000);
        assert_eq!(rows[0].rx_bps, 16_000);

        let mut mon = TrafficMonitor::new("wan-high", "ether1", 10_000_000, TriggerMode::Above);
        assert!(!mon.observe(5_000_000));
        assert!(mon.observe(12_000_000));
        assert!(!mon.observe(15_000_000)); // edge-triggered, does not fire repeatedly
        assert!(!mon.observe(4_000_000)); // re-arms
        assert!(mon.observe(11_000_000)); // fires again
    }

    #[test]
    fn traffic_monitor_update_config_picks_up_edits_instead_of_staying_stale() {
        // `/tool traffic-monitor set` editing threshold/trigger/interface used to have no
        // effect on an already-running monitor, since the daemon's watcher loop kept the
        // in-memory `TrafficMonitor` object created the first time it saw this monitor's name
        // (`monitors.entry(name).or_insert_with(...)` never re-runs the closure for an existing
        // key) and never looked at the freshly re-read config row again.
        let mut mon = TrafficMonitor::new("wan-high", "ether1", 10_000_000, TriggerMode::Above);
        assert!(mon.observe(12_000_000)); // fires once, now disarmed

        // Editing the threshold upward (to something the current rate no longer crosses) must
        // actually take effect, not keep evaluating against the old 10_000_000 value.
        mon.update_config("ether1", 20_000_000, TriggerMode::Above);
        assert_eq!(mon.threshold_bps, 20_000_000);
        assert!(
            !mon.observe(12_000_000),
            "must use the newly configured threshold"
        );

        // Changing config re-arms: a monitor that had already fired and not yet re-armed must
        // still be able to fire again right after an edit, without first dropping below
        // threshold -- the old "armed" state was computed for a config that no longer applies.
        let mut mon2 = TrafficMonitor::new("wan-high", "ether1", 10_000_000, TriggerMode::Above);
        assert!(mon2.observe(12_000_000)); // fires, disarmed
        assert!(!mon2.observe(12_000_000)); // edge-triggered, stays disarmed
        mon2.update_config("ether1", 10_000_000, TriggerMode::Below); // flip to Below
        assert!(
            mon2.observe(5_000_000),
            "re-armed by the config change, fires under Below"
        );

        // An unchanged config (the common case -- every 2s tick re-reads the same row) must NOT
        // reset armed state, or a monitor would never stay disarmed long enough to be edge-
        // triggered at all.
        let mut mon3 = TrafficMonitor::new("wan-high", "ether1", 10_000_000, TriggerMode::Above);
        assert!(mon3.observe(12_000_000)); // fires, disarmed
        mon3.update_config("ether1", 10_000_000, TriggerMode::Above); // identical config
        assert!(
            !mon3.observe(12_000_000),
            "re-reading the same unchanged config must not spuriously re-arm"
        );
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: 12345,
            dst_port: 53,
            proto: 17,
        };
        let t0 = Instant::now();
        let mut ft = FastTrackTable::new();
        ft.insert(key, 2, [0x02, 0, 0, 0, 0, 0x99], t0);
        ft.fast_packets = u64::MAX;
        ft.fast_bytes = u64::MAX - 10;
        ft.slow_packets = u64::MAX;
        if let Some(entry) = ft.entries.get_mut(&key) {
            entry.packets = u64::MAX;
            entry.bytes = u64::MAX - 10;
        }
        ft.process_packet(&key, 64, t0);
        let other = FlowKey {
            src_port: 54321,
            ..key
        };
        ft.process_packet(&other, 64, t0);
        assert_eq!(ft.fast_packets, u64::MAX);
        assert_eq!(ft.fast_bytes, u64::MAX);
        assert_eq!(ft.slow_packets, u64::MAX);
        assert_eq!(ft.entries[&key].packets, u64::MAX);
        assert_eq!(ft.entries[&key].bytes, u64::MAX);

        let mut torch = TorchAggregator::default();
        torch.record(key, u64::MAX - 10, u64::MAX - 10);
        torch.record(key, 64, 64);
        let rows = torch.snapshot_and_reset(Duration::from_secs(1));
        assert_eq!(rows[0].packets, 2);
        assert_eq!(rows[0].tx_bps, u64::MAX);
        assert_eq!(rows[0].rx_bps, u64::MAX);
    }
}
