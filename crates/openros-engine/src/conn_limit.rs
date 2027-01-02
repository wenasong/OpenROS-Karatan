//! Connection slots and time limits shared by the management listeners.
//!
//! Each listener has a total number of slots and a share of them per source address, so one host
//! cannot take them all.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Connections one listener serves at once.
pub const MAX_CONNECTIONS: usize = 128;
/// Share of them one source address may hold. Loopback is not counted.
pub const MAX_PER_SOURCE: usize = 32;
/// Longest a connection may take from its first byte to being logged in.
pub const PRE_AUTH_LIMIT: Duration = Duration::from_secs(30);
/// Longest a peer may take to accept the next piece of a reply.
pub const WRITE_STALL_LIMIT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Slots {
    total: usize,
    sources: HashMap<IpAddr, usize>,
}

/// The slots of one listener.
#[derive(Clone, Default)]
pub struct ConnLimiter(Arc<Mutex<Slots>>);

/// One slot, freed on drop.
pub struct ConnPermit {
    limiter: ConnLimiter,
    source: Option<IpAddr>,
}

/// What a peer is counted as: IPv6 hosts by their /64, which one machine can fill on its own.
fn source_of(peer: IpAddr) -> Option<IpAddr> {
    match peer.to_canonical() {
        ip if ip.is_loopback() => None,
        IpAddr::V6(ip) => Some(IpAddr::V6(Ipv6Addr::from(u128::from(ip) >> 64 << 64))),
        ip => Some(ip),
    }
}

impl ConnLimiter {
    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// `None` when the listener, or this source's share of it, is full.
    pub fn try_acquire(&self, peer: IpAddr) -> Option<ConnPermit> {
        let source = source_of(peer);
        let mut slots = self.slots();
        if slots.total >= MAX_CONNECTIONS {
            return None;
        }
        if let Some(ip) = source {
            let held = slots.sources.entry(ip).or_insert(0);
            if *held >= MAX_PER_SOURCE {
                return None;
            }
            *held += 1;
        }
        slots.total += 1;
        Some(ConnPermit {
            limiter: self.clone(),
            source,
        })
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut slots = self.limiter.slots();
        slots.total -= 1;
        if let Some(ip) = self.source
            && let Some(held) = slots.sources.get_mut(&ip)
        {
            *held -= 1;
            if *held == 0 {
                slots.sources.remove(&ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill(limiter: &ConnLimiter, peer: &str) -> Vec<ConnPermit> {
        std::iter::from_fn(|| limiter.try_acquire(peer.parse().unwrap()))
            .take(MAX_CONNECTIONS + 1)
            .collect()
    }

    #[test]
    fn one_source_cannot_take_every_slot() {
        let limiter = ConnLimiter::default();
        let held = fill(&limiter, "192.0.2.1");
        assert_eq!(held.len(), MAX_PER_SOURCE);
        // The same host seen through a dual-stack socket is the same source.
        assert!(fill(&limiter, "::ffff:192.0.2.1").is_empty());
        assert_eq!(fill(&limiter, "192.0.2.2").len(), MAX_PER_SOURCE);
        drop(held);
        assert_eq!(fill(&limiter, "192.0.2.1").len(), MAX_PER_SOURCE);
    }

    #[test]
    fn ipv6_counts_by_prefix_and_loopback_only_against_the_total() {
        let limiter = ConnLimiter::default();
        let held = fill(&limiter, "2001:db8::1");
        assert!(fill(&limiter, "2001:db8::2").is_empty());
        assert_eq!(fill(&limiter, "2001:db8:0:1::1").len(), MAX_PER_SOURCE);
        drop(held);
        assert_eq!(fill(&ConnLimiter::default(), "::1").len(), MAX_CONNECTIONS);
        assert_eq!(
            fill(&ConnLimiter::default(), "127.0.0.1").len(),
            MAX_CONNECTIONS
        );
    }
}
