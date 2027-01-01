//! Bounded exponential backoff shared by peer transports.

use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

const DEFAULT_MAX_PEERS: usize = 1024;
const INITIAL_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(60);
const MAX_EXPONENTIAL_SHIFT: u32 = 6;

#[derive(Clone, Copy, Debug)]
struct Entry {
    failures: u32,
    until: Instant,
}

/// Tracks transient failures without allowing discovered peers to grow memory
/// use without bound. Expired entries are reclaimed before the capacity check;
/// when all slots are active, a new peer is left untracked.
#[derive(Debug)]
pub(crate) struct PeerBackoff<K> {
    entries: Mutex<BTreeMap<K, Entry>>,
    max_peers: usize,
}

impl<K: Ord> Default for PeerBackoff<K> {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_PEERS)
    }
}

impl<K: Ord> PeerBackoff<K> {
    pub(crate) fn with_capacity(max_peers: usize) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            max_peers,
        }
    }

    pub(crate) fn is_backed_off(&self, peer: &K) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(peer)
            .is_some_and(|entry| Instant::now() < entry.until)
    }

    pub(crate) fn clear(&self, peer: &K) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(peer);
    }

    pub(crate) fn record_failure(&self, peer: K) {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&peer) {
            entry.failures = entry.failures.saturating_add(1);
            entry.until = now + backoff_delay(entry.failures);
            return;
        }

        entries.retain(|_, entry| entry.until > now);
        if entries.len() >= self.max_peers {
            return;
        }
        entries.insert(
            peer,
            Entry {
                failures: 1,
                until: now + INITIAL_DELAY,
            },
        );
    }
}

fn backoff_delay(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(MAX_EXPONENTIAL_SHIFT);
    INITIAL_DELAY.saturating_mul(1_u32 << shift).min(MAX_DELAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_doubles_and_caps_at_one_minute() {
        assert_eq!(backoff_delay(1), Duration::from_secs(1));
        assert_eq!(backoff_delay(2), Duration::from_secs(2));
        assert_eq!(backoff_delay(3), Duration::from_secs(4));
        assert_eq!(backoff_delay(6), Duration::from_secs(32));
        assert_eq!(backoff_delay(7), Duration::from_secs(60));
        assert_eq!(backoff_delay(30), Duration::from_secs(60));
    }

    #[test]
    fn repeated_failures_extend_the_existing_peer_backoff() {
        let backoff = PeerBackoff::with_capacity(2);
        backoff.record_failure("peer-a");
        backoff.record_failure("peer-a");
        let entries = backoff.entries.lock().unwrap();
        let entry = entries.get("peer-a").expect("failure entry");
        assert_eq!(entry.failures, 2);
        assert!(entry.until > Instant::now() + Duration::from_millis(1500));
    }

    #[test]
    fn success_clears_a_peer_and_active_entries_are_never_evicted_for_capacity() {
        let backoff = PeerBackoff::with_capacity(1);
        backoff.record_failure("peer-a");
        backoff.record_failure("peer-b");
        assert!(backoff.is_backed_off(&"peer-a"));
        assert!(!backoff.is_backed_off(&"peer-b"));
        assert_eq!(backoff.entries.lock().unwrap().len(), 1);

        backoff.clear(&"peer-a");
        assert!(!backoff.is_backed_off(&"peer-a"));
        backoff.record_failure("peer-b");
        assert!(backoff.is_backed_off(&"peer-b"));
    }
}
