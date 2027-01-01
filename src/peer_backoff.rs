//! Bounded exponential backoff shared by peer transports.

use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

const DEFAULT_MAX_PEERS: usize = 1024;
const INITIAL_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
struct Entry {
    failures: u32,
    until: Instant,
    touched: u64,
}

#[derive(Debug)]
struct BackoffState<K> {
    entries: BTreeMap<K, Entry>,
    touch_clock: u64,
}

impl<K: Ord + Clone> BackoffState<K> {
    fn touch(&mut self) -> u64 {
        if self.touch_clock == u64::MAX {
            self.compact_touch_order();
        }
        let touched = self.touch_clock;
        self.touch_clock += 1;
        touched
    }

    fn compact_touch_order(&mut self) {
        let mut peers = self
            .entries
            .iter()
            .map(|(peer, entry)| (entry.touched, peer.clone()))
            .collect::<Vec<_>>();
        peers.sort();
        for (rank, (_, peer)) in peers.into_iter().enumerate() {
            self.entries
                .get_mut(&peer)
                .expect("the peer remains in the locked backoff state")
                .touched = u64::try_from(rank).expect("a bounded peer table fits in u64");
        }
        self.touch_clock =
            u64::try_from(self.entries.len()).expect("a bounded peer table fits in u64");
    }
}

/// Tracks transient failures without allowing discovered peers to grow memory
/// use without bound. At capacity, the earliest expired history is evicted;
/// when all entries are active, the least recently failed entry is evicted to
/// admit a new peer. This guarantees progress for newly discovered peers, but
/// active retry protection is necessarily finite: sustained churn beyond the
/// configured capacity can evict a still-backed-off peer and let it be tried
/// again. Admission is best-effort because checking does not reserve a slot.
#[derive(Debug)]
pub(crate) struct PeerBackoff<K> {
    state: Mutex<BackoffState<K>>,
    max_peers: usize,
}

impl<K: Ord + Clone> Default for PeerBackoff<K> {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_PEERS)
    }
}

impl<K: Ord + Clone> PeerBackoff<K> {
    pub(crate) fn with_capacity(max_peers: usize) -> Self {
        Self {
            state: Mutex::new(BackoffState {
                entries: BTreeMap::new(),
                touch_clock: 0,
            }),
            max_peers,
        }
    }

    pub(crate) fn is_backed_off(&self, peer: &K) -> bool {
        self.is_backed_off_at(peer, Instant::now())
    }

    fn is_backed_off_at(&self, peer: &K, now: Instant) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.entries.get(peer) {
            Some(entry) => now < entry.until,
            // Unknown peers are never rejected by a full history cache. The
            // cache bounds retained history; evicting the least recently
            // touched entry admits new peers fairly without a racy check-then-
            // reserve protocol. Jitter bounds synchronized retries after loss.
            None => false,
        }
    }

    pub(crate) fn clear(&self, peer: &K) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .remove(peer);
    }

    pub(crate) fn record_failure(&self, peer: K) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.record_failure_locked(&mut state, peer, Instant::now(), None);
    }

    #[cfg(test)]
    fn record_failure_at(&self, peer: K, now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.record_failure_locked(&mut state, peer, now, None);
    }

    #[cfg(test)]
    fn record_failure_at_with_delay(&self, peer: K, now: Instant, delay: Duration) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.record_failure_locked(&mut state, peer, now, Some(delay));
    }

    fn record_failure_locked(
        &self,
        state: &mut BackoffState<K>,
        peer: K,
        now: Instant,
        delay: Option<Duration>,
    ) {
        if self.max_peers == 0 {
            return;
        }
        let touched = state.touch();
        if let Some(entry) = state.entries.get_mut(&peer) {
            entry.failures = entry.failures.saturating_add(1);
            let next_until = now
                + delay.unwrap_or_else(|| {
                    crate::retry::randomized_delay(backoff_delay(entry.failures))
                });
            entry.until = entry.until.max(next_until);
            entry.touched = touched;
            return;
        }

        if state.entries.len() >= self.max_peers {
            let expired = state
                .entries
                .iter()
                .filter(|(_, entry)| entry.until <= now)
                .min_by_key(|(_, entry)| entry.until)
                .map(|(peer, _)| peer.clone());
            let victim = expired.or_else(|| {
                state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.touched)
                    .map(|(peer, _)| peer.clone())
            });
            if let Some(victim) = victim {
                state.entries.remove(&victim);
            }
        }
        state.entries.insert(
            peer,
            Entry {
                failures: 1,
                until: now
                    + delay.unwrap_or_else(|| crate::retry::randomized_delay(backoff_delay(1))),
                touched,
            },
        );
    }
}

fn backoff_delay(failures: u32) -> Duration {
    crate::retry::exponential_delay(failures.saturating_sub(1), INITIAL_DELAY, MAX_DELAY)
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
    fn expired_history_survives_unrelated_failure_below_capacity() {
        let backoff = PeerBackoff::with_capacity(3);
        let now = Instant::now();
        backoff.record_failure_at("peer-a", now);
        backoff.record_failure_at("peer-b", now + Duration::from_secs(1));
        backoff.record_failure_at_with_delay(
            "peer-a",
            now + Duration::from_secs(1),
            Duration::from_secs(2),
        );
        let state = backoff.state.lock().unwrap();
        let entry = state.entries.get("peer-a").expect("failure entry");
        assert_eq!(entry.failures, 2);
        assert!(entry.until >= now + Duration::from_secs(2));
        assert!(entry.until <= now + Duration::from_secs(3));
    }

    #[test]
    fn failure_extension_never_shortens_an_existing_deadline() {
        let backoff = PeerBackoff::with_capacity(2);
        let now = Instant::now();
        backoff.record_failure_at_with_delay("a", now, Duration::from_secs(20));
        backoff.record_failure_at_with_delay(
            "a",
            now + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let state = backoff.state.lock().unwrap();
        assert_eq!(
            state.entries.get("a").unwrap().until,
            now + Duration::from_secs(20)
        );
        assert_eq!(state.entries.get("a").unwrap().failures, 2);
    }

    #[test]
    fn saturated_failure_count_does_not_wrap_or_shorten_its_deadline() {
        let backoff = PeerBackoff::with_capacity(1);
        let now = Instant::now();
        backoff.record_failure_at_with_delay("a", now, Duration::from_secs(20));
        backoff
            .state
            .lock()
            .unwrap()
            .entries
            .get_mut("a")
            .unwrap()
            .failures = u32::MAX;

        backoff.record_failure_at_with_delay(
            "a",
            now + Duration::from_secs(1),
            Duration::from_secs(1),
        );

        let state = backoff.state.lock().unwrap();
        let entry = state.entries.get("a").unwrap();
        assert_eq!(entry.failures, u32::MAX);
        assert_eq!(entry.until, now + Duration::from_secs(20));
    }

    #[test]
    fn successful_clear_and_capacity_eviction_allow_new_peers() {
        let backoff = PeerBackoff::with_capacity(1);
        let now = Instant::now();
        backoff.record_failure_at_with_delay("peer-a", now, INITIAL_DELAY);
        backoff.record_failure_at_with_delay("peer-b", now, INITIAL_DELAY);
        assert!(backoff.is_backed_off_at(&"peer-b", now));
        assert_eq!(backoff.state.lock().unwrap().entries.len(), 1);

        backoff.clear(&"peer-b");
        assert!(!backoff.is_backed_off_at(&"peer-b", now));
    }

    #[test]
    fn full_capacity_evicts_only_the_earliest_expired_entry() {
        let backoff = PeerBackoff::with_capacity(3);
        let now = Instant::now();
        backoff.record_failure_at_with_delay("a", now, Duration::from_secs(1));
        backoff.record_failure_at_with_delay(
            "b",
            now + Duration::from_millis(100),
            Duration::from_secs(1),
        );
        backoff.record_failure_at_with_delay(
            "c",
            now + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let later = now + Duration::from_millis(1100);
        assert!(!backoff.is_backed_off_at(&"a", later));
        assert!(!backoff.is_backed_off_at(&"new", later));
        backoff.record_failure_at("new", later);
        let state = backoff.state.lock().unwrap();
        assert_eq!(state.entries.len(), 3);
        assert!(!state.entries.contains_key("a"));
        assert!(state.entries.contains_key("b"));
        assert!(state.entries.contains_key("c"));
        assert!(state.entries.contains_key("new"));
    }

    #[test]
    fn full_active_capacity_evicts_history_to_admit_unknown_peer() {
        let backoff = PeerBackoff::with_capacity(1);
        let now = Instant::now();
        backoff.record_failure_at_with_delay("a", now, INITIAL_DELAY);
        assert!(!backoff.is_backed_off_at(&"b", now));
        backoff.record_failure_at_with_delay("b", now, INITIAL_DELAY);
        let state = backoff.state.lock().unwrap();
        assert_eq!(state.entries.len(), 1);
        assert!(!state.entries.contains_key("a"));
        assert!(state.entries.contains_key("b"));
    }

    #[test]
    fn full_capacity_prefers_expired_history_then_uses_lru_to_admit_unknown_peer() {
        let backoff = PeerBackoff::with_capacity(2);
        let now = Instant::now();
        backoff.record_failure_at_with_delay("expired", now, Duration::from_secs(1));
        backoff.record_failure_at_with_delay("active", now, Duration::from_secs(30));
        backoff.record_failure_at_with_delay(
            "new",
            now + Duration::from_secs(2),
            Duration::from_secs(1),
        );
        let state = backoff.state.lock().unwrap();
        assert!(!state.entries.contains_key("expired"));
        assert!(state.entries.contains_key("active"));
        assert!(state.entries.contains_key("new"));
    }

    #[test]
    fn concurrent_new_failures_are_serialized_and_capacity_remains_bounded() {
        let backoff = std::sync::Arc::new(PeerBackoff::with_capacity(8));
        let now = Instant::now();
        std::thread::scope(|scope| {
            for peer in 0..64 {
                let backoff = backoff.clone();
                scope.spawn(move || backoff.record_failure_at_with_delay(peer, now, INITIAL_DELAY));
            }
        });
        let state = backoff.state.lock().unwrap();
        assert_eq!(state.entries.len(), 8);
        assert!(state.entries.values().all(|entry| entry.failures == 1));
    }

    #[test]
    fn saturated_touch_clock_compacts_recency_without_changing_eviction_order() {
        let backoff = PeerBackoff::with_capacity(2);
        let now = Instant::now();
        backoff.record_failure_at_with_delay("older", now, INITIAL_DELAY);
        backoff.record_failure_at_with_delay("newer", now, INITIAL_DELAY);
        backoff.state.lock().unwrap().touch_clock = u64::MAX;

        backoff.record_failure_at_with_delay("newer", now, INITIAL_DELAY);
        backoff.record_failure_at_with_delay("admitted", now, INITIAL_DELAY);

        let state = backoff.state.lock().unwrap();
        assert!(!state.entries.contains_key("older"));
        assert!(state.entries.contains_key("newer"));
        assert!(state.entries.contains_key("admitted"));
        assert!(state.touch_clock < u64::MAX);
    }

    #[test]
    fn zero_capacity_never_retains_a_peer() {
        let backoff = PeerBackoff::with_capacity(0);
        backoff.record_failure_at_with_delay("peer", Instant::now(), INITIAL_DELAY);
        assert!(!backoff.is_backed_off(&"peer"));
        assert!(backoff.state.lock().unwrap().entries.is_empty());
    }
}
