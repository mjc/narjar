//! Small bounded jitter helpers for retry delays.

use std::time::Duration;

/// Return equal jitter in `[ceil(base / 2), base]` for a supplied random value.
/// Supplying the random bits keeps the delay policy deterministic in tests.
pub(crate) fn jittered_delay(base: Duration, random: u64) -> Duration {
    let nanos = base.as_nanos();
    let lower = nanos.div_ceil(2);
    let width = nanos.saturating_sub(lower).saturating_add(1);
    let selected = lower.saturating_add(u128::from(random) % width);
    Duration::new(
        (selected / 1_000_000_000).min(u128::from(u64::MAX)) as u64,
        (selected % 1_000_000_000) as u32,
    )
}

/// Add bounded jitter after a server supplied minimum delay.
pub(crate) fn jitter_after(minimum: Duration, maximum: Duration, random: u64) -> Duration {
    let minimum_nanos = minimum.as_nanos();
    let maximum_nanos = maximum.max(minimum).as_nanos();
    let width = maximum_nanos - minimum_nanos + 1;
    let selected = minimum_nanos + u128::from(random) % width;
    Duration::new(
        (selected / 1_000_000_000).min(u128::from(u64::MAX)) as u64,
        (selected % 1_000_000_000) as u32,
    )
}

pub(crate) fn randomized_delay_after(minimum: Duration, maximum: Duration) -> Duration {
    let mut bytes = [0; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return minimum;
    }
    jitter_after(minimum, maximum, u64::from_ne_bytes(bytes))
}

/// Draw process-local random jitter. If the system RNG is unavailable, retain
/// the configured upper bound rather than changing retry limits.
pub(crate) fn randomized_delay(base: Duration) -> Duration {
    let mut bytes = [0; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return base;
    }
    jittered_delay(base, u64::from_ne_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_is_bounded_and_deterministic() {
        let base = Duration::from_millis(1001);
        let low = jittered_delay(base, 0);
        let high = jittered_delay(base, u64::MAX);
        assert_eq!(low, Duration::from_micros(500_500));
        assert!(high <= base);
        assert!(high >= low);
        assert_eq!(jittered_delay(base, 7), jittered_delay(base, 7));
        assert!(
            jitter_after(Duration::from_secs(3), Duration::from_secs(4), 0)
                >= Duration::from_secs(3)
        );
        assert!(
            jitter_after(Duration::from_secs(3), Duration::from_secs(4), u64::MAX)
                <= Duration::from_secs(4)
        );
    }
}
