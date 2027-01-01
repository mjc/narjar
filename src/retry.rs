//! Shared exponential backoff and unbiased retry jitter.

use std::time::Duration;

const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// Return the exponentially increased delay for a zero-based retry index.
///
/// Doubling stops as soon as the configured ceiling is reached, so even a
/// saturated retry counter takes a bounded number of iterations.
pub(crate) fn exponential_delay(
    retry_index: u32,
    initial: Duration,
    maximum: Duration,
) -> Duration {
    if initial.is_zero() || maximum.is_zero() {
        return Duration::ZERO;
    }

    let mut delay = initial.min(maximum);
    for _ in 0..retry_index {
        if delay >= maximum {
            return maximum;
        }
        delay = delay.saturating_mul(2).min(maximum);
    }
    delay
}

/// Draw equal jitter in `[ceil(base / 2), base]` for each retry attempt.
/// If the system RNG is unavailable, keep the configured upper bound.
pub(crate) fn randomized_delay(base: Duration) -> Duration {
    randomized_delay_with(base, random_u128)
}

/// Draw a delay uniformly from the inclusive range after a server supplied
/// minimum. If the system RNG is unavailable, preserve the minimum.
pub(crate) fn randomized_delay_after(minimum: Duration, maximum: Duration) -> Duration {
    randomized_delay_after_with(minimum, maximum, random_u128)
}

fn randomized_delay_with(base: Duration, random: impl FnMut() -> Option<u128>) -> Duration {
    jittered_delay_with(base, random).unwrap_or(base)
}

fn randomized_delay_after_with(
    minimum: Duration,
    maximum: Duration,
    random: impl FnMut() -> Option<u128>,
) -> Duration {
    jitter_after_with(minimum, maximum, random).unwrap_or(minimum)
}

fn jittered_delay_with(base: Duration, random: impl FnMut() -> Option<u128>) -> Option<Duration> {
    let nanos = base.as_nanos();
    let lower = nanos.div_ceil(2);
    let width = nanos - lower + 1;
    sample_below(width, random).map(|offset| duration_from_nanos(lower + offset))
}

fn jitter_after_with(
    minimum: Duration,
    maximum: Duration,
    random: impl FnMut() -> Option<u128>,
) -> Option<Duration> {
    let minimum_nanos = minimum.as_nanos();
    let maximum_nanos = maximum.max(minimum).as_nanos();
    let width = maximum_nanos - minimum_nanos + 1;
    sample_below(width, random).map(|offset| duration_from_nanos(minimum_nanos + offset))
}

/// Uniformly select an offset without modulo bias. Rejection sampling discards
/// the short prefix that would otherwise make some residues more likely.
fn sample_below(width: u128, mut random: impl FnMut() -> Option<u128>) -> Option<u128> {
    if width == 0 {
        return None;
    }
    let rejected_prefix = width.wrapping_neg() % width;
    loop {
        let value = random()?;
        if value >= rejected_prefix {
            return Some(value % width);
        }
    }
}

fn random_u128() -> Option<u128> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(u128::from_ne_bytes(bytes))
}

fn duration_from_nanos(nanos: u128) -> Duration {
    Duration::new(
        u64::try_from(nanos / NANOS_PER_SECOND).expect("a sampled delay is bounded by a Duration"),
        (nanos % NANOS_PER_SECOND) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_delay_doubles_and_caps_without_shift_overflow() {
        let initial = Duration::from_secs(1);
        let maximum = Duration::from_secs(60);
        assert_eq!(exponential_delay(0, initial, maximum), initial);
        assert_eq!(
            exponential_delay(1, initial, maximum),
            Duration::from_secs(2)
        );
        assert_eq!(
            exponential_delay(2, initial, maximum),
            Duration::from_secs(4)
        );
        assert_eq!(
            exponential_delay(5, initial, maximum),
            Duration::from_secs(32)
        );
        assert_eq!(exponential_delay(6, initial, maximum), maximum);
        assert_eq!(exponential_delay(u32::MAX, initial, maximum), maximum);
        assert_eq!(
            exponential_delay(0, Duration::from_secs(90), maximum),
            maximum
        );
        assert_eq!(
            exponential_delay(u32::MAX, Duration::ZERO, maximum),
            Duration::ZERO
        );
    }

    #[test]
    fn jitter_ranges_include_both_bounds_and_are_deterministic() {
        let base = Duration::from_millis(1001);
        let lower_nanos = base.as_nanos().div_ceil(2);
        let width = base.as_nanos() - lower_nanos + 1;
        let rejected_prefix = width.wrapping_neg() % width;
        let low = jittered_delay_with(base, || Some(rejected_prefix)).unwrap();
        let high = jittered_delay_with(base, || Some(rejected_prefix + width - 1)).unwrap();
        assert_eq!(low, Duration::from_micros(500_500));
        assert_eq!(high, base);

        let minimum = Duration::from_secs(3);
        let maximum = Duration::from_secs(4);
        let width = maximum.as_nanos() - minimum.as_nanos() + 1;
        let rejected_prefix = width.wrapping_neg() % width;
        assert_eq!(
            jitter_after_with(minimum, maximum, || Some(rejected_prefix)).unwrap(),
            minimum
        );
        assert_eq!(
            jitter_after_with(minimum, maximum, || Some(rejected_prefix + width - 1)).unwrap(),
            maximum
        );
    }

    #[test]
    fn modulo_bias_prefix_is_rejected_before_mapping() {
        // 2^128 leaves one extra value in residue zero for width three. Reject
        // that value so the accepted domain has an equal number per residue.
        let mut values = [0_u128, 1, 2, 3].into_iter();
        let samples = (0..3)
            .map(|_| sample_below(3, || values.next()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(samples, vec![1_u128, 2, 0]);
        assert!(values.next().is_none());
    }

    #[test]
    fn rng_failure_uses_safe_delay_fallbacks() {
        let base = Duration::from_secs(5);
        assert_eq!(randomized_delay_with(base, || None), base);
        assert_eq!(
            randomized_delay_after_with(base, Duration::from_secs(10), || None),
            base
        );
    }
}
