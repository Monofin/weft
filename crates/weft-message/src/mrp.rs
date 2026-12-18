//! Message Reliability Protocol parameters and the retransmission timer
//! (Core 4.12.2.1, 4.12.8, 4.13.1).

use std::time::Duration;

/// MRP_MAX_TRANSMISSIONS (Table 22).
pub const MRP_MAX_TRANSMISSIONS: u32 = 5;
/// MRP_BACKOFF_BASE (Table 22).
pub const MRP_BACKOFF_BASE: f64 = 1.6;
/// MRP_BACKOFF_JITTER (Table 22).
pub const MRP_BACKOFF_JITTER: f64 = 0.25;
/// MRP_BACKOFF_MARGIN (Table 22).
pub const MRP_BACKOFF_MARGIN: f64 = 1.1;
/// MRP_BACKOFF_THRESHOLD (Table 22).
pub const MRP_BACKOFF_THRESHOLD: u32 = 1;
/// MRP_STANDALONE_ACK_TIMEOUT (Table 22).
pub const MRP_STANDALONE_ACK_TIMEOUT: Duration = Duration::from_millis(200);

/// The session parameters MRP depends on (Table 23), as a peer advertises
/// them through discovery or session establishment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MrpParameters {
    /// SESSION_IDLE_INTERVAL.
    pub idle_interval: Duration,
    /// SESSION_ACTIVE_INTERVAL.
    pub active_interval: Duration,
    /// SESSION_ACTIVE_THRESHOLD.
    pub active_threshold: Duration,
}

impl Default for MrpParameters {
    /// The defaults of Table 23: 500 ms idle, 300 ms active and a 4000 ms
    /// active threshold, used unless the peer advertises other values
    /// (CORE-4.12.8-001).
    fn default() -> Self {
        Self {
            idle_interval: Duration::from_millis(500),
            active_interval: Duration::from_millis(300),
            active_threshold: Duration::from_millis(4000),
        }
    }
}

/// mrpBackoffTime of 4.12.2.1 (CORE-4.12.2.1-004):
/// `i * MRP_BACKOFF_BASE^max(0, n - MRP_BACKOFF_THRESHOLD) * (1 + random * MRP_BACKOFF_JITTER)`
/// with `i = MRP_BACKOFF_MARGIN * interval`, where `interval` is the
/// peer's active or idle interval (CORE-4.12.2.1-006, CORE-4.12.2.1-008),
/// `n` the number of earlier transmissions of the message and `random` in
/// [0, 1).
pub fn backoff(interval: Duration, n: u32, random: f64) -> Duration {
    debug_assert!((0.0..1.0).contains(&random));
    let i = MRP_BACKOFF_MARGIN * interval.as_secs_f64();
    let exp = n.saturating_sub(MRP_BACKOFF_THRESHOLD) as i32;
    Duration::from_secs_f64(i * MRP_BACKOFF_BASE.powi(exp) * (1.0 + random * MRP_BACKOFF_JITTER))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Table 21, with the default active interval of 300 ms.
    // req: CORE-4.12.2.1-004, CORE-4.12.2.1-008, CORE-4.12.2.1-009, CORE-4.12.8-001
    #[test]
    fn table_21() {
        let active = MrpParameters::default().active_interval;
        let min = [330, 330, 528, 845, 1352];
        let max = [413, 413, 660, 1056, 1690];
        let (mut min_total, mut max_total) = (0, 0);
        for n in 0..5 {
            let lo = (backoff(active, n, 0.0).as_secs_f64() * 1000.0).round() as u128;
            let hi = backoff(active, n, 0.999_999_9).as_secs_f64() * 1000.0;
            assert_eq!(lo, min[n as usize], "min jitter, transmission {n}");
            assert_eq!(
                hi.ceil() as u128,
                max[n as usize],
                "max jitter, transmission {n}"
            );
            min_total += lo;
            max_total += hi.ceil() as u128;
        }
        assert_eq!(min_total, 3385);
        assert!((4230..=4232).contains(&max_total));
    }
}
