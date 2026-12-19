//! Message counters (Core 4.6): outgoing counters and the message reception
//! state used for duplicate detection and replay prevention.

use weft_crypto::Drbg;

/// MSG_COUNTER_WINDOW_SIZE (4.11.2, Table 20).
pub const MSG_COUNTER_WINDOW_SIZE: u32 = 32;

/// An initial counter value: `Crypto_DRBG(len = 28) + 1`, so 1 to 2^28
/// (CORE-4.6.1.1-001).
pub fn initial_counter(drbg: &mut Drbg) -> u32 {
    let mut b = [0u8; 4];
    drbg.generate(&mut b, &[]);
    (u32::from_le_bytes(b) & 0x0FFF_FFFF) + 1
}

/// An outgoing message counter (4.6.1, 4.6.6).
#[derive(Clone, Debug)]
pub struct OutgoingCounter {
    value: u32,
}

/// The value to put in a message, from [`OutgoingCounter::advance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextCounter {
    /// The Message Counter for the message.
    pub value: u32,
    /// The counter wrapped from 0xFFFF_FFFF to 0 to produce this value. For
    /// a secure unicast session the key expires after this message
    /// (4.6.6 step 3a, CORE-4.6.6-005).
    pub wrapped: bool,
}

impl OutgoingCounter {
    /// A counter with a random initial value (CORE-4.6.1.1-001,
    /// CORE-4.6.1.2-002, CORE-4.6.2-003).
    pub fn new(drbg: &mut Drbg) -> Self {
        Self {
            value: initial_counter(drbg),
        }
    }

    /// A counter that continues from a stored value (for counters a node
    /// persists).
    pub fn starting_at(value: u32) -> Self {
        Self { value }
    }

    /// The current value.
    pub fn current(&self) -> u32 {
        self.value
    }

    /// 4.6.6 steps 2 and 3: increments the counter by one and returns the
    /// incremented value, which is stored as the current one
    /// (CORE-4.6.6-004).
    pub fn advance(&mut self) -> NextCounter {
        let (value, wrapped) = self.value.overflowing_add(1);
        self.value = value;
        NextCounter { value, wrapped }
    }
}

/// Which acceptance rule applies to a message reception state (4.6.5.2,
/// 4.6.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterRule {
    /// Encrypted messages of a secure unicast session: counters never roll
    /// over (4.6.5.2.1).
    SecureUnicast,
    /// Encrypted group messages: counters roll over (4.6.5.2.2).
    Group,
    /// Unencrypted messages (4.6.5.3).
    Unencrypted,
}

/// Message reception state (4.6.5.1): the largest counter seen and a bitmap
/// of the MSG_COUNTER_WINDOW_SIZE counters below it. Bit `i` records
/// whether `max - 1 - i` arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceptionState {
    rule: CounterRule,
    max: u32,
    bitmap: u32,
    /// `max` was given by message counter synchronization and has not
    /// arrived yet.
    max_unseen: bool,
}

impl ReceptionState {
    /// 4.6.5.4: max_message_counter set to the given value and the bitmap
    /// to all ones, so that only counters after `max` are new
    /// (CORE-4.6.5.4-006, CORE-4.6.5.4-007). The peer, message type and key
    /// a state belongs to are where the caller keeps it: in a session
    /// context or a per-peer table (CORE-4.6.5.4-001 to CORE-4.6.5.4-005).
    pub fn new(rule: CounterRule, max: u32) -> Self {
        Self {
            rule,
            max,
            bitmap: u32::MAX,
            max_unseen: false,
        }
    }

    /// The state of a group peer whose data counter MCSP has just given
    /// (4.18.5): max_message_counter the Synchronized Counter and the
    /// bitmap cleared, so that the counters in the window up to and
    /// including it are each new once, and later ones are new. The
    /// Synchronized Counter is the sender's last used value, usually the
    /// counter of the very message that started the synchronization;
    /// that message is therefore new too.
    pub fn synchronized(synchronized: u32) -> Self {
        Self {
            rule: CounterRule::Group,
            max: synchronized,
            bitmap: 0,
            max_unseen: true,
        }
    }

    /// The state for an unencrypted peer seen for the first time
    /// (4.6.7 step 1c ii): built from the message itself, which is new.
    pub fn first_unencrypted(counter: u32) -> Self {
        Self {
            rule: CounterRule::Unencrypted,
            max: counter,
            bitmap: u32::MAX,
            max_unseen: false,
        }
    }

    /// The largest counter received.
    pub fn max(&self) -> u32 {
        self.max
    }

    /// Checks `counter` and, if it is new, records it. Returns `true` when
    /// the message is a duplicate (4.6.7).
    pub fn check_and_record(&mut self, counter: u32) -> bool {
        match self.rule {
            CounterRule::SecureUnicast => {
                if counter > self.max {
                    self.advance(counter);
                    false
                } else {
                    self.check_window(counter).unwrap_or(true)
                }
            }
            CounterRule::Group => {
                let ahead = counter.wrapping_sub(self.max);
                if (1..1 << 31).contains(&ahead) {
                    self.advance(counter);
                    false
                } else {
                    self.check_window(counter).unwrap_or(true)
                }
            }
            CounterRule::Unencrypted => {
                if counter == self.max {
                    return true;
                }
                match self.check_window(counter) {
                    Some(dup) => dup,
                    None => {
                        // Ahead, or behind the window (a peer that
                        // rebooted): new either way, and the window moves
                        // to it, backwards across zero if need be
                        // (CORE-4.6.5.3-002, CORE-4.6.5.3-003).
                        let ahead = counter.wrapping_sub(self.max);
                        if (1..1 << 31).contains(&ahead) {
                            self.advance(counter);
                        } else {
                            self.max = counter;
                            self.bitmap = 0;
                        }
                        false
                    }
                }
            }
        }
    }

    /// For a counter inside the window, `Some(duplicate)` after recording a
    /// new one; `None` outside the window. `max` itself is never new.
    fn check_window(&mut self, counter: u32) -> Option<bool> {
        let behind = self.max.wrapping_sub(counter);
        if behind == 0 {
            let first = self.max_unseen;
            self.max_unseen = false;
            return Some(!first);
        }
        if behind > MSG_COUNTER_WINDOW_SIZE {
            return None;
        }
        let bit = 1u32 << (behind - 1);
        if self.bitmap & bit != 0 {
            Some(true)
        } else {
            self.bitmap |= bit;
            Some(false)
        }
    }

    fn advance(&mut self, counter: u32) {
        let shift = counter.wrapping_sub(self.max);
        self.bitmap = if shift > MSG_COUNTER_WINDOW_SIZE {
            0
        } else {
            // The old max moves to offset shift - 1.
            let moved = if shift == MSG_COUNTER_WINDOW_SIZE {
                0
            } else {
                self.bitmap << shift
            };
            // The old max counts as received, unless MCSP gave it and it
            // never came.
            let old = if self.max_unseen { 0 } else { 1 << (shift - 1) };
            moved | old
        };
        self.max = counter;
        self.max_unseen = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: CORE-4.6.1.1-001, CORE-4.6.1.2-001, CORE-4.6.1.2-002, CORE-4.6.2-003
    #[test]
    fn initial_values_in_range() {
        let mut d = Drbg::new(b"counter test");
        for _ in 0..2000 {
            let v = initial_counter(&mut d);
            assert!((1..=1 << 28).contains(&v));
        }
        let mut c = OutgoingCounter::new(&mut d);
        let first = c.current();
        assert_eq!(c.advance().value, first + 1);
    }

    // req: CORE-4.6.6-004, CORE-4.6.6-005
    #[test]
    fn increment_and_wrap() {
        let mut c = OutgoingCounter::starting_at(u32::MAX - 1);
        assert_eq!(
            c.advance(),
            NextCounter {
                value: u32::MAX,
                wrapped: false
            }
        );
        assert_eq!(
            c.advance(),
            NextCounter {
                value: 0,
                wrapped: true
            }
        );
        assert_eq!(
            c.advance(),
            NextCounter {
                value: 1,
                wrapped: false
            }
        );
    }

    // req: CORE-4.6.5-001, CORE-4.6.5.2-001, CORE-4.6.5.2-002, CORE-4.6.5.2-003, CORE-4.6.5.4-006, CORE-4.6.5.4-007, CORE-4.6.7-001
    #[test]
    fn secure_unicast_rule() {
        let mut s = ReceptionState::new(CounterRule::SecureUnicast, 0);
        assert!(s.check_and_record(0), "max itself is not new");
        assert!(!s.check_and_record(100));
        assert!(s.check_and_record(100));
        assert!(!s.check_and_record(99));
        assert!(s.check_and_record(99));
        assert!(!s.check_and_record(68), "oldest counter in the window");
        assert!(s.check_and_record(67), "behind the window");
        assert!(!s.check_and_record(u32::MAX));
        assert!(s.check_and_record(5), "no rollover for unicast");
        // The initial all-ones bitmap refuses the window below the start.
        let mut s = ReceptionState::new(CounterRule::SecureUnicast, 50);
        assert!(s.check_and_record(49));
        assert!(!s.check_and_record(51));
        assert!(!s.check_and_record(50 + 33));
        assert!(!s.check_and_record(51 + 1));
    }

    // req: CORE-4.6.5.2-004, CORE-4.6.5.2-005, CORE-4.6.5.2-006, CORE-4.6.5.2-007
    #[test]
    fn group_rule_rolls_over() {
        let mut s = ReceptionState::new(CounterRule::Group, u32::MAX - 2);
        assert!(!s.check_and_record(3), "ahead across zero");
        assert_eq!(s.max(), 3);
        assert!(s.check_and_record(3));
        assert!(!s.check_and_record(u32::MAX), "in window, not yet seen");
        assert!(s.check_and_record(u32::MAX));
        assert!(
            s.check_and_record(u32::MAX - 2),
            "old max, recorded on advance"
        );
        assert!(
            s.check_and_record(3u32.wrapping_sub(33)),
            "just behind the window"
        );
        assert!(
            s.check_and_record(3u32.wrapping_sub(1 << 31)),
            "half the space behind"
        );
        assert!(
            !s.check_and_record(3u32.wrapping_add((1 << 31) - 1)),
            "half the space ahead"
        );
    }

    // req: CORE-4.6.5.3-001, CORE-4.6.5.3-002, CORE-4.6.5.3-003
    #[test]
    fn unencrypted_rule_resets_behind() {
        let mut s = ReceptionState::first_unencrypted(10);
        assert!(s.check_and_record(10));
        assert!(!s.check_and_record(11));
        assert!(s.check_and_record(11));
        assert!(s.check_and_record(9), "all ones below the first counter");
        assert!(!s.check_and_record(1000));
        assert!(!s.check_and_record(5), "behind the window: a rebooted peer");
        assert_eq!(s.max(), 5);
        assert!(!s.check_and_record(4), "window cleared on roll back");
        assert!(s.check_and_record(4));
        // Near zero, the window covers counters near the top of the range.
        let mut s = ReceptionState::first_unencrypted(2);
        assert!(
            s.check_and_record(u32::MAX - 5),
            "inside the window across zero"
        );
        assert!(
            !s.check_and_record(u32::MAX - 40),
            "behind the window across zero"
        );
        assert_eq!(s.max(), u32::MAX - 40);
    }

    #[test]
    fn advance_by_window_size() {
        let mut s = ReceptionState::new(CounterRule::SecureUnicast, 0);
        assert!(!s.check_and_record(1));
        assert!(!s.check_and_record(33));
        assert!(s.check_and_record(1), "offset 32 holds the old max");
        assert!(!s.check_and_record(2));
        assert!(!s.check_and_record(70));
        assert!(s.check_and_record(37));
        assert!(!s.check_and_record(38));
    }
}
