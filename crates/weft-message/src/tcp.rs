//! Re-establishing a TCP connection (4.15.2.2): a node that connects to a
//! peer and loses the connection waits a random time drawn from a
//! Fibonacci sequence before trying again, and gives up its own attempt
//! when the peer connects to it first. The node runtime only ever
//! accepts connections; this is for a client of the message layer that
//! makes them.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use weft_crypto::Drbg;

/// When to connect to one peer again.
#[derive(Clone, Debug)]
pub struct Reconnect {
    peer: SocketAddr,
    unit: Duration,
    /// Closures since the last connection that held.
    failures: u32,
    due: Option<Instant>,
}

impl Reconnect {
    /// A schedule for `peer`; `unit` is the first step of the sequence,
    /// the caller's to choose.
    pub fn new(peer: SocketAddr, unit: Duration) -> Self {
        Self {
            peer,
            unit,
            failures: 0,
            due: None,
        }
    }

    /// The peer.
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// The n-th Fibonacci number (1, 1, 2, 3, 5, ...), saturating.
    fn fibonacci(n: u32) -> u64 {
        let (mut a, mut b) = (1u64, 1u64);
        for _ in 1..n {
            let c = a.saturating_add(b);
            a = b;
            b = c;
        }
        a
    }

    /// The connection closed at `now`: the next attempt is due after a
    /// random time between nothing and the next step of the sequence
    /// (CORE-4.15.2.2-003), so that two peers seldom try at once
    /// (CORE-4.15.2.2-005). Returns when.
    pub fn closed(&mut self, now: Instant, drbg: &mut Drbg) -> Instant {
        self.failures = self.failures.saturating_add(1);
        let step = self
            .unit
            .saturating_mul(u32::try_from(Self::fibonacci(self.failures)).unwrap_or(u32::MAX));
        let mut b = [0u8; 4];
        drbg.generate(&mut b, &[]);
        let fraction = f64::from(u32::from_le_bytes(b)) / 4_294_967_296.0;
        let at = now + step.mul_f64(fraction);
        self.due = Some(at);
        at
    }

    /// When the next attempt is due, if one is waiting.
    pub fn due(&self) -> Option<Instant> {
        self.due
    }

    /// Whether an attempt is due at `now`; taking it clears the timer.
    pub fn take_due(&mut self, now: Instant) -> bool {
        match self.due {
            Some(t) if t <= now => {
                self.due = None;
                true
            }
            _ => false,
        }
    }

    /// The connection this side made is up: the sequence starts over.
    pub fn connected(&mut self) {
        self.failures = 0;
        self.due = None;
    }

    /// A connection came in from `from`. From this peer, the waiting
    /// attempt is dropped: the peer's connection serves instead
    /// (CORE-4.15.2.2-004). Returns whether it was.
    pub fn peer_connected(&mut self, from: IpAddr) -> bool {
        if from != self.peer.ip() || self.due.is_none() {
            return false;
        }
        self.due = None;
        self.failures = 0;
        true
    }
}
