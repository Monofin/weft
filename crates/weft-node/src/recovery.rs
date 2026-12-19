//! Network Recovery (Core 5.9), node side, provisional: what a Recovery
//! Node does once it has lost its operational network, as a state
//! machine with no I/O.
//!
//! The radios are the application's. The node tells them what to do with
//! [`RecoveryAction`]s ([`crate::runtime::Node::take_recovery_actions`]):
//! keep reconnecting with the existing credentials, start or stop the
//! recovery announcement on the commissioning channels it has (BLE, Wi-Fi
//! USD), suspend and resume the autonomous attempts. The advertising
//! payloads are built here ([`ble_service_data`], [`ble_advertising_data`],
//! [`paf_service_info`]); the timing (the grace period before recovery
//! mode, the 48-hour Extended Announcement, the manufacturer's interval
//! after it) is kept here too.
//!
//! The flow:
//!
//! 1. [`Flow::lost`]: the node keeps trying its network for
//!    [`RECONNECT_GRACE`] (5.9.3 step 3), then enters recovery mode:
//!    NetworkRecoveryReason is set and the announcement starts, at the
//!    Extended Announcement rate, for [`RECOVERY_ANNOUNCEMENT`] (step 4,
//!    5.4.2.3.2). Reconnection attempts go on all the while.
//! 2. When the announcement ends, attempts go on at the manufacturer's
//!    interval (step 5); [`Flow::initial_steps`] (the user did what
//!    CommissioningModeInitialStepsHint says) starts the announcement
//!    again.
//! 3. [`Flow::secured`]: an Administrator opened CASE over a recovery
//!    channel (step 9): autonomous attempts are suspended; the node arms
//!    its fail-safe (step 10, in the runtime).
//! 4. [`Flow::restored`] with the recovery session up: the node joined
//!    the network with the new credentials (step 14); the rest goes over
//!    the operational network.
//! 5. [`Flow::completed`]: CommissioningComplete over the operational
//!    network committed the fail-safe (step 16): the flow is over.
//!    [`Flow::failed`]: the fail-safe expired or the recovery session
//!    ended first: autonomous attempts resume.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::clusters::general_commissioning::NetworkRecoveryReason;

/// How long a Recovery Node keeps trying its network with the existing
/// credentials before it may enter recovery mode (5.9.3 step 3): Weft
/// waits exactly the least the specification allows.
pub const RECONNECT_GRACE: Duration = Duration::from_secs(120);

/// How long a Recovery Node announces (5.4.2.3.2): 48 hours.
pub const RECOVERY_ANNOUNCEMENT: Duration = Duration::from_secs(48 * 3600);

/// The 16-bit UUID of Matter's BLE service data (Table 36).
pub const MATTER_BLE_UUID: u16 = 0xFFF6;

/// Matter BLE and Wi-Fi PAF Device OpCode for Network Recovery (Tables 71,
/// 77).
pub const OPCODE_NETWORK_RECOVERY: u8 = 0x01;

/// The least BLE advertising interval of Extended Announcement (5.4.2.5.3).
pub const BLE_MIN_INTERVAL: Duration = Duration::from_millis(1200);

/// The nominal BLE advertising interval of Extended Announcement
/// (5.4.2.5.3).
pub const BLE_NOMINAL_INTERVAL: Duration = Duration::from_millis(1285);

/// The Network Recovery service data in Matter's BLE advertisement
/// (Table 74): OpCode, version and reserved bits, the Recovery ID
/// (little-endian), and the flags with Additional Data clear (Weft
/// serves no GATT-based Additional Data).
pub fn ble_service_data(recovery_id: [u8; 8]) -> [u8; 11] {
    let mut d = [0u8; 11];
    d[0] = OPCODE_NETWORK_RECOVERY;
    d[1] = 0;
    // The attribute is an octet string; as a uint64 its first octet is
    // the least significant, so the octets go in as they are.
    d[2..10].copy_from_slice(&recovery_id);
    d[10] = 0;
    d
}

/// The whole advertising data of a Recovery Node (Table 75): Flags with
/// LE Limited Discoverable mode and BR/EDR not supported, then the
/// service data under Matter's UUID.
pub fn ble_advertising_data(recovery_id: [u8; 8]) -> Vec<u8> {
    let sd = ble_service_data(recovery_id);
    let mut a = vec![0x02, 0x01, 0x05];
    a.push((1 + 2 + sd.len()) as u8);
    a.push(0x16);
    a.extend_from_slice(&MATTER_BLE_UUID.to_le_bytes());
    a.extend_from_slice(&sd);
    a
}

/// The service_specific_info of a Recovery Node's Wi-Fi USD publish
/// (5.9.3 step 4, Table 76, Table 77): the Network Recovery OpCode, then
/// the same version byte, Recovery ID and flags as the BLE service data.
pub fn paf_service_info(recovery_id: [u8; 8]) -> Vec<u8> {
    ble_service_data(recovery_id).to_vec()
}

/// The BLE side of a recovery announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BleAnnouncement {
    /// The advertising data (Table 75), as sent.
    pub advertising_data: Vec<u8>,
    /// The Matter service data alone (Table 74).
    pub service_data: [u8; 11],
    /// The advertising interval must be at least this (Extended
    /// Announcement rate, 5.4.2.3.2, 5.4.2.5.3).
    pub min_interval: Duration,
    /// The interval to use.
    pub nominal_interval: Duration,
}

/// The Wi-Fi USD (PAF) side of a recovery announcement: the Publish
/// method's arguments (Table 76) with the Extended Announcement values
/// (5.4.2.6.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PafAnnouncement {
    /// service_name.
    pub service_name: &'static str,
    /// service_specific_info.
    pub service_specific_info: Vec<u8>,
    /// Announcement period, in TUs (1024 µs).
    pub announcement_period_tu: u32,
    /// Time to live: until the announcement ends.
    pub time_to_live: Duration,
    /// Nmin and Nmax of the single-channel publish state.
    pub n: (u8, u8),
    /// Mmin and Mmax of the multiple-channels publish state.
    pub m: (u8, u8),
    /// The Default Publish Channel.
    pub default_channel: u8,
}

/// What a recovery announcement carries, for each channel the node has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    /// The BLE advertisement, when the node has BLE.
    pub ble: Option<BleAnnouncement>,
    /// The Wi-Fi USD publish, when the node has it.
    pub paf: Option<PafAnnouncement>,
    /// When the announcement ends.
    pub until: Instant,
    /// Why the node needs recovery.
    pub reason: NetworkRecoveryReason,
}

/// What the radios are to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Keep trying to reach the operational network with the existing
    /// credentials, on your own schedule: the network is lost, or the
    /// recovery procedure failed and autonomous attempts resume.
    KeepReconnecting,
    /// Try the operational network once now: after the announcement
    /// ended, attempts go at the manufacturer's interval.
    ReconnectOnce,
    /// Stop the autonomous attempts, and do not let them disturb the
    /// recovery session (5.9.3 step 9).
    SuspendReconnecting,
    /// Announce the need for recovery on the commissioning channels, at
    /// the Extended Announcement rate, until the time given.
    Announce(Announcement),
    /// Stop announcing. A connection in progress is not to be dropped
    /// for it (5.4.2.3.2).
    StopAnnouncing,
    /// Recovery is over: the node is on its operational network with
    /// the new configuration committed. Close the recovery channels.
    Recovered,
}

/// Which commissioning channels the node recovers over, and its
/// reconnection interval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryConfig {
    /// The node advertises over BLE.
    pub ble: bool,
    /// The node publishes over Wi-Fi USD.
    pub wifi_paf: bool,
    /// The manufacturer's interval between reconnection attempts once the
    /// announcement has ended (5.9.3 step 5).
    pub reconnect_interval: Duration,
}

impl RecoveryConfig {
    /// Whether the node has a channel to recover over.
    pub fn has_channel(&self) -> bool {
        self.ble || self.wifi_paf
    }
}

/// Where a node is in the flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// On its operational network.
    Online,
    /// The network is lost; the node tries it until `until` before it
    /// enters recovery mode.
    Reconnecting {
        /// The end of the grace period.
        until: Instant,
    },
    /// In recovery mode, announcing until `until`.
    Announcing {
        /// When the announcement ends.
        until: Instant,
    },
    /// In recovery mode, announcement over; trying the network at the
    /// manufacturer's interval, next at `next`.
    Waiting {
        /// The next attempt.
        next: Instant,
    },
    /// An Administrator holds a recovery session over a commissioning
    /// channel.
    Recovering {
        /// The session.
        session: u64,
        /// Whether the node is back on its operational network.
        operational: bool,
    },
}

/// The flow of one node.
#[derive(Clone, Debug)]
pub struct Flow {
    config: RecoveryConfig,
    identifier: [u8; 8],
    phase: Phase,
    reason: Option<NetworkRecoveryReason>,
    /// The reason recovery was entered with, kept for a resumed flow.
    lost_reason: NetworkRecoveryReason,
    /// The end of the announcement in progress, if any.
    announcing: Option<Instant>,
    actions: VecDeque<RecoveryAction>,
}

impl Flow {
    /// A node on its network, with this Recovery Identifier.
    pub fn new(config: RecoveryConfig, identifier: [u8; 8]) -> Self {
        Self {
            config,
            identifier,
            phase: Phase::Online,
            reason: None,
            lost_reason: NetworkRecoveryReason::Unspecified,
            announcing: None,
            actions: VecDeque::new(),
        }
    }

    /// The phase.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// NetworkRecoveryReason: `None` unless the node is in recovery mode.
    pub fn reason(&self) -> Option<NetworkRecoveryReason> {
        self.reason
    }

    /// The configuration.
    pub fn config(&self) -> &RecoveryConfig {
        &self.config
    }

    /// A new Recovery Identifier (after a factory reset).
    pub fn set_identifier(&mut self, identifier: [u8; 8]) {
        self.identifier = identifier;
    }

    /// The actions to carry out, in order.
    pub fn take_actions(&mut self) -> Vec<RecoveryAction> {
        self.actions.drain(..).collect()
    }

    /// When [`Flow::tick`] is next due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let phase = match self.phase {
            Phase::Reconnecting { until } | Phase::Announcing { until } => Some(until),
            Phase::Waiting { next } => Some(next),
            Phase::Online | Phase::Recovering { .. } => None,
        };
        [phase, self.announcing].into_iter().flatten().min()
    }

    /// Whether the node is announcing and not yet held by a session: a
    /// recovery channel may then be opened to it.
    pub fn reachable(&self) -> bool {
        matches!(self.phase, Phase::Announcing { .. })
    }

    /// The operational network is lost (or the node could not join it),
    /// for `reason`.
    pub fn lost(&mut self, reason: NetworkRecoveryReason, now: Instant) {
        self.lost_reason = reason;
        match self.phase {
            Phase::Online => {
                self.phase = Phase::Reconnecting {
                    until: now + RECONNECT_GRACE,
                };
                self.actions.push_back(RecoveryAction::KeepReconnecting);
            }
            Phase::Announcing { .. } | Phase::Waiting { .. } => {
                // Still in recovery: the reason may have changed.
                self.reason = Some(reason);
            }
            Phase::Reconnecting { .. } => {}
            Phase::Recovering {
                session,
                operational: true,
            } => {
                // The new network was joined and lost again before the
                // flow completed.
                self.phase = Phase::Recovering {
                    session,
                    operational: false,
                };
            }
            Phase::Recovering { .. } => {}
        }
    }

    /// The node is on its operational network again.
    pub fn restored(&mut self, _now: Instant) {
        match self.phase {
            Phase::Online => {}
            Phase::Recovering { session, .. } => {
                // The rest of the flow goes over the operational network
                // (5.9.3 step 14).
                self.phase = Phase::Recovering {
                    session,
                    operational: true,
                };
                self.stop_announcing();
            }
            _ => self.finish(false),
        }
    }

    /// The user did what CommissioningModeInitialStepsHint says: a node
    /// in recovery mode starts the procedure again, with a new
    /// announcement of the full duration (5.9.3 step 5). Whether it did.
    pub fn initial_steps(&mut self, now: Instant) -> bool {
        match self.phase {
            Phase::Announcing { .. } | Phase::Waiting { .. } => {
                if matches!(self.phase, Phase::Waiting { .. }) {
                    self.actions.push_back(RecoveryAction::KeepReconnecting);
                }
                self.announce(now);
                true
            }
            _ => false,
        }
    }

    /// An Administrator opened CASE over a recovery channel. Whether the
    /// session is taken as the recovery session: only one, and only in
    /// recovery mode.
    pub fn secured(&mut self, session: u64, _now: Instant) -> bool {
        if !matches!(self.phase, Phase::Announcing { .. } | Phase::Waiting { .. }) {
            return false;
        }
        self.phase = Phase::Recovering {
            session,
            operational: false,
        };
        self.actions.push_back(RecoveryAction::SuspendReconnecting);
        true
    }

    /// The recovery session, while there is one.
    pub fn session(&self) -> Option<u64> {
        match self.phase {
            Phase::Recovering { session, .. } => Some(session),
            _ => None,
        }
    }

    /// CommissioningComplete committed the fail-safe: with the recovery
    /// session up and the node back on its network, the flow is over.
    pub fn completed(&mut self) -> bool {
        match self.phase {
            Phase::Recovering {
                operational: true, ..
            } => {
                self.finish(true);
                true
            }
            _ => false,
        }
    }

    /// The recovery procedure failed (its fail-safe expired, its session
    /// or channel ended): autonomous attempts resume (5.9.3 step 9), and
    /// the announcement goes on for what is left of it; a failed attempt
    /// does not restart or extend it (5.4.2.3.2).
    pub fn failed(&mut self, now: Instant) {
        let Phase::Recovering { operational, .. } = self.phase else {
            return;
        };
        if operational {
            // On the network, though the flow did not complete: nothing
            // is left to recover unless the network goes again.
            self.finish(false);
            return;
        }
        self.actions.push_back(RecoveryAction::KeepReconnecting);
        self.phase = match self.announcing {
            Some(until) if until > now => Phase::Announcing { until },
            _ => Phase::Waiting {
                next: now + self.config.reconnect_interval,
            },
        };
    }

    /// Runs what is due at `now`.
    pub fn tick(&mut self, now: Instant) {
        if let Some(until) = self.announcing
            && until <= now
        {
            // The announcement ends on time, whatever the phase; a
            // recovery session in progress is not ended by it.
            self.stop_announcing();
            if let Phase::Announcing { .. } = self.phase {
                self.phase = Phase::Waiting {
                    next: now + self.config.reconnect_interval,
                };
            }
        }
        match self.phase {
            Phase::Reconnecting { until } if until <= now => {
                self.reason = Some(self.lost_reason);
                self.announce(now);
            }
            Phase::Waiting { next } if next <= now => {
                self.actions.push_back(RecoveryAction::ReconnectOnce);
                self.phase = Phase::Waiting {
                    next: now + self.config.reconnect_interval,
                };
            }
            _ => {}
        }
    }

    fn announce(&mut self, now: Instant) {
        let until = now + RECOVERY_ANNOUNCEMENT;
        self.phase = Phase::Announcing { until };
        self.announcing = Some(until);
        let reason = self.reason.unwrap_or(self.lost_reason);
        self.reason = Some(reason);
        let ble = self.config.ble.then(|| BleAnnouncement {
            advertising_data: ble_advertising_data(self.identifier),
            service_data: ble_service_data(self.identifier),
            min_interval: BLE_MIN_INTERVAL,
            nominal_interval: BLE_NOMINAL_INTERVAL,
        });
        let paf = self.config.wifi_paf.then(|| PafAnnouncement {
            service_name: "_matterc._udp",
            service_specific_info: paf_service_info(self.identifier),
            announcement_period_tu: 1000,
            time_to_live: RECOVERY_ANNOUNCEMENT,
            n: (10, 15),
            m: (10, 15),
            default_channel: 6,
        });
        self.actions
            .push_back(RecoveryAction::Announce(Announcement {
                ble,
                paf,
                until,
                reason,
            }));
    }

    fn stop_announcing(&mut self) {
        if self.announcing.take().is_some() {
            self.actions.push_back(RecoveryAction::StopAnnouncing);
        }
    }

    fn finish(&mut self, recovered: bool) {
        self.stop_announcing();
        self.phase = Phase::Online;
        self.reason = None;
        if recovered {
            self.actions.push_back(RecoveryAction::Recovered);
        }
    }
}
