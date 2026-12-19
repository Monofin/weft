//! Intermittently Connected Device behaviour (Core 9.15) and the Check-In
//! Protocol (Core 4.22).
//!
//! [`Icd`] is the node's ICD state: the Idle and Active Modes and the timers
//! that move between them (9.15.1.1), the SIT and LIT operating modes
//! (9.15.1.5, 9.15.1.6), the session parameters and DNS-SD keys they give
//! (9.15.1.2), the registered clients and the ICD Counter (9.15.1.3, 9.16)
//! and the Check-In messages owed on each wake, with back-off. The node
//! runtime feeds it network activity and the reasons to stay active, and
//! sends what it asks for. [`check_in`] holds the message's cryptography,
//! for both ends.

use std::time::{Duration, Instant};

use weft_dnssd::matter::CommonTxt;
use weft_im::Status;
use weft_message::MrpParameters;
use weft_tlv::{Element, Value};
use zeroize::Zeroizing;

use crate::persist::{Corrupt, Fields, c};

/// The longest Slow Polling Interval of a Short Idle Time ICD (9.15.1.5).
pub const SIT_MAX_SLOW_POLLING: Duration = Duration::from_secs(15);
/// The smallest ActiveModeThreshold of a LIT ICD, in ms (9.15.1.6).
pub const LIT_MIN_ACTIVE_MODE_THRESHOLD: u16 = 5000;
/// The longest IdleModeDuration and MaximumCheckInBackoff, in seconds
/// (9.16.6).
pub const MAX_IDLE_MODE_DURATION: u32 = 64800;
/// Every StayActiveRequest is promised at least the smaller of this and
/// what it asks for, in ms (9.16.7.5).
pub const MIN_PROMISED_ACTIVE: u32 = 30_000;
/// How far ahead of use the ICD Counter is written to storage (4.6.3): a
/// restart resumes from the written value, so no value is used twice.
pub const COUNTER_STEP: u32 = 1000;
/// The largest SESSION_IDLE_INTERVAL and SESSION_ACTIVE_INTERVAL DNS-SD
/// carries (4.3.4).
const MAX_ADVERTISED_INTERVAL: Duration = Duration::from_secs(3600);

/// UserActiveModeTriggerBitmap (9.16.5.1).
pub mod trigger {
    #![allow(missing_docs)]
    pub const POWER_CYCLE: u32 = 1 << 0;
    pub const SETTINGS_MENU: u32 = 1 << 1;
    pub const CUSTOM_INSTRUCTION: u32 = 1 << 2;
    pub const DEVICE_MANUAL: u32 = 1 << 3;
    pub const ACTUATE_SENSOR: u32 = 1 << 4;
    pub const ACTUATE_SENSOR_SECONDS: u32 = 1 << 5;
    pub const ACTUATE_SENSOR_TIMES: u32 = 1 << 6;
    pub const ACTUATE_SENSOR_LIGHTS_BLINK: u32 = 1 << 7;
    pub const RESET_BUTTON: u32 = 1 << 8;
    pub const RESET_BUTTON_LIGHTS_BLINK: u32 = 1 << 9;
    pub const RESET_BUTTON_SECONDS: u32 = 1 << 10;
    pub const RESET_BUTTON_TIMES: u32 = 1 << 11;
    pub const SETUP_BUTTON: u32 = 1 << 12;
    pub const SETUP_BUTTON_SECONDS: u32 = 1 << 13;
    pub const SETUP_BUTTON_LIGHTS_BLINK: u32 = 1 << 14;
    pub const SETUP_BUTTON_TIMES: u32 = 1 << 15;
    pub const APP_DEFINED_BUTTON: u32 = 1 << 16;
    /// Every defined bit.
    pub const ALL: u32 = (1 << 17) - 1;
    /// Bits whose N the instruction gives as a decimal number.
    pub const NUMERIC: u32 = ACTUATE_SENSOR_SECONDS
        | ACTUATE_SENSOR_TIMES
        | RESET_BUTTON_SECONDS
        | RESET_BUTTON_TIMES
        | SETUP_BUTTON_SECONDS
        | SETUP_BUTTON_TIMES;
    /// Bits whose light colour the instruction may give.
    pub const BLINK: u32 =
        ACTUATE_SENSOR_LIGHTS_BLINK | RESET_BUTTON_LIGHTS_BLINK | SETUP_BUTTON_LIGHTS_BLINK;
    /// Bits that depend on the instruction (the dependency column of
    /// 9.16.6.7).
    pub const DEPENDENT: u32 = CUSTOM_INSTRUCTION | NUMERIC | BLINK | APP_DEFINED_BUTTON;
}

/// ClientTypeEnum (9.16.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientType {
    /// Resident, always-on infrastructure.
    Permanent = 0,
    /// Mobile or not always present.
    Ephemeral = 1,
}

impl ClientType {
    /// The enumeration value's type.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Permanent),
            1 => Some(Self::Ephemeral),
            _ => None,
        }
    }
}

/// OperatingModeEnum (9.16.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatingMode {
    /// Operating as a Short Idle Time ICD.
    Sit = 0,
    /// Operating as a Long Idle Time ICD.
    Lit = 1,
}

/// The operational state of 9.15.1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Reachable only at the slow polling interval.
    Idle,
    /// Reachable at the fast polling interval.
    Active,
}

/// The user's way of putting the device into Active Mode: the UAT
/// feature's UserActiveModeTriggerHint and UserActiveModeTriggerInstruction
/// (9.16.6.7, 9.16.6.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserActiveModeTrigger {
    /// UserActiveModeTriggerHint.
    pub hint: u32,
    /// UserActiveModeTriggerInstruction, when the hint calls for it.
    pub instruction: Option<String>,
}

impl UserActiveModeTrigger {
    /// Whether the hint and instruction follow 9.16.6.7 and 9.16.6.8.
    pub fn valid(&self) -> bool {
        use trigger::*;
        if self.hint & !ALL != 0 {
            return false;
        }
        // At most one bit that depends on the instruction.
        let dependent = self.hint & DEPENDENT;
        if dependent.count_ones() > 1 {
            return false;
        }
        let Some(text) = &self.instruction else {
            // Only the blink bits, of the dependent ones, leave it out.
            return dependent & !BLINK == 0;
        };
        if text.len() > 128 {
            return false;
        }
        if dependent & NUMERIC != 0 {
            // N in decimal, without leading zeros.
            return !text.is_empty()
                && text.bytes().all(|b| b.is_ascii_digit())
                && (text == "0" || !text.starts_with('0'));
        }
        if dependent & BLINK != 0 {
            // An RGB colour as six hexadecimal digits.
            return text.len() == 6 && text.bytes().all(|b| b.is_ascii_hexdigit());
        }
        // A custom text or an application button's name; with no
        // dependent bit the attribute has no meaning to carry.
        dependent != 0
    }
}

/// How the node behaves as an Intermittently Connected Device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcdConfig {
    /// IdleModeDuration in seconds: the longest the node stays idle
    /// (9.16.6.1), 1 to 64800.
    pub idle_mode_duration: u32,
    /// ActiveModeDuration in ms: the least the node stays active after
    /// leaving Idle Mode (9.16.6.2).
    pub active_mode_duration: u32,
    /// ActiveModeThreshold in ms: how long network activity keeps the node
    /// active (9.16.6.3); SESSION_ACTIVE_THRESHOLD too (9.15.1.2).
    pub active_mode_threshold: u16,
    /// The CheckInProtocolSupport feature (9.16.4.1).
    pub check_in: bool,
    /// ClientsSupportedPerFabric (9.16.6.6), at least 1.
    pub clients_per_fabric: u16,
    /// MaximumCheckInBackoff in seconds (9.16.6.10): from
    /// IdleModeDuration (no back-off) to 64800.
    pub maximum_check_in_backoff: u32,
    /// How many Check-In messages in a row a client may leave unanswered
    /// before the node backs off for it (manufacturer specific, 9.15.1.3).
    pub misses_before_backoff: u32,
    /// The UserActiveModeTrigger feature and its hint (9.16.4.2).
    pub user_active_mode_trigger: Option<UserActiveModeTrigger>,
    /// The LongIdleTimeSupport feature (9.16.4.3).
    pub long_idle_time: bool,
    /// The DynamicSitLitSupport feature (9.16.4.4): the node may operate as
    /// SIT with clients registered, as the application chooses.
    pub dynamic_sit_lit: bool,
    /// The Fast Polling interval of Active Mode (9.15.1.1); the node's
    /// SESSION_ACTIVE_INTERVAL.
    pub fast_polling: Duration,
    /// The Slow Polling interval of Idle Mode (9.15.1.1) when operating as
    /// configured: as a LIT ICD with LongIdleTimeSupport, as a SIT ICD
    /// without. The node's SESSION_IDLE_INTERVAL then.
    pub slow_polling: Duration,
    /// The Slow Polling interval of a LIT ICD operating as a SIT ICD, at
    /// most 15 seconds (9.15.1.6).
    pub sit_slow_polling: Duration,
    /// The longest the node promises to stay active for a
    /// StayActiveRequest (9.16.7.4): its power budget, at least 30
    /// seconds (9.16.7.5).
    pub max_stay_active: Duration,
    /// The interface index Check-In destinations resolved over DNS-SD are
    /// scoped to.
    pub interface_index: u32,
}

/// Why an [`IcdConfig`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcdConfigError {
    /// IdleModeDuration outside 1 to 64800 seconds, or shorter than
    /// ActiveModeDuration (9.16.6.1).
    IdleModeDuration,
    /// MaximumCheckInBackoff outside IdleModeDuration to 64800
    /// (9.16.6.10).
    MaximumCheckInBackoff,
    /// ClientsSupportedPerFabric of 0 (9.16.6.6).
    ClientsPerFabric,
    /// LongIdleTimeSupport without CheckInProtocolSupport and
    /// UserActiveModeTrigger, both mandatory with it (9.16.4), or
    /// DynamicSitLitSupport without LongIdleTimeSupport.
    Features,
    /// An ActiveModeThreshold below 5 seconds, or a Fast Polling interval
    /// not below ActiveModeDuration, for a LIT ICD (9.15.1.6).
    LongIdleTime,
    /// The hint or the instruction breaks 9.16.6.7 or 9.16.6.8.
    Trigger,
    /// A polling interval of zero, a SIT Slow Polling interval over 15
    /// seconds or a LIT one within 15 seconds (9.15.1.5, 9.15.1.6), an
    /// advertised interval over the one hour of DNS-SD, or a slow
    /// interval shorter than the fast one.
    Polling,
    /// A StayActiveRequest promise under 30 seconds (9.16.7.5).
    StayActive,
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl IcdConfig {
    /// A Short Idle Time ICD (9.15.1.5): idle five minutes at most,
    /// polling every five seconds while idle and every 200 ms while
    /// active, with Check-In for one client per fabric.
    pub fn short_idle_time() -> Self {
        Self {
            idle_mode_duration: 300,
            active_mode_duration: 1000,
            active_mode_threshold: 5000,
            check_in: true,
            clients_per_fabric: 1,
            maximum_check_in_backoff: 300,
            misses_before_backoff: 3,
            user_active_mode_trigger: None,
            long_idle_time: false,
            dynamic_sit_lit: false,
            fast_polling: Duration::from_millis(200),
            slow_polling: Duration::from_secs(5),
            sit_slow_polling: Duration::from_secs(5),
            max_stay_active: Duration::from_secs(30),
            interface_index: 0,
        }
    }

    /// A Long Idle Time ICD (9.15.1.6) in the spirit of 9.15.1.7: idle an
    /// hour, threshold 30 seconds, the active interval three seconds
    /// apart, woken by the setup button.
    pub fn long_idle_time() -> Self {
        Self {
            idle_mode_duration: 3600,
            active_mode_duration: 5000,
            active_mode_threshold: 30_000,
            check_in: true,
            clients_per_fabric: 2,
            maximum_check_in_backoff: 3600,
            misses_before_backoff: 3,
            user_active_mode_trigger: Some(UserActiveModeTrigger {
                hint: trigger::SETUP_BUTTON,
                instruction: None,
            }),
            long_idle_time: true,
            dynamic_sit_lit: false,
            fast_polling: Duration::from_millis(1000),
            slow_polling: Duration::from_secs(3600),
            sit_slow_polling: Duration::from_secs(10),
            max_stay_active: Duration::from_secs(30),
            interface_index: 0,
        }
    }

    /// Checks the rules 9.15 and 9.16 put on the values.
    pub fn validate(&self) -> Result<(), IcdConfigError> {
        use IcdConfigError as E;
        if !(1..=MAX_IDLE_MODE_DURATION).contains(&self.idle_mode_duration)
            || u64::from(self.idle_mode_duration) * 1000 < u64::from(self.active_mode_duration)
        {
            return Err(E::IdleModeDuration);
        }
        if !(self.idle_mode_duration..=MAX_IDLE_MODE_DURATION)
            .contains(&self.maximum_check_in_backoff)
        {
            return Err(E::MaximumCheckInBackoff);
        }
        if self.clients_per_fabric == 0 {
            return Err(E::ClientsPerFabric);
        }
        if (self.long_idle_time && (!self.check_in || self.user_active_mode_trigger.is_none()))
            || (self.dynamic_sit_lit && !self.long_idle_time)
        {
            return Err(E::Features);
        }
        if self.long_idle_time
            && (self.active_mode_threshold < LIT_MIN_ACTIVE_MODE_THRESHOLD
                || ms(self.fast_polling) >= u64::from(self.active_mode_duration))
        {
            return Err(E::LongIdleTime);
        }
        if self
            .user_active_mode_trigger
            .as_ref()
            .is_some_and(|t| !t.valid())
        {
            return Err(E::Trigger);
        }
        let sit_slow = if self.long_idle_time {
            self.sit_slow_polling
        } else {
            self.slow_polling
        };
        if self.fast_polling.is_zero()
            || self.fast_polling > MAX_ADVERTISED_INTERVAL
            || sit_slow > MAX_ADVERTISED_INTERVAL
            || sit_slow < self.fast_polling
            || self.slow_polling < self.fast_polling
            || (self.long_idle_time && self.sit_slow_polling > SIT_MAX_SLOW_POLLING)
            // A SIT ICD keeps to the SIT maximum; an ICD polling more
            // slowly than that is to be a LIT ICD, and one polling within
            // it a SIT ICD (9.15.1.5, 9.15.1.6).
            || (!self.long_idle_time && self.slow_polling > SIT_MAX_SLOW_POLLING)
            || (self.long_idle_time && self.slow_polling <= SIT_MAX_SLOW_POLLING)
            || ms(self.slow_polling) > u64::from(self.idle_mode_duration) * 1000
        {
            return Err(E::Polling);
        }
        if ms(self.max_stay_active) < u64::from(MIN_PROMISED_ACTIVE) {
            return Err(E::StayActive);
        }
        Ok(())
    }

    /// The ICD Management cluster's FeatureMap (9.16.4).
    pub fn feature_map(&self) -> u32 {
        u32::from(self.check_in)
            | u32::from(self.user_active_mode_trigger.is_some()) << 1
            | u32::from(self.long_idle_time) << 2
            | u32::from(self.dynamic_sit_lit) << 3
    }
}

/// A client registered for Check-In messages (9.16.5.3, 9.16.7.1).
#[derive(Clone)]
pub struct Registration {
    /// The client's fabric.
    pub fabric: u8,
    /// CheckInNodeID: where Check-In messages go.
    pub check_in_node: u64,
    /// MonitoredSubject: whose subscriptions count as the client's.
    pub monitored_subject: u64,
    /// The ICDToken.
    key: Zeroizing<[u8; 16]>,
    /// ClientType.
    pub client_type: ClientType,
    /// Check-In messages sent in a row with no word from the client.
    pub missed: u32,
    /// When the last Check-In message to the client was sent.
    pub last_check_in: Option<Instant>,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("fabric", &self.fabric)
            .field("check_in_node", &self.check_in_node)
            .field("monitored_subject", &self.monitored_subject)
            .field("client_type", &self.client_type)
            .finish_non_exhaustive()
    }
}

impl Registration {
    /// Whether a subscription by `subjects` on `fabric` is this client's
    /// (9.16.5.3): same fabric, and the MonitoredSubject matches one of the
    /// subscriber's subjects as Access Control matches them.
    pub fn monitors(&self, fabric: u8, subjects: &[u64]) -> bool {
        fabric == self.fabric
            && subjects
                .iter()
                .any(|s| weft_im::acl::subject_matches(self.monitored_subject, *s))
    }
}

/// A Check-In message the node owes a client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckIn {
    /// The client's fabric.
    pub fabric: u8,
    /// Its CheckInNodeID.
    pub node: u64,
    /// The ICD Counter value it carries.
    pub counter: u32,
    /// The message's application payload (4.22.2).
    pub payload: Vec<u8>,
}

/// The ICD state of the node.
#[derive(Clone, Debug)]
pub struct Icd {
    /// The configuration.
    pub config: IcdConfig,
    registrations: Vec<Registration>,
    /// The ICD Counter: the value the last Check-In message carried.
    counter: u32,
    /// The value stored: the counter resumes from it after a restart.
    reserved: u32,
    mode: Mode,
    active_until: Instant,
    idle_until: Instant,
    /// With DynamicSitLitSupport, whether the application wants LIT
    /// operation when the registrations allow it.
    prefer_lit: bool,
    woke: bool,
    persist: bool,
    changed: Vec<u32>,
}

/// Attribute IDs of the ICD Management cluster this state changes.
mod attr {
    pub const REGISTERED_CLIENTS: u32 = 0x0003;
    pub const ICD_COUNTER: u32 = 0x0004;
    pub const OPERATING_MODE: u32 = 0x0008;
}

impl Icd {
    /// A node in Active Mode from power-up, its counter at the random
    /// `initial` value (4.6.1.1, 4.6.3). The configuration has been
    /// validated.
    pub fn new(config: IcdConfig, initial: u32, now: Instant) -> Self {
        let amd = Duration::from_millis(config.active_mode_duration.into());
        Self {
            config,
            registrations: Vec::new(),
            counter: initial,
            reserved: initial.wrapping_add(COUNTER_STEP),
            mode: Mode::Active,
            active_until: now + amd,
            idle_until: now,
            prefer_lit: true,
            // Power-up enters Active Mode (the PowerCycle trigger of
            // 9.16.6.7): every subscription is gone, so the registered
            // clients are owed a Check-In just as on a wake (9.15.1.3).
            woke: true,
            persist: true,
            changed: Vec::new(),
        }
    }

    /// The initial counter value after a factory reset: random in 1 to
    /// 2^28, as for message counters (4.6.1.1).
    pub fn initial_counter(random: u32) -> u32 {
        (random & 0x0FFF_FFFF) + 1
    }

    /// A factory reset: a new random counter, no registrations (4.6.3).
    pub fn factory_reset(&mut self, random: u32) {
        self.counter = Self::initial_counter(random);
        self.reserved = self.counter.wrapping_add(COUNTER_STEP);
        self.registrations.clear();
        self.persist = true;
        self.changed.extend([
            attr::REGISTERED_CLIENTS,
            attr::ICD_COUNTER,
            attr::OPERATING_MODE,
        ]);
    }

    /// The registered clients.
    pub fn registrations(&self) -> &[Registration] {
        &self.registrations
    }

    /// ICDCounter (9.16.6.5).
    pub fn counter(&self) -> u32 {
        self.counter
    }

    /// Idle or Active Mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// OperatingMode (9.16.6.9): LIT when the node may operate as one,
    /// which needs LongIdleTimeSupport and a registered client
    /// (9.15.1.6), and the application's consent with
    /// DynamicSitLitSupport.
    pub fn operating_mode(&self) -> OperatingMode {
        let lit = self.config.long_idle_time
            && !self.registrations.is_empty()
            && (!self.config.dynamic_sit_lit || self.prefer_lit);
        if lit {
            OperatingMode::Lit
        } else {
            OperatingMode::Sit
        }
    }

    /// With DynamicSitLitSupport, the application chooses LIT operation
    /// (when a client is registered) or SIT. Refused without the feature.
    pub fn set_prefer_lit(&mut self, lit: bool) -> bool {
        if !self.config.dynamic_sit_lit {
            return false;
        }
        let before = self.operating_mode();
        self.prefer_lit = lit;
        if self.operating_mode() != before {
            self.changed.push(attr::OPERATING_MODE);
        }
        true
    }

    /// The Slow Polling interval of the current operating mode.
    pub fn slow_polling(&self) -> Duration {
        if self.config.long_idle_time && self.operating_mode() == OperatingMode::Sit {
            self.config.sit_slow_polling
        } else {
            self.config.slow_polling
        }
    }

    /// The polling interval the network interface uses now: fast in Active
    /// Mode, slow in Idle Mode (9.15.1.1).
    pub fn polling(&self) -> Duration {
        match self.mode {
            Mode::Active => self.config.fast_polling,
            Mode::Idle => self.slow_polling(),
        }
    }

    /// The node's session parameters (9.15.1.2): SESSION_IDLE_INTERVAL
    /// the Slow Polling interval, SESSION_ACTIVE_INTERVAL the Fast Polling
    /// interval and SESSION_ACTIVE_THRESHOLD the ActiveModeThreshold.
    pub fn mrp(&self) -> MrpParameters {
        MrpParameters {
            idle_interval: self.slow_polling(),
            active_interval: self.config.fast_polling,
            active_threshold: Duration::from_millis(self.config.active_mode_threshold.into()),
        }
    }

    /// The DNS-SD keys (9.15.1.5, 9.15.1.6): SAI and SAT always; SII
    /// unless operating as a LIT ICD; ICD with LongIdleTimeSupport, 1 when
    /// operating as LIT.
    pub fn txt(&self) -> CommonTxt {
        let mrp = self.mrp();
        let mut t = CommonTxt::from_mrp(&mrp);
        let lit = self.operating_mode() == OperatingMode::Lit;
        if lit {
            t.idle_interval_ms = None;
        }
        t.long_idle_time = self.config.long_idle_time.then_some(lit);
        t
    }

    /// Changes the polling intervals at run time (9.15.1.6); the session
    /// parameters and DNS-SD keys follow.
    pub fn set_polling(
        &mut self,
        fast: Duration,
        slow: Duration,
        sit_slow: Duration,
    ) -> Result<(), IcdConfigError> {
        let mut c = self.config.clone();
        c.fast_polling = fast;
        c.slow_polling = slow;
        c.sit_slow_polling = sit_slow;
        c.validate()?;
        self.config = c;
        Ok(())
    }

    /// Attributes changed since the last call.
    pub fn take_changes(&mut self) -> Vec<u32> {
        let mut c = std::mem::take(&mut self.changed);
        c.sort_unstable();
        c.dedup();
        c
    }

    /// Whether the stored state changed since the last call.
    pub fn take_persist(&mut self) -> bool {
        std::mem::take(&mut self.persist)
    }

    // ----- modes ------------------------------------------------------

    /// Leaves Idle Mode.
    fn wake(&mut self, now: Instant) {
        self.mode = Mode::Active;
        self.active_until = now + Duration::from_millis(self.config.active_mode_duration.into());
        self.woke = true;
    }

    /// Whether the node left Idle Mode since the last call: Check-In
    /// messages are due (9.15.1.3).
    pub fn take_woke(&mut self) -> bool {
        std::mem::take(&mut self.woke)
    }

    /// Network activity: a message sent or received. In Idle Mode the
    /// node wakes; in Active Mode it stays at least the ActiveModeThreshold
    /// longer (9.15.1.6).
    pub fn activity(&mut self, now: Instant) {
        if self.mode == Mode::Idle {
            self.wake(now);
        }
        let t = now + Duration::from_millis(self.config.active_mode_threshold.into());
        self.active_until = self.active_until.max(t);
    }

    /// A user active mode trigger (9.15.1.4): the node is active, and every
    /// client's missed Check-In count starts again (9.15.1.3).
    pub fn user_active_mode_trigger(&mut self, now: Instant) {
        if self.mode == Mode::Idle {
            self.wake(now);
        }
        let t = now + Duration::from_millis(self.config.active_mode_duration.into());
        self.active_until = self.active_until.max(t);
        for r in &mut self.registrations {
            r.missed = 0;
        }
    }

    /// StayActiveRequest (9.16.7.4): the PromisedActiveDuration in ms, the
    /// greater of what was asked (within the power budget) and the time
    /// the node meant to stay active anyway.
    pub fn stay_active(&mut self, requested: u32, now: Instant) -> u32 {
        if self.mode == Mode::Idle {
            self.wake(now);
        }
        let budget = u32::try_from(ms(self.config.max_stay_active)).unwrap_or(u32::MAX);
        let granted = requested.min(budget);
        let remaining =
            u32::try_from(ms(self.active_until.saturating_duration_since(now))).unwrap_or(u32::MAX);
        let promised = granted.max(remaining);
        self.active_until = self
            .active_until
            .max(now + Duration::from_millis(promised.into()));
        promised
    }

    /// When [`Icd::handle_timeout`] is next due; `held` tells whether
    /// something keeps the node active (open exchanges, an open
    /// commissioning window, an armed fail-safe).
    pub fn poll_timeout(&self, held: bool) -> Option<Instant> {
        match self.mode {
            Mode::Active if held => None,
            Mode::Active => Some(self.active_until),
            Mode::Idle => Some(self.idle_until),
        }
    }

    /// Moves between the modes as their timers run out: Active Mode ends
    /// once nothing holds the node and its time is up; Idle Mode ends
    /// after IdleModeDuration (9.15.1.1).
    pub fn handle_timeout(&mut self, now: Instant, held: bool) {
        match self.mode {
            Mode::Active if !held && now >= self.active_until => {
                self.mode = Mode::Idle;
                let natural = now + Duration::from_secs(self.config.idle_mode_duration.into());
                // A client backed off for must hear again within
                // MaximumCheckInBackoff of its last message (9.15.1.3):
                // the active time spent since the skipped wake may push
                // the natural wake past that, so wake by then instead.
                let deadline = self.backoff_deadline().filter(|d| *d > now);
                self.idle_until = deadline.map_or(natural, |d| d.min(natural));
            }
            Mode::Idle if now >= self.idle_until => self.wake(now),
            _ => {}
        }
    }

    /// The earliest time a client being backed off for must get its
    /// next Check-In message.
    fn backoff_deadline(&self) -> Option<Instant> {
        if !self.config.check_in {
            return None;
        }
        let mcb = Duration::from_secs(self.config.maximum_check_in_backoff.into());
        self.registrations
            .iter()
            .filter(|r| {
                r.client_type == ClientType::Permanent
                    && r.missed >= self.config.misses_before_backoff
            })
            .filter_map(|r| r.last_check_in.map(|t| t + mcb))
            .min()
    }

    // ----- registrations ----------------------------------------------

    /// RegisterClient (9.16.7.1 steps 1 to 5) for `fabric`: the ICDCounter
    /// for RegisterClientResponse, or the error status. `admin` tells
    /// whether the requester holds Administer on the cluster.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        fabric: u8,
        check_in_node: u64,
        monitored_subject: u64,
        key: [u8; 16],
        verification: Option<&[u8]>,
        client_type: ClientType,
        admin: bool,
    ) -> Result<u32, Status> {
        let before = self.operating_mode();
        let existing = self
            .registrations
            .iter()
            .position(|r| r.fabric == fabric && r.check_in_node == check_in_node);
        let entry = Registration {
            fabric,
            check_in_node,
            monitored_subject,
            key: Zeroizing::new(key),
            client_type,
            missed: 0,
            last_check_in: None,
        };
        match existing {
            Some(i) => {
                // Step 2: an administrator may replace the entry; anyone
                // else must show its key (step 3).
                if !admin && verification != Some(&self.registrations[i].key[..]) {
                    return Err(Status::FAILURE);
                }
                self.registrations[i] = entry;
            }
            None => {
                let used = self
                    .registrations
                    .iter()
                    .filter(|r| r.fabric == fabric)
                    .count();
                if used >= usize::from(self.config.clients_per_fabric) {
                    return Err(Status::RESOURCE_EXHAUSTED);
                }
                self.registrations.push(entry);
            }
        }
        self.registered(before);
        Ok(self.counter)
    }

    /// UnregisterClient (9.16.7.3 steps 1 to 5).
    pub fn unregister(
        &mut self,
        fabric: u8,
        check_in_node: u64,
        verification: Option<&[u8]>,
        admin: bool,
    ) -> Status {
        let before = self.operating_mode();
        let Some(i) = self
            .registrations
            .iter()
            .position(|r| r.fabric == fabric && r.check_in_node == check_in_node)
        else {
            return Status::NOT_FOUND;
        };
        if !admin && verification != Some(&self.registrations[i].key[..]) {
            return Status::FAILURE;
        }
        self.registrations.remove(i);
        self.registered(before);
        Status::SUCCESS
    }

    /// The registration table as it stands, to put back with
    /// [`Icd::put_back`] when storing a change to it fails.
    pub fn table(&self) -> Vec<Registration> {
        self.registrations.clone()
    }

    /// Puts back a table from [`Icd::table`]: a change that could not be
    /// stored is undone (9.16.7.1 step 5, 9.16.7.3 step 5).
    pub fn put_back(&mut self, table: Vec<Registration>) {
        let before = self.operating_mode();
        self.registrations = table;
        self.registered(before);
    }

    /// A fabric is gone: so are its registrations (9.15.2.3). Whether any
    /// went.
    pub fn remove_fabric(&mut self, fabric: u8) -> bool {
        let before = self.operating_mode();
        let n = self.registrations.len();
        self.registrations.retain(|r| r.fabric != fabric);
        if self.registrations.len() == n {
            return false;
        }
        self.registered(before);
        true
    }

    fn registered(&mut self, before: OperatingMode) {
        self.persist = true;
        self.changed.push(attr::REGISTERED_CLIENTS);
        if self.operating_mode() != before {
            self.changed.push(attr::OPERATING_MODE);
        }
    }

    /// A message from a client on `fabric` with these subjects: the
    /// registrations it answers for have their missed counts cleared.
    pub fn client_seen(&mut self, fabric: u8, subjects: &[u64]) {
        for r in &mut self.registrations {
            if r.monitors(fabric, subjects)
                || (r.fabric == fabric && subjects.contains(&r.check_in_node))
            {
                r.missed = 0;
            }
        }
    }

    // ----- Check-In ---------------------------------------------------

    /// The next counter value, written ahead to storage as 4.6.3
    /// suggests.
    fn next_counter(&mut self) -> u32 {
        self.counter = self.counter.wrapping_add(1);
        if self.counter == self.reserved {
            self.reserved = self.reserved.wrapping_add(COUNTER_STEP);
            self.persist = true;
        }
        self.changed.push(attr::ICD_COUNTER);
        self.counter
    }

    /// The Check-In messages due on a wake (9.15.1.3): one to each
    /// permanent client with no active subscription (`subscribed` tells),
    /// unless the node backs off for a client that has missed
    /// `misses_before_backoff` in a row, which it never does for longer
    /// than MaximumCheckInBackoff. Each message carries a counter value of
    /// its own (9.15.1.3) and the ActiveModeThreshold as application data.
    pub fn due_check_ins(
        &mut self,
        now: Instant,
        subscribed: impl Fn(&Registration) -> bool,
    ) -> Vec<CheckIn> {
        if !self.config.check_in {
            return Vec::new();
        }
        let imd = Duration::from_secs(self.config.idle_mode_duration.into());
        let mcb = Duration::from_secs(self.config.maximum_check_in_backoff.into());
        let threshold = self.config.misses_before_backoff;
        let app = self.config.active_mode_threshold.to_le_bytes();
        let mut out = Vec::new();
        for i in 0..self.registrations.len() {
            let r = &self.registrations[i];
            if r.client_type == ClientType::Ephemeral || subscribed(r) {
                continue;
            }
            // Backing off: skip this wake if the next one, at most an
            // IdleModeDuration away, still keeps within the maximum.
            let backing_off =
                r.missed >= threshold && r.last_check_in.is_some_and(|t| now + imd <= t + mcb);
            if backing_off {
                continue;
            }
            let key = *self.registrations[i].key;
            let counter = self.next_counter();
            // A message the procedure could not make is not sent
            // (4.22.4.1).
            let Some(payload) = check_in::seal(&key, counter, &app) else {
                continue;
            };
            let r = &mut self.registrations[i];
            r.missed = r.missed.saturating_add(1);
            r.last_check_in = Some(now);
            out.push(CheckIn {
                fabric: r.fabric,
                node: r.check_in_node,
                counter,
                payload,
            });
        }
        out
    }

    // ----- storage ----------------------------------------------------

    /// What is stored: the counter's reservation and the registrations.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            c(0, Value::Unsigned(self.reserved.into())),
            c(
                1,
                Value::Array(
                    self.registrations
                        .iter()
                        .map(|r| {
                            Element::anonymous(Value::Structure(vec![
                                c(0, Value::Unsigned(r.fabric.into())),
                                c(1, Value::Unsigned(r.check_in_node)),
                                c(2, Value::Unsigned(r.monitored_subject)),
                                c(3, Value::Bytes(r.key.to_vec())),
                                c(4, Value::Unsigned(r.client_type as u64)),
                            ]))
                        })
                        .collect(),
                ),
            ),
        ])
    }

    /// Restores what [`Icd::to_value`] gave. The counter resumes at the
    /// stored reservation, above any value used before, and a new
    /// reservation is stored at once.
    pub fn restore(&mut self, v: &Value) -> Result<(), Corrupt> {
        let m = Fields::of(v)?;
        let reserved: u32 = m.small(0)?;
        let mut regs = Vec::new();
        for e in m.array(1)? {
            let f = Fields::of(&e.value)?;
            let key: [u8; 16] = crate::persist::fixed(f.bytes(3)?, "ICD key")?;
            regs.push(Registration {
                fabric: f.small(0)?,
                check_in_node: f.uint(1)?,
                monitored_subject: f.uint(2)?,
                key: Zeroizing::new(key),
                client_type: ClientType::from_u8(f.small(4)?).ok_or(Corrupt("client type"))?,
                missed: 0,
                last_check_in: None,
            });
        }
        self.registrations = regs;
        self.counter = reserved;
        self.reserved = reserved.wrapping_add(COUNTER_STEP);
        self.persist = true;
        Ok(())
    }
}

/// The Check-In message's payload (4.22): its encryption by the server and
/// its decryption and validation by a client.
pub mod check_in {
    use weft_crypto::{
        AEAD_MIC_LENGTH_BYTES, AEAD_NONCE_LENGTH_BYTES, SymmetricKey, aead_decrypt, aead_encrypt,
        hmac,
    };

    /// The nonce for `counter` under `key` (4.22.3.1): the head of the
    /// HMAC of the counter's four little-endian bytes.
    pub fn nonce(key: &[u8; 16], counter: u32) -> [u8; AEAD_NONCE_LENGTH_BYTES] {
        let h = hmac(key, &counter.to_le_bytes());
        let mut n = [0u8; AEAD_NONCE_LENGTH_BYTES];
        n.copy_from_slice(&h[..AEAD_NONCE_LENGTH_BYTES]);
        n
    }

    /// The most plaintext AES-CCM takes with Matter's 13-octet nonce: its
    /// length field has two octets (3.6).
    pub const MAX_PLAINTEXT: usize = 0xFFFF;

    /// The encryption procedure (4.22.4.1): the nonce, then the counter
    /// and application data encrypted with no additional data, then the
    /// MIC. A use case without application data gives an empty slice.
    /// `None` is the procedure's FAILURE: the plaintext is longer than
    /// AES-CCM can take, and no message may be sent.
    pub fn seal(key: &[u8; 16], counter: u32, application_data: &[u8]) -> Option<Vec<u8>> {
        if 4 + application_data.len() > MAX_PLAINTEXT {
            return None;
        }
        let n = nonce(key, counter);
        let mut plain = Vec::with_capacity(4 + application_data.len());
        plain.extend_from_slice(&counter.to_le_bytes());
        plain.extend_from_slice(application_data);
        let ct = aead_encrypt(&SymmetricKey(*key), &plain, &[], &n);
        let mut out = Vec::with_capacity(n.len() + ct.len());
        out.extend_from_slice(&n);
        out.extend_from_slice(&ct);
        Some(out)
    }

    /// A decrypted Check-In message.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Opened {
        /// The Check-In Counter.
        pub counter: u32,
        /// The application data; for the ICD use case, the
        /// ActiveModeThreshold as two little-endian bytes (9.15.1.3).
        pub application_data: Vec<u8>,
    }

    /// Steps 1 to 3 of the decryption procedure (4.22.4.2) with one key:
    /// the message split into nonce and ciphertext and decrypted. The
    /// received nonce comes back with the plaintext.
    fn decrypt(key: &[u8; 16], payload: &[u8]) -> Option<([u8; AEAD_NONCE_LENGTH_BYTES], Opened)> {
        if payload.len() < AEAD_NONCE_LENGTH_BYTES + 4 + AEAD_MIC_LENGTH_BYTES {
            return None;
        }
        let (n, ct) = payload.split_at(AEAD_NONCE_LENGTH_BYTES);
        let n: [u8; AEAD_NONCE_LENGTH_BYTES] = n.try_into().ok()?;
        let plain = aead_decrypt(&SymmetricKey(*key), ct, &[], &n).ok()?;
        let counter = u32::from_le_bytes(plain.get(..4)?.try_into().ok()?);
        Some((
            n,
            Opened {
                counter,
                application_data: plain[4..].to_vec(),
            },
        ))
    }

    /// Steps 1 to 4 of the decryption procedure (4.22.4.2) with one key:
    /// decrypted, and the nonce checked against the one the counter gives.
    pub fn open(key: &[u8; 16], payload: &[u8]) -> Option<Opened> {
        let (n, o) = decrypt(key, payload)?;
        (nonce(key, o.counter) == n).then_some(o)
    }

    /// What a client keeps for a key it registered (4.22.1.2): the counter
    /// value at registration and the last valid offset from it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ClientCounter {
        /// The starting Check-In Counter value (the RegisterClientResponse
        /// ICDCounter).
        pub start: u32,
        /// The last known valid offset from it.
        pub offset: u32,
    }

    impl ClientCounter {
        /// A fresh registration at `start`.
        pub fn new(start: u32) -> Self {
            Self { start, offset: 0 }
        }

        /// Client Counter Validation (4.22.3.3): the offset, taken modulo
        /// 2^32, must exceed the last one.
        pub fn valid(&self, counter: u32) -> bool {
            self.offset < counter.wrapping_sub(self.start)
        }

        /// Whether the key must be refreshed (4.22.3.4): half the counter
        /// space has been used.
        pub fn refresh_needed(&self) -> bool {
            self.offset >= 1 << 31
        }
    }

    /// The outcome of a Check-In message a client accepted.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Accepted {
        /// Which candidate key decrypted it: the server that checked in.
        pub index: usize,
        /// The message.
        pub opened: Opened,
        /// Whether the client must refresh that key now.
        pub refresh: bool,
    }

    /// The whole decryption procedure (4.22.4.2) over a client's
    /// registered keys: the first key that decrypts the message identifies
    /// the server, the counter is validated and its offset stored, and the
    /// key refresh check made. `None` when the message is discarded.
    pub fn receive(keys: &mut [([u8; 16], ClientCounter)], payload: &[u8]) -> Option<Accepted> {
        let (index, (n, opened)) = keys
            .iter()
            .enumerate()
            .find_map(|(i, (k, _))| decrypt(k, payload).map(|o| (i, o)))?;
        if nonce(&keys[index].0, opened.counter) != n {
            return None;
        }
        let entry = &mut keys[index].1;
        if !entry.valid(opened.counter) {
            return None;
        }
        entry.offset = opened.counter.wrapping_sub(entry.start);
        Some(Accepted {
            index,
            refresh: entry.refresh_needed(),
            opened,
        })
    }
}
