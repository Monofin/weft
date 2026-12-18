//! The Valve Configuration and Control cluster (App 4.6): a valve opened
//! and closed by command, optionally to a level (LVL), optionally for a
//! while after which it closes by itself, with the closing time also
//! given in UTC (TS).
//!
//! The node keeps the cluster's state and its timer. Open and Close set
//! the target and duration attributes at once and hand the movement to
//! the application as an [`Effect::Valve`](super::Effect::Valve); when
//! the open duration runs out the node closes the valve the same way.
//! What the valve actually does is the application's to report
//! ([`crate::runtime::Node::report_attribute`]): CurrentState, and with
//! LVL CurrentLevel. Once the reported state (and level) reaches the
//! target, the movement is complete: the targets go back to null and a
//! ValveStateChanged event is emitted. Faults the valve detects come the
//! same way, as ValveFault.
//!
//! With TS the UTC closing time comes from the platform's wall clock
//! ([`crate::runtime::Node::set_wall_clock`]); without a synchronized
//! clock AutoCloseTime is null, and a corrected clock moves it to the new
//! UTC time plus what remains of the duration.

use weft_im::Status;
use weft_im::StatusIB;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, t};
use weft_tlv::Value;

use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0081;
/// ClusterRevision (App 4.6.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 4.6.4).
pub mod feature {
    /// TimeSync: AutoCloseTime in UTC.
    pub const TS: u32 = 1 << 0;
    /// Level: the valve opens to a percentage.
    pub const LVL: u32 = 1 << 1;
}

/// Attribute IDs (App 4.6.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const OPEN_DURATION: u32 = 0x0000;
    pub const DEFAULT_OPEN_DURATION: u32 = 0x0001;
    pub const AUTO_CLOSE_TIME: u32 = 0x0002;
    pub const REMAINING_DURATION: u32 = 0x0003;
    pub const CURRENT_STATE: u32 = 0x0004;
    pub const TARGET_STATE: u32 = 0x0005;
    pub const CURRENT_LEVEL: u32 = 0x0006;
    pub const TARGET_LEVEL: u32 = 0x0007;
    pub const DEFAULT_OPEN_LEVEL: u32 = 0x0008;
    pub const VALVE_FAULT: u32 = 0x0009;
    pub const LEVEL_STEP: u32 = 0x000A;
}

/// Command IDs (App 4.6.8).
pub mod cmd {
    #![allow(missing_docs)]
    pub const OPEN: u32 = 0x00;
    pub const CLOSE: u32 = 0x01;
}

/// Event IDs (App 4.6.9).
pub mod event {
    #![allow(missing_docs)]
    pub const VALVE_STATE_CHANGED: u32 = 0x00;
    pub const VALVE_FAULT: u32 = 0x01;
}

/// ValveStateEnum values (App 4.6.5.2).
pub mod state {
    #![allow(missing_docs)]
    pub const CLOSED: u8 = 0;
    pub const OPEN: u8 = 1;
    pub const TRANSITIONING: u8 = 2;
}

/// ValveFaultBitmap bits (App 4.6.5.1).
pub mod fault {
    #![allow(missing_docs)]
    pub const GENERAL_FAULT: u16 = 1 << 0;
    pub const BLOCKED: u16 = 1 << 1;
    pub const LEAKING: u16 = 1 << 2;
    pub const NOT_CONNECTED: u16 = 1 << 3;
    pub const SHORT_CIRCUIT: u16 = 1 << 4;
    pub const CURRENT_EXCEEDED: u16 = 1 << 5;
    /// Every defined bit.
    pub const ALL: u16 = 0x003F;
}

/// The cluster-specific status FailureDueToFault (App 4.6.6.1).
pub const FAILURE_DUE_TO_FAULT: u8 = 0x02;

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "TS",
        name: "TimeSync",
        conformance: "desc",
    },
    FeatureDef {
        bit: 1,
        code: "LVL",
        name: "Level",
        conformance: "O",
    },
];

const fn bit(bit: u8, name: &'static str) -> Bit {
    Bit {
        bit,
        width: 1,
        name,
        conformance: "M",
    }
}

static FAULT_BITS: [Bit; 6] = [
    bit(0, "GeneralFault"),
    bit(1, "Blocked"),
    bit(2, "Leaking"),
    bit(3, "NotConnected"),
    bit(4, "ShortCircuit"),
    bit(5, "CurrentExceeded"),
];
static FAULT: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 2,
        bits: &FAULT_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static STATE_VALUES: [EnumValue; 3] = [
    ev(0, "Closed", "M"),
    ev(1, "Open", "M"),
    ev(2, "Transitioning", "M"),
];
static STATE: DataType = enum8(&STATE_VALUES);
static STATE_N: DataType = enum8(&STATE_VALUES).nullable();
static DURATION_N: DataType = t::ELAPSED_S.nullable().constrained(Constraint::Min(1));
static REMAINING: DataType = t::ELAPSED_S.nullable();
static EPOCH_US_N: DataType = t::EPOCH_US.nullable();
static PERCENT_N: DataType = t::PERCENT.nullable();
static OPEN_LEVEL: DataType = t::PERCENT.constrained(Constraint::Range(1, 100));
static STEP: DataType = t::UINT8.constrained(Constraint::Range(1, 50));

const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 11] = [
    AttributeDef::ro(attr::OPEN_DURATION, "OpenDuration", &DURATION_N, "M"),
    AttributeDef::rw(
        attr::DEFAULT_OPEN_DURATION,
        "DefaultOpenDuration",
        &DURATION_N,
        "M",
    )
    .q(N),
    AttributeDef::ro(attr::AUTO_CLOSE_TIME, "AutoCloseTime", &EPOCH_US_N, "TS"),
    AttributeDef::ro(
        attr::REMAINING_DURATION,
        "RemainingDuration",
        &REMAINING,
        "M",
    )
    .q(quality::QUIETER_REPORTING),
    AttributeDef::ro(attr::CURRENT_STATE, "CurrentState", &STATE_N, "M"),
    AttributeDef::ro(attr::TARGET_STATE, "TargetState", &STATE_N, "M"),
    AttributeDef::ro(attr::CURRENT_LEVEL, "CurrentLevel", &PERCENT_N, "LVL"),
    AttributeDef::ro(attr::TARGET_LEVEL, "TargetLevel", &PERCENT_N, "LVL"),
    AttributeDef::rw(
        attr::DEFAULT_OPEN_LEVEL,
        "DefaultOpenLevel",
        &OPEN_LEVEL,
        "[LVL]",
    )
    .q(N),
    AttributeDef::ro(attr::VALVE_FAULT, "ValveFault", &FAULT, "O"),
    AttributeDef::ro(attr::LEVEL_STEP, "LevelStep", &STEP, "[LVL]").q(quality::FIXED),
];

static TARGET_LEVEL_FIELD: DataType = t::PERCENT.constrained(Constraint::Range(1, 100));
static OPEN_FIELDS: [Field; 2] = [
    f(0, "OpenDuration", &DURATION_N, "O"),
    f(1, "TargetLevel", &TARGET_LEVEL_FIELD, "[LVL]"),
];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(cmd::OPEN, "Open", Response::Status, &OPEN_FIELDS, "M"),
    CommandDef::request(cmd::CLOSE, "Close", Response::Status, &[], "M"),
];

static STATE_CHANGED_FIELDS: [Field; 2] = [
    f(0, "ValveState", &STATE, "M"),
    f(1, "ValveLevel", &t::PERCENT, "LVL"),
];
static FAULT_FIELDS: [Field; 1] = [f(0, "ValveFault", &FAULT, "M")];
static EVENTS: [EventDef; 2] = [
    event_def(
        event::VALVE_STATE_CHANGED,
        "ValveStateChanged",
        Priority::Info,
        &STATE_CHANGED_FIELDS,
        "O",
    ),
    event_def(
        event::VALVE_FAULT,
        "ValveFault",
        Priority::Info,
        &FAULT_FIELDS,
        "O",
    ),
];

/// The cluster definition (App 4.6).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Valve Configuration and Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// A Valve Configuration and Control cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// TimeSync: AutoCloseTime in UTC, from the platform's wall clock.
    /// App 4.6.4.1 allows the feature only on a node with a Time
    /// Synchronization cluster, which Weft does not serve yet: until it
    /// does, a node with this set does not conform.
    pub time_sync: bool,
    /// Level: the valve opens to a percentage.
    pub level: bool,
    /// DefaultOpenDuration at first start, in seconds (at least 1), or
    /// None for null.
    pub default_open_duration: Option<u32>,
    /// DefaultOpenLevel with LVL: its value at first start (1 to 100,
    /// a multiple of LevelStep unless 100), or None to leave the
    /// attribute out.
    pub default_open_level: Option<u8>,
    /// LevelStep with LVL: 1 to 50, or None to leave the attribute out.
    pub level_step: Option<u8>,
    /// Whether the ValveFault attribute is served.
    pub valve_fault: bool,
    /// Whether ValveStateChanged events are emitted.
    pub state_changed_event: bool,
    /// Whether ValveFault events are emitted.
    pub fault_event: bool,
    /// The faults (ValveFaultBitmap) that keep the valve from moving:
    /// while one of them is registered, Open and Close fail with
    /// FailureDueToFault.
    pub blocking_faults: u16,
    /// CurrentState until the application reports one: None for null
    /// (not known), else Closed or Open.
    pub current_state: Option<u8>,
    /// CurrentLevel with LVL until the application reports one.
    pub current_level: Option<u8>,
}

impl Config {
    /// An open/close valve with every optional element but the features:
    /// ValveFault and both events, no default duration, a state not yet
    /// known. Every fault but a leak keeps it from moving.
    pub fn new() -> Self {
        Self {
            time_sync: false,
            level: false,
            default_open_duration: None,
            default_open_level: None,
            level_step: None,
            valve_fault: true,
            state_changed_event: true,
            fault_event: true,
            blocking_faults: fault::ALL & !fault::LEAKING,
            current_state: None,
            current_level: None,
        }
    }

    /// The same with Level, DefaultOpenLevel 100 and a LevelStep of
    /// `step`.
    pub fn with_level(step: u8) -> Self {
        Self {
            level: true,
            default_open_level: Some(100),
            level_step: Some(step),
            ..Self::new()
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// What the valve is to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Motion {
    /// Open (true) or close.
    pub open: bool,
    /// The level to move to, with LVL: the target when opening, 0 when
    /// closing.
    pub level: Option<u8>,
    /// How long the valve is to stay open, in seconds, when an Open set a
    /// duration. The node closes the valve itself when it runs out; a
    /// thing with a timer of its own may be given it too.
    pub duration_s: Option<u32>,
}

#[derive(Clone)]
pub(crate) struct Valve {
    config: Config,
    default_open_duration: Option<u32>,
    default_open_level: u8,
    open_duration: Option<u32>,
    /// When the valve is to close, in System Time ms.
    close_at: Option<u64>,
    clock: Option<WallClock>,
    current_state: Option<u8>,
    target_state: Option<u8>,
    current_level: Option<u8>,
    target_level: Option<u8>,
    fault: u16,
    follows: bool,
}

/// A LevelStep allows `v` (App 4.6.7.11): 0, 100 and its multiples.
fn on_step(step: Option<u8>, v: u8) -> bool {
    v == 100 || step.is_none_or(|s| v.is_multiple_of(s))
}

impl Valve {
    fn new(config: Config) -> Self {
        Self {
            default_open_duration: config.default_open_duration,
            default_open_level: config.default_open_level.unwrap_or(100),
            open_duration: None,
            close_at: None,
            clock: None,
            current_state: config.current_state,
            target_state: None,
            current_level: config.current_level.filter(|_| config.level),
            target_level: None,
            fault: 0,
            follows: false,
            config,
        }
    }

    fn lvl(&self) -> bool {
        self.config.level
    }

    fn ts(&self) -> bool {
        self.config.time_sync
    }

    /// AutoCloseTime: UTC at the closing time, while a duration runs and
    /// the clock is synchronized (App 4.6.7.3).
    fn auto_close_time(&self) -> Option<u64> {
        let (at, clock) = (self.close_at?, self.clock?);
        Some(clock.utc_ms_at(at) * 1000)
    }

    /// RemainingDuration at `now`, rounded up to the second.
    fn remaining(&self, now: u64) -> Option<u32> {
        self.close_at
            .map(|at| u32::try_from(at.saturating_sub(now).div_ceil(1000)).unwrap_or(u32::MAX))
    }

    fn mark(out: &mut Out, attribute: u32) {
        out.changed.push((ID, attribute));
    }

    fn set_state(&mut self, current: Option<u8>, target: Option<u8>, out: &mut Out) {
        if self.current_state != current {
            self.current_state = current;
            Self::mark(out, attr::CURRENT_STATE);
        }
        if self.target_state != target {
            self.target_state = target;
            Self::mark(out, attr::TARGET_STATE);
        }
    }

    fn set_target_level(&mut self, level: Option<u8>, out: &mut Out) {
        if self.lvl() && self.target_level != level {
            self.target_level = level;
            Self::mark(out, attr::TARGET_LEVEL);
        }
    }

    /// OpenDuration and the closing time; RemainingDuration is marked for
    /// report only when it goes to or from null or the closing time moves
    /// (App 4.6.7.4), never as it counts down.
    fn set_duration(&mut self, duration: Option<u32>, now: u64, out: &mut Out) {
        if self.open_duration != duration {
            self.open_duration = duration;
            Self::mark(out, attr::OPEN_DURATION);
        }
        let at = duration.map(|d| now + u64::from(d) * 1000);
        if self.close_at.is_some() || at.is_some() {
            self.close_at = at;
            Self::mark(out, attr::REMAINING_DURATION);
            if self.ts() {
                Self::mark(out, attr::AUTO_CLOSE_TIME);
            }
        }
    }

    fn blocked(&self) -> bool {
        self.fault & self.config.blocking_faults != 0
    }

    /// Whether the valve is already where the targets are.
    fn at_target(&self, target: u8, level: Option<u8>) -> bool {
        self.current_state == Some(target)
            && (!self.lvl() || level.is_none() || self.current_level == level)
    }

    /// Start a movement to `target` (and `level` with LVL): CurrentState
    /// Transitioning until the thing reports it got there. A valve
    /// already there has nothing to move, so the movement is complete at
    /// once and its state stays as it is.
    fn start(&mut self, target: u8, level: Option<u8>, out: &mut Out) {
        if self.at_target(target, level) {
            self.set_state(Some(target), None, out);
            self.set_target_level(None, out);
        } else {
            self.set_state(Some(state::TRANSITIONING), Some(target), out);
            self.set_target_level(level, out);
        }
        out.effects.push(Effect::Valve(Motion {
            open: target == state::OPEN,
            level,
            duration_s: self.open_duration,
        }));
    }

    /// Open (App 4.6.8.1.3), the fields already checked.
    fn open(&mut self, duration: Option<u32>, level: Option<u8>, now: u64, out: &mut Out) {
        self.set_duration(duration, now, out);
        let level = self.lvl().then(|| {
            level.unwrap_or(if self.config.default_open_level.is_some() {
                self.default_open_level
            } else {
                100
            })
        });
        self.start(state::OPEN, level, out);
    }

    /// Close (App 4.6.8.2.1), by command or as the duration runs out.
    fn close(&mut self, now: u64, out: &mut Out) {
        self.set_duration(None, now, out);
        let level = self.lvl().then_some(0);
        self.start(state::CLOSED, level, out);
    }

    fn state_changed(&self, out: &mut Out) {
        let Some(s) = self.current_state.filter(|s| *s != state::TRANSITIONING) else {
            return;
        };
        if !self.config.state_changed_event {
            return;
        }
        let mut fields = vec![ctx(0, Value::Unsigned(s.into()))];
        if self.lvl() {
            // With LVL the level is a mandatory field: while the level is
            // not known no well-formed event can be given (App 4.6.9.1).
            let Some(l) = self.current_level else {
                return;
            };
            fields.push(ctx(1, Value::Unsigned(l.into())));
        }
        out.events.push((
            ID,
            event::VALVE_STATE_CHANGED,
            Priority::Info,
            Value::Structure(fields),
        ));
    }

    /// After a report: a movement whose target is reached is complete;
    /// a valve found closed has no duration left to run.
    fn settle(&mut self, was: (Option<u8>, Option<u8>), now: u64, out: &mut Out) {
        let moving = self.target_state.is_some() || self.target_level.is_some();
        if moving {
            let level_reached = self.lvl()
                && self.target_level.is_some()
                && self.current_level == self.target_level;
            if level_reached && self.current_state != self.target_state {
                // The level is the movement: reaching it completes it.
                let s = self
                    .target_state
                    .unwrap_or(if self.current_level == Some(0) {
                        state::CLOSED
                    } else {
                        state::OPEN
                    });
                self.current_state = Some(s);
                Self::mark(out, attr::CURRENT_STATE);
            }
            let state_reached =
                self.target_state.is_none() || self.current_state == self.target_state;
            let level_done = !self.lvl() || self.target_level.is_none() || level_reached;
            if state_reached && level_done {
                self.set_state(self.current_state, None, out);
                self.set_target_level(None, out);
                self.state_changed(out);
            }
        } else if was != (self.current_state, self.current_level) {
            // Changed at the valve itself.
            self.state_changed(out);
        }
        if self.current_state == Some(state::CLOSED)
            && self.target_state != Some(state::OPEN)
            && (self.open_duration.is_some() || self.close_at.is_some())
        {
            self.set_duration(None, now, out);
        }
    }

    fn nullable_u8(v: &Value, max: u8) -> Result<Option<u8>, Status> {
        super::nullable(v)
            .ok_or(Status::INVALID_DATA_TYPE)?
            .map(|n| {
                u8::try_from(n)
                    .ok()
                    .filter(|n| *n <= max)
                    .ok_or(Status::CONSTRAINT_ERROR)
            })
            .transpose()
    }
}

impl Part for Valve {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig::default();
        if c.time_sync {
            // TS is "desc": the node has it exactly when it was asked
            // to, as the integrator vouches for the time source.
            i.feature_map |= feature::TS;
            i.feature_conformance.insert("TS", "M");
        }
        if c.level {
            i.feature_map |= feature::LVL;
        }
        if c.default_open_level.is_some() {
            i.attributes.insert(attr::DEFAULT_OPEN_LEVEL);
        }
        if c.level_step.is_some() {
            i.attributes.insert(attr::LEVEL_STEP);
        }
        if c.valve_fault {
            i.attributes.insert(attr::VALVE_FAULT);
        }
        if c.state_changed_event {
            i.events.insert(event::VALVE_STATE_CHANGED);
        }
        if c.fault_event {
            i.events.insert(event::VALVE_FAULT);
        }
        i
    }

    /// The level settings only with LVL and within their ranges, a
    /// default level LevelStep allows, a duration of at least a second,
    /// known faults and a known starting state.
    // APP-4.6.4.1-002: TS only on a node with Time Synchronization.
    fn needs_time_sync(&self) -> bool {
        self.config.time_sync
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = (c.level || (c.default_open_level.is_none() && c.level_step.is_none()))
            && c.level_step.is_none_or(|s| (1..=50).contains(&s))
            && c.default_open_level
                .is_none_or(|l| (1..=100).contains(&l) && on_step(c.level_step, l))
            && c.default_open_duration.is_none_or(|d| d >= 1)
            && c.blocking_faults & !fault::ALL == 0
            && c.current_state.is_none_or(|s| s <= state::TRANSITIONING)
            && c.current_level.is_none_or(|l| l <= 100);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let lvl = c.level;
        Ok(match attribute {
            attr::OPEN_DURATION => super::opt_u(self.open_duration),
            attr::DEFAULT_OPEN_DURATION => super::opt_u(self.default_open_duration),
            attr::AUTO_CLOSE_TIME if c.time_sync => super::opt_u(self.auto_close_time()),
            attr::REMAINING_DURATION => super::opt_u(self.remaining(now)),
            attr::CURRENT_STATE => super::opt_u(self.current_state),
            attr::TARGET_STATE => super::opt_u(self.target_state),
            attr::CURRENT_LEVEL if lvl => super::opt_u(self.current_level),
            attr::TARGET_LEVEL if lvl => super::opt_u(self.target_level),
            attr::DEFAULT_OPEN_LEVEL if c.default_open_level.is_some() => {
                Value::Unsigned(self.default_open_level.into())
            }
            attr::VALVE_FAULT if c.valve_fault => Value::Unsigned(self.fault.into()),
            attr::LEVEL_STEP => match c.level_step {
                Some(s) => Value::Unsigned(s.into()),
                None => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            },
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    /// DefaultOpenDuration (null or at least a second) and
    /// DefaultOpenLevel (1 to 100, on a LevelStep).
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::DEFAULT_OPEN_DURATION => {
                let d = super::nullable(value)
                    .ok_or(Status::INVALID_DATA_TYPE)?
                    .map(|n| {
                        u32::try_from(n)
                            .ok()
                            .filter(|n| *n >= 1)
                            .ok_or(Status::CONSTRAINT_ERROR)
                    })
                    .transpose()?;
                self.default_open_duration = d;
            }
            attr::DEFAULT_OPEN_LEVEL if self.config.default_open_level.is_some() => {
                let l = super::uint(value)
                    .ok_or(Status::INVALID_DATA_TYPE)?
                    .try_into()
                    .ok()
                    .filter(|l| (1..=100).contains(l))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if !on_step(self.config.level_step, l) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.default_open_level = l;
            }
            attr::DEFAULT_OPEN_LEVEL => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        Self::mark(out, attribute);
        out.persist = true;
        Ok(())
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::OPEN => {
                // Field checks come before anything changes.
                let duration = match crate::fields::get(fields, 0) {
                    None => self.default_open_duration,
                    Some(v) => match super::nullable(v) {
                        Some(None) => None,
                        Some(Some(d)) if d >= 1 => match u32::try_from(d) {
                            Ok(d) => Some(d),
                            Err(_) => return status(Status::CONSTRAINT_ERROR),
                        },
                        Some(Some(_)) => return status(Status::CONSTRAINT_ERROR),
                        None => return status(Status::INVALID_COMMAND),
                    },
                };
                let level = match crate::fields::get(fields, 1).filter(|_| self.lvl()) {
                    None => None,
                    Some(v) => match super::uint(v).and_then(|n| u8::try_from(n).ok()) {
                        Some(l) if (1..=100).contains(&l) => {
                            if !on_step(self.config.level_step, l) {
                                return status(Status::CONSTRAINT_ERROR);
                            }
                            Some(l)
                        }
                        Some(_) => return status(Status::CONSTRAINT_ERROR),
                        None => return status(Status::INVALID_COMMAND),
                    },
                };
                if self.blocked() {
                    return fault_status();
                }
                self.open(duration, level, call.now, out);
                status(Status::SUCCESS)
            }
            cmd::CLOSE => {
                if self.blocked() {
                    return fault_status();
                }
                self.close(call.now, out);
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// What the valve does: CurrentState, CurrentLevel, the end of a
    /// movement (TargetState or TargetLevel null, as when it failed), and
    /// its faults. A following device's thing may also report the
    /// defaults it keeps itself.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let was = (self.current_state, self.current_level);
        match attribute {
            attr::CURRENT_STATE => {
                let s = Self::nullable_u8(value, state::TRANSITIONING)?;
                if s != self.current_state {
                    self.current_state = s;
                    Self::mark(out, attr::CURRENT_STATE);
                }
            }
            attr::TARGET_STATE => {
                let s = Self::nullable_u8(value, state::OPEN)?;
                self.set_state(self.current_state, s, out);
                if s.is_none() {
                    self.set_target_level(None, out);
                    return Ok(());
                }
            }
            attr::CURRENT_LEVEL if self.lvl() => {
                let l = Self::nullable_u8(value, 100)?;
                if l != self.current_level {
                    self.current_level = l;
                    Self::mark(out, attr::CURRENT_LEVEL);
                }
                if self.target_state.is_none()
                    && self.target_level.is_none()
                    && let Some(l) = l
                {
                    // A level set at the valve itself sets its state too.
                    let s = if l == 0 { state::CLOSED } else { state::OPEN };
                    self.set_state(Some(s), None, out);
                }
            }
            attr::TARGET_LEVEL if self.lvl() => {
                let l = Self::nullable_u8(value, 100)?;
                self.set_target_level(l, out);
                if l.is_none() && self.target_state.is_none() {
                    return Ok(());
                }
            }
            attr::VALVE_FAULT => {
                let v = super::uint(value)
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or(Status::INVALID_DATA_TYPE)?;
                if v & !fault::ALL != 0 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if v != self.fault {
                    self.fault = v;
                    if self.config.valve_fault {
                        Self::mark(out, attr::VALVE_FAULT);
                    }
                    if self.config.fault_event {
                        out.events.push((
                            ID,
                            event::VALVE_FAULT,
                            Priority::Info,
                            Value::Structure(vec![ctx(0, Value::Unsigned(v.into()))]),
                        ));
                    }
                }
                return Ok(());
            }
            attr::DEFAULT_OPEN_DURATION | attr::DEFAULT_OPEN_LEVEL if self.follows => {
                return self.write(attribute, value, now, out);
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        self.settle(was, now, out);
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        self.close_at
    }

    /// The open duration ran out: the valve closes as by a Close command
    /// (App 4.6.7.3, 4.6.7.4).
    fn tick(&mut self, now: u64, out: &mut Out) {
        if self.close_at.is_some_and(|at| at <= now) {
            // RemainingDuration reached 0 on its way to null.
            self.close(now, out);
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    /// The node runs the open duration itself (OpenDuration,
    /// RemainingDuration, AutoCloseTime): an Open or Close the thing has
    /// carried out sets it, with the targets the thing then moves to.
    fn keeps(&self, command: u32) -> bool {
        matches!(command, cmd::OPEN | cmd::CLOSE)
    }

    /// The wall clock changed: AutoCloseTime follows it, the closing time
    /// in System Time staying where it was.
    fn set_clock(&mut self, clock: Option<WallClock>, _now: Option<u64>, out: &mut Out) {
        let before = self.auto_close_time();
        self.clock = clock;
        if self.ts() && self.auto_close_time() != before {
            Self::mark(out, attr::AUTO_CLOSE_TIME);
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, super::opt_u(self.default_open_duration)),
            ctx(1, Value::Unsigned(self.default_open_level.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(d) = crate::fields::get(saved, 0).and_then(super::nullable) {
            self.default_open_duration = d.and_then(|d| u32::try_from(d).ok()).filter(|d| *d >= 1);
        }
        if let Some(l) = crate::fields::uint(saved, 1)
            .and_then(|l| u8::try_from(l).ok())
            .filter(|l| (1..=100).contains(l) && on_step(self.config.level_step, *l))
        {
            self.default_open_level = l;
        }
        Ok(())
    }
}

fn fault_status() -> Invoked {
    Invoked::Status(StatusIB::cluster(FAILURE_DUE_TO_FAULT))
}

impl super::Device {
    /// With a Valve Configuration and Control cluster (App 4.6).
    pub fn with_valve(self, config: Config) -> Self {
        self.with_part(Valve::new(config))
    }
}
