//! The Switch cluster (App 1.13).
//!
//! The application reports CurrentPosition as the thing moves; the node
//! derives the events from the positions and their times: the latching
//! switch's SwitchLatched, and the momentary switch's presses, long
//! presses and multi-press sequences (App 1.13.7, 1.13.8). How long a
//! press is "long" and how long the switch waits for another press are
//! the switch's own (manufacturer-determined), so they are configured.
//!
//! A thing that classifies its presses itself (a bridged button that
//! reports a single, double or held press) gives the node the
//! [`Gesture`] instead, with [`crate::runtime::Node::switch_gesture`]:
//! the node moves CurrentPosition and generates the events in the order
//! the cluster has them, without waiting on its own timers.

use weft_im::Status;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, FeatureDef, InstanceConfig, quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind};
use weft_tlv::Value;

use super::{Out, Part, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID.
pub const ID: u32 = 0x003B;
/// ClusterRevision (App 1.13.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 1.13.4).
pub mod feature {
    /// LatchingSwitch.
    pub const LS: u32 = 1 << 0;
    /// MomentarySwitch.
    pub const MS: u32 = 1 << 1;
    /// MomentarySwitchRelease.
    pub const MSR: u32 = 1 << 2;
    /// MomentarySwitchLongPress.
    pub const MSL: u32 = 1 << 3;
    /// MomentarySwitchMultiPress.
    pub const MSM: u32 = 1 << 4;
    /// ActionSwitch.
    pub const AS: u32 = 1 << 5;
}

/// Attribute IDs (App 1.13.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const NUMBER_OF_POSITIONS: u32 = 0x0000;
    pub const CURRENT_POSITION: u32 = 0x0001;
    pub const MULTI_PRESS_MAX: u32 = 0x0002;
}

/// Event IDs (App 1.13.6).
pub mod event {
    #![allow(missing_docs)]
    pub const SWITCH_LATCHED: u32 = 0x00;
    pub const INITIAL_PRESS: u32 = 0x01;
    pub const LONG_PRESS: u32 = 0x02;
    pub const SHORT_RELEASE: u32 = 0x03;
    pub const LONG_RELEASE: u32 = 0x04;
    pub const MULTI_PRESS_ONGOING: u32 = 0x05;
    pub const MULTI_PRESS_COMPLETE: u32 = 0x06;
}

static FEATURES: [FeatureDef; 6] = [
    FeatureDef {
        bit: 0,
        code: "LS",
        name: "LatchingSwitch",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 1,
        code: "MS",
        name: "MomentarySwitch",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 2,
        code: "MSR",
        name: "MomentarySwitchRelease",
        conformance: "[MS & !AS]",
    },
    FeatureDef {
        bit: 3,
        code: "MSL",
        name: "MomentarySwitchLongPress",
        conformance: "[MS & (MSR | AS)]",
    },
    FeatureDef {
        bit: 4,
        code: "MSM",
        name: "MomentarySwitchMultiPress",
        conformance: "AS, [MS & MSR]",
    },
    FeatureDef {
        bit: 5,
        code: "AS",
        name: "ActionSwitch",
        conformance: "[MS]",
    },
];

const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

static POSITIONS: DataType = DataType {
    kind: Kind::UInt(1),
    nullable: false,
    constraint: Constraint::Min(2),
};
static POSITION: DataType = DataType {
    kind: Kind::UInt(1),
    nullable: false,
    constraint: Constraint::Desc,
};
static ATTRIBUTES: [AttributeDef; 3] = [
    AttributeDef::ro(
        attr::NUMBER_OF_POSITIONS,
        "NumberOfPositions",
        &POSITIONS,
        "M",
    )
    .q(F),
    AttributeDef::ro(attr::CURRENT_POSITION, "CurrentPosition", &POSITION, "M").q(N),
    AttributeDef::ro(attr::MULTI_PRESS_MAX, "MultiPressMax", &POSITIONS, "MSM").q(F),
];
static NEW: [Field; 1] = [f(0, "NewPosition", &POSITION, "M")];
static PREVIOUS: [Field; 1] = [f(0, "PreviousPosition", &POSITION, "M")];
static ONGOING: [Field; 2] = [
    f(0, "NewPosition", &POSITION, "M"),
    f(1, "CurrentNumberOfPressesCounted", &POSITION, "M"),
];
static COMPLETE: [Field; 2] = [
    f(0, "PreviousPosition", &POSITION, "M"),
    f(1, "TotalNumberOfPressesCounted", &POSITION, "M"),
];
static EVENTS: [EventDef; 7] = [
    event_def(
        event::SWITCH_LATCHED,
        "SwitchLatched",
        Priority::Info,
        &NEW,
        "LS",
    ),
    event_def(
        event::INITIAL_PRESS,
        "InitialPress",
        Priority::Info,
        &NEW,
        "MS",
    ),
    event_def(event::LONG_PRESS, "LongPress", Priority::Info, &NEW, "MSL"),
    event_def(
        event::SHORT_RELEASE,
        "ShortRelease",
        Priority::Info,
        &PREVIOUS,
        "MSR",
    ),
    event_def(
        event::LONG_RELEASE,
        "LongRelease",
        Priority::Info,
        &PREVIOUS,
        "MSL",
    ),
    event_def(
        event::MULTI_PRESS_ONGOING,
        "MultiPressOngoing",
        Priority::Info,
        &ONGOING,
        "MSM & !AS",
    ),
    event_def(
        event::MULTI_PRESS_COMPLETE,
        "MultiPressComplete",
        Priority::Info,
        &COMPLETE,
        "MSM",
    ),
];

/// The cluster definition (App 1.13).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Switch",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// A Switch cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The feature bits ([`feature`]).
    pub features: u32,
    /// NumberOfPositions, at least 2.
    pub positions: u8,
    /// MultiPressMax, at least 2, with MSM.
    pub multi_press_max: u8,
    /// How long a press lasts to be a long press, in milliseconds (MSL).
    pub long_press_ms: u64,
    /// How long the switch waits for another press before a multi-press
    /// sequence is complete, in milliseconds (MSM).
    pub multi_press_ms: u64,
}

impl Config {
    /// A latching switch with `positions` positions.
    pub fn latching(positions: u8) -> Self {
        Self {
            features: feature::LS,
            positions,
            multi_press_max: 2,
            long_press_ms: 0,
            multi_press_ms: 0,
        }
    }

    /// A push button with the given momentary features (MS is added),
    /// long press after 1 s and multi-press ending after 0.5 s idle.
    pub fn momentary(features: u32) -> Self {
        Self {
            features: features | feature::MS,
            positions: 2,
            multi_press_max: 2,
            long_press_ms: 1000,
            multi_press_ms: 500,
        }
    }
}

/// A press already classified by the thing, for a momentary switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gesture {
    /// `count` short presses of `position` in a row, complete: one is a
    /// single press. Each is a press and a release; with
    /// MomentarySwitchMultiPress the sequence then completes at once.
    /// More than one needs MomentarySwitchMultiPress.
    Presses {
        /// The pressed position, from 1.
        position: u8,
        /// How many presses, from 1.
        count: u8,
    },
    /// `position` was pressed and held: InitialPress, then LongPress.
    /// Needs MomentarySwitchLongPress.
    LongPress {
        /// The pressed position, from 1.
        position: u8,
    },
    /// The held press ended: LongRelease. A thing that reports no
    /// release gives this right after [`Gesture::LongPress`].
    LongRelease,
}

/// Where a momentary switch is in its cycle.
#[derive(Clone, Default)]
struct Cycle {
    /// Presses counted in this cycle; 0 when idle.
    count: u8,
    /// More than MultiPressMax presses: no more InitialPress or
    /// MultiPressOngoing events until idle (App 1.13.5.3).
    aborted: bool,
    /// A LongPress was generated for this press.
    long: bool,
    /// When the press becomes a long press.
    long_at: Option<u64>,
    /// When the multi-press sequence is complete.
    idle_at: Option<u64>,
    /// The position just before the latest release.
    released_from: u8,
}

#[derive(Clone)]
pub(crate) struct Switch {
    config: Config,
    position: u8,
    cycle: Cycle,
}

impl Switch {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            position: 0,
            cycle: Cycle::default(),
        }
    }

    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    fn event(out: &mut Out, id: u32, fields: &[u8]) {
        let v = fields
            .iter()
            .enumerate()
            .map(|(i, n)| ctx(i as u8, Value::Unsigned((*n).into())))
            .collect();
        out.events
            .push((ID, id, Priority::Info, Value::Structure(v)));
    }

    /// The switch moves to position `to`.
    fn move_to(&mut self, to: u8, now: u64, out: &mut Out) {
        let from = self.position;
        if to == from {
            return;
        }
        self.position = to;
        out.changed.push((ID, attr::CURRENT_POSITION));
        out.persist = true;
        if self.has(feature::LS) {
            Self::event(out, event::SWITCH_LATCHED, &[to]);
        } else if to == 0 {
            self.released(from, now, out);
        } else {
            self.pressed(from, to, now, out);
        }
    }

    /// The end of a cycle.
    fn idle(&mut self) {
        self.cycle = Cycle::default();
    }

    /// The switch moved from position `from` (pressed or not) to `to`,
    /// pressed.
    fn pressed(&mut self, from: u8, to: u8, now: u64, out: &mut Out) {
        let as_ = self.has(feature::AS);
        let long_at = self
            .has(feature::MSL)
            .then_some(now + self.config.long_press_ms);
        let c = &mut self.cycle;
        if from != 0 {
            // From one pressed position to another, as a joystick moves
            // (App 1.13.10.3): a new InitialPress, not a new press.
            if !c.aborted && (!as_ || c.count <= 1) {
                Self::event(out, event::INITIAL_PRESS, &[to]);
            }
            return;
        }
        c.idle_at = None;
        if c.count == 0 {
            c.count = 1;
            c.long = false;
            c.long_at = long_at;
            Self::event(out, event::INITIAL_PRESS, &[to]);
            return;
        }
        // A further press of a multi-press sequence (App 1.13.8).
        c.count = c.count.saturating_add(1);
        if c.count > self.config.multi_press_max {
            c.aborted = true;
        }
        if c.aborted || as_ {
            return;
        }
        Self::event(out, event::INITIAL_PRESS, &[to]);
        Self::event(out, event::MULTI_PRESS_ONGOING, &[to, c.count]);
    }

    /// The switch went back to position 0 from `from`.
    fn released(&mut self, from: u8, now: u64, out: &mut Out) {
        let c = &mut self.cycle;
        c.long_at = None;
        if c.count == 0 {
            return;
        }
        if c.long {
            // A long-press cycle ends on its release (App 1.13.7.1).
            Self::event(out, event::LONG_RELEASE, &[from]);
            self.idle();
            return;
        }
        if self.has(feature::MSR) && !self.has(feature::AS) {
            Self::event(out, event::SHORT_RELEASE, &[from]);
        }
        if self.has(feature::MSM) {
            let c = &mut self.cycle;
            c.released_from = from;
            c.idle_at = Some(now + self.config.multi_press_ms);
        } else {
            self.idle();
        }
    }
}

impl Part for Switch {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.config.features,
            ..Default::default()
        }
    }

    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = c.positions >= 2
            && (!self.has(feature::MSM) || c.multi_press_max >= 2)
            && (!self.has(feature::MSL) || c.long_press_ms > 0)
            && (!self.has(feature::MSM) || c.multi_press_ms > 0);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::NUMBER_OF_POSITIONS => Ok(Value::Unsigned(self.config.positions.into())),
            attr::CURRENT_POSITION => Ok(Value::Unsigned(self.position.into())),
            attr::MULTI_PRESS_MAX => Ok(Value::Unsigned(self.config.multi_press_max.into())),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn gesture(&mut self, g: &Gesture, now: u64, out: &mut Out) -> Result<(), Status> {
        if !self.has(feature::MS) {
            return Err(Status::INVALID_IN_STATE);
        }
        let valid = |p: u8| (p != 0 && p < self.config.positions).then_some(p);
        match *g {
            Gesture::Presses { position, count } => {
                let p = valid(position).ok_or(Status::CONSTRAINT_ERROR)?;
                if count == 0 || count > 1 && !self.has(feature::MSM) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.tick(now, out);
                // A press still held ends first.
                self.move_to(0, now, out);
                for _ in 0..count {
                    self.move_to(p, now, out);
                    self.move_to(0, now, out);
                }
                if self.cycle.idle_at.is_some() {
                    self.cycle.idle_at = Some(now);
                    self.tick(now, out);
                }
            }
            Gesture::LongPress { position } => {
                let p = valid(position).ok_or(Status::CONSTRAINT_ERROR)?;
                if !self.has(feature::MSL) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.tick(now, out);
                // A press still held, or a sequence still open, ends
                // first: only the first press of a cycle is long.
                self.move_to(0, now, out);
                if self.cycle.idle_at.is_some() {
                    self.cycle.idle_at = Some(now);
                    self.tick(now, out);
                }
                self.move_to(p, now, out);
                if self.cycle.long_at.is_some() {
                    self.cycle.long_at = Some(now);
                    self.tick(now, out);
                }
            }
            Gesture::LongRelease => {
                if self.position == 0 || !self.cycle.long {
                    return Err(Status::INVALID_IN_STATE);
                }
                self.move_to(0, now, out);
            }
        }
        Ok(())
    }

    /// The switch's position as the thing reports it.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if attribute != attr::CURRENT_POSITION {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let to = super::uint(value)
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| *n < self.config.positions)
            .ok_or(Status::CONSTRAINT_ERROR)?;
        // Times out that fall due before this move come first.
        self.tick(now, out);
        self.move_to(to, now, out);
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        [self.cycle.long_at, self.cycle.idle_at]
            .into_iter()
            .flatten()
            .min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        let c = &mut self.cycle;
        if let Some(t) = c.long_at
            && t <= now
        {
            // Only the first press of a cycle can be long (App 1.13.6.3).
            c.long_at = None;
            if c.count == 1 && self.position != 0 {
                c.long = true;
                Self::event(out, event::LONG_PRESS, &[self.position]);
            }
        }
        let c = &mut self.cycle;
        if let Some(t) = c.idle_at
            && t <= now
        {
            let total = if c.aborted { 0 } else { c.count };
            Self::event(out, event::MULTI_PRESS_COMPLETE, &[c.released_from, total]);
            self.idle();
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Unsigned(self.position.into()))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(p) = super::uint(saved).and_then(|n| u8::try_from(n).ok())
            && p < self.config.positions
        {
            self.position = p;
        }
        Ok(())
    }
}
