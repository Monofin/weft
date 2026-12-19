//! The Level Control cluster (App 1.6). Its Frequency feature is
//! provisional: it is offered only with the `provisional` cargo feature,
//! through [`Device::with_level_frequency`].

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response, quality,
};
use weft_im::model::conformance::Value as CValue;
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, t};
use weft_tlv::Value;

use super::{Call, Device, Effect, Out, ctx, status};
use crate::clusters::{ev, f};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0008;
/// ClusterRevision (App 1.6.1).
pub const REVISION: u16 = 7;

/// Feature bits (App 1.6.4).
pub mod feature {
    /// OnOff: dependency with the On/Off cluster.
    pub const OO: u32 = 1 << 0;
    /// Lighting.
    pub const LT: u32 = 1 << 1;
    /// Frequency: provisional, with the `provisional` feature only.
    pub const FQ: u32 = 1 << 2;
}

/// Attribute IDs (App 1.6.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const CURRENT_LEVEL: u32 = 0x0000;
    pub const REMAINING_TIME: u32 = 0x0001;
    pub const MIN_LEVEL: u32 = 0x0002;
    pub const MAX_LEVEL: u32 = 0x0003;
    pub const CURRENT_FREQUENCY: u32 = 0x0004;
    pub const MIN_FREQUENCY: u32 = 0x0005;
    pub const MAX_FREQUENCY: u32 = 0x0006;
    pub const OPTIONS: u32 = 0x000F;
    pub const ON_OFF_TRANSITION_TIME: u32 = 0x0010;
    pub const ON_LEVEL: u32 = 0x0011;
    pub const ON_TRANSITION_TIME: u32 = 0x0012;
    pub const OFF_TRANSITION_TIME: u32 = 0x0013;
    pub const DEFAULT_MOVE_RATE: u32 = 0x0014;
    pub const START_UP_CURRENT_LEVEL: u32 = 0x4000;
}

/// Command IDs (App 1.6.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const MOVE_TO_LEVEL: u32 = 0x00;
    pub const MOVE: u32 = 0x01;
    pub const STEP: u32 = 0x02;
    pub const STOP: u32 = 0x03;
    pub const MOVE_TO_LEVEL_WITH_ON_OFF: u32 = 0x04;
    pub const MOVE_WITH_ON_OFF: u32 = 0x05;
    pub const STEP_WITH_ON_OFF: u32 = 0x06;
    pub const STOP_WITH_ON_OFF: u32 = 0x07;
    pub const MOVE_TO_CLOSEST_FREQUENCY: u32 = 0x08;
}

/// OptionsBitmap (App 1.6.5.1).
pub mod options {
    /// ExecuteIfOff.
    pub const EXECUTE_IF_OFF: u8 = 1 << 0;
    /// CoupleColorTempToLevel.
    pub const COUPLE_COLOR_TEMP_TO_LEVEL: u8 = 1 << 1;
}

#[cfg(not(feature = "provisional"))]
static FEATURES: [FeatureDef; 2] = [OO_DEF, LT_DEF];
#[cfg(feature = "provisional")]
static FEATURES: [FeatureDef; 3] = [
    OO_DEF,
    LT_DEF,
    FeatureDef {
        bit: 2,
        code: "FQ",
        name: "Frequency",
        conformance: "O",
    },
];
const OO_DEF: FeatureDef = FeatureDef {
    bit: 0,
    code: "OO",
    name: "OnOff",
    conformance: "O",
};
const LT_DEF: FeatureDef = FeatureDef {
    bit: 1,
    code: "LT",
    name: "Lighting",
    conformance: "O",
};

static OPTION_BITS: [Bit; 2] = [
    Bit {
        bit: 0,
        width: 1,
        name: "ExecuteIfOff",
        conformance: "LT | OO",
    },
    // Conformance LT, but without Lighting the bit is "zero and ignored"
    // (App 1.6.6.9.2): accepted and cleared, not refused.
    Bit {
        bit: 1,
        width: 1,
        name: "CoupleColorTempToLevel",
        conformance: "M",
    },
];
static OPTIONS: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &OPTION_BITS,
    },
    nullable: false,
    constraint: Constraint::Desc,
};
const fn ty(kind: Kind, nullable: bool, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable,
        constraint,
    }
}
static LEVEL_X: DataType = ty(Kind::UInt(1), true, Constraint::Desc);
static MIN_LEVEL: DataType = ty(Kind::UInt(1), false, Constraint::Max(254));
static MAX_LEVEL: DataType = ty(Kind::UInt(1), false, Constraint::Desc);
static U16_X: DataType = ty(Kind::UInt(2), true, Constraint::All);
static RATE_X: DataType = ty(Kind::UInt(1), true, Constraint::Min(1));
static RATE_FIELD: DataType = ty(Kind::UInt(1), true, Constraint::All);
static LEVEL_FIELD: DataType = ty(Kind::UInt(1), false, Constraint::Max(254));
static MODE_VALUES: [EnumValue; 2] = [ev(0, "Up", "M"), ev(1, "Down", "M")];
static MODE: DataType = ty(
    Kind::Enum {
        bytes: 1,
        values: &MODE_VALUES,
    },
    false,
    Constraint::Desc,
);

const N: u16 = quality::NON_VOLATILE;
const Q: u16 = quality::QUIETER_REPORTING;
const S: u16 = quality::SCENE;
const F: u16 = quality::FIXED;

#[cfg(feature = "provisional")]
static CURRENT_FREQUENCY: DataType = ty(Kind::UInt(2), false, Constraint::Desc);
#[cfg(feature = "provisional")]
static MAX_FREQUENCY: DataType = ty(Kind::UInt(2), false, Constraint::Desc);

#[cfg(not(feature = "provisional"))]
const FREQUENCY_ATTRIBUTES: usize = 0;
#[cfg(feature = "provisional")]
const FREQUENCY_ATTRIBUTES: usize = 3;

static ATTRIBUTES: [AttributeDef; 11 + FREQUENCY_ATTRIBUTES] = [
    AttributeDef::ro(attr::CURRENT_LEVEL, "CurrentLevel", &LEVEL_X, "M").q(N | Q | S),
    AttributeDef::ro(attr::REMAINING_TIME, "RemainingTime", &t::UINT16, "LT").q(Q),
    AttributeDef::ro(attr::MIN_LEVEL, "MinLevel", &MIN_LEVEL, "Rev >= v7, O").q(F),
    AttributeDef::ro(attr::MAX_LEVEL, "MaxLevel", &MAX_LEVEL, "Rev >= v7, O").q(F),
    #[cfg(feature = "provisional")]
    AttributeDef::ro(
        attr::CURRENT_FREQUENCY,
        "CurrentFrequency",
        &CURRENT_FREQUENCY,
        "FQ",
    )
    .q(Q | S),
    #[cfg(feature = "provisional")]
    AttributeDef::ro(attr::MIN_FREQUENCY, "MinFrequency", &t::UINT16, "FQ"),
    #[cfg(feature = "provisional")]
    AttributeDef::ro(attr::MAX_FREQUENCY, "MaxFrequency", &MAX_FREQUENCY, "FQ"),
    AttributeDef::rw(attr::OPTIONS, "Options", &OPTIONS, "M"),
    AttributeDef::rw(
        attr::ON_OFF_TRANSITION_TIME,
        "OnOffTransitionTime",
        &t::UINT16,
        "O",
    ),
    AttributeDef::rw(attr::ON_LEVEL, "OnLevel", &LEVEL_X, "M"),
    AttributeDef::rw(attr::ON_TRANSITION_TIME, "OnTransitionTime", &U16_X, "O"),
    AttributeDef::rw(attr::OFF_TRANSITION_TIME, "OffTransitionTime", &U16_X, "O"),
    AttributeDef::rw(attr::DEFAULT_MOVE_RATE, "DefaultMoveRate", &RATE_X, "O"),
    AttributeDef::rw(
        attr::START_UP_CURRENT_LEVEL,
        "StartUpCurrentLevel",
        &LEVEL_X,
        "LT",
    )
    .q(N)
    .access(Some(Privilege::View), Some(Privilege::Manage)),
];

static TO_LEVEL_FIELDS: [Field; 4] = [
    f(0, "Level", &LEVEL_FIELD, "M"),
    f(1, "TransitionTime", &U16_X, "M"),
    f(2, "OptionsMask", &OPTIONS, "M"),
    f(3, "OptionsOverride", &OPTIONS, "M"),
];
static MOVE_FIELDS: [Field; 4] = [
    f(0, "MoveMode", &MODE, "M"),
    f(1, "Rate", &RATE_FIELD, "M"),
    f(2, "OptionsMask", &OPTIONS, "M"),
    f(3, "OptionsOverride", &OPTIONS, "M"),
];
static STEP_FIELDS: [Field; 5] = [
    f(0, "StepMode", &MODE, "M"),
    f(1, "StepSize", &t::UINT8, "M"),
    f(2, "TransitionTime", &U16_X, "M"),
    f(3, "OptionsMask", &OPTIONS, "M"),
    f(4, "OptionsOverride", &OPTIONS, "M"),
];
static STOP_FIELDS: [Field; 2] = [
    f(0, "OptionsMask", &OPTIONS, "M"),
    f(1, "OptionsOverride", &OPTIONS, "M"),
];

#[cfg(feature = "provisional")]
static FREQUENCY_FIELDS: [Field; 1] = [f(0, "Frequency", &t::UINT16, "M")];

#[cfg(not(feature = "provisional"))]
const FREQUENCY_COMMANDS: usize = 0;
#[cfg(feature = "provisional")]
const FREQUENCY_COMMANDS: usize = 1;

static COMMANDS: [CommandDef; 8 + FREQUENCY_COMMANDS] = [
    CommandDef::request(
        cmd::MOVE_TO_LEVEL,
        "MoveToLevel",
        Response::Status,
        &TO_LEVEL_FIELDS,
        "M",
    ),
    CommandDef::request(cmd::MOVE, "Move", Response::Status, &MOVE_FIELDS, "M"),
    CommandDef::request(cmd::STEP, "Step", Response::Status, &STEP_FIELDS, "M"),
    CommandDef::request(cmd::STOP, "Stop", Response::Status, &STOP_FIELDS, "M"),
    CommandDef::request(
        cmd::MOVE_TO_LEVEL_WITH_ON_OFF,
        "MoveToLevelWithOnOff",
        Response::Status,
        &TO_LEVEL_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::MOVE_WITH_ON_OFF,
        "MoveWithOnOff",
        Response::Status,
        &MOVE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::STEP_WITH_ON_OFF,
        "StepWithOnOff",
        Response::Status,
        &STEP_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::STOP_WITH_ON_OFF,
        "StopWithOnOff",
        Response::Status,
        &STOP_FIELDS,
        "M",
    ),
    #[cfg(feature = "provisional")]
    CommandDef::request(
        cmd::MOVE_TO_CLOSEST_FREQUENCY,
        "MoveToClosestFrequency",
        Response::Status,
        &FREQUENCY_FIELDS,
        "FQ",
    ),
];

/// The cluster definition (App 1.6).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Level Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// A Level Control cluster's configuration.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// FeatureMap (see [`feature`]).
    pub features: u32,
    /// MinLevel: 1 with the Lighting feature (App 1.6.6.4).
    pub min: u8,
    /// MaxLevel: 254 with the Lighting feature (App 1.6.6.5).
    pub max: u8,
    /// CurrentLevel before anything is known or saved.
    pub level: Option<u8>,
    /// Whether the thing moves at a variable rate, and so has
    /// OnOffTransitionTime, OnTransitionTime, OffTransitionTime and
    /// DefaultMoveRate (App 1.6.6.10).
    pub transitions: bool,
}

impl Config {
    /// A dimmable light's level (Device Library 4.2): 1 to 254, with the
    /// OnOff and Lighting features.
    pub fn light() -> Self {
        Self {
            features: feature::OO | feature::LT,
            min: 1,
            max: 254,
            level: Some(254),
            transitions: true,
        }
    }
}

/// The Frequency feature's settings (provisional): the frequencies the
/// thing can run at.
#[cfg(feature = "provisional")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frequency {
    /// MinFrequency, or 0 when undefined.
    pub min: u16,
    /// MaxFrequency, or 0 when undefined; at least `min` when both are
    /// defined.
    pub max: u16,
    /// CurrentFrequency before anything is known or saved: 0 when
    /// unknown, else from `min` to `max`.
    pub current: u16,
    /// How far outside `min` to `max` a requested frequency may be and
    /// still be approximated by the nearest limit; further out,
    /// MoveToClosestFrequency answers CONSTRAINT_ERROR.
    pub reach: u16,
}

#[cfg(feature = "provisional")]
impl Frequency {
    fn bounds(&self) -> (u16, u16) {
        let lo = if self.min == 0 { 1 } else { self.min };
        let hi = if self.max == 0 { u16::MAX } else { self.max };
        (lo, hi)
    }

    /// The frequency the thing can generate nearest to `f`, if it can
    /// approximate it at all.
    fn closest(&self, f: u16) -> Option<u16> {
        let (lo, hi) = self.bounds();
        (f != 0 && f >= lo.saturating_sub(self.reach) && f <= hi.saturating_add(self.reach))
            .then(|| f.clamp(lo, hi))
    }

    /// A value CurrentFrequency can take: unknown, or within the limits.
    fn allows(&self, f: u16) -> bool {
        let (lo, hi) = self.bounds();
        f == 0 || (lo..=hi).contains(&f)
    }

    fn valid(&self) -> bool {
        (self.min == 0 || self.max == 0 || self.min <= self.max) && self.allows(self.current)
    }
}

/// A transition of CurrentLevel.
#[derive(Clone, Copy, Debug)]
struct Ramp {
    from: u8,
    to: u8,
    start: u64,
    end: u64,
    /// A 'with On/Off' command: reaching the minimum turns off (App
    /// 1.6.7.6).
    with_on_off: bool,
    /// The level to come back to at the end of an Off fade without an
    /// OnLevel (App 1.6.4.1.1).
    restore: Option<u8>,
}

impl Ramp {
    fn at(&self, now: u64) -> u8 {
        if now >= self.end || self.end <= self.start {
            return self.to;
        }
        let span = (self.end - self.start) as i64;
        let done = (now - self.start) as i64;
        let d = i64::from(self.to) - i64::from(self.from);
        (i64::from(self.from) + d * done / span) as u8
    }
}

/// A Level Control cluster's state.
#[derive(Clone)]
pub struct Level {
    config: Config,
    /// CurrentLevel when no transition runs, else its value at the end.
    pub(crate) current: Option<u8>,
    pub(crate) options: u8,
    on_off_transition_time: u16,
    pub(crate) on_level: Option<u8>,
    on_transition_time: Option<u16>,
    off_transition_time: Option<u16>,
    default_move_rate: Option<u8>,
    start_up: Option<u8>,
    ramp: Option<Ramp>,
    /// The level before an On/Off fade, kept across fades (App 1.6.4.1.1).
    stored: Option<u8>,
    last_mark: Option<u64>,
    held_mark: Option<u64>,
    remaining_reported: bool,
    /// When the thing's own transition ends, as it reported RemainingTime.
    reported_end: Option<u64>,
    /// The Frequency feature, and CurrentFrequency.
    #[cfg(feature = "provisional")]
    pub(crate) frequency: Option<(Frequency, u16)>,
    /// When CurrentFrequency was last marked reportable, and when a held
    /// change is next due.
    #[cfg(feature = "provisional")]
    frequency_marks: (Option<u64>, Option<u64>),
}

impl Level {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            current: config.level,
            options: 0,
            on_off_transition_time: 0,
            on_level: None,
            on_transition_time: None,
            off_transition_time: None,
            default_move_rate: None,
            start_up: None,
            ramp: None,
            stored: None,
            last_mark: None,
            held_mark: None,
            remaining_reported: false,
            reported_end: None,
            #[cfg(feature = "provisional")]
            frequency: None,
            #[cfg(feature = "provisional")]
            frequency_marks: (None, None),
        }
    }

    /// The settings the cluster allows (App 1.6.4.2, 1.6.6.4, 1.6.6.5).
    pub(crate) fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let lighting = c.features & feature::LT != 0;
        if c.min > c.max || c.max > 254 || (lighting && (c.min != 1 || c.max != 254)) {
            return Err(());
        }
        if c.level.is_some_and(|l| l < c.min || l > c.max) {
            return Err(());
        }
        #[cfg(feature = "provisional")]
        if self.frequency.is_some_and(|(f, _)| !f.valid()) {
            return Err(());
        }
        Ok(())
    }

    pub(crate) fn instance_config(&self) -> InstanceConfig {
        let mut c = InstanceConfig {
            feature_map: self.config.features,
            ..Default::default()
        };
        #[cfg(feature = "provisional")]
        if self.frequency.is_some() {
            c.feature_map |= feature::FQ;
        }
        // MinLevel and MaxLevel are Fixed: a device type can hold them to
        // its constraints (Device Library 4.1.6).
        c.fixed_values.extend([
            ("MinLevel".into(), CValue::Number(self.config.min.into())),
            ("MaxLevel".into(), CValue::Number(self.config.max.into())),
        ]);
        if self.config.transitions {
            c.attributes.extend([
                attr::ON_OFF_TRANSITION_TIME,
                attr::ON_TRANSITION_TIME,
                attr::OFF_TRANSITION_TIME,
                attr::DEFAULT_MOVE_RATE,
            ]);
        }
        c
    }

    fn lighting(&self) -> bool {
        self.config.features & feature::LT != 0
    }

    pub(crate) fn on_off_feature(&self) -> bool {
        self.config.features & feature::OO != 0
    }

    pub(crate) fn min(&self) -> u8 {
        self.config.min
    }

    pub(crate) fn max(&self) -> u8 {
        self.config.max
    }

    /// Where CurrentLevel is going and in how long.
    pub(crate) fn heading(&self, now: u64) -> Option<(u8, u64)> {
        match &self.ramp {
            Some(r) if r.end > now => Some((r.to, r.end - now)),
            Some(r) => Some((r.restore.unwrap_or(r.to), 0)),
            None => self.current.map(|c| (c, 0)),
        }
    }

    /// CurrentLevel at `now`.
    pub(crate) fn level_at(&self, now: u64) -> Option<u8> {
        match &self.ramp {
            Some(r) => Some(r.at(now)),
            None => self.current,
        }
    }

    fn remaining_at(&self, now: u64) -> u16 {
        let end = match (&self.ramp, self.reported_end) {
            (Some(r), e) => Some(e.map_or(r.end, |e| e.max(r.end))),
            (None, e) => e,
        };
        match end {
            Some(end) if end > now => ((end - now).div_ceil(100)).min(0xFFFF) as u16,
            _ => 0,
        }
    }

    /// A setting a device that follows its thing's reports learnt from
    /// the thing: RemainingTime of the thing's own transition, Options,
    /// OnLevel, StartUpCurrentLevel.
    pub(crate) fn report_setting(
        &mut self,
        attribute: u32,
        v: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        // Only the attributes the cluster has.
        self.read(attribute, now)?;
        if matches!(
            attribute,
            attr::REMAINING_TIME | attr::START_UP_CURRENT_LEVEL
        ) && !self.lighting()
        {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let n = super::nullable(v).ok_or(Status::CONSTRAINT_ERROR)?;
        match attribute {
            attr::REMAINING_TIME => {
                let t = n.filter(|t| *t <= 0xFFFF).ok_or(Status::CONSTRAINT_ERROR)?;
                let old = self.remaining_at(now);
                self.reported_end = (t > 0).then_some(now + t * 100);
                if self.remaining_at(now) != old {
                    out.changed.push((ID, attr::REMAINING_TIME));
                }
                return Ok(());
            }
            // OptionsBitmap: bits 0 and 1.
            attr::OPTIONS if n.is_none_or(|o| o > 3) => return Err(Status::CONSTRAINT_ERROR),
            attr::START_UP_CURRENT_LEVEL if n.is_some_and(|l| l > 254) => {
                return Err(Status::CONSTRAINT_ERROR);
            }
            attr::OPTIONS | attr::ON_LEVEL | attr::START_UP_CURRENT_LEVEL => {}
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        self.write(attribute, v, out)?;
        out.persist = true;
        Ok(())
    }

    pub(crate) fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        #[cfg(feature = "provisional")]
        if let Some((f, current)) = self.frequency {
            match attribute {
                attr::CURRENT_FREQUENCY => return Ok(Value::Unsigned(current.into())),
                attr::MIN_FREQUENCY => return Ok(Value::Unsigned(f.min.into())),
                attr::MAX_FREQUENCY => return Ok(Value::Unsigned(f.max.into())),
                _ => {}
            }
        }
        Ok(match attribute {
            attr::CURRENT_LEVEL => super::opt_u(self.level_at(now)),
            attr::REMAINING_TIME => Value::Unsigned(self.remaining_at(now).into()),
            attr::MIN_LEVEL => Value::Unsigned(self.config.min.into()),
            attr::MAX_LEVEL => Value::Unsigned(self.config.max.into()),
            attr::OPTIONS => Value::Unsigned(self.options.into()),
            attr::ON_OFF_TRANSITION_TIME => Value::Unsigned(self.on_off_transition_time.into()),
            attr::ON_LEVEL => super::opt_u(self.on_level),
            attr::ON_TRANSITION_TIME => super::opt_u(self.on_transition_time),
            attr::OFF_TRANSITION_TIME => super::opt_u(self.off_transition_time),
            attr::DEFAULT_MOVE_RATE => super::opt_u(self.default_move_rate),
            attr::START_UP_CURRENT_LEVEL => super::opt_u(self.start_up),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    pub(crate) fn write(&mut self, attribute: u32, v: &Value, out: &mut Out) -> Result<(), Status> {
        let n = super::nullable(v).ok_or(Status::CONSTRAINT_ERROR)?;
        let (min, max) = (u64::from(self.config.min), u64::from(self.config.max));
        match attribute {
            attr::OPTIONS => {
                let mut o = n.ok_or(Status::CONSTRAINT_ERROR)? as u8;
                // Without Lighting the coupling bit is zero and ignored
                // (App 1.6.6.9.2).
                if !self.lighting() {
                    o &= !options::COUPLE_COLOR_TEMP_TO_LEVEL;
                }
                self.options = o;
            }
            attr::ON_OFF_TRANSITION_TIME => {
                self.on_off_transition_time = n.ok_or(Status::CONSTRAINT_ERROR)? as u16;
            }
            attr::ON_LEVEL => {
                if n.is_some_and(|l| l < min || l > max) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.on_level = n.map(|l| l as u8);
            }
            attr::ON_TRANSITION_TIME => self.on_transition_time = n.map(|t| t as u16),
            attr::OFF_TRANSITION_TIME => self.off_transition_time = n.map(|t| t as u16),
            attr::DEFAULT_MOVE_RATE => self.default_move_rate = n.map(|r| r as u8),
            attr::START_UP_CURRENT_LEVEL => self.start_up = n.map(|l| l as u8),
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        out.changed.push((ID, attribute));
        Ok(())
    }

    /// Marks CurrentLevel reportable: at once when `force` (the end of a
    /// transition, a change to or from null), else at most once a second
    /// (App 1.6.6.2).
    fn mark(&mut self, now: u64, force: bool, out: &mut Out) {
        if force || self.last_mark.is_none_or(|l| now >= l + 1000) {
            out.changed.push((ID, attr::CURRENT_LEVEL));
            self.last_mark = Some(now);
            self.held_mark = None;
        } else if self.held_mark.is_none() {
            self.held_mark = self.last_mark.map(|l| l + 1000);
        }
    }

    /// Sets CurrentFrequency. A change the node makes at once is the
    /// start and the end of its movement, so is reportable at once; the
    /// thing's readings are reportable at most once a second (App
    /// 1.6.6.6).
    #[cfg(feature = "provisional")]
    pub(crate) fn set_frequency(&mut self, to: u16, force: bool, now: u64, out: &mut Out) {
        let Some((_, current)) = &mut self.frequency else {
            return;
        };
        if *current == to {
            return;
        }
        *current = to;
        out.persist = true;
        let (last, held) = &mut self.frequency_marks;
        if force || last.is_none_or(|l| now >= l + 1000) {
            out.changed.push((ID, attr::CURRENT_FREQUENCY));
            *last = Some(now);
            *held = None;
        } else if held.is_none() {
            *held = last.map(|l| l + 1000);
        }
    }

    /// The frequency nearest to `f` the thing can run at.
    #[cfg(feature = "provisional")]
    pub(crate) fn closest_frequency(&self, f: u16) -> Option<u16> {
        self.frequency.and_then(|(c, _)| c.closest(f))
    }

    /// Sets CurrentLevel outside a transition.
    fn set_current(&mut self, level: Option<u8>, now: u64, out: &mut Out) {
        if self.current == level && self.ramp.is_none() {
            return;
        }
        let null_change = self.current.is_none() != level.is_none();
        self.ramp = None;
        self.current = level;
        out.persist = true;
        self.mark(now, null_change, out);
    }

    /// Starts a transition to `to` over `ms`, from the level at `now`.
    fn start(
        &mut self,
        to: u8,
        ms: u64,
        now: u64,
        with_on_off: bool,
        restore: Option<u8>,
        out: &mut Out,
    ) {
        let from = self.level_at(now).unwrap_or(self.config.min);
        let old_remaining = self.remaining_at(now);
        if from == to || ms == 0 {
            self.ramp = Some(Ramp {
                from,
                to,
                start: now,
                end: now,
                with_on_off,
                restore,
            });
            return;
        }
        self.ramp = Some(Ramp {
            from,
            to,
            start: now,
            end: now + ms,
            with_on_off,
            restore,
        });
        // RemainingTime: reportable going from 0 to more than a second,
        // or by more than a second for a command (App 1.6.6.3).
        let r = self.remaining_at(now);
        if r > 10 && (old_remaining == 0 || old_remaining.abs_diff(r) > 10) {
            out.changed.push((ID, attr::REMAINING_TIME));
            self.remaining_reported = true;
        }
    }

    pub(crate) fn next_due(&self) -> Option<u64> {
        let ramp = self.ramp.as_ref().map(|r| {
            let next_mark = self.last_mark.map_or(r.start + 1000, |l| l + 1000);
            r.end.min(next_mark.max(r.start + 1))
        });
        #[cfg(feature = "provisional")]
        let frequency = self.frequency_marks.1;
        #[cfg(not(feature = "provisional"))]
        let frequency = None;
        [ramp, self.held_mark, frequency]
            .into_iter()
            .flatten()
            .min()
    }

    pub(crate) fn save(&self) -> Value {
        let current = self
            .ramp
            .map_or(self.current, |r| Some(r.restore.unwrap_or(r.to)));
        #[allow(unused_mut)]
        let mut v = vec![
            ctx(0, super::opt_u(current)),
            ctx(1, Value::Unsigned(self.options.into())),
            ctx(2, Value::Unsigned(self.on_off_transition_time.into())),
            ctx(3, super::opt_u(self.on_level)),
            ctx(4, super::opt_u(self.on_transition_time)),
            ctx(5, super::opt_u(self.off_transition_time)),
            ctx(6, super::opt_u(self.default_move_rate)),
            ctx(7, super::opt_u(self.start_up)),
        ];
        #[cfg(feature = "provisional")]
        if let Some((_, f)) = self.frequency {
            v.push(ctx(8, Value::Unsigned(f.into())));
        }
        Value::Structure(v)
    }

    pub(crate) fn restore(&mut self, v: &Value) -> Result<(), Status> {
        let (min, max) = (self.config.min, self.config.max);
        let get = |tag: u8| super::member(v, tag).and_then(super::nullable);
        let level = |n: Option<u64>| n.map(|l| l as u8).filter(|l| *l >= min && *l <= max);
        if let Some(n) = get(0) {
            self.current = level(n).or(self.current);
        }
        if let Some(Some(o)) = get(1) {
            self.options = o as u8;
        }
        if let Some(Some(t)) = get(2) {
            self.on_off_transition_time = t as u16;
        }
        if let Some(n) = get(3) {
            self.on_level = level(n);
        }
        if let Some(n) = get(4) {
            self.on_transition_time = n.map(|t| t as u16);
        }
        if let Some(n) = get(5) {
            self.off_transition_time = n.map(|t| t as u16);
        }
        if let Some(n) = get(6) {
            self.default_move_rate = n.map(|r| r as u8).filter(|r| *r >= 1);
        }
        if let Some(n) = get(7) {
            self.start_up = n.map(|l| l as u8);
        }
        #[cfg(feature = "provisional")]
        if let (Some((c, current)), Some(Some(f))) = (&mut self.frequency, get(8))
            && let Ok(f) = u16::try_from(f)
            && c.allows(f)
        {
            *current = f;
        }
        Ok(())
    }

    /// StartUpCurrentLevel (App 1.6.6.15).
    pub(crate) fn power_up(&mut self, now: u64, out: &mut Out) {
        let level = match self.start_up {
            None => self.current,
            Some(0) => Some(self.config.min),
            Some(l) => Some(l.clamp(self.config.min, self.config.max)),
        };
        self.set_current(level, now, out);
    }

    /// A level the thing reports. While the node runs a transition, the
    /// thing's own readings along the way are not taken.
    pub(crate) fn report(
        &mut self,
        attribute: u32,
        v: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        #[cfg(feature = "provisional")]
        if attribute == attr::CURRENT_FREQUENCY {
            let (c, _) = self.frequency.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
            let f = super::uint(v)
                .and_then(|f| u16::try_from(f).ok())
                .filter(|f| c.allows(*f))
                .ok_or(Status::CONSTRAINT_ERROR)?;
            self.set_frequency(f, false, now, out);
            return Ok(());
        }
        if attribute != attr::CURRENT_LEVEL {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let n = super::nullable(v).ok_or(Status::CONSTRAINT_ERROR)?;
        if n.is_some_and(|l| l < self.config.min.into() || l > self.config.max.into()) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if self.ramp.is_some_and(|r| r.end > now) {
            return Ok(());
        }
        self.set_current(n.map(|l| l as u8), now, out);
        Ok(())
    }

    /// Transition time from a field in tenths, or OnOffTransitionTime when
    /// null (App 1.6.7.1.1).
    fn transition_ms(&self, field: Option<u64>) -> u64 {
        match field {
            Some(t) => t * 100,
            None if self.config.transitions => u64::from(self.on_off_transition_time) * 100,
            None => 0,
        }
    }
}

/// The temporary Options bitmap of a command (App 1.6.7.1.1).
pub(crate) fn temporary(options: u8, fv: &Value, mask_tag: u8) -> u8 {
    let mask = fields::uint(fv, mask_tag).unwrap_or(0) as u8;
    let over = fields::uint(fv, mask_tag + 1).unwrap_or(0) as u8;
    (options & !mask) | (over & mask)
}

impl Device {
    /// With the Level Control cluster's Frequency feature (provisional):
    /// after [`Device::with_level`], whose cluster it adds to.
    #[cfg(feature = "provisional")]
    pub fn with_level_frequency(mut self, frequency: Frequency) -> Self {
        if let Some(l) = &mut self.level {
            l.frequency = Some((frequency, frequency.current));
        }
        self
    }

    /// MoveToClosestFrequency (App 1.6.7.5), or a scene's
    /// CurrentFrequency.
    #[cfg(feature = "provisional")]
    pub(crate) fn frequency_move(&mut self, requested: u16, now: u64) -> Result<(), Status> {
        let Some(l) = &mut self.level else {
            return Err(Status::UNSUPPORTED_COMMAND);
        };
        if l.frequency.is_none() {
            return Err(Status::UNSUPPORTED_COMMAND);
        }
        let to = l
            .closest_frequency(requested)
            .ok_or(Status::CONSTRAINT_ERROR)?;
        l.set_frequency(to, true, now, &mut self.out);
        self.out.effects.push(Effect::Frequency { frequency: to });
        self.scene_state_changed();
        Ok(())
    }

    /// Whether the level jumps at once whatever transition time applies:
    /// a pump's setpoint does (DEV 5.5.6.1, 5.5.6.2).
    pub(crate) fn level_instant(&self) -> bool {
        self.parts.contains_key(&super::pump::ID)
    }

    /// The fade up of an On command (App 1.6.4.1.1); returns its time.
    pub(crate) fn level_fade_on(&mut self, now: u64) -> u32 {
        let instant = self.level_instant();
        let Some(l) = &mut self.level else { return 0 };
        if !l.on_off_feature() {
            return 0;
        }
        let stored = l.stored.or(l.level_at(now)).unwrap_or(l.config.max);
        let target = l.on_level.unwrap_or(stored);
        let tenths = l.on_transition_time.unwrap_or(l.on_off_transition_time);
        let ms = if l.config.transitions && !instant {
            u64::from(tenths) * 100
        } else {
            0
        };
        let min = l.config.min;
        l.stored = Some(stored);
        l.ramp = None;
        l.current = Some(min);
        l.start(target, ms, now, false, None, &mut self.out);
        if l.on_level.is_some() {
            self.out.effects.push(Effect::Level {
                level: target,
                transition_ms: ms as u32,
            });
        }
        let options = l.options;
        self.level_settle(now);
        self.color_follow_level(options, now);
        ms as u32
    }

    /// The fade down of an Off command (App 1.6.4.1.1); returns its time.
    pub(crate) fn level_fade_off(&mut self, now: u64) -> u32 {
        let instant = self.level_instant();
        let Some(l) = &mut self.level else { return 0 };
        if !l.on_off_feature() {
            return 0;
        }
        let Some(stored) = l.stored.or(l.level_at(now)) else {
            return 0;
        };
        let tenths = l.off_transition_time.unwrap_or(l.on_off_transition_time);
        let ms = if l.config.transitions && !instant {
            u64::from(tenths) * 100
        } else {
            0
        };
        let restore = l.on_level.is_none().then_some(stored);
        l.stored = Some(stored);
        let min = l.config.min;
        l.start(min, ms, now, false, restore, &mut self.out);
        let options = l.options;
        self.level_settle(now);
        self.color_follow_level(options, now);
        ms as u32
    }

    /// Moves CurrentLevel for a Level Control command or a scene.
    pub(crate) fn level_move(&mut self, to: u8, ms: u64, with_on_off: bool, now: u64) {
        let Some(l) = &mut self.level else { return };
        let min = l.config.min;
        l.stored = None;
        // 'With On/Off': on before going above the minimum (App 1.6.7.6).
        if with_on_off && to > min {
            self.on_off_by_level(true, now);
        }
        let Some(l) = &mut self.level else { return };
        l.start(to, ms, now, with_on_off, None, &mut self.out);
        self.out.effects.push(Effect::Level {
            level: to,
            transition_ms: ms.min(u64::from(u32::MAX)) as u32,
        });
        let options = self.level_command_options.unwrap_or(l.options);
        self.scene_state_changed();
        self.level_settle(now);
        self.color_follow_level(options, now);
    }

    /// Ends a transition that is over by `now`.
    fn level_settle(&mut self, now: u64) {
        let Some(l) = &mut self.level else { return };
        let Some(r) = l.ramp.filter(|r| r.end <= now) else {
            return;
        };
        l.ramp = None;
        l.stored = None;
        let final_level = r.restore.unwrap_or(r.to);
        let changed = l.current != Some(final_level) || r.from != r.to || r.restore.is_some();
        l.current = Some(final_level);
        self.out.persist = true;
        if changed {
            l.mark(now, true, &mut self.out);
        }
        if l.remaining_reported {
            l.remaining_reported = false;
            self.out.changed.push((ID, attr::REMAINING_TIME));
        }
        let options = l.options;
        if r.with_on_off && r.to == l.config.min {
            self.on_off_by_level(false, now);
        }
        // The jump back at the end of an Off fade (App 1.6.4.1.1).
        if r.restore.is_some() {
            self.color_follow_level(options, now);
        }
    }

    /// Stops a transition where it is (App 1.6.7.4.1).
    fn level_stop(&mut self, now: u64) {
        let Some(l) = &mut self.level else { return };
        let Some(r) = l.ramp else { return };
        let here = r.at(now);
        l.ramp = Some(Ramp {
            to: here,
            end: now,
            restore: None,
            ..r
        });
        self.out.effects.push(Effect::Level {
            level: here,
            transition_ms: 0,
        });
        self.level_settle(now);
    }

    pub(crate) fn level_tick(&mut self, now: u64) {
        self.level_settle(now);
        let Some(l) = &mut self.level else { return };
        #[cfg(feature = "provisional")]
        if l.frequency_marks.1.is_some_and(|h| h <= now) {
            out_frequency(l, now, &mut self.out);
        }
        if l.ramp.is_some() {
            if l.last_mark.is_none_or(|m| now >= m + 1000) {
                l.mark(now, false, &mut self.out);
            }
        } else if l.held_mark.is_some_and(|h| h <= now) {
            l.mark(now, true, &mut self.out);
        }
    }

    pub(crate) fn level_invoke(&mut self, command: u32, fv: &Value, call: &Call) -> Invoked {
        let now = call.now;
        let Some(l) = &self.level else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        #[cfg(feature = "provisional")]
        if command == cmd::MOVE_TO_CLOSEST_FREQUENCY {
            let Some(f) = fields::uint(fv, 0).and_then(|f| u16::try_from(f).ok()) else {
                return status(Status::INVALID_COMMAND);
            };
            return status(match self.frequency_move(f, now) {
                Ok(()) => Status::SUCCESS,
                Err(s) => s,
            });
        }
        if command > cmd::STOP_WITH_ON_OFF {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let with = matches!(
            command,
            cmd::MOVE_TO_LEVEL_WITH_ON_OFF
                | cmd::MOVE_WITH_ON_OFF
                | cmd::STEP_WITH_ON_OFF
                | cmd::STOP_WITH_ON_OFF
        );
        let base = command & 0x03;
        // Zero rate or step: no effect (App 1.6.7.2.3, 1.6.7.3.4).
        match base {
            cmd::MOVE if fields::get(fv, 1) == Some(&Value::Unsigned(0)) => {
                return status(Status::INVALID_COMMAND);
            }
            cmd::STEP if fields::uint(fv, 1) == Some(0) => {
                return status(Status::INVALID_COMMAND);
            }
            _ => {}
        }
        let mask_tag = match base {
            cmd::STEP => 3,
            cmd::STOP => 0,
            _ => 2,
        };
        let temp = temporary(l.options, fv, mask_tag);
        // App 1.6.6.9: a command without On/Off goes no further while off,
        // unless ExecuteIfOff.
        let off = self.on_off.as_ref().is_some_and(|o| !o.on);
        if !with && off && temp & options::EXECUTE_IF_OFF == 0 {
            return status(Status::SUCCESS);
        }
        let (min, max) = (l.min(), l.max());
        let from = l.level_at(now).unwrap_or(min);
        let timed = !self.level_instant();
        let up = fields::uint(fv, 0) == Some(0);
        self.level_command_options = Some(temp);
        match base {
            cmd::MOVE_TO_LEVEL => {
                let to = (fields::uint(fv, 0).unwrap_or(0) as u8).clamp(min, max);
                let ms = l.transition_ms(fields::uint(fv, 1)) * u64::from(timed);
                self.level_move(to, ms, with, now);
            }
            cmd::MOVE => {
                let rate = match fields::get(fv, 1) {
                    Some(Value::Unsigned(r)) => Some(*r),
                    _ if l.config.transitions => l.default_move_rate.map(u64::from),
                    _ => None,
                };
                let to = if up { max } else { min };
                let ms = rate.map_or(0, |r| u64::from(to.abs_diff(from)) * 1000 / r);
                self.level_move(to, ms, with, now);
            }
            cmd::STEP => {
                let size = fields::uint(fv, 1).unwrap_or(0).min(255) as u8;
                let to = if up {
                    from.saturating_add(size).min(max)
                } else {
                    from.saturating_sub(size).max(min)
                };
                // A step cut short at a limit takes proportionally less
                // time (App 1.6.7.3.4).
                let full = fields::uint(fv, 2).map_or(0, |t| t * 100) * u64::from(timed);
                let ms = full * u64::from(to.abs_diff(from)) / u64::from(size);
                self.level_move(to, ms, with, now);
            }
            _ => {
                self.level_stop(now);
                self.color_follow_level(temp, now);
            }
        }
        self.level_command_options = None;
        status(Status::SUCCESS)
    }
}

/// Marks a held change of CurrentFrequency reportable, now its second is
/// up.
#[cfg(feature = "provisional")]
fn out_frequency(l: &mut Level, now: u64, out: &mut Out) {
    out.changed.push((ID, attr::CURRENT_FREQUENCY));
    l.frequency_marks = (Some(now), None);
}
