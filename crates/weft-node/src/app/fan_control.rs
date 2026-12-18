//! The Fan Control cluster (App 4.4): the speed of a fan as a mode, a
//! percentage and (MultiSpeed) a speed from 0 to SpeedMax, with rocking,
//! wind and airflow direction settings.
//!
//! The node keeps the settings and their mapping (App 4.4.6.3.1,
//! 4.4.6.6.1) and hands each change to the application as an
//! [`Effect::Fan`](super::Effect::Fan). The application reports what the
//! fan actually does (PercentCurrent, SpeedCurrent) and changes made at
//! the fan itself.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, t};
use weft_tlv::Value;

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0202;
/// ClusterRevision (App 4.4.1).
pub const REVISION: u16 = 6;

/// Feature bits (App 4.4.4).
pub mod feature {
    /// MultiSpeed.
    pub const SPD: u32 = 1 << 0;
    /// Auto.
    pub const AUT: u32 = 1 << 1;
    /// Rocking.
    pub const RCK: u32 = 1 << 2;
    /// Wind.
    pub const WND: u32 = 1 << 3;
    /// Step.
    pub const STEP: u32 = 1 << 4;
    /// AirflowDirection.
    pub const DIR: u32 = 1 << 5;
}

/// Attribute IDs (App 4.4.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const FAN_MODE: u32 = 0x0000;
    pub const FAN_MODE_SEQUENCE: u32 = 0x0001;
    pub const PERCENT_SETTING: u32 = 0x0002;
    pub const PERCENT_CURRENT: u32 = 0x0003;
    pub const SPEED_MAX: u32 = 0x0004;
    pub const SPEED_SETTING: u32 = 0x0005;
    pub const SPEED_CURRENT: u32 = 0x0006;
    pub const ROCK_SUPPORT: u32 = 0x0007;
    pub const ROCK_SETTING: u32 = 0x0008;
    pub const WIND_SUPPORT: u32 = 0x0009;
    pub const WIND_SETTING: u32 = 0x000A;
    pub const AIRFLOW_DIRECTION: u32 = 0x000B;
}

/// Command IDs (App 4.4.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const STEP: u32 = 0x00;
}

/// FanModeEnum (App 4.4.5.5).
pub mod fan_mode {
    #![allow(missing_docs)]
    pub const OFF: u8 = 0;
    pub const LOW: u8 = 1;
    pub const MEDIUM: u8 = 2;
    pub const HIGH: u8 = 3;
    pub const ON: u8 = 4;
    pub const AUTO: u8 = 5;
    pub const SMART: u8 = 6;
}

/// FanModeSequenceEnum (App 4.4.5.6).
pub mod sequence {
    #![allow(missing_docs)]
    pub const OFF_LOW_MED_HIGH: u8 = 0;
    pub const OFF_LOW_HIGH: u8 = 1;
    pub const OFF_LOW_MED_HIGH_AUTO: u8 = 2;
    pub const OFF_LOW_HIGH_AUTO: u8 = 3;
    pub const OFF_HIGH_AUTO: u8 = 4;
    pub const OFF_HIGH: u8 = 5;
}

/// RockBitmap (App 4.4.5.1).
pub mod rock {
    #![allow(missing_docs)]
    pub const LEFT_RIGHT: u8 = 1 << 0;
    pub const UP_DOWN: u8 = 1 << 1;
    pub const ROUND: u8 = 1 << 2;
}

/// WindBitmap (App 4.4.5.2).
pub mod wind {
    #![allow(missing_docs)]
    pub const SLEEP: u8 = 1 << 0;
    pub const NATURAL: u8 = 1 << 1;
}

/// AirflowDirectionEnum (App 4.4.5.4).
pub mod direction {
    #![allow(missing_docs)]
    pub const FORWARD: u8 = 0;
    pub const REVERSE: u8 = 1;
}

static FEATURES: [FeatureDef; 6] = [
    FeatureDef {
        bit: 0,
        code: "SPD",
        name: "MultiSpeed",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "AUT",
        name: "Auto",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "RCK",
        name: "Rocking",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "WND",
        name: "Wind",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "STEP",
        name: "Step",
        conformance: "O",
    },
    FeatureDef {
        bit: 5,
        code: "DIR",
        name: "AirflowDirection",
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

static ROCK_BITS: [Bit; 3] = [
    bit(0, "RockLeftRight"),
    bit(1, "RockUpDown"),
    bit(2, "RockRound"),
];
static WIND_BITS: [Bit; 2] = [bit(0, "SleepWind"), bit(1, "NaturalWind")];
const fn bitmap(bits: &'static [Bit], constraint: Constraint) -> DataType {
    DataType {
        kind: Kind::Bitmap { bytes: 1, bits },
        nullable: false,
        constraint,
    }
}
static ROCK_SUPPORT: DataType = bitmap(&ROCK_BITS, Constraint::Min(1));
static ROCK_SETTING: DataType = bitmap(&ROCK_BITS, Constraint::Desc);
static WIND_SUPPORT: DataType = bitmap(&WIND_BITS, Constraint::Min(1));
static WIND_SETTING: DataType = bitmap(&WIND_BITS, Constraint::Desc);

static MODE_VALUES: [EnumValue; 7] = [
    ev(0, "Off", "M"),
    ev(1, "Low", "O"),
    ev(2, "Medium", "[Low]"),
    ev(3, "High", "M"),
    ev(4, "On", "D"),
    ev(5, "Auto", "AUT"),
    ev(6, "Smart", "D"),
];
// FanModeEnum, checked here rather than by the engine: a client may
// write the deprecated On and Smart (App 4.4.6.1.3, 4.4.6.1.4), and which
// values are supported depends on FanModeSequence. MODE_VALUES names them.
static FAN_MODE: DataType = t::UINT8.constrained(Constraint::Desc);
/// FanModeEnum's values and conformance (App 4.4.5.5).
pub static FAN_MODE_VALUES: &[EnumValue] = &MODE_VALUES;
static SEQUENCE_VALUES: [EnumValue; 6] = [
    ev(0, "OffLowMedHigh", "[!AUT].a"),
    ev(1, "OffLowHigh", "[!AUT].a"),
    ev(2, "OffLowMedHighAuto", "[AUT].b"),
    ev(3, "OffLowHighAuto", "[AUT].b"),
    ev(4, "OffHighAuto", "[AUT].b"),
    ev(5, "OffHigh", "[!AUT].a"),
];
static SEQUENCE: DataType = enum8(&SEQUENCE_VALUES);
static DIRECTION_VALUES: [EnumValue; 2] = [ev(0, "Forward", "M"), ev(1, "Reverse", "M")];
static DIRECTION: DataType = enum8(&DIRECTION_VALUES);
static STEP_VALUES: [EnumValue; 2] = [ev(0, "Increase", "M"), ev(1, "Decrease", "M")];
static STEP_DIRECTION: DataType = enum8(&STEP_VALUES);

static PERCENT_N: DataType = t::PERCENT.nullable();
static SPEED_MAX: DataType = t::UINT8.constrained(Constraint::Range(1, 100));
static SPEED_N: DataType = t::UINT8.constrained(Constraint::Desc).nullable();
static SPEED: DataType = t::UINT8.constrained(Constraint::Desc);

const F: u16 = quality::FIXED;

static ATTRIBUTES: [AttributeDef; 12] = [
    AttributeDef::rw(attr::FAN_MODE, "FanMode", &FAN_MODE, "M").q(quality::NON_VOLATILE),
    AttributeDef::ro(attr::FAN_MODE_SEQUENCE, "FanModeSequence", &SEQUENCE, "M").q(F),
    AttributeDef::rw(attr::PERCENT_SETTING, "PercentSetting", &PERCENT_N, "M"),
    AttributeDef::ro(attr::PERCENT_CURRENT, "PercentCurrent", &t::PERCENT, "M"),
    AttributeDef::ro(attr::SPEED_MAX, "SpeedMax", &SPEED_MAX, "SPD").q(F),
    AttributeDef::rw(attr::SPEED_SETTING, "SpeedSetting", &SPEED_N, "SPD"),
    AttributeDef::ro(attr::SPEED_CURRENT, "SpeedCurrent", &SPEED, "SPD"),
    AttributeDef::ro(attr::ROCK_SUPPORT, "RockSupport", &ROCK_SUPPORT, "RCK").q(F),
    AttributeDef::rw(attr::ROCK_SETTING, "RockSetting", &ROCK_SETTING, "RCK"),
    AttributeDef::ro(attr::WIND_SUPPORT, "WindSupport", &WIND_SUPPORT, "WND").q(F),
    AttributeDef::rw(attr::WIND_SETTING, "WindSetting", &WIND_SETTING, "WND"),
    AttributeDef::rw(
        attr::AIRFLOW_DIRECTION,
        "AirflowDirection",
        &DIRECTION,
        "DIR",
    ),
];

static STEP_FIELDS: [Field; 3] = [
    f(0, "Direction", &STEP_DIRECTION, "M"),
    f(1, "Wrap", &t::BOOL, "O"),
    f(2, "LowestOff", &t::BOOL, "O"),
];
static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::STEP,
    "Step",
    Response::Status,
    &STEP_FIELDS,
    "STEP",
)];

/// The cluster definition (App 4.4).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Fan Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// A Fan Control cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// FanModeSequence ([`sequence`]); with Auto among its modes, the
    /// Auto feature.
    pub sequence: u8,
    /// MultiSpeed: SpeedMax, 1 to 100, at least one speed per mode.
    pub speed_max: Option<u8>,
    /// Rocking: RockSupport ([`rock`]).
    pub rock: Option<u8>,
    /// Wind: WindSupport ([`wind`]).
    pub wind: Option<u8>,
    /// Whether the fan runs several rocking or wind motions at once; if
    /// not, only the lowest one written is set (App 4.4.6.9, 4.4.6.11).
    pub combined: bool,
    /// Step.
    pub step: bool,
    /// AirflowDirection.
    pub airflow_direction: bool,
    /// Whether a client may turn the fan off; not when the system needs
    /// it running (a thermostat's fan, App 4.4.6.1), and a write that
    /// would turn it off is then INVALID_IN_STATE.
    pub off_allowed: bool,
}

impl Config {
    /// Off, low, medium and high, and nothing else.
    pub fn new(sequence: u8) -> Self {
        Self {
            sequence,
            speed_max: None,
            rock: None,
            wind: None,
            combined: false,
            step: false,
            airflow_direction: false,
            off_allowed: true,
        }
    }

    fn auto(&self) -> bool {
        matches!(
            self.sequence,
            sequence::OFF_LOW_MED_HIGH_AUTO | sequence::OFF_LOW_HIGH_AUTO | sequence::OFF_HIGH_AUTO
        )
    }

    /// The speed modes in order, Off and Auto aside (App 4.4.6.1: Low iff
    /// the sequence is below 4, Medium iff it is 0 or 2).
    fn modes(&self) -> Vec<u8> {
        let mut m = Vec::new();
        if self.sequence < 4 {
            m.push(fan_mode::LOW);
        }
        if matches!(self.sequence, 0 | 2) {
            m.push(fan_mode::MEDIUM);
        }
        m.push(fan_mode::HIGH);
        m
    }

    fn features(&self) -> u32 {
        [
            (self.speed_max.is_some(), feature::SPD),
            (self.auto(), feature::AUT),
            (self.rock.is_some(), feature::RCK),
            (self.wind.is_some(), feature::WND),
            (self.step, feature::STEP),
            (self.airflow_direction, feature::DIR),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .fold(0, |m, (_, b)| m | b)
    }
}

/// What the fan is to do: the settings after a change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fan {
    /// FanMode.
    pub mode: u8,
    /// PercentSetting; None in Auto.
    pub percent: Option<u8>,
    /// SpeedSetting with MultiSpeed; None in Auto or without it.
    pub speed: Option<u8>,
    /// RockSetting.
    pub rock: u8,
    /// WindSetting.
    pub wind: u8,
    /// AirflowDirection.
    pub direction: u8,
}

#[derive(Clone)]
pub(crate) struct FanControl {
    config: Config,
    fan: Fan,
    percent_current: u8,
    speed_current: u8,
}

impl FanControl {
    fn new(config: Config) -> Self {
        Self {
            config,
            fan: Fan {
                speed: config.speed_max.map(|_| 0),
                percent: Some(0),
                ..Fan::default()
            },
            percent_current: 0,
            speed_current: 0,
        }
    }

    /// The mode a percentage maps to (App 4.4.6.3.1): 0 alone is Off; with
    /// MultiSpeed through the speed it gives, else 1 to 100 split evenly
    /// among the modes in order.
    fn mode_of_percent(&self, p: u8) -> u8 {
        match self.config.speed_max {
            Some(max) => self.mode_of_speed(speed_of(max, p)),
            None => {
                if p == 0 {
                    return fan_mode::OFF;
                }
                // 1 to 33, 34 to 66, 67 to 100 for three modes.
                let m = self.config.modes();
                let i = (usize::from(p - 1) * m.len() / 99).min(m.len() - 1);
                m[i]
            }
        }
    }

    /// The mode a speed maps to (App 4.4.6.6.1): 0 alone is Off, 1 to
    /// SpeedMax split evenly among the modes in order.
    fn mode_of_speed(&self, s: u8) -> u8 {
        let max = self.config.speed_max.unwrap_or(100);
        if s == 0 {
            return fan_mode::OFF;
        }
        let m = self.config.modes();
        let i = (usize::from(s - 1) * m.len()) / usize::from(max);
        m[i]
    }

    /// The setting a mode is given: the top of its range.
    fn top_of(&self, mode: u8) -> (u8, Option<u8>) {
        let m = self.config.modes();
        let i = m.iter().position(|x| *x == mode).unwrap_or(m.len() - 1);
        match self.config.speed_max {
            Some(max) => {
                let s = ((i + 1) * usize::from(max)).div_ceil(m.len());
                let s = (1..=max)
                    .rev()
                    .find(|v| u16::from(*v) <= s as u16 && self.mode_of_speed(*v) == mode)
                    .unwrap_or(max);
                (percent_of(max, s), Some(s))
            }
            None => {
                let p = (1..=100u8)
                    .rev()
                    .find(|p| self.mode_of_percent(*p) == mode)
                    .unwrap_or(100);
                (p, None)
            }
        }
    }

    fn set_percent(&mut self, p: u8) {
        self.fan.percent = Some(p);
        self.fan.mode = self.mode_of_percent(p);
        self.fan.speed = self.config.speed_max.map(|max| speed_of(max, p));
        self.follow();
    }

    fn set_speed(&mut self, s: u8, max: u8) {
        self.fan.speed = Some(s);
        self.fan.mode = self.mode_of_speed(s);
        self.fan.percent = Some(percent_of(max, s));
        self.follow();
    }

    /// FanMode written (App 4.4.6.1): On is High; Smart is Auto, or High
    /// without it; Off is 0 everywhere; Auto leaves the settings null.
    fn set_mode(&mut self, mode: u8) -> Result<(), Status> {
        let mode = match mode {
            fan_mode::ON => fan_mode::HIGH,
            fan_mode::SMART if self.config.auto() => fan_mode::AUTO,
            fan_mode::SMART => fan_mode::HIGH,
            m => m,
        };
        match mode {
            fan_mode::OFF => {
                self.set_percent(0);
                self.percent_current = 0;
                self.speed_current = 0;
            }
            fan_mode::AUTO if self.config.auto() => {
                self.fan.mode = fan_mode::AUTO;
                self.fan.percent = None;
                self.fan.speed = None;
            }
            m if self.config.modes().contains(&m) => {
                let (p, s) = self.top_of(m);
                self.fan.mode = m;
                self.fan.percent = Some(p);
                self.fan.speed = s;
                self.follow();
            }
            _ => return Err(Status::CONSTRAINT_ERROR),
        }
        Ok(())
    }

    /// The fan runs as set, until the application reports otherwise.
    fn follow(&mut self) {
        if let Some(p) = self.fan.percent {
            self.percent_current = p;
        }
        if let Some(s) = self.fan.speed {
            self.speed_current = s;
        }
    }

    /// The bits written, within what is supported: an unsupported bit is
    /// CONSTRAINT_ERROR; an unsupported combination keeps its lowest bit
    /// (App 4.4.6.9, 4.4.6.11).
    fn motion(&self, support: u8, v: &Value) -> Result<u8, Status> {
        let v = super::uint(v)
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Status::CONSTRAINT_ERROR)?;
        if v & !support != 0 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        Ok(if self.config.combined || v.count_ones() <= 1 {
            v
        } else {
            v & v.wrapping_neg()
        })
    }

    fn attrs(&self) -> Vec<(u32, Value)> {
        let c = &self.config;
        let mut v = vec![
            (attr::FAN_MODE, Value::Unsigned(self.fan.mode.into())),
            (attr::PERCENT_SETTING, super::opt_u(self.fan.percent)),
            (
                attr::PERCENT_CURRENT,
                Value::Unsigned(self.percent_current.into()),
            ),
        ];
        if c.speed_max.is_some() {
            v.push((attr::SPEED_SETTING, super::opt_u(self.fan.speed)));
            v.push((
                attr::SPEED_CURRENT,
                Value::Unsigned(self.speed_current.into()),
            ));
        }
        if c.rock.is_some() {
            v.push((attr::ROCK_SETTING, Value::Unsigned(self.fan.rock.into())));
        }
        if c.wind.is_some() {
            v.push((attr::WIND_SETTING, Value::Unsigned(self.fan.wind.into())));
        }
        if c.airflow_direction {
            v.push((
                attr::AIRFLOW_DIRECTION,
                Value::Unsigned(self.fan.direction.into()),
            ));
        }
        v
    }

    /// Runs `change`; marks what it changed, and hands the settings to the
    /// application if they changed.
    fn tracked<T>(
        &mut self,
        out: &mut Out,
        effect: bool,
        change: impl FnOnce(&mut Self) -> Result<T, Status>,
    ) -> Result<T, Status> {
        let before = self.attrs();
        let fan = self.fan;
        let r = change(self)?;
        for ((a, b), (_, n)) in before.iter().zip(self.attrs()) {
            if *b != n {
                out.changed.push((ID, *a));
            }
        }
        if self.fan != fan {
            out.persist = true;
            if effect {
                out.effects.push(Effect::Fan(self.fan));
            }
        }
        Ok(r)
    }

    /// The Step command (App 4.4.7.1): through the speeds with MultiSpeed,
    /// else through the modes; Off among the steps when LowestOff.
    fn step(&mut self, increase: bool, wrap: bool, lowest_off: bool) {
        let (steps, now): (Vec<u8>, u8) = match self.config.speed_max {
            Some(max) => (
                (u8::from(!lowest_off)..=max).collect(),
                self.fan.speed.unwrap_or(self.speed_current),
            ),
            None => {
                let mut m = self.config.modes();
                if lowest_off {
                    m.insert(0, fan_mode::OFF);
                }
                let now = match self.fan.percent {
                    Some(p) => self.mode_of_percent(p),
                    None => self.mode_of_percent(self.percent_current),
                };
                (m, now)
            }
        };
        let (lo, hi) = (steps[0], steps[steps.len() - 1]);
        let to = if increase {
            match steps.iter().find(|s| **s > now) {
                Some(s) => *s,
                None if wrap => lo,
                None => hi,
            }
        } else {
            match steps.iter().rev().find(|s| **s < now) {
                Some(s) => *s,
                None if wrap => hi,
                None => lo,
            }
        };
        match self.config.speed_max {
            Some(max) => self.set_speed(to, max),
            None => {
                let _ = self.set_mode(to);
            }
        }
    }
}

/// speed = ceil(SpeedMax × percent / 100) (App 4.4.6.3.1).
fn speed_of(max: u8, percent: u8) -> u8 {
    (u16::from(max) * u16::from(percent)).div_ceil(100) as u8
}

/// percent = floor(speed / SpeedMax × 100) (App 4.4.6.6.1).
fn percent_of(max: u8, speed: u8) -> u8 {
    (u16::from(speed) * 100 / u16::from(max)) as u8
}

impl Part for FanControl {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.config.features(),
            ..Default::default()
        }
    }

    /// The sequence is a value of FanModeSequenceEnum; SpeedMax from 1 to
    /// 100 with a speed for every mode; the support bitmaps not empty and
    /// within their bits.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = c.sequence <= sequence::OFF_HIGH
            && c.speed_max
                .is_none_or(|m| (1..=100).contains(&m) && usize::from(m) >= c.modes().len())
            && c.rock.is_none_or(|r| r != 0 && r & !0b111 == 0)
            && c.wind.is_none_or(|w| w != 0 && w & !0b11 == 0);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let u = |n: u8| Ok(Value::Unsigned(n.into()));
        match attribute {
            attr::FAN_MODE_SEQUENCE => u(c.sequence),
            attr::SPEED_MAX => c.speed_max.map_or(Err(Status::UNSUPPORTED_ATTRIBUTE), u),
            attr::ROCK_SUPPORT => c.rock.map_or(Err(Status::UNSUPPORTED_ATTRIBUTE), u),
            attr::WIND_SUPPORT => c.wind.map_or(Err(Status::UNSUPPORTED_ATTRIBUTE), u),
            a => self
                .attrs()
                .into_iter()
                .find(|(x, _)| *x == a)
                .map(|(_, v)| v)
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        self.set(attribute, value, out, true)
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::STEP || !self.config.step {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let Some(dir) = crate::fields::uint(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        if dir > 1 {
            return status(Status::CONSTRAINT_ERROR);
        }
        let wrap = crate::fields::boolean(fields, 1).unwrap_or(false);
        let lowest_off = crate::fields::boolean(fields, 2).unwrap_or(true);
        let _ = self.tracked(out, true, |s| {
            s.step(dir == 0, wrap, lowest_off);
            Ok(())
        });
        status(Status::SUCCESS)
    }

    /// What the fan does or was set to at the fan itself: the currents,
    /// or a setting.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let c = self.config;
        match attribute {
            attr::PERCENT_CURRENT => {
                let p = super::uint(value)
                    .filter(|p| *p <= 100)
                    .ok_or(Status::CONSTRAINT_ERROR)? as u8;
                self.tracked(out, false, |s| {
                    s.percent_current = p;
                    if let Some(max) = c.speed_max {
                        s.speed_current = speed_of(max, p);
                    }
                    Ok(())
                })
            }
            attr::SPEED_CURRENT => {
                let max = c.speed_max.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                let v = super::uint(value)
                    .filter(|v| *v <= max.into())
                    .ok_or(Status::CONSTRAINT_ERROR)? as u8;
                self.tracked(out, false, |s| {
                    s.speed_current = v;
                    s.percent_current = percent_of(max, v);
                    Ok(())
                })
            }
            _ => self.set(attribute, value, out, false),
        }
    }

    fn save(&self) -> Option<Value> {
        let f = &self.fan;
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(f.mode.into())),
            ctx(1, super::opt_u(f.percent)),
            ctx(2, super::opt_u(f.speed)),
            ctx(3, Value::Unsigned(f.rock.into())),
            ctx(4, Value::Unsigned(f.wind.into())),
            ctx(5, Value::Unsigned(f.direction.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::get(saved, i).and_then(super::nullable);
        let c = self.config;
        let mode = get(0).flatten().map(|m| m as u8);
        let Some(mode) = mode.filter(|m| {
            *m == fan_mode::OFF || (*m == fan_mode::AUTO && c.auto()) || c.modes().contains(m)
        }) else {
            return Ok(());
        };
        if mode == fan_mode::AUTO {
            self.fan.mode = mode;
            self.fan.percent = None;
            self.fan.speed = None;
        } else if let (Some(max), Some(Some(s))) = (c.speed_max, get(2)) {
            self.set_speed(s.min(max.into()) as u8, max);
        } else if let Some(Some(p)) = get(1) {
            self.set_percent(p.min(100) as u8);
        }
        let bits = |i, support: Option<u8>| {
            get(i)
                .flatten()
                .map(|b| b as u8 & support.unwrap_or(0))
                .unwrap_or(0)
        };
        self.fan.rock = bits(3, c.rock);
        self.fan.wind = bits(4, c.wind);
        if c.airflow_direction {
            self.fan.direction = get(5).flatten().filter(|d| *d <= 1).unwrap_or(0) as u8;
        }
        Ok(())
    }
}

impl FanControl {
    /// A setting written by a client, or reported from the fan.
    fn set(
        &mut self,
        attribute: u32,
        value: &Value,
        out: &mut Out,
        effect: bool,
    ) -> Result<(), Status> {
        let c = self.config;
        let byte = |v: &Value| {
            super::uint(v)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(Status::CONSTRAINT_ERROR)
        };
        // A client may not turn the fan off when the system needs it.
        let off = |v: &Value| super::uint(v) == Some(0);
        if effect
            && !c.off_allowed
            && matches!(
                attribute,
                attr::FAN_MODE | attr::PERCENT_SETTING | attr::SPEED_SETTING
            )
            && off(value)
        {
            return Err(Status::INVALID_IN_STATE);
        }
        match attribute {
            attr::FAN_MODE => {
                let m = byte(value)?;
                self.tracked(out, effect, |s| s.set_mode(m))
            }
            // A client's null changes nothing (App 4.4.6.3, 4.4.6.6); the
            // fan itself may give its settings as null, as a Room Air
            // Conditioner in its dead front does (DEV 13.3.8.2).
            attr::PERCENT_SETTING if *value == Value::Null && effect => Ok(()),
            attr::PERCENT_SETTING if *value == Value::Null => self.tracked(out, false, |s| {
                s.fan.percent = None;
                Ok(())
            }),
            attr::PERCENT_SETTING => {
                let p = byte(value).and_then(|p| {
                    if p <= 100 {
                        Ok(p)
                    } else {
                        Err(Status::CONSTRAINT_ERROR)
                    }
                })?;
                self.tracked(out, effect, |s| {
                    s.set_percent(p);
                    Ok(())
                })
            }
            attr::SPEED_SETTING => {
                let max = c.speed_max.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                if *value == Value::Null && effect {
                    return Ok(());
                }
                if *value == Value::Null {
                    return self.tracked(out, false, |s| {
                        s.fan.speed = None;
                        Ok(())
                    });
                }
                let v = byte(value)?;
                if v > max {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.tracked(out, effect, |s| {
                    s.set_speed(v, max);
                    Ok(())
                })
            }
            attr::ROCK_SETTING => {
                let support = c.rock.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                let v = self.motion(support, value)?;
                self.tracked(out, effect, |s| {
                    s.fan.rock = v;
                    Ok(())
                })
            }
            attr::WIND_SETTING => {
                let support = c.wind.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                let v = self.motion(support, value)?;
                self.tracked(out, effect, |s| {
                    s.fan.wind = v;
                    Ok(())
                })
            }
            attr::AIRFLOW_DIRECTION if c.airflow_direction => {
                let v = byte(value)?;
                if v > direction::REVERSE {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.tracked(out, effect, |s| {
                    s.fan.direction = v;
                    Ok(())
                })
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }
}

impl super::Device {
    /// With a Fan Control cluster (App 4.4).
    pub fn with_fan_control(self, config: Config) -> Self {
        self.with_part(FanControl::new(config))
    }
}
