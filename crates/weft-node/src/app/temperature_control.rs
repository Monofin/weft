//! The Temperature Control cluster (App 8.2): the setpoint of an
//! appliance, either a temperature within limits (TN, with STEP a
//! temperature on a grid) or one of the manufacturer's named levels (TL),
//! set by SetTemperature.
//!
//! A SetTemperature that passes the checks sets the attribute and hands
//! the new setpoint to the application as an
//! [`Effect::TemperatureControl`](super::Effect::TemperatureControl); on
//! a device that follows its thing's reports the attribute waits for the
//! thing's report instead. The thing reports TemperatureSetpoint,
//! SelectedTemperatureLevel and SupportedTemperatureLevels when they
//! change at the appliance. An [`Interlock`] tells when the appliance
//! cannot take a new setpoint (App 8.2.6.1.3).

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, t};
use weft_tlv::{Element, Value};

use super::appliance::{Interlock, Lock};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{f, string};

/// Cluster ID.
pub const ID: u32 = 0x0056;
/// ClusterRevision (App 8.2.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 8.2.4).
pub mod feature {
    /// TemperatureNumber (TN).
    pub const TN: u32 = 1 << 0;
    /// TemperatureLevel (TL).
    pub const TL: u32 = 1 << 1;
    /// TemperatureStep (STEP).
    pub const STEP: u32 = 1 << 2;
}

/// Attribute IDs (App 8.2.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const TEMPERATURE_SETPOINT: u32 = 0x0000;
    pub const MIN_TEMPERATURE: u32 = 0x0001;
    pub const MAX_TEMPERATURE: u32 = 0x0002;
    pub const STEP: u32 = 0x0003;
    pub const SELECTED_TEMPERATURE_LEVEL: u32 = 0x0004;
    pub const SUPPORTED_TEMPERATURE_LEVELS: u32 = 0x0005;
}

/// Command IDs (App 8.2.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SET_TEMPERATURE: u32 = 0x00;
}

/// The lowest value of the temperature type: absolute zero, in 0.01 °C.
pub const MIN_TEMPERATURE: i16 = -27315;

/// The most levels, and the longest level name (App 8.2.5).
pub const MAX_LEVELS: usize = 32;
/// The longest level name, in bytes.
pub const MAX_LEVEL_NAME: usize = 16;

static FEATURES: [FeatureDef; 3] = [
    FeatureDef {
        bit: 0,
        code: "TN",
        name: "TemperatureNumber",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 1,
        code: "TL",
        name: "TemperatureLevel",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 2,
        code: "STEP",
        name: "TemperatureStep",
        conformance: "[TN]",
    },
];

const F: u16 = quality::FIXED;

static TEMP: DataType = t::TEMPERATURE.constrained(Constraint::Desc);
static LEVEL: DataType = t::UINT8.constrained(Constraint::Max(31));
static LEVEL_NAME: DataType = string(MAX_LEVEL_NAME as i128);
static LEVELS: DataType = DataType {
    kind: Kind::List(&LEVEL_NAME),
    nullable: false,
    constraint: Constraint::Max(MAX_LEVELS as i128),
};
static TARGET_LEVEL: DataType = t::UINT8.constrained(Constraint::Desc);

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(
        attr::TEMPERATURE_SETPOINT,
        "TemperatureSetpoint",
        &TEMP,
        "TN",
    ),
    AttributeDef::ro(attr::MIN_TEMPERATURE, "MinTemperature", &TEMP, "TN").q(F),
    AttributeDef::ro(attr::MAX_TEMPERATURE, "MaxTemperature", &TEMP, "TN").q(F),
    AttributeDef::ro(attr::STEP, "Step", &TEMP, "STEP").q(F),
    AttributeDef::ro(
        attr::SELECTED_TEMPERATURE_LEVEL,
        "SelectedTemperatureLevel",
        &LEVEL,
        "TL",
    ),
    AttributeDef::ro(
        attr::SUPPORTED_TEMPERATURE_LEVELS,
        "SupportedTemperatureLevels",
        &LEVELS,
        "TL",
    ),
];

static SET_FIELDS: [Field; 2] = [
    f(0, "TargetTemperature", &TEMP, "TN"),
    f(1, "TargetTemperatureLevel", &TARGET_LEVEL, "TL"),
];
static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::SET_TEMPERATURE,
    "SetTemperature",
    Response::Status,
    &SET_FIELDS,
    "M",
)];

/// The cluster definition (App 8.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Temperature Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// How the setpoint is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Control {
    /// A temperature (TN), in 0.01 °C: within `min..=max` and, with a
    /// `step` (STEP), on the grid from `min`.
    Number {
        /// MinTemperature.
        min: i16,
        /// MaxTemperature, above `min` (on the grid, with a step).
        max: i16,
        /// Step, if the feature is supported: 1 to `max - min`.
        step: Option<i16>,
        /// TemperatureSetpoint at first start.
        setpoint: i16,
    },
    /// One of the manufacturer's levels (TL), lowest first.
    Level {
        /// SupportedTemperatureLevels: unique names of at most 16 bytes,
        /// at most 32 of them, in order of rising temperature.
        levels: Vec<String>,
        /// SelectedTemperatureLevel at first start: an index into
        /// `levels`.
        selected: u8,
    },
}

/// A Temperature Control cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The setpoint and how it is given.
    pub control: Control,
    /// When the appliance cannot take a new setpoint, if ever.
    pub interlock: Option<Interlock>,
}

impl Config {
    /// A temperature from `min` to `max`, any value between.
    pub fn number(min: i16, max: i16, setpoint: i16) -> Self {
        Self {
            control: Control::Number {
                min,
                max,
                step: None,
                setpoint,
            },
            interlock: None,
        }
    }

    /// Named levels, the first selected.
    pub fn levels(levels: &[&str]) -> Self {
        Self {
            control: Control::Level {
                levels: levels.iter().map(|l| l.to_string()).collect(),
                selected: 0,
            },
            interlock: None,
        }
    }
}

/// A new setpoint for the thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// A temperature, in 0.01 °C.
    Temperature(i16),
    /// A level: an index into SupportedTemperatureLevels.
    Level(u8),
}

#[derive(Clone)]
pub(crate) struct TemperatureControl {
    config: Config,
    setpoint: i16,
    levels: Vec<String>,
    selected: u8,
    lock: Lock,
    follows: bool,
}

fn levels_ok(levels: &[String]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    !levels.is_empty()
        && levels.len() <= MAX_LEVELS
        && levels
            .iter()
            .all(|l| l.len() <= MAX_LEVEL_NAME && seen.insert(l.as_str()))
}

fn parse_levels(v: &Value) -> Result<Vec<String>, Status> {
    let Value::Array(a) = v else {
        return Err(Status::INVALID_DATA_TYPE);
    };
    let levels = a
        .iter()
        .map(|e| match &e.value {
            Value::Utf8(s) => Ok(s.clone()),
            _ => Err(Status::INVALID_DATA_TYPE),
        })
        .collect::<Result<Vec<_>, _>>()?;
    levels_ok(&levels)
        .then_some(levels)
        .ok_or(Status::CONSTRAINT_ERROR)
}

fn signed(v: &Value) -> Option<i64> {
    match v {
        Value::Signed(n) => Some(*n),
        Value::Unsigned(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

impl TemperatureControl {
    pub(crate) fn new(config: Config) -> Self {
        let (setpoint, levels, selected) = match &config.control {
            Control::Number { setpoint, .. } => (*setpoint, Vec::new(), 0),
            Control::Level { levels, selected } => (0, levels.clone(), *selected),
        };
        Self {
            lock: Lock::new(config.interlock.clone()),
            config,
            setpoint,
            levels,
            selected,
            follows: false,
        }
    }

    /// Whether `v` is a setpoint the limits allow: in range and, with a
    /// step, on the grid.
    fn valid_temperature(&self, v: i64) -> bool {
        match self.config.control {
            Control::Number { min, max, step, .. } => {
                (i64::from(min)..=i64::from(max)).contains(&v)
                    && step.is_none_or(|s| (v - i64::from(min)) % i64::from(s) == 0)
            }
            Control::Level { .. } => false,
        }
    }

    fn set(&mut self, target: Target, out: &mut Out) {
        match target {
            Target::Temperature(v) if v != self.setpoint => {
                self.setpoint = v;
                out.changed.push((ID, attr::TEMPERATURE_SETPOINT));
                out.persist = true;
            }
            Target::Level(l) if l != self.selected => {
                self.selected = l;
                out.changed.push((ID, attr::SELECTED_TEMPERATURE_LEVEL));
                out.persist = true;
            }
            _ => {}
        }
    }
}

impl Part for TemperatureControl {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        match self.config.control {
            Control::Number { step, .. } => {
                i.feature_map |= feature::TN;
                if step.is_some() {
                    i.feature_map |= feature::STEP;
                }
            }
            Control::Level { .. } => i.feature_map |= feature::TL,
        }
        i
    }

    /// The limits as App 8.2.5.3 and 8.2.5.4 set them, the setpoint
    /// within them; the levels unique and within their limits.
    fn check(&self) -> Result<(), ()> {
        let ok = match &self.config.control {
            Control::Number {
                min,
                max,
                step,
                setpoint,
            } => {
                let span = i32::from(*max) - i32::from(*min);
                // The temperature type stops at absolute zero.
                *min >= MIN_TEMPERATURE
                    && span > 0
                    && step
                        .is_none_or(|s| s >= 1 && i32::from(s) <= span && span % i32::from(s) == 0)
                    && self.valid_temperature(i64::from(*setpoint))
            }
            Control::Level { levels, selected } => {
                levels_ok(levels) && usize::from(*selected) < levels.len()
            }
        };
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match (&self.config.control, attribute) {
            (Control::Number { .. }, attr::TEMPERATURE_SETPOINT) => {
                Ok(Value::Signed(self.setpoint.into()))
            }
            (Control::Number { min, .. }, attr::MIN_TEMPERATURE) => {
                Ok(Value::Signed((*min).into()))
            }
            (Control::Number { max, .. }, attr::MAX_TEMPERATURE) => {
                Ok(Value::Signed((*max).into()))
            }
            (Control::Number { step: Some(s), .. }, attr::STEP) => Ok(Value::Signed((*s).into())),
            (Control::Level { .. }, attr::SELECTED_TEMPERATURE_LEVEL) => {
                Ok(Value::Unsigned(self.selected.into()))
            }
            (Control::Level { .. }, attr::SUPPORTED_TEMPERATURE_LEVELS) => Ok(Value::Array(
                self.levels
                    .iter()
                    .map(|l| Element::anonymous(Value::Utf8(l.clone())))
                    .collect(),
            )),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// SetTemperature (App 8.2.6.1): the field of the feature checked
    /// against the limits (CONSTRAINT_ERROR), then against the state of
    /// the appliance (INVALID_IN_STATE).
    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::SET_TEMPERATURE {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let target = match self.config.control {
            Control::Number { .. } => {
                let Some(v) = crate::fields::get(fields, 0).and_then(signed) else {
                    return status(Status::INVALID_COMMAND);
                };
                if !self.valid_temperature(v) {
                    return status(Status::CONSTRAINT_ERROR);
                }
                Target::Temperature(v as i16)
            }
            Control::Level { .. } => {
                let Some(v) = crate::fields::uint(fields, 1) else {
                    return status(Status::INVALID_COMMAND);
                };
                match u8::try_from(v) {
                    Ok(l) if usize::from(l) < self.levels.len() => Target::Level(l),
                    _ => return status(Status::CONSTRAINT_ERROR),
                }
            }
        };
        if self.lock.locked() {
            return status(Status::INVALID_IN_STATE);
        }
        if !self.follows {
            self.set(target, out);
        }
        out.effects.push(Effect::TemperatureControl(target));
        status(Status::SUCCESS)
    }

    /// The setpoint or level the thing is at, or the levels it offers.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match (&self.config.control, attribute) {
            (Control::Number { .. }, attr::TEMPERATURE_SETPOINT) => {
                let v = signed(value).ok_or(Status::INVALID_DATA_TYPE)?;
                if !self.valid_temperature(v) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set(Target::Temperature(v as i16), out);
                Ok(())
            }
            (Control::Level { .. }, attr::SELECTED_TEMPERATURE_LEVEL) => {
                let l = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|l| usize::from(*l) < self.levels.len())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set(Target::Level(l), out);
                Ok(())
            }
            (Control::Level { .. }, attr::SUPPORTED_TEMPERATURE_LEVELS) => {
                let levels = parse_levels(value)?;
                if levels != self.levels {
                    self.levels = levels;
                    out.changed.push((ID, attr::SUPPORTED_TEMPERATURE_LEVELS));
                    out.persist = true;
                    // The selection stays an index into the list.
                    if usize::from(self.selected) >= self.levels.len() {
                        self.selected = 0;
                        out.changed.push((ID, attr::SELECTED_TEMPERATURE_LEVEL));
                    }
                }
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn watches(&self) -> Option<(u32, u32)> {
        self.lock.watches()
    }

    fn watched(&mut self, value: &Value, _out: &mut Out) {
        self.lock.watched(value);
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, Value::Signed(self.setpoint.into())),
            ctx(1, Value::Unsigned(self.selected.into())),
            ctx(
                2,
                Value::Array(
                    self.levels
                        .iter()
                        .map(|l| Element::anonymous(Value::Utf8(l.clone())))
                        .collect(),
                ),
            ),
        ]))
    }

    /// What was saved, where the configuration still allows it.
    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::get(saved, i);
        if let Control::Level { .. } = self.config.control
            && let Some(l) = get(2).and_then(|v| parse_levels(v).ok())
        {
            self.levels = l;
        }
        if let Some(v) = get(0).and_then(signed)
            && self.valid_temperature(v)
        {
            self.setpoint = v as i16;
        }
        if let Some(l) = get(1)
            .and_then(super::uint)
            .and_then(|n| u8::try_from(n).ok())
            && usize::from(l) < self.levels.len()
        {
            self.selected = l;
        }
        if usize::from(self.selected) >= self.levels.len() {
            self.selected = 0;
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Temperature Control cluster (App 8.2). An interlock needs
    /// its Operational State cluster on the device.
    pub fn with_temperature_control(self, config: Config) -> Self {
        self.with_part(TemperatureControl::new(config))
    }
}
