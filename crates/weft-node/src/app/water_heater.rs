//! The Water Heater Management cluster (App 9.5): which heat sources a
//! hot water tank has and which are heating, how much hot water it holds
//! (TP) and how much heat it still needs (EM), and boosts asked for by
//! command.
//!
//! The thing reports what it measures (HeatDemand, TankVolume,
//! EstimatedHeatRequired, TankPercentage) with
//! [`crate::runtime::Node::report_attribute`]. Boost and CancelBoost are
//! the node's to run: the boost goes to the application as an
//! [`Effect::WaterHeater`](super::Effect::WaterHeater) and BoostState
//! follows at once. The node ends a boost when its Duration runs out, and
//! for a one-shot boost when the water is hot enough: the Thermostat's
//! LocalTemperature at the setpoint in force (the boost's
//! TemporarySetpoint or the Thermostat's OccupiedHeatingSetpoint), or
//! TankPercentage at the boost's TargetPercentage. A thing that ends a
//! boost by itself reports BoostState Inactive.
//!
//! The cluster depends on a Thermostat cluster on its endpoint (App
//! 9.5.5); building a device without one fails.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::Value;

use super::{Call, Effect, Out, Part, ctx, status, thermostat};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0094;
/// ClusterRevision (App 9.5.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 9.5.4).
pub mod feature {
    /// EnergyManagement (EM).
    pub const EM: u32 = 1 << 0;
    /// TankPercent (TP).
    pub const TP: u32 = 1 << 1;
}

/// Attribute IDs (App 9.5.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const HEATER_TYPES: u32 = 0x0000;
    pub const HEAT_DEMAND: u32 = 0x0001;
    pub const TANK_VOLUME: u32 = 0x0002;
    pub const ESTIMATED_HEAT_REQUIRED: u32 = 0x0003;
    pub const TANK_PERCENTAGE: u32 = 0x0004;
    pub const BOOST_STATE: u32 = 0x0005;
}

/// Command IDs (App 9.5.8).
pub mod cmd {
    #![allow(missing_docs)]
    pub const BOOST: u32 = 0x00;
    pub const CANCEL_BOOST: u32 = 0x01;
}

/// Event IDs (App 9.5.9).
pub mod event {
    #![allow(missing_docs)]
    pub const BOOST_STARTED: u32 = 0x00;
    pub const BOOST_ENDED: u32 = 0x01;
}

/// WaterHeaterHeatSourceBitmap bits (App 9.5.6.1).
pub mod source {
    #![allow(missing_docs)]
    pub const IMMERSION_ELEMENT_1: u8 = 1 << 0;
    pub const IMMERSION_ELEMENT_2: u8 = 1 << 1;
    pub const HEAT_PUMP: u8 = 1 << 2;
    pub const BOILER: u8 = 1 << 3;
    pub const OTHER: u8 = 1 << 4;
    /// Every defined bit.
    pub const ALL: u8 = 0x1F;
}

/// BoostStateEnum values (App 9.5.6.2).
pub mod boost_state {
    #![allow(missing_docs)]
    pub const INACTIVE: u8 = 0;
    pub const ACTIVE: u8 = 1;
}

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "EM",
        name: "EnergyManagement",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "TP",
        name: "TankPercent",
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

static SOURCE_BITS: [Bit; 5] = [
    bit(0, "ImmersionElement1"),
    bit(1, "ImmersionElement2"),
    bit(2, "HeatPump"),
    bit(3, "Boiler"),
    bit(4, "Other"),
];
static SOURCES: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &SOURCE_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static BOOST_STATE_VALUES: [EnumValue; 2] = [ev(0, "Inactive", "M"), ev(1, "Active", "M")];
static BOOST_STATE: DataType = enum8(&BOOST_STATE_VALUES);
static ENERGY: DataType = t::ENERGY_MWH.constrained(Constraint::Min(0));
static DURATION: DataType = t::ELAPSED_S.constrained(Constraint::Min(1));
static TEMPERATURE: DataType = t::TEMPERATURE.constrained(Constraint::Desc);

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::HEATER_TYPES, "HeaterTypes", &SOURCES, "M").q(quality::FIXED),
    AttributeDef::ro(attr::HEAT_DEMAND, "HeatDemand", &SOURCES, "M"),
    AttributeDef::ro(attr::TANK_VOLUME, "TankVolume", &t::UINT16, "EM"),
    AttributeDef::ro(
        attr::ESTIMATED_HEAT_REQUIRED,
        "EstimatedHeatRequired",
        &ENERGY,
        "EM",
    ),
    AttributeDef::ro(attr::TANK_PERCENTAGE, "TankPercentage", &t::PERCENT, "TP"),
    AttributeDef::ro(attr::BOOST_STATE, "BoostState", &BOOST_STATE, "M"),
];

static BOOST_INFO_FIELDS: [Field; 6] = [
    f(0, "Duration", &DURATION, "M"),
    f(1, "OneShot", &t::BOOL, "[!TP], [TP].a-"),
    f(2, "EmergencyBoost", &t::BOOL, "O"),
    f(3, "TemporarySetpoint", &TEMPERATURE, "O"),
    f(4, "TargetPercentage", &t::PERCENT, "TargetReheat, [TP]"),
    f(5, "TargetReheat", &t::PERCENT, "[TP].a-"),
];
static BOOST_INFO_STRUCT: StructDef = StructDef {
    name: "WaterHeaterBoostInfoStruct",
    fields: &BOOST_INFO_FIELDS,
    fabric_scoped: false,
};
static BOOST_INFO: DataType = DataType {
    kind: Kind::Struct(&BOOST_INFO_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static BOOST_FIELDS: [Field; 1] = [f(0, "BoostInfo", &BOOST_INFO, "M")];

static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(cmd::BOOST, "Boost", Response::Status, &BOOST_FIELDS, "M")
        .privilege(Privilege::Manage),
    CommandDef::request(cmd::CANCEL_BOOST, "CancelBoost", Response::Status, &[], "M")
        .privilege(Privilege::Manage),
];

static EVENTS: [EventDef; 2] = [
    event_def(
        event::BOOST_STARTED,
        "BoostStarted",
        Priority::Info,
        &BOOST_FIELDS,
        "M",
    ),
    event_def(event::BOOST_ENDED, "BoostEnded", Priority::Info, &[], "M"),
];

/// The cluster definition (App 9.5).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Water Heater Management",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// A Water Heater Management cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// HeaterTypes: the heat sources the tank has
    /// (WaterHeaterHeatSourceBitmap, [`source`]).
    pub heater_types: u8,
    /// EnergyManagement: TankVolume in litres, and EstimatedHeatRequired
    /// reported by the thing. None leaves the feature out.
    pub tank_volume: Option<u16>,
    /// TankPercent: TankPercentage reported by the thing.
    pub tank_percent: bool,
    /// The shortest boost, in seconds, the heater can take on (a heat
    /// pump needs a while to get going): a shorter one is refused.
    pub min_boost_s: u32,
}

impl Config {
    /// A tank with these heat sources, without either feature, taking a
    /// boost of any length.
    pub fn new(heater_types: u8) -> Self {
        Self {
            heater_types,
            tank_volume: None,
            tank_percent: false,
            min_boost_s: 1,
        }
    }
}

/// A boost as asked for (WaterHeaterBoostInfoStruct, App 9.5.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoostInfo {
    /// Duration, in seconds.
    pub duration_s: u32,
    /// OneShot, if given.
    pub one_shot: Option<bool>,
    /// EmergencyBoost, if given.
    pub emergency: Option<bool>,
    /// TemporarySetpoint, in 0.01 °C, if given.
    pub temporary_setpoint: Option<i16>,
    /// TargetPercentage, if given.
    pub target_percentage: Option<u8>,
    /// TargetReheat, if given.
    pub target_reheat: Option<u8>,
}

impl BoostInfo {
    fn to_value(self) -> Value {
        let mut m = vec![ctx(0, Value::Unsigned(self.duration_s.into()))];
        if let Some(b) = self.one_shot {
            m.push(ctx(1, Value::Bool(b)));
        }
        if let Some(b) = self.emergency {
            m.push(ctx(2, Value::Bool(b)));
        }
        if let Some(t) = self.temporary_setpoint {
            m.push(ctx(3, Value::Signed(t.into())));
        }
        if let Some(p) = self.target_percentage {
            m.push(ctx(4, Value::Unsigned(p.into())));
        }
        if let Some(p) = self.target_reheat {
            m.push(ctx(5, Value::Unsigned(p.into())));
        }
        Value::Structure(m)
    }
}

/// What the water heater is to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaterHeaterEffect {
    /// Heat as the boost asks, in place of any boost before it, until
    /// the node ends it.
    Boost(BoostInfo),
    /// The boost is over: heating goes back to the Water Heater Mode.
    EndBoost,
}

#[derive(Clone)]
pub(crate) struct WaterHeater {
    config: Config,
    heat_demand: u8,
    estimated_heat: i64,
    tank_percentage: u8,
    boost: Option<BoostInfo>,
    /// When the boost runs out, in System Time ms.
    boost_until: Option<u64>,
    /// The Thermostat's LocalTemperature, OccupiedHeatingSetpoint and
    /// heat setpoint limits, as last seen.
    local: Option<i16>,
    setpoint: Option<i16>,
    limits: (Option<i16>, Option<i16>),
    /// AbsMinHeatSetpointLimit and AbsMaxHeatSetpointLimit, which stand
    /// for the limits a thermostat does not serve.
    abs: (Option<i16>, Option<i16>),
}

fn opt_i16(v: &Value) -> Option<i16> {
    match *v {
        Value::Signed(n) => i16::try_from(n).ok(),
        Value::Unsigned(n) => i16::try_from(n).ok(),
        _ => None,
    }
}

impl WaterHeater {
    fn em(&self) -> bool {
        self.config.tank_volume.is_some()
    }

    fn tp(&self) -> bool {
        self.config.tank_percent
    }

    fn mark(out: &mut Out, a: u32) {
        out.changed.push((ID, a));
    }

    /// The boost ends: BoostState goes Inactive with a BoostEnded event,
    /// and heating goes back to the mode.
    fn end_boost(&mut self, out: &mut Out, tell: bool) {
        if self.boost.take().is_none() {
            return;
        }
        self.boost_until = None;
        Self::mark(out, attr::BOOST_STATE);
        out.events.push((
            ID,
            event::BOOST_ENDED,
            Priority::Info,
            Value::Structure(vec![]),
        ));
        if tell {
            out.effects
                .push(Effect::WaterHeater(WaterHeaterEffect::EndBoost));
        }
    }

    /// A one-shot boost whose water is hot enough ends (App 9.5.6.3.2).
    fn check_one_shot(&mut self, out: &mut Out) {
        let Some(b) = self.boost else {
            return;
        };
        if b.one_shot != Some(true) {
            return;
        }
        let target = b.temporary_setpoint.or(self.setpoint);
        let hot = matches!((self.local, target), (Some(l), Some(t)) if l >= t);
        let full = self.tp()
            && b.target_percentage
                .is_some_and(|p| self.tank_percentage >= p);
        if hot || full {
            self.end_boost(out, true);
        }
    }

    fn boost_info(&self, v: &Value) -> Result<BoostInfo, Status> {
        let info = crate::fields::get(v, 0).ok_or(Status::INVALID_COMMAND)?;
        let get = |i: u8| crate::fields::get(info, i);
        let b = |i: u8| match get(i) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(Status::INVALID_COMMAND),
        };
        let pc = |i: u8| match get(i) {
            None => Ok(None),
            Some(v) => super::uint(v)
                .and_then(|n| u8::try_from(n).ok())
                .filter(|n| *n <= 100)
                .map(Some)
                .ok_or(Status::CONSTRAINT_ERROR),
        };
        let duration_s = get(0)
            .and_then(super::uint)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Status::INVALID_COMMAND)?;
        let info = BoostInfo {
            duration_s,
            one_shot: b(1)?,
            emergency: b(2)?,
            temporary_setpoint: match get(3) {
                None => None,
                Some(v) => Some(opt_i16(v).ok_or(Status::CONSTRAINT_ERROR)?),
            },
            target_percentage: pc(4)?,
            target_reheat: pc(5)?,
        };
        if duration_s == 0 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        // TargetPercentage and TargetReheat belong to TP; TargetReheat
        // needs TargetPercentage, stays at or below it, and does not go
        // with OneShot (App 9.5.6.3).
        if !self.tp() && (info.target_percentage.is_some() || info.target_reheat.is_some()) {
            return Err(Status::INVALID_COMMAND);
        }
        if let Some(r) = info.target_reheat {
            let Some(p) = info.target_percentage else {
                return Err(Status::INVALID_COMMAND);
            };
            if r > p {
                return Err(Status::CONSTRAINT_ERROR);
            }
            if info.one_shot.is_some() {
                return Err(Status::INVALID_COMMAND);
            }
        }
        // TemporarySetpoint within the Thermostat's heat setpoint limits
        // (App 9.5.6.3.4).
        if let Some(t) = info.temporary_setpoint {
            // A limit the thermostat does not serve is its absolute
            // limit, and that one's default when not served either.
            let lo = self.limits.0.or(self.abs.0).unwrap_or(700);
            let hi = self.limits.1.or(self.abs.1).unwrap_or(3000);
            if t < lo || t > hi {
                return Err(Status::CONSTRAINT_ERROR);
            }
        }
        Ok(info)
    }
}

impl Part for WaterHeater {
    /// The node runs a boost (its duration, BoostState): a Boost or
    /// CancelBoost changes it once the thing has taken it.
    fn keeps(&self, _command: u32) -> bool {
        true
    }

    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.em() {
            i.feature_map |= feature::EM;
        }
        if self.tp() {
            i.feature_map |= feature::TP;
        }
        i
    }

    /// Known heat sources only, and a minimum boost of at least a second.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        (c.heater_types & !source::ALL == 0 && c.min_boost_s >= 1)
            .then_some(())
            .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let u = |n: u64| Ok(Value::Unsigned(n));
        match attribute {
            attr::HEATER_TYPES => u(self.config.heater_types.into()),
            attr::HEAT_DEMAND => u(self.heat_demand.into()),
            attr::TANK_VOLUME if self.em() => u(self.config.tank_volume.unwrap_or(0).into()),
            attr::ESTIMATED_HEAT_REQUIRED if self.em() => Ok(Value::Signed(self.estimated_heat)),
            attr::TANK_PERCENTAGE if self.tp() => u(self.tank_percentage.into()),
            attr::BOOST_STATE => u(if self.boost.is_some() {
                boost_state::ACTIVE
            } else {
                boost_state::INACTIVE
            }
            .into()),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::BOOST => {
                let info = match self.boost_info(fields) {
                    Ok(i) => i,
                    Err(s) => return status(s),
                };
                // Too short for the heater to take on (App 9.5.8.1.1).
                if info.duration_s < self.config.min_boost_s {
                    return status(Status::INVALID_IN_STATE);
                }
                if self.boost.is_none() {
                    Self::mark(out, attr::BOOST_STATE);
                }
                // A boost on top of one active replaces it, with no end
                // between them.
                self.boost = Some(info);
                self.boost_until = Some(call.now + u64::from(info.duration_s) * 1000);
                out.events.push((
                    ID,
                    event::BOOST_STARTED,
                    Priority::Info,
                    Value::Structure(vec![ctx(0, info.to_value())]),
                ));
                out.effects
                    .push(Effect::WaterHeater(WaterHeaterEffect::Boost(info)));
                // A one-shot boost of water already hot enough is over at
                // once.
                self.check_one_shot(out);
                status(Status::SUCCESS)
            }
            cmd::CANCEL_BOOST => {
                self.end_boost(out, true);
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// HeatDemand (heat sources the tank has), TankVolume and
    /// EstimatedHeatRequired with EM, TankPercentage with TP, and
    /// BoostState Inactive when the thing ended the boost itself.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::HEAT_DEMAND => {
                let v = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(Status::INVALID_DATA_TYPE)?;
                if v & !self.config.heater_types != 0 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if v != self.heat_demand {
                    self.heat_demand = v;
                    Self::mark(out, attribute);
                }
            }
            attr::TANK_VOLUME if self.em() => {
                let v = super::uint(value)
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if Some(v) != self.config.tank_volume {
                    self.config.tank_volume = Some(v);
                    Self::mark(out, attribute);
                }
            }
            attr::ESTIMATED_HEAT_REQUIRED if self.em() => {
                let v = super::quiet::int(value)
                    .filter(|n| *n >= 0)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if v != self.estimated_heat {
                    self.estimated_heat = v;
                    Self::mark(out, attribute);
                }
            }
            attr::TANK_PERCENTAGE if self.tp() => {
                let v = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|n| *n <= 100)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if v != self.tank_percentage {
                    self.tank_percentage = v;
                    Self::mark(out, attribute);
                }
                self.check_one_shot(out);
            }
            attr::BOOST_STATE => match super::uint(value) {
                Some(n) if n == u64::from(boost_state::INACTIVE) => self.end_boost(out, false),
                Some(n) if n == u64::from(boost_state::ACTIVE) && self.boost.is_some() => {}
                _ => return Err(Status::CONSTRAINT_ERROR),
            },
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        self.boost_until
    }

    /// The boost's Duration ran out.
    fn tick(&mut self, now: u64, out: &mut Out) {
        if self.boost_until.is_some_and(|t| t <= now) {
            self.end_boost(out, true);
        }
    }

    fn watches_all(&self) -> Vec<(u32, u32)> {
        use thermostat::attr as ta;
        [
            ta::LOCAL_TEMPERATURE,
            ta::OCCUPIED_HEATING_SETPOINT,
            ta::MIN_HEAT_SETPOINT_LIMIT,
            ta::MAX_HEAT_SETPOINT_LIMIT,
            ta::ABS_MIN_HEAT_SETPOINT_LIMIT,
            ta::ABS_MAX_HEAT_SETPOINT_LIMIT,
        ]
        .into_iter()
        .map(|a| (thermostat::ID, a))
        .collect()
    }

    fn watched_at(&mut self, _cluster: u32, attribute: u32, value: &Value, out: &mut Out) {
        use thermostat::attr as ta;
        let v = opt_i16(value);
        match attribute {
            ta::LOCAL_TEMPERATURE => self.local = v,
            ta::OCCUPIED_HEATING_SETPOINT => self.setpoint = v,
            ta::MIN_HEAT_SETPOINT_LIMIT => self.limits.0 = v,
            ta::MAX_HEAT_SETPOINT_LIMIT => self.limits.1 = v,
            ta::ABS_MIN_HEAT_SETPOINT_LIMIT => self.abs.0 = v,
            ta::ABS_MAX_HEAT_SETPOINT_LIMIT => self.abs.1 = v,
            _ => {}
        }
        self.check_one_shot(out);
    }
}

/// The modes of a Water Heater Mode cluster whose tags include Off.
fn off_modes(modes: &dyn Part) -> Vec<u8> {
    use super::mode_base::{attr, water_heater::tag};
    let Ok(Value::Array(list)) = modes.read(attr::SUPPORTED_MODES, 0) else {
        return Vec::new();
    };
    let field = |v: &Value, k: u8| crate::fields::uint(v, k);
    list.iter()
        .filter(|m| {
            let tags = match crate::fields::get(&m.value, 2) {
                Some(Value::Array(t)) => t.as_slice(),
                _ => &[],
            };
            tags.iter().any(|t| {
                crate::fields::get(&t.value, 0).is_none()
                    && field(&t.value, 1) == Some(tag::OFF.into())
            })
        })
        .filter_map(|m| field(&m.value, 1).and_then(|n| u8::try_from(n).ok()))
        .collect()
}

/// A Water Heater's Thermostat SystemMode Off and its Water Heater Mode's
/// Off modes go together (DEV 14.2.6): the Thermostat turned Off puts the
/// mode cluster in its first Off mode, and a mode with the Off tag turns
/// the Thermostat Off. Either change, whether a client's or the thing's,
/// brings the other along, as the thing's report would; leaving Off on
/// one side leaves the other as it is, since the spec names no mode to go
/// back to. `last` is the pair (SystemMode, CurrentMode) as last seen.
pub(crate) fn couple_off(
    thermostat: Option<&mut thermostat::Thermostat>,
    parts: &mut std::collections::BTreeMap<u32, Box<dyn Part>>,
    last: &mut Option<(u8, u8)>,
    now: u64,
    out: &mut Out,
) {
    use super::mode_base::{attr, water_heater};
    let (Some(t), Some(modes)) = (thermostat, parts.get_mut(&water_heater::ID)) else {
        return;
    };
    let read_u8 = |v: Result<Value, _>| {
        v.ok()
            .and_then(|v| super::uint(&v))
            .and_then(|n| u8::try_from(n).ok())
    };
    let (Some(mut system), Some(mut mode)) = (
        read_u8(t.read(thermostat::attr::SYSTEM_MODE, None)),
        read_u8(modes.read(attr::CURRENT_MODE, 0)),
    ) else {
        return;
    };
    let off = off_modes(modes.as_ref());
    if let Some((was_system, was_mode)) = *last {
        let system_off = system == thermostat::mode::OFF;
        if system_off && was_system != system && !off.contains(&mode) {
            if let Some(&m) = off.first()
                && modes
                    .report(attr::CURRENT_MODE, &Value::Unsigned(m.into()), now, out)
                    .is_ok()
            {
                mode = m;
            }
        } else if was_mode != mode && off.contains(&mode) && !system_off {
            let v = Value::Unsigned(thermostat::mode::OFF.into());
            if t.report(thermostat::attr::SYSTEM_MODE, &v, now, out)
                .is_ok()
            {
                system = thermostat::mode::OFF;
            }
        }
    }
    *last = Some((system, mode));
}

impl super::Device {
    /// With a Water Heater Management cluster (App 9.5), which needs a
    /// Thermostat cluster on the device.
    pub fn with_water_heater(self, config: Config) -> Self {
        self.with_part(WaterHeater {
            config,
            heat_demand: 0,
            estimated_heat: 0,
            tank_percentage: 0,
            boost: None,
            boost_until: None,
            local: None,
            setpoint: None,
            limits: (None, None),
            abs: (None, None),
        })
    }
}
