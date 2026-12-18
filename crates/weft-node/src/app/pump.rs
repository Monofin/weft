//! The Pump Configuration and Control cluster (App 4.2): the limits of a
//! pump, the mode it is set to run in, the mode it actually runs in, and
//! its status, counters and alarms.
//!
//! The node keeps OperationMode and ControlMode as clients write them and
//! hands each change to the application as an
//! [`Effect::Written`](super::Effect::Written). The application reports
//! what the pump does ([`attr::PUMP_STATUS`], [`attr::CAPACITY`],
//! [`attr::SPEED`], [`attr::POWER`], the lifetime counters), the control
//! mode it chose itself ([`attr::EFFECTIVE_CONTROL_MODE`], shown while
//! ControlMode is Automatic or absent), whether it was set by hand to run
//! on its local settings ([`attr::EFFECTIVE_OPERATION_MODE`] Local), and
//! modes changed at the pump itself. The node works out
//! EffectiveOperationMode and EffectiveControlMode from these (App
//! 4.2.7.15, 4.2.7.16). The pump's alarms are the cluster's events; the
//! application records them with [`crate::runtime::Node::emit_event`]
//! (with [`event::priority`]) for the events the configuration lists.

use weft_im::Status;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, FeatureDef, InstanceConfig, Privilege,
    quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Kind, t};
use weft_tlv::Value;

use super::quiet::nullable_int;
use super::{Out, Part, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev};

/// Cluster ID.
pub const ID: u32 = 0x0200;
/// ClusterRevision (App 4.2.1).
pub const REVISION: u16 = 5;

/// Feature bits (App 4.2.4).
pub mod feature {
    /// ConstantPressure.
    pub const PRSCONST: u32 = 1 << 0;
    /// CompensatedPressure.
    pub const PRSCOMP: u32 = 1 << 1;
    /// ConstantFlow.
    pub const FLW: u32 = 1 << 2;
    /// ConstantSpeed.
    pub const SPD: u32 = 1 << 3;
    /// ConstantTemperature.
    pub const TEMP: u32 = 1 << 4;
    /// Automatic.
    pub const AUTO: u32 = 1 << 5;
    /// LocalOperation.
    pub const LOCAL: u32 = 1 << 6;
    /// Every feature.
    pub const ALL: u32 = 0x7F;
}

/// Attribute IDs (App 4.2.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const MAX_PRESSURE: u32 = 0x0000;
    pub const MAX_SPEED: u32 = 0x0001;
    pub const MAX_FLOW: u32 = 0x0002;
    pub const MIN_CONST_PRESSURE: u32 = 0x0003;
    pub const MAX_CONST_PRESSURE: u32 = 0x0004;
    pub const MIN_COMP_PRESSURE: u32 = 0x0005;
    pub const MAX_COMP_PRESSURE: u32 = 0x0006;
    pub const MIN_CONST_SPEED: u32 = 0x0007;
    pub const MAX_CONST_SPEED: u32 = 0x0008;
    pub const MIN_CONST_FLOW: u32 = 0x0009;
    pub const MAX_CONST_FLOW: u32 = 0x000A;
    pub const MIN_CONST_TEMP: u32 = 0x000B;
    pub const MAX_CONST_TEMP: u32 = 0x000C;
    pub const PUMP_STATUS: u32 = 0x0010;
    pub const EFFECTIVE_OPERATION_MODE: u32 = 0x0011;
    pub const EFFECTIVE_CONTROL_MODE: u32 = 0x0012;
    pub const CAPACITY: u32 = 0x0013;
    pub const SPEED: u32 = 0x0014;
    pub const LIFETIME_RUNNING_HOURS: u32 = 0x0015;
    pub const POWER: u32 = 0x0016;
    pub const LIFETIME_ENERGY_CONSUMED: u32 = 0x0017;
    pub const OPERATION_MODE: u32 = 0x0020;
    pub const CONTROL_MODE: u32 = 0x0021;
}

/// PumpStatusBitmap (App 4.2.6.1).
pub mod status {
    #![allow(missing_docs)]
    pub const DEVICE_FAULT: u16 = 1 << 0;
    pub const SUPPLY_FAULT: u16 = 1 << 1;
    pub const SPEED_LOW: u16 = 1 << 2;
    pub const SPEED_HIGH: u16 = 1 << 3;
    pub const LOCAL_OVERRIDE: u16 = 1 << 4;
    pub const RUNNING: u16 = 1 << 5;
    pub const REMOTE_PRESSURE: u16 = 1 << 6;
    pub const REMOTE_FLOW: u16 = 1 << 7;
    pub const REMOTE_TEMPERATURE: u16 = 1 << 8;
    /// Every defined bit.
    pub const ALL: u16 = 0x01FF;
}

/// OperationModeEnum (App 4.2.6.2).
pub mod operation_mode {
    #![allow(missing_docs)]
    pub const NORMAL: u8 = 0;
    pub const MINIMUM: u8 = 1;
    pub const MAXIMUM: u8 = 2;
    pub const LOCAL: u8 = 3;
}

/// ControlModeEnum (App 4.2.6.3).
pub mod control_mode {
    #![allow(missing_docs)]
    pub const CONSTANT_SPEED: u8 = 0;
    pub const CONSTANT_PRESSURE: u8 = 1;
    pub const PROPORTIONAL_PRESSURE: u8 = 2;
    pub const CONSTANT_FLOW: u8 = 3;
    pub const CONSTANT_TEMPERATURE: u8 = 5;
    pub const AUTOMATIC: u8 = 7;
}

/// Event IDs (App 4.2.8); none has fields.
pub mod event {
    #![allow(missing_docs)]
    use weft_im::ib::Priority;

    pub const SUPPLY_VOLTAGE_LOW: u32 = 0x00;
    pub const SUPPLY_VOLTAGE_HIGH: u32 = 0x01;
    pub const POWER_MISSING_PHASE: u32 = 0x02;
    pub const SYSTEM_PRESSURE_LOW: u32 = 0x03;
    pub const SYSTEM_PRESSURE_HIGH: u32 = 0x04;
    pub const DRY_RUNNING: u32 = 0x05;
    pub const MOTOR_TEMPERATURE_HIGH: u32 = 0x06;
    pub const PUMP_MOTOR_FATAL_FAILURE: u32 = 0x07;
    pub const ELECTRONIC_TEMPERATURE_HIGH: u32 = 0x08;
    pub const PUMP_BLOCKED: u32 = 0x09;
    pub const SENSOR_FAILURE: u32 = 0x0A;
    pub const ELECTRONIC_NON_FATAL_FAILURE: u32 = 0x0B;
    pub const ELECTRONIC_FATAL_FAILURE: u32 = 0x0C;
    pub const GENERAL_FAULT: u32 = 0x0D;
    pub const LEAKAGE: u32 = 0x0E;
    pub const AIR_DETECTION: u32 = 0x0F;
    pub const TURBINE_OPERATION: u32 = 0x10;

    /// An event's priority, or `None` for an ID the cluster does not
    /// define.
    pub fn priority(event: u32) -> Option<Priority> {
        super::EVENTS
            .iter()
            .find(|e| e.id == event)
            .map(|e| e.priority)
    }
}

static FEATURES: [FeatureDef; 7] = [
    FeatureDef {
        bit: 0,
        code: "PRSCONST",
        name: "ConstantPressure",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "PRSCOMP",
        name: "CompensatedPressure",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "FLW",
        name: "ConstantFlow",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 3,
        code: "SPD",
        name: "ConstantSpeed",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 4,
        code: "TEMP",
        name: "ConstantTemperature",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 5,
        code: "AUTO",
        name: "Automatic",
        conformance: "O",
    },
    FeatureDef {
        bit: 6,
        code: "LOCAL",
        name: "LocalOperation",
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

static STATUS_BITS: [Bit; 9] = [
    bit(0, "DeviceFault"),
    bit(1, "SupplyFault"),
    bit(2, "SpeedLow"),
    bit(3, "SpeedHigh"),
    bit(4, "LocalOverride"),
    bit(5, "Running"),
    bit(6, "RemotePressure"),
    bit(7, "RemoteFlow"),
    bit(8, "RemoteTemperature"),
];
static PUMP_STATUS: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 2,
        bits: &STATUS_BITS,
    },
    nullable: false,
    constraint: Constraint::Desc,
};

static OPERATION_VALUES: [EnumValue; 4] = [
    ev(0, "Normal", "M"),
    ev(1, "Minimum", "SPD"),
    ev(2, "Maximum", "SPD"),
    ev(3, "Local", "LOCAL"),
];
static OPERATION: DataType = enum8(&OPERATION_VALUES).constrained(Constraint::Desc);
static CONTROL_VALUES: [EnumValue; 6] = [
    ev(0, "ConstantSpeed", "SPD"),
    ev(1, "ConstantPressure", "PRSCONST"),
    ev(2, "ProportionalPressure", "PRSCOMP"),
    ev(3, "ConstantFlow", "FLW"),
    ev(5, "ConstantTemperature", "TEMP"),
    ev(7, "Automatic", "AUTO"),
];
static CONTROL: DataType = enum8(&CONTROL_VALUES).constrained(Constraint::Desc);
// The effective modes are the node's to work out, and a pump set by hand
// to its local settings runs in Local whatever its features: these two
// take any value of their enum (see the notes on App 4.2.6.1.3).
static EFFECTIVE_OPERATION: DataType = t::UINT8.constrained(Constraint::Desc);
static EFFECTIVE_CONTROL: DataType = t::UINT8.constrained(Constraint::Desc);

static INT16_N: DataType = t::INT16.nullable();
static UINT16_N: DataType = t::UINT16.nullable();
static TEMP_N: DataType = t::INT16.constrained(Constraint::Min(-27315)).nullable();
static UINT24_N: DataType = t::UINT24.nullable();
static UINT32_N: DataType = t::UINT32.nullable();

const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;
const VM: (Option<Privilege>, Option<Privilege>) = (Some(Privilege::View), Some(Privilege::Manage));

static ATTRIBUTES: [AttributeDef; 23] = [
    AttributeDef::ro(attr::MAX_PRESSURE, "MaxPressure", &INT16_N, "M").q(F),
    AttributeDef::ro(attr::MAX_SPEED, "MaxSpeed", &UINT16_N, "M").q(F),
    AttributeDef::ro(attr::MAX_FLOW, "MaxFlow", &UINT16_N, "M").q(F),
    AttributeDef::ro(
        attr::MIN_CONST_PRESSURE,
        "MinConstPressure",
        &INT16_N,
        "PRSCONST, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MAX_CONST_PRESSURE,
        "MaxConstPressure",
        &INT16_N,
        "PRSCONST, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MIN_COMP_PRESSURE,
        "MinCompPressure",
        &INT16_N,
        "PRSCOMP, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MAX_COMP_PRESSURE,
        "MaxCompPressure",
        &INT16_N,
        "PRSCOMP, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MIN_CONST_SPEED,
        "MinConstSpeed",
        &UINT16_N,
        "SPD, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MAX_CONST_SPEED,
        "MaxConstSpeed",
        &UINT16_N,
        "SPD, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MIN_CONST_FLOW,
        "MinConstFlow",
        &UINT16_N,
        "FLW, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MAX_CONST_FLOW,
        "MaxConstFlow",
        &UINT16_N,
        "FLW, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MIN_CONST_TEMP,
        "MinConstTemp",
        &TEMP_N,
        "TEMP, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(
        attr::MAX_CONST_TEMP,
        "MaxConstTemp",
        &TEMP_N,
        "TEMP, [AUTO]",
    )
    .q(F),
    AttributeDef::ro(attr::PUMP_STATUS, "PumpStatus", &PUMP_STATUS, "O"),
    AttributeDef::ro(
        attr::EFFECTIVE_OPERATION_MODE,
        "EffectiveOperationMode",
        &EFFECTIVE_OPERATION,
        "M",
    )
    .q(N),
    AttributeDef::ro(
        attr::EFFECTIVE_CONTROL_MODE,
        "EffectiveControlMode",
        &EFFECTIVE_CONTROL,
        "M",
    )
    .q(N),
    AttributeDef::ro(attr::CAPACITY, "Capacity", &INT16_N, "M"),
    AttributeDef::ro(attr::SPEED, "Speed", &UINT16_N, "O"),
    AttributeDef::rw(
        attr::LIFETIME_RUNNING_HOURS,
        "LifetimeRunningHours",
        &UINT24_N,
        "O",
    )
    .q(N)
    .access(VM.0, VM.1),
    AttributeDef::ro(attr::POWER, "Power", &UINT24_N, "O"),
    AttributeDef::rw(
        attr::LIFETIME_ENERGY_CONSUMED,
        "LifetimeEnergyConsumed",
        &UINT32_N,
        "O",
    )
    .q(N)
    .access(VM.0, VM.1),
    AttributeDef::rw(attr::OPERATION_MODE, "OperationMode", &OPERATION, "M")
        .q(N)
        .access(VM.0, VM.1),
    AttributeDef::rw(attr::CONTROL_MODE, "ControlMode", &CONTROL, "O")
        .q(N)
        .access(VM.0, VM.1),
];

static EVENTS: [EventDef; 17] = [
    event_def(
        event::SUPPLY_VOLTAGE_LOW,
        "SupplyVoltageLow",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::SUPPLY_VOLTAGE_HIGH,
        "SupplyVoltageHigh",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::POWER_MISSING_PHASE,
        "PowerMissingPhase",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::SYSTEM_PRESSURE_LOW,
        "SystemPressureLow",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::SYSTEM_PRESSURE_HIGH,
        "SystemPressureHigh",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::DRY_RUNNING,
        "DryRunning",
        Priority::Critical,
        &[],
        "O",
    ),
    event_def(
        event::MOTOR_TEMPERATURE_HIGH,
        "MotorTemperatureHigh",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::PUMP_MOTOR_FATAL_FAILURE,
        "PumpMotorFatalFailure",
        Priority::Critical,
        &[],
        "O",
    ),
    event_def(
        event::ELECTRONIC_TEMPERATURE_HIGH,
        "ElectronicTemperatureHigh",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::PUMP_BLOCKED,
        "PumpBlocked",
        Priority::Critical,
        &[],
        "O",
    ),
    event_def(
        event::SENSOR_FAILURE,
        "SensorFailure",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::ELECTRONIC_NON_FATAL_FAILURE,
        "ElectronicNonFatalFailure",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::ELECTRONIC_FATAL_FAILURE,
        "ElectronicFatalFailure",
        Priority::Critical,
        &[],
        "O",
    ),
    event_def(
        event::GENERAL_FAULT,
        "GeneralFault",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(event::LEAKAGE, "Leakage", Priority::Info, &[], "O"),
    event_def(
        event::AIR_DETECTION,
        "AirDetection",
        Priority::Info,
        &[],
        "O",
    ),
    event_def(
        event::TURBINE_OPERATION,
        "TurbineOperation",
        Priority::Info,
        &[],
        "O",
    ),
];

/// The cluster definition (App 4.2). AlarmMask (0x0022) is deprecated
/// and left out.
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Pump Configuration and Control",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// The range of a control mode (App 4.2.7.4 to 4.2.7.13): its minimum
/// and maximum, each `None` when the pump does not know it (null).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range<T> {
    /// The Min attribute.
    pub min: Option<T>,
    /// The Max attribute.
    pub max: Option<T>,
}

impl<T> Range<T> {
    /// A known range.
    pub fn new(min: T, max: T) -> Self {
        Self {
            min: Some(min),
            max: Some(max),
        }
    }
}

/// A Pump Configuration and Control cluster's configuration. Each `None`
/// limit is null: the pump does not know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// FeatureMap ([`feature`]): at least one of PRSCONST, PRSCOMP, FLW,
    /// SPD and TEMP.
    pub features: u32,
    /// MaxPressure, in 0.1 kPa.
    pub max_pressure: Option<i16>,
    /// MaxSpeed, in RPM.
    pub max_speed: Option<u16>,
    /// MaxFlow, in 0.1 m³/h.
    pub max_flow: Option<u16>,
    /// MinConstPressure and MaxConstPressure, in 0.1 kPa: with PRSCONST,
    /// and optionally with AUTO.
    pub const_pressure: Option<Range<i16>>,
    /// MinCompPressure and MaxCompPressure, in 0.1 kPa: with PRSCOMP, and
    /// optionally with AUTO.
    pub comp_pressure: Option<Range<i16>>,
    /// MinConstSpeed and MaxConstSpeed, in RPM: with SPD, and optionally
    /// with AUTO.
    pub const_speed: Option<Range<u16>>,
    /// MinConstFlow and MaxConstFlow, in 0.1 m³/h: with FLW, and
    /// optionally with AUTO.
    pub const_flow: Option<Range<u16>>,
    /// MinConstTemp and MaxConstTemp, in 0.01 °C: with TEMP, and
    /// optionally with AUTO.
    pub const_temp: Option<Range<i16>>,
    /// Whether the PumpStatus attribute is served.
    pub pump_status: bool,
    /// Whether the Speed attribute is served.
    pub speed: bool,
    /// Whether the LifetimeRunningHours attribute is served.
    pub lifetime_running_hours: bool,
    /// Whether the Power attribute is served.
    pub power: bool,
    /// Whether the LifetimeEnergyConsumed attribute is served.
    pub lifetime_energy_consumed: bool,
    /// OperationMode at first start ([`operation_mode`]).
    pub operation_mode: u8,
    /// ControlMode, if served: its value at first start
    /// ([`control_mode`]).
    pub control_mode: Option<u8>,
    /// The control mode the pump runs in of its own accord, until it
    /// reports another: shown while ControlMode is absent (and, as
    /// Automatic, while it is Automatic).
    pub own_control_mode: u8,
    /// The events the pump raises ([`event`]).
    pub events: Vec<u32>,
}

impl Config {
    /// A pump with `features`: its ranges unknown, OperationMode Normal,
    /// ControlMode the lowest mode it supports, no optional attribute or
    /// event.
    pub fn new(features: u32) -> Self {
        let has = |f: u32| features & f != 0;
        let lowest = [
            (feature::SPD, control_mode::CONSTANT_SPEED),
            (feature::PRSCONST, control_mode::CONSTANT_PRESSURE),
            (feature::PRSCOMP, control_mode::PROPORTIONAL_PRESSURE),
            (feature::FLW, control_mode::CONSTANT_FLOW),
            (feature::TEMP, control_mode::CONSTANT_TEMPERATURE),
            (feature::AUTO, control_mode::AUTOMATIC),
        ]
        .into_iter()
        .find(|(f, _)| has(*f))
        .map_or(control_mode::CONSTANT_SPEED, |(_, m)| m);
        Self {
            features,
            max_pressure: None,
            max_speed: None,
            max_flow: None,
            const_pressure: has(feature::PRSCONST).then(Range::default),
            comp_pressure: has(feature::PRSCOMP).then(Range::default),
            const_speed: has(feature::SPD).then(Range::default),
            const_flow: has(feature::FLW).then(Range::default),
            const_temp: has(feature::TEMP).then(Range::default),
            pump_status: false,
            speed: false,
            lifetime_running_hours: false,
            power: false,
            lifetime_energy_consumed: false,
            operation_mode: operation_mode::NORMAL,
            control_mode: Some(lowest),
            own_control_mode: lowest,
            events: Vec::new(),
        }
    }

    fn has(&self, f: u32) -> bool {
        self.features & f != 0
    }

    /// Whether the pump can be set to this OperationMode (App 4.2.6.2).
    pub fn supports_operation(&self, m: u8) -> bool {
        match m {
            operation_mode::NORMAL => true,
            operation_mode::MINIMUM | operation_mode::MAXIMUM => self.has(feature::SPD),
            operation_mode::LOCAL => self.has(feature::LOCAL),
            _ => false,
        }
    }

    /// Whether the pump can be set to this ControlMode (App 4.2.6.3).
    pub fn supports_control(&self, m: u8) -> bool {
        let f = match m {
            control_mode::CONSTANT_SPEED => feature::SPD,
            control_mode::CONSTANT_PRESSURE => feature::PRSCONST,
            control_mode::PROPORTIONAL_PRESSURE => feature::PRSCOMP,
            control_mode::CONSTANT_FLOW => feature::FLW,
            control_mode::CONSTANT_TEMPERATURE => feature::TEMP,
            control_mode::AUTOMATIC => feature::AUTO,
            _ => return false,
        };
        self.has(f)
    }

    /// The range attributes served, with their values.
    fn ranges(&self) -> Vec<(u32, Value)> {
        let s = |v: Option<i16>| v.map_or(Value::Null, |n| Value::Signed(n.into()));
        let u = |v: Option<u16>| super::opt_u(v);
        let mut out = Vec::new();
        if let Some(r) = self.const_pressure {
            out.push((attr::MIN_CONST_PRESSURE, s(r.min)));
            out.push((attr::MAX_CONST_PRESSURE, s(r.max)));
        }
        if let Some(r) = self.comp_pressure {
            out.push((attr::MIN_COMP_PRESSURE, s(r.min)));
            out.push((attr::MAX_COMP_PRESSURE, s(r.max)));
        }
        if let Some(r) = self.const_speed {
            out.push((attr::MIN_CONST_SPEED, u(r.min)));
            out.push((attr::MAX_CONST_SPEED, u(r.max)));
        }
        if let Some(r) = self.const_flow {
            out.push((attr::MIN_CONST_FLOW, u(r.min)));
            out.push((attr::MAX_CONST_FLOW, u(r.max)));
        }
        if let Some(r) = self.const_temp {
            out.push((attr::MIN_CONST_TEMP, s(r.min)));
            out.push((attr::MAX_CONST_TEMP, s(r.max)));
        }
        out
    }
}

/// What the pump reports and the node keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    operation_mode: u8,
    control_mode: u8,
    /// The control mode the pump chose itself.
    own_control_mode: u8,
    /// Set by hand to run on its local settings.
    local: bool,
    status: u16,
    capacity: Option<i16>,
    speed: Option<u16>,
    running_hours: Option<u32>,
    power: Option<u32>,
    energy: Option<u32>,
}

#[derive(Clone)]
pub(crate) struct Pump {
    config: Config,
    state: State,
}

/// The largest value of a nullable uint24 and uint32.
const UINT24_MAX: u64 = 0xFF_FFFE;
const UINT32_MAX: u64 = 0xFFFF_FFFE;

impl Pump {
    fn new(config: Config) -> Self {
        let state = State {
            operation_mode: config.operation_mode,
            control_mode: config.control_mode.unwrap_or(config.own_control_mode),
            own_control_mode: config.own_control_mode,
            local: false,
            status: 0,
            capacity: None,
            speed: None,
            running_hours: Some(0),
            power: None,
            energy: Some(0),
        };
        Self { config, state }
    }

    /// EffectiveOperationMode (App 4.2.7.15, 4.2.6.1.3): Local while the
    /// pump is overridden or set by hand to its local settings, else
    /// OperationMode.
    fn effective_operation(&self) -> u8 {
        if self.state.local || self.state.status & status::LOCAL_OVERRIDE != 0 {
            operation_mode::LOCAL
        } else {
            self.state.operation_mode
        }
    }

    /// EffectiveControlMode (App 4.2.7.16, 4.2.6.1.4 to 4.2.6.1.6): the
    /// kind of a remote sensor the pump regulates by, if any; else
    /// ControlMode unless it is Automatic or absent, when the pump's own.
    fn effective_control(&self) -> u8 {
        let s = self.state.status;
        if s & status::REMOTE_PRESSURE != 0 {
            control_mode::CONSTANT_PRESSURE
        } else if s & status::REMOTE_FLOW != 0 {
            control_mode::CONSTANT_FLOW
        } else if s & status::REMOTE_TEMPERATURE != 0 {
            control_mode::CONSTANT_TEMPERATURE
        } else if self.config.control_mode.is_some()
            && self.state.control_mode != control_mode::AUTOMATIC
        {
            self.state.control_mode
        } else {
            self.state.own_control_mode
        }
    }

    /// The attributes that change, with their values.
    fn dynamic(&self) -> Vec<(u32, Value)> {
        let c = &self.config;
        let s = &self.state;
        let u = |n: u64| Value::Unsigned(n);
        let mut v = vec![
            (
                attr::EFFECTIVE_OPERATION_MODE,
                u(self.effective_operation().into()),
            ),
            (
                attr::EFFECTIVE_CONTROL_MODE,
                u(self.effective_control().into()),
            ),
            (
                attr::CAPACITY,
                s.capacity.map_or(Value::Null, |n| Value::Signed(n.into())),
            ),
            (attr::OPERATION_MODE, u(s.operation_mode.into())),
        ];
        if c.pump_status {
            v.push((attr::PUMP_STATUS, u(s.status.into())));
        }
        if c.speed {
            v.push((attr::SPEED, super::opt_u(s.speed)));
        }
        if c.lifetime_running_hours {
            v.push((attr::LIFETIME_RUNNING_HOURS, super::opt_u(s.running_hours)));
        }
        if c.power {
            v.push((attr::POWER, super::opt_u(s.power)));
        }
        if c.lifetime_energy_consumed {
            v.push((attr::LIFETIME_ENERGY_CONSUMED, super::opt_u(s.energy)));
        }
        if c.control_mode.is_some() {
            v.push((attr::CONTROL_MODE, u(s.control_mode.into())));
        }
        v
    }

    /// Runs `change`; marks what it changed, and saves the state if what
    /// is kept across a restart changed (not for every reading).
    fn tracked(
        &mut self,
        out: &mut Out,
        change: impl FnOnce(&mut Self) -> Result<(), Status>,
    ) -> Result<(), Status> {
        let before = self.dynamic();
        let kept = self.save();
        change(self)?;
        for ((a, b), (_, n)) in before.iter().zip(self.dynamic()) {
            if *b != n {
                out.changed.push((ID, *a));
            }
        }
        if self.save() != kept {
            out.persist = true;
        }
        Ok(())
    }

    fn served(&self, attribute: u32) -> bool {
        let c = &self.config;
        match attribute {
            attr::PUMP_STATUS => c.pump_status,
            attr::SPEED => c.speed,
            attr::LIFETIME_RUNNING_HOURS => c.lifetime_running_hours,
            attr::POWER => c.power,
            attr::LIFETIME_ENERGY_CONSUMED => c.lifetime_energy_consumed,
            attr::CONTROL_MODE => c.control_mode.is_some(),
            _ => true,
        }
    }

    /// A setting written by a client (`client`) or changed at the pump.
    fn set(&mut self, attribute: u32, value: &Value, client: bool) -> Result<(), Status> {
        if !self.served(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let c = &self.config;
        let byte = || {
            super::uint(value)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(Status::CONSTRAINT_ERROR)
        };
        match attribute {
            attr::OPERATION_MODE => {
                let m = byte()?;
                // A mode the pump lacks is refused and changes nothing
                // (App 4.2.7.22).
                if !c.supports_operation(m) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                // While overridden at the pump, a client cannot change it
                // (App 4.2.6.1.3).
                if client && self.state.status & status::LOCAL_OVERRIDE != 0 {
                    return Err(Status::FAILURE);
                }
                self.state.operation_mode = m;
            }
            attr::CONTROL_MODE => {
                let m = byte()?;
                // App 4.2.7.23.
                if !c.supports_control(m) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                // Set to Automatic, the pump is taken to run so until it
                // says what it does.
                if m == control_mode::AUTOMATIC && self.state.control_mode != m {
                    self.state.own_control_mode = m;
                }
                self.state.control_mode = m;
            }
            attr::LIFETIME_RUNNING_HOURS => {
                self.state.running_hours = counter(value, UINT24_MAX)?;
            }
            attr::LIFETIME_ENERGY_CONSUMED => {
                self.state.energy = counter(value, UINT32_MAX)?;
            }
            _ => {
                return Err(if client {
                    Status::UNSUPPORTED_WRITE
                } else {
                    Status::UNSUPPORTED_ATTRIBUTE
                });
            }
        }
        Ok(())
    }

    /// A value the pump reports of itself.
    fn learn(&mut self, attribute: u32, value: &Value) -> Result<(), Status> {
        if !self.served(attribute) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let c = &self.config;
        match attribute {
            attr::PUMP_STATUS => {
                let s = super::uint(value)
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| n & !status::ALL == 0)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                // A remote sensor sets the effective control mode, which
                // must be one the pump has (App 4.2.6.1.4 to 4.2.6.1.6).
                let needs = [
                    (status::REMOTE_PRESSURE, feature::PRSCONST),
                    (status::REMOTE_FLOW, feature::FLW),
                    (status::REMOTE_TEMPERATURE, feature::TEMP),
                ];
                if needs.iter().any(|(b, f)| s & b != 0 && !c.has(*f)) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.state.status = s;
            }
            attr::EFFECTIVE_OPERATION_MODE => {
                let m = super::uint(value).ok_or(Status::CONSTRAINT_ERROR)?;
                // Local: set by hand to run on its local settings; the
                // mode it was set to otherwise.
                if m == u64::from(operation_mode::LOCAL) {
                    self.state.local = true;
                } else if m == u64::from(self.state.operation_mode) {
                    self.state.local = false;
                } else {
                    return Err(Status::CONSTRAINT_ERROR);
                }
            }
            attr::EFFECTIVE_CONTROL_MODE => {
                let m = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|m| c.supports_control(*m))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.state.own_control_mode = m;
            }
            attr::CAPACITY => {
                let v = nullable_int(value).ok_or(Status::INVALID_DATA_TYPE)?;
                self.state.capacity = v
                    .map(|n| i16::try_from(n).ok().filter(|n| *n != i16::MIN))
                    .map(|n| n.ok_or(Status::CONSTRAINT_ERROR))
                    .transpose()?;
            }
            attr::SPEED => {
                self.state.speed = counter(value, 0xFFFE)?.map(|n| n as u16);
            }
            attr::POWER => {
                self.state.power = counter(value, UINT24_MAX)?;
            }
            a => return self.set(a, value, false),
        }
        Ok(())
    }
}

/// A nullable unsigned value up to `max`.
fn counter(value: &Value, max: u64) -> Result<Option<u32>, Status> {
    super::nullable(value)
        .ok_or(Status::CONSTRAINT_ERROR)?
        .map(|n| {
            if n <= max {
                Ok(n as u32)
            } else {
                Err(Status::CONSTRAINT_ERROR)
            }
        })
        .transpose()
}

impl Part for Pump {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig {
            feature_map: c.features,
            ..Default::default()
        };
        for (a, _) in c.ranges() {
            i.attributes.insert(a);
        }
        for (on, a) in [
            (c.pump_status, attr::PUMP_STATUS),
            (c.speed, attr::SPEED),
            (c.lifetime_running_hours, attr::LIFETIME_RUNNING_HOURS),
            (c.power, attr::POWER),
            (c.lifetime_energy_consumed, attr::LIFETIME_ENERGY_CONSUMED),
            (c.control_mode.is_some(), attr::CONTROL_MODE),
        ] {
            if on {
                i.attributes.insert(a);
            }
        }
        i.events.extend(c.events.iter().copied());
        i
    }

    /// Only the cluster's features, at least one way to regulate; a range
    /// for each regulating feature, and only for those unless Automatic;
    /// limits within their types; MaxConstTemp not below MinConstTemp
    /// (App 4.2.7.13); the modes ones the pump has; events the cluster
    /// defines.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let auto = c.has(feature::AUTO);
        let fits = |f: u32, present: bool| present == c.has(f) || (present && auto);
        let i16_ok = |v: Option<i16>| v != Some(i16::MIN);
        let u16_ok = |v: Option<u16>| v != Some(u16::MAX);
        let temp_ok = |v: Option<i16>| v.is_none_or(|n| n >= -27315);
        let ok = c.features & !feature::ALL == 0
            && c.features & 0x1F != 0
            && fits(feature::PRSCONST, c.const_pressure.is_some())
            && fits(feature::PRSCOMP, c.comp_pressure.is_some())
            && fits(feature::SPD, c.const_speed.is_some())
            && fits(feature::FLW, c.const_flow.is_some())
            && fits(feature::TEMP, c.const_temp.is_some())
            && i16_ok(c.max_pressure)
            && u16_ok(c.max_speed)
            && u16_ok(c.max_flow)
            && [c.const_pressure, c.comp_pressure]
                .into_iter()
                .flatten()
                .all(|r| i16_ok(r.min) && i16_ok(r.max))
            && [c.const_speed, c.const_flow]
                .into_iter()
                .flatten()
                .all(|r| u16_ok(r.min) && u16_ok(r.max))
            && c.const_temp.is_none_or(|r| {
                temp_ok(r.min)
                    && temp_ok(r.max)
                    && !matches!((r.min, r.max), (Some(lo), Some(hi)) if hi < lo)
            })
            && c.supports_operation(c.operation_mode)
            && c.control_mode.is_none_or(|m| c.supports_control(m))
            && c.supports_control(c.own_control_mode)
            && c.events.iter().all(|e| event::priority(*e).is_some());
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let s = |v: Option<i16>| v.map_or(Value::Null, |n| Value::Signed(n.into()));
        match attribute {
            attr::MAX_PRESSURE => Ok(s(c.max_pressure)),
            attr::MAX_SPEED => Ok(super::opt_u(c.max_speed)),
            attr::MAX_FLOW => Ok(super::opt_u(c.max_flow)),
            a => c
                .ranges()
                .into_iter()
                .chain(self.dynamic())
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
        self.tracked(out, |p| p.set(attribute, value, true))
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        self.tracked(out, |p| p.learn(attribute, value))
    }

    fn save(&self) -> Option<Value> {
        let s = &self.state;
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(s.operation_mode.into())),
            ctx(1, Value::Unsigned(s.control_mode.into())),
            ctx(2, Value::Unsigned(s.own_control_mode.into())),
            ctx(3, Value::Bool(s.local)),
            ctx(4, super::opt_u(s.running_hours)),
            ctx(5, super::opt_u(s.energy)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::get(saved, i).and_then(super::nullable);
        let c = &self.config;
        let mode = |i| get(i).flatten().and_then(|m| u8::try_from(m).ok());
        if let Some(m) = mode(0).filter(|m| c.supports_operation(*m)) {
            self.state.operation_mode = m;
        }
        if let Some(m) = mode(1).filter(|m| c.control_mode.is_some() && c.supports_control(*m)) {
            self.state.control_mode = m;
        }
        if let Some(m) = mode(2).filter(|m| c.supports_control(*m)) {
            self.state.own_control_mode = m;
        }
        if let Some(b) = crate::fields::boolean(saved, 3) {
            self.state.local = b;
        }
        if let Some(n) = get(4) {
            self.state.running_hours = n.filter(|n| *n <= UINT24_MAX).map(|n| n as u32);
        }
        if let Some(n) = get(5) {
            self.state.energy = n.filter(|n| *n <= UINT32_MAX).map(|n| n as u32);
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Pump Configuration and Control cluster (App 4.2).
    pub fn with_pump(self, config: Config) -> Self {
        self.with_part(Pump::new(config))
    }
}
