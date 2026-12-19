//! The Thermostat cluster (App 4.3).
//!
//! The thing an endpoint stands for runs the heating and cooling; the node
//! keeps the cluster's settings and their rules (setpoint limits and the
//! deadband, App 4.3.6), and tells the application the setpoints and the
//! SystemMode to use through [`Effect::Thermostat`] whenever anything but
//! the application itself changes them: a write, a command, a preset, a
//! schedule transition or a suggestion. The application reports what the
//! thing measures and does: the measured temperature (the node adds
//! LocalTemperatureCalibration, App 4.3.11.1), OutdoorTemperature,
//! Occupancy, the running mode and state, and setpoints or a SystemMode
//! changed at the thing itself.
//!
//! Presets and Schedules are written atomically (Core 7.15). Schedules,
//! suggestions and hold expiry follow the platform's wall clock
//! ([`super::WallClock`]); without one the node's time is not synchronized.

use std::collections::BTreeSet;

use weft_im::Status;
use weft_im::engine::model::{Invoked, WriteOp};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::atomic::{self, Atomic, Committed, Pending, Writer};
use super::{Call, Effect, Out, WallClock, ctx, status};
use crate::clusters::{enum8, ev, f, octstr, string};

/// Cluster ID.
pub const ID: u32 = 0x0201;
/// ClusterRevision (App 4.3.1).
pub const REVISION: u16 = 11;

/// Feature bits (App 4.3.4).
pub mod feature {
    #![allow(missing_docs)]
    pub const HEAT: u32 = 1 << 0;
    pub const COOL: u32 = 1 << 1;
    pub const OCC: u32 = 1 << 2;
    pub const SB: u32 = 1 << 4;
    pub const AUTO: u32 = 1 << 5;
    pub const LTNE: u32 = 1 << 6;
    pub const MSCH: u32 = 1 << 7;
    pub const PRES: u32 = 1 << 8;
    pub const TEVT: u32 = 1 << 9;
    pub const TSUGGEST: u32 = 1 << 10;
}

/// Attribute IDs (App 4.3.11).
pub mod attr {
    #![allow(missing_docs)]
    pub const LOCAL_TEMPERATURE: u32 = 0x0000;
    pub const OUTDOOR_TEMPERATURE: u32 = 0x0001;
    pub const OCCUPANCY: u32 = 0x0002;
    pub const ABS_MIN_HEAT_SETPOINT_LIMIT: u32 = 0x0003;
    pub const ABS_MAX_HEAT_SETPOINT_LIMIT: u32 = 0x0004;
    pub const ABS_MIN_COOL_SETPOINT_LIMIT: u32 = 0x0005;
    pub const ABS_MAX_COOL_SETPOINT_LIMIT: u32 = 0x0006;
    pub const LOCAL_TEMPERATURE_CALIBRATION: u32 = 0x0010;
    pub const OCCUPIED_COOLING_SETPOINT: u32 = 0x0011;
    pub const OCCUPIED_HEATING_SETPOINT: u32 = 0x0012;
    pub const UNOCCUPIED_COOLING_SETPOINT: u32 = 0x0013;
    pub const UNOCCUPIED_HEATING_SETPOINT: u32 = 0x0014;
    pub const MIN_HEAT_SETPOINT_LIMIT: u32 = 0x0015;
    pub const MAX_HEAT_SETPOINT_LIMIT: u32 = 0x0016;
    pub const MIN_COOL_SETPOINT_LIMIT: u32 = 0x0017;
    pub const MAX_COOL_SETPOINT_LIMIT: u32 = 0x0018;
    pub const MIN_SETPOINT_DEAD_BAND: u32 = 0x0019;
    pub const REMOTE_SENSING: u32 = 0x001A;
    pub const CONTROL_SEQUENCE_OF_OPERATION: u32 = 0x001B;
    pub const SYSTEM_MODE: u32 = 0x001C;
    pub const THERMOSTAT_RUNNING_MODE: u32 = 0x001E;
    pub const TEMPERATURE_SETPOINT_HOLD: u32 = 0x0023;
    pub const TEMPERATURE_SETPOINT_HOLD_DURATION: u32 = 0x0024;
    pub const THERMOSTAT_RUNNING_STATE: u32 = 0x0029;
    pub const SETPOINT_CHANGE_SOURCE: u32 = 0x0030;
    pub const SETPOINT_CHANGE_AMOUNT: u32 = 0x0031;
    pub const SETPOINT_CHANGE_SOURCE_TIMESTAMP: u32 = 0x0032;
    pub const EMERGENCY_HEAT_DELTA: u32 = 0x003A;
    pub const AC_TYPE: u32 = 0x0040;
    pub const AC_CAPACITY: u32 = 0x0041;
    pub const AC_REFRIGERANT_TYPE: u32 = 0x0042;
    pub const AC_COMPRESSOR_TYPE: u32 = 0x0043;
    pub const AC_ERROR_CODE: u32 = 0x0044;
    pub const AC_LOUVER_POSITION: u32 = 0x0045;
    pub const AC_COIL_TEMPERATURE: u32 = 0x0046;
    pub const AC_CAPACITY_FORMAT: u32 = 0x0047;
    pub const PRESET_TYPES: u32 = 0x0048;
    pub const SCHEDULE_TYPES: u32 = 0x0049;
    pub const NUMBER_OF_PRESETS: u32 = 0x004A;
    pub const NUMBER_OF_SCHEDULES: u32 = 0x004B;
    pub const NUMBER_OF_SCHEDULE_TRANSITIONS: u32 = 0x004C;
    pub const NUMBER_OF_SCHEDULE_TRANSITION_PER_DAY: u32 = 0x004D;
    pub const ACTIVE_PRESET_HANDLE: u32 = 0x004E;
    pub const ACTIVE_SCHEDULE_HANDLE: u32 = 0x004F;
    pub const PRESETS: u32 = 0x0050;
    pub const SCHEDULES: u32 = 0x0051;
    pub const SETPOINT_HOLD_EXPIRY_TIMESTAMP: u32 = 0x0052;
    pub const MAX_THERMOSTAT_SUGGESTIONS: u32 = 0x0053;
    pub const THERMOSTAT_SUGGESTIONS: u32 = 0x0054;
    pub const CURRENT_THERMOSTAT_SUGGESTION: u32 = 0x0055;
    pub const THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON: u32 = 0x0056;
}

/// Command IDs (App 4.3.12).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SETPOINT_RAISE_LOWER: u32 = 0x00;
    pub const ADD_THERMOSTAT_SUGGESTION_RESPONSE: u32 = 0x02;
    pub const SET_ACTIVE_SCHEDULE_REQUEST: u32 = 0x05;
    pub const SET_ACTIVE_PRESET_REQUEST: u32 = 0x06;
    pub const ADD_THERMOSTAT_SUGGESTION: u32 = 0x07;
    pub const REMOVE_THERMOSTAT_SUGGESTION: u32 = 0x08;
}

/// SystemModeEnum (App 4.3.10.20).
pub mod mode {
    #![allow(missing_docs)]
    pub const OFF: u8 = 0;
    pub const AUTO: u8 = 1;
    pub const COOL: u8 = 3;
    pub const HEAT: u8 = 4;
    pub const EMERGENCY_HEAT: u8 = 5;
    pub const PRECOOLING: u8 = 6;
    pub const FAN_ONLY: u8 = 7;
    pub const DRY: u8 = 8;
    pub const SLEEP: u8 = 9;
}

/// ControlSequenceOfOperationEnum (App 4.3.10.16).
pub mod sequence {
    #![allow(missing_docs)]
    pub const COOLING_ONLY: u8 = 0;
    pub const COOLING_WITH_REHEAT: u8 = 1;
    pub const HEATING_ONLY: u8 = 2;
    pub const HEATING_WITH_REHEAT: u8 = 3;
    pub const COOLING_AND_HEATING: u8 = 4;
    pub const COOLING_AND_HEATING_WITH_REHEAT: u8 = 5;
}

/// PresetScenarioEnum (App 4.3.10.17).
pub mod scenario {
    #![allow(missing_docs)]
    pub const OCCUPIED: u8 = 1;
    pub const UNOCCUPIED: u8 = 2;
    pub const SLEEP: u8 = 3;
    pub const WAKE: u8 = 4;
    pub const VACATION: u8 = 5;
    pub const GOING_TO_SLEEP: u8 = 6;
    pub const USER_DEFINED: u8 = 254;
}

/// SetpointChangeSourceEnum (App 4.3.10.18).
pub mod source {
    #![allow(missing_docs)]
    pub const MANUAL: u8 = 0;
    pub const SCHEDULE: u8 = 1;
    pub const EXTERNAL: u8 = 2;
}

/// PresetTypeFeaturesBitmap (App 4.3.10.3).
pub mod preset_features {
    #![allow(missing_docs)]
    pub const AUTOMATIC: u16 = 1 << 0;
    pub const SUPPORTS_NAMES: u16 = 1 << 1;
}

/// ScheduleTypeFeaturesBitmap (App 4.3.10.6).
pub mod schedule_features {
    #![allow(missing_docs)]
    pub const SUPPORTS_PRESETS: u16 = 1 << 0;
    pub const SUPPORTS_SETPOINTS: u16 = 1 << 1;
    pub const SUPPORTS_NAMES: u16 = 1 << 2;
    pub const SUPPORTS_OFF: u16 = 1 << 3;
}

/// ThermostatSuggestionNotFollowingReasonBitmap (App 4.3.10.9).
pub mod not_following {
    #![allow(missing_docs)]
    pub const ONGOING_HOLD: u16 = 1 << 1;
    pub const CONFLICTING_SUGGESTIONS: u16 = 1 << 7;
}

/// The Away bit of ScheduleDayOfWeekBitmap (App 4.3.10.7).
pub const AWAY: u8 = 1 << 7;

/// A preset (PresetStruct, App 4.3.10.23); temperatures in 0.01 °C.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preset {
    /// PresetHandle; `None` only in a write adding a preset.
    pub handle: Option<Vec<u8>>,
    /// PresetScenarioEnum.
    pub scenario: u8,
    /// Name.
    pub name: Option<String>,
    /// CoolingSetpoint, with COOL.
    pub cooling: Option<i16>,
    /// HeatingSetpoint, with HEAT.
    pub heating: Option<i16>,
    /// BuiltIn.
    pub built_in: bool,
}

/// A supported preset scenario (PresetTypeStruct, App 4.3.10.24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresetType {
    /// PresetScenarioEnum.
    pub scenario: u8,
    /// NumberOfPresets.
    pub number: u8,
    /// PresetTypeFeaturesBitmap.
    pub features: u16,
}

/// A schedule transition (ScheduleTransitionStruct, App 4.3.10.27).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    /// ScheduleDayOfWeekBitmap.
    pub days: u8,
    /// Minutes past local midnight.
    pub time: u16,
    /// PresetHandle.
    pub preset: Option<Vec<u8>>,
    /// SystemMode.
    pub system_mode: Option<u8>,
    /// CoolingSetpoint.
    pub cooling: Option<i16>,
    /// HeatingSetpoint.
    pub heating: Option<i16>,
}

/// A schedule (ScheduleStruct, App 4.3.10.26).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// ScheduleHandle; `None` only in a write adding a schedule.
    pub handle: Option<Vec<u8>>,
    /// SystemMode: Auto, Heat or Cool.
    pub system_mode: u8,
    /// Name.
    pub name: Option<String>,
    /// PresetHandle.
    pub preset: Option<Vec<u8>>,
    /// Transitions.
    pub transitions: Vec<Transition>,
    /// BuiltIn.
    pub built_in: bool,
}

/// A supported schedule SystemMode (ScheduleTypeStruct, App 4.3.10.28).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduleType {
    /// SystemModeEnum: Auto, Heat or Cool.
    pub system_mode: u8,
    /// NumberOfSchedules.
    pub number: u8,
    /// ScheduleTypeFeaturesBitmap.
    pub features: u16,
}

/// The presets a thermostat with PRES supports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presets {
    /// PresetTypes.
    pub types: Vec<PresetType>,
    /// NumberOfPresets.
    pub number: u8,
    /// The presets it starts with.
    pub presets: Vec<Preset>,
}

/// The schedules a thermostat with MSCH supports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedules {
    /// ScheduleTypes.
    pub types: Vec<ScheduleType>,
    /// NumberOfSchedules.
    pub number: u8,
    /// NumberOfScheduleTransitions.
    pub transitions: u8,
    /// NumberOfScheduleTransitionPerDay; `None` for no limit.
    pub per_day: Option<u8>,
    /// The schedules it starts with.
    pub schedules: Vec<Schedule>,
}

/// A thermostat's configuration. Temperatures are in 0.01 °C, the
/// SignedTemperature and UnsignedTemperature ones in 0.1 °C.
#[derive(Clone, Debug)]
pub struct Config {
    /// FeatureMap.
    pub features: u32,
    /// The optional attributes the thermostat has.
    pub attributes: BTreeSet<u32>,
    /// ControlSequenceOfOperation.
    pub control_sequence: u8,
    /// SystemMode at first start.
    pub system_mode: u8,
    /// AbsMinHeatSetpointLimit and AbsMaxHeatSetpointLimit.
    pub abs_heat: (i16, i16),
    /// AbsMinCoolSetpointLimit and AbsMaxCoolSetpointLimit.
    pub abs_cool: (i16, i16),
    /// MinSetpointDeadBand, with AUTO, in 0.1 °C.
    pub deadband: i8,
    /// The LocalTemperatureCalibration values supported, in 0.1 °C.
    pub calibration: (i8, i8),
    /// Presets, with PRES.
    pub presets: Option<Presets>,
    /// Schedules, with MSCH.
    pub schedules: Option<Schedules>,
    /// MaxThermostatSuggestions, with TSUGGEST.
    pub max_suggestions: u8,
    /// The thing applies LocalTemperatureCalibration itself, so the
    /// LocalTemperature it reports is already the Calculated Local
    /// Temperature (App 4.3.11.1, 4.3.11.10). Writes pass on as
    /// [`Effect::Written`] and the thing reports the value it applied.
    pub calibrated_by_thing: bool,
}

impl Config {
    /// A heating and cooling thermostat with Auto, occupancy and the
    /// attributes' fallbacks.
    pub fn heat_cool() -> Self {
        Self {
            features: feature::HEAT | feature::COOL | feature::AUTO | feature::OCC,
            attributes: BTreeSet::new(),
            control_sequence: sequence::COOLING_AND_HEATING,
            system_mode: mode::AUTO,
            abs_heat: (700, 3000),
            abs_cool: (1600, 3200),
            deadband: 20,
            calibration: (-127, 127),
            presets: None,
            schedules: None,
            max_suggestions: 5,
            calibrated_by_thing: false,
        }
    }

    /// A heating-only thermostat.
    pub fn heating() -> Self {
        Self {
            features: feature::HEAT,
            control_sequence: sequence::HEATING_ONLY,
            system_mode: mode::HEAT,
            ..Self::heat_cool()
        }
    }
}

/// What the thing is to use: the SystemMode and the setpoints (absent
/// without their features).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThermostatEffect {
    /// SystemMode.
    pub system_mode: u8,
    /// OccupiedHeatingSetpoint.
    pub occupied_heating: Option<i16>,
    /// OccupiedCoolingSetpoint.
    pub occupied_cooling: Option<i16>,
    /// UnoccupiedHeatingSetpoint.
    pub unoccupied_heating: Option<i16>,
    /// UnoccupiedCoolingSetpoint.
    pub unoccupied_cooling: Option<i16>,
}

// ----- definitions ----------------------------------------------------------

const N: u16 = quality::NON_VOLATILE;
const FX: u16 = quality::FIXED;
const T: u16 = quality::ATOMIC;

static FEATURES: [FeatureDef; 10] = [
    FeatureDef {
        bit: 0,
        code: "HEAT",
        name: "Heating",
        conformance: "AUTO, O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "COOL",
        name: "Cooling",
        conformance: "AUTO, O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "OCC",
        name: "Occupancy",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "SB",
        name: "Setback",
        conformance: "D",
    },
    FeatureDef {
        bit: 5,
        code: "AUTO",
        name: "AutoMode",
        conformance: "O",
    },
    FeatureDef {
        bit: 6,
        code: "LTNE",
        name: "LocalTemperatureNotExposed",
        conformance: "O",
    },
    FeatureDef {
        bit: 7,
        code: "MSCH",
        name: "MatterScheduleConfiguration",
        conformance: "O",
    },
    FeatureDef {
        bit: 8,
        code: "PRES",
        name: "Presets",
        conformance: "O",
    },
    FeatureDef {
        bit: 9,
        code: "TEVT",
        name: "Events",
        conformance: crate::device_types::provisional("P, O", "O"),
    },
    FeatureDef {
        bit: 10,
        code: "TSUGGEST",
        name: "ThermostatSuggestions",
        conformance: "[PRES]",
    },
];

const fn ty(kind: Kind, nullable: bool, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable,
        constraint,
    }
}

const fn bit(b: u8, name: &'static str, conformance: &'static str) -> Bit {
    Bit {
        bit: b,
        width: 1,
        name,
        conformance,
    }
}

const fn list(entry: &'static DataType, c: Constraint) -> DataType {
    ty(Kind::List(entry), false, c)
}

static TEMPERATURE_X: DataType = t::TEMPERATURE.nullable();
static TEMPERATURE_DESC: DataType = t::TEMPERATURE.constrained(Constraint::Desc);
// SignedTemperature, UnsignedTemperature, TemperatureDifference (App
// 4.3.10.30 to 32).
static SIGNED_TEMPERATURE: DataType = ty(Kind::Int(1), false, Constraint::Range(-127, 127));
static DEADBAND: DataType = ty(Kind::Int(1), false, Constraint::Range(0, 127));
static UNSIGNED_TEMPERATURE: DataType = t::UINT8;
static TEMPERATURE_DIFFERENCE_X: DataType = ty(Kind::Int(2), true, Constraint::All);
static OCCUPANCY_BITS: [Bit; 1] = [bit(0, "Occupied", "M")];
static OCCUPANCY_MAP: DataType = ty(
    Kind::Bitmap {
        bytes: 1,
        bits: &OCCUPANCY_BITS,
    },
    false,
    Constraint::All,
);
static REMOTE_BITS: [Bit; 3] = [
    bit(0, "LocalTemperature", "M"),
    bit(1, "OutdoorTemperature", "OutdoorTemperature"),
    bit(2, "Occupancy", "OCC"),
];
static REMOTE_MAP: DataType = ty(
    Kind::Bitmap {
        bytes: 1,
        bits: &REMOTE_BITS,
    },
    false,
    Constraint::All,
);
static RELAY_BITS: [Bit; 7] = [
    bit(0, "Heat", "M"),
    bit(1, "Cool", "M"),
    bit(2, "Fan", "M"),
    bit(3, "HeatStage2", "M"),
    bit(4, "CoolStage2", "M"),
    bit(5, "FanStage2", "M"),
    bit(6, "FanStage3", "M"),
];
static RELAY_MAP: DataType = ty(
    Kind::Bitmap {
        bytes: 2,
        bits: &RELAY_BITS,
    },
    false,
    Constraint::Desc,
);
static AC_ERROR_BITS: [Bit; 5] = [
    bit(0, "CompressorFail", "M"),
    bit(1, "RoomSensorFail", "M"),
    bit(2, "OutdoorSensorFail", "M"),
    bit(3, "CoilSensorFail", "M"),
    bit(4, "FanFail", "M"),
];
static AC_ERROR_MAP: DataType = ty(
    Kind::Bitmap {
        bytes: 4,
        bits: &AC_ERROR_BITS,
    },
    false,
    Constraint::All,
);
static PRESET_FEATURE_BITS: [Bit; 2] = [bit(0, "Automatic", "M"), bit(1, "SupportsNames", "M")];
static PRESET_FEATURE_MAP: DataType = ty(
    Kind::Bitmap {
        bytes: 2,
        bits: &PRESET_FEATURE_BITS,
    },
    false,
    Constraint::All,
);
static SCHEDULE_FEATURE_BITS: [Bit; 4] = [
    bit(0, "SupportsPresets", "[PRES].b+"),
    bit(1, "SupportsSetpoints", "O.b+"),
    bit(2, "SupportsNames", "O"),
    bit(3, "SupportsOff", "O"),
];
static SCHEDULE_FEATURE_MAP: DataType = ty(
    Kind::Bitmap {
        bytes: 2,
        bits: &SCHEDULE_FEATURE_BITS,
    },
    false,
    Constraint::Desc,
);
static DAY_BITS: [Bit; 8] = [
    bit(0, "Sunday", "M"),
    bit(1, "Monday", "M"),
    bit(2, "Tuesday", "M"),
    bit(3, "Wednesday", "M"),
    bit(4, "Thursday", "M"),
    bit(5, "Friday", "M"),
    bit(6, "Saturday", "M"),
    bit(7, "Away", "M"),
];
static DAY_MAP: DataType = ty(
    Kind::Bitmap {
        bytes: 1,
        bits: &DAY_BITS,
    },
    false,
    Constraint::Desc,
);
static NOT_FOLLOWING_BITS: [Bit; 8] = [
    bit(0, "DemandResponseEvent", "M"),
    bit(1, "OngoingHold", "M"),
    bit(2, "Schedule", "M"),
    bit(3, "Occupancy", "M"),
    bit(4, "VacationMode", "M"),
    bit(5, "TimeOfUseCostSavings", "M"),
    bit(6, "PreCoolingOrPreHeating", "M"),
    bit(7, "ConflictingSuggestions", "M"),
];
static NOT_FOLLOWING_MAP: DataType = ty(
    Kind::Bitmap {
        bytes: 2,
        bits: &NOT_FOLLOWING_BITS,
    },
    true,
    Constraint::All,
);
static AC_CAPACITY_FORMAT_VALUES: [EnumValue; 1] = [ev(0, "BTUh", "O")];
static AC_CAPACITY_FORMAT: DataType = enum8(&AC_CAPACITY_FORMAT_VALUES);
static AC_COMPRESSOR_VALUES: [EnumValue; 4] = [
    ev(0, "Unknown", "O"),
    ev(1, "T1", "O"),
    ev(2, "T2", "O"),
    ev(3, "T3", "O"),
];
static AC_COMPRESSOR: DataType = enum8(&AC_COMPRESSOR_VALUES);
static AC_LOUVER_VALUES: [EnumValue; 5] = [
    ev(1, "Closed", "O"),
    ev(2, "Open", "O"),
    ev(3, "Quarter", "O"),
    ev(4, "Half", "O"),
    ev(5, "ThreeQuarters", "O"),
];
static AC_LOUVER: DataType = enum8(&AC_LOUVER_VALUES);
static AC_REFRIGERANT_VALUES: [EnumValue; 4] = [
    ev(0, "Unknown", "O"),
    ev(1, "R22", "O"),
    ev(2, "R410a", "O"),
    ev(3, "R407c", "O"),
];
static AC_REFRIGERANT: DataType = enum8(&AC_REFRIGERANT_VALUES);
static AC_TYPE_VALUES: [EnumValue; 5] = [
    ev(0, "Unknown", "O"),
    ev(1, "CoolingFixed", "O"),
    ev(2, "HeatPumpFixed", "O"),
    ev(3, "CoolingInverter", "O"),
    ev(4, "HeatPumpInverter", "O"),
];
static AC_TYPE: DataType = enum8(&AC_TYPE_VALUES);
// The values' conformance is checked by the command itself, which answers
// INVALID_COMMAND (App 4.3.12.1.1.1, 4.3.12.1.1.2).
static RAISE_LOWER_VALUES: [EnumValue; 3] =
    [ev(0, "Heat", "M"), ev(1, "Cool", "M"), ev(2, "Both", "M")];
static RAISE_LOWER: DataType = enum8(&RAISE_LOWER_VALUES);
static SEQUENCE_VALUES: [EnumValue; 6] = [
    ev(0, "CoolingOnly", "[COOL]"),
    ev(1, "CoolingWithReheat", "[COOL]"),
    ev(2, "HeatingOnly", "[HEAT]"),
    ev(3, "HeatingWithReheat", "[HEAT]"),
    ev(4, "CoolingAndHeating", "[HEAT & COOL]"),
    ev(5, "CoolingAndHeatingWithReheat", "[HEAT & COOL]"),
];
static SEQUENCE: DataType = enum8(&SEQUENCE_VALUES);
static SCENARIO_VALUES: [EnumValue; 7] = [
    ev(1, "Occupied", "M"),
    ev(2, "Unoccupied", "M"),
    ev(3, "Sleep", "M"),
    ev(4, "Wake", "M"),
    ev(5, "Vacation", "M"),
    ev(6, "GoingToSleep", "M"),
    ev(254, "UserDefined", "M"),
];
static SCENARIO: DataType = enum8(&SCENARIO_VALUES);
static SOURCE_VALUES: [EnumValue; 3] = [
    ev(0, "Manual", "O"),
    ev(1, "Schedule", "[MSCH]"),
    ev(2, "External", "O"),
];
static SOURCE: DataType = enum8(&SOURCE_VALUES);
static SYSTEM_MODE_VALUES: [EnumValue; 9] = [
    ev(0, "Off", "O"),
    ev(1, "Auto", "AUTO"),
    ev(3, "Cool", "[COOL]"),
    ev(4, "Heat", "[HEAT]"),
    ev(5, "EmergencyHeat", "[HEAT]"),
    ev(6, "Precooling", "[COOL]"),
    ev(7, "FanOnly", "O"),
    ev(8, "Dry", "O"),
    ev(9, "Sleep", "O"),
];
static SYSTEM_MODE_DESC: DataType = enum8(&SYSTEM_MODE_VALUES).constrained(Constraint::Desc);
static RUNNING_MODE_VALUES: [EnumValue; 3] = [
    ev(0, "Off", "O"),
    ev(3, "Cool", "[COOL]"),
    ev(4, "Heat", "[HEAT]"),
];
static RUNNING_MODE: DataType = enum8(&RUNNING_MODE_VALUES);
static HOLD_VALUES: [EnumValue; 2] = [ev(0, "SetpointHoldOff", "M"), ev(1, "SetpointHoldOn", "M")];
static HOLD: DataType = enum8(&HOLD_VALUES);
static HOLD_DURATION: DataType = ty(Kind::UInt(2), true, Constraint::Max(1440));
static HANDLE: DataType = octstr(Constraint::Max(16));
static HANDLE_X: DataType = octstr(Constraint::Max(16)).nullable();
static NAME_X: DataType = string(64).nullable();
static NAME: DataType = string(64);
static BOOL_X: DataType = t::BOOL.nullable();
static EPOCH_S_X: DataType = t::EPOCH_S.nullable();
static U8_MIN1: DataType = ty(Kind::UInt(1), false, Constraint::Min(1));
static U8_MIN1_X: DataType = ty(Kind::UInt(1), true, Constraint::Min(1));
static U8_MIN5: DataType = ty(Kind::UInt(1), false, Constraint::Min(5));
static U16_1439: DataType = ty(Kind::UInt(2), false, Constraint::Max(1439));

static PRESET_FIELDS: [Field; 6] = [
    f(0, "PresetHandle", &HANDLE_X, "M"),
    f(1, "PresetScenario", &SCENARIO, "M"),
    f(2, "Name", &NAME_X, "O"),
    f(3, "CoolingSetpoint", &TEMPERATURE_DESC, "COOL"),
    f(4, "HeatingSetpoint", &TEMPERATURE_DESC, "HEAT"),
    f(5, "BuiltIn", &BOOL_X, "M"),
];
static PRESET: DataType = ty(
    Kind::Struct(&StructDef {
        name: "PresetStruct",
        fields: &PRESET_FIELDS,
        fabric_scoped: false,
    }),
    false,
    Constraint::All,
);
static PRESET_TYPE_FIELDS: [Field; 3] = [
    f(0, "PresetScenario", &SCENARIO, "M"),
    f(1, "NumberOfPresets", &t::UINT8, "M"),
    f(2, "PresetTypeFeatures", &PRESET_FEATURE_MAP, "M"),
];
static PRESET_TYPE: DataType = ty(
    Kind::Struct(&StructDef {
        name: "PresetTypeStruct",
        fields: &PRESET_TYPE_FIELDS,
        fabric_scoped: false,
    }),
    false,
    Constraint::All,
);
static TRANSITION_FIELDS: [Field; 6] = [
    f(0, "DayOfWeek", &DAY_MAP, "M"),
    f(1, "TransitionTime", &U16_1439, "M"),
    f(2, "PresetHandle", &HANDLE, "[PRES]"),
    f(3, "SystemMode", &SYSTEM_MODE_DESC, "O"),
    f(4, "CoolingSetpoint", &TEMPERATURE_DESC, "[COOL]"),
    f(5, "HeatingSetpoint", &TEMPERATURE_DESC, "[HEAT]"),
];
static TRANSITION: DataType = ty(
    Kind::Struct(&StructDef {
        name: "ScheduleTransitionStruct",
        fields: &TRANSITION_FIELDS,
        fabric_scoped: false,
    }),
    false,
    Constraint::All,
);
static TRANSITIONS: DataType = list(&TRANSITION, Constraint::Min(1));
static SCHEDULE_FIELDS: [Field; 6] = [
    f(0, "ScheduleHandle", &HANDLE_X, "M"),
    f(1, "SystemMode", &SYSTEM_MODE_DESC, "M"),
    f(2, "Name", &NAME, "O"),
    f(3, "PresetHandle", &HANDLE, "O"),
    f(4, "Transitions", &TRANSITIONS, "M"),
    f(5, "BuiltIn", &BOOL_X, "M"),
];
static SCHEDULE: DataType = ty(
    Kind::Struct(&StructDef {
        name: "ScheduleStruct",
        fields: &SCHEDULE_FIELDS,
        fabric_scoped: false,
    }),
    false,
    Constraint::All,
);
static SCHEDULE_TYPE_FIELDS: [Field; 3] = [
    f(0, "SystemMode", &SYSTEM_MODE_DESC, "M"),
    f(1, "NumberOfSchedules", &t::UINT8, "M"),
    f(2, "ScheduleTypeFeatures", &SCHEDULE_FEATURE_MAP, "M"),
];
static SCHEDULE_TYPE: DataType = ty(
    Kind::Struct(&StructDef {
        name: "ScheduleTypeStruct",
        fields: &SCHEDULE_TYPE_FIELDS,
        fabric_scoped: false,
    }),
    false,
    Constraint::All,
);
static SUGGESTION_FIELDS: [Field; 4] = [
    f(0, "UniqueID", &t::UINT8, "M"),
    f(1, "PresetHandle", &HANDLE, "M"),
    f(2, "EffectiveTime", &t::EPOCH_S, "M"),
    f(3, "ExpirationTime", &t::EPOCH_S, "M"),
];
static SUGGESTION_DEF: StructDef = StructDef {
    name: "ThermostatSuggestionStruct",
    fields: &SUGGESTION_FIELDS,
    fabric_scoped: false,
};
static SUGGESTION: DataType = ty(Kind::Struct(&SUGGESTION_DEF), false, Constraint::All);
static SUGGESTION_X: DataType = ty(Kind::Struct(&SUGGESTION_DEF), true, Constraint::All);
static PRESET_TYPES: DataType = list(&PRESET_TYPE, Constraint::Range(1, 7));
static SCHEDULE_TYPES: DataType = list(&SCHEDULE_TYPE, Constraint::Range(1, 3));
static PRESETS: DataType = list(&PRESET, Constraint::Desc);
static SCHEDULES: DataType = list(&SCHEDULE, Constraint::Desc);
static SUGGESTIONS: DataType = list(&SUGGESTION, Constraint::Desc);

const fn rw_vm(
    id: u32,
    name: &'static str,
    ty: &'static DataType,
    conformance: &'static str,
) -> AttributeDef {
    AttributeDef::rw(id, name, ty, conformance)
        .access(Some(Privilege::View), Some(Privilege::Manage))
}

static ATTRIBUTES: [AttributeDef; 51] = [
    AttributeDef::ro(
        attr::LOCAL_TEMPERATURE,
        "LocalTemperature",
        &TEMPERATURE_X,
        "M",
    ),
    AttributeDef::ro(
        attr::OUTDOOR_TEMPERATURE,
        "OutdoorTemperature",
        &TEMPERATURE_X,
        "O",
    ),
    AttributeDef::ro(attr::OCCUPANCY, "Occupancy", &OCCUPANCY_MAP, "OCC"),
    AttributeDef::ro(
        attr::ABS_MIN_HEAT_SETPOINT_LIMIT,
        "AbsMinHeatSetpointLimit",
        &TEMPERATURE_DESC,
        "[HEAT]",
    )
    .q(FX),
    AttributeDef::ro(
        attr::ABS_MAX_HEAT_SETPOINT_LIMIT,
        "AbsMaxHeatSetpointLimit",
        &TEMPERATURE_DESC,
        "[HEAT]",
    )
    .q(FX),
    AttributeDef::ro(
        attr::ABS_MIN_COOL_SETPOINT_LIMIT,
        "AbsMinCoolSetpointLimit",
        &TEMPERATURE_DESC,
        "[COOL]",
    )
    .q(FX),
    AttributeDef::ro(
        attr::ABS_MAX_COOL_SETPOINT_LIMIT,
        "AbsMaxCoolSetpointLimit",
        &TEMPERATURE_DESC,
        "[COOL]",
    )
    .q(FX),
    rw_vm(
        attr::LOCAL_TEMPERATURE_CALIBRATION,
        "LocalTemperatureCalibration",
        &SIGNED_TEMPERATURE,
        "[!LTNE]",
    )
    .q(N),
    AttributeDef::rw(
        attr::OCCUPIED_COOLING_SETPOINT,
        "OccupiedCoolingSetpoint",
        &TEMPERATURE_DESC,
        "COOL",
    )
    .q(N),
    AttributeDef::rw(
        attr::OCCUPIED_HEATING_SETPOINT,
        "OccupiedHeatingSetpoint",
        &TEMPERATURE_DESC,
        "HEAT",
    )
    .q(N),
    AttributeDef::rw(
        attr::UNOCCUPIED_COOLING_SETPOINT,
        "UnoccupiedCoolingSetpoint",
        &TEMPERATURE_DESC,
        "COOL & OCC",
    )
    .q(N),
    AttributeDef::rw(
        attr::UNOCCUPIED_HEATING_SETPOINT,
        "UnoccupiedHeatingSetpoint",
        &TEMPERATURE_DESC,
        "HEAT & OCC",
    )
    .q(N),
    rw_vm(
        attr::MIN_HEAT_SETPOINT_LIMIT,
        "MinHeatSetpointLimit",
        &TEMPERATURE_DESC,
        "[HEAT]",
    )
    .q(N),
    rw_vm(
        attr::MAX_HEAT_SETPOINT_LIMIT,
        "MaxHeatSetpointLimit",
        &TEMPERATURE_DESC,
        "[HEAT]",
    )
    .q(N),
    rw_vm(
        attr::MIN_COOL_SETPOINT_LIMIT,
        "MinCoolSetpointLimit",
        &TEMPERATURE_DESC,
        "[COOL]",
    )
    .q(N),
    rw_vm(
        attr::MAX_COOL_SETPOINT_LIMIT,
        "MaxCoolSetpointLimit",
        &TEMPERATURE_DESC,
        "[COOL]",
    )
    .q(N),
    AttributeDef {
        write_optional: true,
        ..rw_vm(
            attr::MIN_SETPOINT_DEAD_BAND,
            "MinSetpointDeadBand",
            &DEADBAND,
            "AUTO",
        )
        .q(N)
    },
    rw_vm(attr::REMOTE_SENSING, "RemoteSensing", &REMOTE_MAP, "O").q(N),
    rw_vm(
        attr::CONTROL_SEQUENCE_OF_OPERATION,
        "ControlSequenceOfOperation",
        &SEQUENCE,
        "M",
    )
    .q(N),
    rw_vm(attr::SYSTEM_MODE, "SystemMode", &SYSTEM_MODE_DESC, "M").q(N),
    AttributeDef::ro(
        attr::THERMOSTAT_RUNNING_MODE,
        "ThermostatRunningMode",
        &RUNNING_MODE,
        "TEVT & AUTO, [AUTO]",
    ),
    rw_vm(
        attr::TEMPERATURE_SETPOINT_HOLD,
        "TemperatureSetpointHold",
        &HOLD,
        "O",
    )
    .q(N),
    rw_vm(
        attr::TEMPERATURE_SETPOINT_HOLD_DURATION,
        "TemperatureSetpointHoldDuration",
        &HOLD_DURATION,
        "O",
    )
    .q(N),
    AttributeDef::ro(
        attr::THERMOSTAT_RUNNING_STATE,
        "ThermostatRunningState",
        &RELAY_MAP,
        "O",
    ),
    AttributeDef::ro(
        attr::SETPOINT_CHANGE_SOURCE,
        "SetpointChangeSource",
        &SOURCE,
        "O",
    ),
    AttributeDef::ro(
        attr::SETPOINT_CHANGE_AMOUNT,
        "SetpointChangeAmount",
        &TEMPERATURE_DIFFERENCE_X,
        "O",
    ),
    AttributeDef::ro(
        attr::SETPOINT_CHANGE_SOURCE_TIMESTAMP,
        "SetpointChangeSourceTimestamp",
        &t::EPOCH_S,
        "O",
    ),
    rw_vm(
        attr::EMERGENCY_HEAT_DELTA,
        "EmergencyHeatDelta",
        &UNSIGNED_TEMPERATURE,
        "O",
    )
    .q(N),
    rw_vm(attr::AC_TYPE, "ACType", &AC_TYPE, "O").q(N),
    rw_vm(attr::AC_CAPACITY, "ACCapacity", &t::UINT16, "O").q(N),
    rw_vm(
        attr::AC_REFRIGERANT_TYPE,
        "ACRefrigerantType",
        &AC_REFRIGERANT,
        "O",
    )
    .q(N),
    rw_vm(
        attr::AC_COMPRESSOR_TYPE,
        "ACCompressorType",
        &AC_COMPRESSOR,
        "O",
    )
    .q(N),
    rw_vm(attr::AC_ERROR_CODE, "ACErrorCode", &AC_ERROR_MAP, "O"),
    rw_vm(
        attr::AC_LOUVER_POSITION,
        "ACLouverPosition",
        &AC_LOUVER,
        "O",
    )
    .q(N),
    AttributeDef::ro(
        attr::AC_COIL_TEMPERATURE,
        "ACCoilTemperature",
        &TEMPERATURE_X,
        "O",
    ),
    rw_vm(
        attr::AC_CAPACITY_FORMAT,
        "ACCapacityFormat",
        &AC_CAPACITY_FORMAT,
        "O",
    )
    .q(N),
    AttributeDef::ro(attr::PRESET_TYPES, "PresetTypes", &PRESET_TYPES, "PRES").q(FX),
    AttributeDef::ro(
        attr::SCHEDULE_TYPES,
        "ScheduleTypes",
        &SCHEDULE_TYPES,
        "MSCH",
    )
    .q(FX),
    AttributeDef::ro(attr::NUMBER_OF_PRESETS, "NumberOfPresets", &U8_MIN1, "PRES").q(FX),
    AttributeDef::ro(
        attr::NUMBER_OF_SCHEDULES,
        "NumberOfSchedules",
        &U8_MIN1,
        "MSCH",
    )
    .q(FX),
    AttributeDef::ro(
        attr::NUMBER_OF_SCHEDULE_TRANSITIONS,
        "NumberOfScheduleTransitions",
        &U8_MIN1,
        "MSCH",
    )
    .q(FX),
    AttributeDef::ro(
        attr::NUMBER_OF_SCHEDULE_TRANSITION_PER_DAY,
        "NumberOfScheduleTransitionPerDay",
        &U8_MIN1_X,
        "MSCH",
    )
    .q(FX),
    AttributeDef::ro(
        attr::ACTIVE_PRESET_HANDLE,
        "ActivePresetHandle",
        &HANDLE_X,
        "PRES",
    )
    .q(N),
    AttributeDef::ro(
        attr::ACTIVE_SCHEDULE_HANDLE,
        "ActiveScheduleHandle",
        &HANDLE_X,
        "MSCH",
    )
    .q(N),
    rw_vm(attr::PRESETS, "Presets", &PRESETS, "PRES").q(N | T),
    rw_vm(attr::SCHEDULES, "Schedules", &SCHEDULES, "MSCH").q(N | T),
    AttributeDef::ro(
        attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP,
        "SetpointHoldExpiryTimestamp",
        &EPOCH_S_X,
        "O",
    ),
    AttributeDef::ro(
        attr::MAX_THERMOSTAT_SUGGESTIONS,
        "MaxThermostatSuggestions",
        &U8_MIN5,
        "TSUGGEST",
    )
    .q(FX),
    AttributeDef::ro(
        attr::THERMOSTAT_SUGGESTIONS,
        "ThermostatSuggestions",
        &SUGGESTIONS,
        "TSUGGEST",
    )
    .q(N),
    AttributeDef::ro(
        attr::CURRENT_THERMOSTAT_SUGGESTION,
        "CurrentThermostatSuggestion",
        &SUGGESTION_X,
        "TSUGGEST",
    ),
    AttributeDef::ro(
        attr::THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON,
        "ThermostatSuggestionNotFollowingReason",
        &NOT_FOLLOWING_MAP,
        "TSUGGEST",
    ),
];

static RAISE_LOWER_FIELDS: [Field; 2] = [
    f(0, "Mode", &RAISE_LOWER, "M"),
    f(1, "Amount", &t::INT8, "M"),
];
static SET_SCHEDULE_FIELDS: [Field; 1] = [f(0, "ScheduleHandle", &HANDLE, "M")];
static SET_PRESET_FIELDS: [Field; 1] = [f(0, "PresetHandle", &HANDLE_X, "M")];
static EXPIRATION: DataType = ty(Kind::UInt(2), false, Constraint::Range(30, 1440));
static ADD_SUGGESTION_FIELDS: [Field; 3] = [
    f(0, "PresetHandle", &HANDLE, "M"),
    f(1, "EffectiveTime", &EPOCH_S_X, "M"),
    f(2, "ExpirationInMinutes", &EXPIRATION, "M"),
];
static UNIQUE_ID_FIELDS: [Field; 1] = [f(0, "UniqueID", &t::UINT8, "M")];

static COMMANDS: [CommandDef; 8] = [
    CommandDef::request(
        cmd::SETPOINT_RAISE_LOWER,
        "SetpointRaiseLower",
        Response::Status,
        &RAISE_LOWER_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::SET_ACTIVE_SCHEDULE_REQUEST,
        "SetActiveScheduleRequest",
        Response::Status,
        &SET_SCHEDULE_FIELDS,
        "MSCH",
    ),
    CommandDef::request(
        cmd::SET_ACTIVE_PRESET_REQUEST,
        "SetActivePresetRequest",
        Response::Status,
        &SET_PRESET_FIELDS,
        "PRES",
    ),
    CommandDef::request(
        cmd::ADD_THERMOSTAT_SUGGESTION,
        "AddThermostatSuggestion",
        Response::Command(cmd::ADD_THERMOSTAT_SUGGESTION_RESPONSE),
        &ADD_SUGGESTION_FIELDS,
        "TSUGGEST",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::ADD_THERMOSTAT_SUGGESTION_RESPONSE,
        "AddThermostatSuggestionResponse",
        &UNIQUE_ID_FIELDS,
        "TSUGGEST",
    ),
    CommandDef::request(
        cmd::REMOVE_THERMOSTAT_SUGGESTION,
        "RemoveThermostatSuggestion",
        Response::Status,
        &UNIQUE_ID_FIELDS,
        "TSUGGEST",
    )
    .privilege(Privilege::Manage),
    // Core 7.13.7, 7.13.8: with the Atomic attributes Presets and
    // Schedules.
    atomic::request_def("PRES | MSCH"),
    atomic::response_def("PRES | MSCH"),
];

#[cfg(feature = "provisional")]
static SYSTEM_MODE_FIELDS: [Field; 2] = [
    f(0, "PreviousSystemMode", &SYSTEM_MODE_DESC, "O"),
    f(1, "CurrentSystemMode", &SYSTEM_MODE_DESC, "M"),
];
#[cfg(feature = "provisional")]
static LOCAL_TEMPERATURE_FIELDS: [Field; 1] =
    [f(0, "CurrentLocalTemperature", &TEMPERATURE_X, "M")];
#[cfg(feature = "provisional")]
static OCCUPANCY_FIELDS: [Field; 2] = [
    f(0, "PreviousOccupancy", &OCCUPANCY_MAP, "O"),
    f(1, "CurrentOccupancy", &OCCUPANCY_MAP, "M"),
];
#[cfg(feature = "provisional")]
static SETPOINT_FIELDS: [Field; 4] = [
    f(0, "SystemMode", &SYSTEM_MODE_DESC, "M"),
    f(1, "Occupancy", &OCCUPANCY_MAP, "OCC"),
    f(2, "PreviousSetpoint", &t::TEMPERATURE, "O"),
    f(3, "CurrentSetpoint", &t::TEMPERATURE, "M"),
];
#[cfg(feature = "provisional")]
static RUNNING_MODE_FIELDS: [Field; 2] = [
    f(0, "PreviousRunningMode", &RUNNING_MODE, "O"),
    f(1, "CurrentRunningMode", &RUNNING_MODE, "M"),
];
#[cfg(feature = "provisional")]
static RUNNING_STATE_FIELDS: [Field; 2] = [
    f(0, "PreviousRunningState", &RELAY_MAP, "O"),
    f(1, "CurrentRunningState", &RELAY_MAP, "M"),
];
#[cfg(feature = "provisional")]
static PRESET_CHANGE_FIELDS: [Field; 2] = [
    f(0, "PreviousPresetHandle", &HANDLE_X, "O"),
    f(1, "CurrentPresetHandle", &HANDLE_X, "M"),
];
#[cfg(feature = "provisional")]
static SCHEDULE_CHANGE_FIELDS: [Field; 2] = [
    f(0, "PreviousScheduleHandle", &HANDLE_X, "O"),
    f(1, "CurrentScheduleHandle", &HANDLE_X, "M"),
];
#[cfg(feature = "provisional")]
static EVENTS: [weft_im::model::cluster::EventDef; 8] = {
    use super::thermostat_events::event as e;
    use crate::clusters::basic_information::event_def;
    use weft_im::ib::Priority::Info;
    [
        event_def(
            e::SYSTEM_MODE_CHANGE,
            "SystemModeChange",
            Info,
            &SYSTEM_MODE_FIELDS,
            "TEVT",
        ),
        event_def(
            e::LOCAL_TEMPERATURE_CHANGE,
            "LocalTemperatureChange",
            Info,
            &LOCAL_TEMPERATURE_FIELDS,
            "TEVT & !LTNE",
        ),
        event_def(
            e::OCCUPANCY_CHANGE,
            "OccupancyChange",
            Info,
            &OCCUPANCY_FIELDS,
            "TEVT & OCC",
        ),
        event_def(
            e::SETPOINT_CHANGE,
            "SetpointChange",
            Info,
            &SETPOINT_FIELDS,
            "TEVT",
        ),
        event_def(
            e::RUNNING_STATE_CHANGE,
            "RunningStateChange",
            Info,
            &RUNNING_STATE_FIELDS,
            "TEVT",
        ),
        event_def(
            e::RUNNING_MODE_CHANGE,
            "RunningModeChange",
            Info,
            &RUNNING_MODE_FIELDS,
            "TEVT & AUTO",
        ),
        event_def(
            e::ACTIVE_SCHEDULE_CHANGE,
            "ActiveScheduleChange",
            Info,
            &SCHEDULE_CHANGE_FIELDS,
            "TEVT & MSCH",
        ),
        event_def(
            e::ACTIVE_PRESET_CHANGE,
            "ActivePresetChange",
            Info,
            &PRESET_CHANGE_FIELDS,
            "TEVT & PRES",
        ),
    ]
};
#[cfg(not(feature = "provisional"))]
static EVENTS: [weft_im::model::cluster::EventDef; 0] = [];

/// The cluster definition (App 4.3). The Events feature (TEVT) and its
/// events are provisional: offered with the `provisional` cargo feature
/// only.
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Thermostat",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The optional attributes a thermostat may have. PICoolingDemand, PIHeatingDemand and
/// HVACSystemTypeConfiguration (0x0007 to 0x0009) are deprecated (D), so
/// not among them.
const OPTIONAL: [u32; 26] = [
    attr::OUTDOOR_TEMPERATURE,
    attr::ABS_MIN_HEAT_SETPOINT_LIMIT,
    attr::ABS_MAX_HEAT_SETPOINT_LIMIT,
    attr::ABS_MIN_COOL_SETPOINT_LIMIT,
    attr::ABS_MAX_COOL_SETPOINT_LIMIT,
    attr::LOCAL_TEMPERATURE_CALIBRATION,
    attr::MIN_HEAT_SETPOINT_LIMIT,
    attr::MAX_HEAT_SETPOINT_LIMIT,
    attr::MIN_COOL_SETPOINT_LIMIT,
    attr::MAX_COOL_SETPOINT_LIMIT,
    attr::REMOTE_SENSING,
    attr::THERMOSTAT_RUNNING_MODE,
    attr::TEMPERATURE_SETPOINT_HOLD,
    attr::TEMPERATURE_SETPOINT_HOLD_DURATION,
    attr::THERMOSTAT_RUNNING_STATE,
    attr::SETPOINT_CHANGE_SOURCE,
    attr::SETPOINT_CHANGE_AMOUNT,
    attr::SETPOINT_CHANGE_SOURCE_TIMESTAMP,
    attr::EMERGENCY_HEAT_DELTA,
    attr::AC_TYPE,
    attr::AC_CAPACITY,
    attr::AC_REFRIGERANT_TYPE,
    attr::AC_COMPRESSOR_TYPE,
    attr::AC_ERROR_CODE,
    attr::AC_LOUVER_POSITION,
    attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP,
];
// ACCoilTemperature and ACCapacityFormat are optional too.
const OPTIONAL_AC: [u32; 2] = [attr::AC_COIL_TEMPERATURE, attr::AC_CAPACITY_FORMAT];

// ----- state ----------------------------------------------------------------

/// A suggestion (ThermostatSuggestionStruct, App 4.3.10.29).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Suggestion {
    id: u8,
    preset: Vec<u8>,
    effective: u32,
    expiration: u32,
}

/// The four setpoints and four user limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Setpoints {
    occ_heat: i16,
    occ_cool: i16,
    unocc_heat: i16,
    unocc_cool: i16,
    min_heat: i16,
    max_heat: i16,
    min_cool: i16,
    max_cool: i16,
}

/// Which setpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    OccHeat,
    OccCool,
    UnoccHeat,
    UnoccCool,
}

impl Which {
    fn heating(self) -> bool {
        matches!(self, Self::OccHeat | Self::UnoccHeat)
    }
    fn of(attribute: u32) -> Option<Self> {
        Some(match attribute {
            attr::OCCUPIED_HEATING_SETPOINT => Self::OccHeat,
            attr::OCCUPIED_COOLING_SETPOINT => Self::OccCool,
            attr::UNOCCUPIED_HEATING_SETPOINT => Self::UnoccHeat,
            attr::UNOCCUPIED_COOLING_SETPOINT => Self::UnoccCool,
            _ => return None,
        })
    }
    /// The other setpoint of the same occupancy.
    fn partner(self) -> Self {
        match self {
            Self::OccHeat => Self::OccCool,
            Self::OccCool => Self::OccHeat,
            Self::UnoccHeat => Self::UnoccCool,
            Self::UnoccCool => Self::UnoccHeat,
        }
    }
}

impl Setpoints {
    fn get(&self, w: Which) -> i16 {
        match w {
            Which::OccHeat => self.occ_heat,
            Which::OccCool => self.occ_cool,
            Which::UnoccHeat => self.unocc_heat,
            Which::UnoccCool => self.unocc_cool,
        }
    }
    fn set(&mut self, w: Which, v: i16) {
        match w {
            Which::OccHeat => self.occ_heat = v,
            Which::OccCool => self.occ_cool = v,
            Which::UnoccHeat => self.unocc_heat = v,
            Which::UnoccCool => self.unocc_cool = v,
        }
    }
    fn limits(&self, w: Which) -> (i16, i16) {
        if w.heating() {
            (self.min_heat, self.max_heat)
        } else {
            (self.min_cool, self.max_cool)
        }
    }
}

/// The cluster's state apart from its Atomic Write States.
#[derive(Clone)]
pub(crate) struct State {
    config: Config,
    measured: Option<i16>,
    outdoor: Option<i16>,
    occupied: bool,
    sp: Setpoints,
    calibration: i8,
    remote_sensing: u8,
    system_mode: u8,
    running_mode: u8,
    running_state: u16,
    hold: u8,
    hold_duration: Option<u16>,
    hold_expiry: Option<u32>,
    /// When the hold ends, in System Time.
    hold_until: Option<u64>,
    change_source: u8,
    change_amount: Option<i16>,
    change_timestamp: u32,
    emergency_heat_delta: u8,
    /// SystemMode is EmergencyHeat by EmergencyHeatDelta, from Heat.
    emergency: bool,
    ac: [u64; 7],
    ac_coil: Option<i16>,
    presets: Vec<Preset>,
    schedules: Vec<Schedule>,
    active_preset: Option<Vec<u8>>,
    active_schedule: Option<Vec<u8>>,
    /// The next handle to generate; handles are never reused (App
    /// 4.3.10.23.1, 4.3.10.26.1).
    next_handle: u64,
    suggestions: Vec<Suggestion>,
    current: Option<u8>,
    not_following: Option<u16>,
    next_unique: u8,
    suggestion_due: Option<u64>,
    /// The transition of the active schedule applied last.
    applied: Option<(Vec<u8>, usize)>,
    schedule_due: Option<u64>,
    clock: Option<WallClock>,
    now: u64,
}

/// The Thermostat cluster of an endpoint.
#[derive(Clone)]
pub(crate) struct Thermostat {
    states: atomic::States,
    s: State,
    /// What the Events feature's events were last generated from.
    #[cfg(feature = "provisional")]
    events: super::thermostat_events::Events,
}

/// What a change was made by, for SetpointChangeSource.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Client,
    Schedule,
    Thing,
    Node,
}

fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Signed(n) => Some(*n),
        Value::Unsigned(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

fn temp(v: &Value) -> Option<i16> {
    int(v).and_then(|n| i16::try_from(n).ok())
}

fn opt_temp(v: Option<i16>) -> Value {
    v.map_or(Value::Null, |n| Value::Signed(n.into()))
}

fn bytes_or_null(b: &Option<Vec<u8>>) -> Value {
    b.as_ref().map_or(Value::Null, |b| Value::Bytes(b.clone()))
}

fn items(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

fn field_bytes(v: &Value, tag: u8) -> Option<Option<Vec<u8>>> {
    match crate::fields::get(v, tag) {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::Bytes(b)) => Some(Some(b.clone())),
        Some(_) => None,
    }
}

impl Preset {
    fn encode(&self) -> Value {
        let mut v = vec![
            ctx(0, bytes_or_null(&self.handle)),
            ctx(1, Value::Unsigned(self.scenario.into())),
            ctx(
                2,
                self.name
                    .as_ref()
                    .map_or(Value::Null, |n| Value::Utf8(n.clone())),
            ),
        ];
        if let Some(c) = self.cooling {
            v.push(ctx(3, Value::Signed(c.into())));
        }
        if let Some(h) = self.heating {
            v.push(ctx(4, Value::Signed(h.into())));
        }
        v.push(ctx(5, Value::Bool(self.built_in)));
        Value::Structure(v)
    }

    /// A preset as written; `None` for BuiltIn when null.
    fn decode(v: &Value) -> Option<(Self, Option<bool>)> {
        let handle = field_bytes(v, 0)?;
        let scenario = u8::try_from(crate::fields::uint(v, 1)?).ok()?;
        let name = match crate::fields::get(v, 2) {
            None | Some(Value::Null) => None,
            Some(Value::Utf8(s)) => Some(s.clone()),
            Some(_) => return None,
        };
        let cooling = crate::fields::get(v, 3).and_then(temp);
        let heating = crate::fields::get(v, 4).and_then(temp);
        let built_in = match crate::fields::get(v, 5) {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        };
        Some((
            Self {
                handle,
                scenario,
                name,
                cooling,
                heating,
                built_in: built_in.unwrap_or(false),
            },
            built_in,
        ))
    }
}

impl Transition {
    fn encode(&self) -> Value {
        let mut v = vec![
            ctx(0, Value::Unsigned(self.days.into())),
            ctx(1, Value::Unsigned(self.time.into())),
        ];
        if let Some(p) = &self.preset {
            v.push(ctx(2, Value::Bytes(p.clone())));
        }
        if let Some(m) = self.system_mode {
            v.push(ctx(3, Value::Unsigned(m.into())));
        }
        if let Some(c) = self.cooling {
            v.push(ctx(4, Value::Signed(c.into())));
        }
        if let Some(h) = self.heating {
            v.push(ctx(5, Value::Signed(h.into())));
        }
        Value::Structure(v)
    }

    fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            days: u8::try_from(crate::fields::uint(v, 0)?).ok()?,
            time: u16::try_from(crate::fields::uint(v, 1)?).ok()?,
            preset: crate::fields::bytes(v, 2).map(<[u8]>::to_vec),
            system_mode: crate::fields::uint(v, 3).and_then(|n| u8::try_from(n).ok()),
            cooling: crate::fields::get(v, 4).and_then(temp),
            heating: crate::fields::get(v, 5).and_then(temp),
        })
    }
}

impl Schedule {
    fn encode(&self) -> Value {
        let mut v = vec![
            ctx(0, bytes_or_null(&self.handle)),
            ctx(1, Value::Unsigned(self.system_mode.into())),
        ];
        if let Some(n) = &self.name {
            v.push(ctx(2, Value::Utf8(n.clone())));
        }
        if let Some(p) = &self.preset {
            v.push(ctx(3, Value::Bytes(p.clone())));
        }
        v.push(ctx(
            4,
            items(self.transitions.iter().map(Transition::encode).collect()),
        ));
        v.push(ctx(5, Value::Bool(self.built_in)));
        Value::Structure(v)
    }

    fn decode(v: &Value) -> Option<(Self, Option<bool>)> {
        let Some(Value::Array(ts)) = crate::fields::get(v, 4) else {
            return None;
        };
        let transitions = ts
            .iter()
            .map(|e| Transition::decode(&e.value))
            .collect::<Option<Vec<_>>>()?;
        let built_in = match crate::fields::get(v, 5) {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        };
        Some((
            Self {
                handle: field_bytes(v, 0)?,
                system_mode: u8::try_from(crate::fields::uint(v, 1)?).ok()?,
                name: crate::fields::string(v, 2).map(str::to_string),
                preset: crate::fields::bytes(v, 3).map(<[u8]>::to_vec),
                transitions,
                built_in: built_in.unwrap_or(false),
            },
            built_in,
        ))
    }
}

impl Suggestion {
    fn encode(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.id.into())),
            ctx(1, Value::Bytes(self.preset.clone())),
            ctx(2, Value::Unsigned(self.effective.into())),
            ctx(3, Value::Unsigned(self.expiration.into())),
        ])
    }

    fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            id: u8::try_from(crate::fields::uint(v, 0)?).ok()?,
            preset: crate::fields::bytes(v, 1)?.to_vec(),
            effective: u32::try_from(crate::fields::uint(v, 2)?).ok()?,
            expiration: u32::try_from(crate::fields::uint(v, 3)?).ok()?,
        })
    }
}

fn list_of<T>(v: &Value, decode: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
    match v {
        Value::Array(m) => m.iter().map(|e| decode(&e.value)).collect(),
        _ => None,
    }
}

/// Day of the week of a ScheduleDayOfWeekBitmap bit, Sunday 0.
fn day_bit(day: u8) -> u8 {
    1 << (day % 7)
}

impl State {
    fn new(config: Config) -> Self {
        let (min_heat, max_heat) = config.abs_heat;
        let (min_cool, max_cool) = config.abs_cool;
        let presets = config
            .presets
            .as_ref()
            .map(|p| p.presets.clone())
            .unwrap_or_default();
        let schedules = config
            .schedules
            .as_ref()
            .map(|s| s.schedules.clone())
            .unwrap_or_default();
        Self {
            measured: None,
            outdoor: None,
            occupied: true,
            sp: Setpoints {
                occ_heat: 2000.clamp(min_heat, max_heat),
                occ_cool: 2600.clamp(min_cool, max_cool),
                unocc_heat: 2000.clamp(min_heat, max_heat),
                unocc_cool: 2600.clamp(min_cool, max_cool),
                min_heat,
                max_heat,
                min_cool,
                max_cool,
            },
            calibration: 0,
            remote_sensing: 0,
            system_mode: config.system_mode,
            running_mode: 0,
            running_state: 0,
            hold: 0,
            hold_duration: None,
            hold_expiry: None,
            hold_until: None,
            change_source: 0,
            change_amount: None,
            change_timestamp: 0,
            emergency_heat_delta: 255,
            emergency: false,
            ac: [0; 7],
            ac_coil: None,
            presets,
            schedules,
            active_preset: None,
            active_schedule: None,
            next_handle: 1,
            suggestions: Vec::new(),
            current: None,
            not_following: None,
            next_unique: 0,
            suggestion_due: None,
            applied: None,
            schedule_due: None,
            clock: None,
            now: 0,
            config,
        }
    }

    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    fn attribute(&self, a: u32) -> bool {
        self.config.attributes.contains(&a)
    }

    fn deadband(&self) -> i16 {
        if self.has(feature::AUTO) {
            i16::from(self.config.deadband) * 10
        } else {
            0
        }
    }

    /// The setpoints in use: the occupied ones without OCC or when
    /// occupied (App 4.3.11.11, 4.3.12.1.3).
    fn in_use(&self) -> (Which, Which) {
        if self.has(feature::OCC) && !self.occupied {
            (Which::UnoccHeat, Which::UnoccCool)
        } else {
            (Which::OccHeat, Which::OccCool)
        }
    }

    /// Whether the setpoints keep App 4.3.6.
    fn valid(&self, s: &Setpoints) -> bool {
        let (heat, cool) = (self.has(feature::HEAT), self.has(feature::COOL));
        let (ah, ac) = (self.config.abs_heat, self.config.abs_cool);
        let db = self.deadband();
        let occ = self.has(feature::OCC);
        let mut ok = true;
        if heat {
            ok &= ah.0 <= s.min_heat && s.min_heat <= s.max_heat && s.max_heat <= ah.1;
            ok &= (s.min_heat..=s.max_heat).contains(&s.occ_heat);
            ok &= !occ || (s.min_heat..=s.max_heat).contains(&s.unocc_heat);
        }
        if cool {
            ok &= ac.0 <= s.min_cool && s.min_cool <= s.max_cool && s.max_cool <= ac.1;
            ok &= (s.min_cool..=s.max_cool).contains(&s.occ_cool);
            ok &= !occ || (s.min_cool..=s.max_cool).contains(&s.unocc_cool);
        }
        if self.has(feature::AUTO) {
            ok &= s.min_heat <= s.min_cool - db && s.max_heat <= s.max_cool - db;
            ok &= s.occ_heat <= s.occ_cool - db;
            ok &= !occ || s.unocc_heat <= s.unocc_cool - db;
        }
        ok
    }

    /// Keeps the deadband after `moved` was set: its partner moves (App
    /// 4.3.11.11 to 14).
    fn push_partner(&self, s: &mut Setpoints, moved: Which) {
        if !self.has(feature::AUTO) {
            return;
        }
        let db = self.deadband();
        let p = moved.partner();
        let v = s.get(moved);
        if moved.heating() {
            if s.get(p) < v + db {
                s.set(p, v + db);
            }
        } else if s.get(p) > v - db {
            s.set(p, v - db);
        }
    }

    fn effect(&self) -> ThermostatEffect {
        let (heat, cool, occ) = (
            self.has(feature::HEAT),
            self.has(feature::COOL),
            self.has(feature::OCC),
        );
        ThermostatEffect {
            system_mode: self.system_mode,
            occupied_heating: heat.then_some(self.sp.occ_heat),
            occupied_cooling: cool.then_some(self.sp.occ_cool),
            unoccupied_heating: (heat && occ).then_some(self.sp.unocc_heat),
            unoccupied_cooling: (cool && occ).then_some(self.sp.unocc_cool),
        }
    }

    fn utc(&self) -> Option<u32> {
        self.clock
            .map(|c| u32::try_from(c.utc_s(self.now)).unwrap_or(u32::MAX))
    }

    /// Records the change of the setpoints in use (App 4.3.11.30 to 32).
    fn record_change(&mut self, before: &Setpoints, by: By) {
        let (h, c) = (Which::OccHeat, Which::OccCool);
        let heating = self.has(feature::HEAT) && before.get(h) != self.sp.get(h);
        let cooling = self.has(feature::COOL) && before.get(c) != self.sp.get(c);
        if !heating && !cooling {
            return;
        }
        let w = if cooling && (!heating || self.system_mode == mode::COOL) {
            c
        } else {
            h
        };
        self.change_source = match by {
            By::Thing => source::MANUAL,
            By::Schedule => source::SCHEDULE,
            By::Client | By::Node => source::EXTERNAL,
        };
        self.change_amount = self.sp.get(w).checked_sub(before.get(w));
        self.change_timestamp = self.utc().unwrap_or(0);
    }

    /// Sets the setpoints, recording what changed; `Err` when the result
    /// breaks App 4.3.6.
    fn apply(&mut self, s: Setpoints, by: By) -> Result<(), Status> {
        if !self.valid(&s) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let before = self.sp;
        self.sp = s;
        self.record_change(&before, by);
        if by == By::Client && self.has(feature::PRES) {
            // App 4.3.11.11 to 14: a client's change of the setpoints in
            // use ends the preset.
            let (h, c) = self.in_use();
            if before.get(h) != s.get(h) || before.get(c) != s.get(c) {
                self.active_preset = None;
            }
        }
        self.emergency_check();
        Ok(())
    }

    /// A write of a setpoint (App 4.3.11.11 to 14).
    fn write_setpoint(&mut self, w: Which, v: i16) -> Result<(), Status> {
        let (lo, hi) = self.sp.limits(w);
        if v < lo || v > hi {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let mut s = self.sp;
        s.set(w, v);
        self.push_partner(&mut s, w);
        self.apply(s, By::Client)
    }

    /// A write of a limit (App 4.3.11.15 to 18): the setpoints move by the
    /// least amount.
    fn write_limit(&mut self, a: u32, v: i16) -> Result<(), Status> {
        let mut s = self.sp;
        match a {
            attr::MIN_HEAT_SETPOINT_LIMIT => s.min_heat = v,
            attr::MAX_HEAT_SETPOINT_LIMIT => s.max_heat = v,
            attr::MIN_COOL_SETPOINT_LIMIT => s.min_cool = v,
            _ => s.max_cool = v,
        }
        for w in [
            Which::OccHeat,
            Which::OccCool,
            Which::UnoccHeat,
            Which::UnoccCool,
        ] {
            let (lo, hi) = s.limits(w);
            if lo <= hi {
                let c = s.get(w).clamp(lo, hi);
                if c != s.get(w) {
                    s.set(w, c);
                    self.push_partner(&mut s, w);
                }
            }
        }
        self.apply(s, By::Client)
    }

    /// SetpointRaiseLower (App 4.3.12.1).
    fn raise_lower(&mut self, m: u8, amount: i16) -> Result<(), Status> {
        let (heat, cool) = (self.has(feature::HEAT), self.has(feature::COOL));
        if (m == 0 && !heat) || (m == 1 && !cool) {
            return Err(Status::INVALID_COMMAND);
        }
        let (h, c) = self.in_use();
        let mut s = self.sp;
        let step = |s: &mut Setpoints, w: Which| {
            let (lo, hi) = s.limits(w);
            s.set(w, s.get(w).saturating_add(amount).clamp(lo, hi));
        };
        let db = self.deadband();
        let auto = self.has(feature::AUTO);
        match m {
            0 => {
                step(&mut s, h);
                if auto && s.get(h) > s.get(c) - db {
                    s.set(c, (s.get(h) + db).min(s.max_cool));
                    s.set(h, s.get(h).min(s.get(c) - db));
                }
            }
            1 => {
                step(&mut s, c);
                if auto && s.get(c) < s.get(h) + db {
                    s.set(h, (s.get(c) - db).max(s.min_heat));
                    s.set(c, s.get(c).max(s.get(h) + db));
                }
            }
            _ => {
                if heat {
                    step(&mut s, h);
                }
                if cool {
                    step(&mut s, c);
                }
                if auto && s.get(h) > s.get(c) - db {
                    if amount > 0 {
                        s.set(h, s.get(c) - db);
                    } else {
                        s.set(c, s.get(h) + db);
                    }
                }
            }
        }
        self.apply(s, By::Client)
    }

    /// The setpoints a preset gives the setpoints in use, within the
    /// limits.
    fn preset_setpoints(&self, p: &Preset) -> Setpoints {
        let (h, c) = self.in_use();
        let mut s = self.sp;
        if let Some(v) = p.heating.filter(|_| self.has(feature::HEAT)) {
            s.set(h, v.clamp(s.min_heat, s.max_heat));
            self.push_partner(&mut s, h);
        }
        if let Some(v) = p.cooling.filter(|_| self.has(feature::COOL)) {
            s.set(c, v.clamp(s.min_cool, s.max_cool));
            self.push_partner(&mut s, c);
        }
        s
    }

    /// Makes a preset active and its setpoints the ones in use (App
    /// 4.3.12.3.2).
    fn activate_preset(&mut self, handle: &[u8], by: By) -> bool {
        let Some(p) = self
            .presets
            .iter()
            .find(|p| p.handle.as_deref() == Some(handle))
            .cloned()
        else {
            return false;
        };
        let s = self.preset_setpoints(&p);
        if self.valid(&s) {
            let _ = self.apply(s, by);
        }
        self.active_preset = Some(handle.to_vec());
        true
    }

    /// EmergencyHeatDelta (App 4.3.11.33): Heat turns to EmergencyHeat
    /// while the heating setpoint is that far above the temperature, and
    /// back once it is reached.
    fn emergency_check(&mut self) {
        if !self.attribute(attr::EMERGENCY_HEAT_DELTA) || !self.has(feature::HEAT) {
            return;
        }
        let Some(t) = self.calculated() else {
            return;
        };
        let setpoint = self.sp.get(self.in_use().0);
        if self.system_mode == mode::HEAT
            && i32::from(setpoint) - i32::from(t) >= i32::from(self.emergency_heat_delta) * 10
        {
            self.system_mode = mode::EMERGENCY_HEAT;
            self.emergency = true;
        } else if self.emergency && self.system_mode == mode::EMERGENCY_HEAT && t >= setpoint {
            self.system_mode = mode::HEAT;
            self.emergency = false;
        }
    }

    /// The Calculated Local Temperature (App 4.3.11.1).
    fn calculated(&self) -> Option<i16> {
        let m = self.measured?;
        let calibration = if self.attribute(attr::LOCAL_TEMPERATURE_CALIBRATION)
            && !self.config.calibrated_by_thing
        {
            i16::from(self.calibration) * 10
        } else {
            0
        };
        Some(m.saturating_add(calibration).clamp(-27315, 32767))
    }

    /// Whether SystemMode may take `m` under ControlSequenceOfOperation
    /// (App 4.3.11.22).
    fn mode_allowed(&self, m: u8) -> bool {
        match self.config.control_sequence {
            sequence::COOLING_ONLY | sequence::COOLING_WITH_REHEAT => {
                !matches!(m, mode::HEAT | mode::EMERGENCY_HEAT)
            }
            sequence::HEATING_ONLY | sequence::HEATING_WITH_REHEAT => {
                !matches!(m, mode::COOL | mode::PRECOOLING)
            }
            _ => true,
        }
    }

    // ----- hold ---------------------------------------------------------

    /// App 4.3.11.27, 28, 52.
    fn hold_changed(&mut self) {
        if self.hold == 1 {
            match self.hold_duration {
                Some(d) => {
                    self.hold_until = Some(self.now + u64::from(d) * 60_000);
                    self.hold_expiry = self.utc().map(|u| u.saturating_add(u32::from(d) * 60));
                }
                None => {
                    self.hold_until = None;
                    self.hold_expiry = None;
                }
            }
        } else {
            self.hold_until = None;
            self.hold_expiry = None;
        }
        self.reevaluate();
    }

    // ----- suggestions --------------------------------------------------

    fn preset(&self, handle: &[u8]) -> Option<&Preset> {
        self.presets
            .iter()
            .find(|p| p.handle.as_deref() == Some(handle))
    }

    /// Re-evaluates CurrentThermostatSuggestion (App 4.3.7, 4.3.8).
    fn reevaluate(&mut self) {
        if !self.has(feature::TSUGGEST) {
            return;
        }
        let before = self.current;
        self.suggestion_due = None;
        let Some(now) = self.utc() else {
            self.current = None;
            self.not_following = None;
            return;
        };
        self.suggestions.retain(|s| s.expiration > now);
        let effective: Vec<&Suggestion> = self
            .suggestions
            .iter()
            .filter(|s| s.effective <= now)
            .collect();
        // App 4.3.8 steps 2 and 3: entries for a user at home first.
        let home = |s: &&Suggestion| {
            self.preset(&s.preset).is_some_and(|p| {
                matches!(
                    p.scenario,
                    scenario::OCCUPIED
                        | scenario::SLEEP
                        | scenario::WAKE
                        | scenario::GOING_TO_SLEEP
                )
            })
        };
        let pool: Vec<&Suggestion> = if effective.iter().any(home) {
            effective.iter().copied().filter(home).collect()
        } else {
            effective
        };
        // Step 1: the most common preset, then the most recent entry.
        // Entries for different presets that these steps cannot tell
        // apart are a conflict (step 7): none is followed.
        let count = |h: &[u8]| pool.iter().filter(|s| s.preset == h).count();
        let key = |s: &&Suggestion| (count(&s.preset), s.effective);
        let best = pool.iter().map(key).max();
        let top: Vec<&Suggestion> = pool
            .iter()
            .copied()
            .filter(|s| Some(key(s)) == best)
            .collect();
        let conflict = top.iter().any(|s| s.preset != top[0].preset);
        self.current = if conflict {
            None
        } else {
            top.iter().max_by_key(|s| s.id).map(|s| s.id)
        };
        let next = self
            .suggestions
            .iter()
            .flat_map(|s| [s.effective, s.expiration])
            .filter(|&t| t > now)
            .min();
        self.suggestion_due =
            next.map(|t| self.now + u64::from(t - now) * 1000 - self.ms_into_second());
        match self.current_suggestion().map(|s| s.preset.clone()) {
            None if conflict => {
                self.not_following = Some(not_following::CONFLICTING_SUGGESTIONS);
            }
            None => self.not_following = None,
            Some(_) if self.hold == 1 => {
                self.not_following = Some(not_following::ONGOING_HOLD);
            }
            Some(p) => {
                self.not_following = None;
                if before != self.current || self.active_preset.as_deref() != Some(&p) {
                    self.activate_preset(&p, By::Node);
                }
            }
        }
    }

    fn ms_into_second(&self) -> u64 {
        self.clock.map_or(0, |c| c.ms_into_second(self.now))
    }

    fn current_suggestion(&self) -> Option<&Suggestion> {
        let id = self.current?;
        self.suggestions.iter().find(|s| s.id == id)
    }

    /// AddThermostatSuggestion (App 4.3.12.4.4).
    fn add_suggestion(&mut self, fields: &Value) -> Invoked {
        let Some(now) = self.utc() else {
            return status(Status::INVALID_IN_STATE);
        };
        let (Some(handle), Some(minutes)) = (
            crate::fields::bytes(fields, 0),
            crate::fields::uint(fields, 2),
        ) else {
            return status(Status::INVALID_COMMAND);
        };
        if self.preset(handle).is_none() {
            return status(Status::NOT_FOUND);
        }
        if self.suggestions.len() >= usize::from(self.config.max_suggestions) {
            return status(Status::RESOURCE_EXHAUSTED);
        }
        let effective = match crate::fields::get(fields, 1) {
            Some(Value::Unsigned(t)) => {
                if *t > u64::from(now) + 86_400 {
                    return status(Status::INVALID_COMMAND);
                }
                u32::try_from(*t).unwrap_or(u32::MAX)
            }
            _ => now,
        };
        let mut id = self.next_unique;
        while self.suggestions.iter().any(|s| s.id == id) {
            id = id.wrapping_add(1);
        }
        self.next_unique = id.wrapping_add(1);
        self.suggestions.push(Suggestion {
            id,
            preset: handle.to_vec(),
            effective,
            expiration: effective.saturating_add(u32::try_from(minutes * 60).unwrap_or(0)),
        });
        self.reevaluate();
        Invoked::Response(
            cmd::ADD_THERMOSTAT_SUGGESTION_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Unsigned(id.into()))]),
        )
    }

    // ----- schedules ----------------------------------------------------

    fn schedule(&self, handle: &[u8]) -> Option<&Schedule> {
        self.schedules
            .iter()
            .find(|s| s.handle.as_deref() == Some(handle))
    }

    /// The active transition of a schedule at a local day and minute
    /// (App 4.3.10.26.5).
    fn active_transition(s: &Schedule, day: u8, minute: u16) -> Option<usize> {
        for back in 0..7u8 {
            let d = (day + 7 - back) % 7;
            let best = s
                .transitions
                .iter()
                .enumerate()
                .filter(|(_, t)| t.days & day_bit(d) != 0 && (back > 0 || t.time <= minute))
                .max_by_key(|(_, t)| t.time);
            if let Some((i, _)) = best {
                return Some(i);
            }
        }
        s.transitions
            .iter()
            .enumerate()
            .filter(|(_, t)| t.days & day_bit(day) != 0)
            .max_by_key(|(_, t)| t.time)
            .map(|(i, _)| i)
    }

    /// Follows the active schedule: applies its active transition when
    /// it changed (App 4.3.10.27), and finds the next.
    fn follow_schedule(&mut self) {
        self.schedule_due = None;
        let (Some(h), Some(clock)) = (self.active_schedule.clone(), self.clock) else {
            self.applied = None;
            return;
        };
        let Some(s) = self.schedule(&h).cloned() else {
            return;
        };
        let (day, minute) = clock.local(self.now);
        let active = Self::active_transition(&s, day, minute);
        if let Some(i) = active
            && self.applied != Some((h.clone(), i))
        {
            self.applied = Some((h.clone(), i));
            if self.hold != 1 {
                self.apply_transition(&s, i);
            }
        }
        // The next transition start, within the next week.
        let mut next: Option<u32> = None;
        for ahead in 0..=7u32 {
            let d = ((u32::from(day) + ahead) % 7) as u8;
            for t in &s.transitions {
                let at = ahead * 1440 + u32::from(t.time);
                if t.days & day_bit(d) != 0 && at > u32::from(minute) {
                    next = Some(next.map_or(at, |n| n.min(at)));
                }
            }
        }
        self.schedule_due = next.map(|at| {
            self.now + u64::from(at - u32::from(minute)) * 60_000 - clock.ms_into_minute(self.now)
        });
    }

    /// Applies a transition (App 4.3.10.27).
    fn apply_transition(&mut self, s: &Schedule, i: usize) {
        let t = &s.transitions[i];
        let preset = t.preset.clone().or_else(|| {
            (t.heating.is_none() && t.cooling.is_none())
                .then(|| s.preset.clone())
                .flatten()
        });
        if let Some(p) = preset {
            self.activate_preset(&p, By::Schedule);
            return;
        }
        let m = t.system_mode.unwrap_or(s.system_mode);
        if self.mode_allowed(m) {
            self.system_mode = m;
        }
        let (h, c) = self.in_use();
        let mut sp = self.sp;
        // Step 4: without a setpoint for the mode, the attributes'
        // fallbacks.
        let heat_mode = matches!(m, mode::HEAT | mode::AUTO);
        let cool_mode = matches!(m, mode::COOL | mode::AUTO);
        if self.has(feature::HEAT) && (t.heating.is_some() || heat_mode) {
            sp.set(h, t.heating.unwrap_or(2000).clamp(sp.min_heat, sp.max_heat));
            self.push_partner(&mut sp, h);
        }
        if self.has(feature::COOL) && (t.cooling.is_some() || cool_mode) {
            sp.set(c, t.cooling.unwrap_or(2600).clamp(sp.min_cool, sp.max_cool));
            self.push_partner(&mut sp, c);
        }
        if self.valid(&sp) {
            let _ = self.apply(sp, By::Schedule);
        }
    }

    // ----- presets and schedules written -------------------------------

    fn new_handle(&mut self) -> Vec<u8> {
        loop {
            let h = self.next_handle.to_be_bytes().to_vec();
            self.next_handle += 1;
            let used = self.presets.iter().any(|p| p.handle.as_ref() == Some(&h))
                || self.schedules.iter().any(|s| s.handle.as_ref() == Some(&h));
            if !used {
                return h;
            }
        }
    }

    fn preset_type(&self, scenario: u8) -> Option<PresetType> {
        self.config
            .presets
            .as_ref()?
            .types
            .iter()
            .find(|t| t.scenario == scenario)
            .copied()
    }

    fn schedule_type(&self, m: u8) -> Option<ScheduleType> {
        self.config
            .schedules
            .as_ref()?
            .types
            .iter()
            .find(|t| t.system_mode == m)
            .copied()
    }

    /// The pending presets so far, when the write state holds them.
    fn pending_presets(&self, pending: &Pending) -> Vec<Preset> {
        match pending.get(&attr::PRESETS) {
            Some(v) => list_of(v, |e| Preset::decode(e).map(|p| p.0)).unwrap_or_default(),
            None => self.presets.clone(),
        }
    }

    /// One preset appended to the pending list (App 4.3.11.50, on receipt
    /// of a write request).
    fn pend_preset(&self, v: &Value, list: &mut Vec<Preset>) -> Result<(), Status> {
        let (mut p, built_in) = Preset::decode(v).ok_or(Status::CONSTRAINT_ERROR)?;
        match &p.handle {
            None => {
                if built_in == Some(true) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
            }
            Some(h) => {
                let current = self
                    .presets
                    .iter()
                    .find(|c| c.handle.as_ref() == Some(h))
                    .ok_or(Status::NOT_FOUND)?;
                if list.iter().any(|q| q.handle.as_ref() == Some(h)) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if built_in.is_some_and(|b| b != current.built_in) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                p.built_in = current.built_in;
            }
        }
        let ty = self
            .preset_type(p.scenario)
            .ok_or(Status::CONSTRAINT_ERROR)?;
        if p.name.is_some() && ty.features & preset_features::SUPPORTS_NAMES == 0 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        // Steps 5 and 6, before the constraints on the struct itself.
        let number = self.config.presets.as_ref().map_or(0, |c| c.number);
        if list.len() >= usize::from(number) {
            return Err(Status::RESOURCE_EXHAUSTED);
        }
        if list.iter().filter(|q| q.scenario == p.scenario).count() >= usize::from(ty.number) {
            return Err(Status::RESOURCE_EXHAUSTED);
        }
        // App 4.3.10.17.8, 4.3.10.23.3, 4.3.10.23.4.
        if p.scenario == scenario::USER_DEFINED && p.name.is_none() {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if list
            .iter()
            .any(|q| q.scenario == p.scenario && q.name == p.name)
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if !self.preset_setpoints_valid(&p) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        list.push(p);
        Ok(())
    }

    /// A preset's setpoints within the limits and the deadband (App
    /// 4.3.10.23.4, 4.3.10.23.5).
    fn preset_setpoints_valid(&self, p: &Preset) -> bool {
        let s = &self.sp;
        let heat = p
            .heating
            .is_none_or(|h| (s.min_heat..=s.max_heat).contains(&h));
        let cool = p
            .cooling
            .is_none_or(|c| (s.min_cool..=s.max_cool).contains(&c));
        let band = match (p.heating, p.cooling) {
            (Some(h), Some(c)) if self.has(feature::AUTO) => h <= c - self.deadband(),
            _ => true,
        };
        heat && cool && band
    }

    /// One schedule appended to the pending list (App 4.3.11.51, on
    /// receipt of a write request).
    fn pend_schedule(
        &self,
        v: &Value,
        list: &mut Vec<Schedule>,
        presets: &[Preset],
    ) -> Result<(), Status> {
        let (mut s, built_in) = Schedule::decode(v).ok_or(Status::CONSTRAINT_ERROR)?;
        match &s.handle {
            None => {
                if built_in == Some(true) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
            }
            Some(h) => {
                let current = self
                    .schedules
                    .iter()
                    .find(|c| c.handle.as_ref() == Some(h))
                    .ok_or(Status::NOT_FOUND)?;
                if list.iter().any(|q| q.handle.as_ref() == Some(h)) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if built_in.is_some_and(|b| b != current.built_in) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                s.built_in = current.built_in;
            }
        }
        // App 4.3.10.26.2.
        if !matches!(s.system_mode, mode::AUTO | mode::HEAT | mode::COOL) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let ty = self
            .schedule_type(s.system_mode)
            .ok_or(Status::CONSTRAINT_ERROR)?;
        let cfg = self.config.schedules.as_ref().ok_or(Status::FAILURE)?;
        if s.transitions.len() > usize::from(cfg.transitions) {
            return Err(Status::RESOURCE_EXHAUSTED);
        }
        if let Some(per_day) = cfg.per_day {
            for d in 0..7 {
                let n = s
                    .transitions
                    .iter()
                    .filter(|t| t.days & day_bit(d) != 0)
                    .count();
                if n > usize::from(per_day) {
                    return Err(Status::RESOURCE_EXHAUSTED);
                }
            }
        }
        let known = |h: &[u8]| presets.iter().any(|p| p.handle.as_deref() == Some(h));
        let presets_ok = ty.features & schedule_features::SUPPORTS_PRESETS != 0;
        let setpoints_ok = ty.features & schedule_features::SUPPORTS_SETPOINTS != 0;
        if let Some(p) = &s.preset
            && (!presets_ok || !known(p))
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if s.name.is_some() && ty.features & schedule_features::SUPPORTS_NAMES == 0 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        for (i, t) in s.transitions.iter().enumerate() {
            if let Some(p) = &t.preset
                && (!presets_ok || !known(p))
            {
                return Err(Status::CONSTRAINT_ERROR);
            }
            if let Some(m) = t.system_mode {
                if !setpoints_ok {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if m == mode::OFF && ty.features & schedule_features::SUPPORTS_OFF == 0 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                // App 4.3.10.27.4.
                if !matches!(m, mode::AUTO | mode::HEAT | mode::COOL | mode::OFF) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
            }
            if (t.heating.is_some() || t.cooling.is_some()) && !setpoints_ok {
                return Err(Status::CONSTRAINT_ERROR);
            }
            self.check_transition(&s, t)?;
            // App 4.3.10.26.5: no duplicate transitions.
            if s.transitions[..i]
                .iter()
                .any(|u| u.time == t.time && u.days & t.days != 0)
            {
                return Err(Status::CONSTRAINT_ERROR);
            }
        }
        let number = cfg.number;
        if list.len() >= usize::from(number) {
            return Err(Status::RESOURCE_EXHAUSTED);
        }
        if list
            .iter()
            .filter(|q| q.system_mode == s.system_mode)
            .count()
            >= usize::from(ty.number)
        {
            return Err(Status::RESOURCE_EXHAUSTED);
        }
        list.push(s);
        Ok(())
    }

    /// The rules of one transition of its own (App 4.3.10.27).
    fn check_transition(&self, s: &Schedule, t: &Transition) -> Result<(), Status> {
        let bad = Err(Status::CONSTRAINT_ERROR);
        if t.days & AWAY != 0 || t.days == 0 {
            return bad;
        }
        if t.preset.is_some()
            && (t.system_mode.is_some() || t.heating.is_some() || t.cooling.is_some())
        {
            return bad;
        }
        let m = t.system_mode.unwrap_or(s.system_mode);
        let no_preset = t.preset.is_none() && s.preset.is_none();
        if no_preset && t.heating.is_none() && matches!(m, mode::HEAT | mode::AUTO) {
            return bad;
        }
        if no_preset && t.cooling.is_none() && matches!(m, mode::COOL | mode::AUTO) {
            return bad;
        }
        let sp = &self.sp;
        if t.heating
            .is_some_and(|h| !(sp.min_heat..=sp.max_heat).contains(&h))
            || t.cooling
                .is_some_and(|c| !(sp.min_cool..=sp.max_cool).contains(&c))
        {
            return bad;
        }
        Ok(())
    }

    fn read(&self, attribute: u32) -> Result<Value, Status> {
        let has = |a| self.attribute(a);
        let tv = |v: i16| Ok(Value::Signed(v.into()));
        let u = |v: u64| Ok(Value::Unsigned(v));
        let (heat, cool, occ) = (
            self.has(feature::HEAT),
            self.has(feature::COOL),
            self.has(feature::OCC),
        );
        let pres = self.has(feature::PRES);
        let msch = self.has(feature::MSCH);
        let ts = self.has(feature::TSUGGEST);
        match attribute {
            attr::LOCAL_TEMPERATURE => Ok(if self.has(feature::LTNE) {
                Value::Null
            } else {
                opt_temp(self.calculated())
            }),
            attr::OUTDOOR_TEMPERATURE if has(attribute) => Ok(opt_temp(self.outdoor)),
            attr::OCCUPANCY if occ => u(self.occupied.into()),
            attr::ABS_MIN_HEAT_SETPOINT_LIMIT if has(attribute) => tv(self.config.abs_heat.0),
            attr::ABS_MAX_HEAT_SETPOINT_LIMIT if has(attribute) => tv(self.config.abs_heat.1),
            attr::ABS_MIN_COOL_SETPOINT_LIMIT if has(attribute) => tv(self.config.abs_cool.0),
            attr::ABS_MAX_COOL_SETPOINT_LIMIT if has(attribute) => tv(self.config.abs_cool.1),
            attr::LOCAL_TEMPERATURE_CALIBRATION if has(attribute) => {
                Ok(Value::Signed(self.calibration.into()))
            }
            attr::OCCUPIED_COOLING_SETPOINT if cool => tv(self.sp.occ_cool),
            attr::OCCUPIED_HEATING_SETPOINT if heat => tv(self.sp.occ_heat),
            attr::UNOCCUPIED_COOLING_SETPOINT if cool && occ => tv(self.sp.unocc_cool),
            attr::UNOCCUPIED_HEATING_SETPOINT if heat && occ => tv(self.sp.unocc_heat),
            attr::MIN_HEAT_SETPOINT_LIMIT if has(attribute) => tv(self.sp.min_heat),
            attr::MAX_HEAT_SETPOINT_LIMIT if has(attribute) => tv(self.sp.max_heat),
            attr::MIN_COOL_SETPOINT_LIMIT if has(attribute) => tv(self.sp.min_cool),
            attr::MAX_COOL_SETPOINT_LIMIT if has(attribute) => tv(self.sp.max_cool),
            attr::MIN_SETPOINT_DEAD_BAND if self.has(feature::AUTO) => {
                Ok(Value::Signed(self.config.deadband.into()))
            }
            attr::REMOTE_SENSING if has(attribute) => {
                // App 4.3.11.20: LocalTemperature is 0 with LTNE.
                let mask = if self.has(feature::LTNE) { !1 } else { 0xFF };
                u((self.remote_sensing & mask).into())
            }
            attr::CONTROL_SEQUENCE_OF_OPERATION => u(self.config.control_sequence.into()),
            attr::SYSTEM_MODE => u(self.system_mode.into()),
            attr::THERMOSTAT_RUNNING_MODE if has(attribute) => u(self.running_mode.into()),
            attr::TEMPERATURE_SETPOINT_HOLD if has(attribute) => u(self.hold.into()),
            attr::TEMPERATURE_SETPOINT_HOLD_DURATION if has(attribute) => {
                Ok(super::opt_u(self.hold_duration))
            }
            attr::THERMOSTAT_RUNNING_STATE if has(attribute) => u(self.running_state.into()),
            attr::SETPOINT_CHANGE_SOURCE if has(attribute) => u(self.change_source.into()),
            attr::SETPOINT_CHANGE_AMOUNT if has(attribute) => Ok(opt_temp(self.change_amount)),
            attr::SETPOINT_CHANGE_SOURCE_TIMESTAMP if has(attribute) => {
                u(self.change_timestamp.into())
            }
            attr::EMERGENCY_HEAT_DELTA if has(attribute) => u(self.emergency_heat_delta.into()),
            attr::AC_TYPE..=attr::AC_LOUVER_POSITION if has(attribute) => {
                u(self.ac[(attribute - attr::AC_TYPE) as usize])
            }
            attr::AC_COIL_TEMPERATURE if has(attribute) => Ok(opt_temp(self.ac_coil)),
            attr::AC_CAPACITY_FORMAT if has(attribute) => u(0),
            attr::PRESET_TYPES if pres => {
                let p = self.config.presets.as_ref().ok_or(Status::FAILURE)?;
                Ok(items(
                    p.types
                        .iter()
                        .map(|t| {
                            Value::Structure(vec![
                                ctx(0, Value::Unsigned(t.scenario.into())),
                                ctx(1, Value::Unsigned(t.number.into())),
                                ctx(2, Value::Unsigned(t.features.into())),
                            ])
                        })
                        .collect(),
                ))
            }
            attr::SCHEDULE_TYPES if msch => {
                let s = self.config.schedules.as_ref().ok_or(Status::FAILURE)?;
                Ok(items(
                    s.types
                        .iter()
                        .map(|t| {
                            Value::Structure(vec![
                                ctx(0, Value::Unsigned(t.system_mode.into())),
                                ctx(1, Value::Unsigned(t.number.into())),
                                ctx(2, Value::Unsigned(t.features.into())),
                            ])
                        })
                        .collect(),
                ))
            }
            attr::NUMBER_OF_PRESETS if pres => {
                u(self.config.presets.as_ref().map_or(0, |p| p.number).into())
            }
            attr::NUMBER_OF_SCHEDULES if msch => u(self
                .config
                .schedules
                .as_ref()
                .map_or(0, |s| s.number)
                .into()),
            attr::NUMBER_OF_SCHEDULE_TRANSITIONS if msch => u(self
                .config
                .schedules
                .as_ref()
                .map_or(0, |s| s.transitions)
                .into()),
            attr::NUMBER_OF_SCHEDULE_TRANSITION_PER_DAY if msch => Ok(super::opt_u(
                self.config.schedules.as_ref().and_then(|s| s.per_day),
            )),
            attr::ACTIVE_PRESET_HANDLE if pres => Ok(bytes_or_null(&self.active_preset)),
            attr::ACTIVE_SCHEDULE_HANDLE if msch => Ok(bytes_or_null(&self.active_schedule)),
            attr::PRESETS if pres => Ok(items(self.presets.iter().map(Preset::encode).collect())),
            attr::SCHEDULES if msch => {
                Ok(items(self.schedules.iter().map(Schedule::encode).collect()))
            }
            attr::SETPOINT_HOLD_EXPIRY_TIMESTAMP if has(attribute) => {
                Ok(super::opt_u(self.hold_expiry))
            }
            attr::MAX_THERMOSTAT_SUGGESTIONS if ts => u(self.config.max_suggestions.into()),
            attr::THERMOSTAT_SUGGESTIONS if ts => Ok(items(
                self.suggestions.iter().map(Suggestion::encode).collect(),
            )),
            attr::CURRENT_THERMOSTAT_SUGGESTION if ts => Ok(self
                .current_suggestion()
                .map_or(Value::Null, Suggestion::encode)),
            attr::THERMOSTAT_SUGGESTION_NOT_FOLLOWING_REASON if ts => {
                Ok(super::opt_u(self.not_following))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// The attributes the instance has.
    fn attributes(&self) -> Vec<u32> {
        ATTRIBUTES
            .iter()
            .map(|a| a.id)
            .filter(|&a| self.read(a).is_ok())
            .collect()
    }

    fn snapshot(&self) -> Vec<(u32, Value)> {
        self.attributes()
            .into_iter()
            .filter_map(|a| self.read(a).ok().map(|v| (a, v)))
            .collect()
    }

    fn write(&mut self, attribute: u32, value: &Value) -> Result<(), Status> {
        let v = int(value);
        match attribute {
            a @ (attr::OCCUPIED_COOLING_SETPOINT
            | attr::OCCUPIED_HEATING_SETPOINT
            | attr::UNOCCUPIED_COOLING_SETPOINT
            | attr::UNOCCUPIED_HEATING_SETPOINT) => {
                let w = Which::of(a).ok_or(Status::UNSUPPORTED_WRITE)?;
                let v = v
                    .and_then(|n| i16::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.write_setpoint(w, v)
            }
            a @ (attr::MIN_HEAT_SETPOINT_LIMIT
            | attr::MAX_HEAT_SETPOINT_LIMIT
            | attr::MIN_COOL_SETPOINT_LIMIT
            | attr::MAX_COOL_SETPOINT_LIMIT) => {
                let v = v
                    .and_then(|n| i16::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.write_limit(a, v)
            }
            attr::LOCAL_TEMPERATURE_CALIBRATION => {
                // App 4.3.11.10: out of range is clamped, with SUCCESS.
                let (lo, hi) = self.config.calibration;
                let v = v.ok_or(Status::CONSTRAINT_ERROR)?;
                self.calibration = v.clamp(lo.into(), hi.into()) as i8;
                self.emergency_check();
                Ok(())
            }
            // App 4.3.11.19, 4.3.11.21: silently ignored.
            attr::MIN_SETPOINT_DEAD_BAND | attr::CONTROL_SEQUENCE_OF_OPERATION => Ok(()),
            attr::REMOTE_SENSING => {
                let v = v
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if self.has(feature::LTNE) && v & 1 != 0 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.remote_sensing = v;
                Ok(())
            }
            attr::SYSTEM_MODE => {
                let m = v
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if !self.mode_allowed(m) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.system_mode = m;
                self.emergency = false;
                self.emergency_check();
                Ok(())
            }
            attr::TEMPERATURE_SETPOINT_HOLD => {
                self.hold = v
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.hold_changed();
                if self.hold == 0 {
                    self.follow_schedule_again();
                }
                Ok(())
            }
            attr::TEMPERATURE_SETPOINT_HOLD_DURATION => {
                self.hold_duration = match value {
                    Value::Null => None,
                    _ => Some(
                        v.and_then(|n| u16::try_from(n).ok())
                            .ok_or(Status::CONSTRAINT_ERROR)?,
                    ),
                };
                if self.hold == 1 || self.hold_duration.is_none() {
                    self.hold_changed();
                }
                Ok(())
            }
            attr::EMERGENCY_HEAT_DELTA => {
                self.emergency_heat_delta = v
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.emergency_check();
                Ok(())
            }
            attr::AC_TYPE..=attr::AC_LOUVER_POSITION => {
                self.ac[(attribute - attr::AC_TYPE) as usize] =
                    super::uint(value).ok_or(Status::CONSTRAINT_ERROR)?;
                Ok(())
            }
            attr::AC_CAPACITY_FORMAT => Ok(()),
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    /// The hold ended: the schedule's active transition applies again.
    fn follow_schedule_again(&mut self) {
        self.applied = None;
        self.follow_schedule();
    }

    /// What the application learnt from the thing.
    fn report(&mut self, attribute: u32, value: &Value) -> Result<(), Status> {
        let bad = Status::CONSTRAINT_ERROR;
        match attribute {
            attr::LOCAL_TEMPERATURE => {
                self.measured = match value {
                    Value::Null => None,
                    v => Some(temp(v).ok_or(bad)?),
                };
                self.emergency_check();
            }
            attr::OUTDOOR_TEMPERATURE if self.attribute(attribute) => {
                self.outdoor = match value {
                    Value::Null => None,
                    v => Some(temp(v).ok_or(bad)?),
                };
            }
            attr::LOCAL_TEMPERATURE_CALIBRATION
                if self.attribute(attribute) && self.config.calibrated_by_thing =>
            {
                let (lo, hi) = self.config.calibration;
                self.calibration = super::quiet::int(value)
                    .and_then(|n| i8::try_from(n).ok())
                    .filter(|c| (lo..=hi).contains(c))
                    .ok_or(bad)?;
                self.emergency_check();
            }
            attr::AC_COIL_TEMPERATURE if self.attribute(attribute) => {
                self.ac_coil = match value {
                    Value::Null => None,
                    v => Some(temp(v).ok_or(bad)?),
                };
            }
            attr::OCCUPANCY if self.has(feature::OCC) => {
                self.occupied = match value {
                    Value::Bool(b) => *b,
                    Value::Unsigned(n @ (0 | 1)) => *n == 1,
                    _ => return Err(bad),
                };
                self.emergency_check();
            }
            attr::THERMOSTAT_RUNNING_MODE if self.attribute(attribute) => {
                self.running_mode = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|m| matches!(*m, mode::OFF | mode::COOL | mode::HEAT))
                    .ok_or(bad)?;
            }
            attr::THERMOSTAT_RUNNING_STATE if self.attribute(attribute) => {
                self.running_state = super::uint(value)
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| n >> 7 == 0)
                    .ok_or(bad)?;
            }
            attr::AC_ERROR_CODE if self.attribute(attribute) => {
                self.ac[(attribute - attr::AC_TYPE) as usize] =
                    super::uint(value).filter(|n| n >> 5 == 0).ok_or(bad)?;
            }
            attr::SYSTEM_MODE => {
                let m = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|&m| self.mode_allowed(m) && m != 2 && m <= mode::SLEEP)
                    .ok_or(bad)?;
                self.system_mode = m;
                self.emergency = false;
            }
            a => {
                let w = Which::of(a).ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                let v = temp(value).ok_or(bad)?;
                let mut s = self.sp;
                s.set(w, v);
                if !self.valid(&s) {
                    return Err(bad);
                }
                let _ = self.apply(s, By::Thing);
            }
        }
        Ok(())
    }

    fn save(&self) -> Value {
        let mut v = vec![
            ctx(0, Value::Signed(self.sp.occ_heat.into())),
            ctx(1, Value::Signed(self.sp.occ_cool.into())),
            ctx(2, Value::Signed(self.sp.unocc_heat.into())),
            ctx(3, Value::Signed(self.sp.unocc_cool.into())),
            ctx(4, Value::Signed(self.sp.min_heat.into())),
            ctx(5, Value::Signed(self.sp.max_heat.into())),
            ctx(6, Value::Signed(self.sp.min_cool.into())),
            ctx(7, Value::Signed(self.sp.max_cool.into())),
            ctx(8, Value::Signed(self.calibration.into())),
            ctx(9, Value::Unsigned(self.remote_sensing.into())),
            ctx(10, Value::Unsigned(self.system_mode.into())),
            ctx(11, Value::Unsigned(self.hold.into())),
            ctx(12, super::opt_u(self.hold_duration)),
            ctx(13, Value::Unsigned(self.emergency_heat_delta.into())),
            ctx(
                14,
                items(self.ac.iter().map(|&n| Value::Unsigned(n)).collect()),
            ),
            ctx(15, items(self.presets.iter().map(Preset::encode).collect())),
            ctx(
                16,
                items(self.schedules.iter().map(Schedule::encode).collect()),
            ),
            ctx(17, bytes_or_null(&self.active_preset)),
            ctx(18, bytes_or_null(&self.active_schedule)),
            ctx(19, Value::Unsigned(self.next_handle)),
            ctx(
                20,
                items(self.suggestions.iter().map(Suggestion::encode).collect()),
            ),
            ctx(21, Value::Unsigned(self.next_unique.into())),
        ];
        if let Some(e) = self.hold_expiry {
            v.push(ctx(22, Value::Unsigned(e.into())));
        }
        Value::Structure(v)
    }

    fn restore(&mut self, saved: &Value) {
        let g = |tag| crate::fields::get(saved, tag);
        let t = |tag| g(tag).and_then(temp);
        let mut s = self.sp;
        for (tag, w) in [
            (0, Which::OccHeat),
            (1, Which::OccCool),
            (2, Which::UnoccHeat),
            (3, Which::UnoccCool),
        ] {
            if let Some(v) = t(tag) {
                s.set(w, v);
            }
        }
        s.min_heat = t(4).unwrap_or(s.min_heat);
        s.max_heat = t(5).unwrap_or(s.max_heat);
        s.min_cool = t(6).unwrap_or(s.min_cool);
        s.max_cool = t(7).unwrap_or(s.max_cool);
        if self.valid(&s) {
            self.sp = s;
        }
        let (lo, hi) = self.config.calibration;
        if let Some(c) = g(8).and_then(int) {
            self.calibration = c.clamp(lo.into(), hi.into()) as i8;
        }
        let u8_of = |tag| crate::fields::uint(saved, tag).and_then(|n| u8::try_from(n).ok());
        self.remote_sensing = u8_of(9).unwrap_or(self.remote_sensing);
        if let Some(m) = u8_of(10).filter(|&m| self.mode_allowed(m)) {
            self.system_mode = m;
        }
        self.hold = u8_of(11).filter(|&h| h <= 1).unwrap_or(self.hold);
        self.hold_duration = crate::fields::uint(saved, 12).and_then(|n| u16::try_from(n).ok());
        self.emergency_heat_delta = u8_of(13).unwrap_or(self.emergency_heat_delta);
        if let Some(ac) = g(14).and_then(|v| list_of(v, super::uint))
            && ac.len() == self.ac.len()
        {
            self.ac.copy_from_slice(&ac);
        }
        if let Some(p) = g(15).and_then(|v| list_of(v, |e| Preset::decode(e).map(|p| p.0))) {
            self.presets = p;
        }
        if let Some(s) = g(16).and_then(|v| list_of(v, |e| Schedule::decode(e).map(|s| s.0))) {
            self.schedules = s;
        }
        let handle = |tag| match g(tag) {
            Some(Value::Bytes(b)) => Some(b.clone()),
            _ => None,
        };
        self.active_preset = handle(17).filter(|h| self.preset(h).is_some());
        self.active_schedule = handle(18).filter(|h| self.schedule(h).is_some());
        self.next_handle = crate::fields::uint(saved, 19).unwrap_or(self.next_handle);
        if let Some(s) = g(20).and_then(|v| list_of(v, Suggestion::decode)) {
            self.suggestions = s;
        }
        self.next_unique = u8_of(21).unwrap_or(0);
        self.hold_expiry = crate::fields::uint(saved, 22).and_then(|n| u32::try_from(n).ok());
    }
}

impl Atomic for State {
    fn supports(&self, attribute: u32) -> bool {
        self.read(attribute).is_ok() || (0xFFF8..=0xFFFD).contains(&attribute)
    }

    fn atomic_attributes(&self) -> Vec<u32> {
        let mut v = Vec::new();
        if self.has(feature::PRES) {
            v.push(attr::PRESETS);
        }
        if self.has(feature::MSCH) {
            v.push(attr::SCHEDULES);
        }
        v
    }

    fn write_privilege(&self, attribute: u32) -> Option<Privilege> {
        DEF.attribute(attribute).and_then(|a| a.write)
    }

    fn pend(&mut self, attribute: u32, op: WriteOp, pending: &mut Pending) -> Result<(), Status> {
        let (append, v) = match op {
            WriteOp::Replace(v) => (false, v),
            WriteOp::Append(v) => (true, v),
        };
        let entries: Vec<Value> = if append {
            vec![v]
        } else {
            match v {
                Value::Array(m) => m.into_iter().map(|e| e.value).collect(),
                _ => return Err(Status::CONSTRAINT_ERROR),
            }
        };
        match attribute {
            attr::PRESETS => {
                let mut list = if append {
                    self.pending_presets(pending)
                } else {
                    Vec::new()
                };
                for e in &entries {
                    self.pend_preset(e, &mut list)?;
                }
                pending.insert(
                    attr::PRESETS,
                    items(list.iter().map(Preset::encode).collect()),
                );
            }
            attr::SCHEDULES => {
                let presets = self.pending_presets(pending);
                let mut list = match (append, pending.get(&attr::SCHEDULES)) {
                    (false, _) => Vec::new(),
                    (true, Some(v)) => {
                        list_of(v, |e| Schedule::decode(e).map(|s| s.0)).unwrap_or_default()
                    }
                    (true, None) => self.schedules.clone(),
                };
                for e in &entries {
                    self.pend_schedule(e, &mut list, &presets)?;
                }
                pending.insert(
                    attr::SCHEDULES,
                    items(list.iter().map(Schedule::encode).collect()),
                );
            }
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        Ok(())
    }

    fn commit(&mut self, pending: Pending, now: u64, out: &mut Out) -> Result<(), Committed> {
        self.now = now;
        let presets = pending
            .get(&attr::PRESETS)
            .map(|v| list_of(v, |e| Preset::decode(e).map(|p| p.0)).unwrap_or_default());
        let schedules = pending
            .get(&attr::SCHEDULES)
            .map(|v| list_of(v, |e| Schedule::decode(e).map(|s| s.0)).unwrap_or_default());
        let new_presets = presets.clone().unwrap_or_else(|| self.presets.clone());
        let new_schedules = schedules.clone().unwrap_or_else(|| self.schedules.clone());
        let mut statuses = Vec::new();
        if let Some(list) = &presets {
            // App 4.3.11.50, on an attempt to commit.
            let mut st = Status::SUCCESS;
            for old in &self.presets {
                let h = old.handle.clone().unwrap_or_default();
                if list.iter().any(|p| p.handle.as_ref() == Some(&h)) {
                    continue;
                }
                // Step 1.a.ii names the transitions only; a schedule's own
                // PresetHandle is a collective constraint (below).
                let referenced = self.has(feature::MSCH)
                    && new_schedules
                        .iter()
                        .any(|s| s.transitions.iter().any(|t| t.preset.as_ref() == Some(&h)));
                if old.built_in {
                    st = Status::CONSTRAINT_ERROR;
                } else if referenced || self.active_preset.as_ref() == Some(&h) {
                    st = Status::INVALID_IN_STATE;
                }
                if st != Status::SUCCESS {
                    break;
                }
            }
            statuses.push((attr::PRESETS, st));
        }
        if let Some(list) = &schedules {
            // App 4.3.11.51, on an attempt to commit; and the presets the
            // schedules use are still there.
            let mut st = Status::SUCCESS;
            for old in &self.schedules {
                let h = old.handle.clone().unwrap_or_default();
                if list.iter().any(|s| s.handle.as_ref() == Some(&h)) {
                    continue;
                }
                if old.built_in {
                    st = Status::CONSTRAINT_ERROR;
                } else if self.active_schedule.as_ref() == Some(&h) {
                    st = Status::INVALID_IN_STATE;
                }
                if st != Status::SUCCESS {
                    break;
                }
            }
            statuses.push((attr::SCHEDULES, st));
        }
        if statuses.iter().any(|(_, s)| *s != Status::SUCCESS) {
            return Err(Committed {
                status: Status::FAILURE,
                attributes: statuses,
            });
        }
        // Core 7.15.6.4, Commit Write 5: the schedules use presets that
        // are there.
        let known = |h: &Vec<u8>| new_presets.iter().any(|p| p.handle.as_ref() == Some(h));
        if new_schedules.iter().any(|s| {
            s.preset.as_ref().is_some_and(|h| !known(h))
                || s.transitions
                    .iter()
                    .any(|t| t.preset.as_ref().is_some_and(|h| !known(h)))
        }) {
            return Err(Committed {
                status: Status::CONSTRAINT_ERROR,
                attributes: statuses,
            });
        }
        // Handles for the added entries.
        let before = self.snapshot();
        let effect = self.effect();
        if let Some(mut list) = presets {
            for p in &mut list {
                if p.handle.is_none() {
                    p.handle = Some(self.new_handle());
                }
            }
            let gone: Vec<Vec<u8>> = self
                .presets
                .iter()
                .filter_map(|o| o.handle.clone())
                .filter(|h| !list.iter().any(|p| p.handle.as_ref() == Some(h)))
                .collect();
            self.presets = list;
            // App 4.3.11.50: the suggestions of removed presets go.
            self.suggestions.retain(|s| !gone.contains(&s.preset));
            self.reevaluate();
        }
        if let Some(mut list) = schedules {
            for s in &mut list {
                if s.handle.is_none() {
                    s.handle = Some(self.new_handle());
                }
            }
            self.schedules = list;
            self.follow_schedule_again();
        }
        self.diff(&before, effect, true, out);
        out.persist = true;
        Ok(())
    }
}

impl State {
    /// Reports what changed since `before`, and tells the application of
    /// new setpoints or SystemMode when `tell`.
    fn diff(&self, before: &[(u32, Value)], effect: ThermostatEffect, tell: bool, out: &mut Out) {
        for (a, v) in self.snapshot() {
            if before.iter().find(|(b, _)| *b == a).map(|(_, w)| w) != Some(&v) {
                out.changed.push((ID, a));
                out.persist = true;
            }
        }
        let now = self.effect();
        if tell && now != effect {
            out.effects.push(Effect::Thermostat(now));
        }
    }
}

impl Thermostat {
    pub(crate) fn new(config: Config) -> Self {
        // With Events and Auto, ThermostatRunningMode is mandatory.
        #[cfg(feature = "provisional")]
        let config = {
            let mut config = config;
            let both = feature::TEVT | feature::AUTO;
            if config.features & both == both {
                config.attributes.insert(attr::THERMOSTAT_RUNNING_MODE);
            }
            config
        };
        Self {
            states: atomic::States::default(),
            s: State::new(config),
            #[cfg(feature = "provisional")]
            events: Default::default(),
        }
    }

    /// A Thermostat Suggestion the thermostat makes of its own accord,
    /// from what an Ambient Context Sensing server tells it (DEV 9.1.6):
    /// taken as AddThermostatSuggestion takes a client's, so that it is
    /// weighed with the other suggestions. Answers the UniqueID, or the
    /// status the command would.
    #[cfg(feature = "provisional")]
    pub(crate) fn suggest(
        &mut self,
        preset: &[u8],
        effective: Option<u32>,
        minutes: u16,
        now: u64,
        out: &mut Out,
    ) -> Result<u8, Status> {
        if !self.s.has(feature::TSUGGEST) {
            return Err(Status::UNSUPPORTED_COMMAND);
        }
        // The field's constraint, which the engine checks for a client.
        if !(30..=1440).contains(&minutes) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let mut f = vec![ctx(0, Value::Bytes(preset.to_vec()))];
        f.extend(effective.map(|t| ctx(1, Value::Unsigned(t.into()))));
        f.push(ctx(2, Value::Unsigned(minutes.into())));
        let call = Call {
            now,
            fabric: None,
            group: false,
            writer: None,
            granted: Default::default(),
            fail_safe: None,
            completing: false,
        };
        match self.invoke(
            cmd::ADD_THERMOSTAT_SUGGESTION,
            &Value::Structure(f),
            &call,
            out,
        ) {
            Invoked::Response(_, v) => crate::fields::uint(&v, 0)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(Status::FAILURE),
            Invoked::Status(s) => Err(s.status),
            Invoked::Deferred => Err(Status::FAILURE),
        }
    }

    /// Generates the Events feature's events for what changed since the
    /// last look.
    #[cfg(feature = "provisional")]
    pub(crate) fn observe_events(&mut self, now: u64, out: &mut Out) {
        let features = self.s.config.features;
        let mut events = std::mem::take(&mut self.events);
        events.observe(features, |a| self.read(a, None).ok(), now, out);
        self.events = events;
    }

    pub(crate) fn instance_config(&self) -> InstanceConfig {
        let c = &self.s.config;
        let mut i = InstanceConfig {
            feature_map: c.features,
            ..Default::default()
        };
        for a in OPTIONAL.iter().chain(&OPTIONAL_AC) {
            if c.attributes.contains(a) {
                i.attributes.insert(*a);
            }
        }
        if c.features & feature::AUTO != 0 {
            i.writable.insert(attr::MIN_SETPOINT_DEAD_BAND);
        }
        i
    }

    /// Whether the configuration is one App 4.3 allows.
    pub(crate) fn check(&self) -> Result<(), ()> {
        let c = &self.s.config;
        let has = |f| c.features & f != 0;
        let mut ok = has(feature::HEAT) || has(feature::COOL);
        ok &= !has(feature::SB) && (cfg!(feature = "provisional") || !has(feature::TEVT));
        ok &= !has(feature::AUTO) || (has(feature::HEAT) && has(feature::COOL));
        ok &= !has(feature::TSUGGEST) || has(feature::PRES);
        ok &= c.abs_heat.0 <= c.abs_heat.1 && c.abs_cool.0 <= c.abs_cool.1;
        ok &= (0..=127).contains(&c.deadband);
        ok &= c.calibration.0 <= 0 && 0 <= c.calibration.1 && c.calibration.0 >= -127;
        let db = if has(feature::AUTO) {
            i16::from(c.deadband) * 10
        } else {
            0
        };
        if has(feature::AUTO) {
            ok &= c.abs_heat.0 <= c.abs_cool.0 - db && c.abs_heat.1 <= c.abs_cool.1 - db;
        }
        ok &= self.s.valid(&self.s.sp);
        ok &= self.s.mode_allowed(c.system_mode);
        ok &= has(feature::PRES) == c.presets.is_some();
        ok &= has(feature::MSCH) == c.schedules.is_some();
        if let Some(p) = &c.presets {
            let mut seen = BTreeSet::new();
            ok &= !p.types.is_empty()
                && p.types.len() <= 7
                && p.number >= 1
                && p.types.iter().all(|t| seen.insert(t.scenario));
            ok &= p.presets.iter().all(|q| q.handle.is_some());
        }
        if let Some(s) = &c.schedules {
            let mut seen = BTreeSet::new();
            ok &= !s.types.is_empty()
                && s.types.len() <= 3
                && s.number >= 1
                && s.transitions >= 1
                && s.types.iter().all(|t| {
                    seen.insert(t.system_mode)
                        && matches!(t.system_mode, mode::AUTO | mode::HEAT | mode::COOL)
                        && t.features
                            & (schedule_features::SUPPORTS_PRESETS
                                | schedule_features::SUPPORTS_SETPOINTS)
                            != 0
                });
            ok &= s.schedules.iter().all(|q| q.handle.is_some());
        }
        ok &= !has(feature::TSUGGEST) || c.max_suggestions >= 5;
        ok.then_some(()).ok_or(())
    }

    pub(crate) fn set_clock(&mut self, clock: Option<WallClock>, now: u64, out: &mut Out) {
        self.run(now, out, |s| {
            s.clock = clock;
            s.reevaluate();
            s.follow_schedule_again();
            if s.hold == 1 && s.hold_duration.is_some() {
                // The expiry in UTC, now that it is known.
                s.hold_expiry = s.hold_until.and_then(|until| {
                    let left = until.saturating_sub(s.now) / 1000;
                    s.utc()
                        .map(|u| u.saturating_add(u32::try_from(left).unwrap_or(u32::MAX)))
                });
            }
        });
    }

    /// Runs `f` and reports what it changed.
    fn run<R>(&mut self, now: u64, out: &mut Out, f: impl FnOnce(&mut State) -> R) -> R {
        let before = self.s.snapshot();
        let effect = self.s.effect();
        self.s.now = now;
        let r = f(&mut self.s);
        self.s.diff(&before, effect, true, out);
        r
    }

    pub(crate) fn read(&self, attribute: u32, writer: Option<Writer>) -> Result<Value, Status> {
        if let Some(v) = self.states.read(ID, attribute, writer) {
            return Ok(v.clone());
        }
        self.s.read(attribute)
    }

    pub(crate) fn write(
        &mut self,
        attribute: u32,
        op: WriteOp,
        writer: Option<Writer>,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if matches!(attribute, attr::PRESETS | attr::SCHEDULES) {
            self.s.now = now;
            return self.states.write(ID, attribute, op, writer, &mut self.s);
        }
        let WriteOp::Replace(value) = op else {
            return Err(Status::UNSUPPORTED_WRITE);
        };
        let r = self.run(now, out, |s| s.write(attribute, &value));
        if r.is_ok() {
            out.effects.push(Effect::Written {
                cluster: ID,
                attribute,
                value,
            });
            out.persist = true;
        }
        r
    }

    pub(crate) fn invoke(
        &mut self,
        command: u32,
        fields: &Value,
        call: &Call,
        out: &mut Out,
    ) -> Invoked {
        if command == atomic::ATOMIC_REQUEST {
            self.s.now = call.now;
            return self.states.invoke(ID, fields, call, &mut self.s, out);
        }
        self.run(call.now, out, |s| match command {
            cmd::SETPOINT_RAISE_LOWER => {
                let (Some(m), Some(amount)) = (
                    crate::fields::uint(fields, 0),
                    crate::fields::get(fields, 1).and_then(int),
                ) else {
                    return status(Status::INVALID_COMMAND);
                };
                let amount = i16::try_from(amount * 10).unwrap_or(0);
                match s.raise_lower(u8::try_from(m).unwrap_or(u8::MAX), amount) {
                    Ok(()) => status(Status::SUCCESS),
                    Err(e) => status(e),
                }
            }
            cmd::SET_ACTIVE_SCHEDULE_REQUEST => {
                let Some(h) = crate::fields::bytes(fields, 0) else {
                    return status(Status::INVALID_COMMAND);
                };
                if s.schedule(h).is_none() {
                    return status(Status::INVALID_COMMAND);
                }
                s.active_schedule = Some(h.to_vec());
                s.follow_schedule_again();
                status(Status::SUCCESS)
            }
            cmd::SET_ACTIVE_PRESET_REQUEST => match crate::fields::get(fields, 0) {
                Some(Value::Null) => {
                    s.active_preset = None;
                    status(Status::SUCCESS)
                }
                Some(Value::Bytes(h)) => {
                    let h = h.clone();
                    if s.activate_preset(&h, By::Client) {
                        status(Status::SUCCESS)
                    } else {
                        status(Status::INVALID_COMMAND)
                    }
                }
                _ => status(Status::INVALID_COMMAND),
            },
            cmd::ADD_THERMOSTAT_SUGGESTION => s.add_suggestion(fields),
            cmd::REMOVE_THERMOSTAT_SUGGESTION => {
                let id = crate::fields::uint(fields, 0);
                let n = s.suggestions.len();
                s.suggestions.retain(|x| Some(u64::from(x.id)) != id);
                if s.suggestions.len() == n {
                    return status(Status::NOT_FOUND);
                }
                s.reevaluate();
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        })
    }

    pub(crate) fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let before = self.s.snapshot();
        let effect = self.s.effect();
        self.s.now = now;
        let r = self.s.report(attribute, value);
        // The thing's own changes are not told back to it, except one the
        // node then made (EmergencyHeat).
        let after_report = self.s.effect();
        self.s.diff(&before, effect, false, out);
        if r.is_ok()
            && after_report.system_mode != effect.system_mode
            && attribute != attr::SYSTEM_MODE
        {
            out.effects.push(Effect::Thermostat(after_report));
        }
        r
    }

    pub(crate) fn next_due(&self) -> Option<u64> {
        [
            self.states.next_due(),
            self.s.hold_until,
            self.s.suggestion_due,
            self.s.schedule_due,
            #[cfg(feature = "provisional")]
            self.events.next_due(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(crate) fn tick(&mut self, now: u64, out: &mut Out) {
        self.states.tick(now);
        self.run(now, out, |s| {
            if s.hold_until.is_some_and(|t| t <= now) {
                // App 4.3.11.52: the hold ends at its expiry.
                s.hold = 0;
                s.hold_changed();
                s.follow_schedule_again();
            }
            if s.suggestion_due.is_some_and(|t| t <= now) {
                s.reevaluate();
            }
            if s.schedule_due.is_some_and(|t| t <= now) {
                s.follow_schedule();
            }
        });
    }

    pub(crate) fn remove_fabric(&mut self, fabric: u8) {
        self.states.remove_fabric(fabric);
    }

    /// The System Time last seen.
    pub(crate) fn now(&self) -> u64 {
        self.s.now
    }

    pub(crate) fn save(&self) -> Value {
        self.s.save()
    }

    pub(crate) fn restore(&mut self, saved: &Value) {
        // What was restored is what stands: no change to tell of.
        #[cfg(feature = "provisional")]
        {
            self.events = Default::default();
        }
        self.s.restore(saved);
    }

    /// After a restart: the suggestions, schedule and hold go on.
    pub(crate) fn resume(&mut self, now: u64, out: &mut Out) {
        self.run(now, out, |s| {
            s.reevaluate();
            s.follow_schedule_again();
        });
    }
}

impl super::Device {
    /// With a Thermostat cluster (App 4.3).
    pub fn with_thermostat(mut self, config: Config) -> Self {
        self.thermostat = Some(Thermostat::new(config));
        self
    }
}
