//! The Device Energy Management cluster (App 9.2): an Energy Smart
//! Appliance (ESA) describes itself and its power limits, reports its
//! state and forecast, and lets an Energy Management System adjust its
//! power, start time, slots or constraints, or pause it.
//!
//! The application reports what the thing knows of itself: ESAState
//! (Offline, Online or Fault; the node adds PowerAdjustActive and Paused
//! from the sessions it runs), OptOutState, AbsMinPower and AbsMaxPower,
//! the PowerAdjustmentCapability list and the Forecast. The node owns the
//! ForecastID (it counts up whenever the forecast changes, by a report or
//! a command), runs the power adjustment and pause timers, generates the
//! events, applies the opt-out rules, and hands each accepted request to
//! the application as an [`Effect::DeviceEnergy`](super::Effect). The
//! Forecast's ElapsedSlotTime and RemainingSlotTime run on from the last
//! report while the ESA is not paused; the Forecast and the
//! PowerAdjustmentCapability are marked for report at most once each ten
//! seconds, except where App 9.2.8.6 and 9.2.8.7 allow it at once.
//!
//! On a device that follows its thing's reports
//! ([`Device::following_reports`](super::Device::following_reports)) a
//! request is checked as usual and handed over, and nothing here moves
//! until the thing reports what it did: it reports every ESAState
//! (PowerAdjustActive and Paused too), the PowerAdjustmentCapability's
//! Cause and the forecast it plans after a request. The node then begins
//! and ends the session and the pause from those reports, with their
//! events, and runs no timers of its own for them.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Response, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::quiet::{int, members};
use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::{NO_FIELDS, event_def};
use crate::clusters::{ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0098;
/// ClusterRevision (App 9.2.1).
pub const REVISION: u16 = 4;

/// Feature bits (App 9.2.4).
pub mod feature {
    /// PowerAdjustment (PA).
    pub const PA: u32 = 1 << 0;
    /// PowerForecastReporting (PFR).
    pub const PFR: u32 = 1 << 1;
    /// StateForecastReporting (SFR).
    pub const SFR: u32 = 1 << 2;
    /// StartTimeAdjustment (STA).
    pub const STA: u32 = 1 << 3;
    /// Pausable (PAU).
    pub const PAU: u32 = 1 << 4;
    /// ForecastAdjustment (FA).
    pub const FA: u32 = 1 << 5;
    /// ConstraintBasedAdjustment (CON).
    pub const CON: u32 = 1 << 6;
}

/// Attribute IDs (App 9.2.8).
pub mod attr {
    #![allow(missing_docs)]
    pub const ESA_TYPE: u32 = 0x0000;
    pub const ESA_CAN_GENERATE: u32 = 0x0001;
    pub const ESA_STATE: u32 = 0x0002;
    pub const ABS_MIN_POWER: u32 = 0x0003;
    pub const ABS_MAX_POWER: u32 = 0x0004;
    pub const POWER_ADJUSTMENT_CAPABILITY: u32 = 0x0005;
    pub const FORECAST: u32 = 0x0006;
    pub const OPT_OUT_STATE: u32 = 0x0007;
}

/// Command IDs (App 9.2.9).
pub mod cmd {
    #![allow(missing_docs)]
    pub const POWER_ADJUST_REQUEST: u32 = 0x00;
    pub const CANCEL_POWER_ADJUST_REQUEST: u32 = 0x01;
    pub const START_TIME_ADJUST_REQUEST: u32 = 0x02;
    pub const PAUSE_REQUEST: u32 = 0x03;
    pub const RESUME_REQUEST: u32 = 0x04;
    pub const MODIFY_FORECAST_REQUEST: u32 = 0x05;
    pub const REQUEST_CONSTRAINT_BASED_FORECAST: u32 = 0x06;
    pub const CANCEL_REQUEST: u32 = 0x07;
}

/// Event IDs (App 9.2.10).
pub mod event {
    #![allow(missing_docs)]
    pub const POWER_ADJUST_START: u32 = 0x00;
    pub const POWER_ADJUST_END: u32 = 0x01;
    pub const PAUSED: u32 = 0x02;
    pub const RESUMED: u32 = 0x03;
}

/// ESATypeEnum (App 9.2.7.2).
pub mod esa_type {
    #![allow(missing_docs)]
    pub const EVSE: u8 = 0;
    pub const SPACE_HEATING: u8 = 1;
    pub const WATER_HEATING: u8 = 2;
    pub const SPACE_COOLING: u8 = 3;
    pub const SPACE_HEATING_COOLING: u8 = 4;
    pub const BATTERY_STORAGE: u8 = 5;
    pub const SOLAR_PV: u8 = 6;
    pub const FRIDGE_FREEZER: u8 = 7;
    pub const WASHING_MACHINE: u8 = 8;
    pub const DISHWASHER: u8 = 9;
    pub const COOKING: u8 = 10;
    pub const HOME_WATER_PUMP: u8 = 11;
    pub const IRRIGATION_WATER_PUMP: u8 = 12;
    pub const POOL_PUMP: u8 = 13;
    pub const OTHER: u8 = 255;
}

/// ESAStateEnum (App 9.2.7.3).
pub mod esa_state {
    #![allow(missing_docs)]
    pub const OFFLINE: u8 = 0;
    pub const ONLINE: u8 = 1;
    pub const FAULT: u8 = 2;
    pub const POWER_ADJUST_ACTIVE: u8 = 3;
    pub const PAUSED: u8 = 4;
}

/// OptOutStateEnum (App 9.2.7.4).
pub mod opt_out {
    #![allow(missing_docs)]
    pub const NO_OPT_OUT: u8 = 0;
    pub const LOCAL_OPT_OUT: u8 = 1;
    pub const GRID_OPT_OUT: u8 = 2;
    pub const OPT_OUT: u8 = 3;
}

/// CauseEnum (App 9.2.7.5).
pub mod cause {
    #![allow(missing_docs)]
    pub const NORMAL_COMPLETION: u8 = 0;
    pub const OFFLINE: u8 = 1;
    pub const FAULT: u8 = 2;
    pub const USER_OPT_OUT: u8 = 3;
    pub const CANCELLED: u8 = 4;
}

/// AdjustmentCauseEnum (App 9.2.7.6).
pub mod adjustment_cause {
    #![allow(missing_docs)]
    pub const LOCAL_OPTIMIZATION: u8 = 0;
    pub const GRID_OPTIMIZATION: u8 = 1;
}

/// ForecastUpdateReasonEnum (App 9.2.7.7).
pub mod update_reason {
    #![allow(missing_docs)]
    pub const INTERNAL_OPTIMIZATION: u8 = 0;
    pub const LOCAL_OPTIMIZATION: u8 = 1;
    pub const GRID_OPTIMIZATION: u8 = 2;
}

/// PowerAdjustReasonEnum (App 9.2.7.8).
pub mod adjust_reason {
    #![allow(missing_docs)]
    pub const NO_ADJUSTMENT: u8 = 0;
    pub const LOCAL_OPTIMIZATION_ADJUSTMENT: u8 = 1;
    pub const GRID_OPTIMIZATION_ADJUSTMENT: u8 = 2;
}

/// CostTypeEnum (App 9.2.7.1).
pub mod cost_type {
    #![allow(missing_docs)]
    pub const FINANCIAL: u8 = 0;
    pub const GHG_EMISSIONS: u8 = 1;
    pub const COMFORT: u8 = 2;
    pub const TEMPERATURE: u8 = 3;
}

/// The ten seconds between two marks of the Forecast or of
/// PowerAdjustmentCapability (App 9.2.8.6, 9.2.8.7), in ms.
pub const QUIET_SPACING: u64 = 10_000;

// ----- definitions ----------------------------------------------------------

static FEATURES: [FeatureDef; 7] = [
    FeatureDef {
        bit: 0,
        code: "PA",
        name: "PowerAdjustment",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "PFR",
        name: "PowerForecastReporting",
        conformance: "[!PA].a, (STA | PAU | FA | CON), O",
    },
    FeatureDef {
        bit: 2,
        code: "SFR",
        name: "StateForecastReporting",
        conformance: "[!PA].a",
    },
    FeatureDef {
        bit: 3,
        code: "STA",
        name: "StartTimeAdjustment",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "PAU",
        name: "Pausable",
        conformance: "O",
    },
    FeatureDef {
        bit: 5,
        code: "FA",
        name: "ForecastAdjustment",
        conformance: "O",
    },
    FeatureDef {
        bit: 6,
        code: "CON",
        name: "ConstraintBasedAdjustment",
        conformance: "O",
    },
];

const fn enum8(values: &'static [EnumValue]) -> DataType {
    DataType {
        kind: Kind::Enum { bytes: 1, values },
        nullable: false,
        constraint: Constraint::All,
    }
}

const fn list(entry: &'static DataType, max: i128) -> DataType {
    DataType {
        kind: Kind::List(entry),
        nullable: false,
        constraint: Constraint::Max(max),
    }
}

const fn structure(s: &'static StructDef) -> DataType {
    DataType {
        kind: Kind::Struct(s),
        nullable: false,
        constraint: Constraint::All,
    }
}

static COST_TYPES: [EnumValue; 4] = [
    ev(0, "Financial", "M"),
    ev(1, "GHGEmissions", "M"),
    ev(2, "Comfort", "M"),
    ev(3, "Temperature", "M"),
];
static ESA_TYPES: [EnumValue; 15] = [
    ev(0, "EVSE", "O"),
    ev(1, "SpaceHeating", "O"),
    ev(2, "WaterHeating", "O"),
    ev(3, "SpaceCooling", "O"),
    ev(4, "SpaceHeatingCooling", "O"),
    ev(5, "BatteryStorage", "O"),
    ev(6, "SolarPV", "O"),
    ev(7, "FridgeFreezer", "O"),
    ev(8, "WashingMachine", "O"),
    ev(9, "Dishwasher", "O"),
    ev(10, "Cooking", "O"),
    ev(11, "HomeWaterPump", "O"),
    ev(12, "IrrigationWaterPump", "O"),
    ev(13, "PoolPump", "O"),
    ev(255, "Other", "O"),
];
static ESA_STATES: [EnumValue; 5] = [
    ev(0, "Offline", "M"),
    ev(1, "Online", "M"),
    ev(2, "Fault", "M"),
    ev(3, "PowerAdjustActive", "PA"),
    ev(4, "Paused", "PAU"),
];
static OPT_OUT_STATES: [EnumValue; 4] = [
    ev(0, "NoOptOut", "M"),
    ev(1, "LocalOptOut", "M"),
    ev(2, "GridOptOut", "M"),
    ev(3, "OptOut", "M"),
];
static CAUSES: [EnumValue; 5] = [
    ev(0, "NormalCompletion", "M"),
    ev(1, "Offline", "M"),
    ev(2, "Fault", "M"),
    ev(3, "UserOptOut", "M"),
    ev(4, "Cancelled", "M"),
];
static ADJUSTMENT_CAUSES: [EnumValue; 2] = [
    ev(0, "LocalOptimization", "M"),
    ev(1, "GridOptimization", "M"),
];
static UPDATE_REASONS: [EnumValue; 3] = [
    ev(0, "InternalOptimization", "M"),
    ev(1, "LocalOptimization", "M"),
    ev(2, "GridOptimization", "M"),
];
static ADJUST_REASONS: [EnumValue; 3] = [
    ev(0, "NoAdjustment", "M"),
    ev(1, "LocalOptimizationAdjustment", "M"),
    ev(2, "GridOptimizationAdjustment", "M"),
];

static COST_TYPE: DataType = enum8(&COST_TYPES);
static ESA_TYPE: DataType = enum8(&ESA_TYPES);
static ESA_STATE: DataType = enum8(&ESA_STATES);
static OPT_OUT_STATE: DataType = enum8(&OPT_OUT_STATES);
static CAUSE: DataType = enum8(&CAUSES);
static ADJUSTMENT_CAUSE: DataType = enum8(&ADJUSTMENT_CAUSES);
static UPDATE_REASON: DataType = enum8(&UPDATE_REASONS);
static ADJUST_REASON: DataType = enum8(&ADJUST_REASONS);

static COST_FIELDS: [Field; 4] = [
    f(0, "CostType", &COST_TYPE, "M"),
    f(1, "Value", &t::INT32, "M"),
    f(2, "DecimalPoints", &t::UINT8, "M"),
    f(
        3,
        "Currency",
        &t::UINT16.constrained(Constraint::Max(999)),
        "O",
    ),
];
static COST_STRUCT: StructDef = StructDef {
    name: "CostStruct",
    fields: &COST_FIELDS,
    fabric_scoped: false,
};
static COST: DataType = structure(&COST_STRUCT);
static COSTS: DataType = list(&COST, 5);

static ADJUST_FIELDS: [Field; 4] = [
    f(0, "MinPower", &t::POWER_MW, "M"),
    f(1, "MaxPower", &t::POWER_MW, "M"),
    f(2, "MinDuration", &t::ELAPSED_S, "M"),
    f(3, "MaxDuration", &t::ELAPSED_S, "M"),
];
static ADJUST_STRUCT: StructDef = StructDef {
    name: "PowerAdjustStruct",
    fields: &ADJUST_FIELDS,
    fabric_scoped: false,
};
static ADJUST: DataType = structure(&ADJUST_STRUCT);
static ADJUSTS_N: DataType = list(&ADJUST, 8).nullable();
static CAPABILITY_FIELDS: [Field; 2] = [
    f(0, "PowerAdjustCapability", &ADJUSTS_N, "M"),
    f(1, "Cause", &ADJUST_REASON, "M"),
];
static CAPABILITY_STRUCT: StructDef = StructDef {
    name: "PowerAdjustCapabilityStruct",
    fields: &CAPABILITY_FIELDS,
    fabric_scoped: false,
};
static CAPABILITY_N: DataType = structure(&CAPABILITY_STRUCT).nullable();

static SLOT_FIELDS: [Field; 18] = [
    f(0, "MinDuration", &t::ELAPSED_S, "M"),
    f(1, "MaxDuration", &t::ELAPSED_S, "M"),
    f(2, "DefaultDuration", &t::ELAPSED_S, "M"),
    f(3, "ElapsedSlotTime", &t::ELAPSED_S, "M"),
    f(4, "RemainingSlotTime", &t::ELAPSED_S, "M"),
    f(5, "SlotIsPausable", &t::BOOL, "PAU"),
    f(6, "MinPauseDuration", &t::ELAPSED_S, "PAU"),
    f(7, "MaxPauseDuration", &t::ELAPSED_S, "PAU"),
    f(8, "ManufacturerESAState", &t::UINT16, "SFR"),
    f(9, "NominalPower", &t::POWER_MW, "PFR"),
    f(10, "MinPower", &t::POWER_MW, "PFR"),
    f(11, "MaxPower", &t::POWER_MW, "PFR"),
    f(12, "NominalEnergy", &t::ENERGY_MWH, "PFR"),
    f(13, "Costs", &COSTS, "O"),
    f(14, "MinPowerAdjustment", &t::POWER_MW, "FA & PFR"),
    f(15, "MaxPowerAdjustment", &t::POWER_MW, "FA & PFR"),
    f(16, "MinDurationAdjustment", &t::ELAPSED_S, "FA"),
    f(17, "MaxDurationAdjustment", &t::ELAPSED_S, "FA"),
];
static SLOT_STRUCT: StructDef = StructDef {
    name: "SlotStruct",
    fields: &SLOT_FIELDS,
    fabric_scoped: false,
};
static SLOT: DataType = structure(&SLOT_STRUCT);
static SLOTS: DataType = list(&SLOT, 10);
static FORECAST_FIELDS: [Field; 9] = [
    f(0, "ForecastID", &t::UINT32, "M"),
    f(1, "ActiveSlotNumber", &t::UINT16.nullable(), "M"),
    f(2, "StartTime", &t::EPOCH_S, "M"),
    f(3, "EndTime", &t::EPOCH_S, "M"),
    f(4, "EarliestStartTime", &t::EPOCH_S.nullable(), "STA"),
    f(5, "LatestEndTime", &t::EPOCH_S, "STA"),
    f(6, "IsPausable", &t::BOOL, "M"),
    f(7, "Slots", &SLOTS, "M"),
    f(8, "ForecastUpdateReason", &UPDATE_REASON, "M"),
];
static FORECAST_STRUCT: StructDef = StructDef {
    name: "ForecastStruct",
    fields: &FORECAST_FIELDS,
    fabric_scoped: false,
};
static FORECAST_N: DataType = structure(&FORECAST_STRUCT).nullable();

static SLOT_ADJUSTMENT_FIELDS: [Field; 3] = [
    f(0, "SlotIndex", &t::UINT8, "M"),
    f(1, "NominalPower", &t::POWER_MW, "PFR"),
    f(2, "Duration", &t::ELAPSED_S, "M"),
];
static SLOT_ADJUSTMENT_STRUCT: StructDef = StructDef {
    name: "SlotAdjustmentStruct",
    fields: &SLOT_ADJUSTMENT_FIELDS,
    fabric_scoped: false,
};
static SLOT_ADJUSTMENT: DataType = structure(&SLOT_ADJUSTMENT_STRUCT);
static CONSTRAINTS_FIELDS: [Field; 5] = [
    f(0, "StartTime", &t::EPOCH_S, "M"),
    f(
        1,
        "Duration",
        &t::ELAPSED_S.constrained(Constraint::Max(86_400)),
        "M",
    ),
    f(2, "NominalPower", &t::POWER_MW, "PFR"),
    f(3, "MaximumEnergy", &t::ENERGY_MWH, "PFR"),
    f(
        4,
        "LoadControl",
        &t::INT8.constrained(Constraint::Range(-100, 100)),
        "SFR",
    ),
];
static CONSTRAINTS_STRUCT: StructDef = StructDef {
    name: "ConstraintsStruct",
    fields: &CONSTRAINTS_FIELDS,
    fabric_scoped: false,
};
static CONSTRAINTS: DataType = structure(&CONSTRAINTS_STRUCT);

const F: u16 = quality::FIXED;
const Q: u16 = quality::QUIETER_REPORTING;

static ATTRIBUTES: [AttributeDef; 8] = [
    AttributeDef::ro(attr::ESA_TYPE, "ESAType", &ESA_TYPE, "M").q(F),
    AttributeDef::ro(attr::ESA_CAN_GENERATE, "ESACanGenerate", &t::BOOL, "M").q(F),
    AttributeDef::ro(attr::ESA_STATE, "ESAState", &ESA_STATE, "M"),
    AttributeDef::ro(attr::ABS_MIN_POWER, "AbsMinPower", &t::POWER_MW, "M"),
    AttributeDef::ro(attr::ABS_MAX_POWER, "AbsMaxPower", &t::POWER_MW, "M"),
    AttributeDef::ro(
        attr::POWER_ADJUSTMENT_CAPABILITY,
        "PowerAdjustmentCapability",
        &CAPABILITY_N,
        "PA",
    )
    .q(Q),
    AttributeDef::ro(attr::FORECAST, "Forecast", &FORECAST_N, "PFR | SFR").q(Q),
    AttributeDef::ro(
        attr::OPT_OUT_STATE,
        "OptOutState",
        &OPT_OUT_STATE,
        "PA | STA | PAU | FA | CON",
    ),
];

static POWER_ADJUST_FIELDS: [Field; 3] = [
    f(0, "Power", &t::POWER_MW, "M"),
    f(1, "Duration", &t::ELAPSED_S, "M"),
    f(2, "Cause", &ADJUSTMENT_CAUSE, "M"),
];
static START_TIME_FIELDS: [Field; 2] = [
    f(0, "RequestedStartTime", &t::EPOCH_S, "M"),
    f(1, "Cause", &ADJUSTMENT_CAUSE, "M"),
];
static PAUSE_FIELDS: [Field; 2] = [
    f(0, "Duration", &t::ELAPSED_S, "M"),
    f(1, "Cause", &ADJUSTMENT_CAUSE, "M"),
];
static SLOT_ADJUSTMENTS: DataType = list(&SLOT_ADJUSTMENT, 10);
static MODIFY_FIELDS: [Field; 3] = [
    f(0, "ForecastID", &t::UINT32, "M"),
    f(1, "SlotAdjustments", &SLOT_ADJUSTMENTS, "M"),
    f(2, "Cause", &ADJUSTMENT_CAUSE, "M"),
];
static CONSTRAINTS_LIST: DataType = list(&CONSTRAINTS, 10);
static CONSTRAINT_FIELDS: [Field; 2] = [
    f(0, "Constraints", &CONSTRAINTS_LIST, "M"),
    f(1, "Cause", &ADJUSTMENT_CAUSE, "M"),
];

static COMMANDS: [CommandDef; 8] = [
    CommandDef::request(
        cmd::POWER_ADJUST_REQUEST,
        "PowerAdjustRequest",
        Response::Status,
        &POWER_ADJUST_FIELDS,
        "PA",
    ),
    CommandDef::request(
        cmd::CANCEL_POWER_ADJUST_REQUEST,
        "CancelPowerAdjustRequest",
        Response::Status,
        &NO_FIELDS,
        "PA",
    ),
    CommandDef::request(
        cmd::START_TIME_ADJUST_REQUEST,
        "StartTimeAdjustRequest",
        Response::Status,
        &START_TIME_FIELDS,
        "STA",
    ),
    CommandDef::request(
        cmd::PAUSE_REQUEST,
        "PauseRequest",
        Response::Status,
        &PAUSE_FIELDS,
        "PAU",
    ),
    CommandDef::request(
        cmd::RESUME_REQUEST,
        "ResumeRequest",
        Response::Status,
        &NO_FIELDS,
        "PAU",
    ),
    CommandDef::request(
        cmd::MODIFY_FORECAST_REQUEST,
        "ModifyForecastRequest",
        Response::Status,
        &MODIFY_FIELDS,
        "FA",
    ),
    CommandDef::request(
        cmd::REQUEST_CONSTRAINT_BASED_FORECAST,
        "RequestConstraintBasedForecast",
        Response::Status,
        &CONSTRAINT_FIELDS,
        "CON",
    ),
    CommandDef::request(
        cmd::CANCEL_REQUEST,
        "CancelRequest",
        Response::Status,
        &NO_FIELDS,
        "STA | FA | CON",
    ),
];

static END_FIELDS: [Field; 3] = [
    f(0, "Cause", &CAUSE, "M"),
    f(1, "Duration", &t::ELAPSED_S, "M"),
    f(2, "EnergyUse", &t::ENERGY_MWH, "M"),
];
static RESUMED_FIELDS: [Field; 1] = [f(0, "Cause", &CAUSE, "M")];
static EVENTS: [EventDef; 4] = [
    event_def(
        event::POWER_ADJUST_START,
        "PowerAdjustStart",
        Priority::Info,
        &NO_FIELDS,
        "PA",
    ),
    event_def(
        event::POWER_ADJUST_END,
        "PowerAdjustEnd",
        Priority::Info,
        &END_FIELDS,
        "PA",
    ),
    event_def(event::PAUSED, "Paused", Priority::Info, &NO_FIELDS, "PAU"),
    event_def(
        event::RESUMED,
        "Resumed",
        Priority::Info,
        &RESUMED_FIELDS,
        "PAU",
    ),
];

/// The cluster definition (App 9.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Device Energy Management",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

// ----- the data types as Rust values ------------------------------------------

fn u32_of(v: &Value) -> Option<u32> {
    super::uint(v).and_then(|n| u32::try_from(n).ok())
}

fn bool_of(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

fn list_of(v: &Value) -> Option<&[Element]> {
    match v {
        Value::Array(l) => Some(l),
        _ => None,
    }
}

/// A cost of running a slot (CostStruct, App 9.2.7.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cost {
    /// CostTypeEnum.
    pub cost_type: u8,
    /// Value, with `decimal_points` digits after the point.
    pub value: i32,
    /// DecimalPoints.
    pub decimal_points: u8,
    /// Currency (ISO 4217 numeric code, at most 999); needed for a
    /// Financial cost.
    pub currency: Option<u16>,
}

impl Cost {
    fn value(&self) -> Value {
        let mut m = vec![
            ctx(0, Value::Unsigned(self.cost_type.into())),
            ctx(1, Value::Signed(self.value.into())),
            ctx(2, Value::Unsigned(self.decimal_points.into())),
        ];
        if let Some(c) = self.currency {
            m.push(ctx(3, Value::Unsigned(c.into())));
        }
        Value::Structure(m)
    }

    fn parse(v: &Value) -> Result<Self, Status> {
        let m = members(v).ok_or(Status::INVALID_DATA_TYPE)?;
        let need = |n: u8| m.get(&n).copied().ok_or(Status::INVALID_DATA_TYPE);
        let cost_type = super::uint(need(0)?).ok_or(Status::INVALID_DATA_TYPE)?;
        let value = int(need(1)?)
            .and_then(|n| i32::try_from(n).ok())
            .ok_or(Status::CONSTRAINT_ERROR)?;
        let decimal_points = super::uint(need(2)?)
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Status::CONSTRAINT_ERROR)?;
        let currency = match m.get(&3) {
            None => None,
            Some(v) => Some(
                super::uint(v)
                    .filter(|c| *c <= 999)
                    .ok_or(Status::CONSTRAINT_ERROR)? as u16,
            ),
        };
        if cost_type > u64::from(cost_type::TEMPERATURE)
            || (cost_type == u64::from(cost_type::FINANCIAL) && currency.is_none())
        {
            return Err(Status::CONSTRAINT_ERROR);
        }
        Ok(Self {
            cost_type: cost_type as u8,
            value,
            decimal_points,
            currency,
        })
    }
}

/// A way the ESA's power can be adjusted now (PowerAdjustStruct, App
/// 9.2.7.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerAdjust {
    /// MinPower, in mW.
    pub min_power: i64,
    /// MaxPower, in mW, at least `min_power`.
    pub max_power: i64,
    /// MinDuration, in s.
    pub min_duration: u32,
    /// MaxDuration, in s, at least `min_duration`.
    pub max_duration: u32,
}

impl PowerAdjust {
    fn value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Signed(self.min_power)),
            ctx(1, Value::Signed(self.max_power)),
            ctx(2, Value::Unsigned(self.min_duration.into())),
            ctx(3, Value::Unsigned(self.max_duration.into())),
        ])
    }

    fn parse(v: &Value) -> Result<Self, Status> {
        let m = members(v).ok_or(Status::INVALID_DATA_TYPE)?;
        let i = |n: u8| {
            m.get(&n)
                .and_then(|v| int(v))
                .ok_or(Status::INVALID_DATA_TYPE)
        };
        let u = |n: u8| {
            m.get(&n)
                .and_then(|v| u32_of(v))
                .ok_or(Status::INVALID_DATA_TYPE)
        };
        let a = Self {
            min_power: i(0)?,
            max_power: i(1)?,
            min_duration: u(2)?,
            max_duration: u(3)?,
        };
        if a.max_power < a.min_power || a.max_duration < a.min_duration {
            return Err(Status::CONSTRAINT_ERROR);
        }
        Ok(a)
    }

    fn fits(&self, power: i64, duration: u32) -> bool {
        (self.min_power..=self.max_power).contains(&power)
            && (self.min_duration..=self.max_duration).contains(&duration)
    }
}

/// The PowerAdjustmentCapability value the application reports: the
/// adjustments possible now (`Some(empty)` for none), or `None` for a
/// null list. The node fills in the Cause.
pub fn capability_value(adjustments: Option<&[PowerAdjust]>) -> Value {
    Value::Structure(vec![
        ctx(
            0,
            adjustments.map_or(Value::Null, |l| {
                Value::Array(l.iter().map(|a| Element::anonymous(a.value())).collect())
            }),
        ),
        ctx(1, Value::Unsigned(adjust_reason::NO_ADJUSTMENT.into())),
    ])
}

/// One stage of the ESA's planned operation (SlotStruct, App 9.2.7.14).
/// The optional members are those of the cluster's features: Pausable
/// for the pause members, StateForecastReporting for
/// `manufacturer_state`, PowerForecastReporting for the powers and
/// energy, ForecastAdjustment for the adjustment limits (the power ones
/// with PowerForecastReporting).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Slot {
    /// MinDuration, in s.
    pub min_duration: u32,
    /// MaxDuration, in s.
    pub max_duration: u32,
    /// DefaultDuration, in s.
    pub default_duration: u32,
    /// ElapsedSlotTime, in s, as of the report.
    pub elapsed: u32,
    /// RemainingSlotTime, in s, as of the report.
    pub remaining: u32,
    /// SlotIsPausable.
    pub pausable: Option<bool>,
    /// MinPauseDuration, in s.
    pub min_pause: Option<u32>,
    /// MaxPauseDuration, in s.
    pub max_pause: Option<u32>,
    /// ManufacturerESAState.
    pub manufacturer_state: Option<u16>,
    /// NominalPower, in mW.
    pub nominal_power: Option<i64>,
    /// MinPower, in mW.
    pub min_power: Option<i64>,
    /// MaxPower, in mW.
    pub max_power: Option<i64>,
    /// NominalEnergy, in mWh.
    pub nominal_energy: Option<i64>,
    /// Costs, at most 5.
    pub costs: Option<Vec<Cost>>,
    /// MinPowerAdjustment, in mW.
    pub min_power_adjustment: Option<i64>,
    /// MaxPowerAdjustment, in mW.
    pub max_power_adjustment: Option<i64>,
    /// MinDurationAdjustment, in s.
    pub min_duration_adjustment: Option<u32>,
    /// MaxDurationAdjustment, in s.
    pub max_duration_adjustment: Option<u32>,
}

impl Slot {
    fn value(&self, elapsed: u32, remaining: u32) -> Value {
        let mut m = vec![
            ctx(0, Value::Unsigned(self.min_duration.into())),
            ctx(1, Value::Unsigned(self.max_duration.into())),
            ctx(2, Value::Unsigned(self.default_duration.into())),
            ctx(3, Value::Unsigned(elapsed.into())),
            ctx(4, Value::Unsigned(remaining.into())),
        ];
        let u = |n: u8, v: Option<u32>| v.map(|v| ctx(n, Value::Unsigned(v.into())));
        let i = |n: u8, v: Option<i64>| v.map(|v| ctx(n, Value::Signed(v)));
        m.extend(self.pausable.map(|b| ctx(5, Value::Bool(b))));
        m.extend(u(6, self.min_pause));
        m.extend(u(7, self.max_pause));
        m.extend(u(8, self.manufacturer_state.map(u32::from)));
        m.extend(i(9, self.nominal_power));
        m.extend(i(10, self.min_power));
        m.extend(i(11, self.max_power));
        m.extend(i(12, self.nominal_energy));
        if let Some(c) = &self.costs {
            m.push(ctx(
                13,
                Value::Array(c.iter().map(|c| Element::anonymous(c.value())).collect()),
            ));
        }
        m.extend(i(14, self.min_power_adjustment));
        m.extend(i(15, self.max_power_adjustment));
        m.extend(u(16, self.min_duration_adjustment));
        m.extend(u(17, self.max_duration_adjustment));
        Value::Structure(m)
    }

    /// A slot as reported, with the members the features call for and
    /// no others.
    fn parse(v: &Value, features: u32) -> Result<Self, Status> {
        let m = members(v).ok_or(Status::INVALID_DATA_TYPE)?;
        let has = |b: u32| features & b != 0;
        let wanted = |n: u8| match n {
            0..=4 => true,
            5..=7 => has(feature::PAU),
            8 => has(feature::SFR),
            9..=12 => has(feature::PFR),
            13 => true,
            14 | 15 => has(feature::FA) && has(feature::PFR),
            16 | 17 => has(feature::FA),
            _ => false,
        };
        for n in m.keys() {
            if !wanted(*n) {
                return Err(Status::CONSTRAINT_ERROR);
            }
        }
        let need = |n: u8| -> Result<Option<&Value>, Status> {
            match m.get(&n) {
                Some(v) => Ok(Some(*v)),
                None if wanted(n) && n != 13 => Err(Status::INVALID_DATA_TYPE),
                None => Ok(None),
            }
        };
        let u = |n: u8| -> Result<Option<u32>, Status> {
            need(n)?
                .map(|v| u32_of(v).ok_or(Status::INVALID_DATA_TYPE))
                .transpose()
        };
        let i = |n: u8| -> Result<Option<i64>, Status> {
            need(n)?
                .map(|v| int(v).ok_or(Status::INVALID_DATA_TYPE))
                .transpose()
        };
        let costs = match m.get(&13) {
            None => None,
            Some(v) => {
                let l = list_of(v).ok_or(Status::INVALID_DATA_TYPE)?;
                if l.len() > 5 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                Some(
                    l.iter()
                        .map(|e| Cost::parse(&e.value))
                        .collect::<Result<Vec<_>, _>>()?,
                )
            }
        };
        let req = |x: Option<u32>| x.ok_or(Status::INVALID_DATA_TYPE);
        Ok(Self {
            min_duration: req(u(0)?)?,
            max_duration: req(u(1)?)?,
            default_duration: req(u(2)?)?,
            elapsed: req(u(3)?)?,
            remaining: req(u(4)?)?,
            pausable: need(5)?
                .map(|v| bool_of(v).ok_or(Status::INVALID_DATA_TYPE))
                .transpose()?,
            min_pause: u(6)?,
            max_pause: u(7)?,
            manufacturer_state: u(8)?
                .map(|n| u16::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR))
                .transpose()?,
            nominal_power: i(9)?,
            min_power: i(10)?,
            max_power: i(11)?,
            nominal_energy: i(12)?,
            costs,
            min_power_adjustment: i(14)?,
            max_power_adjustment: i(15)?,
            min_duration_adjustment: u(16)?,
            max_duration_adjustment: u(17)?,
        })
    }
}

/// The ESA's planned operation (ForecastStruct, App 9.2.7.13). The node
/// sets ForecastID itself; the one reported is not used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forecast {
    /// ForecastID (the node's own).
    pub id: u32,
    /// ActiveSlotNumber: the slot running, or None before the start.
    pub active_slot: Option<u16>,
    /// StartTime, in epoch-s (UTC).
    pub start: u32,
    /// EndTime, in epoch-s.
    pub end: u32,
    /// EarliestStartTime with StartTimeAdjustment: Some(None) for null
    /// (it can start at once).
    pub earliest_start: Option<Option<u32>>,
    /// LatestEndTime with StartTimeAdjustment.
    pub latest_end: Option<u32>,
    /// IsPausable: true when some slot is pausable.
    pub is_pausable: bool,
    /// Slots: 1 to 10.
    pub slots: Vec<Slot>,
    /// ForecastUpdateReason.
    pub reason: u8,
}

impl Forecast {
    /// The Forecast value to report, as of the report.
    pub fn value(&self) -> Value {
        self.value_with(None)
    }

    fn value_with(&self, active: Option<(u32, u32)>) -> Value {
        let mut m = vec![
            ctx(0, Value::Unsigned(self.id.into())),
            ctx(1, super::opt_u(self.active_slot)),
            ctx(2, Value::Unsigned(self.start.into())),
            ctx(3, Value::Unsigned(self.end.into())),
        ];
        if let Some(e) = self.earliest_start {
            m.push(ctx(4, super::opt_u(e)));
        }
        if let Some(l) = self.latest_end {
            m.push(ctx(5, Value::Unsigned(l.into())));
        }
        m.push(ctx(6, Value::Bool(self.is_pausable)));
        let slots = self
            .slots
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let (e, r) = match (active, self.active_slot) {
                    (Some(t), Some(a)) if usize::from(a) == i => t,
                    _ => (s.elapsed, s.remaining),
                };
                Element::anonymous(s.value(e, r))
            })
            .collect();
        m.push(ctx(7, Value::Array(slots)));
        m.push(ctx(8, Value::Unsigned(self.reason.into())));
        Value::Structure(m)
    }

    fn parse(v: &Value, features: u32) -> Result<Self, Status> {
        let m = members(v).ok_or(Status::INVALID_DATA_TYPE)?;
        let sta = features & feature::STA != 0;
        if m.keys().any(|k| *k > 8) || (!sta && (m.contains_key(&4) || m.contains_key(&5))) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let need = |n: u8| m.get(&n).copied().ok_or(Status::INVALID_DATA_TYPE);
        let active_slot = super::nullable(need(1)?)
            .ok_or(Status::INVALID_DATA_TYPE)?
            .map(|n| u16::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR))
            .transpose()?;
        let start = u32_of(need(2)?).ok_or(Status::INVALID_DATA_TYPE)?;
        let end = u32_of(need(3)?).ok_or(Status::INVALID_DATA_TYPE)?;
        let (earliest_start, latest_end) = if sta {
            let e = super::nullable(need(4)?)
                .ok_or(Status::INVALID_DATA_TYPE)?
                .map(|n| u32::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR))
                .transpose()?;
            (
                Some(e),
                Some(u32_of(need(5)?).ok_or(Status::INVALID_DATA_TYPE)?),
            )
        } else {
            (None, None)
        };
        let is_pausable = bool_of(need(6)?).ok_or(Status::INVALID_DATA_TYPE)?;
        let slots = list_of(need(7)?)
            .ok_or(Status::INVALID_DATA_TYPE)?
            .iter()
            .map(|e| Slot::parse(&e.value, features))
            .collect::<Result<Vec<_>, _>>()?;
        let reason = super::uint(need(8)?).ok_or(Status::INVALID_DATA_TYPE)?;
        let f = Self {
            id: 0,
            active_slot,
            start,
            end,
            earliest_start,
            latest_end,
            is_pausable,
            slots,
            reason: u8::try_from(reason).map_err(|_| Status::CONSTRAINT_ERROR)?,
        };
        f.valid().then_some(f).ok_or(Status::CONSTRAINT_ERROR)
    }

    /// The constraints of App 9.2.7.13 and 9.2.7.14: 1 to 10 slots, the
    /// active one among them, the end not before the start, IsPausable
    /// when a slot is, each slot's limits in order, and no elapsed time
    /// in a slot not yet begun.
    fn valid(&self) -> bool {
        let slot_ok = |s: &Slot| {
            s.min_duration <= s.max_duration
                && (s.min_duration..=s.max_duration).contains(&s.default_duration)
                && match (s.min_pause, s.max_pause) {
                    (Some(a), Some(b)) => a <= b,
                    _ => true,
                }
                && match (s.min_power, s.max_power) {
                    (Some(a), Some(b)) => a <= b,
                    _ => true,
                }
                && match (s.min_power_adjustment, s.max_power_adjustment) {
                    (Some(a), Some(b)) => a <= b,
                    _ => true,
                }
                && match (s.min_duration_adjustment, s.max_duration_adjustment) {
                    (Some(a), Some(b)) => a <= b,
                    _ => true,
                }
        };
        (1..=10).contains(&self.slots.len())
            && self
                .active_slot
                .is_none_or(|a| usize::from(a) < self.slots.len())
            && self.end >= self.start
            && self.reason <= update_reason::GRID_OPTIMIZATION
            && (self.is_pausable || !self.slots.iter().any(|s| s.pausable == Some(true)))
            && self.slots.iter().all(slot_ok)
            // A slot not yet begun has no time elapsed in it (9.2.7.14.4).
            && self.slots.iter().enumerate().all(|(i, s)| {
                s.elapsed == 0 || self.active_slot.is_some_and(|a| i <= usize::from(a))
            })
    }
}

/// A change of one slot an EMS asks for (SlotAdjustmentStruct, App
/// 9.2.7.15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotAdjustment {
    /// SlotIndex.
    pub slot_index: u8,
    /// NominalPower in mW, with PowerForecastReporting.
    pub nominal_power: Option<i64>,
    /// Duration, in s.
    pub duration: u32,
}

/// A period an EMS asks the ESA to plan around (ConstraintsStruct, App
/// 9.2.7.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constraints {
    /// StartTime, in epoch-s.
    pub start: u32,
    /// Duration, in s, at most a day.
    pub duration: u32,
    /// NominalPower in mW, with PowerForecastReporting.
    pub nominal_power: Option<i64>,
    /// MaximumEnergy in mWh, with PowerForecastReporting.
    pub maximum_energy: Option<i64>,
    /// LoadControl, -100 to 100, with StateForecastReporting.
    pub load_control: Option<i8>,
}

/// What the application is to do to the ESA: a request the node
/// accepted, or the end of one the node ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Run at `power` mW for `duration` s (PowerAdjustRequest); a new one
    /// while one runs replaces it.
    PowerAdjust {
        /// Power, in mW.
        power: i64,
        /// Duration, in s.
        duration: u32,
        /// AdjustmentCauseEnum.
        cause: u8,
    },
    /// Go back to normal power: the adjustment ended (CauseEnum).
    EndPowerAdjust {
        /// Why: NormalCompletion, Cancelled, UserOptOut.
        cause: u8,
    },
    /// Shift the forecast to start at `start` (epoch-s).
    StartTime {
        /// The new StartTime.
        start: u32,
        /// AdjustmentCauseEnum.
        cause: u8,
    },
    /// Pause for (a further) `duration` s.
    Pause {
        /// Duration, in s.
        duration: u32,
        /// AdjustmentCauseEnum.
        cause: u8,
    },
    /// Resume after a pause (CauseEnum: NormalCompletion when the pause
    /// ran out, Cancelled for a ResumeRequest, UserOptOut).
    Resume {
        /// Why.
        cause: u8,
    },
    /// Run the forecast with these slots changed (the node's Forecast
    /// already shows them, unless the device follows its thing's
    /// reports).
    ModifyForecast {
        /// The (old) ForecastID the request named.
        forecast_id: u32,
        /// The changes.
        adjustments: Vec<SlotAdjustment>,
        /// AdjustmentCauseEnum.
        cause: u8,
    },
    /// Plan anew around these periods, and report the new forecast.
    Constraints {
        /// The periods, in order.
        constraints: Vec<Constraints>,
        /// AdjustmentCauseEnum.
        cause: u8,
    },
    /// Forget the adjustment requests and plan anew (CancelRequest, or
    /// an opt-out that no longer allows them).
    CancelRequests,
}

/// How the ESA reports its forecast.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reporting {
    /// PowerForecastReporting: power and energy per slot.
    Power,
    /// StateForecastReporting: a manufacturer state per slot.
    State,
}

/// A Device Energy Management cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// ESAType (ESATypeEnum).
    pub esa_type: u8,
    /// ESACanGenerate.
    pub can_generate: bool,
    /// ESAState at start: Offline, Online or Fault.
    pub state: u8,
    /// AbsMinPower at start, in mW.
    pub abs_min_power: i64,
    /// AbsMaxPower at start, in mW, at least `abs_min_power`.
    pub abs_max_power: i64,
    /// PowerAdjustment.
    pub power_adjustment: bool,
    /// PowerForecastReporting or StateForecastReporting (not State with
    /// PowerAdjustment).
    pub reporting: Option<Reporting>,
    /// StartTimeAdjustment.
    pub start_time_adjustment: bool,
    /// Pausable.
    pub pausable: bool,
    /// ForecastAdjustment.
    pub forecast_adjustment: bool,
    /// ConstraintBasedAdjustment.
    pub constraint_based: bool,
    /// A PowerAdjustRequest while an adjustment runs replaces it; when
    /// false it is answered BUSY (App 9.2.9.1.4).
    pub replace_adjustment: bool,
    /// A ResumeRequest is taken before the slot's MinPauseDuration has
    /// passed; when false it fails until then (App 9.2.9.5.1).
    pub early_resume: bool,
}

impl Config {
    /// An ESA of `esa_type` drawing `abs_min_power` to `abs_max_power`
    /// mW, Online, with no features yet (at least one is needed).
    pub fn new(esa_type: u8, abs_min_power: i64, abs_max_power: i64) -> Self {
        Self {
            esa_type,
            can_generate: false,
            state: esa_state::ONLINE,
            abs_min_power,
            abs_max_power,
            power_adjustment: false,
            reporting: None,
            start_time_adjustment: false,
            pausable: false,
            forecast_adjustment: false,
            constraint_based: false,
            replace_adjustment: true,
            early_resume: true,
        }
    }

    /// The FeatureMap.
    pub fn features(&self) -> u32 {
        [
            (self.power_adjustment, feature::PA),
            (self.reporting == Some(Reporting::Power), feature::PFR),
            (self.reporting == Some(Reporting::State), feature::SFR),
            (self.start_time_adjustment, feature::STA),
            (self.pausable, feature::PAU),
            (self.forecast_adjustment, feature::FA),
            (self.constraint_based, feature::CON),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .fold(0, |m, (_, b)| m | b)
    }
}

// ----- the cluster --------------------------------------------------------------

/// A power adjustment session the node runs.
#[derive(Clone, Debug, PartialEq)]
struct Session {
    power: i64,
    /// AdjustmentCauseEnum of the request in force.
    cause: u8,
    duration: u32,
    started: u64,
    until: u64,
    /// Energy so far, in mW·ms, up to `since`.
    energy: i128,
    since: u64,
}

/// A pause the node runs.
#[derive(Clone, Debug, PartialEq)]
struct Pause {
    cause: u8,
    started: u64,
    until: u64,
}

/// On a device that follows its thing's reports: the requests handed
/// to the thing that it has not yet shown taking, kept to give the
/// session, pause and events their details when its reports come.
#[derive(Clone, Debug, Default, PartialEq)]
struct Pending {
    /// Power, Duration and Cause of a PowerAdjustRequest.
    adjust: Option<(i64, u32, u8)>,
    /// Cause of a PauseRequest.
    pause: Option<u8>,
    /// The CauseEnum the session's end is to carry.
    end: Option<u8>,
    /// The CauseEnum the pause's end is to carry.
    resume: Option<u8>,
    /// A request that changes the forecast: its next change is marked
    /// at once.
    forecast: bool,
}

#[derive(Clone)]
pub(crate) struct DeviceEnergy {
    config: Config,
    features: u32,
    /// ESAState as the thing reports it: Offline, Online or Fault.
    base: u8,
    opt_out: u8,
    abs_min: i64,
    abs_max: i64,
    /// The PowerAdjustCapability list: None for null, and None for the
    /// attribute itself when it is null.
    capability: Option<Option<Vec<PowerAdjust>>>,
    session: Option<Session>,
    pause: Option<Pause>,
    forecast: Option<Forecast>,
    /// When the active slot's times were last set.
    forecast_at: u64,
    /// The forecast before the adjustment requests in force, for
    /// CancelRequest.
    original: Option<Forecast>,
    last_id: u32,
    /// When the Forecast and PowerAdjustmentCapability were last marked,
    /// and when one held back is due.
    marked: BTreeMap<u32, u64>,
    held: BTreeMap<u32, u64>,
    clock: Option<WallClock>,
    /// The device follows its thing's reports: a request changes nothing
    /// here until the thing reports what it did.
    follows: bool,
    pending: Pending,
    /// PowerAdjustmentCapability's Cause as a following thing reports
    /// it.
    reported_cause: u8,
}

fn permits(opt_out: u8, cause: u8) -> bool {
    match cause {
        adjustment_cause::LOCAL_OPTIMIZATION => {
            !matches!(opt_out, opt_out::LOCAL_OPT_OUT | opt_out::OPT_OUT)
        }
        adjustment_cause::GRID_OPTIMIZATION => {
            !matches!(opt_out, opt_out::GRID_OPT_OUT | opt_out::OPT_OUT)
        }
        _ => false,
    }
}

/// The AdjustmentCauseEnum a ForecastUpdateReason stands for.
fn reason_cause(reason: u8) -> Option<u8> {
    match reason {
        update_reason::LOCAL_OPTIMIZATION => Some(adjustment_cause::LOCAL_OPTIMIZATION),
        update_reason::GRID_OPTIMIZATION => Some(adjustment_cause::GRID_OPTIMIZATION),
        _ => None,
    }
}

fn secs(ms: u64) -> u32 {
    u32::try_from(ms / 1000).unwrap_or(u32::MAX)
}

impl DeviceEnergy {
    fn new(config: Config) -> Self {
        Self {
            features: config.features(),
            base: config.state,
            abs_min: config.abs_min_power,
            abs_max: config.abs_max_power,
            opt_out: opt_out::NO_OPT_OUT,
            capability: None,
            session: None,
            pause: None,
            forecast: None,
            forecast_at: 0,
            original: None,
            last_id: 0,
            marked: BTreeMap::new(),
            held: BTreeMap::new(),
            clock: None,
            follows: false,
            pending: Pending::default(),
            reported_cause: adjust_reason::NO_ADJUSTMENT,
            config,
        }
    }

    fn has(&self, b: u32) -> bool {
        self.features & b != 0
    }

    fn state(&self) -> u8 {
        if self.follows || self.base != esa_state::ONLINE {
            self.base
        } else if self.pause.is_some() {
            esa_state::PAUSED
        } else if self.session.is_some() {
            esa_state::POWER_ADJUST_ACTIVE
        } else {
            esa_state::ONLINE
        }
    }

    fn utc(&self, now: u64) -> Option<u64> {
        self.clock.map(|c| c.utc_s(now))
    }

    /// Marks a quieter attribute: at once when `at_once`, else at most
    /// once each ten seconds, a change held back marked when they are up.
    fn mark_q(&mut self, attribute: u32, at_once: bool, now: u64, out: &mut Out) {
        match self.marked.get(&attribute) {
            Some(&l) if !at_once && now < l + QUIET_SPACING => {
                self.held.insert(attribute, l + QUIET_SPACING);
            }
            _ => {
                self.marked.insert(attribute, now);
                self.held.remove(&attribute);
                out.changed.push((ID, attribute));
            }
        }
    }

    fn capability_value(&self) -> Value {
        let Some(list) = &self.capability else {
            return Value::Null;
        };
        let cause = if self.follows {
            self.reported_cause
        } else {
            self.session
                .as_ref()
                .map_or(adjust_reason::NO_ADJUSTMENT, |s| s.cause + 1)
        };
        Value::Structure(vec![
            ctx(
                0,
                list.as_ref().map_or(Value::Null, |l| {
                    Value::Array(l.iter().map(|a| Element::anonymous(a.value())).collect())
                }),
            ),
            ctx(1, Value::Unsigned(cause.into())),
        ])
    }

    /// The active slot's elapsed and remaining times at `now`: they run
    /// on while the ESA is not paused.
    fn slot_times(&self, now: u64) -> Option<(u32, u32)> {
        let f = self.forecast.as_ref()?;
        let s = f.slots.get(usize::from(f.active_slot?))?;
        let run = if self.pause.is_some() {
            0
        } else {
            secs(now.saturating_sub(self.forecast_at))
        };
        Some((
            s.elapsed.saturating_add(run),
            s.remaining.saturating_sub(run),
        ))
    }

    /// Fixes the active slot's times as of `now`.
    fn settle(&mut self, now: u64) {
        if let Some(t) = self.slot_times(now)
            && let Some(f) = &mut self.forecast
            && let Some(a) = f.active_slot
            && let Some(s) = f.slots.get_mut(usize::from(a))
        {
            (s.elapsed, s.remaining) = t;
        }
        self.forecast_at = now;
    }

    /// The forecast changed: a new ID, and a mark (at once when a
    /// command or an opt-out changed it).
    fn forecast_changed(&mut self, at_once: bool, now: u64, out: &mut Out) {
        if let Some(f) = &mut self.forecast {
            self.last_id = self.last_id.wrapping_add(1);
            f.id = self.last_id;
        }
        self.mark_q(attr::FORECAST, at_once, now, out);
    }

    fn state_changed(&self, before: u8, out: &mut Out) {
        if self.state() != before {
            out.changed.push((ID, attr::ESA_STATE));
        }
    }

    fn effect(&self, a: Action, out: &mut Out) {
        out.effects.push(Effect::DeviceEnergy(a));
    }

    /// Energy of the session up to `now`; none is added while paused,
    /// since a paused ESA draws no significant power (App 9.2.9.4.3).
    fn session_energy(s: &Session, now: u64, paused: bool) -> i128 {
        if paused {
            s.energy
        } else {
            s.energy + i128::from(s.power) * i128::from(now.saturating_sub(s.since))
        }
    }

    /// Ends the power adjustment session (App 9.2.9.1.4, 9.2.9.2.1).
    fn end_session(&mut self, why: u8, tell: bool, now: u64, out: &mut Out) {
        let before = self.state();
        let paused = self.pause.is_some();
        let Some(s) = self.session.take() else {
            return;
        };
        let energy = Self::session_energy(&s, now, paused) / 3_600_000;
        let energy = i64::try_from(energy).unwrap_or(if energy < 0 { i64::MIN } else { i64::MAX });
        out.events.push((
            ID,
            event::POWER_ADJUST_END,
            Priority::Info,
            Value::Structure(vec![
                ctx(0, Value::Unsigned(why.into())),
                ctx(
                    1,
                    Value::Unsigned(secs(now.saturating_sub(s.started)).into()),
                ),
                ctx(2, Value::Signed(energy)),
            ]),
        ));
        self.state_changed(before, out);
        if !self.follows {
            self.mark_q(attr::POWER_ADJUSTMENT_CAPABILITY, false, now, out);
        }
        if tell {
            self.effect(Action::EndPowerAdjust { cause: why }, out);
        }
    }

    /// Ends the pause (App 9.2.9.4.3, 9.2.9.5.1).
    fn end_pause(&mut self, why: u8, tell: bool, at_once: bool, now: u64, out: &mut Out) {
        let before = self.state();
        let Some(p) = self.pause.take() else {
            return;
        };
        self.forecast_at = now;
        if let Some(s) = &mut self.session {
            s.since = now;
        }
        out.events.push((
            ID,
            event::RESUMED,
            Priority::Info,
            Value::Structure(vec![ctx(0, Value::Unsigned(why.into()))]),
        ));
        self.state_changed(before, out);
        // A following thing reports its forecast after a pause itself.
        if !self.follows
            && let Some(f) = &mut self.forecast
        {
            // The time the pause did not take comes off the end.
            let unused = secs(p.until.saturating_sub(now));
            f.end = f.end.saturating_sub(unused).max(f.start);
            f.reason = update_reason::INTERNAL_OPTIMIZATION;
            self.forecast_changed(at_once, now, out);
        }
        if tell {
            self.effect(Action::Resume { cause: why }, out);
        }
    }

    /// CancelRequest, or an opt-out acting as one (App 9.2.9.8.1): the
    /// forecast as it was before the requests, where it has not started
    /// since, else as it is, either way InternalOptimization.
    fn cancel_requests(&mut self, now: u64, out: &mut Out) {
        let original = self.original.take();
        let Some(f) = &mut self.forecast else {
            return;
        };
        if let Some(o) = original
            && f.active_slot.is_none()
            && o.active_slot.is_none()
        {
            *f = o;
        }
        f.reason = update_reason::INTERNAL_OPTIMIZATION;
        self.forecast_at = now;
        self.forecast_changed(true, now, out);
        self.effect(Action::CancelRequests, out);
    }

    /// Keeps the forecast as the thing planned it before the first
    /// request changes it.
    fn keep_original(&mut self) {
        if let Some(f) = &self.forecast
            && f.reason == update_reason::INTERNAL_OPTIMIZATION
        {
            self.original = Some(f.clone());
        }
    }

    /// Whether the ESA can be controlled at all: not Offline or Fault.
    fn controllable(&self) -> bool {
        self.base == esa_state::ONLINE
    }

    fn power_adjust(&mut self, fields: &Value, now: u64, out: &mut Out) -> Status {
        let get = |n| crate::fields::get(fields, n);
        let (Some(power), Some(duration), Some(cause)) = (
            get(0).and_then(int),
            get(1).and_then(u32_of),
            crate::fields::uint(fields, 2).map(|c| c as u8),
        ) else {
            return Status::INVALID_COMMAND;
        };
        if !permits(self.opt_out, cause) {
            return Status::CONSTRAINT_ERROR;
        }
        let fits =
            matches!(&self.capability, Some(Some(l)) if l.iter().any(|a| a.fits(power, duration)));
        if !fits {
            return Status::CONSTRAINT_ERROR;
        }
        match self.state() {
            esa_state::ONLINE => {}
            esa_state::POWER_ADJUST_ACTIVE if !self.config.replace_adjustment => {
                return Status::BUSY;
            }
            esa_state::POWER_ADJUST_ACTIVE => {}
            _ => return Status::FAILURE,
        }
        if self.follows {
            // The session begins when the thing reports PowerAdjustActive;
            // a replacement changes only the node's own energy estimate.
            match &mut self.session {
                Some(s) => {
                    s.energy = Self::session_energy(s, now, false);
                    s.since = now;
                    s.power = power;
                    s.cause = cause;
                    s.duration = duration;
                }
                None => self.pending.adjust = Some((power, duration, cause)),
            }
            self.effect(
                Action::PowerAdjust {
                    power,
                    duration,
                    cause,
                },
                out,
            );
            return Status::SUCCESS;
        }
        let until = now + u64::from(duration) * 1000;
        match &mut self.session {
            Some(s) => {
                s.energy = Self::session_energy(s, now, false);
                s.since = now;
                s.power = power;
                s.cause = cause;
                s.duration = duration;
                s.until = until;
            }
            None => {
                self.session = Some(Session {
                    power,
                    cause,
                    duration,
                    started: now,
                    until,
                    energy: 0,
                    since: now,
                });
                out.events.push((
                    ID,
                    event::POWER_ADJUST_START,
                    Priority::Info,
                    Value::Structure(Vec::new()),
                ));
                out.changed.push((ID, attr::ESA_STATE));
            }
        }
        self.mark_q(attr::POWER_ADJUSTMENT_CAPABILITY, false, now, out);
        self.effect(
            Action::PowerAdjust {
                power,
                duration,
                cause,
            },
            out,
        );
        Status::SUCCESS
    }

    fn start_time_adjust(&mut self, fields: &Value, now: u64, out: &mut Out) -> Status {
        let (Some(requested), Some(cause)) = (
            crate::fields::get(fields, 0).and_then(u32_of),
            crate::fields::uint(fields, 1).map(|c| c as u8),
        ) else {
            return Status::INVALID_COMMAND;
        };
        if !permits(self.opt_out, cause) {
            return Status::CONSTRAINT_ERROR;
        }
        let Some(utc) = self.utc(now) else {
            return Status::FAILURE;
        };
        let Some(f) = &self.forecast else {
            return Status::FAILURE;
        };
        if !self.controllable() || f.active_slot.is_some() || u64::from(f.start) <= utc {
            return Status::FAILURE;
        }
        let length = f.end - f.start;
        let new_end = u64::from(requested) + u64::from(length);
        let earliest = f.earliest_start.flatten().unwrap_or(0);
        if u64::from(requested) <= utc
            || requested < earliest
            || f.latest_end.is_some_and(|l| new_end > u64::from(l))
            || new_end > u64::from(u32::MAX)
        {
            return Status::CONSTRAINT_ERROR;
        }
        let action = Action::StartTime {
            start: requested,
            cause,
        };
        if self.follows {
            return self.hand_over(action, out);
        }
        self.keep_original();
        let Some(f) = &mut self.forecast else {
            return Status::FAILURE;
        };
        f.start = requested;
        f.end = new_end as u32;
        f.reason = cause + 1;
        self.forecast_changed(true, now, out);
        self.effect(action, out);
        Status::SUCCESS
    }

    fn pause_request(&mut self, fields: &Value, now: u64, out: &mut Out) -> Status {
        let (Some(duration), Some(cause)) = (
            crate::fields::get(fields, 0).and_then(u32_of),
            crate::fields::uint(fields, 1).map(|c| c as u8),
        ) else {
            return Status::INVALID_COMMAND;
        };
        if !permits(self.opt_out, cause) {
            return Status::CONSTRAINT_ERROR;
        }
        let before = self.state();
        if !matches!(
            before,
            esa_state::ONLINE | esa_state::POWER_ADJUST_ACTIVE | esa_state::PAUSED
        ) {
            return Status::FAILURE;
        }
        let Some(slot) = self
            .forecast
            .as_ref()
            .and_then(|f| f.slots.get(usize::from(f.active_slot?)))
        else {
            return Status::FAILURE;
        };
        if slot.pausable != Some(true) {
            return Status::FAILURE;
        }
        let (lo, hi) = (slot.min_pause.unwrap_or(0), slot.max_pause.unwrap_or(0));
        if !(lo..=hi).contains(&duration) {
            return Status::CONSTRAINT_ERROR;
        }
        if self.follows {
            // Paused when the thing reports it; the thing reports its
            // forecast's new end.
            self.pending.pause = Some(cause);
            return self.hand_over(Action::Pause { duration, cause }, out);
        }
        let ms = u64::from(duration) * 1000;
        match &mut self.pause {
            // A further pause in the same slot extends the timer.
            Some(p) => {
                p.until += ms;
                p.cause = cause;
            }
            None => {
                self.settle(now);
                if let Some(s) = &mut self.session {
                    s.energy = Self::session_energy(s, now, false);
                    s.since = now;
                }
                self.pause = Some(Pause {
                    cause,
                    started: now,
                    until: now + ms,
                });
                out.events.push((
                    ID,
                    event::PAUSED,
                    Priority::Info,
                    Value::Structure(Vec::new()),
                ));
                self.state_changed(before, out);
            }
        }
        if let Some(f) = &mut self.forecast {
            f.end = f.end.saturating_add(duration);
            f.reason = cause + 1;
        }
        self.forecast_changed(true, now, out);
        self.effect(Action::Pause { duration, cause }, out);
        Status::SUCCESS
    }

    fn resume_request(&mut self, now: u64, out: &mut Out) -> Status {
        let Some(p) = &self.pause else {
            return Status::INVALID_IN_STATE;
        };
        if !self.config.early_resume {
            let min = self
                .forecast
                .as_ref()
                .and_then(|f| f.slots.get(usize::from(f.active_slot?)))
                .and_then(|s| s.min_pause)
                .unwrap_or(0);
            if now < p.started + u64::from(min) * 1000 {
                return Status::FAILURE;
            }
        }
        if self.follows {
            self.pending.resume = Some(cause::CANCELLED);
            self.effect(
                Action::Resume {
                    cause: cause::CANCELLED,
                },
                out,
            );
            return Status::SUCCESS;
        }
        self.end_pause(cause::CANCELLED, true, true, now, out);
        Status::SUCCESS
    }

    /// A following thing's forecast request: handed over, the forecast
    /// left as it is until the thing reports the new one.
    fn hand_over(&mut self, a: Action, out: &mut Out) -> Status {
        self.pending.forecast = true;
        self.effect(a, out);
        Status::SUCCESS
    }

    fn modify_forecast(&mut self, fields: &Value, now: u64, out: &mut Out) -> Status {
        let (Some(id), Some(list), Some(cause)) = (
            crate::fields::get(fields, 0).and_then(u32_of),
            crate::fields::get(fields, 1).and_then(list_of),
            crate::fields::uint(fields, 2).map(|c| c as u8),
        ) else {
            return Status::INVALID_COMMAND;
        };
        let pfr = self.has(feature::PFR);
        let mut adjustments = Vec::new();
        for e in list {
            let v = &e.value;
            let (Some(slot_index), Some(duration)) = (
                crate::fields::uint(v, 0).and_then(|n| u8::try_from(n).ok()),
                crate::fields::get(v, 2).and_then(u32_of),
            ) else {
                return Status::INVALID_COMMAND;
            };
            // Without PowerForecastReporting the power is ignored.
            let nominal_power = if pfr {
                crate::fields::get(v, 1).and_then(int)
            } else {
                None
            };
            adjustments.push(SlotAdjustment {
                slot_index,
                nominal_power,
                duration,
            });
        }
        if !permits(self.opt_out, cause) {
            return Status::CONSTRAINT_ERROR;
        }
        // The limits are those of the forecast the request names: with
        // another ForecastID there is nothing to check them against.
        let Some(f) = self.forecast.as_ref().filter(|f| f.id == id) else {
            return Status::FAILURE;
        };
        let mut seen = std::collections::BTreeSet::new();
        for a in &adjustments {
            let Some(s) = f.slots.get(usize::from(a.slot_index)) else {
                return Status::CONSTRAINT_ERROR;
            };
            let durations = s.min_duration_adjustment.unwrap_or(s.min_duration)
                ..=s.max_duration_adjustment.unwrap_or(s.max_duration);
            let power_ok = a.nominal_power.is_none_or(|p| {
                (self.abs_min..=self.abs_max).contains(&p)
                    && s.min_power_adjustment.is_none_or(|m| p >= m)
                    && s.max_power_adjustment.is_none_or(|m| p <= m)
            });
            if !seen.insert(a.slot_index) || !durations.contains(&a.duration) || !power_ok {
                return Status::CONSTRAINT_ERROR;
            }
        }
        if !self.controllable() {
            return Status::FAILURE;
        }
        // Slots already run cannot be changed.
        if let Some(active) = f.active_slot
            && adjustments.iter().any(|a| u16::from(a.slot_index) < active)
        {
            return Status::FAILURE;
        }
        if self.follows {
            return self.hand_over(
                Action::ModifyForecast {
                    forecast_id: id,
                    adjustments,
                    cause,
                },
                out,
            );
        }
        self.settle(now);
        self.keep_original();
        let Some(f) = &mut self.forecast else {
            return Status::FAILURE;
        };
        for a in &adjustments {
            let active = f.active_slot == Some(u16::from(a.slot_index));
            let s = &mut f.slots[usize::from(a.slot_index)];
            let old = s.default_duration;
            s.min_duration = s.min_duration.min(a.duration);
            s.max_duration = s.max_duration.max(a.duration);
            s.default_duration = a.duration;
            s.remaining = if active {
                a.duration.saturating_sub(s.elapsed)
            } else {
                a.duration
            };
            if let Some(p) = a.nominal_power {
                s.nominal_power = Some(p);
                s.min_power = s.min_power.map(|m| m.min(p));
                s.max_power = s.max_power.map(|m| m.max(p));
                s.nominal_energy = Some(
                    i64::try_from(i128::from(p) * i128::from(a.duration) / 3600)
                        .unwrap_or(i64::MAX),
                );
            }
            let end = i64::from(f.end) + i64::from(a.duration) - i64::from(old);
            f.end = u32::try_from(end.max(i64::from(f.start))).unwrap_or(u32::MAX);
        }
        f.reason = cause + 1;
        self.forecast_changed(true, now, out);
        self.effect(
            Action::ModifyForecast {
                forecast_id: id,
                adjustments,
                cause,
            },
            out,
        );
        Status::SUCCESS
    }

    fn constraint_based(&mut self, fields: &Value, now: u64, out: &mut Out) -> Status {
        let (Some(list), Some(cause)) = (
            crate::fields::get(fields, 0).and_then(list_of),
            crate::fields::uint(fields, 1).map(|c| c as u8),
        ) else {
            return Status::INVALID_COMMAND;
        };
        let (pfr, sfr) = (self.has(feature::PFR), self.has(feature::SFR));
        let mut constraints = Vec::new();
        for e in list {
            let v = &e.value;
            let (Some(start), Some(duration)) = (
                crate::fields::get(v, 0).and_then(u32_of),
                crate::fields::get(v, 1).and_then(u32_of),
            ) else {
                return Status::INVALID_COMMAND;
            };
            constraints.push(Constraints {
                start,
                duration,
                nominal_power: crate::fields::get(v, 2).and_then(int).filter(|_| pfr),
                maximum_energy: crate::fields::get(v, 3).and_then(int).filter(|_| pfr),
                load_control: crate::fields::get(v, 4)
                    .and_then(int)
                    .and_then(|n| i8::try_from(n).ok())
                    .filter(|_| sfr),
            });
        }
        if !permits(self.opt_out, cause) {
            return Status::CONSTRAINT_ERROR;
        }
        let Some(utc) = self.utc(now) else {
            return Status::FAILURE;
        };
        // In the future, in order, not overlapping; powers within the
        // ESA's absolute limits.
        let mut free_from = utc + 1;
        for c in &constraints {
            let power_ok = c
                .nominal_power
                .is_none_or(|p| (self.abs_min..=self.abs_max).contains(&p));
            if u64::from(c.start) < free_from || c.duration > 86_400 || !power_ok {
                return Status::CONSTRAINT_ERROR;
            }
            free_from = u64::from(c.start) + u64::from(c.duration);
        }
        if self.forecast.is_none() || !self.controllable() {
            return Status::FAILURE;
        }
        if self.follows {
            return self.hand_over(Action::Constraints { constraints, cause }, out);
        }
        self.settle(now);
        self.keep_original();
        let Some(f) = &mut self.forecast else {
            return Status::FAILURE;
        };
        // A forecast under way starts now, without the slots done.
        if let Some(a) = f.active_slot {
            f.slots.drain(..usize::from(a));
            f.active_slot = Some(0);
            f.start = u32::try_from(utc).unwrap_or(u32::MAX).min(f.end);
        }
        f.reason = cause + 1;
        self.forecast_changed(true, now, out);
        self.effect(Action::Constraints { constraints, cause }, out);
        Status::SUCCESS
    }

    fn cancel_request(&mut self, now: u64, out: &mut Out) -> Status {
        match &self.forecast {
            Some(f) if f.reason != update_reason::INTERNAL_OPTIMIZATION => {
                if self.follows {
                    return self.hand_over(Action::CancelRequests, out);
                }
                self.cancel_requests(now, out);
                Status::SUCCESS
            }
            _ => Status::INVALID_IN_STATE,
        }
    }

    /// The opt-out state changed: what it no longer allows stops (App
    /// 9.2.8.8).
    fn opted_out(&mut self, now: u64, out: &mut Out) {
        if self.follows {
            // The thing is told; its reports end what it stops.
            if self
                .session
                .as_ref()
                .is_some_and(|s| !permits(self.opt_out, s.cause))
            {
                self.pending.end = Some(cause::USER_OPT_OUT);
                let a = Action::EndPowerAdjust {
                    cause: cause::USER_OPT_OUT,
                };
                self.effect(a, out);
            }
            if self
                .pause
                .as_ref()
                .is_some_and(|p| !permits(self.opt_out, p.cause))
            {
                self.pending.resume = Some(cause::USER_OPT_OUT);
                let a = Action::Resume {
                    cause: cause::USER_OPT_OUT,
                };
                self.effect(a, out);
            }
            if self.has(feature::STA | feature::FA | feature::CON)
                && let Some(f) = &self.forecast
                && reason_cause(f.reason).is_some_and(|c| !permits(self.opt_out, c))
            {
                self.hand_over(Action::CancelRequests, out);
            }
            return;
        }
        if let Some(s) = &self.session
            && !permits(self.opt_out, s.cause)
        {
            self.end_session(cause::USER_OPT_OUT, true, now, out);
        }
        if let Some(p) = &self.pause
            && !permits(self.opt_out, p.cause)
        {
            self.end_pause(cause::USER_OPT_OUT, true, true, now, out);
        }
        let cancels = self.has(feature::STA | feature::FA | feature::CON);
        if cancels
            && let Some(f) = &self.forecast
            && reason_cause(f.reason).is_some_and(|c| !permits(self.opt_out, c))
        {
            self.cancel_requests(now, out);
        }
    }

    /// The capability changed: an adjustment it no longer allows ends.
    fn capability_changed(&mut self, now: u64, out: &mut Out) {
        if let Some(s) = &self.session {
            // The time left, in whole seconds rounded up.
            // A following thing's session has no end known here.
            let left = if s.until == u64::MAX {
                s.duration
            } else {
                secs(s.until.saturating_sub(now).div_ceil(1000) * 1000)
            };
            let ok = matches!(&self.capability, Some(Some(l))
                if l.iter().any(|a| a.fits(s.power, s.duration) || a.fits(s.power, left)));
            if !ok && self.follows {
                self.pending.end = Some(cause::CANCELLED);
                self.effect(
                    Action::EndPowerAdjust {
                        cause: cause::CANCELLED,
                    },
                    out,
                );
            } else if !ok {
                self.end_session(cause::CANCELLED, true, now, out);
            }
        }
    }

    /// A following thing reports its ESAState, PowerAdjustActive and
    /// Paused among them: the session and the pause begin and end by
    /// these reports, with their events, the causes taken from the
    /// requests that led to them.
    fn followed_state(&mut self, s: u8, now: u64, out: &mut Out) {
        let before = self.base;
        if s == before {
            return;
        }
        let lost = match s {
            esa_state::OFFLINE => Some(cause::OFFLINE),
            esa_state::FAULT => Some(cause::FAULT),
            _ => None,
        };
        if s != esa_state::PAUSED && self.pause.is_some() {
            let why = lost
                .or(self.pending.resume.take())
                .unwrap_or(cause::NORMAL_COMPLETION);
            self.settle(now);
            self.end_pause(why, false, false, now, out);
            self.pending.pause = None;
        }
        if !matches!(s, esa_state::POWER_ADJUST_ACTIVE | esa_state::PAUSED)
            && self.session.is_some()
        {
            let why = lost
                .or(self.pending.end.take())
                .unwrap_or(cause::NORMAL_COMPLETION);
            self.end_session(why, false, now, out);
        }
        if s == esa_state::POWER_ADJUST_ACTIVE && self.session.is_none() {
            // An adjustment the thing began without a request known here
            // counts no energy of its own.
            let (power, duration, cause) =
                self.pending
                    .adjust
                    .take()
                    .unwrap_or((0, 0, adjustment_cause::LOCAL_OPTIMIZATION));
            self.session = Some(Session {
                power,
                cause,
                duration,
                started: now,
                until: u64::MAX,
                energy: 0,
                since: now,
            });
            self.pending.end = None;
            out.events.push((
                ID,
                event::POWER_ADJUST_START,
                Priority::Info,
                Value::Structure(Vec::new()),
            ));
        }
        if s == esa_state::PAUSED && self.pause.is_none() {
            self.settle(now);
            if let Some(x) = &mut self.session {
                x.energy = Self::session_energy(x, now, false);
                x.since = now;
            }
            let cause = self
                .pending
                .pause
                .take()
                .unwrap_or(adjustment_cause::LOCAL_OPTIMIZATION);
            self.pause = Some(Pause {
                cause,
                started: now,
                until: u64::MAX,
            });
            self.pending.resume = None;
            out.events.push((
                ID,
                event::PAUSED,
                Priority::Info,
                Value::Structure(Vec::new()),
            ));
        }
        self.base = s;
        out.changed.push((ID, attr::ESA_STATE));
    }
}

impl Part for DeviceEnergy {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.features,
            ..Default::default()
        }
    }

    /// The rules of App 9.2.4 beyond the conformance column, a valid
    /// starting state and limits, a known ESA type, and a battery that
    /// can generate.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let adjusts =
            c.start_time_adjustment || c.pausable || c.forecast_adjustment || c.constraint_based;
        let ok = self.features != 0
            && (!adjusts || c.reporting.is_some())
            && !(c.power_adjustment && c.reporting == Some(Reporting::State))
            && c.abs_min_power <= c.abs_max_power
            && c.state <= esa_state::FAULT
            // A home battery is classed as a generator (App 9.2.8.2).
            && (c.esa_type != esa_type::BATTERY_STORAGE || c.can_generate)
            && ESA_TYPES.iter().any(|e| e.value == u16::from(c.esa_type));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        let supported = match attribute {
            attr::POWER_ADJUSTMENT_CAPABILITY => self.has(feature::PA),
            attr::FORECAST => self.has(feature::PFR | feature::SFR),
            attr::OPT_OUT_STATE => {
                self.has(feature::PA | feature::STA | feature::PAU | feature::FA | feature::CON)
            }
            a => a <= attr::ABS_MAX_POWER,
        };
        if !supported {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        Ok(match attribute {
            attr::ESA_TYPE => Value::Unsigned(self.config.esa_type.into()),
            attr::ESA_CAN_GENERATE => Value::Bool(self.config.can_generate),
            attr::ESA_STATE => Value::Unsigned(self.state().into()),
            attr::ABS_MIN_POWER => Value::Signed(self.abs_min),
            attr::ABS_MAX_POWER => Value::Signed(self.abs_max),
            attr::POWER_ADJUSTMENT_CAPABILITY => self.capability_value(),
            attr::FORECAST => self
                .forecast
                .as_ref()
                .map_or(Value::Null, |f| f.value_with(self.slot_times(now))),
            _ => Value::Unsigned(self.opt_out.into()),
        })
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        let now = call.now;
        let s = match command {
            cmd::POWER_ADJUST_REQUEST if self.has(feature::PA) => {
                self.power_adjust(fields, now, out)
            }
            cmd::CANCEL_POWER_ADJUST_REQUEST if self.has(feature::PA) => {
                if self.state() != esa_state::POWER_ADJUST_ACTIVE {
                    Status::INVALID_IN_STATE
                } else if self.follows {
                    self.pending.end = Some(cause::CANCELLED);
                    self.effect(
                        Action::EndPowerAdjust {
                            cause: cause::CANCELLED,
                        },
                        out,
                    );
                    Status::SUCCESS
                } else {
                    self.end_session(cause::CANCELLED, true, now, out);
                    Status::SUCCESS
                }
            }
            cmd::START_TIME_ADJUST_REQUEST if self.has(feature::STA) => {
                self.start_time_adjust(fields, now, out)
            }
            cmd::PAUSE_REQUEST if self.has(feature::PAU) => self.pause_request(fields, now, out),
            cmd::RESUME_REQUEST if self.has(feature::PAU) => self.resume_request(now, out),
            cmd::MODIFY_FORECAST_REQUEST if self.has(feature::FA) => {
                self.modify_forecast(fields, now, out)
            }
            cmd::REQUEST_CONSTRAINT_BASED_FORECAST if self.has(feature::CON) => {
                self.constraint_based(fields, now, out)
            }
            cmd::CANCEL_REQUEST if self.has(feature::STA | feature::FA | feature::CON) => {
                self.cancel_request(now, out)
            }
            _ => Status::UNSUPPORTED_COMMAND,
        };
        status(s)
    }

    /// What the thing reports of itself: ESAState (Offline, Online,
    /// Fault; every state on a following device), OptOutState,
    /// AbsMinPower, AbsMaxPower, the PowerAdjustmentCapability list (and
    /// its Cause on a following device), the Forecast.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::ESA_STATE => {
                let s = super::uint(value).ok_or(Status::INVALID_DATA_TYPE)?;
                if self.follows {
                    // A following thing reports every state it is in.
                    // PowerAdjustActive needs PA, Paused needs PAU.
                    let ok = match s as u8 {
                        esa_state::POWER_ADJUST_ACTIVE => self.has(feature::PA),
                        esa_state::PAUSED => self.has(feature::PAU),
                        s => s <= esa_state::FAULT,
                    };
                    if s > u64::from(esa_state::PAUSED) || !ok {
                        return Err(Status::CONSTRAINT_ERROR);
                    }
                    self.followed_state(s as u8, now, out);
                    return Ok(());
                }
                if s > u64::from(esa_state::FAULT) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                let s = s as u8;
                if s == self.base {
                    return Ok(());
                }
                let before = self.state();
                if s != esa_state::ONLINE {
                    // Offline or Fault ends a pause and an adjustment.
                    let why = if s == esa_state::OFFLINE {
                        cause::OFFLINE
                    } else {
                        cause::FAULT
                    };
                    self.settle(now);
                    self.end_pause(why, false, false, now, out);
                    self.end_session(why, false, now, out);
                }
                self.base = s;
                self.state_changed(before, out);
                Ok(())
            }
            attr::OPT_OUT_STATE
                if self.has(
                    feature::PA | feature::STA | feature::PAU | feature::FA | feature::CON,
                ) =>
            {
                let o = super::uint(value).ok_or(Status::INVALID_DATA_TYPE)?;
                if o > u64::from(opt_out::OPT_OUT) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if o as u8 != self.opt_out {
                    self.opt_out = o as u8;
                    out.changed.push((ID, attribute));
                    self.opted_out(now, out);
                }
                Ok(())
            }
            attr::ABS_MIN_POWER | attr::ABS_MAX_POWER => {
                let p = int(value).ok_or(Status::INVALID_DATA_TYPE)?;
                let (lo, hi) = if attribute == attr::ABS_MIN_POWER {
                    (p, self.abs_max)
                } else {
                    (self.abs_min, p)
                };
                if lo > hi {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if (lo, hi) != (self.abs_min, self.abs_max) {
                    (self.abs_min, self.abs_max) = (lo, hi);
                    out.changed.push((ID, attribute));
                }
                Ok(())
            }
            attr::POWER_ADJUSTMENT_CAPABILITY if self.has(feature::PA) => {
                // A following thing reports the Cause too.
                let reported = match value {
                    Value::Structure(_) if self.follows => {
                        let c = members(value)
                            .and_then(|m| m.get(&1).and_then(|c| super::uint(c)))
                            .ok_or(Status::INVALID_DATA_TYPE)?;
                        if c > u64::from(adjust_reason::GRID_OPTIMIZATION_ADJUSTMENT) {
                            return Err(Status::CONSTRAINT_ERROR);
                        }
                        c as u8
                    }
                    _ => self.reported_cause,
                };
                let cap = match value {
                    Value::Null => None,
                    v => {
                        let m = members(v).ok_or(Status::INVALID_DATA_TYPE)?;
                        let l = m.get(&0).ok_or(Status::INVALID_DATA_TYPE)?;
                        Some(match l {
                            Value::Null => None,
                            l => {
                                let l = list_of(l).ok_or(Status::INVALID_DATA_TYPE)?;
                                if l.len() > 8 {
                                    return Err(Status::CONSTRAINT_ERROR);
                                }
                                Some(
                                    l.iter()
                                        .map(|e| PowerAdjust::parse(&e.value))
                                        .collect::<Result<Vec<_>, _>>()?,
                                )
                            }
                        })
                    }
                };
                if reported != self.reported_cause {
                    self.reported_cause = reported;
                    if cap.is_some() && cap == self.capability {
                        self.mark_q(attribute, false, now, out);
                    }
                }
                if cap == self.capability {
                    return Ok(());
                }
                let nullity = cap.is_none() != self.capability.is_none();
                self.capability = cap;
                self.capability_changed(now, out);
                self.mark_q(attribute, nullity, now, out);
                Ok(())
            }
            attr::FORECAST if self.has(feature::PFR | feature::SFR) => {
                let f = match value {
                    Value::Null => None,
                    v => Some(Forecast::parse(v, self.features)?),
                };
                let nullity = f.is_none() != self.forecast.is_none();
                // A report that only moves the active slot's times on is
                // no change to mark.
                let same = |a: &Forecast, b: &Forecast| {
                    let mut a = a.clone();
                    let mut b = b.clone();
                    a.id = 0;
                    b.id = 0;
                    for s in a.slots.iter_mut().chain(b.slots.iter_mut()) {
                        (s.elapsed, s.remaining) = (0, 0);
                    }
                    a == b
                };
                let times_only = match (&f, &self.forecast) {
                    (Some(a), Some(b)) => same(a, b),
                    (None, None) => true,
                    _ => false,
                };
                let id = self.forecast.as_ref().map_or(0, |f| f.id);
                self.forecast = f.map(|mut f| {
                    f.id = id;
                    f
                });
                self.forecast_at = now;
                if self
                    .forecast
                    .as_ref()
                    .is_none_or(|f| f.reason == update_reason::INTERNAL_OPTIMIZATION)
                {
                    self.original = None;
                }
                if !times_only {
                    // A change a following thing made for a request is
                    // the request's, and so marked at once.
                    let asked = std::mem::take(&mut self.pending.forecast);
                    self.forecast_changed(nullity || asked, now, out);
                }
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn next_due(&self) -> Option<u64> {
        [
            self.session.as_ref().map(|s| s.until),
            self.pause.as_ref().map(|p| p.until),
            self.held.values().min().copied(),
        ]
        .into_iter()
        .flatten()
        .filter(|t| *t != u64::MAX)
        .min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        if self.pause.as_ref().is_some_and(|p| p.until <= now) {
            self.end_pause(cause::NORMAL_COMPLETION, true, false, now, out);
        }
        if self.session.as_ref().is_some_and(|s| s.until <= now) {
            // Counted to the end of the session, however late the tick.
            let until = self.session.as_ref().map_or(now, |s| s.until);
            self.end_session(cause::NORMAL_COMPLETION, true, until.min(now), out);
        }
        let due: Vec<u32> = self
            .held
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(a, _)| *a)
            .collect();
        for a in due {
            self.held.remove(&a);
            self.marked.insert(a, now);
            out.changed.push((ID, a));
        }
    }

    fn set_clock(&mut self, clock: Option<WallClock>, _now: Option<u64>, _out: &mut Out) {
        self.clock = clock;
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    /// Nothing of the node's own changes by a request on a following
    /// device; the mark asks only to hear of the thing failing one.
    /// What a request asked is noted, unseen, to read the thing's
    /// reports by.
    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.pending = r.pending.clone();
        }
    }

    /// A following ESA's thing failed a request: what was noted for its
    /// reports to come is dropped.
    fn command_failed(&mut self, command: u32, _now: u64, _out: &mut Out) {
        let p = &mut self.pending;
        match command {
            cmd::POWER_ADJUST_REQUEST => p.adjust = None,
            cmd::CANCEL_POWER_ADJUST_REQUEST => p.end = None,
            cmd::PAUSE_REQUEST => p.pause = None,
            cmd::RESUME_REQUEST => p.resume = None,
            _ => p.forecast = false,
        }
    }
}

impl super::Device {
    /// With a Device Energy Management cluster (App 9.2).
    pub fn with_device_energy(self, config: Config) -> Self {
        self.with_part(DeviceEnergy::new(config))
    }
}
