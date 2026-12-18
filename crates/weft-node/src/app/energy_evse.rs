//! The Energy EVSE cluster (App 9.3): an electric vehicle charger. The
//! node keeps what clients set (whether and until when charging and
//! discharging are enabled, the current limits, the weekly charging
//! targets) and the sessions, and tells the application what the charger
//! may offer the vehicle through
//! [`Effect::Evse`](super::Effect::Evse).
//!
//! What the charger knows it reports with
//! [`crate::runtime::Node::report_attribute`]:
//!
//! * State, as the pilot signal shows it: the node opens a session when
//!   a vehicle is plugged in and closes it when it is unplugged, with the
//!   EVConnected and EVNotDetected events, and notes each start and stop
//!   of energy transfer (EnergyTransferStarted, EnergyTransferStopped).
//! * FaultState: a fault disables the supply (SupplyState DisabledError,
//!   State Fault) until it clears, with a Fault event each change.
//! * CircuitCapacity, the installer's setting.
//! * With SOC, StateOfCharge and BatteryCapacity; with PNC, VehicleID.
//! * SupplyState Disabled, when self-diagnostics are over.
//! * The inputs of [`input`], which are not attributes: the current limit
//!   of the cable assembly plugged in, the charger's energy meters (from
//!   which the node counts each session's energy), and with RFID a card
//!   read.
//!
//! ChargingEnabledUntil and DischargingEnabledUntil are UTC times: the
//! cluster depends on a real-time clock (App 9.3.5), the platform's wall
//! clock ([`crate::runtime::Node::set_wall_clock`]). Without it a time
//! other than 0 cannot be told from the past, so a command setting one
//! fails, and the charging targets (local time) are not planned.
//!
//! The charging targets drive the supply: with targets stored the charger
//! is offered no current until the planned start (NextChargeStartTime),
//! then the full MaximumChargeCurrent until the target is met or its time
//! comes, and none while no target is left to plan. Without targets it
//! charges whenever charging is enabled.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f, octstr, string};

/// Cluster ID.
pub const ID: u32 = 0x0099;
/// ClusterRevision (App 9.3.1).
pub const REVISION: u16 = 4;

/// Feature bits (App 9.3.4).
pub mod feature {
    /// ChargingPreferences (PREF).
    pub const PREF: u32 = 1 << 0;
    /// SoCReporting (SOC).
    pub const SOC: u32 = 1 << 1;
    /// PlugAndCharge (PNC).
    pub const PNC: u32 = 1 << 2;
    /// RFID.
    pub const RFID: u32 = 1 << 3;
    /// V2X: bidirectional.
    pub const V2X: u32 = 1 << 4;
}

/// Attribute IDs (App 9.3.8).
pub mod attr {
    #![allow(missing_docs)]
    pub const STATE: u32 = 0x0000;
    pub const SUPPLY_STATE: u32 = 0x0001;
    pub const FAULT_STATE: u32 = 0x0002;
    pub const CHARGING_ENABLED_UNTIL: u32 = 0x0003;
    pub const DISCHARGING_ENABLED_UNTIL: u32 = 0x0004;
    pub const CIRCUIT_CAPACITY: u32 = 0x0005;
    pub const MINIMUM_CHARGE_CURRENT: u32 = 0x0006;
    pub const MAXIMUM_CHARGE_CURRENT: u32 = 0x0007;
    pub const MAXIMUM_DISCHARGE_CURRENT: u32 = 0x0008;
    pub const USER_MAXIMUM_CHARGE_CURRENT: u32 = 0x0009;
    pub const RANDOMIZATION_DELAY_WINDOW: u32 = 0x000A;
    pub const NEXT_CHARGE_START_TIME: u32 = 0x0023;
    pub const NEXT_CHARGE_TARGET_TIME: u32 = 0x0024;
    pub const NEXT_CHARGE_REQUIRED_ENERGY: u32 = 0x0025;
    pub const NEXT_CHARGE_TARGET_SOC: u32 = 0x0026;
    pub const APPROXIMATE_EV_EFFICIENCY: u32 = 0x0027;
    pub const STATE_OF_CHARGE: u32 = 0x0030;
    pub const BATTERY_CAPACITY: u32 = 0x0031;
    pub const VEHICLE_ID: u32 = 0x0032;
    pub const SESSION_ID: u32 = 0x0040;
    pub const SESSION_DURATION: u32 = 0x0041;
    pub const SESSION_ENERGY_CHARGED: u32 = 0x0042;
    pub const SESSION_ENERGY_DISCHARGED: u32 = 0x0043;
}

/// What the application reports besides attributes, by these IDs in
/// place of an attribute's.
pub mod input {
    /// The current limit of the cable assembly plugged in, in mA (int64),
    /// or null when none is known.
    pub const CABLE_CURRENT_LIMIT: u32 = 0xFFFF_0000;
    /// The charger's meter of energy delivered to vehicles, in mWh
    /// (int64), counting up.
    pub const METER_CHARGED: u32 = 0xFFFF_0001;
    /// The charger's meter of energy taken from vehicles, in mWh.
    pub const METER_DISCHARGED: u32 = 0xFFFF_0002;
    /// The UID of an RFID card read (octet string of 4, 7 or 10 bytes).
    pub const RFID_UID: u32 = 0xFFFF_0003;
}

/// Command IDs (App 9.3.9).
pub mod cmd {
    #![allow(missing_docs)]
    pub const GET_TARGETS_RESPONSE: u32 = 0x00;
    pub const DISABLE: u32 = 0x01;
    pub const ENABLE_CHARGING: u32 = 0x02;
    pub const ENABLE_DISCHARGING: u32 = 0x03;
    pub const START_DIAGNOSTICS: u32 = 0x04;
    pub const SET_TARGETS: u32 = 0x05;
    pub const GET_TARGETS: u32 = 0x06;
    pub const CLEAR_TARGETS: u32 = 0x07;
}

/// Event IDs (App 9.3.10).
pub mod event {
    #![allow(missing_docs)]
    pub const EV_CONNECTED: u32 = 0x00;
    pub const EV_NOT_DETECTED: u32 = 0x01;
    pub const ENERGY_TRANSFER_STARTED: u32 = 0x02;
    pub const ENERGY_TRANSFER_STOPPED: u32 = 0x03;
    pub const FAULT: u32 = 0x04;
    pub const RFID: u32 = 0x05;
}

/// StateEnum values (App 9.3.7.2).
pub mod state {
    #![allow(missing_docs)]
    pub const NOT_PLUGGED_IN: u8 = 0;
    pub const PLUGGED_IN_NO_DEMAND: u8 = 1;
    pub const PLUGGED_IN_DEMAND: u8 = 2;
    pub const PLUGGED_IN_CHARGING: u8 = 3;
    pub const PLUGGED_IN_DISCHARGING: u8 = 4;
    pub const SESSION_ENDING: u8 = 5;
    pub const FAULT: u8 = 6;
}

/// SupplyStateEnum values (App 9.3.7.3).
pub mod supply {
    #![allow(missing_docs)]
    pub const DISABLED: u8 = 0;
    pub const CHARGING_ENABLED: u8 = 1;
    pub const DISCHARGING_ENABLED: u8 = 2;
    pub const DISABLED_ERROR: u8 = 3;
    pub const DISABLED_DIAGNOSTICS: u8 = 4;
    pub const ENABLED: u8 = 5;
}

/// FaultStateEnum values (App 9.3.7.4).
pub mod fault {
    #![allow(missing_docs)]
    pub const NO_ERROR: u8 = 0;
    pub const METER_FAILURE: u8 = 1;
    pub const OVER_VOLTAGE: u8 = 2;
    pub const UNDER_VOLTAGE: u8 = 3;
    pub const OVER_CURRENT: u8 = 4;
    pub const CONTACT_WET_FAILURE: u8 = 5;
    pub const CONTACT_DRY_FAILURE: u8 = 6;
    pub const GROUND_FAULT: u8 = 7;
    pub const POWER_LOSS: u8 = 8;
    pub const POWER_QUALITY: u8 = 9;
    pub const PILOT_SHORT_CIRCUIT: u8 = 10;
    pub const EMERGENCY_STOP: u8 = 11;
    pub const EV_DISCONNECTED: u8 = 12;
    pub const WRONG_POWER_SUPPLY: u8 = 13;
    pub const LIVE_NEUTRAL_SWAP: u8 = 14;
    pub const OVER_TEMPERATURE: u8 = 15;
    pub const OTHER: u8 = 255;
}

/// EnergyTransferStoppedReasonEnum values (App 9.3.7.5).
pub mod reason {
    #![allow(missing_docs)]
    pub const EV_STOPPED: u8 = 0;
    pub const EVSE_STOPPED: u8 = 1;
    pub const OTHER: u8 = 2;
}

static FEATURES: [FeatureDef; 5] = [
    FeatureDef {
        bit: 0,
        code: "PREF",
        name: "ChargingPreferences",
        conformance: "M",
    },
    FeatureDef {
        bit: 1,
        code: "SOC",
        name: "SoCReporting",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "PNC",
        name: "PlugAndCharge",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "RFID",
        name: "RFID",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "V2X",
        name: "V2X",
        conformance: "O",
    },
];

const fn day(bit: u8, name: &'static str) -> Bit {
    Bit {
        bit,
        width: 1,
        name,
        conformance: "M",
    }
}

static DAY_BITS: [Bit; 7] = [
    day(0, "Sunday"),
    day(1, "Monday"),
    day(2, "Tuesday"),
    day(3, "Wednesday"),
    day(4, "Thursday"),
    day(5, "Friday"),
    day(6, "Saturday"),
];
static DAYS: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &DAY_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static STATE_VALUES: [EnumValue; 7] = [
    ev(0, "NotPluggedIn", "M"),
    ev(1, "PluggedInNoDemand", "M"),
    ev(2, "PluggedInDemand", "M"),
    ev(3, "PluggedInCharging", "M"),
    ev(4, "PluggedInDischarging", "V2X"),
    ev(5, "SessionEnding", "M"),
    ev(6, "Fault", "M"),
];
static STATE: DataType = enum8(&STATE_VALUES);
static STATE_N: DataType = enum8(&STATE_VALUES).nullable();
static SUPPLY_VALUES: [EnumValue; 6] = [
    ev(0, "Disabled", "M"),
    ev(1, "ChargingEnabled", "M"),
    ev(2, "DischargingEnabled", "[V2X]"),
    ev(3, "DisabledError", "M"),
    ev(4, "DisabledDiagnostics", "M"),
    ev(5, "Enabled", "[V2X]"),
];
static SUPPLY: DataType = enum8(&SUPPLY_VALUES);
static FAULT_VALUES: [EnumValue; 17] = [
    ev(0, "NoError", "M"),
    ev(1, "MeterFailure", "M"),
    ev(2, "OverVoltage", "M"),
    ev(3, "UnderVoltage", "M"),
    ev(4, "OverCurrent", "M"),
    ev(5, "ContactWetFailure", "M"),
    ev(6, "ContactDryFailure", "M"),
    ev(7, "GroundFault", "M"),
    ev(8, "PowerLoss", "M"),
    ev(9, "PowerQuality", "M"),
    ev(10, "PilotShortCircuit", "M"),
    ev(11, "EmergencyStop", "M"),
    ev(12, "EVDisconnected", "M"),
    ev(13, "WrongPowerSupply", "M"),
    ev(14, "LiveNeutralSwap", "M"),
    ev(15, "OverTemperature", "M"),
    ev(255, "Other", "M"),
];
static FAULT: DataType = enum8(&FAULT_VALUES);
static REASON_VALUES: [EnumValue; 3] = [
    ev(0, "EVStopped", "M"),
    ev(1, "EVSEStopped", "M"),
    ev(2, "Other", "M"),
];
static REASON: DataType = enum8(&REASON_VALUES);
static EPOCH_N: DataType = t::EPOCH_S.nullable();
static EPOCH_FIELD_N: DataType = t::EPOCH_S.nullable();
static CURRENT: DataType = t::AMPERAGE_MA.constrained(Constraint::Min(0));
static USER_CURRENT: DataType = t::AMPERAGE_MA.constrained(Constraint::Desc);
static WINDOW: DataType = t::ELAPSED_S.constrained(Constraint::Max(86400));
static ENERGY: DataType = t::ENERGY_MWH.constrained(Constraint::Min(0));
static ENERGY_N: DataType = t::ENERGY_MWH.constrained(Constraint::Min(0)).nullable();
static PERCENT_N: DataType = t::PERCENT.nullable();
static EFFICIENCY_N: DataType = t::UINT16.constrained(Constraint::Desc).nullable();
static VEHICLE_ID_N: DataType = string(32).nullable();
static SESSION_ID_N: DataType = t::UINT32.nullable();
static ELAPSED_N: DataType = t::ELAPSED_S.nullable();
static MINUTES: DataType = t::UINT16.constrained(Constraint::Max(1439));
static UID: DataType = octstr(Constraint::Max(10));

const N: u16 = quality::NON_VOLATILE;
const NQ: u16 = quality::NON_VOLATILE | quality::QUIETER_REPORTING;
const VM: (Option<Privilege>, Option<Privilege>) = (Some(Privilege::View), Some(Privilege::Manage));

static ATTRIBUTES: [AttributeDef; 23] = [
    AttributeDef::ro(attr::STATE, "State", &STATE_N, "M"),
    AttributeDef::ro(attr::SUPPLY_STATE, "SupplyState", &SUPPLY, "M"),
    AttributeDef::ro(attr::FAULT_STATE, "FaultState", &FAULT, "M"),
    AttributeDef::ro(
        attr::CHARGING_ENABLED_UNTIL,
        "ChargingEnabledUntil",
        &EPOCH_N,
        "M",
    )
    .q(N),
    AttributeDef::ro(
        attr::DISCHARGING_ENABLED_UNTIL,
        "DischargingEnabledUntil",
        &EPOCH_N,
        "V2X",
    )
    .q(N),
    AttributeDef::ro(attr::CIRCUIT_CAPACITY, "CircuitCapacity", &CURRENT, "M").q(N),
    AttributeDef::ro(
        attr::MINIMUM_CHARGE_CURRENT,
        "MinimumChargeCurrent",
        &CURRENT,
        "M",
    )
    .q(N),
    AttributeDef::ro(
        attr::MAXIMUM_CHARGE_CURRENT,
        "MaximumChargeCurrent",
        &CURRENT,
        "M",
    )
    .q(N),
    AttributeDef::ro(
        attr::MAXIMUM_DISCHARGE_CURRENT,
        "MaximumDischargeCurrent",
        &CURRENT,
        "V2X",
    )
    .q(N),
    AttributeDef::rw(
        attr::USER_MAXIMUM_CHARGE_CURRENT,
        "UserMaximumChargeCurrent",
        &USER_CURRENT,
        "O",
    )
    .q(N)
    .access(VM.0, VM.1),
    AttributeDef::rw(
        attr::RANDOMIZATION_DELAY_WINDOW,
        "RandomizationDelayWindow",
        &WINDOW,
        "O",
    )
    .q(N)
    .access(VM.0, VM.1),
    AttributeDef::ro(
        attr::NEXT_CHARGE_START_TIME,
        "NextChargeStartTime",
        &EPOCH_N,
        "PREF",
    ),
    AttributeDef::ro(
        attr::NEXT_CHARGE_TARGET_TIME,
        "NextChargeTargetTime",
        &EPOCH_N,
        "PREF",
    ),
    AttributeDef::ro(
        attr::NEXT_CHARGE_REQUIRED_ENERGY,
        "NextChargeRequiredEnergy",
        &ENERGY_N,
        "PREF",
    ),
    AttributeDef::ro(
        attr::NEXT_CHARGE_TARGET_SOC,
        "NextChargeTargetSoC",
        &PERCENT_N,
        "PREF",
    ),
    AttributeDef::rw(
        attr::APPROXIMATE_EV_EFFICIENCY,
        "ApproximateEVEfficiency",
        &EFFICIENCY_N,
        "[PREF]",
    )
    .q(N)
    .access(VM.0, VM.1),
    AttributeDef::ro(attr::STATE_OF_CHARGE, "StateOfCharge", &PERCENT_N, "SOC"),
    AttributeDef::ro(attr::BATTERY_CAPACITY, "BatteryCapacity", &ENERGY_N, "SOC"),
    AttributeDef::ro(attr::VEHICLE_ID, "VehicleID", &VEHICLE_ID_N, "PNC"),
    AttributeDef::ro(attr::SESSION_ID, "SessionID", &SESSION_ID_N, "M").q(N),
    AttributeDef::ro(attr::SESSION_DURATION, "SessionDuration", &ELAPSED_N, "M").q(NQ),
    AttributeDef::ro(
        attr::SESSION_ENERGY_CHARGED,
        "SessionEnergyCharged",
        &ENERGY_N,
        "M",
    )
    .q(NQ),
    AttributeDef::ro(
        attr::SESSION_ENERGY_DISCHARGED,
        "SessionEnergyDischarged",
        &ENERGY_N,
        "V2X",
    )
    .q(NQ),
];

static TARGET_FIELDS: [Field; 3] = [
    f(0, "TargetTimeMinutesPastMidnight", &MINUTES, "M"),
    f(1, "TargetSoC", &t::PERCENT, "SOC, O.a+"),
    f(2, "AddedEnergy", &ENERGY, "[SOC], O.a+"),
];
static TARGET_STRUCT: StructDef = StructDef {
    name: "ChargingTargetStruct",
    fields: &TARGET_FIELDS,
    fabric_scoped: false,
};
static TARGET: DataType = DataType {
    kind: Kind::Struct(&TARGET_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static TARGETS: DataType = DataType {
    kind: Kind::List(&TARGET),
    nullable: false,
    constraint: Constraint::Max(10),
};
static SCHEDULE_FIELDS: [Field; 2] = [
    f(0, "DayOfWeekForSequence", &DAYS, "M"),
    f(1, "ChargingTargets", &TARGETS, "M"),
];
static SCHEDULE_STRUCT: StructDef = StructDef {
    name: "ChargingTargetScheduleStruct",
    fields: &SCHEDULE_FIELDS,
    fabric_scoped: false,
};
static SCHEDULE: DataType = DataType {
    kind: Kind::Struct(&SCHEDULE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static SCHEDULES: DataType = DataType {
    kind: Kind::List(&SCHEDULE),
    nullable: false,
    constraint: Constraint::Max(7),
};

static ENABLE_CHARGING_FIELDS: [Field; 3] = [
    f(0, "ChargingEnabledUntil", &EPOCH_FIELD_N, "M"),
    f(1, "MinimumChargeCurrent", &CURRENT, "M"),
    f(2, "MaximumChargeCurrent", &CURRENT, "M"),
];
static ENABLE_DISCHARGING_FIELDS: [Field; 2] = [
    f(0, "DischargingEnabledUntil", &EPOCH_FIELD_N, "M"),
    f(1, "MaximumDischargeCurrent", &CURRENT, "M"),
];
static SCHEDULES_FIELDS: [Field; 1] = [f(0, "ChargingTargetSchedules", &SCHEDULES, "M")];

const fn ot(
    id: u32,
    name: &'static str,
    response: Response,
    fields: &'static [Field],
    conformance: &'static str,
) -> CommandDef {
    CommandDef::request(id, name, response, fields, conformance).timed()
}

static COMMANDS: [CommandDef; 8] = [
    CommandDef::response(
        cmd::GET_TARGETS_RESPONSE,
        "GetTargetsResponse",
        &SCHEDULES_FIELDS,
        "PREF",
    ),
    ot(cmd::DISABLE, "Disable", Response::Status, &[], "M"),
    ot(
        cmd::ENABLE_CHARGING,
        "EnableCharging",
        Response::Status,
        &ENABLE_CHARGING_FIELDS,
        "M",
    ),
    ot(
        cmd::ENABLE_DISCHARGING,
        "EnableDischarging",
        Response::Status,
        &ENABLE_DISCHARGING_FIELDS,
        "V2X",
    ),
    ot(
        cmd::START_DIAGNOSTICS,
        "StartDiagnostics",
        Response::Status,
        &[],
        "O",
    ),
    ot(
        cmd::SET_TARGETS,
        "SetTargets",
        Response::Status,
        &SCHEDULES_FIELDS,
        "PREF",
    ),
    ot(
        cmd::GET_TARGETS,
        "GetTargets",
        Response::Command(cmd::GET_TARGETS_RESPONSE),
        &[],
        "PREF",
    ),
    ot(
        cmd::CLEAR_TARGETS,
        "ClearTargets",
        Response::Status,
        &[],
        "PREF",
    ),
];

static SESSION_FIELD: [Field; 1] = [f(0, "SessionID", &t::UINT32, "M")];
static NOT_DETECTED_FIELDS: [Field; 5] = [
    f(0, "SessionID", &t::UINT32, "M"),
    f(1, "State", &STATE, "M"),
    f(2, "SessionDuration", &t::ELAPSED_S, "M"),
    f(3, "SessionEnergyCharged", &ENERGY, "M"),
    f(4, "SessionEnergyDischarged", &ENERGY, "V2X"),
];
static STARTED_FIELDS: [Field; 4] = [
    f(0, "SessionID", &t::UINT32, "M"),
    f(1, "State", &STATE, "M"),
    f(2, "MaximumCurrent", &CURRENT, "M"),
    f(3, "MaximumDischargeCurrent", &CURRENT, "V2X"),
];
static STOPPED_FIELDS: [Field; 5] = [
    f(0, "SessionID", &t::UINT32, "M"),
    f(1, "State", &STATE, "M"),
    f(2, "Reason", &REASON, "M"),
    f(4, "EnergyTransferred", &ENERGY, "M"),
    f(5, "EnergyDischarged", &ENERGY, "V2X"),
];
static SESSION_ID_FIELD_N: DataType = t::UINT32.nullable();
static FAULT_FIELDS: [Field; 4] = [
    f(0, "SessionID", &SESSION_ID_FIELD_N, "M"),
    f(1, "State", &STATE, "M"),
    f(2, "FaultStatePreviousState", &FAULT, "M"),
    f(4, "FaultStateCurrentState", &FAULT, "M"),
];
static RFID_FIELDS: [Field; 1] = [f(0, "UID", &UID, "M")];

static EVENTS: [EventDef; 6] = [
    event_def(
        event::EV_CONNECTED,
        "EVConnected",
        Priority::Info,
        &SESSION_FIELD,
        "M",
    ),
    event_def(
        event::EV_NOT_DETECTED,
        "EVNotDetected",
        Priority::Info,
        &NOT_DETECTED_FIELDS,
        "M",
    ),
    event_def(
        event::ENERGY_TRANSFER_STARTED,
        "EnergyTransferStarted",
        Priority::Info,
        &STARTED_FIELDS,
        "M",
    ),
    event_def(
        event::ENERGY_TRANSFER_STOPPED,
        "EnergyTransferStopped",
        Priority::Info,
        &STOPPED_FIELDS,
        "M",
    ),
    event_def(
        event::FAULT,
        "Fault",
        Priority::Critical,
        &FAULT_FIELDS,
        "M",
    ),
    event_def(event::RFID, "RFID", Priority::Info, &RFID_FIELDS, "[RFID]"),
];

/// The cluster definition (App 9.3).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Energy EVSE",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The spacing of reports of the session attributes (App 9.3.8.20.2 to
/// 9.3.8.20.4): at most one in 10 s.
const SESSION_SPACING_MS: u64 = 10_000;

/// An Energy EVSE cluster's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// SoCReporting: StateOfCharge and BatteryCapacity.
    pub soc: bool,
    /// PlugAndCharge: VehicleID.
    pub pnc: bool,
    /// RFID: the RFID event.
    pub rfid: bool,
    /// V2X: discharging.
    pub v2x: bool,
    /// Whether UserMaximumChargeCurrent is served.
    pub user_maximum: bool,
    /// Whether RandomizationDelayWindow is served.
    pub randomization: bool,
    /// Whether ApproximateEVEfficiency is served.
    pub ev_efficiency: bool,
    /// Whether StartDiagnostics is accepted.
    pub diagnostics: bool,
    /// CircuitCapacity at first start, in mA.
    pub circuit_capacity_ma: i64,
    /// MinimumChargeCurrent at first start, in mA.
    pub minimum_charge_ma: i64,
    /// The supply voltage, in mV, by which the node turns a charging
    /// target's energy into a charging time.
    pub nominal_voltage_mv: i64,
    /// How many charging targets the charger keeps over the week, at
    /// most 70.
    pub target_capacity: usize,
    /// How much longer than the energy needs at the maximum current the
    /// node plans to charge for, in percent: a vehicle may take less
    /// current than offered (when cold, say), so a plan that starts early
    /// is the safer one (App 9.3.7.6.1).
    pub schedule_margin_percent: u16,
    /// State until the charger reports one; None for null.
    pub state: Option<u8>,
}

impl Config {
    /// A charger on a circuit of `circuit_capacity_ma`, with every
    /// optional attribute and command but none of the optional features,
    /// a 6 A minimum, 230 V, room for every target, plans that leave 10%
    /// more time than needed, and no vehicle.
    pub fn new(circuit_capacity_ma: i64) -> Self {
        Self {
            soc: false,
            pnc: false,
            rfid: false,
            v2x: false,
            user_maximum: true,
            randomization: true,
            ev_efficiency: true,
            diagnostics: true,
            circuit_capacity_ma,
            minimum_charge_ma: 6000,
            nominal_voltage_mv: 230_000,
            target_capacity: 70,
            schedule_margin_percent: 10,
            state: Some(state::NOT_PLUGGED_IN),
        }
    }

    /// The same with every feature.
    pub fn full(circuit_capacity_ma: i64) -> Self {
        Self {
            soc: true,
            pnc: true,
            rfid: true,
            v2x: true,
            ..Self::new(circuit_capacity_ma)
        }
    }
}

/// What the charger may do now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Supply {
    /// The current it may offer the vehicle, in mA: 0 when charging is
    /// not enabled, or a charging target holds it back.
    pub charge_ma: i64,
    /// The least current to offer while charging, in mA.
    pub minimum_charge_ma: i64,
    /// The current it may take from the vehicle, in mA: 0 when
    /// discharging is not enabled.
    pub discharge_ma: i64,
}

/// What the charger is to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvseEffect {
    /// Offer the vehicle these limits from now on.
    Supply(Supply),
    /// Run self-diagnostics, then report SupplyState Disabled.
    StartDiagnostics,
}

/// A charging target (ChargingTargetStruct, App 9.3.7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Target {
    minute: u16,
    soc: Option<u8>,
    energy: Option<i64>,
}

impl Target {
    fn to_value(self) -> Value {
        let mut m = vec![ctx(0, Value::Unsigned(self.minute.into()))];
        if let Some(s) = self.soc {
            m.push(ctx(1, Value::Unsigned(s.into())));
        }
        if let Some(e) = self.energy {
            m.push(ctx(2, Value::Signed(e)));
        }
        Value::Structure(m)
    }

    fn from_value(v: &Value) -> Option<Self> {
        let minute = crate::fields::uint(v, 0).and_then(|n| u16::try_from(n).ok())?;
        let soc = match crate::fields::get(v, 1) {
            None => None,
            Some(x) => Some(super::uint(x).and_then(|n| u8::try_from(n).ok())?),
        };
        let energy = match crate::fields::get(v, 2) {
            None => None,
            Some(x) => Some(super::quiet::int(x)?),
        };
        Some(Self {
            minute,
            soc,
            energy,
        })
    }
}

/// The current or last session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Session {
    id: u32,
    /// Whether the vehicle is still plugged in.
    active: bool,
    /// The start in UTC seconds, when the clock was known.
    start_utc: Option<u64>,
    /// The start in System Time ms on this run, and the duration counted
    /// before it (across a restart).
    start_ms: Option<u64>,
    base_s: u32,
    /// The duration of a session that ended.
    ended_s: Option<u32>,
    charged: i64,
    discharged: i64,
    /// The meters at the start of the session.
    meter0: (Option<i64>, Option<i64>),
}

/// The next charging target as planned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Plan {
    start: Option<u64>,
    target: Option<u64>,
    energy: Option<i64>,
    soc: Option<u8>,
}

#[derive(Clone)]
pub(crate) struct Evse {
    config: Config,
    state: Option<u8>,
    /// State before a fault, to return to when it clears.
    before_fault: Option<u8>,
    fault: u8,
    diagnostics: bool,
    charge_until: Option<u32>,
    discharge_until: Option<u32>,
    circuit: i64,
    cable: Option<i64>,
    minimum: i64,
    /// The MaximumChargeCurrent and MaximumDischargeCurrent fields of the
    /// last EnableCharging and EnableDischarging.
    max_field: i64,
    discharge_field: i64,
    /// The user's limit as written; until written, CircuitCapacity as it
    /// is now (App 9.3.8.10).
    user_max: Option<i64>,
    window: u32,
    efficiency: Option<u16>,
    soc: Option<u8>,
    capacity: Option<i64>,
    vehicle: Option<String>,
    /// Targets by day of the week, Sunday 0.
    targets: [Vec<Target>; 7],
    session: Option<Session>,
    /// The energy transfer under way (PluggedInCharging or
    /// PluggedInDischarging), and the session's energies at its start.
    transfer: Option<(u8, i64, i64)>,
    meters: (Option<i64>, Option<i64>),
    clock: Option<WallClock>,
    plan: Plan,
    /// The target last planned: its time, the random delay drawn for it
    /// and when it was first planned.
    planned: Option<(u64, u32, u64)>,
    supply: u8,
    /// ClearTargets stopped charging toward a target: no current is
    /// offered until charging is enabled again, new targets are set or
    /// the session ends (App 9.3.9.8.1).
    stopped: bool,
    offered: Option<Supply>,
    /// When each session attribute was last marked, and the held ones.
    marked: BTreeMap<u32, u64>,
    held: BTreeMap<u32, u64>,
    /// The last time the cluster was told of, for what it saves.
    now: u64,
}

fn sys_ms(clock: &WallClock, utc_s: u64) -> u64 {
    let d = i128::from(utc_s) * 1000 - i128::from(clock.utc_ms);
    u64::try_from((i128::from(clock.at) + d).max(0)).unwrap_or(u64::MAX)
}

/// A random delay below `window` seconds.
fn random_delay(window: u32, key: u64) -> u32 {
    use std::hash::{BuildHasher, Hasher};
    if window == 0 {
        return 0;
    }
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(key);
    (h.finish() % u64::from(window)) as u32
}

fn plugged(s: Option<u8>) -> bool {
    matches!(
        s,
        Some(
            state::PLUGGED_IN_NO_DEMAND
                | state::PLUGGED_IN_DEMAND
                | state::PLUGGED_IN_CHARGING
                | state::PLUGGED_IN_DISCHARGING
        )
    )
}

fn transferring(s: Option<u8>) -> bool {
    matches!(
        s,
        Some(state::PLUGGED_IN_CHARGING | state::PLUGGED_IN_DISCHARGING)
    )
}

impl Evse {
    fn new(config: Config) -> Self {
        Self {
            state: config.state,
            before_fault: None,
            fault: fault::NO_ERROR,
            diagnostics: false,
            charge_until: Some(0),
            discharge_until: Some(0),
            circuit: config.circuit_capacity_ma,
            cable: None,
            minimum: config.minimum_charge_ma,
            max_field: config.circuit_capacity_ma,
            discharge_field: config.circuit_capacity_ma,
            user_max: None,
            window: 600,
            efficiency: None,
            soc: None,
            capacity: None,
            vehicle: None,
            targets: Default::default(),
            session: None,
            transfer: None,
            meters: (None, None),
            clock: None,
            plan: Plan::default(),
            planned: None,
            supply: supply::DISABLED,
            stopped: false,
            offered: None,
            marked: BTreeMap::new(),
            held: BTreeMap::new(),
            now: 0,
            config,
        }
    }

    fn mark(out: &mut Out, a: u32) {
        out.changed.push((ID, a));
    }

    fn utc(&self, now: u64) -> Option<u64> {
        self.clock.map(|c| c.utc_s(now))
    }

    /// Whether a ...EnabledUntil allows the transfer now: null always, 0
    /// never, a time while it is ahead. Without a clock a time other than
    /// 0 (kept from before a restart) is taken as ahead.
    fn until_allows(&self, until: Option<u32>, now: u64) -> bool {
        match until {
            None => true,
            Some(0) => false,
            Some(t) => self.utc(now).is_none_or(|u| u64::from(t) > u),
        }
    }

    fn charge_allowed(&self, now: u64) -> bool {
        self.until_allows(self.charge_until, now)
    }

    fn discharge_allowed(&self, now: u64) -> bool {
        self.config.v2x && self.until_allows(self.discharge_until, now)
    }

    fn supply_state(&self, now: u64) -> u8 {
        if self.fault != fault::NO_ERROR {
            return supply::DISABLED_ERROR;
        }
        if self.diagnostics {
            return supply::DISABLED_DIAGNOSTICS;
        }
        match (self.charge_allowed(now), self.discharge_allowed(now)) {
            (false, false) => supply::DISABLED,
            (true, false) => supply::CHARGING_ENABLED,
            (false, true) => supply::DISCHARGING_ENABLED,
            (true, true) => supply::ENABLED,
        }
    }

    /// MaximumChargeCurrent: the least of the circuit, the cable, the
    /// last EnableCharging and the user's limit (App 9.3.8.8).
    fn max_charge(&self) -> i64 {
        let mut m = self.circuit.min(self.max_field);
        if let Some(c) = self.cable {
            m = m.min(c);
        }
        if self.config.user_maximum {
            m = m.min(self.user_value());
        }
        m.max(0)
    }

    /// MaximumDischargeCurrent (App 9.3.8.9).
    fn max_discharge(&self) -> i64 {
        let mut m = self.circuit.min(self.discharge_field);
        if let Some(c) = self.cable {
            m = m.min(c);
        }
        m.max(0)
    }

    fn session_duration(&self, s: &Session, now: u64) -> u32 {
        if let Some(d) = s.ended_s {
            return d;
        }
        if let (Some(start), Some(u)) = (s.start_utc, self.utc(now)) {
            return u32::try_from(u.saturating_sub(start)).unwrap_or(u32::MAX);
        }
        let run = s.start_ms.map_or(0, |m| now.saturating_sub(m) / 1000);
        s.base_s
            .saturating_add(u32::try_from(run).unwrap_or(u32::MAX))
    }

    /// Marks a session attribute, at most once in 10 s unless `now_too`
    /// (a change from or to null: the start or end of a session).
    fn mark_session(&mut self, a: u32, now: u64, now_too: bool, out: &mut Out) {
        if a == attr::SESSION_ENERGY_DISCHARGED && !self.config.v2x {
            return;
        }
        match self.marked.get(&a) {
            Some(&l) if !now_too && now < l + SESSION_SPACING_MS => {
                self.held.insert(a, l + SESSION_SPACING_MS);
            }
            _ => {
                self.marked.insert(a, now);
                self.held.remove(&a);
                Self::mark(out, a);
            }
        }
    }

    fn state_or_zero(s: Option<u8>) -> Value {
        // The events' State fields are not nullable: a state not known is
        // given as NotPluggedIn.
        Value::Unsigned(s.unwrap_or(state::NOT_PLUGGED_IN).into())
    }

    fn session_id(&self) -> u32 {
        self.session.map_or(0, |s| s.id)
    }

    /// The vehicle is gone: the session ends, with EVNotDetected giving
    /// `old`, the State before.
    fn close_session(&mut self, old: Option<u8>, now: u64, out: &mut Out) {
        let Some(mut s) = self.session.filter(|s| s.active) else {
            return;
        };
        let d = self.session_duration(&s, now);
        s.active = false;
        s.ended_s = Some(d);
        self.session = Some(s);
        let mut m = vec![
            ctx(0, Value::Unsigned(s.id.into())),
            ctx(1, Self::state_or_zero(old)),
            ctx(2, Value::Unsigned(d.into())),
            ctx(3, Value::Signed(s.charged)),
        ];
        if self.config.v2x {
            m.push(ctx(4, Value::Signed(s.discharged)));
        }
        out.events.push((
            ID,
            event::EV_NOT_DETECTED,
            Priority::Info,
            Value::Structure(m),
        ));
        for a in [
            attr::SESSION_DURATION,
            attr::SESSION_ENERGY_CHARGED,
            attr::SESSION_ENERGY_DISCHARGED,
        ] {
            self.mark_session(a, now, true, out);
        }
        // What the vehicle told cannot be read without it.
        if self.config.soc && (self.soc.is_some() || self.capacity.is_some()) {
            self.soc = None;
            self.capacity = None;
            Self::mark(out, attr::STATE_OF_CHARGE);
            Self::mark(out, attr::BATTERY_CAPACITY);
        }
        if self.config.pnc && self.vehicle.take().is_some() {
            Self::mark(out, attr::VEHICLE_ID);
        }
        out.persist = true;
        self.stopped = false;
    }

    /// A vehicle is plugged in: a new session, with EVConnected.
    fn open_session(&mut self, now: u64, out: &mut Out) {
        if self.session.is_some_and(|s| s.active) {
            return;
        }
        let id = self.session.map_or(0, |s| s.id.wrapping_add(1));
        self.session = Some(Session {
            id,
            active: true,
            start_utc: self.utc(now),
            start_ms: Some(now),
            meter0: self.meters,
            ..Default::default()
        });
        Self::mark(out, attr::SESSION_ID);
        for a in [
            attr::SESSION_DURATION,
            attr::SESSION_ENERGY_CHARGED,
            attr::SESSION_ENERGY_DISCHARGED,
        ] {
            self.mark_session(a, now, true, out);
        }
        out.events.push((
            ID,
            event::EV_CONNECTED,
            Priority::Info,
            Value::Structure(vec![ctx(0, Value::Unsigned(id.into()))]),
        ));
        out.persist = true;
    }

    /// The state moves to `new`: sessions open and close, transfers
    /// start and stop. `evse` when the node itself stopped a transfer.
    fn apply_state(&mut self, new: Option<u8>, evse: bool, now: u64, out: &mut Out) {
        let old = self.state;
        if old == new {
            return;
        }
        if let Some((dir, c0, d0)) = self.transfer
            && new != Some(dir)
        {
            let r = if evse || matches!(new, Some(state::PLUGGED_IN_DEMAND | state::FAULT)) {
                reason::EVSE_STOPPED
            } else if matches!(
                new,
                Some(state::NOT_PLUGGED_IN | state::PLUGGED_IN_NO_DEMAND | state::SESSION_ENDING)
            ) {
                reason::EV_STOPPED
            } else {
                reason::OTHER
            };
            let (c, d) = self.session.map_or((0, 0), |s| (s.charged, s.discharged));
            let mut m = vec![
                ctx(0, Value::Unsigned(self.session_id().into())),
                ctx(1, Value::Unsigned(dir.into())),
                ctx(2, Value::Unsigned(r.into())),
                ctx(4, Value::Signed((c - c0).max(0))),
            ];
            if self.config.v2x {
                m.push(ctx(5, Value::Signed((d - d0).max(0))));
            }
            out.events.push((
                ID,
                event::ENERGY_TRANSFER_STOPPED,
                Priority::Info,
                Value::Structure(m),
            ));
            self.transfer = None;
        }
        if new == Some(state::NOT_PLUGGED_IN) {
            self.close_session(old, now, out);
        }
        if plugged(new) {
            self.open_session(now, out);
        }
        self.state = new;
        Self::mark(out, attr::STATE);
        if let Some(dir) = new.filter(|_| transferring(new))
            && self.transfer.is_none()
        {
            let (c, d) = self.session.map_or((0, 0), |s| (s.charged, s.discharged));
            self.transfer = Some((dir, c, d));
            // A current of 0 says the transfer is not enabled.
            let max = if self.charge_allowed(now) {
                self.max_charge()
            } else {
                0
            };
            let mut m = vec![
                ctx(0, Value::Unsigned(self.session_id().into())),
                ctx(1, Value::Unsigned(dir.into())),
                ctx(2, Value::Signed(max)),
            ];
            if self.config.v2x {
                let dmax = if self.discharge_allowed(now) {
                    self.max_discharge()
                } else {
                    0
                };
                m.push(ctx(3, Value::Signed(dmax)));
            }
            out.events.push((
                ID,
                event::ENERGY_TRANSFER_STARTED,
                Priority::Info,
                Value::Structure(m),
            ));
        }
    }

    /// After anything that may change the supply: SupplyState, a
    /// transfer the supply no longer allows, the plan, and what the
    /// charger is offered.
    fn settle(&mut self, now: u64, out: &mut Out) {
        self.now = self.now.max(now);
        let s = self.supply_state(now);
        if s != self.supply {
            self.supply = s;
            Self::mark(out, attr::SUPPLY_STATE);
        }
        let stop = match self.state {
            Some(state::PLUGGED_IN_CHARGING) => {
                !self.charge_allowed(now) || self.stopped || self.fault != 0
            }
            Some(state::PLUGGED_IN_DISCHARGING) => !self.discharge_allowed(now) || self.fault != 0,
            _ => false,
        };
        if stop && self.fault == fault::NO_ERROR {
            // The vehicle still wants the energy the node stopped.
            self.apply_state(Some(state::PLUGGED_IN_DEMAND), true, now, out);
        }
        self.replan(now, out);
        let ok = self.fault == fault::NO_ERROR && !self.diagnostics;
        // With targets stored (and a clock to plan them by) the charger
        // charges from a planned start to its target only: not before the
        // start, and not once every target is met.
        let held = self.stopped
            || self.utc(now).is_some_and(|u| {
                self.targets.iter().any(|d| !d.is_empty())
                    && self.plan.start.is_none_or(|start| u < start)
            });
        let offer = Supply {
            charge_ma: if ok && self.charge_allowed(now) && !held {
                self.max_charge()
            } else {
                0
            },
            minimum_charge_ma: self.minimum,
            discharge_ma: if ok && self.discharge_allowed(now) {
                self.max_discharge()
            } else {
                0
            },
        };
        if self.offered != Some(offer) {
            self.offered = Some(offer);
            out.effects.push(Effect::Evse(EvseEffect::Supply(offer)));
        }
    }

    /// The next charging target and when to start for it (App 9.3.8.12
    /// to 9.3.8.15): only with a clock, a vehicle plugged in and
    /// charging enabled.
    fn next_plan(&mut self, now: u64) -> Plan {
        let Some(clock) = self.clock else {
            return Plan::default();
        };
        if !plugged(self.state)
            || !matches!(self.supply, supply::CHARGING_ENABLED | supply::ENABLED)
        {
            return Plan::default();
        }
        let utc = clock.utc_s(now);
        let (today, minute) = clock.local(now);
        let into_day = u64::from(minute) * 60 + clock.ms_into_minute(now) / 1000;
        let midnight = utc.saturating_sub(into_day);
        let charged = self.session.map_or(0, |s| s.charged);
        let soc_known = self.config.soc && self.soc.is_some();
        for d in 0..8u64 {
            let day = ((u64::from(today) + d) % 7) as usize;
            let mut ts = self.targets[day].clone();
            ts.sort_by_key(|t| t.minute);
            for t in ts {
                let at = midnight + d * 86400 + u64::from(t.minute) * 60;
                if at <= utc {
                    continue;
                }
                // The SoC takes precedence when it can be read; else the
                // energy (App 9.3.7.6.2).
                let by_soc = soc_known && t.soc.is_some();
                let need = if by_soc {
                    let (want, have) = (t.soc.unwrap_or(100), self.soc.unwrap_or(0));
                    if have >= want {
                        continue;
                    }
                    self.capacity.map(|c| c * i64::from(want - have) / 100)
                } else if let Some(e) = t.energy {
                    if charged >= e {
                        continue;
                    }
                    Some(e - charged)
                } else {
                    None
                };
                let power_mw = self.max_charge() * self.config.nominal_voltage_mv / 1000;
                let margin = i128::from(100 + self.config.schedule_margin_percent);
                let secs = need.filter(|_| power_mw > 0).map(|e| {
                    let s = i128::from(e) * 3600 * margin / (100 * i128::from(power_mw));
                    u64::try_from(s).unwrap_or(0)
                });
                let (delay, first) = match self.planned {
                    Some((p, delay, first)) if p == at => (delay, first),
                    _ => {
                        let delay = if self.config.randomization {
                            random_delay(self.window, at)
                        } else {
                            0
                        };
                        self.planned = Some((at, delay, utc));
                        (delay, utc)
                    }
                };
                let base = match secs {
                    Some(s) => at.saturating_sub(s),
                    // Not known how long: start at once.
                    None => first,
                };
                let mut start = (base + u64::from(delay)).min(at);
                // Once charging toward this target has begun it goes on:
                // the energy charged meanwhile must not move the start
                // back past now.
                if let Plan {
                    start: Some(begun),
                    target: Some(t),
                    ..
                } = self.plan
                    && t == at
                    && begun <= utc
                {
                    start = start.min(begun);
                }
                return Plan {
                    start: Some(start),
                    target: Some(at),
                    energy: if by_soc { None } else { t.energy },
                    soc: if by_soc || t.energy.is_none() {
                        t.soc.or(Some(100))
                    } else {
                        None
                    },
                };
            }
        }
        Plan::default()
    }

    fn replan(&mut self, now: u64, out: &mut Out) {
        let p = self.next_plan(now);
        if p == self.plan {
            return;
        }
        let old = self.plan;
        self.plan = p;
        if old.start != p.start {
            Self::mark(out, attr::NEXT_CHARGE_START_TIME);
        }
        if old.target != p.target {
            Self::mark(out, attr::NEXT_CHARGE_TARGET_TIME);
        }
        if old.energy != p.energy {
            Self::mark(out, attr::NEXT_CHARGE_REQUIRED_ENERGY);
        }
        if old.soc != p.soc {
            Self::mark(out, attr::NEXT_CHARGE_TARGET_SOC);
        }
    }

    fn set_until(&mut self, charge: bool, v: Option<u32>, out: &mut Out) {
        let (slot, a) = if charge {
            (&mut self.charge_until, attr::CHARGING_ENABLED_UNTIL)
        } else {
            (&mut self.discharge_until, attr::DISCHARGING_ENABLED_UNTIL)
        };
        if *slot != v {
            *slot = v;
            Self::mark(out, a);
        }
    }

    /// Runs `f`, marking MaximumChargeCurrent and MaximumDischargeCurrent
    /// if it changes them.
    fn with_limits(&mut self, out: &mut Out, f: impl FnOnce(&mut Self)) {
        let before = (
            self.max_charge(),
            self.max_discharge(),
            self.minimum,
            self.user_value(),
        );
        f(self);
        if self.config.user_maximum && self.user_value() != before.3 {
            Self::mark(out, attr::USER_MAXIMUM_CHARGE_CURRENT);
        }
        if self.max_charge() != before.0 {
            Self::mark(out, attr::MAXIMUM_CHARGE_CURRENT);
        }
        if self.config.v2x && self.max_discharge() != before.1 {
            Self::mark(out, attr::MAXIMUM_DISCHARGE_CURRENT);
        }
        if self.minimum != before.2 {
            Self::mark(out, attr::MINIMUM_CHARGE_CURRENT);
        }
    }

    /// UserMaximumChargeCurrent: the user's limit kept within the last
    /// EnableCharging's minimum and maximum (App 9.3.8.10). The limit as
    /// written is kept, so that a wider range later lets more of it
    /// through.
    fn user_value(&self) -> i64 {
        let lo = self.minimum.min(self.max_field);
        self.user_max
            .unwrap_or(self.circuit)
            .clamp(lo, self.max_field)
    }

    /// The `until` field of EnableCharging or EnableDischarging.
    fn until_field(&self, fields: &Value) -> Result<Option<u32>, Status> {
        let v = crate::fields::get(fields, 0).ok_or(Status::INVALID_COMMAND)?;
        let u = super::nullable(v)
            .ok_or(Status::INVALID_COMMAND)?
            .map(|n| u32::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR))
            .transpose()?;
        // A time other than 0 needs the clock to be told from the past.
        if u.is_some_and(|t| t != 0) && self.clock.is_none() {
            return Err(Status::FAILURE);
        }
        Ok(u)
    }

    fn current_field(fields: &Value, tag: u8) -> Result<i64, Status> {
        crate::fields::get(fields, tag)
            .and_then(super::quiet::int)
            .filter(|n| *n >= 0)
            .ok_or(Status::INVALID_COMMAND)
    }

    fn set_targets(&mut self, fields: &Value, now: u64, out: &mut Out) -> Status {
        let Some(Value::Array(list)) = crate::fields::get(fields, 0) else {
            return Status::INVALID_COMMAND;
        };
        let mut seen = 0u8;
        let mut next = self.targets.clone();
        for e in list {
            let Some(days) = crate::fields::uint(&e.value, 0).and_then(|n| u8::try_from(n).ok())
            else {
                return Status::INVALID_COMMAND;
            };
            // Each day in one schedule at most (App 9.3.9.5.2).
            if days & 0x80 != 0 || days & seen != 0 {
                return Status::CONSTRAINT_ERROR;
            }
            seen |= days;
            let Some(Value::Array(ts)) = crate::fields::get(&e.value, 1) else {
                return Status::INVALID_COMMAND;
            };
            if ts.len() > 10 {
                return Status::CONSTRAINT_ERROR;
            }
            let mut targets = Vec::new();
            for t in ts {
                let Some(t) = Target::from_value(&t.value) else {
                    return Status::INVALID_COMMAND;
                };
                if t.minute > 1439
                    || t.soc.is_some_and(|s| s > 100)
                    || t.energy.is_some_and(|e| e < 0)
                {
                    return Status::CONSTRAINT_ERROR;
                }
                // TargetSoC is mandatory with SOC, and one of the two is
                // given otherwise; without SOC only 100% can be meant.
                if (self.config.soc && t.soc.is_none()) || (t.soc.is_none() && t.energy.is_none()) {
                    return Status::INVALID_COMMAND;
                }
                if !self.config.soc && t.soc.is_some_and(|s| s != 100) {
                    return Status::CONSTRAINT_ERROR;
                }
                targets.push(t);
            }
            for (d, slot) in next.iter_mut().enumerate() {
                if days >> d & 1 == 1 {
                    *slot = targets.clone();
                }
            }
        }
        let total: usize = next.iter().map(Vec::len).sum();
        if total > self.config.target_capacity {
            return Status::RESOURCE_EXHAUSTED;
        }
        self.targets = next;
        self.stopped = false;
        out.persist = true;
        self.settle(now, out);
        Status::SUCCESS
    }

    /// The stored targets, days with the same targets together.
    fn schedules(&self) -> Value {
        let mut groups: Vec<(u8, &Vec<Target>)> = Vec::new();
        for (d, ts) in self.targets.iter().enumerate() {
            if ts.is_empty() {
                continue;
            }
            match groups.iter_mut().find(|(_, g)| *g == ts) {
                Some((days, _)) => *days |= 1 << d,
                None => groups.push((1 << d, ts)),
            }
        }
        Value::Array(
            groups
                .into_iter()
                .map(|(days, ts)| {
                    Element::anonymous(Value::Structure(vec![
                        ctx(0, Value::Unsigned(days.into())),
                        ctx(
                            1,
                            Value::Array(
                                ts.iter()
                                    .map(|t| Element::anonymous(t.to_value()))
                                    .collect(),
                            ),
                        ),
                    ]))
                })
                .collect(),
        )
    }

    fn meter(&mut self, discharged: bool, v: i64, now: u64, out: &mut Out) {
        if discharged {
            self.meters.1 = Some(v);
        } else {
            self.meters.0 = Some(v);
        }
        let Some(mut s) = self.session.filter(|s| s.active) else {
            return;
        };
        let (m0, total, a) = if discharged {
            (
                &mut s.meter0.1,
                &mut s.discharged,
                attr::SESSION_ENERGY_DISCHARGED,
            )
        } else {
            (
                &mut s.meter0.0,
                &mut s.charged,
                attr::SESSION_ENERGY_CHARGED,
            )
        };
        // The first reading of a session counts from what the session
        // already had.
        let base = *m0.get_or_insert(v - *total);
        let e = (v - base).max(0);
        let changed = e != *total;
        *total = e;
        self.session = Some(s);
        if changed {
            out.persist = true;
            self.mark_session(a, now, false, out);
            self.settle(now, out);
        }
    }
}

impl Part for Evse {
    /// The node works out the charging and discharging it allows (the
    /// enable times, the currents within the circuit, cable and user
    /// limits, the targets, SupplyState): its own policy, which the
    /// thing is told of through effects. A command changes it once the
    /// thing has taken it.
    fn keeps(&self, _command: u32) -> bool {
        true
    }

    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig {
            feature_map: feature::PREF,
            ..Default::default()
        };
        for (on, bit) in [
            (c.soc, feature::SOC),
            (c.pnc, feature::PNC),
            (c.rfid, feature::RFID),
            (c.v2x, feature::V2X),
        ] {
            if on {
                i.feature_map |= bit;
            }
        }
        if c.user_maximum {
            i.attributes.insert(attr::USER_MAXIMUM_CHARGE_CURRENT);
        }
        if c.randomization {
            i.attributes.insert(attr::RANDOMIZATION_DELAY_WINDOW);
        }
        if c.ev_efficiency {
            i.attributes.insert(attr::APPROXIMATE_EV_EFFICIENCY);
        }
        if c.diagnostics {
            i.commands.insert(cmd::START_DIAGNOSTICS);
        }
        if c.rfid {
            i.events.insert(event::RFID);
        }
        i
    }

    /// Currents of at least 0, the minimum within the circuit, a voltage,
    /// room for at most 70 targets, and a known State.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = c.circuit_capacity_ma >= 0
            && (0..=c.circuit_capacity_ma).contains(&c.minimum_charge_ma)
            && c.nominal_voltage_mv > 0
            && c.target_capacity <= 70
            && c.state
                .is_none_or(|s| s <= state::FAULT && (c.v2x || s != state::PLUGGED_IN_DISCHARGING));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let s = self.session;
        let opt_i = |v: Option<i64>| v.map_or(Value::Null, Value::Signed);
        Ok(match attribute {
            attr::STATE => super::opt_u(self.state),
            attr::SUPPLY_STATE => Value::Unsigned(self.supply_state(now).into()),
            attr::FAULT_STATE => Value::Unsigned(self.fault.into()),
            attr::CHARGING_ENABLED_UNTIL => super::opt_u(self.charge_until),
            attr::DISCHARGING_ENABLED_UNTIL if c.v2x => super::opt_u(self.discharge_until),
            attr::CIRCUIT_CAPACITY => Value::Signed(self.circuit),
            attr::MINIMUM_CHARGE_CURRENT => Value::Signed(self.minimum),
            attr::MAXIMUM_CHARGE_CURRENT => Value::Signed(self.max_charge()),
            attr::MAXIMUM_DISCHARGE_CURRENT if c.v2x => Value::Signed(self.max_discharge()),
            attr::USER_MAXIMUM_CHARGE_CURRENT if c.user_maximum => Value::Signed(self.user_value()),
            attr::RANDOMIZATION_DELAY_WINDOW if c.randomization => {
                Value::Unsigned(self.window.into())
            }
            attr::NEXT_CHARGE_START_TIME => super::opt_u(self.plan.start),
            attr::NEXT_CHARGE_TARGET_TIME => super::opt_u(self.plan.target),
            attr::NEXT_CHARGE_REQUIRED_ENERGY => opt_i(self.plan.energy),
            attr::NEXT_CHARGE_TARGET_SOC => super::opt_u(self.plan.soc),
            attr::APPROXIMATE_EV_EFFICIENCY if c.ev_efficiency => super::opt_u(self.efficiency),
            attr::STATE_OF_CHARGE if c.soc => super::opt_u(self.soc),
            attr::BATTERY_CAPACITY if c.soc => opt_i(self.capacity),
            attr::VEHICLE_ID if c.pnc => self
                .vehicle
                .as_ref()
                .map_or(Value::Null, |v| Value::Utf8(v.clone())),
            attr::SESSION_ID => super::opt_u(s.map(|s| s.id)),
            attr::SESSION_DURATION => super::opt_u(s.map(|s| self.session_duration(&s, now))),
            attr::SESSION_ENERGY_CHARGED => opt_i(s.map(|s| s.charged)),
            attr::SESSION_ENERGY_DISCHARGED if c.v2x => opt_i(s.map(|s| s.discharged)),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    /// UserMaximumChargeCurrent (kept within the EnableCharging limits),
    /// RandomizationDelayWindow (to a day) and ApproximateEVEfficiency.
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let c = self.config;
        match attribute {
            attr::USER_MAXIMUM_CHARGE_CURRENT if c.user_maximum => {
                let v = super::quiet::int(value).ok_or(Status::INVALID_DATA_TYPE)?;
                self.with_limits(out, |e| e.user_max = Some(v));
            }
            attr::RANDOMIZATION_DELAY_WINDOW if c.randomization => {
                self.window = super::uint(value)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n <= 86400)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.planned = None;
            }
            attr::APPROXIMATE_EV_EFFICIENCY if c.ev_efficiency => {
                self.efficiency = super::nullable(value)
                    .ok_or(Status::INVALID_DATA_TYPE)?
                    .map(|n| u16::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR))
                    .transpose()?;
            }
            attr::USER_MAXIMUM_CHARGE_CURRENT
            | attr::RANDOMIZATION_DELAY_WINDOW
            | attr::APPROXIMATE_EV_EFFICIENCY => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        Self::mark(out, attribute);
        out.persist = true;
        self.settle(now, out);
        Ok(())
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        let now = call.now;
        let blocked = self.fault != fault::NO_ERROR || self.diagnostics;
        match command {
            // App 9.3.9.1.1.
            cmd::DISABLE => {
                if self.supply_state(now) != supply::DISABLED {
                    self.set_until(true, Some(0), out);
                    if self.config.v2x {
                        self.set_until(false, Some(0), out);
                    }
                    out.persist = true;
                    self.settle(now, out);
                }
                status(Status::SUCCESS)
            }
            // App 9.3.9.2.4.
            cmd::ENABLE_CHARGING => {
                let r = (|| {
                    let until = self.until_field(fields)?;
                    let min = Self::current_field(fields, 1)?;
                    let max = Self::current_field(fields, 2)?;
                    if min > max {
                        return Err(Status::CONSTRAINT_ERROR);
                    }
                    Ok((until, min, max))
                })();
                let (until, min, max) = match r {
                    Ok(v) => v,
                    Err(s) => return status(s),
                };
                if blocked {
                    return status(Status::FAILURE);
                }
                self.set_until(true, until, out);
                self.stopped = false;
                self.with_limits(out, |e| {
                    e.minimum = min;
                    e.max_field = max;
                });
                out.persist = true;
                self.settle(now, out);
                status(Status::SUCCESS)
            }
            // App 9.3.9.3.3.
            cmd::ENABLE_DISCHARGING if self.config.v2x => {
                let r = (|| {
                    let until = self.until_field(fields)?;
                    let max = Self::current_field(fields, 1)?;
                    Ok((until, max))
                })();
                let (until, max) = match r {
                    Ok(v) => v,
                    Err(s) => return status(s),
                };
                if blocked {
                    return status(Status::FAILURE);
                }
                self.set_until(false, until, out);
                self.with_limits(out, |e| e.discharge_field = max);
                out.persist = true;
                self.settle(now, out);
                status(Status::SUCCESS)
            }
            // App 9.3.9.4.1: only from Disabled.
            cmd::START_DIAGNOSTICS if self.config.diagnostics => {
                if self.supply_state(now) != supply::DISABLED {
                    return status(Status::FAILURE);
                }
                self.diagnostics = true;
                out.effects.push(Effect::Evse(EvseEffect::StartDiagnostics));
                self.settle(now, out);
                status(Status::SUCCESS)
            }
            cmd::SET_TARGETS => status(self.set_targets(fields, now, out)),
            cmd::GET_TARGETS => Invoked::Response(
                cmd::GET_TARGETS_RESPONSE,
                Value::Structure(vec![ctx(0, self.schedules())]),
            ),
            // App 9.3.9.8.1: charging toward a target stops with them.
            // ChargingEnabledUntil and SupplyState are left alone: only the
            // charging stops, until enabled again.
            cmd::CLEAR_TARGETS => {
                let automatic = self.clock.is_some() && self.targets.iter().any(|d| !d.is_empty());
                if automatic && self.state == Some(state::PLUGGED_IN_CHARGING) {
                    self.stopped = true;
                }
                self.targets = Default::default();
                out.persist = true;
                self.settle(now, out);
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let c = self.config;
        let int = |v: &Value| super::quiet::int(v).ok_or(Status::INVALID_DATA_TYPE);
        let nullable_int =
            |v: &Value| super::quiet::nullable_int(v).ok_or(Status::INVALID_DATA_TYPE);
        match attribute {
            attr::STATE => {
                let s = super::nullable(value)
                    .ok_or(Status::INVALID_DATA_TYPE)?
                    .map(|n| {
                        u8::try_from(n)
                            .ok()
                            .filter(|s| {
                                *s <= state::FAULT && (c.v2x || *s != state::PLUGGED_IN_DISCHARGING)
                            })
                            .ok_or(Status::CONSTRAINT_ERROR)
                    })
                    .transpose()?;
                if self.fault != fault::NO_ERROR {
                    // State stays Fault, and the state reported comes back
                    // when the fault clears; the vehicle may still come
                    // and go meanwhile, which opens or closes a session.
                    if s != Some(state::FAULT) {
                        if s == Some(state::NOT_PLUGGED_IN) {
                            self.close_session(self.state, now, out);
                        } else if plugged(s) {
                            self.open_session(now, out);
                        }
                        self.before_fault = s;
                    }
                } else if s == Some(state::FAULT) {
                    // Fault stands for a FaultState other than NoError,
                    // which the charger reports as FaultState.
                    return Err(Status::CONSTRAINT_ERROR);
                } else {
                    self.apply_state(s, false, now, out);
                }
            }
            attr::FAULT_STATE => {
                let v = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|v| *v <= fault::OVER_TEMPERATURE || *v == fault::OTHER)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if v == self.fault {
                    return Ok(());
                }
                let m = vec![
                    ctx(0, super::opt_u(self.session.map(|s| s.id))),
                    ctx(1, Self::state_or_zero(self.state)),
                    ctx(2, Value::Unsigned(self.fault.into())),
                    ctx(4, Value::Unsigned(v.into())),
                ];
                out.events
                    .push((ID, event::FAULT, Priority::Critical, Value::Structure(m)));
                let was = self.fault;
                self.fault = v;
                Self::mark(out, attr::FAULT_STATE);
                if was == fault::NO_ERROR {
                    self.before_fault = self.state;
                    self.apply_state(Some(state::FAULT), true, now, out);
                } else if v == fault::NO_ERROR {
                    let back = self.before_fault.take();
                    self.apply_state(back, false, now, out);
                }
            }
            attr::SUPPLY_STATE if self.diagnostics => {
                if super::uint(value) != Some(supply::DISABLED.into()) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.diagnostics = false;
            }
            attr::CIRCUIT_CAPACITY => {
                let v = int(value)?;
                if v < 0 {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if v != self.circuit {
                    self.with_limits(out, |e| e.circuit = v);
                    Self::mark(out, attribute);
                    out.persist = true;
                }
            }
            input::CABLE_CURRENT_LIMIT => {
                let v = nullable_int(value)?;
                if v.is_some_and(|v| v < 0) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.with_limits(out, |e| e.cable = v);
            }
            attr::STATE_OF_CHARGE if c.soc => {
                let v = super::nullable(value)
                    .ok_or(Status::INVALID_DATA_TYPE)?
                    .map(|n| u8::try_from(n).ok().filter(|n| *n <= 100))
                    .map(|n| n.ok_or(Status::CONSTRAINT_ERROR))
                    .transpose()?;
                if v != self.soc {
                    self.soc = v;
                    Self::mark(out, attribute);
                }
            }
            attr::BATTERY_CAPACITY if c.soc => {
                let v = nullable_int(value)?;
                if v.is_some_and(|v| v < 0) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if v != self.capacity {
                    self.capacity = v;
                    Self::mark(out, attribute);
                }
            }
            attr::VEHICLE_ID if c.pnc => {
                let v = match value {
                    Value::Null => None,
                    Value::Utf8(s) if s.len() <= 32 => Some(s.clone()),
                    Value::Utf8(_) => return Err(Status::CONSTRAINT_ERROR),
                    _ => return Err(Status::INVALID_DATA_TYPE),
                };
                if v != self.vehicle {
                    self.vehicle = v;
                    Self::mark(out, attribute);
                }
            }
            input::METER_CHARGED => self.meter(false, int(value)?, now, out),
            input::METER_DISCHARGED if c.v2x => self.meter(true, int(value)?, now, out),
            input::RFID_UID if c.rfid => {
                let Value::Bytes(uid) = value else {
                    return Err(Status::INVALID_DATA_TYPE);
                };
                if ![4, 7, 10].contains(&uid.len()) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                out.events.push((
                    ID,
                    event::RFID,
                    Priority::Info,
                    Value::Structure(vec![ctx(0, Value::Bytes(uid.clone()))]),
                ));
                return Ok(());
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        self.settle(now, out);
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        let mut due: Vec<u64> = self.held.values().copied().collect();
        if self.session.is_some_and(|s| s.active) {
            let last = self.marked.get(&attr::SESSION_DURATION).copied();
            due.push(last.map_or(0, |l| l + SESSION_SPACING_MS));
        }
        if let Some(clock) = &self.clock {
            let mut timed = Vec::new();
            for until in [self.charge_until, self.discharge_until] {
                if let Some(t) = until.filter(|t| *t != 0) {
                    timed.push(sys_ms(clock, t.into()));
                }
            }
            for t in [self.plan.start, self.plan.target].into_iter().flatten() {
                timed.push(sys_ms(clock, t));
            }
            // Times already passed were seen at the last settle.
            due.extend(timed.into_iter().filter(|d| *d > self.now));
        }
        due.into_iter().min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        let due: Vec<u32> = self
            .held
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(a, _)| *a)
            .collect();
        for a in due {
            self.held.remove(&a);
            self.marked.insert(a, now);
            Self::mark(out, a);
        }
        if self.session.is_some_and(|s| s.active)
            && self
                .marked
                .get(&attr::SESSION_DURATION)
                .is_none_or(|l| now >= l + SESSION_SPACING_MS)
        {
            self.mark_session(attr::SESSION_DURATION, now, false, out);
        }
        self.settle(now, out);
    }

    /// The wall clock changed: the times are seen anew, and a session
    /// begun without one gets its UTC start.
    fn set_clock(&mut self, clock: Option<WallClock>, now: Option<u64>, out: &mut Out) {
        self.clock = clock;
        if let (Some(now), Some(c)) = (now, clock)
            && let Some(mut s) = self.session.filter(|s| s.active && s.start_utc.is_none())
        {
            let d = self.session_duration(&s, now);
            s.start_utc = Some(c.utc_s(now).saturating_sub(d.into()));
            self.session = Some(s);
        }
        if let Some(now) = now {
            self.planned = None;
            self.settle(now, out);
        }
    }

    /// A session restored from before a restart counts on from now.
    fn poll(&mut self, now: u64, out: &mut Out) {
        if let Some(mut s) = self.session.filter(|s| s.active && s.start_ms.is_none()) {
            s.start_ms = Some(now);
            self.session = Some(s);
        }
        if self.offered.is_none() {
            self.settle(now, out);
        }
    }

    fn save(&self) -> Option<Value> {
        let s = self.session;
        let targets = Value::Array(
            self.targets
                .iter()
                .map(|ts| {
                    Element::anonymous(Value::Array(
                        ts.iter()
                            .map(|t| Element::anonymous(t.to_value()))
                            .collect(),
                    ))
                })
                .collect(),
        );
        let opt_i = |v: Option<i64>| v.map_or(Value::Null, Value::Signed);
        let mut m = vec![
            ctx(0, super::opt_u(self.charge_until)),
            ctx(1, super::opt_u(self.discharge_until)),
            ctx(2, Value::Signed(self.circuit)),
            ctx(3, Value::Signed(self.minimum)),
            ctx(4, Value::Signed(self.max_field)),
            ctx(5, Value::Signed(self.discharge_field)),
            ctx(6, self.user_max.map_or(Value::Null, Value::Signed)),
            ctx(7, Value::Unsigned(self.window.into())),
            ctx(8, super::opt_u(self.efficiency)),
            ctx(9, targets),
        ];
        if let Some(s) = s {
            // The duration so far, for a restart without a clock.
            let d = self.session_duration(&s, self.now);
            m.push(ctx(
                10,
                Value::Structure(vec![
                    ctx(0, Value::Unsigned(s.id.into())),
                    ctx(1, Value::Bool(s.active)),
                    ctx(2, super::opt_u(s.start_utc)),
                    ctx(3, Value::Unsigned(d.into())),
                    ctx(4, Value::Signed(s.charged)),
                    ctx(5, Value::Signed(s.discharged)),
                    ctx(6, opt_i(s.meter0.0)),
                    ctx(7, opt_i(s.meter0.1)),
                    ctx(8, Value::Bool(s.ended_s.is_some())),
                ]),
            ));
        }
        Some(Value::Structure(m))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let g = |i: u8| crate::fields::get(saved, i);
        let until = |v: Option<&Value>| {
            v.and_then(super::nullable)
                .map(|n| n.and_then(|n| u32::try_from(n).ok()))
        };
        if let Some(u) = until(g(0)) {
            self.charge_until = u;
        }
        if let Some(u) = until(g(1)) {
            self.discharge_until = u;
        }
        let i = |n: u8| g(n).and_then(super::quiet::int).filter(|v| *v >= 0);
        if let Some(v) = i(2) {
            self.circuit = v;
        }
        if let Some(v) = i(3) {
            self.minimum = v;
        }
        if let Some(v) = i(4) {
            self.max_field = v;
        }
        if let Some(v) = i(5) {
            self.discharge_field = v;
        }
        if let Some(v) = g(6).and_then(super::quiet::int) {
            self.user_max = Some(v);
        }
        if let Some(v) = g(7)
            .and_then(super::uint)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n <= 86400)
        {
            self.window = v;
        }
        if let Some(v) = g(8).and_then(super::nullable) {
            self.efficiency = v.and_then(|n| u16::try_from(n).ok());
        }
        if let Some(Value::Array(days)) = g(9) {
            for (d, e) in days.iter().take(7).enumerate() {
                if let Value::Array(ts) = &e.value {
                    self.targets[d] = ts
                        .iter()
                        .filter_map(|t| Target::from_value(&t.value))
                        .collect();
                }
            }
        }
        if let Some(s) = g(10) {
            let gi = |n: u8| crate::fields::get(s, n);
            let int = |n: u8| gi(n).and_then(super::quiet::int);
            let id = gi(0)
                .and_then(super::uint)
                .and_then(|n| u32::try_from(n).ok());
            if let Some(id) = id {
                let d = gi(3)
                    .and_then(super::uint)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0);
                let active = matches!(gi(1), Some(Value::Bool(true)));
                let ended = matches!(gi(8), Some(Value::Bool(true)));
                self.session = Some(Session {
                    id,
                    active,
                    start_utc: gi(2).and_then(super::uint),
                    start_ms: None,
                    base_s: d,
                    ended_s: ended.then_some(d),
                    charged: int(4).unwrap_or(0),
                    discharged: int(5).unwrap_or(0),
                    meter0: (int(6), int(7)),
                });
            }
        }
        self.offered = None;
        Ok(())
    }
}

impl super::Device {
    /// With an Energy EVSE cluster (App 9.3).
    pub fn with_energy_evse(self, config: Config) -> Self {
        self.with_part(Evse::new(config))
    }
}
