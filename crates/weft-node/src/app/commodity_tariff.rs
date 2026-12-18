//! The Commodity Tariff cluster (App 9.12): the tariff a commodity
//! provider publishes for the premises, and what of it applies now and
//! next.
//!
//! The application publishes a whole tariff at once
//! ([`crate::runtime::Node::publish_tariff`]): its information, day
//! entries, day patterns, calendar periods, individual days, tariff
//! components and tariff periods. The node checks it against the rules of
//! 9.12.5 and 9.12.6 and refuses one that breaks them, so that clients
//! never see a tariff half replaced or inconsistent.
//!
//! With the platform's wall clock ([`super::WallClock`]) the node works
//! out, by the steps of 9.12.9, which day and day entry apply now and
//! which come next, and the tariff components of each; it moves them on
//! by itself at each day entry's start, at its end when it has a
//! duration, and at local midnight. With RNDM a day entry's start moves by
//! its randomization, drawn once for each day.
//!
//! Day entries and tariff components that drop out of a newer tariff
//! stay answerable through GetDayEntry and GetTariffComponent (9.12.7)
//! for as long as the node runs, up to the most the attributes could
//! hold of each.

use std::collections::{BTreeMap, VecDeque};

use weft_crypto::Drbg;
use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
};
use weft_im::model::money::{CURRENCY_STRUCT, Currency};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Out, Part, WallClock, ctx, status};
use crate::clusters::{enum8, ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x0700;
/// ClusterRevision (App 9.12.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 9.12.4).
pub mod feature {
    /// Pricing (PRICE).
    pub const PRICE: u32 = 1 << 0;
    /// FriendlyCredit (FCRED).
    pub const FCRED: u32 = 1 << 1;
    /// AuxiliaryLoad (AUXLD).
    pub const AUXLD: u32 = 1 << 2;
    /// PeakPeriod (PEAKP).
    pub const PEAKP: u32 = 1 << 3;
    /// PowerThreshold (PWRTHLD).
    pub const PWRTHLD: u32 = 1 << 4;
    /// Randomization (RNDM).
    pub const RNDM: u32 = 1 << 5;
}

/// Attribute IDs (App 9.12.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const TARIFF_INFO: u32 = 0x0000;
    pub const TARIFF_UNIT: u32 = 0x0001;
    pub const START_DATE: u32 = 0x0002;
    pub const DAY_ENTRIES: u32 = 0x0003;
    pub const DAY_PATTERNS: u32 = 0x0004;
    pub const CALENDAR_PERIODS: u32 = 0x0005;
    pub const INDIVIDUAL_DAYS: u32 = 0x0006;
    pub const CURRENT_DAY: u32 = 0x0007;
    pub const NEXT_DAY: u32 = 0x0008;
    pub const CURRENT_DAY_ENTRY: u32 = 0x0009;
    pub const CURRENT_DAY_ENTRY_DATE: u32 = 0x000A;
    pub const NEXT_DAY_ENTRY: u32 = 0x000B;
    pub const NEXT_DAY_ENTRY_DATE: u32 = 0x000C;
    pub const TARIFF_COMPONENTS: u32 = 0x000D;
    pub const TARIFF_PERIODS: u32 = 0x000E;
    pub const CURRENT_TARIFF_COMPONENTS: u32 = 0x000F;
    pub const NEXT_TARIFF_COMPONENTS: u32 = 0x0010;
    pub const DEFAULT_RANDOMIZATION_OFFSET: u32 = 0x0011;
    pub const DEFAULT_RANDOMIZATION_TYPE: u32 = 0x0012;
}

/// Command IDs (App 9.12.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const GET_TARIFF_COMPONENT: u32 = 0x00;
    pub const GET_TARIFF_COMPONENT_RESPONSE: u32 = 0x00;
    pub const GET_DAY_ENTRY: u32 = 0x01;
    pub const GET_DAY_ENTRY_RESPONSE: u32 = 0x01;
}

// ----- the definition ------------------------------------------------------

static FEATURES: [FeatureDef; 6] = [
    FeatureDef {
        bit: 0,
        code: "PRICE",
        name: "Pricing",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "FCRED",
        name: "FriendlyCredit",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "AUXLD",
        name: "AuxiliaryLoad",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 3,
        code: "PEAKP",
        name: "PeakPeriod",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "PWRTHLD",
        name: "PowerThreshold",
        conformance: "O",
    },
    FeatureDef {
        bit: 5,
        code: "RNDM",
        name: "Randomization",
        conformance: "O",
    },
];

const fn day_bit(bit: u8, name: &'static str) -> Bit {
    Bit {
        bit,
        width: 1,
        name,
        conformance: "M",
    }
}
static DAY_BITS: [Bit; 7] = [
    day_bit(0, "Sunday"),
    day_bit(1, "Monday"),
    day_bit(2, "Tuesday"),
    day_bit(3, "Wednesday"),
    day_bit(4, "Thursday"),
    day_bit(5, "Friday"),
    day_bit(6, "Saturday"),
];
static DAYS_OF_WEEK: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &DAY_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};

static AUX_SETTING_VALUES: [EnumValue; 3] =
    [ev(0, "Off", "M"), ev(1, "On", "M"), ev(2, "None", "M")];
static AUX_SETTING: DataType = enum8(&AUX_SETTING_VALUES);
static DAY_TYPE_VALUES: [EnumValue; 4] = [
    ev(0, "Standard", "M"),
    ev(1, "Holiday", "M"),
    ev(2, "Dynamic", "M"),
    ev(3, "Event", "M"),
];
static DAY_TYPE: DataType = enum8(&DAY_TYPE_VALUES);
static SEVERITY_VALUES: [EnumValue; 4] = [
    ev(0, "Unused", "M"),
    ev(1, "Low", "M"),
    ev(2, "Medium", "M"),
    ev(3, "High", "M"),
];
static SEVERITY: DataType = enum8(&SEVERITY_VALUES);
static RANDOMIZATION_VALUES: [EnumValue; 5] = [
    ev(0, "None", "M"),
    ev(1, "Fixed", "M"),
    ev(2, "Random", "M"),
    ev(3, "RandomPositive", "M"),
    ev(4, "RandomNegative", "M"),
];
static RANDOMIZATION: DataType = enum8(&RANDOMIZATION_VALUES);
static RANDOMIZATION_N: DataType = enum8(&RANDOMIZATION_VALUES).nullable();
static BLOCK_MODE_VALUES: [EnumValue; 3] = [
    ev(0, "NoBlock", "M"),
    ev(1, "Combined", "M"),
    ev(2, "Individual", "M"),
];
static BLOCK_MODE_N: DataType = enum8(&BLOCK_MODE_VALUES).nullable();
// TariffUnitEnum, PowerThresholdSourceEnum and TariffPriceTypeEnum (App
// 9.1.3 to 9.1.5).
static UNIT_VALUES: [EnumValue; 2] = [ev(0, "kWh", "M"), ev(1, "kVAh", "M")];
static UNIT_N: DataType = enum8(&UNIT_VALUES).nullable();
static SOURCE_VALUES: [EnumValue; 3] = [
    ev(0, "Contract", "M"),
    ev(1, "Regulator", "M"),
    ev(2, "Equipment", "M"),
];
static SOURCE_N: DataType = enum8(&SOURCE_VALUES).nullable();
static PRICE_TYPE_VALUES: [EnumValue; 5] = [
    ev(0, "Standard", "M"),
    ev(1, "Critical", "M"),
    ev(2, "Virtual", "M"),
    ev(3, "Incentive", "M"),
    ev(4, "IncentiveSignal", "M"),
];
static PRICE_TYPE: DataType = enum8(&PRICE_TYPE_VALUES);

const fn structure(s: &'static StructDef, nullable: bool) -> DataType {
    DataType {
        kind: Kind::Struct(s),
        nullable,
        constraint: Constraint::All,
    }
}
const fn list(of: &'static DataType, c: Constraint, nullable: bool) -> DataType {
    DataType {
        kind: Kind::List(of),
        nullable,
        constraint: c,
    }
}

static LABEL_N: DataType = string(128).nullable();
static ID32: DataType = t::UINT32;
static IDS_7: DataType = list(&ID32, Constraint::Range(1, 7), false);
static IDS_20: DataType = list(&ID32, Constraint::Range(1, 20), false);
static IDS_96: DataType = list(&ID32, Constraint::Range(1, 96), false);
static EPOCH_N: DataType = t::EPOCH_S.nullable();
static EPOCH_DESC_N: DataType = t::EPOCH_S.nullable().constrained(Constraint::Desc);
static START_TIME: DataType = t::UINT16.constrained(Constraint::Max(1499));
static DURATION: DataType = t::UINT16.constrained(Constraint::Desc);
static PEAK_NUMBER: DataType = t::UINT16.constrained(Constraint::Min(1));
static CURRENCY_N: DataType = structure(&CURRENCY_STRUCT, true);
static INT64_N: DataType = t::INT64.nullable();
static INT16_DESC_N: DataType = t::INT16.nullable().constrained(Constraint::Desc);

static AUX_SWITCH_FIELDS: [Field; 2] = [
    f(0, "Number", &t::UINT8, "M"),
    f(1, "RequiredState", &AUX_SETTING, "M"),
];
static AUX_SWITCH_STRUCT: StructDef = StructDef {
    name: "AuxiliaryLoadSwitchSettingsStruct",
    fields: &AUX_SWITCH_FIELDS,
    fabric_scoped: false,
};
static AUX_SWITCH: DataType = structure(&AUX_SWITCH_STRUCT, false);
static AUX_SWITCH_LIST: DataType = list(&AUX_SWITCH, Constraint::Max(8), false);
static AUX_SWITCHES_FIELDS: [Field; 1] = [f(0, "SwitchStates", &AUX_SWITCH_LIST, "M")];
static AUX_SWITCHES_STRUCT: StructDef = StructDef {
    name: "AuxiliaryLoadSwitchesSettingsStruct",
    fields: &AUX_SWITCHES_FIELDS,
    fabric_scoped: false,
};
static AUX_SWITCHES: DataType = structure(&AUX_SWITCHES_STRUCT, false);

static CALENDAR_PERIOD_FIELDS: [Field; 2] = [
    f(0, "StartDate", &EPOCH_DESC_N, "M"),
    f(1, "DayPatternIDs", &IDS_7, "M"),
];
static CALENDAR_PERIOD_STRUCT: StructDef = StructDef {
    name: "CalendarPeriodStruct",
    fields: &CALENDAR_PERIOD_FIELDS,
    fabric_scoped: false,
};
static CALENDAR_PERIOD: DataType = structure(&CALENDAR_PERIOD_STRUCT, false);

static DAY_ENTRY_FIELDS: [Field; 5] = [
    f(0, "DayEntryID", &ID32, "M"),
    f(1, "StartTime", &START_TIME, "M"),
    f(2, "Duration", &DURATION, "O"),
    f(3, "RandomizationOffset", &t::INT16, "[RNDM]"),
    f(4, "RandomizationType", &RANDOMIZATION, "[RNDM]"),
];
static DAY_ENTRY_STRUCT: StructDef = StructDef {
    name: "DayEntryStruct",
    fields: &DAY_ENTRY_FIELDS,
    fabric_scoped: false,
};
static DAY_ENTRY: DataType = structure(&DAY_ENTRY_STRUCT, false);
static DAY_ENTRY_N: DataType = structure(&DAY_ENTRY_STRUCT, true);

static DAY_FIELDS: [Field; 3] = [
    f(0, "Date", &t::EPOCH_S, "M"),
    f(1, "DayType", &DAY_TYPE, "M"),
    f(2, "DayEntryIDs", &IDS_96, "M"),
];
static DAY_STRUCT: StructDef = StructDef {
    name: "DayStruct",
    fields: &DAY_FIELDS,
    fabric_scoped: false,
};
static DAY: DataType = structure(&DAY_STRUCT, false);
static DAY_N: DataType = structure(&DAY_STRUCT, true);

static DAY_PATTERN_FIELDS: [Field; 3] = [
    f(0, "DayPatternID", &ID32, "M"),
    f(1, "DaysOfWeek", &DAYS_OF_WEEK, "M"),
    f(2, "DayEntryIDs", &IDS_96, "M"),
];
static DAY_PATTERN_STRUCT: StructDef = StructDef {
    name: "DayPatternStruct",
    fields: &DAY_PATTERN_FIELDS,
    fabric_scoped: false,
};
static DAY_PATTERN: DataType = structure(&DAY_PATTERN_STRUCT, false);

static PEAK_PERIOD_FIELDS: [Field; 2] = [
    f(0, "Severity", &SEVERITY, "M"),
    f(1, "PeakPeriod", &PEAK_NUMBER, "M"),
];
static PEAK_PERIOD_STRUCT: StructDef = StructDef {
    name: "PeakPeriodStruct",
    fields: &PEAK_PERIOD_FIELDS,
    fabric_scoped: false,
};
static PEAK_PERIOD: DataType = structure(&PEAK_PERIOD_STRUCT, false);

static INFO_FIELDS: [Field; 4] = [
    f(0, "TariffLabel", &LABEL_N, "M"),
    f(1, "ProviderName", &LABEL_N, "M"),
    f(2, "Currency", &CURRENCY_N, "PRICE"),
    f(3, "BlockMode", &BLOCK_MODE_N, "M"),
];
static INFO_STRUCT: StructDef = StructDef {
    name: "TariffInformationStruct",
    fields: &INFO_FIELDS,
    fabric_scoped: false,
};
static INFO_N: DataType = structure(&INFO_STRUCT, true);

static PRICE_FIELDS: [Field; 3] = [
    f(0, "PriceType", &PRICE_TYPE, "M"),
    f(1, "Price", &t::MONEY, "O.c+"),
    f(2, "PriceLevel", &t::INT16, "O.c+"),
];
static PRICE_STRUCT: StructDef = StructDef {
    name: "TariffPriceStruct",
    fields: &PRICE_FIELDS,
    fabric_scoped: false,
};
static PRICE_N: DataType = structure(&PRICE_STRUCT, true);

static THRESHOLD_FIELDS: [Field; 3] = [
    f(0, "PowerThreshold", &t::POWER_MW, "O.b"),
    f(1, "ApparentPowerThreshold", &t::INT64, "O.b"),
    f(2, "PowerThresholdSource", &SOURCE_N, "M"),
];
static THRESHOLD_STRUCT: StructDef = StructDef {
    name: "PowerThresholdStruct",
    fields: &THRESHOLD_FIELDS,
    fabric_scoped: false,
};
static POWER_THRESHOLD: DataType = structure(&THRESHOLD_STRUCT, false);

static COMPONENT_FIELDS: [Field; 9] = [
    f(0, "TariffComponentID", &ID32, "M"),
    f(1, "Price", &PRICE_N, "[PRICE].b+"),
    f(2, "FriendlyCredit", &t::BOOL, "[FCRED].b+"),
    f(3, "AuxiliaryLoad", &AUX_SWITCHES, "[AUXLD].b+"),
    f(4, "PeakPeriod", &PEAK_PERIOD, "[PEAKP].b+"),
    f(5, "PowerThreshold", &POWER_THRESHOLD, "[PWRTHLD].b+"),
    f(6, "Threshold", &INT64_N, "M"),
    f(7, "Label", &LABEL_N, "O"),
    f(8, "Predicted", &t::BOOL, "O"),
];
static COMPONENT_STRUCT: StructDef = StructDef {
    name: "TariffComponentStruct",
    fields: &COMPONENT_FIELDS,
    fabric_scoped: false,
};
static COMPONENT: DataType = structure(&COMPONENT_STRUCT, false);

static PERIOD_FIELDS: [Field; 3] = [
    f(0, "Label", &LABEL_N, "M"),
    f(1, "DayEntryIDs", &IDS_20, "M"),
    f(2, "TariffComponentIDs", &IDS_20, "M"),
];
static PERIOD_STRUCT: StructDef = StructDef {
    name: "TariffPeriodStruct",
    fields: &PERIOD_FIELDS,
    fabric_scoped: false,
};
static PERIOD: DataType = structure(&PERIOD_STRUCT, false);

static DAY_ENTRIES: DataType = list(&DAY_ENTRY, Constraint::Max(672), true);
static DAY_PATTERNS: DataType = list(&DAY_PATTERN, Constraint::Max(28), true);
static CALENDAR_PERIODS: DataType = list(&CALENDAR_PERIOD, Constraint::Range(1, 4), true);
static INDIVIDUAL_DAYS: DataType = list(&DAY, Constraint::Max(50), true);
// The table gives 1 to 672, but an unavailable tariff has these empty
// (9.12.6.14, 9.12.6.15): see the notes.
static COMPONENTS: DataType = list(&COMPONENT, Constraint::Max(672), true);
static PERIODS: DataType = list(&PERIOD, Constraint::Max(672), true);
static COMPONENTS_20: DataType = list(&COMPONENT, Constraint::Max(20), true);

static ATTRIBUTES: [AttributeDef; 19] = [
    AttributeDef::ro(attr::TARIFF_INFO, "TariffInfo", &INFO_N, "M"),
    AttributeDef::ro(attr::TARIFF_UNIT, "TariffUnit", &UNIT_N, "M"),
    AttributeDef::ro(attr::START_DATE, "StartDate", &EPOCH_DESC_N, "M"),
    AttributeDef::ro(attr::DAY_ENTRIES, "DayEntries", &DAY_ENTRIES, "M"),
    AttributeDef::ro(attr::DAY_PATTERNS, "DayPatterns", &DAY_PATTERNS, "M"),
    AttributeDef::ro(
        attr::CALENDAR_PERIODS,
        "CalendarPeriods",
        &CALENDAR_PERIODS,
        "M",
    ),
    AttributeDef::ro(
        attr::INDIVIDUAL_DAYS,
        "IndividualDays",
        &INDIVIDUAL_DAYS,
        "M",
    ),
    AttributeDef::ro(attr::CURRENT_DAY, "CurrentDay", &DAY_N, "M"),
    AttributeDef::ro(attr::NEXT_DAY, "NextDay", &DAY_N, "M"),
    AttributeDef::ro(
        attr::CURRENT_DAY_ENTRY,
        "CurrentDayEntry",
        &DAY_ENTRY_N,
        "M",
    ),
    AttributeDef::ro(
        attr::CURRENT_DAY_ENTRY_DATE,
        "CurrentDayEntryDate",
        &EPOCH_N,
        "M",
    ),
    AttributeDef::ro(attr::NEXT_DAY_ENTRY, "NextDayEntry", &DAY_ENTRY_N, "M"),
    AttributeDef::ro(attr::NEXT_DAY_ENTRY_DATE, "NextDayEntryDate", &EPOCH_N, "M"),
    AttributeDef::ro(
        attr::TARIFF_COMPONENTS,
        "TariffComponents",
        &COMPONENTS,
        "M",
    ),
    AttributeDef::ro(attr::TARIFF_PERIODS, "TariffPeriods", &PERIODS, "M"),
    AttributeDef::ro(
        attr::CURRENT_TARIFF_COMPONENTS,
        "CurrentTariffComponents",
        &COMPONENTS_20,
        "M",
    ),
    AttributeDef::ro(
        attr::NEXT_TARIFF_COMPONENTS,
        "NextTariffComponents",
        &COMPONENTS_20,
        "M",
    ),
    AttributeDef::ro(
        attr::DEFAULT_RANDOMIZATION_OFFSET,
        "DefaultRandomizationOffset",
        &INT16_DESC_N,
        "RNDM",
    ),
    AttributeDef::ro(
        attr::DEFAULT_RANDOMIZATION_TYPE,
        "DefaultRandomizationType",
        &RANDOMIZATION_N,
        "RNDM",
    ),
];

static COMPONENT_ID_FIELDS: [Field; 1] = [f(0, "TariffComponentID", &ID32, "M")];
static COMPONENT_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "Label", &LABEL_N, "M"),
    f(1, "DayEntryIDs", &IDS_96, "M"),
    f(2, "TariffComponent", &COMPONENT, "M"),
];
static DAY_ENTRY_ID_FIELDS: [Field; 1] = [f(0, "DayEntryID", &ID32, "M")];
static DAY_ENTRY_RESPONSE_FIELDS: [Field; 1] = [f(0, "DayEntry", &DAY_ENTRY, "M")];

static COMMANDS: [CommandDef; 4] = [
    CommandDef::request(
        cmd::GET_TARIFF_COMPONENT,
        "GetTariffComponent",
        Response::Command(cmd::GET_TARIFF_COMPONENT_RESPONSE),
        &COMPONENT_ID_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::GET_TARIFF_COMPONENT_RESPONSE,
        "GetTariffComponentResponse",
        &COMPONENT_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::GET_DAY_ENTRY,
        "GetDayEntry",
        Response::Command(cmd::GET_DAY_ENTRY_RESPONSE),
        &DAY_ENTRY_ID_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::GET_DAY_ENTRY_RESPONSE,
        "GetDayEntryResponse",
        &DAY_ENTRY_RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 9.12).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Commodity Tariff",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

// ----- the tariff ----------------------------------------------------------

/// TariffUnitEnum (App 9.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TariffUnit {
    /// Kilowatt hours.
    KWh = 0,
    /// Kilovolt-amp hours.
    KVAh = 1,
}

/// BlockModeEnum (App 9.12.5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockMode {
    /// No usage blocks: every Threshold is null.
    NoBlock = 0,
    /// Thresholds count the usage of all components together.
    Combined = 1,
    /// Thresholds count each component's own usage.
    Individual = 2,
}

/// DayTypeEnum (App 9.12.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DayType {
    /// Standard.
    Standard = 0,
    /// Holiday.
    Holiday = 1,
    /// Dynamic pricing.
    Dynamic = 2,
    /// Individual events, laid over the calendar's day.
    Event = 3,
}

/// PeakPeriodSeverityEnum (App 9.12.5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeakPeriodSeverity {
    /// Unused.
    Unused = 0,
    /// Low.
    Low = 1,
    /// Medium.
    Medium = 2,
    /// High.
    High = 3,
}

/// DayEntryRandomizationTypeEnum (App 9.12.5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Randomization {
    /// None.
    None = 0,
    /// The offset itself.
    Fixed = 1,
    /// Up to the offset either way.
    Random = 2,
    /// Up to the offset, later.
    RandomPositive = 3,
    /// Down to the (negative) offset, earlier.
    RandomNegative = 4,
}

/// AuxiliaryLoadSettingEnum (App 9.12.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuxiliaryLoadSetting {
    /// The switch is to be off.
    Off = 0,
    /// The switch is to be on.
    On = 1,
    /// No state is required.
    None = 2,
}

/// TariffPriceTypeEnum (App 9.1.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriceType {
    /// A standard tariff rate.
    Standard = 0,
    /// A critical peak pricing event.
    Critical = 1,
    /// A virtual power plant event.
    Virtual = 2,
    /// An incentive event.
    Incentive = 3,
    /// Synthesized from a source other than the tariff.
    IncentiveSignal = 4,
}

/// PowerThresholdSourceEnum (App 9.1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerThresholdSource {
    /// A signed contract.
    Contract = 0,
    /// A legal regulator.
    Regulator = 1,
    /// The certified limits of the meter.
    Equipment = 2,
}

/// TariffInformationStruct (App 9.12.5.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TariffInformation {
    /// TariffLabel, at most 128 bytes; `None` for null.
    pub label: Option<String>,
    /// ProviderName, at most 128 bytes; `None` for null.
    pub provider_name: Option<String>,
    /// Currency, with PRICE only; `None` for null.
    pub currency: Option<Currency>,
    /// BlockMode; `None` for null.
    pub block_mode: Option<BlockMode>,
}

/// DayEntryStruct (App 9.12.5.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DayEntry {
    /// DayEntryID.
    pub id: u32,
    /// StartTime, in minutes since local midnight, at most 1499.
    pub start_time: u16,
    /// Duration in minutes, if given.
    pub duration: Option<u16>,
    /// RandomizationOffset in seconds, with RNDM.
    pub randomization_offset: Option<i16>,
    /// RandomizationType, with RNDM.
    pub randomization_type: Option<Randomization>,
}

impl DayEntry {
    /// An entry starting at `start_time` minutes past midnight.
    pub fn new(id: u32, start_time: u16) -> Self {
        Self {
            id,
            start_time,
            duration: None,
            randomization_offset: None,
            randomization_type: None,
        }
    }
}

/// DayPatternStruct (App 9.12.5.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DayPattern {
    /// DayPatternID.
    pub id: u32,
    /// DaysOfWeek, Sunday bit 0; none for a rotating day.
    pub days_of_week: u8,
    /// DayEntryIDs, 1 to 96, in order of StartTime.
    pub day_entry_ids: Vec<u32>,
}

/// CalendarPeriodStruct (App 9.12.5.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarPeriod {
    /// StartDate, UTC epoch-s; `None` (null) for at once, first only.
    pub start_date: Option<u32>,
    /// DayPatternIDs, 1 to 7.
    pub day_pattern_ids: Vec<u32>,
}

/// DayStruct (App 9.12.5.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Day {
    /// Date, UTC epoch-s of a moment in the local day it stands for.
    pub date: u32,
    /// DayType.
    pub day_type: DayType,
    /// DayEntryIDs, 1 to 96, in order of StartTime.
    pub day_entry_ids: Vec<u32>,
}

/// TariffPriceStruct (App 9.12.5.15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TariffPrice {
    /// PriceType.
    pub price_type: PriceType,
    /// Price, in the tariff's currency.
    pub price: Option<i64>,
    /// PriceLevel.
    pub price_level: Option<i16>,
}

/// AuxiliaryLoadSwitchSettingsStruct (App 9.12.5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuxiliaryLoadSwitch {
    /// Number.
    pub number: u8,
    /// RequiredState.
    pub required_state: AuxiliaryLoadSetting,
}

/// PeakPeriodStruct (App 9.12.5.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeakPeriod {
    /// Severity.
    pub severity: PeakPeriodSeverity,
    /// PeakPeriod, at least 1.
    pub peak_period: u16,
}

/// PowerThresholdStruct (App 9.1.6): one of the two thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerThreshold {
    /// PowerThreshold, mW.
    pub power_threshold: Option<i64>,
    /// ApparentPowerThreshold, mVA.
    pub apparent_power_threshold: Option<i64>,
    /// PowerThresholdSource; `None` for null.
    pub source: Option<PowerThresholdSource>,
}

/// TariffComponentStruct (App 9.12.5.16). Each of `price`,
/// `friendly_credit`, `auxiliary_load`, `peak_period` and
/// `power_threshold` needs its feature, and a component has at least one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TariffComponent {
    /// TariffComponentID.
    pub id: u32,
    /// Price, with PRICE: `Some(None)` for null.
    pub price: Option<Option<TariffPrice>>,
    /// FriendlyCredit, with FCRED.
    pub friendly_credit: Option<bool>,
    /// AuxiliaryLoad's SwitchStates (at most 8), with AUXLD.
    pub auxiliary_load: Option<Vec<AuxiliaryLoadSwitch>>,
    /// PeakPeriod, with PEAKP.
    pub peak_period: Option<PeakPeriod>,
    /// PowerThreshold, with PWRTHLD.
    pub power_threshold: Option<PowerThreshold>,
    /// Threshold, in the TariffUnit; `None` for null (any consumption).
    pub threshold: Option<i64>,
    /// Label: `Some(None)` for null, `None` when left out.
    pub label: Option<Option<String>>,
    /// Predicted, when given.
    pub predicted: Option<bool>,
}

impl TariffComponent {
    /// A component with a standard price and no threshold.
    pub fn priced(id: u32, price: i64) -> Self {
        Self {
            id,
            price: Some(Some(TariffPrice {
                price_type: PriceType::Standard,
                price: Some(price),
                price_level: None,
            })),
            friendly_credit: None,
            auxiliary_load: None,
            peak_period: None,
            power_threshold: None,
            threshold: None,
            label: None,
            predicted: None,
        }
    }
}

/// TariffPeriodStruct (App 9.12.5.17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TariffPeriod {
    /// Label; `None` for null.
    pub label: Option<String>,
    /// DayEntryIDs, 1 to 20; each in one period only.
    pub day_entry_ids: Vec<u32>,
    /// TariffComponentIDs, 1 to 20.
    pub tariff_component_ids: Vec<u32>,
}

/// A whole tariff, as a commodity provider publishes it (the attributes
/// of 9.12.6 the node does not work out itself).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tariff {
    /// TariffInfo.
    pub info: TariffInformation,
    /// TariffUnit.
    pub unit: TariffUnit,
    /// StartDate, UTC epoch-s, 0 for at once; `None` for null, when the
    /// first calendar period's StartDate is null too.
    pub start_date: Option<u32>,
    /// DayEntries, at most 672.
    pub day_entries: Vec<DayEntry>,
    /// DayPatterns, at most 28.
    pub day_patterns: Vec<DayPattern>,
    /// CalendarPeriods, 1 to 4, by StartDate.
    pub calendar_periods: Vec<CalendarPeriod>,
    /// IndividualDays, at most 50, by Date.
    pub individual_days: Vec<Day>,
    /// TariffComponents, 1 to 672.
    pub tariff_components: Vec<TariffComponent>,
    /// TariffPeriods, 1 to 672.
    pub tariff_periods: Vec<TariffPeriod>,
    /// DefaultRandomizationOffset in seconds, with RNDM; `None` for null.
    pub default_randomization_offset: Option<i16>,
    /// DefaultRandomizationType, with RNDM; `None` for null.
    pub default_randomization_type: Option<Randomization>,
}

impl Tariff {
    fn entry(&self, id: u32) -> Option<&DayEntry> {
        self.day_entries.iter().find(|e| e.id == id)
    }

    fn pattern(&self, id: u32) -> Option<&DayPattern> {
        self.day_patterns.iter().find(|p| p.id == id)
    }

    fn component(&self, id: u32) -> Option<&TariffComponent> {
        self.tariff_components.iter().find(|c| c.id == id)
    }

    /// The period whose DayEntryIDs hold `entry`.
    fn period_of(&self, entry: u32) -> Option<&TariffPeriod> {
        self.tariff_periods
            .iter()
            .find(|p| p.day_entry_ids.contains(&entry))
    }

    /// The randomization type and offset that apply to an entry.
    fn randomization(&self, e: &DayEntry) -> (Randomization, i16) {
        (
            e.randomization_type
                .or(self.default_randomization_type)
                .unwrap_or(Randomization::None),
            e.randomization_offset
                .or(self.default_randomization_offset)
                .unwrap_or(0),
        )
    }

    /// The earliest and latest second a randomization moves a start by.
    fn spread(&self, e: &DayEntry, rndm: bool) -> (i64, i64) {
        if !rndm {
            return (0, 0);
        }
        let (kind, off) = self.randomization(e);
        let o = i64::from(off);
        match kind {
            Randomization::None => (0, 0),
            Randomization::Fixed => (o, o),
            Randomization::Random => (-o.abs(), o.abs()),
            Randomization::RandomPositive => (0, o.max(0)),
            Randomization::RandomNegative if o < 0 => (o, -1),
            Randomization::RandomNegative => (0, 0),
        }
    }
}

// ----- checks --------------------------------------------------------------

fn unique<T: Ord>(it: impl IntoIterator<Item = T>) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    it.into_iter().all(|x| seen.insert(x))
}

fn ok(b: bool) -> Result<(), ()> {
    b.then_some(()).ok_or(())
}

/// The sign rules of a randomization offset for its type (9.12.5.10.4).
fn offset_fits(kind: Randomization, offset: i16) -> bool {
    match kind {
        Randomization::Fixed => true,
        Randomization::RandomNegative => offset <= 0,
        _ => offset >= 0,
    }
}

/// A list of DayEntryIDs of a day pattern or day: known entries, by
/// StartTime with no two alike, 1 to 96.
fn check_entry_list<'a>(t: &'a Tariff, ids: &[u32]) -> Result<Vec<&'a DayEntry>, ()> {
    ok(!ids.is_empty() && ids.len() <= 96)?;
    let entries: Vec<&DayEntry> = ids
        .iter()
        .map(|i| t.entry(*i))
        .collect::<Option<_>>()
        .ok_or(())?;
    ok(entries
        .windows(2)
        .all(|w| w[0].start_time < w[1].start_time))?;
    Ok(entries)
}

/// The whole-day rules: the first entry at midnight, no durations
/// (9.12.5.11.3, 9.12.5.12.3.1).
fn check_coverage(entries: &[&DayEntry]) -> Result<(), ()> {
    ok(entries.first().is_some_and(|e| e.start_time == 0))?;
    ok(entries.iter().all(|e| e.duration.is_none()))
}

/// Whether a tariff keeps every rule of 9.12.5 and 9.12.6 the node can
/// check, for a cluster with `features`.
fn check_tariff(t: &Tariff, features: u32) -> Result<(), ()> {
    let has = |f: u32| features & f != 0;
    let rndm = has(feature::RNDM);
    let label = |l: &Option<String>| l.as_ref().is_none_or(|s| s.len() <= 128);
    // TariffInfo.
    ok(label(&t.info.label) && label(&t.info.provider_name))?;
    ok(has(feature::PRICE) || t.info.currency.is_none())?;
    // StartDate and the calendar periods (9.12.6.3, 9.12.6.6).
    let periods = &t.calendar_periods;
    ok(!periods.is_empty() && periods.len() <= 4)?;
    ok(periods[0].start_date.is_none() == t.start_date.is_none())?;
    ok(periods.iter().skip(1).all(|p| p.start_date.is_some()))?;
    ok(periods
        .windows(2)
        .all(|w| w[0].start_date.map_or(0, i64::from) < w[1].start_date.map_or(0, i64::from)))?;
    if let Some(s) = t.start_date {
        ok(periods.iter().all(|p| p.start_date.is_none_or(|d| d >= s)))?;
    }
    // Day entries (9.12.5.10).
    ok(t.day_entries.len() <= 672)?;
    ok(unique(t.day_entries.iter().map(|e| e.id)))?;
    for e in &t.day_entries {
        ok(e.start_time <= 1499)?;
        ok(e.duration
            .is_none_or(|d| u32::from(d) + u32::from(e.start_time) <= 1500))?;
        ok(rndm || (e.randomization_offset.is_none() && e.randomization_type.is_none()))?;
        if rndm {
            let (kind, off) = t.randomization(e);
            ok(offset_fits(kind, off))?;
        }
    }
    ok(rndm
        || (t.default_randomization_offset.is_none() && t.default_randomization_type.is_none()))?;
    if let (Some(kind), Some(off)) = (t.default_randomization_type, t.default_randomization_offset)
    {
        ok(offset_fits(kind, off))?;
    }
    // Day patterns (9.12.5.12).
    ok(t.day_patterns.len() <= 28)?;
    ok(unique(t.day_patterns.iter().map(|p| p.id)))?;
    for p in &t.day_patterns {
        ok(p.days_of_week & 0x80 == 0)?;
        check_coverage(&check_entry_list(t, &p.day_entry_ids)?)?;
    }
    // The day patterns of each calendar period (9.12.5.9.2).
    for c in periods {
        ok(!c.day_pattern_ids.is_empty() && c.day_pattern_ids.len() <= 7)?;
        ok(unique(c.day_pattern_ids.iter()))?;
        let pats: Vec<&DayPattern> = c
            .day_pattern_ids
            .iter()
            .map(|i| t.pattern(*i))
            .collect::<Option<_>>()
            .ok_or(())?;
        if pats.iter().any(|p| p.days_of_week != 0) {
            ok(pats.iter().all(|p| p.days_of_week != 0))?;
            let mut all = 0u8;
            for p in &pats {
                ok(all & p.days_of_week == 0)?;
                all |= p.days_of_week;
            }
            ok(all == 0x7F)?;
        }
    }
    // Individual days (9.12.5.11, 9.12.6.7).
    ok(t.individual_days.len() <= 50)?;
    ok(t.individual_days.windows(2).all(|w| w[0].date < w[1].date))?;
    for d in &t.individual_days {
        let entries = check_entry_list(t, &d.day_entry_ids)?;
        if d.day_type == DayType::Event {
            for (i, e) in entries.iter().enumerate() {
                if let Some(dur) = e.duration {
                    let end = u32::from(e.start_time) + u32::from(dur);
                    ok(entries[i + 1..]
                        .iter()
                        .all(|n| end <= u32::from(n.start_time)))?;
                }
            }
        } else {
            check_coverage(&entries)?;
        }
        if rndm {
            // No entry may, randomized, start before the one before it.
            ok(entries.windows(2).all(|w| {
                let a = i64::from(w[0].start_time) * 60 + t.spread(w[0], true).1;
                let b = i64::from(w[1].start_time) * 60 + t.spread(w[1], true).0;
                a < b
            }))?;
        }
    }
    // Tariff components (9.12.5.16).
    ok(!t.tariff_components.is_empty() && t.tariff_components.len() <= 672)?;
    ok(unique(t.tariff_components.iter().map(|c| c.id)))?;
    let no_block = t.info.block_mode == Some(BlockMode::NoBlock);
    for c in &t.tariff_components {
        ok(has(feature::PRICE) || c.price.is_none())?;
        ok(has(feature::FCRED) || c.friendly_credit.is_none())?;
        ok(has(feature::AUXLD) || c.auxiliary_load.is_none())?;
        ok(has(feature::PEAKP) || c.peak_period.is_none())?;
        ok(has(feature::PWRTHLD) || c.power_threshold.is_none())?;
        ok(c.price.is_some()
            || c.friendly_credit.is_some()
            || c.auxiliary_load.is_some()
            || c.peak_period.is_some()
            || c.power_threshold.is_some())?;
        if let Some(Some(p)) = &c.price {
            ok(p.price.is_some() || p.price_level.is_some())?;
        }
        if let Some(a) = &c.auxiliary_load {
            ok(a.len() <= 8)?;
        }
        if let Some(p) = &c.peak_period {
            ok(p.peak_period >= 1)?;
        }
        if let Some(p) = &c.power_threshold {
            ok(p.power_threshold.is_some() != p.apparent_power_threshold.is_some())?;
        }
        ok(c.label.as_ref().is_none_or(label))?;
        ok(!no_block || c.threshold.is_none())?;
    }
    // Tariff periods (9.12.5.17).
    ok(!t.tariff_periods.is_empty() && t.tariff_periods.len() <= 672)?;
    ok(unique(
        t.tariff_periods.iter().flat_map(|p| p.day_entry_ids.iter()),
    ))?;
    for p in &t.tariff_periods {
        ok(label(&p.label))?;
        ok(!p.day_entry_ids.is_empty() && p.day_entry_ids.len() <= 20)?;
        ok(!p.tariff_component_ids.is_empty() && p.tariff_component_ids.len() <= 20)?;
        ok(p.day_entry_ids.iter().all(|i| t.entry(*i).is_some()))?;
        ok(p.tariff_component_ids
            .iter()
            .all(|i| t.component(*i).is_some()))?;
    }
    Ok(())
}

// ----- encoding ------------------------------------------------------------

fn el(v: Value) -> Element {
    Element::anonymous(v)
}

fn u(n: impl Into<u64>) -> Value {
    Value::Unsigned(n.into())
}

fn text(s: &Option<String>) -> Value {
    s.as_ref().map_or(Value::Null, |s| Value::Utf8(s.clone()))
}

fn ids(v: &[u32]) -> Value {
    Value::Array(v.iter().map(|i| el(u(*i))).collect())
}

fn info_value(i: &TariffInformation, price: bool) -> Value {
    let mut f = vec![ctx(0, text(&i.label)), ctx(1, text(&i.provider_name))];
    if price {
        f.push(ctx(2, i.currency.map_or(Value::Null, |c| c.to_value())));
    }
    f.push(ctx(3, i.block_mode.map_or(Value::Null, |b| u(b as u8))));
    Value::Structure(f)
}

fn entry_value(e: &DayEntry, rndm: bool) -> Value {
    let mut f = vec![ctx(0, u(e.id)), ctx(1, u(e.start_time))];
    if let Some(d) = e.duration {
        f.push(ctx(2, u(d)));
    }
    if rndm {
        if let Some(o) = e.randomization_offset {
            f.push(ctx(3, Value::Signed(o.into())));
        }
        if let Some(k) = e.randomization_type {
            f.push(ctx(4, u(k as u8)));
        }
    }
    Value::Structure(f)
}

fn pattern_value(p: &DayPattern) -> Value {
    Value::Structure(vec![
        ctx(0, u(p.id)),
        ctx(1, u(p.days_of_week)),
        ctx(2, ids(&p.day_entry_ids)),
    ])
}

fn calendar_value(c: &CalendarPeriod) -> Value {
    Value::Structure(vec![
        ctx(0, super::opt_u(c.start_date)),
        ctx(1, ids(&c.day_pattern_ids)),
    ])
}

fn day_value(d: &Day) -> Value {
    Value::Structure(vec![
        ctx(0, u(d.date)),
        ctx(1, u(d.day_type as u8)),
        ctx(2, ids(&d.day_entry_ids)),
    ])
}

fn component_value(c: &TariffComponent) -> Value {
    let mut f = vec![ctx(0, u(c.id))];
    if let Some(p) = &c.price {
        f.push(ctx(
            1,
            p.as_ref().map_or(Value::Null, |p| {
                let mut s = vec![ctx(0, u(p.price_type as u8))];
                if let Some(n) = p.price {
                    s.push(ctx(1, Value::Signed(n)));
                }
                if let Some(n) = p.price_level {
                    s.push(ctx(2, Value::Signed(n.into())));
                }
                Value::Structure(s)
            }),
        ));
    }
    if let Some(b) = c.friendly_credit {
        f.push(ctx(2, Value::Bool(b)));
    }
    if let Some(a) = &c.auxiliary_load {
        f.push(ctx(
            3,
            Value::Structure(vec![ctx(
                0,
                Value::Array(
                    a.iter()
                        .map(|s| {
                            el(Value::Structure(vec![
                                ctx(0, u(s.number)),
                                ctx(1, u(s.required_state as u8)),
                            ]))
                        })
                        .collect(),
                ),
            )]),
        ));
    }
    if let Some(p) = &c.peak_period {
        f.push(ctx(
            4,
            Value::Structure(vec![ctx(0, u(p.severity as u8)), ctx(1, u(p.peak_period))]),
        ));
    }
    if let Some(p) = &c.power_threshold {
        let mut s = Vec::new();
        if let Some(n) = p.power_threshold {
            s.push(ctx(0, Value::Signed(n)));
        }
        if let Some(n) = p.apparent_power_threshold {
            s.push(ctx(1, Value::Signed(n)));
        }
        s.push(ctx(2, p.source.map_or(Value::Null, |x| u(x as u8))));
        f.push(ctx(5, Value::Structure(s)));
    }
    f.push(ctx(6, c.threshold.map_or(Value::Null, Value::Signed)));
    if let Some(l) = &c.label {
        f.push(ctx(7, text(l)));
    }
    if let Some(b) = c.predicted {
        f.push(ctx(8, Value::Bool(b)));
    }
    Value::Structure(f)
}

fn period_value(p: &TariffPeriod) -> Value {
    Value::Structure(vec![
        ctx(0, text(&p.label)),
        ctx(1, ids(&p.day_entry_ids)),
        ctx(2, ids(&p.tariff_component_ids)),
    ])
}

fn array<T>(v: &[T], each: impl Fn(&T) -> Value) -> Value {
    Value::Array(v.iter().map(|x| el(each(x))).collect())
}

// ----- time ----------------------------------------------------------------

const DAY_S: i64 = 86_400;

/// A day entry in force: which, and from when (UTC epoch-s).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Hit {
    entry: u32,
    start: i64,
}

/// The randomizations drawn, by day entry and local day, with the bounds
/// each was drawn within, so that an entry's start stays where it was
/// first predicted, also across a newer tariff that keeps the entry's
/// randomization as it was.
struct Draws {
    drawn: BTreeMap<(u32, i64), ((i64, i64), i64)>,
    rng: Drbg,
}

/// A copy keeps the draws made, with a generator of its own freshly
/// seeded, so that no two copies ever give the same numbers.
impl Clone for Draws {
    fn clone(&self) -> Self {
        Self {
            drawn: self.drawn.clone(),
            rng: Drbg::new(b"weft-node commodity tariff"),
        }
    }
}

impl Draws {
    fn draw(&mut self, entry: u32, day: i64, (lo, hi): (i64, i64)) -> i64 {
        if lo == hi {
            return lo;
        }
        if let Some((bounds, r)) = self.drawn.get(&(entry, day))
            && *bounds == (lo, hi)
        {
            return *r;
        }
        // Uniform over lo..=hi by rejection.
        let span = (hi - lo + 1) as u64;
        let zone = u64::MAX - u64::MAX % span;
        let r = loop {
            let mut b = [0u8; 8];
            self.rng.generate(&mut b, &[]);
            let n = u64::from_le_bytes(b);
            if n < zone {
                break lo + (n % span) as i64;
            }
        };
        self.drawn.insert((entry, day), ((lo, hi), r));
        r
    }
}

/// Works out the days and day entries of a tariff by the steps of
/// 9.12.9, in the local time `offset` seconds ahead of UTC.
struct Eval<'a> {
    t: &'a Tariff,
    rndm: bool,
    offset: i64,
    /// The local day a rotation of day patterns with no StartDate of its
    /// own counts from.
    anchor: i64,
    draws: &'a mut Draws,
}

/// When an entry starts in its day, and when it ends if it has a
/// duration, in seconds from local midnight.
struct Span {
    entry: u32,
    start: i64,
    end: Option<i64>,
}

impl<'a> Eval<'a> {
    fn day_of(&self, t: i64) -> i64 {
        (t + self.offset).div_euclid(DAY_S)
    }

    fn midnight(&self, d: i64) -> i64 {
        d * DAY_S - self.offset
    }

    /// Whether the tariff has started (9.12.6.3).
    fn active(&self, t: i64) -> bool {
        self.t.start_date.is_none_or(|s| i64::from(s) <= t)
    }

    /// The individual day for local day `d` (the first, should two fall
    /// on it).
    fn individual(&self, d: i64) -> Option<&'a Day> {
        self.t
            .individual_days
            .iter()
            .find(|x| self.day_of(i64::from(x.date)) == d)
    }

    /// The calendar period in force at `t` (9.12.6.6).
    fn period(&self, t: i64) -> Option<&'a CalendarPeriod> {
        self.t
            .calendar_periods
            .iter()
            .rev()
            .find(|p| p.start_date.is_none_or(|s| i64::from(s) <= t))
    }

    /// The day pattern a calendar period uses on local day `d`: by day
    /// of the week, or in turn for rotating days (9.12.5.9.2).
    fn pattern(&self, p: &CalendarPeriod, d: i64) -> Option<&'a DayPattern> {
        let pats: Vec<&'a DayPattern> = p
            .day_pattern_ids
            .iter()
            .filter_map(|i| self.t.pattern(*i))
            .collect();
        if pats.is_empty() {
            return None;
        }
        if pats.iter().all(|x| x.days_of_week == 0) {
            let from = p
                .start_date
                .map_or(self.anchor, |s| self.day_of(i64::from(s)));
            let i = (d - from).rem_euclid(pats.len() as i64) as usize;
            return Some(pats[i]);
        }
        // 2000-01-01, local day 0, was a Saturday.
        let bit = 1u8 << (6 + d).rem_euclid(7);
        pats.into_iter().find(|x| x.days_of_week & bit != 0)
    }

    /// The entries of a list on local day `d`, with their randomized
    /// starts: never before midnight or the entry before, never past the
    /// day. A day's first entry covers it from midnight.
    fn spans(&mut self, list: &[u32], d: i64, from_midnight: bool) -> Vec<Span> {
        let mut out: Vec<Span> = Vec::new();
        for id in list {
            let Some(e) = self.t.entry(*id) else {
                continue;
            };
            let base = i64::from(e.start_time) * 60;
            let r = self.draws.draw(e.id, d, self.t.spread(e, self.rndm));
            let mut start = (base + r).clamp(0, DAY_S);
            if out.is_empty() && from_midnight {
                start = 0;
            }
            if let Some(prev) = out.last() {
                start = start.max(prev.start);
            }
            out.push(Span {
                entry: e.id,
                start,
                end: e
                    .duration
                    .map(|du| (i64::from(e.start_time) + i64::from(du)) * 60),
            });
        }
        out
    }

    /// The day entry in force at `t` (9.12.9), and since when: its start,
    /// or the later end of an entry of the day that held it off, or the
    /// start of its calendar period or of the tariff.
    fn hit(&mut self, t: i64) -> Option<Hit> {
        if !self.active(t) {
            return None;
        }
        let d = self.day_of(t);
        let m = t - self.midnight(d);
        let mid = self.midnight(d);
        let floor = self.t.start_date.map_or(i64::MIN, i64::from);
        // The latest end of an entry with a duration that is over by `m`.
        let mut ended = i64::MIN;
        if let Some(day) = self.individual(d) {
            let spans = self.spans(&day.day_entry_ids, d, day.day_type != DayType::Event);
            ended = spans
                .iter()
                .filter_map(|s| s.end)
                .filter(|e| *e <= m)
                .max()
                .unwrap_or(i64::MIN);
            if let Some(s) = spans
                .iter()
                .rev()
                .find(|s| s.start <= m && s.end.is_none_or(|e| m < e))
            {
                let since = if ended > s.start { ended } else { s.start };
                return Some(Hit {
                    entry: s.entry,
                    start: (mid + since).max(floor),
                });
            }
        }
        let p = self.period(t)?;
        let from = p.start_date.map_or(floor, |s| i64::from(s).max(floor));
        let pat = self.pattern(p, d)?;
        let spans = self.spans(&pat.day_entry_ids, d, true);
        let s = spans.iter().rev().find(|s| s.start <= m)?;
        let since = if ended > s.start { ended } else { s.start };
        Some(Hit {
            entry: s.entry,
            start: (mid + since).max(from),
        })
    }

    /// The day struct of local day `d`, as in force at `t`: its
    /// individual day, or the day pattern's entries.
    fn day(&self, d: i64, t: i64) -> Option<Day> {
        if let Some(x) = self.individual(d) {
            return Some(x.clone());
        }
        let p = self.period(t)?;
        let pat = self.pattern(p, d)?;
        Some(Day {
            date: u32::try_from(self.midnight(d).max(0)).unwrap_or(u32::MAX),
            day_type: DayType::Standard,
            day_entry_ids: pat.day_entry_ids.clone(),
        })
    }

    /// The first moment after `t` at which the entry in force changes,
    /// or local midnight, whichever comes first; and the entry then.
    fn next(&mut self, t: i64) -> (i64, Option<Hit>) {
        let d = self.day_of(t);
        let mid = self.midnight(d);
        let end = self.midnight(d + 1);
        let mut at = vec![end];
        if let Some(s) = self.t.start_date {
            at.push(i64::from(s));
        }
        at.extend(
            self.t
                .calendar_periods
                .iter()
                .filter_map(|p| p.start_date.map(i64::from)),
        );
        if let Some(day) = self.individual(d) {
            for s in self.spans(&day.day_entry_ids, d, day.day_type != DayType::Event) {
                at.push(mid + s.start);
                at.extend(s.end.map(|e| mid + e));
            }
        }
        let periods: Vec<&CalendarPeriod> = self.t.calendar_periods.iter().collect();
        for p in periods {
            if let Some(pat) = self.pattern(p, d) {
                for s in self.spans(&pat.day_entry_ids, d, true) {
                    at.push(mid + s.start);
                }
            }
        }
        at.retain(|x| *x > t && *x <= end);
        at.sort_unstable();
        at.dedup();
        let now = self.hit(t);
        for b in at {
            let h = self.hit(b);
            if h != now || b == end {
                return (b, h);
            }
        }
        (end, self.hit(end))
    }
}

// ----- the cluster ---------------------------------------------------------

/// A Commodity Tariff cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// FeatureMap: one or more of PRICE, FCRED and AUXLD, and any of
    /// PEAKP, PWRTHLD and RNDM.
    pub features: u32,
    /// The tariff at start, if one is known.
    pub tariff: Option<Tariff>,
}

/// What the node works out from the tariff and the clock.
#[derive(Clone, PartialEq)]
struct Derived {
    current_day: Value,
    next_day: Value,
    current_entry: Value,
    current_entry_date: Value,
    next_entry: Value,
    next_entry_date: Value,
    current_components: Value,
    next_components: Value,
}

impl Derived {
    fn none() -> Self {
        Self {
            current_day: Value::Null,
            next_day: Value::Null,
            current_entry: Value::Null,
            current_entry_date: Value::Null,
            next_entry: Value::Null,
            next_entry_date: Value::Null,
            current_components: Value::Array(Vec::new()),
            next_components: Value::Null,
        }
    }

    fn get(&self, attribute: u32) -> Option<&Value> {
        Some(match attribute {
            attr::CURRENT_DAY => &self.current_day,
            attr::NEXT_DAY => &self.next_day,
            attr::CURRENT_DAY_ENTRY => &self.current_entry,
            attr::CURRENT_DAY_ENTRY_DATE => &self.current_entry_date,
            attr::NEXT_DAY_ENTRY => &self.next_entry,
            attr::NEXT_DAY_ENTRY_DATE => &self.next_entry_date,
            attr::CURRENT_TARIFF_COMPONENTS => &self.current_components,
            attr::NEXT_TARIFF_COMPONENTS => &self.next_components,
            _ => return None,
        })
    }
}

const DERIVED: [u32; 8] = [
    attr::CURRENT_DAY,
    attr::NEXT_DAY,
    attr::CURRENT_DAY_ENTRY,
    attr::CURRENT_DAY_ENTRY_DATE,
    attr::NEXT_DAY_ENTRY,
    attr::NEXT_DAY_ENTRY_DATE,
    attr::CURRENT_TARIFF_COMPONENTS,
    attr::NEXT_TARIFF_COMPONENTS,
];

/// A tariff component no longer published, as GetTariffComponent
/// answers for it.
#[derive(Clone)]
struct Retired {
    label: Option<String>,
    day_entry_ids: Vec<u32>,
    component: TariffComponent,
}

/// What earlier tariffs held that the current one does not, kept for
/// GetDayEntry and GetTariffComponent; the oldest go first past the most
/// an attribute could hold.
#[derive(Clone, Default)]
struct History {
    entries: BTreeMap<u32, DayEntry>,
    entry_order: VecDeque<u32>,
    components: BTreeMap<u32, Retired>,
    component_order: VecDeque<u32>,
    /// What each identifier was first used for (9.12.5.10.1,
    /// 9.12.5.12.1, 9.12.5.16.1), by kind (entry, pattern, component).
    used: BTreeMap<(u8, u32), Value>,
}

const KEEP: usize = 672;

impl History {
    fn retire_entry(&mut self, e: DayEntry) {
        if self.entries.insert(e.id, e.clone()).is_none() {
            self.entry_order.push_back(e.id);
        }
        while self.entry_order.len() > KEEP {
            if let Some(id) = self.entry_order.pop_front() {
                self.entries.remove(&id);
            }
        }
    }

    fn retire_component(&mut self, r: Retired) {
        let id = r.component.id;
        if self.components.insert(id, r).is_none() {
            self.component_order.push_back(id);
        }
        while self.component_order.len() > KEEP {
            if let Some(id) = self.component_order.pop_front() {
                self.components.remove(&id);
            }
        }
    }

    fn forget_entry(&mut self, id: u32) {
        if self.entries.remove(&id).is_some() {
            self.entry_order.retain(|x| *x != id);
        }
    }

    fn forget_component(&mut self, id: u32) {
        if self.components.remove(&id).is_some() {
            self.component_order.retain(|x| *x != id);
        }
    }
}

/// An identifier by kind (0 a day entry, 1 a day pattern, 2 a tariff
/// component), and the combination of values it stands for.
type Use = ((u8, u32), Value);

/// The combinations each identifier of a tariff stands for.
fn uses(t: &Tariff) -> Result<Vec<Use>, ()> {
    let mut out: Vec<Use> = Vec::new();
    let mut add = |k: (u8, u32), v: Value| -> Result<(), ()> {
        match out.iter().find(|(x, _)| *x == k) {
            Some((_, w)) => ok(*w == v),
            None => {
                out.push((k, v));
                Ok(())
            }
        }
    };
    let entry_key = |e: &DayEntry, context: Value| {
        Value::Structure(vec![
            ctx(0, u(e.start_time)),
            ctx(1, super::opt_u(e.duration)),
            ctx(2, context),
        ])
    };
    for p in &t.day_patterns {
        add(
            (1, p.id),
            Value::Structure(vec![
                ctx(0, u(p.days_of_week)),
                ctx(1, ids(&p.day_entry_ids)),
            ]),
        )?;
        for e in p.day_entry_ids.iter().filter_map(|i| t.entry(*i)) {
            add(
                (0, e.id),
                entry_key(e, Value::Structure(vec![ctx(0, u(p.days_of_week))])),
            )?;
        }
    }
    for d in &t.individual_days {
        for e in d.day_entry_ids.iter().filter_map(|i| t.entry(*i)) {
            add(
                (0, e.id),
                entry_key(e, Value::Structure(vec![ctx(1, u(d.date))])),
            )?;
        }
    }
    for c in t
        .tariff_components
        .iter()
        .filter(|c| c.predicted != Some(true))
    {
        let entries: Vec<u32> = t
            .tariff_periods
            .iter()
            .filter(|p| p.tariff_component_ids.contains(&c.id))
            .flat_map(|p| p.day_entry_ids.iter().copied())
            .collect();
        let mut v = component_value(c);
        if let Value::Structure(f) = &mut v {
            // The power threshold, the label and the prediction are not
            // part of what the identifier stands for (9.12.5.16.1 names
            // the price, threshold, friendly credit, auxiliary load and
            // peak period); the period's day entries are.
            f.retain(|e| {
                !matches!(
                    e.tag,
                    weft_tlv::Tag::Context(0)
                        | weft_tlv::Tag::Context(5)
                        | weft_tlv::Tag::Context(7)
                        | weft_tlv::Tag::Context(8)
                )
            });
            f.push(ctx(9, ids(&entries)));
        }
        add((2, c.id), v)?;
    }
    Ok(out)
}

#[derive(Clone)]
pub(crate) struct CommodityTariff {
    features: u32,
    tariff: Option<Tariff>,
    clock: Option<WallClock>,
    /// The local day the tariff was published on, for rotating days
    /// whose calendar period starts at once.
    anchor: Option<i64>,
    derived: Derived,
    /// When the derived attributes next change, in System Time.
    wake: Option<u64>,
    /// The derived attributes need working out at the next chance.
    stale: bool,
    draws: Draws,
    history: History,
    /// The tariff given at start broke the rules.
    refused: bool,
}

impl CommodityTariff {
    fn new(config: Config) -> Self {
        let mut c = Self {
            features: config.features,
            tariff: None,
            clock: None,
            anchor: None,
            derived: Derived::none(),
            wake: None,
            stale: true,
            draws: Draws {
                drawn: BTreeMap::new(),
                rng: Drbg::new(b"weft-node commodity tariff"),
            },
            history: History::default(),
            refused: false,
        };
        if let Some(t) = config.tariff {
            match check_tariff(&t, c.features).and_then(|_| uses(&t)) {
                Ok(u) => {
                    c.history.used.extend(u);
                    c.tariff = Some(t);
                }
                Err(()) => c.refused = true,
            }
        }
        c
    }

    fn has(&self, f: u32) -> bool {
        self.features & f != 0
    }

    /// Works out the derived attributes at `now` and reports those that
    /// changed.
    fn refresh(&mut self, now: u64, out: &mut Out) {
        self.stale = false;
        let (derived, wake) = self.derive(now);
        for a in DERIVED {
            if derived.get(a) != self.derived.get(a) {
                out.changed.push((ID, a));
            }
        }
        self.derived = derived;
        self.wake = wake;
    }

    fn derive(&mut self, now: u64) -> (Derived, Option<u64>) {
        let (Some(tariff), Some(clock)) = (&self.tariff, self.clock) else {
            return (Derived::none(), None);
        };
        let offset = i64::from(clock.offset_s);
        let utc_ms = clock.utc_ms_at(now);
        let t = i64::try_from(utc_ms / 1000).unwrap_or(i64::MAX);
        let today = (t + offset).div_euclid(DAY_S);
        let anchor = *self.anchor.get_or_insert(today);
        let rndm = self.has(feature::RNDM);
        // Draws for days gone are no longer needed.
        self.draws.drawn.retain(|(_, d), _| *d >= today - 1);
        let mut e = Eval {
            t: tariff,
            rndm,
            offset,
            anchor,
            draws: &mut self.draws,
        };
        let (b, next) = e.next(t);
        // System Time of the next change.
        let wake = u64::try_from(i128::from(now) + i128::from(b) * 1000 - i128::from(utc_ms))
            .ok()
            .map(|w| w.max(now + 1));
        if !e.active(t) {
            return (Derived::none(), wake);
        }
        let cur = e.hit(t);
        let day = |x: Option<Day>| x.as_ref().map_or(Value::Null, day_value);
        let entry = |h: Option<Hit>| {
            h.and_then(|h| tariff.entry(h.entry))
                .map_or(Value::Null, |x| entry_value(x, rndm))
        };
        let date = |h: Option<Hit>| {
            h.and_then(|h| u32::try_from(h.start.max(0)).ok())
                .map_or(Value::Null, |s| Value::Unsigned(s.into()))
        };
        let components = |h: Option<Hit>| -> Option<Value> {
            let p = tariff.period_of(h?.entry)?;
            Some(Value::Array(
                p.tariff_component_ids
                    .iter()
                    .filter_map(|i| tariff.component(*i))
                    .map(|c| el(component_value(c)))
                    .collect(),
            ))
        };
        let d = Derived {
            current_day: day(e.day(today, t)),
            next_day: day(e.day(today + 1, e.midnight(today + 1))),
            current_entry: entry(cur),
            current_entry_date: date(cur),
            next_entry: entry(next),
            next_entry_date: if next.is_some() {
                u32::try_from(b).map_or(Value::Null, |s| Value::Unsigned(s.into()))
            } else {
                Value::Null
            },
            current_components: components(cur).unwrap_or(Value::Array(Vec::new())),
            next_components: components(next).unwrap_or(Value::Null),
        };
        (d, wake)
    }

    /// A new tariff, or none: checked whole, then in force at once.
    fn publish(&mut self, tariff: Option<Tariff>, now: u64, out: &mut Out) -> Result<(), Status> {
        let mut used = Vec::new();
        if let Some(t) = &tariff {
            check_tariff(t, self.features).map_err(|_| Status::CONSTRAINT_ERROR)?;
            used = uses(t).map_err(|_| Status::CONSTRAINT_ERROR)?;
            // An identifier never comes to stand for anything else.
            for (k, v) in &used {
                if self.history.used.get(k).is_some_and(|w| w != v) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
            }
        }
        // A rotation of day patterns that starts at once counts from the
        // day it was first published; a newer tariff with the same
        // calendar carries it on rather than starting it again.
        let same_calendar = match (&self.tariff, &tariff) {
            (Some(a), Some(b)) => {
                let pats = |t: &Tariff| -> Vec<Option<DayPattern>> {
                    t.calendar_periods
                        .iter()
                        .flat_map(|c| c.day_pattern_ids.iter())
                        .map(|i| t.pattern(*i).cloned())
                        .collect()
                };
                a.calendar_periods == b.calendar_periods && pats(a) == pats(b)
            }
            _ => false,
        };
        if let Some(old) = self.tariff.take() {
            let kept = |f: &dyn Fn(&Tariff) -> bool| tariff.as_ref().is_some_and(f);
            for e in &old.day_entries {
                if !kept(&|t| t.entry(e.id).is_some()) {
                    self.history.retire_entry(e.clone());
                }
            }
            for c in &old.tariff_components {
                if !kept(&|t| t.component(c.id).is_some()) {
                    let periods: Vec<&TariffPeriod> = old
                        .tariff_periods
                        .iter()
                        .filter(|p| p.tariff_component_ids.contains(&c.id))
                        .collect();
                    self.history.retire_component(Retired {
                        label: periods.first().and_then(|p| p.label.clone()),
                        day_entry_ids: periods
                            .iter()
                            .flat_map(|p| p.day_entry_ids.iter().copied())
                            .take(96)
                            .collect(),
                        component: c.clone(),
                    });
                }
            }
        }
        if let Some(t) = &tariff {
            for e in &t.day_entries {
                self.history.forget_entry(e.id);
            }
            for c in &t.tariff_components {
                self.history.forget_component(c.id);
            }
        }
        self.history.used.extend(used);
        if !same_calendar {
            self.anchor = None;
        }
        // Draws already made stay (an entry keeps the start predicted for
        // it) unless the entry's randomization bounds changed.
        self.tariff = tariff;
        for a in [
            attr::TARIFF_INFO,
            attr::TARIFF_UNIT,
            attr::START_DATE,
            attr::DAY_ENTRIES,
            attr::DAY_PATTERNS,
            attr::CALENDAR_PERIODS,
            attr::INDIVIDUAL_DAYS,
            attr::TARIFF_COMPONENTS,
            attr::TARIFF_PERIODS,
        ] {
            out.changed.push((ID, a));
        }
        if self.has(feature::RNDM) {
            out.changed.push((ID, attr::DEFAULT_RANDOMIZATION_OFFSET));
            out.changed.push((ID, attr::DEFAULT_RANDOMIZATION_TYPE));
        }
        self.refresh(now, out);
        Ok(())
    }

    fn get_tariff_component(&self, id: u32) -> Invoked {
        let found = self.tariff.as_ref().and_then(|t| {
            let c = t.component(id)?;
            let periods: Vec<&TariffPeriod> = t
                .tariff_periods
                .iter()
                .filter(|p| p.tariff_component_ids.contains(&id))
                .collect();
            Some((
                periods.first().and_then(|p| p.label.clone()),
                periods
                    .iter()
                    .flat_map(|p| p.day_entry_ids.iter().copied())
                    .take(96)
                    .collect::<Vec<u32>>(),
                c.clone(),
            ))
        });
        let found = found.or_else(|| {
            self.history.components.get(&id).map(|r| {
                (
                    r.label.clone(),
                    r.day_entry_ids.clone(),
                    r.component.clone(),
                )
            })
        });
        match found {
            Some((label, entries, c)) => Invoked::Response(
                cmd::GET_TARIFF_COMPONENT_RESPONSE,
                Value::Structure(vec![
                    ctx(0, text(&label)),
                    ctx(1, ids(&entries)),
                    ctx(2, component_value(&c)),
                ]),
            ),
            None => status(Status::NOT_FOUND),
        }
    }

    fn get_day_entry(&self, id: u32) -> Invoked {
        let found = self
            .tariff
            .as_ref()
            .and_then(|t| t.entry(id))
            .or_else(|| self.history.entries.get(&id));
        match found {
            Some(e) => Invoked::Response(
                cmd::GET_DAY_ENTRY_RESPONSE,
                Value::Structure(vec![ctx(0, entry_value(e, self.has(feature::RNDM)))]),
            ),
            None => status(Status::NOT_FOUND),
        }
    }
}

impl Part for CommodityTariff {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.features,
            ..InstanceConfig::default()
        }
    }

    /// At least one of PRICE, FCRED and AUXLD (9.12.4), and a tariff
    /// given at start that keeps the rules.
    fn check(&self) -> Result<(), ()> {
        ok(self.features & (feature::PRICE | feature::FCRED | feature::AUXLD) != 0)?;
        ok(self.features & !0x3F == 0 && !self.refused)
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if let Some(v) = self.derived.get(attribute) {
            return Ok(v.clone());
        }
        let rndm = self.has(feature::RNDM);
        let t = self.tariff.as_ref();
        let or_null = |f: &dyn Fn(&Tariff) -> Value| t.map_or(Value::Null, f);
        let or_empty = |f: &dyn Fn(&Tariff) -> Value| t.map_or(Value::Array(Vec::new()), f);
        Ok(match attribute {
            attr::TARIFF_INFO => or_null(&|t| info_value(&t.info, self.has(feature::PRICE))),
            attr::TARIFF_UNIT => or_null(&|t| u(t.unit as u8)),
            attr::START_DATE => or_null(&|t| super::opt_u(t.start_date)),
            attr::DAY_ENTRIES => or_null(&|t| array(&t.day_entries, |e| entry_value(e, rndm))),
            attr::DAY_PATTERNS => or_null(&|t| array(&t.day_patterns, pattern_value)),
            attr::CALENDAR_PERIODS => or_null(&|t| array(&t.calendar_periods, calendar_value)),
            attr::INDIVIDUAL_DAYS => or_null(&|t| array(&t.individual_days, day_value)),
            attr::TARIFF_COMPONENTS => or_empty(&|t| array(&t.tariff_components, component_value)),
            attr::TARIFF_PERIODS => or_empty(&|t| array(&t.tariff_periods, period_value)),
            attr::DEFAULT_RANDOMIZATION_OFFSET if rndm => or_null(&|t| {
                t.default_randomization_offset
                    .map_or(Value::Null, |o| Value::Signed(o.into()))
            }),
            attr::DEFAULT_RANDOMIZATION_TYPE if rndm => or_null(&|t| {
                t.default_randomization_type
                    .map_or(Value::Null, |k| u(k as u8))
            }),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, _out: &mut Out) -> Invoked {
        let Some(id) = crate::fields::uint(fields, 0).and_then(|n| u32::try_from(n).ok()) else {
            return status(Status::INVALID_COMMAND);
        };
        match command {
            cmd::GET_TARIFF_COMPONENT => self.get_tariff_component(id),
            cmd::GET_DAY_ENTRY => self.get_day_entry(id),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// The tariff is published whole ([`crate::runtime::Node::publish_tariff`]),
    /// not attribute by attribute.
    fn report(
        &mut self,
        _attribute: u32,
        _value: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn tariff(&mut self, t: Option<Tariff>, now: u64, out: &mut Out) -> Result<(), Status> {
        self.publish(t, now, out)
    }

    fn next_due(&self) -> Option<u64> {
        self.wake
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        if self.wake.is_some_and(|w| w <= now) {
            self.refresh(now, out);
        }
    }

    fn set_clock(&mut self, clock: Option<WallClock>, now: Option<u64>, out: &mut Out) {
        self.clock = clock;
        match now {
            Some(now) => self.refresh(now, out),
            None => self.stale = true,
        }
    }

    fn poll(&mut self, now: u64, out: &mut Out) {
        if self.stale {
            self.refresh(now, out);
        }
    }
}

impl super::Device {
    /// With a Commodity Tariff cluster (App 9.12).
    pub fn with_commodity_tariff(self, config: Config) -> Self {
        self.with_part(CommodityTariff::new(config))
    }
}
