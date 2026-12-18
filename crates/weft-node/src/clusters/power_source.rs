//! The Power Source cluster (11.7), on an application endpoint for each
//! physical power source, and the Power Source Configuration cluster
//! (11.6) on the root endpoint, which lists them.
//!
//! The application reports what it knows of a source through the node
//! ([`crate::runtime::Node::set_power_source`]); the node checks each
//! value against the cluster, keeps fault lists free of duplicates,
//! records the fault change events and reports the Q-quality attributes
//! no more than once every 10 seconds.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use weft_im::Status;
use weft_im::engine::model::{Cluster, ClusterServer, Request};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, ClusterInstance, ConfigError, EventDef, FeatureDef,
    InstanceConfig, Privilege, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, t};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, ev, f, lock};

/// Power Source cluster ID.
pub const ID: u32 = 0x002F;
/// ClusterRevision (11.7.1).
pub const REVISION: u16 = 3;
/// The Power Source device type (DEV 2.2).
pub const DEVICE_TYPE: u32 = 0x0011;
/// Power Source Configuration cluster ID.
pub const CONFIGURATION_ID: u32 = 0x002E;

/// Feature bits (11.7.4).
pub mod feature {
    /// Wired.
    pub const WIRED: u32 = 1 << 0;
    /// Battery.
    pub const BAT: u32 = 1 << 1;
    /// Rechargeable.
    pub const RECHG: u32 = 1 << 2;
    /// Replaceable.
    pub const REPLC: u32 = 1 << 3;
}

/// Attribute IDs (11.7.7).
pub mod attr {
    #![allow(missing_docs)]
    pub const STATUS: u32 = 0x0000;
    pub const ORDER: u32 = 0x0001;
    pub const DESCRIPTION: u32 = 0x0002;
    pub const WIRED_ASSESSED_INPUT_VOLTAGE: u32 = 0x0003;
    pub const WIRED_ASSESSED_INPUT_FREQUENCY: u32 = 0x0004;
    pub const WIRED_CURRENT_TYPE: u32 = 0x0005;
    pub const WIRED_ASSESSED_CURRENT: u32 = 0x0006;
    pub const WIRED_NOMINAL_VOLTAGE: u32 = 0x0007;
    pub const WIRED_MAXIMUM_CURRENT: u32 = 0x0008;
    pub const WIRED_PRESENT: u32 = 0x0009;
    pub const ACTIVE_WIRED_FAULTS: u32 = 0x000A;
    pub const BAT_VOLTAGE: u32 = 0x000B;
    pub const BAT_PERCENT_REMAINING: u32 = 0x000C;
    pub const BAT_TIME_REMAINING: u32 = 0x000D;
    pub const BAT_CHARGE_LEVEL: u32 = 0x000E;
    pub const BAT_REPLACEMENT_NEEDED: u32 = 0x000F;
    pub const BAT_REPLACEABILITY: u32 = 0x0010;
    pub const BAT_PRESENT: u32 = 0x0011;
    pub const ACTIVE_BAT_FAULTS: u32 = 0x0012;
    pub const BAT_REPLACEMENT_DESCRIPTION: u32 = 0x0013;
    pub const BAT_COMMON_DESIGNATION: u32 = 0x0014;
    pub const BAT_ANSI_DESIGNATION: u32 = 0x0015;
    pub const BAT_IEC_DESIGNATION: u32 = 0x0016;
    pub const BAT_APPROVED_CHEMISTRY: u32 = 0x0017;
    pub const BAT_CAPACITY: u32 = 0x0018;
    pub const BAT_QUANTITY: u32 = 0x0019;
    pub const BAT_CHARGE_STATE: u32 = 0x001A;
    pub const BAT_TIME_TO_FULL_CHARGE: u32 = 0x001B;
    pub const BAT_FUNCTIONAL_WHILE_CHARGING: u32 = 0x001C;
    pub const BAT_CHARGING_CURRENT: u32 = 0x001D;
    pub const ACTIVE_BAT_CHARGE_FAULTS: u32 = 0x001E;
    pub const ENDPOINT_LIST: u32 = 0x001F;
}

/// Event IDs (11.7.8).
pub mod event {
    #![allow(missing_docs)]
    pub const WIRED_FAULT_CHANGE: u32 = 0x00;
    pub const BAT_FAULT_CHANGE: u32 = 0x01;
    pub const BAT_CHARGE_FAULT_CHANGE: u32 = 0x02;
}

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "WIRED",
        name: "Wired",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 1,
        code: "BAT",
        name: "Battery",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 2,
        code: "RECHG",
        name: "Rechargeable",
        conformance: "[BAT]",
    },
    FeatureDef {
        bit: 3,
        code: "REPLC",
        name: "Replaceable",
        conformance: "[BAT]",
    },
];

const fn st(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

const fn e8(values: &'static [EnumValue]) -> DataType {
    st(Kind::Enum { bytes: 1, values }, Constraint::All)
}

static WIRED_FAULT_VALUES: [EnumValue; 3] = [
    ev(0, "Unspecified", "M"),
    ev(1, "OverVoltage", "M"),
    ev(2, "UnderVoltage", "M"),
];
static WIRED_FAULT: DataType = e8(&WIRED_FAULT_VALUES);
static BAT_FAULT_VALUES: [EnumValue; 3] = [
    ev(0, "Unspecified", "M"),
    ev(1, "OverTemp", "M"),
    ev(2, "UnderTemp", "M"),
];
static BAT_FAULT: DataType = e8(&BAT_FAULT_VALUES);
static CHARGE_FAULT_VALUES: [EnumValue; 11] = [
    ev(0, "Unspecified", "M"),
    ev(1, "AmbientTooHot", "M"),
    ev(2, "AmbientTooCold", "M"),
    ev(3, "BatteryTooHot", "M"),
    ev(4, "BatteryTooCold", "M"),
    ev(5, "BatteryAbsent", "M"),
    ev(6, "BatteryOverVoltage", "M"),
    ev(7, "BatteryUnderVoltage", "M"),
    ev(8, "ChargerOverVoltage", "M"),
    ev(9, "ChargerUnderVoltage", "M"),
    ev(10, "SafetyTimeout", "M"),
];
static CHARGE_FAULT: DataType = e8(&CHARGE_FAULT_VALUES);
static STATUS_VALUES: [EnumValue; 4] = [
    ev(0, "Unspecified", "M"),
    ev(1, "Active", "M"),
    ev(2, "Standby", "M"),
    ev(3, "Unavailable", "M"),
];
static SOURCE_STATUS: DataType = st(
    Kind::Enum {
        bytes: 1,
        values: &STATUS_VALUES,
    },
    Constraint::Desc,
);
static CURRENT_TYPE_VALUES: [EnumValue; 2] = [ev(0, "AC", "M"), ev(1, "DC", "M")];
static CURRENT_TYPE: DataType = e8(&CURRENT_TYPE_VALUES);
static CHARGE_LEVEL_VALUES: [EnumValue; 3] = [
    ev(0, "OK", "M"),
    ev(1, "Warning", "M"),
    ev(2, "Critical", "M"),
];
static CHARGE_LEVEL: DataType = e8(&CHARGE_LEVEL_VALUES);
static REPLACEABILITY_VALUES: [EnumValue; 4] = [
    ev(0, "Unspecified", "M"),
    ev(1, "NotReplaceable", "M"),
    ev(2, "UserReplaceable", "M"),
    ev(3, "FactoryReplaceable", "M"),
];
static REPLACEABILITY: DataType = e8(&REPLACEABILITY_VALUES);
static DESIGNATION_VALUES: [EnumValue; 81] = {
    const NAMES: [&str; 81] = [
        "Unspecified",
        "AAA",
        "AA",
        "C",
        "D",
        "4v5",
        "6v0",
        "9v0",
        "1_2AA",
        "AAAA",
        "A",
        "B",
        "F",
        "N",
        "No6",
        "SubC",
        "A23",
        "A27",
        "BA5800",
        "Duplex",
        "4SR44",
        "523",
        "531",
        "15v0",
        "22v5",
        "30v0",
        "45v0",
        "67v5",
        "J",
        "CR123A",
        "CR2",
        "2CR5",
        "CR_P2",
        "CR_V3",
        "SR41",
        "SR43",
        "SR44",
        "SR45",
        "SR48",
        "SR54",
        "SR55",
        "SR57",
        "SR58",
        "SR59",
        "SR60",
        "SR63",
        "SR64",
        "SR65",
        "SR66",
        "SR67",
        "SR68",
        "SR69",
        "SR516",
        "SR731",
        "SR712",
        "LR932",
        "A5",
        "A10",
        "A13",
        "A312",
        "A675",
        "AC41E",
        "10180",
        "10280",
        "10440",
        "14250",
        "14430",
        "14500",
        "14650",
        "15270",
        "16340",
        "RCR123A",
        "17500",
        "17670",
        "18350",
        "18500",
        "18650",
        "19670",
        "25500",
        "26650",
        "32600",
    ];
    let mut out = [ev(0, "", "M"); 81];
    let mut i = 0;
    while i < 81 {
        out[i] = ev(i as u16, NAMES[i], "M");
        i += 1;
    }
    out
};
static DESIGNATION: DataType = st(
    Kind::Enum {
        bytes: 2,
        values: &DESIGNATION_VALUES,
    },
    Constraint::Desc,
);
static CHEMISTRY_VALUES: [EnumValue; 33] = {
    const NAMES: [&str; 33] = [
        "Unspecified",
        "Alkaline",
        "LithiumCarbonFluoride",
        "LithiumChromiumOxide",
        "LithiumCopperOxide",
        "LithiumIronDisulfide",
        "LithiumManganeseDioxide",
        "LithiumThionylChloride",
        "Magnesium",
        "MercuryOxide",
        "NickelOxyhydride",
        "SilverOxide",
        "ZincAir",
        "ZincCarbon",
        "ZincChloride",
        "ZincManganeseDioxide",
        "LeadAcid",
        "LithiumCobaltOxide",
        "LithiumIon",
        "LithiumIonPolymer",
        "LithiumIronPhosphate",
        "LithiumSulfur",
        "LithiumTitanate",
        "NickelCadmium",
        "NickelHydrogen",
        "NickelIron",
        "NickelMetalHydride",
        "NickelZinc",
        "SilverZinc",
        "SodiumIon",
        "SodiumSulfur",
        "ZincBromide",
        "ZincCerium",
    ];
    let mut out = [ev(0, "", "M"); 33];
    let mut i = 0;
    while i < 33 {
        out[i] = ev(i as u16, NAMES[i], "M");
        i += 1;
    }
    out
};
static CHEMISTRY: DataType = st(
    Kind::Enum {
        bytes: 2,
        values: &CHEMISTRY_VALUES,
    },
    Constraint::Desc,
);
static CHARGE_STATE_VALUES: [EnumValue; 4] = [
    ev(0, "Unknown", "M"),
    ev(1, "IsCharging", "M"),
    ev(2, "IsAtFullCharge", "M"),
    ev(3, "IsNotCharging", "M"),
];
static CHARGE_STATE: DataType = st(
    Kind::Enum {
        bytes: 1,
        values: &CHARGE_STATE_VALUES,
    },
    Constraint::Desc,
);

static U8: DataType = t::UINT8;
static U32: DataType = t::UINT32;
static NU16: DataType = t::UINT16.nullable();
static NU32: DataType = t::UINT32.nullable();
static NPERCENT: DataType = st(Kind::UInt(1), Constraint::Max(200)).nullable();
static BOOL: DataType = t::BOOL;
static DESC60: DataType = st(Kind::String(None), Constraint::Max(60));
static DESC20: DataType = st(Kind::String(None), Constraint::Max(20));
static WIRED_FAULTS: DataType = st(Kind::List(&WIRED_FAULT), Constraint::Max(8));
static BAT_FAULTS: DataType = st(Kind::List(&BAT_FAULT), Constraint::Max(8));
static CHARGE_FAULTS: DataType = st(Kind::List(&CHARGE_FAULT), Constraint::Max(16));
static ENDPOINT: DataType = t::ENDPOINT_NO;
static ENDPOINTS: DataType = st(Kind::List(&ENDPOINT), Constraint::All);
static ENDPOINTS6: DataType = st(Kind::List(&ENDPOINT), Constraint::Max(6));

const C: u16 = quality::CHANGES_OMITTED;
const Q: u16 = quality::QUIETER_REPORTING;
const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

macro_rules! a {
    ($id:expr, $name:literal, $ty:expr, $conf:literal) => {
        AttributeDef::ro($id, $name, $ty, $conf)
    };
    ($id:expr, $name:literal, $ty:expr, $conf:literal, $q:expr) => {
        AttributeDef::ro($id, $name, $ty, $conf).q($q)
    };
}

use attr::*;

static ATTRIBUTES: [AttributeDef; 32] = [
    a!(STATUS, "Status", &SOURCE_STATUS, "M"),
    a!(ORDER, "Order", &U8, "M", N),
    a!(DESCRIPTION, "Description", &DESC60, "M", F),
    a!(
        WIRED_ASSESSED_INPUT_VOLTAGE,
        "WiredAssessedInputVoltage",
        &NU32,
        "[WIRED]",
        C
    ),
    a!(
        WIRED_ASSESSED_INPUT_FREQUENCY,
        "WiredAssessedInputFrequency",
        &NU16,
        "[WIRED]",
        C
    ),
    a!(
        WIRED_CURRENT_TYPE,
        "WiredCurrentType",
        &CURRENT_TYPE,
        "WIRED",
        F
    ),
    a!(
        WIRED_ASSESSED_CURRENT,
        "WiredAssessedCurrent",
        &NU32,
        "[WIRED]",
        C
    ),
    a!(
        WIRED_NOMINAL_VOLTAGE,
        "WiredNominalVoltage",
        &U32,
        "[WIRED]",
        F
    ),
    a!(
        WIRED_MAXIMUM_CURRENT,
        "WiredMaximumCurrent",
        &U32,
        "[WIRED]",
        F
    ),
    a!(WIRED_PRESENT, "WiredPresent", &BOOL, "[WIRED]"),
    a!(
        ACTIVE_WIRED_FAULTS,
        "ActiveWiredFaults",
        &WIRED_FAULTS,
        "[WIRED]"
    ),
    a!(BAT_VOLTAGE, "BatVoltage", &NU32, "[BAT]", C),
    a!(
        BAT_PERCENT_REMAINING,
        "BatPercentRemaining",
        &NPERCENT,
        "[BAT]",
        Q
    ),
    a!(BAT_TIME_REMAINING, "BatTimeRemaining", &NU32, "[BAT]", Q),
    a!(BAT_CHARGE_LEVEL, "BatChargeLevel", &CHARGE_LEVEL, "BAT"),
    a!(BAT_REPLACEMENT_NEEDED, "BatReplacementNeeded", &BOOL, "BAT"),
    a!(
        BAT_REPLACEABILITY,
        "BatReplaceability",
        &REPLACEABILITY,
        "BAT",
        F
    ),
    a!(BAT_PRESENT, "BatPresent", &BOOL, "[BAT]"),
    a!(ACTIVE_BAT_FAULTS, "ActiveBatFaults", &BAT_FAULTS, "[BAT]"),
    a!(
        BAT_REPLACEMENT_DESCRIPTION,
        "BatReplacementDescription",
        &DESC60,
        "REPLC",
        F
    ),
    a!(
        BAT_COMMON_DESIGNATION,
        "BatCommonDesignation",
        &DESIGNATION,
        "[REPLC]",
        F
    ),
    a!(
        BAT_ANSI_DESIGNATION,
        "BatANSIDesignation",
        &DESC20,
        "[REPLC]",
        F
    ),
    a!(
        BAT_IEC_DESIGNATION,
        "BatIECDesignation",
        &DESC20,
        "[REPLC]",
        F
    ),
    a!(
        BAT_APPROVED_CHEMISTRY,
        "BatApprovedChemistry",
        &CHEMISTRY,
        "[REPLC]",
        F
    ),
    a!(BAT_CAPACITY, "BatCapacity", &U32, "[REPLC | RECHG]", F),
    a!(BAT_QUANTITY, "BatQuantity", &U8, "REPLC", F),
    a!(BAT_CHARGE_STATE, "BatChargeState", &CHARGE_STATE, "RECHG"),
    a!(
        BAT_TIME_TO_FULL_CHARGE,
        "BatTimeToFullCharge",
        &NU32,
        "[RECHG]",
        Q
    ),
    a!(
        BAT_FUNCTIONAL_WHILE_CHARGING,
        "BatFunctionalWhileCharging",
        &BOOL,
        "RECHG"
    ),
    a!(
        BAT_CHARGING_CURRENT,
        "BatChargingCurrent",
        &NU32,
        "[RECHG]",
        C
    ),
    a!(
        ACTIVE_BAT_CHARGE_FAULTS,
        "ActiveBatChargeFaults",
        &CHARGE_FAULTS,
        "[RECHG]"
    ),
    a!(ENDPOINT_LIST, "EndpointList", &ENDPOINTS, "M"),
];

static WIRED_CHANGE: [Field; 2] = [
    f(0, "Current", &WIRED_FAULTS, "M"),
    f(1, "Previous", &WIRED_FAULTS, "M"),
];
static BAT_CHANGE: [Field; 2] = [
    f(0, "Current", &BAT_FAULTS, "M"),
    f(1, "Previous", &BAT_FAULTS, "M"),
];
static CHARGE_CHANGE: [Field; 2] = [
    f(0, "Current", &CHARGE_FAULTS, "M"),
    f(1, "Previous", &CHARGE_FAULTS, "M"),
];

const fn event_def(
    id: u32,
    name: &'static str,
    fields: &'static [Field],
    c: &'static str,
) -> EventDef {
    EventDef {
        id,
        name,
        priority: Priority::Info,
        read: Privilege::View,
        fabric_sensitive: false,
        fields,
        conformance: c,
    }
}

static EVENTS: [EventDef; 3] = [
    event_def(
        event::WIRED_FAULT_CHANGE,
        "WiredFaultChange",
        &WIRED_CHANGE,
        "[WIRED]",
    ),
    event_def(
        event::BAT_FAULT_CHANGE,
        "BatFaultChange",
        &BAT_CHANGE,
        "[BAT]",
    ),
    event_def(
        event::BAT_CHARGE_FAULT_CHANGE,
        "BatChargeFaultChange",
        &CHARGE_CHANGE,
        "[RECHG]",
    ),
];

/// The Power Source cluster definition (11.7).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "PowerSource",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

static CONFIGURATION_ATTRIBUTES: [AttributeDef; 1] =
    [AttributeDef::ro(0x0000, "Sources", &ENDPOINTS6, "M").q(N)];

/// The Power Source Configuration cluster definition (11.6).
pub static CONFIGURATION_DEF: ClusterDef = ClusterDef {
    id: CONFIGURATION_ID,
    name: "PowerSourceConfiguration",
    revision: 1,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &CONFIGURATION_ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// The interval Q-quality attributes are reported at most once in
/// (11.7.7.13, 11.7.7.14, 11.7.7.28).
pub const QUIET_INTERVAL: Duration = Duration::from_secs(10);

/// The fault list attribute behind a fault change event.
fn fault_event_of(attribute: u32) -> Option<u32> {
    match attribute {
        ACTIVE_WIRED_FAULTS => Some(event::WIRED_FAULT_CHANGE),
        ACTIVE_BAT_FAULTS => Some(event::BAT_FAULT_CHANGE),
        ACTIVE_BAT_CHARGE_FAULTS => Some(event::BAT_CHARGE_FAULT_CHANGE),
        _ => None,
    }
}

fn is_quiet(attribute: u32) -> bool {
    ATTRIBUTES
        .iter()
        .any(|a| a.id == attribute && a.has(quality::QUIETER_REPORTING))
}

fn enum_values(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(items) => items
            .iter()
            .filter_map(|e| match e.value {
                Value::Unsigned(n) => Some(n),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn enum_list(v: &[u64]) -> Value {
    Value::Array(
        v.iter()
            .map(|n| Element::anonymous(Value::Unsigned(*n)))
            .collect(),
    )
}

/// What one change of a value comes to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Change {
    /// Whether the attribute is to be reported now.
    pub report: bool,
    /// A fault change event, as (event, data).
    pub event: Option<(u32, Value)>,
}

/// The Power Source server of one endpoint.
pub struct PowerSource {
    values: BTreeMap<u32, Value>,
    /// When each Q-quality attribute was last marked reportable.
    marked: BTreeMap<u32, Instant>,
    /// Q-quality attributes with a change still to report.
    pending: BTreeMap<u32, Instant>,
}

/// A Power Source cluster for an application endpoint, its values those
/// the cluster falls back to (7.18.4) until the application sets them.
pub fn cluster(config: &InstanceConfig) -> Result<Cluster, ConfigError> {
    let instance = ClusterInstance::new(&DEF, config, 0)?;
    let values = ATTRIBUTES
        .iter()
        .filter(|a| instance.has_attribute(a.id))
        .map(|a| (a.id, a.ty.fallback()))
        .collect();
    Ok(Cluster {
        instance,
        server: Some(Box::new(PowerSource {
            values,
            marked: BTreeMap::new(),
            pending: BTreeMap::new(),
        })),
    })
}

impl PowerSource {
    /// The value of an attribute.
    pub fn get(&self, attribute: u32) -> Option<&Value> {
        self.values.get(&attribute)
    }

    /// Sets an attribute the instance has to a value already checked
    /// against its type. A fault list loses its duplicates (11.7.7.11,
    /// 11.7.7.19, 11.7.7.31); a Q-quality attribute is reported when it
    /// goes to or from null, or when 10 seconds have passed since it was
    /// last reported, and otherwise at the end of those 10 seconds.
    pub fn set(&mut self, attribute: u32, mut value: Value, now: Instant) -> Change {
        if fault_event_of(attribute).is_some() {
            let mut seen = Vec::new();
            for n in enum_values(&value) {
                if !seen.contains(&n) {
                    seen.push(n);
                }
            }
            value = enum_list(&seen);
        }
        let Some(old) = self.values.get(&attribute).cloned() else {
            return Change::default();
        };
        let mut out = Change::default();
        if let Some(ev) = fault_event_of(attribute) {
            let (mut a, mut b) = (enum_values(&old), enum_values(&value));
            a.sort_unstable();
            b.sort_unstable();
            if a == b {
                // The same set: no change, and the order stays.
                return out;
            }
            {
                out.event = Some((
                    ev,
                    Value::Structure(vec![
                        Element::new(Tag::Context(0), value.clone()),
                        Element::new(Tag::Context(1), old.clone()),
                    ]),
                ));
            }
        }
        if old == value {
            self.values.insert(attribute, value);
            return out;
        }
        if is_quiet(attribute) {
            let null_edge = matches!(old, Value::Null) != matches!(value, Value::Null);
            let free = self
                .marked
                .get(&attribute)
                .is_none_or(|t| now.saturating_duration_since(*t) >= QUIET_INTERVAL);
            if null_edge || free {
                self.marked.insert(attribute, now);
                self.pending.remove(&attribute);
                out.report = true;
            } else {
                let due = self.marked[&attribute] + QUIET_INTERVAL;
                self.pending.insert(attribute, due);
            }
        } else {
            out.report = true;
        }
        self.values.insert(attribute, value);
        out
    }

    /// When a held-back change is next due to be reported.
    pub fn next_due(&self) -> Option<Instant> {
        self.pending.values().min().copied()
    }

    /// The held-back changes due by `now`, now reported.
    pub fn take_due(&mut self, now: Instant) -> Vec<u32> {
        let due: Vec<u32> = self
            .pending
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(a, _)| *a)
            .collect();
        for a in &due {
            self.pending.remove(a);
            self.marked.insert(*a, now);
        }
        due
    }

    /// EndpointList (11.7.7.32).
    pub fn endpoint_list(&self) -> Vec<u16> {
        enum_values(self.values.get(&ENDPOINT_LIST).unwrap_or(&Value::Null))
            .into_iter()
            .filter_map(|n| u16::try_from(n).ok())
            .collect()
    }

    /// Order (11.7.7.2).
    pub fn order(&self) -> u8 {
        match self.values.get(&ORDER) {
            Some(Value::Unsigned(n)) => *n as u8,
            _ => 0,
        }
    }
}

impl ClusterServer for PowerSource {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        self.values
            .get(&attribute)
            .cloned()
            .ok_or(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

/// The Power Source Configuration server: Sources, as the node keeps it.
pub struct PowerSourceConfiguration {
    core: Shared,
}

impl PowerSourceConfiguration {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for PowerSourceConfiguration {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        if attribute != 0 {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let c = lock(&self.core);
        Ok(Value::Array(
            c.power_sources
                .iter()
                .map(|e| Element::anonymous(Value::Unsigned((*e).into())))
                .collect(),
        ))
    }
}

/// Sources (11.6.4.1) from each Power Source endpoint and its Order:
/// lower orders first, each endpoint once, at most six.
pub fn sources(mut by_order: Vec<(u8, u16)>) -> Vec<u16> {
    by_order.sort();
    by_order.dedup_by_key(|(_, e)| *e);
    by_order.into_iter().map(|(_, e)| e).take(6).collect()
}
