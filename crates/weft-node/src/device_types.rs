//! Device type conformance (Device Library 1, 2 and 11; Core 9.2, 9.5):
//! the clusters and elements an endpoint carries for each device type it
//! lists.
//!
//! The tables are those of the Device Library 1.6.1 for the Base Device
//! Type, the utility device types and the generic device types. Condition
//! names are spelt as there, except `Wi-Fi`, written `WiFi` for the
//! conformance grammar. A device type the tables do not hold is not
//! checked here.
//!
//! What is enforced: every cluster and element whose conformance is
//! mandatory for the endpoint, every choice set ("O.a+") the endpoint takes
//! part in, the revision listed, and on the root node endpoint that no
//! device type of Endpoint scope sits beside the Root Node (DEV 2.1). An
//! element or cluster the tables make optional or disallowed is left to
//! the cluster's own conformance (see the development notes).

use std::collections::{BTreeMap, BTreeSet};

use weft_im::engine::model::{DataModel, Endpoint};
use weft_im::model::cluster::{Classification, ClusterInstance};
use weft_im::model::conformance::{Choice, Conformance, Context, Status, Value};

/// A device type's class (Core 7.16.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Node.
    Node,
    /// Utility.
    Utility,
    /// Simple (an application device type).
    Simple,
    /// Composed (an application device type).
    Composed,
}

/// A device type's scope (Core 7.16.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Node.
    Node,
    /// Endpoint.
    Endpoint,
}

/// A row of a Cluster Requirements table.
#[derive(Clone, Copy, Debug)]
pub struct ClusterReq {
    /// Cluster ID.
    pub id: u32,
    /// Server (true) or client.
    pub server: bool,
    /// Conformance.
    pub conformance: &'static str,
}

/// The kind of element of an Element Requirements row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Element {
    /// A feature, by name.
    Feature,
    /// An attribute, by name.
    Attribute,
    /// A command, by name.
    Command,
    /// An event, by name.
    Event,
}

/// A row of an Element Requirements table: a conformance overriding the
/// cluster's own for the device type.
#[derive(Clone, Copy, Debug)]
pub struct ElementReq {
    /// Cluster ID.
    pub cluster: u32,
    /// The kind of element.
    pub element: Element,
    /// Its name in the cluster specification.
    pub name: &'static str,
    /// Conformance.
    pub conformance: &'static str,
    /// The values an attribute is limited to, inclusive, when the device
    /// type narrows the cluster's constraint.
    pub constraint: Option<(i128, i128)>,
}

/// A device type definition.
#[derive(Clone, Copy, Debug)]
pub struct DeviceTypeDef {
    /// Device Type ID.
    pub id: u32,
    /// Name.
    pub name: &'static str,
    /// The latest revision.
    pub revision: u16,
    /// Class.
    pub class: Class,
    /// Scope.
    pub scope: Scope,
    /// The subset device type it is a superset of (Core 9.2.12).
    pub superset_of: Option<u32>,
    /// Cluster requirements.
    pub clusters: &'static [ClusterReq],
    /// Element requirements.
    pub elements: &'static [ElementReq],
}

const fn s(id: u32, conformance: &'static str) -> ClusterReq {
    ClusterReq {
        id,
        server: true,
        conformance,
    }
}

const fn c(id: u32, conformance: &'static str) -> ClusterReq {
    ClusterReq {
        id,
        server: false,
        conformance,
    }
}

const fn feature(cluster: u32, name: &'static str, conformance: &'static str) -> ElementReq {
    ElementReq {
        cluster,
        element: Element::Feature,
        name,
        conformance,
        constraint: None,
    }
}

const fn attribute(cluster: u32, name: &'static str, conformance: &'static str) -> ElementReq {
    ElementReq {
        cluster,
        element: Element::Attribute,
        name,
        conformance,
        constraint: None,
    }
}

const fn command(cluster: u32, name: &'static str, conformance: &'static str) -> ElementReq {
    ElementReq {
        cluster,
        element: Element::Command,
        name,
        conformance,
        constraint: None,
    }
}

const fn event(cluster: u32, name: &'static str, conformance: &'static str) -> ElementReq {
    ElementReq {
        cluster,
        element: Element::Event,
        name,
        conformance,
        constraint: None,
    }
}

/// An attribute the device type limits to `lo..=hi`.
const fn limited(cluster: u32, name: &'static str, lo: i128, hi: i128) -> ElementReq {
    ElementReq {
        cluster,
        element: Element::Attribute,
        name,
        conformance: "",
        constraint: Some((lo, hi)),
    }
}

/// The Base Device Type (DEV 1.1): what every device type includes.
pub static BASE: DeviceTypeDef = DeviceTypeDef {
    id: 0,
    name: "Base Device Type",
    revision: 3,
    class: Class::Utility,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[
        s(0x001D, "M"),
        s(0x001E, "Simple & Client"),
        s(0x0040, "O"),
        s(0x0041, "O"),
    ],
    elements: &[feature(0x001D, "TagList", "Duplicate")],
};

/// Root Node (DEV 2.1).
pub static ROOT_NODE: DeviceTypeDef = DeviceTypeDef {
    id: 0x0016,
    name: "Root Node",
    revision: 5,
    class: Class::Node,
    scope: Scope::Node,
    superset_of: None,
    clusters: &[
        s(0x001F, "M"),
        s(0x0028, "M"),
        s(0x002B, "LanguageLocale"),
        s(0x002C, "TimeLocale"),
        s(0x002D, "UnitLocale"),
        s(0x002E, "O, D"),
        s(0x0030, "M"),
        s(0x0031, "!CustomNetworkConfig"),
        s(0x0032, "O"),
        s(0x0033, "M"),
        s(0x0034, "O"),
        s(0x0035, "[Thread]"),
        s(0x0036, "[WiFi]"),
        s(0x0037, "[Ethernet]"),
        s(
            0x0038,
            "TimeSyncCond, TimeSyncWithClientCond, TimeSyncWithNTPCCond, TimeSyncWithTZCond, \
             TLSClientCond, TLSCertificatesCond, O",
        ),
        c(0x0038, "TimeSyncWithClientCond, O"),
        s(0x003C, "M"),
        s(0x003E, "M"),
        s(0x003F, "M"),
        s(0x0046, "SIT | LIT"),
        s(0x0065, "GroupcastListenerCond, GroupcastSenderCond, O"),
        s(0x0801, "TLSCertificatesCond, O"),
        s(0x0802, "TLSClientCond, O"),
    ],
    elements: &[
        feature(0x001F, "ManagedDevice", "[ManagedAclAllowed]"),
        feature(0x001F, "Auxiliary", "GroupcastListenerCond"),
        ElementReq {
            cluster: 0x001F,
            element: Element::Attribute,
            name: "Extension",
            conformance: "ACLExtensionCond",
            constraint: None,
        },
        feature(
            0x0038,
            "TimeSyncClient",
            "TimeSyncWithClientCond, [TLSCertificatesCond | TLSClientCond].a+, O",
        ),
        feature(
            0x0038,
            "NTPClient",
            "TimeSyncWithNTPCCond, [TLSCertificatesCond | TLSClientCond].a+, O",
        ),
        feature(0x0038, "TimeZone", "TimeSyncWithTZCond, O"),
        feature(
            0x003F,
            "Groupcast",
            "GroupcastListenerCond | GroupcastSenderCond, O",
        ),
        feature(0x0046, "LongIdleTimeSupport", "LIT"),
        feature(0x0065, "Listener", "GroupcastListenerCond, O"),
        feature(0x0065, "Sender", "GroupcastSenderCond, O"),
    ],
};

/// Power Source (DEV 2.2).
pub static POWER_SOURCE: DeviceTypeDef = DeviceTypeDef {
    id: 0x0011,
    name: "Power Source",
    revision: 1,
    class: Class::Utility,
    scope: Scope::Node,
    superset_of: None,
    clusters: &[s(0x002F, "M")],
    elements: &[],
};

/// OTA Requestor (DEV 2.3).
pub static OTA_REQUESTOR: DeviceTypeDef = DeviceTypeDef {
    id: 0x0012,
    name: "OTA Requestor",
    revision: 1,
    class: Class::Utility,
    scope: Scope::Node,
    superset_of: None,
    clusters: &[c(0x0029, "M"), s(0x002A, "M")],
    elements: &[],
};

/// OTA Provider (DEV 2.4).
pub static OTA_PROVIDER: DeviceTypeDef = DeviceTypeDef {
    id: 0x0014,
    name: "OTA Provider",
    revision: 1,
    class: Class::Utility,
    scope: Scope::Node,
    superset_of: None,
    clusters: &[s(0x0029, "M"), c(0x002A, "O")],
    elements: &[],
};

/// Bridged Node (DEV 2.5).
pub static BRIDGED_NODE: DeviceTypeDef = DeviceTypeDef {
    id: 0x0013,
    name: "Bridged Node",
    revision: 3,
    class: Class::Utility,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[
        s(0x002E, "BridgedPowerSourceInfo, D"),
        s(0x002F, "BridgedPowerSourceInfo"),
        s(0x0039, "M"),
        s(0x003C, "FabricSynchronizedNode"),
        s(0x0750, "FabricSynchronizedNode, O"),
    ],
    elements: &[],
};

/// Fan (DEV 9.2).
pub static FAN: DeviceTypeDef = DeviceTypeDef {
    id: 0x002B,
    name: "Fan",
    revision: 5,
    class: Class::Simple,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[
        s(0x0003, "M"),
        s(0x0004, "M"),
        s(0x0006, "O"),
        s(0x0202, "M"),
    ],
    elements: &[],
};

/// Air Quality Sensor (DEV 7.10).
pub static AIR_QUALITY_SENSOR: DeviceTypeDef = DeviceTypeDef {
    id: 0x002C,
    name: "Air Quality Sensor",
    revision: 1,
    class: Class::Simple,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[
        s(0x0003, "M"),
        s(0x005B, "M"),
        s(0x0402, "O"),
        s(0x0405, "O"),
        s(0x040C, "O"),
        s(0x040D, "O"),
        s(0x0413, "O"),
        s(0x0415, "O"),
        s(0x042A, "O"),
        s(0x042B, "O"),
        s(0x042C, "O"),
        s(0x042D, "O"),
        s(0x042E, "O"),
        s(0x042F, "O"),
    ],
    elements: &[],
};

/// Electrical Sensor (DEV 2.6).
pub static ELECTRICAL_SENSOR: DeviceTypeDef = DeviceTypeDef {
    id: 0x0510,
    name: "Electrical Sensor",
    revision: 1,
    class: Class::Utility,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[s(0x0090, "O.a+"), s(0x0091, "O.a+"), s(0x009C, "M")],
    elements: &[],
};

/// Device Energy Management (DEV 2.7).
pub static DEVICE_ENERGY_MANAGEMENT: DeviceTypeDef = DeviceTypeDef {
    id: 0x050D,
    name: "Device Energy Management",
    revision: 3,
    class: Class::Utility,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[
        s(0x0098, "M"),
        s(0x009F, "ControllableESA, O"),
        c(0x00A0, "O"),
    ],
    elements: &[
        feature(0x0098, "PowerAdjustment", "[ControllableESA].a+"),
        feature(0x0098, "StartTimeAdjustment", "[ControllableESA].a+"),
        feature(0x0098, "Pausable", "[ControllableESA].a+"),
        feature(0x0098, "ForecastAdjustment", "[ControllableESA].a+"),
        feature(0x0098, "ConstraintBasedAdjustment", "[ControllableESA].a+"),
    ],
};

/// Secondary Network Interface (DEV 2.8).
pub static SECONDARY_NETWORK_INTERFACE: DeviceTypeDef = DeviceTypeDef {
    id: 0x0019,
    name: "Secondary Network Interface",
    revision: 1,
    class: Class::Utility,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[
        s(0x0031, "M"),
        s(0x0035, "[Thread]"),
        s(0x0036, "[WiFi]"),
        s(0x0037, "[Ethernet]"),
    ],
    elements: &[],
};

/// Joint Fabric Administrator (DEV 2.9).
pub static JOINT_FABRIC_ADMINISTRATOR: DeviceTypeDef = DeviceTypeDef {
    id: 0x0130,
    name: "Joint Fabric Administrator",
    revision: 1,
    class: Class::Utility,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[s(0x0752, "M"), s(0x0753, "M")],
    elements: &[],
};

/// Mode Select (DEV 11.1).
pub static MODE_SELECT: DeviceTypeDef = DeviceTypeDef {
    id: 0x0027,
    name: "Mode Select",
    revision: 1,
    class: Class::Simple,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[s(0x0050, "M")],
    elements: &[],
};

/// Aggregator (DEV 11.2).
pub static AGGREGATOR: DeviceTypeDef = DeviceTypeDef {
    id: 0x000E,
    name: "Aggregator",
    revision: 2,
    class: Class::Simple,
    scope: Scope::Endpoint,
    superset_of: None,
    clusters: &[
        s(0x0025, "O"),
        s(0x0003, "O"),
        s(0x0751, "FabricSynchronization"),
    ],
    elements: &[],
};

// ----- Device Library 4, 5.1, 7 and 9.1: lighting, plugs, sensors and
// the thermostat ------------------------------------------------------

/// The clusters of an on/off or dimmable light or plug (DEV 4.1.5, 4.2.5,
/// 5.1.5), with Level Control's conformance.
const fn lighting_clusters(level: &'static str) -> [ClusterReq; 6] {
    [
        s(0x0003, "M"),
        s(0x0004, "M"),
        s(0x0006, "M"),
        s(0x0008, level),
        s(0x0062, "M"),
        c(0x0406, "O"),
    ]
}

/// The element requirements every light and the on/off plug share (DEV
/// 4.1.6, 4.2.6, 4.3.6, 4.4.6, 5.1.6).
const LIGHTING_ELEMENTS: [ElementReq; 8] = [
    command(0x0003, "TriggerEffect", "M"),
    feature(0x0006, "Lighting", "M"),
    feature(0x0008, "OnOff", "M"),
    feature(0x0008, "Lighting", "M"),
    limited(0x0008, "CurrentLevel", 1, 254),
    limited(0x0008, "MinLevel", 1, 1),
    limited(0x0008, "MaxLevel", 254, 254),
    command(0x0062, "CopyScene", "M"),
];

static ON_OFF_LIGHTING_CLUSTERS: [ClusterReq; 6] = lighting_clusters("O");
static DIMMABLE_CLUSTERS: [ClusterReq; 6] = lighting_clusters("M");
static COLOR_CLUSTERS: [ClusterReq; 7] = {
    let l = lighting_clusters("M");
    [l[0], l[1], l[2], l[3], l[4], s(0x0300, "M"), l[5]]
};
static COLOR_TEMPERATURE_ELEMENTS: [ElementReq; 10] = {
    let l = LIGHTING_ELEMENTS;
    [
        l[0],
        l[1],
        l[2],
        l[3],
        l[4],
        l[5],
        l[6],
        l[7],
        feature(0x0300, "ColorTemperature", "M"),
        attribute(0x0300, "RemainingTime", "M"),
    ]
};
static EXTENDED_COLOR_ELEMENTS: [ElementReq; 14] = {
    let l = LIGHTING_ELEMENTS;
    [
        l[0],
        l[1],
        l[2],
        l[3],
        l[4],
        l[5],
        l[6],
        l[7],
        feature(0x0300, "HueSaturation", "O"),
        feature(0x0300, "EnhancedHue", "O"),
        feature(0x0300, "ColorLoop", "O"),
        feature(0x0300, "XY", "M"),
        feature(0x0300, "ColorTemperature", "M"),
        attribute(0x0300, "RemainingTime", "M"),
    ]
};

const fn simple(
    id: u32,
    name: &'static str,
    revision: u16,
    superset_of: Option<u32>,
    clusters: &'static [ClusterReq],
    elements: &'static [ElementReq],
) -> DeviceTypeDef {
    DeviceTypeDef {
        id,
        name,
        revision,
        class: Class::Simple,
        scope: Scope::Endpoint,
        superset_of,
        clusters,
        elements,
    }
}

/// On/Off Light (DEV 4.1).
pub static ON_OFF_LIGHT: DeviceTypeDef = simple(
    0x0100,
    "On/Off Light",
    4,
    None,
    &ON_OFF_LIGHTING_CLUSTERS,
    &LIGHTING_ELEMENTS,
);

/// Dimmable Light (DEV 4.2).
pub static DIMMABLE_LIGHT: DeviceTypeDef = simple(
    0x0101,
    "Dimmable Light",
    4,
    Some(0x0100),
    &DIMMABLE_CLUSTERS,
    &LIGHTING_ELEMENTS,
);

/// Color Temperature Light (DEV 4.3).
pub static COLOR_TEMPERATURE_LIGHT: DeviceTypeDef = simple(
    0x010C,
    "Color Temperature Light",
    5,
    Some(0x0101),
    &COLOR_CLUSTERS,
    &COLOR_TEMPERATURE_ELEMENTS,
);

/// Extended Color Light (DEV 4.4).
pub static EXTENDED_COLOR_LIGHT: DeviceTypeDef = simple(
    0x010D,
    "Extended Color Light",
    5,
    Some(0x010C),
    &COLOR_CLUSTERS,
    &EXTENDED_COLOR_ELEMENTS,
);

/// On/Off Plug-in Unit (DEV 5.1).
pub static ON_OFF_PLUG_IN_UNIT: DeviceTypeDef = simple(
    0x010A,
    "On/Off Plug-in Unit",
    5,
    None,
    &ON_OFF_LIGHTING_CLUSTERS,
    &LIGHTING_ELEMENTS,
);

/// Dimmable Plug-In Unit (DEV 5.2).
pub static DIMMABLE_PLUG_IN_UNIT: DeviceTypeDef = simple(
    0x010B,
    "Dimmable Plug-In Unit",
    6,
    None,
    &DIMMABLE_CLUSTERS,
    &LIGHTING_ELEMENTS,
);

/// Meter Reference Point (DEV 14.6). Its parts (DEV 14.6.6) are checked
/// apart ([`check_parts`]), as is the Time Synchronization cluster its
/// condition requirement puts on the root node (DEV 14.6.4).
pub static METER_REFERENCE_POINT: DeviceTypeDef = simple(
    0x0512,
    "Meter Reference Point",
    1,
    None,
    &[s(0x0003, "M")],
    &[],
);

/// The clusters of an Electrical Energy Tariff (DEV 14.7.4).
const TARIFF_CLUSTERS: [ClusterReq; 3] = [
    s(0x0095, "[ActiveTariff].a+"),
    s(0x00A0, "O"),
    s(0x0700, "O.a+"),
];

/// Electrical Energy Tariff (DEV 14.7). Its semantic tags (DEV 14.7.6)
/// are checked apart.
pub static ELECTRICAL_ENERGY_TARIFF: DeviceTypeDef = simple(
    0x0513,
    "Electrical Energy Tariff",
    1,
    None,
    &TARIFF_CLUSTERS,
    &[feature(0x001D, "TagList", "M")],
);

/// Electrical Meter (DEV 14.8), a superset of the Electrical Energy
/// Tariff. Commodity Metering is provisional here (P). Its Electrical
/// Sensor (DEV 14.8.3) is checked apart ([`check_parts`]).
pub static ELECTRICAL_METER: DeviceTypeDef = simple(
    0x0514,
    "Electrical Meter",
    1,
    Some(0x0513),
    &[
        TARIFF_CLUSTERS[0],
        TARIFF_CLUSTERS[1],
        TARIFF_CLUSTERS[2],
        s(0x0B07, "P, M"),
        s(0x0090, "M"),
        s(0x0091, "M"),
    ],
    &[feature(0x001D, "TagList", "M")],
);

/// Electrical Utility Meter (DEV 14.9), a superset of the Meter Reference
/// Point.
pub static ELECTRICAL_UTILITY_METER: DeviceTypeDef = simple(
    0x0511,
    "Electrical Utility Meter",
    1,
    Some(0x0512),
    &[s(0x0003, "M"), s(0x0B06, "M")],
    &[],
);

/// Water Valve (DEV 5.6).
pub static WATER_VALVE: DeviceTypeDef = simple(
    0x0042,
    "Water Valve",
    1,
    None,
    &[
        s(0x0003, "M"),
        s(0x0081, "M"),
        s(0x0404, "O"),
        c(0x0404, "O"),
    ],
    &[],
);

/// Generic Switch (DEV 6.6).
pub static GENERIC_SWITCH: DeviceTypeDef = simple(
    0x000F,
    "Generic Switch",
    3,
    None,
    &[s(0x0003, "M"), s(0x003B, "M")],
    &[],
);

/// Contact Sensor (DEV 7.1).
pub static CONTACT_SENSOR: DeviceTypeDef = simple(
    0x0015,
    "Contact Sensor",
    2,
    None,
    &[s(0x0003, "M"), s(0x0045, "M"), s(0x0080, "O")],
    &[],
);

/// Light Sensor (DEV 7.2).
pub static LIGHT_SENSOR: DeviceTypeDef = simple(
    0x0106,
    "Light Sensor",
    4,
    None,
    &[s(0x0003, "M"), s(0x0400, "M")],
    &[],
);

/// Occupancy Sensor (DEV 7.3).
pub static OCCUPANCY_SENSOR: DeviceTypeDef = simple(
    0x0107,
    "Occupancy Sensor",
    4,
    None,
    &[s(0x0003, "M"), s(0x0080, "O"), s(0x0406, "M")],
    &[],
);

/// Temperature Sensor (DEV 7.4).
pub static TEMPERATURE_SENSOR: DeviceTypeDef = simple(
    0x0302,
    "Temperature Sensor",
    3,
    None,
    &[s(0x0402, "M"), s(0x0003, "M"), s(0x0204, "O")],
    &[attribute(0x0204, "KeypadLockout", "O")],
);

/// Pressure Sensor (DEV 7.5).
pub static PRESSURE_SENSOR: DeviceTypeDef = simple(
    0x0305,
    "Pressure Sensor",
    3,
    None,
    &[s(0x0003, "M"), s(0x0403, "M")],
    &[],
);

/// Flow Sensor (DEV 7.6).
pub static FLOW_SENSOR: DeviceTypeDef = simple(
    0x0306,
    "Flow Sensor",
    3,
    None,
    &[s(0x0003, "M"), s(0x0404, "M")],
    &[],
);

/// Humidity Sensor (DEV 7.7).
pub static HUMIDITY_SENSOR: DeviceTypeDef = simple(
    0x0307,
    "Humidity Sensor",
    3,
    None,
    &[s(0x0003, "M"), s(0x0405, "M")],
    &[],
);

/// On/Off Sensor (DEV 7.8).
pub static ON_OFF_SENSOR: DeviceTypeDef = simple(
    0x0850,
    "On/Off Sensor",
    4,
    None,
    &[
        s(0x0003, "M"),
        c(0x0003, "M"),
        c(0x0004, "O"),
        c(0x0006, "M"),
        c(0x0008, "O"),
        c(0x0062, "O"),
        c(0x0300, "O"),
    ],
    &[],
);

/// Water Freeze Detector (DEV 7.11).
pub static WATER_FREEZE_DETECTOR: DeviceTypeDef = simple(
    0x0041,
    "Water Freeze Detector",
    2,
    None,
    &[s(0x0003, "M"), s(0x0045, "M"), s(0x0080, "O")],
    &[
        event(0x0045, "StateChange", "M"),
        feature(0x0045, "ChangeEvent", "Rev >= v2"),
    ],
);

/// Water Leak Detector (DEV 7.12).
pub static WATER_LEAK_DETECTOR: DeviceTypeDef = simple(
    0x0043,
    "Water Leak Detector",
    2,
    None,
    &[s(0x0003, "M"), s(0x0045, "M"), s(0x0080, "O")],
    &[
        event(0x0045, "StateChange", "M"),
        feature(0x0045, "ChangeEvent", "Rev >= v2"),
    ],
);

/// Rain Sensor (DEV 7.13).
pub static RAIN_SENSOR: DeviceTypeDef = simple(
    0x0044,
    "Rain Sensor",
    2,
    None,
    &[s(0x0003, "M"), s(0x0045, "M"), s(0x0080, "O")],
    &[
        event(0x0045, "StateChange", "M"),
        feature(0x0045, "ChangeEvent", "Rev >= v2"),
    ],
);

/// Smoke CO Alarm (DEV 7.9). It needs a Power Source device type on some
/// endpoint of the node (DEV 7.9.4), which [`check`] enforces.
pub static SMOKE_CO_ALARM: DeviceTypeDef = simple(
    0x0076,
    "Smoke CO Alarm",
    2,
    None,
    &[
        s(0x0003, "M"),
        s(0x0004, "O"),
        s(0x005C, "M"),
        s(0x0405, "O"),
        s(0x0402, "O"),
        s(0x040C, "O"),
    ],
    &[],
);

/// Device types that need another device type on some endpoint of the
/// node (Device Type Requirements of the Device Library): the device type
/// and the one it needs.
static NEEDS_DEVICE_TYPE: [(u32, u32); 1] = [(0x0076, 0x0011)];

/// Soil Sensor (DEV 7.14).
pub static SOIL_SENSOR: DeviceTypeDef = simple(
    0x0045,
    "Soil Sensor",
    1,
    None,
    &[s(0x0003, "M"), s(0x0402, "O"), s(0x0430, "M")],
    &[],
);

/// Window Covering (DEV 8.3). Closure Control and Closure Dimension are
/// disallowed beside it (X), which the tables leave to those clusters.
pub static WINDOW_COVERING: DeviceTypeDef = simple(
    0x0202,
    "Window Covering",
    7,
    None,
    &[
        s(0x0003, "M"),
        s(0x0004, "Active, O"),
        s(0x0102, "M"),
        s(0x0104, "X"),
        s(0x0105, "X"),
    ],
    &[],
);

/// Closure (DEV 8.5). Window Covering and Closure Dimension are
/// disallowed beside it (X); one tag of the Closure namespace and none of
/// the Closure Panel namespace (DEV 8.5.6) are checked apart.
pub static CLOSURE: DeviceTypeDef = simple(
    0x0230,
    "Closure",
    1,
    None,
    &[
        s(0x0003, "M"),
        s(0x0102, "X"),
        s(0x0104, "M"),
        s(0x0105, "X"),
    ],
    &[feature(0x001D, "TagList", "M")],
);

/// Closure Panel (DEV 8.6): only a part of a Closure, which is checked
/// apart, as are its tags (DEV 8.6.4).
pub static CLOSURE_PANEL: DeviceTypeDef = simple(
    0x0231,
    "Closure Panel",
    1,
    None,
    &[s(0x0102, "X"), s(0x0104, "X"), s(0x0105, "M")],
    &[feature(0x001D, "TagList", "M")],
);

/// Closure Controller (DEV 8.7).
pub static CLOSURE_CONTROLLER: DeviceTypeDef = simple(
    0x023E,
    "Closure Controller",
    2,
    None,
    &[c(0x0003, "O"), c(0x0104, "M"), c(0x0105, "O")],
    &[],
);

/// Thermostat (DEV 9.1).
pub static THERMOSTAT: DeviceTypeDef = simple(
    0x0301,
    "Thermostat",
    7,
    None,
    &[
        s(0x0003, "M"),
        s(0x0004, "Active"),
        s(0x009B, "O"),
        s(0x0201, "M"),
        c(0x0202, "O"),
        s(0x0204, "O"),
        c(0x0402, "O"),
        c(0x0405, "O"),
        c(0x0406, "O"),
        c(0x0431, "P, [Rev >= v6]"),
    ],
    &[],
);

/// Pump (DEV 5.5).
pub static PUMP: DeviceTypeDef = simple(
    0x0303,
    "Pump",
    4,
    None,
    &[
        s(0x0003, "M"),
        s(0x0004, "O"),
        s(0x0006, "M"),
        s(0x0008, "O"),
        s(0x0062, "O"),
        s(0x0200, "M"),
        s(0x0402, "O"),
        c(0x0402, "O"),
        s(0x0403, "O"),
        c(0x0403, "O"),
        s(0x0404, "O"),
        c(0x0404, "O"),
        c(0x0406, "O"),
    ],
    &[],
);

/// Pump Controller (DEV 6.5): a client of a pump's clusters.
pub static PUMP_CONTROLLER: DeviceTypeDef = simple(
    0x0304,
    "Pump Controller",
    5,
    None,
    &[
        s(0x0003, "M"),
        c(0x0003, "O"),
        c(0x0004, "O"),
        c(0x0006, "M"),
        c(0x0008, "O"),
        c(0x0062, "O"),
        c(0x0200, "M"),
        c(0x0402, "O"),
        c(0x0403, "O"),
        c(0x0404, "O"),
    ],
    &[],
);

/// Door Lock (DEV 8.1).
pub static DOOR_LOCK: DeviceTypeDef = simple(
    0x000A,
    "Door Lock",
    4,
    None,
    &[
        s(0x0003, "M"),
        s(0x0004, "X"),
        s(0x0062, "X"),
        s(0x0101, "M"),
    ],
    &[],
);

/// Door Lock Controller (DEV 8.2).
pub static DOOR_LOCK_CONTROLLER: DeviceTypeDef = simple(
    0x000B,
    "Door Lock Controller",
    4,
    None,
    &[c(0x0004, "O"), c(0x0062, "O"), c(0x0101, "M")],
    &[],
);

/// EVSE (DEV 14.1). Its composition (DEV 14.1.6) is checked apart, by
/// [`check_composition`]: the Energy EVSE Mode cluster is another
/// cluster's to serve.
pub static EVSE: DeviceTypeDef = simple(
    0x050C,
    "Energy EVSE",
    2,
    None,
    &[
        s(0x0003, "O"),
        s(0x0099, "M"),
        s(0x009D, "M"),
        s(0x0402, "O"),
    ],
    &[],
);

/// Water Heater (DEV 14.2). Its composition (DEV 14.2.7) is checked
/// apart, by [`check_composition`].
pub static WATER_HEATER: DeviceTypeDef = simple(
    0x050F,
    "Water Heater",
    1,
    None,
    &[
        s(0x0003, "O"),
        s(0x0094, "M"),
        s(0x009E, "M"),
        s(0x0201, "M"),
    ],
    &[feature(0x0201, "Heating", "M")],
);

// ----- Device Library 13: appliances ---------------------------------

/// The element requirements of the laundry washer and dryer (DEV 13.1.6,
/// 13.6.6): DeadFrontBehavior, the mode without OnOff or StartUpMode, and
/// OperationCompletion.
static LAUNDRY_ELEMENTS: [ElementReq; 4] = [
    feature(0x0006, "DeadFrontBehavior", "M"),
    feature(0x0051, "OnOff", "X"),
    attribute(0x0051, "StartUpMode", "X"),
    event(0x0060, "OperationCompletion", "M"),
];

/// Laundry Washer (DEV 13.1).
pub static LAUNDRY_WASHER: DeviceTypeDef = simple(
    0x0073,
    "Laundry Washer",
    2,
    None,
    &[
        s(0x0003, "O"),
        s(0x0006, "O"),
        s(0x0051, "O"),
        s(0x0053, "O"),
        s(0x0056, "O"),
        s(0x0060, "M"),
    ],
    &LAUNDRY_ELEMENTS,
);

/// Refrigerator (DEV 13.2): made of Temperature Controlled Cabinets,
/// which [`check_composition`] checks.
pub static REFRIGERATOR: DeviceTypeDef = simple(
    0x0070,
    "Refrigerator",
    3,
    None,
    &[
        s(0x0003, "O"),
        s(0x0052, "O"),
        s(0x0057, "O"),
        s(0x0072, "[Rev >= v3]"),
    ],
    &[
        feature(0x0052, "OnOff", "X"),
        attribute(0x0052, "StartUpMode", "X"),
    ],
);

/// Temperature Controlled Cabinet (DEV 13.4), with the Cooler and Heater
/// conditions; at most one of them, and its place in another device
/// type, are checked apart.
pub static TEMPERATURE_CONTROLLED_CABINET: DeviceTypeDef = simple(
    0x0071,
    "Temperature Controlled Cabinet",
    6,
    None,
    &[
        s(0x0056, "M"),
        s(0x0402, "O"),
        s(0x0052, "[Cooler]"),
        s(0x0049, "[Heater]"),
        s(0x0048, "[Heater]"),
        s(0x0064, "P, O"),
    ],
    &[
        attribute(0x0052, "StartUpMode", "X"),
        feature(0x0052, "OnOff", "X"),
        attribute(0x0049, "StartUpMode", "X"),
        feature(0x0049, "OnOff", "X"),
        command(0x0048, "Pause", "X"),
        command(0x0048, "Resume", "X"),
        event(0x0048, "OperationCompletion", "M"),
        feature(0x0056, "TemperatureNumber", "M"),
        feature(0x0056, "TemperatureLevel", "X"),
    ],
);

/// Dishwasher (DEV 13.5).
pub static DISHWASHER: DeviceTypeDef = simple(
    0x0075,
    "Dishwasher",
    2,
    None,
    &[
        s(0x0003, "O"),
        s(0x0006, "O"),
        s(0x0056, "O"),
        s(0x0059, "O"),
        s(0x005D, "O"),
        s(0x0060, "M"),
    ],
    &[
        feature(0x0006, "DeadFrontBehavior", "M"),
        attribute(0x0059, "StartUpMode", "X"),
        feature(0x0059, "OnOff", "X"),
        event(0x0060, "OperationCompletion", "M"),
    ],
);

/// Laundry Dryer (DEV 13.6).
pub static LAUNDRY_DRYER: DeviceTypeDef = simple(
    0x007C,
    "Laundry Dryer",
    2,
    None,
    &[
        s(0x0003, "O"),
        s(0x0051, "O"),
        s(0x0006, "O"),
        s(0x004A, "O"),
        s(0x0056, "O"),
        s(0x0060, "M"),
    ],
    &LAUNDRY_ELEMENTS,
);

/// Cook Surface (DEV 13.7): only a part of another device type, which is
/// checked apart.
pub static COOK_SURFACE: DeviceTypeDef = simple(
    0x0077,
    "Cook Surface",
    2,
    None,
    &[s(0x0006, "O"), s(0x0056, "O.a+"), s(0x0402, "O.a+")],
    &[
        feature(0x0006, "OffOnly", "M"),
        feature(0x0056, "TemperatureLevel", "M"),
        feature(0x0056, "TemperatureNumber", "X"),
    ],
);

/// Cooktop (DEV 13.8).
pub static COOKTOP: DeviceTypeDef = simple(
    0x0078,
    "Cooktop",
    1,
    None,
    &[s(0x0003, "O"), s(0x0006, "M")],
    &[feature(0x0006, "OffOnly", "M")],
);

/// Oven (DEV 13.9): made of Temperature Controlled Cabinets and at most
/// one Cooktop, which [`check`] and [`check_composition`] check.
pub static OVEN: DeviceTypeDef = simple(0x007B, "Oven", 2, None, &[s(0x0003, "O")], &[]);

/// Extractor Hood (DEV 13.10).
pub static EXTRACTOR_HOOD: DeviceTypeDef = simple(
    0x007A,
    "Extractor Hood",
    1,
    None,
    &[
        s(0x0003, "O"),
        s(0x0071, "O"),
        s(0x0072, "O"),
        s(0x0202, "M"),
    ],
    &[
        feature(0x0202, "Rocking", "X"),
        feature(0x0202, "Wind", "X"),
        feature(0x0202, "AirflowDirection", "X"),
    ],
);

/// Microwave Oven (DEV 13.11).
pub static MICROWAVE_OVEN: DeviceTypeDef = simple(
    0x0079,
    "Microwave Oven",
    2,
    None,
    &[
        s(0x0003, "O"),
        s(0x0060, "M"),
        s(0x0202, "O"),
        s(0x005E, "M"),
        s(0x005F, "M"),
    ],
    &[
        attribute(0x0060, "CountdownTime", "M"),
        event(0x0060, "OperationCompletion", "M"),
        feature(0x0202, "Wind", "X"),
        feature(0x0202, "AirflowDirection", "X"),
    ],
);

/// Air Purifier (DEV 9.3).
pub static AIR_PURIFIER: DeviceTypeDef = simple(
    0x002D,
    "Air Purifier",
    3,
    None,
    &[
        s(0x0003, "M"),
        s(0x0004, "O"),
        s(0x0006, "O"),
        s(0x0071, "O"),
        s(0x0072, "O"),
        s(0x0202, "M"),
    ],
    &[],
);

/// Room Air Conditioner (DEV 13.3): its On/Off cluster has a dead front,
/// and its Thermostat User Interface Configuration may leave KeypadLockout
/// out (see [`RELAXABLE`]).
pub static ROOM_AIR_CONDITIONER: DeviceTypeDef = simple(
    0x0072,
    "Room Air Conditioner",
    4,
    None,
    &[
        s(0x0003, "M"),
        s(0x0004, "O"),
        s(0x0006, "M"),
        s(0x0062, "O"),
        s(0x0071, "O"),
        s(0x0072, "O"),
        s(0x0201, "M"),
        s(0x0202, "O"),
        s(0x0204, "O"),
        s(0x0402, "O"),
        s(0x0405, "O"),
    ],
    &[
        feature(0x0006, "DeadFrontBehavior", "M"),
        attribute(0x0204, "KeypadLockout", "O"),
    ],
);

/// Every device type the tables hold.
pub static ALL: [&DeviceTypeDef; 61] = [
    &ROOT_NODE,
    &POWER_SOURCE,
    &OTA_REQUESTOR,
    &OTA_PROVIDER,
    &BRIDGED_NODE,
    &ELECTRICAL_SENSOR,
    &DEVICE_ENERGY_MANAGEMENT,
    &SECONDARY_NETWORK_INTERFACE,
    &JOINT_FABRIC_ADMINISTRATOR,
    &MODE_SELECT,
    &AGGREGATOR,
    &ON_OFF_LIGHT,
    &DIMMABLE_LIGHT,
    &COLOR_TEMPERATURE_LIGHT,
    &EXTENDED_COLOR_LIGHT,
    &ON_OFF_PLUG_IN_UNIT,
    &DIMMABLE_PLUG_IN_UNIT,
    &GENERIC_SWITCH,
    &CONTACT_SENSOR,
    &LIGHT_SENSOR,
    &OCCUPANCY_SENSOR,
    &TEMPERATURE_SENSOR,
    &PRESSURE_SENSOR,
    &FLOW_SENSOR,
    &HUMIDITY_SENSOR,
    &ON_OFF_SENSOR,
    &WATER_FREEZE_DETECTOR,
    &WATER_LEAK_DETECTOR,
    &RAIN_SENSOR,
    &SOIL_SENSOR,
    &WINDOW_COVERING,
    &CLOSURE,
    &CLOSURE_PANEL,
    &CLOSURE_CONTROLLER,
    &THERMOSTAT,
    &FAN,
    &AIR_QUALITY_SENSOR,
    &SMOKE_CO_ALARM,
    &PUMP,
    &PUMP_CONTROLLER,
    &WATER_VALVE,
    &DOOR_LOCK,
    &DOOR_LOCK_CONTROLLER,
    &AIR_PURIFIER,
    &ROOM_AIR_CONDITIONER,
    &LAUNDRY_WASHER,
    &REFRIGERATOR,
    &TEMPERATURE_CONTROLLED_CABINET,
    &DISHWASHER,
    &LAUNDRY_DRYER,
    &COOK_SURFACE,
    &COOKTOP,
    &OVEN,
    &EXTRACTOR_HOOD,
    &MICROWAVE_OVEN,
    &EVSE,
    &WATER_HEATER,
    &METER_REFERENCE_POINT,
    &ELECTRICAL_ENERGY_TARIFF,
    &ELECTRICAL_METER,
    &ELECTRICAL_UTILITY_METER,
];

/// The definition of a device type.
pub fn lookup(id: u32) -> Option<&'static DeviceTypeDef> {
    ALL.iter().copied().find(|d| d.id == id)
}

/// Whether a device type is an application device type (Simple or
/// Composed). A device type the tables do not hold is taken as one: every
/// type outside Device Library chapters 1 and 2 is.
pub fn is_application(id: u32) -> bool {
    lookup(id).is_none_or(|d| matches!(d.class, Class::Simple | Class::Composed))
}

/// What breaks an endpoint's device type conformance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// The DeviceTypeList is empty (CORE-9.5.6.1-002).
    NoDeviceType,
    /// A device type ID that is not a valid identifier: an invalid
    /// prefix, or a suffix above 0xBFFF (Core 7.21.2.2).
    DeviceTypeId(u32),
    /// A server or client cluster ID that is not a valid identifier: an
    /// invalid prefix, a standard one above 0x7FFF, or a manufacturer's
    /// outside 0xFC00 to 0xFFFE (Core 7.21.2.2).
    ClusterId(u32),
    /// A revision of 0, or above the latest one (CORE-9.5.5.1).
    Revision {
        /// Device type.
        device_type: u32,
        /// The revision listed.
        revision: u16,
    },
    /// A device type of Endpoint scope beside the Root Node (DEV 2.1).
    EndpointScopeOnRoot(u32),
    /// A mandatory cluster is missing.
    Cluster {
        /// Device type (0 for the Base Device Type).
        device_type: u32,
        /// Cluster ID.
        cluster: u32,
        /// Server or client.
        server: bool,
    },
    /// A cluster the device type disallows here.
    DisallowedCluster {
        /// Device type.
        device_type: u32,
        /// Cluster ID.
        cluster: u32,
        /// Server or client.
        server: bool,
    },
    /// Too few clusters of a choice set.
    ClusterChoice {
        /// Device type.
        device_type: u32,
        /// The set.
        set: char,
    },
    /// A mandatory element is missing.
    Element {
        /// Device type (0 for the Base Device Type).
        device_type: u32,
        /// Cluster ID.
        cluster: u32,
        /// Element name.
        name: &'static str,
    },
    /// An attribute's values go beyond what the device type allows, or
    /// the instance does not say what they are.
    Constraint {
        /// Device type.
        device_type: u32,
        /// Cluster ID.
        cluster: u32,
        /// Attribute name.
        name: &'static str,
    },
    /// The Primary Device Type is a subset of a device type the same
    /// endpoint lists (Core 9.2.12.3, 7.16.5).
    PrimaryIsSubset {
        /// The Primary Device Type.
        primary: u32,
        /// Its superset on the endpoint.
        superset: u32,
    },
    /// A tag of a namespace restricted to a domain the endpoint's device
    /// types are not in (Standard Namespaces 1).
    TagOutOfDomain {
        /// Namespace.
        namespace: u8,
        /// Tag.
        tag: u8,
    },
    /// A tag whose Label is missing or not as its namespace requires.
    TagLabel {
        /// Namespace.
        namespace: u8,
        /// Tag.
        tag: u8,
    },
    /// A Power Source tag on an endpoint whose Power Source cluster lacks
    /// the feature it requires (Standard Namespaces 14).
    TagFeature {
        /// Tag.
        tag: u8,
        /// The feature, by code.
        feature: &'static str,
    },
    /// A device type needs another on some endpoint of the node, and no
    /// endpoint has it.
    DeviceType {
        /// Device type.
        device_type: u32,
        /// The device type it needs.
        needs: u32,
    },
    /// Not exactly the number of tags of a standard namespace the device
    /// type requires: one to name what it is, or none (DEV 8.5.6, 8.6.4).
    NamespaceTags {
        /// Device type.
        device_type: u32,
        /// Namespace.
        namespace: u8,
    },
    /// A device type that exists only as a part of another, on an
    /// endpoint whose parent does not list that other (DEV 8.6).
    Parent {
        /// Device type.
        device_type: u32,
        /// The device type the parent is to list.
        parent: u32,
    },
    /// An element the device type disallows (X) is there.
    DisallowedElement {
        /// Device type.
        device_type: u32,
        /// Cluster ID.
        cluster: u32,
        /// Element name.
        name: &'static str,
    },
    /// More than one of the conditions a device type makes exclusive
    /// (DEV 13.4.3).
    ExclusiveConditions {
        /// Device type.
        device_type: u32,
    },
    /// A device type that exists only as a part of another, on an
    /// endpoint with no parent listing an application device type (DEV
    /// 13.4, 13.7).
    NotComposed {
        /// Device type.
        device_type: u32,
    },
    /// Too few or too many endpoints of a device type below one that is
    /// made of them (DEV 13.2.5, 13.2.6, 13.9.5, 13.9.6).
    PartCount {
        /// The device type made of them.
        device_type: u32,
        /// The device type of the parts.
        part: u32,
        /// The condition the parts are counted with, if any.
        condition: Option<&'static str>,
    },
    /// One of several parts of the same device type without a semantic
    /// tag of the namespaces the containing device type requires (DEV
    /// 13.2.6, 13.8.4, 13.9.6).
    PartTag {
        /// The device type made of them.
        device_type: u32,
        /// The device type of the parts.
        part: u32,
    },
    /// Too few elements of a choice set.
    ElementChoice {
        /// Device type.
        device_type: u32,
        /// Cluster ID.
        cluster: u32,
        /// The set.
        set: char,
    },
    /// A semantic tag the device type requires is missing.
    Tag {
        /// Device type.
        device_type: u32,
        /// Namespace.
        namespace: u8,
        /// Tag.
        tag: u8,
    },
    /// A composed device type lacks the parts it needs: none of these
    /// device types on the endpoint or below it.
    Parts {
        /// Device type.
        device_type: u32,
        /// The device types, any of which would do.
        any_of: &'static [u32],
    },
}

/// The conditions in force for an endpoint, and the revision of the
/// device type being checked, which a Rev term in its tables names
/// (Core 7.3.9.3).
struct Conditions<'a>(&'a BTreeSet<String>, u16);

impl Context for Conditions<'_> {
    fn feature(&self, name: &str) -> Option<bool> {
        Some(self.0.contains(name))
    }
    fn element(&self, _name: &str) -> bool {
        false
    }
    fn value(&self, _name: &str) -> Option<Value> {
        None
    }
    fn revision(&self) -> u16 {
        self.1
    }
}

fn status(conformance: &str, conds: &BTreeSet<String>, revision: u16) -> Status {
    Conformance::parse(conformance)
        .ok()
        .and_then(|c| c.evaluate(&Conditions(conds, revision)))
        .unwrap_or(Status::Disallowed)
}

/// The node-wide conditions of a data model (DEV 1.1.3, 2.1.3), from the
/// node's own `protocols` (such as Ethernet, IP, UDP, IPv6) and what its
/// endpoints hold.
pub fn node_conditions(model: &DataModel, protocols: &[&str]) -> BTreeSet<String> {
    let mut c: BTreeSet<String> = protocols.iter().map(|p| p.to_string()).collect();
    let anywhere = |cl: u32| {
        model
            .endpoints
            .values()
            .any(|e| e.clusters.contains_key(&cl))
    };
    // DEV 2.1.3: a Groups server anywhere needs the Listener; a Binding
    // server anywhere needs the Sender.
    if anywhere(0x0004) {
        c.insert("GroupcastListenerCond".into());
    }
    if anywhere(0x001E) {
        c.insert("GroupcastSenderCond".into());
    }
    c
}

/// The conditions in force for endpoint `number` of `model` (DEV 1.1.5,
/// 1.1.6), given the node-wide ones.
pub fn endpoint_conditions(
    model: &DataModel,
    number: u16,
    e: &Endpoint,
    node: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut c = node.clone();
    c.extend(e.conditions.iter().cloned());
    for &(t, _) in &e.device_types {
        match lookup(t).map(|d| d.class) {
            Some(Class::Node) => c.insert("Node".into()),
            Some(Class::Simple) => c.insert("Simple".into()),
            Some(Class::Composed) => c.insert("Composed".into()),
            Some(Class::Utility) => false,
            // An application device type of a later segment.
            None => c.insert("App".into()),
        };
    }
    // DEV 2.7.3: a Device Energy Management cluster that takes requests
    // to adjust (PA, STA, PAU, FA or CON) makes the ESA controllable.
    if e.clusters.get(&0x0098).is_some_and(|cl| {
        ["PA", "STA", "PAU", "FA", "CON"]
            .iter()
            .any(|f| cl.instance.feature(f))
    }) {
        c.insert("ControllableESA".into());
    }
    if c.contains("Simple") || c.contains("Composed") {
        c.insert("App".into());
    }
    // 1.1.6: a client or server application cluster on the endpoint.
    if !e.client_clusters.is_empty() {
        c.insert("Client".into());
    }
    if e.clusters
        .values()
        .any(|cl| cl.instance.def.classification == Classification::Application)
    {
        c.insert("Server".into());
    }
    // 1.1.6.1, Core 9.2.9: a sibling shares an application device type.
    let apps = |x: &Endpoint| -> BTreeSet<u32> {
        x.device_types
            .iter()
            .map(|&(t, _)| t)
            .filter(|&t| is_application(t))
            .collect()
    };
    let mine = apps(e);
    // Core 9.2.9: a device type may define its own way of disambiguating;
    // the Aggregator's for the bridged devices below it is their NodeLabel
    // (DEV 11.2.6), so the TagList that Duplicate brings is not needed
    // there.
    let aggregated = e.clusters.contains_key(&0x0039)
        && model
            .endpoints
            .get(&e.parent)
            .is_some_and(|p| p.device_types.iter().any(|&(t, _)| t == AGGREGATOR.id));
    if !mine.is_empty()
        && !aggregated
        && model
            .endpoints
            .iter()
            .filter(|&(&n, x)| n != number && n != 0 && x.parent == e.parent)
            .any(|(_, x)| !apps(x).is_disjoint(&mine))
    {
        c.insert("Duplicate".into());
    }
    c
}

fn has_element(e: &Endpoint, r: &ElementReq) -> bool {
    let Some(cl) = e.clusters.get(&r.cluster) else {
        return true;
    };
    let i = &cl.instance;
    let d = i.def;
    match r.element {
        Element::Feature => d
            .features
            .iter()
            .find(|f| f.name == r.name || f.code == r.name)
            .is_some_and(|f| i.feature_map >> f.bit & 1 == 1),
        Element::Attribute => d
            .attributes
            .iter()
            .find(|a| a.name == r.name)
            .is_some_and(|a| i.attributes.contains(&a.id)),
        Element::Command => d
            .commands
            .iter()
            .find(|c| c.name == r.name)
            .is_some_and(|c| i.accepted_commands.contains(&c.id)),
        Element::Event => d
            .events
            .iter()
            .find(|v| v.name == r.name)
            .is_some_and(|v| i.events.contains(&v.id)),
    }
}

/// The values an attribute of a cluster instance can take: its Fixed
/// value, or for an attribute its cluster bounds by two Fixed ones, those
/// (CurrentLevel by MinLevel and MaxLevel, App 1.6.6.2).
fn range(i: &ClusterInstance, name: &str) -> Option<(i128, i128)> {
    let fixed = |n: &str| match i.fixed_values.get(n) {
        Some(Value::Number(v)) => Some(*v),
        _ => None,
    };
    if let Some(v) = fixed(name) {
        return Some((v, v));
    }
    match (i.def.id, name) {
        (0x0008, "CurrentLevel") => Some((fixed("MinLevel")?, fixed("MaxLevel")?)),
        _ => None,
    }
}

fn within(e: &Endpoint, r: &ElementReq) -> bool {
    let (Some(cl), Some((lo, hi))) = (e.clusters.get(&r.cluster), r.constraint) else {
        return true;
    };
    let i = &cl.instance;
    let present = i
        .def
        .attributes
        .iter()
        .find(|a| a.name == r.name)
        .is_some_and(|a| i.attributes.contains(&a.id));
    !present || range(i, r.name).is_some_and(|(a, b)| lo <= a && b <= hi)
}

fn has_cluster(e: &Endpoint, r: &ClusterReq) -> bool {
    if r.server {
        e.clusters.contains_key(&r.id)
    } else {
        e.client_clusters.contains(&r.id)
    }
}

/// Checks `e` against device type `d`, listed at `revision`.
fn check_def(
    d: &DeviceTypeDef,
    revision: u16,
    e: &Endpoint,
    conds: &BTreeSet<String>,
    out: &mut Vec<Violation>,
) {
    let mut sets: BTreeMap<char, (Choice, usize)> = BTreeMap::new();
    for r in d.clusters {
        match status(r.conformance, conds, revision) {
            Status::Mandatory if !has_cluster(e, r) => out.push(Violation::Cluster {
                device_type: d.id,
                cluster: r.id,
                server: r.server,
            }),
            Status::Optional(Some(ch)) => {
                sets.entry(ch.set).or_insert((ch, 0)).1 += usize::from(has_cluster(e, r));
            }
            // A cluster the device type disallows outright (X) SHALL NOT
            // be there (DEV 8.3.5, for one).
            Status::Disallowed if r.conformance.trim() == "X" && has_cluster(e, r) => {
                out.push(Violation::DisallowedCluster {
                    device_type: d.id,
                    cluster: r.id,
                    server: r.server,
                })
            }
            _ => {}
        }
    }
    for (set, (ch, n)) in sets {
        if !ch.satisfied_by(n) {
            out.push(Violation::ClusterChoice {
                device_type: d.id,
                set,
            });
        }
    }
    let mut sets: BTreeMap<(u32, char), (Choice, usize)> = BTreeMap::new();
    for r in d.elements {
        // An element requirement applies where the cluster is.
        if !e.clusters.contains_key(&r.cluster) {
            continue;
        }
        match status(r.conformance, conds, revision) {
            Status::Mandatory if !has_element(e, r) => out.push(Violation::Element {
                device_type: d.id,
                cluster: r.cluster,
                name: r.name,
            }),
            Status::Optional(Some(ch)) => {
                sets.entry((r.cluster, ch.set)).or_insert((ch, 0)).1 +=
                    usize::from(has_element(e, r));
            }
            // An element the device type disallows outright SHALL NOT be
            // there (DEV 13.4.5, 13.10.6, for some).
            Status::Disallowed if r.conformance.trim() == "X" && present(e, r) => {
                out.push(Violation::DisallowedElement {
                    device_type: d.id,
                    cluster: r.cluster,
                    name: r.name,
                })
            }
            _ => {}
        }
    }
    for r in d.elements {
        if !within(e, r) {
            out.push(Violation::Constraint {
                device_type: d.id,
                cluster: r.cluster,
                name: r.name,
            });
        }
    }
    for ((cluster, set), (ch, n)) in sets {
        if !ch.satisfied_by(n) {
            out.push(Violation::ElementChoice {
                device_type: d.id,
                cluster,
                set,
            });
        }
    }
}

/// Checks endpoint `number` (in `model` or about to join it) against the
/// Base Device Type and every device type it lists (CORE-9.5.6.1-003):
/// what breaks conformance, in table order.
pub fn check(
    model: &DataModel,
    number: u16,
    e: &Endpoint,
    node: &BTreeSet<String>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    if e.device_types.is_empty() {
        out.push(Violation::NoDeviceType);
    }
    use weft_im::model::mei::{IdKind, valid};
    for &(t, _) in &e.device_types {
        if !valid(IdKind::DeviceType, t) {
            out.push(Violation::DeviceTypeId(t));
        }
    }
    for &c in e.clusters.keys().chain(&e.client_clusters) {
        if !valid(IdKind::Cluster, c) {
            out.push(Violation::ClusterId(c));
        }
    }
    let conds = endpoint_conditions(model, number, e, node);
    check_def(&BASE, BASE.revision, e, &conds, &mut out);
    check_tags(e, &mut out);
    let root = e.device_types.iter().any(|&(t, _)| t == ROOT_NODE.id);
    for &(t, rev) in &e.device_types {
        let d = lookup(t);
        // DEV 2.1; CORE-7.16.3.2-002: an application device type has
        // Endpoint scope.
        if root && d.is_none_or(|d| d.scope == Scope::Endpoint) {
            out.push(Violation::EndpointScopeOnRoot(t));
        }
        if rev == 0 || d.is_some_and(|d| rev > d.revision) {
            out.push(Violation::Revision {
                device_type: t,
                revision: rev,
            });
        }
        if let Some(d) = d {
            check_def(d, rev, e, &conds, &mut out);
        }
        let lists = |x: &Endpoint, n: u32| x.device_types.iter().any(|&(d, _)| d == n);
        for &(_, needs) in NEEDS_DEVICE_TYPE.iter().filter(|(d, _)| *d == t) {
            if !lists(e, needs) && !model.endpoints.values().any(|x| lists(x, needs)) {
                out.push(Violation::DeviceType {
                    device_type: t,
                    needs,
                });
            }
        }
    }
    // DEV 8.1.4: a Door Lock makes ACLExtensionCond true, which the
    // Root Node answers with the Extension attribute of its Access
    // Control cluster.
    let acl_extension = model
        .endpoints
        .get(&0)
        .and_then(|r| r.clusters.get(&ACCESS_CONTROL))
        .map(|c| c.instance.has_attribute(ACL_EXTENSION));
    if e.device_types.iter().any(|&(t, _)| t == DOOR_LOCK.id) && acl_extension == Some(false) {
        out.push(Violation::Element {
            device_type: DOOR_LOCK.id,
            cluster: ACCESS_CONTROL,
            name: "Extension",
        });
    }
    check_closure(model, e, &mut out);
    check_relaxed(e, &mut out);
    check_appliance(model, number, e, &mut out);
    check_root_conditions(model, e, node, &mut out);
    check_required_tags(e, &conds, &mut out);
    out
}

/// Whether endpoint `e` lists device type `t`, or a superset of it.
fn is_a(e: &Endpoint, t: u32) -> bool {
    e.device_types
        .iter()
        .any(|&(d, _)| d == t || is_superset(d, t))
}

/// Conditions a device type makes true on the root node (Condition
/// Requirements of the Device Library): the device type and the
/// condition. A Meter Reference Point and an Electrical Utility Meter
/// need time synchronization (DEV 14.6.4, 14.9.4).
static ROOT_CONDITIONS: [(u32, &str); 2] = [(0x0512, "TimeSyncCond"), (0x0511, "TimeSyncCond")];

/// The Root Node's requirements under the conditions `e`'s device types
/// set on it: what the root endpoint lacks for them.
fn check_root_conditions(
    model: &DataModel,
    e: &Endpoint,
    node: &BTreeSet<String>,
    out: &mut Vec<Violation>,
) {
    let Some(root) = model.endpoints.get(&0) else {
        return;
    };
    let added: BTreeSet<String> = ROOT_CONDITIONS
        .iter()
        .filter(|(t, _)| is_a(e, *t))
        .map(|(_, c)| c.to_string())
        .collect();
    if added.is_empty() {
        return;
    }
    let base = endpoint_conditions(model, 0, root, node);
    let mut with = base.clone();
    with.extend(added);
    let (mut before, mut after) = (Vec::new(), Vec::new());
    check_def(&ROOT_NODE, ROOT_NODE.revision, root, &base, &mut before);
    check_def(&ROOT_NODE, ROOT_NODE.revision, root, &with, &mut after);
    out.extend(after.into_iter().filter(|v| !before.contains(v)));
}

/// Semantic Tag Requirements of the device types: the device type, the
/// namespace and tag, and the conformance. An Electrical Energy Tariff
/// (and its superset the Electrical Meter) is tagged as for electrical
/// energy, and as current when it is the active tariff (DEV 14.7.6).
static TAG_REQUIREMENTS: [(u32, u8, u8, &str); 2] = [
    (0x0513, 0x0B, 0x00, "ActiveTariff"),
    (0x0513, 0x0D, 0x00, "M"),
];

fn check_required_tags(e: &Endpoint, conds: &BTreeSet<String>, out: &mut Vec<Violation>) {
    for &(t, namespace, tag, conformance) in &TAG_REQUIREMENTS {
        if !is_a(e, t) || status(conformance, conds, 1) != Status::Mandatory {
            continue;
        }
        let tagged = e
            .tags
            .iter()
            .any(|x| x.mfg_code.is_none() && x.namespace == namespace && x.tag == tag);
        if !tagged {
            out.push(Violation::Tag {
                device_type: t,
                namespace,
                tag,
            });
        }
    }
}

/// The parts composed device types need (Device Type Requirements of the
/// Device Library): the device type, the parts any of which do, and the
/// conformance. An Electrical Meter has an Electrical Sensor (DEV
/// 14.8.3); a Meter Reference Point for electrical energy has an
/// Electrical Energy Tariff or an Electrical Meter (DEV 14.6.6).
static PARTS: [(u32, &[u32], &str); 2] = [
    (0x0514, &[0x0510], "M"),
    (0x0512, &[0x0513, 0x0514], "ElectricalEnergy"),
];

/// Checks the parts the device types of endpoint `number` need, on the
/// endpoint itself or on one below it. A part is exposed after the
/// endpoint it belongs to, so this is for the application to call once
/// the whole composition is exposed
/// ([`crate::runtime::Node::check_parts`]).
pub fn check_parts(model: &DataModel, number: u16, node: &BTreeSet<String>) -> Vec<Violation> {
    let mut out = Vec::new();
    let Some(e) = model.endpoints.get(&number) else {
        return out;
    };
    let conds = endpoint_conditions(model, number, e, node);
    let below = |n: u16| {
        let mut at = n;
        while let Some(x) = model.endpoints.get(&at) {
            if at == number {
                return true;
            }
            if at == 0 {
                break;
            }
            at = x.parent;
        }
        false
    };
    for &(t, any_of, conformance) in &PARTS {
        if !is_a(e, t) || status(conformance, &conds, 1) != Status::Mandatory {
            continue;
        }
        let found = model
            .endpoints
            .iter()
            .filter(|&(&n, _)| below(n))
            .any(|(_, x)| any_of.iter().any(|&p| is_a(x, p)));
        if !found {
            out.push(Violation::Parts {
                device_type: t,
                any_of,
            });
        }
    }
    out
}

/// Mandatory attributes that a device type's element requirements may
/// make optional, which a cluster can then leave out: cluster, attribute
/// and name.
static RELAXABLE: [(u32, u32, &str); 1] = [(0x0204, 0x0001, "KeypadLockout")];

/// A relaxable attribute left out of a cluster is allowed only where a
/// device type of the endpoint makes it optional, and no other device
/// type of the endpoint that carries the cluster keeps the cluster's own
/// conformance for it; otherwise the cluster's own conformance applies.
fn check_relaxed(e: &Endpoint, out: &mut Vec<Violation>) {
    for &(cluster, attribute, name) in &RELAXABLE {
        let Some(cl) = e.clusters.get(&cluster) else {
            continue;
        };
        if cl.instance.attributes.contains(&attribute) {
            continue;
        }
        let relaxes = |d: &DeviceTypeDef| {
            d.elements.iter().any(|r| {
                r.cluster == cluster
                    && r.element == Element::Attribute
                    && r.name == name
                    && r.conformance.trim() != "M"
            })
        };
        let carries = |d: &DeviceTypeDef| d.clusters.iter().any(|c| c.server && c.id == cluster);
        let types: Vec<&DeviceTypeDef> = e
            .device_types
            .iter()
            .filter_map(|&(t, _)| lookup(t))
            .collect();
        let relaxed =
            types.iter().any(|d| relaxes(d)) && types.iter().all(|d| relaxes(d) || !carries(d));
        if !relaxed {
            out.push(Violation::Element {
                device_type: 0,
                cluster,
                name,
            });
        }
    }
}

/// The Access Control cluster and its Extension attribute.
const ACCESS_CONTROL: u32 = 0x001F;
const ACL_EXTENSION: u32 = 0x0001;
/// The Closure namespace (Standard Namespaces).
const CLOSURE_NAMESPACE: u8 = 0x44;
/// The Closure Panel namespace.
const CLOSURE_PANEL_NAMESPACE: u8 = 0x45;

/// The tags of a Closure and a Closure Panel (DEV 8.5.6, 8.6.4), and a
/// Closure Panel's place as a part of a Closure (DEV 8.6).
fn check_closure(model: &DataModel, e: &Endpoint, out: &mut Vec<Violation>) {
    let count = |ns: u8| {
        e.tags
            .iter()
            .filter(|t| t.mfg_code.is_none() && t.namespace == ns)
            .count()
    };
    let lists = |x: &Endpoint, t: u32| x.device_types.iter().any(|(d, _)| *d == t);
    for (dt, one, none) in [
        (CLOSURE.id, CLOSURE_NAMESPACE, CLOSURE_PANEL_NAMESPACE),
        (CLOSURE_PANEL.id, CLOSURE_PANEL_NAMESPACE, CLOSURE_NAMESPACE),
    ] {
        if !lists(e, dt) {
            continue;
        }
        if count(one) != 1 {
            out.push(Violation::NamespaceTags {
                device_type: dt,
                namespace: one,
            });
        }
        if count(none) != 0 {
            out.push(Violation::NamespaceTags {
                device_type: dt,
                namespace: none,
            });
        }
    }
    if lists(e, CLOSURE_PANEL.id)
        && !model
            .endpoints
            .get(&e.parent)
            .is_some_and(|p| lists(p, CLOSURE.id))
    {
        out.push(Violation::Parent {
            device_type: CLOSURE_PANEL.id,
            parent: CLOSURE.id,
        });
    }
}

/// Whether an element is on the endpoint's cluster (which is there).
fn present(e: &Endpoint, r: &ElementReq) -> bool {
    e.clusters.contains_key(&r.cluster) && has_element(e, r)
}

/// The Common namespaces (Standard Namespaces 1): below the device
/// specific ones.
const COMMON_NAMESPACES: std::ops::RangeInclusive<u8> = 0x01..=0x40;
/// The Common Position namespace.
const POSITION_NAMESPACE: u8 = 0x08;
/// The Refrigerator namespace.
const REFRIGERATOR_NAMESPACE: u8 = 0x41;

/// Whether a namespace is one a part's tag may come from.
type NamespaceTest = fn(u8) -> bool;

/// The device types made of parts of one device type that, when more
/// than one, carry a tag of the namespaces given (DEV 13.2.6, 13.8.4,
/// 13.9.6).
fn tagged_parts(container: u32) -> Option<(u32, NamespaceTest)> {
    match container {
        0x0070 => Some((0x0071, |n| {
            COMMON_NAMESPACES.contains(&n) || n == REFRIGERATOR_NAMESPACE
        })),
        0x007B => Some((0x0071, |n| n == POSITION_NAMESPACE)),
        0x0078 => Some((0x0077, |n| COMMON_NAMESPACES.contains(&n))),
        _ => None,
    }
}

/// What the appliance device types require of an endpoint as it joins
/// (DEV 13): a Temperature Controlled Cabinet with one condition at
/// most; a Cabinet or a Cook Surface only below another device type;
/// several parts of a refrigerator, oven or cooktop told apart by their
/// tags; no second Cooktop in an oven.
fn check_appliance(model: &DataModel, number: u16, e: &Endpoint, out: &mut Vec<Violation>) {
    let lists = |x: &Endpoint, t: u32| x.device_types.iter().any(|(d, _)| *d == t);
    let cabinet = TEMPERATURE_CONTROLLED_CABINET.id;
    if lists(e, cabinet) && e.conditions.contains("Cooler") && e.conditions.contains("Heater") {
        out.push(Violation::ExclusiveConditions {
            device_type: cabinet,
        });
    }
    let mut ancestors = Vec::new();
    if e.parent != 0 {
        ancestors.push(e.parent);
        ancestors.extend(model.ancestors(e.parent).into_iter().filter(|&a| a != 0));
    }
    for part in [cabinet, COOK_SURFACE.id] {
        let composed = model.endpoints.get(&e.parent).is_some_and(|p| {
            e.parent != 0 && p.device_types.iter().any(|&(t, _)| is_application(t))
        });
        if lists(e, part) && !composed {
            out.push(Violation::NotComposed { device_type: part });
        }
    }
    // Endpoints other than this one below `a` that list `t`.
    let others_below = |a: u16, t: u32| -> Vec<u16> {
        model
            .descendants(a)
            .into_iter()
            .filter(|&n| n != number && model.endpoints.get(&n).is_some_and(|x| lists(x, t)))
            .collect()
    };
    for &a in &ancestors {
        let Some(container) = model.endpoints.get(&a) else {
            continue;
        };
        for &(ct, _) in &container.device_types {
            if let Some((part, allowed)) = tagged_parts(ct)
                && lists(e, part)
            {
                let tagged = |x: &Endpoint| {
                    x.tags
                        .iter()
                        .any(|t| t.mfg_code.is_none() && allowed(t.namespace))
                };
                let others = others_below(a, part);
                let untagged = !tagged(e)
                    || others
                        .iter()
                        .any(|n| model.endpoints.get(n).is_some_and(|x| !tagged(x)));
                if !others.is_empty() && untagged {
                    out.push(Violation::PartTag {
                        device_type: ct,
                        part,
                    });
                }
            }
            if ct == OVEN.id && lists(e, COOKTOP.id) && !others_below(a, COOKTOP.id).is_empty() {
                out.push(Violation::PartCount {
                    device_type: ct,
                    part: COOKTOP.id,
                    condition: None,
                });
            }
        }
    }
}

/// What the appliance device types require of the parts below them,
/// once the node's composition is complete, which [`check`] cannot see
/// as each endpoint joins: a Refrigerator has a cooling Temperature
/// Controlled Cabinet below it, and an Oven a heating one (DEV 13.2.5,
/// 13.2.6, 13.9.5, 13.9.6). Part of [`check_composition`].
fn check_appliance_composition(model: &DataModel) -> Vec<Violation> {
    let lists = |x: &Endpoint, t: u32| x.device_types.iter().any(|(d, _)| *d == t);
    let mut out = Vec::new();
    for (&n, e) in &model.endpoints {
        for (container, condition) in [(REFRIGERATOR.id, "Cooler"), (OVEN.id, "Heater")] {
            if !lists(e, container) {
                continue;
            }
            let found = model.descendants(n).into_iter().any(|d| {
                model.endpoints.get(&d).is_some_and(|x| {
                    lists(x, TEMPERATURE_CONTROLLED_CABINET.id) && x.conditions.contains(condition)
                })
            });
            if !found {
                out.push(Violation::PartCount {
                    device_type: container,
                    part: TEMPERATURE_CONTROLLED_CABINET.id,
                    condition: Some(condition),
                });
            }
        }
    }
    out
}

/// Whether `superset` is a superset of `subset`, directly or through
/// others (Core 9.2.12).
pub fn is_superset(superset: u32, subset: u32) -> bool {
    let mut t = lookup(superset).and_then(|d| d.superset_of);
    while let Some(s) = t {
        if s == subset {
            return true;
        }
        t = lookup(s).and_then(|d| d.superset_of);
    }
    false
}

/// Checks the Primary Device Type against an endpoint that lists it:
/// where the endpoint also lists a superset of it, the superset is the
/// Primary Device Type, not the subset (Core 9.2.12.3, 7.16.5).
pub fn check_primary(primary: u32, e: &Endpoint) -> Option<Violation> {
    if !e.device_types.iter().any(|&(t, _)| t == primary) {
        return None;
    }
    e.device_types
        .iter()
        .find(|&&(t, _)| is_superset(t, primary))
        .map(|&(superset, _)| Violation::PrimaryIsSubset { primary, superset })
}

/// The domain a standard namespace is restricted to, as the device types
/// it may be used with; `None` for a common namespace any device type may
/// use. The namespaces name a domain, not device types: the sets are
/// those the Device Library uses each namespace with (spec-notes).
fn namespace_domain(namespace: u8) -> Option<&'static [u32]> {
    Some(match namespace {
        // Electrical Measurement: Electrical Sensor endpoints, and the
        // tariffs and meters the metering topologies tag AC or by phase
        // (DEV 14.6.7, 14.9.6).
        0x0A => &[0x0510, 0x0513, 0x0514],
        // Commodity Tariff Chronology: Electrical Energy Tariff and its
        // superset Electrical Meter.
        0x0B => &[0x0513, 0x0514],
        // Commodity Tariff Flow: those, and the Electrical Sensors the
        // utility meter topologies tag Import (DEV 14.9.6).
        0x13 => &[0x0510, 0x0513, 0x0514],
        // Commodity: those, and the Meter Reference Point and Electrical
        // Utility Meter that hold them (DEV 14.6.7, 14.9.6).
        0x0D => &[0x0511, 0x0512, 0x0513, 0x0514],
        // Laundry: Laundry Washer and Laundry Dryer.
        0x0E => &[0x0073, 0x007C],
        // Power Source.
        0x0F => &[0x0011],
        // Refrigerator: Refrigerator and Temperature Controlled Cabinet.
        0x41 => &[0x0070, 0x0071],
        // Room Air Conditioner.
        0x42 => &[0x0072],
        // Switches: Generic Switch.
        0x43 => &[0x000F],
        // Closure, Closure Covering, Window and Cabinet: the closure domain.
        0x44 | 0x46 | 0x47 | 0x48 => &[0x0230, 0x0231],
        // Closure Panel.
        0x45 => &[0x0231],
        // Identified Object, Sound and Human Activity: the Ambient Context
        // Sensor, which is provisional and not supported.
        0x49..=0x4B => &[],
        _ => return None,
    })
}

/// A Row or Column label: a number in Arabic numerals counting from 1
/// (Standard Namespaces 9).
fn ordinal(label: &str) -> bool {
    !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()) && !label.starts_with('0')
}

/// The rules of the standard namespaces on an endpoint's TagList.
fn check_tags(e: &Endpoint, out: &mut Vec<Violation>) {
    for t in e.tags.iter().filter(|t| t.mfg_code.is_none()) {
        let (namespace, tag) = (t.namespace, t.tag);
        if let Some(domain) = namespace_domain(namespace)
            && !e.device_types.iter().any(|(d, _)| domain.contains(d))
        {
            out.push(Violation::TagOutOfDomain { namespace, tag });
        }
        let label = t.label.as_ref().and_then(|l| l.as_deref());
        let labelled = match (namespace, tag) {
            // Position::Row and Position::Column.
            (0x08, 0x05 | 0x06) => label.is_some_and(ordinal),
            // Switches::Custom.
            (0x43, 0x08) => label.is_some_and(|l| !l.trim().is_empty()),
            _ => true,
        };
        if !labelled {
            out.push(Violation::TagLabel { namespace, tag });
        }
        if namespace == 0x0F {
            let feature = match tag {
                0x01 | 0x02 => Some(("WIRED", 0)),
                0x03 | 0x04 => Some(("BAT", 1)),
                _ => None,
            };
            if let Some((code, bit)) = feature
                && !e
                    .clusters
                    .get(&0x002F)
                    .is_some_and(|c| c.instance.feature_map >> bit & 1 == 1)
            {
                out.push(Violation::TagFeature { tag, feature: code });
            }
        }
    }
}

/// The Device Energy Management cluster and its features.
const DEVICE_ENERGY_MANAGEMENT_CLUSTER: u32 = 0x0098;
const POWER_ADJUSTMENT: u32 = 1 << 0;
const POWER_FORECAST_REPORTING: u32 = 1 << 1;
/// The Energy EVSE cluster's V2X feature, and the Water Heater
/// Management cluster's EnergyManagement feature.
const ENERGY_EVSE_CLUSTER: u32 = 0x0099;
const V2X: u32 = 1 << 4;
const WATER_HEATER_CLUSTER: u32 = 0x0094;
/// The Electrical Measurement and Common Position namespaces.
const ELECTRICAL_MEASUREMENT_NAMESPACE: u8 = 0x0A;
const COMMON_POSITION_NAMESPACE: u8 = 0x08;
const ENERGY_MANAGEMENT: u32 = 1 << 0;

/// The endpoint `number` and every endpoint below it.
fn composition(model: &DataModel, number: u16) -> Vec<(u16, &Endpoint)> {
    let below = |mut n: u16| {
        // A parent chain ends at the root or loops; neither is below.
        for _ in 0..=model.endpoints.len() {
            if n == number {
                return true;
            }
            match model.endpoints.get(&n) {
                Some(e) if n != 0 => n = e.parent,
                _ => return false,
            }
        }
        false
    };
    model
        .endpoints
        .iter()
        .filter(|(n, _)| below(**n))
        .map(|(n, e)| (*n, e))
        .collect()
}

/// Checks the compositions the energy device types require of the
/// endpoints of `model`, once all of a device's endpoints are there: an
/// EVSE (DEV 14.1.6) and a Water Heater (DEV 14.2.7) are made of their
/// own endpoint and those below it, which carry the device types they
/// need, an Electrical Sensor with both electrical measurement clusters
/// (DEV 14.1.6.1, 14.2.7.2), and a Device Energy Management cluster with
/// the features they need (DEV 14.1.6.2, 14.2.7.3).
pub fn check_composition(model: &DataModel) -> Vec<Violation> {
    let mut out = Vec::new();
    let lists = |e: &Endpoint, t: u32| e.device_types.iter().any(|&(d, _)| d == t);
    let feature = |e: &Endpoint, c: u32, bit: u32| {
        e.clusters
            .get(&c)
            .is_some_and(|c| c.instance.feature_map & bit != 0)
    };
    for (&n, e) in &model.endpoints {
        let evse = lists(e, EVSE.id);
        let heater = lists(e, WATER_HEATER.id);
        if !evse && !heater {
            continue;
        }
        let dt = if evse { EVSE.id } else { WATER_HEATER.id };
        let parts = composition(model, n);
        let has = |t: u32| parts.iter().any(|(_, p)| lists(p, t));
        let dem = has(DEVICE_ENERGY_MANAGEMENT.id);
        let mut needs = Vec::new();
        if evse {
            needs.extend([
                POWER_SOURCE.id,
                DEVICE_ENERGY_MANAGEMENT.id,
                ELECTRICAL_SENSOR.id,
            ]);
        } else if dem {
            // DEV 14.2.7.1.
            needs.push(ELECTRICAL_SENSOR.id);
        }
        for t in needs {
            if !has(t) {
                out.push(Violation::DeviceType {
                    device_type: dt,
                    needs: t,
                });
            }
        }
        for (_, p) in &parts {
            if lists(p, ELECTRICAL_SENSOR.id) {
                for c in [0x0090, 0x0091] {
                    if !p.clusters.contains_key(&c) {
                        out.push(Violation::Cluster {
                            device_type: dt,
                            cluster: c,
                            server: true,
                        });
                    }
                }
            }
            if lists(p, DEVICE_ENERGY_MANAGEMENT.id)
                && p.clusters.contains_key(&DEVICE_ENERGY_MANAGEMENT_CLUSTER)
            {
                let mut want = vec![("PowerForecastReporting", POWER_FORECAST_REPORTING)];
                // DEV 14.1.6.2: a bidirectional EVSE is adjustable in power.
                if evse && feature(e, ENERGY_EVSE_CLUSTER, V2X) {
                    want.push(("PowerAdjustment", POWER_ADJUSTMENT));
                }
                for (name, bit) in want {
                    if !feature(p, DEVICE_ENERGY_MANAGEMENT_CLUSTER, bit) {
                        out.push(Violation::Element {
                            device_type: dt,
                            cluster: DEVICE_ENERGY_MANAGEMENT_CLUSTER,
                            name,
                        });
                    }
                }
            }
        }
        let tagged = |p: &Endpoint, ns: u8| {
            p.tags
                .iter()
                .any(|t| t.mfg_code.is_none() && t.namespace == ns)
        };
        let below = |t: u32| -> Vec<&Endpoint> {
            parts
                .iter()
                .filter(|(m, p)| *m != n && lists(p, t))
                .map(|(_, p)| *p)
                .collect()
        };
        // DEV 14.1.6.2: a three-phase EVSE measures each phase on an
        // Electrical Sensor endpoint of its own, tagged with the phase.
        // Sensors beyond the one for the whole EVSE, or one tagged with a
        // phase, make it three-phase: three tagged ones are then needed.
        if evse {
            let sensors = below(ELECTRICAL_SENSOR.id);
            let phases = sensors
                .iter()
                .filter(|p| tagged(p, ELECTRICAL_MEASUREMENT_NAMESPACE))
                .count();
            let all = parts
                .iter()
                .filter(|(_, p)| lists(p, ELECTRICAL_SENSOR.id))
                .count();
            if (phases > 0 || all > 1) && (phases < 3 || all - phases > 1) {
                out.push(Violation::NamespaceTags {
                    device_type: dt,
                    namespace: ELECTRICAL_MEASUREMENT_NAMESPACE,
                });
            }
        }
        // DEV 14.2.1: several temperature sensors of a water heater each
        // say where they sit.
        if heater {
            let sensors = below(TEMPERATURE_SENSOR.id);
            if sensors.len() > 1
                && sensors
                    .iter()
                    .any(|p| !tagged(p, COMMON_POSITION_NAMESPACE))
            {
                out.push(Violation::NamespaceTags {
                    device_type: dt,
                    namespace: COMMON_POSITION_NAMESPACE,
                });
            }
        }
        // DEV 14.2.6: energy management of the tank goes with a Device
        // Energy Management device.
        if heater && dem && !feature(e, WATER_HEATER_CLUSTER, ENERGY_MANAGEMENT) {
            out.push(Violation::Element {
                device_type: dt,
                cluster: WATER_HEATER_CLUSTER,
                name: "EnergyManagement",
            });
        }
    }
    out.extend(check_appliance_composition(model));
    out
}
