//! The Network Commissioning cluster (11.9): its full definition, and the
//! server of the root node's Ethernet interface.
//!
//! Weft's root node runs over Ethernet: its instance has the
//! EthernetNetworkInterface feature only, so none of the Wi-Fi or Thread
//! elements (all of whose conformance needs WI or TH) is in it. A Wi-Fi or
//! Thread interface the node has besides is served on an endpoint of its
//! own (a Secondary Network Interface, DEV 2.8) by
//! [`crate::app::network_commissioning`], from the same definition.

use weft_im::engine::model::{ClusterServer, Request, WriteOp};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, Privilege, Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, lock};

/// Cluster ID.
pub const ID: u32 = 0x0031;
/// ClusterRevision (11.9.1).
pub const REVISION: u16 = 2;

/// Feature bits (11.9.4).
pub mod feature {
    /// WI.
    pub const WIFI: u32 = 1 << 0;
    /// TH.
    pub const THREAD: u32 = 1 << 1;
    /// ET.
    pub const ETHERNET: u32 = 1 << 2;
}

/// Attribute IDs (11.9.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const MAX_NETWORKS: u32 = 0x0000;
    pub const NETWORKS: u32 = 0x0001;
    pub const SCAN_MAX_TIME_SECONDS: u32 = 0x0002;
    pub const CONNECT_MAX_TIME_SECONDS: u32 = 0x0003;
    pub const INTERFACE_ENABLED: u32 = 0x0004;
    pub const LAST_NETWORKING_STATUS: u32 = 0x0005;
    pub const LAST_NETWORK_ID: u32 = 0x0006;
    pub const LAST_CONNECT_ERROR_VALUE: u32 = 0x0007;
    pub const SUPPORTED_WIFI_BANDS: u32 = 0x0008;
    pub const SUPPORTED_THREAD_FEATURES: u32 = 0x0009;
    pub const THREAD_VERSION: u32 = 0x000A;
}

/// Command IDs (11.9.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SCAN_NETWORKS: u32 = 0x00;
    pub const SCAN_NETWORKS_RESPONSE: u32 = 0x01;
    pub const ADD_OR_UPDATE_WIFI_NETWORK: u32 = 0x02;
    pub const ADD_OR_UPDATE_THREAD_NETWORK: u32 = 0x03;
    pub const REMOVE_NETWORK: u32 = 0x04;
    pub const NETWORK_CONFIG_RESPONSE: u32 = 0x05;
    pub const CONNECT_NETWORK: u32 = 0x06;
    pub const CONNECT_NETWORK_RESPONSE: u32 = 0x07;
    pub const REORDER_NETWORK: u32 = 0x08;
}

/// NetworkCommissioningStatusEnum (11.9.5.4).
pub mod status {
    #![allow(missing_docs)]
    pub const SUCCESS: u8 = 0;
    pub const OUT_OF_RANGE: u8 = 1;
    pub const BOUNDS_EXCEEDED: u8 = 2;
    pub const NETWORK_ID_NOT_FOUND: u8 = 3;
    pub const DUPLICATE_NETWORK_ID: u8 = 4;
    pub const NETWORK_NOT_FOUND: u8 = 5;
    pub const REGULATORY_ERROR: u8 = 6;
    pub const AUTH_FAILURE: u8 = 7;
    pub const UNSUPPORTED_SECURITY: u8 = 8;
    pub const OTHER_CONNECTION_FAILURE: u8 = 9;
    pub const IPV6_FAILED: u8 = 10;
    pub const IP_BIND_FAILED: u8 = 11;
    pub const UNKNOWN_ERROR: u8 = 12;
}

static STATUS_VALUES: [EnumValue; 13] = [
    ev(0, "Success", "M"),
    ev(1, "OutOfRange", "M"),
    ev(2, "BoundsExceeded", "M"),
    ev(3, "NetworkIDNotFound", "M"),
    ev(4, "DuplicateNetworkID", "M"),
    ev(5, "NetworkNotFound", "M"),
    ev(6, "RegulatoryError", "M"),
    ev(7, "AuthFailure", "M"),
    ev(8, "UnsupportedSecurity", "M"),
    ev(9, "OtherConnectionFailure", "M"),
    ev(10, "IPV6Failed", "M"),
    ev(11, "IPBindFailed", "M"),
    ev(12, "UnknownError", "M"),
];
static STATUS: DataType = enum8(&STATUS_VALUES);
static STATUS_N: DataType = enum8(&STATUS_VALUES).nullable();
static BAND_VALUES: [EnumValue; 6] = [
    ev(0, "2G4", "O.b+"),
    ev(1, "3G65", "O.b+"),
    ev(2, "5G", "O.b+"),
    ev(3, "6G", "O.b+"),
    ev(4, "60G", "O.b+"),
    ev(5, "1G", "O.b+"),
];
static BAND: DataType = enum8(&BAND_VALUES);
static BANDS: DataType = DataType {
    kind: Kind::List(&BAND),
    nullable: false,
    constraint: Constraint::Min(1),
};
const fn bit(bit: u8, name: &'static str) -> Bit {
    // The bits are O in 11.9.5.1 and 11.9.5.2; a bitmap bit is never
    // purely optional (7.19.1.2), so they are given as defined.
    Bit {
        bit,
        width: 1,
        name,
        conformance: "M",
    }
}
static SECURITY_BITS: [Bit; 5] = [
    bit(0, "Unencrypted"),
    bit(1, "WEP"),
    bit(2, "WPA-PERSONAL"),
    bit(3, "WPA2-PERSONAL"),
    bit(4, "WPA3-PERSONAL"),
];
static SECURITY: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &SECURITY_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static THREAD_BITS: [Bit; 5] = [
    bit(0, "IsBorderRouterCapable"),
    bit(1, "IsRouterCapable"),
    bit(2, "IsSleepyEndDeviceCapable"),
    bit(3, "IsFullThreadDevice"),
    bit(4, "IsSynchronizedSleepyEndDeviceCapable"),
];
static THREAD_CAPS: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 2,
        bits: &THREAD_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static NETWORK_ID: DataType = super::octstr(Constraint::Range(1, 32));
static NETWORK_ID_N: DataType = super::octstr(Constraint::Range(1, 32)).nullable();
// The command fields a server answers OutOfRange for itself (11.9.7.2,
// 11.9.7.7, 11.9.7.9) carry no constraint here, so that the generic
// constraint check does not answer first.
static OCTETS: DataType = super::octstr(Constraint::All);
static OCTETS_N: DataType = super::octstr(Constraint::All).nullable();
static BOOL: DataType = t::BOOL;
static U8_MIN1: DataType = t::UINT8.constrained(Constraint::Min(1));
static I32_N: DataType = t::INT32.nullable();
static DEBUG_TEXT: DataType = super::string(512);
static DEBUG_TEXT_ANY: DataType = super::string(i128::MAX);
static SSID: DataType = super::octstr(Constraint::Max(32));
static BSSID: DataType = super::octstr(Constraint::Exact(6));
static PAN_ID: DataType = t::UINT16.constrained(Constraint::Max(65534));
static NETWORK_NAME: DataType = super::string(16).constrained(Constraint::Range(1, 16));

static INFO_FIELDS: [Field; 2] = [
    f(0, "NetworkID", &NETWORK_ID, "M"),
    f(1, "Connected", &BOOL, "M"),
];
/// NetworkInfoStruct (11.9.5.5).
pub static INFO_STRUCT: StructDef = StructDef {
    name: "NetworkInfoStruct",
    fields: &INFO_FIELDS,
    fabric_scoped: false,
};
static INFO: DataType = DataType {
    kind: Kind::Struct(&INFO_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static NETWORKS: DataType = DataType {
    kind: Kind::List(&INFO),
    nullable: false,
    // max MaxNetworks; checked by the server.
    constraint: Constraint::Desc,
};

static WIFI_RESULT_FIELDS: [Field; 6] = [
    f(0, "Security", &SECURITY, "M"),
    f(1, "SSID", &SSID, "M"),
    f(2, "BSSID", &BSSID, "M"),
    f(3, "Channel", &t::UINT16, "M"),
    f(4, "WiFiBand", &BAND, "O"),
    f(5, "RSSI", &t::INT8, "O"),
];
/// WiFiInterfaceScanResultStruct (11.9.5.6).
pub static WIFI_RESULT_STRUCT: StructDef = StructDef {
    name: "WiFiInterfaceScanResultStruct",
    fields: &WIFI_RESULT_FIELDS,
    fabric_scoped: false,
};
static WIFI_RESULT: DataType = DataType {
    kind: Kind::Struct(&WIFI_RESULT_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static WIFI_RESULTS: DataType = DataType {
    kind: Kind::List(&WIFI_RESULT),
    nullable: false,
    constraint: Constraint::Desc,
};
static THREAD_RESULT_FIELDS: [Field; 8] = [
    f(0, "PanId", &PAN_ID, "M"),
    f(1, "ExtendedPanId", &t::UINT64, "M"),
    f(2, "NetworkName", &NETWORK_NAME, "M"),
    f(3, "Channel", &t::UINT16, "M"),
    f(4, "Version", &t::UINT8, "M"),
    f(5, "ExtendedAddress", &t::HWADR, "M"),
    f(6, "RSSI", &t::INT8, "M"),
    f(7, "LQI", &t::UINT8, "M"),
];
/// ThreadInterfaceScanResultStruct (11.9.5.7).
pub static THREAD_RESULT_STRUCT: StructDef = StructDef {
    name: "ThreadInterfaceScanResultStruct",
    fields: &THREAD_RESULT_FIELDS,
    fabric_scoped: false,
};
static THREAD_RESULT: DataType = DataType {
    kind: Kind::Struct(&THREAD_RESULT_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static THREAD_RESULTS: DataType = DataType {
    kind: Kind::List(&THREAD_RESULT),
    nullable: false,
    constraint: Constraint::Desc,
};

const VIEW: Option<Privilege> = Some(Privilege::View);
const ADMIN: Option<Privilege> = Some(Privilege::Administer);

static ATTRIBUTES: [AttributeDef; 11] = [
    AttributeDef::ro(attr::MAX_NETWORKS, "MaxNetworks", &U8_MIN1, "M")
        .access(ADMIN, None)
        .q(quality::FIXED),
    AttributeDef::ro(attr::NETWORKS, "Networks", &NETWORKS, "M").access(ADMIN, None),
    AttributeDef::ro(
        attr::SCAN_MAX_TIME_SECONDS,
        "ScanMaxTimeSeconds",
        &t::UINT8,
        "WI | TH",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::CONNECT_MAX_TIME_SECONDS,
        "ConnectMaxTimeSeconds",
        &t::UINT8,
        "WI | TH",
    )
    .q(quality::FIXED),
    AttributeDef::rw(attr::INTERFACE_ENABLED, "InterfaceEnabled", &BOOL, "M")
        .access(VIEW, ADMIN)
        .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::LAST_NETWORKING_STATUS,
        "LastNetworkingStatus",
        &STATUS_N,
        "M",
    )
    .access(ADMIN, None),
    AttributeDef::ro(attr::LAST_NETWORK_ID, "LastNetworkID", &NETWORK_ID_N, "M")
        .access(ADMIN, None),
    AttributeDef::ro(
        attr::LAST_CONNECT_ERROR_VALUE,
        "LastConnectErrorValue",
        &I32_N,
        "M",
    )
    .access(ADMIN, None),
    AttributeDef::ro(
        attr::SUPPORTED_WIFI_BANDS,
        "SupportedWiFiBands",
        &BANDS,
        "WI",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::SUPPORTED_THREAD_FEATURES,
        "SupportedThreadFeatures",
        &THREAD_CAPS,
        "TH",
    )
    .q(quality::FIXED),
    AttributeDef::ro(attr::THREAD_VERSION, "ThreadVersion", &t::UINT16, "TH").q(quality::FIXED),
];

static SCAN_FIELDS: [Field; 2] = [
    f(0, "SSID", &OCTETS_N, "[WI]"),
    f(1, "Breadcrumb", &t::UINT64, "O"),
];
static SCAN_RESPONSE_FIELDS: [Field; 4] = [
    f(0, "NetworkingStatus", &STATUS, "M"),
    f(1, "DebugText", &DEBUG_TEXT, "O"),
    f(2, "WiFiScanResults", &WIFI_RESULTS, "WI"),
    f(3, "ThreadScanResults", &THREAD_RESULTS, "TH"),
];
static ADD_WIFI_FIELDS: [Field; 3] = [
    f(0, "SSID", &OCTETS, "M"),
    f(1, "Credentials", &OCTETS, "M"),
    f(2, "Breadcrumb", &t::UINT64, "O"),
];
static ADD_THREAD_FIELDS: [Field; 2] = [
    f(0, "OperationalDataset", &OCTETS, "M"),
    f(1, "Breadcrumb", &t::UINT64, "O"),
];
static NETWORK_ID_FIELDS: [Field; 2] = [
    f(0, "NetworkID", &OCTETS, "M"),
    f(1, "Breadcrumb", &t::UINT64, "O"),
];
static CONFIG_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "NetworkingStatus", &STATUS, "M"),
    f(1, "DebugText", &DEBUG_TEXT, "O"),
    f(2, "NetworkIndex", &t::UINT8, "NetworkingStatus == Success"),
];
static CONNECT_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "NetworkingStatus", &STATUS, "M"),
    f(1, "DebugText", &DEBUG_TEXT_ANY, "O"),
    f(2, "ErrorValue", &I32_N, "M"),
];
static REORDER_FIELDS: [Field; 3] = [
    f(0, "NetworkID", &OCTETS, "M"),
    f(1, "NetworkIndex", &t::UINT8, "M"),
    f(2, "Breadcrumb", &t::UINT64, "O"),
];

static COMMANDS: [CommandDef; 9] = [
    CommandDef::request(
        cmd::SCAN_NETWORKS,
        "ScanNetworks",
        Response::Command(cmd::SCAN_NETWORKS_RESPONSE),
        &SCAN_FIELDS,
        "WI | TH",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::SCAN_NETWORKS_RESPONSE,
        "ScanNetworksResponse",
        &SCAN_RESPONSE_FIELDS,
        "WI | TH",
    ),
    CommandDef::request(
        cmd::ADD_OR_UPDATE_WIFI_NETWORK,
        "AddOrUpdateWiFiNetwork",
        Response::Command(cmd::NETWORK_CONFIG_RESPONSE),
        &ADD_WIFI_FIELDS,
        "WI",
    )
    .privilege(Privilege::Administer),
    CommandDef::request(
        cmd::ADD_OR_UPDATE_THREAD_NETWORK,
        "AddOrUpdateThreadNetwork",
        Response::Command(cmd::NETWORK_CONFIG_RESPONSE),
        &ADD_THREAD_FIELDS,
        "TH",
    )
    .privilege(Privilege::Administer),
    CommandDef::request(
        cmd::REMOVE_NETWORK,
        "RemoveNetwork",
        Response::Command(cmd::NETWORK_CONFIG_RESPONSE),
        &NETWORK_ID_FIELDS,
        "WI | TH",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::NETWORK_CONFIG_RESPONSE,
        "NetworkConfigResponse",
        &CONFIG_RESPONSE_FIELDS,
        "WI | TH",
    ),
    CommandDef::request(
        cmd::CONNECT_NETWORK,
        "ConnectNetwork",
        Response::Command(cmd::CONNECT_NETWORK_RESPONSE),
        &NETWORK_ID_FIELDS,
        "WI | TH",
    )
    .privilege(Privilege::Administer),
    CommandDef::response(
        cmd::CONNECT_NETWORK_RESPONSE,
        "ConnectNetworkResponse",
        &CONNECT_RESPONSE_FIELDS,
        "WI | TH",
    ),
    CommandDef::request(
        cmd::REORDER_NETWORK,
        "ReorderNetwork",
        Response::Command(cmd::NETWORK_CONFIG_RESPONSE),
        &REORDER_FIELDS,
        "WI | TH",
    )
    .privilege(Privilege::Administer),
];

static FEATURES: [FeatureDef; 3] = [
    FeatureDef {
        bit: 0,
        code: "WI",
        name: "WiFiNetworkInterface",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 1,
        code: "TH",
        name: "ThreadNetworkInterface",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 2,
        code: "ET",
        name: "EthernetNetworkInterface",
        conformance: "O.a",
    },
];

/// The cluster definition (11.9).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "NetworkCommissioning",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// The Network Commissioning server of an Ethernet interface.
pub struct EthernetNetworkCommissioning {
    core: Shared,
    interface: Vec<u8>,
}

impl EthernetNetworkCommissioning {
    /// A server for the interface with this operating system name, 1 to 32
    /// bytes (11.9.5.5).
    pub fn new(core: Shared, interface: &str) -> Option<Self> {
        (1..=32).contains(&interface.len()).then(|| Self {
            core,
            interface: interface.as_bytes().to_vec(),
        })
    }
}

impl ClusterServer for EthernetNetworkCommissioning {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        Ok(match attribute {
            // Exactly one, automatically populated entry (11.9.6.2).
            attr::MAX_NETWORKS => Value::Unsigned(1),
            attr::NETWORKS => Value::Array(vec![Element::anonymous(Value::Structure(vec![
                Element::new(Tag::Context(0), Value::Bytes(self.interface.clone())),
                Element::new(Tag::Context(1), Value::Bool(lock(&self.core).link_up)),
            ]))]),
            attr::INTERFACE_ENABLED => Value::Bool(true),
            // No ConnectNetwork exists for Ethernet and the interface is
            // never configured, so no attempt is ever recorded
            // (11.9.6.6 to 11.9.6.8).
            attr::LAST_NETWORKING_STATUS
            | attr::LAST_NETWORK_ID
            | attr::LAST_CONNECT_ERROR_VALUE => Value::Null,
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn write(
        &mut self,
        _req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        match (attribute, op) {
            // Disabling the Ethernet interface is not supported
            // (CORE-11.9.6.5): it is the node's only interface.
            (attr::INTERFACE_ENABLED, WriteOp::Replace(Value::Bool(true))) => Ok(()),
            (attr::INTERFACE_ENABLED, WriteOp::Replace(Value::Bool(false))) => {
                Err(StatusIB::new(Status::INVALID_ACTION))
            }
            _ => Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
        }
    }
}
