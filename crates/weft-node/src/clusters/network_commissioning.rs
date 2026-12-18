//! The Network Commissioning cluster (11.9) for an Ethernet interface.
//!
//! Weft's nodes are Ethernet nodes: the instance has the EthernetNetwork
//! Interface feature only, so the Wi-Fi and Thread elements, all of whose
//! conformance needs WI or TH, are not defined here (the development notes).

use weft_im::engine::model::{ClusterServer, Request, WriteOp};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, FeatureDef, Privilege, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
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
    pub const INTERFACE_ENABLED: u32 = 0x0004;
    pub const LAST_NETWORKING_STATUS: u32 = 0x0005;
    pub const LAST_NETWORK_ID: u32 = 0x0006;
    pub const LAST_CONNECT_ERROR_VALUE: u32 = 0x0007;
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
static STATUS_N: DataType = enum8(&STATUS_VALUES).nullable();
static NETWORK_ID: DataType = super::octstr(Constraint::Range(1, 32));
static NETWORK_ID_N: DataType = super::octstr(Constraint::Range(1, 32)).nullable();
static BOOL: DataType = t::BOOL;
static U8_MIN1: DataType = t::UINT8.constrained(Constraint::Min(1));
static I32_N: DataType = t::INT32.nullable();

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

const VIEW: Option<Privilege> = Some(Privilege::View);
const ADMIN: Option<Privilege> = Some(Privilege::Administer);

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::MAX_NETWORKS, "MaxNetworks", &U8_MIN1, "M")
        .access(ADMIN, None)
        .q(quality::FIXED),
    AttributeDef::ro(attr::NETWORKS, "Networks", &NETWORKS, "M").access(ADMIN, None),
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

/// The cluster definition (11.9), Ethernet elements only.
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "NetworkCommissioning",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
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
