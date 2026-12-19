//! The Joint Fabric Datastore cluster (Core 11.24) on the root endpoint.
//!
//! A node that acts as the Joint Fabric Anchor Administrator keeps, for
//! the fabric it anchors, the Joint Fabric's shared configuration: the
//! group key sets, the groups (with their CATs and permissions), the
//! administrators, the nodes, and per node the endpoints, group
//! memberships, bindings, key sets and ACL entries the Datastore manages.
//!
//! The node keeps the data and its state machine (Pending, Committed,
//! DeletePending, CommitFailed); reaching the other nodes of the Joint
//! Fabric is the application's, since the node core has no controller of
//! its own. Each change the Datastore must carry to a node, and each
//! read of a node a refresh needs, is a [`DatastoreRequest`] the
//! application takes with [`crate::runtime::Node::take_joint_fabric_requests`]
//! and answers through [`Datastore::completed`] and [`Datastore::read_completed`]
//! (reached with [`crate::runtime::Node::joint_fabric_datastore`]). The
//! Datastore marks the entry Committed, removes it, or records the failure
//! from the answer.
//!
//! The cluster is accessible only on a fabric the node anchors (see
//! [`Datastore::form`]), and only to administrators whose NOC carries the
//! Administrator CAT.
//!
//! [`client`] holds what an administrator on the other side needs: the
//! command fields of every command, and decoders for every attribute.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use weft_im::acl::{AuthMode, is_cat};
use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, Privilege, Response, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, lock};
use crate::persist::Corrupt;

/// Cluster ID.
pub const ID: u32 = 0x0752;
/// ClusterRevision: the highest of 11.24.1.
pub const REVISION: u16 = 1;

/// The Administrator CAT identifier (6.6.2.1.2, 12.2.4.1).
pub const ADMINISTRATOR_CAT: u16 = 0xFFFF;
/// The Anchor CAT identifier (6.6.2.1.2, 12.2.4.2).
pub const ANCHOR_CAT: u16 = 0xFFFE;
/// The highest CAT identifier generally available (6.6.2.1.2).
pub const MAX_GENERAL_CAT: u16 = 0xEFFF;

/// GroupKeySetList holds at most this many entries (11.24.6).
pub const MAX_KEY_SETS: usize = 254;
/// GroupList holds at most this many entries.
pub const MAX_GROUPS: usize = 254;
/// NodeList holds at most this many entries.
pub const MAX_NODES: usize = 1024;
/// AdminList holds at most this many entries.
pub const MAX_ADMINS: usize = 32;
/// The per-node lists hold at most this many entries each.
pub const MAX_ENTRIES: usize = 8192;
/// The longest friendly name.
pub const MAX_NAME: usize = 32;
/// The longest AnchorRootCA and ICAC.
pub const MAX_CERT: usize = 400;

/// Attribute IDs (11.24.6).
pub mod attr {
    /// AnchorRootCA.
    pub const ANCHOR_ROOT_CA: u32 = 0x0000;
    /// AnchorNodeID.
    pub const ANCHOR_NODE_ID: u32 = 0x0001;
    /// AnchorVendorID.
    pub const ANCHOR_VENDOR_ID: u32 = 0x0002;
    /// FriendlyName.
    pub const FRIENDLY_NAME: u32 = 0x0003;
    /// GroupKeySetList.
    pub const GROUP_KEY_SET_LIST: u32 = 0x0004;
    /// GroupList.
    pub const GROUP_LIST: u32 = 0x0005;
    /// NodeList.
    pub const NODE_LIST: u32 = 0x0006;
    /// AdminList.
    pub const ADMIN_LIST: u32 = 0x0007;
    /// Status.
    pub const STATUS: u32 = 0x0008;
    /// EndpointGroupIDList.
    pub const ENDPOINT_GROUP_ID_LIST: u32 = 0x0009;
    /// EndpointBindingList.
    pub const ENDPOINT_BINDING_LIST: u32 = 0x000A;
    /// NodeKeySetList.
    pub const NODE_KEY_SET_LIST: u32 = 0x000B;
    /// NodeACLList.
    pub const NODE_ACL_LIST: u32 = 0x000C;
    /// NodeEndpointList.
    pub const NODE_ENDPOINT_LIST: u32 = 0x000D;
    /// Every attribute of the cluster, in ID order.
    pub const ALL: [u32; 14] = [
        ANCHOR_ROOT_CA,
        ANCHOR_NODE_ID,
        ANCHOR_VENDOR_ID,
        FRIENDLY_NAME,
        GROUP_KEY_SET_LIST,
        GROUP_LIST,
        NODE_LIST,
        ADMIN_LIST,
        STATUS,
        ENDPOINT_GROUP_ID_LIST,
        ENDPOINT_BINDING_LIST,
        NODE_KEY_SET_LIST,
        NODE_ACL_LIST,
        NODE_ENDPOINT_LIST,
    ];
}

/// Command IDs (11.24.7).
pub mod cmd {
    /// AddKeySet.
    pub const ADD_KEY_SET: u32 = 0x00;
    /// UpdateKeySet.
    pub const UPDATE_KEY_SET: u32 = 0x01;
    /// RemoveKeySet.
    pub const REMOVE_KEY_SET: u32 = 0x02;
    /// AddGroup.
    pub const ADD_GROUP: u32 = 0x03;
    /// UpdateGroup.
    pub const UPDATE_GROUP: u32 = 0x04;
    /// RemoveGroup.
    pub const REMOVE_GROUP: u32 = 0x05;
    /// AddAdmin.
    pub const ADD_ADMIN: u32 = 0x06;
    /// UpdateAdmin.
    pub const UPDATE_ADMIN: u32 = 0x07;
    /// RemoveAdmin.
    pub const REMOVE_ADMIN: u32 = 0x08;
    /// AddPendingNode.
    pub const ADD_PENDING_NODE: u32 = 0x09;
    /// RefreshNode.
    pub const REFRESH_NODE: u32 = 0x0A;
    /// UpdateNode.
    pub const UPDATE_NODE: u32 = 0x0B;
    /// RemoveNode.
    pub const REMOVE_NODE: u32 = 0x0C;
    /// UpdateEndpointForNode.
    pub const UPDATE_ENDPOINT_FOR_NODE: u32 = 0x0D;
    /// AddGroupIDToEndpointForNode.
    pub const ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE: u32 = 0x0E;
    /// RemoveGroupIDFromEndpointForNode.
    pub const REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE: u32 = 0x0F;
    /// AddBindingToEndpointForNode.
    pub const ADD_BINDING_TO_ENDPOINT_FOR_NODE: u32 = 0x10;
    /// RemoveBindingFromEndpointForNode.
    pub const REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE: u32 = 0x11;
    /// AddACLToNode.
    pub const ADD_ACL_TO_NODE: u32 = 0x12;
    /// RemoveACLFromNode.
    pub const REMOVE_ACL_FROM_NODE: u32 = 0x13;
}

// ----- data types (11.24.5) --------------------------------------------------

const fn st(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

static NAME: DataType = super::string(MAX_NAME as i128);
static NAME_NULL: DataType = super::string(MAX_NAME as i128).nullable();
static CERT: DataType = super::octstr(Constraint::Max(MAX_CERT as i128));
static KEY: DataType = super::octstr(Constraint::Exact(16)).nullable();
static START: DataType = t::EPOCH_US.nullable();
static KEY_SET_ID_ADD: DataType = t::UINT16
    .constrained(Constraint::Range(1, 65534))
    .nullable();
static KEY_SET_ID_UPDATE: DataType = t::UINT16
    .constrained(Constraint::Range(1, 65535))
    .nullable();
static CAT_ADD: DataType = t::UINT16.constrained(Constraint::Desc).nullable();
static CAT_VERSION_ADD: DataType = t::UINT16
    .constrained(Constraint::Range(1, 65534))
    .nullable();
static CAT_VERSION_UPDATE: DataType = t::UINT16
    .constrained(Constraint::Range(1, 65535))
    .nullable();
static BINDING_GROUP: DataType = t::GROUP_ID.constrained(Constraint::Min(1));

static STATE_VALUES: [EnumValue; 4] = [
    ev(0, "Pending", "M"),
    ev(1, "Committed", "M"),
    ev(2, "DeletePending", "M"),
    ev(3, "CommitFailed", "M"),
];
/// DatastoreStateEnum (11.24.5.1).
pub static STATE: DataType = enum8(&STATE_VALUES);

static PRIVILEGE_VALUES: [EnumValue; 4] = [
    ev(1, "View", "M"),
    ev(3, "Operate", "M"),
    ev(4, "Manage", "M"),
    ev(5, "Administer", "M"),
];
/// DatastoreAccessControlEntryPrivilegeEnum (11.24.5.4).
pub static PRIVILEGE: DataType = enum8(&PRIVILEGE_VALUES);
static PRIVILEGE_NULL: DataType = enum8(&PRIVILEGE_VALUES).nullable();

static AUTH_MODE_VALUES: [EnumValue; 3] =
    [ev(1, "PASE", "M"), ev(2, "CASE", "M"), ev(3, "Group", "M")];
/// DatastoreAccessControlEntryAuthModeEnum (11.24.5.10).
pub static AUTH_MODE: DataType = enum8(&AUTH_MODE_VALUES);

static POLICY_VALUES: [EnumValue; 1] = [ev(0, "TrustFirst", "M")];
/// DatastoreGroupKeySecurityPolicyEnum (11.24.5.16).
pub static SECURITY_POLICY: DataType = enum8(&POLICY_VALUES);

// DatastoreGroupKeyMulticastPolicyEnum (11.24.5.17) only types the
// deprecated GroupKeyMulticastPolicy field, which is left out.

static STATUS_ENTRY_FIELDS: [Field; 3] = [
    f(0, "State", &STATE, "M"),
    f(1, "UpdateTimestamp", &t::EPOCH_S, "M"),
    f(2, "FailureCode", &t::STATUS, "M"),
];
/// DatastoreStatusEntryStruct (11.24.5.2).
pub static STATUS_ENTRY_STRUCT: StructDef = StructDef {
    name: "DatastoreStatusEntryStruct",
    fields: &STATUS_ENTRY_FIELDS,
    fabric_scoped: false,
};
static STATUS_ENTRY: DataType = st(Kind::Struct(&STATUS_ENTRY_STRUCT), Constraint::All);

static NODE_KEY_SET_FIELDS: [Field; 3] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "GroupKeySetID", &t::UINT16, "M"),
    f(2, "StatusEntry", &STATUS_ENTRY, "M"),
];
/// DatastoreNodeKeySetEntryStruct (11.24.5.3).
pub static NODE_KEY_SET_STRUCT: StructDef = StructDef {
    name: "DatastoreNodeKeySetEntryStruct",
    fields: &NODE_KEY_SET_FIELDS,
    fabric_scoped: false,
};

static KEY_SET_ID_STRUCT_TYPE: DataType = t::UINT16
    .constrained(Constraint::Range(1, 65534))
    .nullable();
static CAT_VERSION_STRUCT_TYPE: DataType = t::UINT16
    .constrained(Constraint::Range(1, 65534))
    .nullable();
static GROUP_FIELDS: [Field; 6] = [
    f(0, "GroupID", &t::UINT64, "M"),
    f(1, "FriendlyName", &NAME, "M"),
    f(2, "GroupKeySetID", &KEY_SET_ID_STRUCT_TYPE, "M"),
    f(3, "GroupCAT", &CAT_ADD, "M"),
    f(4, "GroupCATVersion", &CAT_VERSION_STRUCT_TYPE, "M"),
    f(5, "GroupPermission", &PRIVILEGE, "M"),
];
/// DatastoreGroupInformationEntryStruct (11.24.5.5).
pub static GROUP_STRUCT: StructDef = StructDef {
    name: "DatastoreGroupInformationEntryStruct",
    fields: &GROUP_FIELDS,
    fabric_scoped: false,
};

static BINDING_TARGET_FIELDS: [Field; 4] = [
    f(1, "Node", &t::NODE_ID, "Endpoint"),
    f(2, "Group", &BINDING_GROUP, "!Endpoint"),
    f(3, "Endpoint", &t::ENDPOINT_NO, "!Group"),
    f(4, "Cluster", &t::CLUSTER_ID, "O"),
];
/// DatastoreBindingTargetStruct (11.24.5.6).
pub static BINDING_TARGET_STRUCT: StructDef = StructDef {
    name: "DatastoreBindingTargetStruct",
    fields: &BINDING_TARGET_FIELDS,
    fabric_scoped: false,
};
static BINDING_TARGET: DataType = st(Kind::Struct(&BINDING_TARGET_STRUCT), Constraint::All);

static ENDPOINT_BINDING_FIELDS: [Field; 5] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "EndpointID", &t::ENDPOINT_NO, "M"),
    f(2, "ListID", &t::UINT16, "M"),
    f(3, "Binding", &BINDING_TARGET, "M"),
    f(4, "StatusEntry", &STATUS_ENTRY, "M"),
];
/// DatastoreEndpointBindingEntryStruct (11.24.5.7).
pub static ENDPOINT_BINDING_STRUCT: StructDef = StructDef {
    name: "DatastoreEndpointBindingEntryStruct",
    fields: &ENDPOINT_BINDING_FIELDS,
    fabric_scoped: false,
};

static ENDPOINT_GROUP_FIELDS: [Field; 4] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "EndpointID", &t::ENDPOINT_NO, "M"),
    f(2, "GroupID", &t::GROUP_ID, "M"),
    f(3, "StatusEntry", &STATUS_ENTRY, "M"),
];
/// DatastoreEndpointGroupIDEntryStruct (11.24.5.8).
pub static ENDPOINT_GROUP_STRUCT: StructDef = StructDef {
    name: "DatastoreEndpointGroupIDEntryStruct",
    fields: &ENDPOINT_GROUP_FIELDS,
    fabric_scoped: false,
};

static ENDPOINT_FIELDS: [Field; 3] = [
    f(0, "EndpointID", &t::ENDPOINT_NO, "M"),
    f(1, "NodeID", &t::NODE_ID, "M"),
    f(2, "FriendlyName", &NAME, "M"),
];
/// DatastoreEndpointEntryStruct (11.24.5.9).
pub static ENDPOINT_STRUCT: StructDef = StructDef {
    name: "DatastoreEndpointEntryStruct",
    fields: &ENDPOINT_FIELDS,
    fabric_scoped: false,
};

static CLUSTER_NULL: DataType = t::CLUSTER_ID.nullable();
static ENDPOINT_NULL: DataType = t::ENDPOINT_NO.nullable();
static DEVICE_TYPE_NULL: DataType = t::DEVTYPE_ID.nullable();
static ACL_TARGET_FIELDS: [Field; 3] = [
    f(0, "Cluster", &CLUSTER_NULL, "M"),
    f(1, "Endpoint", &ENDPOINT_NULL, "M"),
    f(2, "DeviceType", &DEVICE_TYPE_NULL, "M"),
];
/// DatastoreAccessControlTargetStruct (11.24.5.11).
pub static ACL_TARGET_STRUCT: StructDef = StructDef {
    name: "DatastoreAccessControlTargetStruct",
    fields: &ACL_TARGET_FIELDS,
    fabric_scoped: false,
};
static ACL_TARGET: DataType = st(Kind::Struct(&ACL_TARGET_STRUCT), Constraint::All);
// The limits are those of the node the entry is for, which the Datastore
// does not know: the node itself refuses an entry past them.
static SUBJECTS: DataType = st(Kind::List(&t::SUBJECT_ID), Constraint::Desc).nullable();
static TARGETS: DataType = st(Kind::List(&ACL_TARGET), Constraint::Desc).nullable();
static ACE_FIELDS: [Field; 4] = [
    f(1, "Privilege", &PRIVILEGE, "M"),
    f(2, "AuthMode", &AUTH_MODE, "M"),
    f(3, "Subjects", &SUBJECTS, "M"),
    f(4, "Targets", &TARGETS, "M"),
];
/// DatastoreAccessControlEntryStruct (11.24.5.12).
pub static ACE_STRUCT: StructDef = StructDef {
    name: "DatastoreAccessControlEntryStruct",
    fields: &ACE_FIELDS,
    fabric_scoped: false,
};
static ACE: DataType = st(Kind::Struct(&ACE_STRUCT), Constraint::All);

static ACL_ENTRY_FIELDS: [Field; 4] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "ListID", &t::UINT16, "M"),
    f(2, "ACLEntry", &ACE, "M"),
    f(3, "StatusEntry", &STATUS_ENTRY, "M"),
];
/// DatastoreACLEntryStruct (11.24.5.13).
pub static ACL_ENTRY_STRUCT: StructDef = StructDef {
    name: "DatastoreACLEntryStruct",
    fields: &ACL_ENTRY_FIELDS,
    fabric_scoped: false,
};

static NODE_FIELDS: [Field; 3] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "FriendlyName", &NAME, "M"),
    f(2, "CommissioningStatusEntry", &STATUS_ENTRY, "M"),
];
/// DatastoreNodeInformationEntryStruct (11.24.5.14).
pub static NODE_STRUCT: StructDef = StructDef {
    name: "DatastoreNodeInformationEntryStruct",
    fields: &NODE_FIELDS,
    fabric_scoped: false,
};

static ADMIN_FIELDS: [Field; 4] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "FriendlyName", &NAME, "M"),
    f(2, "VendorID", &t::VENDOR_ID, "M"),
    f(3, "ICAC", &CERT, "M"),
];
/// DatastoreAdministratorInformationEntryStruct (11.24.5.15).
pub static ADMIN_STRUCT: StructDef = StructDef {
    name: "DatastoreAdministratorInformationEntryStruct",
    fields: &ADMIN_FIELDS,
    fabric_scoped: false,
};

static KEY_SET_FIELDS: [Field; 8] = [
    f(0, "GroupKeySetID", &t::UINT16, "M"),
    f(1, "GroupKeySecurityPolicy", &SECURITY_POLICY, "M"),
    f(2, "EpochKey0", &KEY, "M"),
    f(3, "EpochStartTime0", &START, "M"),
    f(4, "EpochKey1", &KEY, "M"),
    f(5, "EpochStartTime1", &START, "M"),
    f(6, "EpochKey2", &KEY, "M"),
    f(7, "EpochStartTime2", &START, "M"),
];
/// DatastoreGroupKeySetStruct (11.24.5.18), without the deprecated
/// GroupKeyMulticastPolicy field.
pub static KEY_SET_STRUCT: StructDef = StructDef {
    name: "DatastoreGroupKeySetStruct",
    fields: &KEY_SET_FIELDS,
    fabric_scoped: false,
};
static KEY_SET: DataType = st(Kind::Struct(&KEY_SET_STRUCT), Constraint::All);

// ----- attributes (11.24.6) -----------------------------------------------------

static KEY_SET_LIST: DataType = st(
    Kind::List(&KEY_SET),
    Constraint::Range(1, MAX_KEY_SETS as i128),
);
static GROUP_ENTRY: DataType = st(Kind::Struct(&GROUP_STRUCT), Constraint::All);
static GROUP_LIST: DataType = st(
    Kind::List(&GROUP_ENTRY),
    Constraint::Range(1, MAX_GROUPS as i128),
);
static NODE_ENTRY: DataType = st(Kind::Struct(&NODE_STRUCT), Constraint::All);
static NODE_LIST: DataType = st(Kind::List(&NODE_ENTRY), Constraint::Max(MAX_NODES as i128));
static ADMIN_ENTRY: DataType = st(Kind::Struct(&ADMIN_STRUCT), Constraint::All);
static ADMIN_LIST: DataType = st(
    Kind::List(&ADMIN_ENTRY),
    Constraint::Range(1, MAX_ADMINS as i128),
);
static ENDPOINT_GROUP_ENTRY: DataType = st(Kind::Struct(&ENDPOINT_GROUP_STRUCT), Constraint::All);
static ENDPOINT_GROUP_LIST: DataType = st(
    Kind::List(&ENDPOINT_GROUP_ENTRY),
    Constraint::Max(MAX_ENTRIES as i128),
);
static ENDPOINT_BINDING_ENTRY: DataType =
    st(Kind::Struct(&ENDPOINT_BINDING_STRUCT), Constraint::All);
static ENDPOINT_BINDING_LIST: DataType = st(
    Kind::List(&ENDPOINT_BINDING_ENTRY),
    Constraint::Max(MAX_ENTRIES as i128),
);
static NODE_KEY_SET_ENTRY: DataType = st(Kind::Struct(&NODE_KEY_SET_STRUCT), Constraint::All);
static NODE_KEY_SET_LIST: DataType = st(
    Kind::List(&NODE_KEY_SET_ENTRY),
    Constraint::Max(MAX_ENTRIES as i128),
);
static ACL_ENTRY: DataType = st(Kind::Struct(&ACL_ENTRY_STRUCT), Constraint::All);
static ACL_LIST: DataType = st(Kind::List(&ACL_ENTRY), Constraint::Max(MAX_ENTRIES as i128));
static ENDPOINT_ENTRY: DataType = st(Kind::Struct(&ENDPOINT_STRUCT), Constraint::All);
static ENDPOINT_LIST: DataType = st(
    Kind::List(&ENDPOINT_ENTRY),
    Constraint::Max(MAX_ENTRIES as i128),
);

const N: u16 = quality::NON_VOLATILE;
const A: Option<Privilege> = Some(Privilege::Administer);

const fn admin_ro(id: u32, name: &'static str, ty: &'static DataType) -> AttributeDef {
    AttributeDef::ro(id, name, ty, "M").access(A, None).q(N)
}

static ATTRIBUTES: [AttributeDef; 14] = [
    admin_ro(attr::ANCHOR_ROOT_CA, "AnchorRootCA", &CERT),
    admin_ro(attr::ANCHOR_NODE_ID, "AnchorNodeID", &t::NODE_ID),
    admin_ro(attr::ANCHOR_VENDOR_ID, "AnchorVendorID", &t::VENDOR_ID),
    admin_ro(attr::FRIENDLY_NAME, "FriendlyName", &NAME),
    admin_ro(attr::GROUP_KEY_SET_LIST, "GroupKeySetList", &KEY_SET_LIST),
    admin_ro(attr::GROUP_LIST, "GroupList", &GROUP_LIST),
    admin_ro(attr::NODE_LIST, "NodeList", &NODE_LIST),
    admin_ro(attr::ADMIN_LIST, "AdminList", &ADMIN_LIST),
    admin_ro(attr::STATUS, "Status", &STATUS_ENTRY),
    admin_ro(
        attr::ENDPOINT_GROUP_ID_LIST,
        "EndpointGroupIDList",
        &ENDPOINT_GROUP_LIST,
    ),
    admin_ro(
        attr::ENDPOINT_BINDING_LIST,
        "EndpointBindingList",
        &ENDPOINT_BINDING_LIST,
    ),
    admin_ro(
        attr::NODE_KEY_SET_LIST,
        "NodeKeySetList",
        &NODE_KEY_SET_LIST,
    ),
    admin_ro(attr::NODE_ACL_LIST, "NodeACLList", &ACL_LIST),
    admin_ro(attr::NODE_ENDPOINT_LIST, "NodeEndpointList", &ENDPOINT_LIST),
];

// ----- commands (11.24.7) ---------------------------------------------------------

static KEY_SET_FIELDS_CMD: [Field; 1] = [f(0, "GroupKeySet", &KEY_SET, "M")];
static KEY_SET_ID_FIELDS: [Field; 1] = [f(0, "GroupKeySetID", &t::UINT16, "M")];
static ADD_GROUP_FIELDS: [Field; 6] = [
    f(0, "GroupID", &t::GROUP_ID, "M"),
    f(1, "FriendlyName", &NAME, "M"),
    f(2, "GroupKeySetID", &KEY_SET_ID_ADD, "M"),
    f(3, "GroupCAT", &CAT_ADD, "M"),
    f(4, "GroupCATVersion", &CAT_VERSION_ADD, "M"),
    f(5, "GroupPermission", &PRIVILEGE, "M"),
];
static UPDATE_GROUP_FIELDS: [Field; 6] = [
    f(0, "GroupID", &t::GROUP_ID, "M"),
    f(1, "FriendlyName", &NAME_NULL, "M"),
    f(2, "GroupKeySetID", &KEY_SET_ID_UPDATE, "M"),
    f(3, "GroupCAT", &CAT_ADD, "M"),
    f(4, "GroupCATVersion", &CAT_VERSION_UPDATE, "M"),
    f(5, "GroupPermission", &PRIVILEGE_NULL, "M"),
];
static GROUP_ID_FIELDS: [Field; 1] = [f(0, "GroupID", &t::GROUP_ID, "M")];
static ADD_ADMIN_FIELDS: [Field; 4] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "FriendlyName", &NAME, "M"),
    f(2, "VendorID", &t::VENDOR_ID, "M"),
    f(3, "ICAC", &CERT, "M"),
];
static UPDATE_ADMIN_FIELDS: [Field; 3] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "FriendlyName", &NAME, "O"),
    f(2, "ICAC", &CERT, "O"),
];
static NODE_ID_FIELDS: [Field; 1] = [f(0, "NodeID", &t::NODE_ID, "M")];
static NODE_NAME_FIELDS: [Field; 2] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "FriendlyName", &NAME, "M"),
];
static UPDATE_ENDPOINT_FIELDS: [Field; 3] = [
    f(0, "EndpointID", &t::ENDPOINT_NO, "M"),
    f(1, "NodeID", &t::NODE_ID, "M"),
    f(2, "FriendlyName", &NAME, "M"),
];
static ENDPOINT_GROUP_CMD_FIELDS: [Field; 3] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "EndpointID", &t::ENDPOINT_NO, "M"),
    f(2, "GroupID", &t::GROUP_ID, "M"),
];
static ADD_BINDING_FIELDS: [Field; 3] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "EndpointID", &t::ENDPOINT_NO, "M"),
    f(2, "Binding", &BINDING_TARGET, "M"),
];
static REMOVE_BINDING_FIELDS: [Field; 3] = [
    f(0, "ListID", &t::UINT16, "M"),
    f(1, "EndpointID", &t::ENDPOINT_NO, "M"),
    f(2, "NodeID", &t::NODE_ID, "M"),
];
static ADD_ACL_FIELDS: [Field; 2] = [
    f(0, "NodeID", &t::NODE_ID, "M"),
    f(1, "ACLEntry", &ACE, "M"),
];
static REMOVE_ACL_FIELDS: [Field; 2] = [
    f(0, "ListID", &t::UINT16, "M"),
    f(1, "NodeID", &t::NODE_ID, "M"),
];

const fn admin_cmd(id: u32, name: &'static str, fields: &'static [Field]) -> CommandDef {
    CommandDef::request(id, name, Response::Status, fields, "M").privilege(Privilege::Administer)
}

static COMMANDS: [CommandDef; 20] = [
    admin_cmd(cmd::ADD_KEY_SET, "AddKeySet", &KEY_SET_FIELDS_CMD),
    admin_cmd(cmd::UPDATE_KEY_SET, "UpdateKeySet", &KEY_SET_FIELDS_CMD),
    admin_cmd(cmd::REMOVE_KEY_SET, "RemoveKeySet", &KEY_SET_ID_FIELDS),
    admin_cmd(cmd::ADD_GROUP, "AddGroup", &ADD_GROUP_FIELDS),
    admin_cmd(cmd::UPDATE_GROUP, "UpdateGroup", &UPDATE_GROUP_FIELDS),
    admin_cmd(cmd::REMOVE_GROUP, "RemoveGroup", &GROUP_ID_FIELDS),
    admin_cmd(cmd::ADD_ADMIN, "AddAdmin", &ADD_ADMIN_FIELDS),
    admin_cmd(cmd::UPDATE_ADMIN, "UpdateAdmin", &UPDATE_ADMIN_FIELDS),
    admin_cmd(cmd::REMOVE_ADMIN, "RemoveAdmin", &NODE_ID_FIELDS),
    admin_cmd(cmd::ADD_PENDING_NODE, "AddPendingNode", &NODE_NAME_FIELDS),
    admin_cmd(cmd::REFRESH_NODE, "RefreshNode", &NODE_ID_FIELDS),
    admin_cmd(cmd::UPDATE_NODE, "UpdateNode", &NODE_NAME_FIELDS),
    admin_cmd(cmd::REMOVE_NODE, "RemoveNode", &NODE_ID_FIELDS),
    admin_cmd(
        cmd::UPDATE_ENDPOINT_FOR_NODE,
        "UpdateEndpointForNode",
        &UPDATE_ENDPOINT_FIELDS,
    ),
    admin_cmd(
        cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
        "AddGroupIDToEndpointForNode",
        &ENDPOINT_GROUP_CMD_FIELDS,
    ),
    admin_cmd(
        cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
        "RemoveGroupIDFromEndpointForNode",
        &ENDPOINT_GROUP_CMD_FIELDS,
    ),
    admin_cmd(
        cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE,
        "AddBindingToEndpointForNode",
        &ADD_BINDING_FIELDS,
    ),
    admin_cmd(
        cmd::REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE,
        "RemoveBindingFromEndpointForNode",
        &REMOVE_BINDING_FIELDS,
    ),
    admin_cmd(cmd::ADD_ACL_TO_NODE, "AddACLToNode", &ADD_ACL_FIELDS),
    admin_cmd(
        cmd::REMOVE_ACL_FROM_NODE,
        "RemoveACLFromNode",
        &REMOVE_ACL_FIELDS,
    ),
];

/// The cluster definition (11.24).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "JointFabricDatastore",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

// ----- values -------------------------------------------------------------------

/// DatastoreStateEnum (11.24.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DatastoreState {
    /// The operation on the target is still to be carried out.
    Pending = 0,
    /// The operation is done.
    Committed = 1,
    /// A removal is still to be carried out.
    DeletePending = 2,
    /// The operation failed; the FailureCode says how.
    CommitFailed = 3,
}

impl DatastoreState {
    fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::Pending,
            1 => Self::Committed,
            2 => Self::DeletePending,
            3 => Self::CommitFailed,
            _ => return None,
        })
    }
}

/// DatastoreStatusEntryStruct (11.24.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusEntry {
    /// State.
    pub state: DatastoreState,
    /// UpdateTimestamp, epoch-s: when the state last changed.
    pub update_timestamp: u32,
    /// FailureCode: the status of the last failure, with CommitFailed.
    pub failure_code: u8,
}

impl StatusEntry {
    /// A state as of `at`, with no failure.
    pub fn new(state: DatastoreState, at: u32) -> Self {
        Self {
            state,
            update_timestamp: at,
            failure_code: 0,
        }
    }
}

/// DatastoreAccessControlEntryPrivilegeEnum (11.24.5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AclPrivilege {
    /// View.
    View = 1,
    /// Operate.
    Operate = 3,
    /// Manage.
    Manage = 4,
    /// Administer.
    Administer = 5,
}

impl AclPrivilege {
    fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            1 => Self::View,
            3 => Self::Operate,
            4 => Self::Manage,
            5 => Self::Administer,
            _ => return None,
        })
    }
}

/// DatastoreAccessControlEntryAuthModeEnum (11.24.5.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AclAuthMode {
    /// PASE.
    Pase = 1,
    /// CASE.
    Case = 2,
    /// Group.
    Group = 3,
}

impl AclAuthMode {
    fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            1 => Self::Pase,
            2 => Self::Case,
            3 => Self::Group,
            _ => return None,
        })
    }
}

/// One epoch key of a key set: the key and its start time, each nullable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochKey {
    /// EpochKeyN.
    pub key: Option<[u8; 16]>,
    /// EpochStartTimeN, epoch-us.
    pub start_time: Option<u64>,
}

/// DatastoreGroupKeySetStruct (11.24.5.18). Its only security policy is
/// TrustFirst (11.24.5.16); the deprecated GroupKeyMulticastPolicy is left
/// out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupKeySet {
    /// GroupKeySetID.
    pub id: u16,
    /// EpochKey0 to EpochKey2 with their start times.
    pub epoch_keys: [EpochKey; 3],
}

/// DatastoreNodeKeySetEntryStruct (11.24.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeKeySetEntry {
    /// NodeID.
    pub node: u64,
    /// GroupKeySetID.
    pub key_set: u16,
    /// StatusEntry.
    pub status: StatusEntry,
    pub(crate) removing: bool,
}

/// DatastoreGroupInformationEntryStruct (11.24.5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupEntry {
    /// GroupID.
    pub group: u16,
    /// FriendlyName.
    pub name: String,
    /// GroupKeySetID.
    pub key_set: Option<u16>,
    /// GroupCAT.
    pub cat: Option<u16>,
    /// GroupCATVersion.
    pub cat_version: Option<u16>,
    /// GroupPermission.
    pub permission: AclPrivilege,
}

/// DatastoreBindingTargetStruct (11.24.5.6): a node and endpoint, or a
/// group, optionally of one cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BindingTarget {
    /// Node.
    pub node: Option<u64>,
    /// Group.
    pub group: Option<u16>,
    /// Endpoint.
    pub endpoint: Option<u16>,
    /// Cluster.
    pub cluster: Option<u32>,
}

impl BindingTarget {
    /// Whether the fields present make a target: a Node with an Endpoint,
    /// or a Group (not 0) alone (CORE-11.24.5.6-001 to -003).
    pub fn valid(&self) -> bool {
        match (self.node, self.group, self.endpoint) {
            (Some(_), None, Some(_)) => true,
            (None, Some(g), None) => g != 0,
            _ => false,
        }
    }
}

/// DatastoreEndpointBindingEntryStruct (11.24.5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointBindingEntry {
    /// NodeID.
    pub node: u64,
    /// EndpointID.
    pub endpoint: u16,
    /// ListID.
    pub list_id: u16,
    /// Binding.
    pub binding: BindingTarget,
    /// StatusEntry.
    pub status: StatusEntry,
    pub(crate) removing: bool,
}

/// DatastoreEndpointGroupIDEntryStruct (11.24.5.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointGroupEntry {
    /// NodeID.
    pub node: u64,
    /// EndpointID.
    pub endpoint: u16,
    /// GroupID.
    pub group: u16,
    /// StatusEntry.
    pub status: StatusEntry,
    pub(crate) removing: bool,
}

/// DatastoreEndpointEntryStruct (11.24.5.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointEntry {
    /// EndpointID.
    pub endpoint: u16,
    /// NodeID.
    pub node: u64,
    /// FriendlyName.
    pub name: String,
}

/// DatastoreAccessControlTargetStruct (11.24.5.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AclTarget {
    /// Cluster.
    pub cluster: Option<u32>,
    /// Endpoint.
    pub endpoint: Option<u16>,
    /// DeviceType.
    pub device_type: Option<u32>,
}

/// DatastoreAccessControlEntryStruct (11.24.5.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessControlEntry {
    /// Privilege.
    pub privilege: AclPrivilege,
    /// AuthMode.
    pub auth_mode: AclAuthMode,
    /// Subjects.
    pub subjects: Option<Vec<u64>>,
    /// Targets.
    pub targets: Option<Vec<AclTarget>>,
}

/// DatastoreACLEntryStruct (11.24.5.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclEntry {
    /// NodeID.
    pub node: u64,
    /// ListID.
    pub list_id: u16,
    /// ACLEntry.
    pub entry: AccessControlEntry,
    /// StatusEntry.
    pub status: StatusEntry,
    pub(crate) removing: bool,
}

/// DatastoreNodeInformationEntryStruct (11.24.5.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeEntry {
    /// NodeID.
    pub node: u64,
    /// FriendlyName.
    pub name: String,
    /// CommissioningStatusEntry.
    pub status: StatusEntry,
}

/// DatastoreAdministratorInformationEntryStruct (11.24.5.15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminEntry {
    /// NodeID.
    pub node: u64,
    /// FriendlyName.
    pub name: String,
    /// VendorID.
    pub vendor_id: u16,
    /// ICAC.
    pub icac: Vec<u8>,
}

// ----- TLV --------------------------------------------------------------------------

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn uint(v: impl Into<u64>) -> Value {
    Value::Unsigned(v.into())
}

fn opt<T: Into<u64>>(v: Option<T>) -> Value {
    v.map_or(Value::Null, |x| Value::Unsigned(x.into()))
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn get(v: &Value, n: u8) -> Option<&Value> {
    crate::fields::get(v, n)
}

fn get_uint(v: &Value, n: u8) -> Option<u64> {
    crate::fields::uint(v, n)
}

fn get_small<T: TryFrom<u64>>(v: &Value, n: u8) -> Option<T> {
    T::try_from(get_uint(v, n)?).ok()
}

fn get_string(v: &Value, n: u8) -> Option<String> {
    crate::fields::string(v, n)
        .filter(|s| s.len() <= MAX_NAME)
        .map(String::from)
}

/// A nullable unsigned field: `Some(None)` for null, `None` for absent or
/// of the wrong type.
fn get_nullable<T: TryFrom<u64>>(v: &Value, n: u8) -> Option<Option<T>> {
    match get(v, n)? {
        Value::Null => Some(None),
        Value::Unsigned(x) => T::try_from(*x).ok().map(Some),
        _ => None,
    }
}

fn items(v: &Value) -> Option<&[Element]> {
    match v {
        Value::Array(a) | Value::List(a) => Some(a),
        _ => None,
    }
}

impl StatusEntry {
    /// As a DatastoreStatusEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.state as u8)),
            ctx(1, uint(self.update_timestamp)),
            ctx(2, uint(self.failure_code)),
        ])
    }

    /// From a DatastoreStatusEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            state: DatastoreState::from_u64(get_uint(v, 0)?)?,
            update_timestamp: get_small(v, 1)?,
            failure_code: get_small(v, 2)?,
        })
    }
}

impl GroupKeySet {
    /// As a DatastoreGroupKeySetStruct.
    pub fn to_value(&self) -> Value {
        let mut m = vec![ctx(0, uint(self.id)), ctx(1, uint(0u8))];
        for (i, k) in self.epoch_keys.iter().enumerate() {
            let n = 2 + 2 * i as u8;
            m.push(ctx(
                n,
                k.key.map_or(Value::Null, |k| Value::Bytes(k.to_vec())),
            ));
            m.push(ctx(n + 1, opt(k.start_time)));
        }
        Value::Structure(m)
    }

    /// From a DatastoreGroupKeySetStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        if get_uint(v, 1)? != 0 {
            return None;
        }
        let mut epoch_keys = [EpochKey::default(); 3];
        for (i, k) in epoch_keys.iter_mut().enumerate() {
            let n = 2 + 2 * i as u8;
            k.key = match get(v, n)? {
                Value::Null => None,
                Value::Bytes(b) => Some(b.as_slice().try_into().ok()?),
                _ => return None,
            };
            k.start_time = get_nullable(v, n + 1)?;
        }
        Some(Self {
            id: get_small(v, 0)?,
            epoch_keys,
        })
    }
}

impl NodeKeySetEntry {
    /// As a DatastoreNodeKeySetEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.node)),
            ctx(1, uint(self.key_set)),
            ctx(2, self.status.to_value()),
        ])
    }

    /// From a DatastoreNodeKeySetEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            node: get_uint(v, 0)?,
            key_set: get_small(v, 1)?,
            status: StatusEntry::from_value(get(v, 2)?)?,
            removing: false,
        })
    }
}

impl GroupEntry {
    /// As a DatastoreGroupInformationEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.group)),
            ctx(1, Value::Utf8(self.name.clone())),
            ctx(2, opt(self.key_set)),
            ctx(3, opt(self.cat)),
            ctx(4, opt(self.cat_version)),
            ctx(5, uint(self.permission as u8)),
        ])
    }

    /// From a DatastoreGroupInformationEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            group: get_small(v, 0)?,
            name: get_string(v, 1)?,
            key_set: get_nullable(v, 2)?,
            cat: get_nullable(v, 3)?,
            cat_version: get_nullable(v, 4)?,
            permission: AclPrivilege::from_u64(get_uint(v, 5)?)?,
        })
    }

    /// Whether the entry keeps the rules of 11.24.5.5: no key set for an
    /// Administer or Manage group, a CAT version exactly with a CAT, and
    /// values in their ranges.
    pub fn valid(&self) -> bool {
        let no_keys = matches!(
            self.permission,
            AclPrivilege::Administer | AclPrivilege::Manage
        );
        (!no_keys || self.key_set.is_none())
            && self.key_set.is_none_or(|k| (1..=65534).contains(&k))
            && self.cat.is_some() == self.cat_version.is_some()
            && self.cat_version.is_none_or(|v| (1..=65534).contains(&v))
            && self.name.len() <= MAX_NAME
    }
}

impl BindingTarget {
    /// As a DatastoreBindingTargetStruct.
    pub fn to_value(&self) -> Value {
        let mut m = Vec::new();
        if let Some(n) = self.node {
            m.push(ctx(1, uint(n)));
        }
        if let Some(g) = self.group {
            m.push(ctx(2, uint(g)));
        }
        if let Some(e) = self.endpoint {
            m.push(ctx(3, uint(e)));
        }
        if let Some(c) = self.cluster {
            m.push(ctx(4, uint(c)));
        }
        Value::Structure(m)
    }

    /// From a DatastoreBindingTargetStruct, as given: see
    /// [`BindingTarget::valid`].
    pub fn from_value(v: &Value) -> Option<Self> {
        let field = |n: u8| -> Option<Option<u64>> {
            match get(v, n) {
                None => Some(None),
                Some(Value::Unsigned(x)) => Some(Some(*x)),
                Some(_) => None,
            }
        };
        Some(Self {
            node: field(1)?,
            group: field(2)?.map(u16::try_from).transpose().ok()?,
            endpoint: field(3)?.map(u16::try_from).transpose().ok()?,
            cluster: field(4)?.map(u32::try_from).transpose().ok()?,
        })
    }
}

impl EndpointBindingEntry {
    /// As a DatastoreEndpointBindingEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.node)),
            ctx(1, uint(self.endpoint)),
            ctx(2, uint(self.list_id)),
            ctx(3, self.binding.to_value()),
            ctx(4, self.status.to_value()),
        ])
    }

    /// From a DatastoreEndpointBindingEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            node: get_uint(v, 0)?,
            endpoint: get_small(v, 1)?,
            list_id: get_small(v, 2)?,
            binding: BindingTarget::from_value(get(v, 3)?)?,
            status: StatusEntry::from_value(get(v, 4)?)?,
            removing: false,
        })
    }
}

impl EndpointGroupEntry {
    /// As a DatastoreEndpointGroupIDEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.node)),
            ctx(1, uint(self.endpoint)),
            ctx(2, uint(self.group)),
            ctx(3, self.status.to_value()),
        ])
    }

    /// From a DatastoreEndpointGroupIDEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            node: get_uint(v, 0)?,
            endpoint: get_small(v, 1)?,
            group: get_small(v, 2)?,
            status: StatusEntry::from_value(get(v, 3)?)?,
            removing: false,
        })
    }
}

impl EndpointEntry {
    /// As a DatastoreEndpointEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.endpoint)),
            ctx(1, uint(self.node)),
            ctx(2, Value::Utf8(self.name.clone())),
        ])
    }

    /// From a DatastoreEndpointEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            endpoint: get_small(v, 0)?,
            node: get_uint(v, 1)?,
            name: get_string(v, 2)?,
        })
    }
}

impl AclTarget {
    /// As a DatastoreAccessControlTargetStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, opt(self.cluster)),
            ctx(1, opt(self.endpoint)),
            ctx(2, opt(self.device_type)),
        ])
    }

    /// From a DatastoreAccessControlTargetStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            cluster: get_nullable(v, 0)?,
            endpoint: get_nullable(v, 1)?,
            device_type: get_nullable(v, 2)?,
        })
    }
}

impl AccessControlEntry {
    /// As a DatastoreAccessControlEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(1, uint(self.privilege as u8)),
            ctx(2, uint(self.auth_mode as u8)),
            ctx(
                3,
                self.subjects
                    .as_ref()
                    .map_or(Value::Null, |s| list(s.iter().map(|x| uint(*x)))),
            ),
            ctx(
                4,
                self.targets
                    .as_ref()
                    .map_or(Value::Null, |t| list(t.iter().map(AclTarget::to_value))),
            ),
        ])
    }

    /// From a DatastoreAccessControlEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        let subjects = match get(v, 3)? {
            Value::Null => None,
            l => Some(
                items(l)?
                    .iter()
                    .map(|e| match e.value {
                        Value::Unsigned(s) => Some(s),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?,
            ),
        };
        let targets = match get(v, 4)? {
            Value::Null => None,
            l => Some(
                items(l)?
                    .iter()
                    .map(|e| AclTarget::from_value(&e.value))
                    .collect::<Option<Vec<_>>>()?,
            ),
        };
        Some(Self {
            privilege: AclPrivilege::from_u64(get_uint(v, 1)?)?,
            auth_mode: AclAuthMode::from_u64(get_uint(v, 2)?)?,
            subjects,
            targets,
        })
    }
}

impl AclEntry {
    /// As a DatastoreACLEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.node)),
            ctx(1, uint(self.list_id)),
            ctx(2, self.entry.to_value()),
            ctx(3, self.status.to_value()),
        ])
    }

    /// From a DatastoreACLEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            node: get_uint(v, 0)?,
            list_id: get_small(v, 1)?,
            entry: AccessControlEntry::from_value(get(v, 2)?)?,
            status: StatusEntry::from_value(get(v, 3)?)?,
            removing: false,
        })
    }
}

impl NodeEntry {
    /// As a DatastoreNodeInformationEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.node)),
            ctx(1, Value::Utf8(self.name.clone())),
            ctx(2, self.status.to_value()),
        ])
    }

    /// From a DatastoreNodeInformationEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            node: get_uint(v, 0)?,
            name: get_string(v, 1)?,
            status: StatusEntry::from_value(get(v, 2)?)?,
        })
    }
}

impl AdminEntry {
    /// As a DatastoreAdministratorInformationEntryStruct.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, uint(self.node)),
            ctx(1, Value::Utf8(self.name.clone())),
            ctx(2, uint(self.vendor_id)),
            ctx(3, Value::Bytes(self.icac.clone())),
        ])
    }

    /// From a DatastoreAdministratorInformationEntryStruct.
    pub fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            node: get_uint(v, 0)?,
            name: get_string(v, 1)?,
            vendor_id: get_small(v, 2)?,
            icac: crate::fields::bytes(v, 3)
                .filter(|b| b.len() <= MAX_CERT)?
                .to_vec(),
        })
    }
}

// ----- the Datastore ----------------------------------------------------------------

/// What the application is asked to do on a node of the Joint Fabric, on
/// the fabric the Datastore serves. Each change is answered with
/// [`Datastore::completed`], a read with [`Datastore::read_completed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeOp {
    /// Read the node and answer with its [`NodeContents`] (11.24.7.11).
    Read,
    /// Write this group key set on the node, adding or replacing it
    /// (Group Key Management KeySetWrite).
    WriteKeySet(GroupKeySet),
    /// Remove the key set with this ID from the node.
    RemoveKeySet(u16),
    /// Put the endpoint in the group, with this name, and map the group to
    /// the key set if there is one (Groups AddGroup and the Group Key Map).
    AddGroup {
        /// The endpoint.
        endpoint: u16,
        /// The group.
        group: u16,
        /// Its friendly name.
        name: String,
        /// Its key set.
        key_set: Option<u16>,
    },
    /// Take the endpoint out of the group.
    RemoveGroup {
        /// The endpoint.
        endpoint: u16,
        /// The group.
        group: u16,
    },
    /// Add the binding to the endpoint's Binding cluster.
    AddBinding {
        /// The endpoint.
        endpoint: u16,
        /// The binding.
        binding: BindingTarget,
    },
    /// Remove the binding from the endpoint's Binding cluster.
    RemoveBinding {
        /// The endpoint.
        endpoint: u16,
        /// The binding.
        binding: BindingTarget,
    },
    /// Add the entry to the node's ACL.
    AddAcl(AccessControlEntry),
    /// Replace the entry `old` of the node's ACL by `new`.
    UpdateAcl {
        /// The entry as the node has it.
        old: AccessControlEntry,
        /// The entry it becomes.
        new: AccessControlEntry,
    },
    /// Remove the entry from the node's ACL.
    RemoveAcl(AccessControlEntry),
}

impl NodeOp {
    /// Whether the operation takes something off the node.
    pub fn is_removal(&self) -> bool {
        matches!(
            self,
            NodeOp::RemoveKeySet(_)
                | NodeOp::RemoveGroup { .. }
                | NodeOp::RemoveBinding { .. }
                | NodeOp::RemoveAcl(_)
        )
    }
}

/// What the Datastore asks of the application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DatastoreRequest {
    /// Carry out `op` on node `node` of the Joint Fabric anchored on
    /// `fabric`, and answer with request `id`.
    Node {
        /// Names the request in the answer.
        id: u64,
        /// The fabric of the Datastore.
        fabric: u8,
        /// The node.
        node: u64,
        /// What to do.
        op: NodeOp,
    },
    /// A list of the Datastore reached its capacity: tell the user, who
    /// may purge the data of unused nodes (RemoveNode, as a local
    /// administrator through [`Datastore::command`]) (11.24.4).
    Full {
        /// The fabric of the Datastore.
        fabric: u8,
        /// The attribute that is full.
        attribute: u32,
    },
}

/// What the application read from a node for a refresh (11.24.7.11).
/// Everything is as the node holds it for the Joint Fabric's fabric.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeContents {
    /// The endpoints of the root endpoint's PartsList.
    pub endpoints: Vec<u16>,
    /// The groups of each endpoint: (endpoint, group).
    pub groups: Vec<(u16, u16)>,
    /// The bindings of each endpoint: (endpoint, binding).
    pub bindings: Vec<(u16, BindingTarget)>,
    /// The IDs of the group key sets the node holds.
    pub key_sets: Vec<u16>,
    /// The node's ACL entries.
    pub acl: Vec<AccessControlEntry>,
}

/// The Joint Fabric the node anchors on a fabric, as the Datastore starts
/// with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Formation {
    /// AnchorRootCA: the Anchor Root CA certificate, at most 400 octets.
    pub anchor_root_ca: Vec<u8>,
    /// AnchorNodeID.
    pub anchor_node: u64,
    /// AnchorVendorID.
    pub anchor_vendor: u16,
    /// FriendlyName of the Joint Fabric, at most 32 octets.
    pub name: String,
    /// The IPK as GroupKeySetID 0 (11.24.6.5).
    pub ipk: GroupKeySet,
    /// The Anchor Administrator, entry 0 of AdminList (11.24.6.8).
    pub anchor: AdminEntry,
    /// The group of the Administrator CAT (11.24.6.6).
    pub administrator_group: GroupEntry,
    /// The group of the Anchor CAT.
    pub anchor_group: GroupEntry,
}

/// Why a [`Formation`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormError {
    /// The node already anchors a Joint Fabric on the fabric.
    Formed,
    /// A value is out of its range: names, certificates, the IPK's ID, or
    /// the two groups' CATs, permissions and IDs.
    Invalid,
}

/// The Datastore's settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// How often the node reviews its data for changes it still has to
    /// carry to nodes (11.24.4.3). `None`: only when the application asks,
    /// with [`Datastore::review`].
    pub review_interval: Option<Duration>,
}

/// The data of one Joint Fabric: the attributes as the fabric reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Store {
    /// AnchorRootCA.
    pub anchor_root_ca: Vec<u8>,
    /// AnchorNodeID.
    pub anchor_node: u64,
    /// AnchorVendorID.
    pub anchor_vendor: u16,
    /// FriendlyName.
    pub name: String,
    /// GroupKeySetList.
    pub key_sets: Vec<GroupKeySet>,
    /// GroupList.
    pub groups: Vec<GroupEntry>,
    /// NodeList.
    pub nodes: Vec<NodeEntry>,
    /// AdminList.
    pub admins: Vec<AdminEntry>,
    /// Status.
    pub status: StatusEntry,
    /// EndpointGroupIDList.
    pub endpoint_groups: Vec<EndpointGroupEntry>,
    /// EndpointBindingList.
    pub bindings: Vec<EndpointBindingEntry>,
    /// NodeKeySetList.
    pub node_key_sets: Vec<NodeKeySetEntry>,
    /// NodeACLList.
    pub acls: Vec<AclEntry>,
    /// NodeEndpointList.
    pub endpoints: Vec<EndpointEntry>,
    next_binding: u16,
    next_acl: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Read,
    KeySet(u16),
    Group(u16, u16),
    Binding(u16),
    Acl(u16),
}

#[derive(Clone, Copy, Debug)]
struct Job {
    fabric: u8,
    node: u64,
    target: Target,
    /// On failure the entry stays as it was, for a later refresh to
    /// carry out; otherwise it becomes CommitFailed.
    keep_on_failure: bool,
    refresh: bool,
}

#[derive(Clone, Debug, Default)]
struct Refresh {
    /// Whether the refresh is a RefreshNode, which moves the node's
    /// CommissioningStatusEntry; a review leaves it.
    commissioning: bool,
    read_done: bool,
    jobs: BTreeSet<u64>,
}

/// Whether a failure may pass if tried again (11.24.7.11 step 3.D.II):
/// TIMEOUT and BUSY. A node that cannot be reached is a TIMEOUT.
pub fn recoverable(code: u8) -> bool {
    code == Status::TIMEOUT.0 || code == Status::BUSY.0
}

/// A CASE subject of the CAT with this identifier, at least at `version`.
fn holds_cat(subjects: &[u64], id: u16, version: u16) -> bool {
    subjects
        .iter()
        .skip(1)
        .any(|&s| is_cat(s) && (s >> 16) as u16 == id && (s as u16) >= version && s as u16 != 0)
}

/// The subject of a CAT.
pub fn cat_subject(id: u16, version: u16) -> u64 {
    weft_im::acl::cat_subject(u32::from(id) << 16 | u32::from(version))
}

trait Tracked {
    fn status(&mut self) -> &mut StatusEntry;
    fn removing(&mut self) -> &mut bool;
}

macro_rules! tracked {
    ($($t:ty),*) => {$(
        impl Tracked for $t {
            fn status(&mut self) -> &mut StatusEntry {
                &mut self.status
            }
            fn removing(&mut self) -> &mut bool {
                &mut self.removing
            }
        }
    )*};
}
tracked!(
    NodeKeySetEntry,
    EndpointGroupEntry,
    EndpointBindingEntry,
    AclEntry
);

/// Applies an answer to the entry at `i`: removed when a removal went
/// through, Committed when an addition did, otherwise left as it was or
/// CommitFailed with the code.
fn settle<T: Tracked>(
    list: &mut Vec<T>,
    i: usize,
    outcome: Result<(), Status>,
    keep: bool,
    at: u32,
) {
    let removing = *list[i].removing();
    match outcome {
        Ok(()) if removing => {
            list.remove(i);
        }
        Ok(()) => *list[i].status() = StatusEntry::new(DatastoreState::Committed, at),
        Err(_) if keep => {}
        Err(s) => {
            *list[i].status() = StatusEntry {
                state: DatastoreState::CommitFailed,
                update_timestamp: at,
                failure_code: s.0,
            };
        }
    }
}

/// Marks an entry for addition (Pending) or removal (DeletePending).
fn mark<T: Tracked>(e: &mut T, removing: bool, at: u32) {
    *e.removing() = removing;
    *e.status() = StatusEntry::new(
        if removing {
            DatastoreState::DeletePending
        } else {
            DatastoreState::Pending
        },
        at,
    );
}

/// Counts up from `next` past 65535 to 0, skipping identifiers in use.
fn allocate(next: &mut u16, used: impl Fn(u16) -> bool) -> Option<u16> {
    for _ in 0..=u16::MAX as u32 {
        let id = *next;
        *next = next.wrapping_add(1);
        if !used(id) {
            return Some(id);
        }
    }
    None
}

/// The Joint Fabric Datastores the node keeps, one per fabric it anchors.
#[derive(Debug)]
pub struct Datastore {
    config: Config,
    stores: BTreeMap<u8, Store>,
    jobs: BTreeMap<u64, Job>,
    refreshes: BTreeMap<(u8, u64), Refresh>,
    requests: Vec<DatastoreRequest>,
    next_job: u64,
    changes: Vec<u32>,
    dirty: bool,
    utc: u32,
    next_review: Option<Instant>,
}

type Answer = Result<(), Status>;

impl Datastore {
    /// A Datastore that anchors no Joint Fabric yet.
    pub fn new(config: Config, now: Instant) -> Self {
        let next_review = config.review_interval.map(|d| now + d);
        Self {
            config,
            stores: BTreeMap::new(),
            jobs: BTreeMap::new(),
            refreshes: BTreeMap::new(),
            requests: Vec::new(),
            next_job: 1,
            changes: Vec::new(),
            dirty: false,
            utc: 0,
            next_review,
        }
    }

    /// The settings.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Sets the UTC time, epoch-s, that stamps the state changes.
    pub(crate) fn set_utc(&mut self, utc: u32) {
        self.utc = utc;
    }

    fn changed(&mut self, a: u32) {
        if !self.changes.contains(&a) {
            self.changes.push(a);
        }
        self.dirty = true;
    }

    /// The attributes that changed since the last call.
    pub(crate) fn take_changes(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.changes)
    }

    /// Whether the stored data changed since the last call.
    pub(crate) fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// Takes what the application is asked to do.
    pub fn take_requests(&mut self) -> Vec<DatastoreRequest> {
        std::mem::take(&mut self.requests)
    }

    /// The fabrics on which the node anchors a Joint Fabric.
    pub fn fabrics(&self) -> Vec<u8> {
        self.stores.keys().copied().collect()
    }

    /// The data of the Joint Fabric anchored on `fabric`.
    pub fn store(&self, fabric: u8) -> Option<&Store> {
        self.stores.get(&fabric)
    }

    /// The node starts acting as the Anchor Administrator of a Joint
    /// Fabric on `fabric`: the cluster becomes accessible there, with the
    /// IPK, the Anchor Administrator and the two CAT groups, and Status
    /// Committed.
    pub fn form(&mut self, fabric: u8, f: Formation) -> Result<(), FormError> {
        if self.stores.contains_key(&fabric) {
            return Err(FormError::Formed);
        }
        let cat_group = |g: &GroupEntry, cat: u16| {
            g.cat == Some(cat) && g.permission == AclPrivilege::Administer && g.valid()
        };
        if fabric == 0
            || f.anchor_root_ca.len() > MAX_CERT
            || f.name.len() > MAX_NAME
            || f.ipk.id != 0
            || f.anchor.name.len() > MAX_NAME
            || f.anchor.icac.len() > MAX_CERT
            || !cat_group(&f.administrator_group, ADMINISTRATOR_CAT)
            || !cat_group(&f.anchor_group, ANCHOR_CAT)
            || f.administrator_group.group == f.anchor_group.group
        {
            return Err(FormError::Invalid);
        }
        let at = self.utc;
        self.stores.insert(
            fabric,
            Store {
                anchor_root_ca: f.anchor_root_ca,
                anchor_node: f.anchor_node,
                anchor_vendor: f.anchor_vendor,
                name: f.name,
                key_sets: vec![f.ipk],
                groups: vec![f.administrator_group, f.anchor_group],
                nodes: Vec::new(),
                admins: vec![f.anchor],
                status: StatusEntry::new(DatastoreState::Committed, at),
                endpoint_groups: Vec::new(),
                bindings: Vec::new(),
                node_key_sets: Vec::new(),
                acls: Vec::new(),
                endpoints: Vec::new(),
                next_binding: 0,
                next_acl: 0,
            },
        );
        for a in attr::ALL {
            self.changed(a);
        }
        Ok(())
    }

    /// The node stops acting as the Anchor Administrator on `fabric`, as
    /// when the Datastore has moved to another (11.24.6.9): its data goes,
    /// and the cluster is no longer accessible there.
    pub fn leave(&mut self, fabric: u8) -> bool {
        if self.stores.remove(&fabric).is_none() {
            return false;
        }
        self.jobs.retain(|_, j| j.fabric != fabric);
        self.refreshes.retain(|(f, _), _| *f != fabric);
        self.requests.retain(|r| match r {
            DatastoreRequest::Node { fabric: f, .. } | DatastoreRequest::Full { fabric: f, .. } => {
                *f != fabric
            }
        });
        for a in attr::ALL {
            self.changed(a);
        }
        true
    }

    /// The fabric was removed from the node.
    pub(crate) fn fabric_removed(&mut self, fabric: u8) {
        self.leave(fabric);
    }

    /// Factory reset: every Joint Fabric goes.
    pub(crate) fn factory_reset(&mut self) {
        for f in self.fabrics() {
            self.leave(f);
        }
    }

    /// The node takes over a Datastore it copied from the former Anchor
    /// Administrator (Core 12.2.6 step 4): every list as read, with the
    /// Status, AnchorNodeID and CAT versions the candidate set. Refused
    /// like [`Datastore::form`] when the node already anchors `fabric`, or
    /// when the copy lacks the two CAT groups.
    pub fn adopt(&mut self, fabric: u8, copy: &client::View) -> Result<(), FormError> {
        if self.stores.contains_key(&fabric) {
            return Err(FormError::Formed);
        }
        let has = |cat: u16| {
            copy.groups
                .iter()
                .any(|g| g.cat == Some(cat) && g.permission == AclPrivilege::Administer)
        };
        if fabric == 0
            || copy.anchor_root_ca.len() > MAX_CERT
            || copy.name.len() > MAX_NAME
            || !has(ADMINISTRATOR_CAT)
            || !has(ANCHOR_CAT)
            || copy.status.state == DatastoreState::CommitFailed
        {
            return Err(FormError::Invalid);
        }
        // List IDs continue after the highest one copied.
        let next = |ids: &mut dyn Iterator<Item = u16>| ids.max().map_or(0, |m| m.wrapping_add(1));
        self.stores.insert(
            fabric,
            Store {
                anchor_root_ca: copy.anchor_root_ca.clone(),
                anchor_node: copy.anchor_node,
                anchor_vendor: copy.anchor_vendor,
                name: copy.name.clone(),
                key_sets: copy.key_sets.clone(),
                groups: copy.groups.clone(),
                nodes: copy.nodes.clone(),
                admins: copy.admins.clone(),
                status: copy.status,
                endpoint_groups: copy.endpoint_groups.clone(),
                bindings: copy.bindings.clone(),
                node_key_sets: copy.node_key_sets.clone(),
                acls: copy.acls.clone(),
                endpoints: copy.endpoints.clone(),
                next_binding: next(&mut copy.bindings.iter().map(|b| b.list_id)),
                next_acl: next(&mut copy.acls.iter().map(|a| a.list_id)),
            },
        );
        for a in attr::ALL {
            self.changed(a);
        }
        Ok(())
    }

    /// Sets the Status attribute (11.24.6.9): Pending while the Datastore
    /// is not ready, DeletePending while it moves to another Anchor
    /// Administrator, Committed when ready. CommitFailed is not a state
    /// the Datastore itself takes, and is refused (`false`), as is a
    /// fabric the node does not anchor.
    pub fn set_status(&mut self, fabric: u8, state: DatastoreState) -> bool {
        let at = self.utc;
        if state == DatastoreState::CommitFailed {
            return false;
        }
        let Some(s) = self.stores.get_mut(&fabric) else {
            return false;
        };
        s.status = StatusEntry::new(state, at);
        self.changed(attr::STATUS);
        true
    }

    /// Sets FriendlyName (11.24.6.4); at most 32 octets.
    pub fn set_name(&mut self, fabric: u8, name: &str) -> bool {
        if name.len() > MAX_NAME {
            return false;
        }
        let Some(s) = self.stores.get_mut(&fabric) else {
            return false;
        };
        if s.name != name {
            s.name = name.into();
            self.changed(attr::FRIENDLY_NAME);
        }
        true
    }

    /// Whether a requester may use the Datastore of `fabric`: over CASE,
    /// with the Administrator CAT at the version of the Administrator group
    /// or later (CORE-11.24-003).
    pub fn admits(&self, fabric: u8, auth: Option<AuthMode>, subjects: &[u64]) -> bool {
        let Some(s) = self.stores.get(&fabric) else {
            return false;
        };
        let version = s
            .groups
            .iter()
            .find(|g| g.cat == Some(ADMINISTRATOR_CAT))
            .and_then(|g| g.cat_version)
            .unwrap_or(1);
        auth == Some(AuthMode::Case) && holds_cat(subjects, ADMINISTRATOR_CAT, version)
    }

    /// An attribute of the Datastore of `fabric`.
    pub fn read(&self, fabric: u8, attribute: u32) -> Result<Value, Status> {
        let s = self.stores.get(&fabric).ok_or(Status::UNSUPPORTED_ACCESS)?;
        Ok(match attribute {
            attr::ANCHOR_ROOT_CA => Value::Bytes(s.anchor_root_ca.clone()),
            attr::ANCHOR_NODE_ID => uint(s.anchor_node),
            attr::ANCHOR_VENDOR_ID => uint(s.anchor_vendor),
            attr::FRIENDLY_NAME => Value::Utf8(s.name.clone()),
            attr::GROUP_KEY_SET_LIST => list(s.key_sets.iter().map(GroupKeySet::to_value)),
            attr::GROUP_LIST => list(s.groups.iter().map(GroupEntry::to_value)),
            attr::NODE_LIST => list(s.nodes.iter().map(NodeEntry::to_value)),
            attr::ADMIN_LIST => list(s.admins.iter().map(AdminEntry::to_value)),
            attr::STATUS => s.status.to_value(),
            attr::ENDPOINT_GROUP_ID_LIST => {
                list(s.endpoint_groups.iter().map(EndpointGroupEntry::to_value))
            }
            attr::ENDPOINT_BINDING_LIST => {
                list(s.bindings.iter().map(EndpointBindingEntry::to_value))
            }
            attr::NODE_KEY_SET_LIST => list(s.node_key_sets.iter().map(NodeKeySetEntry::to_value)),
            attr::NODE_ACL_LIST => list(s.acls.iter().map(AclEntry::to_value)),
            attr::NODE_ENDPOINT_LIST => list(s.endpoints.iter().map(EndpointEntry::to_value)),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    // ----- requests to the application -----------------------------------------

    fn full(&mut self, fabric: u8, attribute: u32) -> Status {
        let r = DatastoreRequest::Full { fabric, attribute };
        if !self.requests.contains(&r) {
            self.requests.push(r);
        }
        Status::RESOURCE_EXHAUSTED
    }

    /// Asks the application to carry out `op`. A request still out for the
    /// same entry is superseded: its answer will be ignored.
    fn issue(
        &mut self,
        fabric: u8,
        node: u64,
        target: Target,
        op: NodeOp,
        keep: bool,
        refresh: bool,
    ) {
        let stale: Vec<u64> = self
            .jobs
            .iter()
            .filter(|(_, j)| j.fabric == fabric && j.node == node && j.target == target)
            .map(|(&id, _)| id)
            .collect();
        // A refresh that waited for a superseded request waits for the
        // new one instead, so that it still ends.
        let mut refresh = refresh;
        for id in stale {
            self.jobs.remove(&id);
            if let Some(r) = self.refreshes.get_mut(&(fabric, node))
                && r.jobs.remove(&id)
            {
                refresh = true;
            }
        }
        let id = self.next_job;
        self.next_job += 1;
        self.jobs.insert(
            id,
            Job {
                fabric,
                node,
                target,
                keep_on_failure: keep,
                refresh,
            },
        );
        if refresh && let Some(r) = self.refreshes.get_mut(&(fabric, node)) {
            r.jobs.insert(id);
        }
        self.requests.push(DatastoreRequest::Node {
            id,
            fabric,
            node,
            op,
        });
    }

    /// The application's answer to a change request: the entry is
    /// Committed or removed, or keeps the failure. `false` for a request
    /// that is no longer awaited.
    pub fn completed(&mut self, id: u64, outcome: Result<(), Status>) -> bool {
        match self.jobs.get(&id) {
            Some(j) if j.target != Target::Read => {}
            _ => return false,
        }
        let Some(job) = self.jobs.remove(&id) else {
            return false;
        };
        let at = self.utc;
        let keep = job.keep_on_failure;
        let Some(s) = self.stores.get_mut(&job.fabric) else {
            return false;
        };
        let n = job.node;
        let changed = match job.target {
            Target::Read => None,
            Target::KeySet(k) => s
                .node_key_sets
                .iter()
                .position(|e| e.node == n && e.key_set == k)
                .map(|i| {
                    settle(&mut s.node_key_sets, i, outcome, keep, at);
                    attr::NODE_KEY_SET_LIST
                }),
            Target::Group(ep, g) => s
                .endpoint_groups
                .iter()
                .position(|e| e.node == n && e.endpoint == ep && e.group == g)
                .map(|i| {
                    settle(&mut s.endpoint_groups, i, outcome, keep, at);
                    attr::ENDPOINT_GROUP_ID_LIST
                }),
            Target::Binding(l) => s
                .bindings
                .iter()
                .position(|e| e.node == n && e.list_id == l)
                .map(|i| {
                    settle(&mut s.bindings, i, outcome, keep, at);
                    attr::ENDPOINT_BINDING_LIST
                }),
            Target::Acl(l) => s
                .acls
                .iter()
                .position(|e| e.node == n && e.list_id == l)
                .map(|i| {
                    settle(&mut s.acls, i, outcome, keep, at);
                    attr::NODE_ACL_LIST
                }),
        };
        if let Some(a) = changed {
            self.changed(a);
        }
        if job.refresh {
            if let Some(r) = self.refreshes.get_mut(&(job.fabric, n)) {
                r.jobs.remove(&id);
            }
            self.finish_refresh(job.fabric, n);
        }
        true
    }

    /// The application's answer to a [`NodeOp::Read`]: the refresh goes on
    /// with what the node holds, or, when the node could not be read,
    /// ends with the node CommitFailed. `false` for a read that is no
    /// longer awaited.
    pub fn read_completed(&mut self, id: u64, outcome: Result<NodeContents, Status>) -> bool {
        match self.jobs.get(&id) {
            Some(j) if j.target == Target::Read => {}
            _ => return false,
        }
        let Some(job) = self.jobs.remove(&id) else {
            return false;
        };
        let key = (job.fabric, job.node);
        let Some(r) = self.refreshes.get_mut(&key) else {
            return false;
        };
        r.read_done = true;
        r.jobs.remove(&id);
        let commissioning = r.commissioning;
        match outcome {
            Ok(contents) => {
                self.reconcile(job.fabric, job.node, &contents);
                self.finish_refresh(job.fabric, job.node);
            }
            Err(s) => {
                self.refreshes.remove(&key);
                if commissioning {
                    self.set_node_status(
                        job.fabric,
                        job.node,
                        StatusEntry {
                            state: DatastoreState::CommitFailed,
                            update_timestamp: self.utc,
                            failure_code: s.0,
                        },
                    );
                }
            }
        }
        true
    }

    fn set_node_status(&mut self, fabric: u8, node: u64, status: StatusEntry) {
        if let Some(e) = self
            .stores
            .get_mut(&fabric)
            .and_then(|s| s.nodes.iter_mut().find(|e| e.node == node))
        {
            e.status = status;
            self.changed(attr::NODE_LIST);
        }
    }

    fn finish_refresh(&mut self, fabric: u8, node: u64) {
        let key = (fabric, node);
        let Some(r) = self.refreshes.get(&key) else {
            return;
        };
        if !r.read_done || !r.jobs.is_empty() {
            return;
        }
        let commissioning = r.commissioning;
        self.refreshes.remove(&key);
        if commissioning {
            let at = self.utc;
            self.set_node_status(
                fabric,
                node,
                StatusEntry::new(DatastoreState::Committed, at),
            );
        }
    }

    fn start_refresh(&mut self, fabric: u8, node: u64, commissioning: bool) {
        self.refreshes.insert(
            (fabric, node),
            Refresh {
                commissioning,
                read_done: false,
                jobs: BTreeSet::new(),
            },
        );
        self.issue(fabric, node, Target::Read, NodeOp::Read, false, true);
    }

    /// Whether a refresh of the node is under way.
    pub fn refreshing(&self, fabric: u8, node: u64) -> bool {
        self.refreshes.contains_key(&(fabric, node))
    }

    /// Reviews the data still to be carried to nodes (11.24.4.3): each node
    /// with an entry Pending, DeletePending or CommitFailed is refreshed,
    /// unless a refresh is already under way. Returns how many refreshes
    /// started. The nodes' CommissioningStatusEntry is left as it is.
    pub fn review(&mut self) -> usize {
        let mut due = Vec::new();
        for (&fabric, s) in &self.stores {
            let mut nodes = BTreeSet::new();
            let open = |st: &StatusEntry| st.state != DatastoreState::Committed;
            nodes.extend(
                s.node_key_sets
                    .iter()
                    .filter(|e| open(&e.status))
                    .map(|e| e.node),
            );
            nodes.extend(
                s.endpoint_groups
                    .iter()
                    .filter(|e| open(&e.status))
                    .map(|e| e.node),
            );
            nodes.extend(
                s.bindings
                    .iter()
                    .filter(|e| open(&e.status))
                    .map(|e| e.node),
            );
            nodes.extend(s.acls.iter().filter(|e| open(&e.status)).map(|e| e.node));
            for n in nodes {
                if !self.refreshes.contains_key(&(fabric, n)) {
                    due.push((fabric, n));
                }
            }
        }
        for &(f, n) in &due {
            self.start_refresh(f, n, false);
        }
        due.len()
    }

    /// When the next review is due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.next_review
    }

    /// Reviews when due, and schedules the next review.
    pub fn handle_timeout(&mut self, now: Instant) {
        let (Some(due), Some(every)) = (self.next_review, self.config.review_interval) else {
            return;
        };
        if now < due {
            return;
        }
        self.review();
        self.next_review = Some(now + every);
    }
}

/// Changes a command makes beyond the store: requests and attributes.
#[derive(Default)]
struct Effects {
    ops: Vec<(u64, Target, NodeOp, bool)>,
    changed: Vec<u32>,
    full: Option<u32>,
    refresh: Option<u64>,
}

impl Effects {
    fn op(&mut self, node: u64, target: Target, op: NodeOp, keep: bool) {
        self.ops.push((node, target, op, keep));
    }
    fn changed(&mut self, a: u32) {
        if !self.changed.contains(&a) {
            self.changed.push(a);
        }
    }
}

fn invalid() -> Status {
    Status::INVALID_COMMAND
}

/// A GroupCAT a client may set: generally available, not 0, and not the
/// Administrator or Anchor CAT (11.24.7.4, 11.24.7.5).
fn settable_cat(cat: u16) -> bool {
    (1..=MAX_GENERAL_CAT).contains(&cat)
}

/// Whether an ACL entry is the group's: a CASE entry naming its CAT, or a
/// Group entry naming its ID.
fn acl_of_group(e: &AccessControlEntry, g: &GroupEntry) -> bool {
    let subjects = e.subjects.as_deref().unwrap_or(&[]);
    match e.auth_mode {
        AclAuthMode::Case => g
            .cat
            .is_some_and(|c| subjects.iter().any(|&s| is_cat(s) && (s >> 16) as u16 == c)),
        AclAuthMode::Group => subjects.contains(&u64::from(g.group)),
        AclAuthMode::Pase => false,
    }
}

impl Store {
    fn node(&self, node: u64) -> bool {
        self.nodes.iter().any(|e| e.node == node)
    }

    fn endpoint(&self, node: u64, endpoint: u16) -> bool {
        self.endpoints
            .iter()
            .any(|e| e.node == node && e.endpoint == endpoint)
    }

    fn group(&self, group: u16) -> Option<&GroupEntry> {
        self.groups.iter().find(|g| g.group == group)
    }

    fn key_set(&self, id: u16) -> Option<&GroupKeySet> {
        self.key_sets.iter().find(|k| k.id == id)
    }

    /// Whether the node is still to hold key set `k` for a membership
    /// other than `except`'s group on `except`'s endpoint.
    fn key_set_used(&self, node: u64, k: u16, except: Option<(u16, u16)>) -> bool {
        self.endpoint_groups.iter().any(|e| {
            e.node == node
                && !e.removing
                && except != Some((e.endpoint, e.group))
                && self.group(e.group).and_then(|g| g.key_set) == Some(k)
        })
    }

    /// Makes sure the node is to hold key set `k`: an entry is added, or a
    /// removal under way turned back, as Pending, and the key set sent.
    fn want_key_set(
        &mut self,
        node: u64,
        k: u16,
        at: u32,
        fx: &mut Effects,
        keep: bool,
    ) -> Result<(), Status> {
        let ks = *self.key_set(k).ok_or(Status::NOT_FOUND)?;
        match self
            .node_key_sets
            .iter_mut()
            .find(|e| e.node == node && e.key_set == k)
        {
            Some(e) if !e.removing && e.status.state != DatastoreState::CommitFailed => {
                return Ok(());
            }
            Some(e) => mark(e, false, at),
            None => {
                if self.node_key_sets.len() >= MAX_ENTRIES {
                    fx.full = Some(attr::NODE_KEY_SET_LIST);
                    return Err(Status::RESOURCE_EXHAUSTED);
                }
                self.node_key_sets.push(NodeKeySetEntry {
                    node,
                    key_set: k,
                    status: StatusEntry::new(DatastoreState::Pending, at),
                    removing: false,
                });
            }
        }
        fx.changed(attr::NODE_KEY_SET_LIST);
        fx.op(node, Target::KeySet(k), NodeOp::WriteKeySet(ks), keep);
        Ok(())
    }

    /// Marks the node's key set `k` for removal and asks for it.
    fn drop_key_set(&mut self, node: u64, k: u16, at: u32, fx: &mut Effects, keep: bool) {
        if let Some(e) = self
            .node_key_sets
            .iter_mut()
            .find(|e| e.node == node && e.key_set == k && !e.removing)
        {
            mark(e, true, at);
            fx.changed(attr::NODE_KEY_SET_LIST);
            fx.op(node, Target::KeySet(k), NodeOp::RemoveKeySet(k), keep);
        }
    }

    fn add_group_op(&self, endpoint: u16, group: u16) -> NodeOp {
        let g = self.group(group);
        NodeOp::AddGroup {
            endpoint,
            group,
            name: g.map(|g| g.name.clone()).unwrap_or_default(),
            key_set: g.and_then(|g| g.key_set),
        }
    }

    fn remove_node_data(&mut self, node: u64) {
        self.endpoints.retain(|e| e.node != node);
        self.endpoint_groups.retain(|e| e.node != node);
        self.bindings.retain(|e| e.node != node);
        self.node_key_sets.retain(|e| e.node != node);
        self.acls.retain(|e| e.node != node);
    }
}

impl Datastore {
    /// Runs a command of the cluster on the Datastore of `fabric` with
    /// `fields` as its CommandFields, as the server does for a client that
    /// may use it, or for the application acting as a local administrator.
    pub fn command(&mut self, fabric: u8, command: u32, fields: &Value) -> Answer {
        let at = self.utc;
        let s = self
            .stores
            .get_mut(&fabric)
            .ok_or(Status::UNSUPPORTED_ACCESS)?;
        let mut fx = Effects::default();
        let r = match command {
            cmd::ADD_KEY_SET => add_key_set(s, fields, &mut fx),
            cmd::UPDATE_KEY_SET => update_key_set(s, fields, at, &mut fx),
            cmd::REMOVE_KEY_SET => remove_key_set(s, fields, &mut fx),
            cmd::ADD_GROUP => add_group(s, fields, &mut fx),
            cmd::UPDATE_GROUP => update_group(s, fields, at, &mut fx),
            cmd::REMOVE_GROUP => remove_group(s, fields, &mut fx),
            cmd::ADD_ADMIN => add_admin(s, fields, &mut fx),
            cmd::UPDATE_ADMIN => update_admin(s, fields, &mut fx),
            cmd::REMOVE_ADMIN => remove_admin(s, fields, &mut fx),
            cmd::ADD_PENDING_NODE => add_pending_node(s, fields, at, &mut fx),
            cmd::REFRESH_NODE => {
                let node = get_uint(fields, 0).ok_or_else(invalid)?;
                if !s.node(node) {
                    Err(Status::NOT_FOUND)
                } else if self.refreshes.contains_key(&(fabric, node)) {
                    // One refresh of a node at a time.
                    Err(Status::BUSY)
                } else {
                    if let Some(e) = s.nodes.iter_mut().find(|e| e.node == node) {
                        e.status = StatusEntry::new(DatastoreState::Pending, at);
                    }
                    fx.changed(attr::NODE_LIST);
                    fx.refresh = Some(node);
                    Ok(())
                }
            }
            cmd::UPDATE_NODE => update_node(s, fields, &mut fx),
            cmd::REMOVE_NODE => remove_node(s, fields, &mut fx),
            cmd::UPDATE_ENDPOINT_FOR_NODE => update_endpoint(s, fields, &mut fx),
            cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE => add_endpoint_group(s, fields, at, &mut fx),
            cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE => {
                remove_endpoint_group(s, fields, at, &mut fx)
            }
            cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE => add_binding(s, fields, at, &mut fx),
            cmd::REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE => remove_binding(s, fields, at, &mut fx),
            cmd::ADD_ACL_TO_NODE => add_acl(s, fields, at, &mut fx),
            cmd::REMOVE_ACL_FROM_NODE => remove_acl(s, fields, at, &mut fx),
            _ => Err(Status::UNSUPPORTED_COMMAND),
        };
        if let Some(a) = fx.full {
            self.full(fabric, a);
        }
        if command == cmd::REMOVE_NODE
            && r.is_ok()
            && let Some(node) = get_uint(fields, 0)
        {
            // What was still to be added to the node is dropped; removals
            // already asked for still go to the node, since its access is
            // taken away before its entry (11.24.4.2). Their answers find
            // no entry and change nothing.
            self.refreshes.remove(&(fabric, node));
            let mut dropped = Vec::new();
            self.requests.retain(|q| match q {
                DatastoreRequest::Node {
                    id,
                    fabric: f,
                    node: n,
                    op,
                } if *f == fabric && *n == node && !op.is_removal() => {
                    dropped.push(*id);
                    false
                }
                _ => true,
            });
            for id in dropped {
                self.jobs.remove(&id);
            }
            for j in self.jobs.values_mut() {
                if j.fabric == fabric && j.node == node {
                    j.refresh = false;
                }
            }
        }
        for a in fx.changed {
            self.changed(a);
        }
        for (node, target, op, keep) in fx.ops {
            self.issue(fabric, node, target, op, keep, false);
        }
        if let Some(node) = fx.refresh {
            self.start_refresh(fabric, node, true);
        }
        r
    }
}

fn add_key_set(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let ks = get(fv, 0)
        .and_then(GroupKeySet::from_value)
        .ok_or_else(invalid)?;
    if s.key_set(ks.id).is_some() {
        return Err(Status::CONSTRAINT_ERROR);
    }
    if s.key_sets.len() >= MAX_KEY_SETS {
        fx.full = Some(attr::GROUP_KEY_SET_LIST);
        return Err(Status::RESOURCE_EXHAUSTED);
    }
    s.key_sets.push(ks);
    fx.changed(attr::GROUP_KEY_SET_LIST);
    Ok(())
}

fn update_key_set(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let ks = get(fv, 0)
        .and_then(GroupKeySet::from_value)
        .ok_or_else(invalid)?;
    let e = s
        .key_sets
        .iter_mut()
        .find(|k| k.id == ks.id)
        .ok_or(Status::NOT_FOUND)?;
    if *e == ks {
        return Ok(());
    }
    *e = ks;
    fx.changed(attr::GROUP_KEY_SET_LIST);
    // Every node holding the key set gets the new keys.
    for e in s
        .node_key_sets
        .iter_mut()
        .filter(|e| e.key_set == ks.id && !e.removing)
    {
        mark(e, false, at);
        fx.changed(attr::NODE_KEY_SET_LIST);
        fx.op(
            e.node,
            Target::KeySet(ks.id),
            NodeOp::WriteKeySet(ks),
            false,
        );
    }
    Ok(())
}

fn remove_key_set(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let id: u16 = get_small(fv, 0).ok_or_else(invalid)?;
    // The IPK stays (CORE-11.24.6.5-002).
    if id == 0 {
        return Err(Status::CONSTRAINT_ERROR);
    }
    let i = s
        .key_sets
        .iter()
        .position(|k| k.id == id)
        .ok_or(Status::NOT_FOUND)?;
    if s.node_key_sets
        .iter()
        .any(|e| e.key_set == id && e.status.state != DatastoreState::DeletePending)
    {
        return Err(Status::CONSTRAINT_ERROR);
    }
    // A group still naming the key set keeps it too (11.24.4.8).
    if s.groups.iter().any(|g| g.key_set == Some(id)) {
        return Err(Status::CONSTRAINT_ERROR);
    }
    s.key_sets.remove(i);
    fx.changed(attr::GROUP_KEY_SET_LIST);
    Ok(())
}

fn add_group(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let g = GroupEntry {
        group: get_small(fv, 0).ok_or_else(invalid)?,
        name: get_string(fv, 1).ok_or_else(invalid)?,
        key_set: get_nullable(fv, 2).ok_or_else(invalid)?,
        cat: get_nullable(fv, 3).ok_or_else(invalid)?,
        cat_version: get_nullable(fv, 4).ok_or_else(invalid)?,
        permission: get_uint(fv, 5)
            .and_then(AclPrivilege::from_u64)
            .ok_or_else(invalid)?,
    };
    if g.cat.is_some_and(|c| !settable_cat(c)) || !g.valid() {
        return Err(Status::CONSTRAINT_ERROR);
    }
    if s.group(g.group).is_some() {
        return Err(Status::CONSTRAINT_ERROR);
    }
    if g.key_set.is_some_and(|k| s.key_set(k).is_none()) {
        return Err(Status::NOT_FOUND);
    }
    if s.groups.len() >= MAX_GROUPS {
        fx.full = Some(attr::GROUP_LIST);
        return Err(Status::RESOURCE_EXHAUSTED);
    }
    s.groups.push(g);
    fx.changed(attr::GROUP_LIST);
    Ok(())
}

fn update_group(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let id: u16 = get_small(fv, 0).ok_or_else(invalid)?;
    let name = match get(fv, 1).ok_or_else(invalid)? {
        Value::Null => None,
        Value::Utf8(n) if n.len() <= MAX_NAME => Some(n.clone()),
        Value::Utf8(_) => return Err(Status::CONSTRAINT_ERROR),
        _ => return Err(invalid()),
    };
    let key_set: Option<u16> = get_nullable(fv, 2).ok_or_else(invalid)?;
    let cat: Option<u16> = get_nullable(fv, 3).ok_or_else(invalid)?;
    let cat_version: Option<u16> = get_nullable(fv, 4).ok_or_else(invalid)?;
    let permission = match get_nullable::<u64>(fv, 5).ok_or_else(invalid)? {
        None => None,
        Some(p) => Some(AclPrivilege::from_u64(p).ok_or(Status::CONSTRAINT_ERROR)?),
    };
    let old = s.group(id).cloned().ok_or(Status::NOT_FOUND)?;
    if let Some(c) = cat {
        // The Administrator and Anchor groups keep their CATs, and no
        // group takes one of them.
        if matches!(old.cat, Some(ADMINISTRATOR_CAT | ANCHOR_CAT)) || !settable_cat(c) {
            return Err(Status::CONSTRAINT_ERROR);
        }
    }
    let mut new = old.clone();
    if let Some(n) = name {
        new.name = n;
    }
    if key_set.is_some() {
        new.key_set = key_set;
    }
    if cat.is_some() {
        new.cat = cat;
    }
    if cat_version.is_some() {
        new.cat_version = cat_version;
    }
    if let Some(p) = permission {
        new.permission = p;
    }
    if !new.valid() {
        return Err(Status::CONSTRAINT_ERROR);
    }
    if new.key_set != old.key_set && new.key_set.is_some_and(|k| s.key_set(k).is_none()) {
        return Err(Status::NOT_FOUND);
    }
    if new == old {
        return Ok(());
    }
    // The group's members: the nodes with an endpoint in it.
    let nodes: BTreeSet<u64> = s
        .endpoint_groups
        .iter()
        .filter(|e| e.group == id && !e.removing)
        .map(|e| e.node)
        .collect();
    // Room for the new key set on every member, before anything changes,
    // so that a refusal leaves the group as it was.
    if new.key_set != old.key_set
        && let Some(k) = new.key_set
    {
        let missing = nodes
            .iter()
            .filter(|&&n| {
                !s.node_key_sets
                    .iter()
                    .any(|e| e.node == n && e.key_set == k)
            })
            .count();
        if s.node_key_sets.len() + missing > MAX_ENTRIES {
            fx.full = Some(attr::NODE_KEY_SET_LIST);
            return Err(Status::RESOURCE_EXHAUSTED);
        }
    }
    if let Some(g) = s.groups.iter_mut().find(|g| g.group == id) {
        *g = new.clone();
    }
    fx.changed(attr::GROUP_LIST);
    if new.key_set != old.key_set {
        for &n in &nodes {
            if let Some(k) = new.key_set {
                s.want_key_set(n, k, at, fx, false)?;
            }
            if let Some(k) = old.key_set
                && !s.key_set_used(n, k, None)
            {
                s.drop_key_set(n, k, at, fx, true);
            }
        }
    }
    if new.cat != old.cat || new.cat_version != old.cat_version || new.permission != old.permission
    {
        for e in s.acls.iter_mut().filter(|e| !e.removing) {
            if !acl_of_group(&e.entry, &old) {
                continue;
            }
            let before = e.entry.clone();
            e.entry.privilege = new.permission;
            if e.entry.auth_mode == AclAuthMode::Case
                && let (Some(oc), Some(c), Some(v)) = (old.cat, new.cat, new.cat_version)
                && let Some(subjects) = e.entry.subjects.as_mut()
            {
                for x in subjects.iter_mut() {
                    if is_cat(*x) && (*x >> 16) as u16 == oc {
                        *x = cat_subject(c, v);
                    }
                }
            }
            if e.entry != before {
                mark(e, false, at);
                fx.changed(attr::NODE_ACL_LIST);
                fx.op(
                    e.node,
                    Target::Acl(e.list_id),
                    NodeOp::UpdateAcl {
                        old: before,
                        new: e.entry.clone(),
                    },
                    false,
                );
            }
        }
    }
    if new.name != old.name {
        for e in s
            .endpoint_groups
            .iter_mut()
            .filter(|e| e.group == id && !e.removing)
        {
            mark(e, false, at);
            fx.changed(attr::ENDPOINT_GROUP_ID_LIST);
            fx.op(
                e.node,
                Target::Group(e.endpoint, id),
                NodeOp::AddGroup {
                    endpoint: e.endpoint,
                    group: id,
                    name: new.name.clone(),
                    key_set: new.key_set,
                },
                true,
            );
        }
    }
    Ok(())
}

fn remove_group(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let id: u16 = get_small(fv, 0).ok_or_else(invalid)?;
    let i = s
        .groups
        .iter()
        .position(|g| g.group == id)
        .ok_or(Status::NOT_FOUND)?;
    if matches!(s.groups[i].cat, Some(ADMINISTRATOR_CAT | ANCHOR_CAT)) {
        return Err(Status::CONSTRAINT_ERROR);
    }
    if s.endpoint_groups
        .iter()
        .any(|e| e.group == id && e.status.state != DatastoreState::DeletePending)
    {
        return Err(Status::CONSTRAINT_ERROR);
    }
    s.groups.remove(i);
    fx.changed(attr::GROUP_LIST);
    Ok(())
}

fn add_admin(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let a = AdminEntry::from_value(fv).ok_or_else(invalid)?;
    if s.admins.iter().any(|e| e.node == a.node) {
        return Err(Status::CONSTRAINT_ERROR);
    }
    if s.admins.len() >= MAX_ADMINS {
        fx.full = Some(attr::ADMIN_LIST);
        return Err(Status::RESOURCE_EXHAUSTED);
    }
    // After the Anchor Administrator at index 0 (CORE-11.24.6.8-003).
    s.admins.push(a);
    fx.changed(attr::ADMIN_LIST);
    Ok(())
}

fn update_admin(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let name = match get(fv, 1) {
        None => None,
        Some(_) => Some(get_string(fv, 1).ok_or(Status::CONSTRAINT_ERROR)?),
    };
    let icac = match get(fv, 2) {
        None => None,
        Some(Value::Bytes(b)) if b.len() <= MAX_CERT => Some(b.clone()),
        Some(Value::Bytes(_)) => return Err(Status::CONSTRAINT_ERROR),
        Some(_) => return Err(invalid()),
    };
    let e = s
        .admins
        .iter_mut()
        .find(|e| e.node == node)
        .ok_or(Status::NOT_FOUND)?;
    let before = e.clone();
    if let Some(n) = name {
        e.name = n;
    }
    if let Some(i) = icac {
        e.icac = i;
    }
    if *e != before {
        fx.changed(attr::ADMIN_LIST);
    }
    Ok(())
}

fn remove_admin(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let i = s
        .admins
        .iter()
        .position(|e| e.node == node)
        .ok_or(Status::NOT_FOUND)?;
    // Index 0 is the Anchor Administrator's alone (CORE-11.24.6.8-002):
    // removing it would put another administrator there.
    if i == 0 {
        return Err(Status::CONSTRAINT_ERROR);
    }
    s.admins.remove(i);
    fx.changed(attr::ADMIN_LIST);
    Ok(())
}

fn add_pending_node(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let name = get_string(fv, 1).ok_or_else(invalid)?;
    // 11.24.7.10 names INVALID_CONSTRAINT, which no status code is; the
    // node answers CONSTRAINT_ERROR.
    if s.node(node) {
        return Err(Status::CONSTRAINT_ERROR);
    }
    if s.nodes.len() >= MAX_NODES {
        fx.full = Some(attr::NODE_LIST);
        return Err(Status::RESOURCE_EXHAUSTED);
    }
    s.nodes.push(NodeEntry {
        node,
        name,
        status: StatusEntry::new(DatastoreState::Pending, at),
    });
    fx.changed(attr::NODE_LIST);
    Ok(())
}

fn update_node(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let name = get_string(fv, 1).ok_or_else(invalid)?;
    let e = s
        .nodes
        .iter_mut()
        .find(|e| e.node == node)
        .ok_or(Status::NOT_FOUND)?;
    if e.name != name {
        e.name = name;
        fx.changed(attr::NODE_LIST);
    }
    Ok(())
}

fn remove_node(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let i = s
        .nodes
        .iter()
        .position(|e| e.node == node)
        .ok_or(Status::NOT_FOUND)?;
    s.nodes.remove(i);
    // What the Datastore kept of the node goes with it.
    s.remove_node_data(node);
    for a in [
        attr::NODE_LIST,
        attr::NODE_ENDPOINT_LIST,
        attr::ENDPOINT_GROUP_ID_LIST,
        attr::ENDPOINT_BINDING_LIST,
        attr::NODE_KEY_SET_LIST,
        attr::NODE_ACL_LIST,
    ] {
        fx.changed(a);
    }
    Ok(())
}

fn update_endpoint(s: &mut Store, fv: &Value, fx: &mut Effects) -> Answer {
    let endpoint: u16 = get_small(fv, 0).ok_or_else(invalid)?;
    let node = get_uint(fv, 1).ok_or_else(invalid)?;
    let name = get_string(fv, 2).ok_or_else(invalid)?;
    let e = s
        .endpoints
        .iter_mut()
        .find(|e| e.node == node && e.endpoint == endpoint)
        .ok_or(Status::NOT_FOUND)?;
    if e.name != name {
        e.name = name;
        fx.changed(attr::NODE_ENDPOINT_LIST);
    }
    Ok(())
}

fn add_endpoint_group(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let endpoint: u16 = get_small(fv, 1).ok_or_else(invalid)?;
    let group: u16 = get_small(fv, 2).ok_or_else(invalid)?;
    if !s.endpoint(node, endpoint) {
        return Err(Status::NOT_FOUND);
    }
    // The group comes first (11.24.4.8).
    let key_set = s.group(group).ok_or(Status::NOT_FOUND)?.key_set;
    // Room for the membership before the key set is asked for, so that a
    // refusal changes nothing.
    if s.endpoint_groups.len() >= MAX_ENTRIES
        && !s
            .endpoint_groups
            .iter()
            .any(|e| e.node == node && e.endpoint == endpoint && e.group == group)
    {
        fx.full = Some(attr::ENDPOINT_GROUP_ID_LIST);
        return Err(Status::RESOURCE_EXHAUSTED);
    }
    if let Some(k) = key_set {
        s.want_key_set(node, k, at, fx, true)?;
    }
    match s
        .endpoint_groups
        .iter_mut()
        .find(|e| e.node == node && e.endpoint == endpoint && e.group == group)
    {
        Some(e) if !e.removing && e.status.state != DatastoreState::CommitFailed => return Ok(()),
        Some(e) => mark(e, false, at),
        None => {
            if s.endpoint_groups.len() >= MAX_ENTRIES {
                fx.full = Some(attr::ENDPOINT_GROUP_ID_LIST);
                return Err(Status::RESOURCE_EXHAUSTED);
            }
            s.endpoint_groups.push(EndpointGroupEntry {
                node,
                endpoint,
                group,
                status: StatusEntry::new(DatastoreState::Pending, at),
                removing: false,
            });
        }
    }
    fx.changed(attr::ENDPOINT_GROUP_ID_LIST);
    let op = s.add_group_op(endpoint, group);
    fx.op(node, Target::Group(endpoint, group), op, false);
    Ok(())
}

fn remove_endpoint_group(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let endpoint: u16 = get_small(fv, 1).ok_or_else(invalid)?;
    let group: u16 = get_small(fv, 2).ok_or_else(invalid)?;
    if !s.endpoint(node, endpoint) {
        return Err(Status::NOT_FOUND);
    }
    if let Some(e) = s.endpoint_groups.iter_mut().find(|e| {
        e.node == node
            && e.endpoint == endpoint
            && e.group == group
            && (!e.removing || e.status.state == DatastoreState::CommitFailed)
    }) {
        mark(e, true, at);
        fx.changed(attr::ENDPOINT_GROUP_ID_LIST);
        fx.op(
            node,
            Target::Group(endpoint, group),
            NodeOp::RemoveGroup { endpoint, group },
            true,
        );
    }
    // The key set goes when no other membership of the node needs it.
    if let Some(k) = s.group(group).and_then(|g| g.key_set)
        && !s.key_set_used(node, k, Some((endpoint, group)))
    {
        s.drop_key_set(node, k, at, fx, false);
    }
    Ok(())
}

fn add_binding(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let endpoint: u16 = get_small(fv, 1).ok_or_else(invalid)?;
    let binding = get(fv, 2)
        .and_then(BindingTarget::from_value)
        .ok_or_else(invalid)?;
    if !binding.valid() {
        return Err(Status::CONSTRAINT_ERROR);
    }
    if !s.endpoint(node, endpoint) {
        return Err(Status::NOT_FOUND);
    }
    let list_id = match s
        .bindings
        .iter_mut()
        .find(|e| e.node == node && e.endpoint == endpoint && e.binding == binding)
    {
        Some(e) if !e.removing && e.status.state != DatastoreState::CommitFailed => return Ok(()),
        Some(e) => {
            mark(e, false, at);
            e.list_id
        }
        None => {
            if s.bindings.len() >= MAX_ENTRIES {
                fx.full = Some(attr::ENDPOINT_BINDING_LIST);
                return Err(Status::RESOURCE_EXHAUSTED);
            }
            let bindings = &s.bindings;
            let list_id = allocate(&mut s.next_binding, |id| {
                bindings.iter().any(|e| e.list_id == id)
            })
            .ok_or(Status::RESOURCE_EXHAUSTED)?;
            s.bindings.push(EndpointBindingEntry {
                node,
                endpoint,
                list_id,
                binding,
                status: StatusEntry::new(DatastoreState::Pending, at),
                removing: false,
            });
            list_id
        }
    };
    fx.changed(attr::ENDPOINT_BINDING_LIST);
    fx.op(
        node,
        Target::Binding(list_id),
        NodeOp::AddBinding { endpoint, binding },
        false,
    );
    Ok(())
}

fn remove_binding(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let list_id: u16 = get_small(fv, 0).ok_or_else(invalid)?;
    let endpoint: u16 = get_small(fv, 1).ok_or_else(invalid)?;
    let node = get_uint(fv, 2).ok_or_else(invalid)?;
    if !s
        .bindings
        .iter()
        .any(|e| e.node == node && e.endpoint == endpoint)
    {
        return Err(Status::NOT_FOUND);
    }
    if let Some(e) = s.bindings.iter_mut().find(|e| {
        e.node == node
            && e.endpoint == endpoint
            && e.list_id == list_id
            && (!e.removing || e.status.state == DatastoreState::CommitFailed)
    }) {
        mark(e, true, at);
        fx.changed(attr::ENDPOINT_BINDING_LIST);
        fx.op(
            node,
            Target::Binding(list_id),
            NodeOp::RemoveBinding {
                endpoint,
                binding: e.binding,
            },
            false,
        );
    }
    Ok(())
}

fn add_acl(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let node = get_uint(fv, 0).ok_or_else(invalid)?;
    let entry = get(fv, 1)
        .and_then(AccessControlEntry::from_value)
        .ok_or_else(invalid)?;
    if !s.node(node) {
        return Err(Status::NOT_FOUND);
    }
    let list_id = match s
        .acls
        .iter_mut()
        .find(|e| e.node == node && e.entry == entry)
    {
        Some(e) if !e.removing && e.status.state != DatastoreState::CommitFailed => return Ok(()),
        Some(e) => {
            mark(e, false, at);
            e.list_id
        }
        None => {
            if s.acls.len() >= MAX_ENTRIES {
                fx.full = Some(attr::NODE_ACL_LIST);
                return Err(Status::RESOURCE_EXHAUSTED);
            }
            let acls = &s.acls;
            let list_id = allocate(&mut s.next_acl, |id| acls.iter().any(|e| e.list_id == id))
                .ok_or(Status::RESOURCE_EXHAUSTED)?;
            s.acls.push(AclEntry {
                node,
                list_id,
                entry: entry.clone(),
                status: StatusEntry::new(DatastoreState::Pending, at),
                removing: false,
            });
            list_id
        }
    };
    fx.changed(attr::NODE_ACL_LIST);
    fx.op(node, Target::Acl(list_id), NodeOp::AddAcl(entry), false);
    Ok(())
}

fn remove_acl(s: &mut Store, fv: &Value, at: u32, fx: &mut Effects) -> Answer {
    let list_id: u16 = get_small(fv, 0).ok_or_else(invalid)?;
    let node = get_uint(fv, 1).ok_or_else(invalid)?;
    if !s.node(node) {
        return Err(Status::NOT_FOUND);
    }
    if let Some(e) = s.acls.iter_mut().find(|e| {
        e.node == node
            && e.list_id == list_id
            && (!e.removing || e.status.state == DatastoreState::CommitFailed)
    }) {
        mark(e, true, at);
        fx.changed(attr::NODE_ACL_LIST);
        fx.op(
            node,
            Target::Acl(list_id),
            NodeOp::RemoveAcl(e.entry.clone()),
            false,
        );
    }
    Ok(())
}

// ----- refresh (11.24.7.11) ----------------------------------------------------------

/// What a refresh does with an entry of the node.
enum Act {
    Leave,
    Add,
    Remove,
    Drop,
}

fn act(st: &StatusEntry, removing: bool) -> Act {
    match st.state {
        DatastoreState::Committed => Act::Leave,
        DatastoreState::Pending => Act::Add,
        DatastoreState::DeletePending => Act::Remove,
        // A failure that may pass is tried again; any other is given up,
        // and the entry goes (step 3.D, 4.c, 5.c).
        DatastoreState::CommitFailed if recoverable(st.failure_code) => {
            if removing {
                Act::Remove
            } else {
                Act::Add
            }
        }
        DatastoreState::CommitFailed => Act::Drop,
    }
}

impl Datastore {
    /// Brings the Datastore's view of `node` in line with what the node
    /// holds, and asks for the changes still to be carried to it.
    fn reconcile(&mut self, fabric: u8, node: u64, c: &NodeContents) {
        let at = self.utc;
        let busy: Vec<Target> = self
            .jobs
            .values()
            .filter(|j| j.fabric == fabric && j.node == node)
            .map(|j| j.target)
            .collect();
        let busy = |t: Target| busy.contains(&t);
        let Some(s) = self.stores.get_mut(&fabric) else {
            return;
        };
        let before = (
            s.endpoints.clone(),
            s.endpoint_groups.clone(),
            s.bindings.clone(),
            s.node_key_sets.clone(),
            s.acls.clone(),
        );
        let mut fx = Effects::default();
        let live: BTreeSet<u16> = c.endpoints.iter().copied().collect();

        // Step 3: the endpoints of the node's PartsList; what the
        // Datastore kept of endpoints gone goes with them.
        let gone = |e_node: u64, ep: u16| e_node == node && !live.contains(&ep);
        s.endpoints.retain(|e| !gone(e.node, e.endpoint));
        s.endpoint_groups.retain(|e| !gone(e.node, e.endpoint));
        s.bindings.retain(|e| !gone(e.node, e.endpoint));
        for &ep in &live {
            if !s.endpoint(node, ep) {
                if s.endpoints.len() >= MAX_ENTRIES {
                    fx.full = Some(attr::NODE_ENDPOINT_LIST);
                    continue;
                }
                s.endpoints.push(EndpointEntry {
                    endpoint: ep,
                    node,
                    name: String::new(),
                });
            }
        }

        // Step 3.c.i: group memberships.
        for &(ep, g) in &c.groups {
            if live.contains(&ep)
                && !s
                    .endpoint_groups
                    .iter()
                    .any(|e| e.node == node && e.endpoint == ep && e.group == g)
            {
                if s.endpoint_groups.len() >= MAX_ENTRIES {
                    fx.full = Some(attr::ENDPOINT_GROUP_ID_LIST);
                    continue;
                }
                s.endpoint_groups.push(EndpointGroupEntry {
                    node,
                    endpoint: ep,
                    group: g,
                    status: StatusEntry::new(DatastoreState::Committed, at),
                    removing: false,
                });
            }
        }
        let mut i = 0;
        while i < s.endpoint_groups.len() {
            let e = s.endpoint_groups[i];
            let target = Target::Group(e.endpoint, e.group);
            if e.node != node || busy(target) {
                i += 1;
                continue;
            }
            match act(&e.status, e.removing) {
                Act::Leave => {}
                Act::Drop => {
                    s.endpoint_groups.remove(i);
                    continue;
                }
                Act::Add => {
                    mark(&mut s.endpoint_groups[i], false, at);
                    let op = s.add_group_op(e.endpoint, e.group);
                    fx.op(node, target, op, false);
                }
                Act::Remove => {
                    mark(&mut s.endpoint_groups[i], true, at);
                    fx.op(
                        node,
                        target,
                        NodeOp::RemoveGroup {
                            endpoint: e.endpoint,
                            group: e.group,
                        },
                        false,
                    );
                }
            }
            i += 1;
        }

        // Step 3.c.ii: bindings.
        for &(ep, b) in &c.bindings {
            if live.contains(&ep)
                && !s
                    .bindings
                    .iter()
                    .any(|e| e.node == node && e.endpoint == ep && e.binding == b)
            {
                if s.bindings.len() >= MAX_ENTRIES {
                    fx.full = Some(attr::ENDPOINT_BINDING_LIST);
                    continue;
                }
                let bindings = &s.bindings;
                let Some(list_id) = allocate(&mut s.next_binding, |id| {
                    bindings.iter().any(|e| e.list_id == id)
                }) else {
                    continue;
                };
                s.bindings.push(EndpointBindingEntry {
                    node,
                    endpoint: ep,
                    list_id,
                    binding: b,
                    status: StatusEntry::new(DatastoreState::Committed, at),
                    removing: false,
                });
            }
        }
        let mut i = 0;
        while i < s.bindings.len() {
            let e = s.bindings[i];
            let target = Target::Binding(e.list_id);
            if e.node != node || busy(target) {
                i += 1;
                continue;
            }
            match act(&e.status, e.removing) {
                Act::Leave => {}
                Act::Drop => {
                    s.bindings.remove(i);
                    continue;
                }
                Act::Add | Act::Remove => {
                    let removing = matches!(act(&e.status, e.removing), Act::Remove);
                    mark(&mut s.bindings[i], removing, at);
                    let op = if removing {
                        NodeOp::RemoveBinding {
                            endpoint: e.endpoint,
                            binding: e.binding,
                        }
                    } else {
                        NodeOp::AddBinding {
                            endpoint: e.endpoint,
                            binding: e.binding,
                        }
                    };
                    fx.op(node, target, op, false);
                }
            }
            i += 1;
        }

        // Step 4: key sets.
        let mut i = 0;
        while i < s.node_key_sets.len() {
            let e = s.node_key_sets[i];
            let target = Target::KeySet(e.key_set);
            if e.node != node || busy(target) {
                i += 1;
                continue;
            }
            match act(&e.status, e.removing) {
                Act::Leave => {}
                Act::Drop => {
                    s.node_key_sets.remove(i);
                    continue;
                }
                Act::Add => match s.key_set(e.key_set).copied() {
                    Some(ks) => {
                        mark(&mut s.node_key_sets[i], false, at);
                        fx.op(node, target, NodeOp::WriteKeySet(ks), false);
                    }
                    None => {
                        // The key set left the Datastore: nothing to send.
                        s.node_key_sets[i].status = StatusEntry {
                            state: DatastoreState::CommitFailed,
                            update_timestamp: at,
                            failure_code: Status::NOT_FOUND.0,
                        };
                    }
                },
                Act::Remove => {
                    mark(&mut s.node_key_sets[i], true, at);
                    fx.op(node, target, NodeOp::RemoveKeySet(e.key_set), false);
                }
            }
            i += 1;
        }
        // Step 4.d: the settled entries become what the node holds.
        let held: BTreeSet<u16> = c.key_sets.iter().copied().collect();
        s.node_key_sets.retain(|e| {
            e.node != node
                || e.status.state != DatastoreState::Committed
                || busy(Target::KeySet(e.key_set))
                || held.contains(&e.key_set)
        });
        for &k in &held {
            if !s
                .node_key_sets
                .iter()
                .any(|e| e.node == node && e.key_set == k)
            {
                if s.node_key_sets.len() >= MAX_ENTRIES {
                    fx.full = Some(attr::NODE_KEY_SET_LIST);
                    continue;
                }
                s.node_key_sets.push(NodeKeySetEntry {
                    node,
                    key_set: k,
                    status: StatusEntry::new(DatastoreState::Committed, at),
                    removing: false,
                });
            }
        }

        // Step 5: ACL entries.
        let mut i = 0;
        while i < s.acls.len() {
            let e = s.acls[i].clone();
            let target = Target::Acl(e.list_id);
            if e.node != node || busy(target) {
                i += 1;
                continue;
            }
            match act(&e.status, e.removing) {
                Act::Leave => {}
                Act::Drop => {
                    s.acls.remove(i);
                    continue;
                }
                Act::Add => {
                    mark(&mut s.acls[i], false, at);
                    fx.op(node, target, NodeOp::AddAcl(e.entry), false);
                }
                Act::Remove => {
                    mark(&mut s.acls[i], true, at);
                    fx.op(node, target, NodeOp::RemoveAcl(e.entry), false);
                }
            }
            i += 1;
        }
        // Step 5.d: the settled entries become the node's ACL.
        s.acls.retain(|e| {
            e.node != node
                || e.status.state != DatastoreState::Committed
                || busy(Target::Acl(e.list_id))
                || c.acl.contains(&e.entry)
        });
        for a in &c.acl {
            if !s.acls.iter().any(|e| e.node == node && e.entry == *a) {
                if s.acls.len() >= MAX_ENTRIES {
                    fx.full = Some(attr::NODE_ACL_LIST);
                    continue;
                }
                let acls = &s.acls;
                let Some(list_id) =
                    allocate(&mut s.next_acl, |id| acls.iter().any(|e| e.list_id == id))
                else {
                    continue;
                };
                s.acls.push(AclEntry {
                    node,
                    list_id,
                    entry: a.clone(),
                    status: StatusEntry::new(DatastoreState::Committed, at),
                    removing: false,
                });
            }
        }

        let after = (
            &s.endpoints,
            &s.endpoint_groups,
            &s.bindings,
            &s.node_key_sets,
            &s.acls,
        );
        let mut changed = Vec::new();
        if before.0 != *after.0 {
            changed.push(attr::NODE_ENDPOINT_LIST);
        }
        if before.1 != *after.1 {
            changed.push(attr::ENDPOINT_GROUP_ID_LIST);
        }
        if before.2 != *after.2 {
            changed.push(attr::ENDPOINT_BINDING_LIST);
        }
        if before.3 != *after.3 {
            changed.push(attr::NODE_KEY_SET_LIST);
        }
        if before.4 != *after.4 {
            changed.push(attr::NODE_ACL_LIST);
        }
        if let Some(a) = fx.full {
            self.full(fabric, a);
        }
        for a in changed {
            self.changed(a);
        }
        for (n, target, op, keep) in fx.ops {
            self.issue(fabric, n, target, op, keep, true);
        }
    }
}

// ----- persistence ----------------------------------------------------------------------

/// Tag of the internal "removal under way" flag stored with an entry.
const REMOVING: u8 = 16;

fn with_removing(v: Value, removing: bool) -> Value {
    match v {
        Value::Structure(mut m) if removing => {
            m.push(ctx(REMOVING, Value::Bool(true)));
            Value::Structure(m)
        }
        v => v,
    }
}

fn removing_of(v: &Value) -> bool {
    crate::fields::boolean(v, REMOVING) == Some(true)
}

fn restore_list<T>(v: Option<&Value>, f: impl Fn(&Value) -> Option<T>) -> Result<Vec<T>, Corrupt> {
    items(v.ok_or(Corrupt("datastore list"))?)
        .ok_or(Corrupt("datastore list"))?
        .iter()
        .map(|e| f(&e.value).ok_or(Corrupt("datastore entry")))
        .collect()
}

impl Store {
    fn to_value(&self, fabric: u8) -> Value {
        Value::Structure(vec![
            ctx(0, uint(fabric)),
            ctx(1, Value::Bytes(self.anchor_root_ca.clone())),
            ctx(2, uint(self.anchor_node)),
            ctx(3, uint(self.anchor_vendor)),
            ctx(4, Value::Utf8(self.name.clone())),
            ctx(5, list(self.key_sets.iter().map(GroupKeySet::to_value))),
            ctx(6, list(self.groups.iter().map(GroupEntry::to_value))),
            ctx(7, list(self.nodes.iter().map(NodeEntry::to_value))),
            ctx(8, list(self.admins.iter().map(AdminEntry::to_value))),
            ctx(9, self.status.to_value()),
            ctx(
                10,
                list(
                    self.endpoint_groups
                        .iter()
                        .map(|e| with_removing(e.to_value(), e.removing)),
                ),
            ),
            ctx(
                11,
                list(
                    self.bindings
                        .iter()
                        .map(|e| with_removing(e.to_value(), e.removing)),
                ),
            ),
            ctx(
                12,
                list(
                    self.node_key_sets
                        .iter()
                        .map(|e| with_removing(e.to_value(), e.removing)),
                ),
            ),
            ctx(
                13,
                list(
                    self.acls
                        .iter()
                        .map(|e| with_removing(e.to_value(), e.removing)),
                ),
            ),
            ctx(14, list(self.endpoints.iter().map(EndpointEntry::to_value))),
            ctx(15, uint(self.next_binding)),
            ctx(16, uint(self.next_acl)),
        ])
    }

    fn from_value(v: &Value) -> Result<(u8, Self), Corrupt> {
        let bad = || Corrupt("datastore");
        let fabric = get_small(v, 0).ok_or_else(bad)?;
        let s = Self {
            anchor_root_ca: crate::fields::bytes(v, 1).ok_or_else(bad)?.to_vec(),
            anchor_node: get_uint(v, 2).ok_or_else(bad)?,
            anchor_vendor: get_small(v, 3).ok_or_else(bad)?,
            name: get_string(v, 4).ok_or_else(bad)?,
            key_sets: restore_list(get(v, 5), GroupKeySet::from_value)?,
            groups: restore_list(get(v, 6), GroupEntry::from_value)?,
            nodes: restore_list(get(v, 7), NodeEntry::from_value)?,
            admins: restore_list(get(v, 8), AdminEntry::from_value)?,
            status: get(v, 9)
                .and_then(StatusEntry::from_value)
                .ok_or_else(bad)?,
            endpoint_groups: restore_list(get(v, 10), |x| {
                EndpointGroupEntry::from_value(x).map(|mut e| {
                    e.removing = removing_of(x);
                    e
                })
            })?,
            bindings: restore_list(get(v, 11), |x| {
                EndpointBindingEntry::from_value(x).map(|mut e| {
                    e.removing = removing_of(x);
                    e
                })
            })?,
            node_key_sets: restore_list(get(v, 12), |x| {
                NodeKeySetEntry::from_value(x).map(|mut e| {
                    e.removing = removing_of(x);
                    e
                })
            })?,
            acls: restore_list(get(v, 13), |x| {
                AclEntry::from_value(x).map(|mut e| {
                    e.removing = removing_of(x);
                    e
                })
            })?,
            endpoints: restore_list(get(v, 14), EndpointEntry::from_value)?,
            next_binding: get_small(v, 15).ok_or_else(bad)?,
            next_acl: get_small(v, 16).ok_or_else(bad)?,
        };
        Ok((fabric, s))
    }
}

impl Datastore {
    /// The data as stored: the Joint Fabrics. Requests out to the
    /// application are not kept; a review after the restart carries what
    /// is still pending.
    pub(crate) fn to_value(&self) -> Value {
        list(self.stores.iter().map(|(&f, s)| s.to_value(f)))
    }

    /// Restores [`Datastore::to_value`].
    pub(crate) fn restore(&mut self, v: &Value) -> Result<(), Corrupt> {
        let mut stores = BTreeMap::new();
        for e in items(v).ok_or(Corrupt("datastore"))? {
            let (f, s) = Store::from_value(&e.value)?;
            stores.insert(f, s);
        }
        self.stores = stores;
        Ok(())
    }
}

// ----- the server ------------------------------------------------------------------------

/// The Joint Fabric Datastore server, over the node core's [`Datastore`].
pub struct JointFabricDatastore {
    core: Shared,
}

impl JointFabricDatastore {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

impl ClusterServer for JointFabricDatastore {
    fn read(&self, req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let ds = c.jf_datastore.as_ref().ok_or(Status::UNSUPPORTED_CLUSTER)?;
        let fabric = req.accessing().fabric().ok_or(Status::UNSUPPORTED_ACCESS)?;
        // CORE-11.24-001, -002, -003.
        if !ds.admits(fabric, req.isd.auth_mode, &req.isd.subjects) {
            return Err(Status::UNSUPPORTED_ACCESS);
        }
        ds.read(fabric, attribute)
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fields: &Value) -> Invoked {
        let st = |s: Status| Invoked::Status(StatusIB::new(s));
        let Some(fabric) = req.accessing().fabric() else {
            return st(Status::UNSUPPORTED_ACCESS);
        };
        let c = &mut *lock(&self.core);
        let utc = c.utc_s().unwrap_or(c.last_known_good);
        let Some(ds) = c.jf_datastore.as_mut() else {
            return st(Status::UNSUPPORTED_CLUSTER);
        };
        if req.group || !ds.admits(fabric, req.isd.auth_mode, &req.isd.subjects) {
            return st(Status::UNSUPPORTED_ACCESS);
        }
        ds.set_utc(utc);
        let r = ds.command(fabric, command, fields);
        c.jf_datastore_flush();
        super::flush(c, req);
        st(r.err().unwrap_or(Status::SUCCESS))
    }
}

// ----- the client side ------------------------------------------------------------------

/// What an administrator sends to a Datastore, and how it reads one back:
/// the CommandFields of each command (11.24.7) and decoders for the
/// attributes (11.24.6).
pub mod client {
    use super::*;

    fn fields(f: Vec<(u8, Value)>) -> Value {
        Value::Structure(f.into_iter().map(|(n, v)| ctx(n, v)).collect())
    }

    /// AddKeySet.
    pub fn add_key_set(ks: &GroupKeySet) -> Value {
        fields(vec![(0, ks.to_value())])
    }

    /// UpdateKeySet.
    pub fn update_key_set(ks: &GroupKeySet) -> Value {
        fields(vec![(0, ks.to_value())])
    }

    /// RemoveKeySet.
    pub fn remove_key_set(id: u16) -> Value {
        fields(vec![(0, uint(id))])
    }

    /// AddGroup.
    pub fn add_group(g: &GroupEntry) -> Value {
        fields(vec![
            (0, uint(g.group)),
            (1, Value::Utf8(g.name.clone())),
            (2, opt(g.key_set)),
            (3, opt(g.cat)),
            (4, opt(g.cat_version)),
            (5, uint(g.permission as u8)),
        ])
    }

    /// The changes of an UpdateGroup: `None` leaves a field as it is.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct GroupUpdate {
        /// FriendlyName.
        pub name: Option<String>,
        /// GroupKeySetID.
        pub key_set: Option<u16>,
        /// GroupCAT.
        pub cat: Option<u16>,
        /// GroupCATVersion.
        pub cat_version: Option<u16>,
        /// GroupPermission.
        pub permission: Option<AclPrivilege>,
    }

    /// UpdateGroup.
    pub fn update_group(group: u16, u: &GroupUpdate) -> Value {
        fields(vec![
            (0, uint(group)),
            (1, u.name.clone().map_or(Value::Null, Value::Utf8)),
            (2, opt(u.key_set)),
            (3, opt(u.cat)),
            (4, opt(u.cat_version)),
            (5, opt(u.permission.map(|p| p as u8))),
        ])
    }

    /// RemoveGroup.
    pub fn remove_group(group: u16) -> Value {
        fields(vec![(0, uint(group))])
    }

    /// AddAdmin.
    pub fn add_admin(a: &AdminEntry) -> Value {
        a.to_value()
    }

    /// UpdateAdmin: the fields given change.
    pub fn update_admin(node: u64, name: Option<&str>, icac: Option<&[u8]>) -> Value {
        let mut f = vec![(0, uint(node))];
        if let Some(n) = name {
            f.push((1, Value::Utf8(n.into())));
        }
        if let Some(i) = icac {
            f.push((2, Value::Bytes(i.to_vec())));
        }
        fields(f)
    }

    /// RemoveAdmin.
    pub fn remove_admin(node: u64) -> Value {
        fields(vec![(0, uint(node))])
    }

    /// AddPendingNode.
    pub fn add_pending_node(node: u64, name: &str) -> Value {
        fields(vec![(0, uint(node)), (1, Value::Utf8(name.into()))])
    }

    /// RefreshNode.
    pub fn refresh_node(node: u64) -> Value {
        fields(vec![(0, uint(node))])
    }

    /// UpdateNode.
    pub fn update_node(node: u64, name: &str) -> Value {
        fields(vec![(0, uint(node)), (1, Value::Utf8(name.into()))])
    }

    /// RemoveNode.
    pub fn remove_node(node: u64) -> Value {
        fields(vec![(0, uint(node))])
    }

    /// UpdateEndpointForNode.
    pub fn update_endpoint_for_node(node: u64, endpoint: u16, name: &str) -> Value {
        fields(vec![
            (0, uint(endpoint)),
            (1, uint(node)),
            (2, Value::Utf8(name.into())),
        ])
    }

    /// AddGroupIDToEndpointForNode.
    pub fn add_group_id_to_endpoint_for_node(node: u64, endpoint: u16, group: u16) -> Value {
        fields(vec![(0, uint(node)), (1, uint(endpoint)), (2, uint(group))])
    }

    /// RemoveGroupIDFromEndpointForNode.
    pub fn remove_group_id_from_endpoint_for_node(node: u64, endpoint: u16, group: u16) -> Value {
        fields(vec![(0, uint(node)), (1, uint(endpoint)), (2, uint(group))])
    }

    /// AddBindingToEndpointForNode.
    pub fn add_binding_to_endpoint_for_node(
        node: u64,
        endpoint: u16,
        binding: &BindingTarget,
    ) -> Value {
        fields(vec![
            (0, uint(node)),
            (1, uint(endpoint)),
            (2, binding.to_value()),
        ])
    }

    /// RemoveBindingFromEndpointForNode.
    pub fn remove_binding_from_endpoint_for_node(node: u64, endpoint: u16, list_id: u16) -> Value {
        fields(vec![
            (0, uint(list_id)),
            (1, uint(endpoint)),
            (2, uint(node)),
        ])
    }

    /// AddACLToNode.
    pub fn add_acl_to_node(node: u64, entry: &AccessControlEntry) -> Value {
        fields(vec![(0, uint(node)), (1, entry.to_value())])
    }

    /// RemoveACLFromNode.
    pub fn remove_acl_from_node(node: u64, list_id: u16) -> Value {
        fields(vec![(0, uint(list_id)), (1, uint(node))])
    }

    // ----- administrator flows (11.24.4) -----

    /// A command for a Datastore: its ID and CommandFields.
    pub type Command = (u32, Value);

    /// The ACL entry that lets a group's members reach a node: a CASE
    /// entry for the group's CAT when it has one (unicast), else a Group
    /// entry for the group (groupcast), at the group's permission
    /// (11.24.4.9).
    pub fn group_acl(g: &GroupEntry) -> AccessControlEntry {
        let (auth_mode, subject) = match (g.cat, g.cat_version) {
            (Some(c), Some(v)) => (AclAuthMode::Case, cat_subject(c, v)),
            _ => (AclAuthMode::Group, u64::from(g.group)),
        };
        AccessControlEntry {
            privilege: g.permission,
            auth_mode,
            subjects: Some(vec![subject]),
            targets: None,
        }
    }

    /// Puts endpoint `endpoint` of `node` in group `g` so that the
    /// group's members control it (11.24.4.4, 11.24.4.9): the membership,
    /// which brings the group's key set, then the ACL entry for the group.
    pub fn grant_access(node: u64, endpoint: u16, g: &GroupEntry) -> Vec<Command> {
        vec![
            (
                cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
                add_group_id_to_endpoint_for_node(node, endpoint, g.group),
            ),
            (cmd::ADD_ACL_TO_NODE, add_acl_to_node(node, &group_acl(g))),
        ]
    }

    /// Makes endpoint `endpoint` of `node` a controller of group `g`
    /// through `binding` (11.24.4.4, 11.24.4.6): the membership, then the
    /// binding.
    pub fn make_controller(
        node: u64,
        endpoint: u16,
        g: &GroupEntry,
        binding: &BindingTarget,
    ) -> Vec<Command> {
        vec![
            (
                cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
                add_group_id_to_endpoint_for_node(node, endpoint, g.group),
            ),
            (
                cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE,
                add_binding_to_endpoint_for_node(node, endpoint, binding),
            ),
        ]
    }

    /// Takes endpoint `endpoint` of `node` out of group `g` (11.24.4.5,
    /// 11.24.4.9): the ACL entry with `acl_list_id` and the binding with
    /// `binding_list_id` go when given, then the membership when the group
    /// has a key set, and the group's CAT version moves on so that NOCs
    /// with the old version no longer grant access.
    pub fn revoke_access(
        node: u64,
        endpoint: u16,
        g: &GroupEntry,
        acl_list_id: Option<u16>,
        binding_list_id: Option<u16>,
    ) -> Vec<Command> {
        let mut out = Vec::new();
        if let Some(l) = acl_list_id {
            out.push((cmd::REMOVE_ACL_FROM_NODE, remove_acl_from_node(node, l)));
        }
        if let Some(l) = binding_list_id {
            out.push((
                cmd::REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE,
                remove_binding_from_endpoint_for_node(node, endpoint, l),
            ));
        }
        if g.key_set.is_some() {
            out.push((
                cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
                remove_group_id_from_endpoint_for_node(node, endpoint, g.group),
            ));
        }
        if let Some(v) = g.cat_version.filter(|v| *v < 65534) {
            let u = GroupUpdate {
                key_set: g.key_set,
                cat_version: Some(v + 1),
                ..Default::default()
            };
            out.push((cmd::UPDATE_GROUP, update_group(g.group, &u)));
        }
        out
    }

    /// Commissioning a node onto the Joint Fabric (11.24.4.1), the step
    /// before the commissioner finishes with CASE: the node goes into the
    /// Datastore as pending.
    pub fn commissioning_started(node: u64, name: &str) -> Command {
        (cmd::ADD_PENDING_NODE, add_pending_node(node, name))
    }

    /// Commissioning a node onto the Joint Fabric (11.24.4.1), once the
    /// CASE step is over: a refresh, which commits the node, when it
    /// completed; the pending node taken out again when it failed.
    pub fn commissioning_finished(node: u64, completed: bool) -> Command {
        if completed {
            (cmd::REFRESH_NODE, refresh_node(node))
        } else {
            (cmd::REMOVE_NODE, remove_node(node))
        }
    }

    /// Removing a node from the Joint Fabric (11.24.4.2) as the Datastore
    /// `v` shows it: its access goes first (its ACL entries, its bindings
    /// and its group memberships, with the CAT version of each group it
    /// was in moved on, 11.24.4.5, 11.24.4.9), then its entry.
    pub fn remove_from_joint_fabric(v: &View, node: u64) -> Vec<Command> {
        let mut out = Vec::new();
        for a in v.acls.iter().filter(|a| a.node == node) {
            out.push((
                cmd::REMOVE_ACL_FROM_NODE,
                remove_acl_from_node(node, a.list_id),
            ));
        }
        for b in v.bindings.iter().filter(|b| b.node == node) {
            out.push((
                cmd::REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE,
                remove_binding_from_endpoint_for_node(node, b.endpoint, b.list_id),
            ));
        }
        let mut groups = BTreeSet::new();
        for m in v.endpoint_groups.iter().filter(|m| m.node == node) {
            out.push((
                cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
                remove_group_id_from_endpoint_for_node(node, m.endpoint, m.group),
            ));
            groups.insert(m.group);
        }
        for g in v.groups.iter().filter(|g| groups.contains(&g.group)) {
            if let Some(ver) = g.cat_version.filter(|x| *x < 65534) {
                let u = GroupUpdate {
                    cat_version: Some(ver + 1),
                    ..Default::default()
                };
                out.push((cmd::UPDATE_GROUP, update_group(g.group, &u)));
            }
        }
        out.push((cmd::REMOVE_NODE, remove_node(node)));
        out
    }

    /// Whether a group's permission keeps to the advice of 11.24.5.5 among
    /// `groups`: a fabric has a single Administer group, and an ecosystem
    /// no more than a single Manage group; `same_ecosystem` tells which
    /// groups share the new group's ecosystem.
    pub fn permission_fits(
        groups: &[GroupEntry],
        new: &GroupEntry,
        same_ecosystem: impl Fn(&GroupEntry) -> bool,
    ) -> bool {
        let others = || groups.iter().filter(|g| g.group != new.group);
        match new.permission {
            AclPrivilege::Administer => !others().any(|g| g.permission == AclPrivilege::Administer),
            AclPrivilege::Manage => {
                !others().any(|g| g.permission == AclPrivilege::Manage && same_ecosystem(g))
            }
            _ => true,
        }
    }

    /// Whether a binding's Cluster, when it names one, is a client cluster
    /// of the endpoint, as the endpoint's client clusters say (11.24.5.6).
    pub fn binding_fits(binding: &BindingTarget, client_clusters: &[u32]) -> bool {
        binding.valid() && binding.cluster.is_none_or(|c| client_clusters.contains(&c))
    }

    /// Whether a Datastore's answer is a temporary failure, after which an
    /// administrator tries the command again (11.24.4): no answer at all
    /// (the Datastore was not reached), BUSY, RESOURCE_EXHAUSTED or
    /// TIMEOUT.
    pub fn temporary(answer: Option<Status>) -> bool {
        match answer {
            None => true,
            Some(s) => [Status::BUSY, Status::RESOURCE_EXHAUSTED, Status::TIMEOUT].contains(&s),
        }
    }

    /// An administrator's Datastore updates, kept in order and sent again
    /// after temporary failures until they go through (11.24.4). The
    /// administrator goes on with its own work meanwhile.
    #[derive(Clone, Debug)]
    pub struct Outbox {
        retry: Duration,
        queue: std::collections::VecDeque<Command>,
        due: Option<Instant>,
        sent: bool,
    }

    impl Outbox {
        /// An empty outbox that waits `retry` after a temporary failure.
        pub fn new(retry: Duration) -> Self {
            Self {
                retry,
                queue: std::collections::VecDeque::new(),
                due: None,
                sent: false,
            }
        }

        /// Queues a command.
        pub fn push(&mut self, c: Command) {
            self.queue.push_back(c);
        }

        /// Queues commands.
        pub fn extend(&mut self, c: impl IntoIterator<Item = Command>) {
            self.queue.extend(c);
        }

        /// The commands not yet through.
        pub fn len(&self) -> usize {
            self.queue.len()
        }

        /// Whether every command went through.
        pub fn is_empty(&self) -> bool {
            self.queue.is_empty()
        }

        /// When the next command may be sent again, after a temporary
        /// failure.
        pub fn poll_timeout(&self) -> Option<Instant> {
            self.due
        }

        /// The command to send now, if one is waiting and none is out.
        pub fn next(&mut self, now: Instant) -> Option<Command> {
            if self.sent || self.due.is_some_and(|d| now < d) {
                return None;
            }
            let c = self.queue.front()?.clone();
            self.due = None;
            self.sent = true;
            Some(c)
        }

        /// The answer to the command sent: `None` when none came. A
        /// temporary failure keeps the command for later; anything else
        /// takes it off the queue and is returned.
        pub fn answered(&mut self, answer: Option<Status>, now: Instant) -> Option<Status> {
            if !self.sent {
                return None;
            }
            self.sent = false;
            if temporary(answer) {
                self.due = Some(now + self.retry);
                return None;
            }
            self.queue.pop_front();
            answer
        }
    }

    /// Decodes a list attribute with the entry decoder `f`.
    pub fn decode_list<T>(v: &Value, f: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
        items(v)?.iter().map(|e| f(&e.value)).collect()
    }

    /// The Datastore as an administrator reads it, every attribute.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct View {
        /// AnchorRootCA.
        pub anchor_root_ca: Vec<u8>,
        /// AnchorNodeID.
        pub anchor_node: u64,
        /// AnchorVendorID.
        pub anchor_vendor: u16,
        /// FriendlyName.
        pub name: String,
        /// GroupKeySetList.
        pub key_sets: Vec<GroupKeySet>,
        /// GroupList.
        pub groups: Vec<GroupEntry>,
        /// NodeList.
        pub nodes: Vec<NodeEntry>,
        /// AdminList.
        pub admins: Vec<AdminEntry>,
        /// Status.
        pub status: StatusEntry,
        /// EndpointGroupIDList.
        pub endpoint_groups: Vec<EndpointGroupEntry>,
        /// EndpointBindingList.
        pub bindings: Vec<EndpointBindingEntry>,
        /// NodeKeySetList.
        pub node_key_sets: Vec<NodeKeySetEntry>,
        /// NodeACLList.
        pub acls: Vec<AclEntry>,
        /// NodeEndpointList.
        pub endpoints: Vec<EndpointEntry>,
    }

    impl View {
        /// From the attributes as read, by attribute ID.
        pub fn decode(mut r: impl FnMut(u32) -> Option<Value>) -> Option<Self> {
            Some(Self {
                anchor_root_ca: match r(attr::ANCHOR_ROOT_CA)? {
                    Value::Bytes(b) => b,
                    _ => return None,
                },
                anchor_node: match r(attr::ANCHOR_NODE_ID)? {
                    Value::Unsigned(n) => n,
                    _ => return None,
                },
                anchor_vendor: match r(attr::ANCHOR_VENDOR_ID)? {
                    Value::Unsigned(n) => u16::try_from(n).ok()?,
                    _ => return None,
                },
                name: match r(attr::FRIENDLY_NAME)? {
                    Value::Utf8(s) => s,
                    _ => return None,
                },
                key_sets: decode_list(&r(attr::GROUP_KEY_SET_LIST)?, GroupKeySet::from_value)?,
                groups: decode_list(&r(attr::GROUP_LIST)?, GroupEntry::from_value)?,
                nodes: decode_list(&r(attr::NODE_LIST)?, NodeEntry::from_value)?,
                admins: decode_list(&r(attr::ADMIN_LIST)?, AdminEntry::from_value)?,
                status: StatusEntry::from_value(&r(attr::STATUS)?)?,
                endpoint_groups: decode_list(
                    &r(attr::ENDPOINT_GROUP_ID_LIST)?,
                    EndpointGroupEntry::from_value,
                )?,
                bindings: decode_list(
                    &r(attr::ENDPOINT_BINDING_LIST)?,
                    EndpointBindingEntry::from_value,
                )?,
                node_key_sets: decode_list(
                    &r(attr::NODE_KEY_SET_LIST)?,
                    NodeKeySetEntry::from_value,
                )?,
                acls: decode_list(&r(attr::NODE_ACL_LIST)?, AclEntry::from_value)?,
                endpoints: decode_list(&r(attr::NODE_ENDPOINT_LIST)?, EndpointEntry::from_value)?,
            })
        }
    }
}
