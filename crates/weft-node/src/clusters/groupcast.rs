//! The Groupcast cluster (11.27), as a Listener with PerGroup addresses:
//! the node joins groups on its endpoints and receives their messages.
//! When the node is configured to send groupcast messages it is a Sender
//! too (see [`crate::runtime::Node::send_group_command`]).

use std::time::Duration;

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, Privilege,
    Response, quality,
};
use weft_im::model::event::NewEvent;
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, flush, lock};
use crate::core::GroupTest;
use crate::fields;
use crate::groups::{ENDPOINTS_PER_ENTRY, Join, McastPolicy};

/// Cluster ID.
pub const ID: u32 = 0x0065;
/// ClusterRevision (11.27.1).
pub const REVISION: u16 = 1;

/// Feature bits (11.27.4).
pub mod feature {
    /// Listener.
    pub const LISTENER: u32 = 1 << 0;
    /// Sender.
    pub const SENDER: u32 = 1 << 1;
    /// PerGroup.
    pub const PER_GROUP: u32 = 1 << 2;
}

/// Attribute IDs (11.27.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const MEMBERSHIP: u32 = 0x0000;
    pub const MAX_MEMBERSHIP_COUNT: u32 = 0x0001;
    pub const MAX_MCAST_ADDR_COUNT: u32 = 0x0002;
    pub const USED_MCAST_ADDR_COUNT: u32 = 0x0003;
    pub const FABRIC_UNDER_TEST: u32 = 0x0004;
}

/// Command IDs (11.27.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const JOIN_GROUP: u32 = 0x00;
    pub const LEAVE_GROUP: u32 = 0x01;
    pub const LEAVE_GROUP_RESPONSE: u32 = 0x02;
    pub const UPDATE_GROUP_KEY: u32 = 0x03;
    pub const CONFIGURE_AUXILIARY_ACL: u32 = 0x04;
    pub const GROUPCAST_TESTING: u32 = 0x05;
}

/// Event IDs (11.27.8).
pub mod event {
    /// GroupcastTesting.
    pub const GROUPCAST_TESTING: u32 = 0x00;
}

/// GroupcastTestResultEnum (11.27.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestResult {
    /// Success.
    Success = 0,
    /// GeneralError.
    GeneralError = 1,
    /// MessageReplay.
    MessageReplay = 2,
    /// FailedAuth.
    FailedAuth = 3,
    /// NoAvailableKey.
    NoAvailableKey = 4,
    /// SendFailure.
    SendFailure = 5,
}

static FEATURES: [FeatureDef; 3] = [
    FeatureDef {
        bit: 0,
        code: "LN",
        name: "Listener",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 1,
        code: "SD",
        name: "Sender",
        conformance: "O.a+",
    },
    FeatureDef {
        bit: 2,
        code: "PGA",
        name: "PerGroup",
        conformance: "O",
    },
];

const fn st(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

static MCAST_VALUES: [EnumValue; 2] = [ev(0, "IanaAddr", "M"), ev(1, "PerGroup", "PGA")];
static MCAST: DataType = enum8(&MCAST_VALUES);
static TESTING_VALUES: [EnumValue; 3] = [
    ev(0, "DisableTesting", "M"),
    ev(1, "EnableListenerTesting", "LN"),
    ev(2, "EnableSenderTesting", "SD"),
];
static TESTING: DataType = enum8(&TESTING_VALUES);
static RESULT_VALUES: [EnumValue; 6] = [
    ev(0, "Success", "M"),
    ev(1, "GeneralError", "M"),
    ev(2, "MessageReplay", "M"),
    ev(3, "FailedAuth", "M"),
    ev(4, "NoAvailableKey", "M"),
    ev(5, "SendFailure", "M"),
];
static RESULT: DataType = enum8(&RESULT_VALUES);

static GROUP_MIN1: DataType = st(Kind::UInt(2), Constraint::Min(1));
static GROUP: DataType = t::GROUP_ID;
static KEY_SET: DataType = st(Kind::UInt(2), Constraint::Min(1));
static ENDPOINT: DataType = t::ENDPOINT_NO;
static ENDPOINTS_255: DataType = st(Kind::List(&ENDPOINT), Constraint::Max(255));
// JoinGroup's endpoints are checked by the server: its Effect on Receipt
// orders the checks (the development notes).
// Its entries too: an invalid endpoint, 0xFFFF included, is
// UNSUPPORTED_ENDPOINT by step 3c, the response the command defines
// (7.18.3.8), not a CONSTRAINT_ERROR of the endpoint-no type.
static ENDPOINT_ANY: DataType = st(Kind::UInt(2), Constraint::Desc);
static ENDPOINTS_DESC: DataType = st(Kind::List(&ENDPOINT_ANY), Constraint::Desc);
static ENDPOINTS_1_20: DataType = st(Kind::List(&ENDPOINT), Constraint::Range(1, 20));
static ENDPOINTS_MAX20: DataType = st(Kind::List(&ENDPOINT), Constraint::Max(20));
static KEY: DataType = st(Kind::OctStr, Constraint::Exact(16));
static BOOL: DataType = t::BOOL;
static U16: DataType = t::UINT16;
static U16_MIN10: DataType = st(Kind::UInt(2), Constraint::Min(10));
static U16_MIN1: DataType = st(Kind::UInt(2), Constraint::Min(1));
static FABRIC_IDX: DataType = st(Kind::UInt(1), Constraint::All);
static DURATION: DataType = st(Kind::UInt(2), Constraint::Range(10, 1200));
static IPV6: DataType = st(Kind::OctStr, Constraint::Exact(16));
static CLUSTER: DataType = t::CLUSTER_ID;
static U32: DataType = t::UINT32;

static MEMBERSHIP_FIELDS: [Field; 5] = [
    f(0, "GroupID", &GROUP_MIN1, "M"),
    f(1, "Endpoints", &ENDPOINTS_255, "LN"),
    Field {
        fabric_sensitive: true,
        ..f(2, "KeySetID", &KEY_SET, "M")
    },
    f(3, "HasAuxiliaryACL", &BOOL, "LN"),
    f(4, "McastAddrPolicy", &MCAST, "M"),
];
/// MembershipStruct (11.27.5.4).
pub static MEMBERSHIP_STRUCT: StructDef = StructDef {
    name: "MembershipStruct",
    fields: &MEMBERSHIP_FIELDS,
    fabric_scoped: true,
};
static MEMBERSHIP: DataType = st(Kind::Struct(&MEMBERSHIP_STRUCT), Constraint::All);
static MEMBERSHIPS: DataType = st(Kind::List(&MEMBERSHIP), Constraint::Desc);

static ATTRIBUTES: [AttributeDef; 5] = [
    AttributeDef::ro(attr::MEMBERSHIP, "Membership", &MEMBERSHIPS, "M")
        .fabric(false)
        .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::MAX_MEMBERSHIP_COUNT,
        "MaxMembershipCount",
        &U16_MIN10,
        "M",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::MAX_MCAST_ADDR_COUNT,
        "MaxMcastAddrCount",
        &U16_MIN1,
        "M",
    )
    .q(quality::FIXED),
    AttributeDef::ro(attr::USED_MCAST_ADDR_COUNT, "UsedMcastAddrCount", &U16, "M")
        .q(quality::FIXED),
    AttributeDef::ro(attr::FABRIC_UNDER_TEST, "FabricUnderTest", &FABRIC_IDX, "M"),
];

static JOIN_FIELDS: [Field; 7] = [
    f(0, "GroupID", &GROUP_MIN1, "M"),
    f(1, "Endpoints", &ENDPOINTS_DESC, "M"),
    f(2, "KeySetID", &KEY_SET, "M"),
    f(3, "Key", &KEY, "O"),
    f(4, "UseAuxiliaryACL", &BOOL, "[LN]"),
    f(5, "ReplaceEndpoints", &BOOL, "[LN]"),
    f(6, "McastAddrPolicy", &MCAST, "O"),
];
static LEAVE_FIELDS: [Field; 2] = [
    f(0, "GroupID", &GROUP, "M"),
    f(1, "Endpoints", &ENDPOINTS_1_20, "O"),
];
static LEAVE_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "GroupID", &GROUP, "M"),
    f(1, "Endpoints", &ENDPOINTS_MAX20, "M"),
];
static UPDATE_FIELDS: [Field; 3] = [
    f(0, "GroupID", &GROUP_MIN1, "M"),
    f(1, "KeySetID", &KEY_SET, "M"),
    f(2, "Key", &KEY, "O"),
];
static AUX_FIELDS: [Field; 2] = [
    f(0, "GroupID", &GROUP, "M"),
    f(1, "UseAuxiliaryACL", &BOOL, "M"),
];
static TESTING_FIELDS: [Field; 2] = [
    f(0, "TestOperation", &TESTING, "M"),
    f(1, "DurationSeconds", &DURATION, "O"),
];

const A: Privilege = Privilege::Administer;
const M: Privilege = Privilege::Manage;

static COMMANDS: [CommandDef; 6] = [
    CommandDef::request(
        cmd::JOIN_GROUP,
        "JoinGroup",
        Response::Status,
        &JOIN_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::request(
        cmd::LEAVE_GROUP,
        "LeaveGroup",
        Response::Command(cmd::LEAVE_GROUP_RESPONSE),
        &LEAVE_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::response(
        cmd::LEAVE_GROUP_RESPONSE,
        "LeaveGroupResponse",
        &LEAVE_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::UPDATE_GROUP_KEY,
        "UpdateGroupKey",
        Response::Status,
        &UPDATE_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::request(
        cmd::CONFIGURE_AUXILIARY_ACL,
        "ConfigureAuxiliaryACL",
        Response::Status,
        &AUX_FIELDS,
        "LN",
    )
    .privilege(A)
    .fabric(),
    CommandDef::request(
        cmd::GROUPCAST_TESTING,
        "GroupcastTesting",
        Response::Status,
        &TESTING_FIELDS,
        "M",
    )
    .privilege(A)
    .fabric(),
];

static EVENT_FIELDS: [Field; 8] = [
    f(0, "SourceIpAddress", &IPV6, "O"),
    f(1, "DestinationIpAddress", &IPV6, "O"),
    f(2, "GroupID", &GROUP, "O"),
    f(3, "EndpointID", &ENDPOINT, "O"),
    f(4, "ClusterID", &CLUSTER, "O"),
    f(5, "ElementID", &U32, "O"),
    f(6, "AccessAllowed", &BOOL, "O"),
    f(7, "GroupcastTestResult", &RESULT, "M"),
];

static EVENTS: [EventDef; 1] = [EventDef {
    id: event::GROUPCAST_TESTING,
    name: "GroupcastTesting",
    priority: Priority::Info,
    read: Privilege::Administer,
    fabric_sensitive: true,
    fields: &EVENT_FIELDS,
    conformance: "M",
}];

/// The cluster definition (11.27).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Groupcast",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The features Weft's Groupcast cluster has when it does not send.
pub const FEATURE_MAP: u32 = feature::LISTENER | feature::PER_GROUP;

/// The features of the node's Groupcast cluster: Sender as well when the
/// node sends groupcast messages.
pub fn feature_map(core: &Shared) -> u32 {
    if lock(core).groups.sender {
        FEATURE_MAP | feature::SENDER
    } else {
        FEATURE_MAP
    }
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

/// The Membership entries: one per group, split into runs of at most 255
/// endpoints, consecutive and alike but for the endpoints (11.27.6.1).
pub fn membership(c: &crate::core::NodeCore) -> Value {
    let mut out = Vec::new();
    for (fabric, fg) in c.groups.fabrics() {
        for m in &fg.members {
            let eps: Vec<u16> = m.endpoints.iter().copied().collect();
            // A membership for sending only is one entry with no endpoints.
            let chunks: Vec<&[u16]> = if eps.is_empty() {
                vec![&[]]
            } else {
                eps.chunks(ENDPOINTS_PER_ENTRY).collect()
            };
            for chunk in chunks {
                out.push(Value::Structure(vec![
                    ctx(0, Value::Unsigned(m.group.into())),
                    ctx(1, list(chunk.iter().map(|e| Value::Unsigned((*e).into())))),
                    ctx(2, Value::Unsigned(fg.key_set_of(m.group).into())),
                    ctx(3, Value::Bool(m.aux_acl)),
                    ctx(4, Value::Unsigned(m.mcast as u64)),
                    Element::new(FABRIC_INDEX_TAG, Value::Unsigned(fabric.into())),
                ]));
            }
        }
    }
    list(out)
}

/// What a GroupcastTesting event reports (11.27.8.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TestReport {
    /// SourceIpAddress.
    pub source: Option<std::net::Ipv6Addr>,
    /// DestinationIpAddress.
    pub destination: Option<std::net::Ipv6Addr>,
    /// GroupID.
    pub group: Option<u16>,
    /// EndpointID, ClusterID and ElementID of the concrete path.
    pub path: Option<(u16, u32, u32)>,
    /// AccessAllowed.
    pub access_allowed: Option<bool>,
}

/// A GroupcastTesting event for the fabric under test.
pub fn testing_event(
    fabric: u8,
    r: &TestReport,
    result: TestResult,
    timestamp: weft_im::model::event::Timestamp,
) -> NewEvent {
    let mut m = Vec::new();
    if let Some(a) = r.source {
        m.push(ctx(0, Value::Bytes(a.octets().to_vec())));
    }
    if let Some(a) = r.destination {
        m.push(ctx(1, Value::Bytes(a.octets().to_vec())));
    }
    if let Some(g) = r.group {
        m.push(ctx(2, Value::Unsigned(g.into())));
    }
    if let Some((e, c, el)) = r.path {
        m.push(ctx(3, Value::Unsigned(e.into())));
        m.push(ctx(4, Value::Unsigned(c.into())));
        m.push(ctx(5, Value::Unsigned(el.into())));
    }
    if let Some(a) = r.access_allowed {
        m.push(ctx(6, Value::Bool(a)));
    }
    m.push(ctx(7, Value::Unsigned(result as u64)));
    m.push(Element::new(
        FABRIC_INDEX_TAG,
        Value::Unsigned(fabric.into()),
    ));
    NewEvent {
        priority: Priority::Info,
        endpoint: super::ROOT,
        cluster: ID,
        event: event::GROUPCAST_TESTING,
        timestamp,
        fabric: Some(fabric),
        data: Value::Structure(m),
    }
}

/// The Groupcast server.
pub struct Groupcast {
    core: Shared,
}

impl Groupcast {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

fn endpoint_list(v: Option<&Value>) -> Option<Vec<u16>> {
    match v? {
        Value::Array(items) => Some(
            items
                .iter()
                .filter_map(|e| match e.value {
                    Value::Unsigned(n) => u16::try_from(n).ok(),
                    _ => None,
                })
                .collect(),
        ),
        _ => None,
    }
}

impl ClusterServer for Groupcast {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        Ok(match attribute {
            attr::MEMBERSHIP => membership(&c),
            attr::MAX_MEMBERSHIP_COUNT => Value::Unsigned(c.groups.limits.memberships.into()),
            attr::MAX_MCAST_ADDR_COUNT => Value::Unsigned(c.groups.limits.mcast_addrs.into()),
            attr::USED_MCAST_ADDR_COUNT => Value::Unsigned(c.groups.mcast_used() as u64),
            attr::FABRIC_UNDER_TEST => Value::Unsigned(c.fabric_under_test().into()),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let Some(fabric) = req.accessing().fabric() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        };
        let admin = req.granted.contains(Privilege::Administer);
        let c = &mut *lock(&self.core);
        let Some(cfid) = c.fabrics.get(fabric).map(|f| f.compressed_fabric_id()) else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        };
        let u16f = |n| {
            fields::uint(fv, n)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0)
        };
        let key = |n| fields::bytes(fv, n).and_then(|k| <[u8; 16]>::try_from(k).ok());
        let status = |s: Status| Invoked::Status(StatusIB::new(s));
        let out = match command {
            cmd::JOIN_GROUP => {
                let j = Join {
                    group: u16f(0),
                    endpoints: endpoint_list(fields::get(fv, 1)).unwrap_or_default(),
                    key_set: u16f(2),
                    key: key(3),
                    use_aux_acl: fields::boolean(fv, 4),
                    replace: fields::boolean(fv, 5),
                    mcast: fields::uint(fv, 6).map(|p| {
                        if p == 1 {
                            McastPolicy::PerGroup
                        } else {
                            McastPolicy::IanaAddr
                        }
                    }),
                    admin,
                };
                let s = c.groups.join_group(fabric, &cfid, &j);
                if s == Status::SUCCESS {
                    c.groups_changed(super::admin_node(req));
                }
                status(s)
            }
            cmd::LEAVE_GROUP => {
                let group = u16f(0);
                let eps = endpoint_list(fields::get(fv, 1));
                match c.groups.leave_group(fabric, group, eps.as_deref()) {
                    Ok(removed) => {
                        c.groups_changed(super::admin_node(req));
                        Invoked::Response(
                            cmd::LEAVE_GROUP_RESPONSE,
                            Value::Structure(vec![
                                ctx(0, Value::Unsigned(group.into())),
                                ctx(
                                    1,
                                    list(removed.into_iter().map(|e| Value::Unsigned(e.into()))),
                                ),
                            ]),
                        )
                    }
                    Err(s) => status(s),
                }
            }
            cmd::UPDATE_GROUP_KEY => {
                let s = c
                    .groups
                    .update_group_key(fabric, &cfid, u16f(0), u16f(1), key(2), admin);
                if s == Status::SUCCESS {
                    c.groups_changed(super::admin_node(req));
                }
                status(s)
            }
            cmd::CONFIGURE_AUXILIARY_ACL => {
                let on = fields::boolean(fv, 1).unwrap_or(false);
                let s = c.groups.configure_aux_acl(fabric, u16f(0), on);
                if s == Status::SUCCESS {
                    c.groups_changed(super::admin_node(req));
                }
                status(s)
            }
            cmd::GROUPCAST_TESTING => {
                let secs = Duration::from_secs(fields::uint(fv, 1).unwrap_or(60));
                match fields::uint(fv, 0) {
                    Some(1) => {
                        c.set_group_testing(Some((fabric, secs, GroupTest::Listener)));
                    }
                    // EnableSenderTesting: only offered by a Sender (the
                    // value's conformance), and its behaviour is
                    // provisional.
                    #[cfg(feature = "provisional")]
                    Some(2) => {
                        c.set_group_testing(Some((fabric, secs, GroupTest::Sender)));
                    }
                    #[cfg(not(feature = "provisional"))]
                    Some(2) => return status(Status::CONSTRAINT_ERROR),
                    // DisableTesting. Testing runs until the fabric that
                    // enabled it sends the command again (11.27.7.6).
                    _ => {
                        if c.fabric_under_test() == fabric {
                            c.set_group_testing(None);
                        }
                    }
                }
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        };
        flush(c, req);
        out
    }
}
