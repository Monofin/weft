//! The Groups cluster (App 1.3) on an application endpoint, kept for
//! device types that require it (2.12.1). Its commands manage the
//! endpoint's legacy memberships in the node's group state, which the
//! Groupcast cluster shows (2.12.2).

use std::sync::Arc;

use weft_im::engine::model::{ClusterServer, Invoked, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, Privilege, Response, quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, f, lock};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0004;
/// ClusterRevision (App 1.3.1).
pub const REVISION: u16 = 4;
/// The most bytes of a group name (App 1.3.7.1).
pub const NAME_MAX: usize = 16;

/// Feature bits (App 1.3.4).
pub mod feature {
    /// GroupNames.
    pub const GROUP_NAMES: u32 = 1 << 0;
}

/// Attribute IDs (App 1.3.6).
pub mod attr {
    /// NameSupport.
    pub const NAME_SUPPORT: u32 = 0x0000;
}

/// Command IDs (App 1.3.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const ADD_GROUP: u32 = 0x00;
    pub const VIEW_GROUP: u32 = 0x01;
    pub const GET_GROUP_MEMBERSHIP: u32 = 0x02;
    pub const REMOVE_GROUP: u32 = 0x03;
    pub const REMOVE_ALL_GROUPS: u32 = 0x04;
    pub const ADD_GROUP_IF_IDENTIFYING: u32 = 0x05;
    pub const ADD_GROUP_RESPONSE: u32 = 0x00;
    pub const VIEW_GROUP_RESPONSE: u32 = 0x01;
    pub const GET_GROUP_MEMBERSHIP_RESPONSE: u32 = 0x02;
    pub const REMOVE_GROUP_RESPONSE: u32 = 0x03;
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "GN",
    name: "GroupNames",
    conformance: "O",
}];

const fn st(kind: Kind, nullable: bool, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable,
        constraint,
    }
}

// The GroupID and GroupName constraints of the requests, and the GroupID
// of the responses that echo them, are the server's to answer in the
// response's Status (App 1.3.7.1 step 1), not the generic check's
// (the development notes).
static GROUP: DataType = t::GROUP_ID;
static NAME: DataType = st(Kind::String(None), false, Constraint::All);
static NAME_16: DataType = st(Kind::String(None), false, Constraint::Max(16));
static STATUS: DataType = t::UINT8;
static GROUPS: DataType = st(Kind::List(&GROUP), false, Constraint::All);
static CAPACITY: DataType = st(Kind::UInt(1), true, Constraint::All);
static NAME_SUPPORT: DataType = t::UINT8;

static ATTRIBUTES: [AttributeDef; 1] =
    [AttributeDef::ro(attr::NAME_SUPPORT, "NameSupport", &NAME_SUPPORT, "M").q(quality::FIXED)];

static ADD_FIELDS: [Field; 2] = [f(0, "GroupID", &GROUP, "M"), f(1, "GroupName", &NAME, "M")];
static ID_FIELDS: [Field; 1] = [f(0, "GroupID", &GROUP, "M")];
static MEMBERSHIP_FIELDS: [Field; 1] = [f(0, "GroupList", &GROUPS, "M")];
static STATUS_FIELDS: [Field; 2] = [f(0, "Status", &STATUS, "M"), f(1, "GroupID", &GROUP, "M")];
static VIEW_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "Status", &STATUS, "M"),
    f(1, "GroupID", &GROUP, "M"),
    f(2, "GroupName", &NAME_16, "M"),
];
static MEMBERSHIP_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "Capacity", &CAPACITY, "M"),
    f(1, "GroupList", &GROUPS, "M"),
];

const M: Privilege = Privilege::Manage;

static COMMANDS: [CommandDef; 10] = [
    CommandDef::request(
        cmd::ADD_GROUP,
        "AddGroup",
        Response::Command(cmd::ADD_GROUP_RESPONSE),
        &ADD_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::request(
        cmd::VIEW_GROUP,
        "ViewGroup",
        Response::Command(cmd::VIEW_GROUP_RESPONSE),
        &ID_FIELDS,
        "M",
    )
    .fabric(),
    CommandDef::request(
        cmd::GET_GROUP_MEMBERSHIP,
        "GetGroupMembership",
        Response::Command(cmd::GET_GROUP_MEMBERSHIP_RESPONSE),
        &MEMBERSHIP_FIELDS,
        "M",
    )
    .fabric(),
    CommandDef::request(
        cmd::REMOVE_GROUP,
        "RemoveGroup",
        Response::Command(cmd::REMOVE_GROUP_RESPONSE),
        &ID_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::request(
        cmd::REMOVE_ALL_GROUPS,
        "RemoveAllGroups",
        Response::Status,
        &[],
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::request(
        cmd::ADD_GROUP_IF_IDENTIFYING,
        "AddGroupIfIdentifying",
        Response::Status,
        &ADD_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::response(
        cmd::ADD_GROUP_RESPONSE,
        "AddGroupResponse",
        &STATUS_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::VIEW_GROUP_RESPONSE,
        "ViewGroupResponse",
        &VIEW_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::GET_GROUP_MEMBERSHIP_RESPONSE,
        "GetGroupMembershipResponse",
        &MEMBERSHIP_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::REMOVE_GROUP_RESPONSE,
        "RemoveGroupResponse",
        &STATUS_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 1.3).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Groups",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// Whether the endpoint is identifying itself, from its Identify cluster
/// (App 1.3.7.6).
pub type Identifying = Arc<dyn Fn() -> bool + Send + Sync>;

/// The Groups server of one endpoint.
pub struct Groups {
    core: Shared,
    names: bool,
    identifying: Identifying,
}

impl Groups {
    /// A server over the node core for the endpoint it is installed on;
    /// `names` is the GroupNames feature.
    pub fn new(core: Shared, names: bool, identifying: Identifying) -> Self {
        Self {
            core,
            names,
            identifying,
        }
    }

    /// The feature map of a server with or without group names.
    pub fn feature_map(names: bool) -> u32 {
        if names { feature::GROUP_NAMES } else { 0 }
    }
}

/// A Groups cluster for an application endpoint, over the node core.
pub fn cluster(
    core: Shared,
    names: bool,
    identifying: Identifying,
) -> Result<weft_im::engine::model::Cluster, weft_im::model::cluster::ConfigError> {
    let config = weft_im::model::cluster::InstanceConfig {
        feature_map: Groups::feature_map(names),
        ..Default::default()
    };
    super::cluster(&DEF, &config, Groups::new(core, names, identifying))
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn status_response(id: u32, s: Status, group: u16) -> Invoked {
    Invoked::Response(
        id,
        Value::Structure(vec![
            ctx(0, Value::Unsigned(s.0.into())),
            ctx(1, Value::Unsigned(group.into())),
        ]),
    )
}

impl ClusterServer for Groups {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        match attribute {
            // Bit 7 follows the GN feature (App 1.3.6.1).
            attr::NAME_SUPPORT => Ok(Value::Unsigned(if self.names { 0x80 } else { 0 })),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let Some(fabric) = req.accessing().fabric() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        };
        let ep = req.endpoint;
        let admin = super::admin_node(req);
        let group = fields::uint(fv, 0)
            .and_then(|g| u16::try_from(g).ok())
            .unwrap_or(0);
        let raw_name = fields::string(fv, 1).unwrap_or("");
        // Without group names the GroupName field is ignored.
        let name = if self.names { raw_name } else { "" };
        let name_ok = raw_name.len() <= NAME_MAX;
        let c = &mut *lock(&self.core);
        let add = |c: &mut crate::core::NodeCore| -> Status {
            if group == 0 || !name_ok {
                return Status::CONSTRAINT_ERROR;
            }
            let s = c.groups.add_group(fabric, ep, group, name);
            if s == Status::SUCCESS {
                c.groups_changed(admin);
            }
            s
        };
        let out = match command {
            cmd::ADD_GROUP => status_response(cmd::ADD_GROUP_RESPONSE, add(c), group),
            cmd::ADD_GROUP_IF_IDENTIFYING => {
                let s = if (self.identifying)() {
                    add(c)
                } else {
                    Status::SUCCESS
                };
                Invoked::Status(StatusIB::new(s))
            }
            cmd::VIEW_GROUP => {
                let (s, n) = if group == 0 {
                    (Status::CONSTRAINT_ERROR, String::new())
                } else if c.groups.groups_of(fabric, ep).contains(&group) {
                    let n = if self.names {
                        c.groups.name_of(fabric, group).unwrap_or("").to_string()
                    } else {
                        String::new()
                    };
                    (Status::SUCCESS, n)
                } else {
                    (Status::NOT_FOUND, String::new())
                };
                Invoked::Response(
                    cmd::VIEW_GROUP_RESPONSE,
                    Value::Structure(vec![
                        ctx(0, Value::Unsigned(s.0.into())),
                        ctx(1, Value::Unsigned(group.into())),
                        ctx(2, Value::Utf8(n)),
                    ]),
                )
            }
            cmd::GET_GROUP_MEMBERSHIP => {
                let asked: Vec<u16> = match fields::get(fv, 0) {
                    Some(Value::Array(items)) => items
                        .iter()
                        .filter_map(|e| match e.value {
                            Value::Unsigned(n) => u16::try_from(n).ok(),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                let mine = c.groups.groups_of(fabric, ep);
                let list: Vec<u16> = if asked.is_empty() {
                    mine
                } else {
                    mine.into_iter().filter(|g| asked.contains(g)).collect()
                };
                Invoked::Response(
                    cmd::GET_GROUP_MEMBERSHIP_RESPONSE,
                    Value::Structure(vec![
                        ctx(0, Value::Unsigned(c.groups.capacity(fabric).into())),
                        ctx(
                            1,
                            Value::Array(
                                list.into_iter()
                                    .map(|g| Element::anonymous(Value::Unsigned(g.into())))
                                    .collect(),
                            ),
                        ),
                    ]),
                )
            }
            cmd::REMOVE_GROUP => {
                let s = if group == 0 {
                    Status::CONSTRAINT_ERROR
                } else {
                    c.groups.remove_group(fabric, ep, group)
                };
                if s == Status::SUCCESS {
                    c.groups_changed(admin);
                    c.scene_removals.push((fabric, ep, Some(group)));
                }
                status_response(cmd::REMOVE_GROUP_RESPONSE, s, group)
            }
            cmd::REMOVE_ALL_GROUPS => {
                c.groups.remove_all_groups(fabric, ep);
                c.groups_changed(admin);
                c.scene_removals.push((fabric, ep, None));
                Invoked::Status(StatusIB::SUCCESS)
            }
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        };
        super::flush(c, req);
        out
    }
}
