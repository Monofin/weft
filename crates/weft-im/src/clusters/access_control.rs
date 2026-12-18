//! The Access Control cluster (9.10).

use weft_tlv::{Element, Tag, Value};

use crate::acl::{
    AccessControl, AuthMode, AuxiliaryType, Entry, Limits, Restriction, RestrictionEntry,
    RestrictionType, SubjectDescriptor, Target, validate_entry,
};
use crate::ib::Priority;
use crate::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, Privilege,
    Response, quality,
};
use crate::model::event::{NewEvent, Timestamp};
use crate::model::fabric::{self, Accessing, FABRIC_INDEX_TAG};
use crate::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use crate::status::{Status, StatusIB};

/// Cluster ID.
pub const ID: u32 = 0x001F;
/// ClusterRevision: the highest revision of 9.10.1 (CORE-9.10.1-001).
pub const REVISION: u16 = 3;

/// Feature bits (9.10.4).
pub mod feature {
    /// EXTS.
    pub const EXTENSION: u32 = 1 << 0;
    /// MNGD.
    pub const MANAGED_DEVICE: u32 = 1 << 1;
    /// AUX.
    pub const AUXILIARY: u32 = 1 << 2;
}

/// Attribute IDs (9.10.6).
pub mod attr {
    /// ACL.
    pub const ACL: u32 = 0x0000;
    /// Extension.
    pub const EXTENSION: u32 = 0x0001;
    /// SubjectsPerAccessControlEntry.
    pub const SUBJECTS_PER_ENTRY: u32 = 0x0002;
    /// TargetsPerAccessControlEntry.
    pub const TARGETS_PER_ENTRY: u32 = 0x0003;
    /// AccessControlEntriesPerFabric.
    pub const ENTRIES_PER_FABRIC: u32 = 0x0004;
    /// CommissioningARL.
    pub const COMMISSIONING_ARL: u32 = 0x0005;
    /// ARL.
    pub const ARL: u32 = 0x0006;
    /// AuxiliaryACL.
    pub const AUXILIARY_ACL: u32 = 0x0007;
}

/// Command IDs (9.10.8).
pub mod cmd {
    /// ReviewFabricRestrictions.
    pub const REVIEW_FABRIC_RESTRICTIONS: u32 = 0x00;
    /// ReviewFabricRestrictionsResponse.
    pub const REVIEW_FABRIC_RESTRICTIONS_RESPONSE: u32 = 0x01;
}

/// Event IDs (9.10.9).
pub mod event {
    /// AccessControlEntryChanged.
    pub const ENTRY_CHANGED: u32 = 0x00;
    /// AccessControlExtensionChanged.
    pub const EXTENSION_CHANGED: u32 = 0x01;
    /// FabricRestrictionReviewUpdate.
    pub const FABRIC_RESTRICTION_REVIEW_UPDATE: u32 = 0x02;
    /// AuxiliaryAccessUpdated.
    pub const AUXILIARY_ACCESS_UPDATED: u32 = 0x03;
}

const fn ev(value: u16, name: &'static str, conformance: &'static str) -> EnumValue {
    EnumValue {
        value,
        name,
        conformance,
    }
}

static CHANGE_TYPE_VALUES: [EnumValue; 3] = [
    ev(0, "Changed", "M"),
    ev(1, "Added", "M"),
    ev(2, "Removed", "M"),
];
static PRIVILEGE_VALUES: [EnumValue; 5] = [
    ev(1, "View", "M"),
    ev(2, "ProxyView", "D"),
    ev(3, "Operate", "M"),
    ev(4, "Manage", "M"),
    ev(5, "Administer", "M"),
];
static RESTRICTION_TYPE_VALUES: [EnumValue; 4] = [
    ev(0, "AttributeAccessForbidden", "M"),
    ev(1, "AttributeWriteForbidden", "M"),
    ev(2, "CommandForbidden", "M"),
    ev(3, "EventForbidden", "M"),
];
static AUTH_MODE_VALUES: [EnumValue; 3] =
    [ev(1, "PASE", "M"), ev(2, "CASE", "M"), ev(3, "Group", "M")];
static AUXILIARY_TYPE_VALUES: [EnumValue; 2] = [ev(0, "System", "M"), ev(1, "Groupcast", "M")];

const fn enum8(values: &'static [EnumValue]) -> DataType {
    DataType {
        kind: Kind::Enum { bytes: 1, values },
        nullable: false,
        constraint: Constraint::All,
    }
}

static CHANGE_TYPE: DataType = enum8(&CHANGE_TYPE_VALUES);
static PRIVILEGE: DataType = enum8(&PRIVILEGE_VALUES);
static RESTRICTION_TYPE: DataType = enum8(&RESTRICTION_TYPE_VALUES);
static AUTH_MODE: DataType = enum8(&AUTH_MODE_VALUES);
static AUXILIARY_TYPE: DataType = enum8(&AUXILIARY_TYPE_VALUES);

static CLUSTER_ID_N: DataType = t::CLUSTER_ID.nullable();
static ENDPOINT_N: DataType = t::ENDPOINT_NO.nullable();
static DEVTYPE_N: DataType = t::DEVTYPE_ID.nullable();
static CLUSTER_ID: DataType = t::CLUSTER_ID;
static ENDPOINT: DataType = t::ENDPOINT_NO;
static SUBJECT: DataType = t::SUBJECT_ID;
static U32_N: DataType = t::UINT32.nullable();
static U16_N: DataType = t::UINT16.nullable();
static U64: DataType = t::UINT64;
static NODE_N: DataType = t::NODE_ID.nullable();
static DATA: DataType = DataType {
    kind: Kind::OctStr,
    nullable: false,
    constraint: Constraint::Max(128),
};

const fn f(
    id: u32,
    name: &'static str,
    ty: &'static DataType,
    conformance: &'static str,
    sensitive: bool,
) -> Field {
    Field {
        id,
        name,
        ty,
        conformance,
        fabric_sensitive: sensitive,
    }
}

static TARGET_FIELDS: [Field; 3] = [
    f(0, "Cluster", &CLUSTER_ID_N, "M", false),
    f(1, "Endpoint", &ENDPOINT_N, "M", false),
    f(2, "DeviceType", &DEVTYPE_N, "M", false),
];
/// AccessControlTargetStruct (9.10.5.6).
pub static TARGET_STRUCT: StructDef = StructDef {
    name: "AccessControlTargetStruct",
    fields: &TARGET_FIELDS,
    fabric_scoped: false,
};
static TARGET: DataType = DataType {
    kind: Kind::Struct(&TARGET_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static SUBJECTS: DataType = DataType {
    kind: Kind::List(&SUBJECT),
    nullable: true,
    constraint: Constraint::Desc,
};
static TARGETS: DataType = DataType {
    kind: Kind::List(&TARGET),
    nullable: true,
    constraint: Constraint::Desc,
};

static ENTRY_FIELDS: [Field; 5] = [
    f(1, "Privilege", &PRIVILEGE, "M", true),
    f(2, "AuthMode", &AUTH_MODE, "M", true),
    f(3, "Subjects", &SUBJECTS, "M", true),
    f(4, "Targets", &TARGETS, "M", true),
    f(5, "AuxiliaryType", &AUXILIARY_TYPE, "O", true),
];
/// AccessControlEntryStruct (9.10.5.7).
pub static ENTRY_STRUCT: StructDef = StructDef {
    name: "AccessControlEntryStruct",
    fields: &ENTRY_FIELDS,
    fabric_scoped: true,
};
static ENTRY: DataType = DataType {
    kind: Kind::Struct(&ENTRY_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static ENTRY_N: DataType = DataType {
    kind: Kind::Struct(&ENTRY_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};

static EXTENSION_FIELDS: [Field; 1] = [f(1, "Data", &DATA, "M", true)];
/// AccessControlExtensionStruct (9.10.5.8).
pub static EXTENSION_STRUCT: StructDef = StructDef {
    name: "AccessControlExtensionStruct",
    fields: &EXTENSION_FIELDS,
    fabric_scoped: true,
};
static EXTENSION: DataType = DataType {
    kind: Kind::Struct(&EXTENSION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static EXTENSION_N: DataType = DataType {
    kind: Kind::Struct(&EXTENSION_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};

static RESTRICTION_FIELDS: [Field; 2] = [
    f(0, "Type", &RESTRICTION_TYPE, "M", false),
    f(1, "ID", &U32_N, "M", false),
];
/// AccessRestrictionStruct (9.10.5.9).
pub static RESTRICTION_STRUCT: StructDef = StructDef {
    name: "AccessRestrictionStruct",
    fields: &RESTRICTION_FIELDS,
    fabric_scoped: false,
};
static RESTRICTION: DataType = DataType {
    kind: Kind::Struct(&RESTRICTION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static RESTRICTIONS: DataType = DataType {
    kind: Kind::List(&RESTRICTION),
    nullable: false,
    constraint: Constraint::Min(1),
};

static ARL_ENTRY_FIELDS: [Field; 3] = [
    f(0, "Endpoint", &ENDPOINT, "M", true),
    f(1, "Cluster", &CLUSTER_ID, "M", true),
    f(2, "Restrictions", &RESTRICTIONS, "M", true),
];
/// AccessRestrictionEntryStruct (9.10.5.10).
pub static ARL_ENTRY_STRUCT: StructDef = StructDef {
    name: "AccessRestrictionEntryStruct",
    fields: &ARL_ENTRY_FIELDS,
    fabric_scoped: true,
};
static ARL_ENTRY: DataType = DataType {
    kind: Kind::Struct(&ARL_ENTRY_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

static COMMISSIONING_ARL_FIELDS: [Field; 3] = [
    f(0, "Endpoint", &ENDPOINT, "M", false),
    f(1, "Cluster", &CLUSTER_ID, "M", false),
    f(2, "Restrictions", &RESTRICTIONS, "M", false),
];
/// CommissioningAccessRestrictionEntryStruct (9.10.5.11).
pub static COMMISSIONING_ARL_STRUCT: StructDef = StructDef {
    name: "CommissioningAccessRestrictionEntryStruct",
    fields: &COMMISSIONING_ARL_FIELDS,
    fabric_scoped: false,
};
static COMMISSIONING_ARL_ENTRY: DataType = DataType {
    kind: Kind::Struct(&COMMISSIONING_ARL_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

static ACL_LIST: DataType = DataType {
    kind: Kind::List(&ENTRY),
    nullable: false,
    constraint: Constraint::Desc,
};
static EXTENSION_LIST: DataType = DataType {
    kind: Kind::List(&EXTENSION),
    nullable: false,
    constraint: Constraint::Desc,
};
static SUBJECTS_PER: DataType = t::UINT16.constrained(Constraint::Range(4, 65534));
static TARGETS_PER: DataType = t::UINT16.constrained(Constraint::Range(3, 65534));
static ENTRIES_PER: DataType = t::UINT16.constrained(Constraint::Range(4, 65534));
static COMMISSIONING_ARL_LIST: DataType = DataType {
    kind: Kind::List(&COMMISSIONING_ARL_ENTRY),
    nullable: false,
    constraint: Constraint::Desc,
};
static ARL_LIST: DataType = DataType {
    kind: Kind::List(&ARL_ENTRY),
    nullable: false,
    constraint: Constraint::Desc,
};
static AUX_LIST: DataType = DataType {
    kind: Kind::List(&ENTRY),
    nullable: false,
    constraint: Constraint::Max(2000),
};

const ADMIN: Option<Privilege> = Some(Privilege::Administer);

static ATTRIBUTES: [AttributeDef; 8] = [
    // RW A F: read and write need Administer (CORE-9.10.5.7-004).
    AttributeDef::rw(attr::ACL, "ACL", &ACL_LIST, "M")
        .access(ADMIN, ADMIN)
        .fabric(false),
    AttributeDef::rw(attr::EXTENSION, "Extension", &EXTENSION_LIST, "EXTS")
        .access(ADMIN, ADMIN)
        .fabric(false),
    AttributeDef::ro(
        attr::SUBJECTS_PER_ENTRY,
        "SubjectsPerAccessControlEntry",
        &SUBJECTS_PER,
        "M",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::TARGETS_PER_ENTRY,
        "TargetsPerAccessControlEntry",
        &TARGETS_PER,
        "M",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::ENTRIES_PER_FABRIC,
        "AccessControlEntriesPerFabric",
        &ENTRIES_PER,
        "M",
    )
    .q(quality::FIXED),
    AttributeDef::ro(
        attr::COMMISSIONING_ARL,
        "CommissioningARL",
        &COMMISSIONING_ARL_LIST,
        "MNGD",
    )
    .q(quality::FIXED),
    AttributeDef::ro(attr::ARL, "ARL", &ARL_LIST, "MNGD").fabric(false),
    AttributeDef::ro(attr::AUXILIARY_ACL, "AuxiliaryACL", &AUX_LIST, "AUX")
        .access(ADMIN, None)
        .fabric(false)
        .q(quality::CHANGES_OMITTED),
];

static REVIEW_FIELDS: [Field; 1] = [f(0, "ARL", &COMMISSIONING_ARL_LIST, "M", false)];
static TOKEN_FIELDS: [Field; 1] = [f(0, "Token", &U64, "M", false)];

static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::REVIEW_FABRIC_RESTRICTIONS,
        "ReviewFabricRestrictions",
        Response::Command(cmd::REVIEW_FABRIC_RESTRICTIONS_RESPONSE),
        &REVIEW_FIELDS,
        "MNGD",
    )
    .privilege(Privilege::Administer)
    .fabric(),
    CommandDef::response(
        cmd::REVIEW_FABRIC_RESTRICTIONS_RESPONSE,
        "ReviewFabricRestrictionsResponse",
        &TOKEN_FIELDS,
        "MNGD",
    ),
];

static INSTRUCTION: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Max(512),
};
static URL: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Max(256),
};

static ENTRY_CHANGED_FIELDS: [Field; 4] = [
    f(1, "AdminNodeID", &NODE_N, "M", false),
    f(2, "AdminPasscodeID", &U16_N, "M", false),
    f(3, "ChangeType", &CHANGE_TYPE, "M", false),
    f(4, "LatestValue", &ENTRY_N, "M", false),
];
static EXTENSION_CHANGED_FIELDS: [Field; 4] = [
    f(1, "AdminNodeID", &NODE_N, "M", false),
    f(2, "AdminPasscodeID", &U16_N, "M", false),
    f(3, "ChangeType", &CHANGE_TYPE, "M", false),
    f(4, "LatestValue", &EXTENSION_N, "M", false),
];
static REVIEW_UPDATE_FIELDS: [Field; 3] = [
    f(0, "Token", &U64, "M", false),
    f(1, "Instruction", &INSTRUCTION, "O", false),
    f(2, "ARLRequestFlowUrl", &URL, "O", false),
];
static AUX_UPDATED_FIELDS: [Field; 1] = [f(0, "AdminNodeID", &NODE_N, "M", false)];

const fn event_def(
    id: u32,
    name: &'static str,
    fields: &'static [Field],
    conformance: &'static str,
) -> EventDef {
    // INFO, access A S.
    EventDef {
        id,
        name,
        priority: Priority::Info,
        read: Privilege::Administer,
        fabric_sensitive: true,
        fields,
        conformance,
    }
}

static EVENTS: [EventDef; 4] = [
    event_def(
        event::ENTRY_CHANGED,
        "AccessControlEntryChanged",
        &ENTRY_CHANGED_FIELDS,
        "M",
    ),
    event_def(
        event::EXTENSION_CHANGED,
        "AccessControlExtensionChanged",
        &EXTENSION_CHANGED_FIELDS,
        "EXTS",
    ),
    event_def(
        event::FABRIC_RESTRICTION_REVIEW_UPDATE,
        "FabricRestrictionReviewUpdate",
        &REVIEW_UPDATE_FIELDS,
        "MNGD",
    ),
    event_def(
        event::AUXILIARY_ACCESS_UPDATED,
        "AuxiliaryAccessUpdated",
        &AUX_UPDATED_FIELDS,
        "AUX",
    ),
];

static FEATURES: [FeatureDef; 3] = [
    FeatureDef {
        bit: 0,
        code: "EXTS",
        name: "Extension",
        conformance: "O",
    },
    // "desc" conformance: optional as far as the cluster is concerned.
    FeatureDef {
        bit: 1,
        code: "MNGD",
        name: "ManagedDevice",
        conformance: "",
    },
    FeatureDef {
        bit: 2,
        code: "AUX",
        name: "Auxiliary",
        conformance: "",
    },
];

/// The cluster definition (9.10).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "AccessControl",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// ChangeTypeEnum (9.10.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeType {
    /// Changed.
    Changed = 0,
    /// Added.
    Added = 1,
    /// Removed.
    Removed = 2,
}

fn ctx(n: u8) -> Tag {
    Tag::Context(n)
}

fn nullable_u(v: Option<u64>) -> Value {
    v.map_or(Value::Null, Value::Unsigned)
}

fn fields(v: &Value) -> Result<&[Element], Status> {
    match v {
        Value::Structure(m) => Ok(m),
        _ => Err(Status::INVALID_DATA_TYPE),
    }
}

fn get(m: &[Element], n: u8) -> Option<&Value> {
    m.iter().find(|e| e.tag == ctx(n)).map(|e| &e.value)
}

fn uint(v: Option<&Value>) -> Result<u64, Status> {
    match v {
        Some(Value::Unsigned(u)) => Ok(*u),
        Some(_) => Err(Status::INVALID_DATA_TYPE),
        None => Err(Status::INVALID_ACTION),
    }
}

fn nuint(v: Option<&Value>) -> Result<Option<u64>, Status> {
    match v {
        Some(Value::Null) | None => Ok(None),
        other => uint(other).map(Some),
    }
}

fn list(v: Option<&Value>) -> Result<&[Element], Status> {
    match v {
        Some(Value::Array(a)) | Some(Value::List(a)) => Ok(a),
        Some(Value::Null) => Ok(&[]),
        Some(_) => Err(Status::INVALID_DATA_TYPE),
        None => Err(Status::INVALID_ACTION),
    }
}

/// An entry as AccessControlEntryStruct, FabricIndex included.
pub fn entry_to_value(e: &Entry) -> Value {
    let targets = e
        .targets
        .iter()
        .map(|t| {
            Element::anonymous(Value::Structure(vec![
                Element::new(ctx(0), nullable_u(t.cluster.map(u64::from))),
                Element::new(ctx(1), nullable_u(t.endpoint.map(u64::from))),
                Element::new(ctx(2), nullable_u(t.device_type.map(u64::from))),
            ]))
        })
        .collect();
    let mut m = vec![
        Element::new(ctx(1), Value::Unsigned(e.privilege as u64)),
        Element::new(ctx(2), Value::Unsigned(e.auth_mode as u64)),
        // An empty list is reported as null.
        Element::new(
            ctx(3),
            if e.subjects.is_empty() {
                Value::Null
            } else {
                Value::Array(
                    e.subjects
                        .iter()
                        .map(|s| Element::anonymous(Value::Unsigned(*s)))
                        .collect(),
                )
            },
        ),
        Element::new(
            ctx(4),
            if e.targets.is_empty() {
                Value::Null
            } else {
                Value::Array(targets)
            },
        ),
    ];
    if let Some(a) = e.auxiliary {
        m.push(Element::new(ctx(5), Value::Unsigned(a as u64)));
    }
    m.push(Element::new(
        FABRIC_INDEX_TAG,
        Value::Unsigned(e.fabric_index.into()),
    ));
    Value::Structure(m)
}

/// Decodes a written AccessControlEntryStruct; invalid enum values are a
/// CONSTRAINT_ERROR (9.10.7). The FabricIndex is the caller's.
pub fn entry_from_value(v: &Value, fabric_index: u8) -> Result<Entry, Status> {
    let m = fields(v)?;
    let privilege =
        Privilege::from_u8(u8::try_from(uint(get(m, 1))?).map_err(|_| Status::CONSTRAINT_ERROR)?)
            .ok_or(Status::CONSTRAINT_ERROR)?;
    let auth_mode =
        AuthMode::from_u8(u8::try_from(uint(get(m, 2))?).map_err(|_| Status::CONSTRAINT_ERROR)?)
            .ok_or(Status::CONSTRAINT_ERROR)?;
    let subjects = list(get(m, 3))?
        .iter()
        .map(|e| uint(Some(&e.value)))
        .collect::<Result<_, _>>()?;
    let mut targets = Vec::new();
    for t in list(get(m, 4))? {
        let tm = fields(&t.value)?;
        let c = nuint(get(tm, 0))?;
        let e = nuint(get(tm, 1))?;
        let d = nuint(get(tm, 2))?;
        let conv32 = |x: Option<u64>| {
            x.map(u32::try_from)
                .transpose()
                .map_err(|_| Status::CONSTRAINT_ERROR)
        };
        targets.push(Target {
            cluster: conv32(c)?,
            endpoint: e
                .map(u16::try_from)
                .transpose()
                .map_err(|_| Status::CONSTRAINT_ERROR)?,
            device_type: conv32(d)?,
        });
    }
    let auxiliary = match get(m, 5) {
        None => None,
        Some(v) => Some(match uint(Some(v))? {
            0 => AuxiliaryType::System,
            1 => AuxiliaryType::Groupcast,
            _ => return Err(Status::CONSTRAINT_ERROR),
        }),
    };
    Ok(Entry {
        fabric_index,
        privilege,
        auth_mode,
        subjects,
        targets,
        auxiliary,
    })
}

fn restriction_list(rs: &[Restriction]) -> Value {
    Value::Array(
        rs.iter()
            .map(|r| {
                Element::anonymous(Value::Structure(vec![
                    Element::new(ctx(0), Value::Unsigned(r.kind as u64)),
                    Element::new(ctx(1), nullable_u(r.id.map(u64::from))),
                ]))
            })
            .collect(),
    )
}

/// An ARL entry as AccessRestrictionEntryStruct or, without a fabric, as
/// CommissioningAccessRestrictionEntryStruct.
pub fn restriction_entry_to_value(e: &RestrictionEntry) -> Value {
    let mut m = vec![
        Element::new(ctx(0), Value::Unsigned(e.endpoint.into())),
        Element::new(ctx(1), Value::Unsigned(e.cluster.into())),
        Element::new(ctx(2), restriction_list(&e.restrictions)),
    ];
    if let Some(f) = e.fabric_index {
        m.push(Element::new(FABRIC_INDEX_TAG, Value::Unsigned(f.into())));
    }
    Value::Structure(m)
}

/// Decodes a CommissioningAccessRestrictionEntryStruct.
pub fn restriction_entry_from_value(v: &Value) -> Result<RestrictionEntry, Status> {
    let m = fields(v)?;
    let endpoint = u16::try_from(uint(get(m, 0))?).map_err(|_| Status::CONSTRAINT_ERROR)?;
    let cluster = u32::try_from(uint(get(m, 1))?).map_err(|_| Status::CONSTRAINT_ERROR)?;
    let mut restrictions = Vec::new();
    for r in list(get(m, 2))? {
        let rm = fields(&r.value)?;
        let kind = RestrictionType::from_u8(
            u8::try_from(uint(get(rm, 0))?).map_err(|_| Status::CONSTRAINT_ERROR)?,
        )
        .ok_or(Status::CONSTRAINT_ERROR)?;
        let id = nuint(get(rm, 1))?
            .map(u32::try_from)
            .transpose()
            .map_err(|_| Status::CONSTRAINT_ERROR)?;
        restrictions.push(Restriction { kind, id });
    }
    if restrictions.is_empty() {
        return Err(Status::CONSTRAINT_ERROR);
    }
    Ok(RestrictionEntry {
        fabric_index: None,
        endpoint,
        cluster,
        restrictions,
    })
}

/// Checks Extension Data: at most 128 bytes of TLV, a top-level anonymous
/// list whose elements all have fully-qualified profile-specific tags
/// (CORE-9.10.5.8-001, 9.10.7).
pub fn valid_extension_data(data: &[u8]) -> bool {
    if data.len() > 128 {
        return false;
    }
    match Element::decode(data) {
        Ok(Element {
            tag: Tag::Anonymous,
            value: Value::List(items),
        }) => items
            .iter()
            .all(|e| matches!(e.tag, Tag::FullyQualified { .. })),
        _ => false,
    }
}

/// The device's side of the ManagedDevice feature (9.10.4.2).
pub trait ManagedDevice {
    /// Starts a review of the restrictions of `fabric_index`, asking for
    /// the listed ones to be lifted (all of them when empty). Returns the
    /// token; the device SHALL complete the review within one hour by
    /// calling [`AccessControlCluster::review_complete`]
    /// (CORE-9.10.8.1-001).
    fn review(&mut self, fabric_index: u8, arl: &[RestrictionEntry]) -> u64;
}

/// Who made a change, for the change events (9.10.9.1).
/// An AccessControlEntryChanged event (9.10.9.1): `isd` is the
/// Administrator that made the change, through whatever action it was.
pub fn entry_changed_event(
    isd: &SubjectDescriptor,
    timestamp: Timestamp,
    fabric: u8,
    change: ChangeType,
    latest: Option<&Entry>,
) -> NewEvent {
    let (node, passcode) = admin_fields(isd);
    NewEvent {
        priority: Priority::Info,
        endpoint: 0,
        cluster: ID,
        event: event::ENTRY_CHANGED,
        timestamp,
        fabric: Some(fabric),
        data: Value::Structure(vec![
            Element::new(ctx(1), node),
            Element::new(ctx(2), passcode),
            Element::new(ctx(3), Value::Unsigned(change as u64)),
            Element::new(ctx(4), latest.map_or(Value::Null, entry_to_value)),
        ]),
    }
}

fn admin_fields(isd: &SubjectDescriptor) -> (Value, Value) {
    // CORE-9.10.9.1-005 / -006: exactly one of the two is set.
    match isd.auth_mode {
        Some(AuthMode::Case) => (Value::Unsigned(isd.subjects[0]), Value::Null),
        Some(AuthMode::Pase) => (Value::Null, Value::Unsigned(isd.subjects[0])),
        _ => (Value::Null, Value::Null),
    }
}

/// The Access Control cluster server on endpoint 0, owning the node's
/// access control state.
pub struct AccessControlCluster {
    /// ACL, AuxiliaryACL and ARLs, consulted by the privilege granting
    /// algorithm.
    pub state: AccessControl,
    /// Extensions, at most one per fabric (CORE-9.10.6.4-001).
    pub extensions: Vec<(u8, Vec<u8>)>,
    /// Limits.
    pub limits: Limits,
    /// FeatureMap.
    pub feature_map: u32,
    /// The ManagedDevice hook, with MNGD.
    pub managed: Option<Box<dyn ManagedDevice + Send>>,
}

/// The context of an access to the cluster.
pub struct Access<'a> {
    /// The ISD of the request.
    pub isd: &'a SubjectDescriptor,
    /// Whether the read is fabric-filtered.
    pub fabric_filtered: bool,
    /// The current timestamp, for events.
    pub now: Timestamp,
}

impl Access<'_> {
    fn accessing(&self) -> Accessing {
        Accessing(self.isd.fabric_index)
    }
}

impl AccessControlCluster {
    /// A cluster with empty lists (9.10.6.1).
    pub fn new(limits: Limits, feature_map: u32) -> Self {
        assert!(
            limits.valid(),
            "limits below the minimums of 9.10.6 and 2.11.1.1"
        );
        Self {
            state: AccessControl::default(),
            extensions: Vec::new(),
            limits,
            feature_map,
            managed: None,
        }
    }

    /// Reads an attribute. Fabric-scoped lists are filtered and reported
    /// per 7.19.1.8.
    pub fn read(&self, a: &Access<'_>, id: u32) -> Result<Value, Status> {
        let scoped = |items: Vec<Element>, def: &StructDef| {
            Value::Array(
                fabric::read_list(&items, def, a.accessing(), a.fabric_filtered)
                    .into_iter()
                    .map(Element::anonymous)
                    .collect(),
            )
        };
        Ok(match id {
            attr::ACL => scoped(
                self.state
                    .acl
                    .iter()
                    .map(|e| Element::anonymous(entry_to_value(e)))
                    .collect(),
                &ENTRY_STRUCT,
            ),
            attr::EXTENSION if self.has(feature::EXTENSION) => scoped(
                self.extensions
                    .iter()
                    .map(|(f, d)| {
                        Element::anonymous(Value::Structure(vec![
                            Element::new(ctx(1), Value::Bytes(d.clone())),
                            Element::new(FABRIC_INDEX_TAG, Value::Unsigned((*f).into())),
                        ]))
                    })
                    .collect(),
                &EXTENSION_STRUCT,
            ),
            attr::SUBJECTS_PER_ENTRY => Value::Unsigned(self.limits.subjects_per_entry.into()),
            attr::TARGETS_PER_ENTRY => Value::Unsigned(self.limits.targets_per_entry.into()),
            attr::ENTRIES_PER_FABRIC => Value::Unsigned(self.limits.entries_per_fabric.into()),
            attr::COMMISSIONING_ARL if self.has(feature::MANAGED_DEVICE) => Value::Array(
                self.state
                    .commissioning_arl
                    .iter()
                    .map(|e| Element::anonymous(restriction_entry_to_value(e)))
                    .collect(),
            ),
            attr::ARL if self.has(feature::MANAGED_DEVICE) => scoped(
                self.state
                    .arl
                    .iter()
                    .map(|e| Element::anonymous(restriction_entry_to_value(e)))
                    .collect(),
                &ARL_ENTRY_STRUCT,
            ),
            attr::AUXILIARY_ACL if self.has(feature::AUXILIARY) => scoped(
                self.state
                    .auxiliary
                    .iter()
                    .map(|e| Element::anonymous(entry_to_value(e)))
                    .collect(),
                &ENTRY_STRUCT,
            ),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn has(&self, f: u32) -> bool {
        self.feature_map & f != 0
    }

    fn fabric(&self, a: &Access<'_>) -> Result<u8, Status> {
        // CORE-7.19.1.8-018.
        a.accessing().fabric().ok_or(Status::UNSUPPORTED_ACCESS)
    }

    fn entry_event(
        a: &Access<'_>,
        fabric: u8,
        change: ChangeType,
        latest: Option<&Entry>,
    ) -> NewEvent {
        entry_changed_event(a.isd, a.now, fabric, change, latest)
    }

    fn extension_event(
        a: &Access<'_>,
        fabric: u8,
        change: ChangeType,
        latest: Option<&[u8]>,
    ) -> NewEvent {
        let (node, passcode) = admin_fields(a.isd);
        let latest = latest.map_or(Value::Null, |d| {
            Value::Structure(vec![
                Element::new(ctx(1), Value::Bytes(d.to_vec())),
                Element::new(FABRIC_INDEX_TAG, Value::Unsigned(fabric.into())),
            ])
        });
        NewEvent {
            priority: Priority::Info,
            endpoint: 0,
            cluster: ID,
            event: event::EXTENSION_CHANGED,
            timestamp: a.now,
            fabric: Some(fabric),
            data: Value::Structure(vec![
                Element::new(ctx(1), node),
                Element::new(ctx(2), passcode),
                Element::new(ctx(3), Value::Unsigned(change as u64)),
                Element::new(ctx(4), latest),
            ]),
        }
    }

    /// Replaces the accessing fabric's ACL entries. All entries are checked
    /// before any change, so a failed write changes nothing; changes take
    /// effect at once (CORE-6.6.4-001). Returns the change events
    /// (9.10.9.1).
    pub fn replace_acl(
        &mut self,
        a: &Access<'_>,
        entries: &[Value],
    ) -> Result<Vec<NewEvent>, Status> {
        let fabric = self.fabric(a)?;
        let new = entries
            .iter()
            .map(|v| self.checked(v, fabric))
            .collect::<Result<Vec<_>, _>>()?;
        // CORE-9.10.6.3-001.
        if new.len() > usize::from(self.limits.entries_per_fabric) {
            return Err(Status::RESOURCE_EXHAUSTED);
        }
        let old: Vec<Entry> = self
            .state
            .acl
            .iter()
            .filter(|e| e.fabric_index == fabric)
            .cloned()
            .collect();
        self.state.acl.retain(|e| e.fabric_index != fabric);
        self.state.acl.extend(new.iter().cloned());
        let mut events = Vec::new();
        for i in 0..old.len().max(new.len()) {
            match (old.get(i), new.get(i)) {
                (Some(o), Some(n)) if o != n => {
                    events.push(Self::entry_event(a, fabric, ChangeType::Changed, Some(n)))
                }
                (Some(o), None) => {
                    events.push(Self::entry_event(a, fabric, ChangeType::Removed, Some(o)))
                }
                (None, Some(n)) => {
                    events.push(Self::entry_event(a, fabric, ChangeType::Added, Some(n)))
                }
                _ => {}
            }
        }
        Ok(events)
    }

    /// Appends an entry to the accessing fabric's ACL.
    pub fn append_acl(&mut self, a: &Access<'_>, entry: &Value) -> Result<Vec<NewEvent>, Status> {
        let fabric = self.fabric(a)?;
        let e = self.checked(entry, fabric)?;
        if self
            .state
            .acl
            .iter()
            .filter(|x| x.fabric_index == fabric)
            .count()
            >= usize::from(self.limits.entries_per_fabric)
        {
            return Err(Status::RESOURCE_EXHAUSTED);
        }
        self.state.acl.push(e.clone());
        Ok(vec![Self::entry_event(
            a,
            fabric,
            ChangeType::Added,
            Some(&e),
        )])
    }

    fn checked(&self, v: &Value, fabric: u8) -> Result<Entry, Status> {
        let e = entry_from_value(v, fabric)?;
        validate_entry(&e, &self.limits)?;
        Ok(e)
    }

    /// Replaces the accessing fabric's extension list: at most one entry
    /// per fabric (9.10.7).
    pub fn replace_extensions(
        &mut self,
        a: &Access<'_>,
        entries: &[Value],
    ) -> Result<Vec<NewEvent>, Status> {
        if !self.has(feature::EXTENSION) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let fabric = self.fabric(a)?;
        if entries.len() > 1 {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let new = entries.first().map(Self::extension_data).transpose()?;
        let old = self
            .extensions
            .iter()
            .position(|(f, _)| *f == fabric)
            .map(|i| self.extensions.remove(i).1);
        if let Some(d) = &new {
            self.extensions.push((fabric, d.clone()));
        }
        Ok(match (old, new) {
            (Some(o), None) => vec![Self::extension_event(
                a,
                fabric,
                ChangeType::Removed,
                Some(&o),
            )],
            (None, Some(n)) => vec![Self::extension_event(
                a,
                fabric,
                ChangeType::Added,
                Some(&n),
            )],
            (Some(o), Some(n)) if o != n => vec![Self::extension_event(
                a,
                fabric,
                ChangeType::Changed,
                Some(&n),
            )],
            _ => vec![],
        })
    }

    /// Appends an extension; a second one for the fabric is a
    /// CONSTRAINT_ERROR (9.10.7).
    pub fn append_extension(
        &mut self,
        a: &Access<'_>,
        entry: &Value,
    ) -> Result<Vec<NewEvent>, Status> {
        if !self.has(feature::EXTENSION) {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        let fabric = self.fabric(a)?;
        if self.extensions.iter().any(|(f, _)| *f == fabric) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let d = Self::extension_data(entry)?;
        self.extensions.push((fabric, d.clone()));
        Ok(vec![Self::extension_event(
            a,
            fabric,
            ChangeType::Added,
            Some(&d),
        )])
    }

    fn extension_data(v: &Value) -> Result<Vec<u8>, Status> {
        match get(fields(v)?, 1) {
            Some(Value::Bytes(d)) if valid_extension_data(d) => Ok(d.clone()),
            Some(Value::Bytes(_)) => Err(Status::CONSTRAINT_ERROR),
            Some(_) => Err(Status::INVALID_DATA_TYPE),
            None => Err(Status::INVALID_ACTION),
        }
    }

    /// Removes a fabric's ACL entries and extension, as when the fabric is
    /// removed. No events: the fabric's events go with it.
    pub fn remove_fabric(&mut self, fabric: u8) {
        self.state.acl.retain(|e| e.fabric_index != fabric);
        self.state.auxiliary.retain(|e| e.fabric_index != fabric);
        self.state.arl.retain(|e| e.fabric_index != Some(fabric));
        self.extensions.retain(|(f, _)| *f != fabric);
    }

    /// ReviewFabricRestrictions: returns the ReviewFabricRestrictionsResponse
    /// fields.
    pub fn review_fabric_restrictions(
        &mut self,
        a: &Access<'_>,
        fields_v: &Value,
    ) -> Result<Value, Status> {
        if !self.has(feature::MANAGED_DEVICE) {
            return Err(Status::UNSUPPORTED_COMMAND);
        }
        let fabric = self.fabric(a)?;
        let arl = list(get(fields(fields_v)?, 0))?
            .iter()
            .map(|e| restriction_entry_from_value(&e.value))
            .collect::<Result<Vec<_>, _>>()?;
        let m = self.managed.as_mut().ok_or(Status::FAILURE)?;
        let token = m.review(fabric, &arl);
        Ok(Value::Structure(vec![Element::new(
            ctx(0),
            Value::Unsigned(token),
        )]))
    }

    /// Completes a review: the FabricRestrictionReviewUpdate event
    /// (9.10.9.3). The URL, when given, is checked per 9.10.9.3.4.
    pub fn review_complete(
        &self,
        fabric: u8,
        token: u64,
        instruction: Option<&str>,
        url: Option<&str>,
        now: Timestamp,
    ) -> Result<NewEvent, UrlError> {
        if let Some(u) = url {
            check_arl_request_flow_url(u)?;
        }
        let mut m = vec![Element::new(ctx(0), Value::Unsigned(token))];
        if let Some(i) = instruction {
            m.push(Element::new(ctx(1), Value::Utf8(truncate(i, 512))));
        }
        if let Some(u) = url {
            m.push(Element::new(ctx(2), Value::Utf8(u.to_string())));
        }
        Ok(NewEvent {
            priority: Priority::Info,
            endpoint: 0,
            cluster: ID,
            event: event::FABRIC_RESTRICTION_REVIEW_UPDATE,
            timestamp: now,
            fabric: Some(fabric),
            data: Value::Structure(m),
        })
    }

    /// Sets a fabric's ARL entries (the device's own decision). The
    /// caller bumps the data version.
    pub fn set_arl(&mut self, fabric: u8, entries: Vec<RestrictionEntry>) {
        self.state.arl.retain(|e| e.fabric_index != Some(fabric));
        self.state
            .arl
            .extend(entries.into_iter().map(|e| RestrictionEntry {
                fabric_index: Some(fabric),
                ..e
            }));
    }

    /// Replaces the AuxiliaryACL entries of a fabric, as one batch of
    /// changes: one AuxiliaryAccessUpdated event (CORE-9.10.9.4-001, -002)
    /// when anything changed. Every entry needs an AuxiliaryType
    /// (CORE-9.10.6.10-005).
    pub fn set_auxiliary(
        &mut self,
        fabric: u8,
        entries: Vec<Entry>,
        admin: Option<u64>,
        now: Timestamp,
    ) -> Option<NewEvent> {
        assert!(
            entries
                .iter()
                .all(|e| e.auxiliary.is_some() && e.fabric_index == fabric)
        );
        let old: Vec<Entry> = self
            .state
            .auxiliary
            .iter()
            .filter(|e| e.fabric_index == fabric)
            .cloned()
            .collect();
        if old == entries {
            return None;
        }
        self.state.auxiliary.retain(|e| e.fabric_index != fabric);
        self.state.auxiliary.extend(entries);
        Some(NewEvent {
            priority: Priority::Info,
            endpoint: 0,
            cluster: ID,
            event: event::AUXILIARY_ACCESS_UPDATED,
            timestamp: now,
            fabric: Some(fabric),
            // CORE-9.10.9.4-005: null when internally initiated.
            data: Value::Structure(vec![Element::new(ctx(0), nullable_u(admin))]),
        })
    }
}

fn truncate(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Why an ARLRequestFlowUrl is not acceptable (9.10.9.3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrlError {
    /// Longer than 256 bytes.
    TooLong,
    /// Not https.
    Scheme,
    /// A query pair is not name=value.
    Pair,
    /// MTcu present with a value other than "_".
    Callback,
    /// A reserved MT-prefixed key.
    Reserved(String),
}

/// Checks an ARLRequestFlowUrl produced by the device: https
/// (CORE-9.10.9.3-006), query pairs delimited by & in name=value form
/// (-017, -018), MTcu only as the placeholder "_" (-019) and no other
/// MT-prefixed keys (-020, -021).
pub fn check_arl_request_flow_url(url: &str) -> Result<(), UrlError> {
    if url.len() > 256 {
        return Err(UrlError::TooLong);
    }
    let rest = url.strip_prefix("https://").ok_or(UrlError::Scheme)?;
    for (name, value) in query_pairs(rest)? {
        if name == "MTcu" {
            if value != "_" {
                return Err(UrlError::Callback);
            }
        } else if name.starts_with("MT") {
            return Err(UrlError::Reserved(name.to_string()));
        }
    }
    Ok(())
}

/// The query pairs of a URL, if it has a query: `(name, value)` in order,
/// each checked to be `name=value` with `&` between them.
fn query_pairs(url: &str) -> Result<Vec<(&str, &str)>, UrlError> {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let Some((_, query)) = without_fragment.split_once('?') else {
        return Ok(Vec::new());
    };
    query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((n, v)) if !n.is_empty() => Ok((n, v)),
            _ => Err(UrlError::Pair),
        })
        .collect()
}

/// Percent-encodes everything but the unreserved characters of RFC 3986
/// section 2.3.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decodes `%XX` escapes; `None` for a malformed escape or a result that is
/// not UTF-8.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Replaces the value "_" of the first `key=_` pair of a URL's query with
/// `value`, leaving every other part of the URL as it was.
fn substitute(url: &str, key: &str, value: &str) -> String {
    let (head, fragment) = match url.split_once('#') {
        Some((h, f)) => (h, Some(f)),
        None => (url, None),
    };
    let Some((base, query)) = head.split_once('?') else {
        return url.to_string();
    };
    let placeholder = format!("{key}=_");
    let mut done = false;
    let pairs: Vec<String> = query
        .split('&')
        .map(|p| {
            if !done && p == placeholder {
                done = true;
                format!("{key}={value}")
            } else {
                p.to_string()
            }
        })
        .collect();
    let mut out = format!("{base}?{}", pairs.join("&"));
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Checks a CallbackUrl a client offers for the ARL request flow
/// (9.10.9.3.5): query pairs delimited by & in name=value form
/// (CORE-9.10.9.3-025, -026, -027), MTaer only as the placeholder "_"
/// (-028) and no other MT-prefixed keys (-030).
pub fn check_arl_callback_url(url: &str) -> Result<(), UrlError> {
    for (name, value) in query_pairs(url)? {
        if name == "MTaer" {
            if value != "_" {
                return Err(UrlError::Callback);
            }
        } else if name.starts_with("MT") {
            return Err(UrlError::Reserved(name.to_string()));
        }
    }
    Ok(())
}

/// Expands an ARLRequestFlowUrl into the ExpandedARLRequestFlowUrl a client
/// follows (CORE-9.10.9.3-010, -023, -024): with `callback`, the MTcu
/// placeholder takes the CallbackUrl, percent-encoded; without one, or with
/// no MTcu key, the URL is followed as it is. All else stays as provided,
/// query order and fragment included (-022, -031).
pub fn expand_arl_request_flow_url(url: &str, callback: Option<&str>) -> Result<String, UrlError> {
    check_arl_request_flow_url(url)?;
    match callback {
        Some(cb) => {
            check_arl_callback_url(cb)?;
            Ok(substitute(url, "MTcu", &percent_encode(cb)))
        }
        None => Ok(url.to_string()),
    }
}

/// The final status of an access extension request (9.10.9.3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessExtensionResult {
    /// The flow completed and the ARL was updated.
    Success,
    /// The ARL already listed minimum restrictions for the fabric.
    NoChange,
    /// The flow failed for an unspecified reason.
    GeneralFailure,
    /// The user failed to authenticate to the flow.
    FlowAuthFailure,
    /// The target fabric was not found.
    NotFound,
}

impl AccessExtensionResult {
    /// The MTaer value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "Success",
            Self::NoChange => "NoChange",
            Self::GeneralFailure => "GeneralFailure",
            Self::FlowAuthFailure => "FlowAuthFailure",
            Self::NotFound => "NotFound",
        }
    }

    /// Reads an MTaer value; any other value is GeneralFailure
    /// (CORE-9.10.9.3-033).
    pub fn parse(v: &str) -> Self {
        [
            Self::Success,
            Self::NoChange,
            Self::GeneralFailure,
            Self::FlowAuthFailure,
            Self::NotFound,
        ]
        .into_iter()
        .find(|r| r.as_str() == v)
        .unwrap_or(Self::GeneralFailure)
    }
}

/// Expands a CallbackUrl into the ExpandedARLRequestCallbackUrl, as the
/// manufacturer flow does: the MTaer placeholder takes the result
/// (CORE-9.10.9.3-029, -032). For a device maker's flow, and for tests.
pub fn expand_arl_callback_url(callback: &str, result: AccessExtensionResult) -> String {
    substitute(callback, "MTaer", &percent_encode(result.as_str()))
}

/// The result an ExpandedARLRequestCallbackUrl carries back to the client:
/// `None` when it has no MTaer key or still holds the placeholder.
pub fn arl_callback_result(url: &str) -> Option<AccessExtensionResult> {
    let (_, v) = query_pairs(url)
        .ok()?
        .into_iter()
        .find(|(n, _)| *n == "MTaer")?;
    if v == "_" {
        return None;
    }
    Some(
        percent_decode(v).map_or(AccessExtensionResult::GeneralFailure, |d| {
            AccessExtensionResult::parse(&d)
        }),
    )
}

impl crate::engine::model::ClusterServer for AccessControlCluster {
    fn read(
        &self,
        req: &crate::engine::model::Request<'_>,
        attribute: u32,
    ) -> Result<Value, Status> {
        // Unfiltered here: the engine filters per the request.
        let a = Access {
            isd: req.isd,
            fabric_filtered: false,
            now: req.now,
        };
        AccessControlCluster::read(self, &a, attribute)
    }

    fn write(
        &mut self,
        req: &mut crate::engine::model::Request<'_>,
        attribute: u32,
        op: crate::engine::model::WriteOp,
    ) -> Result<(), StatusIB> {
        use crate::engine::model::WriteOp;
        let a = Access {
            isd: req.isd,
            fabric_filtered: true,
            now: req.now,
        };
        let events = match (attribute, op) {
            (attr::ACL, WriteOp::Replace(Value::Array(items))) => {
                let v: Vec<Value> = items.into_iter().map(|e| e.value).collect();
                self.replace_acl(&a, &v)
            }
            (attr::ACL, WriteOp::Append(v)) => self.append_acl(&a, &v),
            (attr::EXTENSION, WriteOp::Replace(Value::Array(items))) => {
                let v: Vec<Value> = items.into_iter().map(|e| e.value).collect();
                self.replace_extensions(&a, &v)
            }
            (attr::EXTENSION, WriteOp::Append(v)) => self.append_extension(&a, &v),
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
        .map_err(StatusIB::new)?;
        for e in events {
            req.event(e);
        }
        Ok(())
    }

    fn invoke(
        &mut self,
        req: &mut crate::engine::model::Request<'_>,
        command: u32,
        fields: &Value,
    ) -> crate::engine::model::Invoked {
        use crate::engine::model::Invoked;
        let a = Access {
            isd: req.isd,
            fabric_filtered: true,
            now: req.now,
        };
        match command {
            cmd::REVIEW_FABRIC_RESTRICTIONS => match self.review_fabric_restrictions(&a, fields) {
                Ok(v) => Invoked::Response(cmd::REVIEW_FABRIC_RESTRICTIONS_RESPONSE, v),
                Err(s) => Invoked::Status(StatusIB::new(s)),
            },
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        }
    }
}
