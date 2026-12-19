//! The Group Key Management cluster (11.2), with the GCAST feature: group
//! management is the Groupcast cluster's (11.2.4.2), and this cluster
//! manages the key sets and shows the GroupKeyMap and GroupTable views of
//! the memberships. The provisional GroupcastAdoption attribute and
//! CacheAndSync feature are there only with the `provisional` cargo
//! feature.

use weft_im::engine::model::{ClusterServer, Invoked, Request, WriteOp};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, Privilege, Response, quality,
};
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, f, flush, lock};
use crate::core::Action;
use crate::fields;
use crate::groups::{ENDPOINTS_PER_ENTRY, IPK_KEY_SET, KeySetWrite};

/// Cluster ID.
pub const ID: u32 = 0x003F;
/// ClusterRevision: the highest of 11.2.1.
pub const REVISION: u16 = 4;

/// Feature bits (11.2.4).
pub mod feature {
    /// CacheAndSync, provisional.
    pub const CACHE_AND_SYNC: u32 = 1 << 0;
    /// Groupcast.
    pub const GROUPCAST: u32 = 1 << 1;
}

/// Attribute IDs (11.2.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const GROUP_KEY_MAP: u32 = 0x0000;
    pub const GROUP_TABLE: u32 = 0x0001;
    pub const MAX_GROUPS_PER_FABRIC: u32 = 0x0002;
    pub const MAX_GROUP_KEYS_PER_FABRIC: u32 = 0x0003;
    /// Provisional: present only with the `provisional` feature.
    #[cfg(feature = "provisional")]
    pub const GROUPCAST_ADOPTION: u32 = 0x0004;
}

/// Command IDs (11.2.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const KEY_SET_WRITE: u32 = 0x00;
    pub const KEY_SET_READ: u32 = 0x01;
    pub const KEY_SET_READ_RESPONSE: u32 = 0x02;
    pub const KEY_SET_REMOVE: u32 = 0x03;
    pub const KEY_SET_READ_ALL_INDICES: u32 = 0x04;
    pub const KEY_SET_READ_ALL_INDICES_RESPONSE: u32 = 0x05;
}

static FEATURES: [FeatureDef; 2] = [
    FeatureDef {
        bit: 0,
        code: "CS",
        name: "CacheAndSync",
        conformance: "P",
    },
    FeatureDef {
        bit: 1,
        code: "GCAST",
        name: "Groupcast",
        conformance: "P, O",
    },
];

const fn st(kind: Kind, nullable: bool, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable,
        constraint,
    }
}

static GROUP: DataType = t::GROUP_ID;
static KEY_SET_1: DataType = st(Kind::UInt(2), false, Constraint::Range(1, 65535));
static U16: DataType = t::UINT16;
static U16_MIN1: DataType = st(Kind::UInt(2), false, Constraint::Range(1, 65535));
// The epoch keys, start times and policy are checked by the server, in the
// order 11.2.7.1 gives, not by the generic constraint check
// (the development notes).
static KEY_N: DataType = st(Kind::OctStr, true, Constraint::All);
static TIME_N: DataType = st(Kind::UInt(8), true, Constraint::All);
static POLICY: DataType = t::UINT8;
static ENDPOINT: DataType = t::ENDPOINT_NO;
static ENDPOINTS: DataType = st(Kind::List(&ENDPOINT), false, Constraint::Min(1));
static NAME: DataType = st(Kind::String(None), false, Constraint::Max(16));

static MAP_FIELDS: [Field; 2] = [
    f(1, "GroupId", &GROUP, "M"),
    f(2, "GroupKeySetID", &KEY_SET_1, "M"),
];
/// GroupKeyMapStruct (11.2.5.3).
pub static MAP_STRUCT: StructDef = StructDef {
    name: "GroupKeyMapStruct",
    fields: &MAP_FIELDS,
    fabric_scoped: true,
};
static MAP_ENTRY: DataType = st(Kind::Struct(&MAP_STRUCT), false, Constraint::All);
static MAP_LIST: DataType = st(Kind::List(&MAP_ENTRY), false, Constraint::Desc);

static SET_FIELDS: [Field; 8] = [
    f(0, "GroupKeySetID", &U16, "M"),
    f(1, "GroupKeySecurityPolicy", &POLICY, "M"),
    f(2, "EpochKey0", &KEY_N, "M"),
    f(3, "EpochStartTime0", &TIME_N, "M"),
    f(4, "EpochKey1", &KEY_N, "M"),
    f(5, "EpochStartTime1", &TIME_N, "M"),
    f(6, "EpochKey2", &KEY_N, "M"),
    f(7, "EpochStartTime2", &TIME_N, "M"),
];
/// GroupKeySetStruct (11.2.5.4), without the deprecated
/// GroupKeyMulticastPolicy field.
pub static SET_STRUCT: StructDef = StructDef {
    name: "GroupKeySetStruct",
    fields: &SET_FIELDS,
    fabric_scoped: true,
};
static SET: DataType = st(Kind::Struct(&SET_STRUCT), false, Constraint::All);

static INFO_FIELDS: [Field; 3] = [
    f(1, "GroupId", &GROUP, "M"),
    f(2, "Endpoints", &ENDPOINTS, "M"),
    f(3, "GroupName", &NAME, "O"),
];
/// GroupInfoMapStruct (11.2.5.5).
pub static INFO_STRUCT: StructDef = StructDef {
    name: "GroupInfoMapStruct",
    fields: &INFO_FIELDS,
    fabric_scoped: true,
};
static INFO_ENTRY: DataType = st(Kind::Struct(&INFO_STRUCT), false, Constraint::All);
static INFO_LIST: DataType = st(Kind::List(&INFO_ENTRY), false, Constraint::Desc);
static IDS: DataType = st(Kind::List(&U16), false, Constraint::All);

#[cfg(feature = "provisional")]
static ADOPTION_FIELDS: [Field; 1] = [f(0, "GroupcastAdopted", &t::BOOL, "M")];
/// GroupcastAdoptionStruct (11.2.5.6), provisional.
#[cfg(feature = "provisional")]
pub static ADOPTION_STRUCT: StructDef = StructDef {
    name: "GroupcastAdoptionStruct",
    fields: &ADOPTION_FIELDS,
    fabric_scoped: true,
};
#[cfg(feature = "provisional")]
static ADOPTION_ENTRY: DataType = st(Kind::Struct(&ADOPTION_STRUCT), false, Constraint::All);
#[cfg(feature = "provisional")]
static ADOPTION_LIST: DataType = st(Kind::List(&ADOPTION_ENTRY), false, Constraint::Desc);

static ATTRIBUTES: &[AttributeDef] = &[
    // RW VM F, C N.
    AttributeDef::rw(attr::GROUP_KEY_MAP, "GroupKeyMap", &MAP_LIST, "M")
        .access(Some(Privilege::View), Some(Privilege::Manage))
        .fabric(false)
        .q(quality::CHANGES_OMITTED | quality::NON_VOLATILE),
    AttributeDef::ro(attr::GROUP_TABLE, "GroupTable", &INFO_LIST, "M").fabric(false),
    AttributeDef::ro(attr::MAX_GROUPS_PER_FABRIC, "MaxGroupsPerFabric", &U16, "M")
        .q(quality::FIXED),
    AttributeDef::ro(
        attr::MAX_GROUP_KEYS_PER_FABRIC,
        "MaxGroupKeysPerFabric",
        &U16_MIN1,
        "M",
    )
    .q(quality::FIXED),
    // RW A F, N.
    #[cfg(feature = "provisional")]
    AttributeDef::rw(
        attr::GROUPCAST_ADOPTION,
        "GroupcastAdoption",
        &ADOPTION_LIST,
        "P, GCAST",
    )
    .access(Some(Privilege::Administer), Some(Privilege::Administer))
    .fabric(false)
    .q(quality::NON_VOLATILE),
];

static WRITE_FIELDS: [Field; 1] = [f(0, "GroupKeySet", &SET, "M")];
static ID_FIELDS: [Field; 1] = [f(0, "GroupKeySetID", &U16, "M")];
static READ_RESPONSE_FIELDS: [Field; 1] = [f(0, "GroupKeySet", &SET, "M")];
static INDICES_RESPONSE_FIELDS: [Field; 1] = [f(0, "GroupKeySetIDs", &IDS, "M")];

const A: Privilege = Privilege::Administer;

static COMMANDS: [CommandDef; 6] = [
    CommandDef::request(
        cmd::KEY_SET_WRITE,
        "KeySetWrite",
        Response::Status,
        &WRITE_FIELDS,
        "M",
    )
    .privilege(A)
    .fabric(),
    CommandDef::request(
        cmd::KEY_SET_READ,
        "KeySetRead",
        Response::Command(cmd::KEY_SET_READ_RESPONSE),
        &ID_FIELDS,
        "M",
    )
    .privilege(A)
    .fabric(),
    CommandDef::response(
        cmd::KEY_SET_READ_RESPONSE,
        "KeySetReadResponse",
        &READ_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::KEY_SET_REMOVE,
        "KeySetRemove",
        Response::Status,
        &ID_FIELDS,
        "M",
    )
    .privilege(A)
    .fabric(),
    CommandDef::request(
        cmd::KEY_SET_READ_ALL_INDICES,
        "KeySetReadAllIndices",
        Response::Command(cmd::KEY_SET_READ_ALL_INDICES_RESPONSE),
        &[],
        "M",
    )
    .privilege(A)
    .fabric(),
    CommandDef::response(
        cmd::KEY_SET_READ_ALL_INDICES_RESPONSE,
        "KeySetReadAllIndicesResponse",
        &INDICES_RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (11.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "GroupKeyManagement",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn fabric_index(i: u8) -> Element {
    Element::new(FABRIC_INDEX_TAG, Value::Unsigned(i.into()))
}

fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

/// The GroupKeyMap entries of one fabric: none once it has adopted
/// Groupcast (11.2.6.1).
fn map_entries(c: &crate::core::NodeCore, fabric: u8) -> Vec<Value> {
    if c.groups.groupcast_adopted(fabric) {
        return Vec::new();
    }
    c.groups
        .key_map(fabric)
        .into_iter()
        .map(|(g, s)| {
            Value::Structure(vec![
                ctx(1, Value::Unsigned(g.into())),
                ctx(2, Value::Unsigned(s.into())),
                fabric_index(fabric),
            ])
        })
        .collect()
}

/// The GroupTable entries of one fabric: one per membership with
/// endpoints, split at 255 endpoints as the Membership attribute is.
fn table_entries(c: &crate::core::NodeCore, fabric: u8) -> Vec<Value> {
    let Some(fg) = c.groups.fabric(fabric) else {
        return Vec::new();
    };
    // Empty once the fabric has adopted Groupcast (11.2.6.2).
    if fg.groupcast_adopted == Some(true) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for m in fg.members.iter().filter(|m| !m.endpoints.is_empty()) {
        let eps: Vec<u16> = m.endpoints.iter().copied().collect();
        for chunk in eps.chunks(ENDPOINTS_PER_ENTRY) {
            out.push(Value::Structure(vec![
                ctx(1, Value::Unsigned(m.group.into())),
                ctx(2, list(chunk.iter().map(|e| Value::Unsigned((*e).into())))),
                ctx(3, Value::Utf8(m.name.clone())),
                fabric_index(fabric),
            ]));
        }
    }
    out
}

fn key_set_write(fv: &Value) -> Result<KeySetWrite, Status> {
    let s = fields::get(fv, 0).ok_or(Status::INVALID_COMMAND)?;
    let num = |n: u8| -> Result<Option<u64>, Status> {
        match fields::get(s, n) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Unsigned(x)) => Ok(Some(*x)),
            Some(_) => Err(Status::INVALID_COMMAND),
        }
    };
    let key = |n: u8| -> Result<Option<Vec<u8>>, Status> {
        match fields::get(s, n) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bytes(b)) => Ok(Some(b.clone())),
            Some(_) => Err(Status::INVALID_COMMAND),
        }
    };
    Ok(KeySetWrite {
        id: num(0)?
            .and_then(|v| u16::try_from(v).ok())
            .ok_or(Status::INVALID_COMMAND)?,
        policy: num(1)?
            .and_then(|v| u8::try_from(v).ok())
            .ok_or(Status::INVALID_COMMAND)?,
        slots: [(key(2)?, num(3)?), (key(4)?, num(5)?), (key(6)?, num(7)?)],
    })
}

/// A GroupKeySetStruct with its epoch keys null (11.2.7.2).
fn set_value(id: u16, policy: u8, starts: &[u64]) -> Value {
    let mut m = vec![
        ctx(0, Value::Unsigned(id.into())),
        ctx(1, Value::Unsigned(policy.into())),
    ];
    for slot in 0..3u8 {
        m.push(ctx(2 + 2 * slot, Value::Null));
        m.push(ctx(
            3 + 2 * slot,
            starts
                .get(usize::from(slot))
                .map_or(Value::Null, |t| Value::Unsigned(*t)),
        ));
    }
    Value::Structure(m)
}

/// The Group Key Management server.
pub struct GroupKeyManagement {
    core: Shared,
}

impl GroupKeyManagement {
    /// A server over the node core.
    pub fn new(core: Shared) -> Self {
        Self { core }
    }
}

#[cfg(feature = "provisional")]
impl GroupKeyManagement {
    /// A write of the accessing fabric's GroupcastAdoption entries: at most
    /// one (CORE-11.2.6.5-002). A change of adoption changes what the
    /// fabric sees in GroupKeyMap and GroupTable.
    fn write_adoption(&mut self, req: &mut Request<'_>, op: WriteOp) -> Result<(), StatusIB> {
        let fabric = req
            .accessing()
            .fabric()
            .ok_or(StatusIB::new(Status::UNSUPPORTED_ACCESS))?;
        let entry = |v: &Value| match fields::get(v, 0) {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
        };
        let c = &mut *lock(&self.core);
        let before = c.groups.groupcast_adoption(fabric);
        let after = match op {
            WriteOp::Replace(Value::Array(items)) => match &items[..] {
                [] => None,
                [one] => Some(entry(&one.value)?),
                _ => return Err(StatusIB::new(Status::CONSTRAINT_ERROR)),
            },
            WriteOp::Append(v) => {
                let a = entry(&v)?;
                if before.is_some() {
                    return Err(StatusIB::new(Status::CONSTRAINT_ERROR));
                }
                Some(a)
            }
            WriteOp::Replace(_) => return Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
        };
        if before == after {
            return Ok(());
        }
        c.groups.set_groupcast_adoption(fabric, after);
        c.changed(ID, attr::GROUPCAST_ADOPTION);
        if before.unwrap_or(false) != after.unwrap_or(false) {
            c.changed(ID, attr::GROUP_KEY_MAP);
            c.changed(ID, attr::GROUP_TABLE);
        }
        c.push_persist();
        flush(c, req);
        Ok(())
    }
}

impl ClusterServer for GroupKeyManagement {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let fabrics: Vec<u8> = c.fabrics.iter().map(|f| f.index).collect();
        Ok(match attribute {
            attr::GROUP_KEY_MAP => list(fabrics.iter().flat_map(|f| map_entries(&c, *f))),
            attr::GROUP_TABLE => list(fabrics.iter().flat_map(|f| table_entries(&c, *f))),
            // 11.2.6.3: 0 with the GCAST feature.
            attr::MAX_GROUPS_PER_FABRIC => Value::Unsigned(0),
            attr::MAX_GROUP_KEYS_PER_FABRIC => {
                Value::Unsigned(c.groups.limits.key_sets_per_fabric.into())
            }
            // One entry per fabric that wrote one (11.2.6.5).
            #[cfg(feature = "provisional")]
            attr::GROUPCAST_ADOPTION => list(fabrics.iter().filter_map(|f| {
                c.groups
                    .groupcast_adoption(*f)
                    .map(|a| Value::Structure(vec![ctx(0, Value::Bool(a)), fabric_index(*f)]))
            })),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn write(
        &mut self,
        req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        #[cfg(feature = "provisional")]
        if attribute == attr::GROUPCAST_ADOPTION {
            return self.write_adoption(req, op);
        }
        if attribute != attr::GROUP_KEY_MAP {
            return Err(StatusIB::new(Status::UNSUPPORTED_WRITE));
        }
        let fabric = req
            .accessing()
            .fabric()
            .ok_or(StatusIB::new(Status::UNSUPPORTED_ACCESS))?;
        // A fabric that has adopted Groupcast maps its keys through the
        // Groupcast cluster only (11.2.6.1).
        if lock(&self.core).groups.groupcast_adopted(fabric) {
            return Err(StatusIB::new(Status::INVALID_IN_STATE));
        }
        let entry = |v: &Value| -> Result<(u16, u16), StatusIB> {
            let g = fields::uint(v, 1).and_then(|x| u16::try_from(x).ok());
            let s = fields::uint(v, 2).and_then(|x| u16::try_from(x).ok());
            g.zip(s).ok_or(StatusIB::new(Status::INVALID_DATA_TYPE))
        };
        let c = &mut *lock(&self.core);
        let status = match op {
            WriteOp::Replace(Value::Array(items)) => {
                let new = items
                    .iter()
                    .map(|e| entry(&e.value))
                    .collect::<Result<Vec<_>, _>>()?;
                c.groups.set_key_map(fabric, &new)
            }
            WriteOp::Append(v) => {
                let (g, s) = entry(&v)?;
                c.groups.add_key_map(fabric, g, s)
            }
            WriteOp::Replace(_) => Status::INVALID_DATA_TYPE,
        };
        if status != Status::SUCCESS {
            return Err(StatusIB::new(status));
        }
        c.groups_changed(super::admin_node(req));
        flush(c, req);
        Ok(())
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fv: &Value) -> Invoked {
        let Some(fabric) = req.accessing().fabric() else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        };
        let c = &mut *lock(&self.core);
        let Some(fb) = c.fabrics.get(fabric) else {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_ACCESS));
        };
        let cfid = fb.compressed_fabric_id();
        let id = || {
            fields::uint(fv, 0)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0)
        };
        let out = match command {
            cmd::KEY_SET_WRITE => {
                let status = match key_set_write(fv) {
                    Err(s) => s,
                    Ok(w) if w.id == IPK_KEY_SET => match w.epochs(true) {
                        // The IPK cannot go (CORE-4.17.3.5-002), so not
                        // every slot may be disabled.
                        Ok(e) if e.is_empty() => Status::INVALID_COMMAND,
                        // The IPK's set: the fabric's IPKs change
                        // (4.14.2.6.1); CASE uses them at once.
                        Ok(e) => {
                            let fb = c.fabrics.get_mut(fabric).expect("checked");
                            fb.ipks = e
                                .iter()
                                .map(|(k, t)| {
                                    (*t, weft_session::fabric::operational_group_key(k, &cfid))
                                })
                                .collect();
                            c.push_action(Action::FabricsChanged);
                            c.push_action(Action::Persist);
                            Status::SUCCESS
                        }
                        Err(s) => s,
                    },
                    Ok(w) => {
                        let s = c.groups.key_set_write(fabric, &cfid, &w);
                        if s == Status::SUCCESS {
                            c.groups_changed(super::admin_node(req));
                        }
                        s
                    }
                };
                Invoked::Status(StatusIB::new(status))
            }
            cmd::KEY_SET_READ => {
                let id = id();
                // The IPK's set is TrustFirst: it secures no group
                // messages.
                let starts: Option<(u8, Vec<u64>)> = if id == IPK_KEY_SET {
                    Some((0, fb.ipks.iter().map(|(t, _)| *t).collect()))
                } else {
                    c.groups
                        .key_set(fabric, id)
                        .map(|s| (s.policy as u8, s.epochs.iter().map(|e| e.start).collect()))
                };
                match starts {
                    Some((p, t)) => Invoked::Response(
                        cmd::KEY_SET_READ_RESPONSE,
                        Value::Structure(vec![ctx(0, set_value(id, p, &t))]),
                    ),
                    None => Invoked::Status(StatusIB::new(Status::NOT_FOUND)),
                }
            }
            cmd::KEY_SET_REMOVE => {
                let s = c.groups.key_set_remove(fabric, id());
                if s == Status::SUCCESS {
                    c.groups_changed(super::admin_node(req));
                }
                Invoked::Status(StatusIB::new(s))
            }
            cmd::KEY_SET_READ_ALL_INDICES => {
                let ids = std::iter::once(IPK_KEY_SET).chain(c.groups.key_set_ids(fabric));
                Invoked::Response(
                    cmd::KEY_SET_READ_ALL_INDICES_RESPONSE,
                    Value::Structure(vec![ctx(0, list(ids.map(|i| Value::Unsigned(i.into()))))]),
                )
            }
            _ => Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND)),
        };
        flush(c, req);
        out
    }
}
