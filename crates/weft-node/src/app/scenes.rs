//! The Scenes Management cluster (App 1.4), and the scene state of the
//! other clusters of an endpoint: what a scene stores and how it is
//! recalled, the global scene of the On/Off cluster included.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response, quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Tag, Value};

use super::{Call, Device, ctx, status};
use crate::clusters::f;
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0062;
/// ClusterRevision (App 1.4.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 1.4.4).
pub mod feature {
    /// SceneNames.
    pub const SN: u32 = 1 << 0;
}

/// Attribute IDs (App 1.4.8).
pub mod attr {
    #![allow(missing_docs)]
    pub const SCENE_TABLE_SIZE: u32 = 0x0001;
    pub const FABRIC_SCENE_INFO: u32 = 0x0002;
}

/// Command IDs (App 1.4.9).
pub mod cmd {
    #![allow(missing_docs)]
    pub const ADD_SCENE: u32 = 0x00;
    pub const VIEW_SCENE: u32 = 0x01;
    pub const REMOVE_SCENE: u32 = 0x02;
    pub const REMOVE_ALL_SCENES: u32 = 0x03;
    pub const STORE_SCENE: u32 = 0x04;
    pub const RECALL_SCENE: u32 = 0x05;
    pub const GET_SCENE_MEMBERSHIP: u32 = 0x06;
    pub const COPY_SCENE: u32 = 0x40;
}

/// The undefined scene identifier (App 1.4.7.2.2).
pub const UNDEFINED_SCENE: u8 = 0xFF;
/// The longest scene name (App 1.4.7.5).
pub const NAME_MAX: usize = 16;
/// The longest transition, in milliseconds (App 1.4.7.5).
pub const TRANSITION_MAX: u64 = 60_000_000;

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "SN",
    name: "SceneNames",
    conformance: "O",
}];

const fn ty(kind: Kind, constraint: Constraint) -> DataType {
    DataType {
        kind,
        nullable: false,
        constraint,
    }
}

static SCENE_ID: DataType = ty(Kind::UInt(1), Constraint::Max(254));
static TRANSITION: DataType = ty(Kind::UInt(4), Constraint::Max(TRANSITION_MAX as i128));
static TRANSITION_X: DataType = DataType {
    kind: Kind::UInt(4),
    nullable: true,
    constraint: Constraint::Max(TRANSITION_MAX as i128),
};
static NAME: DataType = ty(Kind::String(None), Constraint::Max(NAME_MAX as i128));
static REMAINING: DataType = ty(Kind::UInt(1), Constraint::Max(253));
static CAPACITY: DataType = DataType {
    kind: Kind::UInt(1),
    nullable: true,
    constraint: Constraint::All,
};

static INFO_FIELDS: [Field; 5] = [
    f(0, "SceneCount", &t::UINT8, "M"),
    Field {
        fabric_sensitive: true,
        ..f(1, "CurrentScene", &t::UINT8, "M")
    },
    Field {
        fabric_sensitive: true,
        ..f(2, "CurrentGroup", &t::GROUP_ID, "M")
    },
    Field {
        fabric_sensitive: true,
        ..f(3, "SceneValid", &t::BOOL, "M")
    },
    f(4, "RemainingCapacity", &REMAINING, "M"),
];
static INFO_STRUCT: StructDef = StructDef {
    name: "SceneInfoStruct",
    fields: &INFO_FIELDS,
    fabric_scoped: true,
};
static INFO: DataType = ty(Kind::Struct(&INFO_STRUCT), Constraint::All);
static INFOS: DataType = ty(Kind::List(&INFO), Constraint::Desc);

static PAIR_FIELDS: [Field; 9] = [
    f(0, "AttributeID", &t::ATTRIB_ID, "M"),
    f(1, "ValueUnsigned8", &t::UINT8, "O.a"),
    f(2, "ValueSigned8", &t::INT8, "O.a"),
    f(3, "ValueUnsigned16", &t::UINT16, "O.a"),
    f(4, "ValueSigned16", &t::INT16, "O.a"),
    f(5, "ValueUnsigned32", &t::UINT32, "O.a"),
    f(6, "ValueSigned32", &t::INT32, "O.a"),
    f(7, "ValueUnsigned64", &t::UINT64, "O.a"),
    f(8, "ValueSigned64", &t::INT64, "O.a"),
];
static PAIR_STRUCT: StructDef = StructDef {
    name: "AttributeValuePairStruct",
    fields: &PAIR_FIELDS,
    fabric_scoped: false,
};
static PAIR: DataType = ty(Kind::Struct(&PAIR_STRUCT), Constraint::All);
static PAIRS: DataType = ty(Kind::List(&PAIR), Constraint::Desc);
static EFS_FIELDS: [Field; 2] = [
    f(0, "ClusterID", &t::CLUSTER_ID, "M"),
    f(1, "AttributeValueList", &PAIRS, "M"),
];
static EFS_STRUCT: StructDef = StructDef {
    name: "ExtensionFieldSetStruct",
    fields: &EFS_FIELDS,
    fabric_scoped: false,
};
static EFS: DataType = ty(Kind::Struct(&EFS_STRUCT), Constraint::All);
static EFS_LIST: DataType = ty(Kind::List(&EFS), Constraint::Desc);
static COPY_BITS: [Bit; 1] = [Bit {
    bit: 0,
    width: 1,
    name: "CopyAllScenes",
    conformance: "M",
}];
static COPY_MODE: DataType = ty(
    Kind::Bitmap {
        bytes: 1,
        bits: &COPY_BITS,
    },
    Constraint::Desc,
);
static SCENE_LIST: DataType = ty(Kind::List(&t::UINT8), Constraint::All);

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::SCENE_TABLE_SIZE, "SceneTableSize", &t::UINT16, "M").q(quality::FIXED),
    AttributeDef::ro(attr::FABRIC_SCENE_INFO, "FabricSceneInfo", &INFOS, "M").fabric(false),
];

static ADD_FIELDS: [Field; 5] = [
    f(0, "GroupID", &t::GROUP_ID, "M"),
    f(1, "SceneID", &SCENE_ID, "M"),
    f(2, "TransitionTime", &TRANSITION, "M"),
    f(3, "SceneName", &NAME, "M"),
    f(4, "ExtensionFieldSetStructs", &EFS_LIST, "M"),
];
static ID_FIELDS: [Field; 2] = [
    f(0, "GroupID", &t::GROUP_ID, "M"),
    f(1, "SceneID", &SCENE_ID, "M"),
];
static GROUP_FIELDS: [Field; 1] = [f(0, "GroupID", &t::GROUP_ID, "M")];
static RECALL_FIELDS: [Field; 3] = [
    f(0, "GroupID", &t::GROUP_ID, "M"),
    f(1, "SceneID", &SCENE_ID, "M"),
    f(2, "TransitionTime", &TRANSITION_X, "O"),
];
static COPY_FIELDS: [Field; 5] = [
    f(0, "Mode", &COPY_MODE, "M"),
    f(1, "GroupIdentifierFrom", &t::GROUP_ID, "M"),
    f(2, "SceneIdentifierFrom", &SCENE_ID, "M"),
    f(3, "GroupIdentifierTo", &t::GROUP_ID, "M"),
    f(4, "SceneIdentifierTo", &SCENE_ID, "M"),
];
static STATUS_ID_FIELDS: [Field; 3] = [
    f(0, "Status", &t::STATUS, "M"),
    f(1, "GroupID", &t::GROUP_ID, "M"),
    f(2, "SceneID", &SCENE_ID, "M"),
];
static VIEW_RESPONSE_FIELDS: [Field; 6] = [
    f(0, "Status", &t::STATUS, "M"),
    f(1, "GroupID", &t::GROUP_ID, "M"),
    f(2, "SceneID", &SCENE_ID, "M"),
    f(3, "TransitionTime", &TRANSITION, "Status == SUCCESS"),
    f(4, "SceneName", &NAME, "Status == SUCCESS"),
    f(
        5,
        "ExtensionFieldSetStructs",
        &EFS_LIST,
        "Status == SUCCESS",
    ),
];
static STATUS_GROUP_FIELDS: [Field; 2] = [
    f(0, "Status", &t::STATUS, "M"),
    f(1, "GroupID", &t::GROUP_ID, "M"),
];
static MEMBERSHIP_FIELDS: [Field; 4] = [
    f(0, "Status", &t::STATUS, "M"),
    f(1, "Capacity", &CAPACITY, "M"),
    f(2, "GroupID", &t::GROUP_ID, "M"),
    f(3, "SceneList", &SCENE_LIST, "Status == SUCCESS"),
];
static COPY_RESPONSE_FIELDS: [Field; 3] = [
    f(0, "Status", &t::STATUS, "M"),
    f(1, "GroupIdentifierFrom", &t::GROUP_ID, "M"),
    f(2, "SceneIdentifierFrom", &SCENE_ID, "M"),
];

const M: Privilege = Privilege::Manage;

static COMMANDS: [CommandDef; 15] = [
    CommandDef::request(
        cmd::ADD_SCENE,
        "AddScene",
        Response::Command(cmd::ADD_SCENE),
        &ADD_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::response(cmd::ADD_SCENE, "AddSceneResponse", &STATUS_ID_FIELDS, "M"),
    CommandDef::request(
        cmd::VIEW_SCENE,
        "ViewScene",
        Response::Command(cmd::VIEW_SCENE),
        &ID_FIELDS,
        "M",
    )
    .fabric(),
    CommandDef::response(
        cmd::VIEW_SCENE,
        "ViewSceneResponse",
        &VIEW_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::REMOVE_SCENE,
        "RemoveScene",
        Response::Command(cmd::REMOVE_SCENE),
        &ID_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::response(
        cmd::REMOVE_SCENE,
        "RemoveSceneResponse",
        &STATUS_ID_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::REMOVE_ALL_SCENES,
        "RemoveAllScenes",
        Response::Command(cmd::REMOVE_ALL_SCENES),
        &GROUP_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::response(
        cmd::REMOVE_ALL_SCENES,
        "RemoveAllScenesResponse",
        &STATUS_GROUP_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::STORE_SCENE,
        "StoreScene",
        Response::Command(cmd::STORE_SCENE),
        &ID_FIELDS,
        "M",
    )
    .privilege(M)
    .fabric(),
    CommandDef::response(
        cmd::STORE_SCENE,
        "StoreSceneResponse",
        &STATUS_ID_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::RECALL_SCENE,
        "RecallScene",
        Response::Status,
        &RECALL_FIELDS,
        "M",
    )
    .fabric(),
    CommandDef::request(
        cmd::GET_SCENE_MEMBERSHIP,
        "GetSceneMembership",
        Response::Command(cmd::GET_SCENE_MEMBERSHIP),
        &GROUP_FIELDS,
        "M",
    )
    .fabric(),
    CommandDef::response(
        cmd::GET_SCENE_MEMBERSHIP,
        "GetSceneMembershipResponse",
        &MEMBERSHIP_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::COPY_SCENE,
        "CopyScene",
        Response::Command(cmd::COPY_SCENE),
        &COPY_FIELDS,
        "O",
    )
    .privilege(M)
    .fabric(),
    CommandDef::response(
        cmd::COPY_SCENE,
        "CopySceneResponse",
        &COPY_RESPONSE_FIELDS,
        "CopyScene",
    ),
];

/// The cluster definition (App 1.4).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Scenes Management",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// A Scenes Management cluster's configuration.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// SceneNames.
    pub names: bool,
    /// SceneTableSize: at least 16 (App 1.4.8.1).
    pub table_size: u16,
    /// Whether CopyScene is supported; the lighting device types require
    /// it.
    pub copy_scene: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            names: true,
            table_size: 16,
            copy_scene: true,
        }
    }
}

/// One attribute's value in a scene: the AttributeValuePairStruct field
/// that carries it (1 to 8) and the value.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Pair {
    pub attr: u32,
    pub tag: u8,
    pub value: i128,
}

/// A cluster's attributes in a scene (App 1.4.7.4).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FieldSet {
    pub cluster: u32,
    pub pairs: Vec<Pair>,
}

#[derive(Clone, Debug, PartialEq)]
struct Entry {
    fabric: u8,
    group: u16,
    scene: u8,
    name: String,
    transition_ms: u32,
    sets: Vec<FieldSet>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Info {
    scene: u8,
    group: u16,
    valid: bool,
}

impl Default for Info {
    fn default() -> Self {
        Self {
            scene: UNDEFINED_SCENE,
            group: 0,
            valid: false,
        }
    }
}

/// A Scenes Management cluster's state: the Scene Table.
#[derive(Clone)]
pub struct Scenes {
    config: Config,
    table: Vec<Entry>,
    info: BTreeMap<u8, Info>,
}

/// The field of an AttributeValuePairStruct for an attribute's type
/// (App 1.4.7.3.2), and the type's range.
pub(crate) fn field_for(ty: &DataType) -> Option<(u8, i128, i128)> {
    let (tag, lo, hi) = match ty.kind {
        Kind::Bool => (1, 0, 1),
        Kind::Bitmap { bytes: 1, .. } | Kind::UInt(1) | Kind::Enum { bytes: 1, .. } => (1, 0, 0xFF),
        Kind::Int(1) => (2, -0x80, 0x7F),
        Kind::Bitmap { bytes: 2, .. } | Kind::UInt(2) | Kind::Enum { bytes: 2, .. } => {
            (3, 0, 0xFFFF)
        }
        Kind::Int(2) => (4, -0x8000, 0x7FFF),
        Kind::Bitmap { bytes: 4, .. } | Kind::UInt(3) | Kind::UInt(4) => (5, 0, 0xFFFF_FFFF),
        Kind::Int(3) | Kind::Int(4) => (6, -0x8000_0000, 0x7FFF_FFFF),
        Kind::Bitmap { .. } | Kind::UInt(_) => (7, 0, u64::MAX.into()),
        Kind::Int(_) => (8, i64::MIN.into(), i64::MAX.into()),
        _ => return None,
    };
    Some((tag, lo, hi))
}

/// The value a scene holds for an attribute of type `ty`, under the
/// rules of App 1.4.7.3.2: `None` is null; values outside the type and its
/// constraint become null for a nullable attribute and the closest valid
/// value (the lower on a tie) otherwise.
pub(crate) fn coerce(ty: &DataType, raw: i128) -> Option<i128> {
    if let Kind::Bool = ty.kind {
        return match raw {
            0 | 1 => Some(raw),
            _ if ty.nullable => None,
            _ => Some(0),
        };
    }
    let (_, mut lo, mut hi) = field_for(ty)?;
    if ty.nullable {
        // The null value takes one end of the range (7.19.1.1).
        if lo == 0 {
            hi -= 1;
        } else {
            lo += 1;
        }
    }
    match ty.constraint {
        Constraint::Range(a, b) => {
            lo = lo.max(a);
            hi = hi.min(b);
        }
        Constraint::Min(a) => lo = lo.max(a),
        Constraint::Max(b) => hi = hi.min(b),
        Constraint::Exact(x) => {
            lo = x;
            hi = x;
        }
        _ => {}
    }
    if (lo..=hi).contains(&raw) {
        Some(raw)
    } else if ty.nullable {
        None
    } else if raw < lo {
        Some(lo)
    } else {
        Some(hi)
    }
}

fn encode_sets(sets: &[FieldSet]) -> Value {
    Value::Array(
        sets.iter()
            .map(|s| {
                Element::anonymous(Value::Structure(vec![
                    ctx(0, Value::Unsigned(s.cluster.into())),
                    ctx(
                        1,
                        Value::Array(
                            s.pairs
                                .iter()
                                .map(|p| {
                                    let v = if p.tag % 2 == 0 {
                                        Value::Signed(p.value as i64)
                                    } else {
                                        Value::Unsigned(p.value as u64)
                                    };
                                    Element::anonymous(Value::Structure(vec![
                                        ctx(0, Value::Unsigned(p.attr.into())),
                                        ctx(p.tag, v),
                                    ]))
                                })
                                .collect(),
                        ),
                    ),
                ]))
            })
            .collect(),
    )
}

fn list(v: Option<&Value>) -> &[Element] {
    match v {
        Some(Value::Array(items) | Value::List(items)) => items,
        _ => &[],
    }
}

impl Scenes {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            table: Vec::new(),
            info: BTreeMap::new(),
        }
    }

    pub(crate) fn instance_config(&self) -> InstanceConfig {
        let mut c = InstanceConfig {
            feature_map: if self.config.names { feature::SN } else { 0 },
            ..Default::default()
        };
        if self.config.copy_scene {
            c.commands.insert(cmd::COPY_SCENE);
        }
        c
    }

    pub(crate) fn check(&self) -> Result<(), ()> {
        if self.config.table_size < 16 {
            return Err(());
        }
        Ok(())
    }

    /// A fabric's share of the table: less than half, at most 253
    /// (App 1.4.6).
    fn per_fabric(&self) -> usize {
        (usize::from(self.config.table_size).saturating_sub(1) / 2).min(253)
    }

    fn count(&self, fabric: u8) -> usize {
        self.table.iter().filter(|e| e.fabric == fabric).count()
    }

    fn remaining(&self, fabric: u8) -> usize {
        self.per_fabric().saturating_sub(self.count(fabric))
    }

    fn find(&self, fabric: u8, group: u16, scene: u8) -> Option<usize> {
        self.table
            .iter()
            .position(|e| e.fabric == fabric && e.group == group && e.scene == scene)
    }

    /// Puts an entry in place of the one with its identifiers, or adds it
    /// if the fabric has room.
    fn put(&mut self, e: Entry) -> Status {
        if let Some(i) = self.find(e.fabric, e.group, e.scene) {
            self.table[i] = e;
            return Status::SUCCESS;
        }
        if self.remaining(e.fabric) == 0 {
            return Status::RESOURCE_EXHAUSTED;
        }
        self.table.push(e);
        Status::SUCCESS
    }

    pub(crate) fn read(&self, attribute: u32, fabrics: &[u8]) -> Result<Value, Status> {
        match attribute {
            attr::SCENE_TABLE_SIZE => Ok(Value::Unsigned(self.config.table_size.into())),
            attr::FABRIC_SCENE_INFO => Ok(Value::Array(
                fabrics
                    .iter()
                    .map(|&fab| {
                        let i = self.info.get(&fab).copied().unwrap_or_default();
                        Element::anonymous(Value::Structure(vec![
                            ctx(0, Value::Unsigned(self.count(fab) as u64)),
                            ctx(1, Value::Unsigned(i.scene.into())),
                            ctx(2, Value::Unsigned(i.group.into())),
                            ctx(3, Value::Bool(i.valid)),
                            ctx(4, Value::Unsigned(self.remaining(fab) as u64)),
                            Element::new(
                                weft_im::model::fabric::FABRIC_INDEX_TAG,
                                Value::Unsigned(fab.into()),
                            ),
                        ]))
                    })
                    .collect(),
            )),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// The fabric's scenes go (App 1.4.6).
    pub(crate) fn remove_fabric(&mut self, fabric: u8) -> bool {
        let before = self.table.len();
        self.table.retain(|e| e.fabric != fabric);
        let had = self.info.remove(&fabric).is_some();
        had || self.table.len() != before
    }

    /// RemoveGroup and RemoveAllGroups of the Groups cluster take the
    /// group's scenes along: `None` for every group but 0 (App 1.3.7.1.3).
    pub(crate) fn remove_group(&mut self, fabric: u8, group: Option<u16>) -> bool {
        let before = self.table.len();
        self.table.retain(|e| {
            e.fabric != fabric
                || match group {
                    Some(g) => e.group != g,
                    None => e.group == 0,
                }
        });
        self.table.len() != before
    }

    pub(crate) fn save(&self) -> Value {
        Value::Array(
            self.table
                .iter()
                .map(|e| {
                    Element::anonymous(Value::Structure(vec![
                        ctx(0, Value::Unsigned(e.fabric.into())),
                        ctx(1, Value::Unsigned(e.group.into())),
                        ctx(2, Value::Unsigned(e.scene.into())),
                        ctx(3, Value::Utf8(e.name.clone())),
                        ctx(4, Value::Unsigned(e.transition_ms.into())),
                        ctx(5, encode_sets(&e.sets)),
                    ]))
                })
                .collect(),
        )
    }

    pub(crate) fn restore(&mut self, v: &Value) -> Result<(), Status> {
        let mut table = Vec::new();
        for e in list(Some(v)) {
            let u = |tag| fields::uint(&e.value, tag);
            let (Some(fabric), Some(group), Some(scene), Some(t)) = (u(0), u(1), u(2), u(4)) else {
                return Err(Status::FAILURE);
            };
            table.push(Entry {
                fabric: fabric as u8,
                group: group as u16,
                scene: scene as u8,
                name: fields::string(&e.value, 3).unwrap_or("").to_string(),
                transition_ms: t as u32,
                sets: parse_saved(fields::get(&e.value, 5)),
            });
        }
        self.table = table;
        Ok(())
    }
}

fn pair_value(v: &Value) -> Option<i128> {
    match v {
        Value::Unsigned(n) => Some((*n).into()),
        Value::Signed(n) => Some((*n).into()),
        _ => None,
    }
}

fn parse_saved(v: Option<&Value>) -> Vec<FieldSet> {
    list(v)
        .iter()
        .filter_map(|s| {
            let cluster = fields::uint(&s.value, 0)? as u32;
            let pairs = list(fields::get(&s.value, 1))
                .iter()
                .filter_map(|p| {
                    let attr = fields::uint(&p.value, 0)? as u32;
                    let Value::Structure(m) = &p.value else {
                        return None;
                    };
                    m.iter().find_map(|e| match e.tag {
                        Tag::Context(tag @ 1..=8) => Some(Pair {
                            attr,
                            tag,
                            value: pair_value(&e.value)?,
                        }),
                        _ => None,
                    })
                })
                .collect();
            Some(FieldSet { cluster, pairs })
        })
        .collect()
}

/// The AttributeValuePairStruct field of a scene attribute whose feature
/// is not implemented, so not defined here.
fn unimplemented_scene_field(cluster: u32, attr: u32) -> Option<u8> {
    // CurrentFrequency, uint16, of the provisional FQ feature (App 1.6.6.6).
    (cluster == super::level::ID && attr == super::level::attr::CURRENT_FREQUENCY).then_some(3)
}

impl Device {
    /// The definitions of the clusters on the endpoint that take part in
    /// scenes.
    fn scene_clusters(&self) -> Vec<&'static ClusterDef> {
        let mut v = Vec::new();
        if self.on_off.is_some() {
            v.push(&super::on_off::DEF);
        }
        if self.level.is_some() {
            v.push(&super::level::DEF);
        }
        if self.color.is_some() {
            v.push(&super::color::DEF);
        }
        // Clusters of the parts that keep scene attributes.
        v.extend(
            self.parts
                .values()
                .filter(|p| p.scene_capture().is_some())
                .map(|p| p.def()),
        );
        v
    }

    /// Parses the ExtensionFieldSetStructs of AddScene: `Err` for a list
    /// formatted invalidly (App 1.4.7.3, 1.4.7.4). Field sets of clusters
    /// the endpoint does not have are left out; for the others the last
    /// set of a cluster and the last value of an attribute count
    /// (App 1.4.9.2.6 step 5).
    fn parse_sets(&self, v: Option<&Value>) -> Result<Vec<FieldSet>, ()> {
        let defs = self.scene_clusters();
        let mut out: Vec<FieldSet> = Vec::new();
        for s in list(v) {
            let cluster = fields::uint(&s.value, 0).ok_or(())? as u32;
            let Some(def) = defs.iter().find(|d| d.id == cluster) else {
                continue;
            };
            let mut pairs: Vec<Pair> = Vec::new();
            for p in list(fields::get(&s.value, 1)) {
                let attr = fields::uint(&p.value, 0).ok_or(())? as u32;
                let Value::Structure(m) = &p.value else {
                    return Err(());
                };
                let values: Vec<(u8, &Value)> = m
                    .iter()
                    .filter_map(|e| match e.tag {
                        Tag::Context(tag @ 1..=8) => Some((tag, &e.value)),
                        _ => None,
                    })
                    .collect();
                let [(tag, value)] = values[..] else {
                    return Err(());
                };
                // Only attributes with the S quality, in the field their
                // type maps to (App 1.4.7.3.1, 1.4.7.3.2); those of
                // features not implemented are kept but ignored (App
                // 1.6.6.1).
                let expected = match def.attribute(attr) {
                    Some(a) if a.has(quality::SCENE) => field_for(a.ty).ok_or(())?.0,
                    Some(_) => return Err(()),
                    None => unimplemented_scene_field(cluster, attr).ok_or(())?,
                };
                if expected != tag {
                    return Err(());
                }
                let value = pair_value(value).ok_or(())?;
                pairs.retain(|q| q.attr != attr);
                pairs.push(Pair { attr, tag, value });
            }
            self.check_set(cluster, &pairs)?;
            out.retain(|q| q.cluster != cluster);
            out.push(FieldSet { cluster, pairs });
        }
        Ok(out)
    }

    /// A cluster's own consistency checks of its field set (App
    /// 1.4.9.2.6 step 3).
    fn check_set(&self, cluster: u32, pairs: &[Pair]) -> Result<(), ()> {
        // Every attribute of the Color Control list, up to
        // EnhancedColorMode, for the scene to be valid (App 3.2.7.1).
        if cluster == super::color::ID && !super::color::scene_complete(pairs) {
            return Err(());
        }
        Ok(())
    }

    /// The endpoint's state as a scene's field sets.
    pub(crate) fn scene_capture(&self, now: u64) -> Vec<FieldSet> {
        let mut v = Vec::new();
        if let Some(o) = &self.on_off {
            v.push(FieldSet {
                cluster: super::on_off::ID,
                pairs: vec![Pair {
                    attr: super::on_off::attr::ON_OFF,
                    tag: 1,
                    value: o.on.into(),
                }],
            });
        }
        if let Some(l) = &self.level {
            #[cfg(feature = "provisional")]
            let frequency = l.frequency.map_or(0, |(_, f)| i128::from(f));
            #[cfg(not(feature = "provisional"))]
            let frequency = 0;
            v.push(FieldSet {
                cluster: super::level::ID,
                pairs: vec![
                    Pair {
                        attr: super::level::attr::CURRENT_LEVEL,
                        tag: 1,
                        value: l.level_at(now).map_or(0xFF, i128::from),
                    },
                    // Present but ignored without the Frequency feature
                    // (App 1.6.6.1).
                    Pair {
                        attr: super::level::attr::CURRENT_FREQUENCY,
                        tag: 3,
                        value: frequency,
                    },
                ],
            });
        }
        if let Some(c) = &self.color {
            v.push(c.scene_capture(now));
        }
        v.extend(self.parts.values().filter_map(|p| p.scene_capture()));
        v
    }

    /// Sets the endpoint's clusters as the field sets say, over
    /// `transition_ms` where a value can move gradually (App 1.4.9.12.4).
    pub(crate) fn scene_apply(&mut self, sets: &[FieldSet], transition_ms: u64, now: u64) {
        let value = |cluster: u32, attr: u32| -> Option<Option<i128>> {
            let def = self
                .scene_clusters()
                .into_iter()
                .find(|d| d.id == cluster)?
                .attribute(attr)?;
            let p = sets
                .iter()
                .find(|s| s.cluster == cluster)?
                .pairs
                .iter()
                .find(|p| p.attr == attr)?;
            Some(coerce(def.ty, p.value))
        };
        let on = value(super::on_off::ID, super::on_off::attr::ON_OFF).flatten();
        let level = value(super::level::ID, super::level::attr::CURRENT_LEVEL);
        #[cfg(feature = "provisional")]
        let frequency = value(super::level::ID, super::level::attr::CURRENT_FREQUENCY);
        // A null level is not a level MoveToLevel takes, so it is skipped
        // (App 1.6.6.1).
        if let (Some(Some(l)), Some(lv)) = (level, &self.level) {
            let to = (l as u8).clamp(lv.min(), lv.max());
            let ms = if self.level_instant() {
                0
            } else {
                transition_ms
            };
            self.level_move(to, ms, false, now);
        }
        // A frequency MoveToClosestFrequency would refuse, or the unknown
        // 0, is ignored.
        #[cfg(feature = "provisional")]
        if let Some(Some(f)) = frequency
            && let Ok(f) = u16::try_from(f)
            && self
                .level
                .as_ref()
                .is_some_and(|l| l.closest_frequency(f).is_some())
        {
            let _ = self.frequency_move(f, now);
        }
        if let (Some(set), Some(c)) = (
            sets.iter().find(|s| s.cluster == super::color::ID),
            &mut self.color,
        ) {
            c.scene_apply(&set.pairs, transition_ms, now, &mut self.out);
        }
        for set in sets {
            if let Some(p) = self.parts.get_mut(&set.cluster) {
                p.scene_apply(set, &mut self.out);
            }
        }
        match on {
            Some(1) => self.on_off_by_scene(true, now),
            Some(_) => self.on_off_by_scene(false, now),
            None => {}
        }
    }

    /// The scene state of the endpoint changed other than by a recall:
    /// no fabric's scene is valid any more (App 1.4.7.2.4).
    pub(crate) fn scene_state_changed(&mut self) {
        let keep = self.recalling;
        let Some(s) = &mut self.scenes else { return };
        let mut changed = false;
        for (fab, i) in s.info.iter_mut() {
            if Some(*fab) != keep && i.valid {
                i.valid = false;
                changed = true;
            }
        }
        if changed {
            self.out.changed.push((ID, attr::FABRIC_SCENE_INFO));
        }
    }

    /// Stores the global scene for OffWithEffect (App 1.5.7.4.3).
    pub(crate) fn store_global_scene(&mut self, fabric: u8, now: u64) {
        let sets = self.scene_capture(now);
        match &mut self.scenes {
            Some(s) => {
                let e = Entry {
                    fabric,
                    group: 0,
                    scene: 0,
                    name: String::new(),
                    transition_ms: 0,
                    sets,
                };
                if s.put(e) == Status::SUCCESS {
                    self.out.changed.push((ID, attr::FABRIC_SCENE_INFO));
                    self.out.persist = true;
                }
            }
            None => {
                self.global.insert(fabric, sets);
            }
        }
    }

    /// Recalls the global scene for OnWithRecallGlobalScene; false when
    /// there is none (App 1.5.7.5.1).
    pub(crate) fn recall_global_scene(&mut self, fabric: u8, now: u64) -> bool {
        let (sets, ms) = match &self.scenes {
            Some(s) => match s.find(fabric, 0, 0) {
                Some(i) => (s.table[i].sets.clone(), s.table[i].transition_ms),
                None => return false,
            },
            None => match self.global.get(&fabric) {
                Some(sets) => (sets.clone(), 0),
                None => return false,
            },
        };
        self.recall(fabric, 0, 0, &sets, u64::from(ms), now);
        true
    }

    fn recall(&mut self, fabric: u8, group: u16, scene: u8, sets: &[FieldSet], ms: u64, now: u64) {
        self.recalling = Some(fabric);
        self.scene_apply(sets, ms, now);
        self.recalling = None;
        self.scene_made_current(fabric, group, scene);
    }

    /// RecallScene or StoreScene made a scene the fabric's current one;
    /// the others' are no longer valid (App 1.4.7.2.4).
    fn scene_made_current(&mut self, fabric: u8, group: u16, scene: u8) {
        let Some(s) = &mut self.scenes else { return };
        for (fab, i) in s.info.iter_mut() {
            if *fab != fabric {
                i.valid = false;
            }
        }
        s.info.insert(
            fabric,
            Info {
                scene,
                group,
                valid: true,
            },
        );
        self.out.changed.push((ID, attr::FABRIC_SCENE_INFO));
    }

    pub(crate) fn scenes_read(
        &self,
        attribute: u32,
        fabric: Option<u8>,
        fabrics: &[u8],
    ) -> Result<Value, Status> {
        let s = self.scenes.as_ref().ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
        // App 1.4.6: no accessing fabric, no access.
        if fabric.is_none() {
            return Err(Status::UNSUPPORTED_ACCESS);
        }
        s.read(attribute, fabrics)
    }

    pub(crate) fn scenes_invoke(
        &mut self,
        command: u32,
        fv: &Value,
        call: &Call,
        in_group: &dyn Fn(u16) -> bool,
    ) -> Invoked {
        let Some(fabric) = call.fabric else {
            return status(Status::UNSUPPORTED_ACCESS);
        };
        if self.scenes.is_none() {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let now = call.now;
        let group = fields::uint(fv, 0).unwrap_or(0) as u16;
        let scene = fields::uint(fv, 1).unwrap_or(0) as u8;
        // Commands for scenes without a group are unicast only (App 1.4).
        if call.group && group == 0 && command != cmd::COPY_SCENE {
            return status(Status::SUCCESS);
        }
        let known = |g: u16| g == 0 || in_group(g);
        let respond = |id: u32, st: Status, rest: Vec<Element>| {
            let mut v = vec![ctx(0, Value::Unsigned(st.0.into()))];
            v.extend(rest);
            Invoked::Response(id, Value::Structure(v))
        };
        let ids = |st: Status| {
            (
                st,
                vec![
                    ctx(1, Value::Unsigned(group.into())),
                    ctx(2, Value::Unsigned(scene.into())),
                ],
            )
        };
        match command {
            cmd::ADD_SCENE => {
                let st = if !known(group) {
                    Status::INVALID_COMMAND
                } else {
                    match self.parse_sets(fields::get(fv, 4)) {
                        Err(()) => Status::INVALID_COMMAND,
                        Ok(sets) => {
                            let names = self.scenes.as_ref().is_some_and(|s| s.config.names);
                            let name = if names {
                                fields::string(fv, 3).unwrap_or("").to_string()
                            } else {
                                String::new()
                            };
                            let e = Entry {
                                fabric,
                                group,
                                scene,
                                name,
                                transition_ms: fields::uint(fv, 2).unwrap_or(0) as u32,
                                sets,
                            };
                            let s = self.scenes.as_mut().expect("checked");
                            let st = s.put(e);
                            if st == Status::SUCCESS {
                                self.out.changed.push((ID, attr::FABRIC_SCENE_INFO));
                                self.out.persist = true;
                            }
                            st
                        }
                    }
                };
                let (st, rest) = ids(st);
                respond(cmd::ADD_SCENE, st, rest)
            }
            cmd::VIEW_SCENE => {
                let s = self.scenes.as_ref().expect("checked");
                let found = s.find(fabric, group, scene);
                let st = if !known(group) {
                    Status::INVALID_COMMAND
                } else if found.is_none() {
                    Status::NOT_FOUND
                } else {
                    Status::SUCCESS
                };
                let (st, mut rest) = ids(st);
                if let (Status::SUCCESS, Some(i)) = (st, found) {
                    let e = &s.table[i];
                    rest.push(ctx(3, Value::Unsigned(e.transition_ms.into())));
                    rest.push(ctx(4, Value::Utf8(e.name.clone())));
                    rest.push(ctx(5, encode_sets(&e.sets)));
                }
                respond(cmd::VIEW_SCENE, st, rest)
            }
            cmd::REMOVE_SCENE => {
                let s = self.scenes.as_mut().expect("checked");
                let st = if !known(group) {
                    Status::INVALID_COMMAND
                } else if let Some(i) = s.find(fabric, group, scene) {
                    s.table.remove(i);
                    if let Some(info) = s.info.get_mut(&fabric)
                        && info.group == group
                        && info.scene == scene
                    {
                        info.valid = false;
                    }
                    self.out.changed.push((ID, attr::FABRIC_SCENE_INFO));
                    self.out.persist = true;
                    Status::SUCCESS
                } else {
                    Status::NOT_FOUND
                };
                let (st, rest) = ids(st);
                respond(cmd::REMOVE_SCENE, st, rest)
            }
            cmd::REMOVE_ALL_SCENES => {
                let s = self.scenes.as_mut().expect("checked");
                let st = if !known(group) {
                    Status::INVALID_COMMAND
                } else {
                    let before = s.table.len();
                    s.table.retain(|e| e.fabric != fabric || e.group != group);
                    if let Some(info) = s.info.get_mut(&fabric)
                        && info.group == group
                    {
                        info.valid = false;
                    }
                    if s.table.len() != before {
                        self.out.changed.push((ID, attr::FABRIC_SCENE_INFO));
                        self.out.persist = true;
                    }
                    Status::SUCCESS
                };
                respond(
                    cmd::REMOVE_ALL_SCENES,
                    st,
                    vec![ctx(1, Value::Unsigned(group.into()))],
                )
            }
            cmd::STORE_SCENE => {
                let st = if !known(group) {
                    Status::INVALID_COMMAND
                } else {
                    let sets = self.scene_capture(now);
                    let s = self.scenes.as_mut().expect("checked");
                    let st = match s.find(fabric, group, scene) {
                        Some(i) => {
                            s.table[i].sets = sets;
                            Status::SUCCESS
                        }
                        None => s.put(Entry {
                            fabric,
                            group,
                            scene,
                            name: String::new(),
                            transition_ms: 0,
                            sets,
                        }),
                    };
                    if st == Status::SUCCESS {
                        self.out.persist = true;
                        self.scene_made_current(fabric, group, scene);
                    }
                    st
                };
                let (st, rest) = ids(st);
                respond(cmd::STORE_SCENE, st, rest)
            }
            cmd::RECALL_SCENE => {
                if !known(group) {
                    return status(Status::INVALID_COMMAND);
                }
                let s = self.scenes.as_ref().expect("checked");
                let Some(i) = s.find(fabric, group, scene) else {
                    return status(Status::NOT_FOUND);
                };
                let e = s.table[i].clone();
                let ms = match fields::get(fv, 2) {
                    Some(Value::Unsigned(t)) => *t,
                    _ => u64::from(e.transition_ms),
                };
                self.recall(fabric, group, scene, &e.sets, ms, now);
                status(Status::SUCCESS)
            }
            cmd::GET_SCENE_MEMBERSHIP => {
                let s = self.scenes.as_ref().expect("checked");
                let capacity = Value::Unsigned(s.remaining(fabric) as u64);
                if !known(group) {
                    return respond(
                        cmd::GET_SCENE_MEMBERSHIP,
                        Status::INVALID_COMMAND,
                        vec![ctx(1, capacity), ctx(2, Value::Unsigned(group.into()))],
                    );
                }
                let scenes: Vec<Element> = s
                    .table
                    .iter()
                    .filter(|e| e.fabric == fabric && e.group == group)
                    .map(|e| Element::anonymous(Value::Unsigned(e.scene.into())))
                    .collect();
                respond(
                    cmd::GET_SCENE_MEMBERSHIP,
                    Status::SUCCESS,
                    vec![
                        ctx(1, capacity),
                        ctx(2, Value::Unsigned(group.into())),
                        ctx(3, Value::Array(scenes)),
                    ],
                )
            }
            cmd::COPY_SCENE => {
                let all = fields::uint(fv, 0).unwrap_or(0) & 1 == 1;
                let from_group = fields::uint(fv, 1).unwrap_or(0) as u16;
                let from_scene = fields::uint(fv, 2).unwrap_or(0) as u8;
                let to_group = fields::uint(fv, 3).unwrap_or(0) as u16;
                let to_scene = fields::uint(fv, 4).unwrap_or(0) as u8;
                if call.group && (from_group == 0 || to_group == 0) {
                    return status(Status::SUCCESS);
                }
                let s = self.scenes.as_mut().expect("checked");
                let st = if !known(from_group) || !known(to_group) {
                    Status::INVALID_COMMAND
                } else if all {
                    let from: Vec<Entry> = s
                        .table
                        .iter()
                        .filter(|e| e.fabric == fabric && e.group == from_group)
                        .cloned()
                        .collect();
                    let mut st = Status::SUCCESS;
                    for e in from {
                        // Scenes copied before running out stay
                        // (App 1.4.9.15.6 step 3).
                        st = s.put(Entry {
                            group: to_group,
                            ..e
                        });
                        if st != Status::SUCCESS {
                            break;
                        }
                    }
                    st
                } else {
                    match s.find(fabric, from_group, from_scene) {
                        None => Status::NOT_FOUND,
                        Some(i) => {
                            let e = s.table[i].clone();
                            s.put(Entry {
                                group: to_group,
                                scene: to_scene,
                                ..e
                            })
                        }
                    }
                };
                self.out.changed.push((ID, attr::FABRIC_SCENE_INFO));
                self.out.persist = true;
                respond(
                    cmd::COPY_SCENE,
                    st,
                    vec![
                        ctx(1, Value::Unsigned(from_group.into())),
                        ctx(2, Value::Unsigned(from_scene.into())),
                    ],
                )
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(fabric: u8, group: u16, scene: u8) -> Entry {
        Entry {
            fabric,
            group,
            scene,
            name: String::new(),
            transition_ms: 0,
            sets: Vec::new(),
        }
    }

    fn ids(s: &Scenes) -> Vec<(u8, u16, u8)> {
        s.table
            .iter()
            .map(|e| (e.fabric, e.group, e.scene))
            .collect()
    }

    // A fabric's scenes go with it; the others' stay.
    // req: APP-1.4.6-004
    #[test]
    fn a_removed_fabric_takes_its_scenes() {
        let mut s = Scenes::new(Config::default());
        for e in [
            entry(1, 0, 1),
            entry(2, 0, 1),
            entry(2, 5, 3),
            entry(1, 5, 2),
        ] {
            assert_eq!(s.put(e), Status::SUCCESS);
        }
        assert!(s.remove_fabric(2));
        assert_eq!(ids(&s), vec![(1, 0, 1), (1, 5, 2)]);
        assert!(!s.remove_fabric(2));
        assert_eq!(s.remaining(2), 7);
    }

    // RemoveGroup takes one group's scenes; RemoveAllGroups all but group
    // 0's; of the fabric only.
    // req: APP-1.3.7.1.3-028, APP-1.3.7.1.3-031
    #[test]
    fn removed_groups_take_their_scenes() {
        let mut s = Scenes::new(Config::default());
        for e in [
            entry(1, 0, 1),
            entry(1, 5, 1),
            entry(1, 6, 1),
            entry(2, 5, 1),
        ] {
            assert_eq!(s.put(e), Status::SUCCESS);
        }
        assert!(s.remove_group(1, Some(5)));
        assert_eq!(ids(&s), vec![(1, 0, 1), (1, 6, 1), (2, 5, 1)]);
        assert!(s.remove_group(1, None));
        assert_eq!(ids(&s), vec![(1, 0, 1), (2, 5, 1)]);
    }

    fn map(bytes: u8) -> DataType {
        DataType {
            kind: Kind::Bitmap { bytes, bits: &[] },
            nullable: false,
            constraint: Constraint::All,
        }
    }

    // Each type to its field of AttributeValuePairStruct; derived types by
    // their base.
    // req: APP-1.4.7.2.5-005, APP-1.4.7.2.5-006, APP-1.4.7.2.5-007, APP-1.4.7.2.5-008, APP-1.4.7.2.5-009, APP-1.4.7.2.5-010, APP-1.4.7.2.5-011, APP-1.4.7.2.5-012, APP-1.4.7.2.5-013, APP-1.4.7.2.5-014, APP-1.4.7.2.5-015, APP-1.4.7.2.5-016
    #[test]
    fn types_map_to_their_fields() {
        let tag = |ty: DataType| field_for(&ty).map(|f| f.0);
        for (ty, want) in [
            (t::BOOL, 1),
            (map(1), 1),
            (t::UINT8, 1),
            (t::INT8, 2),
            (map(2), 3),
            (t::UINT16, 3),
            (t::INT16, 4),
            (map(4), 5),
            (t::UINT24, 5),
            (t::UINT32, 5),
            (t::INT24, 6),
            (t::INT32, 6),
            (map(8), 7),
            (t::UINT40, 7),
            (t::UINT48, 7),
            (t::UINT56, 7),
            (t::UINT64, 7),
            (t::INT40, 8),
            (t::INT48, 8),
            (t::INT56, 8),
            (t::INT64, 8),
            (t::PERCENT, 1),
            (t::PERCENT100THS, 3),
            (t::TEMPERATURE, 4),
        ] {
            assert_eq!(tag(ty), Some(want), "{ty:?}");
        }
        assert_eq!(tag(t::STRING), None);
        assert_eq!(tag(t::SINGLE), None);
    }

    // The range rules, the tie to the lower value included.
    // req: APP-1.4.7.2.5-017, APP-1.4.7.2.5-018, APP-1.4.7.2.5-019, APP-1.4.7.2.5-020, APP-1.4.7.2.5-021
    #[test]
    fn values_come_into_range() {
        let nullable = |ty: DataType| DataType {
            nullable: true,
            ..ty
        };
        let range = |ty: DataType, a, b| DataType {
            constraint: Constraint::Range(a, b),
            ..ty
        };
        assert_eq!(coerce(&t::BOOL, 7), Some(0));
        assert_eq!(coerce(&nullable(t::BOOL), 7), None);
        assert_eq!(coerce(&nullable(t::BOOL), 1), Some(1));
        assert_eq!(coerce(&nullable(t::UINT8), 0xFF), None);
        assert_eq!(coerce(&nullable(t::UINT8), 0xA1), Some(0xA1));
        assert_eq!(coerce(&nullable(t::INT8), -0x80), None);
        assert_eq!(coerce(&range(t::UINT16, 0, 0xFEFF), 0xFF80), Some(0xFEFF));
        assert_eq!(coerce(&range(t::INT16, -10, 10), -20), Some(-10));
        assert_eq!(coerce(&range(nullable(t::UINT8), 1, 254), 0), None);
        // Equal distance from 5 and 7 when only those are valid is not
        // possible with a range; Exact makes one value.
        let one = DataType {
            constraint: Constraint::Exact(5),
            ..t::UINT8
        };
        assert_eq!(coerce(&one, 9), Some(5));
    }

    // Commands for scenes of group 0 are unicast only: one that comes in a
    // group message changes nothing.
    // req: APP-1.4-001
    #[test]
    fn group_zero_is_unicast_only() {
        let mut d = Device::new()
            .with_on_off(crate::app::on_off::Config::default())
            .with_groups(true)
            .with_scenes(Config::default());
        let add = Value::Structure(vec![
            ctx(0, Value::Unsigned(0)),
            ctx(1, Value::Unsigned(1)),
            ctx(2, Value::Unsigned(0)),
            ctx(3, Value::Utf8(String::new())),
            ctx(4, Value::Array(vec![])),
        ]);
        let call = |group| Call {
            now: 0,
            fabric: Some(1),
            group,
            writer: None,
            granted: Default::default(),
            fail_safe: None,
            completing: false,
        };
        d.scenes_invoke(cmd::ADD_SCENE, &add, &call(true), &|_| true);
        assert!(d.scenes.as_ref().unwrap().table.is_empty());
        d.scenes_invoke(cmd::ADD_SCENE, &add, &call(false), &|_| true);
        assert_eq!(d.scenes.as_ref().unwrap().table.len(), 1);
    }
}
