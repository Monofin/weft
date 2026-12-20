//! The Descriptor cluster (9.5). The engine serves it from the data model:
//! every value is derived from the endpoint it describes.

use weft_tlv::{Element, Tag, Value};

use crate::engine::model::{Cluster, DataModel, Endpoint};
use crate::model::cluster::{
    AttributeDef, Classification, ClusterDef, ClusterInstance, ConfigError, FeatureDef,
    InstanceConfig, quality,
};
use crate::model::common::SEMANTIC_TAG;
use crate::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use crate::status::Status;

/// Cluster ID.
pub const ID: u32 = 0x001D;
/// ClusterRevision: the highest revision of 9.5.1 (CORE-9.5.1-001).
pub const REVISION: u16 = 3;

/// Feature bits (9.5.4).
pub mod feature {
    /// TAGLIST.
    pub const TAG_LIST: u32 = 1 << 0;
}

/// Attribute IDs (9.5.6).
pub mod attr {
    /// DeviceTypeList.
    pub const DEVICE_TYPE_LIST: u32 = 0x0000;
    /// ServerList.
    pub const SERVER_LIST: u32 = 0x0001;
    /// ClientList.
    pub const CLIENT_LIST: u32 = 0x0002;
    /// PartsList.
    pub const PARTS_LIST: u32 = 0x0003;
    /// TagList.
    pub const TAG_LIST: u32 = 0x0004;
    /// EndpointUniqueID.
    pub const ENDPOINT_UNIQUE_ID: u32 = 0x0005;
}

static DEVTYPE: DataType = t::DEVTYPE_ID;
static REVISION_TY: DataType = t::UINT16.constrained(Constraint::Min(1));

static DEVICE_TYPE_FIELDS: [Field; 2] = [
    Field {
        id: 0,
        name: "DeviceType",
        ty: &DEVTYPE,
        conformance: "M",
        fabric_sensitive: false,
    },
    Field {
        id: 1,
        name: "Revision",
        ty: &REVISION_TY,
        conformance: "M",
        fabric_sensitive: false,
    },
];
/// DeviceTypeStruct (9.5.5.1).
pub static DEVICE_TYPE_STRUCT: StructDef = StructDef {
    name: "DeviceTypeStruct",
    fields: &DEVICE_TYPE_FIELDS,
    fabric_scoped: false,
};
static DEVICE_TYPE: DataType = DataType {
    kind: Kind::Struct(&DEVICE_TYPE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static SEMANTIC: DataType = DataType {
    kind: Kind::Struct(&SEMANTIC_TAG),
    nullable: false,
    constraint: Constraint::All,
};
static CLUSTER_ID: DataType = t::CLUSTER_ID;
static ENDPOINT_NO: DataType = t::ENDPOINT_NO;

static DEVICE_TYPE_LIST: DataType = DataType {
    kind: Kind::List(&DEVICE_TYPE),
    nullable: false,
    constraint: Constraint::Min(1),
};
static CLUSTER_LIST: DataType = DataType {
    kind: Kind::List(&CLUSTER_ID),
    nullable: false,
    constraint: Constraint::All,
};
static ENDPOINT_LIST: DataType = DataType {
    kind: Kind::List(&ENDPOINT_NO),
    nullable: false,
    constraint: Constraint::All,
};
static TAG_LIST: DataType = DataType {
    kind: Kind::List(&SEMANTIC),
    nullable: false,
    constraint: Constraint::Range(1, 6),
};
static UNIQUE_ID: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Max(32),
};

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(
        attr::DEVICE_TYPE_LIST,
        "DeviceTypeList",
        &DEVICE_TYPE_LIST,
        "M",
    )
    .q(quality::FIXED),
    AttributeDef::ro(attr::SERVER_LIST, "ServerList", &CLUSTER_LIST, "M").q(quality::FIXED),
    AttributeDef::ro(attr::CLIENT_LIST, "ClientList", &CLUSTER_LIST, "M").q(quality::FIXED),
    AttributeDef::ro(attr::PARTS_LIST, "PartsList", &ENDPOINT_LIST, "M"),
    AttributeDef::ro(attr::TAG_LIST, "TagList", &TAG_LIST, "TAGLIST").q(quality::FIXED),
    AttributeDef::ro(
        attr::ENDPOINT_UNIQUE_ID,
        "EndpointUniqueID",
        &UNIQUE_ID,
        "O",
    )
    .q(quality::FIXED),
];

static FEATURES: [FeatureDef; 1] = [
    // "desc" conformance: the Disambiguation rules (9.2.9) decide.
    FeatureDef {
        bit: 0,
        code: "TAGLIST",
        name: "TagList",
        conformance: "",
    },
];

/// The cluster definition (9.5).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Descriptor",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// The Descriptor instance an endpoint needs: TagList with the TAGLIST
/// feature when the endpoint has tags, EndpointUniqueID when it has one.
pub fn instance(endpoint: &Endpoint, data_version: u32) -> Result<ClusterInstance, ConfigError> {
    let mut cfg = InstanceConfig::default();
    if !endpoint.tags.is_empty() {
        cfg.feature_map |= feature::TAG_LIST;
        cfg.attributes.insert(attr::TAG_LIST);
    }
    if endpoint.unique_id.is_some() {
        cfg.attributes.insert(attr::ENDPOINT_UNIQUE_ID);
    }
    ClusterInstance::new(&DEF, &cfg, data_version)
}

/// Adds the Descriptor to an endpoint, served by the engine. Call it once
/// the endpoint's tags and unique ID are set.
pub fn install(endpoint: &mut Endpoint, data_version: u32) -> Result<(), ConfigError> {
    let instance = instance(endpoint, data_version)?;
    endpoint.clusters.insert(
        ID,
        Cluster {
            instance,
            server: None,
        },
    );
    Ok(())
}

fn list(values: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(
        values
            .into_iter()
            .map(|value| Element {
                tag: Tag::Anonymous,
                value,
            })
            .collect(),
    )
}

/// Reads an attribute of the Descriptor on `endpoint` for a request on
/// `fabric`: PartsList leaves out the endpoints hidden from that fabric
/// ([`DataModel::visible`]).
pub fn read(model: &DataModel, endpoint: u16, attribute: u32, fabric: u8) -> Result<Value, Status> {
    let e = model
        .endpoints
        .get(&endpoint)
        .ok_or(Status::UNSUPPORTED_ENDPOINT)?;
    Ok(match attribute {
        // CORE-9.2-002, CORE-9.5.6.1-001
        attr::DEVICE_TYPE_LIST => list(e.device_types.iter().map(|&(d, r)| {
            Value::Structure(vec![
                Element {
                    tag: Tag::Context(0),
                    value: Value::Unsigned(d.into()),
                },
                Element {
                    tag: Tag::Context(1),
                    value: Value::Unsigned(r.into()),
                },
            ])
        })),
        // CORE-9.5.6.2-001
        attr::SERVER_LIST => list(e.clusters.keys().map(|&c| Value::Unsigned(c.into()))),
        // CORE-9.5.6.3-001
        attr::CLIENT_LIST => list(e.client_clusters.iter().map(|&c| Value::Unsigned(c.into()))),
        // CORE-9.2-003, CORE-9.5.6.4-001
        attr::PARTS_LIST => list(
            model
                .parts_list_for(endpoint, fabric)
                .into_iter()
                .map(|n| Value::Unsigned(n.into())),
        ),
        attr::TAG_LIST if !e.tags.is_empty() => list(e.tags.iter().map(|t| t.to_value())),
        attr::ENDPOINT_UNIQUE_ID => match &e.unique_id {
            Some(u) => Value::Utf8(u.clone()),
            None => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        },
        _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
    })
}
