//! The Basic Information cluster (11.1).

use weft_im::engine::model::{ClusterServer, Request, WriteOp};
use weft_im::ib::Priority;
use weft_im::model::DATA_MODEL_REVISION;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, EventDef, Privilege, quality,
};
use weft_im::model::event::NewEvent;
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::{Shared, enum8, ev, f, flush, lock, string};

/// Cluster ID.
pub const ID: u32 = 0x0028;
/// ClusterRevision (11.1.1).
pub const REVISION: u16 = 6;
/// SpecificationVersion: 1.6.1.0 (11.1.5.22).
pub const SPECIFICATION_VERSION: u32 = 0x0106_0100;

/// Attribute IDs (11.1.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const DATA_MODEL_REVISION: u32 = 0x0000;
    pub const VENDOR_NAME: u32 = 0x0001;
    pub const VENDOR_ID: u32 = 0x0002;
    pub const PRODUCT_NAME: u32 = 0x0003;
    pub const PRODUCT_ID: u32 = 0x0004;
    pub const NODE_LABEL: u32 = 0x0005;
    pub const LOCATION: u32 = 0x0006;
    pub const HARDWARE_VERSION: u32 = 0x0007;
    pub const HARDWARE_VERSION_STRING: u32 = 0x0008;
    pub const SOFTWARE_VERSION: u32 = 0x0009;
    pub const SOFTWARE_VERSION_STRING: u32 = 0x000A;
    pub const MANUFACTURING_DATE: u32 = 0x000B;
    pub const PART_NUMBER: u32 = 0x000C;
    pub const PRODUCT_URL: u32 = 0x000D;
    pub const PRODUCT_LABEL: u32 = 0x000E;
    pub const SERIAL_NUMBER: u32 = 0x000F;
    pub const LOCAL_CONFIG_DISABLED: u32 = 0x0010;
    pub const REACHABLE: u32 = 0x0011;
    pub const UNIQUE_ID: u32 = 0x0012;
    pub const CAPABILITY_MINIMA: u32 = 0x0013;
    pub const PRODUCT_APPEARANCE: u32 = 0x0014;
    pub const SPECIFICATION_VERSION: u32 = 0x0015;
    pub const MAX_PATHS_PER_INVOKE: u32 = 0x0016;
    pub const CONFIGURATION_VERSION: u32 = 0x0018;
}

/// Event IDs (11.1.6).
pub mod event {
    /// StartUp.
    pub const START_UP: u32 = 0x00;
    /// ShutDown.
    pub const SHUT_DOWN: u32 = 0x01;
    /// Leave.
    pub const LEAVE: u32 = 0x02;
    /// ReachableChanged.
    pub const REACHABLE_CHANGED: u32 = 0x03;
}

static FINISH_VALUES: [EnumValue; 6] = [
    ev(0, "Other", "M"),
    ev(1, "Matte", "M"),
    ev(2, "Satin", "M"),
    ev(3, "Polished", "M"),
    ev(4, "Rugged", "M"),
    ev(5, "Fabric", "M"),
];
static COLOR_VALUES: [EnumValue; 21] = [
    ev(0, "Black", "M"),
    ev(1, "Navy", "M"),
    ev(2, "Green", "M"),
    ev(3, "Teal", "M"),
    ev(4, "Maroon", "M"),
    ev(5, "Purple", "M"),
    ev(6, "Olive", "M"),
    ev(7, "Gray", "M"),
    ev(8, "Blue", "M"),
    ev(9, "Lime", "M"),
    ev(10, "Aqua", "M"),
    ev(11, "Red", "M"),
    ev(12, "Fuchsia", "M"),
    ev(13, "Yellow", "M"),
    ev(14, "White", "M"),
    ev(15, "Nickel", "M"),
    ev(16, "Chrome", "M"),
    ev(17, "Brass", "M"),
    ev(18, "Copper", "M"),
    ev(19, "Silver", "M"),
    ev(20, "Gold", "M"),
];
static FINISH: DataType = enum8(&FINISH_VALUES);
static COLOR_N: DataType = enum8(&COLOR_VALUES).nullable();

static APPEARANCE_FIELDS: [Field; 2] = [
    f(0, "Finish", &FINISH, "M"),
    f(1, "PrimaryColor", &COLOR_N, "M"),
];
/// ProductAppearanceStruct (11.1.4.3).
pub static APPEARANCE_STRUCT: StructDef = StructDef {
    name: "ProductAppearanceStruct",
    fields: &APPEARANCE_FIELDS,
    fabric_scoped: false,
};

static U16_3: DataType = t::UINT16.constrained(Constraint::Range(3, 10000));
static U16_1: DataType = t::UINT16.constrained(Constraint::Range(1, 10000));
static U16_9: DataType = t::UINT16.constrained(Constraint::Range(9, 10000));
static MINIMA_FIELDS: [Field; 6] = [
    f(0, "CaseSessionsPerFabric", &U16_3, "M"),
    f(1, "SubscriptionsPerFabric", &U16_3, "M"),
    f(2, "SimultaneousInvocationsSupported", &U16_1, "Rev >= v6"),
    f(3, "SimultaneousWritesSupported", &U16_1, "Rev >= v6"),
    f(4, "ReadPathsSupported", &U16_9, "Rev >= v6"),
    f(5, "SubscribePathsSupported", &U16_3, "Rev >= v6"),
];
/// CapabilityMinimaStruct (11.1.4.4).
pub static MINIMA_STRUCT: StructDef = StructDef {
    name: "CapabilityMinimaStruct",
    fields: &MINIMA_FIELDS,
    fabric_scoped: false,
};

static U16_DESC: DataType = t::UINT16.constrained(Constraint::Desc);
pub(crate) static U32_DESC: DataType = t::UINT32.constrained(Constraint::Desc);
pub(crate) static S32: DataType = string(32);
pub(crate) static S64: DataType = string(64);
pub(crate) static S256: DataType = string(256);
pub(crate) static S1_64: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Range(1, 64),
};
pub(crate) static S8_16: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Range(8, 16),
};
static S2: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Exact(2),
};
pub(crate) static VENDOR: DataType = t::VENDOR_ID;
pub(crate) static U16: DataType = t::UINT16;
pub(crate) static BOOL: DataType = t::BOOL;
static U16_MIN1: DataType = t::UINT16.constrained(Constraint::Min(1));
pub(crate) static U32_MIN1: DataType = t::UINT32.constrained(Constraint::Min(1));
static MINIMA: DataType = DataType {
    kind: Kind::Struct(&MINIMA_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
pub(crate) static APPEARANCE: DataType = DataType {
    kind: Kind::Struct(&APPEARANCE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

const VIEW: Option<Privilege> = Some(Privilege::View);
const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 24] = [
    AttributeDef::ro(
        attr::DATA_MODEL_REVISION,
        "DataModelRevision",
        &U16_DESC,
        "M",
    )
    .q(F),
    AttributeDef::ro(attr::VENDOR_NAME, "VendorName", &S32, "M").q(F),
    AttributeDef::ro(attr::VENDOR_ID, "VendorID", &VENDOR, "M").q(F),
    AttributeDef::ro(attr::PRODUCT_NAME, "ProductName", &S32, "M").q(F),
    AttributeDef::ro(attr::PRODUCT_ID, "ProductID", &U16, "M").q(F),
    AttributeDef::rw(attr::NODE_LABEL, "NodeLabel", &S32, "M")
        .access(VIEW, Some(Privilege::Manage))
        .q(N),
    AttributeDef::rw(attr::LOCATION, "Location", &S2, "M")
        .access(VIEW, Some(Privilege::Administer))
        .q(N),
    AttributeDef::ro(attr::HARDWARE_VERSION, "HardwareVersion", &U16, "M").q(F),
    AttributeDef::ro(
        attr::HARDWARE_VERSION_STRING,
        "HardwareVersionString",
        &S1_64,
        "M",
    )
    .q(F),
    AttributeDef::ro(attr::SOFTWARE_VERSION, "SoftwareVersion", &U32_DESC, "M").q(F),
    AttributeDef::ro(
        attr::SOFTWARE_VERSION_STRING,
        "SoftwareVersionString",
        &S1_64,
        "M",
    )
    .q(F),
    AttributeDef::ro(attr::MANUFACTURING_DATE, "ManufacturingDate", &S8_16, "O").q(F),
    AttributeDef::ro(attr::PART_NUMBER, "PartNumber", &S32, "O").q(F),
    AttributeDef::ro(attr::PRODUCT_URL, "ProductURL", &S256, "O").q(F),
    AttributeDef::ro(attr::PRODUCT_LABEL, "ProductLabel", &S64, "O").q(F),
    AttributeDef::ro(attr::SERIAL_NUMBER, "SerialNumber", &S32, "O").q(F),
    AttributeDef::rw(
        attr::LOCAL_CONFIG_DISABLED,
        "LocalConfigDisabled",
        &BOOL,
        "O",
    )
    .access(VIEW, Some(Privilege::Manage))
    .q(N),
    AttributeDef::ro(attr::REACHABLE, "Reachable", &BOOL, "O"),
    AttributeDef::ro(attr::UNIQUE_ID, "UniqueID", &S32, "Rev >= v4, O").q(F),
    AttributeDef::ro(attr::CAPABILITY_MINIMA, "CapabilityMinima", &MINIMA, "M").q(F),
    AttributeDef::ro(
        attr::PRODUCT_APPEARANCE,
        "ProductAppearance",
        &APPEARANCE,
        "[Rev >= v2]",
    )
    .q(F),
    AttributeDef::ro(
        attr::SPECIFICATION_VERSION,
        "SpecificationVersion",
        &U32_DESC,
        "Rev >= v3",
    )
    .q(F),
    AttributeDef::ro(
        attr::MAX_PATHS_PER_INVOKE,
        "MaxPathsPerInvoke",
        &U16_MIN1,
        "Rev >= v3",
    )
    .q(F),
    AttributeDef::ro(
        attr::CONFIGURATION_VERSION,
        "ConfigurationVersion",
        &U32_MIN1,
        "Rev >= v6",
    )
    .q(N),
];

pub(crate) static U32: DataType = t::UINT32;
static FABRIC_IDX: DataType = t::FABRIC_IDX;
pub(crate) static START_UP_FIELDS: [Field; 1] = [f(0, "SoftwareVersion", &U32, "M")];
static LEAVE_FIELDS: [Field; 1] = [f(0, "FabricIndex", &FABRIC_IDX, "M")];
pub(crate) static REACHABLE_FIELDS: [Field; 1] = [f(0, "ReachableNewValue", &BOOL, "M")];
pub(crate) static NO_FIELDS: [Field; 0] = [];

pub(crate) const fn event_def(
    id: u32,
    name: &'static str,
    priority: Priority,
    fields: &'static [Field],
    conformance: &'static str,
) -> EventDef {
    EventDef {
        id,
        name,
        priority,
        read: Privilege::View,
        fabric_sensitive: false,
        fields,
        conformance,
    }
}

static EVENTS: [EventDef; 4] = [
    event_def(
        event::START_UP,
        "StartUp",
        Priority::Critical,
        &START_UP_FIELDS,
        "M",
    ),
    event_def(
        event::SHUT_DOWN,
        "ShutDown",
        Priority::Critical,
        &NO_FIELDS,
        "O",
    ),
    event_def(event::LEAVE, "Leave", Priority::Info, &LEAVE_FIELDS, "O"),
    event_def(
        event::REACHABLE_CHANGED,
        "ReachableChanged",
        Priority::Info,
        &REACHABLE_FIELDS,
        "Reachable",
    ),
];

/// The cluster definition (11.1).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "BasicInformation",
    revision: REVISION,
    classification: Classification::Utility,
    quality: quality::SINGLETON,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &EVENTS,
};

/// CapabilityMinima (11.1.4.4): what the node's Interaction Model engine
/// guarantees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityMinima {
    /// CaseSessionsPerFabric, at least 3.
    pub case_sessions_per_fabric: u16,
    /// SubscriptionsPerFabric, at least 3.
    pub subscriptions_per_fabric: u16,
    /// SimultaneousInvocationsSupported.
    pub simultaneous_invocations: u16,
    /// SimultaneousWritesSupported.
    pub simultaneous_writes: u16,
    /// ReadPathsSupported, at least 9.
    pub read_paths: u16,
    /// SubscribePathsSupported, at least 3.
    pub subscribe_paths: u16,
}

impl CapabilityMinima {
    /// Checks the constraints of 11.1.4.4: at least the CASE sessions of
    /// 4.14.2.8 and the subscriptions of 8.5.1 per fabric, and every value
    /// at most 10000.
    pub fn validate(&self) -> Result<(), weft_im::model::cluster::ConfigError> {
        let ok = |v: u16, min: u16| (min..=10000).contains(&v);
        if ok(self.case_sessions_per_fabric, 3)
            && ok(self.subscriptions_per_fabric, 3)
            && ok(self.simultaneous_invocations, 1)
            && ok(self.simultaneous_writes, 1)
            && ok(self.read_paths, 9)
            && ok(self.subscribe_paths, 3)
        {
            Ok(())
        } else {
            Err(weft_im::model::cluster::ConfigError::Disallowed(
                "CapabilityMinima outside 11.1.4.4".into(),
            ))
        }
    }

    fn to_value(self) -> Value {
        let u = |n: u8, v: u16| Element::new(Tag::Context(n), Value::Unsigned(v.into()));
        Value::Structure(vec![
            u(0, self.case_sessions_per_fabric),
            u(1, self.subscriptions_per_fabric),
            u(2, self.simultaneous_invocations),
            u(3, self.simultaneous_writes),
            u(4, self.read_paths),
            u(5, self.subscribe_paths),
        ])
    }
}

/// The optional attributes a node with this information implements.
pub fn optional_attributes(core: &Shared) -> Vec<u32> {
    let c = lock(core);
    let i = &c.info;
    let mut out = vec![
        attr::UNIQUE_ID,
        attr::SPECIFICATION_VERSION,
        attr::MAX_PATHS_PER_INVOKE,
    ];
    out.push(attr::CONFIGURATION_VERSION);
    for (present, a) in [
        (i.manufacturing_date.is_some(), attr::MANUFACTURING_DATE),
        (i.part_number.is_some(), attr::PART_NUMBER),
        (i.product_url.is_some(), attr::PRODUCT_URL),
        (i.product_label.is_some(), attr::PRODUCT_LABEL),
        (i.serial_number.is_some(), attr::SERIAL_NUMBER),
        (i.product_appearance.is_some(), attr::PRODUCT_APPEARANCE),
        (i.local_config, attr::LOCAL_CONFIG_DISABLED),
    ] {
        if present {
            out.push(a);
        }
    }
    out
}

/// The Leave event of a fabric about to go (11.1.6.3).
pub fn leave_event(req: &Request<'_>, fabric: u8) -> NewEvent {
    let mut e = req.new_event(
        ID,
        event::LEAVE,
        Priority::Info,
        None,
        Value::Structure(vec![Element::new(
            Tag::Context(0),
            Value::Unsigned(fabric.into()),
        )]),
    );
    e.endpoint = super::ROOT;
    e
}

/// The StartUp event's data (11.1.6.1).
pub fn start_up_data(software_version: u32) -> Value {
    Value::Structure(vec![Element::new(
        Tag::Context(0),
        Value::Unsigned(software_version.into()),
    )])
}

/// The Basic Information server.
pub struct BasicInformation {
    core: Shared,
    minima: CapabilityMinima,
    max_paths_per_invoke: u16,
}

impl BasicInformation {
    /// A server over the node core.
    pub fn new(core: Shared, minima: CapabilityMinima, max_paths_per_invoke: u16) -> Self {
        Self {
            core,
            minima,
            max_paths_per_invoke,
        }
    }
}

fn s(v: &str) -> Value {
    Value::Utf8(v.into())
}

impl ClusterServer for BasicInformation {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let c = lock(&self.core);
        let i = &c.info;
        let opt = |v: &Option<String>| v.as_deref().map(s).ok_or(Status::UNSUPPORTED_ATTRIBUTE);
        Ok(match attribute {
            attr::DATA_MODEL_REVISION => Value::Unsigned(DATA_MODEL_REVISION.into()),
            attr::VENDOR_NAME => s(&i.vendor_name),
            attr::VENDOR_ID => Value::Unsigned(i.vendor_id.into()),
            attr::PRODUCT_NAME => s(&i.product_name),
            attr::PRODUCT_ID => Value::Unsigned(i.product_id.into()),
            attr::NODE_LABEL => s(&c.node_label),
            attr::LOCATION => s(&c.location),
            attr::HARDWARE_VERSION => Value::Unsigned(i.hardware_version.into()),
            attr::HARDWARE_VERSION_STRING => s(&i.hardware_version_string),
            attr::SOFTWARE_VERSION => Value::Unsigned(i.software_version.into()),
            attr::SOFTWARE_VERSION_STRING => s(&i.software_version_string),
            attr::MANUFACTURING_DATE => opt(&i.manufacturing_date)?,
            attr::PART_NUMBER => opt(&i.part_number)?,
            attr::PRODUCT_URL => opt(&i.product_url)?,
            attr::PRODUCT_LABEL => opt(&i.product_label)?,
            attr::SERIAL_NUMBER => opt(&i.serial_number)?,
            attr::LOCAL_CONFIG_DISABLED => Value::Bool(c.local_config_disabled),
            attr::UNIQUE_ID => s(&c.unique_id),
            attr::CAPABILITY_MINIMA => self.minima.to_value(),
            attr::PRODUCT_APPEARANCE => {
                let a = i.product_appearance.ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
                Value::Structure(vec![
                    Element::new(Tag::Context(0), Value::Unsigned(a.finish.into())),
                    Element::new(
                        Tag::Context(1),
                        a.primary_color
                            .map_or(Value::Null, |c| Value::Unsigned(c.into())),
                    ),
                ])
            }
            attr::SPECIFICATION_VERSION => Value::Unsigned(SPECIFICATION_VERSION.into()),
            attr::MAX_PATHS_PER_INVOKE => Value::Unsigned(self.max_paths_per_invoke.into()),
            attr::CONFIGURATION_VERSION => Value::Unsigned(c.configuration_version.into()),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn write(
        &mut self,
        req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        let WriteOp::Replace(v) = op else {
            return Err(StatusIB::new(Status::INVALID_ACTION));
        };
        let c = &mut *lock(&self.core);
        match (attribute, v) {
            (attr::NODE_LABEL, Value::Utf8(l)) => c.set_node_label(l),
            // The region code is case-insensitive (11.1.5.7); it is kept
            // as written.
            (attr::LOCATION, Value::Utf8(l)) => c.set_location(l),
            (attr::LOCAL_CONFIG_DISABLED, Value::Bool(b)) => c.set_local_config_disabled(b),
            _ => return Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
        }
        flush(c, req);
        Ok(())
    }
}
