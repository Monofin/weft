//! The Bridged Device Basic Information cluster (9.13): what a bridge knows
//! of a device it bridges, on the endpoint at the top of that device's
//! functionality.

use std::collections::BTreeSet;

use weft_im::engine::model::{Cluster, ClusterServer, Invoked, Request, WriteOp};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, ConfigError, EventDef, FeatureDef,
    InstanceConfig, Privilege, Response, quality,
};
use weft_im::model::event::Timestamp;
use weft_im::model::types::{Constraint, DataType, Field, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Tag, Value};

use super::basic_information::{
    self as bi, APPEARANCE, BOOL, NO_FIELDS, REACHABLE_FIELDS, S1_64, S8_16, S32, S64, S256,
    START_UP_FIELDS, U16, U32, U32_DESC, U32_MIN1, VENDOR, event_def,
};
use super::f;
use crate::device::ProductAppearance;

/// Cluster ID.
pub const ID: u32 = 0x0039;
/// ClusterRevision (9.13.1).
pub const REVISION: u16 = 6;
/// The Bridged Node device type (DEV 2.5).
pub const BRIDGED_NODE: u32 = 0x0013;
/// The Aggregator device type (DEV 11.2).
pub const AGGREGATOR: u32 = 0x000E;

/// Feature bits (9.13.4).
pub mod feature {
    /// BIS: BridgedICDSupport.
    pub const BRIDGED_ICD_SUPPORT: u32 = 1 << 20;
}

/// Attribute IDs: those of the Basic Information cluster (9.13.5).
pub use super::basic_information::attr;

/// Command IDs (9.13.6).
pub mod cmd {
    /// KeepActive.
    pub const KEEP_ACTIVE: u32 = 0x80;
}

/// Event IDs (9.13.7).
pub mod event {
    pub use super::bi::event::{LEAVE, REACHABLE_CHANGED, SHUT_DOWN, START_UP};
    /// ActiveChanged.
    pub const ACTIVE_CHANGED: u32 = 0x80;
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 20,
    code: "BIS",
    name: "BridgedICDSupport",
    conformance: "[Rev >= v4]",
}];

const VIEW: Option<Privilege> = Some(Privilege::View);
const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

// 9.13.5: the base cluster's types, access and qualities; this cluster's
// conformance. DataModelRevision, Location, LocalConfigDisabled,
// CapabilityMinima, SpecificationVersion and MaxPathsPerInvoke are X and
// left out. VendorName, VendorID and ProductID have "desc" conformance:
// optional as far as the cluster is concerned, present exactly when the
// bridge knows the value (9.13.5.1), which [`BridgedInfo`] carries.
static ATTRIBUTES: [AttributeDef; 18] = [
    AttributeDef::ro(attr::VENDOR_NAME, "VendorName", &S32, "O").q(F),
    AttributeDef::ro(attr::VENDOR_ID, "VendorID", &VENDOR, "O").q(F),
    AttributeDef::ro(attr::PRODUCT_NAME, "ProductName", &S32, "O").q(F),
    AttributeDef::ro(attr::PRODUCT_ID, "ProductID", &U16, "O").q(F),
    AttributeDef::rw(attr::NODE_LABEL, "NodeLabel", &S32, "O")
        .access(VIEW, Some(Privilege::Manage))
        .q(N),
    AttributeDef::ro(attr::HARDWARE_VERSION, "HardwareVersion", &U16, "O").q(F),
    AttributeDef::ro(
        attr::HARDWARE_VERSION_STRING,
        "HardwareVersionString",
        &S1_64,
        "O",
    )
    .q(F),
    AttributeDef::ro(attr::SOFTWARE_VERSION, "SoftwareVersion", &U32_DESC, "O").q(F),
    AttributeDef::ro(
        attr::SOFTWARE_VERSION_STRING,
        "SoftwareVersionString",
        &S1_64,
        "O",
    )
    .q(F),
    AttributeDef::ro(attr::MANUFACTURING_DATE, "ManufacturingDate", &S8_16, "O").q(F),
    AttributeDef::ro(attr::PART_NUMBER, "PartNumber", &S32, "O").q(F),
    AttributeDef::ro(attr::PRODUCT_URL, "ProductURL", &S256, "O").q(F),
    AttributeDef::ro(attr::PRODUCT_LABEL, "ProductLabel", &S64, "O").q(F),
    AttributeDef::ro(attr::SERIAL_NUMBER, "SerialNumber", &S32, "O").q(F),
    AttributeDef::ro(attr::REACHABLE, "Reachable", &BOOL, "M"),
    AttributeDef::ro(attr::UNIQUE_ID, "UniqueID", &S32, "Rev >= v4, O").q(F),
    AttributeDef::ro(
        attr::PRODUCT_APPEARANCE,
        "ProductAppearance",
        &APPEARANCE,
        "[Rev >= v2]",
    )
    .q(F),
    AttributeDef::ro(
        attr::CONFIGURATION_VERSION,
        "ConfigurationVersion",
        &U32_MIN1,
        "[Rev >= v6]",
    )
    .q(N),
];

static TIMEOUT: DataType = t::UINT32.constrained(Constraint::Range(30000, 3600000));
static KEEP_ACTIVE_FIELDS: [Field; 2] = [
    f(0, "StayActiveDuration", &U32, "M"),
    f(1, "TimeoutMs", &TIMEOUT, "M"),
];
static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::KEEP_ACTIVE,
    "KeepActive",
    Response::Status,
    &KEEP_ACTIVE_FIELDS,
    "BIS",
)
.privilege(Privilege::Operate)];

static FABRIC_IDX: DataType = t::FABRIC_IDX;
// 9.13.7.1: the field is kept for completeness, and is never present.
static LEAVE_FIELDS: [Field; 1] = [f(0, "FabricIndex", &FABRIC_IDX, "X")];
static PROMISED: DataType = t::UINT32.constrained(Constraint::Desc);
static ACTIVE_FIELDS: [Field; 1] = [f(0, "PromisedActiveDuration", &PROMISED, "M")];

static EVENTS: [EventDef; 5] = [
    event_def(
        event::START_UP,
        "StartUp",
        Priority::Critical,
        &START_UP_FIELDS,
        "O",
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
        "M",
    ),
    event_def(
        event::ACTIVE_CHANGED,
        "ActiveChanged",
        Priority::Info,
        &ACTIVE_FIELDS,
        "BIS",
    ),
];

/// The cluster definition (9.13).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "BridgedDeviceBasicInformation",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// What the bridge knows of a bridged device. An attribute whose value is
/// unknown is left out of the instance (9.13): `None` here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgedInfo {
    /// VendorName: only when the manufacturer is known (9.13.5.1).
    pub vendor_name: Option<String>,
    /// VendorID: only when the manufacturer's Alliance-assigned Vendor ID
    /// is known, such as a Zigbee Manufacturer Code (9.13.5.1).
    pub vendor_id: Option<u16>,
    /// ProductName.
    pub product_name: Option<String>,
    /// ProductID: only for a bridged Matter device whose Product ID is
    /// known; never for a non-Matter device (9.13.5.1).
    pub product_id: Option<u16>,
    /// NodeLabel's initial value, such as the name the user gave the
    /// device; `None` leaves NodeLabel out. Clients may write it.
    pub node_label: Option<String>,
    /// HardwareVersion.
    pub hardware_version: Option<u16>,
    /// HardwareVersionString.
    pub hardware_version_string: Option<String>,
    /// SoftwareVersion.
    pub software_version: Option<u32>,
    /// SoftwareVersionString.
    pub software_version_string: Option<String>,
    /// ManufacturingDate.
    pub manufacturing_date: Option<String>,
    /// PartNumber.
    pub part_number: Option<String>,
    /// ProductURL.
    pub product_url: Option<String>,
    /// ProductLabel.
    pub product_label: Option<String>,
    /// SerialNumber.
    pub serial_number: Option<String>,
    /// The device's own unique id, for a device that provides one; `None`
    /// has the node generate one on its behalf (9.13.5.3).
    pub unique_id: Option<String>,
    /// ProductAppearance.
    pub product_appearance: Option<ProductAppearance>,
    /// Whether ConfigurationVersion is kept for the device (9.13.5.4).
    pub configuration_version: bool,
    /// Whether the bridge supports KeepActive for the device (BIS).
    pub keep_active: bool,
    /// Whether the device is reachable now (9.13.5.2).
    pub reachable: bool,
}

impl BridgedInfo {
    fn check(&self) -> Result<(), ConfigError> {
        let len = |v: &Option<String>, min: usize, max: usize| {
            v.as_ref().is_none_or(|s| (min..=max).contains(&s.len()))
        };
        let ok = len(&self.vendor_name, 0, 32)
            && len(&self.product_name, 0, 32)
            && len(&self.node_label, 0, 32)
            && len(&self.hardware_version_string, 1, 64)
            && len(&self.software_version_string, 1, 64)
            && len(&self.manufacturing_date, 8, 16)
            && len(&self.part_number, 0, 32)
            && len(&self.product_url, 0, 256)
            && len(&self.product_label, 0, 64)
            && len(&self.serial_number, 0, 32)
            && len(&self.unique_id, 0, 32);
        if ok {
            Ok(())
        } else {
            Err(ConfigError::Disallowed(
                "Bridged Device Basic Information value outside its constraint".into(),
            ))
        }
    }

    fn config(&self) -> InstanceConfig {
        let mut attributes = BTreeSet::from([attr::UNIQUE_ID]);
        for (present, a) in [
            (self.vendor_name.is_some(), attr::VENDOR_NAME),
            (self.vendor_id.is_some(), attr::VENDOR_ID),
            (self.product_name.is_some(), attr::PRODUCT_NAME),
            (self.product_id.is_some(), attr::PRODUCT_ID),
            (self.node_label.is_some(), attr::NODE_LABEL),
            (self.hardware_version.is_some(), attr::HARDWARE_VERSION),
            (
                self.hardware_version_string.is_some(),
                attr::HARDWARE_VERSION_STRING,
            ),
            (self.software_version.is_some(), attr::SOFTWARE_VERSION),
            (
                self.software_version_string.is_some(),
                attr::SOFTWARE_VERSION_STRING,
            ),
            (self.manufacturing_date.is_some(), attr::MANUFACTURING_DATE),
            (self.part_number.is_some(), attr::PART_NUMBER),
            (self.product_url.is_some(), attr::PRODUCT_URL),
            (self.product_label.is_some(), attr::PRODUCT_LABEL),
            (self.serial_number.is_some(), attr::SERIAL_NUMBER),
            (self.product_appearance.is_some(), attr::PRODUCT_APPEARANCE),
            (self.configuration_version, attr::CONFIGURATION_VERSION),
        ] {
            if present {
                attributes.insert(a);
            }
        }
        InstanceConfig {
            feature_map: if self.keep_active {
                feature::BRIDGED_ICD_SUPPORT
            } else {
                0
            },
            attributes,
            // The node generates Leave when the application reports that
            // the device left (9.13.7.1).
            events: BTreeSet::from([event::LEAVE]),
            ..Default::default()
        }
    }
}

/// A KeepActive request waiting for the device to become active
/// (9.13.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    stay_active: u32,
    /// When the "pending active" state expires, in system time (ms).
    expires: u64,
}

/// The server of one bridged device's cluster.
pub struct BridgedDevice {
    info: BridgedInfo,
    node_label: String,
    unique_id: String,
    configuration_version: u32,
    pending: Option<Pending>,
}

/// The cluster for a bridged device's endpoint.
pub fn cluster(info: BridgedInfo) -> Result<Cluster, ConfigError> {
    info.check()?;
    let config = info.config();
    super::cluster(&DEF, &config, BridgedDevice::new(info))
}

fn system_ms(t: Timestamp) -> u64 {
    match t {
        Timestamp::System(ms) | Timestamp::Posix(ms) => ms,
    }
}

impl BridgedDevice {
    fn new(info: BridgedInfo) -> Self {
        Self {
            node_label: info.node_label.clone().unwrap_or_default(),
            unique_id: info.unique_id.clone().unwrap_or_default(),
            configuration_version: 1,
            pending: None,
            info,
        }
    }

    /// Whether the device's own unique id is in use; otherwise the node
    /// generates one.
    pub fn has_unique_id(&self) -> bool {
        !self.unique_id.is_empty() && self.info.unique_id.is_some()
    }

    /// Sets the UniqueID the node generated for the device.
    pub fn set_generated_unique_id(&mut self, id: String) -> bool {
        let changed = self.unique_id != id;
        self.unique_id = id;
        changed
    }

    /// Whether the device is reachable.
    pub fn reachable(&self) -> bool {
        self.info.reachable
    }

    /// Sets Reachable; whether it changed.
    pub fn set_reachable(&mut self, reachable: bool) -> bool {
        let changed = self.info.reachable != reachable;
        self.info.reachable = reachable;
        changed
    }

    /// NodeLabel, when the instance has it and it is not empty: the name
    /// shown for the device.
    pub fn node_label(&self) -> Option<&str> {
        self.info.node_label.as_ref()?;
        (!self.node_label.is_empty()).then_some(self.node_label.as_str())
    }

    /// Sets NodeLabel, as the bridge learns a new name; whether it
    /// changed. `None` when the instance has no NodeLabel.
    pub fn set_node_label(&mut self, label: &str) -> Option<bool> {
        self.info.node_label.as_ref()?;
        if label.len() > 32 {
            return None;
        }
        let changed = self.node_label != label;
        self.node_label = label.into();
        Some(changed)
    }

    /// Increases ConfigurationVersion (9.13.5.4); `false` when the instance
    /// does not keep it.
    pub fn bump_configuration_version(&mut self) -> bool {
        if !self.info.configuration_version {
            return false;
        }
        self.configuration_version = self.configuration_version.saturating_add(1);
        true
    }

    /// The StayActiveDuration of a KeepActive request still pending at
    /// `now` (system time).
    pub fn pending_stay_active(&self, now: Timestamp) -> Option<u32> {
        self.pending
            .filter(|p| system_ms(now) < p.expires)
            .map(|p| p.stay_active)
    }

    /// The device became active: the pending request, if any is still
    /// pending, is done (9.13.6.1). Returns whether one was.
    pub fn take_pending(&mut self, now: Timestamp) -> bool {
        self.pending
            .take()
            .is_some_and(|p| system_ms(now) < p.expires)
    }
}

/// The event a Reachable change generates (9.13.7.2).
pub fn reachable_changed(reachable: bool) -> Value {
    Value::Structure(vec![Element::new(Tag::Context(0), Value::Bool(reachable))])
}

/// The data of ActiveChanged (9.13.7.3).
pub fn active_changed(promised_active_duration: u32) -> Value {
    Value::Structure(vec![Element::new(
        Tag::Context(0),
        Value::Unsigned(promised_active_duration.into()),
    )])
}

fn s(v: &str) -> Value {
    Value::Utf8(v.into())
}

impl ClusterServer for BridgedDevice {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let i = &self.info;
        let none = Status::UNSUPPORTED_ATTRIBUTE;
        let text = |v: &Option<String>| v.as_deref().map(s).ok_or(none);
        Ok(match attribute {
            attr::VENDOR_NAME => text(&i.vendor_name)?,
            attr::VENDOR_ID => Value::Unsigned(i.vendor_id.ok_or(none)?.into()),
            attr::PRODUCT_NAME => text(&i.product_name)?,
            attr::PRODUCT_ID => Value::Unsigned(i.product_id.ok_or(none)?.into()),
            attr::NODE_LABEL => {
                i.node_label.as_ref().ok_or(none)?;
                s(&self.node_label)
            }
            attr::HARDWARE_VERSION => Value::Unsigned(i.hardware_version.ok_or(none)?.into()),
            attr::HARDWARE_VERSION_STRING => text(&i.hardware_version_string)?,
            attr::SOFTWARE_VERSION => Value::Unsigned(i.software_version.ok_or(none)?.into()),
            attr::SOFTWARE_VERSION_STRING => text(&i.software_version_string)?,
            attr::MANUFACTURING_DATE => text(&i.manufacturing_date)?,
            attr::PART_NUMBER => text(&i.part_number)?,
            attr::PRODUCT_URL => text(&i.product_url)?,
            attr::PRODUCT_LABEL => text(&i.product_label)?,
            attr::SERIAL_NUMBER => text(&i.serial_number)?,
            attr::REACHABLE => Value::Bool(i.reachable),
            attr::UNIQUE_ID => s(&self.unique_id),
            attr::PRODUCT_APPEARANCE => {
                let a = i.product_appearance.ok_or(none)?;
                Value::Structure(vec![
                    Element::new(Tag::Context(0), Value::Unsigned(a.finish.into())),
                    Element::new(
                        Tag::Context(1),
                        a.primary_color
                            .map_or(Value::Null, |c| Value::Unsigned(c.into())),
                    ),
                ])
            }
            attr::CONFIGURATION_VERSION if i.configuration_version => {
                Value::Unsigned(self.configuration_version.into())
            }
            _ => return Err(none),
        })
    }

    fn write(
        &mut self,
        _req: &mut Request<'_>,
        attribute: u32,
        op: WriteOp,
    ) -> Result<(), StatusIB> {
        match (attribute, op) {
            (attr::NODE_LABEL, WriteOp::Replace(Value::Utf8(l))) => {
                self.node_label = l;
                Ok(())
            }
            _ => Err(StatusIB::new(Status::INVALID_DATA_TYPE)),
        }
    }

    fn invoke(&mut self, req: &mut Request<'_>, command: u32, fields: &Value) -> Invoked {
        if command != cmd::KEEP_ACTIVE {
            return Invoked::Status(StatusIB::new(Status::UNSUPPORTED_COMMAND));
        }
        let u = |n: u8| match fields {
            Value::Structure(m) => m.iter().find_map(|e| match (&e.tag, &e.value) {
                (Tag::Context(t), Value::Unsigned(v)) if *t == n => u32::try_from(*v).ok(),
                _ => None,
            }),
            _ => None,
        };
        let (Some(stay), Some(timeout)) = (u(0), u(1)) else {
            return Invoked::Status(StatusIB::new(Status::INVALID_COMMAND));
        };
        let now = system_ms(req.now);
        let expires = now + u64::from(timeout);
        // 9.13.6.1: a further request while one is pending takes the
        // greater duration and the later expiry.
        self.pending = Some(match self.pending.filter(|p| now < p.expires) {
            Some(p) => Pending {
                stay_active: p.stay_active.max(stay),
                expires: p.expires.max(expires),
            },
            None => Pending {
                stay_active: stay,
                expires,
            },
        });
        Invoked::Status(StatusIB::new(Status::SUCCESS))
    }

    fn save(&self) -> Option<Value> {
        let mut m = Vec::new();
        if self.info.node_label.is_some() {
            m.push(Element::new(Tag::Context(0), s(&self.node_label)));
        }
        if self.info.configuration_version {
            m.push(Element::new(
                Tag::Context(1),
                Value::Unsigned(self.configuration_version.into()),
            ));
        }
        (!m.is_empty()).then_some(Value::Structure(m))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let Value::Structure(m) = saved else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        for e in m {
            match (&e.tag, &e.value) {
                (Tag::Context(0), Value::Utf8(l))
                    if self.info.node_label.is_some() && l.len() <= 32 =>
                {
                    self.node_label = l.clone();
                }
                (Tag::Context(1), Value::Unsigned(v)) if self.info.configuration_version => {
                    // Never lower than what the device had (9.13.5.4).
                    let v = u32::try_from(*v).map_err(|_| Status::CONSTRAINT_ERROR)?;
                    self.configuration_version = self.configuration_version.max(v).max(1);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}
