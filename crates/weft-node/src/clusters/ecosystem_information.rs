//! The Ecosystem Information cluster (9.17): the names and locations an
//! ecosystem gives the logical devices behind a Bridged Node, shared with
//! each fabric as the user chooses.
//!
//! The application states the directory each fabric sees
//! ([`crate::runtime::Node::set_ecosystem_directory`]); the node checks it,
//! drops the locations no device refers to (9.17.5.2), stamps the edit
//! times the application leaves to it, scopes the entries to their fabric
//! and keeps them across restarts.

use std::collections::{BTreeMap, BTreeSet};

use weft_im::Status;
use weft_im::engine::model::{ClusterServer, Request};
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, ConfigError, InstanceConfig, Privilege, quality,
};
use weft_im::model::common::LOCATION_DESCRIPTOR;
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Tag, Value};

use super::f;

/// Cluster ID.
pub const ID: u32 = 0x0750;
/// ClusterRevision: the highest of 9.17.1.
pub const REVISION: u16 = 1;

/// Attribute IDs (9.17.5).
pub mod attr {
    /// DeviceDirectory.
    pub const DEVICE_DIRECTORY: u32 = 0x0000;
    /// LocationDirectory.
    pub const LOCATION_DIRECTORY: u32 = 0x0001;
}

/// The longest DeviceName, UniqueLocationID, and entry of
/// UniqueLocationIDs, in bytes, and the most UniqueLocationIDs of a
/// device (9.17.4.2, 9.17.4.3).
pub const MAX_ID: usize = 64;
/// The longest LocationName (Core 7.19.2.49).
pub const MAX_LOCATION_NAME: usize = 128;

/// A fabric-sensitive field.
const fn sf(
    id: u32,
    name: &'static str,
    ty: &'static DataType,
    conformance: &'static str,
) -> Field {
    Field {
        fabric_sensitive: true,
        ..f(id, name, ty, conformance)
    }
}

static REVISION_TY: DataType = t::UINT16.constrained(Constraint::Min(1));
static DEVICE_TYPE_FIELDS: [Field; 2] = [
    f(0, "DeviceType", &t::DEVTYPE_ID, "M"),
    f(1, "Revision", &REVISION_TY, "M"),
];
/// DeviceTypeStruct (9.17.4.1).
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
static DEVICE_TYPES: DataType = DataType {
    kind: Kind::List(&DEVICE_TYPE),
    nullable: false,
    constraint: Constraint::Desc,
};
static ID_STRING: DataType = super::string(MAX_ID as i128);
static IDS: DataType = DataType {
    kind: Kind::List(&ID_STRING),
    nullable: false,
    constraint: Constraint::Max(MAX_ID as i128),
};
static ENDPOINT_DESC: DataType = t::ENDPOINT_NO.constrained(Constraint::Desc);
static LOCATION_DESC: DataType = DataType {
    kind: Kind::Struct(&LOCATION_DESCRIPTOR),
    nullable: false,
    constraint: Constraint::All,
};

static DEVICE_FIELDS: [Field; 7] = [
    sf(0, "DeviceName", &ID_STRING, "O"),
    sf(1, "DeviceNameLastEdit", &t::EPOCH_US, "DeviceName"),
    sf(2, "BridgedEndpoint", &ENDPOINT_DESC, "desc"),
    sf(3, "OriginalEndpoint", &ENDPOINT_DESC, "desc"),
    sf(4, "DeviceTypes", &DEVICE_TYPES, "M"),
    sf(5, "UniqueLocationIDs", &IDS, "M"),
    sf(6, "UniqueLocationIDsLastEdit", &t::EPOCH_US, "M"),
];
/// EcosystemDeviceStruct (9.17.4.2), fabric-scoped.
pub static DEVICE_STRUCT: StructDef = StructDef {
    name: "EcosystemDeviceStruct",
    fields: &DEVICE_FIELDS,
    fabric_scoped: true,
};
static LOCATION_FIELDS: [Field; 3] = [
    sf(0, "UniqueLocationID", &ID_STRING, "M"),
    sf(1, "LocationDescriptor", &LOCATION_DESC, "M"),
    sf(2, "LocationDescriptorLastEdit", &t::EPOCH_US, "M"),
];
/// EcosystemLocationStruct (9.17.4.3), fabric-scoped.
pub static LOCATION_STRUCT: StructDef = StructDef {
    name: "EcosystemLocationStruct",
    fields: &LOCATION_FIELDS,
    fabric_scoped: true,
};
static DEVICE: DataType = DataType {
    kind: Kind::Struct(&DEVICE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static LOCATION: DataType = DataType {
    kind: Kind::Struct(&LOCATION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static DEVICES: DataType = DataType {
    kind: Kind::List(&DEVICE),
    nullable: false,
    constraint: Constraint::All,
};
static LOCATIONS: DataType = DataType {
    kind: Kind::List(&LOCATION),
    nullable: false,
    constraint: Constraint::All,
};

// 9.17.5: R M F, N. Both lists are fabric-scoped, with fabric-sensitive
// fields.
static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::DEVICE_DIRECTORY, "DeviceDirectory", &DEVICES, "M")
        .access(Some(Privilege::Manage), None)
        .fabric(false)
        .q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::LOCATION_DIRECTORY,
        "LocationDirectory",
        &LOCATIONS,
        "M",
    )
    .access(Some(Privilege::Manage), None)
    .fabric(false)
    .q(quality::NON_VOLATILE),
];

/// The cluster definition (9.17).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "EcosystemInformation",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &[],
    events: &[],
};

/// A location, as LocationDescriptorStruct holds it (Core 7.19.2.49).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocationDescriptor {
    /// LocationName, such as "Living Room"; at most 128 bytes.
    pub name: String,
    /// FloorNumber: the level, 0 the ground floor; `None` when unknown.
    pub floor: Option<i16>,
    /// AreaType: a tag of the Common Area namespace; `None` when unknown.
    pub area_type: Option<u8>,
}

/// One logical device of the Bridged Node (9.17.4.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EcosystemDevice {
    /// DeviceName, as the user named the device in the ecosystem; `None`
    /// leaves the field out.
    pub device_name: Option<String>,
    /// DeviceNameLastEdit in epoch-us; `None` has the node keep the time
    /// it last saw the name change (0 when it never did, or had no time).
    pub device_name_last_edit: Option<u64>,
    /// BridgedEndpoint: the endpoint of this node the device is on, when
    /// it is reachable through the bridge.
    pub bridged_endpoint: Option<u16>,
    /// OriginalEndpoint: its endpoint on the original device, when that is
    /// a Matter device.
    pub original_endpoint: Option<u16>,
    /// DeviceTypes: device type and revision, those of the Descriptor
    /// that goes with the entry. Left empty for a device on an endpoint
    /// of the node, the node fills in that endpoint's.
    pub device_types: Vec<(u32, u16)>,
    /// UniqueLocationIDs: the locations of [`EcosystemDirectory::locations`]
    /// the device is in.
    pub unique_location_ids: Vec<String>,
    /// UniqueLocationIDsLastEdit in epoch-us; `None` as for the name.
    pub unique_location_ids_last_edit: Option<u64>,
}

/// One location of the directory (9.17.4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcosystemLocation {
    /// UniqueLocationID. The ecosystem keeps it when a location is only
    /// renamed, and gives a device moved to another location that other
    /// location's ID (9.17.4.3).
    pub unique_location_id: String,
    /// LocationDescriptor.
    pub descriptor: LocationDescriptor,
    /// LocationDescriptorLastEdit in epoch-us; `None` as for the name.
    pub descriptor_last_edit: Option<u64>,
}

/// What one fabric is shown (9.17.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EcosystemDirectory {
    /// DeviceDirectory: empty when the information is not available.
    pub devices: Vec<EcosystemDevice>,
    /// LocationDirectory. Locations no device refers to are dropped.
    pub locations: Vec<EcosystemLocation>,
}

/// Why a directory cannot be shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryError {
    /// A string or list is longer than its constraint allows.
    TooLong,
    /// A device type revision is 0, a device type ID is not valid, or the
    /// device types of a device on an endpoint of the node are not those
    /// the endpoint lists.
    DeviceType,
    /// A BridgedEndpoint that is no endpoint of the node.
    Endpoint(u16),
    /// A device refers to a location the directory does not hold.
    UnknownLocation(String),
    /// Two locations share a UniqueLocationID.
    DuplicateLocation(String),
    /// No such fabric.
    Fabric,
    /// A device on this endpoint is given a DeviceName other than the
    /// NodeLabel the endpoint's Bridged Device Basic Information cluster
    /// shows: a name shown there must be the one shown here (Core 12.6.5).
    NameDiffers(u16),
}

/// A device type ID: a vendor prefix other than 0xFFFF and a suffix up to
/// 0xBFFF (Core 7.19.2.31).
fn valid_device_type(id: u32) -> bool {
    id >> 16 != 0xFFFF && id & 0xFFFF <= 0xBFFF
}

/// The node's endpoints and the device types each lists.
pub type Endpoints = BTreeMap<u16, Vec<(u32, u16)>>;

impl EcosystemDirectory {
    /// Gives a device on an endpoint of the node with no device types the
    /// ones that endpoint's Descriptor lists (9.17.4.2).
    pub fn fill_device_types(&mut self, endpoints: &Endpoints) {
        for d in &mut self.devices {
            if let (true, Some(t)) = (
                d.device_types.is_empty(),
                d.bridged_endpoint.and_then(|e| endpoints.get(&e)),
            ) {
                d.device_types = t.clone();
            }
        }
    }

    /// Checks the directory against the node's endpoints.
    pub fn check(&self, endpoints: &Endpoints) -> Result<(), DirectoryError> {
        let long = |s: &str, max: usize| s.len() > max;
        let mut ids = BTreeSet::new();
        for l in &self.locations {
            if long(&l.unique_location_id, MAX_ID) || long(&l.descriptor.name, MAX_LOCATION_NAME) {
                return Err(DirectoryError::TooLong);
            }
            if !ids.insert(l.unique_location_id.as_str()) {
                return Err(DirectoryError::DuplicateLocation(
                    l.unique_location_id.clone(),
                ));
            }
        }
        for d in &self.devices {
            if d.device_name.as_deref().is_some_and(|n| long(n, MAX_ID))
                || d.unique_location_ids.len() > MAX_ID
                || d.unique_location_ids.iter().any(|i| long(i, MAX_ID))
            {
                return Err(DirectoryError::TooLong);
            }
            if d.device_types
                .iter()
                .any(|&(t, r)| r == 0 || !valid_device_type(t))
            {
                return Err(DirectoryError::DeviceType);
            }
            if let Some(e) = d.bridged_endpoint {
                let Some(listed) = endpoints.get(&e) else {
                    return Err(DirectoryError::Endpoint(e));
                };
                // The same device types as the endpoint's Descriptor.
                let a: BTreeSet<_> = listed.iter().collect();
                let b: BTreeSet<_> = d.device_types.iter().collect();
                if a != b {
                    return Err(DirectoryError::DeviceType);
                }
            }
            if d.original_endpoint == Some(0xFFFF) {
                return Err(DirectoryError::Endpoint(0xFFFF));
            }
            if let Some(i) = d
                .unique_location_ids
                .iter()
                .find(|i| !ids.contains(i.as_str()))
            {
                return Err(DirectoryError::UnknownLocation(i.clone()));
            }
        }
        Ok(())
    }
}

/// A directory as kept: every edit time resolved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Kept {
    devices: Vec<EcosystemDevice>,
    locations: Vec<EcosystemLocation>,
}

fn ctx(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn u(v: impl Into<u64>) -> Value {
    Value::Unsigned(v.into())
}

fn descriptor_value(d: &LocationDescriptor) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Utf8(d.name.clone())),
        ctx(1, d.floor.map_or(Value::Null, |f| Value::Signed(f.into()))),
        ctx(2, d.area_type.map_or(Value::Null, u)),
    ])
}

fn device_value(d: &EcosystemDevice, fabric: u8) -> Value {
    let mut m = Vec::new();
    if let Some(n) = &d.device_name {
        m.push(ctx(0, Value::Utf8(n.clone())));
        m.push(ctx(1, u(d.device_name_last_edit.unwrap_or(0))));
    }
    if let Some(e) = d.bridged_endpoint {
        m.push(ctx(2, u(e)));
    }
    if let Some(e) = d.original_endpoint {
        m.push(ctx(3, u(e)));
    }
    m.push(ctx(
        4,
        Value::Array(
            d.device_types
                .iter()
                .map(|&(t, r)| {
                    Element::anonymous(Value::Structure(vec![ctx(0, u(t)), ctx(1, u(r))]))
                })
                .collect(),
        ),
    ));
    m.push(ctx(
        5,
        Value::Array(
            d.unique_location_ids
                .iter()
                .map(|i| Element::anonymous(Value::Utf8(i.clone())))
                .collect(),
        ),
    ));
    m.push(ctx(6, u(d.unique_location_ids_last_edit.unwrap_or(0))));
    m.push(Element::new(FABRIC_INDEX_TAG, u(fabric)));
    Value::Structure(m)
}

fn location_value(l: &EcosystemLocation, fabric: u8) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Utf8(l.unique_location_id.clone())),
        ctx(1, descriptor_value(&l.descriptor)),
        ctx(2, u(l.descriptor_last_edit.unwrap_or(0))),
        Element::new(FABRIC_INDEX_TAG, u(fabric)),
    ])
}

fn get(m: &[Element], n: u8) -> Option<&Value> {
    m.iter()
        .find(|e| e.tag == Tag::Context(n))
        .map(|e| &e.value)
}

fn num(m: &[Element], n: u8) -> Option<u64> {
    match get(m, n) {
        Some(Value::Unsigned(v)) => Some(*v),
        _ => None,
    }
}

fn text(m: &[Element], n: u8) -> Option<String> {
    match get(m, n) {
        Some(Value::Utf8(s)) => Some(s.clone()),
        _ => None,
    }
}

fn device_from(v: &Value) -> Option<EcosystemDevice> {
    let Value::Structure(m) = v else { return None };
    let types = match get(m, 4)? {
        Value::Array(a) => a
            .iter()
            .map(|e| match &e.value {
                Value::Structure(s) => Some((
                    u32::try_from(num(s, 0)?).ok()?,
                    u16::try_from(num(s, 1)?).ok()?,
                )),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    let ids = match get(m, 5)? {
        Value::Array(a) => a
            .iter()
            .map(|e| match &e.value {
                Value::Utf8(s) => Some(s.clone()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    let name = text(m, 0);
    Some(EcosystemDevice {
        device_name_last_edit: name.as_ref().map(|_| num(m, 1).unwrap_or(0)),
        device_name: name,
        bridged_endpoint: num(m, 2).and_then(|e| u16::try_from(e).ok()),
        original_endpoint: num(m, 3).and_then(|e| u16::try_from(e).ok()),
        device_types: types,
        unique_location_ids: ids,
        unique_location_ids_last_edit: Some(num(m, 6)?),
    })
}

fn location_from(v: &Value) -> Option<EcosystemLocation> {
    let Value::Structure(m) = v else { return None };
    let Some(Value::Structure(d)) = get(m, 1) else {
        return None;
    };
    Some(EcosystemLocation {
        unique_location_id: text(m, 0)?,
        descriptor: LocationDescriptor {
            name: text(d, 0)?,
            floor: match get(d, 1) {
                Some(Value::Signed(f)) => Some(i16::try_from(*f).ok()?),
                _ => None,
            },
            area_type: num(d, 2).and_then(|a| u8::try_from(a).ok()),
        },
        descriptor_last_edit: Some(num(m, 2)?),
    })
}

/// The server of one Bridged Node's cluster.
#[derive(Default)]
pub struct EcosystemInformation {
    by_fabric: BTreeMap<u8, Kept>,
}

/// The cluster for a Bridged Node endpoint, with nothing to show until
/// the application sets each fabric's directory.
pub fn cluster() -> Result<weft_im::engine::model::Cluster, ConfigError> {
    super::cluster(
        &DEF,
        &InstanceConfig::default(),
        EcosystemInformation::default(),
    )
}

/// The edit time to keep for a value: the application's, or else the one
/// kept while the value is unchanged, or else `now` (0 without a clock).
fn stamp(given: Option<u64>, same: Option<u64>, now: Option<u64>) -> u64 {
    given.or(same).or(now).unwrap_or(0)
}

impl EcosystemInformation {
    /// Sets what `fabric` is shown, checked already; `now_us` is UTC in
    /// epoch-us, when the node knows it. Returns the attributes that
    /// changed.
    pub fn set(&mut self, fabric: u8, dir: EcosystemDirectory, now_us: Option<u64>) -> Vec<u32> {
        let old = self.by_fabric.get(&fabric).cloned().unwrap_or_default();
        // 9.17.5.2: only locations some device is in.
        let used: BTreeSet<&str> = dir
            .devices
            .iter()
            .flat_map(|d| d.unique_location_ids.iter().map(String::as_str))
            .collect();
        let locations: Vec<EcosystemLocation> = dir
            .locations
            .iter()
            .filter(|l| used.contains(l.unique_location_id.as_str()))
            .map(|l| {
                let same = old
                    .locations
                    .iter()
                    .find(|o| {
                        o.unique_location_id == l.unique_location_id && o.descriptor == l.descriptor
                    })
                    .and_then(|o| o.descriptor_last_edit);
                EcosystemLocation {
                    descriptor_last_edit: Some(stamp(l.descriptor_last_edit, same, now_us)),
                    ..l.clone()
                }
            })
            .collect();
        // A device is the same one as before when it is at the same place
        // in the list, on the same endpoints.
        let devices: Vec<EcosystemDevice> = dir
            .devices
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let prior = old.devices.get(i).filter(|o| {
                    o.bridged_endpoint == d.bridged_endpoint
                        && o.original_endpoint == d.original_endpoint
                });
                let name_same = prior
                    .filter(|o| o.device_name == d.device_name)
                    .and_then(|o| o.device_name_last_edit);
                let ids_same = prior
                    .filter(|o| o.unique_location_ids == d.unique_location_ids)
                    .and_then(|o| o.unique_location_ids_last_edit);
                EcosystemDevice {
                    device_name_last_edit: d
                        .device_name
                        .as_ref()
                        .map(|_| stamp(d.device_name_last_edit, name_same, now_us)),
                    unique_location_ids_last_edit: Some(stamp(
                        d.unique_location_ids_last_edit,
                        ids_same,
                        now_us,
                    )),
                    ..d.clone()
                }
            })
            .collect();
        let new = Kept { devices, locations };
        let mut changed = Vec::new();
        if new.devices != old.devices {
            changed.push(attr::DEVICE_DIRECTORY);
        }
        if new.locations != old.locations {
            changed.push(attr::LOCATION_DIRECTORY);
        }
        if new.devices.is_empty() && new.locations.is_empty() {
            self.by_fabric.remove(&fabric);
        } else {
            self.by_fabric.insert(fabric, new);
        }
        changed
    }

    /// The device on `endpoint` has been given the name `name` (its
    /// NodeLabel): every fabric's entries for it show that name from now,
    /// edited at `now_us` (Core 12.6.5). Returns the attributes that
    /// changed.
    pub fn rename(&mut self, endpoint: u16, name: &str, now_us: Option<u64>) -> Vec<u32> {
        let mut changed = false;
        for k in self.by_fabric.values_mut() {
            for d in &mut k.devices {
                if d.bridged_endpoint == Some(endpoint) && d.device_name.as_deref() != Some(name) {
                    d.device_name = Some(name.to_owned());
                    d.device_name_last_edit = Some(stamp(None, None, now_us));
                    changed = true;
                }
            }
        }
        if changed {
            vec![attr::DEVICE_DIRECTORY]
        } else {
            Vec::new()
        }
    }

    /// What `fabric` is shown now, with the edit times the node keeps.
    pub fn directory(&self, fabric: u8) -> EcosystemDirectory {
        self.by_fabric
            .get(&fabric)
            .map(|k| EcosystemDirectory {
                devices: k.devices.clone(),
                locations: k.locations.clone(),
            })
            .unwrap_or_default()
    }
}

impl ClusterServer for EcosystemInformation {
    fn read(&self, _req: &Request<'_>, attribute: u32) -> Result<Value, Status> {
        let list = match attribute {
            attr::DEVICE_DIRECTORY => self
                .by_fabric
                .iter()
                .flat_map(|(&f, k)| k.devices.iter().map(move |d| device_value(d, f)))
                .collect::<Vec<_>>(),
            attr::LOCATION_DIRECTORY => self
                .by_fabric
                .iter()
                .flat_map(|(&f, k)| k.locations.iter().map(move |l| location_value(l, f)))
                .collect(),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        };
        Ok(Value::Array(
            list.into_iter().map(Element::anonymous).collect(),
        ))
    }

    fn remove_fabric(&mut self, fabric: u8) -> Vec<u32> {
        match self.by_fabric.remove(&fabric) {
            Some(k) => {
                let mut c = Vec::new();
                if !k.devices.is_empty() {
                    c.push(attr::DEVICE_DIRECTORY);
                }
                if !k.locations.is_empty() {
                    c.push(attr::LOCATION_DIRECTORY);
                }
                c
            }
            None => Vec::new(),
        }
    }

    fn save(&self) -> Option<Value> {
        // Saved even when empty, so that a cleared directory stays so.
        Some(Value::Array(
            self.by_fabric
                .iter()
                .map(|(&f, k)| {
                    Element::anonymous(Value::Structure(vec![
                        ctx(0, u(f)),
                        ctx(
                            1,
                            Value::Array(
                                k.devices
                                    .iter()
                                    .map(|d| Element::anonymous(device_value(d, f)))
                                    .collect(),
                            ),
                        ),
                        ctx(
                            2,
                            Value::Array(
                                k.locations
                                    .iter()
                                    .map(|l| Element::anonymous(location_value(l, f)))
                                    .collect(),
                            ),
                        ),
                    ]))
                })
                .collect(),
        ))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let Value::Array(fabrics) = saved else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        let bad = || Status::INVALID_DATA_TYPE;
        let mut by_fabric = BTreeMap::new();
        for e in fabrics {
            let Value::Structure(m) = &e.value else {
                return Err(bad());
            };
            let f = num(m, 0)
                .and_then(|f| u8::try_from(f).ok())
                .ok_or_else(bad)?;
            let list = |n: u8| match get(m, n) {
                Some(Value::Array(a)) => Ok(a.iter().map(|e| &e.value).collect::<Vec<_>>()),
                _ => Err(bad()),
            };
            let devices = list(1)?
                .into_iter()
                .map(device_from)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(bad)?;
            let locations = list(2)?
                .into_iter()
                .map(location_from)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(bad)?;
            by_fabric.insert(f, Kept { devices, locations });
        }
        self.by_fabric = by_fabric;
        Ok(())
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}
