//! Manufacturer-specific clusters and elements (Core 7.17, 7.21): what a
//! bridge knows of a thing beyond the standard clusters, described at
//! run time and served like any other cluster.
//!
//! A [`VendorCluster`] is a cluster of the manufacturer's own, its ID
//! carrying the manufacturer's code as prefix. A [`VendorExtension`] adds
//! the manufacturer's attributes, commands and events to a standard
//! cluster on the same endpoint. The node checks every identifier against
//! the ranges Core allows for manufacturer-specific elements
//! ([`VendorCluster::problems`], [`VendorExtension::problems`]) and
//! refuses a description that breaks one.
//!
//! The node keeps the attributes' values. A client's write changes the
//! value and reaches the application as [`super::Effect::Written`]; the
//! thing's own changes come back by
//! [`crate::runtime::Node::report_attribute`]. Every command comes to the
//! application as a [`super::DeviceCommand`], whether or not the device
//! follows its thing's reports: the application completes it with
//! [`crate::runtime::Node::complete_command`], or, for a command answered
//! by a response command, with
//! [`crate::runtime::Node::complete_command_response`] and the response's
//! fields. The thing's events come by
//! [`crate::runtime::Node::report_event`].
//!
//! The node holds a description's definitions for as long as it runs; a
//! description repeated (a bridged device that comes back) shares the
//! definitions made the first time.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

use weft_im::Status;
use weft_im::engine::model::{Invoked, WriteOp};
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, Direction, EventDef, FeatureDef,
    InstanceConfig, Privilege, Response, quality,
};
use weft_im::model::conformance::{Context, Value as CValue};
use weft_im::model::mei::{self, Source};
use weft_im::model::types::{
    Bit, Check, Constraint, DataType, EnumValue, FABRIC_INDEX_FIELD, Field, Kind, StructDef,
    validate_fields,
};
use weft_tlv::{Element, Tag, Value};

use super::scenes::{self, FieldSet, Pair};
use super::{Call, Out, Part, status};

/// The kind of a manufacturer-specific element's data (Core 7.19).
#[derive(Clone, Debug, PartialEq)]
pub enum VendorKind {
    /// bool.
    Bool,
    /// uintN, N = 8 × the bytes, 1 to 8.
    UInt(u8),
    /// intN, N = 8 × the bytes, 1 to 8.
    Int(u8),
    /// single.
    Single,
    /// double.
    Double,
    /// octstr.
    OctStr,
    /// string.
    String,
    /// enum8 (1 byte) or enum16 (2), with its values and their names.
    Enum {
        /// 1 or 2.
        bytes: u8,
        /// The defined values.
        values: Vec<(u16, String)>,
    },
    /// map8 to map64 (1, 2, 4 or 8 bytes), with its bits: lowest bit,
    /// width and name.
    Bitmap {
        /// 1, 2, 4 or 8.
        bytes: u8,
        /// The defined bits.
        bits: Vec<(u8, u8, String)>,
    },
    /// list[X].
    List(Box<VendorType>),
    /// A struct.
    Struct {
        /// Its name.
        name: String,
        /// Its fields; a fabric-scoped struct's FabricIndex is implicit.
        fields: Vec<VendorField>,
        /// Fabric-scoped.
        fabric_scoped: bool,
    },
}

/// A data type with its nullability and constraint.
#[derive(Clone, Debug, PartialEq)]
pub struct VendorType {
    /// The kind.
    pub kind: VendorKind,
    /// Nullable (X).
    pub nullable: bool,
    /// The value's constraint, or a string's or list's length.
    pub constraint: Constraint,
}

impl VendorType {
    /// The kind, not nullable, with no constraint.
    pub fn of(kind: VendorKind) -> Self {
        Self {
            kind,
            nullable: false,
            constraint: Constraint::All,
        }
    }

    /// Nullable.
    pub fn nullable(self) -> Self {
        Self {
            nullable: true,
            ..self
        }
    }

    /// With a constraint.
    pub fn constrained(self, constraint: Constraint) -> Self {
        Self { constraint, ..self }
    }
}

/// A field of a struct, command or event.
#[derive(Clone, Debug, PartialEq)]
pub struct VendorField {
    /// Field ID: scoped (prefix 0) or the manufacturer's, suffix 0x00 to
    /// 0xDF.
    pub id: u32,
    /// Name.
    pub name: String,
    /// Type.
    pub ty: VendorType,
    /// Optional (O) rather than mandatory (M).
    pub optional: bool,
    /// Fabric-sensitive (S), in a fabric-scoped struct.
    pub fabric_sensitive: bool,
}

impl VendorField {
    /// A mandatory field.
    pub fn new(id: u32, name: &str, ty: VendorType) -> Self {
        Self {
            id,
            name: name.into(),
            ty,
            optional: false,
            fabric_sensitive: false,
        }
    }

    /// Optional.
    pub fn optional(self) -> Self {
        Self {
            optional: true,
            ..self
        }
    }

    /// Fabric-sensitive.
    pub fn sensitive(self) -> Self {
        Self {
            fabric_sensitive: true,
            ..self
        }
    }
}

/// An attribute (Core 7.12).
#[derive(Clone, Debug, PartialEq)]
pub struct VendorAttribute {
    /// Attribute ID, suffix 0x0000 to 0x4FFF.
    pub id: u32,
    /// Name.
    pub name: String,
    /// Type.
    pub ty: VendorType,
    /// Read privilege; `None` for write-only.
    pub read: Option<Privilege>,
    /// Write privilege; `None` for read-only.
    pub write: Option<Privilege>,
    /// Qualities: C, F, N and Q of [`quality`]. A Changes Omitted
    /// attribute's changes are not reported; a Non-Volatile one's value
    /// is kept across restarts.
    pub quality: u16,
    /// Fabric-scoped list (F access).
    pub fabric_scoped: bool,
    /// Fabric-sensitive (S access).
    pub fabric_sensitive: bool,
    /// Writes need a Timed interaction (T access).
    pub timed: bool,
    /// The value until a write or report; the type's fallback when
    /// `None` (Core 7.18.4).
    pub value: Option<Value>,
}

impl VendorAttribute {
    /// Readable with View, not writable.
    pub fn read_only(id: u32, name: &str, ty: VendorType) -> Self {
        Self {
            id,
            name: name.into(),
            ty,
            read: Some(Privilege::View),
            write: None,
            quality: 0,
            fabric_scoped: false,
            fabric_sensitive: false,
            timed: false,
            value: None,
        }
    }

    /// Readable with View and writable with Operate.
    pub fn writable(id: u32, name: &str, ty: VendorType) -> Self {
        Self {
            write: Some(Privilege::Operate),
            ..Self::read_only(id, name, ty)
        }
    }

    /// With a starting value.
    pub fn value(self, v: Value) -> Self {
        Self {
            value: Some(v),
            ..self
        }
    }

    /// With qualities.
    pub fn quality(self, q: u16) -> Self {
        Self { quality: q, ..self }
    }

    /// With these privileges.
    pub fn access(self, read: Option<Privilege>, write: Option<Privilege>) -> Self {
        Self {
            read,
            write,
            ..self
        }
    }
}

/// A command a client sends (Core 7.11).
#[derive(Clone, Debug, PartialEq)]
pub struct VendorCommand {
    /// Command ID: scoped 0x00 to 0xDF, the manufacturer's 0x00 to 0xFF.
    pub id: u32,
    /// Name.
    pub name: String,
    /// Fields.
    pub fields: Vec<VendorField>,
    /// The response command's ID; `None` for a status.
    pub response: Option<u32>,
    /// Invoke privilege.
    pub privilege: Privilege,
    /// Needs an accessing fabric (F).
    pub fabric_scoped: bool,
    /// Needs a Timed Invoke (T).
    pub timed: bool,
    /// Large Message quality (L); the response, if any, must have it too.
    pub large: bool,
}

impl VendorCommand {
    /// A command with Operate privilege answered by a status.
    pub fn new(id: u32, name: &str, fields: Vec<VendorField>) -> Self {
        Self {
            id,
            name: name.into(),
            fields,
            response: None,
            privilege: Privilege::Operate,
            fabric_scoped: false,
            timed: false,
            large: false,
        }
    }

    /// Answered by response command `id`.
    pub fn answered_by(self, id: u32) -> Self {
        Self {
            response: Some(id),
            ..self
        }
    }
}

/// A response command the server sends (Core 7.11).
#[derive(Clone, Debug, PartialEq)]
pub struct VendorResponse {
    /// Command ID.
    pub id: u32,
    /// Name.
    pub name: String,
    /// Fields.
    pub fields: Vec<VendorField>,
    /// Large Message quality.
    pub large: bool,
}

impl VendorResponse {
    /// A response command.
    pub fn new(id: u32, name: &str, fields: Vec<VendorField>) -> Self {
        Self {
            id,
            name: name.into(),
            fields,
            large: false,
        }
    }
}

/// An event (Core 7.14).
#[derive(Clone, Debug, PartialEq)]
pub struct VendorEvent {
    /// Event ID, suffix 0x00 to 0xFF.
    pub id: u32,
    /// Name.
    pub name: String,
    /// Priority.
    pub priority: Priority,
    /// Read privilege.
    pub read: Privilege,
    /// Fabric-sensitive: the reported fields carry the FabricIndex (tag
    /// 0xFE) of the fabric it belongs to.
    pub fabric_sensitive: bool,
    /// Fields.
    pub fields: Vec<VendorField>,
}

impl VendorEvent {
    /// An event read with View.
    pub fn new(id: u32, name: &str, priority: Priority, fields: Vec<VendorField>) -> Self {
        Self {
            id,
            name: name.into(),
            priority,
            read: Privilege::View,
            fabric_sensitive: false,
            fields,
        }
    }
}

/// A feature of a manufacturer's cluster (Core 7.13.2).
#[derive(Clone, Debug, PartialEq)]
pub struct VendorFeature {
    /// Bit, 0 to 31.
    pub bit: u8,
    /// Short upper-case code.
    pub code: String,
    /// Name.
    pub name: String,
}

/// The elements a manufacturer adds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VendorElements {
    /// Attributes.
    pub attributes: Vec<VendorAttribute>,
    /// Commands clients send.
    pub commands: Vec<VendorCommand>,
    /// Response commands.
    pub responses: Vec<VendorResponse>,
    /// Events.
    pub events: Vec<VendorEvent>,
}

impl VendorElements {
    /// The same elements with no starting values: what their definitions
    /// depend on.
    fn without_values(&self) -> Self {
        let mut e = self.clone();
        for a in &mut e.attributes {
            a.value = None;
        }
        e
    }
}

/// A manufacturer's own cluster.
#[derive(Clone, Debug, PartialEq)]
pub struct VendorCluster {
    /// Cluster ID: the manufacturer code (or a test vendor's) as prefix,
    /// suffix 0xFC00 to 0xFFFE.
    pub id: u32,
    /// Name.
    pub name: String,
    /// ClusterRevision, at least 1.
    pub revision: u16,
    /// Features.
    pub features: Vec<VendorFeature>,
    /// FeatureMap: the features the instance supports.
    pub feature_map: u32,
    /// Its elements.
    pub elements: VendorElements,
}

impl VendorCluster {
    /// A cluster with no elements yet, revision 1.
    pub fn new(id: u32, name: &str) -> Self {
        Self {
            id,
            name: name.into(),
            revision: 1,
            features: Vec::new(),
            feature_map: 0,
            elements: VendorElements::default(),
        }
    }

    /// What breaks Core's rules, one line each; empty when nothing does.
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        match mei::source(self.id) {
            Some(Source::Manufacturer(_) | Source::TestVendor(_)) => {}
            _ => p.push(format!(
                "cluster {:#x} has no manufacturer code as prefix",
                self.id
            )),
        }
        if !(0xFC00..=0xFFFE).contains(&mei::suffix(self.id)) {
            p.push(format!(
                "cluster {:#x} is outside the manufacturer-specific range",
                self.id
            ));
        }
        if self.feature_map
            & !self
                .features
                .iter()
                .fold(0u32, |m, f| m | 1u32 << (f.bit & 31))
            != 0
        {
            p.push("FeatureMap has bits no feature defines".into());
        }
        element_problems(&self.elements, self.id >> 16, false, &mut p);
        if p.is_empty() {
            p.extend(self.def().check());
        }
        if p.is_empty() {
            let store = Store::new(self.def(), self.feature_map, &self.elements);
            p.extend(store.bad_values());
        }
        p
    }

    fn def(&self) -> &'static ClusterDef {
        // Starting values and the FeatureMap are not part of the
        // definition: a description that differs only in them shares it.
        let key = VendorCluster {
            feature_map: 0,
            elements: self.elements.without_values(),
            ..self.clone()
        };
        intern(format!("{key:?}"), || {
            let features: Vec<FeatureDef> = self
                .features
                .iter()
                .map(|f| FeatureDef {
                    bit: f.bit,
                    code: leak_str(&f.code),
                    name: leak_str(&f.name),
                    conformance: "O",
                })
                .collect();
            let (attributes, commands, events) = leak_elements(&self.elements);
            ClusterDef {
                id: self.id,
                name: leak_str(&self.name),
                revision: self.revision,
                classification: Classification::Application,
                quality: 0,
                features: features.leak(),
                attributes: attributes.leak(),
                commands: commands.leak(),
                events: events.leak(),
            }
        })
    }
}

/// A manufacturer's attributes, commands and events on a standard
/// cluster (Core 7.21.3).
#[derive(Clone, Debug, PartialEq)]
pub struct VendorExtension {
    /// The standard cluster extended.
    pub cluster: u32,
    /// The elements, each with a manufacturer code as prefix.
    pub elements: VendorElements,
}

impl VendorExtension {
    /// What breaks Core's rules, one line each; empty when nothing does.
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        // Core 7.21.3: only standard clusters take extensions.
        if mei::source(self.cluster) != Some(Source::StandardOrScoped)
            || mei::suffix(self.cluster) > 0x7FFF
        {
            p.push(format!(
                "cluster {:#x} is not a standard cluster",
                self.cluster
            ));
        }
        element_problems(&self.elements, 0, true, &mut p);
        p
    }
}

/// The ID rules of Core 7.21.2.2 and 7.21.3 for elements of a cluster
/// owned by `owner` (0 for a standard one); `extension` when every
/// element must carry a manufacturer code.
fn element_problems(e: &VendorElements, owner: u32, extension: bool, p: &mut Vec<String>) {
    // Fields of a manufacturer's own cluster are its own or scoped too
    // (Core 7.21.3: another manufacturer extends standard clusters only).
    let fields_owner = (!extension).then_some(owner);
    // An extension's elements carry a manufacturer code; a
    // manufacturer's own cluster holds scoped elements or its own.
    let prefix_ok = |id: u32| match mei::source(id) {
        None => false,
        Some(Source::StandardOrScoped) => !extension,
        Some(_) => extension || id >> 16 == owner,
    };
    let mut seen = std::collections::BTreeSet::new();
    for a in &e.attributes {
        if !prefix_ok(a.id) || mei::suffix(a.id) > 0x4FFF {
            p.push(format!("attribute {:#x}: ID not allowed", a.id));
        }
        if !seen.insert(a.id) {
            p.push(format!("attribute {:#x} repeated", a.id));
        }
        // Atomic writes belong to the clusters that define them; scenes
        // take a manufacturer's own cluster, not an extension.
        if a.quality & quality::ATOMIC != 0 || (extension && a.quality & quality::SCENE != 0) {
            p.push(format!("attribute {:#x}: quality not supported here", a.id));
        }
        type_problems(&a.ty, &a.name, fields_owner, p);
    }
    let mut seen = std::collections::BTreeSet::new();
    for c in &e.commands {
        // Scoped commands stop below the global range; a manufacturer's
        // use the whole byte.
        let max = if c.id >> 16 == 0 { 0xDF } else { 0xFF };
        if !prefix_ok(c.id) || mei::suffix(c.id) > max {
            p.push(format!("command {:#x}: ID not allowed", c.id));
        }
        if !seen.insert(c.id) {
            p.push(format!("command {:#x} repeated", c.id));
        }
        fields_problems(&c.fields, &c.name, fields_owner, p);
    }
    let mut seen = std::collections::BTreeSet::new();
    for r in &e.responses {
        let max = if r.id >> 16 == 0 { 0xDF } else { 0xFF };
        if !prefix_ok(r.id) || mei::suffix(r.id) > max {
            p.push(format!("response {:#x}: ID not allowed", r.id));
        }
        if !seen.insert(r.id) {
            p.push(format!("response {:#x} repeated", r.id));
        }
        fields_problems(&r.fields, &r.name, fields_owner, p);
    }
    for c in &e.commands {
        if let Some(r) = c.response {
            match e.responses.iter().find(|x| x.id == r) {
                None => p.push(format!("{} names a missing response {r:#x}", c.name)),
                Some(x) if x.large != c.large => {
                    p.push(format!("{} and its response differ in L", c.name))
                }
                _ => {}
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for v in &e.events {
        if !prefix_ok(v.id) || mei::suffix(v.id) > 0xFF {
            p.push(format!("event {:#x}: ID not allowed", v.id));
        }
        if !seen.insert(v.id) {
            p.push(format!("event {:#x} repeated", v.id));
        }
        fields_problems(&v.fields, &v.name, fields_owner, p);
    }
}

/// `cluster_owner`: the manufacturer code of the cluster the fields are
/// defined in, when only its own code (or none) may prefix them.
fn fields_problems(
    fields: &[VendorField],
    owner: &str,
    cluster_owner: Option<u32>,
    p: &mut Vec<String>,
) {
    let mut seen = std::collections::BTreeSet::new();
    for f in fields {
        // Field IDs: scoped or a manufacturer's, never in the global
        // range (FabricIndex is implicit).
        let foreign = cluster_owner.is_some_and(|o| f.id >> 16 != 0 && f.id >> 16 != o);
        if mei::source(f.id).is_none() || mei::suffix(f.id) > 0xDF || foreign {
            p.push(format!(
                "{owner}.{}: field ID {:#x} not allowed",
                f.name, f.id
            ));
        }
        if !seen.insert(f.id) {
            p.push(format!("{owner}.{}: field ID repeated", f.name));
        }
        type_problems(&f.ty, &f.name, cluster_owner, p);
    }
}

fn type_problems(t: &VendorType, name: &str, cluster_owner: Option<u32>, p: &mut Vec<String>) {
    match &t.kind {
        VendorKind::UInt(b) | VendorKind::Int(b) if !(1..=8).contains(b) => {
            p.push(format!("{name}: integer width {b}"))
        }
        VendorKind::Enum { bytes, .. } if !matches!(bytes, 1 | 2) => {
            p.push(format!("{name}: enum width {bytes}"))
        }
        VendorKind::Bitmap { bytes, bits } => {
            if !matches!(bytes, 1 | 2 | 4 | 8) {
                p.push(format!("{name}: bitmap width {bytes}"));
            }
            if bits
                .iter()
                .any(|(b, w, _)| *w == 0 || u32::from(*b) + u32::from(*w) > 8 * u32::from(*bytes))
            {
                p.push(format!("{name}: bit outside the bitmap"));
            }
        }
        VendorKind::List(e) => type_problems(e, name, cluster_owner, p),
        VendorKind::Struct {
            name: s, fields, ..
        } => fields_problems(fields, s, cluster_owner, p),
        _ => {}
    }
}

// ----- definitions held for the node's lifetime ----------------------------

fn leak_str(s: &str) -> &'static str {
    String::from(s).leak()
}

fn leak_type(t: &VendorType) -> &'static DataType {
    let kind = match &t.kind {
        VendorKind::Bool => Kind::Bool,
        VendorKind::UInt(b) => Kind::UInt(*b),
        VendorKind::Int(b) => Kind::Int(*b),
        VendorKind::Single => Kind::Single,
        VendorKind::Double => Kind::Double,
        VendorKind::OctStr => Kind::OctStr,
        VendorKind::String => Kind::String(None),
        VendorKind::Enum { bytes, values } => Kind::Enum {
            bytes: *bytes,
            values: values
                .iter()
                .map(|(v, n)| EnumValue {
                    value: *v,
                    name: leak_str(n),
                    conformance: "M",
                })
                .collect::<Vec<_>>()
                .leak(),
        },
        VendorKind::Bitmap { bytes, bits } => Kind::Bitmap {
            bytes: *bytes,
            bits: bits
                .iter()
                .map(|(b, w, n)| Bit {
                    bit: *b,
                    width: *w,
                    name: leak_str(n),
                    conformance: "M",
                })
                .collect::<Vec<_>>()
                .leak(),
        },
        VendorKind::List(e) => Kind::List(leak_type(e)),
        VendorKind::Struct {
            name,
            fields,
            fabric_scoped,
        } => Kind::Struct(Box::leak(Box::new(StructDef {
            name: leak_str(name),
            fields: leak_fields(fields),
            fabric_scoped: *fabric_scoped,
        }))),
    };
    Box::leak(Box::new(DataType {
        kind,
        nullable: t.nullable,
        constraint: t.constraint,
    }))
}

fn leak_fields(fields: &[VendorField]) -> &'static [Field] {
    fields
        .iter()
        .map(|f| Field {
            id: f.id,
            name: leak_str(&f.name),
            ty: leak_type(&f.ty),
            conformance: if f.optional { "O" } else { "M" },
            fabric_sensitive: f.fabric_sensitive,
        })
        .collect::<Vec<_>>()
        .leak()
}

fn leak_elements(e: &VendorElements) -> (Vec<AttributeDef>, Vec<CommandDef>, Vec<EventDef>) {
    let attributes = e
        .attributes
        .iter()
        .map(|a| AttributeDef {
            id: a.id,
            name: leak_str(&a.name),
            ty: leak_type(&a.ty),
            read: a.read,
            write: a.write,
            write_optional: false,
            quality: a.quality,
            fabric_scoped: a.fabric_scoped,
            fabric_sensitive: a.fabric_sensitive,
            timed: a.timed,
            conformance: "M",
        })
        .collect();
    let mut commands: Vec<CommandDef> = e
        .commands
        .iter()
        .map(|c| CommandDef {
            id: c.id,
            name: leak_str(&c.name),
            direction: Direction::ToServer,
            response: c.response.map_or(Response::Status, Response::Command),
            invoke: Some(c.privilege),
            fabric_scoped: c.fabric_scoped,
            timed: c.timed,
            large: c.large,
            fields: leak_fields(&c.fields),
            conformance: "M",
        })
        .collect();
    commands.extend(e.responses.iter().map(|r| CommandDef {
        id: r.id,
        name: leak_str(&r.name),
        direction: Direction::ToClient,
        response: Response::None,
        invoke: None,
        fabric_scoped: false,
        timed: false,
        large: r.large,
        fields: leak_fields(&r.fields),
        conformance: "M",
    }));
    let events = e
        .events
        .iter()
        .map(|v| EventDef {
            id: v.id,
            name: leak_str(&v.name),
            priority: v.priority,
            read: v.read,
            fabric_sensitive: v.fabric_sensitive,
            fields: leak_fields(&v.fields),
            conformance: "M",
        })
        .collect();
    (attributes, commands, events)
}

/// The definition made for a description, made once.
fn intern(key: String, make: impl FnOnce() -> ClusterDef) -> &'static ClusterDef {
    static DEFS: OnceLock<Mutex<HashMap<String, &'static ClusterDef>>> = OnceLock::new();
    let mut m = DEFS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    m.entry(key).or_insert_with(|| Box::leak(Box::new(make())))
}

/// A standard cluster's definition with extensions' elements added.
pub(crate) fn extended(base: &'static ClusterDef, ext: &[VendorExtension]) -> &'static ClusterDef {
    let key: Vec<VendorElements> = ext.iter().map(|x| x.elements.without_values()).collect();
    intern(format!("{:#x} {key:?}", base.id), || {
        let mut attributes = base.attributes.to_vec();
        let mut commands = base.commands.to_vec();
        let mut events = base.events.to_vec();
        for x in ext {
            let (a, c, e) = leak_elements(&x.elements);
            attributes.extend(a);
            commands.extend(c);
            events.extend(e);
        }
        ClusterDef {
            attributes: attributes.leak(),
            commands: commands.leak(),
            events: events.leak(),
            ..*base
        }
    })
}

// ----- serving the elements -------------------------------------------------

/// Conformance context for checking values: every element of a vendor
/// description is there, and its features are as configured.
struct Ctx<'a> {
    def: &'a ClusterDef,
    features: u32,
}

impl Context for Ctx<'_> {
    fn feature(&self, name: &str) -> Option<bool> {
        self.def
            .features
            .iter()
            .find(|f| f.code == name)
            .map(|f| self.features >> f.bit & 1 == 1)
    }
    fn element(&self, _name: &str) -> bool {
        true
    }
    fn value(&self, _name: &str) -> Option<CValue> {
        None
    }
    fn revision(&self) -> u16 {
        self.def.revision
    }
}

/// The values and behaviour of a set of manufacturer-specific elements on
/// one cluster.
#[derive(Clone)]
pub(crate) struct Store {
    cluster: u32,
    def: &'static ClusterDef,
    features: u32,
    attributes: Vec<&'static AttributeDef>,
    commands: Vec<u32>,
    events: Vec<&'static EventDef>,
    values: BTreeMap<u32, Value>,
}

impl Store {
    fn new(def: &'static ClusterDef, features: u32, e: &VendorElements) -> Self {
        let mut values = BTreeMap::new();
        let mut attributes = Vec::new();
        for a in &e.attributes {
            if let Some(d) = def.attributes.iter().find(|d| d.id == a.id) {
                values.insert(a.id, a.value.clone().unwrap_or_else(|| d.ty.fallback()));
                attributes.push(d);
            }
        }
        Self {
            cluster: def.id,
            def,
            features,
            attributes,
            commands: e.commands.iter().map(|c| c.id).collect(),
            events: def
                .events
                .iter()
                .filter(|d| e.events.iter().any(|v| v.id == d.id))
                .collect(),
            values,
        }
    }

    /// For extensions on a standard cluster, once its definition is
    /// known.
    pub(crate) fn for_extensions(def: &'static ClusterDef, ext: &[VendorExtension]) -> Self {
        let mut all = VendorElements::default();
        for x in ext {
            all.attributes.extend(x.elements.attributes.iter().cloned());
            all.commands.extend(x.elements.commands.iter().cloned());
            all.events.extend(x.elements.events.iter().cloned());
        }
        Self::new(def, 0, &all)
    }

    fn valid(&self, ty: &DataType, v: &Value) -> bool {
        let ctx = Ctx {
            def: self.def,
            features: self.features,
        };
        ty.validate(v, &Check { ctx: &ctx }).is_ok()
    }

    /// The attributes whose starting value, given or the type's
    /// fallback, is not a value of their type (Core 7.18.4: the value an
    /// attribute starts with is within its constraint).
    pub(crate) fn bad_values(&self) -> Vec<String> {
        self.attributes
            .iter()
            .filter(|a| !self.values.get(&a.id).is_some_and(|v| self.valid(a.ty, v)))
            .map(|a| format!("attribute {:#x}: starting value not of its type", a.id))
            .collect()
    }

    fn attribute(&self, id: u32) -> Option<&'static AttributeDef> {
        self.attributes.iter().copied().find(|a| a.id == id)
    }

    pub(crate) fn has_attribute(&self, id: u32) -> bool {
        self.attribute(id).is_some()
    }

    pub(crate) fn has_command(&self, id: u32) -> bool {
        self.commands.contains(&id)
    }

    pub(crate) fn has_event(&self, id: u32) -> bool {
        self.events.iter().any(|e| e.id == id)
    }

    pub(crate) fn read(&self, id: u32) -> Result<Value, Status> {
        self.values
            .get(&id)
            .cloned()
            .ok_or(Status::UNSUPPORTED_ATTRIBUTE)
    }

    fn changed(&self, a: &AttributeDef, out: &mut Out) {
        if a.has(quality::NON_VOLATILE) {
            out.persist = true;
        }
        // Core 7.7.1: a Changes Omitted attribute's changes go unreported.
        if !a.has(quality::CHANGES_OMITTED) {
            out.changed.push((self.cluster, a.id));
        }
    }

    /// A client's write; the engine has checked the value's type and
    /// access.
    pub(crate) fn write(
        &mut self,
        id: u32,
        op: WriteOp,
        fabric: Option<u8>,
        out: &mut Out,
    ) -> Result<Value, Status> {
        let a = self.attribute(id).ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
        if a.write.is_none() {
            return Err(Status::UNSUPPORTED_WRITE);
        }
        let current = self.values.get(&id).cloned().unwrap_or(Value::Null);
        let new = match (op, current) {
            // A fabric-scoped list: the writer's entries go, the others
            // stay.
            (WriteOp::Replace(Value::Array(entries)), Value::Array(mut old)) if a.fabric_scoped => {
                old.retain(|e| entry_fabric(&e.value) != fabric);
                old.extend(entries);
                Value::Array(old)
            }
            (WriteOp::Replace(v), _) => v,
            (WriteOp::Append(e), Value::Array(mut old)) => {
                old.push(Element::anonymous(e));
                Value::Array(old)
            }
            (WriteOp::Append(_), _) => return Err(Status::UNSUPPORTED_WRITE),
        };
        if !self.valid(a.ty, &new) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        self.values.insert(id, new.clone());
        self.changed(a, out);
        Ok(new)
    }

    /// A fabric left: its entries in fabric-scoped lists go with it
    /// (Core 7.5.3, 11.18.6.12).
    pub(crate) fn remove_fabric(&mut self, fabric: u8, out: &mut Out) {
        for a in self.attributes.clone() {
            if !a.fabric_scoped {
                continue;
            }
            let Some(Value::Array(list)) = self.values.get_mut(&a.id) else {
                continue;
            };
            let before = list.len();
            list.retain(|e| entry_fabric(&e.value) != Some(fabric));
            if list.len() != before {
                self.changed(a, out);
            }
        }
    }

    /// The thing's own value.
    pub(crate) fn report(&mut self, id: u32, value: &Value, out: &mut Out) -> Result<(), Status> {
        let a = self.attribute(id).ok_or(Status::UNSUPPORTED_ATTRIBUTE)?;
        // Core 7.7.2: a Fixed value does not change.
        if a.has(quality::FIXED) {
            return Err(Status::UNSUPPORTED_WRITE);
        }
        if !self.valid(a.ty, value) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if self.values.get(&id) != Some(value) {
            self.values.insert(id, value.clone());
            self.changed(a, out);
        }
        Ok(())
    }

    /// A command, for the thing to carry out: its answer as the node
    /// would send it, which waits for the application.
    pub(crate) fn invoke(&self, id: u32) -> Invoked {
        let Some(c) = self.def.request(id) else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        match c.response {
            Response::Command(r) => {
                let fields = self.def.response(r).map_or(&[][..], |d| d.fields);
                let v = Value::Structure(
                    fields
                        .iter()
                        .filter(|f| f.conformance == "M")
                        .filter_map(|f| Some(Element::new(mei::field_tag(f.id)?, f.ty.fallback())))
                        .collect(),
                );
                Invoked::Response(r, v)
            }
            _ => status(Status::SUCCESS),
        }
    }

    /// An event the thing reported.
    pub(crate) fn occurred(&self, id: u32, fields: &Value, out: &mut Out) -> Result<(), Status> {
        let e = self
            .events
            .iter()
            .find(|e| e.id == id)
            .ok_or(Status::UNSUPPORTED_EVENT)?;
        let Value::Structure(m) = fields else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        let fabric_tag = Tag::Context(FABRIC_INDEX_FIELD as u8);
        let fabric = m.iter().find(|x| x.tag == fabric_tag);
        // A fabric-sensitive event names its fabric (Core 7.14.4); no
        // other does.
        match (e.fabric_sensitive, fabric.map(|x| &x.value)) {
            (true, Some(Value::Unsigned(1..=254))) | (false, None) => {}
            _ => return Err(Status::CONSTRAINT_ERROR),
        }
        let ctx = Ctx {
            def: self.def,
            features: self.features,
        };
        let plain = Value::Structure(m.iter().filter(|x| x.tag != fabric_tag).cloned().collect());
        validate_fields(e.fields, &plain, &Check { ctx: &ctx })
            .map_err(|_| Status::CONSTRAINT_ERROR)?;
        out.events
            .push((self.cluster, id, e.priority, fields.clone()));
        Ok(())
    }

    /// The scene attributes as they stand (App 1.4.7.3).
    fn scene_capture(&self) -> Option<FieldSet> {
        let pairs: Vec<Pair> = self
            .attributes
            .iter()
            .filter(|a| a.has(quality::SCENE))
            .filter_map(|a| {
                let (tag, _, _) = scenes::field_for(a.ty)?;
                let value = match self.values.get(&a.id)? {
                    Value::Bool(b) => i128::from(*b),
                    Value::Unsigned(n) => i128::from(*n),
                    Value::Signed(n) => i128::from(*n),
                    // Null is the end of the range the type gives up.
                    Value::Null => match a.ty.kind {
                        Kind::Int(b) => -(1i128 << (8 * b - 1)),
                        Kind::Bool => 0xFF,
                        Kind::UInt(b)
                        | Kind::Enum { bytes: b, .. }
                        | Kind::Bitmap { bytes: b, .. } => (1i128 << (8 * b)) - 1,
                        _ => return None,
                    },
                    _ => return None,
                };
                Some(Pair {
                    attr: a.id,
                    tag,
                    value,
                })
            })
            .collect();
        (!pairs.is_empty()).then_some(FieldSet {
            cluster: self.cluster,
            pairs,
        })
    }

    /// A scene recalled: each scene attribute takes the scene's value,
    /// brought within its type (App 1.4.7.3.2), and the thing hears of it.
    fn scene_apply(&mut self, set: &FieldSet, out: &mut Out) {
        for p in &set.pairs {
            let Some(a) = self.attribute(p.attr).filter(|a| a.has(quality::SCENE)) else {
                continue;
            };
            let v = match (scenes::coerce(a.ty, p.value), a.ty.kind) {
                (None, _) if a.ty.nullable => Value::Null,
                (None, _) => continue,
                (Some(x), Kind::Bool) => Value::Bool(x == 1),
                (Some(x), Kind::Int(_)) => Value::Signed(x as i64),
                (Some(x), _) => Value::Unsigned(x as u64),
            };
            if !self.valid(a.ty, &v) || self.values.get(&a.id) == Some(&v) {
                continue;
            }
            self.values.insert(a.id, v.clone());
            self.changed(a, out);
            out.effects.push(super::Effect::Written {
                cluster: self.cluster,
                attribute: a.id,
                value: v,
            });
        }
    }

    pub(crate) fn save(&self) -> Option<Value> {
        let kept: Vec<Element> = self
            .attributes
            .iter()
            .filter(|a| a.has(quality::NON_VOLATILE))
            .filter_map(|a| {
                let v = self.values.get(&a.id)?.clone();
                Some(Element::anonymous(Value::Structure(vec![
                    super::ctx(0, Value::Unsigned(a.id.into())),
                    super::ctx(1, v),
                ])))
            })
            .collect();
        (!kept.is_empty()).then_some(Value::Array(kept))
    }

    pub(crate) fn restore(&mut self, saved: &Value) {
        let Value::Array(list) = saved else { return };
        for e in list {
            let (Some(id), Some(v)) = (
                super::member(&e.value, 0).and_then(super::uint),
                super::member(&e.value, 1),
            ) else {
                continue;
            };
            let Ok(id) = u32::try_from(id) else { continue };
            if let Some(a) = self.attribute(id)
                && a.has(quality::NON_VOLATILE)
                && self.valid(a.ty, v)
            {
                self.values.insert(id, v.clone());
            }
        }
    }
}

fn entry_fabric(v: &Value) -> Option<u8> {
    match super::member(v, FABRIC_INDEX_FIELD as u8) {
        Some(Value::Unsigned(f)) => u8::try_from(*f).ok(),
        _ => None,
    }
}

/// A manufacturer's own cluster on an endpoint.
#[derive(Clone)]
pub(crate) struct VendorPart {
    feature_map: u32,
    store: Store,
}

impl VendorPart {
    /// The cluster, or `None` when its description breaks a rule.
    pub(crate) fn new(c: &VendorCluster) -> Option<Self> {
        if !c.problems().is_empty() {
            return None;
        }
        let def = c.def();
        Some(Self {
            feature_map: c.feature_map,
            store: Store::new(def, c.feature_map, &c.elements),
        })
    }
}

impl Part for VendorPart {
    fn def(&self) -> &'static ClusterDef {
        self.store.def
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.feature_map,
            ..Default::default()
        }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        self.store.read(attribute)
    }

    fn write_op(
        &mut self,
        attribute: u32,
        op: WriteOp,
        fabric: Option<u8>,
        _now: u64,
        out: &mut Out,
    ) -> Result<Value, Status> {
        self.store.write(attribute, op, fabric, out)
    }

    fn invoke(&mut self, command: u32, _fields: &Value, _call: &Call, _out: &mut Out) -> Invoked {
        self.store.invoke(command)
    }

    fn defers(&self) -> bool {
        true
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        self.store.report(attribute, value, out)
    }

    fn occurred(
        &mut self,
        event: u32,
        fields: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        self.store.occurred(event, fields, out)
    }

    fn scene_capture(&self) -> Option<FieldSet> {
        self.store.scene_capture()
    }

    fn scene_apply(&mut self, set: &FieldSet, out: &mut Out) {
        self.store.scene_apply(set, out);
    }

    fn remove_fabric(&mut self, fabric: u8, out: &mut Out) {
        self.store.remove_fabric(fabric, out);
    }

    fn save(&self) -> Option<Value> {
        self.store.save()
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        self.store.restore(saved);
        Ok(())
    }
}
