//! Cluster definitions (7.10 to 7.14) and cluster instances with their
//! global attributes (7.13).

use std::collections::{BTreeMap, BTreeSet};

use super::conformance::{Choice, Conformance, Context, Status, Value as CValue};
use super::mei::{self, IdKind};
use super::types::{Constraint, DataType, FABRIC_INDEX_FIELD, Field, Kind, StructDef};
use crate::ib::Priority;

/// Access privileges (6.6.2.3; 7.6.6 to 7.6.9), ordered by inclusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Privilege {
    /// View (1).
    View = 1,
    /// ProxyView (2).
    ProxyView = 2,
    /// Operate (3).
    Operate = 3,
    /// Manage (4).
    Manage = 4,
    /// Administer (5).
    Administer = 5,
}

impl Privilege {
    /// The privilege with this AccessControlEntryPrivilegeEnum value.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::View,
            2 => Self::ProxyView,
            3 => Self::Operate,
            4 => Self::Manage,
            5 => Self::Administer,
            _ => return None,
        })
    }
}

/// Qualities of elements (7.7), as bits.
pub mod quality {
    /// C: Changes Omitted.
    pub const CHANGES_OMITTED: u16 = 1 << 0;
    /// F: Fixed.
    pub const FIXED: u16 = 1 << 1;
    /// I: Singleton (cluster).
    pub const SINGLETON: u16 = 1 << 2;
    /// K: Diagnostics (cluster).
    pub const DIAGNOSTICS: u16 = 1 << 3;
    /// L: Large Message (command).
    pub const LARGE_MESSAGE: u16 = 1 << 4;
    /// N: Non-Volatile.
    pub const NON_VOLATILE: u16 = 1 << 5;
    /// Q: Quieter Reporting.
    pub const QUIETER_REPORTING: u16 = 1 << 6;
    /// S: Scene.
    pub const SCENE: u16 = 1 << 7;
    /// T: Atomic.
    pub const ATOMIC: u16 = 1 << 8;
}

/// An attribute definition (7.12).
#[derive(Clone, Copy, Debug)]
pub struct AttributeDef {
    /// Attribute ID.
    pub id: u32,
    /// Name.
    pub name: &'static str,
    /// Data type, with nullability and constraint.
    pub ty: &'static DataType,
    /// Privilege for Read access; `None` if not readable.
    pub read: Option<Privilege>,
    /// Privilege for Write access; `None` if not writable.
    pub write: Option<Privilege>,
    /// Writable only optionally (R[W]); an instance decides.
    pub write_optional: bool,
    /// Qualities (see [`quality`]).
    pub quality: u16,
    /// Fabric-scoped (F access): a fabric-scoped list.
    pub fabric_scoped: bool,
    /// Fabric-sensitive (S access): always read fabric-filtered.
    pub fabric_sensitive: bool,
    /// Timed (T access): writes need a Timed Write.
    pub timed: bool,
    /// Conformance text.
    pub conformance: &'static str,
}

impl AttributeDef {
    /// A read-only attribute with default access (R V).
    pub const fn ro(
        id: u32,
        name: &'static str,
        ty: &'static DataType,
        conformance: &'static str,
    ) -> Self {
        Self {
            id,
            name,
            ty,
            read: Some(Privilege::View),
            write: None,
            write_optional: false,
            quality: 0,
            fabric_scoped: false,
            fabric_sensitive: false,
            timed: false,
            conformance,
        }
    }

    /// A read-write attribute with default access (RW VO).
    pub const fn rw(
        id: u32,
        name: &'static str,
        ty: &'static DataType,
        conformance: &'static str,
    ) -> Self {
        Self {
            write: Some(Privilege::Operate),
            ..Self::ro(id, name, ty, conformance)
        }
    }

    /// With qualities.
    pub const fn q(self, quality: u16) -> Self {
        Self { quality, ..self }
    }

    /// With read and write privileges.
    pub const fn access(self, read: Option<Privilege>, write: Option<Privilege>) -> Self {
        Self {
            read,
            write,
            ..self
        }
    }

    /// Fabric-scoped, optionally fabric-sensitive.
    pub const fn fabric(self, sensitive: bool) -> Self {
        Self {
            fabric_scoped: true,
            fabric_sensitive: sensitive,
            ..self
        }
    }

    /// Timed writes only.
    pub const fn timed(self) -> Self {
        Self {
            timed: true,
            ..self
        }
    }

    /// Whether the attribute has a quality.
    pub fn has(&self, q: u16) -> bool {
        self.quality & q != 0
    }
}

/// The direction of a command (7.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// client ⇒ server: a request.
    ToServer,
    /// client ⇐ server: a response or server-generated command.
    ToClient,
}

/// The Response column of a command (7.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    /// N: no response.
    None,
    /// Y: status only.
    Status,
    /// The ID of the response command.
    Command(u32),
}

/// A command definition (7.11).
#[derive(Clone, Copy, Debug)]
pub struct CommandDef {
    /// Command ID.
    pub id: u32,
    /// Name.
    pub name: &'static str,
    /// Direction.
    pub direction: Direction,
    /// Response.
    pub response: Response,
    /// Invoke privilege of a request; response commands define none
    /// (CORE-7.11-004).
    pub invoke: Option<Privilege>,
    /// Fabric-scoped (F): needs an accessing fabric.
    pub fabric_scoped: bool,
    /// Timed (T): needs a Timed Invoke.
    pub timed: bool,
    /// Large Message quality (L).
    pub large: bool,
    /// Fields.
    pub fields: &'static [Field],
    /// Conformance text.
    pub conformance: &'static str,
}

impl CommandDef {
    /// A request with default privilege (O) answered by `response`.
    pub const fn request(
        id: u32,
        name: &'static str,
        response: Response,
        fields: &'static [Field],
        conformance: &'static str,
    ) -> Self {
        Self {
            id,
            name,
            direction: Direction::ToServer,
            response,
            invoke: Some(Privilege::Operate),
            fabric_scoped: false,
            timed: false,
            large: false,
            fields,
            conformance,
        }
    }

    /// A response (server to client) command.
    pub const fn response(
        id: u32,
        name: &'static str,
        fields: &'static [Field],
        conformance: &'static str,
    ) -> Self {
        Self {
            id,
            name,
            direction: Direction::ToClient,
            response: Response::None,
            invoke: None,
            fabric_scoped: false,
            timed: false,
            large: false,
            fields,
            conformance,
        }
    }

    /// With an invoke privilege.
    pub const fn privilege(self, p: Privilege) -> Self {
        Self {
            invoke: Some(p),
            ..self
        }
    }

    /// Fabric-scoped.
    pub const fn fabric(self) -> Self {
        Self {
            fabric_scoped: true,
            ..self
        }
    }

    /// Timed.
    pub const fn timed(self) -> Self {
        Self {
            timed: true,
            ..self
        }
    }

    /// Large Message quality.
    pub const fn large(self) -> Self {
        Self {
            large: true,
            ..self
        }
    }
}

/// An event definition (7.14).
#[derive(Clone, Copy, Debug)]
pub struct EventDef {
    /// Event ID.
    pub id: u32,
    /// Name.
    pub name: &'static str,
    /// Defined priority.
    pub priority: Priority,
    /// Read privilege (default View).
    pub read: Privilege,
    /// Fabric-sensitive (S).
    pub fabric_sensitive: bool,
    /// Fields.
    pub fields: &'static [Field],
    /// Conformance text.
    pub conformance: &'static str,
}

/// A feature of a cluster (7.13.2).
#[derive(Clone, Copy, Debug)]
pub struct FeatureDef {
    /// Bit in the FeatureMap.
    pub bit: u8,
    /// Short capitalised code used in conformance.
    pub code: &'static str,
    /// Name.
    pub name: &'static str,
    /// Conformance; blank is optional (7.3.16).
    pub conformance: &'static str,
}

/// Utility or application cluster (7.10.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    /// Utility.
    Utility,
    /// Application.
    Application,
}

/// A cluster definition (7.10).
#[derive(Clone, Copy, Debug)]
pub struct ClusterDef {
    /// Cluster ID.
    pub id: u32,
    /// Name.
    pub name: &'static str,
    /// ClusterRevision: the highest revision in its history (7.13.1).
    pub revision: u16,
    /// Classification.
    pub classification: Classification,
    /// Cluster qualities (I, K).
    pub quality: u16,
    /// Features.
    pub features: &'static [FeatureDef],
    /// Attributes, without the global ones.
    pub attributes: &'static [AttributeDef],
    /// Commands.
    pub commands: &'static [CommandDef],
    /// Events.
    pub events: &'static [EventDef],
}

/// Global attribute IDs (Table 95).
pub mod global {
    /// ClusterRevision.
    pub const CLUSTER_REVISION: u32 = 0xFFFD;
    /// FeatureMap.
    pub const FEATURE_MAP: u32 = 0xFFFC;
    /// AttributeList.
    pub const ATTRIBUTE_LIST: u32 = 0xFFFB;
    /// EventList (deprecated, D).
    pub const EVENT_LIST: u32 = 0xFFFA;
    /// AcceptedCommandList.
    pub const ACCEPTED_COMMAND_LIST: u32 = 0xFFF9;
    /// GeneratedCommandList.
    pub const GENERATED_COMMAND_LIST: u32 = 0xFFF8;
    /// The global attributes every instance supports, in ID order.
    pub const ALL: [u32; 5] = [
        GENERATED_COMMAND_LIST,
        ACCEPTED_COMMAND_LIST,
        ATTRIBUTE_LIST,
        FEATURE_MAP,
        CLUSTER_REVISION,
    ];
}

/// The global attribute definitions (Table 95): all F, R V, mandatory.
pub mod global_defs {
    use super::super::types::{Constraint, DataType, Kind, t};
    use super::{AttributeDef, global, quality};

    static U16_MIN1: DataType = t::UINT16.constrained(Constraint::Min(1));
    static MAP32: DataType = DataType {
        kind: Kind::UInt(4),
        nullable: false,
        constraint: Constraint::All,
    };
    static ATTR_ID: DataType = t::ATTRIB_ID;
    static CMD_ID: DataType = t::COMMAND_ID;
    static ATTR_LIST: DataType = DataType {
        kind: Kind::List(&ATTR_ID),
        nullable: false,
        constraint: Constraint::All,
    };
    static CMD_LIST: DataType = DataType {
        kind: Kind::List(&CMD_ID),
        nullable: false,
        constraint: Constraint::All,
    };

    /// ClusterRevision.
    pub static CLUSTER_REVISION: AttributeDef =
        AttributeDef::ro(global::CLUSTER_REVISION, "ClusterRevision", &U16_MIN1, "M")
            .q(quality::FIXED);
    /// FeatureMap.
    pub static FEATURE_MAP: AttributeDef =
        AttributeDef::ro(global::FEATURE_MAP, "FeatureMap", &MAP32, "M").q(quality::FIXED);
    /// AttributeList.
    pub static ATTRIBUTE_LIST: AttributeDef =
        AttributeDef::ro(global::ATTRIBUTE_LIST, "AttributeList", &ATTR_LIST, "M")
            .q(quality::FIXED);
    /// AcceptedCommandList.
    pub static ACCEPTED_COMMAND_LIST: AttributeDef = AttributeDef::ro(
        global::ACCEPTED_COMMAND_LIST,
        "AcceptedCommandList",
        &CMD_LIST,
        "M",
    )
    .q(quality::FIXED);
    /// GeneratedCommandList.
    pub static GENERATED_COMMAND_LIST: AttributeDef = AttributeDef::ro(
        global::GENERATED_COMMAND_LIST,
        "GeneratedCommandList",
        &CMD_LIST,
        "M",
    )
    .q(quality::FIXED);

    /// The definition of a global attribute.
    pub fn get(id: u32) -> Option<&'static AttributeDef> {
        Some(match id {
            global::CLUSTER_REVISION => &CLUSTER_REVISION,
            global::FEATURE_MAP => &FEATURE_MAP,
            global::ATTRIBUTE_LIST => &ATTRIBUTE_LIST,
            global::ACCEPTED_COMMAND_LIST => &ACCEPTED_COMMAND_LIST,
            global::GENERATED_COMMAND_LIST => &GENERATED_COMMAND_LIST,
            _ => return None,
        })
    }
}

impl ClusterDef {
    /// An attribute definition, global ones included.
    pub fn attribute(&self, id: u32) -> Option<&'static AttributeDef> {
        let attributes: &'static [AttributeDef] = self.attributes;
        global_defs::get(id).or_else(|| attributes.iter().find(|a| a.id == id))
    }

    /// A command definition.
    pub fn command(&self, id: u32) -> Option<&CommandDef> {
        self.commands.iter().find(|c| c.id == id)
    }

    /// A request (client to server) command definition. Requests and
    /// responses number their IDs apart, so one ID may name both.
    pub fn request(&self, id: u32) -> Option<&CommandDef> {
        self.commands
            .iter()
            .find(|c| c.id == id && c.direction == Direction::ToServer)
    }

    /// A response (server to client) command definition.
    pub fn response(&self, id: u32) -> Option<&CommandDef> {
        self.commands
            .iter()
            .find(|c| c.id == id && c.direction == Direction::ToClient)
    }

    /// An event definition.
    pub fn event(&self, id: u32) -> Option<&EventDef> {
        self.events.iter().find(|e| e.id == id)
    }

    /// Checks the definition against the rules of chapter 7 that a
    /// transcription can break. Returns one line per problem.
    pub fn check(&self) -> Vec<String> {
        let mut p = Vec::new();
        let mut err = |s: String| p.push(format!("{}: {s}", self.name));
        if !mei::valid(IdKind::Cluster, self.id) {
            err(format!("cluster ID {:#x} is not a valid MEI", self.id));
        }
        // CORE-7.13.1-002: revisions start at 1.
        if self.revision == 0 {
            err("ClusterRevision is at least 1".into());
        }
        let mut conformances: Vec<(&'static str, &'static str, &'static str)> = Vec::new();
        let mut seen = BTreeSet::new();
        for f in self.features {
            if f.bit >= 32 || !seen.insert(f.bit) {
                err(format!("feature bit {} invalid or repeated", f.bit));
            }
            if f.code.is_empty()
                || !f
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                err(format!(
                    "feature code {:?} is not a short capitalised code",
                    f.code
                ));
            }
            conformances.push(("feature", f.code, f.conformance));
        }
        let mut seen = BTreeSet::new();
        for a in self.attributes {
            if !seen.insert(a.id) || global_defs::get(a.id).is_some() {
                err(format!("attribute {:#x} repeated", a.id));
            }
            if !mei::valid(IdKind::Attribute, a.id) {
                err(format!("attribute ID {:#x} invalid", a.id));
            }
            check_attribute(a, &mut err);
            check_type(a.ty, a.name, false, &mut err);
            conformances.push(("attribute", a.name, a.conformance));
        }
        let mut seen = BTreeSet::new();
        for c in self.commands {
            if !seen.insert((c.id, c.direction == Direction::ToServer)) {
                err(format!("command {:#x} repeated", c.id));
            }
            if !mei::valid(IdKind::Command, c.id) {
                err(format!("command ID {:#x} invalid", c.id));
            }
            match c.direction {
                // CORE-7.6.3-002: requests define an invoke privilege.
                Direction::ToServer if c.invoke.is_none() => {
                    err(format!("{} lacks an invoke privilege", c.name))
                }
                // CORE-7.11-004: responses define none.
                Direction::ToClient if c.invoke.is_some() => {
                    err(format!("{} is a response with a privilege", c.name))
                }
                _ => {}
            }
            if let Response::Command(r) = c.response {
                match self
                    .commands
                    .iter()
                    .find(|x| x.id == r && x.direction == Direction::ToClient)
                {
                    None => err(format!("{} names a missing response {r:#x}", c.name)),
                    // CORE-7.7.5-002: L on both request and response.
                    Some(resp) if resp.large != c.large => {
                        err(format!("{} and its response differ in L", c.name))
                    }
                    _ => {}
                }
            }
            for f in c.fields {
                check_field(f, c.name, &mut err);
            }
            conformances.push(("command", c.name, c.conformance));
        }
        let mut seen = BTreeSet::new();
        for e in self.events {
            if !seen.insert(e.id) || !mei::valid(IdKind::Event, e.id) {
                err(format!("event {:#x} repeated or invalid", e.id));
            }
            for f in e.fields {
                check_field_in(f, e.name, e.fabric_sensitive, &mut err);
            }
            conformances.push(("event", e.name, e.conformance));
        }
        // CORE-7.21.3-002: another manufacturer's elements extend standard
        // clusters only; a manufacturer's own cluster holds its own
        // elements and standard (scoped) ones.
        let owner = self.id >> 16;
        if owner != 0 {
            let ids = self
                .attributes
                .iter()
                .map(|a| a.id)
                .chain(self.commands.iter().map(|c| c.id))
                .chain(self.events.iter().map(|e| e.id));
            for id in ids {
                let p = id >> 16;
                if p != 0 && p != owner {
                    err(format!(
                        "element {id:#x} extends another manufacturer's cluster"
                    ));
                }
            }
        }
        let mut sets: BTreeMap<char, (Vec<Choice>, BTreeSet<&str>)> = BTreeMap::new();
        for (table, name, text) in &conformances {
            match Conformance::parse(text) {
                Err(e) => err(format!("{name} conformance {text:?}: {e}")),
                Ok(c) => {
                    for ch in c.choices() {
                        let s = sets.entry(ch.set).or_default();
                        s.0.push(ch);
                        s.1.insert(table);
                    }
                    check_value_names(&c, self, name, &mut err);
                }
            }
        }
        for (set, (choices, tables)) in &sets {
            // CORE-7.3.14-013: a set lives in one table.
            if tables.len() > 1 {
                err(format!("choice set {set} spans tables"));
            }
            // CORE-7.3.14-012: identical parameters.
            if choices.windows(2).any(|w| w[0] != w[1]) {
                err(format!("choice set {set} has differing parameters"));
            }
            // CORE-7.3.14-002 / -010: two or more elements; n up to size-1.
            let size = choices.len();
            if size < 2 || choices.iter().any(|c| c.n as usize > size - 1) {
                err(format!(
                    "choice set {set} has n out of range for {size} elements"
                ));
            }
        }
        p
    }
}

fn check_attribute(a: &AttributeDef, err: &mut impl FnMut(String)) {
    // CORE-7.6-010: a write-only attribute's privilege is not View.
    if a.read.is_none() && a.write == Some(Privilege::View) {
        err(format!("{}: write-only with View", a.name));
    }
    // CORE-7.6-006 / -009: one privilege per access; a writable attribute's
    // write privilege is never View and never below its read privilege.
    if let (Some(r), Some(w)) = (a.read, a.write)
        && (w == Privilege::View || w < r)
    {
        err(format!("{}: write privilege below read", a.name));
    }
    // CORE-7.7.1-001, CORE-7.7.8-004: C and Q attributes are readable.
    if (a.has(quality::CHANGES_OMITTED) || a.has(quality::QUIETER_REPORTING)) && a.read.is_none() {
        err(format!("{}: C or Q without read access", a.name));
    }
    // CORE-7.7.2-001: Fixed data is read-only.
    if a.has(quality::FIXED) && a.write.is_some() {
        err(format!("{}: Fixed but writable", a.name));
    }
    // CORE-7.7.9-001: S only on bool or unsigned of at most 4 bytes.
    if a.has(quality::SCENE) {
        let ok = matches!(
            a.ty.kind,
            Kind::Bool | Kind::UInt(1..=4) | Kind::Enum { .. } | Kind::Bitmap { bytes: 1..=4, .. }
        );
        if !ok {
            err(format!("{}: Scene quality on an unsuitable type", a.name));
        }
    }
    // CORE-7.6.4.1-001 / CORE-7.12-003 / CORE-7.19.1.8-012: F applies to a
    // list of fabric-scoped structs; CORE-7.6.5-003: S implies F.
    if a.fabric_sensitive && !a.fabric_scoped {
        err(format!(
            "{}: fabric-sensitive but not fabric-scoped",
            a.name
        ));
    }
    if a.fabric_scoped {
        match a.ty.kind {
            Kind::List(DataType {
                kind: Kind::Struct(s),
                ..
            }) if s.fabric_scoped => {}
            _ => err(format!(
                "{}: fabric-scoped attribute is not a list of fabric-scoped structs",
                a.name
            )),
        }
        // CORE-7.18.1-006.
        if a.ty.nullable {
            err(format!("{}: fabric-scoped list is nullable", a.name));
        }
    }
    // CORE-7.6.10-002: T applies to writable attributes.
    if a.timed && a.write.is_none() {
        err(format!("{}: timed but not writable", a.name));
    }
}

fn check_type(t: &DataType, name: &str, in_list: bool, err: &mut impl FnMut(String)) {
    check_type_in(t, name, in_list, false, err);
}

/// `scoped_ok`: a fabric-scoped struct may stand alone here. The Access
/// Control cluster's own change events carry a fabric-scoped struct as
/// LatestValue, outside any list, in fabric-sensitive events (9.10.9.1),
/// contrary to CORE-7.19.1.9-008; see the development notes.
fn check_type_in(
    t: &DataType,
    name: &str,
    in_list: bool,
    scoped_ok: bool,
    err: &mut impl FnMut(String),
) {
    match t.kind {
        // CORE-7.19.1.8-001: no list of lists.
        Kind::List(e) => {
            if matches!(e.kind, Kind::List(_)) {
                err(format!("{name}: list of lists"));
            }
            check_type_in(e, name, true, scoped_ok, err);
        }
        Kind::Struct(s) => {
            // CORE-7.19.1.9-001: a struct has no constraint of its own.
            if t.constraint != Constraint::All {
                err(format!("{name}: struct with a constraint"));
            }
            // CORE-7.19.1.9-008: fabric-scoped structs only as list entries.
            if s.fabric_scoped && !in_list && !scoped_ok {
                err(format!("{name}: fabric-scoped struct outside a list"));
            }
            check_struct(s, err);
        }
        Kind::Bitmap { bits, .. } => {
            for b in bits {
                // CORE-7.19.1.2-003: never purely optional.
                if b.conformance.trim() == "O" {
                    err(format!("{name}: bit {} is purely optional", b.name));
                }
            }
        }
        _ => {}
    }
}

fn check_struct(s: &StructDef, err: &mut impl FnMut(String)) {
    for f in s.fields {
        // CORE-7.19.1.9-010: FabricIndex is implicit.
        if f.id == FABRIC_INDEX_FIELD {
            err(format!("{}: lists the global FabricIndex", s.name));
        }
        if f.fabric_sensitive && !s.fabric_scoped {
            err(format!(
                "{}.{}: fabric-sensitive field in a struct that is not fabric-scoped",
                s.name, f.name
            ));
        }
        check_field(f, s.name, err);
    }
}

fn check_field(f: &Field, owner: &str, err: &mut impl FnMut(String)) {
    check_field_in(f, owner, false, err);
}

fn check_field_in(f: &Field, owner: &str, scoped_ok: bool, err: &mut impl FnMut(String)) {
    if !mei::valid(IdKind::Field, f.id) {
        err(format!("{owner}.{}: field ID {:#x} invalid", f.name, f.id));
    }
    if let Err(e) = Conformance::parse(f.conformance) {
        err(format!("{owner}.{}: conformance: {e}", f.name));
    }
    check_type_in(f.ty, f.name, false, scoped_ok, err);
}

/// CORE-7.3.9.2-001: names used as values are Fixed attributes (or their
/// fields), or command fields.
fn check_value_names(c: &Conformance, def: &ClusterDef, owner: &str, err: &mut impl FnMut(String)) {
    use super::conformance::{Expr, Item, Term};
    fn exprs<'a>(items: &'a [Item], out: &mut Vec<&'a Expr>) {
        for i in items {
            match i {
                Item::When(e) | Item::OptionalWhen(e, _) => out.push(e),
                Item::Group(inner, _) => exprs(inner, out),
                _ => {}
            }
        }
    }
    fn names<'a>(e: &'a Expr, out: &mut Vec<&'a str>) {
        match e {
            Expr::Compare(l, _, r) => {
                for t in [l, r] {
                    if let Term::Name(n) = t {
                        out.push(n);
                    }
                }
            }
            Expr::Not(a) => names(a, out),
            Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
                names(a, out);
                names(b, out);
            }
            Expr::Term(_) => {}
        }
    }
    let mut es = Vec::new();
    exprs(&c.items, &mut es);
    let mut ns = Vec::new();
    for e in es {
        names(e, &mut ns);
    }
    for n in ns {
        let base = n.split('.').next().unwrap_or(n);
        if let Some(a) = def.attributes.iter().find(|a| a.name == base)
            && !a.has(quality::FIXED)
        {
            err(format!(
                "{owner}: value conformance on non-Fixed attribute {base}"
            ));
        }
    }
}

/// Why an instance configuration does not conform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// A feature bit is set that the cluster does not define, or its
    /// conformance does not allow.
    Feature(String),
    /// A mandatory element is missing.
    Missing(String),
    /// A disallowed element is present.
    Disallowed(String),
    /// A choice set's count is not met.
    Choice(char),
    /// An element ID the cluster does not define.
    Unknown(u32),
}

/// The choices an implementation makes for one cluster instance.
#[derive(Clone, Debug, Default)]
pub struct InstanceConfig {
    /// Supported features, by bit.
    pub feature_map: u32,
    /// Optional attributes implemented.
    pub attributes: BTreeSet<u32>,
    /// Optional request commands implemented.
    pub commands: BTreeSet<u32>,
    /// Optional events implemented.
    pub events: BTreeSet<u32>,
    /// Attributes with optional write access (R[W]) that are writable.
    pub writable: BTreeSet<u32>,
    /// Values of Fixed attributes used by value conformance.
    pub fixed_values: BTreeMap<String, CValue>,
    /// Feature conformance a device type's element requirements put in
    /// place of the cluster's (Device Library 1.1.7), by feature code.
    pub feature_conformance: BTreeMap<&'static str, &'static str>,
}

/// A configured cluster instance: what it supports and its global
/// attributes' values.
#[derive(Clone, Debug)]
pub struct ClusterInstance {
    /// The definition.
    pub def: &'static ClusterDef,
    /// FeatureMap.
    pub feature_map: u32,
    /// Supported attribute IDs, global ones included, ascending.
    pub attributes: Vec<u32>,
    /// AcceptedCommandList.
    pub accepted_commands: Vec<u32>,
    /// GeneratedCommandList.
    pub generated_commands: Vec<u32>,
    /// Supported events.
    pub events: Vec<u32>,
    /// Attributes writable on this instance.
    pub writable: BTreeSet<u32>,
    /// The cluster data version (7.10.3).
    pub data_version: u32,
    /// Values of Fixed attributes used by value conformance.
    pub fixed_values: BTreeMap<String, CValue>,
}

struct Eval<'a> {
    def: &'a ClusterDef,
    features: u32,
    present: BTreeSet<&'a str>,
    fixed: &'a BTreeMap<String, CValue>,
}

impl Context for Eval<'_> {
    fn feature(&self, name: &str) -> Option<bool> {
        self.def
            .features
            .iter()
            .find(|f| f.code == name)
            .map(|f| self.features >> f.bit & 1 == 1)
    }
    fn element(&self, name: &str) -> bool {
        self.present.contains(name)
    }
    fn value(&self, name: &str) -> Option<CValue> {
        self.fixed.get(name).cloned()
    }
    fn revision(&self) -> u16 {
        self.def.revision
    }
}

impl ClusterInstance {
    /// Builds an instance, checking the configuration against every
    /// conformance in the definition (7.3, 7.3.16). Mandatory elements are
    /// included whether listed or not. `data_version` is the random initial
    /// data version (CORE-7.10.3-003).
    pub fn new(
        def: &'static ClusterDef,
        cfg: &InstanceConfig,
        data_version: u32,
    ) -> Result<Self, ConfigError> {
        let defined: u32 = def.features.iter().fold(0, |m, f| m | 1 << f.bit);
        // CORE-7.13.2-004: undefined bits are zero.
        if cfg.feature_map & !defined != 0 {
            return Err(ConfigError::Feature(format!(
                "undefined bits {:#x}",
                cfg.feature_map & !defined
            )));
        }
        for id in cfg.attributes.iter().chain(&cfg.writable) {
            if def.attributes.iter().all(|a| a.id != *id) {
                return Err(ConfigError::Unknown(*id));
            }
        }
        for id in &cfg.commands {
            if def
                .commands
                .iter()
                .all(|c| c.id != *id || c.direction != Direction::ToServer)
            {
                return Err(ConfigError::Unknown(*id));
            }
        }
        for id in &cfg.events {
            if def.events.iter().all(|e| e.id != *id) {
                return Err(ConfigError::Unknown(*id));
            }
        }
        // Element existence for conformance: the configured optional
        // elements plus the mandatory ones, found by iterating to a fixed
        // point since a conformance may name another element.
        let mut present: BTreeSet<&str> = BTreeSet::new();
        for a in def
            .attributes
            .iter()
            .filter(|a| cfg.attributes.contains(&a.id))
        {
            present.insert(a.name);
        }
        for c in def.commands.iter().filter(|c| cfg.commands.contains(&c.id)) {
            present.insert(c.name);
        }
        for e in def.events.iter().filter(|e| cfg.events.contains(&e.id)) {
            present.insert(e.name);
        }
        let mut choice_counts: BTreeMap<char, (Choice, usize)> = BTreeMap::new();
        loop {
            let ev = Eval {
                def,
                features: cfg.feature_map,
                present: present.clone(),
                fixed: &cfg.fixed_values,
            };
            let mut grew = false;
            let mut names: Vec<(&str, &str)> = def
                .attributes
                .iter()
                .map(|a| (a.name, a.conformance))
                .collect();
            names.extend(
                def.commands
                    .iter()
                    .filter(|c| c.direction == Direction::ToServer)
                    .map(|c| (c.name, c.conformance)),
            );
            names.extend(def.events.iter().map(|e| (e.name, e.conformance)));
            for (n, conf) in names {
                if status(conf, &ev) == Status::Mandatory && present.insert(n) {
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        let ev = Eval {
            def,
            features: cfg.feature_map,
            present: present.clone(),
            fixed: &cfg.fixed_values,
        };
        // Features (7.3.16).
        for f in def.features {
            let on = cfg.feature_map >> f.bit & 1 == 1;
            let conformance = cfg
                .feature_conformance
                .get(f.code)
                .copied()
                .unwrap_or(f.conformance);
            let st = if conformance.trim().is_empty() {
                Status::Optional(None)
            } else {
                status(conformance, &ev)
            };
            match st {
                // CORE-7.3.16-002: false conformance: the bit is false.
                Status::Disallowed | Status::Deprecated | Status::Provisional if on => {
                    return Err(ConfigError::Feature(format!("{} not allowed", f.code)));
                }
                // CORE-7.3.16-003: mandatory: the bit is the value.
                Status::Mandatory if !on => {
                    return Err(ConfigError::Feature(format!("{} is mandatory", f.code)));
                }
                _ => {}
            }
            // CORE-7.3.14: the count applies after the conformance is
            // evaluated; an element it disallows ("[PS].b" without PS)
            // puts no requirement on the set.
            if let Some(c) = Self::counted_choice(f.conformance, st) {
                let e = choice_counts.entry(c.set).or_insert((c, 0));
                if on {
                    e.1 += 1;
                }
            }
        }
        let mut check = |name: &str, conf: &str, on: bool| -> Result<(), ConfigError> {
            let st = status(conf, &ev);
            if let Some(c) = Self::counted_choice(conf, st) {
                let e = choice_counts.entry(c.set).or_insert((c, 0));
                if on {
                    e.1 += 1;
                }
            }
            match st {
                Status::Mandatory if !on => Err(ConfigError::Missing(name.to_string())),
                Status::Disallowed | Status::Deprecated if on => {
                    Err(ConfigError::Disallowed(name.to_string()))
                }
                _ => Ok(()),
            }
        };
        let mut attributes: Vec<u32> = global::ALL.to_vec();
        let mut writable = BTreeSet::new();
        for a in def.attributes {
            let on = present.contains(a.name);
            check(a.name, a.conformance, on)?;
            if on {
                attributes.push(a.id);
                if a.write.is_some() && (!a.write_optional || cfg.writable.contains(&a.id)) {
                    writable.insert(a.id);
                }
            }
        }
        let mut accepted = Vec::new();
        let mut generated = BTreeSet::new();
        for c in def
            .commands
            .iter()
            .filter(|c| c.direction == Direction::ToServer)
        {
            let on = present.contains(c.name);
            check(c.name, c.conformance, on)?;
            if on {
                accepted.push(c.id);
                // CORE-7.13.4-003: a response the server sends is listed.
                if let Response::Command(r) = c.response {
                    generated.insert(r);
                }
            }
        }
        // Server-generated commands that are not responses.
        for c in def
            .commands
            .iter()
            .filter(|c| c.direction == Direction::ToClient)
        {
            let is_response = def
                .commands
                .iter()
                .any(|q| q.response == Response::Command(c.id));
            if !is_response && status(c.conformance, &ev) == Status::Mandatory {
                generated.insert(c.id);
            }
        }
        let mut events = Vec::new();
        for e in def.events {
            let on = present.contains(e.name);
            check(e.name, e.conformance, on)?;
            if on {
                events.push(e.id);
            }
        }
        // CORE-7.3.14-003, CORE-7.3.14-021: each set's count is met.
        for (set, (c, n)) in &choice_counts {
            if !c.satisfied_by(*n) {
                return Err(ConfigError::Choice(*set));
            }
        }
        attributes.sort_unstable();
        accepted.sort_unstable();
        events.sort_unstable();
        Ok(Self {
            def,
            feature_map: cfg.feature_map,
            attributes,
            accepted_commands: accepted,
            generated_commands: generated.into_iter().collect(),
            events,
            writable,
            data_version,
            fixed_values: cfg.fixed_values.clone(),
        })
    }

    fn choice_of(conf: &str) -> Option<Choice> {
        Conformance::parse(conf).ok()?.choices().first().copied()
    }

    /// The choice set an element counts toward: that of the entry its
    /// conformance took, so that an element optional by a later plain
    /// "O" (as PowerForecastReporting is with PowerAdjustment, App
    /// 9.2.4) is in no set.
    fn counted_choice(conf: &str, st: Status) -> Option<Choice> {
        match st {
            Status::Optional(c) => c,
            s if s.allowed() => Self::choice_of(conf),
            _ => None,
        }
    }

    /// Whether the instance supports an attribute.
    pub fn has_attribute(&self, id: u32) -> bool {
        self.attributes.binary_search(&id).is_ok()
    }

    /// Whether the instance accepts a request command.
    pub fn accepts(&self, id: u32) -> bool {
        self.accepted_commands.binary_search(&id).is_ok()
    }

    /// Whether the instance supports an event.
    pub fn has_event(&self, id: u32) -> bool {
        self.events.binary_search(&id).is_ok()
    }

    /// Whether the feature with this code is supported.
    pub fn feature(&self, code: &str) -> bool {
        self.def
            .features
            .iter()
            .any(|f| f.code == code && self.feature_map >> f.bit & 1 == 1)
    }

    /// Increments the data version, wrapping to zero (CORE-7.10.3-001).
    pub fn bump(&mut self) -> u32 {
        self.data_version = self.data_version.wrapping_add(1);
        self.data_version
    }

    /// The value of a global attribute.
    pub fn global(&self, id: u32) -> Option<weft_tlv::Value> {
        use weft_tlv::{Element, Value};
        let list = |v: &[u32]| {
            Value::Array(
                v.iter()
                    .map(|x| Element::anonymous(Value::Unsigned((*x).into())))
                    .collect(),
            )
        };
        Some(match id {
            global::CLUSTER_REVISION => Value::Unsigned(self.def.revision.into()),
            global::FEATURE_MAP => Value::Unsigned(self.feature_map.into()),
            global::ATTRIBUTE_LIST => list(&self.attributes),
            global::ACCEPTED_COMMAND_LIST => list(&self.accepted_commands),
            global::GENERATED_COMMAND_LIST => list(&self.generated_commands),
            _ => return None,
        })
    }
}

impl Context for ClusterInstance {
    fn feature(&self, name: &str) -> Option<bool> {
        self.def
            .features
            .iter()
            .find(|f| f.code == name)
            .map(|f| self.feature_map >> f.bit & 1 == 1)
    }
    fn element(&self, name: &str) -> bool {
        self.def
            .attributes
            .iter()
            .any(|a| a.name == name && self.has_attribute(a.id))
            || self.def.commands.iter().any(|c| {
                c.name == name && (self.accepts(c.id) || self.generated_commands.contains(&c.id))
            })
            || self
                .def
                .events
                .iter()
                .any(|e| e.name == name && self.has_event(e.id))
    }
    fn value(&self, name: &str) -> Option<CValue> {
        self.fixed_values.get(name).cloned()
    }
    fn revision(&self) -> u16 {
        self.def.revision
    }
}

fn status(conf: &str, ctx: &dyn Context) -> Status {
    // A blank conformance at the top level of a cluster table inherits the
    // cluster's own (mandatory once the cluster is present).
    Conformance::parse(conf)
        .ok()
        .and_then(|c| c.evaluate(ctx))
        .unwrap_or(Status::Mandatory)
}
