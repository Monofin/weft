//! The Zone Management cluster (App 2.14): regions of a camera's (or
//! other sensor's) view, built in by the maker or drawn by users, and the
//! triggers that turn activity in a zone into ZoneTriggered and
//! ZoneStopped events.
//!
//! The node keeps the zones and triggers and checks every command against
//! the cluster's rules (polygons within TwoDCartesianMax and without
//! crossing edges, no duplicate zone, no removing a zone a trigger uses);
//! each change is handed to the application as an
//! [`Effect::ZoneManagement`](super::Effect::ZoneManagement) so the thing
//! can mask, watch or favour the regions. On a device that follows its
//! thing's reports the node keeps them too, once the thing completes the
//! command.
//!
//! The application tells of activity it detects in a zone by reporting a
//! ZoneTriggered event for it ([`crate::runtime::Node::report_event`]
//! with [`event::ZONE_TRIGGERED`] and the fields of [`activity`]). The
//! node then runs the zone's trigger: the first activity generates
//! ZoneTriggered; the triggered state lasts the trigger's
//! InitialDuration, extended by its AugmentationDuration when activity
//! goes on, up to its MaxDuration; then ZoneStopped, and the zone is
//! blind for BlindDuration. Activity in a zone without a trigger
//! generates nothing.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Privilege, Response, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::quiet::members;
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x0550;
/// ClusterRevision (App 2.14.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 2.14.4).
pub mod feature {
    /// TwoDimensionalCartesianZone (TWODCART).
    pub const TWODCART: u32 = 1 << 0;
    /// PerZoneSensitivity (PERZONESENS).
    pub const PERZONESENS: u32 = 1 << 1;
    /// UserDefined (USERDEFINED).
    pub const USERDEFINED: u32 = 1 << 2;
    /// FocusZones (FOCUSZONES).
    pub const FOCUSZONES: u32 = 1 << 3;
}

/// Attribute IDs (App 2.14.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const MAX_USER_DEFINED_ZONES: u32 = 0x0000;
    pub const MAX_ZONES: u32 = 0x0001;
    pub const ZONES: u32 = 0x0002;
    pub const TRIGGERS: u32 = 0x0003;
    pub const SENSITIVITY_MAX: u32 = 0x0004;
    pub const SENSITIVITY: u32 = 0x0005;
    pub const TWO_D_CARTESIAN_MAX: u32 = 0x0006;
}

/// Command IDs (App 2.14.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const CREATE_TWO_D_CARTESIAN_ZONE: u32 = 0x00;
    pub const CREATE_TWO_D_CARTESIAN_ZONE_RESPONSE: u32 = 0x01;
    pub const UPDATE_TWO_D_CARTESIAN_ZONE: u32 = 0x02;
    pub const REMOVE_ZONE: u32 = 0x03;
    pub const CREATE_OR_UPDATE_TRIGGER: u32 = 0x04;
    pub const REMOVE_TRIGGER: u32 = 0x05;
}

/// Event IDs (App 2.14.8).
pub mod event {
    #![allow(missing_docs)]
    pub const ZONE_TRIGGERED: u32 = 0x00;
    pub const ZONE_STOPPED: u32 = 0x01;
}

/// ZoneUseEnum (App 2.14.5.2).
pub mod zone_use {
    #![allow(missing_docs)]
    pub const MOTION: u8 = 0;
    pub const PRIVACY: u8 = 1;
    pub const FOCUS: u8 = 2;
}

/// ZoneSourceEnum (App 2.14.5.3).
pub mod source {
    #![allow(missing_docs)]
    pub const MFG: u8 = 0;
    pub const USER: u8 = 1;
}

/// ZoneEventStoppedReasonEnum (App 2.14.5.5).
pub mod stopped {
    #![allow(missing_docs)]
    pub const ACTION_STOPPED: u8 = 0;
    pub const TIMEOUT: u8 = 1;
}

/// ZoneTypeEnum TwoDCARTZone (App 2.14.5.1), the one zone type.
pub const TWO_D_CART_ZONE: u8 = 0;
/// ZoneEventTriggeredReasonEnum Motion (App 2.14.5.4), the one reason.
pub const MOTION: u8 = 0;

/// ZoneID values run to 65534 and then start again at 0 (App 2.14.5.10).
const LAST_ZONE_ID: u16 = 65534;

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "TWODCART",
        name: "TwoDimensionalCartesianZone",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "PERZONESENS",
        name: "PerZoneSensitivity",
        conformance: "[TWODCART]",
    },
    FeatureDef {
        bit: 2,
        code: "USERDEFINED",
        name: "UserDefined",
        conformance: "[TWODCART]",
    },
    FeatureDef {
        bit: 3,
        code: "FOCUSZONES",
        name: "FocusZones",
        conformance: "[USERDEFINED]",
    },
];

static TYPE_VALUES: [EnumValue; 1] = [ev(0, "TwoDCARTZone", "M")];
static ZONE_TYPE: DataType = enum8(&TYPE_VALUES);
static USE_VALUES: [EnumValue; 3] = [
    ev(0, "Motion", "M"),
    ev(1, "Privacy", "M"),
    ev(2, "Focus", "FOCUSZONES"),
];
static ZONE_USE: DataType = enum8(&USE_VALUES);
// The Use a command carries: every value passes decoding, because App
// 2.14.7.1.2 puts the full-list check (RESOURCE_EXHAUSTED) before the one
// on Focus without FocusZones, which the cluster makes itself.
static COMMAND_USE_VALUES: [EnumValue; 3] = [
    ev(0, "Motion", "M"),
    ev(1, "Privacy", "M"),
    ev(2, "Focus", "M"),
];
static COMMAND_ZONE_USE: DataType = enum8(&COMMAND_USE_VALUES);
static SOURCE_VALUES: [EnumValue; 2] = [ev(0, "Mfg", "M"), ev(1, "User", "M")];
static ZONE_SOURCE: DataType = enum8(&SOURCE_VALUES);
static TRIGGERED_VALUES: [EnumValue; 1] = [ev(0, "Motion", "M")];
static TRIGGERED_REASON: DataType = enum8(&TRIGGERED_VALUES);
static STOPPED_VALUES: [EnumValue; 2] = [ev(0, "ActionStopped", "M"), ev(1, "Timeout", "M")];
static STOPPED_REASON: DataType = enum8(&STOPPED_VALUES);

static VERTEX_FIELDS: [Field; 2] = [f(0, "X", &t::UINT16, "M"), f(1, "Y", &t::UINT16, "M")];
static VERTEX_STRUCT: StructDef = StructDef {
    name: "TwoDCartesianVertexStruct",
    fields: &VERTEX_FIELDS,
    fabric_scoped: false,
};
static VERTEX: DataType = DataType {
    kind: Kind::Struct(&VERTEX_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static VERTICES: DataType = DataType {
    kind: Kind::List(&VERTEX),
    nullable: false,
    constraint: Constraint::Range(3, 12),
};
static NAME: DataType = string(32);
static COLOR_LENGTHS: [Constraint; 2] = [Constraint::Exact(7), Constraint::Exact(9)];
static COLOR: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Union(&COLOR_LENGTHS),
};
static ZONE_FIELDS: [Field; 4] = [
    f(0, "Name", &NAME, "M"),
    f(1, "Use", &ZONE_USE, "M"),
    f(2, "Vertices", &VERTICES, "M"),
    f(3, "Color", &COLOR, "O"),
];
static ZONE_STRUCT: StructDef = StructDef {
    name: "TwoDCartesianZoneStruct",
    fields: &ZONE_FIELDS,
    fabric_scoped: false,
};
static ZONE: DataType = DataType {
    kind: Kind::Struct(&ZONE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static COMMAND_ZONE_FIELDS: [Field; 4] = [
    f(0, "Name", &NAME, "M"),
    f(1, "Use", &COMMAND_ZONE_USE, "M"),
    f(2, "Vertices", &VERTICES, "M"),
    f(3, "Color", &COLOR, "O"),
];
static COMMAND_ZONE_STRUCT: StructDef = StructDef {
    name: "TwoDCartesianZoneStruct",
    fields: &COMMAND_ZONE_FIELDS,
    fabric_scoped: false,
};
static COMMAND_ZONE: DataType = DataType {
    kind: Kind::Struct(&COMMAND_ZONE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static INFO_FIELDS: [Field; 4] = [
    f(0, "ZoneID", &t::UINT16, "M"),
    f(1, "ZoneType", &ZONE_TYPE, "M"),
    f(2, "ZoneSource", &ZONE_SOURCE, "M"),
    // TWODCART & (ZoneType == TwoDCARTZone): the one zone type.
    f(3, "TwoDCartesianZone", &ZONE, "TWODCART"),
];
static INFO_STRUCT: StructDef = StructDef {
    name: "ZoneInformationStruct",
    fields: &INFO_FIELDS,
    fabric_scoped: false,
};
static INFO: DataType = DataType {
    kind: Kind::Struct(&INFO_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static INITIAL: DataType = t::ELAPSED_S.constrained(Constraint::Range(1, 65535));
static AUGMENTATION: DataType = t::ELAPSED_S.constrained(Constraint::Desc);
static SENSITIVITY_FIELD: DataType = t::UINT8.constrained(Constraint::Desc);
static TRIGGER_FIELDS: [Field; 6] = [
    f(0, "ZoneID", &t::UINT16, "M"),
    f(1, "InitialDuration", &INITIAL, "M"),
    f(2, "AugmentationDuration", &AUGMENTATION, "M"),
    f(3, "MaxDuration", &AUGMENTATION, "M"),
    f(4, "BlindDuration", &t::ELAPSED_S, "M"),
    f(5, "Sensitivity", &SENSITIVITY_FIELD, "PERZONESENS"),
];
static TRIGGER_STRUCT: StructDef = StructDef {
    name: "ZoneTriggerControlStruct",
    fields: &TRIGGER_FIELDS,
    fabric_scoped: false,
};
static TRIGGER: DataType = DataType {
    kind: Kind::Struct(&TRIGGER_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static ZONES: DataType = DataType {
    kind: Kind::List(&INFO),
    nullable: false,
    constraint: Constraint::Desc,
};
static TRIGGERS: DataType = DataType {
    kind: Kind::List(&TRIGGER),
    nullable: false,
    constraint: Constraint::Desc,
};
static MAX_USER: DataType = t::UINT8.constrained(Constraint::Min(5));
static MAX_ZONES: DataType = t::UINT8.constrained(Constraint::Min(1));
static SENSITIVITY_MAX: DataType = t::UINT8.constrained(Constraint::Range(2, 10));
static SENSITIVITY: DataType = t::UINT8.constrained(Constraint::Desc);

const F: u16 = quality::FIXED;
const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 7] = [
    AttributeDef::ro(
        attr::MAX_USER_DEFINED_ZONES,
        "MaxUserDefinedZones",
        &MAX_USER,
        "USERDEFINED",
    )
    .q(F),
    AttributeDef::ro(attr::MAX_ZONES, "MaxZones", &MAX_ZONES, "M").q(F),
    AttributeDef::ro(attr::ZONES, "Zones", &ZONES, "M").q(N),
    AttributeDef::ro(attr::TRIGGERS, "Triggers", &TRIGGERS, "M").q(N),
    AttributeDef::ro(
        attr::SENSITIVITY_MAX,
        "SensitivityMax",
        &SENSITIVITY_MAX,
        "M",
    )
    .q(F),
    AttributeDef::rw(
        attr::SENSITIVITY,
        "Sensitivity",
        &SENSITIVITY,
        "!PERZONESENS",
    )
    .q(N),
    AttributeDef::ro(
        attr::TWO_D_CARTESIAN_MAX,
        "TwoDCartesianMax",
        &VERTEX,
        "TWODCART",
    )
    .q(F),
];

static CREATE_FIELDS: [Field; 1] = [f(0, "Zone", &COMMAND_ZONE, "M")];
static CREATE_RESPONSE_FIELDS: [Field; 1] = [f(0, "ZoneID", &t::UINT16, "M")];
static UPDATE_FIELDS: [Field; 2] = [
    f(0, "ZoneID", &t::UINT16, "M"),
    f(1, "Zone", &COMMAND_ZONE, "M"),
];
static ZONE_ID_FIELDS: [Field; 1] = [f(0, "ZoneID", &t::UINT16, "M")];
static TRIGGER_COMMAND_FIELDS: [Field; 1] = [f(0, "Trigger", &TRIGGER, "M")];
static COMMANDS: [CommandDef; 6] = [
    CommandDef::request(
        cmd::CREATE_TWO_D_CARTESIAN_ZONE,
        "CreateTwoDCartesianZone",
        Response::Command(cmd::CREATE_TWO_D_CARTESIAN_ZONE_RESPONSE),
        &CREATE_FIELDS,
        "TWODCART & USERDEFINED",
    )
    .privilege(Privilege::Manage),
    CommandDef::response(
        cmd::CREATE_TWO_D_CARTESIAN_ZONE_RESPONSE,
        "CreateTwoDCartesianZoneResponse",
        &CREATE_RESPONSE_FIELDS,
        "TWODCART & USERDEFINED",
    ),
    CommandDef::request(
        cmd::UPDATE_TWO_D_CARTESIAN_ZONE,
        "UpdateTwoDCartesianZone",
        Response::Status,
        &UPDATE_FIELDS,
        "TWODCART & USERDEFINED",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::REMOVE_ZONE,
        "RemoveZone",
        Response::Status,
        &ZONE_ID_FIELDS,
        "USERDEFINED",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::CREATE_OR_UPDATE_TRIGGER,
        "CreateOrUpdateTrigger",
        Response::Status,
        &TRIGGER_COMMAND_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage),
    CommandDef::request(
        cmd::REMOVE_TRIGGER,
        "RemoveTrigger",
        Response::Status,
        &ZONE_ID_FIELDS,
        "M",
    )
    .privilege(Privilege::Manage),
];

static TRIGGERED_FIELDS: [Field; 2] = [
    f(0, "Zone", &t::UINT16, "M"),
    f(1, "Reason", &TRIGGERED_REASON, "M"),
];
static STOPPED_FIELDS: [Field; 2] = [
    f(0, "Zone", &t::UINT16, "M"),
    f(1, "Reason", &STOPPED_REASON, "M"),
];
static EVENTS: [EventDef; 2] = [
    event_def(
        event::ZONE_TRIGGERED,
        "ZoneTriggered",
        Priority::Info,
        &TRIGGERED_FIELDS,
        "M",
    ),
    event_def(
        event::ZONE_STOPPED,
        "ZoneStopped",
        Priority::Info,
        &STOPPED_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 2.14).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Zone Management",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// A point of the plane (TwoDCartesianVertexStruct, App 2.14.5.6); the
/// origin is the top left, X grows rightwards and Y downwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vertex {
    /// X.
    pub x: u16,
    /// Y.
    pub y: u16,
}

impl Vertex {
    fn to_value(self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.x.into())),
            ctx(1, Value::Unsigned(self.y.into())),
        ])
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = members(v)?;
        Some(Self {
            x: u16::try_from(super::uint(m.get(&0)?)?).ok()?,
            y: u16::try_from(super::uint(m.get(&1)?)?).ok()?,
        })
    }
}

/// A zone of the plane (TwoDCartesianZoneStruct, App 2.14.5.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    /// Name, at most 32 bytes; need not be unique.
    pub name: String,
    /// Use: a ZoneUseEnum ([`zone_use`]).
    pub use_: u8,
    /// Vertices: 3 to 12 corners of a simple polygon, the last joined to
    /// the first.
    pub vertices: Vec<Vertex>,
    /// Color: `#RRGGBB` or `#RRGGBBAA`, if given.
    pub color: Option<String>,
}

impl Zone {
    /// A zone of this use with these corners, unnamed and uncoloured.
    pub fn new(use_: u8, vertices: &[(u16, u16)]) -> Self {
        Self {
            name: String::new(),
            use_,
            vertices: vertices.iter().map(|&(x, y)| Vertex { x, y }).collect(),
            color: None,
        }
    }

    fn to_value(&self) -> Value {
        let mut v = vec![
            ctx(0, Value::Utf8(self.name.clone())),
            ctx(1, Value::Unsigned(self.use_.into())),
            ctx(
                2,
                Value::Array(
                    self.vertices
                        .iter()
                        .map(|p| Element::anonymous(p.to_value()))
                        .collect(),
                ),
            ),
        ];
        if let Some(c) = &self.color {
            v.push(ctx(3, Value::Utf8(c.clone())));
        }
        Value::Structure(v)
    }

    /// The zone in `v`: `Err(INVALID_COMMAND)` when it is not one,
    /// `Err(CONSTRAINT_ERROR)` when a field is out of its constraints.
    fn from_value(v: &Value) -> Result<Self, Status> {
        let m = members(v).ok_or(Status::INVALID_COMMAND)?;
        let Some(Value::Utf8(name)) = m.get(&0) else {
            return Err(Status::INVALID_COMMAND);
        };
        let use_ = m
            .get(&1)
            .and_then(|v| super::uint(v))
            .ok_or(Status::INVALID_COMMAND)?;
        let Some(Value::Array(items)) = m.get(&2) else {
            return Err(Status::INVALID_COMMAND);
        };
        let vertices = items
            .iter()
            .map(|e| Vertex::from_value(&e.value).ok_or(Status::INVALID_COMMAND))
            .collect::<Result<Vec<_>, _>>()?;
        let color = match m.get(&3) {
            None => None,
            Some(Value::Utf8(c)) => Some(c.clone()),
            Some(_) => return Err(Status::INVALID_COMMAND),
        };
        let use_ = u8::try_from(use_)
            .ok()
            .filter(|u| *u <= zone_use::FOCUS)
            .ok_or(Status::CONSTRAINT_ERROR)?;
        let z = Self {
            name: name.clone(),
            use_,
            vertices,
            color,
        };
        z.fields_ok().then_some(z).ok_or(Status::CONSTRAINT_ERROR)
    }

    /// The constraints of the struct's fields.
    fn fields_ok(&self) -> bool {
        let color_ok = self.color.as_ref().is_none_or(|c| {
            let b = c.as_bytes();
            (b.len() == 7 || b.len() == 9)
                && b[0] == b'#'
                && b[1..].iter().all(|c| c.is_ascii_hexdigit())
        });
        self.name.len() <= 32
            && (3..=12).contains(&self.vertices.len())
            && self.use_ <= zone_use::FOCUS
            && color_ok
    }

    /// Whether a corner lies beyond `max`.
    fn beyond(&self, max: Vertex) -> bool {
        self.vertices.iter().any(|p| p.x > max.x || p.y > max.y)
    }

    /// Whether two zones are the same region for the same use (App
    /// 2.14.7.1.2): name and colour aside.
    fn same(&self, other: &Zone) -> bool {
        self.use_ == other.use_ && self.vertices == other.vertices
    }

    /// Whether the polygon's edges cross or touch anywhere but where
    /// neighbouring edges meet, or a corner repeats.
    fn self_intersecting(&self) -> bool {
        let p = &self.vertices;
        let n = p.len();
        for i in 0..n {
            for j in i + 1..n {
                if p[i] == p[j] {
                    return true;
                }
            }
        }
        let edge = |i: usize| (p[i], p[(i + 1) % n]);
        for i in 0..n {
            for j in i + 1..n {
                let (a, b) = edge(i);
                let (c, d) = edge(j);
                if j == i + 1 {
                    // Neighbours share b == c: they must not fold back
                    // over each other.
                    if on_segment(a, c, d) || on_segment(d, a, b) {
                        return true;
                    }
                } else if i == 0 && j == n - 1 {
                    // The closing edge meets the first at a == d.
                    if on_segment(b, c, d) || on_segment(c, a, b) {
                        return true;
                    }
                } else if segments_meet(a, b, c, d) {
                    return true;
                }
            }
        }
        false
    }
}

/// Which side of the line p→q the point r lies: positive, negative, or 0
/// on the line.
fn orient(p: Vertex, q: Vertex, r: Vertex) -> i64 {
    let (px, py) = (i64::from(p.x), i64::from(p.y));
    let (qx, qy) = (i64::from(q.x), i64::from(q.y));
    let (rx, ry) = (i64::from(r.x), i64::from(r.y));
    ((qx - px) * (ry - py) - (qy - py) * (rx - px)).signum()
}

/// Whether r lies on the segment p–q.
fn on_segment(r: Vertex, p: Vertex, q: Vertex) -> bool {
    orient(p, q, r) == 0
        && r.x >= p.x.min(q.x)
        && r.x <= p.x.max(q.x)
        && r.y >= p.y.min(q.y)
        && r.y <= p.y.max(q.y)
}

/// Whether the segments a–b and c–d have a point in common.
fn segments_meet(a: Vertex, b: Vertex, c: Vertex, d: Vertex) -> bool {
    let (o1, o2) = (orient(a, b, c), orient(a, b, d));
    let (o3, o4) = (orient(c, d, a), orient(c, d, b));
    if o1 != o2 && o3 != o4 && o1 * o2 <= 0 && o3 * o4 <= 0 {
        return true;
    }
    on_segment(c, a, b) || on_segment(d, a, b) || on_segment(a, c, d) || on_segment(b, c, d)
}

/// A zone as the Zones attribute lists it (ZoneInformationStruct, App
/// 2.14.5.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneInfo {
    /// ZoneID.
    pub id: u16,
    /// ZoneSource ([`source`]).
    pub source: u8,
    /// The zone.
    pub zone: Zone,
}

/// The conditions and timing of a zone's events (ZoneTriggerControlStruct,
/// App 2.14.5.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trigger {
    /// ZoneID: a Motion zone.
    pub zone: u16,
    /// InitialDuration, seconds, 1 to 65535.
    pub initial: u32,
    /// AugmentationDuration, seconds, at most InitialDuration.
    pub augmentation: u32,
    /// MaxDuration, seconds, at least InitialDuration.
    pub max: u32,
    /// BlindDuration, seconds.
    pub blind: u32,
    /// Sensitivity, 1 to SensitivityMax, with PerZoneSensitivity only.
    pub sensitivity: Option<u8>,
}

impl Trigger {
    fn to_value(self) -> Value {
        let mut v = vec![
            ctx(0, Value::Unsigned(self.zone.into())),
            ctx(1, Value::Unsigned(self.initial.into())),
            ctx(2, Value::Unsigned(self.augmentation.into())),
            ctx(3, Value::Unsigned(self.max.into())),
            ctx(4, Value::Unsigned(self.blind.into())),
        ];
        if let Some(s) = self.sensitivity {
            v.push(ctx(5, Value::Unsigned(s.into())));
        }
        Value::Structure(v)
    }

    /// The trigger in `v`, with or without a Sensitivity as `per_zone`
    /// says.
    fn from_value(v: &Value, per_zone: bool) -> Result<Self, Status> {
        let m = members(v).ok_or(Status::INVALID_COMMAND)?;
        let n = |k: u8| -> Result<u64, Status> {
            m.get(&k)
                .and_then(|v| super::uint(v))
                .ok_or(Status::INVALID_COMMAND)
        };
        let s32 = |k: u8| n(k).and_then(|v| u32::try_from(v).map_err(|_| Status::CONSTRAINT_ERROR));
        let sensitivity = if per_zone {
            Some(u8::try_from(n(5)?).map_err(|_| Status::CONSTRAINT_ERROR)?)
        } else {
            None
        };
        Ok(Self {
            zone: u16::try_from(n(0)?).map_err(|_| Status::CONSTRAINT_ERROR)?,
            initial: s32(1)?,
            augmentation: s32(2)?,
            max: s32(3)?,
            blind: s32(4)?,
            sensitivity,
        })
    }

    /// The constraints of App 2.14.5.9.
    fn valid(&self, sensitivity_max: u8) -> bool {
        (1..=65535).contains(&self.initial)
            && self.augmentation <= self.initial
            && self.max >= self.initial
            && self
                .sensitivity
                .is_none_or(|s| (1..=sensitivity_max).contains(&s))
    }
}

/// The fields of a ZoneTriggered event, for the application to report
/// activity it detected in `zone`.
pub fn activity(zone: u16) -> Value {
    Value::Structure(vec![
        ctx(0, Value::Unsigned(zone.into())),
        ctx(1, Value::Unsigned(MOTION.into())),
    ])
}

/// What changed of the zones and triggers, for the application to apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// A user zone was created or updated.
    Zone(ZoneInfo),
    /// A user zone was removed.
    ZoneRemoved(u16),
    /// A trigger was created or updated.
    Trigger(Trigger),
    /// A zone's trigger was removed.
    TriggerRemoved(u16),
}

/// A Zone Management cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// TwoDimensionalCartesianZone, with TwoDCartesianMax: the largest X
    /// and Y a zone may reach.
    pub two_d_max: Option<Vertex>,
    /// PerZoneSensitivity: each trigger has its own sensitivity, and the
    /// Sensitivity attribute goes.
    pub per_zone_sensitivity: bool,
    /// UserDefined, with MaxUserDefinedZones (at least 5).
    pub max_user_zones: Option<u8>,
    /// FocusZones: users may define Focus zones.
    pub focus_zones: bool,
    /// The maker's zones, given ZoneIDs from 0 in this order.
    pub mfg_zones: Vec<Zone>,
    /// SensitivityMax, 2 to 10.
    pub sensitivity_max: u8,
    /// Sensitivity at first start, without PerZoneSensitivity.
    pub sensitivity: u8,
    /// Triggers at first start, on the maker's zones.
    pub triggers: Vec<Trigger>,
}

impl Config {
    /// TwoDCartesianMax `max`, these maker's zones, no further features;
    /// five sensitivity levels, at 3.
    pub fn new(max: Vertex, mfg_zones: Vec<Zone>) -> Self {
        Self {
            two_d_max: Some(max),
            per_zone_sensitivity: false,
            max_user_zones: None,
            focus_zones: false,
            mfg_zones,
            sensitivity_max: 5,
            sensitivity: 3,
            triggers: Vec::new(),
        }
    }

    /// Every feature: user zones up to `max_user`, Focus zones and a
    /// sensitivity per zone.
    pub fn all(max: Vertex, mfg_zones: Vec<Zone>, max_user: u8) -> Self {
        Self {
            per_zone_sensitivity: true,
            max_user_zones: Some(max_user),
            focus_zones: true,
            ..Self::new(max, mfg_zones)
        }
    }

    fn max_zones(&self) -> usize {
        self.mfg_zones.len() + usize::from(self.max_user_zones.unwrap_or(0))
    }
}

/// A zone in its triggered state.
#[derive(Clone, Copy, Debug)]
struct Active {
    /// When the first activity came, ms.
    start: u64,
    /// TriggerDetectedDuration, seconds.
    duration: u64,
    /// The duration before the last extension, once extended: activity
    /// extends it again only once that much time has passed.
    extended_from: Option<u64>,
}

#[derive(Clone)]
pub(crate) struct ZoneManagement {
    config: Config,
    zones: Vec<ZoneInfo>,
    triggers: Vec<Trigger>,
    sensitivity: u8,
    /// The ZoneID last handed out.
    last_id: Option<u16>,
    active: BTreeMap<u16, Active>,
    /// Zones blind until then, ms.
    blind: BTreeMap<u16, u64>,
}

impl ZoneManagement {
    fn new(config: Config) -> Self {
        let zones: Vec<ZoneInfo> = config
            .mfg_zones
            .iter()
            .zip(0u16..)
            .map(|(z, id)| ZoneInfo {
                id,
                source: source::MFG,
                zone: z.clone(),
            })
            .collect();
        Self {
            last_id: zones.last().map(|z| z.id),
            zones,
            triggers: config.triggers.clone(),
            sensitivity: config.sensitivity,
            active: BTreeMap::new(),
            blind: BTreeMap::new(),
            config,
        }
    }

    fn has(&self, feature: u32) -> bool {
        self.feature_map() & feature != 0
    }

    fn feature_map(&self) -> u32 {
        let c = &self.config;
        let mut m = 0;
        if c.two_d_max.is_some() {
            m |= feature::TWODCART;
        }
        if c.per_zone_sensitivity {
            m |= feature::PERZONESENS;
        }
        if c.max_user_zones.is_some() {
            m |= feature::USERDEFINED;
        }
        if c.focus_zones {
            m |= feature::FOCUSZONES;
        }
        m
    }

    fn zone(&self, id: u16) -> Option<&ZoneInfo> {
        self.zones.iter().find(|z| z.id == id)
    }

    /// The next ZoneID: one past the last, wrapping after 65534, skipping
    /// any in use (App 2.14.5.10).
    fn next_id(&self) -> u16 {
        let mut id = match self.last_id {
            None => 0,
            Some(LAST_ZONE_ID..) => 0,
            Some(n) => n + 1,
        };
        while self.zone(id).is_some() {
            id = if id >= LAST_ZONE_ID { 0 } else { id + 1 };
        }
        id
    }

    fn mark(&self, attribute: u32, out: &mut Out) {
        out.changed.push((ID, attribute));
        out.persist = true;
    }

    /// The checks a zone's shape goes through, in the order of App
    /// 2.14.7.1.2 and 2.14.7.3.3 after the first ones: within
    /// TwoDCartesianMax, not a copy of another zone, not crossing itself.
    fn shape_ok(&self, zone: &Zone, other_than: Option<u16>) -> Result<(), Status> {
        if self.config.two_d_max.is_some_and(|m| zone.beyond(m)) {
            return Err(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        if self
            .zones
            .iter()
            .any(|z| Some(z.id) != other_than && z.zone.same(zone))
        {
            return Err(Status::ALREADY_EXISTS);
        }
        if zone.self_intersecting() {
            return Err(Status::DYNAMIC_CONSTRAINT_ERROR);
        }
        Ok(())
    }

    fn create(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let zone = match crate::fields::get(fields, 0).map(Zone::from_value) {
            None => return status(Status::INVALID_COMMAND),
            Some(Err(s)) => return status(s),
            Some(Ok(z)) => z,
        };
        let users = self
            .zones
            .iter()
            .filter(|z| z.source == source::USER)
            .count();
        if users >= usize::from(self.config.max_user_zones.unwrap_or(0)) {
            return status(Status::RESOURCE_EXHAUSTED);
        }
        if zone.use_ == zone_use::FOCUS && !self.has(feature::FOCUSZONES) {
            return status(Status::CONSTRAINT_ERROR);
        }
        if let Err(s) = self.shape_ok(&zone, None) {
            return status(s);
        }
        let id = self.next_id();
        let info = ZoneInfo {
            id,
            source: source::USER,
            zone,
        };
        self.zones.push(info.clone());
        self.last_id = Some(id);
        self.mark(attr::ZONES, out);
        out.effects.push(Effect::ZoneManagement(Change::Zone(info)));
        Invoked::Response(
            cmd::CREATE_TWO_D_CARTESIAN_ZONE_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Unsigned(id.into()))]),
        )
    }

    fn zone_id(fields: &Value) -> Result<u16, Status> {
        let n = crate::fields::uint(fields, 0).ok_or(Status::INVALID_COMMAND)?;
        u16::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR)
    }

    fn update(&mut self, fields: &Value, out: &mut Out) -> Result<(), Status> {
        let id = Self::zone_id(fields)?;
        let zone = Zone::from_value(crate::fields::get(fields, 1).ok_or(Status::INVALID_COMMAND)?)?;
        let existing = self.zone(id).ok_or(Status::NOT_FOUND)?;
        if existing.source == source::MFG {
            return Err(Status::CONSTRAINT_ERROR);
        }
        // Every zone is a TwoDCARTZone: the type check always passes.
        if zone.use_ == zone_use::FOCUS && !self.has(feature::FOCUSZONES) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        self.shape_ok(&zone, Some(id))?;
        let Some(z) = self.zones.iter_mut().find(|z| z.id == id) else {
            return Err(Status::NOT_FOUND);
        };
        if z.zone != zone {
            z.zone = zone;
            let info = z.clone();
            self.mark(attr::ZONES, out);
            // A zone no longer for motion keeps no trigger.
            if info.zone.use_ != zone_use::MOTION {
                self.drop_trigger(id, out);
            }
            out.effects.push(Effect::ZoneManagement(Change::Zone(info)));
        }
        Ok(())
    }

    fn remove_zone(&mut self, fields: &Value, out: &mut Out) -> Result<(), Status> {
        let id = Self::zone_id(fields)?;
        let z = self.zone(id).ok_or(Status::NOT_FOUND)?;
        if z.source == source::MFG {
            return Err(Status::CONSTRAINT_ERROR);
        }
        if self.triggers.iter().any(|t| t.zone == id) {
            return Err(Status::INVALID_IN_STATE);
        }
        self.zones.retain(|z| z.id != id);
        self.mark(attr::ZONES, out);
        out.effects
            .push(Effect::ZoneManagement(Change::ZoneRemoved(id)));
        Ok(())
    }

    fn set_trigger(&mut self, fields: &Value, out: &mut Out) -> Result<(), Status> {
        let v = crate::fields::get(fields, 0).ok_or(Status::INVALID_COMMAND)?;
        let trigger = Trigger::from_value(v, self.config.per_zone_sensitivity)?;
        if !trigger.valid(self.config.sensitivity_max) {
            return Err(Status::CONSTRAINT_ERROR);
        }
        let zone = self.zone(trigger.zone).ok_or(Status::NOT_FOUND)?;
        if zone.zone.use_ != zone_use::MOTION {
            return Err(Status::CONSTRAINT_ERROR);
        }
        match self.triggers.iter_mut().find(|t| t.zone == trigger.zone) {
            Some(t) if *t == trigger => return Ok(()),
            Some(t) => *t = trigger,
            None => self.triggers.push(trigger),
        }
        self.mark(attr::TRIGGERS, out);
        out.effects
            .push(Effect::ZoneManagement(Change::Trigger(trigger)));
        Ok(())
    }

    /// A zone's trigger goes, and with it any triggered state, without
    /// an event.
    fn drop_trigger(&mut self, zone: u16, out: &mut Out) -> bool {
        let before = self.triggers.len();
        self.triggers.retain(|t| t.zone != zone);
        if self.triggers.len() == before {
            return false;
        }
        self.active.remove(&zone);
        self.blind.remove(&zone);
        self.mark(attr::TRIGGERS, out);
        out.effects
            .push(Effect::ZoneManagement(Change::TriggerRemoved(zone)));
        true
    }

    fn remove_trigger(&mut self, fields: &Value, out: &mut Out) -> Result<(), Status> {
        let id = Self::zone_id(fields)?;
        if self.drop_trigger(id, out) {
            Ok(())
        } else {
            Err(Status::NOT_FOUND)
        }
    }

    /// When a triggered zone stops, and why.
    fn stop_of(&self, zone: u16, a: &Active) -> Option<(u64, u8)> {
        let t = self.triggers.iter().find(|t| t.zone == zone)?;
        let max = u64::from(t.max);
        Some(if a.duration > max {
            (a.start + max * 1000, stopped::TIMEOUT)
        } else {
            (a.start + a.duration * 1000, stopped::ACTION_STOPPED)
        })
    }

    /// Activity detected in `zone` at `now`.
    fn detected(&mut self, zone: u16, now: u64, out: &mut Out) {
        let Some(t) = self.triggers.iter().find(|t| t.zone == zone).copied() else {
            return;
        };
        if self.blind.get(&zone).is_some_and(|until| now < *until) {
            return;
        }
        self.blind.remove(&zone);
        match self.active.get_mut(&zone) {
            Some(a) => {
                let since = now.saturating_sub(a.start);
                let may = a.extended_from.is_none_or(|d| since > d * 1000);
                if may && t.augmentation > 0 {
                    a.extended_from = Some(a.duration);
                    a.duration += u64::from(t.augmentation);
                }
            }
            None => {
                self.active.insert(
                    zone,
                    Active {
                        start: now,
                        duration: u64::from(t.initial),
                        extended_from: None,
                    },
                );
                out.events
                    .push((ID, event::ZONE_TRIGGERED, Priority::Info, activity(zone)));
            }
        }
    }

    fn info_value(&self, z: &ZoneInfo) -> Value {
        let mut v = vec![
            ctx(0, Value::Unsigned(z.id.into())),
            ctx(1, Value::Unsigned(TWO_D_CART_ZONE.into())),
            ctx(2, Value::Unsigned(z.source.into())),
        ];
        if self.has(feature::TWODCART) {
            v.push(ctx(3, z.zone.to_value()));
        }
        Value::Structure(v)
    }
}

impl Part for ZoneManagement {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.feature_map(),
            ..Default::default()
        }
    }

    /// The features' dependencies, the attributes' constraints, the
    /// maker's zones and the first triggers by the rules commands keep.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let twod = c.two_d_max.is_some();
        let features = (twod || !c.per_zone_sensitivity && c.max_user_zones.is_none())
            && (c.max_user_zones.is_some() || !c.focus_zones);
        let max_zones = c.max_zones();
        let sizes = c.max_user_zones.is_none_or(|m| m >= 5)
            && (1..=255).contains(&max_zones)
            && (2..=10).contains(&c.sensitivity_max)
            && (1..=c.sensitivity_max).contains(&c.sensitivity);
        let mut seen = Self::new(Config {
            mfg_zones: Vec::new(),
            triggers: Vec::new(),
            ..c.clone()
        });
        let mut zones_ok = true;
        for (z, id) in c.mfg_zones.iter().zip(0u16..) {
            zones_ok &= z.fields_ok()
                && (z.use_ != zone_use::FOCUS || c.focus_zones)
                && seen.shape_ok(z, None).is_ok();
            seen.zones.push(ZoneInfo {
                id,
                source: source::MFG,
                zone: z.clone(),
            });
        }
        let mut zones = std::collections::BTreeSet::new();
        let triggers_ok = c.triggers.iter().all(|t| {
            t.valid(c.sensitivity_max)
                && t.sensitivity.is_some() == c.per_zone_sensitivity
                && zones.insert(t.zone)
                && seen
                    .zone(t.zone)
                    .is_some_and(|z| z.zone.use_ == zone_use::MOTION)
        });
        (features && sizes && zones_ok && triggers_ok)
            .then_some(())
            .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let list = |v: Vec<Value>| Value::Array(v.into_iter().map(Element::anonymous).collect());
        match attribute {
            attr::MAX_USER_DEFINED_ZONES => c
                .max_user_zones
                .map(|m| Value::Unsigned(m.into()))
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
            attr::MAX_ZONES => Ok(Value::Unsigned(c.max_zones() as u64)),
            attr::ZONES => Ok(list(
                self.zones.iter().map(|z| self.info_value(z)).collect(),
            )),
            attr::TRIGGERS => Ok(list(self.triggers.iter().map(|t| t.to_value()).collect())),
            attr::SENSITIVITY_MAX => Ok(Value::Unsigned(c.sensitivity_max.into())),
            attr::SENSITIVITY if !c.per_zone_sensitivity => {
                Ok(Value::Unsigned(self.sensitivity.into()))
            }
            attr::TWO_D_CARTESIAN_MAX => c
                .two_d_max
                .map(Vertex::to_value)
                .ok_or(Status::UNSUPPORTED_ATTRIBUTE),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::SENSITIVITY if !self.config.per_zone_sensitivity => {
                let s = super::uint(value).ok_or(Status::INVALID_DATA_TYPE)?;
                let s = u8::try_from(s)
                    .ok()
                    .filter(|s| (1..=self.config.sensitivity_max).contains(s))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if s != self.sensitivity {
                    self.sensitivity = s;
                    self.mark(attr::SENSITIVITY, out);
                }
                Ok(())
            }
            attr::SENSITIVITY => Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        let user = self.has(feature::USERDEFINED);
        let twod = self.has(feature::TWODCART);
        let r = match command {
            cmd::CREATE_TWO_D_CARTESIAN_ZONE if user && twod => return self.create(fields, out),
            cmd::UPDATE_TWO_D_CARTESIAN_ZONE if user && twod => self.update(fields, out),
            cmd::REMOVE_ZONE if user => self.remove_zone(fields, out),
            cmd::CREATE_OR_UPDATE_TRIGGER => self.set_trigger(fields, out),
            cmd::REMOVE_TRIGGER => self.remove_trigger(fields, out),
            _ => Err(Status::UNSUPPORTED_COMMAND),
        };
        status(r.err().unwrap_or(Status::SUCCESS))
    }

    /// The zones and triggers are the node's to keep; the thing hears of
    /// each change and has no say in them but to fail the command.
    fn keeps(&self, _command: u32) -> bool {
        true
    }

    /// The sensitivity the thing applied (on a device that follows its
    /// thing, after a write).
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::SENSITIVITY => self.write(attribute, value, now, out),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// Activity the thing detected in a zone: a ZoneTriggered event with
    /// the zone and the reason (Motion).
    fn occurred(
        &mut self,
        event: u32,
        fields: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if event != event::ZONE_TRIGGERED {
            return Err(Status::UNSUPPORTED_EVENT);
        }
        let zone = crate::fields::uint(fields, 0)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(Status::CONSTRAINT_ERROR)?;
        let reason = crate::fields::uint(fields, 1).ok_or(Status::CONSTRAINT_ERROR)?;
        if reason != u64::from(MOTION) || self.zone(zone).is_none() {
            return Err(Status::CONSTRAINT_ERROR);
        }
        self.detected(zone, now, out);
        Ok(())
    }

    fn next_due(&self) -> Option<u64> {
        self.active
            .iter()
            .filter_map(|(z, a)| self.stop_of(*z, a).map(|s| s.0))
            .min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        let due: Vec<(u16, u64, u8)> = self
            .active
            .iter()
            .filter_map(|(z, a)| self.stop_of(*z, a).map(|(at, r)| (*z, at, r)))
            .filter(|(_, at, _)| *at <= now)
            .collect();
        for (zone, at, reason) in due {
            self.active.remove(&zone);
            let blind = self
                .triggers
                .iter()
                .find(|t| t.zone == zone)
                .map_or(0, |t| u64::from(t.blind));
            if blind > 0 {
                self.blind.insert(zone, at + blind * 1000);
            }
            out.events.push((
                ID,
                event::ZONE_STOPPED,
                Priority::Info,
                Value::Structure(vec![
                    ctx(0, Value::Unsigned(zone.into())),
                    ctx(1, Value::Unsigned(reason.into())),
                ]),
            ));
        }
    }

    fn save(&self) -> Option<Value> {
        let users: Vec<Value> = self
            .zones
            .iter()
            .filter(|z| z.source == source::USER)
            .map(|z| {
                Value::Structure(vec![
                    ctx(0, Value::Unsigned(z.id.into())),
                    ctx(1, z.zone.to_value()),
                ])
            })
            .collect();
        let list = |v: Vec<Value>| Value::Array(v.into_iter().map(Element::anonymous).collect());
        Some(Value::Structure(vec![
            ctx(0, list(users)),
            ctx(
                1,
                list(self.triggers.iter().map(|t| t.to_value()).collect()),
            ),
            ctx(2, Value::Unsigned(self.sensitivity.into())),
            ctx(3, super::opt_u(self.last_id)),
        ]))
    }

    /// The user zones, triggers, sensitivity and last ZoneID saved, as far
    /// as they still fit the configuration.
    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let max_user = usize::from(self.config.max_user_zones.unwrap_or(0));
        if let Some(Value::Array(items)) = crate::fields::get(saved, 0) {
            for e in items.iter().take(max_user) {
                let Some(id) = crate::fields::uint(&e.value, 0).and_then(|n| u16::try_from(n).ok())
                else {
                    continue;
                };
                let Some(Ok(zone)) = crate::fields::get(&e.value, 1).map(Zone::from_value) else {
                    continue;
                };
                if self.zone(id).is_none() && self.shape_ok(&zone, None).is_ok() {
                    self.zones.push(ZoneInfo {
                        id,
                        source: source::USER,
                        zone,
                    });
                }
            }
        }
        if let Some(Value::Array(items)) = crate::fields::get(saved, 1) {
            let mut triggers = Vec::new();
            for e in items {
                let Ok(t) = Trigger::from_value(&e.value, self.config.per_zone_sensitivity) else {
                    continue;
                };
                let motion = self
                    .zone(t.zone)
                    .is_some_and(|z| z.zone.use_ == zone_use::MOTION);
                if motion
                    && t.valid(self.config.sensitivity_max)
                    && !triggers.iter().any(|x: &Trigger| x.zone == t.zone)
                {
                    triggers.push(t);
                }
            }
            self.triggers = triggers;
        }
        if let Some(s) = crate::fields::uint(saved, 2).and_then(|n| u8::try_from(n).ok())
            && (1..=self.config.sensitivity_max).contains(&s)
        {
            self.sensitivity = s;
        }
        if let Some(n) = crate::fields::uint(saved, 3).and_then(|n| u16::try_from(n).ok()) {
            self.last_id = Some(n);
        }
        Ok(())
    }
}

/// Whether the zones' plane fits the camera's sensor (App 2.14.6.7): a
/// Zone Management cluster beside a Camera AV Stream Management cluster
/// with a video sensor has TwoDCartesianMax one less than the sensor's
/// width and height, the largest pixel coordinates.
pub(crate) fn fits_sensor(zones: &dyn Part, streams: &dyn Part) -> bool {
    use super::camera_av_stream::attr::VIDEO_SENSOR_PARAMS;
    let (Ok(max), Ok(sensor)) = (
        zones.read(attr::TWO_D_CARTESIAN_MAX, 0),
        streams.read(VIDEO_SENSOR_PARAMS, 0),
    ) else {
        return true;
    };
    let (Some(max), Some(m)) = (Vertex::from_value(&max), members(&sensor)) else {
        return false;
    };
    let side = |k: u8| m.get(&k).and_then(|v| super::uint(v));
    side(0) == Some(u64::from(max.x) + 1) && side(1) == Some(u64::from(max.y) + 1)
}

impl super::Device {
    /// With a Zone Management cluster (App 2.14).
    pub fn with_zone_management(self, config: Config) -> Self {
        self.with_part(ZoneManagement::new(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(points: &[(u16, u16)]) -> Zone {
        Zone::new(zone_use::MOTION, points)
    }

    // ZoneIDs go on from the last one given, wrap after 65534 and skip
    // the ones in use.
    // req: APP-2.14.5.2.3-026, APP-2.14.5.2.3-027, APP-2.14.5.2.3-028
    #[test]
    fn zone_ids_wrap_and_skip() {
        let max = Vertex { x: 100, y: 100 };
        let mfg = vec![
            zone(&[(0, 0), (1, 0), (1, 1)]),
            zone(&[(5, 5), (6, 5), (6, 6)]),
        ];
        let mut z = ZoneManagement::new(Config::all(max, mfg, 5));
        assert_eq!(z.next_id(), 2);
        z.last_id = Some(LAST_ZONE_ID - 1);
        assert_eq!(z.next_id(), LAST_ZONE_ID);
        // Past 65534: 0 and 1 are the maker's, so 2.
        z.last_id = Some(LAST_ZONE_ID);
        assert_eq!(z.next_id(), 2);
        z.zones.push(ZoneInfo {
            id: 3,
            source: source::USER,
            zone: zone(&[(9, 9), (10, 9), (10, 10)]),
        });
        z.last_id = Some(2);
        assert_eq!(z.next_id(), 4);
    }

    // Simple polygons pass; crossing, touching, folding back or repeating
    // a corner does not.
    // req: APP-2.14.4.1-002
    #[test]
    fn self_intersection() {
        let simple = [
            vec![(0, 0), (10, 0), (10, 10), (0, 10)],
            vec![(0, 0), (10, 0), (5, 10)],
            vec![(0, 0), (10, 0), (10, 10), (5, 3), (0, 10)],
            vec![(0, 0), (5, 0), (10, 0), (10, 10)],
        ];
        for p in simple {
            assert!(!zone(&p).self_intersecting(), "{p:?}");
        }
        let crossing = [
            // A bow tie.
            vec![(0, 0), (10, 10), (10, 0), (0, 10)],
            // All on one line.
            vec![(0, 0), (5, 0), (10, 0)],
            // A corner repeated.
            vec![(0, 0), (10, 0), (10, 10), (10, 0), (0, 10)],
            // A corner touching a far edge.
            vec![(0, 0), (10, 0), (10, 10), (5, 0), (0, 10)],
            // An edge folding back over the one before.
            vec![(0, 0), (10, 0), (5, 0), (5, 10)],
        ];
        for p in crossing {
            assert!(zone(&p).self_intersecting(), "{p:?}");
        }
    }
}
