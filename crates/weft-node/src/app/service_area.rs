//! The Service Area cluster (App 1.17): the areas a device can operate
//! in (rooms of a robot's maps, the zones a sensor watches), the ones a
//! client selected, where the device is and how far it got.
//!
//! The thing's areas and maps, its current area, its estimated end time
//! and its progress come from the application's reports
//! ([`crate::runtime::Node::report_attribute`]); the node checks each
//! against the cluster's rules and keeps the attributes consistent with
//! each other: removing an area drops it from the selection, the current
//! area and the progress, and removing a map drops its areas.
//!
//! SelectAreas and SkipArea are checked by the node (unknown areas, an
//! empty selection, a device that is operating) and handed to the
//! application as an [`Effect::ServiceArea`](super::Effect::ServiceArea).
//! On a device that follows its thing's reports, SelectedAreas and the
//! progress then wait for the thing's report, and the application may
//! answer with the thing's own refusal
//! ([`crate::runtime::Node::complete_command_response`] with
//! [`select_response`] or [`skip_response`]).
//!
//! Whether the device is operating, which decides when the selection may
//! change and when the progress starts, is read from an Operational State
//! cluster (or one derived from it) on the endpoint, when the
//! configuration names one ([`Config::operation`]).

use std::collections::BTreeSet;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::common::LOCATION_DESCRIPTOR;
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::quiet::members;
use super::{Call, Effect, Out, Part, ctx};
use crate::clusters::{enum8, ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x0150;
/// ClusterRevision (App 1.17.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 1.17.4).
pub mod feature {
    /// SelectWhileRunning (SELRUN).
    pub const SELRUN: u32 = 1 << 0;
    /// ProgressReporting (PROG).
    pub const PROG: u32 = 1 << 1;
    /// Maps (MAPS).
    pub const MAPS: u32 = 1 << 2;
}

/// Attribute IDs (App 1.17.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const SUPPORTED_AREAS: u32 = 0x0000;
    pub const SUPPORTED_MAPS: u32 = 0x0001;
    pub const SELECTED_AREAS: u32 = 0x0002;
    pub const CURRENT_AREA: u32 = 0x0003;
    pub const ESTIMATED_END_TIME: u32 = 0x0004;
    pub const PROGRESS: u32 = 0x0005;
}

/// Command IDs (App 1.17.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SELECT_AREAS: u32 = 0x00;
    pub const SELECT_AREAS_RESPONSE: u32 = 0x01;
    pub const SKIP_AREA: u32 = 0x02;
    pub const SKIP_AREA_RESPONSE: u32 = 0x03;
}

/// OperationalStatusEnum (App 1.17.5.6).
pub mod status {
    #![allow(missing_docs)]
    pub const PENDING: u8 = 0x00;
    pub const OPERATING: u8 = 0x01;
    pub const SKIPPED: u8 = 0x02;
    pub const COMPLETED: u8 = 0x03;
}

/// SelectAreasStatus (App 1.17.5.6.1).
pub mod select_status {
    #![allow(missing_docs)]
    pub const SUCCESS: u8 = 0x00;
    pub const UNSUPPORTED_AREA: u8 = 0x01;
    pub const INVALID_IN_MODE: u8 = 0x02;
    pub const INVALID_SET: u8 = 0x03;
}

/// SkipAreaStatus (App 1.17.5.6.2).
pub mod skip_status {
    #![allow(missing_docs)]
    pub const SUCCESS: u8 = 0x00;
    pub const INVALID_AREA_LIST: u8 = 0x01;
    pub const INVALID_IN_MODE: u8 = 0x02;
    pub const INVALID_SKIPPED_AREA: u8 = 0x03;
}

/// The Common Area namespace, which AreaType names a tag of.
pub const AREA_NAMESPACE: u8 = 0x10;
/// The Common Landmark namespace, which LandmarkTag names a tag of.
pub const LANDMARK_NAMESPACE: u8 = 0x11;
/// The Common Relative Position namespace, which RelativePositionTag
/// names a tag of.
pub const RELATIVE_POSITION_NAMESPACE: u8 = 0x12;

/// The highest tag of each of those namespaces (Standard Namespaces 15
/// to 17); their tags run from 0 without gaps.
const LAST_AREA_TAG: u8 = 0x5F;
const LAST_LANDMARK_TAG: u8 = 0x32;
const LAST_RELATIVE_POSITION_TAG: u8 = 0x06;

/// The longest list of SupportedAreas, SupportedMaps and Progress.
const MAX_LIST: usize = 255;
/// The longest StatusText.
const MAX_TEXT: usize = 256;

static FEATURES: [FeatureDef; 3] = [
    FeatureDef {
        bit: 0,
        code: "SELRUN",
        name: "SelectWhileRunning",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "PROG",
        name: "ProgressReporting",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "MAPS",
        name: "Maps",
        conformance: "O",
    },
];

static TAG_N: DataType = t::TAG.nullable();
static LANDMARK_FIELDS: [Field; 2] = [
    f(0, "LandmarkTag", &t::TAG, "M"),
    f(1, "RelativePositionTag", &TAG_N, "M"),
];
static LANDMARK_STRUCT: StructDef = StructDef {
    name: "LandmarkInfoStruct",
    fields: &LANDMARK_FIELDS,
    fabric_scoped: false,
};
static LANDMARK_N: DataType = DataType {
    kind: Kind::Struct(&LANDMARK_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};
static LOCATION_N: DataType = DataType {
    kind: Kind::Struct(&LOCATION_DESCRIPTOR),
    nullable: true,
    constraint: Constraint::All,
};
static AREA_INFO_FIELDS: [Field; 2] = [
    f(0, "LocationInfo", &LOCATION_N, "M"),
    f(1, "LandmarkInfo", &LANDMARK_N, "M"),
];
static AREA_INFO_STRUCT: StructDef = StructDef {
    name: "AreaInfoStruct",
    fields: &AREA_INFO_FIELDS,
    fabric_scoped: false,
};
static AREA_INFO: DataType = DataType {
    kind: Kind::Struct(&AREA_INFO_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static MAP_NAME: DataType = string(64);
static MAP_FIELDS: [Field; 2] = [f(0, "MapID", &t::UINT32, "M"), f(1, "Name", &MAP_NAME, "M")];
static MAP_STRUCT: StructDef = StructDef {
    name: "MapStruct",
    fields: &MAP_FIELDS,
    fabric_scoped: false,
};
static MAP: DataType = DataType {
    kind: Kind::Struct(&MAP_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static MAP_ID_N: DataType = t::UINT32.nullable().constrained(Constraint::Desc);
static AREA_FIELDS: [Field; 3] = [
    f(0, "AreaID", &t::UINT32, "M"),
    f(1, "MapID", &MAP_ID_N, "M"),
    f(2, "AreaInfo", &AREA_INFO, "M"),
];
static AREA_STRUCT: StructDef = StructDef {
    name: "AreaStruct",
    fields: &AREA_FIELDS,
    fabric_scoped: false,
};
static AREA: DataType = DataType {
    kind: Kind::Struct(&AREA_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static STATUS_VALUES: [EnumValue; 4] = [
    ev(0, "Pending", "M"),
    ev(1, "Operating", "M"),
    ev(2, "Skipped", "M"),
    ev(3, "Completed", "M"),
];
static OPERATIONAL_STATUS: DataType = enum8(&STATUS_VALUES);
static ELAPSED_N: DataType = t::ELAPSED_S.nullable();
static PROGRESS_FIELDS: [Field; 4] = [
    f(0, "AreaID", &t::UINT32, "M"),
    f(1, "Status", &OPERATIONAL_STATUS, "M"),
    f(2, "TotalOperationalTime", &ELAPSED_N, "O"),
    f(3, "EstimatedTime", &ELAPSED_N, "O"),
];
static PROGRESS_STRUCT: StructDef = StructDef {
    name: "ProgressStruct",
    fields: &PROGRESS_FIELDS,
    fabric_scoped: false,
};
static PROGRESS: DataType = DataType {
    kind: Kind::Struct(&PROGRESS_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
const fn list(of: &'static DataType, c: Constraint) -> DataType {
    DataType {
        kind: Kind::List(of),
        nullable: false,
        constraint: c,
    }
}
static AREAS: DataType = list(&AREA, Constraint::Max(MAX_LIST as i128));
static MAPS: DataType = list(&MAP, Constraint::Max(MAX_LIST as i128));
static AREA_ID: DataType = t::UINT32.constrained(Constraint::Desc);
static AREA_IDS: DataType = list(&AREA_ID, Constraint::Desc);
static PROGRESS_LIST: DataType = list(&PROGRESS, Constraint::Max(MAX_LIST as i128));
static AREA_ID_N: DataType = t::UINT32.nullable().constrained(Constraint::Desc);
static EPOCH_N: DataType = t::EPOCH_S.nullable();

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::SUPPORTED_AREAS, "SupportedAreas", &AREAS, "M"),
    AttributeDef::ro(attr::SUPPORTED_MAPS, "SupportedMaps", &MAPS, "MAPS"),
    AttributeDef::ro(attr::SELECTED_AREAS, "SelectedAreas", &AREA_IDS, "M"),
    // "desc" in the specification: optional, and left out by a device
    // that operates in several areas at once (App 1.17.6.4).
    AttributeDef::ro(attr::CURRENT_AREA, "CurrentArea", &AREA_ID_N, "O"),
    AttributeDef::ro(
        attr::ESTIMATED_END_TIME,
        "EstimatedEndTime",
        &EPOCH_N,
        "[CurrentArea]",
    )
    .q(quality::QUIETER_REPORTING),
    AttributeDef::ro(attr::PROGRESS, "Progress", &PROGRESS_LIST, "PROG"),
];

static SELECT_FIELDS: [Field; 1] = [f(0, "NewAreas", &AREA_IDS, "M")];
static SKIP_FIELDS: [Field; 1] = [f(0, "SkippedArea", &AREA_ID, "M")];
static SELECT_STATUS_VALUES: [EnumValue; 4] = [
    ev(0, "Success", "M"),
    ev(1, "UnsupportedArea", "M"),
    ev(2, "InvalidInMode", "M"),
    ev(3, "InvalidSet", "M"),
];
static SKIP_STATUS_VALUES: [EnumValue; 4] = [
    ev(0, "Success", "M"),
    ev(1, "InvalidAreaList", "M"),
    ev(2, "InvalidInMode", "M"),
    ev(3, "InvalidSkippedArea", "M"),
];
static SELECT_STATUS: DataType = enum8(&SELECT_STATUS_VALUES);
static SKIP_STATUS: DataType = enum8(&SKIP_STATUS_VALUES);
static TEXT: DataType = string(MAX_TEXT as i128);
static SELECT_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "Status", &SELECT_STATUS, "M"),
    f(1, "StatusText", &TEXT, "M"),
];
static SKIP_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "Status", &SKIP_STATUS, "M"),
    f(1, "StatusText", &TEXT, "M"),
];
static COMMANDS: [CommandDef; 4] = [
    CommandDef::request(
        cmd::SELECT_AREAS,
        "SelectAreas",
        Response::Command(cmd::SELECT_AREAS_RESPONSE),
        &SELECT_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::SELECT_AREAS_RESPONSE,
        "SelectAreasResponse",
        &SELECT_RESPONSE_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::SKIP_AREA,
        "SkipArea",
        Response::Command(cmd::SKIP_AREA_RESPONSE),
        &SKIP_FIELDS,
        "[CurrentArea | Progress]",
    ),
    CommandDef::response(
        cmd::SKIP_AREA_RESPONSE,
        "SkipAreaResponse",
        &SKIP_RESPONSE_FIELDS,
        "SkipArea",
    ),
];

/// The cluster definition (App 1.17).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Service Area",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// The name, floor and type of an area (LocationDescriptorStruct, Core
/// 7.19.2.49).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    /// LocationName, at most 128 bytes; may be empty.
    pub name: String,
    /// FloorNumber, `None` for null.
    pub floor: Option<i16>,
    /// AreaType: a tag of the Common Area namespace, `None` for null.
    pub area_type: Option<u8>,
}

/// A landmark and where the area lies relative to it
/// (LandmarkInfoStruct, App 1.17.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Landmark {
    /// LandmarkTag: a tag of the Common Landmark namespace.
    pub tag: u8,
    /// RelativePositionTag: a tag of the Common Relative Position
    /// namespace, or `None` (null) for near the landmark.
    pub position: Option<u8>,
}

/// What describes an area (AreaInfoStruct, App 1.17.5.2): a location, a
/// landmark, or both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AreaInfo {
    /// LocationInfo, `None` for null.
    pub location: Option<Location>,
    /// LandmarkInfo, `None` for null.
    pub landmark: Option<Landmark>,
}

impl AreaInfo {
    /// An area known by its name alone.
    pub fn named(name: &str) -> Self {
        Self {
            location: Some(Location {
                name: name.into(),
                floor: None,
                area_type: None,
            }),
            landmark: None,
        }
    }

    /// The rules of App 1.17.5.2: a name or some semantic data, and
    /// every tag within its namespace.
    fn valid(&self) -> bool {
        let tags_ok =
            self.location.as_ref().is_none_or(|l| {
                l.name.len() <= 128 && l.area_type.is_none_or(|t| t <= LAST_AREA_TAG)
            }) && self.landmark.is_none_or(|m| {
                m.tag <= LAST_LANDMARK_TAG
                    && m.position.is_none_or(|p| p <= LAST_RELATIVE_POSITION_TAG)
            });
        let meaningful = match &self.location {
            None => self.landmark.is_some(),
            Some(l) => {
                !l.name.is_empty()
                    || l.floor.is_some()
                    || l.area_type.is_some()
                    || self.landmark.is_some()
            }
        };
        tags_ok && meaningful
    }

    fn to_value(&self) -> Value {
        let location = self.location.as_ref().map_or(Value::Null, |l| {
            Value::Structure(vec![
                ctx(0, Value::Utf8(l.name.clone())),
                ctx(1, l.floor.map_or(Value::Null, |n| Value::Signed(n.into()))),
                ctx(2, super::opt_u(l.area_type)),
            ])
        });
        let landmark = self.landmark.map_or(Value::Null, |m| {
            Value::Structure(vec![
                ctx(0, Value::Unsigned(m.tag.into())),
                ctx(1, super::opt_u(m.position)),
            ])
        });
        Value::Structure(vec![ctx(0, location), ctx(1, landmark)])
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = members(v)?;
        let location = match m.get(&0)? {
            Value::Null => None,
            l => {
                let l = members(l)?;
                let Value::Utf8(name) = l.get(&0)? else {
                    return None;
                };
                let floor = match super::quiet::nullable_int(l.get(&1)?)? {
                    None => None,
                    Some(n) => Some(i16::try_from(n).ok()?),
                };
                Some(Location {
                    name: name.clone(),
                    floor,
                    area_type: tag(l.get(&2)?)?,
                })
            }
        };
        let landmark = match m.get(&1)? {
            Value::Null => None,
            l => {
                let l = members(l)?;
                Some(Landmark {
                    tag: tag(l.get(&0)?)??,
                    position: tag(l.get(&1)?)?,
                })
            }
        };
        Some(Self { location, landmark })
    }
}

/// A nullable tag value: `Some(None)` for null.
fn tag(v: &Value) -> Option<Option<u8>> {
    super::nullable(v)?
        .map(|n| u8::try_from(n).ok())
        .map_or(Some(None), |t| t.map(Some))
}

/// A map (MapStruct, App 1.17.5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Map {
    /// MapID, unique.
    pub id: u32,
    /// Name, at most 64 bytes, unique.
    pub name: String,
}

impl Map {
    /// A map.
    pub fn new(id: u32, name: &str) -> Self {
        Self {
            id,
            name: name.into(),
        }
    }
}

/// An area the device can operate in (AreaStruct, App 1.17.5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Area {
    /// AreaID, unique.
    pub id: u32,
    /// MapID: one of the supported maps, or `None` (null) when there are
    /// none.
    pub map: Option<u32>,
    /// AreaInfo.
    pub info: AreaInfo,
}

impl Area {
    /// An area known by name, on no map.
    pub fn named(id: u32, name: &str) -> Self {
        Self {
            id,
            map: None,
            info: AreaInfo::named(name),
        }
    }

    /// The same area on map `map`.
    pub fn on(mut self, map: u32) -> Self {
        self.map = Some(map);
        self
    }

    fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.id.into())),
            ctx(1, super::opt_u(self.map)),
            ctx(2, self.info.to_value()),
        ])
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = members(v)?;
        Some(Self {
            id: u32::try_from(super::uint(m.get(&0)?)?).ok()?,
            map: match super::nullable(m.get(&1)?)? {
                None => None,
                Some(n) => Some(u32::try_from(n).ok()?),
            },
            info: AreaInfo::from_value(m.get(&2)?)?,
        })
    }
}

/// How the device fares at one area (ProgressStruct, App 1.17.5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// AreaID: one of the supported areas.
    pub area: u32,
    /// Status: an OperationalStatusEnum ([`status`]).
    pub status: u8,
    /// TotalOperationalTime, in seconds: `None` when the field is left
    /// out, `Some(None)` for null; null unless Completed or Skipped.
    pub total: Option<Option<u32>>,
    /// EstimatedTime, in seconds: `None` when the field is left out,
    /// `Some(None)` for null.
    pub estimated: Option<Option<u32>>,
}

impl Progress {
    /// Pending at `area`, both times null.
    pub fn pending(area: u32) -> Self {
        Self {
            area,
            status: status::PENDING,
            total: Some(None),
            estimated: Some(None),
        }
    }

    fn to_value(self) -> Value {
        let mut v = vec![
            ctx(0, Value::Unsigned(self.area.into())),
            ctx(1, Value::Unsigned(self.status.into())),
        ];
        if let Some(t) = self.total {
            v.push(ctx(2, super::opt_u(t)));
        }
        if let Some(t) = self.estimated {
            v.push(ctx(3, super::opt_u(t)));
        }
        Value::Structure(v)
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = members(v)?;
        if m.keys().any(|k| *k > 3) {
            return None;
        }
        let time = |k: u8| -> Option<Option<Option<u32>>> {
            match m.get(&k) {
                None => Some(None),
                // A time too long for the field's 32 bits is unknown, so
                // null (App 1.17.5.5.3, 1.17.5.5.4).
                Some(v) => match super::nullable(v)? {
                    None => Some(Some(None)),
                    Some(n) => Some(Some(u32::try_from(n).ok())),
                },
            }
        };
        Some(Self {
            area: u32::try_from(super::uint(m.get(&0)?)?).ok()?,
            status: u8::try_from(super::uint(m.get(&1)?)?).ok()?,
            total: time(2)?,
            estimated: time(3)?,
        })
    }

    /// Done with, one way or the other.
    fn finished(&self) -> bool {
        matches!(self.status, status::SKIPPED | status::COMPLETED)
    }

    fn valid(&self) -> bool {
        self.status <= status::COMPLETED
            && (self.finished() || self.total.is_none_or(|t| t.is_none()))
    }
}

/// What the application is to do for a Service Area command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Operate in these areas from now on (SelectAreas): the selection as
    /// the node accepted it, without repeats; empty for anywhere.
    Select(Vec<u32>),
    /// Stop operating at `area`, if there now, and go on with the
    /// selected areas not yet skipped or completed (SkipArea); when
    /// `remaining` is empty, stop operating altogether.
    Skip {
        /// The area to skip.
        area: u32,
        /// The selected areas still to operate in, as far as the progress
        /// the node knows tells.
        remaining: Vec<u32>,
    },
}

/// A Service Area cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// SelectWhileRunning: the selection may change while the device
    /// operates.
    pub select_while_running: bool,
    /// ProgressReporting: the Progress attribute.
    pub progress: bool,
    /// Maps: SupportedMaps, with the maps at first start.
    pub maps: Option<Vec<Map>>,
    /// SupportedAreas at first start.
    pub areas: Vec<Area>,
    /// SelectedAreas at first start.
    pub selected: Vec<u32>,
    /// Whether CurrentArea is served: not by a device that operates in
    /// several areas at once.
    pub current_area: bool,
    /// Whether EstimatedEndTime is served (needs CurrentArea).
    pub estimated_end_time: bool,
    /// Whether SkipArea is served (needs CurrentArea or Progress).
    pub skip_area: bool,
    /// Whether the device cannot take a selection that spans maps (the
    /// floors of a house, say): such a selection is an InvalidSet.
    pub one_map_per_selection: bool,
    /// The Operational State cluster (or one derived from it) on the
    /// endpoint whose OperationalState tells whether the device is
    /// operating; `None` when there is none, the device being taken as
    /// idle.
    pub operation: Option<u32>,
}

impl Config {
    /// These areas, on no map, none selected; no features, no current
    /// area and no SkipArea.
    pub fn new(areas: Vec<Area>) -> Self {
        Self {
            select_while_running: false,
            progress: false,
            maps: None,
            areas,
            selected: Vec::new(),
            current_area: false,
            estimated_end_time: false,
            skip_area: false,
            one_map_per_selection: false,
            operation: None,
        }
    }

    /// Every element: all three features, CurrentArea, EstimatedEndTime
    /// and SkipArea, with these maps and areas.
    pub fn all(maps: Vec<Map>, areas: Vec<Area>) -> Self {
        Self {
            select_while_running: true,
            progress: true,
            maps: Some(maps),
            current_area: true,
            estimated_end_time: true,
            skip_area: true,
            ..Self::new(areas)
        }
    }
}

/// Whether a list of maps keeps the rules of App 1.17.6.2: at most 255,
/// unique IDs and names, names within 64 bytes.
fn maps_ok(maps: &[Map]) -> bool {
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    maps.len() <= MAX_LIST
        && maps
            .iter()
            .all(|m| m.name.len() <= 64 && ids.insert(m.id) && names.insert(m.name.as_str()))
}

/// Whether a list of areas keeps the rules of App 1.17.6.1 and
/// 1.17.5.4 against `maps`: unique IDs; with maps, each on one of them and
/// unique by map and description; without, on none and unique by
/// description.
fn areas_ok(areas: &[Area], maps: &[Map]) -> bool {
    let mut ids = BTreeSet::new();
    let mut seen: Vec<(Option<u32>, &AreaInfo)> = Vec::new();
    areas.len() <= MAX_LIST
        && areas.iter().all(|a| {
            let on_map = if maps.is_empty() {
                a.map.is_none()
            } else {
                a.map.is_some_and(|m| maps.iter().any(|x| x.id == m))
            };
            let key = (a.map, &a.info);
            let unique = !seen.contains(&key);
            seen.push(key);
            on_map && unique && a.info.valid() && ids.insert(a.id)
        })
}

/// Whether an operational state is one in which the device is operating
/// (or paused in an operation): Running or Paused.
fn operating_state(s: u8) -> bool {
    s == super::operational_state::state::RUNNING || s == super::operational_state::state::PAUSED
}

/// The fields of a SelectAreasResponse, for an application that answers
/// for its thing ([`crate::runtime::Node::complete_command_response`]).
pub fn select_response(status: u8, text: &str) -> Value {
    response(status, text)
}

/// The fields of a SkipAreaResponse, for an application that answers for
/// its thing.
pub fn skip_response(status: u8, text: &str) -> Value {
    response(status, text)
}

fn response(status: u8, text: &str) -> Value {
    let mut text = text.to_string();
    while text.len() > MAX_TEXT {
        text.pop();
    }
    Value::Structure(vec![
        ctx(0, Value::Unsigned(status.into())),
        ctx(1, Value::Utf8(text)),
    ])
}

fn ids(list: &[u32]) -> String {
    list.iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Clone)]
pub(crate) struct ServiceArea {
    config: Config,
    maps: Vec<Map>,
    areas: Vec<Area>,
    selected: Vec<u32>,
    current: Option<u32>,
    end_time: Option<u32>,
    progress: Vec<Progress>,
    /// The watched OperationalState, once known.
    state: Option<u8>,
    follows: bool,
}

impl ServiceArea {
    fn new(config: Config) -> Self {
        Self {
            maps: config.maps.clone().unwrap_or_default(),
            areas: config.areas.clone(),
            selected: config.selected.clone(),
            current: None,
            end_time: None,
            progress: Vec::new(),
            state: None,
            follows: false,
            config,
        }
    }

    fn supported(&self, area: u32) -> bool {
        self.areas.iter().any(|a| a.id == area)
    }

    fn operating(&self) -> bool {
        self.state.is_some_and(operating_state)
    }

    fn mark(&self, attribute: u32, out: &mut Out) {
        out.changed.push((ID, attribute));
        out.persist = true;
    }

    fn set_selected(&mut self, list: Vec<u32>, out: &mut Out) {
        if list != self.selected {
            self.selected = list;
            self.mark(attr::SELECTED_AREAS, out);
        }
    }

    fn set_progress(&mut self, list: Vec<Progress>, out: &mut Out) {
        if list != self.progress {
            self.progress = list;
            self.mark(attr::PROGRESS, out);
        }
    }

    /// CurrentArea; EstimatedEndTime goes null with it.
    fn set_current(&mut self, area: Option<u32>, out: &mut Out) {
        if area != self.current {
            self.current = area;
            self.mark(attr::CURRENT_AREA, out);
        }
        if area.is_none() {
            self.set_end_time(None, out);
        }
    }

    /// EstimatedEndTime, marked for report only on the changes App
    /// 1.17.6.5 allows: to or from 0 or null, or a decrease.
    fn set_end_time(&mut self, t: Option<u32>, out: &mut Out) {
        let before = self.end_time;
        if t == before {
            return;
        }
        self.end_time = t;
        let report = match (before, t) {
            (None, _) | (_, None) => true,
            (Some(b), Some(n)) => b == 0 || n == 0 || n < b,
        };
        if report {
            out.changed.push((ID, attr::ESTIMATED_END_TIME));
        }
    }

    /// After the areas changed: the selection, the current area and the
    /// progress keep only areas still supported (App 1.17.6.1).
    fn prune(&mut self, out: &mut Out) {
        let keep: BTreeSet<u32> = self.areas.iter().map(|a| a.id).collect();
        let selected = self
            .selected
            .iter()
            .copied()
            .filter(|a| keep.contains(a))
            .collect();
        self.set_selected(selected, out);
        if self.current.is_some_and(|c| !keep.contains(&c)) {
            self.set_current(None, out);
        }
        let progress = self
            .progress
            .iter()
            .copied()
            .filter(|p| keep.contains(&p.area))
            .collect();
        self.set_progress(progress, out);
    }

    fn area_list(v: &Value) -> Result<Vec<u32>, Status> {
        let Value::Array(items) = v else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        items
            .iter()
            .map(|e| {
                super::uint(&e.value)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)
            })
            .collect()
    }

    fn select(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(Value::Array(_)) = crate::fields::get(fields, 0) else {
            return super::status(Status::INVALID_COMMAND);
        };
        let Ok(asked) = Self::area_list(crate::fields::get(fields, 0).unwrap_or(&Value::Null))
        else {
            return super::status(Status::INVALID_COMMAND);
        };
        // A repeated area counts once, where it first appears.
        let mut seen = BTreeSet::new();
        let new: Vec<u32> = asked.into_iter().filter(|a| seen.insert(*a)).collect();
        let answer =
            |s: u8, text: &str| Invoked::Response(cmd::SELECT_AREAS_RESPONSE, response(s, text));
        let unknown: Vec<u32> = new
            .iter()
            .copied()
            .filter(|a| !self.supported(*a))
            .collect();
        if !unknown.is_empty() {
            return answer(
                select_status::UNSUPPORTED_AREA,
                &format!("not supported: {}", ids(&unknown)),
            );
        }
        if new == self.selected {
            return answer(select_status::SUCCESS, "");
        }
        if self.operating() && !self.config.select_while_running {
            return answer(
                select_status::INVALID_IN_MODE,
                "the device is operating; the areas can change once it stops",
            );
        }
        if self.config.one_map_per_selection {
            let maps: BTreeSet<Option<u32>> = new
                .iter()
                .filter_map(|a| self.areas.iter().find(|x| x.id == *a))
                .map(|a| a.map)
                .collect();
            if maps.len() > 1 {
                return answer(
                    select_status::INVALID_SET,
                    "the device cannot reach areas on different maps in one go",
                );
            }
        }
        if !self.follows {
            self.set_selected(new.clone(), out);
        }
        out.effects.push(Effect::ServiceArea(Action::Select(new)));
        answer(select_status::SUCCESS, "")
    }

    fn skip(&mut self, fields: &Value, out: &mut Out) -> Invoked {
        let Some(area) = crate::fields::uint(fields, 0).and_then(|n| u32::try_from(n).ok()) else {
            return super::status(Status::INVALID_COMMAND);
        };
        let answer =
            |s: u8, text: &str| Invoked::Response(cmd::SKIP_AREA_RESPONSE, response(s, text));
        if self.selected.is_empty() {
            return answer(
                skip_status::INVALID_AREA_LIST,
                "no areas are selected to skip among",
            );
        }
        if !self.supported(area) {
            return answer(
                skip_status::INVALID_SKIPPED_AREA,
                &format!("area {area} is not a supported area"),
            );
        }
        let idle = self.config.operation.is_some() && !self.operating();
        let lost = self.config.current_area && self.current.is_none();
        if idle || lost {
            return answer(
                skip_status::INVALID_IN_MODE,
                if idle {
                    "the device is not operating"
                } else {
                    "the device does not know which area it is in"
                },
            );
        }
        let mut progress = self.progress.clone();
        if let Some(p) = progress
            .iter_mut()
            .find(|p| p.area == area && !p.finished())
        {
            p.status = status::SKIPPED;
        }
        let remaining: Vec<u32> = self
            .selected
            .iter()
            .copied()
            .filter(|a| *a != area)
            .filter(|a| !progress.iter().any(|p| p.area == *a && p.finished()))
            .collect();
        if !self.follows && self.config.progress {
            self.set_progress(progress, out);
        }
        out.effects
            .push(Effect::ServiceArea(Action::Skip { area, remaining }));
        answer(skip_status::SUCCESS, "")
    }

    /// An entry's EstimatedTime, once known, stays as it was while the
    /// list keeps the same areas; only a list laid out anew (another set
    /// of areas) brings new estimates (App 1.17.5.5.4), which spares
    /// subscribers a report for every revised guess. A revision to null
    /// (the estimate is no longer known, or too long for the field) is
    /// not a guess revised but a must, so it is taken.
    fn hold_estimates(&self, list: &mut [Progress]) {
        let areas = |l: &[Progress]| l.iter().map(|p| p.area).collect::<BTreeSet<_>>();
        if areas(list) != areas(&self.progress) {
            return;
        }
        for p in list.iter_mut() {
            let before = self.progress.iter().find(|b| b.area == p.area);
            if let (Some(Some(Some(t))), Some(Some(_))) = (before.map(|b| b.estimated), p.estimated)
            {
                p.estimated = Some(Some(t));
            }
        }
    }

    fn parse_progress(&self, v: &Value) -> Result<Vec<Progress>, Status> {
        let Value::Array(items) = v else {
            return Err(Status::INVALID_DATA_TYPE);
        };
        let mut seen = BTreeSet::new();
        let list: Vec<Progress> = items
            .iter()
            .map(|e| Progress::from_value(&e.value).ok_or(Status::CONSTRAINT_ERROR))
            .collect::<Result<_, _>>()?;
        let ok = list.len() <= MAX_LIST
            && list
                .iter()
                .all(|p| p.valid() && self.supported(p.area) && seen.insert(p.area));
        ok.then_some(list).ok_or(Status::CONSTRAINT_ERROR)
    }
}

impl Part for ServiceArea {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let c = &self.config;
        let mut i = InstanceConfig::default();
        if c.select_while_running {
            i.feature_map |= feature::SELRUN;
        }
        if c.progress {
            i.feature_map |= feature::PROG;
        }
        if c.maps.is_some() {
            i.feature_map |= feature::MAPS;
        }
        if c.current_area {
            i.attributes.insert(attr::CURRENT_AREA);
        }
        if c.estimated_end_time {
            i.attributes.insert(attr::ESTIMATED_END_TIME);
        }
        if c.skip_area {
            i.commands.insert(cmd::SKIP_AREA);
        }
        i
    }

    /// The areas and maps keep their rules, the selection is of supported
    /// areas without repeats, EstimatedEndTime goes with CurrentArea and
    /// SkipArea with CurrentArea or Progress.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let maps = c.maps.clone().unwrap_or_default();
        let mut seen = BTreeSet::new();
        let ok = maps_ok(&maps)
            && areas_ok(&c.areas, &maps)
            && c.selected
                .iter()
                .all(|a| seen.insert(*a) && c.areas.iter().any(|x| x.id == *a))
            && (!c.estimated_end_time || c.current_area)
            && (!c.skip_area || c.current_area || c.progress);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let list = |v: Vec<Value>| Value::Array(v.into_iter().map(Element::anonymous).collect());
        match attribute {
            attr::SUPPORTED_AREAS => Ok(list(self.areas.iter().map(Area::to_value).collect())),
            attr::SUPPORTED_MAPS if c.maps.is_some() => Ok(list(
                self.maps
                    .iter()
                    .map(|m| {
                        Value::Structure(vec![
                            ctx(0, Value::Unsigned(m.id.into())),
                            ctx(1, Value::Utf8(m.name.clone())),
                        ])
                    })
                    .collect(),
            )),
            attr::SELECTED_AREAS => Ok(list(
                self.selected
                    .iter()
                    .map(|a| Value::Unsigned((*a).into()))
                    .collect(),
            )),
            attr::CURRENT_AREA if c.current_area => Ok(super::opt_u(self.current)),
            attr::ESTIMATED_END_TIME if c.estimated_end_time => Ok(super::opt_u(self.end_time)),
            attr::PROGRESS if c.progress => {
                Ok(list(self.progress.iter().map(|p| p.to_value()).collect()))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        match command {
            cmd::SELECT_AREAS => self.select(fields, out),
            cmd::SKIP_AREA if self.config.skip_area => self.skip(fields, out),
            _ => super::status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// What the thing knows: its areas and maps (not while it operates,
    /// App 1.17.6.1, 1.17.6.2), the areas it took, where it is, when it
    /// expects to finish there, and how far it got.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let c = &self.config;
        match attribute {
            attr::SUPPORTED_AREAS => {
                let Value::Array(items) = value else {
                    return Err(Status::INVALID_DATA_TYPE);
                };
                let areas: Vec<Area> = items
                    .iter()
                    .map(|e| Area::from_value(&e.value).ok_or(Status::CONSTRAINT_ERROR))
                    .collect::<Result<_, _>>()?;
                if !areas_ok(&areas, &self.maps) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if areas == self.areas {
                    return Ok(());
                }
                if self.operating() {
                    return Err(Status::INVALID_IN_STATE);
                }
                self.areas = areas;
                self.mark(attr::SUPPORTED_AREAS, out);
                self.prune(out);
            }
            attr::SUPPORTED_MAPS if c.maps.is_some() => {
                let Value::Array(items) = value else {
                    return Err(Status::INVALID_DATA_TYPE);
                };
                let maps: Vec<Map> = items
                    .iter()
                    .map(|e| {
                        let m = members(&e.value)?;
                        let Value::Utf8(name) = m.get(&1)? else {
                            return None;
                        };
                        Some(Map {
                            id: u32::try_from(super::uint(m.get(&0)?)?).ok()?,
                            name: name.clone(),
                        })
                    })
                    .collect::<Option<_>>()
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if !maps_ok(&maps) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                if maps == self.maps {
                    return Ok(());
                }
                if self.operating() {
                    return Err(Status::INVALID_IN_STATE);
                }
                self.maps = maps;
                self.mark(attr::SUPPORTED_MAPS, out);
                // The areas follow their maps (App 1.17.6.2): those whose
                // map is gone, or on a map when there are none, go.
                let maps = &self.maps;
                let kept: Vec<Area> = self
                    .areas
                    .iter()
                    .filter(|a| match a.map {
                        None => maps.is_empty(),
                        Some(m) => maps.iter().any(|x| x.id == m),
                    })
                    .cloned()
                    .collect();
                if kept != self.areas {
                    self.areas = kept;
                    self.mark(attr::SUPPORTED_AREAS, out);
                    self.prune(out);
                }
            }
            attr::SELECTED_AREAS => {
                let list = Self::area_list(value)?;
                let mut seen = BTreeSet::new();
                if !list.iter().all(|a| self.supported(*a) && seen.insert(*a)) {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set_selected(list, out);
            }
            attr::CURRENT_AREA if c.current_area => {
                let area = match super::nullable(value).ok_or(Status::INVALID_DATA_TYPE)? {
                    None => None,
                    Some(n) => Some(
                        u32::try_from(n)
                            .ok()
                            .filter(|a| self.supported(*a))
                            .ok_or(Status::CONSTRAINT_ERROR)?,
                    ),
                };
                self.set_current(area, out);
            }
            attr::ESTIMATED_END_TIME if c.estimated_end_time => {
                let t = match super::nullable(value).ok_or(Status::INVALID_DATA_TYPE)? {
                    None => None,
                    Some(n) => Some(u32::try_from(n).map_err(|_| Status::CONSTRAINT_ERROR)?),
                };
                // No end time without a current area (App 1.17.6.5).
                if t.is_some() && self.current.is_none() {
                    return Err(Status::CONSTRAINT_ERROR);
                }
                self.set_end_time(t, out);
            }
            attr::PROGRESS if c.progress => {
                let mut list = self.parse_progress(value)?;
                self.hold_estimates(&mut list);
                self.set_progress(list, out);
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn watches(&self) -> Option<(u32, u32)> {
        self.config
            .operation
            .map(|c| (c, super::operational_state::attr::OPERATIONAL_STATE))
    }

    /// The device's operational state: an operation that starts with
    /// areas selected lays out the progress, each area Pending; one that
    /// ends in an error skips the areas not done (App 1.17.6.6).
    fn watched(&mut self, value: &Value, out: &mut Out) {
        let Some(s) = super::uint(value).and_then(|n| u8::try_from(n).ok()) else {
            return;
        };
        let before = self.state.replace(s);
        let Some(before) = before else {
            return;
        };
        if !self.config.progress || before == s {
            return;
        }
        if !operating_state(before) && operating_state(s) && !self.selected.is_empty() {
            let list = self
                .selected
                .iter()
                .map(|a| Progress::pending(*a))
                .collect();
            self.set_progress(list, out);
        } else if operating_state(before) && s == super::operational_state::state::ERROR {
            let list = self
                .progress
                .iter()
                .map(|p| {
                    let mut p = *p;
                    if matches!(p.status, status::PENDING | status::OPERATING) {
                        p.status = status::SKIPPED;
                    }
                    p
                })
                .collect();
            self.set_progress(list, out);
        }
    }

    fn save(&self) -> Option<Value> {
        let list = |v: Vec<Value>| Value::Array(v.into_iter().map(Element::anonymous).collect());
        Some(Value::Structure(vec![
            ctx(0, self.read(attr::SUPPORTED_AREAS, 0).ok()?),
            ctx(
                1,
                list(
                    self.maps
                        .iter()
                        .map(|m| {
                            Value::Structure(vec![
                                ctx(0, Value::Unsigned(m.id.into())),
                                ctx(1, Value::Utf8(m.name.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            ctx(2, self.read(attr::SELECTED_AREAS, 0).ok()?),
            ctx(
                3,
                list(self.progress.iter().map(|p| p.to_value()).collect()),
            ),
        ]))
    }

    /// What was saved, as far as it still keeps the rules; anything else
    /// stays as configured.
    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let mut out = Out::default();
        let follows = std::mem::replace(&mut self.follows, false);
        let state = self.state.take();
        if self.config.maps.is_some()
            && let Some(v) = crate::fields::get(saved, 1)
        {
            let _ = self.report(attr::SUPPORTED_MAPS, v, 0, &mut out);
        }
        if let Some(v) = crate::fields::get(saved, 0) {
            let _ = self.report(attr::SUPPORTED_AREAS, v, 0, &mut out);
        }
        if let Some(v) = crate::fields::get(saved, 2) {
            let _ = self.report(attr::SELECTED_AREAS, v, 0, &mut out);
        }
        if self.config.progress
            && let Some(v) = crate::fields::get(saved, 3)
        {
            let _ = self.report(attr::PROGRESS, v, 0, &mut out);
        }
        self.follows = follows;
        self.state = state;
        Ok(())
    }
}

impl super::Device {
    /// With a Service Area cluster (App 1.17). [`Config::operation`], if
    /// set, names an Operational State cluster (or one derived from it)
    /// the device needs beside it.
    pub fn with_service_area(self, config: Config) -> Self {
        self.with_part(ServiceArea::new(config))
    }
}
