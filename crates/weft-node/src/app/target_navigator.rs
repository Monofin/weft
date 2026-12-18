//! The Target Navigator cluster (App 6.11): named places in a player's or
//! content app's UI ("Settings", "Search"), which one is in front, and a
//! command to go to one.
//!
//! TargetList and CurrentTarget are the thing's to report. NavigateTarget
//! to an identifier not in the list is answered TargetNotFound at once;
//! otherwise the thing navigates (a [`Request::NavigateTarget`]) and may
//! answer NotAllowed or add data with [`response_fields`]. On a device that
//! does not follow its thing, CurrentTarget moves at once. With the
//! TargetUpdated event, each change of the list or the current target
//! raises one; the thing adds its own data by reporting the event
//! ([`crate::runtime::Node::report_event`]).

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, InstanceConfig, Response,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::media::{Request, entries, u8_of};
use super::{Call, Effect, Out, Part, ctx};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f, octstr};

/// Cluster ID.
pub const ID: u32 = 0x0505;
/// ClusterRevision (App 6.11.1).
pub const REVISION: u16 = 2;
/// CurrentTarget when no target is in front.
pub const NONE: u8 = 0xFF;

/// Attribute IDs (App 6.11.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const TARGET_LIST: u32 = 0x0000;
    pub const CURRENT_TARGET: u32 = 0x0001;
}

/// Command IDs (App 6.11.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const NAVIGATE_TARGET: u32 = 0x00;
    pub const NAVIGATE_TARGET_RESPONSE: u32 = 0x01;
}

/// Event IDs (App 6.11.7).
pub mod event {
    #![allow(missing_docs)]
    pub const TARGET_UPDATED: u32 = 0x00;
}

/// StatusEnum (App 6.11.4.1).
pub mod nav_status {
    #![allow(missing_docs)]
    pub const SUCCESS: u8 = 0;
    pub const TARGET_NOT_FOUND: u8 = 1;
    pub const NOT_ALLOWED: u8 = 2;
}

static STATUS: DataType = enum8(&[
    ev(0, "Success", "M"),
    ev(1, "TargetNotFound", "M"),
    ev(2, "NotAllowed", "M"),
]);
static IDENTIFIER: DataType = t::UINT8.constrained(Constraint::Max(254));
static INFO_FIELDS: [Field; 2] = [
    f(0, "Identifier", &IDENTIFIER, "M"),
    f(1, "Name", &t::STRING, "M"),
];
static INFO_STRUCT: StructDef = StructDef {
    name: "TargetInfoStruct",
    fields: &INFO_FIELDS,
    fabric_scoped: false,
};
static INFO: DataType = DataType {
    kind: Kind::Struct(&INFO_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static INFOS: DataType = DataType {
    kind: Kind::List(&INFO),
    nullable: false,
    constraint: Constraint::All,
};
static CURRENT: DataType = t::UINT8.constrained(Constraint::Desc);

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::TARGET_LIST, "TargetList", &INFOS, "M"),
    AttributeDef::ro(attr::CURRENT_TARGET, "CurrentTarget", &CURRENT, "O"),
];

static NAVIGATE_FIELDS: [Field; 2] = [
    f(0, "Target", &t::UINT8, "M"),
    f(1, "Data", &t::STRING, "O"),
];
static RESPONSE_FIELDS: [Field; 2] = [f(0, "Status", &STATUS, "M"), f(1, "Data", &t::STRING, "O")];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::NAVIGATE_TARGET,
        "NavigateTarget",
        Response::Command(cmd::NAVIGATE_TARGET_RESPONSE),
        &NAVIGATE_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::NAVIGATE_TARGET_RESPONSE,
        "NavigateTargetResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
];

static DATA: DataType = octstr(Constraint::Max(900));
static EVENT_FIELDS: [Field; 3] = [
    f(0, "TargetList", &INFOS, "O"),
    f(1, "CurrentTarget", &CURRENT, "O"),
    f(2, "Data", &DATA, "O"),
];
static EVENTS: [EventDef; 1] = [event_def(
    event::TARGET_UPDATED,
    "TargetUpdated",
    Priority::Info,
    &EVENT_FIELDS,
    "O",
)];

/// The cluster definition (App 6.11).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Target Navigator",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The fields of a NavigateTargetResponse, for a thing that answers a
/// NavigateTarget itself
/// ([`crate::runtime::Node::complete_command_response`]).
pub fn response_fields(nav_status: u8, data: Option<&str>) -> Value {
    let mut m = vec![ctx(0, Value::Unsigned(nav_status.into()))];
    if let Some(d) = data {
        m.push(ctx(1, Value::Utf8(d.into())));
    }
    Value::Structure(m)
}

/// A navigable target (TargetInfoStruct, App 6.11.4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetInfo {
    /// Identifier, 0 to 254, unique in the list.
    pub identifier: u8,
    /// Name.
    pub name: String,
}

impl TargetInfo {
    /// A target.
    pub fn new(identifier: u8, name: &str) -> Self {
        Self {
            identifier,
            name: name.into(),
        }
    }
}

/// A Target Navigator cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// TargetList at first start, until the thing reports its own.
    pub targets: Vec<TargetInfo>,
    /// CurrentTarget, if served: its value at first start ([`NONE`] for
    /// none in front).
    pub current: Option<u8>,
    /// Whether the cluster raises TargetUpdated.
    pub target_updated: bool,
}

fn valid_list(l: &[TargetInfo]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    l.iter()
        .all(|t| t.identifier <= 254 && seen.insert(t.identifier))
}

fn list_value(l: &[TargetInfo]) -> Value {
    Value::Array(
        l.iter()
            .map(|t| {
                Element::anonymous(Value::Structure(vec![
                    ctx(0, Value::Unsigned(t.identifier.into())),
                    ctx(1, Value::Utf8(t.name.clone())),
                ]))
            })
            .collect(),
    )
}

fn parse_list(v: &Value) -> Option<Vec<TargetInfo>> {
    let l: Option<Vec<_>> = entries(v)?
        .iter()
        .map(|e| {
            Some(TargetInfo {
                identifier: u8_of(&e.value, 0)?,
                name: crate::fields::string(&e.value, 1)?.to_owned(),
            })
        })
        .collect();
    l.filter(|l| valid_list(l))
}

#[derive(Clone)]
pub(crate) struct TargetNavigator {
    config: Config,
    targets: Vec<TargetInfo>,
    current: u8,
    follows: bool,
}

impl TargetNavigator {
    fn has(&self, id: u8) -> bool {
        self.targets.iter().any(|t| t.identifier == id)
    }

    /// TargetUpdated with the list when it changed, the current target
    /// when served, and the thing's data.
    fn updated(&self, list: bool, data: Option<Vec<u8>>, out: &mut Out) {
        if !self.config.target_updated {
            return;
        }
        let mut m = Vec::new();
        if list {
            m.push(ctx(0, list_value(&self.targets)));
        }
        if self.config.current.is_some() {
            m.push(ctx(1, Value::Unsigned(self.current.into())));
        }
        if let Some(d) = data {
            m.push(ctx(2, Value::Bytes(d)));
        }
        out.events.push((
            ID,
            event::TARGET_UPDATED,
            Priority::Info,
            Value::Structure(m),
        ));
    }

    fn set_current(&mut self, id: u8, out: &mut Out) {
        if self.config.current.is_some() && self.current != id {
            self.current = id;
            out.changed.push((ID, attr::CURRENT_TARGET));
            out.persist = true;
            self.updated(false, None, out);
        }
    }
}

impl Part for TargetNavigator {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.current.is_some() {
            i.attributes.insert(attr::CURRENT_TARGET);
        }
        if self.config.target_updated {
            i.events.insert(event::TARGET_UPDATED);
        }
        i
    }

    /// Unique identifiers up to 254; a current target among them or none.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        (valid_list(&c.targets)
            && c.current
                .is_none_or(|n| n == NONE || c.targets.iter().any(|t| t.identifier == n)))
        .then_some(())
        .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::TARGET_LIST => Ok(list_value(&self.targets)),
            attr::CURRENT_TARGET if self.config.current.is_some() => {
                Ok(Value::Unsigned(self.current.into()))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// NavigateTarget (App 6.11.6.1): to a target of the list.
    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::NAVIGATE_TARGET {
            return super::status(Status::UNSUPPORTED_COMMAND);
        }
        let Some(target) = u8_of(fields, 0) else {
            return super::status(Status::INVALID_COMMAND);
        };
        if !self.has(target) {
            return Invoked::Response(
                cmd::NAVIGATE_TARGET_RESPONSE,
                response_fields(nav_status::TARGET_NOT_FOUND, None),
            );
        }
        if !self.follows {
            self.set_current(target, out);
        }
        out.effects.push(Effect::Media(Request::NavigateTarget {
            target,
            data: crate::fields::string(fields, 1).map(str::to_owned),
        }));
        Invoked::Response(
            cmd::NAVIGATE_TARGET_RESPONSE,
            response_fields(nav_status::SUCCESS, None),
        )
    }

    /// The targets as the thing has them, and the one in front: one of
    /// them or [`NONE`]. A list without the current target leaves none
    /// in front.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::TARGET_LIST => {
                let l = parse_list(value).ok_or(Status::CONSTRAINT_ERROR)?;
                if l == self.targets {
                    return Ok(());
                }
                self.targets = l;
                out.changed.push((ID, attr::TARGET_LIST));
                out.persist = true;
                if self.config.current.is_some() && self.current != NONE && !self.has(self.current)
                {
                    self.current = NONE;
                    out.changed.push((ID, attr::CURRENT_TARGET));
                }
                self.updated(true, None, out);
                Ok(())
            }
            attr::CURRENT_TARGET if self.config.current.is_some() => {
                let n = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|n| *n == NONE || self.has(*n))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_current(n, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// TargetUpdated as the thing raises it, with its data (at most 900
    /// bytes); the node fills in the current target.
    fn occurred(
        &mut self,
        ev: u32,
        fields: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if ev != event::TARGET_UPDATED || !self.config.target_updated {
            return Err(Status::UNSUPPORTED_EVENT);
        }
        let data = match crate::fields::get(fields, 2) {
            None => None,
            Some(Value::Bytes(b)) if b.len() <= 900 => Some(b.clone()),
            Some(_) => return Err(Status::CONSTRAINT_ERROR),
        };
        self.updated(false, data, out);
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, list_value(&self.targets)),
            ctx(1, Value::Unsigned(self.current.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(l) = crate::fields::get(saved, 0).and_then(parse_list) {
            let c = u8_of(saved, 1)
                .filter(|c| *c == NONE || l.iter().any(|t| t.identifier == *c))
                .unwrap_or(NONE);
            self.targets = l;
            if self.config.current.is_some() {
                self.current = c;
            }
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Target Navigator cluster (App 6.11).
    pub fn with_target_navigator(self, config: Config) -> Self {
        self.with_part(TargetNavigator {
            targets: config.targets.clone(),
            current: config.current.unwrap_or(NONE),
            follows: false,
            config,
        })
    }
}
