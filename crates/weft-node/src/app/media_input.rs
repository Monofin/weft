//! The Media Input cluster (App 6.9): the inputs of a media device (HDMI
//! ports, tuners, its own apps), which one is selected, and with
//! NameUpdates their names.
//!
//! InputList and CurrentInput are the thing's: it reports them
//! ([`crate::runtime::Node::report_attribute`]). A command for an input
//! not in the list is refused at once; the others go to the thing as
//! [`Request`]s. On a device that does not follow its thing, SelectInput
//! and RenameInput also change the attributes at once.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::media::{Request, entries, u8_of};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0507;
/// ClusterRevision (App 6.9.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 6.9.4).
pub mod feature {
    /// NameUpdates (NU).
    pub const NU: u32 = 1 << 0;
}

/// Attribute IDs (App 6.9.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const INPUT_LIST: u32 = 0x0000;
    pub const CURRENT_INPUT: u32 = 0x0001;
}

/// Command IDs (App 6.9.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SELECT_INPUT: u32 = 0x00;
    pub const SHOW_INPUT_STATUS: u32 = 0x01;
    pub const HIDE_INPUT_STATUS: u32 = 0x02;
    pub const RENAME_INPUT: u32 = 0x03;
}

/// InputTypeEnum (App 6.9.5.1).
pub mod input_type {
    #![allow(missing_docs)]
    pub const INTERNAL: u8 = 0;
    pub const AUX: u8 = 1;
    pub const COAX: u8 = 2;
    pub const COMPOSITE: u8 = 3;
    pub const HDMI: u8 = 4;
    pub const INPUT: u8 = 5;
    pub const LINE: u8 = 6;
    pub const OPTICAL: u8 = 7;
    pub const VIDEO: u8 = 8;
    pub const SCART: u8 = 9;
    pub const USB: u8 = 10;
    pub const OTHER: u8 = 11;
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "NU",
    name: "NameUpdates",
    conformance: "O",
}];

static INPUT_TYPE: DataType = enum8(&[
    ev(0, "Internal", "M"),
    ev(1, "Aux", "M"),
    ev(2, "Coax", "M"),
    ev(3, "Composite", "M"),
    ev(4, "HDMI", "M"),
    ev(5, "Input", "M"),
    ev(6, "Line", "M"),
    ev(7, "Optical", "M"),
    ev(8, "Video", "M"),
    ev(9, "SCART", "M"),
    ev(10, "USB", "M"),
    ev(11, "Other", "M"),
]);
static INFO_FIELDS: [Field; 4] = [
    f(0, "Index", &t::UINT8, "M"),
    f(1, "InputType", &INPUT_TYPE, "M"),
    f(2, "Name", &t::STRING, "M"),
    f(3, "Description", &t::STRING, "M"),
];
static INFO_STRUCT: StructDef = StructDef {
    name: "InputInfoStruct",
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

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::INPUT_LIST, "InputList", &INFOS, "M"),
    AttributeDef::ro(attr::CURRENT_INPUT, "CurrentInput", &t::UINT8, "M"),
];

static INDEX_FIELDS: [Field; 1] = [f(0, "Index", &t::UINT8, "M")];
static RENAME_FIELDS: [Field; 2] = [f(0, "Index", &t::UINT8, "M"), f(1, "Name", &t::STRING, "M")];
static COMMANDS: [CommandDef; 4] = [
    CommandDef::request(
        cmd::SELECT_INPUT,
        "SelectInput",
        Response::Status,
        &INDEX_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::SHOW_INPUT_STATUS,
        "ShowInputStatus",
        Response::Status,
        &[],
        "M",
    ),
    CommandDef::request(
        cmd::HIDE_INPUT_STATUS,
        "HideInputStatus",
        Response::Status,
        &[],
        "M",
    ),
    CommandDef::request(
        cmd::RENAME_INPUT,
        "RenameInput",
        Response::Status,
        &RENAME_FIELDS,
        "NU",
    )
    .privilege(Privilege::Manage),
];

/// The cluster definition (App 6.9).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Media Input",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// An input of the device (InputInfoStruct, App 6.9.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputInfo {
    /// Index, unique in the list.
    pub index: u8,
    /// InputTypeEnum ([`input_type`]).
    pub input_type: u8,
    /// Name, such as "HDMI 1"; may be blank.
    pub name: String,
    /// The user's description; may be blank.
    pub description: String,
}

impl InputInfo {
    /// An input with a name and no description.
    pub fn new(index: u8, input_type: u8, name: &str) -> Self {
        Self {
            index,
            input_type,
            name: name.into(),
            description: String::new(),
        }
    }

    fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.index.into())),
            ctx(1, Value::Unsigned(self.input_type.into())),
            ctx(2, Value::Utf8(self.name.clone())),
            ctx(3, Value::Utf8(self.description.clone())),
        ])
    }

    fn from_value(v: &Value) -> Option<Self> {
        let s = |tag| crate::fields::string(v, tag).map(str::to_owned);
        Some(Self {
            index: u8_of(v, 0)?,
            input_type: u8_of(v, 1).filter(|t| *t <= input_type::OTHER)?,
            name: s(2)?,
            description: s(3)?,
        })
    }
}

/// A Media Input cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// NameUpdates: RenameInput is served.
    pub name_updates: bool,
    /// InputList at first start, until the thing reports its own.
    pub inputs: Vec<InputInfo>,
    /// CurrentInput at first start: an index in the list.
    pub current: u8,
}

fn valid_list(l: &[InputInfo]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    l.iter()
        .all(|i| seen.insert(i.index) && i.input_type <= input_type::OTHER)
}

fn list_value(l: &[InputInfo]) -> Value {
    Value::Array(l.iter().map(|i| Element::anonymous(i.to_value())).collect())
}

fn parse_list(v: &Value) -> Option<Vec<InputInfo>> {
    let l: Option<Vec<_>> = entries(v)?
        .iter()
        .map(|e| InputInfo::from_value(&e.value))
        .collect();
    l.filter(|l| valid_list(l))
}

#[derive(Clone)]
pub(crate) struct MediaInput {
    config: Config,
    inputs: Vec<InputInfo>,
    current: u8,
    follows: bool,
}

impl MediaInput {
    fn has(&self, index: u8) -> bool {
        self.inputs.iter().any(|i| i.index == index)
    }

    fn set_current(&mut self, index: u8, out: &mut Out) {
        if self.current != index {
            self.current = index;
            out.changed.push((ID, attr::CURRENT_INPUT));
            out.persist = true;
        }
    }

    fn set_list(&mut self, l: Vec<InputInfo>, out: &mut Out) {
        if self.inputs != l {
            self.inputs = l;
            out.changed.push((ID, attr::INPUT_LIST));
            out.persist = true;
        }
    }
}

impl Part for MediaInput {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: if self.config.name_updates {
                feature::NU
            } else {
                0
            },
            ..Default::default()
        }
    }

    /// Unique indices of known types, and the current input among them.
    fn check(&self) -> Result<(), ()> {
        (valid_list(&self.config.inputs)
            && self
                .config
                .inputs
                .iter()
                .any(|i| i.index == self.config.current))
        .then_some(())
        .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::INPUT_LIST => Ok(list_value(&self.inputs)),
            attr::CURRENT_INPUT => Ok(Value::Unsigned(self.current.into())),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        let request = match command {
            cmd::SELECT_INPUT | cmd::RENAME_INPUT => {
                let Some(index) = u8_of(fields, 0) else {
                    return status(Status::INVALID_COMMAND);
                };
                // An index that names no input of the list.
                if !self.has(index) {
                    return status(Status::INVALID_COMMAND);
                }
                if command == cmd::SELECT_INPUT {
                    if !self.follows {
                        self.set_current(index, out);
                    }
                    Request::SelectInput { index }
                } else {
                    if !self.config.name_updates {
                        return status(Status::UNSUPPORTED_COMMAND);
                    }
                    let Some(name) = crate::fields::string(fields, 1) else {
                        return status(Status::INVALID_COMMAND);
                    };
                    if !self.follows {
                        let mut l = self.inputs.clone();
                        if let Some(i) = l.iter_mut().find(|i| i.index == index) {
                            i.name = name.to_owned();
                        }
                        self.set_list(l, out);
                    }
                    Request::RenameInput {
                        index,
                        name: name.to_owned(),
                    }
                }
            }
            cmd::SHOW_INPUT_STATUS => Request::ShowInputStatus,
            cmd::HIDE_INPUT_STATUS => Request::HideInputStatus,
            _ => return status(Status::UNSUPPORTED_COMMAND),
        };
        out.effects.push(Effect::Media(request));
        status(Status::SUCCESS)
    }

    /// The inputs as the thing has them, and the one selected: an index
    /// in the list.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::INPUT_LIST => {
                let l = parse_list(value).ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_list(l, out);
                Ok(())
            }
            attr::CURRENT_INPUT => {
                let i = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|i| self.has(*i))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set_current(i, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, list_value(&self.inputs)),
            ctx(1, Value::Unsigned(self.current.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let Some(l) = crate::fields::get(saved, 0).and_then(parse_list) else {
            return Ok(());
        };
        if let Some(c) = u8_of(saved, 1).filter(|c| l.iter().any(|i| i.index == *c)) {
            self.inputs = l;
            self.current = c;
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Media Input cluster (App 6.9).
    pub fn with_media_input(self, config: Config) -> Self {
        self.with_part(MediaInput {
            inputs: config.inputs.clone(),
            current: config.current,
            follows: false,
            config,
        })
    }
}
