//! The Audio Output cluster (App 6.5): the audio outputs of a video
//! player, which one is in use, and (NameUpdates) their names, which
//! users may change.
//!
//! The node keeps the list and runs SelectOutput and RenameOutput itself,
//! handing what to do to the application as an
//! [`Effect::AudioOutput`](super::Effect::AudioOutput); a device that
//! follows its thing's reports changes nothing until the thing reports
//! OutputList or CurrentOutput. The names given by RenameOutput are kept
//! across restarts.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x050B;
/// ClusterRevision (App 6.5.1).
pub const REVISION: u16 = 1;

/// Feature bits (App 6.5.4).
pub mod feature {
    /// NameUpdates (NU).
    pub const NAME_UPDATES: u32 = 1 << 0;
}

/// Attribute IDs (App 6.5.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const OUTPUT_LIST: u32 = 0x0000;
    pub const CURRENT_OUTPUT: u32 = 0x0001;
}

/// Command IDs (App 6.5.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SELECT_OUTPUT: u32 = 0x00;
    pub const RENAME_OUTPUT: u32 = 0x01;
}

/// OutputTypeEnum (App 6.5.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OutputType {
    /// HDMI.
    Hdmi = 0,
    /// Bluetooth.
    Bt = 1,
    /// Optical.
    Optical = 2,
    /// Headphone.
    Headphone = 3,
    /// Built in.
    Internal = 4,
    /// Any other.
    Other = 5,
}

impl OutputType {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Hdmi,
            1 => Self::Bt,
            2 => Self::Optical,
            3 => Self::Headphone,
            4 => Self::Internal,
            5 => Self::Other,
            _ => return None,
        })
    }
}

/// An audio output (OutputInfoStruct, App 6.5.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputInfo {
    /// Index, unique in the list.
    pub index: u8,
    /// OutputType.
    pub output_type: OutputType,
    /// Name, at most 32 bytes; may be empty.
    pub name: String,
}

impl OutputInfo {
    /// An output.
    pub fn new(index: u8, output_type: OutputType, name: &str) -> Self {
        Self {
            index,
            output_type,
            name: name.into(),
        }
    }

    fn encode(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.index.into())),
            ctx(1, Value::Unsigned(self.output_type as u64)),
            ctx(2, Value::Utf8(self.name.clone())),
        ])
    }

    fn decode(v: &Value) -> Option<Self> {
        let name = crate::fields::string(v, 2)?;
        (name.len() <= 32).then_some(())?;
        Some(Self {
            index: u8::try_from(crate::fields::uint(v, 0)?).ok()?,
            output_type: OutputType::from_u8(u8::try_from(crate::fields::uint(v, 1)?).ok()?)?,
            name: name.into(),
        })
    }
}

/// What the thing is to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Play through the output with this index.
    Select(u8),
    /// Call the output with this index by this name, in the device's own
    /// menus too.
    Rename {
        /// The output's index.
        index: u8,
        /// Its new name.
        name: String,
    },
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "NU",
    name: "NameUpdates",
    conformance: "O",
}];

static TYPE_VALUES: [weft_im::model::types::EnumValue; 6] = [
    ev(0, "HDMI", "M"),
    ev(1, "BT", "M"),
    ev(2, "Optical", "M"),
    ev(3, "Headphone", "M"),
    ev(4, "Internal", "M"),
    ev(5, "Other", "M"),
];
static OUTPUT_TYPE: DataType = enum8(&TYPE_VALUES).constrained(Constraint::Desc);
static NAME: DataType = string(32);
static INFO_FIELDS: [Field; 3] = [
    f(0, "Index", &t::UINT8, "M"),
    f(1, "OutputType", &OUTPUT_TYPE, "M"),
    f(2, "Name", &NAME, "M"),
];
static INFO_STRUCT: StructDef = StructDef {
    name: "OutputInfoStruct",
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
    AttributeDef::ro(attr::OUTPUT_LIST, "OutputList", &INFOS, "M"),
    AttributeDef::ro(attr::CURRENT_OUTPUT, "CurrentOutput", &t::UINT8, "M"),
];

static SELECT_FIELDS: [Field; 1] = [f(0, "Index", &t::UINT8, "M")];
static RENAME_FIELDS: [Field; 2] = [f(0, "Index", &t::UINT8, "M"), f(1, "Name", &NAME, "M")];

static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::SELECT_OUTPUT,
        "SelectOutput",
        Response::Status,
        &SELECT_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::RENAME_OUTPUT,
        "RenameOutput",
        Response::Status,
        &RENAME_FIELDS,
        "NU",
    )
    .privilege(Privilege::Manage),
];

/// The cluster definition (App 6.5).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Audio Output",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// An Audio Output cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// OutputList at start: indices unique.
    pub outputs: Vec<OutputInfo>,
    /// CurrentOutput at first start: an index in the list.
    pub current: u8,
    /// NameUpdates: clients may rename the outputs.
    pub name_updates: bool,
}

impl Config {
    /// These outputs, the first in use, without NameUpdates.
    pub fn new(outputs: Vec<OutputInfo>) -> Self {
        Self {
            current: outputs.first().map_or(0, |o| o.index),
            outputs,
            name_updates: false,
        }
    }
}

fn unique(list: &[OutputInfo]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    list.iter().all(|o| seen.insert(o.index))
}

fn decode_list(v: &Value) -> Option<Vec<OutputInfo>> {
    let Value::Array(items) = v else {
        return None;
    };
    items
        .iter()
        .map(|e| OutputInfo::decode(&e.value))
        .collect::<Option<Vec<_>>>()
        .filter(|l| unique(l))
}

fn encode_list(list: &[OutputInfo]) -> Value {
    Value::Array(
        list.iter()
            .map(|o| Element::anonymous(o.encode()))
            .collect(),
    )
}

#[derive(Clone)]
pub(crate) struct AudioOutput {
    config: Config,
    outputs: Vec<OutputInfo>,
    current: u8,
    follows: bool,
}

impl AudioOutput {
    fn has(&self, index: u8) -> bool {
        self.outputs.iter().any(|o| o.index == index)
    }
}

impl Part for AudioOutput {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.name_updates {
            i.feature_map |= feature::NAME_UPDATES;
        }
        i
    }

    /// Indices unique, names within 32 bytes, the current output listed.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let ok = unique(&c.outputs)
            && c.outputs.iter().all(|o| o.name.len() <= 32)
            && c.outputs.iter().any(|o| o.index == c.current);
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::OUTPUT_LIST => Ok(encode_list(&self.outputs)),
            attr::CURRENT_OUTPUT => Ok(Value::Unsigned(self.current.into())),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// SelectOutput and RenameOutput name an output of the list; any
    /// other index is NOT_FOUND.
    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        let Some(index) = crate::fields::uint(fields, 0).and_then(|n| u8::try_from(n).ok()) else {
            return status(Status::INVALID_COMMAND);
        };
        if !self.has(index) {
            return status(Status::NOT_FOUND);
        }
        match command {
            cmd::SELECT_OUTPUT => {
                if !self.follows && self.current != index {
                    self.current = index;
                    out.changed.push((ID, attr::CURRENT_OUTPUT));
                    out.persist = true;
                }
                out.effects.push(Effect::AudioOutput(Action::Select(index)));
            }
            cmd::RENAME_OUTPUT if self.config.name_updates => {
                let name = crate::fields::string(fields, 1).unwrap_or("").to_string();
                if !self.follows
                    && let Some(o) = self.outputs.iter_mut().find(|o| o.index == index)
                    && o.name != name
                {
                    o.name = name.clone();
                    out.changed.push((ID, attr::OUTPUT_LIST));
                    out.persist = true;
                }
                out.effects
                    .push(Effect::AudioOutput(Action::Rename { index, name }));
            }
            _ => return status(Status::UNSUPPORTED_COMMAND),
        }
        status(Status::SUCCESS)
    }

    /// The outputs the thing has (at least one), and the one in use;
    /// CurrentOutput must be in the list.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::OUTPUT_LIST => {
                // The list may drop the output in use: the thing reports
                // the new one with CurrentOutput, which must then be in
                // the list.
                let list = decode_list(value)
                    .filter(|l| !l.is_empty())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if list != self.outputs {
                    self.outputs = list;
                    out.changed.push((ID, attribute));
                    out.persist = true;
                }
                Ok(())
            }
            attr::CURRENT_OUTPUT => {
                let i = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|i| self.has(*i))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if i != self.current {
                    self.current = i;
                    out.changed.push((ID, attribute));
                    out.persist = true;
                }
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
            ctx(0, Value::Unsigned(self.current.into())),
            ctx(1, encode_list(&self.outputs)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(list) = crate::fields::get(saved, 1)
            .and_then(decode_list)
            .filter(|l| !l.is_empty())
        {
            self.outputs = list;
        }
        if let Some(i) = crate::fields::uint(saved, 0).and_then(|n| u8::try_from(n).ok())
            && self.has(i)
        {
            self.current = i;
        } else if !self.has(self.current) {
            self.current = self.outputs[0].index;
        }
        Ok(())
    }
}

impl super::Device {
    /// With an Audio Output cluster (App 6.5).
    pub fn with_audio_output(self, config: Config) -> Self {
        self.with_part(AudioOutput {
            outputs: config.outputs.clone(),
            current: config.current,
            follows: false,
            config,
        })
    }
}
