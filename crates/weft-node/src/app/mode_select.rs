//! The Mode Select cluster (App 1.9): a characteristic of the thing set
//! to one of a list of modes, each with a label and semantic tags.
//!
//! ChangeToMode sets CurrentMode and hands the new mode to the
//! application as an [`Effect::Mode`](super::Effect::Mode); a device that
//! follows its thing's reports leaves CurrentMode to the thing's report.
//! StartUpMode applies when the thing is powered up, and with DEPONOFF
//! OnMode applies each time the On/Off cluster on the endpoint turns on.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{f, string};

/// Cluster ID.
pub const ID: u32 = 0x0050;
/// ClusterRevision (App 1.9.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 1.9.4).
pub mod feature {
    /// OnOff (DEPONOFF).
    pub const DEPONOFF: u32 = 1 << 0;
}

/// Attribute IDs (App 1.9.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const DESCRIPTION: u32 = 0x0000;
    pub const STANDARD_NAMESPACE: u32 = 0x0001;
    pub const SUPPORTED_MODES: u32 = 0x0002;
    pub const CURRENT_MODE: u32 = 0x0003;
    pub const START_UP_MODE: u32 = 0x0004;
    pub const ON_MODE: u32 = 0x0005;
}

/// Command IDs (App 1.9.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const CHANGE_TO_MODE: u32 = 0x00;
}

static FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "DEPONOFF",
    name: "OnOff",
    conformance: "O",
}];

static TAG_FIELDS: [Field; 2] = [
    f(0, "MfgCode", &t::VENDOR_ID, "M"),
    f(1, "Value", &t::UINT16, "M"),
];
static TAG_STRUCT: StructDef = StructDef {
    name: "SemanticTagStruct",
    fields: &TAG_FIELDS,
    fabric_scoped: false,
};
static TAG: DataType = DataType {
    kind: Kind::Struct(&TAG_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static TAGS: DataType = DataType {
    kind: Kind::List(&TAG),
    nullable: false,
    constraint: Constraint::Max(64),
};
static LABEL: DataType = string(64);
static OPTION_FIELDS: [Field; 3] = [
    f(0, "Label", &LABEL, "M"),
    f(1, "Mode", &t::UINT8, "M"),
    f(2, "SemanticTags", &TAGS, "M"),
];
static OPTION_STRUCT: StructDef = StructDef {
    name: "ModeOptionStruct",
    fields: &OPTION_FIELDS,
    fabric_scoped: false,
};
static OPTION: DataType = DataType {
    kind: Kind::Struct(&OPTION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static OPTIONS: DataType = DataType {
    kind: Kind::List(&OPTION),
    nullable: false,
    constraint: Constraint::Max(255),
};
static NAMESPACE: DataType = t::UINT16.nullable().constrained(Constraint::Desc);
static MODE: DataType = t::UINT8.constrained(Constraint::Desc);
static MODE_N: DataType = t::UINT8.nullable().constrained(Constraint::Desc);

const N: u16 = quality::NON_VOLATILE;

static ATTRIBUTES: [AttributeDef; 6] = [
    AttributeDef::ro(attr::DESCRIPTION, "Description", &LABEL, "M").q(quality::FIXED),
    AttributeDef::ro(
        attr::STANDARD_NAMESPACE,
        "StandardNamespace",
        &NAMESPACE,
        "M",
    )
    .q(quality::FIXED),
    AttributeDef::ro(attr::SUPPORTED_MODES, "SupportedModes", &OPTIONS, "M").q(quality::FIXED),
    AttributeDef::ro(attr::CURRENT_MODE, "CurrentMode", &MODE, "M").q(N),
    AttributeDef::rw(attr::START_UP_MODE, "StartUpMode", &MODE_N, "O").q(N),
    AttributeDef::rw(attr::ON_MODE, "OnMode", &MODE_N, "DEPONOFF").q(N),
];

static CHANGE_FIELDS: [Field; 1] = [f(0, "NewMode", &MODE, "M")];
static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::CHANGE_TO_MODE,
    "ChangeToMode",
    Response::Status,
    &CHANGE_FIELDS,
    "M",
)];

/// The cluster definition (App 1.9).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Mode Select",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// A semantic tag (App 1.9.5.1): a manufacturer's (MfgCode a Vendor ID)
/// or, in the StandardNamespace, a standard one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SemanticTag {
    /// MfgCode.
    pub mfg_code: u16,
    /// Value.
    pub value: u16,
}

/// A mode the thing supports (App 1.9.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeOption {
    /// Label, at most 64 bytes.
    pub label: String,
    /// Mode, unique in the list.
    pub mode: u8,
    /// SemanticTags, at most 64.
    pub tags: Vec<SemanticTag>,
}

impl ModeOption {
    /// An anonymous mode: a label with no semantic tags.
    pub fn new(label: &str, mode: u8) -> Self {
        Self {
            label: label.into(),
            mode,
            tags: Vec::new(),
        }
    }
}

/// A Mode Select cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Description: the purpose of the instance, at most 64 bytes.
    pub description: String,
    /// StandardNamespace, or None for null.
    pub standard_namespace: Option<u16>,
    /// SupportedModes: 1 to 255.
    pub modes: Vec<ModeOption>,
    /// CurrentMode at first start.
    pub current: u8,
    /// StartUpMode, if served: its value at first start.
    pub start_up: Option<Option<u8>>,
    /// OnMode with DEPONOFF (needs an On/Off cluster on the endpoint):
    /// its value at first start.
    pub on_mode: Option<Option<u8>>,
}

impl Config {
    /// Anonymous modes, the first current, without StartUpMode or
    /// DEPONOFF.
    pub fn new(description: &str, labels: &[&str]) -> Self {
        Self {
            description: description.into(),
            standard_namespace: None,
            modes: labels
                .iter()
                .enumerate()
                .map(|(i, l)| ModeOption::new(l, i as u8))
                .collect(),
            current: 0,
            start_up: None,
            on_mode: None,
        }
    }

    fn supported(&self, m: u8) -> bool {
        self.modes.iter().any(|o| o.mode == m)
    }
}

#[derive(Clone)]
pub(crate) struct ModeSelect {
    config: Config,
    current: u8,
    start_up: Option<u8>,
    on_mode: Option<u8>,
    follows: bool,
}

impl ModeSelect {
    fn set(&mut self, m: u8, out: &mut Out) {
        if m != self.current {
            self.current = m;
            out.changed.push((ID, attr::CURRENT_MODE));
            out.persist = true;
        }
    }

    /// Set CurrentMode to `m` and tell the application; a following
    /// device's thing reports the mode it took instead.
    fn change(&mut self, m: u8, out: &mut Out) {
        if !self.follows {
            self.set(m, out);
        }
        out.effects.push(Effect::Mode {
            cluster: ID,
            mode: m,
        });
    }

    fn nullable_mode(&self, v: &Value) -> Result<Option<u8>, Status> {
        super::nullable(v)
            .ok_or(Status::CONSTRAINT_ERROR)?
            .map(|n| {
                u8::try_from(n)
                    .ok()
                    .filter(|m| self.config.supported(*m))
                    .ok_or(Status::CONSTRAINT_ERROR)
            })
            .transpose()
    }
}

impl Part for ModeSelect {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        if self.config.on_mode.is_some() {
            i.feature_map |= feature::DEPONOFF;
        }
        if self.config.start_up.is_some() {
            i.attributes.insert(attr::START_UP_MODE);
        }
        i
    }

    /// 1 to 255 modes with unique values, labels and description within
    /// 64 bytes, at most 64 tags each; the modes in use among them.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let mut seen = std::collections::BTreeSet::new();
        let ok = !c.modes.is_empty()
            && c.modes.len() <= 255
            && c.description.len() <= 64
            && c.modes
                .iter()
                .all(|o| seen.insert(o.mode) && o.label.len() <= 64 && o.tags.len() <= 64)
            && c.supported(c.current)
            && [c.start_up, c.on_mode]
                .into_iter()
                .flatten()
                .flatten()
                .all(|m| c.supported(m));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let c = &self.config;
        let mode = |m: Option<u8>| super::opt_u(m);
        match attribute {
            attr::DESCRIPTION => Ok(Value::Utf8(c.description.clone())),
            attr::STANDARD_NAMESPACE => Ok(super::opt_u(c.standard_namespace)),
            attr::SUPPORTED_MODES => Ok(Value::Array(
                c.modes
                    .iter()
                    .map(|o| {
                        Element::anonymous(Value::Structure(vec![
                            ctx(0, Value::Utf8(o.label.clone())),
                            ctx(1, Value::Unsigned(o.mode.into())),
                            ctx(
                                2,
                                Value::Array(
                                    o.tags
                                        .iter()
                                        .map(|t| {
                                            Element::anonymous(Value::Structure(vec![
                                                ctx(0, Value::Unsigned(t.mfg_code.into())),
                                                ctx(1, Value::Unsigned(t.value.into())),
                                            ]))
                                        })
                                        .collect(),
                                ),
                            ),
                        ]))
                    })
                    .collect(),
            )),
            attr::CURRENT_MODE => Ok(Value::Unsigned(self.current.into())),
            attr::START_UP_MODE if c.start_up.is_some() => Ok(mode(self.start_up)),
            attr::ON_MODE if c.on_mode.is_some() => Ok(mode(self.on_mode)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// StartUpMode and OnMode: null or a supported mode (App 1.9.6.5,
    /// 1.9.6.6).
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::START_UP_MODE if self.config.start_up.is_some() => {
                self.start_up = self.nullable_mode(value)?;
            }
            attr::ON_MODE if self.config.on_mode.is_some() => {
                self.on_mode = self.nullable_mode(value)?;
            }
            attr::START_UP_MODE | attr::ON_MODE => return Err(Status::UNSUPPORTED_ATTRIBUTE),
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        out.changed.push((ID, attribute));
        out.persist = true;
        Ok(())
    }

    /// ChangeToMode: a supported mode, else INVALID_COMMAND (App 1.9.7.1).
    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::CHANGE_TO_MODE {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let Some(m) = crate::fields::uint(fields, 0).and_then(|n| u8::try_from(n).ok()) else {
            return status(Status::INVALID_COMMAND);
        };
        if !self.config.supported(m) {
            return status(Status::INVALID_COMMAND);
        }
        self.change(m, out);
        status(Status::SUCCESS)
    }

    /// The mode the thing is in, or (following its reports) a setting it
    /// keeps itself.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::CURRENT_MODE => {
                let m = super::uint(value)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|m| self.config.supported(*m))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set(m, out);
                Ok(())
            }
            attr::START_UP_MODE | attr::ON_MODE if self.follows => {
                self.write(attribute, value, now, out)
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    /// Powered up: OnMode if the On/Off cluster starts on and OnMode is
    /// not null, else StartUpMode if not null (App 1.9.6.5, 1.9.6.6.1).
    fn power_up(&mut self, starts_on: bool, out: &mut Out) {
        let m = self
            .on_mode
            .filter(|_| starts_on && self.config.on_mode.is_some())
            .or(self.start_up.filter(|_| self.config.start_up.is_some()));
        if let Some(m) = m {
            self.change(m, out);
        }
    }

    /// The On/Off cluster turned on: CurrentMode to OnMode, if not null
    /// (App 1.9.6.6).
    fn turned_on(&mut self, out: &mut Out) {
        if let Some(m) = self.on_mode.filter(|_| self.config.on_mode.is_some())
            && m != self.current
        {
            self.change(m, out);
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(self.current.into())),
            ctx(1, super::opt_u(self.start_up)),
            ctx(2, super::opt_u(self.on_mode)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let get = |i| crate::fields::get(saved, i).and_then(super::nullable);
        let ok = |m: Option<u64>| {
            m.and_then(|m| u8::try_from(m).ok())
                .filter(|m| self.config.supported(*m))
        };
        if let Some(m) = ok(get(0).flatten()) {
            self.current = m;
        }
        if let Some(m) = get(1) {
            self.start_up = ok(m);
        }
        if let Some(m) = get(2) {
            self.on_mode = ok(m);
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Mode Select cluster (App 1.9). DEPONOFF (`on_mode`) needs
    /// an On/Off cluster on the device.
    pub fn with_mode_select(self, config: Config) -> Self {
        self.with_part(ModeSelect {
            current: config.current,
            start_up: config.start_up.flatten(),
            on_mode: config.on_mode.flatten(),
            follows: false,
            config,
        })
    }
}
