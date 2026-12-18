//! The Identify cluster (App 1.2).

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, InstanceConfig, Response, quality,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Kind, t};
use weft_tlv::Value;

use super::{Call, Device, Effect, Out, status};
use crate::clusters::{ev, f};
use crate::fields;

/// Cluster ID.
pub const ID: u32 = 0x0003;
/// ClusterRevision (App 1.2.1).
pub const REVISION: u16 = 6;

/// Attribute IDs (App 1.2.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const IDENTIFY_TIME: u32 = 0x0000;
    pub const IDENTIFY_TYPE: u32 = 0x0001;
}

/// Command IDs (App 1.2.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const IDENTIFY: u32 = 0x00;
    pub const TRIGGER_EFFECT: u32 = 0x40;
}

/// IdentifyTypeEnum (App 1.2.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IdentifyType {
    /// No presentation.
    None = 0,
    /// Light output of a lighting product.
    LightOutput = 1,
    /// Typically a small LED.
    VisibleIndicator = 2,
    /// A beep.
    AudibleBeep = 3,
    /// On a display screen.
    Display = 4,
    /// By an actuator, such as a blind or an in-wall relay.
    Actuator = 5,
}

/// EffectIdentifierEnum (App 1.2.4.2).
pub mod effect {
    #![allow(missing_docs)]
    pub const BLINK: u8 = 0x00;
    pub const BREATHE: u8 = 0x01;
    pub const OKAY: u8 = 0x02;
    pub const CHANNEL_CHANGE: u8 = 0x0B;
    pub const FINISH_EFFECT: u8 = 0xFE;
    pub const STOP_EFFECT: u8 = 0xFF;
}

static IDENTIFY_TYPE_VALUES: [EnumValue; 6] = [
    ev(0, "None", "M"),
    ev(1, "LightOutput", "M"),
    ev(2, "VisibleIndicator", "M"),
    ev(3, "AudibleBeep", "M"),
    ev(4, "Display", "M"),
    ev(5, "Actuator", "M"),
];
static IDENTIFY_TYPE: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &IDENTIFY_TYPE_VALUES,
    },
    nullable: false,
    constraint: Constraint::Desc,
};
static EFFECT_VALUES: [EnumValue; 6] = [
    ev(0x00, "Blink", "M"),
    ev(0x01, "Breathe", "M"),
    ev(0x02, "Okay", "M"),
    ev(0x0B, "ChannelChange", "M"),
    ev(0xFE, "FinishEffect", "M"),
    ev(0xFF, "StopEffect", "M"),
];
static EFFECT: DataType = DataType {
    kind: Kind::Enum {
        bytes: 1,
        values: &EFFECT_VALUES,
    },
    nullable: false,
    constraint: Constraint::Desc,
};
// EffectVariantEnum has only Default; any other variant is one the device
// does not support and runs as the default (App 1.2.6.2.2).
static VARIANT: DataType = DataType {
    kind: Kind::UInt(1),
    nullable: false,
    constraint: Constraint::Desc,
};

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::rw(attr::IDENTIFY_TIME, "IdentifyTime", &t::UINT16, "M")
        .q(quality::QUIETER_REPORTING),
    AttributeDef::ro(attr::IDENTIFY_TYPE, "IdentifyType", &IDENTIFY_TYPE, "M"),
];

static IDENTIFY_FIELDS: [weft_im::model::types::Field; 1] = [f(0, "IdentifyTime", &t::UINT16, "M")];
static TRIGGER_FIELDS: [weft_im::model::types::Field; 2] = [
    f(0, "EffectIdentifier", &EFFECT, "M"),
    f(1, "EffectVariant", &VARIANT, "M"),
];

static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::IDENTIFY,
        "Identify",
        Response::Status,
        &IDENTIFY_FIELDS,
        "M",
    )
    .privilege(weft_im::model::cluster::Privilege::Manage),
    CommandDef::request(
        cmd::TRIGGER_EFFECT,
        "TriggerEffect",
        Response::Status,
        &TRIGGER_FIELDS,
        "O",
    )
    .privilege(weft_im::model::cluster::Privilege::Manage),
];

/// The cluster definition (App 1.2).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Identify",
    revision: REVISION,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// How an endpoint identifies itself.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// IdentifyType. None only for a thing that has no other way
    /// (App 1.2.5.2).
    pub identify_type: IdentifyType,
    /// Whether TriggerEffect is supported; the lighting device types
    /// require it.
    pub trigger_effect: bool,
}

/// An Identify cluster's state.
#[derive(Clone)]
pub struct Identify {
    config: Config,
    /// IdentifyTime.
    pub(crate) time: u16,
    next_tick: Option<u64>,
}

impl Identify {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            time: 0,
            next_tick: None,
        }
    }

    pub(crate) fn instance_config(&self) -> InstanceConfig {
        let mut c = InstanceConfig::default();
        if self.config.trigger_effect {
            c.commands.insert(cmd::TRIGGER_EFFECT);
        }
        c
    }

    pub(crate) fn read(&self, attribute: u32) -> Result<Value, Status> {
        match attribute {
            attr::IDENTIFY_TIME => Ok(Value::Unsigned(self.time.into())),
            attr::IDENTIFY_TYPE => Ok(Value::Unsigned(self.config.identify_type as u64)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// Sets IdentifyTime from a client: always reportable (App 1.2.5.1).
    fn set(&mut self, time: u16, now: u64, out: &mut Out) {
        self.time = time;
        self.next_tick = (time > 0).then_some(now + 1000);
        out.changed.push((ID, attr::IDENTIFY_TIME));
        out.effects.push(Effect::Identify { time });
    }

    pub(crate) fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::IDENTIFY_TIME => {
                let t = super::uint(value)
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                self.set(t, now, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_WRITE),
        }
    }

    pub(crate) fn next_due(&self) -> Option<u64> {
        self.next_tick
    }

    /// Counts IdentifyTime down once a second; only reaching 0 is
    /// reportable (App 1.2.5.1).
    pub(crate) fn tick(&mut self, now: u64, out: &mut Out) {
        while let Some(t) = self.next_tick
            && t <= now
        {
            self.time = self.time.saturating_sub(1);
            if self.time == 0 {
                self.next_tick = None;
                out.changed.push((ID, attr::IDENTIFY_TIME));
                out.effects.push(Effect::Identify { time: 0 });
            } else {
                self.next_tick = Some(t + 1000);
            }
        }
    }
}

impl Device {
    pub(crate) fn identify_invoke(&mut self, command: u32, fv: &Value, call: &Call) -> Invoked {
        let Some(i) = &mut self.identify else {
            return status(Status::UNSUPPORTED_COMMAND);
        };
        match command {
            cmd::IDENTIFY => {
                let t = fields::uint(fv, 0)
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(0);
                i.set(t, call.now, &mut self.out);
                status(Status::SUCCESS)
            }
            cmd::TRIGGER_EFFECT => {
                let effect = fields::uint(fv, 0)
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(0);
                // Only the default variant is defined (App 1.2.6.2.3).
                self.out
                    .effects
                    .push(Effect::TriggerEffect { effect, variant: 0 });
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }
}
