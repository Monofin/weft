//! The Chime cluster (App 11.8): the sounds a chime can play, the one
//! selected, and whether it plays at all.
//!
//! The node keeps the installed sounds, the selection and Enabled, and
//! decides whether a PlayChimeSound plays; the application plays the
//! sound ([`Play`]) and tells the node when it finished
//! ([`Activity::ChimeFinished`](super::camera::Activity::ChimeFinished)),
//! unless the sound's duration is given in the configuration.

use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_im::{Status, StatusIB};
use weft_tlv::{Element, Value};

use super::camera::{Action, Activity};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::f;

/// Cluster ID (App 11.8.3).
pub const ID: u32 = 0x0556;
/// ClusterRevision (App 11.8.1).
pub const REVISION: u16 = 2;

/// Attribute IDs (App 11.8.5).
pub mod attr {
    #![allow(missing_docs)]
    pub const INSTALLED_CHIME_SOUNDS: u32 = 0x0000;
    pub const SELECTED_CHIME: u32 = 0x0001;
    pub const ENABLED: u32 = 0x0002;
}

/// Command IDs (App 11.8.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const PLAY_CHIME_SOUND: u32 = 0x00;
}

/// Event IDs (App 11.8.7).
pub mod event {
    #![allow(missing_docs)]
    pub const CHIME_STARTED_PLAYING: u32 = 0x00;
}

/// An installed chime sound (ChimeSoundStruct, App 11.8.4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sound {
    /// ChimeID.
    pub id: u8,
    /// Name, 1 to 48 bytes.
    pub name: String,
    /// How long the sound plays, in milliseconds, if the node is to end
    /// it; `None` when the application tells the node it finished.
    pub duration_ms: Option<u32>,
}

/// Play a chime sound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Play {
    /// The ChimeID of the sound.
    pub chime: u8,
    /// The Speaker endpoint composed below the chime, as it stood when
    /// the sound was asked for; `None` without one (DEV 16.7.3). It
    /// governs the sound only: light or other feedback plays whatever
    /// it says.
    pub speaker: Option<Speaker>,
}

/// A chime's Speaker (DEV 16.7.3): its On/Off gates the sound, and its
/// level, when it has a Level Control, sets how loud it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Speaker {
    /// OnOff: `false` mutes the sound.
    pub on: bool,
    /// CurrentLevel, if the Speaker has a Level Control and it is not
    /// null.
    pub level: Option<u8>,
}

impl Play {
    /// Whether the sound itself is heard: not when the Speaker is off.
    pub fn audible(&self) -> bool {
        self.speaker.is_none_or(|s| s.on)
    }
}

/// A Chime cluster's configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// InstalledChimeSounds: 1 to 255, with unique IDs and names.
    pub sounds: Vec<Sound>,
    /// SelectedChime at first: one of the sounds.
    pub selected: u8,
    /// Enabled at first.
    pub enabled: bool,
}

impl Config {
    /// The sounds, the first one selected, enabled.
    pub fn new(sounds: Vec<Sound>) -> Self {
        let selected = sounds.first().map_or(0, |s| s.id);
        Self {
            sounds,
            selected,
            enabled: true,
        }
    }
}

static NAME: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Range(1, 48),
};
static SOUND_FIELDS: [Field; 2] = [f(0, "ChimeID", &t::UINT8, "M"), f(1, "Name", &NAME, "M")];
static SOUND_STRUCT: StructDef = StructDef {
    name: "ChimeSoundStruct",
    fields: &SOUND_FIELDS,
    fabric_scoped: false,
};
static SOUND: DataType = DataType {
    kind: Kind::Struct(&SOUND_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static SOUNDS: DataType = DataType {
    kind: Kind::List(&SOUND),
    nullable: false,
    constraint: Constraint::Range(1, 255),
};

static ATTRIBUTES: [AttributeDef; 3] = [
    AttributeDef::ro(
        attr::INSTALLED_CHIME_SOUNDS,
        "InstalledChimeSounds",
        &SOUNDS,
        "M",
    ),
    AttributeDef::rw(attr::SELECTED_CHIME, "SelectedChime", &t::UINT8, "M")
        .q(quality::NON_VOLATILE),
    AttributeDef::rw(attr::ENABLED, "Enabled", &t::BOOL, "M").q(quality::NON_VOLATILE),
];

static PLAY_FIELDS: [Field; 1] = [f(0, "ChimeID", &t::UINT8, "O")];
static COMMANDS: [CommandDef; 1] = [CommandDef::request(
    cmd::PLAY_CHIME_SOUND,
    "PlayChimeSound",
    Response::Status,
    &PLAY_FIELDS,
    "M",
)];

static STARTED_FIELDS: [Field; 1] = [f(0, "ChimeID", &t::UINT8, "M")];
static EVENTS: [EventDef; 1] = [event_def(
    event::CHIME_STARTED_PLAYING,
    "ChimeStartedPlaying",
    Priority::Info,
    &STARTED_FIELDS,
    "M",
)];

/// The cluster definition (App 11.8).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Chime",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

#[derive(Clone)]
pub(crate) struct Chime {
    config: Config,
    selected: u8,
    enabled: bool,
    /// The sound playing, and when it ends if the node ends it.
    playing: Option<(u8, Option<u64>)>,
}

impl Chime {
    fn new(config: Config) -> Self {
        Self {
            selected: config.selected,
            enabled: config.enabled,
            config,
            playing: None,
        }
    }

    fn installed(&self, id: u8) -> Option<&Sound> {
        self.config.sounds.iter().find(|s| s.id == id)
    }
}

impl Part for Chime {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    /// 1 to 255 sounds with unique IDs and names of 1 to 48 bytes, one of
    /// them selected (App 11.8.5.1, 11.8.5.2).
    fn check(&self) -> Result<(), ()> {
        let s = &self.config.sounds;
        let unique = s
            .iter()
            .enumerate()
            .all(|(i, a)| s[..i].iter().all(|b| b.id != a.id && b.name != a.name));
        let names = s.iter().all(|a| (1..=48).contains(&a.name.len()));
        ((1..=255).contains(&s.len()) && unique && names && self.installed(self.selected).is_some())
            .then_some(())
            .ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::INSTALLED_CHIME_SOUNDS => Ok(Value::Array(
                self.config
                    .sounds
                    .iter()
                    .map(|s| {
                        Element::anonymous(Value::Structure(vec![
                            ctx(0, Value::Unsigned(s.id.into())),
                            ctx(1, Value::Utf8(s.name.clone())),
                        ]))
                    })
                    .collect(),
            )),
            attr::SELECTED_CHIME => Ok(Value::Unsigned(self.selected.into())),
            attr::ENABLED => Ok(Value::Bool(self.enabled)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// SelectedChime takes an installed sound only (App 11.8.5.2); a
    /// sound playing plays on.
    fn write(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match (attribute, value) {
            (attr::SELECTED_CHIME, v) => {
                let id = super::uint(v)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if self.installed(id).is_none() {
                    return Err(Status::NOT_FOUND);
                }
                self.selected = id;
            }
            (attr::ENABLED, Value::Bool(b)) => self.enabled = *b,
            (attr::ENABLED, _) => return Err(Status::CONSTRAINT_ERROR),
            _ => return Err(Status::UNSUPPORTED_WRITE),
        }
        out.changed.push((ID, attribute));
        out.persist = true;
        Ok(())
    }

    /// PlayChimeSound (App 11.8.6.1).
    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::PLAY_CHIME_SOUND {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let asked = match crate::fields::get(fields, 0) {
            None => None,
            Some(v) => match super::uint(v).and_then(|n| u8::try_from(n).ok()) {
                Some(id) => Some(id),
                None => return status(Status::INVALID_COMMAND),
            },
        };
        // Disabled, or a sound playing: success with nothing done.
        if !self.enabled || self.playing.is_some() {
            return status(Status::SUCCESS);
        }
        let id = asked.unwrap_or(self.selected);
        let Some(sound) = self.installed(id) else {
            return Invoked::Status(StatusIB::new(Status::NOT_FOUND));
        };
        let ends = sound.duration_ms.map(|d| call.now + u64::from(d));
        self.playing = Some((id, ends));
        out.effects.push(Effect::Camera(Action::Chime(Play {
            chime: id,
            speaker: None,
        })));
        out.events.push((
            ID,
            event::CHIME_STARTED_PLAYING,
            Priority::Info,
            Value::Structure(vec![ctx(0, Value::Unsigned(id.into()))]),
        ));
        status(Status::SUCCESS)
    }

    fn report(
        &mut self,
        _attribute: u32,
        _value: &Value,
        _now: u64,
        _out: &mut Out,
    ) -> Result<(), Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    /// Whether a sound plays is the node's to know: it runs again once
    /// the thing has taken the command, for the event.
    fn keeps(&self, command: u32) -> bool {
        command == cmd::PLAY_CHIME_SOUND
    }

    fn next_due(&self) -> Option<u64> {
        self.playing.and_then(|(_, e)| e)
    }

    fn tick(&mut self, now: u64, _out: &mut Out) {
        if self.playing.and_then(|(_, e)| e).is_some_and(|e| e <= now) {
            self.playing = None;
        }
    }

    fn camera_activity(&mut self, a: &Activity, _now: u64, _out: &mut Out) -> Result<(), Status> {
        match a {
            Activity::ChimeFinished => {
                self.playing = None;
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_CLUSTER),
        }
    }

    fn save(&self) -> Option<Value> {
        Some(Value::Structure(vec![
            ctx(0, Value::Unsigned(self.selected.into())),
            ctx(1, Value::Bool(self.enabled)),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        let selected = crate::fields::uint(saved, 0)
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Status::INVALID_DATA_TYPE)?;
        // A sound no longer installed leaves the configured selection.
        if self.installed(selected).is_some() {
            self.selected = selected;
        }
        self.enabled = crate::fields::boolean(saved, 1).ok_or(Status::INVALID_DATA_TYPE)?;
        Ok(())
    }
}

impl super::Device {
    /// With a Chime cluster (App 11.8).
    pub fn with_chime(self, config: Config) -> Self {
        self.with_part(Chime::new(config))
    }
}
