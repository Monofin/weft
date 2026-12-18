//! The Keypad Input cluster (App 6.8): keys of the HDMI CEC set sent to a
//! video player or a content app, as from a remote control.
//!
//! SendKey hands the key to the thing as a
//! [`Request::SendKey`](super::media::Request::SendKey); the same key
//! again within 200 ms marks it held, and once no repeat has come for
//! 200 ms a held key is let go
//! ([`Request::KeyReleased`](super::media::Request::KeyReleased)). The
//! thing tells an unknown key or one it cannot take now by answering with
//! [`response_fields`]. Each endpoint keeps its own keys: a key sent to one
//! content app is never another's.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
};
use weft_im::model::types::DataType;
use weft_tlv::Value;

use super::media::Request;
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f};

/// Cluster ID.
pub const ID: u32 = 0x0509;
/// ClusterRevision (App 6.8.1).
pub const REVISION: u16 = 1;

/// How long a repeat of the same key may take to count as holding it
/// (App 6.8.6.1), in milliseconds.
pub const HOLD_MS: u64 = 200;

/// Feature bits (App 6.8.4).
pub mod feature {
    /// NavigationKeyCodes (NV).
    pub const NV: u32 = 1 << 0;
    /// LocationKeys (LK).
    pub const LK: u32 = 1 << 1;
    /// NumberKeys (NK).
    pub const NK: u32 = 1 << 2;
}

/// Command IDs (App 6.8.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SEND_KEY: u32 = 0x00;
    pub const SEND_KEY_RESPONSE: u32 = 0x01;
}

/// StatusEnum (App 6.8.5.1).
pub mod key_status {
    #![allow(missing_docs)]
    pub const SUCCESS: u8 = 0;
    pub const UNSUPPORTED_KEY: u8 = 1;
    pub const INVALID_KEY_IN_CURRENT_STATE: u8 = 2;
}

static FEATURES: [FeatureDef; 3] = [
    FeatureDef {
        bit: 0,
        code: "NV",
        name: "NavigationKeyCodes",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "LK",
        name: "LocationKeys",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "NK",
        name: "NumberKeys",
        conformance: "O",
    },
];

static STATUS: DataType = enum8(&[
    ev(0, "Success", "M"),
    ev(1, "UnsupportedKey", "M"),
    ev(2, "InvalidKeyInCurrentState", "M"),
]);

/// CecKeyCodeEnum (App 6.8.5.2).
pub static KEY_CODE: DataType = enum8(&[
    ev(0x00, "Select", "M"),
    ev(0x01, "Up", "M"),
    ev(0x02, "Down", "M"),
    ev(0x03, "Left", "M"),
    ev(0x04, "Right", "M"),
    ev(0x05, "RightUp", "M"),
    ev(0x06, "RightDown", "M"),
    ev(0x07, "LeftUp", "M"),
    ev(0x08, "LeftDown", "M"),
    ev(0x09, "RootMenu", "M"),
    ev(0x0A, "SetupMenu", "M"),
    ev(0x0B, "ContentsMenu", "M"),
    ev(0x0C, "FavoriteMenu", "M"),
    ev(0x0D, "Exit", "M"),
    ev(0x10, "MediaTopMenu", "M"),
    ev(0x11, "MediaContextSensitiveMenu", "M"),
    ev(0x1D, "NumberEntryMode", "M"),
    ev(0x1E, "Number11", "M"),
    ev(0x1F, "Number12", "M"),
    ev(0x20, "Number0OrNumber10", "M"),
    ev(0x21, "Numbers1", "M"),
    ev(0x22, "Numbers2", "M"),
    ev(0x23, "Numbers3", "M"),
    ev(0x24, "Numbers4", "M"),
    ev(0x25, "Numbers5", "M"),
    ev(0x26, "Numbers6", "M"),
    ev(0x27, "Numbers7", "M"),
    ev(0x28, "Numbers8", "M"),
    ev(0x29, "Numbers9", "M"),
    ev(0x2A, "Dot", "M"),
    ev(0x2B, "Enter", "M"),
    ev(0x2C, "Clear", "M"),
    ev(0x2F, "NextFavorite", "M"),
    ev(0x30, "ChannelUp", "M"),
    ev(0x31, "ChannelDown", "M"),
    ev(0x32, "PreviousChannel", "M"),
    ev(0x33, "SoundSelect", "M"),
    ev(0x34, "InputSelect", "M"),
    ev(0x35, "DisplayInformation", "M"),
    ev(0x36, "Help", "M"),
    ev(0x37, "PageUp", "M"),
    ev(0x38, "PageDown", "M"),
    ev(0x40, "Power", "M"),
    ev(0x41, "VolumeUp", "M"),
    ev(0x42, "VolumeDown", "M"),
    ev(0x43, "Mute", "M"),
    ev(0x44, "Play", "M"),
    ev(0x45, "Stop", "M"),
    ev(0x46, "Pause", "M"),
    ev(0x47, "Record", "M"),
    ev(0x48, "Rewind", "M"),
    ev(0x49, "FastForward", "M"),
    ev(0x4A, "Eject", "M"),
    ev(0x4B, "Forward", "M"),
    ev(0x4C, "Backward", "M"),
    ev(0x4D, "StopRecord", "M"),
    ev(0x4E, "PauseRecord", "M"),
    ev(0x4F, "Reserved", "M"),
    ev(0x50, "Angle", "M"),
    ev(0x51, "SubPicture", "M"),
    ev(0x52, "VideoOnDemand", "M"),
    ev(0x53, "ElectronicProgramGuide", "M"),
    ev(0x54, "TimerProgramming", "M"),
    ev(0x55, "InitialConfiguration", "M"),
    ev(0x56, "SelectBroadcastType", "M"),
    ev(0x57, "SelectSoundPresentation", "M"),
    ev(0x60, "PlayFunction", "M"),
    ev(0x61, "PausePlayFunction", "M"),
    ev(0x62, "RecordFunction", "M"),
    ev(0x63, "PauseRecordFunction", "M"),
    ev(0x64, "StopFunction", "M"),
    ev(0x65, "MuteFunction", "M"),
    ev(0x66, "RestoreVolumeFunction", "M"),
    ev(0x67, "TuneFunction", "M"),
    ev(0x68, "SelectMediaFunction", "M"),
    ev(0x69, "SelectAvInputFunction", "M"),
    ev(0x6A, "SelectAudioInputFunction", "M"),
    ev(0x6B, "PowerToggleFunction", "M"),
    ev(0x6C, "PowerOffFunction", "M"),
    ev(0x6D, "PowerOnFunction", "M"),
    ev(0x71, "F1Blue", "M"),
    ev(0x72, "F2Red", "M"),
    ev(0x73, "F3Green", "M"),
    ev(0x74, "F4Yellow", "M"),
    ev(0x75, "F5", "M"),
    ev(0x76, "Data", "M"),
]);

static SEND_KEY_FIELDS: [weft_im::model::types::Field; 1] = [f(0, "KeyCode", &KEY_CODE, "M")];
static RESPONSE_FIELDS: [weft_im::model::types::Field; 1] = [f(0, "Status", &STATUS, "M")];
static COMMANDS: [CommandDef; 2] = [
    CommandDef::request(
        cmd::SEND_KEY,
        "SendKey",
        Response::Command(cmd::SEND_KEY_RESPONSE),
        &SEND_KEY_FIELDS,
        "M",
    ),
    CommandDef::response(
        cmd::SEND_KEY_RESPONSE,
        "SendKeyResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
];

/// The cluster definition (App 6.8).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Keypad Input",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &[],
    commands: &COMMANDS,
    events: &[],
};

/// The fields of a SendKeyResponse with this StatusEnum value, for a
/// thing that answers a SendKey itself
/// ([`crate::runtime::Node::complete_command_response`]).
pub fn response_fields(key_status: u8) -> Value {
    Value::Structure(vec![ctx(0, Value::Unsigned(key_status.into()))])
}

/// A Keypad Input cluster's configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// The key sets the thing understands ([`feature`]); it may take
    /// other keys too.
    pub features: u32,
}

/// The last key sent, to tell a held key.
#[derive(Clone, Copy)]
struct LastKey {
    code: u8,
    at: u64,
    held: bool,
}

#[derive(Clone)]
pub(crate) struct KeypadInput {
    config: Config,
    last: Option<LastKey>,
}

impl KeypadInput {
    pub(crate) fn new(config: Config) -> Self {
        Self { config, last: None }
    }

    fn release(&mut self, out: &mut Out) {
        if let Some(k) = self.last.take()
            && k.held
        {
            out.effects
                .push(Effect::Media(Request::KeyReleased { code: k.code }));
        }
    }
}

impl Part for KeypadInput {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.config.features,
            ..Default::default()
        }
    }

    fn check(&self) -> Result<(), ()> {
        (self.config.features & !(feature::NV | feature::LK | feature::NK) == 0)
            .then_some(())
            .ok_or(())
    }

    fn read(&self, _attribute: u32, _now: u64) -> Result<Value, Status> {
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    }

    /// SendKey (App 6.8.6.1): the key goes to the thing; a repeat within
    /// 200 ms is a key held.
    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        if command != cmd::SEND_KEY {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let Some(code) = super::media::u8_of(fields, 0) else {
            return status(Status::INVALID_COMMAND);
        };
        let now = call.now;
        let held = self
            .last
            .is_some_and(|k| k.code == code && now.saturating_sub(k.at) <= HOLD_MS);
        if !held {
            // Another key, or the same after a pause: a held key is let go.
            self.release(out);
        }
        self.last = Some(LastKey {
            code,
            at: now,
            held,
        });
        out.effects
            .push(Effect::Media(Request::SendKey { code, held }));
        Invoked::Response(cmd::SEND_KEY_RESPONSE, response_fields(key_status::SUCCESS))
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

    /// On a following device the key ran on a copy that is put back: the
    /// key last sent stands, to tell the next press held and to let a
    /// held key go.
    fn keep_pending(&mut self, ran: &dyn Part) {
        if let Some(r) = ran.as_any().downcast_ref::<Self>() {
            self.last = r.last;
        }
    }

    fn next_due(&self) -> Option<u64> {
        self.last.filter(|k| k.held).map(|k| k.at + HOLD_MS + 1)
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        if self.next_due().is_some_and(|d| now >= d) {
            self.release(out);
        }
    }
}

impl super::Device {
    /// With a Keypad Input cluster (App 6.8).
    pub fn with_keypad_input(self, config: Config) -> Self {
        self.with_part(KeypadInput::new(config))
    }
}
