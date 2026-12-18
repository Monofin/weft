//! The Media Playback cluster (App 6.10): play, pause, seek and the like
//! on a video player or content app, and the playback state: where in the
//! media, how fast, which audio and text tracks.
//!
//! The state is the thing's, which reports it
//! ([`crate::runtime::Node::report_attribute`]); the node holds it to the
//! cluster's rules (no zero Duration, a position within the media, no
//! speed while not playing: reporting a state other than Playing sets
//! PlaybackSpeed to 0, so report CurrentState before a new speed). Each
//! command goes to the thing as a [`Playback`] request and is answered
//! Success unless the thing answers otherwise ([`response_fields`]). The
//! node itself refuses a Seek outside the seek range (SeekOutOfRange) and a
//! track not in the catalog. On a device that does not follow its thing,
//! Play, Pause and Stop set CurrentState and PlaybackSpeed, Seek the
//! position, and the track commands the active tracks, at once.
//!
//! With the StateChanged event, each change of the attributes raises one;
//! the thing adds app-specific data or AudioAdvanceUnmuted by reporting
//! the event itself ([`crate::runtime::Node::report_event`]).

use std::collections::BTreeSet;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::ib::Priority;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, EventDef, FeatureDef, InstanceConfig,
    Response,
};
use weft_im::model::types::{Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::media::{Playback, Request, entries, text};
use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::basic_information::event_def;
use crate::clusters::{enum8, ev, f, octstr, string};

/// Cluster ID.
pub const ID: u32 = 0x0506;
/// ClusterRevision (App 6.10.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 6.10.4).
pub mod feature {
    /// AdvancedSeek (AS).
    pub const AS: u32 = 1 << 0;
    /// VariableSpeed (VS).
    pub const VS: u32 = 1 << 1;
    /// TextTracks (TT).
    pub const TT: u32 = 1 << 2;
    /// AudioTracks (AT).
    pub const AT: u32 = 1 << 3;
    /// AudioAdvance (AA); needs AS.
    pub const AA: u32 = 1 << 4;
}

/// Attribute IDs (App 6.10.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const CURRENT_STATE: u32 = 0x0000;
    pub const START_TIME: u32 = 0x0001;
    pub const DURATION: u32 = 0x0002;
    pub const SAMPLED_POSITION: u32 = 0x0003;
    pub const PLAYBACK_SPEED: u32 = 0x0004;
    pub const SEEK_RANGE_END: u32 = 0x0005;
    pub const SEEK_RANGE_START: u32 = 0x0006;
    pub const ACTIVE_AUDIO_TRACK: u32 = 0x0007;
    pub const AVAILABLE_AUDIO_TRACKS: u32 = 0x0008;
    pub const ACTIVE_TEXT_TRACK: u32 = 0x0009;
    pub const AVAILABLE_TEXT_TRACKS: u32 = 0x000A;
}

/// Command IDs (App 6.10.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const PLAY: u32 = 0x00;
    pub const PAUSE: u32 = 0x01;
    pub const STOP: u32 = 0x02;
    pub const START_OVER: u32 = 0x03;
    pub const PREVIOUS: u32 = 0x04;
    pub const NEXT: u32 = 0x05;
    pub const REWIND: u32 = 0x06;
    pub const FAST_FORWARD: u32 = 0x07;
    pub const SKIP_FORWARD: u32 = 0x08;
    pub const SKIP_BACKWARD: u32 = 0x09;
    pub const PLAYBACK_RESPONSE: u32 = 0x0A;
    pub const SEEK: u32 = 0x0B;
    pub const ACTIVATE_AUDIO_TRACK: u32 = 0x0C;
    pub const ACTIVATE_TEXT_TRACK: u32 = 0x0D;
    pub const DEACTIVATE_TEXT_TRACK: u32 = 0x0E;
}

/// Event IDs (App 6.10.8).
pub mod event {
    #![allow(missing_docs)]
    pub const STATE_CHANGED: u32 = 0x00;
}

/// PlaybackStateEnum (App 6.10.5.1).
pub mod state {
    #![allow(missing_docs)]
    pub const PLAYING: u8 = 0;
    pub const PAUSED: u8 = 1;
    pub const NOT_PLAYING: u8 = 2;
    pub const BUFFERING: u8 = 3;
}

/// StatusEnum (App 6.10.5.2).
pub mod playback_status {
    #![allow(missing_docs)]
    pub const SUCCESS: u8 = 0;
    pub const INVALID_STATE_FOR_COMMAND: u8 = 1;
    pub const NOT_ALLOWED: u8 = 2;
    pub const NOT_ACTIVE: u8 = 3;
    pub const SPEED_OUT_OF_RANGE: u8 = 4;
    pub const SEEK_OUT_OF_RANGE: u8 = 5;
}

/// The optional commands (StartOver, Previous, Next, SkipForward,
/// SkipBackward).
pub const OPTIONAL_COMMANDS: [u32; 5] = [
    cmd::START_OVER,
    cmd::PREVIOUS,
    cmd::NEXT,
    cmd::SKIP_FORWARD,
    cmd::SKIP_BACKWARD,
];

static FEATURES: [FeatureDef; 5] = [
    FeatureDef {
        bit: 0,
        code: "AS",
        name: "AdvancedSeek",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "VS",
        name: "VariableSpeed",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "TT",
        name: "TextTracks",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "AT",
        name: "AudioTracks",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "AA",
        name: "AudioAdvance",
        conformance: "O",
    },
];

static STATE: DataType = enum8(&[
    ev(0, "Playing", "M"),
    ev(1, "Paused", "M"),
    ev(2, "NotPlaying", "M"),
    ev(3, "Buffering", "M"),
]);
static STATUS: DataType = enum8(&[
    ev(0, "Success", "M"),
    ev(1, "InvalidStateForCommand", "M"),
    ev(2, "NotAllowed", "M"),
    ev(3, "NotActive", "M"),
    ev(4, "SpeedOutOfRange", "VS"),
    ev(5, "SeekOutOfRange", "AS"),
]);
static CHARACTERISTIC: DataType = enum8(&[
    ev(0, "ForcedSubtitles", "M"),
    ev(1, "DescribesVideo", "M"),
    ev(2, "EasyToRead", "M"),
    ev(3, "FrameBased", "M"),
    ev(4, "MainProgram", "M"),
    ev(5, "OriginalContent", "M"),
    ev(6, "VoiceOverTranslation", "M"),
    ev(7, "Caption", "M"),
    ev(8, "Subtitle", "M"),
    ev(9, "Alternate", "M"),
    ev(10, "Supplementary", "M"),
    ev(11, "Commentary", "M"),
    ev(12, "DubbedTranslation", "M"),
    ev(13, "Description", "M"),
    ev(14, "Metadata", "M"),
    ev(15, "EnhancedAudioIntelligibility", "M"),
    ev(16, "Emergency", "M"),
    ev(17, "Karaoke", "M"),
]);
/// The highest CharacteristicEnum value.
const LAST_CHARACTERISTIC: u64 = 17;

static POSITION_N: DataType = t::UINT64.nullable();
static POSITION_FIELDS: [Field; 2] = [
    f(0, "UpdatedAt", &t::EPOCH_US, "M"),
    f(1, "Position", &POSITION_N, "M"),
];
static POSITION_STRUCT: StructDef = StructDef {
    name: "PlaybackPositionStruct",
    fields: &POSITION_FIELDS,
    fabric_scoped: false,
};
static POSITION: DataType = DataType {
    kind: Kind::Struct(&POSITION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static ID32: DataType = string(32);
static CHARACTERISTICS: DataType = DataType {
    kind: Kind::List(&CHARACTERISTIC),
    nullable: true,
    constraint: Constraint::All,
};
static DISPLAY_NAME: DataType = string(256).nullable();
static TRACK_ATTRIBUTE_FIELDS: [Field; 3] = [
    f(0, "LanguageCode", &ID32, "M"),
    f(1, "Characteristics", &CHARACTERISTICS, "O"),
    f(2, "DisplayName", &DISPLAY_NAME, "O"),
];
static TRACK_ATTRIBUTES_STRUCT: StructDef = StructDef {
    name: "TrackAttributesStruct",
    fields: &TRACK_ATTRIBUTE_FIELDS,
    fabric_scoped: false,
};
static TRACK_ATTRIBUTES: DataType = DataType {
    kind: Kind::Struct(&TRACK_ATTRIBUTES_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static TRACK_FIELDS: [Field; 2] = [
    f(0, "ID", &ID32, "M"),
    f(1, "TrackAttributes", &TRACK_ATTRIBUTES, "M"),
];
static TRACK_STRUCT: StructDef = StructDef {
    name: "TrackStruct",
    fields: &TRACK_FIELDS,
    fabric_scoped: false,
};
static TRACK: DataType = DataType {
    kind: Kind::Struct(&TRACK_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static TRACK_N: DataType = TRACK.nullable();
static TRACKS_N: DataType = DataType {
    kind: Kind::List(&TRACK),
    nullable: true,
    constraint: Constraint::All,
};
static TIME_N: DataType = t::EPOCH_US.nullable().constrained(Constraint::Desc);
static U64_N: DataType = t::UINT64.nullable().constrained(Constraint::Desc);
static POSITION_ATTR: DataType = POSITION.nullable();
static SPEED: DataType = t::SINGLE.constrained(Constraint::Desc);

static ATTRIBUTES: [AttributeDef; 11] = [
    AttributeDef::ro(attr::CURRENT_STATE, "CurrentState", &STATE, "M"),
    AttributeDef::ro(attr::START_TIME, "StartTime", &TIME_N, "AS"),
    AttributeDef::ro(attr::DURATION, "Duration", &U64_N, "AS"),
    AttributeDef::ro(
        attr::SAMPLED_POSITION,
        "SampledPosition",
        &POSITION_ATTR,
        "AS",
    ),
    AttributeDef::ro(attr::PLAYBACK_SPEED, "PlaybackSpeed", &SPEED, "AS"),
    AttributeDef::ro(attr::SEEK_RANGE_END, "SeekRangeEnd", &U64_N, "AS"),
    AttributeDef::ro(attr::SEEK_RANGE_START, "SeekRangeStart", &U64_N, "AS"),
    AttributeDef::ro(attr::ACTIVE_AUDIO_TRACK, "ActiveAudioTrack", &TRACK_N, "AT"),
    AttributeDef::ro(
        attr::AVAILABLE_AUDIO_TRACKS,
        "AvailableAudioTracks",
        &TRACKS_N,
        "AT",
    ),
    AttributeDef::ro(attr::ACTIVE_TEXT_TRACK, "ActiveTextTrack", &TRACK_N, "TT"),
    AttributeDef::ro(
        attr::AVAILABLE_TEXT_TRACKS,
        "AvailableTextTracks",
        &TRACKS_N,
        "TT",
    ),
];

static ADVANCE_FIELDS: [Field; 1] = [f(0, "AudioAdvanceUnmuted", &t::BOOL, "AA")];
static DELTA_FIELDS: [Field; 1] = [f(0, "DeltaPositionMilliseconds", &t::UINT64, "M")];
static SEEK_FIELDS: [Field; 1] = [f(0, "Position", &t::UINT64, "M")];
static OUTPUT_N: DataType = t::UINT8.nullable();
static AUDIO_TRACK_FIELDS: [Field; 2] = [
    f(0, "TrackID", &ID32, "M"),
    f(1, "AudioOutputIndex", &OUTPUT_N, "AT"),
];
static TEXT_TRACK_FIELDS: [Field; 1] = [f(0, "TrackID", &ID32, "M")];
static RESPONSE_FIELDS: [Field; 2] = [f(0, "Status", &STATUS, "M"), f(1, "Data", &t::STRING, "O")];

const fn playback(
    id: u32,
    name: &'static str,
    fields: &'static [Field],
    c: &'static str,
) -> CommandDef {
    CommandDef::request(
        id,
        name,
        Response::Command(cmd::PLAYBACK_RESPONSE),
        fields,
        c,
    )
}

static COMMANDS: [CommandDef; 15] = [
    playback(cmd::PLAY, "Play", &[], "M"),
    playback(cmd::PAUSE, "Pause", &[], "M"),
    playback(cmd::STOP, "Stop", &[], "M"),
    playback(cmd::START_OVER, "StartOver", &[], "O"),
    playback(cmd::PREVIOUS, "Previous", &[], "O"),
    playback(cmd::NEXT, "Next", &[], "O"),
    playback(cmd::REWIND, "Rewind", &ADVANCE_FIELDS, "VS"),
    playback(cmd::FAST_FORWARD, "FastForward", &ADVANCE_FIELDS, "VS"),
    playback(cmd::SKIP_FORWARD, "SkipForward", &DELTA_FIELDS, "O"),
    playback(cmd::SKIP_BACKWARD, "SkipBackward", &DELTA_FIELDS, "O"),
    CommandDef::response(
        cmd::PLAYBACK_RESPONSE,
        "PlaybackResponse",
        &RESPONSE_FIELDS,
        "M",
    ),
    playback(cmd::SEEK, "Seek", &SEEK_FIELDS, "AS"),
    CommandDef::request(
        cmd::ACTIVATE_AUDIO_TRACK,
        "ActivateAudioTrack",
        Response::Status,
        &AUDIO_TRACK_FIELDS,
        "AT",
    ),
    CommandDef::request(
        cmd::ACTIVATE_TEXT_TRACK,
        "ActivateTextTrack",
        Response::Status,
        &TEXT_TRACK_FIELDS,
        "TT",
    ),
    CommandDef::request(
        cmd::DEACTIVATE_TEXT_TRACK,
        "DeactivateTextTrack",
        Response::Status,
        &[],
        "TT",
    ),
];

static DATA: DataType = octstr(Constraint::Max(900));
static EVENT_FIELDS: [Field; 9] = [
    f(0, "CurrentState", &STATE, "M"),
    f(1, "StartTime", &t::EPOCH_US, "AS"),
    f(2, "Duration", &t::UINT64, "AS"),
    f(3, "SampledPosition", &POSITION, "AS"),
    f(4, "PlaybackSpeed", &t::SINGLE, "AS"),
    f(5, "SeekRangeEnd", &t::UINT64, "AS"),
    f(6, "SeekRangeStart", &t::UINT64, "AS"),
    f(7, "Data", &DATA, "O"),
    f(8, "AudioAdvanceUnmuted", &t::BOOL, "AA"),
];
static EVENTS: [EventDef; 1] = [event_def(
    event::STATE_CHANGED,
    "StateChanged",
    Priority::Info,
    &EVENT_FIELDS,
    "O",
)];

/// The cluster definition (App 6.10).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Media Playback",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &EVENTS,
};

/// The fields of a PlaybackResponse, for a thing that answers a command
/// itself ([`crate::runtime::Node::complete_command_response`]).
pub fn response_fields(playback_status: u8, data: Option<&str>) -> Value {
    let mut m = vec![ctx(0, Value::Unsigned(playback_status.into()))];
    if let Some(d) = data {
        m.push(ctx(1, Value::Utf8(d.into())));
    }
    Value::Structure(m)
}

/// A playback position (PlaybackPositionStruct, App 6.10.5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    /// UpdatedAt: when sampled, in microseconds since the Matter epoch.
    pub updated_at: u64,
    /// Position, in milliseconds from the start; `None` when it does not
    /// apply (live media that cannot seek, say).
    pub position: Option<u64>,
}

impl Position {
    fn to_value(self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Unsigned(self.updated_at)),
            ctx(1, super::opt_u(self.position)),
        ])
    }

    fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            updated_at: crate::fields::uint(v, 0)?,
            position: super::nullable(crate::fields::get(v, 1)?)?,
        })
    }
}

/// A text or audio track (TrackStruct and TrackAttributesStruct, App
/// 6.10.5.5, 6.10.5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Track {
    /// ID, unique in the catalog; at most 32 bytes.
    pub id: String,
    /// LanguageCode, an RFC 5646 tag; at most 32 bytes.
    pub language: String,
    /// Characteristics (CharacteristicEnum values); `None` for none.
    pub characteristics: Option<Vec<u8>>,
    /// DisplayName, at most 256 bytes; `None` for none.
    pub display_name: Option<String>,
}

impl Track {
    /// A track with a language and nothing else.
    pub fn new(id: &str, language: &str) -> Self {
        Self {
            id: id.into(),
            language: language.into(),
            characteristics: None,
            display_name: None,
        }
    }

    fn valid(&self) -> bool {
        self.id.len() <= 32
            && self.language.len() <= 32
            && self.display_name.as_ref().is_none_or(|n| n.len() <= 256)
            && self
                .characteristics
                .as_ref()
                .is_none_or(|c| c.iter().all(|c| u64::from(*c) <= LAST_CHARACTERISTIC))
    }

    fn to_value(&self) -> Value {
        let chars = self.characteristics.as_ref().map_or(Value::Null, |c| {
            Value::Array(
                c.iter()
                    .map(|c| Element::anonymous(Value::Unsigned((*c).into())))
                    .collect(),
            )
        });
        let name = self
            .display_name
            .as_ref()
            .map_or(Value::Null, |n| Value::Utf8(n.clone()));
        Value::Structure(vec![
            ctx(0, Value::Utf8(self.id.clone())),
            ctx(
                1,
                Value::Structure(vec![
                    ctx(0, Value::Utf8(self.language.clone())),
                    ctx(1, chars),
                    ctx(2, name),
                ]),
            ),
        ])
    }

    fn from_value(v: &Value) -> Option<Self> {
        let a = crate::fields::get(v, 1)?;
        let characteristics = match crate::fields::get(a, 1) {
            None | Some(Value::Null) => None,
            Some(l) => Some(
                entries(l)?
                    .iter()
                    .map(|e| super::uint(&e.value).and_then(|n| u8::try_from(n).ok()))
                    .collect::<Option<Vec<_>>>()?,
            ),
        };
        let display_name = match crate::fields::get(a, 2) {
            None | Some(Value::Null) => None,
            Some(Value::Utf8(s)) => Some(s.clone()),
            Some(_) => return None,
        };
        let t = Self {
            id: text(v, 0, 32)?,
            language: text(a, 0, 32)?,
            characteristics,
            display_name,
        };
        t.valid().then_some(t)
    }
}

fn valid_tracks(l: &[Track]) -> bool {
    let mut seen = BTreeSet::new();
    l.iter().all(|t| t.valid() && seen.insert(t.id.as_str()))
}

fn tracks_value(l: &Option<Vec<Track>>) -> Value {
    l.as_ref().map_or(Value::Null, |l| {
        Value::Array(l.iter().map(|t| Element::anonymous(t.to_value())).collect())
    })
}

fn parse_tracks(v: &Value) -> Option<Option<Vec<Track>>> {
    if matches!(v, Value::Null) {
        return Some(None);
    }
    let l = entries(v)?
        .iter()
        .map(|e| Track::from_value(&e.value))
        .collect::<Option<Vec<_>>>()?;
    valid_tracks(&l).then_some(Some(l))
}

fn parse_track(v: &Value) -> Option<Option<Track>> {
    match v {
        Value::Null => Some(None),
        v => Track::from_value(v).map(Some),
    }
}

/// The playback state as a Media Playback cluster shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct PlaybackState {
    /// CurrentState ([`state`]).
    pub current: u8,
    /// StartTime, in microseconds since the Matter epoch.
    pub start_time: Option<u64>,
    /// Duration, in milliseconds; never 0.
    pub duration: Option<u64>,
    /// SampledPosition.
    pub sampled: Option<Position>,
    /// PlaybackSpeed: 0 unless playing.
    pub speed: f32,
    /// SeekRangeEnd, in milliseconds.
    pub seek_end: Option<u64>,
    /// SeekRangeStart, in milliseconds.
    pub seek_start: Option<u64>,
    /// ActiveAudioTrack.
    pub active_audio: Option<Track>,
    /// AvailableAudioTracks.
    pub audio_tracks: Option<Vec<Track>>,
    /// ActiveTextTrack.
    pub active_text: Option<Track>,
    /// AvailableTextTracks.
    pub text_tracks: Option<Vec<Track>>,
}

impl Default for PlaybackState {
    /// Not playing, with nothing known of the media.
    fn default() -> Self {
        Self {
            current: state::NOT_PLAYING,
            start_time: None,
            duration: None,
            sampled: None,
            speed: 0.0,
            seek_end: None,
            seek_start: None,
            active_audio: None,
            audio_tracks: None,
            active_text: None,
            text_tracks: None,
        }
    }
}

/// A Media Playback cluster's configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Features ([`feature`]); AudioAdvance needs AdvancedSeek.
    pub features: u32,
    /// The optional commands served, of [`OPTIONAL_COMMANDS`].
    pub commands: Vec<u32>,
    /// Whether the cluster raises StateChanged.
    pub state_changed: bool,
    /// The state at start, until the thing reports its own.
    pub state: PlaybackState,
    /// With VariableSpeed on a device that does not follow its thing: the
    /// forward speeds FastForward steps through, slowest first (Rewind
    /// uses the same, backward). Past the last, SpeedOutOfRange; none at
    /// all, NotAllowed. A following device's thing decides for itself.
    pub fast_speeds: Vec<f32>,
    /// On a device that does not follow its thing: the media's frame rate
    /// in frames per second, as a numerator and a denominator (30000 and
    /// 1001 for NTSC video), when it has frames. A Seek or Skip that lands
    /// within a frame lands at its start (App 6.10.7.9.1, 6.10.7.10.1,
    /// 6.10.7.11.1). A following device's thing reports the position it
    /// landed at.
    pub frame_rate: Option<(u32, u32)>,
}

impl Config {
    /// With these features, every optional command and StateChanged.
    pub fn new(features: u32) -> Self {
        Self {
            features,
            commands: OPTIONAL_COMMANDS.to_vec(),
            state_changed: true,
            state: PlaybackState::default(),
            fast_speeds: vec![2.0, 4.0, 8.0, 16.0, 32.0],
            frame_rate: None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct MediaPlayback {
    config: Config,
    s: PlaybackState,
    /// AudioAdvanceUnmuted as the thing last told it.
    audio_unmuted: bool,
    clock: Option<WallClock>,
    follows: bool,
    /// An attribute changed since the last StateChanged.
    dirty: bool,
}

impl MediaPlayback {
    fn has(&self, f: u32) -> bool {
        self.config.features & f != 0
    }

    fn mark(&mut self, a: u32, out: &mut Out) {
        out.changed.push((ID, a));
        self.dirty = true;
    }

    /// StateChanged with the attributes as they stand and the thing's
    /// data; null values show as 0 (App 6.10.8.1).
    fn state_changed(&mut self, data: Option<Vec<u8>>, out: &mut Out) {
        self.dirty = false;
        if !self.config.state_changed {
            return;
        }
        let s = &self.s;
        let mut m = vec![ctx(0, Value::Unsigned(s.current.into()))];
        if self.has(feature::AS) {
            let z = |v: Option<u64>| Value::Unsigned(v.unwrap_or(0));
            let p = s.sampled.unwrap_or(Position {
                updated_at: 0,
                position: None,
            });
            m.extend([
                ctx(1, z(s.start_time)),
                ctx(2, z(s.duration)),
                ctx(3, p.to_value()),
                ctx(4, Value::F32(s.speed)),
                ctx(5, z(s.seek_end)),
                ctx(6, z(s.seek_start)),
            ]);
        }
        if let Some(d) = data {
            m.push(ctx(7, Value::Bytes(d)));
        }
        if self.has(feature::AA) {
            m.push(ctx(8, Value::Bool(self.audio_unmuted)));
        }
        out.events.push((
            ID,
            event::STATE_CHANGED,
            Priority::Info,
            Value::Structure(m),
        ));
    }

    fn settle(&mut self, out: &mut Out) {
        if self.dirty {
            self.state_changed(None, out);
        }
    }

    /// UTC now in microseconds since the Matter epoch, when known.
    fn utc_us(&self, now: u64) -> Option<u64> {
        self.clock.map(|c| c.utc_ms_at(now) * 1000)
    }

    /// Where playback is now: the sampled position moved on at the
    /// playback speed, within the media.
    fn position_now(&self, now: u64) -> Option<u64> {
        let p = self.s.sampled?;
        let pos = p.position?;
        let Some(utc) = self.utc_us(now) else {
            return Some(pos);
        };
        let elapsed_ms = utc.saturating_sub(p.updated_at) as f64 / 1000.0;
        let moved = (pos as f64 + f64::from(self.s.speed) * elapsed_ms).max(0.0) as u64;
        Some(self.s.duration.map_or(moved, |d| moved.min(d)))
    }

    /// The live edge of media with a start time: how far into it now is.
    fn live_edge(&self, now: u64) -> Option<u64> {
        let start = self.s.start_time?;
        Some(self.utc_us(now)?.saturating_sub(start) / 1000)
    }

    /// The positions a client may seek to now (App 6.10.6.6, 6.10.6.7):
    /// a null bound allows no seeking that way, except to the live edge
    /// for media with a start time.
    fn seek_range(&self, now: u64) -> Option<(u64, u64)> {
        let here = self.position_now(now);
        let lo = self.s.seek_start.or(here)?;
        let hi = self.s.seek_end.or_else(|| self.live_edge(now)).or(here)?;
        Some((lo, hi))
    }

    /// The start of the frame `pos` falls in, in whole milliseconds: the
    /// first millisecond at or after the frame's exact start.
    fn frame_start(&self, pos: u64) -> u64 {
        let Some((num, den)) = self.config.frame_rate else {
            return pos;
        };
        let (n, d) = (u128::from(num), u128::from(den) * 1000);
        let frame = u128::from(pos) * n / d;
        u64::try_from((frame * d).div_ceil(n)).unwrap_or(pos)
    }

    /// A position the media can be at: within the duration, and not
    /// beyond now for media with a start time (App 6.10.5.4.2).
    fn possible(&self, p: &Position, now: u64) -> bool {
        let Some(pos) = p.position else {
            return true;
        };
        self.s.duration.is_none_or(|d| pos <= d) && self.live_edge(now).is_none_or(|e| pos <= e)
    }

    /// A skip the node carries out itself: the position moves by `d`,
    /// held within the seek range (App 6.10.7.9.1, 6.10.7.10.1), sampled
    /// now. Without a wall clock or a position the thing reports it.
    fn skip(&mut self, forward: bool, d: u64, now: u64, out: &mut Out) {
        if !self.has(feature::AS) {
            return;
        }
        let (Some(utc), Some(here)) = (self.utc_us(now), self.position_now(now)) else {
            return;
        };
        let to = if forward {
            here.saturating_add(d)
        } else {
            here.saturating_sub(d)
        };
        let (lo, hi) = self.seek_range(now).unwrap_or((here, here));
        let to = self.frame_start(to.clamp(lo.min(here), hi.max(here)));
        self.s.sampled = Some(Position {
            updated_at: utc,
            position: Some(to),
        });
        self.mark(attr::SAMPLED_POSITION, out);
    }

    fn set_speed(&mut self, speed: f32, now: u64, out: &mut Out) {
        if self.s.speed == speed {
            return;
        }
        if !self.has(feature::AS) {
            // No PlaybackSpeed attribute: the speed is only kept to tell
            // the direction and the step of the next FastForward or Rewind.
            self.s.speed = speed;
            return;
        }
        // A speed changed outside the media's own course re-samples the
        // position (App 6.10.6.4).
        if let (Some(utc), Some(pos)) = (self.utc_us(now), self.position_now(now)) {
            self.s.sampled = Some(Position {
                updated_at: utc,
                position: Some(pos),
            });
            self.mark(attr::SAMPLED_POSITION, out);
        }
        self.s.speed = speed;
        self.mark(attr::PLAYBACK_SPEED, out);
    }

    fn set_state(&mut self, st: u8, now: u64, out: &mut Out) {
        if self.s.current != st {
            self.s.current = st;
            self.mark(attr::CURRENT_STATE, out);
        }
        // Not playing: no speed (App 6.10.6.5).
        if st != state::PLAYING {
            self.set_speed(0.0, now, out);
        }
    }

    /// FastForward or Rewind carried out by the node (App 6.10.7.7,
    /// 6.10.7.8): playing the other way or not at all starts at the first
    /// fast speed in this direction; already going this way steps up to
    /// the next one. Either way the media is Playing (App 6.10.6.1).
    fn advance(
        &mut self,
        forward: bool,
        audio_unmuted: Option<bool>,
        now: u64,
        out: &mut Out,
    ) -> Result<(), u8> {
        let sign = if forward { 1.0 } else { -1.0 };
        let first = *self
            .config
            .fast_speeds
            .first()
            .ok_or(playback_status::NOT_ALLOWED)?;
        let going = self.s.current == state::PLAYING && self.s.speed * sign > 0.0;
        let to = if going {
            let here = self.s.speed * sign;
            *self
                .config
                .fast_speeds
                .iter()
                .find(|v| **v > here)
                .ok_or(playback_status::SPEED_OUT_OF_RANGE)?
        } else {
            first
        };
        if self.has(feature::AA) {
            // The field's fallback is false.
            self.audio_unmuted = audio_unmuted.unwrap_or(false);
        }
        self.set_state(state::PLAYING, now, out);
        self.set_speed(to * sign, now, out);
        Ok(())
    }

    /// The command as a request, or the node's own refusal.
    fn request(
        &mut self,
        command: u32,
        fields: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<Playback, Invoked> {
        let refuse = |s| {
            Err(Invoked::Response(
                cmd::PLAYBACK_RESPONSE,
                response_fields(s, None),
            ))
        };
        let local = !self.follows;
        let advance = || {
            crate::fields::boolean(fields, 0).filter(|_| self.config.features & feature::AA != 0)
        };
        let delta =
            || crate::fields::uint(fields, 0).ok_or_else(|| status(Status::INVALID_COMMAND));
        Ok(match command {
            cmd::PLAY => {
                if local {
                    self.set_state(state::PLAYING, now, out);
                    self.set_speed(1.0, now, out);
                }
                Playback::Play
            }
            cmd::PAUSE => {
                if local {
                    self.set_state(state::PAUSED, now, out);
                }
                Playback::Pause
            }
            cmd::STOP => {
                if local {
                    self.set_state(state::NOT_PLAYING, now, out);
                }
                Playback::Stop
            }
            cmd::START_OVER => Playback::StartOver,
            cmd::PREVIOUS => Playback::Previous,
            cmd::NEXT => Playback::Next,
            cmd::REWIND | cmd::FAST_FORWARD => {
                let audio_unmuted = advance();
                let forward = command == cmd::FAST_FORWARD;
                if local && let Err(s) = self.advance(forward, audio_unmuted, now, out) {
                    return refuse(s);
                }
                if forward {
                    Playback::FastForward { audio_unmuted }
                } else {
                    Playback::Rewind { audio_unmuted }
                }
            }
            cmd::SKIP_FORWARD | cmd::SKIP_BACKWARD => {
                let d = delta()?;
                let forward = command == cmd::SKIP_FORWARD;
                if local {
                    self.skip(forward, d, now, out);
                }
                if forward {
                    Playback::SkipForward(d)
                } else {
                    Playback::SkipBackward(d)
                }
            }
            cmd::SEEK => {
                let p = crate::fields::uint(fields, 0)
                    .ok_or_else(|| status(Status::INVALID_COMMAND))?;
                if !self
                    .seek_range(now)
                    .is_some_and(|(lo, hi)| (lo..=hi).contains(&p))
                {
                    return refuse(playback_status::SEEK_OUT_OF_RANGE);
                }
                if local && let Some(utc) = self.utc_us(now) {
                    self.s.sampled = Some(Position {
                        updated_at: utc,
                        position: Some(self.frame_start(p)),
                    });
                    self.mark(attr::SAMPLED_POSITION, out);
                }
                Playback::Seek(p)
            }
            cmd::ACTIVATE_AUDIO_TRACK | cmd::ACTIVATE_TEXT_TRACK => {
                let audio = command == cmd::ACTIVATE_AUDIO_TRACK;
                let id = text(fields, 0, 32).ok_or_else(|| status(Status::INVALID_COMMAND))?;
                let catalog = if audio {
                    &self.s.audio_tracks
                } else {
                    &self.s.text_tracks
                };
                // A track the media does not have, or no media at all.
                let Some(track) = catalog
                    .iter()
                    .flatten()
                    .find(|t| t.id == id)
                    .filter(|_| self.s.current != state::NOT_PLAYING)
                    .cloned()
                else {
                    return Err(status(Status::INVALID_COMMAND));
                };
                if audio {
                    let output = match crate::fields::get(fields, 1) {
                        None => None,
                        Some(v) => Some(
                            super::nullable(v)
                                .ok_or_else(|| status(Status::INVALID_COMMAND))?
                                .map(|n| u8::try_from(n).unwrap_or(u8::MAX)),
                        ),
                    };
                    if local && self.s.active_audio.as_ref() != Some(&track) {
                        self.s.active_audio = Some(track);
                        self.mark(attr::ACTIVE_AUDIO_TRACK, out);
                    }
                    Playback::ActivateAudioTrack { track: id, output }
                } else {
                    if local && self.s.active_text.as_ref() != Some(&track) {
                        self.s.active_text = Some(track);
                        self.mark(attr::ACTIVE_TEXT_TRACK, out);
                    }
                    Playback::ActivateTextTrack { track: id }
                }
            }
            cmd::DEACTIVATE_TEXT_TRACK => {
                if local && self.s.active_text.is_some() {
                    self.s.active_text = None;
                    self.mark(attr::ACTIVE_TEXT_TRACK, out);
                }
                Playback::DeactivateTextTrack
            }
            _ => return Err(status(Status::UNSUPPORTED_COMMAND)),
        })
    }

    fn report_inner(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let bad = Status::CONSTRAINT_ERROR;
        let as_ = self.has(feature::AS);
        let at = self.has(feature::AT);
        let tt = self.has(feature::TT);
        let n64 = |v: &Value| super::nullable(v).ok_or(bad);
        match attribute {
            attr::CURRENT_STATE => {
                let st = super::uint(value)
                    .filter(|s| *s <= u64::from(state::BUFFERING))
                    .ok_or(bad)? as u8;
                self.set_state(st, now, out);
            }
            attr::START_TIME if as_ => {
                let v = n64(value)?;
                if self.s.start_time != v {
                    self.s.start_time = v;
                    self.mark(attribute, out);
                }
            }
            attr::DURATION if as_ => {
                let v = n64(value)?;
                // Never 0 (App 6.10.6.3).
                if v == Some(0) {
                    return Err(bad);
                }
                if self.s.duration != v {
                    self.s.duration = v;
                    self.mark(attribute, out);
                }
            }
            attr::SAMPLED_POSITION if as_ => {
                let v = match value {
                    Value::Null => None,
                    v => Some(Position::from_value(v).ok_or(bad)?),
                };
                if v.is_some_and(|p| !self.possible(&p, now)) {
                    return Err(bad);
                }
                if self.s.sampled != v {
                    self.s.sampled = v;
                    self.mark(attribute, out);
                }
            }
            attr::PLAYBACK_SPEED if as_ => {
                let v = match value {
                    Value::F32(f) if f.is_finite() => *f,
                    _ => return Err(bad),
                };
                if v != 0.0 && self.s.current != state::PLAYING {
                    return Err(bad);
                }
                if self.s.speed != v {
                    self.s.speed = v;
                    self.mark(attribute, out);
                }
            }
            attr::SEEK_RANGE_END | attr::SEEK_RANGE_START if as_ => {
                let v = n64(value)?;
                let slot = if attribute == attr::SEEK_RANGE_END {
                    &mut self.s.seek_end
                } else {
                    &mut self.s.seek_start
                };
                if *slot != v {
                    *slot = v;
                    self.mark(attribute, out);
                }
            }
            attr::ACTIVE_AUDIO_TRACK | attr::ACTIVE_TEXT_TRACK
                if (attribute == attr::ACTIVE_AUDIO_TRACK && at)
                    || (attribute == attr::ACTIVE_TEXT_TRACK && tt) =>
            {
                let v = parse_track(value).ok_or(bad)?;
                let slot = if attribute == attr::ACTIVE_AUDIO_TRACK {
                    &mut self.s.active_audio
                } else {
                    &mut self.s.active_text
                };
                if *slot != v {
                    *slot = v;
                    self.mark(attribute, out);
                }
            }
            attr::AVAILABLE_AUDIO_TRACKS | attr::AVAILABLE_TEXT_TRACKS
                if (attribute == attr::AVAILABLE_AUDIO_TRACKS && at)
                    || (attribute == attr::AVAILABLE_TEXT_TRACKS && tt) =>
            {
                let v = parse_tracks(value).ok_or(bad)?;
                let slot = if attribute == attr::AVAILABLE_AUDIO_TRACKS {
                    &mut self.s.audio_tracks
                } else {
                    &mut self.s.text_tracks
                };
                if *slot != v {
                    *slot = v;
                    self.mark(attribute, out);
                }
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }
}

impl Part for MediaPlayback {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig {
            feature_map: self.config.features,
            ..Default::default()
        };
        i.commands.extend(self.config.commands.iter().copied());
        if self.config.state_changed {
            i.events.insert(event::STATE_CHANGED);
        }
        i
    }

    /// AudioAdvance only with AdvancedSeek (App 6.10.4.5); optional
    /// commands of the cluster; a starting state the cluster allows.
    fn check(&self) -> Result<(), ()> {
        let c = &self.config;
        let s = &c.state;
        let ok = c.features & !0x1F == 0
            && (c.features & feature::AA == 0 || c.features & feature::AS != 0)
            && c.commands.iter().all(|x| OPTIONAL_COMMANDS.contains(x))
            && s.current <= state::BUFFERING
            && s.duration != Some(0)
            && s.speed.is_finite()
            && (s.speed == 0.0 || s.current == state::PLAYING)
            && c.fast_speeds.iter().all(|v| v.is_finite() && *v > 0.0)
            && c.fast_speeds.windows(2).all(|w| w[0] < w[1])
            && c.frame_rate.is_none_or(|(n, d)| n > 0 && d > 0)
            && [&s.active_audio, &s.active_text]
                .into_iter()
                .flatten()
                .all(Track::valid)
            && [&s.audio_tracks, &s.text_tracks]
                .into_iter()
                .flatten()
                .all(|l| valid_tracks(l));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        let s = &self.s;
        let feat = |f| {
            if self.has(f) {
                Ok(())
            } else {
                Err(Status::UNSUPPORTED_ATTRIBUTE)
            }
        };
        match attribute {
            attr::CURRENT_STATE => Ok(Value::Unsigned(s.current.into())),
            attr::START_TIME => feat(feature::AS).map(|()| super::opt_u(s.start_time)),
            attr::DURATION => feat(feature::AS).map(|()| super::opt_u(s.duration)),
            attr::SAMPLED_POSITION => {
                feat(feature::AS).map(|()| s.sampled.map_or(Value::Null, Position::to_value))
            }
            attr::PLAYBACK_SPEED => feat(feature::AS).map(|()| Value::F32(s.speed)),
            attr::SEEK_RANGE_END => feat(feature::AS).map(|()| super::opt_u(s.seek_end)),
            attr::SEEK_RANGE_START => feat(feature::AS).map(|()| super::opt_u(s.seek_start)),
            attr::ACTIVE_AUDIO_TRACK => feat(feature::AT)
                .map(|()| s.active_audio.as_ref().map_or(Value::Null, Track::to_value)),
            attr::AVAILABLE_AUDIO_TRACKS => {
                feat(feature::AT).map(|()| tracks_value(&s.audio_tracks))
            }
            attr::ACTIVE_TEXT_TRACK => feat(feature::TT)
                .map(|()| s.active_text.as_ref().map_or(Value::Null, Track::to_value)),
            attr::AVAILABLE_TEXT_TRACKS => feat(feature::TT).map(|()| tracks_value(&s.text_tracks)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        let r = match self.request(command, fields, call.now, out) {
            Ok(p) => {
                let track = matches!(
                    p,
                    Playback::ActivateAudioTrack { .. }
                        | Playback::ActivateTextTrack { .. }
                        | Playback::DeactivateTextTrack
                );
                out.effects.push(Effect::Media(Request::Playback(p)));
                if track {
                    status(Status::SUCCESS)
                } else {
                    Invoked::Response(
                        cmd::PLAYBACK_RESPONSE,
                        response_fields(playback_status::SUCCESS, None),
                    )
                }
            }
            Err(r) => r,
        };
        self.settle(out);
        r
    }

    /// The playback state as the thing reports it, held to the cluster's
    /// rules.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let r = self.report_inner(attribute, value, now, out);
        self.settle(out);
        r
    }

    /// StateChanged as the thing raises it, with its data (at most 900
    /// bytes) and, with AA, whether audio plays while advancing; the node
    /// fills in the attributes.
    fn occurred(
        &mut self,
        ev: u32,
        fields: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if ev != event::STATE_CHANGED || !self.config.state_changed {
            return Err(Status::UNSUPPORTED_EVENT);
        }
        let data = match crate::fields::get(fields, 7) {
            None => None,
            Some(Value::Bytes(b)) if b.len() <= 900 => Some(b.clone()),
            Some(_) => return Err(Status::CONSTRAINT_ERROR),
        };
        match crate::fields::get(fields, 8) {
            None => {}
            Some(Value::Bool(b)) if self.has(feature::AA) => self.audio_unmuted = *b,
            Some(_) => return Err(Status::CONSTRAINT_ERROR),
        }
        self.state_changed(data, out);
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }

    fn set_clock(&mut self, clock: Option<WallClock>, _now: Option<u64>, _out: &mut Out) {
        self.clock = clock;
    }
}

impl super::Device {
    /// With a Media Playback cluster (App 6.10).
    pub fn with_media_playback(self, config: Config) -> Self {
        self.with_part(MediaPlayback {
            s: config.state.clone(),
            config,
            audio_unmuted: false,
            clock: None,
            follows: false,
            dirty: false,
        })
    }
}
