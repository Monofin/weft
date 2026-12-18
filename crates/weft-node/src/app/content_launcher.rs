//! The Content Launcher cluster (App 6.7): play content found by a search
//! (ContentSearch) or at a URL (URLPlayback), with the client's preferred
//! position (AdvancedSeek), text track (TextTracks) and audio tracks
//! (AudioTracks).
//!
//! Finding and playing content is the player's, so LaunchContent and
//! LaunchURL come to the application as a
//! [`DeviceCommand`](super::DeviceCommand) once the node has checked
//! them, and are answered with
//! [`crate::runtime::Node::complete_command_response`] and a
//! LauncherResponse made by [`launcher_response`]. The node refuses
//! before that what breaks the cluster's rules: a URL that is not https
//! (CONSTRAINT_ERROR), a branding color that is not `#RRGGBB` or
//! `#RRGGBBAA` (CONSTRAINT_ERROR), a text track naming an audio output,
//! an audio track not naming one, or several audio tracks not each on
//! their own output (INVALID_COMMAND). An app endpoint's player launches
//! the app as it plays (App 6.7).

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
    quality,
};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::{Call, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f, string};

/// Cluster ID.
pub const ID: u32 = 0x050A;
/// ClusterRevision (App 6.7.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 6.7.4).
pub mod feature {
    /// ContentSearch (CS).
    pub const CONTENT_SEARCH: u32 = 1 << 0;
    /// URLPlayback (UP).
    pub const URL_PLAYBACK: u32 = 1 << 1;
    /// AdvancedSeek (AS).
    pub const ADVANCED_SEEK: u32 = 1 << 2;
    /// TextTracks (TT).
    pub const TEXT_TRACKS: u32 = 1 << 3;
    /// AudioTracks (AT).
    pub const AUDIO_TRACKS: u32 = 1 << 4;
}

/// Attribute IDs (App 6.7.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const ACCEPT_HEADER: u32 = 0x0000;
    pub const SUPPORTED_STREAMING_PROTOCOLS: u32 = 0x0001;
}

/// Command IDs (App 6.7.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const LAUNCH_CONTENT: u32 = 0x00;
    pub const LAUNCH_URL: u32 = 0x01;
    pub const LAUNCHER_RESPONSE: u32 = 0x02;
}

/// SupportedProtocolsBitmap bits (App 6.7.5.1).
pub mod protocols {
    /// DASH.
    pub const DASH: u32 = 1 << 0;
    /// HLS.
    pub const HLS: u32 = 1 << 1;
}

/// StatusEnum of LauncherResponse (App 6.7.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LauncherStatus {
    /// Done.
    Success = 0,
    /// The URL could not be reached.
    UrlNotAvailable = 1,
    /// The URL answered 401.
    AuthFailed = 2,
    /// The text track asked for is not there (TextTracks).
    TextTrackNotAvailable = 3,
    /// An audio track asked for is not there (AudioTracks).
    AudioTrackNotAvailable = 4,
}

/// A name and value identifying content elsewhere (AdditionalInfoStruct,
/// App 6.7.5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdditionalInfo {
    /// Name, at most 256 bytes: the kind of ID.
    pub name: String,
    /// Value, at most 8192 bytes.
    pub value: String,
}

impl AdditionalInfo {
    pub(crate) fn fits(&self) -> bool {
        self.name.len() <= 256 && self.value.len() <= 8192
    }

    pub(crate) fn encode_list(list: &[Self]) -> Value {
        Value::Array(
            list.iter()
                .map(|a| {
                    Element::anonymous(Value::Structure(vec![
                        ctx(0, Value::Utf8(a.name.clone())),
                        ctx(1, Value::Utf8(a.value.clone())),
                    ]))
                })
                .collect(),
        )
    }
}

/// The fields of a LauncherResponse; `None` for a status the instance's
/// features do not allow (`features` its FeatureMap) or data too long.
pub fn launcher_response(
    status: LauncherStatus,
    data: Option<&str>,
    features: u32,
) -> Option<Value> {
    let allowed = match status {
        LauncherStatus::TextTrackNotAvailable => features & feature::TEXT_TRACKS != 0,
        LauncherStatus::AudioTrackNotAvailable => features & feature::AUDIO_TRACKS != 0,
        _ => true,
    };
    if !allowed {
        return None;
    }
    let mut v = vec![ctx(0, Value::Unsigned(status as u64))];
    if let Some(d) = data {
        v.push(ctx(1, Value::Utf8(d.into())));
    }
    Some(Value::Structure(v))
}

// ----- definitions -----------------------------------------------------------

static FEATURES: [FeatureDef; 5] = [
    FeatureDef {
        bit: 0,
        code: "CS",
        name: "ContentSearch",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "UP",
        name: "URLPlayback",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "AS",
        name: "AdvancedSeek",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "TT",
        name: "TextTracks",
        conformance: "O",
    },
    FeatureDef {
        bit: 4,
        code: "AT",
        name: "AudioTracks",
        conformance: "O",
    },
];

static PROTOCOL_BITS: [Bit; 2] = [
    Bit {
        bit: 0,
        width: 1,
        name: "DASH",
        conformance: "M",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "HLS",
        conformance: "M",
    },
];
static PROTOCOLS: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 4,
        bits: &PROTOCOL_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};

static STATUS_VALUES: [weft_im::model::types::EnumValue; 5] = [
    ev(0, "Success", "M"),
    ev(1, "URLNotAvailable", "M"),
    ev(2, "AuthFailed", "M"),
    ev(3, "TextTrackNotAvailable", "TT"),
    ev(4, "AudioTrackNotAvailable", "AT"),
];
static STATUS: DataType = enum8(&STATUS_VALUES);

static PARAMETER_VALUES: [weft_im::model::types::EnumValue; 17] = [
    ev(0, "Actor", "M"),
    ev(1, "Channel", "M"),
    ev(2, "Character", "M"),
    ev(3, "Director", "M"),
    ev(4, "Event", "M"),
    ev(5, "Franchise", "M"),
    ev(6, "Genre", "M"),
    ev(7, "League", "M"),
    ev(8, "Popularity", "M"),
    ev(9, "Provider", "M"),
    ev(10, "Sport", "M"),
    ev(11, "SportsTeam", "M"),
    ev(12, "Type", "M"),
    ev(13, "Video", "M"),
    ev(14, "Season", "O"),
    ev(15, "Episode", "O"),
    ev(16, "Any", "O"),
];
static PARAMETER: DataType = enum8(&PARAMETER_VALUES);
static METRIC_VALUES: [weft_im::model::types::EnumValue; 2] =
    [ev(0, "Pixels", "M"), ev(1, "Percentage", "M")];
static METRIC: DataType = enum8(&METRIC_VALUES);
// CharacteristicEnum of the Media Playback cluster (App 6.10.5.3).
static CHARACTERISTIC_VALUES: [weft_im::model::types::EnumValue; 18] = [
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
];
static CHARACTERISTIC: DataType = enum8(&CHARACTERISTIC_VALUES);
static CHARACTERISTICS_X: DataType = DataType {
    kind: Kind::List(&CHARACTERISTIC),
    nullable: true,
    constraint: Constraint::All,
};

static S8192: DataType = string(8192);
static S1024: DataType = string(1024);
static S256: DataType = string(256);
static S32: DataType = string(32);
static COLOR: DataType = DataType {
    kind: Kind::String(None),
    nullable: false,
    constraint: Constraint::Union(&[Constraint::Exact(7), Constraint::Exact(9)]),
};

static INFO_FIELDS: [Field; 2] = [f(0, "Name", &S256, "M"), f(1, "Value", &S8192, "M")];
static INFO_STRUCT: StructDef = StructDef {
    name: "AdditionalInfoStruct",
    fields: &INFO_FIELDS,
    fabric_scoped: false,
};
static INFO: DataType = DataType {
    kind: Kind::Struct(&INFO_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
pub(crate) static ADDITIONAL_INFOS: DataType = DataType {
    kind: Kind::List(&INFO),
    nullable: false,
    constraint: Constraint::All,
};

static PARAMETER_FIELDS: [Field; 3] = [
    f(0, "Type", &PARAMETER, "M"),
    f(1, "Value", &S1024, "M"),
    f(2, "ExternalIDList", &ADDITIONAL_INFOS, "O"),
];
static PARAMETER_STRUCT: StructDef = StructDef {
    name: "ParameterStruct",
    fields: &PARAMETER_FIELDS,
    fabric_scoped: false,
};
static PARAMETER_S: DataType = DataType {
    kind: Kind::Struct(&PARAMETER_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static PARAMETERS: DataType = DataType {
    kind: Kind::List(&PARAMETER_S),
    nullable: false,
    constraint: Constraint::All,
};
static SEARCH_FIELDS: [Field; 1] = [f(0, "ParameterList", &PARAMETERS, "M")];
static SEARCH_STRUCT: StructDef = StructDef {
    name: "ContentSearchStruct",
    fields: &SEARCH_FIELDS,
    fabric_scoped: false,
};
static SEARCH: DataType = DataType {
    kind: Kind::Struct(&SEARCH_STRUCT),
    nullable: false,
    constraint: Constraint::Desc,
};

static DIMENSION_FIELDS: [Field; 3] = [
    f(0, "Width", &t::DOUBLE, "M"),
    f(1, "Height", &t::DOUBLE, "M"),
    f(2, "Metric", &METRIC, "M"),
];
static DIMENSION_STRUCT: StructDef = StructDef {
    name: "DimensionStruct",
    fields: &DIMENSION_FIELDS,
    fabric_scoped: false,
};
static DIMENSION: DataType = DataType {
    kind: Kind::Struct(&DIMENSION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static STYLE_FIELDS: [Field; 3] = [
    f(0, "ImageURL", &S8192, "O"),
    f(1, "Color", &COLOR, "O"),
    f(2, "Size", &DIMENSION, "O"),
];
static STYLE_STRUCT: StructDef = StructDef {
    name: "StyleInformationStruct",
    fields: &STYLE_FIELDS,
    fabric_scoped: false,
};
static STYLE: DataType = DataType {
    kind: Kind::Struct(&STYLE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static BRANDING_FIELDS: [Field; 6] = [
    f(0, "ProviderName", &S256, "M"),
    f(1, "Background", &STYLE, "O"),
    f(2, "Logo", &STYLE, "O"),
    f(3, "ProgressBar", &STYLE, "O"),
    f(4, "Splash", &STYLE, "O"),
    f(5, "WaterMark", &STYLE, "O"),
];
static BRANDING_STRUCT: StructDef = StructDef {
    name: "BrandingInformationStruct",
    fields: &BRANDING_FIELDS,
    fabric_scoped: false,
};
static BRANDING: DataType = DataType {
    kind: Kind::Struct(&BRANDING_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

// AudioOutputIndex is listed as AT, yet a text track must not carry it:
// the node checks its presence per track itself.
static INDEX_X: DataType = t::UINT8.nullable();
static TRACK_FIELDS: [Field; 3] = [
    f(0, "LanguageCode", &S32, "M"),
    f(1, "Characteristics", &CHARACTERISTICS_X, "O"),
    f(2, "AudioOutputIndex", &INDEX_X, "O"),
];
static TRACK_STRUCT: StructDef = StructDef {
    name: "TrackPreferenceStruct",
    fields: &TRACK_FIELDS,
    fabric_scoped: false,
};
static TRACK: DataType = DataType {
    kind: Kind::Struct(&TRACK_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static TRACK_X: DataType = TRACK.nullable();
static TRACKS_X: DataType = DataType {
    kind: Kind::List(&TRACK),
    nullable: true,
    constraint: Constraint::All,
};
static POSITION_X: DataType = t::UINT64.nullable();
static PREFERENCES_FIELDS: [Field; 3] = [
    f(0, "PlaybackPosition", &POSITION_X, "AS"),
    f(1, "TextTrack", &TRACK_X, "TT"),
    f(2, "AudioTracks", &TRACKS_X, "AT"),
];
static PREFERENCES_STRUCT: StructDef = StructDef {
    name: "PlaybackPreferencesStruct",
    fields: &PREFERENCES_FIELDS,
    fabric_scoped: false,
};
static PREFERENCES: DataType = DataType {
    kind: Kind::Struct(&PREFERENCES_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

static ACCEPT: DataType = DataType {
    kind: Kind::List(&S1024),
    nullable: false,
    constraint: Constraint::Max(100),
};

static ATTRIBUTES: [AttributeDef; 2] = [
    AttributeDef::ro(attr::ACCEPT_HEADER, "AcceptHeader", &ACCEPT, "UP").q(quality::NON_VOLATILE),
    AttributeDef::ro(
        attr::SUPPORTED_STREAMING_PROTOCOLS,
        "SupportedStreamingProtocols",
        &PROTOCOLS,
        "UP",
    )
    .q(quality::NON_VOLATILE),
];

static CONTENT_FIELDS: [Field; 5] = [
    f(0, "Search", &SEARCH, "M"),
    f(1, "AutoPlay", &t::BOOL, "M"),
    f(2, "Data", &t::STRING, "O"),
    f(3, "PlaybackPreferences", &PREFERENCES, "O"),
    f(4, "UseCurrentContext", &t::BOOL, "O"),
];
static URL_FIELDS: [Field; 4] = [
    f(0, "ContentURL", &S8192, "M"),
    f(1, "DisplayString", &S256, "O"),
    f(2, "BrandingInformation", &BRANDING, "O"),
    f(3, "PlaybackPreferences", &PREFERENCES, "O"),
];
static RESPONSE_FIELDS: [Field; 2] = [f(0, "Status", &STATUS, "M"), f(1, "Data", &t::STRING, "O")];

static COMMANDS: [CommandDef; 3] = [
    CommandDef::request(
        cmd::LAUNCH_CONTENT,
        "LaunchContent",
        Response::Command(cmd::LAUNCHER_RESPONSE),
        &CONTENT_FIELDS,
        "CS",
    ),
    CommandDef::request(
        cmd::LAUNCH_URL,
        "LaunchURL",
        Response::Command(cmd::LAUNCHER_RESPONSE),
        &URL_FIELDS,
        "UP",
    ),
    CommandDef::response(
        cmd::LAUNCHER_RESPONSE,
        "LauncherResponse",
        &RESPONSE_FIELDS,
        "CS | UP",
    ),
];

/// The cluster definition (App 6.7).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Content Launcher",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// URLPlayback: what the player can play from a URL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UrlPlayback {
    /// AcceptHeader: content types as in an HTTP Accept header, at most
    /// 100 of at most 1024 bytes.
    pub accept_header: Vec<String>,
    /// SupportedStreamingProtocols ([`protocols`]).
    pub protocols: u32,
}

/// A Content Launcher cluster's configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// ContentSearch.
    pub content_search: bool,
    /// URLPlayback, with its attributes at start.
    pub url_playback: Option<UrlPlayback>,
    /// AdvancedSeek.
    pub advanced_seek: bool,
    /// TextTracks.
    pub text_tracks: bool,
    /// AudioTracks.
    pub audio_tracks: bool,
}

impl Config {
    /// The FeatureMap.
    pub fn feature_map(&self) -> u32 {
        [
            (feature::CONTENT_SEARCH, self.content_search),
            (feature::URL_PLAYBACK, self.url_playback.is_some()),
            (feature::ADVANCED_SEEK, self.advanced_seek),
            (feature::TEXT_TRACKS, self.text_tracks),
            (feature::AUDIO_TRACKS, self.audio_tracks),
        ]
        .into_iter()
        .filter(|(_, on)| *on)
        .fold(0, |m, (b, _)| m | b)
    }
}

#[derive(Clone)]
pub(crate) struct ContentLauncher {
    config: Config,
    playback: UrlPlayback,
}

fn https(url: &str) -> bool {
    url.len() > 8
        && url
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

fn color(c: &str) -> bool {
    c.starts_with('#') && matches!(c.len(), 7 | 9) && c[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn accept_fits(list: &[String]) -> bool {
    list.len() <= 100 && list.iter().all(|s| s.len() <= 1024)
}

/// The branding's style images are https and its colors CSS hex colors.
fn branding_ok(b: &Value) -> bool {
    (1..=5).all(|tag| {
        crate::fields::get(b, tag).is_none_or(|style| {
            crate::fields::string(style, 0).is_none_or(https)
                && crate::fields::string(style, 1).is_none_or(color)
        })
    })
}

/// The tracks' audio outputs: none for the text track; one (or null)
/// for each audio track, each its own when there are several.
fn tracks_ok(p: &Value) -> bool {
    if let Some(text) = crate::fields::get(p, 1)
        && text != &Value::Null
        && crate::fields::get(text, 2).is_some()
    {
        return false;
    }
    let Some(Value::Array(audio)) = crate::fields::get(p, 2) else {
        return true;
    };
    let mut seen = std::collections::BTreeSet::new();
    audio.iter().all(|t| match crate::fields::get(&t.value, 2) {
        None => false,
        Some(Value::Null) => audio.len() == 1,
        Some(Value::Unsigned(i)) => seen.insert(*i),
        Some(_) => false,
    })
}

impl Part for ContentLauncher {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: self.config.feature_map(),
            ..InstanceConfig::default()
        }
    }

    /// The Accept header within its limits and protocols defined.
    fn check(&self) -> Result<(), ()> {
        let ok = self.config.url_playback.as_ref().is_none_or(|u| {
            accept_fits(&u.accept_header) && u.protocols & !(protocols::DASH | protocols::HLS) == 0
        });
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        if self.config.url_playback.is_none() {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        match attribute {
            attr::ACCEPT_HEADER => Ok(Value::Array(
                self.playback
                    .accept_header
                    .iter()
                    .map(|s| Element::anonymous(Value::Utf8(s.clone())))
                    .collect(),
            )),
            attr::SUPPORTED_STREAMING_PROTOCOLS => {
                Ok(Value::Unsigned(self.playback.protocols.into()))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn defers(&self) -> bool {
        true
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, _out: &mut Out) -> Invoked {
        let preferences = match command {
            cmd::LAUNCH_CONTENT => crate::fields::get(fields, 3),
            cmd::LAUNCH_URL => {
                if !crate::fields::string(fields, 0).is_some_and(https) {
                    return status(Status::CONSTRAINT_ERROR);
                }
                if crate::fields::get(fields, 2).is_some_and(|b| !branding_ok(b)) {
                    return status(Status::CONSTRAINT_ERROR);
                }
                crate::fields::get(fields, 3)
            }
            _ => return status(Status::UNSUPPORTED_COMMAND),
        };
        if preferences.is_some_and(|p| !tracks_ok(p)) {
            return status(Status::INVALID_COMMAND);
        }
        Invoked::Response(
            cmd::LAUNCHER_RESPONSE,
            Value::Structure(vec![ctx(
                0,
                Value::Unsigned(LauncherStatus::Success as u64),
            )]),
        )
    }

    /// AcceptHeader and SupportedStreamingProtocols, as the player's
    /// abilities change.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        if self.config.url_playback.is_none() {
            return Err(Status::UNSUPPORTED_ATTRIBUTE);
        }
        match attribute {
            attr::ACCEPT_HEADER => {
                let Value::Array(items) = value else {
                    return Err(Status::CONSTRAINT_ERROR);
                };
                let list = items
                    .iter()
                    .map(|e| match &e.value {
                        Value::Utf8(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()
                    .filter(|l| accept_fits(l))
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if list != self.playback.accept_header {
                    self.playback.accept_header = list;
                    out.changed.push((ID, attribute));
                    out.persist = true;
                }
            }
            attr::SUPPORTED_STREAMING_PROTOCOLS => {
                let p = super::uint(value)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|p| p & !(protocols::DASH | protocols::HLS) == 0)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                if p != self.playback.protocols {
                    self.playback.protocols = p;
                    out.changed.push((ID, attribute));
                    out.persist = true;
                }
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn save(&self) -> Option<Value> {
        self.config.url_playback.as_ref()?;
        Some(Value::Structure(vec![
            ctx(
                0,
                Value::Array(
                    self.playback
                        .accept_header
                        .iter()
                        .map(|s| Element::anonymous(Value::Utf8(s.clone())))
                        .collect(),
                ),
            ),
            ctx(1, Value::Unsigned(self.playback.protocols.into())),
        ]))
    }

    fn restore(&mut self, saved: &Value) -> Result<(), Status> {
        if let Some(Value::Array(items)) = crate::fields::get(saved, 0)
            && let Some(list) = items
                .iter()
                .map(|e| match &e.value {
                    Value::Utf8(s) => Some(s.clone()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .filter(|l| accept_fits(l))
        {
            self.playback.accept_header = list;
        }
        if let Some(p) = crate::fields::uint(saved, 1)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|p| p & !(protocols::DASH | protocols::HLS) == 0)
        {
            self.playback.protocols = p;
        }
        Ok(())
    }
}

impl super::Device {
    /// With a Content Launcher cluster (App 6.7).
    pub fn with_content_launcher(self, config: Config) -> Self {
        self.with_part(ContentLauncher {
            playback: config.url_playback.clone().unwrap_or_default(),
            config,
        })
    }
}
