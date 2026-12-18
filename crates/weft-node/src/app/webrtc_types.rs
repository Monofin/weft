//! The data types of WebRTC transport (App 11.4.5), shared by the WebRTC
//! Transport Provider and Requestor clusters, and the stream description
//! a Provider puts in its SDP for each video stream (App 11.4.4).

use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::camera_av_stream::{self as avsm, VideoStream};
use super::ctx;
use crate::clusters::{enum8, ev, f, string};

/// WebRTCEndReasonEnum (App 11.4.5.2).
pub mod end_reason {
    #![allow(missing_docs)]
    pub const ICE_FAILED: u8 = 0;
    pub const ICE_TIMEOUT: u8 = 1;
    pub const USER_HANGUP: u8 = 2;
    pub const USER_BUSY: u8 = 3;
    pub const REPLACED: u8 = 4;
    pub const NO_USER_MEDIA: u8 = 5;
    pub const INVITE_TIMEOUT: u8 = 6;
    pub const ANSWERED_ELSEWHERE: u8 = 7;
    pub const OUT_OF_RESOURCES: u8 = 8;
    pub const MEDIA_TIMEOUT: u8 = 9;
    pub const LOW_POWER: u8 = 10;
    pub const PRIVACY_MODE: u8 = 11;
    pub const UNKNOWN_REASON: u8 = 12;
}

static END_REASON_VALUES: [EnumValue; 13] = [
    ev(0, "ICEFailed", "M"),
    ev(1, "ICETimeout", "M"),
    ev(2, "UserHangup", "M"),
    ev(3, "UserBusy", "M"),
    ev(4, "Replaced", "M"),
    ev(5, "NoUserMedia", "M"),
    ev(6, "InviteTimeout", "M"),
    ev(7, "AnsweredElsewhere", "M"),
    ev(8, "OutOfResources", "M"),
    ev(9, "MediaTimeout", "M"),
    ev(10, "LowPower", "M"),
    ev(11, "PrivacyMode", "M"),
    ev(12, "UnknownReason", "M"),
];
/// WebRTCEndReasonEnum (App 11.4.5.2).
pub static END_REASON: DataType = enum8(&END_REASON_VALUES);

static URL: DataType = string(2000);
static URLS: DataType = DataType {
    kind: Kind::List(&URL),
    nullable: false,
    constraint: Constraint::Max(10),
};
static USERNAME: DataType = string(508);
static CREDENTIAL: DataType = string(512);
static CAID: DataType = t::UINT16.constrained(Constraint::Range(0, 65534));
static ICE_SERVER_FIELDS: [Field; 4] = [
    f(0, "URLs", &URLS, "M"),
    f(1, "Username", &USERNAME, "O"),
    f(2, "Credential", &CREDENTIAL, "O"),
    f(3, "CAID", &CAID, "O"),
];
static ICE_SERVER_STRUCT: StructDef = StructDef {
    name: "ICEServerStruct",
    fields: &ICE_SERVER_FIELDS,
    fabric_scoped: false,
};
/// ICEServerStruct (App 11.4.5.3).
pub static ICE_SERVER: DataType = DataType {
    kind: Kind::Struct(&ICE_SERVER_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

static SDP_MID: DataType = DataType {
    kind: Kind::String(None),
    nullable: true,
    constraint: Constraint::Min(1),
};
static MLINE: DataType = t::UINT16.nullable();
static ICE_CANDIDATE_FIELDS: [Field; 3] = [
    f(0, "Candidate", &t::STRING, "M"),
    f(1, "SDPMid", &SDP_MID, "M"),
    f(2, "SDPMLineIndex", &MLINE, "M"),
];
static ICE_CANDIDATE_STRUCT: StructDef = StructDef {
    name: "ICECandidateStruct",
    fields: &ICE_CANDIDATE_FIELDS,
    fabric_scoped: false,
};
/// ICECandidateStruct (App 11.4.5.4).
pub static ICE_CANDIDATE: DataType = DataType {
    kind: Kind::Struct(&ICE_CANDIDATE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

static STREAM_IDS: DataType = DataType {
    kind: Kind::List(&t::UINT16),
    nullable: false,
    constraint: Constraint::Range(1, 16),
};
// VideoStreamID and AudioStreamID (fields 4 and 5) are deprecated and
// left out.
static SESSION_FIELDS: [Field; 7] = [
    f(0, "ID", &t::UINT16, "M"),
    f(1, "PeerNodeID", &t::NODE_ID, "M"),
    f(2, "PeerEndpointID", &t::ENDPOINT_NO, "M"),
    f(3, "StreamUsage", &avsm::STREAM_USAGE, "M"),
    f(6, "MetadataEnabled", &t::BOOL, "M"),
    f(7, "VideoStreams", &STREAM_IDS, "O.a+"),
    f(8, "AudioStreams", &STREAM_IDS, "O.a+"),
];
static SESSION_STRUCT: StructDef = StructDef {
    name: "WebRTCSessionStruct",
    fields: &SESSION_FIELDS,
    fabric_scoped: true,
};
/// WebRTCSessionStruct (App 11.4.5.5), fabric-scoped.
pub static SESSION: DataType = DataType {
    kind: Kind::Struct(&SESSION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

/// An allocator of WebRTCSessionIDs (App 11.4.5.1): from 0, one more each
/// time, back to 0 after 65534, skipping the IDs of active sessions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionIds(avsm::StreamIds);

impl SessionIds {
    /// The next ID not in use, `None` when every ID is.
    pub fn allocate(&mut self, active: impl Fn(u16) -> bool) -> Option<u16> {
        self.0.allocate(active)
    }

    /// The next ID to try.
    pub fn next(&self) -> u16 {
        self.0.next
    }

    /// Allocation goes on from `next` (as restored after a restart).
    pub fn from_next(next: u16) -> Self {
        Self(avsm::StreamIds {
            next: next.min(65534),
        })
    }
}

/// ICEServerStruct (App 11.4.5.3): STUN and TURN servers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IceServer {
    /// URLs: at most 10, each at most 2000 bytes, of scheme stun:,
    /// stuns:, turn: or turns:.
    pub urls: Vec<String>,
    /// Username, at most 508 bytes.
    pub username: Option<String>,
    /// Credential, at most 512 bytes.
    pub credential: Option<String>,
    /// CAID: the TLS root that validates the servers' certificates,
    /// needed with a stuns: or turns: URL.
    pub caid: Option<u16>,
}

/// Why an ICE server is not one a session can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IceServerError {
    /// A field is beyond its constraint (too many URLs, too long).
    Constraint,
    /// A URL is not a STUN or TURN URL.
    Scheme,
    /// A stuns: or turns: URL with no CAID to validate it by.
    NoCaid,
}

impl IceServer {
    /// Checks the struct's rules (App 11.4.5.3).
    pub fn check(&self) -> Result<(), IceServerError> {
        if self.urls.len() > 10
            || self.urls.iter().any(|u| u.len() > 2000)
            || self.username.as_ref().is_some_and(|u| u.len() > 508)
            || self.credential.as_ref().is_some_and(|c| c.len() > 512)
            || self.caid.is_some_and(|c| c > 65534)
        {
            return Err(IceServerError::Constraint);
        }
        let scheme = |u: &str| {
            u.split_once(':')
                .map(|(s, _)| s.to_ascii_lowercase())
                .unwrap_or_default()
        };
        let mut secure = false;
        for u in &self.urls {
            match scheme(u).as_str() {
                "stun" | "turn" => {}
                "stuns" | "turns" => secure = true,
                _ => return Err(IceServerError::Scheme),
            }
        }
        if secure && self.caid.is_none() {
            return Err(IceServerError::NoCaid);
        }
        Ok(())
    }

    /// The struct as TLV.
    pub fn to_value(&self) -> Value {
        let mut v = vec![ctx(
            0,
            Value::Array(
                self.urls
                    .iter()
                    .map(|u| Element::anonymous(Value::Utf8(u.clone())))
                    .collect(),
            ),
        )];
        if let Some(u) = &self.username {
            v.push(ctx(1, Value::Utf8(u.clone())));
        }
        if let Some(c) = &self.credential {
            v.push(ctx(2, Value::Utf8(c.clone())));
        }
        if let Some(c) = self.caid {
            v.push(ctx(3, Value::Unsigned(c.into())));
        }
        Value::Structure(v)
    }

    /// The struct from TLV.
    pub fn from_value(v: &Value) -> Option<Self> {
        let urls = match crate::fields::get(v, 0)? {
            Value::Array(l) | Value::List(l) => l
                .iter()
                .map(|e| match &e.value {
                    Value::Utf8(s) => Some(s.clone()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?,
            _ => return None,
        };
        let s = |t| crate::fields::string(v, t).map(String::from);
        Some(Self {
            urls,
            username: s(1),
            credential: s(2),
            caid: match crate::fields::get(v, 3) {
                None => None,
                Some(_) => Some(crate::fields::uint(v, 3).and_then(|n| u16::try_from(n).ok())?),
            },
        })
    }
}

/// ICECandidateStruct (App 11.4.5.4): a trickled ICE candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IceCandidate {
    /// Candidate: the candidate-attribute as a string.
    pub candidate: String,
    /// SDPMid: the media stream identification tag, at least one byte;
    /// `None` for null.
    pub sdp_mid: Option<String>,
    /// SDPMLineIndex: the zero-based index of the media description;
    /// `None` for null.
    pub sdp_mline_index: Option<u16>,
}

impl IceCandidate {
    /// The struct as TLV.
    pub fn to_value(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Utf8(self.candidate.clone())),
            ctx(1, self.sdp_mid.clone().map_or(Value::Null, Value::Utf8)),
            ctx(
                2,
                self.sdp_mline_index
                    .map_or(Value::Null, |n| Value::Unsigned(n.into())),
            ),
        ])
    }

    /// The struct from TLV; `None` for a missing field or an empty
    /// SDPMid.
    pub fn from_value(v: &Value) -> Option<Self> {
        let candidate = crate::fields::string(v, 0)?.to_string();
        let sdp_mid = match crate::fields::get(v, 1)? {
            Value::Null => None,
            Value::Utf8(s) if !s.is_empty() => Some(s.clone()),
            _ => return None,
        };
        let sdp_mline_index = match crate::fields::get(v, 2)? {
            Value::Null => None,
            Value::Unsigned(n) => Some(u16::try_from(*n).ok()?),
            _ => return None,
        };
        Some(Self {
            candidate,
            sdp_mid,
            sdp_mline_index,
        })
    }
}

/// WebRTCSessionStruct (App 11.4.5.5): an active session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// ID: the WebRTCSessionID.
    pub id: u16,
    /// PeerNodeID.
    pub peer_node: u64,
    /// PeerEndpointID.
    pub peer_endpoint: u16,
    /// StreamUsage: StreamUsageEnum.
    pub usage: u8,
    /// MetadataEnabled.
    pub metadata_enabled: bool,
    /// VideoStreams: 1 to 16 allocated video streams, or `None` for a
    /// session without video.
    pub video_streams: Option<Vec<u16>>,
    /// AudioStreams: 1 to 16 allocated audio streams, or `None` for a
    /// session without audio.
    pub audio_streams: Option<Vec<u16>>,
    /// The fabric the session belongs to.
    pub fabric: u8,
}

impl Session {
    /// Whether the streams the session names are 1 to 16 of each kind
    /// given, at least one kind, and every one among `video` and `audio`,
    /// the streams allocated.
    pub fn streams_valid(&self, video: &[u16], audio: &[u16]) -> bool {
        let ok = |l: &Option<Vec<u16>>, allocated: &[u16]| {
            l.as_ref().is_none_or(|l| {
                (1..=16).contains(&l.len()) && l.iter().all(|id| allocated.contains(id))
            })
        };
        (self.video_streams.is_some() || self.audio_streams.is_some())
            && ok(&self.video_streams, video)
            && ok(&self.audio_streams, audio)
    }

    /// The struct as TLV, with its FabricIndex.
    pub fn to_value(&self) -> Value {
        let ids = |l: &[u16]| {
            Value::Array(
                l.iter()
                    .map(|id| Element::anonymous(Value::Unsigned((*id).into())))
                    .collect(),
            )
        };
        let mut v = vec![
            ctx(0, Value::Unsigned(self.id.into())),
            ctx(1, Value::Unsigned(self.peer_node)),
            ctx(2, Value::Unsigned(self.peer_endpoint.into())),
            ctx(3, Value::Unsigned(self.usage.into())),
            ctx(6, Value::Bool(self.metadata_enabled)),
        ];
        if let Some(l) = &self.video_streams {
            v.push(ctx(7, ids(l)));
        }
        if let Some(l) = &self.audio_streams {
            v.push(ctx(8, ids(l)));
        }
        v.push(ctx(0xFE, Value::Unsigned(self.fabric.into())));
        Value::Structure(v)
    }
}

/// The SDP line a Provider adds to the media section of a video stream
/// (App 11.4.4, RFC 8851): the stream's restriction identifier (its
/// VideoStreamID) with its largest size, frame rate and bitrate.
pub fn rid_line(stream: &VideoStream) -> String {
    format!(
        "a=rid:{} send max-width={};max-height={};max-fps={};max-br={}",
        stream.id,
        stream.max_resolution.width,
        stream.max_resolution.height,
        stream.max_frame_rate,
        stream.max_bit_rate
    )
}
