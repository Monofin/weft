//! The WebRTC Transport Provider (App 11.5) and Requestor (App 11.6)
//! clusters: the signalling of WebRTC sessions between a camera and its
//! viewers, over Matter.
//!
//! The node keeps each cluster's sessions and runs every rule of the
//! commands (privacy modes, stream usages and streams of the Camera AV
//! Stream Management cluster, the peer each session belongs to); the
//! application runs the WebRTC peer connection: it gets the SDP offers
//! and answers and the ICE candidates as
//! [`Action`](super::camera::Action)s, and sends the commands a
//! Provider or Requestor sends its peer (Offer, Answer, ICECandidates,
//! End; ProvideAnswer, ProvideICECandidates, EndSession) itself, to the
//! session's peer node and endpoint on its fabric.

use std::collections::BTreeMap;

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Privilege,
    Response,
};
use weft_im::model::types::{Constraint, DataType, EnumValue, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::camera::{self, Action, Activity, AvState, References};
use super::{Call, Effect, Out, Part, WallClock, ctx, status};
use crate::clusters::{enum8, ev, f, string};

/// WebRTC Transport Provider cluster ID (App 11.5.3).
pub const PROVIDER_ID: u32 = 0x0553;
/// WebRTC Transport Requestor cluster ID (App 11.6.3).
pub const REQUESTOR_ID: u32 = 0x0554;
/// ClusterRevision of both clusters (App 11.5.1, 11.6.1).
pub const REVISION: u16 = 2;

/// Attribute IDs of both clusters (App 11.5.5, 11.6.4).
pub mod attr {
    #![allow(missing_docs)]
    pub const CURRENT_SESSIONS: u32 = 0x0000;
}

/// Command IDs of the Provider cluster (App 11.5.6).
pub mod cmd {
    #![allow(missing_docs)]
    pub const SOLICIT_OFFER: u32 = 0x00;
    pub const SOLICIT_OFFER_RESPONSE: u32 = 0x01;
    pub const PROVIDE_OFFER: u32 = 0x02;
    pub const PROVIDE_OFFER_RESPONSE: u32 = 0x03;
    pub const PROVIDE_ANSWER: u32 = 0x04;
    pub const PROVIDE_ICE_CANDIDATES: u32 = 0x05;
    pub const END_SESSION: u32 = 0x06;
}

/// Command IDs of the Requestor cluster (App 11.6.5).
pub mod requestor_cmd {
    #![allow(missing_docs)]
    pub const OFFER: u32 = 0x00;
    pub const ANSWER: u32 = 0x01;
    pub const ICE_CANDIDATES: u32 = 0x02;
    pub const END: u32 = 0x03;
}

/// The longest a Requestor waits for the Offer of a session it
/// solicited, in milliseconds (App 11.5.6.2).
pub const OFFER_WAIT_MS: u64 = 30_000;

/// WebRTCEndReasonEnum (App 11.4.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EndReason {
    /// ICEFailed.
    IceFailed = 0,
    /// ICETimeout.
    IceTimeout = 1,
    /// UserHangup.
    UserHangup = 2,
    /// UserBusy.
    UserBusy = 3,
    /// Replaced.
    Replaced = 4,
    /// NoUserMedia.
    NoUserMedia = 5,
    /// InviteTimeout.
    InviteTimeout = 6,
    /// AnsweredElsewhere.
    AnsweredElsewhere = 7,
    /// OutOfResources.
    OutOfResources = 8,
    /// MediaTimeout.
    MediaTimeout = 9,
    /// LowPower.
    LowPower = 10,
    /// PrivacyMode.
    PrivacyMode = 11,
    /// UnknownReason.
    UnknownReason = 12,
}

impl EndReason {
    /// The reason with this value.
    pub fn from_u8(v: u8) -> Option<Self> {
        use EndReason::*;
        [
            IceFailed,
            IceTimeout,
            UserHangup,
            UserBusy,
            Replaced,
            NoUserMedia,
            InviteTimeout,
            AnsweredElsewhere,
            OutOfResources,
            MediaTimeout,
            LowPower,
            PrivacyMode,
            UnknownReason,
        ]
        .into_iter()
        .find(|r| *r as u8 == v)
    }
}

/// An ICE server (ICEServerStruct, App 11.4.5.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IceServer {
    /// URLs: stun:, stuns:, turn: or turns: URLs.
    pub urls: Vec<String>,
    /// Username.
    pub username: Option<String>,
    /// Credential.
    pub credential: Option<String>,
    /// CAID: the TLS root certificate the servers are checked against.
    pub caid: Option<u16>,
}

impl IceServer {
    /// Whether a URL needs TLS (stuns: or turns:), and so the time.
    fn secure(&self) -> bool {
        self.urls.iter().any(|u| {
            let scheme = u.split(':').next().unwrap_or("").to_ascii_lowercase();
            scheme == "stuns" || scheme == "turns"
        })
    }

    fn decode(v: &Value) -> Option<Self> {
        let urls = list(crate::fields::get(v, 0)?)
            .iter()
            .map(|e| match &e.value {
                Value::Utf8(s) => Some(s.clone()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            urls,
            username: crate::fields::string(v, 1).map(str::to_string),
            credential: crate::fields::string(v, 2).map(str::to_string),
            caid: crate::fields::uint(v, 3).and_then(|c| u16::try_from(c).ok()),
        })
    }
}

/// An ICE candidate (ICECandidateStruct, App 11.4.5.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IceCandidate {
    /// Candidate: the candidate-attribute.
    pub candidate: String,
    /// SDPMid, or `None` for null.
    pub sdp_mid: Option<String>,
    /// SDPMLineIndex, or `None` for null.
    pub sdp_m_line_index: Option<u16>,
}

impl IceCandidate {
    fn decode(v: &Value) -> Option<Self> {
        Some(Self {
            candidate: crate::fields::string(v, 0)?.to_string(),
            sdp_mid: crate::fields::string(v, 1).map(str::to_string),
            sdp_m_line_index: crate::fields::uint(v, 2).and_then(|i| u16::try_from(i).ok()),
        })
    }
}

impl IceServer {
    fn encode(&self) -> Value {
        let mut m = vec![ctx(
            0,
            Value::Array(
                self.urls
                    .iter()
                    .map(|u| Element::anonymous(Value::Utf8(u.clone())))
                    .collect(),
            ),
        )];
        if let Some(u) = &self.username {
            m.push(ctx(1, Value::Utf8(u.clone())));
        }
        if let Some(c) = &self.credential {
            m.push(ctx(2, Value::Utf8(c.clone())));
        }
        if let Some(c) = self.caid {
            m.push(ctx(3, Value::Unsigned(c.into())));
        }
        Value::Structure(m)
    }
}

impl IceCandidate {
    fn encode(&self) -> Value {
        Value::Structure(vec![
            ctx(0, Value::Utf8(self.candidate.clone())),
            ctx(
                1,
                self.sdp_mid
                    .as_ref()
                    .map_or(Value::Null, |m| Value::Utf8(m.clone())),
            ),
            ctx(
                2,
                self.sdp_m_line_index
                    .map_or(Value::Null, |i| Value::Unsigned(i.into())),
            ),
        ])
    }
}

impl IceServer {
    /// Within the field constraints of ICEServerStruct (App 11.4.5.3).
    fn sound(&self) -> bool {
        self.urls.len() <= 10
            && self.urls.iter().all(|u| u.len() <= 2000)
            && self.username.as_ref().is_none_or(|u| u.len() <= 508)
            && self.credential.as_ref().is_none_or(|c| c.len() <= 512)
            && self.caid.is_none_or(|c| c <= 65534)
    }
}

/// A non-empty list of candidates whose SDPMid, when given, is not empty
/// (App 11.4.5.4, 11.5.6.6, 11.6.5.3).
fn candidates_sound(c: &[IceCandidate]) -> bool {
    !c.is_empty()
        && c.iter()
            .all(|c| c.sdp_mid.as_ref().is_none_or(|m| !m.is_empty()))
}

fn candidates_value(c: &[IceCandidate]) -> Value {
    Value::Array(c.iter().map(|c| Element::anonymous(c.encode())).collect())
}

/// What the Provider side of a session sends to its peer, the session's
/// Requestor (App 11.4.3, 11.6.6): the node sends it as the Requestor
/// cluster's command to the session's PeerNodeID and PeerEndpointID.
#[derive(Clone, Debug, PartialEq)]
pub enum ProviderSignal {
    /// Offer: the camera's SDP Offer for a session the peer solicited.
    Offer {
        /// The SDP Offer.
        sdp: String,
        /// ICEServers, if any.
        ice_servers: Option<Vec<IceServer>>,
        /// ICETransportPolicy, if any.
        ice_transport_policy: Option<String>,
    },
    /// Answer: the camera's SDP Answer to the peer's Offer.
    Answer {
        /// The SDP Answer.
        sdp: String,
    },
    /// ICECandidates: candidates the camera gathered (at least one).
    Candidates(Vec<IceCandidate>),
    /// End: the camera ends the session; it leaves CurrentSessions.
    End(EndReason),
}

impl ProviderSignal {
    /// Whether the command's fields keep to their constraints (App
    /// 11.6.5): at most ten ICE servers, a known ICETransportPolicy, at
    /// least one candidate.
    pub fn sound(&self) -> bool {
        match self {
            Self::Offer {
                ice_servers,
                ice_transport_policy,
                ..
            } => {
                ice_servers
                    .as_ref()
                    .is_none_or(|l| l.len() <= 10 && l.iter().all(IceServer::sound))
                    && ice_transport_policy
                        .as_ref()
                        .is_none_or(|p| p == "all" || p == "relay")
            }
            Self::Candidates(c) => candidates_sound(c),
            Self::Answer { .. } | Self::End(_) => true,
        }
    }

    /// The Requestor command and its fields for session `session`.
    pub fn command(&self, session: u16) -> (u32, Value) {
        let id = ctx(0, Value::Unsigned(session.into()));
        match self {
            Self::Offer {
                sdp,
                ice_servers,
                ice_transport_policy,
            } => {
                let mut m = vec![id, ctx(1, Value::Utf8(sdp.clone()))];
                if let Some(l) = ice_servers {
                    m.push(ctx(
                        2,
                        Value::Array(l.iter().map(|s| Element::anonymous(s.encode())).collect()),
                    ));
                }
                if let Some(p) = ice_transport_policy {
                    m.push(ctx(3, Value::Utf8(p.clone())));
                }
                (requestor_cmd::OFFER, Value::Structure(m))
            }
            Self::Answer { sdp } => (
                requestor_cmd::ANSWER,
                Value::Structure(vec![id, ctx(1, Value::Utf8(sdp.clone()))]),
            ),
            Self::Candidates(c) => (
                requestor_cmd::ICE_CANDIDATES,
                Value::Structure(vec![id, ctx(1, candidates_value(c))]),
            ),
            Self::End(r) => (
                requestor_cmd::END,
                Value::Structure(vec![id, ctx(1, Value::Unsigned(*r as u64))]),
            ),
        }
    }
}

/// What the Requestor side of a session sends to its peer, the session's
/// Provider (App 11.4.3, 11.5.6), as the Provider cluster's command.
#[derive(Clone, Debug, PartialEq)]
pub enum RequestorSignal {
    /// ProvideAnswer: the SDP Answer to the Provider's Offer.
    Answer {
        /// The SDP Answer.
        sdp: String,
    },
    /// ProvideICECandidates (at least one).
    Candidates(Vec<IceCandidate>),
    /// EndSession: the Requestor ends the session; it leaves
    /// CurrentSessions.
    End(EndReason),
}

impl RequestorSignal {
    /// Whether the command's fields keep to their constraints (App
    /// 11.5.6.6): at least one candidate.
    pub fn sound(&self) -> bool {
        match self {
            Self::Candidates(c) => candidates_sound(c),
            Self::Answer { .. } | Self::End(_) => true,
        }
    }

    /// The Provider command and its fields for session `session`.
    pub fn command(&self, session: u16) -> (u32, Value) {
        let id = ctx(0, Value::Unsigned(session.into()));
        match self {
            Self::Answer { sdp } => (
                cmd::PROVIDE_ANSWER,
                Value::Structure(vec![id, ctx(1, Value::Utf8(sdp.clone()))]),
            ),
            Self::Candidates(c) => (
                cmd::PROVIDE_ICE_CANDIDATES,
                Value::Structure(vec![id, ctx(1, candidates_value(c))]),
            ),
            Self::End(r) => (
                cmd::END_SESSION,
                Value::Structure(vec![id, ctx(1, Value::Unsigned(*r as u64))]),
            ),
        }
    }
}

/// The session `id` (of fabric `fabric`, when given) in a CurrentSessions
/// list as read: its fabric, peer node and peer endpoint.
pub(crate) fn session_peer(list: &Value, id: u16, fabric: Option<u8>) -> Option<(u8, u64, u16)> {
    let get = |v: &Value, t| crate::fields::uint(v, t);
    list_of(list).iter().find_map(|e| {
        let v = &e.value;
        let f = u8::try_from(get(v, 0xFE)?).ok()?;
        (get(v, 0)? == u64::from(id) && fabric.is_none_or(|x| x == f)).then_some((
            f,
            get(v, 1)?,
            u16::try_from(get(v, 2)?).ok()?,
        ))
    })
}

fn list_of(v: &Value) -> &[Element] {
    match v {
        Value::Array(m) | Value::List(m) => m,
        _ => &[],
    }
}

/// A WebRTC session (WebRTCSessionStruct, App 11.4.5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// ID: the WebRTCSessionID.
    pub id: u16,
    /// The fabric the session belongs to.
    pub fabric: u8,
    /// PeerNodeID.
    pub peer_node: u64,
    /// PeerEndpointID.
    pub peer_endpoint: u16,
    /// StreamUsage (StreamUsageEnum, App 11.1.3.1).
    pub stream_usage: u8,
    /// MetadataEnabled.
    pub metadata: bool,
    /// VideoStreams: the video streams of the session.
    pub video: Vec<u16>,
    /// AudioStreams: the audio streams of the session.
    pub audio: Vec<u16>,
}

impl Session {
    fn encode(&self) -> Value {
        let ids = |l: &[u16]| {
            Value::Array(
                l.iter()
                    .map(|i| Element::anonymous(Value::Unsigned((*i).into())))
                    .collect(),
            )
        };
        let mut m = vec![
            ctx(0, Value::Unsigned(self.id.into())),
            ctx(1, Value::Unsigned(self.peer_node)),
            ctx(2, Value::Unsigned(self.peer_endpoint.into())),
            ctx(3, Value::Unsigned(self.stream_usage.into())),
            ctx(6, Value::Bool(self.metadata)),
        ];
        if !self.video.is_empty() {
            m.push(ctx(7, ids(&self.video)));
        }
        if !self.audio.is_empty() {
            m.push(ctx(8, ids(&self.audio)));
        }
        m.push(ctx(0xFE, Value::Unsigned(self.fabric.into())));
        Value::Structure(m)
    }

    /// Whether the session is `id` and the accessing fabric and Peer
    /// Node ID are its own.
    fn is(&self, id: u16, call: &Call) -> bool {
        self.id == id && Some(self.fabric) == call.fabric && Some(self.peer_node) == call.writer
    }
}

/// What the application is to do for the Provider cluster.
#[derive(Clone, Debug, PartialEq)]
pub enum ProviderAction {
    /// A peer solicited an offer (SolicitOffer): leave standby first when
    /// `deferred`, then make the SDP Offer for the session and send it
    /// with the Requestor's Offer command to the session's peer, with
    /// the ICE servers and transport policy when given.
    Solicited {
        /// The new session.
        session: Session,
        /// DeferredOffer: the camera was in standby.
        deferred: bool,
        /// ICEServers, when given.
        ice_servers: Option<Vec<IceServer>>,
        /// ICETransportPolicy, when given.
        ice_transport_policy: Option<String>,
    },
    /// A peer's SDP Offer (ProvideOffer), for a new session or a re-offer
    /// of `session`: process it, gather ICE candidates, and send the SDP
    /// Answer with the Requestor's Answer command to the session's peer.
    Offered {
        /// The session.
        session: Session,
        /// The SDP Offer.
        sdp: String,
        /// Whether the offer renegotiates an established session.
        renegotiation: bool,
        /// ICEServers, when given.
        ice_servers: Option<Vec<IceServer>>,
        /// ICETransportPolicy, when given.
        ice_transport_policy: Option<String>,
    },
    /// The peer's SDP Answer to the camera's Offer (ProvideAnswer).
    Answered {
        /// The session.
        session: Session,
        /// The SDP Answer.
        sdp: String,
    },
    /// The peer's trickled ICE candidates (ProvideICECandidates).
    Candidates {
        /// The session.
        session: Session,
        /// ICECandidates.
        candidates: Vec<IceCandidate>,
    },
    /// The peer ended the session (EndSession), or its fabric left: tear
    /// the peer connection down; nothing is to be sent.
    Ended {
        /// The session, no longer in CurrentSessions.
        session: Session,
        /// Reason.
        reason: EndReason,
    },
    /// The camera ends the session: tear the peer connection down. The
    /// node itself sends the Requestor's End command, with this reason,
    /// to the session's peer (its outcome comes from
    /// `Node::take_peer_outcomes`). The session is no longer in CurrentSessions (or never was,
    /// for a SolicitOffer the camera had no resources for).
    End {
        /// The session.
        session: Session,
        /// Reason: OutOfResources, PrivacyMode.
        reason: EndReason,
    },
}

/// What the application is to do for the Requestor cluster.
#[derive(Clone, Debug, PartialEq)]
pub enum RequestorAction {
    /// The Provider's SDP Offer (Offer): answer it with ProvideAnswer to
    /// the Provider.
    Offer {
        /// The session.
        session: Session,
        /// The SDP Offer.
        sdp: String,
        /// ICEServers, when given.
        ice_servers: Option<Vec<IceServer>>,
        /// ICETransportPolicy, when given.
        ice_transport_policy: Option<String>,
    },
    /// The Provider's SDP Answer (Answer).
    Answer {
        /// The session.
        session: Session,
        /// The SDP Answer.
        sdp: String,
    },
    /// The Provider's trickled ICE candidates (ICECandidates).
    Candidates {
        /// The session.
        session: Session,
        /// ICECandidates.
        candidates: Vec<IceCandidate>,
    },
    /// The Provider ended the session (End), or its fabric left.
    Ended {
        /// The session, no longer in CurrentSessions.
        session: Session,
        /// Reason.
        reason: EndReason,
    },
    /// No Offer came within 30 seconds of a solicited session: its
    /// establishment failed and it left CurrentSessions.
    OfferTimedOut {
        /// The session.
        session: Session,
    },
}

// ----- definitions ------------------------------------------------------------

static USAGE_VALUES: [EnumValue; 4] = [
    ev(0, "Internal", "M"),
    ev(1, "Recording", "O"),
    ev(2, "Analysis", "O"),
    ev(3, "LiveView", "M"),
];
/// StreamUsageEnum (App 11.1.3.1).
pub(crate) static USAGE: DataType = enum8(&USAGE_VALUES);
static END_VALUES: [EnumValue; 13] = [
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
static END_REASON: DataType = enum8(&END_VALUES);
static SESSION_ID: DataType = t::UINT16;
static SESSION_ID_X: DataType = t::UINT16.nullable();
static STREAM_ID: DataType = t::UINT16;
static STREAM_IDS: DataType = DataType {
    kind: Kind::List(&STREAM_ID),
    nullable: false,
    constraint: Constraint::Range(1, 16),
};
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
static ICE_SERVER: DataType = DataType {
    kind: Kind::Struct(&ICE_SERVER_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static ICE_SERVERS: DataType = DataType {
    kind: Kind::List(&ICE_SERVER),
    nullable: false,
    constraint: Constraint::Max(10),
};
static POLICY: DataType = string(16);
static SDP_MID: DataType = DataType {
    kind: Kind::String(None),
    nullable: true,
    constraint: Constraint::Min(1),
};
static M_LINE: DataType = t::UINT16.nullable();
static CANDIDATE_FIELDS: [Field; 3] = [
    f(0, "Candidate", &t::STRING, "M"),
    f(1, "SDPMid", &SDP_MID, "M"),
    f(2, "SDPMLineIndex", &M_LINE, "M"),
];
static CANDIDATE_STRUCT: StructDef = StructDef {
    name: "ICECandidateStruct",
    fields: &CANDIDATE_FIELDS,
    fabric_scoped: false,
};
static CANDIDATE: DataType = DataType {
    kind: Kind::Struct(&CANDIDATE_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static CANDIDATES: DataType = DataType {
    kind: Kind::List(&CANDIDATE),
    nullable: false,
    constraint: Constraint::Min(1),
};
static SESSION_FIELDS: [Field; 7] = [
    f(0, "ID", &SESSION_ID, "M"),
    f(1, "PeerNodeID", &t::NODE_ID, "M"),
    f(2, "PeerEndpointID", &t::ENDPOINT_NO, "M"),
    f(3, "StreamUsage", &USAGE, "M"),
    f(6, "MetadataEnabled", &t::BOOL, "M"),
    f(7, "VideoStreams", &STREAM_IDS, "O"),
    f(8, "AudioStreams", &STREAM_IDS, "O"),
];
static SESSION_STRUCT: StructDef = StructDef {
    name: "WebRTCSessionStruct",
    fields: &SESSION_FIELDS,
    fabric_scoped: true,
};
static SESSION: DataType = DataType {
    kind: Kind::Struct(&SESSION_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static SESSIONS: DataType = DataType {
    kind: Kind::List(&SESSION),
    nullable: false,
    constraint: Constraint::All,
};

static PROVIDER_FEATURES: [FeatureDef; 1] = [FeatureDef {
    bit: 0,
    code: "METADATA",
    name: "Metadata",
    conformance: "P, O",
}];

static PROVIDER_ATTRIBUTES: [AttributeDef; 1] =
    [
        AttributeDef::ro(attr::CURRENT_SESSIONS, "CurrentSessions", &SESSIONS, "M")
            .access(Some(Privilege::Manage), None)
            .fabric(true),
    ];

static SOLICIT_FIELDS: [Field; 7] = [
    f(0, "StreamUsage", &USAGE, "M"),
    f(1, "OriginatingEndpointID", &t::ENDPOINT_NO, "M"),
    f(4, "ICEServers", &ICE_SERVERS, "O"),
    f(5, "ICETransportPolicy", &POLICY, "O"),
    f(6, "MetadataEnabled", &t::BOOL, "METADATA"),
    f(8, "VideoStreams", &STREAM_IDS, "O"),
    f(9, "AudioStreams", &STREAM_IDS, "O"),
];
static SOLICIT_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "WebRTCSessionID", &SESSION_ID, "M"),
    f(1, "DeferredOffer", &t::BOOL, "M"),
];
static PROVIDE_OFFER_FIELDS: [Field; 9] = [
    f(0, "WebRTCSessionID", &SESSION_ID_X, "M"),
    f(1, "SDP", &t::STRING, "M"),
    f(2, "StreamUsage", &USAGE, "O"),
    f(3, "OriginatingEndpointID", &t::ENDPOINT_NO, "O"),
    f(6, "ICEServers", &ICE_SERVERS, "O"),
    f(7, "ICETransportPolicy", &POLICY, "O"),
    f(
        8,
        "MetadataEnabled",
        &t::BOOL,
        "METADATA & (WebRTCSessionID == NULL)",
    ),
    f(10, "VideoStreams", &STREAM_IDS, "O"),
    f(11, "AudioStreams", &STREAM_IDS, "O"),
];
static PROVIDE_OFFER_RESPONSE_FIELDS: [Field; 1] = [f(0, "WebRTCSessionID", &SESSION_ID, "M")];
static SDP_FIELDS: [Field; 2] = [
    f(0, "WebRTCSessionID", &SESSION_ID, "M"),
    f(1, "SDP", &t::STRING, "M"),
];
static CANDIDATES_FIELDS: [Field; 2] = [
    f(0, "WebRTCSessionID", &SESSION_ID, "M"),
    f(1, "ICECandidates", &CANDIDATES, "M"),
];
static END_FIELDS: [Field; 2] = [
    f(0, "WebRTCSessionID", &SESSION_ID, "M"),
    f(1, "Reason", &END_REASON, "M"),
];

const fn provider_request(
    id: u32,
    name: &'static str,
    response: Response,
    fields: &'static [Field],
) -> CommandDef {
    CommandDef::request(id, name, response, fields, "M")
        .fabric()
        .large()
}

static PROVIDER_COMMANDS: [CommandDef; 7] = [
    provider_request(
        cmd::SOLICIT_OFFER,
        "SolicitOffer",
        Response::Command(cmd::SOLICIT_OFFER_RESPONSE),
        &SOLICIT_FIELDS,
    ),
    CommandDef::response(
        cmd::SOLICIT_OFFER_RESPONSE,
        "SolicitOfferResponse",
        &SOLICIT_RESPONSE_FIELDS,
        "M",
    )
    .large(),
    provider_request(
        cmd::PROVIDE_OFFER,
        "ProvideOffer",
        Response::Command(cmd::PROVIDE_OFFER_RESPONSE),
        &PROVIDE_OFFER_FIELDS,
    ),
    CommandDef::response(
        cmd::PROVIDE_OFFER_RESPONSE,
        "ProvideOfferResponse",
        &PROVIDE_OFFER_RESPONSE_FIELDS,
        "M",
    )
    .large(),
    provider_request(
        cmd::PROVIDE_ANSWER,
        "ProvideAnswer",
        Response::Status,
        &SDP_FIELDS,
    ),
    provider_request(
        cmd::PROVIDE_ICE_CANDIDATES,
        "ProvideICECandidates",
        Response::Status,
        &CANDIDATES_FIELDS,
    ),
    provider_request(
        cmd::END_SESSION,
        "EndSession",
        Response::Status,
        &END_FIELDS,
    ),
];

/// The WebRTC Transport Provider cluster definition (App 11.5).
pub static PROVIDER_DEF: ClusterDef = ClusterDef {
    id: PROVIDER_ID,
    name: "WebRTC Transport Provider",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &PROVIDER_FEATURES,
    attributes: &PROVIDER_ATTRIBUTES,
    commands: &PROVIDER_COMMANDS,
    events: &[],
};

static REQUESTOR_ATTRIBUTES: [AttributeDef; 1] =
    [
        AttributeDef::ro(attr::CURRENT_SESSIONS, "CurrentSessions", &SESSIONS, "M")
            .access(Some(Privilege::Administer), None)
            .fabric(true),
    ];

static OFFER_FIELDS: [Field; 4] = [
    f(0, "WebRTCSessionID", &SESSION_ID, "M"),
    f(1, "SDP", &t::STRING, "M"),
    f(2, "ICEServers", &ICE_SERVERS, "O"),
    f(3, "ICETransportPolicy", &POLICY, "O"),
];

const fn requestor_request(id: u32, name: &'static str, fields: &'static [Field]) -> CommandDef {
    CommandDef::request(id, name, Response::Status, fields, "M").large()
}

static REQUESTOR_COMMANDS: [CommandDef; 4] = [
    requestor_request(requestor_cmd::OFFER, "Offer", &OFFER_FIELDS),
    requestor_request(requestor_cmd::ANSWER, "Answer", &SDP_FIELDS),
    requestor_request(
        requestor_cmd::ICE_CANDIDATES,
        "ICECandidates",
        &CANDIDATES_FIELDS,
    ),
    requestor_request(requestor_cmd::END, "End", &END_FIELDS),
];

/// The WebRTC Transport Requestor cluster definition (App 11.6).
pub static REQUESTOR_DEF: ClusterDef = ClusterDef {
    id: REQUESTOR_ID,
    name: "WebRTC Transport Requestor",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &[],
    attributes: &REQUESTOR_ATTRIBUTES,
    commands: &REQUESTOR_COMMANDS,
    events: &[],
};

// ----- decoding ----------------------------------------------------------------

fn list(v: &Value) -> &[Element] {
    match v {
        Value::Array(m) | Value::List(m) => m,
        _ => &[],
    }
}

/// A list of stream IDs, if the field is there; `Err` if malformed.
fn stream_ids(fields: &Value, tag: u8) -> Result<Option<Vec<u16>>, Status> {
    let Some(v) = crate::fields::get(fields, tag) else {
        return Ok(None);
    };
    list(v)
        .iter()
        .map(|e| {
            super::uint(&e.value)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or(Status::INVALID_COMMAND)
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn ice_servers(fields: &Value, tag: u8) -> Result<Option<Vec<IceServer>>, Status> {
    let Some(v) = crate::fields::get(fields, tag) else {
        return Ok(None);
    };
    list(v)
        .iter()
        .map(|e| IceServer::decode(&e.value).ok_or(Status::INVALID_COMMAND))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// ICETransportPolicy: one of the W3C RTCIceTransportPolicy values
/// (App 11.5.6.1.6).
fn policy(fields: &Value, tag: u8) -> Result<Option<String>, Status> {
    match crate::fields::get(fields, tag) {
        None => Ok(None),
        Some(Value::Utf8(p)) if p == "all" || p == "relay" => Ok(Some(p.clone())),
        Some(_) => Err(Status::CONSTRAINT_ERROR),
    }
}

fn candidates(fields: &Value) -> Result<Vec<IceCandidate>, Status> {
    let v = crate::fields::get(fields, 1).ok_or(Status::INVALID_COMMAND)?;
    let c = list(v)
        .iter()
        .map(|e| IceCandidate::decode(&e.value).ok_or(Status::INVALID_COMMAND))
        .collect::<Result<Vec<_>, _>>()?;
    if c.is_empty() {
        return Err(Status::CONSTRAINT_ERROR);
    }
    Ok(c)
}

fn session_id(fields: &Value) -> Result<u16, Status> {
    crate::fields::uint(fields, 0)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(Status::INVALID_COMMAND)
}

fn sdp(fields: &Value) -> Result<String, Status> {
    crate::fields::string(fields, 1)
        .map(str::to_string)
        .ok_or(Status::INVALID_COMMAND)
}

fn encode_sessions(sessions: &[Session]) -> Value {
    Value::Array(
        sessions
            .iter()
            .map(|s| Element::anonymous(s.encode()))
            .collect(),
    )
}

/// The video and audio stream IDs a request asks for, each list if given.
type Requested = (Option<Vec<u16>>, Option<Vec<u16>>);

/// The next free ID from `next` on, from 0 and wrapping past 65534, as
/// WebRTCSessionID and PushTransportConnectionID are allocated (App
/// 11.4.5.1, 11.7.7.17); `None` when all are taken.
pub(crate) fn next_free(next: u16, taken: impl Fn(u16) -> bool) -> Option<u16> {
    let mut id = if next > 65534 { 0 } else { next };
    for _ in 0..=65534u32 {
        if !taken(id) {
            return Some(id);
        }
        id = if id >= 65534 { 0 } else { id + 1 };
    }
    None
}

// ----- the Provider cluster --------------------------------------------------

/// A WebRTC Transport Provider cluster's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderConfig {
    /// How many sessions the camera can serve at once: a request beyond
    /// it is out of the camera's resources (App 11.5.6.1.10,
    /// 11.5.6.3.12).
    pub max_sessions: u16,
    /// Metadata (provisional): a session may ask for AVMetadataStruct
    /// metadata, which goes over a data channel named
    /// [`METADATA_PROTOCOL`] (App 11.5.4.1).
    #[cfg(feature = "provisional")]
    pub metadata: bool,
}

impl ProviderConfig {
    /// A Provider serving up to `max_sessions` sessions at once.
    pub fn new(max_sessions: u16) -> Self {
        Self {
            max_sessions,
            #[cfg(feature = "provisional")]
            metadata: false,
        }
    }
}

/// The protocol name of the data channel carrying a session's metadata
/// (App 11.5.4.1), with the provisional Metadata feature.
#[cfg(feature = "provisional")]
pub const METADATA_PROTOCOL: &str = super::camera_av_stream::AV_METADATA_URN;

/// Provider feature bits (App 11.5.4).
pub mod provider_feature {
    /// Metadata (METADATA), provisional.
    #[cfg(feature = "provisional")]
    pub const METADATA: u32 = 1 << 0;
}

/// The streams a new session asks for, checked against the Camera AV
/// Stream Management cluster (App 11.5.6.1.10).
fn check_streams(av: &AvState, video: &Option<Vec<u16>>, audio: &Option<Vec<u16>>) -> Status {
    fn dup(l: &[u16]) -> bool {
        let mut s = std::collections::BTreeSet::new();
        !l.iter().all(|i| s.insert(*i))
    }
    if let Some(v) = video {
        if av.video.is_empty() {
            return Status::INVALID_IN_STATE;
        }
        if dup(v) {
            return Status::ALREADY_EXISTS;
        }
    }
    if video.iter().flatten().any(|id| av.video(*id).is_none()) {
        return Status::DYNAMIC_CONSTRAINT_ERROR;
    }
    if let Some(a) = audio {
        if av.audio.is_empty() {
            return Status::INVALID_IN_STATE;
        }
        if dup(a) {
            return Status::ALREADY_EXISTS;
        }
    }
    if audio.iter().flatten().any(|id| av.audio(*id).is_none()) {
        return Status::DYNAMIC_CONSTRAINT_ERROR;
    }
    Status::SUCCESS
}

/// The privacy modes and the stream usage priorities, for a new session
/// (App 11.5.6.1.10, 11.5.6.3.12).
fn check_usage(av: &AvState, usage: u8) -> Status {
    if av.blocks(usage) {
        return Status::INVALID_IN_STATE;
    }
    if !av.priorities.contains(&usage) {
        return Status::DYNAMIC_CONSTRAINT_ERROR;
    }
    Status::SUCCESS
}

#[derive(Clone)]
pub(crate) struct Provider {
    config: ProviderConfig,
    sessions: Vec<Session>,
    /// The ID the next session is given, if free.
    next_id: u16,
    /// Whether UTCTime is known (the platform's time is synchronized).
    utc_known: bool,
    standby: bool,
    references: References,
    /// Whether the endpoint has the Camera AV Stream Management cluster
    /// the Provider depends on (App 11.5).
    beside_streams: bool,
}

impl Provider {
    fn new(config: ProviderConfig) -> Self {
        Self {
            config,
            sessions: Vec::new(),
            next_id: 0,
            utc_known: false,
            standby: false,
            references: References::default(),
            beside_streams: false,
        }
    }

    fn act(out: &mut Out, a: ProviderAction) {
        out.effects.push(Effect::Camera(Action::Provider(a)));
    }

    fn allocate_id(&mut self) -> Option<u16> {
        let id = next_free(self.next_id, |i| self.sessions.iter().any(|s| s.id == i))?;
        self.next_id = if id >= 65534 { 0 } else { id + 1 };
        Some(id)
    }

    fn changed(out: &mut Out) {
        out.changed.push((PROVIDER_ID, attr::CURRENT_SESSIONS));
    }

    fn store(&mut self, s: Session, out: &mut Out) {
        self.references.add(&s.video, &s.audio);
        self.sessions.push(s);
        Self::changed(out);
    }

    fn remove(&mut self, i: usize, out: &mut Out) -> Session {
        let s = self.sessions.remove(i);
        self.references.remove(&s.video, &s.audio);
        Self::changed(out);
        s
    }

    /// What every new session's request is checked for, in order.
    fn check_new(
        &self,
        fields: &Value,
        usage: u8,
        video_tag: u8,
        audio_tag: u8,
        av: &AvState,
    ) -> Result<Requested, Status> {
        let s = check_usage(av, usage);
        if s != Status::SUCCESS {
            return Err(s);
        }
        let video = stream_ids(fields, video_tag)?;
        let audio = stream_ids(fields, audio_tag)?;
        // A session asks for at least one kind of stream.
        if video.is_none() && audio.is_none() {
            return Err(Status::INVALID_COMMAND);
        }
        let s = check_streams(av, &video, &audio);
        if s != Status::SUCCESS {
            return Err(s);
        }
        Ok((video, audio))
    }

    fn check_ice(&self, servers: &Option<Vec<IceServer>>) -> Status {
        if !self.utc_known && servers.iter().flatten().any(IceServer::secure) {
            return Status::INVALID_IN_STATE;
        }
        Status::SUCCESS
    }

    fn solicit_offer(
        &mut self,
        fields: &Value,
        call: &Call,
        av: &AvState,
        out: &mut Out,
    ) -> Result<Invoked, Status> {
        let usage = crate::fields::uint(fields, 0)
            .and_then(|u| u8::try_from(u).ok())
            .ok_or(Status::INVALID_COMMAND)?;
        let endpoint = crate::fields::uint(fields, 1)
            .and_then(|e| u16::try_from(e).ok())
            .ok_or(Status::INVALID_COMMAND)?;
        let (video, audio) = self.check_new(fields, usage, 8, 9, av)?;
        let servers = ice_servers(fields, 4)?;
        let s = self.check_ice(&servers);
        if s != Status::SUCCESS {
            return Err(s);
        }
        let policy = policy(fields, 5)?;
        let metadata = self.metadata_enabled(fields, 6)?;
        let fabric = call.fabric.ok_or(Status::UNSUPPORTED_ACCESS)?;
        let id = self.allocate_id().ok_or(Status::RESOURCE_EXHAUSTED)?;
        let session = Session {
            id,
            fabric,
            peer_node: call.writer.unwrap_or(0),
            peer_endpoint: endpoint,
            stream_usage: usage,
            metadata,
            video: video.unwrap_or_default(),
            audio: audio.unwrap_or_default(),
        };
        let deferred = self.standby;
        if self.sessions.len() >= usize::from(self.config.max_sessions) {
            // The response goes out; the session ends at once, unkept.
            Self::act(
                out,
                ProviderAction::End {
                    session,
                    reason: EndReason::OutOfResources,
                },
            );
        } else {
            self.store(session.clone(), out);
            Self::act(
                out,
                ProviderAction::Solicited {
                    session,
                    deferred,
                    ice_servers: servers,
                    ice_transport_policy: policy,
                },
            );
        }
        Ok(Invoked::Response(
            cmd::SOLICIT_OFFER_RESPONSE,
            Value::Structure(vec![
                ctx(0, Value::Unsigned(id.into())),
                ctx(1, Value::Bool(deferred)),
            ]),
        ))
    }

    /// MetadataEnabled of a new session: what the request asks with the
    /// Metadata feature; off otherwise, the field not looked at.
    fn metadata_enabled(&self, fields: &Value, tag: u8) -> Result<bool, Status> {
        #[cfg(feature = "provisional")]
        if self.config.metadata {
            return match crate::fields::get(fields, tag) {
                None => Ok(false),
                Some(Value::Bool(b)) => Ok(*b),
                Some(_) => Err(Status::INVALID_COMMAND),
            };
        }
        let _ = (fields, tag);
        Ok(false)
    }

    fn provide_offer(
        &mut self,
        fields: &Value,
        call: &Call,
        av: &AvState,
        out: &mut Out,
    ) -> Result<Invoked, Status> {
        let id = super::nullable(crate::fields::get(fields, 0).ok_or(Status::INVALID_COMMAND)?)
            .ok_or(Status::INVALID_COMMAND)?;
        let sdp = sdp(fields)?;
        let servers = ice_servers(fields, 6)?;
        let policy = policy(fields, 7)?;
        let metadata = self.metadata_enabled(fields, 8)?;
        let (session, renegotiation) = match id {
            Some(id) => {
                let id = u16::try_from(id).map_err(|_| Status::NOT_FOUND)?;
                // An unknown session, or another peer's: NOT_FOUND alike.
                let s = self
                    .sessions
                    .iter()
                    .find(|s| s.is(id, call))
                    .ok_or(Status::NOT_FOUND)?;
                (s.clone(), true)
            }
            None => {
                let usage = crate::fields::uint(fields, 2)
                    .and_then(|u| u8::try_from(u).ok())
                    .ok_or(Status::INVALID_COMMAND)?;
                let endpoint = crate::fields::uint(fields, 3)
                    .and_then(|e| u16::try_from(e).ok())
                    .ok_or(Status::INVALID_COMMAND)?;
                let (video, audio) = self.check_new(fields, usage, 10, 11, av)?;
                if self.sessions.len() >= usize::from(self.config.max_sessions) {
                    return Err(Status::RESOURCE_EXHAUSTED);
                }
                let s = self.check_ice(&servers);
                if s != Status::SUCCESS {
                    return Err(s);
                }
                let fabric = call.fabric.ok_or(Status::UNSUPPORTED_ACCESS)?;
                let id = self.allocate_id().ok_or(Status::RESOURCE_EXHAUSTED)?;
                let session = Session {
                    id,
                    fabric,
                    peer_node: call.writer.unwrap_or(0),
                    peer_endpoint: endpoint,
                    stream_usage: usage,
                    metadata,
                    video: video.unwrap_or_default(),
                    audio: audio.unwrap_or_default(),
                };
                self.store(session.clone(), out);
                (session, false)
            }
        };
        let id = session.id;
        Self::act(
            out,
            ProviderAction::Offered {
                session,
                sdp,
                renegotiation,
                ice_servers: servers,
                ice_transport_policy: policy,
            },
        );
        Ok(Invoked::Response(
            cmd::PROVIDE_OFFER_RESPONSE,
            Value::Structure(vec![ctx(0, Value::Unsigned(id.into()))]),
        ))
    }

    fn own(&self, fields: &Value, call: &Call) -> Result<usize, Status> {
        let id = session_id(fields)?;
        self.sessions
            .iter()
            .position(|s| s.is(id, call))
            .ok_or(Status::NOT_FOUND)
    }

    fn run(
        &mut self,
        command: u32,
        fields: &Value,
        call: &Call,
        av: &AvState,
        out: &mut Out,
    ) -> Result<Invoked, Status> {
        // The signalling runs over CASE only (App 11.4.3.4.1): a session
        // without a CASE peer (PASE) has no part in it.
        if call.writer.is_none() {
            return Err(Status::UNSUPPORTED_ACCESS);
        }
        match command {
            cmd::SOLICIT_OFFER | cmd::PROVIDE_OFFER if call.fabric.is_none() => {
                Err(Status::UNSUPPORTED_ACCESS)
            }
            cmd::SOLICIT_OFFER => self.solicit_offer(fields, call, av, out),
            cmd::PROVIDE_OFFER => self.provide_offer(fields, call, av, out),
            cmd::PROVIDE_ANSWER => {
                let i = self.own(fields, call)?;
                let sdp = sdp(fields)?;
                Self::act(
                    out,
                    ProviderAction::Answered {
                        session: self.sessions[i].clone(),
                        sdp,
                    },
                );
                Ok(status(Status::SUCCESS))
            }
            cmd::PROVIDE_ICE_CANDIDATES => {
                let i = self.own(fields, call)?;
                let candidates = candidates(fields)?;
                Self::act(
                    out,
                    ProviderAction::Candidates {
                        session: self.sessions[i].clone(),
                        candidates,
                    },
                );
                Ok(status(Status::SUCCESS))
            }
            cmd::END_SESSION => {
                let i = self.own(fields, call)?;
                let reason = crate::fields::uint(fields, 1)
                    .and_then(|r| u8::try_from(r).ok())
                    .and_then(EndReason::from_u8)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                let session = self.remove(i, out);
                Self::act(out, ProviderAction::Ended { session, reason });
                Ok(status(Status::SUCCESS))
            }
            _ => Err(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// The sessions a soft privacy mode now forbids end, with End and
    /// PrivacyMode to their peers (App 11.2.7.20, 11.2.7.21).
    fn privacy(&mut self, av: &AvState, out: &mut Out) {
        let soft = AvState {
            hard_privacy: false,
            ..av.clone()
        };
        while let Some(i) = self
            .sessions
            .iter()
            .position(|s| soft.blocks(s.stream_usage))
        {
            let session = self.remove(i, out);
            Self::act(
                out,
                ProviderAction::End {
                    session,
                    reason: EndReason::PrivacyMode,
                },
            );
        }
    }
}

impl Part for Provider {
    fn def(&self) -> &'static ClusterDef {
        &PROVIDER_DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        #[allow(unused_mut)]
        let mut i = InstanceConfig::default();
        // The provisional Metadata feature ("P, O"), offered as optional.
        #[cfg(feature = "provisional")]
        if self.config.metadata {
            i.feature_map |= provider_feature::METADATA;
            i.feature_conformance.insert("METADATA", "O");
        }
        i
    }

    /// At least one session, and a Camera AV Stream Management cluster
    /// on the endpoint (App 11.5).
    fn check(&self) -> Result<(), ()> {
        (self.config.max_sessions > 0 && self.beside_streams)
            .then_some(())
            .ok_or(())
    }

    fn built(&mut self, endpoint_clusters: &[u32], _supported_fabrics: u8) {
        self.beside_streams = endpoint_clusters.contains(&camera::av::ID);
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::CURRENT_SESSIONS => Ok(encode_sessions(&self.sessions)),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke_among(
        &mut self,
        command: u32,
        fields: &Value,
        call: &Call,
        peers: &mut BTreeMap<u32, Box<dyn Part>>,
        out: &mut Out,
    ) -> Invoked {
        let av = camera::av_state(peers, call.now);
        self.run(command, fields, call, &av, out)
            .unwrap_or_else(status)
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

    fn set_clock(&mut self, clock: Option<WallClock>, _now: Option<u64>, _out: &mut Out) {
        self.utc_known = clock.is_some();
    }

    /// The sessions are the node's: they change once the thing has
    /// taken the command.
    fn keeps(&self, command: u32) -> bool {
        matches!(
            command,
            cmd::SOLICIT_OFFER | cmd::PROVIDE_OFFER | cmd::END_SESSION
        )
    }

    fn acts_among(&self) -> bool {
        true
    }

    fn among(&mut self, now: u64, peers: &mut BTreeMap<u32, Box<dyn Part>>, out: &mut Out) {
        if peers.contains_key(&camera::av::ID) {
            let av = camera::av_state(peers, now);
            self.privacy(&av, out);
        }
        if !self.references.is_empty() {
            self.references.flush(peers, out);
        }
    }

    fn camera_activity(&mut self, a: &Activity, _now: u64, out: &mut Out) -> Result<(), Status> {
        match a {
            Activity::Standby(s) => {
                self.standby = *s;
                Ok(())
            }
            Activity::ProviderSessionEnded { session } => {
                let i = self
                    .sessions
                    .iter()
                    .position(|s| s.id == *session)
                    .ok_or(Status::NOT_FOUND)?;
                self.remove(i, out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_CLUSTER),
        }
    }

    fn remove_fabric(&mut self, fabric: u8, out: &mut Out) {
        while let Some(i) = self.sessions.iter().position(|s| s.fabric == fabric) {
            let session = self.remove(i, out);
            Self::act(
                out,
                ProviderAction::Ended {
                    session,
                    reason: EndReason::UnknownReason,
                },
            );
        }
    }
}

// ----- the Requestor cluster -------------------------------------------------

#[derive(Clone)]
pub(crate) struct Requestor {
    /// The sessions, each with the time its solicited Offer is due by.
    sessions: Vec<(Session, Option<u64>)>,
}

impl Requestor {
    fn act(out: &mut Out, a: RequestorAction) {
        out.effects.push(Effect::Camera(Action::Requestor(a)));
    }

    fn changed(out: &mut Out) {
        out.changed.push((REQUESTOR_ID, attr::CURRENT_SESSIONS));
    }

    fn own(&self, fields: &Value, call: &Call) -> Result<usize, Status> {
        let id = session_id(fields)?;
        self.sessions
            .iter()
            .position(|(s, _)| s.is(id, call))
            .ok_or(Status::NOT_FOUND)
    }

    fn run(
        &mut self,
        command: u32,
        fields: &Value,
        call: &Call,
        out: &mut Out,
    ) -> Result<(), Status> {
        // CASE only, as for the Provider (App 11.4.3.4.1).
        if call.writer.is_none() {
            return Err(Status::UNSUPPORTED_ACCESS);
        }
        match command {
            requestor_cmd::OFFER => {
                let i = self.own(fields, call)?;
                let sdp = sdp(fields)?;
                let ice_servers = ice_servers(fields, 2)?;
                let ice_transport_policy = policy(fields, 3)?;
                self.sessions[i].1 = None;
                Self::act(
                    out,
                    RequestorAction::Offer {
                        session: self.sessions[i].0.clone(),
                        sdp,
                        ice_servers,
                        ice_transport_policy,
                    },
                );
            }
            requestor_cmd::ANSWER => {
                let i = self.own(fields, call)?;
                let sdp = sdp(fields)?;
                Self::act(
                    out,
                    RequestorAction::Answer {
                        session: self.sessions[i].0.clone(),
                        sdp,
                    },
                );
            }
            requestor_cmd::ICE_CANDIDATES => {
                let i = self.own(fields, call)?;
                let candidates = candidates(fields)?;
                Self::act(
                    out,
                    RequestorAction::Candidates {
                        session: self.sessions[i].0.clone(),
                        candidates,
                    },
                );
            }
            requestor_cmd::END => {
                let i = self.own(fields, call)?;
                let reason = crate::fields::uint(fields, 1)
                    .and_then(|r| u8::try_from(r).ok())
                    .and_then(EndReason::from_u8)
                    .ok_or(Status::CONSTRAINT_ERROR)?;
                let (session, _) = self.sessions.remove(i);
                Self::changed(out);
                Self::act(out, RequestorAction::Ended { session, reason });
            }
            _ => return Err(Status::UNSUPPORTED_COMMAND),
        }
        Ok(())
    }
}

impl Part for Requestor {
    fn def(&self) -> &'static ClusterDef {
        &REQUESTOR_DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig::default()
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::CURRENT_SESSIONS => Ok(Value::Array(
                self.sessions
                    .iter()
                    .map(|(s, _)| Element::anonymous(s.encode()))
                    .collect(),
            )),
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    fn invoke(&mut self, command: u32, fields: &Value, call: &Call, out: &mut Out) -> Invoked {
        match self.run(command, fields, call, out) {
            Ok(()) => status(Status::SUCCESS),
            Err(s) => status(s),
        }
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

    fn keeps(&self, command: u32) -> bool {
        matches!(command, requestor_cmd::OFFER | requestor_cmd::END)
    }

    fn next_due(&self) -> Option<u64> {
        self.sessions.iter().filter_map(|(_, d)| *d).min()
    }

    fn tick(&mut self, now: u64, out: &mut Out) {
        while let Some(i) = self
            .sessions
            .iter()
            .position(|(_, d)| d.is_some_and(|d| d <= now))
        {
            let (session, _) = self.sessions.remove(i);
            Self::changed(out);
            Self::act(out, RequestorAction::OfferTimedOut { session });
        }
    }

    fn camera_activity(&mut self, a: &Activity, now: u64, out: &mut Out) -> Result<(), Status> {
        match a {
            Activity::RequestorSessionOpened { session, solicited } => {
                let s = session;
                let clash = self.sessions.iter().any(|(x, _)| {
                    x.id == s.id && x.fabric == s.fabric && x.peer_node == s.peer_node
                });
                if clash || s.fabric == 0 {
                    return Err(Status::ALREADY_EXISTS);
                }
                let due = solicited.then(|| now + OFFER_WAIT_MS);
                self.sessions.push((s.clone(), due));
                Self::changed(out);
                Ok(())
            }
            Activity::RequestorSessionEnded { fabric, session } => {
                let i = self
                    .sessions
                    .iter()
                    .position(|(s, _)| s.id == *session && s.fabric == *fabric)
                    .ok_or(Status::NOT_FOUND)?;
                self.sessions.remove(i);
                Self::changed(out);
                Ok(())
            }
            _ => Err(Status::UNSUPPORTED_CLUSTER),
        }
    }

    fn remove_fabric(&mut self, fabric: u8, out: &mut Out) {
        while let Some(i) = self.sessions.iter().position(|(s, _)| s.fabric == fabric) {
            let (session, _) = self.sessions.remove(i);
            Self::changed(out);
            Self::act(
                out,
                RequestorAction::Ended {
                    session,
                    reason: EndReason::UnknownReason,
                },
            );
        }
    }
}

impl super::Device {
    /// With a WebRTC Transport Provider cluster (App 11.5), which reads
    /// the Camera AV Stream Management cluster of the endpoint for its
    /// privacy modes, stream usages and streams.
    pub fn with_webrtc_provider(self, config: ProviderConfig) -> Self {
        self.with_part(Provider::new(config))
    }

    /// With a WebRTC Transport Requestor cluster (App 11.6), whose
    /// sessions the application opens as a Requestor's client
    /// ([`Activity::RequestorSessionOpened`]).
    pub fn with_webrtc_requestor(self) -> Self {
        self.with_part(Requestor {
            sessions: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::camera::testing::{Av, Peers, call, camera, peers};
    use crate::app::camera::usage;

    const NODE_A: u64 = 0x1111;
    const NODE_B: u64 = 0x2222;

    fn u(n: u64) -> Value {
        Value::Unsigned(n)
    }

    fn ids(l: &[u16]) -> Value {
        Value::Array(
            l.iter()
                .map(|i| Element::anonymous(u((*i).into())))
                .collect(),
        )
    }

    fn camera_av() -> Av {
        Av {
            priorities: vec![usage::LIVE_VIEW, usage::RECORDING],
            video: vec![(1, 1000, 2_000_000), (2, 1000, 500_000)],
            audio: vec![(5, 64_000)],
            ..Default::default()
        }
    }

    fn solicit(usage: u8, video: Option<&[u16]>, audio: Option<&[u16]>) -> Vec<Element> {
        let mut m = vec![ctx(0, u(usage.into())), ctx(1, u(2))];
        if let Some(v) = video {
            m.push(ctx(8, ids(v)));
        }
        if let Some(a) = audio {
            m.push(ctx(9, ids(a)));
        }
        m
    }

    fn run(
        p: &mut Provider,
        peers: &mut Peers,
        command: u32,
        fields: Vec<Element>,
        c: &Call,
        out: &mut Out,
    ) -> Invoked {
        p.invoke_among(command, &Value::Structure(fields), c, peers, out)
    }

    fn code(i: &Invoked) -> Status {
        match i {
            Invoked::Status(s) => s.status,
            _ => Status::SUCCESS,
        }
    }

    fn provider_actions(out: &mut Out) -> Vec<ProviderAction> {
        std::mem::take(&mut out.effects)
            .into_iter()
            .filter_map(|e| match e {
                Effect::Camera(Action::Provider(a)) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn requestor_actions(out: &mut Out) -> Vec<RequestorAction> {
        std::mem::take(&mut out.effects)
            .into_iter()
            .filter_map(|e| match e {
                Effect::Camera(Action::Requestor(a)) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn sessions(v: &Value) -> Vec<Value> {
        list(v).iter().map(|e| e.value.clone()).collect()
    }

    // Both clusters are at revision 2; the Provider's one feature,
    // Metadata, is provisional and left out of the FeatureMap.
    // req: APP-11.5.1-001, APP-11.6.1-001, APP-11.5.4-001
    #[test]
    fn revisions_and_features() {
        assert_eq!(PROVIDER_DEF.revision, 2);
        assert_eq!(REQUESTOR_DEF.revision, 2);
        let p = Provider::new(ProviderConfig::new(2));
        assert_eq!(p.instance_config().feature_map, 0);
        assert!(
            PROVIDER_DEF.check().is_empty(),
            "{:?}",
            PROVIDER_DEF.check()
        );
        assert!(
            REQUESTOR_DEF.check().is_empty(),
            "{:?}",
            REQUESTOR_DEF.check()
        );
    }

    // SolicitOffer makes a session of the accessing fabric, with the
    // requester as its peer node and the originating endpoint as its peer
    // endpoint, answers with its ID and whether the offer is deferred,
    // and asks the camera to make the Offer, with the ICE servers and
    // policy given; the camera's streams are referenced.
    // req: APP-11.5.5.1-001, APP-11.5.6.1-001, APP-11.5.6.1.1-001, APP-11.5.6.1.2-001, APP-11.5.6.1.2-002, APP-11.5.6.1.5-001, APP-11.5.6.1.6-001, APP-11.5.6.1.8-001, APP-11.5.6.1.9-001, APP-11.5.6.1.10-001, APP-11.5.6.1.10-002, APP-11.5.6.1.10-004, APP-11.5.6.1.10-008
    #[test]
    fn solicit_offer_opens_a_session() {
        let mut p = Provider::new(ProviderConfig::new(2));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        let c = call(1, NODE_A, 10);
        let mut f = solicit(usage::LIVE_VIEW, Some(&[1]), Some(&[5]));
        f.push(ctx(
            4,
            Value::Array(vec![Element::anonymous(Value::Structure(vec![ctx(
                0,
                Value::Array(vec![Element::anonymous(Value::Utf8(
                    "stun:stun.example.org".into(),
                ))]),
            )]))]),
        ));
        f.push(ctx(5, Value::Utf8("relay".into())));
        let r = run(&mut p, &mut peers, cmd::SOLICIT_OFFER, f, &c, &mut out);
        assert_eq!(
            r,
            Invoked::Response(
                cmd::SOLICIT_OFFER_RESPONSE,
                Value::Structure(vec![ctx(0, u(0)), ctx(1, Value::Bool(false))])
            )
        );
        let s = sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(s.len(), 1);
        assert_eq!(crate::fields::uint(&s[0], 1), Some(NODE_A));
        assert_eq!(crate::fields::uint(&s[0], 2), Some(2));
        assert_eq!(crate::fields::uint(&s[0], 3), Some(usage::LIVE_VIEW.into()));
        assert_eq!(crate::fields::uint(&s[0], 0xFE), Some(1));
        let a = provider_actions(&mut out);
        let [
            ProviderAction::Solicited {
                session,
                deferred,
                ice_servers,
                ice_transport_policy,
            },
        ] = &a[..]
        else {
            panic!("{a:?}")
        };
        assert!(!deferred);
        assert_eq!(session.video, vec![1]);
        assert_eq!(session.audio, vec![5]);
        assert_eq!(
            ice_servers.as_ref().unwrap()[0].urls,
            vec!["stun:stun.example.org".to_string()]
        );
        assert_eq!(ice_transport_policy.as_deref(), Some("relay"));
        // The camera hears of the streams once the node looks at the
        // endpoint.
        p.among(10, &mut peers, &mut out);
        assert_eq!(camera(&peers).references, vec![(vec![1], vec![5], true)]);
        // A second session gets the next ID.
        let r = run(
            &mut p,
            &mut peers,
            cmd::SOLICIT_OFFER,
            solicit(usage::LIVE_VIEW, Some(&[2]), None),
            &c,
            &mut out,
        );
        assert!(matches!(r, Invoked::Response(_, ref v) if crate::fields::uint(v, 0) == Some(1)));
    }

    // The checks of a new session, in order: privacy, the stream usage's
    // priority, a stream asked for, streams allocated, no duplicates,
    // known streams, secure ICE servers only with the time known, and a
    // transport policy of the W3C values.
    // req: APP-11.5.6.1.10-001, APP-11.5.6.1.6-002, APP-11.5.6.1.10-029, APP-11.5.6.1.10-030
    #[test]
    fn a_new_session_is_checked() {
        let c = call(1, NODE_A, 0);
        let try_ = |av: Av, f: Vec<Element>, utc: bool| {
            let mut p = Provider::new(ProviderConfig::new(2));
            p.utc_known = utc;
            let mut peers = peers(av, None);
            let mut out = Out::default();
            code(&run(
                &mut p,
                &mut peers,
                cmd::SOLICIT_OFFER,
                f,
                &c,
                &mut out,
            ))
        };
        let live = |v: Option<&[u16]>, a: Option<&[u16]>| solicit(usage::LIVE_VIEW, v, a);
        let hard = Av {
            hard: true,
            ..camera_av()
        };
        assert_eq!(
            try_(hard, live(Some(&[1]), None), false),
            Status::INVALID_IN_STATE
        );
        let soft = Av {
            soft_livestream: true,
            ..camera_av()
        };
        assert_eq!(
            try_(soft, live(Some(&[1]), None), false),
            Status::INVALID_IN_STATE
        );
        // Soft recording privacy holds Recording back, not LiveView.
        let soft_recording = Av {
            soft_recording: true,
            ..camera_av()
        };
        assert_eq!(
            try_(
                soft_recording.clone(),
                solicit(usage::RECORDING, Some(&[1]), None),
                false
            ),
            Status::INVALID_IN_STATE
        );
        assert_eq!(
            try_(soft_recording, live(Some(&[1]), None), false),
            Status::SUCCESS
        );
        assert_eq!(
            try_(
                camera_av(),
                solicit(usage::ANALYSIS, Some(&[1]), None),
                false
            ),
            Status::DYNAMIC_CONSTRAINT_ERROR
        );
        assert_eq!(
            try_(camera_av(), live(None, None), false),
            Status::INVALID_COMMAND
        );
        let no_video = Av {
            video: vec![],
            ..camera_av()
        };
        assert_eq!(
            try_(no_video, live(Some(&[1]), None), false),
            Status::INVALID_IN_STATE
        );
        let no_audio = Av {
            audio: vec![],
            ..camera_av()
        };
        assert_eq!(
            try_(no_audio, live(None, Some(&[5])), false),
            Status::INVALID_IN_STATE
        );
        assert_eq!(
            try_(camera_av(), live(Some(&[1, 1]), None), false),
            Status::ALREADY_EXISTS
        );
        assert_eq!(
            try_(camera_av(), live(Some(&[9]), None), false),
            Status::DYNAMIC_CONSTRAINT_ERROR
        );
        assert_eq!(
            try_(camera_av(), live(None, Some(&[9])), false),
            Status::DYNAMIC_CONSTRAINT_ERROR
        );
        let turns = |mut f: Vec<Element>| {
            f.push(ctx(
                4,
                Value::Array(vec![Element::anonymous(Value::Structure(vec![ctx(
                    0,
                    Value::Array(vec![Element::anonymous(Value::Utf8(
                        "turns:t.example.org".into(),
                    ))]),
                )]))]),
            ));
            f
        };
        assert_eq!(
            try_(camera_av(), turns(live(Some(&[1]), None)), false),
            Status::INVALID_IN_STATE
        );
        assert_eq!(
            try_(camera_av(), turns(live(Some(&[1]), None)), true),
            Status::SUCCESS
        );
        let mut bad = live(Some(&[1]), None);
        bad.push(ctx(5, Value::Utf8("public".into())));
        assert_eq!(try_(camera_av(), bad, false), Status::CONSTRAINT_ERROR);
        let mut all = live(Some(&[1]), None);
        all.push(ctx(5, Value::Utf8("all".into())));
        assert_eq!(try_(camera_av(), all, false), Status::SUCCESS);
    }

    // A camera in standby defers its offer; one out of sessions still
    // answers, then ends the session with OutOfResources at once.
    // req: APP-11.5.6.1.10-001, APP-11.5.6.1.10-008
    #[test]
    fn standby_and_out_of_resources() {
        let mut p = Provider::new(ProviderConfig::new(1));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        let c = call(1, NODE_A, 0);
        p.camera_activity(&Activity::Standby(true), 0, &mut out)
            .unwrap();
        let r = run(
            &mut p,
            &mut peers,
            cmd::SOLICIT_OFFER,
            solicit(usage::LIVE_VIEW, Some(&[1]), None),
            &c,
            &mut out,
        );
        assert!(
            matches!(r, Invoked::Response(_, ref v) if crate::fields::boolean(v, 1) == Some(true))
        );
        assert!(matches!(
            &provider_actions(&mut out)[..],
            [ProviderAction::Solicited { deferred: true, .. }]
        ));
        let r = run(
            &mut p,
            &mut peers,
            cmd::SOLICIT_OFFER,
            solicit(usage::LIVE_VIEW, Some(&[1]), None),
            &c,
            &mut out,
        );
        assert!(matches!(
            r,
            Invoked::Response(cmd::SOLICIT_OFFER_RESPONSE, _)
        ));
        assert!(matches!(
            &provider_actions(&mut out)[..],
            [ProviderAction::End {
                reason: EndReason::OutOfResources,
                ..
            }]
        ));
        assert_eq!(
            sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap()).len(),
            1
        );
    }

    fn offer(id: Option<u16>, usage: u8, video: Option<&[u16]>) -> Vec<Element> {
        let mut m = vec![
            ctx(0, id.map_or(Value::Null, |i| u(i.into()))),
            ctx(1, Value::Utf8("v=0".into())),
        ];
        if id.is_none() {
            m.push(ctx(2, u(usage.into())));
            m.push(ctx(3, u(3)));
        }
        if let Some(v) = video {
            m.push(ctx(10, ids(v)));
        }
        m
    }

    // ProvideOffer with a null session ID opens a session with the
    // peer's Offer for the camera to answer; with the ID of the peer's
    // own session it is a re-offer; with another's, NOT_FOUND. Over the
    // camera's sessions, RESOURCE_EXHAUSTED.
    // req: APP-11.5.6.1.10-013, APP-11.5.6.1.10-014, APP-11.5.6.1.10-015, APP-11.5.6.1.10-016, APP-11.5.6.1.10-017, APP-11.5.6.1.10-018, APP-11.5.6.1.10-028, APP-11.5.6.1.10-030, APP-11.5.6.1.10-031, APP-11.5.6.1.10-032, APP-11.5.6.1.10-034, APP-11.5.6.1.10-025, APP-11.5.6.1.10-026
    #[test]
    fn provide_offer_opens_or_renegotiates() {
        let mut p = Provider::new(ProviderConfig::new(1));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        let a = call(1, NODE_A, 0);
        let r = run(
            &mut p,
            &mut peers,
            cmd::PROVIDE_OFFER,
            offer(None, usage::LIVE_VIEW, Some(&[1])),
            &a,
            &mut out,
        );
        assert_eq!(
            r,
            Invoked::Response(
                cmd::PROVIDE_OFFER_RESPONSE,
                Value::Structure(vec![ctx(0, u(0))])
            )
        );
        let s = sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(crate::fields::uint(&s[0], 2), Some(3));
        assert!(matches!(
            &provider_actions(&mut out)[..],
            [ProviderAction::Offered { renegotiation: false, sdp, .. }] if sdp == "v=0"
        ));
        let r = run(
            &mut p,
            &mut peers,
            cmd::PROVIDE_OFFER,
            {
                let mut f = offer(Some(0), 0, None);
                f.push(ctx(
                    6,
                    Value::Array(vec![Element::anonymous(Value::Structure(vec![
                        ctx(
                            0,
                            Value::Array(vec![Element::anonymous(Value::Utf8(
                                "turn:t.example.org".into(),
                            ))]),
                        ),
                        ctx(1, Value::Utf8("user".into())),
                        ctx(2, Value::Utf8("secret".into())),
                    ]))]),
                ));
                f.push(ctx(7, Value::Utf8("relay".into())));
                f
            },
            &a,
            &mut out,
        );
        assert!(matches!(
            r,
            Invoked::Response(cmd::PROVIDE_OFFER_RESPONSE, _)
        ));
        assert!(matches!(
            &provider_actions(&mut out)[..],
            [ProviderAction::Offered {
                renegotiation: true,
                ice_servers: Some(servers),
                ice_transport_policy: Some(policy),
                ..
            }] if servers[0].username.as_deref() == Some("user") && policy == "relay"
        ));
        let b = call(1, NODE_B, 0);
        let r = run(
            &mut p,
            &mut peers,
            cmd::PROVIDE_OFFER,
            offer(Some(0), 0, None),
            &b,
            &mut out,
        );
        assert_eq!(code(&r), Status::NOT_FOUND);
        let r = run(
            &mut p,
            &mut peers,
            cmd::PROVIDE_OFFER,
            offer(None, usage::LIVE_VIEW, Some(&[1])),
            &b,
            &mut out,
        );
        assert_eq!(code(&r), Status::RESOURCE_EXHAUSTED);
    }

    // ProvideAnswer, ProvideICECandidates and EndSession reach only the
    // session's own peer on its fabric (NOT_FOUND otherwise); EndSession
    // takes the session out, and the camera lets its streams go.
    // req: APP-11.5.6.1.10-038, APP-11.5.6.1.10-039, APP-11.5.6.1.10-040, APP-11.5.6.1.10-041, APP-11.5.6.1.10-042, APP-11.5.6.1.10-043, APP-11.5.6.1.10-044, APP-11.5.6.1.10-045, APP-11.5.6.1.10-046, APP-11.5.6.1.10-047
    #[test]
    fn answer_candidates_and_end() {
        let mut p = Provider::new(ProviderConfig::new(2));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        let a = call(1, NODE_A, 0);
        run(
            &mut p,
            &mut peers,
            cmd::SOLICIT_OFFER,
            solicit(usage::LIVE_VIEW, Some(&[1]), None),
            &a,
            &mut out,
        );
        provider_actions(&mut out);
        let answer = || vec![ctx(0, u(0)), ctx(1, Value::Utf8("v=0 answer".into()))];
        let other_fabric = call(2, NODE_A, 0);
        let other_node = call(1, NODE_B, 0);
        for c in [&other_fabric, &other_node] {
            assert_eq!(
                code(&run(
                    &mut p,
                    &mut peers,
                    cmd::PROVIDE_ANSWER,
                    answer(),
                    c,
                    &mut out
                )),
                Status::NOT_FOUND
            );
        }
        assert_eq!(
            code(&run(
                &mut p,
                &mut peers,
                cmd::PROVIDE_ANSWER,
                answer(),
                &a,
                &mut out
            )),
            Status::SUCCESS
        );
        assert!(
            matches!(&provider_actions(&mut out)[..], [ProviderAction::Answered { sdp, .. }] if sdp == "v=0 answer")
        );
        let candidate = Element::anonymous(Value::Structure(vec![
            ctx(
                0,
                Value::Utf8("candidate:1 1 UDP 1 192.0.2.1 5000 typ host".into()),
            ),
            ctx(1, Value::Utf8("0".into())),
            ctx(2, Value::Null),
        ]));
        let f = vec![ctx(0, u(0)), ctx(1, Value::Array(vec![candidate]))];
        assert_eq!(
            code(&run(
                &mut p,
                &mut peers,
                cmd::PROVIDE_ICE_CANDIDATES,
                f.clone(),
                &other_node,
                &mut out
            )),
            Status::NOT_FOUND
        );
        assert_eq!(
            code(&run(
                &mut p,
                &mut peers,
                cmd::PROVIDE_ICE_CANDIDATES,
                f,
                &a,
                &mut out
            )),
            Status::SUCCESS
        );
        let acts = provider_actions(&mut out);
        let [ProviderAction::Candidates { candidates, .. }] = &acts[..] else {
            panic!("{acts:?}")
        };
        assert_eq!(candidates[0].sdp_mid.as_deref(), Some("0"));
        assert_eq!(candidates[0].sdp_m_line_index, None);
        let end = vec![ctx(0, u(0)), ctx(1, u(EndReason::UserHangup as u64))];
        assert_eq!(
            code(&run(
                &mut p,
                &mut peers,
                cmd::END_SESSION,
                end.clone(),
                &other_node,
                &mut out
            )),
            Status::NOT_FOUND
        );
        assert_eq!(
            code(&run(
                &mut p,
                &mut peers,
                cmd::END_SESSION,
                end.clone(),
                &a,
                &mut out
            )),
            Status::SUCCESS
        );
        assert!(matches!(
            &provider_actions(&mut out)[..],
            [ProviderAction::Ended {
                reason: EndReason::UserHangup,
                ..
            }]
        ));
        assert!(sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap()).is_empty());
        assert_eq!(
            code(&run(
                &mut p,
                &mut peers,
                cmd::END_SESSION,
                end,
                &a,
                &mut out
            )),
            Status::NOT_FOUND
        );
        p.among(0, &mut peers, &mut out);
        assert_eq!(
            camera(&peers).references,
            vec![(vec![1], vec![], true), (vec![1], vec![], false)]
        );
    }

    // A session the camera ends itself (a media timeout) leaves as
    // EndSession would take it; a soft privacy mode turned on ends the
    // sessions of the usages it covers, with PrivacyMode.
    // req: APP-11.5.6.1.10-047
    #[test]
    fn the_camera_ends_sessions() {
        let mut p = Provider::new(ProviderConfig::new(4));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        let a = call(1, NODE_A, 0);
        for usage in [usage::LIVE_VIEW, usage::RECORDING, usage::LIVE_VIEW] {
            run(
                &mut p,
                &mut peers,
                cmd::SOLICIT_OFFER,
                solicit(usage, Some(&[1]), None),
                &a,
                &mut out,
            );
        }
        provider_actions(&mut out);
        p.camera_activity(&Activity::ProviderSessionEnded { session: 2 }, 0, &mut out)
            .unwrap();
        assert_eq!(
            p.camera_activity(&Activity::ProviderSessionEnded { session: 2 }, 0, &mut out),
            Err(Status::NOT_FOUND)
        );
        peers.insert(
            camera::av::ID,
            Box::new(Av {
                soft_livestream: true,
                ..camera_av()
            }),
        );
        p.among(0, &mut peers, &mut out);
        let acts = provider_actions(&mut out);
        assert!(
            matches!(&acts[..], [ProviderAction::End { reason: EndReason::PrivacyMode, session }] if session.id == 0),
            "{acts:?}"
        );
        let left = sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(left.len(), 1);
        assert_eq!(
            crate::fields::uint(&left[0], 3),
            Some(usage::RECORDING.into())
        );
    }

    // The sessions of a fabric that leaves end with it.
    // req: APP-11.5.5.1-001, APP-11.6.4.1-001
    #[test]
    fn a_fabric_leaving_ends_its_sessions() {
        let mut p = Provider::new(ProviderConfig::new(4));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        run(
            &mut p,
            &mut peers,
            cmd::SOLICIT_OFFER,
            solicit(usage::LIVE_VIEW, Some(&[1]), None),
            &call(1, NODE_A, 0),
            &mut out,
        );
        run(
            &mut p,
            &mut peers,
            cmd::SOLICIT_OFFER,
            solicit(usage::LIVE_VIEW, Some(&[1]), None),
            &call(2, NODE_A, 0),
            &mut out,
        );
        provider_actions(&mut out);
        p.remove_fabric(1, &mut out);
        assert_eq!(provider_actions(&mut out).len(), 1);
        let left = sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(crate::fields::uint(&left[0], 0xFE), Some(2));
        let mut r = Requestor {
            sessions: Vec::new(),
        };
        let session = Session {
            id: 7,
            fabric: 2,
            peer_node: NODE_B,
            peer_endpoint: 1,
            stream_usage: usage::LIVE_VIEW,
            metadata: false,
            video: vec![1],
            audio: vec![],
        };
        r.camera_activity(
            &Activity::RequestorSessionOpened {
                session,
                solicited: false,
            },
            0,
            &mut out,
        )
        .unwrap();
        r.remove_fabric(2, &mut out);
        assert!(sessions(&r.read(attr::CURRENT_SESSIONS, 0).unwrap()).is_empty());
        assert!(matches!(
            &requestor_actions(&mut out)[..],
            [RequestorAction::Ended { .. }]
        ));
    }

    fn requestor_with(solicited: bool) -> (Requestor, Out) {
        let mut r = Requestor {
            sessions: Vec::new(),
        };
        let mut out = Out::default();
        let session = Session {
            id: 4,
            fabric: 1,
            peer_node: NODE_B,
            peer_endpoint: 1,
            stream_usage: usage::LIVE_VIEW,
            metadata: false,
            video: vec![1],
            audio: vec![5],
        };
        r.camera_activity(
            &Activity::RequestorSessionOpened { session, solicited },
            1000,
            &mut out,
        )
        .unwrap();
        (r, out)
    }

    // The Requestor's sessions are the ones its client opened; the
    // Provider's Offer, Answer, ICECandidates and End reach the
    // application for the session's own peer only, NOT_FOUND otherwise;
    // End takes the session out.
    // req: APP-11.6.4.1-001, APP-11.6.5.1-001, APP-11.6.5.1.1-001, APP-11.6.5.1.2-001, APP-11.6.5.1.3-001, APP-11.6.5.1.4-001, APP-11.6.5.1.4-002, APP-11.6.5.1.4-003, APP-11.6.5.1.4-004, APP-11.6.5.1.4-005, APP-11.6.5.1.4-006, APP-11.6.5.1.4-007, APP-11.6.5.1.4-008, APP-11.6.5.1.4-009, APP-11.6.5.1.4-010
    #[test]
    fn requestor_commands() {
        let (mut r, mut out) = requestor_with(false);
        let s = sessions(&r.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(crate::fields::uint(&s[0], 0), Some(4));
        assert_eq!(crate::fields::uint(&s[0], 1), Some(NODE_B));
        let from_b = call(1, NODE_B, 0);
        let from_a = call(1, NODE_A, 0);
        let offer = Value::Structure(vec![
            ctx(0, u(4)),
            ctx(1, Value::Utf8("v=0 offer".into())),
            ctx(3, Value::Utf8("all".into())),
        ]);
        assert_eq!(
            code(&r.invoke(requestor_cmd::OFFER, &offer, &from_a, &mut out)),
            Status::NOT_FOUND
        );
        assert_eq!(
            code(&r.invoke(requestor_cmd::OFFER, &offer, &from_b, &mut out)),
            Status::SUCCESS
        );
        assert!(matches!(
            &requestor_actions(&mut out)[..],
            [RequestorAction::Offer { sdp, ice_transport_policy: Some(p), .. }] if sdp == "v=0 offer" && p == "all"
        ));
        let answer = Value::Structure(vec![ctx(0, u(4)), ctx(1, Value::Utf8("v=0 answer".into()))]);
        assert_eq!(
            code(&r.invoke(requestor_cmd::ANSWER, &answer, &from_a, &mut out)),
            Status::NOT_FOUND
        );
        assert_eq!(
            code(&r.invoke(requestor_cmd::ANSWER, &answer, &from_b, &mut out)),
            Status::SUCCESS
        );
        assert!(matches!(
            &requestor_actions(&mut out)[..],
            [RequestorAction::Answer { .. }]
        ));
        let candidates = Value::Structure(vec![
            ctx(0, u(4)),
            ctx(
                1,
                Value::Array(vec![Element::anonymous(Value::Structure(vec![
                    ctx(0, Value::Utf8(String::new())),
                    ctx(1, Value::Null),
                    ctx(2, u(0)),
                ]))]),
            ),
        ]);
        assert_eq!(
            code(&r.invoke(
                requestor_cmd::ICE_CANDIDATES,
                &candidates,
                &from_a,
                &mut out
            )),
            Status::NOT_FOUND
        );
        assert_eq!(
            code(&r.invoke(
                requestor_cmd::ICE_CANDIDATES,
                &candidates,
                &from_b,
                &mut out
            )),
            Status::SUCCESS
        );
        assert!(matches!(
            &requestor_actions(&mut out)[..],
            [RequestorAction::Candidates { .. }]
        ));
        let end = Value::Structure(vec![ctx(0, u(4)), ctx(1, u(EndReason::PrivacyMode as u64))]);
        assert_eq!(
            code(&r.invoke(requestor_cmd::END, &end, &from_a, &mut out)),
            Status::NOT_FOUND
        );
        assert_eq!(
            code(&r.invoke(requestor_cmd::END, &end, &from_b, &mut out)),
            Status::SUCCESS
        );
        assert!(matches!(
            &requestor_actions(&mut out)[..],
            [RequestorAction::Ended {
                reason: EndReason::PrivacyMode,
                ..
            }]
        ));
        assert!(sessions(&r.read(attr::CURRENT_SESSIONS, 0).unwrap()).is_empty());
    }

    // A solicited session whose Offer does not come within 30 seconds
    // failed; one whose Offer came stays.
    // req: APP-11.5.6.1.10-006, APP-11.5.6.1.10-007
    #[test]
    fn a_solicited_offer_is_awaited_30_seconds() {
        let (mut r, mut out) = requestor_with(true);
        assert_eq!(r.next_due(), Some(1000 + OFFER_WAIT_MS));
        r.tick(1000 + OFFER_WAIT_MS - 1, &mut out);
        assert_eq!(r.sessions.len(), 1);
        r.tick(1000 + OFFER_WAIT_MS, &mut out);
        assert!(r.sessions.is_empty());
        assert!(matches!(
            &requestor_actions(&mut out)[..],
            [RequestorAction::OfferTimedOut { .. }]
        ));
        let (mut r, mut out) = requestor_with(true);
        let offer = Value::Structure(vec![ctx(0, u(4)), ctx(1, Value::Utf8("v=0".into()))]);
        r.invoke(
            requestor_cmd::OFFER,
            &offer,
            &call(1, NODE_B, 2000),
            &mut out,
        );
        assert_eq!(r.next_due(), None);
        r.tick(1000 + OFFER_WAIT_MS, &mut out);
        assert_eq!(r.sessions.len(), 1);
    }

    // IDs count up from 0, wrap past 65534, and skip those in use, as
    // PushTransportConnectionID is allocated.
    // req: APP-11.7.7.10.6-052, APP-11.7.7.10.6-053, APP-11.7.7.10.6-054
    #[test]
    fn ids_wrap_and_skip_the_taken() {
        assert_eq!(next_free(0, |_| false), Some(0));
        assert_eq!(next_free(65534, |i| i == 65534), Some(0));
        assert_eq!(next_free(65535, |_| false), Some(0));
        assert_eq!(next_free(3, |i| i < 10), Some(10));
        assert_eq!(next_free(0, |_| true), None);
    }

    // Soft recording privacy ends the Recording and Analysis sessions,
    // soft livestream privacy the LiveView ones, each with End and
    // PrivacyMode; the others go on.
    // req: APP-11.2.7.20-001, APP-11.2.7.21-001
    #[test]
    fn soft_privacy_ends_the_sessions_it_covers() {
        let av = Av {
            priorities: vec![usage::LIVE_VIEW, usage::RECORDING, usage::ANALYSIS],
            ..camera_av()
        };
        let mut p = Provider::new(ProviderConfig::new(4));
        let mut peers = peers(av.clone(), None);
        let mut out = Out::default();
        let a = call(1, NODE_A, 0);
        for usage in [usage::LIVE_VIEW, usage::RECORDING, usage::ANALYSIS] {
            let r = run(
                &mut p,
                &mut peers,
                cmd::SOLICIT_OFFER,
                solicit(usage, Some(&[1]), None),
                &a,
                &mut out,
            );
            assert!(matches!(r, Invoked::Response(..)), "{r:?}");
        }
        provider_actions(&mut out);
        let ended = |out: &mut Out| -> Vec<(u16, EndReason)> {
            provider_actions(out)
                .into_iter()
                .filter_map(|a| match a {
                    ProviderAction::End { session, reason } => Some((session.id, reason)),
                    _ => None,
                })
                .collect()
        };
        peers.insert(
            camera::av::ID,
            Box::new(Av {
                soft_recording: true,
                ..av.clone()
            }),
        );
        p.among(0, &mut peers, &mut out);
        assert_eq!(
            ended(&mut out),
            vec![(1, EndReason::PrivacyMode), (2, EndReason::PrivacyMode)]
        );
        let left = sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(left.len(), 1);
        assert_eq!(crate::fields::uint(&left[0], 0), Some(0));
        peers.insert(
            camera::av::ID,
            Box::new(Av {
                soft_recording: true,
                soft_livestream: true,
                ..av
            }),
        );
        p.among(0, &mut peers, &mut out);
        assert_eq!(ended(&mut out), vec![(0, EndReason::PrivacyMode)]);
        assert!(sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap()).is_empty());
    }

    // A camera that starts a session answers ProvideOffer with the
    // session's ID (the stream IDs of revision 1 are deprecated; the
    // session's streams are in CurrentSessions); one that cannot answers
    // with an error status and keeps nothing.
    // req: APP-11.4.3.1-001, APP-11.4.3.1-002
    #[test]
    fn provide_offer_answers_with_the_session_or_fails() {
        let mut p = Provider::new(ProviderConfig::new(1));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        let a = call(1, NODE_A, 0);
        let mut f = offer(None, usage::LIVE_VIEW, Some(&[1]));
        f.push(ctx(11, ids(&[5])));
        let r = run(&mut p, &mut peers, cmd::PROVIDE_OFFER, f, &a, &mut out);
        let Invoked::Response(id, v) = r else {
            panic!("{r:?}");
        };
        assert_eq!(id, cmd::PROVIDE_OFFER_RESPONSE);
        assert_eq!(crate::fields::uint(&v, 0), Some(0));
        let s = sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(crate::fields::get(&s[0], 7), Some(&ids(&[1])));
        assert_eq!(crate::fields::get(&s[0], 8), Some(&ids(&[5])));
        provider_actions(&mut out);
        // Streams the camera has not allocated: no session.
        let b = call(1, NODE_B, 0);
        let r = run(
            &mut p,
            &mut peers,
            cmd::PROVIDE_OFFER,
            offer(None, usage::LIVE_VIEW, Some(&[9])),
            &b,
            &mut out,
        );
        assert!(
            matches!(r, Invoked::Status(ref s) if s.status != Status::SUCCESS),
            "{r:?}"
        );
        assert!(provider_actions(&mut out).is_empty());
        assert_eq!(
            sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap()).len(),
            1
        );
    }

    // The signalling runs over CASE only: over PASE (no CASE peer) both
    // clusters refuse every command.
    // req: APP-11.4.3.4.1-001
    #[test]
    fn signalling_needs_case() {
        let mut p = Provider::new(ProviderConfig::new(2));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        let pase = Call {
            writer: None,
            ..call(1, NODE_A, 0)
        };
        for (command, f) in [
            (
                cmd::SOLICIT_OFFER,
                solicit(usage::LIVE_VIEW, Some(&[1]), None),
            ),
            (
                cmd::PROVIDE_OFFER,
                offer(None, usage::LIVE_VIEW, Some(&[1])),
            ),
            (cmd::END_SESSION, vec![ctx(0, u(0)), ctx(1, u(2))]),
        ] {
            let r = run(&mut p, &mut peers, command, f, &pase, &mut out);
            assert_eq!(code(&r), Status::UNSUPPORTED_ACCESS);
        }
        assert!(provider_actions(&mut out).is_empty());
        let (mut r, mut out) = requestor_with(false);
        let end = Value::Structure(vec![ctx(0, u(4)), ctx(1, u(2))]);
        let pase = Call {
            writer: None,
            ..call(1, NODE_B, 0)
        };
        assert_eq!(
            code(&r.invoke(requestor_cmd::END, &end, &pase, &mut out)),
            Status::UNSUPPORTED_ACCESS
        );
        assert_eq!(
            sessions(&r.read(attr::CURRENT_SESSIONS, 0).unwrap()).len(),
            1
        );
    }

    // With the Metadata feature a session takes MetadataEnabled from
    // SolicitOffer or ProvideOffer and shows it in CurrentSessions; the
    // FeatureMap names the feature; the data channel protocol is the
    // metadata URN. Without the feature the field is not looked at.
    // req: APP-11.5.4.1-001, APP-11.5.6.1.7-001, APP-11.5.6.1.10-027
    #[cfg(feature = "provisional")]
    #[test]
    fn metadata_sessions() {
        assert_eq!(METADATA_PROTOCOL, "urn:csa:matter:av-metadata");
        let mut cfg = ProviderConfig::new(4);
        cfg.metadata = true;
        let mut p = Provider::new(cfg);
        let ic = p.instance_config();
        assert_eq!(ic.feature_map, provider_feature::METADATA);
        assert_eq!(ic.feature_conformance.get("METADATA"), Some(&"O"));
        let mut peers = peers(camera_av(), None);
        let mut out = Out::default();
        let a = call(1, NODE_A, 0);
        let mut f = solicit(usage::LIVE_VIEW, Some(&[1]), None);
        f.push(ctx(6, Value::Bool(true)));
        run(&mut p, &mut peers, cmd::SOLICIT_OFFER, f, &a, &mut out);
        let mut f = vec![
            ctx(0, Value::Null),
            ctx(1, Value::Utf8("v=0".into())),
            ctx(2, u(usage::LIVE_VIEW.into())),
            ctx(3, u(2)),
            ctx(8, Value::Bool(true)),
            ctx(10, ids(&[1])),
        ];
        run(
            &mut p,
            &mut peers,
            cmd::PROVIDE_OFFER,
            f.clone(),
            &a,
            &mut out,
        );
        let mut g = solicit(usage::LIVE_VIEW, Some(&[1]), None);
        g.push(ctx(6, u(1)));
        assert_eq!(
            code(&run(
                &mut p,
                &mut peers,
                cmd::SOLICIT_OFFER,
                g,
                &a,
                &mut out
            )),
            Status::INVALID_COMMAND
        );
        let acts = provider_actions(&mut out);
        assert!(acts.iter().all(|x| match x {
            ProviderAction::Solicited { session, .. } | ProviderAction::Offered { session, .. } =>
                session.metadata,
            _ => true,
        }));
        let s = sessions(&p.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(s.len(), 2);
        assert!(s.iter().all(|e| crate::fields::boolean(e, 6) == Some(true)));
        // Without the feature: off, whatever is asked.
        let mut q = Provider::new(ProviderConfig::new(4));
        assert_eq!(q.instance_config().feature_map, 0);
        f[1] = ctx(1, Value::Utf8("v=0".into()));
        run(&mut q, &mut peers, cmd::PROVIDE_OFFER, f, &a, &mut out);
        let s = sessions(&q.read(attr::CURRENT_SESSIONS, 0).unwrap());
        assert_eq!(crate::fields::boolean(&s[0], 6), Some(false));
    }
}
